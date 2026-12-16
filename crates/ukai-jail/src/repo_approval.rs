//! Project `init`, operator `allow` helpers (`host`, `path`, `project`), and
//! digest-pinned approval of untrusted workspace `ukai.toml` `[requests]`.
//!
//! Security model:
//! - A repository's `ukai.toml` is untrusted content controlled by whoever
//!   authored the repo (or modified it during a run).
//! - `[jail]` inside `ukai.toml` may only narrow policy.
//! - `[requests]` inside `ukai.toml` may ask for toolchains, opt-in registries,
//!   proxy hosts, or read-only paths, but NEVER takes effect until the operator
//!   explicitly approves the exact canonical SHA-256 digest of `[requests]` via
//!   `ukai-jail allow project`.
//! - Any subsequent edit to `[requests]` changes its canonical digest and
//!   refuses before exec until re-approved.
//! - Operator approvals and per-repo grants live outside the workspace in
//!   `<config_dir>/repos/<sha256(canonical_workspace)>.toml` (mode `0600`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::canonical;
use crate::config::RequestsSection;
use crate::network::HostRule;
use crate::records::{ErrorCode, ErrorStage, JailError, Remediation, rfc3339_utc};
use crate::toolchains::{self, RegistryGroup, ToolchainPreset};

/// Subdirectory under `<config_dir>` holding operator-owned per-repo approvals.
pub const REPOS_DIR_NAME: &str = "repos";

/// Operator-owned per-repository approval & grant file at
/// `<config_dir>/repos/<sha256(canonical_workspace)>.toml`.
#[derive(Clone, Default, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepoApprovalFile {
    /// Canonical workspace path this file governs.
    pub workspace: String,
    /// Canonical SHA-256 digest of the approved `[requests]` section in
    /// `<workspace>/ukai.toml`, if approved.
    #[serde(default)]
    pub approved_requests_sha256: Option<String>,
    /// RFC 3339 UTC timestamp of the last approval update.
    #[serde(default)]
    pub approved_at: Option<String>,
    /// Explicit operator grants scoped to this repository (`allow --repo`).
    #[serde(default)]
    pub grants: RepoGrants,
}

/// Operator grants scoped to a single repository.
#[derive(Clone, Default, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepoGrants {
    /// Allowed proxy hosts (`HOST[:PORT]`).
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Read-only host paths.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Read-write host paths.
    #[serde(default)]
    pub read_write: Vec<String>,
}

/// Validated, normalized representation of `[requests]` from `ukai.toml`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NormalizedRequests {
    /// Canonical SHA-256 digest (`sha256:<64hex>`).
    pub digest: String,
    /// Validated toolchain presets.
    pub toolchains: Vec<ToolchainPreset>,
    /// Validated opt-in registry groups.
    pub registries: Vec<RegistryGroup>,
    /// Validated host rules (preserving explicit-port vs TLS-only shape).
    pub allow_hosts: Vec<String>,
    /// Validated absolute read-only host paths.
    pub read_only: Vec<PathBuf>,
}

/// Canonical JSON shape hashed for `approved_requests_sha256`.
#[derive(Serialize)]
struct CanonicalRequests<'a> {
    schema: &'static str,
    toolchains: Vec<&'static str>,
    registries: Vec<&'static str>,
    allow_hosts: Vec<CanonicalHostRule>,
    read_only: Vec<&'a str>,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalHostRule {
    rule: String,
    explicit_port: bool,
}

fn err_cfg(key: &str, message: impl Into<String>) -> JailError {
    JailError::new(
        ErrorCode::InvalidConfig,
        ErrorStage::Resolving,
        Remediation::Configuration,
        message.into(),
    )
    .with_key_path(key)
}

/// Computes the 64-char hex repository key for `canonical_workspace`.
#[must_use]
pub fn repo_key(canonical_workspace: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_workspace.as_os_str().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Path to the operator's per-repository approval file.
#[must_use]
pub fn approval_path(config_dir: &Path, canonical_workspace: &Path) -> PathBuf {
    config_dir
        .join(REPOS_DIR_NAME)
        .join(format!("{}.toml", repo_key(canonical_workspace)))
}

/// Parses an operator-owned per-repository approval TOML file.
///
/// # Errors
/// Returns [`ErrorCode::InvalidConfig`] on malformed TOML or unknown fields.
pub fn parse_approval_file(text: &str) -> Result<RepoApprovalFile, JailError> {
    toml::from_str(text).map_err(|error| err_cfg("repos", crate::config::toml_error(text, &error)))
}

/// Validates and normalizes `[requests]` from a project `ukai.toml`, returning
/// its canonical SHA-256 digest and validated fields.
///
/// # Errors
/// Returns [`ErrorCode::InvalidConfig`] if any toolchain, registry, host rule,
/// or read-only path is invalid.
pub fn normalize_requests(section: &RequestsSection) -> Result<NormalizedRequests, JailError> {
    let mut tc = toolchains::parse_toolchains(&section.toolchains, "requests.toolchains")?;
    tc.sort();
    tc.dedup();

    let mut regs = toolchains::parse_registries(&section.registries, "requests.registries")?;
    regs.sort();
    regs.dedup();

    let mut host_entries: BTreeSet<CanonicalHostRule> = BTreeSet::new();
    let mut raw_hosts: Vec<String> = Vec::new();
    for raw in &section.allow_hosts {
        let parsed = HostRule::parse(raw)
            .map_err(|e| err_cfg("requests.allow_hosts", format!("invalid host `{raw}`: {e}")))?;
        let entry = CanonicalHostRule {
            rule: parsed.canonical(),
            explicit_port: parsed.explicit_port,
        };
        if host_entries.insert(entry) {
            raw_hosts.push(raw.clone());
        }
    }

    let mut ro_strings: BTreeSet<String> = BTreeSet::new();
    let mut ro_paths: Vec<PathBuf> = Vec::new();
    for raw in &section.read_only {
        if raw.is_empty() || raw.chars().any(char::is_control) {
            return Err(err_cfg(
                "requests.read_only",
                "requested read_only path may not be empty or contain control characters",
            ));
        }
        let path = Path::new(raw);
        if !path.is_absolute() {
            return Err(err_cfg(
                "requests.read_only",
                format!("requested read_only path `{raw}` must be absolute"),
            ));
        }
        if ro_strings.insert(raw.clone()) {
            ro_paths.push(path.to_path_buf());
        }
    }

    let canonical_payload = CanonicalRequests {
        schema: "ukai.jail.project-requests/1",
        toolchains: tc.iter().map(|t| t.as_str()).collect(),
        registries: regs.iter().map(|r| r.as_str()).collect(),
        allow_hosts: host_entries.into_iter().collect(),
        read_only: ro_strings.iter().map(String::as_str).collect(),
    };
    let value = serde_json::to_value(&canonical_payload).map_err(|e| {
        JailError::new(
            ErrorCode::InternalError,
            ErrorStage::Resolving,
            Remediation::InspectState,
            format!("could not canonicalize [requests]: {e}"),
        )
    })?;
    let bytes = canonical::to_jcs(&value).map_err(JailError::from)?;
    let digest = canonical::sha256_prefixed(&bytes);

    Ok(NormalizedRequests {
        digest,
        toolchains: tc,
        registries: regs,
        allow_hosts: raw_hosts,
        read_only: ro_paths,
    })
}

/// Formats a human-readable summary of normalized `[requests]`.
#[must_use]
pub fn format_requests_summary(req: &NormalizedRequests) -> String {
    let mut parts = Vec::new();
    if !req.toolchains.is_empty() {
        let names: Vec<&str> = req.toolchains.iter().map(|t| t.as_str()).collect();
        parts.push(format!("toolchains=[{}]", names.join(", ")));
    }
    if !req.registries.is_empty() {
        let names: Vec<&str> = req.registries.iter().map(|r| r.as_str()).collect();
        parts.push(format!("registries=[{}]", names.join(", ")));
    }
    if !req.allow_hosts.is_empty() {
        let hosts: Vec<String> = req
            .allow_hosts
            .iter()
            .map(|h| crate::records::escape_control(h))
            .collect();
        parts.push(format!("allow_hosts=[{}]", hosts.join(", ")));
    }
    if !req.read_only.is_empty() {
        let paths: Vec<String> = req
            .read_only
            .iter()
            .map(|p| crate::records::escape_control(&p.display().to_string()))
            .collect();
        parts.push(format!("read_only=[{}]", paths.join(", ")));
    }
    parts.join(", ")
}

/// Verifies whether `approval` matches `req` for `canonical_workspace`.
///
/// # Errors
/// Returns [`ErrorCode::PolicyWidening`] with exact remediation instructions
/// when the requests are unapproved or modified since the last approval.
pub fn verify_project_requests(
    canonical_workspace: &Path,
    req: &NormalizedRequests,
    approval: Option<&RepoApprovalFile>,
) -> Result<(), JailError> {
    let ws_str = canonical_workspace.to_string_lossy();
    let approved_digest = approval
        .filter(|file| file.workspace == ws_str)
        .and_then(|file| file.approved_requests_sha256.as_deref());
    if approved_digest == Some(req.digest.as_str()) {
        return Ok(());
    }
    let status = if approved_digest.is_some() {
        "changed since last approval"
    } else {
        "not yet approved"
    };
    let summary = format_requests_summary(req);
    Err(JailError::new(
        ErrorCode::PolicyWidening,
        ErrorStage::Resolving,
        Remediation::Configuration,
        format!(
            "project ukai.toml `[requests]` ({summary}; digest {}) is {status}; review it and \
             run `ukai-jail allow project --workspace {}` to approve",
            req.digest,
            crate::records::escape_control(&canonical_workspace.display().to_string())
        ),
    )
    .with_key_path("requests"))
}

/// Atomically writes a mode-0600 operator file (creating parent dirs with 0700).
pub(crate) fn write_operator_atomic(path: &Path, content: &str) -> Result<(), JailError> {
    let parent = path
        .parent()
        .ok_or_else(|| err_cfg("config", "target file has no parent directory"))?;
    crate::state::create_private_dir(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| err_cfg("config", "target file has no file name"))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        name.to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| err_cfg("config", format!("could not create {}: {e}", tmp.display())))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            err_cfg("config", format!("could not write {}: {e}", path.display()))
        })?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        err_cfg(
            "config",
            format!("could not replace {}: {e}", path.display()),
        )
    })?;
    Ok(())
}

/// Detects project toolchains and drafts a commented `ukai.toml` in `workspace`.
///
/// # Errors
/// Returns [`JailError`] if `ukai.toml` already exists (without `force`) or
/// cannot be written.
pub fn init_project(
    workspace: &Path,
    force: bool,
) -> Result<(PathBuf, Vec<ToolchainPreset>), JailError> {
    let canonical_ws = fs::canonicalize(workspace).map_err(|e| {
        err_cfg(
            "--workspace",
            format!("cannot resolve workspace {}: {e}", workspace.display()),
        )
    })?;
    let target = canonical_ws.join("ukai.toml");
    if target.exists() && !force {
        return Err(err_cfg(
            "ukai.toml",
            format!(
                "{} already exists; pass `--force` to overwrite",
                target.display()
            ),
        ));
    }

    let mut detected = Vec::new();
    let mut suggested_registries = Vec::new();
    if canonical_ws.join("Cargo.toml").is_file() {
        detected.push(ToolchainPreset::Rust);
        suggested_registries.push(RegistryGroup::Crates);
    }
    if canonical_ws.join("pyproject.toml").is_file()
        || canonical_ws.join("requirements.txt").is_file()
    {
        detected.push(ToolchainPreset::Python);
        suggested_registries.push(RegistryGroup::Pypi);
    }
    if canonical_ws.join("package.json").is_file() {
        detected.push(ToolchainPreset::Node);
        suggested_registries.push(RegistryGroup::Npm);
    }
    if canonical_ws.join("go.mod").is_file() {
        detected.push(ToolchainPreset::Go);
        suggested_registries.push(RegistryGroup::Go);
    }

    let mut doc = String::new();
    doc.push_str("# Ukai project configuration (generated by `ukai-jail init`).\n");
    doc.push_str("#\n");
    doc.push_str(
        "# `[jail]` may only narrow policy (deny paths, tighten limits, require --isolate).\n",
    );
    doc.push_str(
        "# `[requests]` asks for toolchains/registries/hosts and NEVER takes effect until\n",
    );
    doc.push_str(
        "# the operator approves its exact SHA-256 digest with `ukai-jail allow project`.\n\n",
    );
    doc.push_str("[jail.filesystem]\n");
    doc.push_str("# Require copy-on-write isolation for every run in this repository:\n");
    doc.push_str("# workspace_mode = \"isolated\"\n");
    doc.push_str("# deny_read = [\".env\", \".env.local\"]\n\n");
    doc.push_str("[requests]\n");
    if detected.is_empty() {
        doc.push_str("# toolchains = [\"rust\", \"python\", \"node\", \"go\"]\n");
        doc.push_str("# registries = [\"crates\", \"pypi\", \"npm\", \"go\"]\n");
    } else {
        let tc_list: Vec<String> = detected
            .iter()
            .map(|t| format!("\"{}\"", t.as_str()))
            .collect();
        let _ = writeln!(doc, "toolchains = [{}]", tc_list.join(", "));
        let reg_list: Vec<String> = suggested_registries
            .iter()
            .map(|r| format!("\"{}\"", r.as_str()))
            .collect();
        let _ = writeln!(
            doc,
            "# Uncomment to allow TLS-only package downloads under `agent` profile:"
        );
        let _ = writeln!(doc, "# registries = [{}]", reg_list.join(", "));
    }
    doc.push_str("# allow_hosts = []\n");
    doc.push_str("# read_only = []\n");

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&target)
        .map_err(|e| {
            err_cfg(
                "ukai.toml",
                format!("could not write {}: {e}", target.display()),
            )
        })?;
    file.write_all(doc.as_bytes()).map_err(|e| {
        err_cfg(
            "ukai.toml",
            format!("could not write {}: {e}", target.display()),
        )
    })?;

    Ok((target, detected))
}

/// Approves (or revokes approval of) `<workspace>/ukai.toml`'s `[requests]`.
///
/// # Errors
/// Returns [`JailError`] if `ukai.toml` is missing/invalid or the approval file
/// cannot be updated.
pub fn approve_project(
    config_dir: &Path,
    workspace: &Path,
    revoke: bool,
) -> Result<(PathBuf, Option<NormalizedRequests>), JailError> {
    let canonical_ws = fs::canonicalize(workspace).map_err(|e| {
        err_cfg(
            "--workspace",
            format!("cannot resolve workspace {}: {e}", workspace.display()),
        )
    })?;
    let path = approval_path(config_dir, &canonical_ws);
    let mut record = match crate::supervisor::read_operator_file(&path, "repos")? {
        Some(text) => parse_approval_file(&text)?,
        None => RepoApprovalFile {
            workspace: canonical_ws.to_string_lossy().into_owned(),
            ..RepoApprovalFile::default()
        },
    };
    record.workspace = canonical_ws.to_string_lossy().into_owned();

    if revoke {
        record.approved_requests_sha256 = None;
        record.approved_at = Some(rfc3339_utc(SystemTime::now()));
        let text = toml::to_string_pretty(&record)
            .map_err(|e| err_cfg("repos", format!("could not encode approval file: {e}")))?;
        write_operator_atomic(&path, &text)?;
        return Ok((path, None));
    }

    let project_file = canonical_ws.join("ukai.toml");
    let text = match crate::state::read_capped(&project_file, 64 * 1024) {
        Ok(Some(bytes)) => String::from_utf8(bytes).map_err(|_| {
            err_cfg(
                "ukai.toml",
                format!("{} is not UTF-8", project_file.display()),
            )
        })?,
        Ok(None) => {
            return Err(err_cfg(
                "ukai.toml",
                format!("{} does not exist", project_file.display()),
            ));
        }
        Err(e) => {
            return Err(err_cfg(
                "ukai.toml",
                format!("could not read {}: {e}", project_file.display()),
            ));
        }
    };
    let parsed = crate::config::parse_project_config(&text)?;
    let section = parsed.requests.filter(|r| !r.is_empty()).ok_or_else(|| {
        err_cfg(
            "requests",
            format!(
                "{} has no `[requests]` entries to approve",
                project_file.display()
            ),
        )
    })?;
    let normalized = normalize_requests(&section)?;

    record.approved_requests_sha256 = Some(normalized.digest.clone());
    record.approved_at = Some(rfc3339_utc(SystemTime::now()));
    let encoded = toml::to_string_pretty(&record)
        .map_err(|e| err_cfg("repos", format!("could not encode approval file: {e}")))?;
    write_operator_atomic(&path, &encoded)?;
    Ok((path, Some(normalized)))
}

/// Atomically appends a string entry into a TOML array at `table_path` + `key`,
/// preserving existing comments and formatting via `toml_edit`.
fn append_toml_array_unique(
    existing_text: Option<&str>,
    table_path: &[&str],
    key: &str,
    value: &str,
) -> Result<(String, bool), JailError> {
    let mut doc: toml_edit::DocumentMut = match existing_text {
        Some(text) => text
            .parse()
            .map_err(|e| err_cfg("config", format!("could not parse TOML: {e}")))?,
        None => toml_edit::DocumentMut::new(),
    };
    let mut current = doc.as_table_mut();
    for segment in table_path {
        let entry = current.entry(segment).or_insert_with(|| {
            let mut tbl = toml_edit::Table::new();
            tbl.set_implicit(false);
            toml_edit::Item::Table(tbl)
        });
        current = entry.as_table_mut().ok_or_else(|| {
            err_cfg(
                segment,
                format!("`{segment}` in config.toml is not a TOML table"),
            )
        })?;
    }
    let arr_item = current
        .entry(key)
        .or_insert_with(|| toml_edit::value(toml_edit::Array::new()));
    let arr = arr_item
        .as_array_mut()
        .ok_or_else(|| err_cfg(key, format!("`{key}` in config.toml is not a TOML array")))?;
    if arr.iter().any(|item| item.as_str() == Some(value)) {
        return Ok((doc.to_string(), false));
    }
    arr.push(value);
    Ok((doc.to_string(), true))
}

/// Adds a validated proxy host rule to global `config.toml` or per-repo grants.
///
/// # Errors
/// Returns [`JailError`] if the host rule is invalid or config cannot be saved.
pub fn allow_host(
    config_dir: &Path,
    workspace: Option<&Path>,
    host: &str,
) -> Result<(PathBuf, String, bool), JailError> {
    let rule = HostRule::parse(host)
        .map_err(|e| err_cfg("allow host", format!("invalid host rule `{host}`: {e}")))?;
    // Preserve omitted-port TLS-only form if the caller omitted the port!
    let stored = if rule.explicit_port {
        rule.canonical()
    } else {
        rule.canonical()
            .strip_suffix(":443")
            .unwrap_or(&rule.canonical())
            .to_owned()
    };

    if let Some(ws) = workspace {
        let canonical_ws = fs::canonicalize(ws).map_err(|e| {
            err_cfg(
                "--workspace",
                format!("cannot resolve workspace {}: {e}", ws.display()),
            )
        })?;
        let path = approval_path(config_dir, &canonical_ws);
        let mut record = match crate::supervisor::read_operator_file(&path, "repos")? {
            Some(text) => parse_approval_file(&text)?,
            None => RepoApprovalFile {
                workspace: canonical_ws.to_string_lossy().into_owned(),
                ..RepoApprovalFile::default()
            },
        };
        record.workspace = canonical_ws.to_string_lossy().into_owned();
        let added = if record.grants.allow_hosts.contains(&stored) {
            false
        } else {
            record.grants.allow_hosts.push(stored.clone());
            true
        };
        if added {
            let encoded = toml::to_string_pretty(&record)
                .map_err(|e| err_cfg("repos", format!("could not encode repo grants: {e}")))?;
            write_operator_atomic(&path, &encoded)?;
        }
        return Ok((path, stored, added));
    }

    let config_path = config_dir.join("config.toml");
    let existing = crate::supervisor::read_operator_file(&config_path, "config")?;
    // Store in `[jail] agent_hosts` rather than `[jail.network] allow` so
    // `tool` / `build` runs (which reject proxy grants per §6.1) keep working.
    let (updated, added) =
        append_toml_array_unique(existing.as_deref(), &["jail"], "agent_hosts", &stored)?;
    if added {
        // Validate the resulting config before replacing config.toml!
        let _ = crate::config::parse_operator_config(&updated)?;
        write_operator_atomic(&config_path, &updated)?;
    }
    Ok((config_path, stored, added))
}

/// Adds a validated host path grant (`read_only` or `read_write`) to global
/// `config.toml` or per-repo grants.
///
/// # Errors
/// Returns [`JailError`] if the path is invalid or config cannot be saved.
pub fn allow_path(
    config_dir: &Path,
    cwd: &Path,
    workspace: Option<&Path>,
    raw_path: &Path,
    writable: bool,
) -> Result<(PathBuf, String, bool), JailError> {
    let absolute = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        cwd.join(raw_path)
    };
    let canonical = fs::canonicalize(&absolute).unwrap_or(absolute);
    let stored = canonical
        .to_str()
        .ok_or_else(|| err_cfg("allow path", "path must be valid UTF-8 for config storage"))?
        .to_owned();
    if stored.is_empty() || stored.contains('\0') {
        return Err(err_cfg(
            "allow path",
            "path may not be empty or contain NUL",
        ));
    }

    if let Some(ws) = workspace {
        let canonical_ws = fs::canonicalize(ws).map_err(|e| {
            err_cfg(
                "--workspace",
                format!("cannot resolve workspace {}: {e}", ws.display()),
            )
        })?;
        let path = approval_path(config_dir, &canonical_ws);
        let mut record = match crate::supervisor::read_operator_file(&path, "repos")? {
            Some(text) => parse_approval_file(&text)?,
            None => RepoApprovalFile {
                workspace: canonical_ws.to_string_lossy().into_owned(),
                ..RepoApprovalFile::default()
            },
        };
        record.workspace = canonical_ws.to_string_lossy().into_owned();
        let list = if writable {
            &mut record.grants.read_write
        } else {
            &mut record.grants.read_only
        };
        let added = if list.contains(&stored) {
            false
        } else {
            list.push(stored.clone());
            true
        };
        if added {
            let encoded = toml::to_string_pretty(&record)
                .map_err(|e| err_cfg("repos", format!("could not encode repo grants: {e}")))?;
            write_operator_atomic(&path, &encoded)?;
        }
        return Ok((path, stored, added));
    }

    let config_path = config_dir.join("config.toml");
    let existing = crate::supervisor::read_operator_file(&config_path, "config")?;
    let key = if writable { "read_write" } else { "read_only" };
    let (updated, added) =
        append_toml_array_unique(existing.as_deref(), &["jail", "filesystem"], key, &stored)?;
    if added {
        let _ = crate::config::parse_operator_config(&updated)?;
        write_operator_atomic(&config_path, &updated)?;
    }
    Ok((config_path, stored, added))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn canonical_requests_digest_is_order_independent_and_detects_port_widening() {
        let a = RequestsSection {
            toolchains: vec!["python".into(), "rust".into()],
            registries: vec!["pypi".into()],
            allow_hosts: vec!["api.example.com".into()],
            read_only: vec!["/opt/sdk".into()],
        };
        let b = RequestsSection {
            toolchains: vec!["rust".into(), "python".into()],
            registries: vec!["pypi".into()],
            allow_hosts: vec!["api.example.com".into()],
            read_only: vec!["/opt/sdk".into()],
        };
        let c = RequestsSection {
            allow_hosts: vec!["api.example.com:443".into()], // explicit port widens to plaintext!
            ..a.clone()
        };
        let na = normalize_requests(&a).unwrap();
        let nb = normalize_requests(&b).unwrap();
        let nc = normalize_requests(&c).unwrap();
        assert_eq!(na.digest, nb.digest);
        assert_ne!(
            na.digest, nc.digest,
            "explicit port widening must invalidate approval"
        );
    }

    #[test]
    fn init_approve_tamper_and_allow_helpers_work_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("repo");
        let cfg = tmp.path().join("cfg");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
        fs::write(ws.join("pyproject.toml"), b"[project]\nname = \"demo\"\n").unwrap();

        let (ukai_toml, detected) = init_project(&ws, false).unwrap();
        assert_eq!(
            detected,
            vec![ToolchainPreset::Rust, ToolchainPreset::Python]
        );
        assert!(ukai_toml.is_file());
        // Refuses overwrite without --force.
        assert!(init_project(&ws, false).is_err());

        // Unapproved requests refuse.
        let text = fs::read_to_string(&ukai_toml).unwrap();
        let parsed = crate::config::parse_project_config(&text).unwrap();
        let norm = normalize_requests(parsed.requests.as_ref().unwrap()).unwrap();
        let canon_ws = fs::canonicalize(&ws).unwrap();
        assert!(verify_project_requests(&canon_ws, &norm, None).is_err());

        // Approve project -> now passes verification.
        let (approval_file, approved) = approve_project(&cfg, &ws, false).unwrap();
        assert_eq!(approved.unwrap().digest, norm.digest);
        let record = parse_approval_file(&fs::read_to_string(&approval_file).unwrap()).unwrap();
        verify_project_requests(&canon_ws, &norm, Some(&record)).unwrap();

        // Tamper ukai.toml (add registry) -> refuses until re-approved!
        let tampered = RequestsSection {
            toolchains: vec!["rust".into(), "python".into()],
            registries: vec!["pypi".into()],
            ..RequestsSection::default()
        };
        let tampered_norm = normalize_requests(&tampered).unwrap();
        let err = verify_project_requests(&canon_ws, &tampered_norm, Some(&record)).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyWidening);
        assert!(
            err.message.contains("changed since last approval"),
            "{}",
            err.message
        );

        // allow host global + repo.
        let (cfg_path, host, added) = allow_host(&cfg, None, "api.example.com").unwrap();
        assert!(added);
        assert_eq!(host, "api.example.com");
        assert!(
            fs::read_to_string(&cfg_path)
                .unwrap()
                .contains("api.example.com")
        );
        let (_, _, added_again) = allow_host(&cfg, None, "api.example.com").unwrap();
        assert!(!added_again);

        let (repo_path, repo_host, added_repo) =
            allow_host(&cfg, Some(&ws), "docs.example.com").unwrap();
        assert!(added_repo);
        assert_eq!(repo_host, "docs.example.com");
        let parsed_repo = parse_approval_file(&fs::read_to_string(&repo_path).unwrap()).unwrap();
        assert_eq!(parsed_repo.grants.allow_hosts, vec!["docs.example.com"]);

        // Global `allow host` writes to `[jail] agent_hosts` (not `[jail.network] allow`)
        // so `tool` / `build` runs keep working per §6.1.
        let parsed_global =
            crate::config::parse_operator_config(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let global_jail = parsed_global.jail.unwrap();
        assert_eq!(global_jail.agent_hosts, vec!["api.example.com"]);
        assert!(global_jail.network.allow.is_none());

        // Control characters in `[requests]` read_only are refused to prevent terminal spoofing.
        let spoofed = RequestsSection {
            read_only: vec!["/tmp/\x1b[2K/opt/safe".into()],
            ..RequestsSection::default()
        };
        assert!(normalize_requests(&spoofed).is_err());
    }
}
