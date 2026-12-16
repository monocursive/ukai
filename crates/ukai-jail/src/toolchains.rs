//! Capability-level toolchain presets (`--toolchain`) and opt-in package
//! registry host groups (`--registry`).
//!
//! Toolchains safely discover host language runtimes (outside the workspace,
//! outside Ukai state/config, non-world/group-writable, never exposing user
//! credential files such as `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials*`,
//! or `~/.netrc`), grant only those narrow runtime roots read-only, prepend
//! their `bin` directories to the sandbox `PATH`, and map writable caches into
//! attempt scratch (`/tmp/ukai-cache/...`).
//!
//! Package registry groups are strictly separate opt-in TLS-only network host
//! lists (`--registry crates|pypi|npm|go`) so offline `tool`/`build` profiles
//! remain network-free even when a toolchain preset is active.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use crate::policy::{EnvBinding, EnvValue, PathRef, ProvenanceEntry, Resolved, RootToken};
use crate::records::{ErrorCode, ErrorStage, JailError, NativeString, Remediation};

/// Supported capability-level language toolchain presets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, ValueEnum)]
pub enum ToolchainPreset {
    Rust,
    Python,
    Node,
    Go,
    #[cfg(target_os = "macos")]
    Xcode,
}

impl ToolchainPreset {
    /// All supported toolchain presets.
    pub const ALL: [ToolchainPreset; 4 + cfg!(target_os = "macos") as usize] = [
        ToolchainPreset::Rust,
        ToolchainPreset::Python,
        ToolchainPreset::Node,
        ToolchainPreset::Go,
        #[cfg(target_os = "macos")]
        ToolchainPreset::Xcode,
    ];

    /// Canonical wire/CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ToolchainPreset::Rust => "rust",
            ToolchainPreset::Python => "python",
            ToolchainPreset::Node => "node",
            ToolchainPreset::Go => "go",
            #[cfg(target_os = "macos")]
            ToolchainPreset::Xcode => "xcode",
        }
    }

    /// Parses a toolchain preset name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == text)
    }
}

/// Opt-in TLS-only package registry host groups.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, ValueEnum)]
pub enum RegistryGroup {
    Crates,
    Pypi,
    Npm,
    Go,
}

impl RegistryGroup {
    /// All supported registry groups.
    pub const ALL: [RegistryGroup; 4] = [
        RegistryGroup::Crates,
        RegistryGroup::Pypi,
        RegistryGroup::Npm,
        RegistryGroup::Go,
    ];

    /// Canonical wire/CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RegistryGroup::Crates => "crates",
            RegistryGroup::Pypi => "pypi",
            RegistryGroup::Npm => "npm",
            RegistryGroup::Go => "go",
        }
    }

    /// Parses a registry group name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == text)
    }

    /// Exact TLS-only (omitted-port -> `:443`) host allowlist entries.
    #[must_use]
    pub const fn hosts(self) -> &'static [&'static str] {
        match self {
            RegistryGroup::Crates => &["crates.io", "static.crates.io", "index.crates.io"],
            RegistryGroup::Pypi => &["pypi.org", "files.pythonhosted.org"],
            RegistryGroup::Npm => &["registry.npmjs.org"],
            RegistryGroup::Go => &["proxy.golang.org", "sum.golang.org"],
        }
    }
}

/// Host discovery context for resolving toolchain presets.
pub struct DiscoveryContext<'a> {
    /// Operator `PATH` bytes.
    pub path_env: Option<&'a [u8]>,
    /// Operator `HOME` directory.
    pub home: Option<&'a Path>,
    /// Canonical workspace root (never granted from a toolchain preset).
    pub workspace: &'a Path,
    /// Ukai config dir (never granted from a toolchain preset).
    pub config_dir: &'a Path,
    /// Ukai data dir (never granted from a toolchain preset).
    pub data_dir: &'a Path,
    /// Optional operator `RUSTUP_HOME`.
    pub rustup_home: Option<PathBuf>,
    /// Optional operator `CARGO_HOME`.
    pub cargo_home: Option<PathBuf>,
}

/// Resolved read-only grants, PATH additions, and cache environment bindings.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct ResolvedToolchains {
    /// Active presets, deduplicated in canonical order.
    pub presets: Vec<ToolchainPreset>,
    /// Safe host read-only roots to mount into the sandbox.
    pub read_only_roots: Vec<PathBuf>,
    /// Extra `bin` directories to prepend to child `PATH`.
    pub path_entries: Vec<PathBuf>,
    /// Environment bindings (writable caches in scratch + read-only runtime roots).
    pub env_bindings: Vec<EnvBinding>,
}

impl ResolvedToolchains {
    /// True if no presets were requested.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.presets.is_empty()
    }
}

/// Parses a list of toolchain preset names from configuration.
///
/// # Errors
/// Returns [`ErrorCode::InvalidConfig`] on an unknown preset name.
pub fn parse_toolchains(
    names: &[String],
    key_path: &str,
) -> Result<Vec<ToolchainPreset>, JailError> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let preset = ToolchainPreset::parse(name).ok_or_else(|| {
            JailError::new(
                ErrorCode::InvalidConfig,
                ErrorStage::Resolving,
                Remediation::Configuration,
                format!(
                    "unknown toolchain preset `{name}`, expected one of {}",
                    ToolchainPreset::ALL.map(ToolchainPreset::as_str).join(", ")
                ),
            )
            .with_key_path(key_path)
        })?;
        if !out.contains(&preset) {
            out.push(preset);
        }
    }
    Ok(out)
}

/// Parses a list of registry group names from configuration.
///
/// # Errors
/// Returns [`ErrorCode::InvalidConfig`] on an unknown registry group name.
pub fn parse_registries(names: &[String], key_path: &str) -> Result<Vec<RegistryGroup>, JailError> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let group = RegistryGroup::parse(name).ok_or_else(|| {
            JailError::new(
                ErrorCode::InvalidConfig,
                ErrorStage::Resolving,
                Remediation::Configuration,
                format!("unknown registry group `{name}`; expected crates, pypi, npm or go"),
            )
            .with_key_path(key_path)
        })?;
        if !out.contains(&group) {
            out.push(group);
        }
    }
    Ok(out)
}

/// Expands registry groups to deduplicated TLS-only host entries.
#[must_use]
pub fn expand_registry_hosts(groups: &[RegistryGroup]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for group in groups {
        for host in group.hosts() {
            if seen.insert(*host) {
                hosts.push((*host).to_owned());
            }
        }
    }
    hosts
}

/// Standard Linux runtime roots already bound read-only by every contained profile.
const SYSTEM_RUNTIME_ROOTS: [&str; 7] = [
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
];

/// Standard PATH directories already present in contained profiles.
const DEFAULT_PATH_ENTRIES: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Sensitive credential / config basenames that a toolchain preset must never grant.
const FORBIDDEN_BASENAMES: [&str; 12] = [
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    "credentials",
    "credentials.toml",
    ".env",
    ".git-credentials",
];

/// Resolves requested toolchain presets against the host environment.
#[must_use]
pub fn resolve(presets: &[ToolchainPreset], ctx: &DiscoveryContext<'_>) -> ResolvedToolchains {
    let mut unique: BTreeSet<ToolchainPreset> = BTreeSet::new();
    for preset in presets {
        unique.insert(*preset);
    }
    if unique.is_empty() {
        return ResolvedToolchains::default();
    }

    let mut ro_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut path_entries: Vec<PathBuf> = Vec::new();
    let mut env_bindings: Vec<EnvBinding> = Vec::new();

    for &preset in &unique {
        match preset {
            #[cfg(target_os = "macos")]
            ToolchainPreset::Xcode => {
                if let Some(contents) = xcode_contents(ctx) {
                    let developer = contents.join("Developer");
                    let tools = developer.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
                    path_entries.extend([tools, developer.join("usr/bin")]);
                    let sdk = developer.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk");
                    env_bindings.extend(native_env("DEVELOPER_DIR", &developer));
                    env_bindings.extend(native_env("SDKROOT", &sdk));
                    env_bindings.push(scratch_env("CLANG_MODULE_CACHE_PATH", "clang-modules"));
                    env_bindings.push(scratch_env("SWIFT_MODULECACHE_PATH", "swift-modules"));
                    for name in ["GIT_CONFIG_NOSYSTEM", "GIT_ATTR_NOSYSTEM"] {
                        env_bindings.push(EnvBinding {
                            name: name.to_owned(),
                            value: EnvValue::Native(NativeString::Text("1".to_owned())),
                        });
                    }
                    // xcrun consults the system-wide license receipt when
                    // locating XCTest. Never admit per-user preferences.
                    let license = PathBuf::from("/Library/Preferences/com.apple.dt.Xcode.plist");
                    if is_safe_ro_file(&license, ctx)
                        && fs::symlink_metadata(&license).is_ok_and(|m| m.uid() == 0)
                    {
                        ro_set.insert(license);
                    }
                    ro_set.insert(contents);
                }
            }
            ToolchainPreset::Rust => {
                discover_rust(ctx, &mut ro_set, &mut path_entries, &mut env_bindings);
            }
            ToolchainPreset::Python => {
                discover_python(ctx, &mut ro_set, &mut path_entries, &mut env_bindings);
            }
            ToolchainPreset::Node => {
                discover_node(ctx, &mut ro_set, &mut path_entries, &mut env_bindings);
            }
            ToolchainPreset::Go => {
                discover_go(ctx, &mut ro_set, &mut path_entries, &mut env_bindings);
            }
        }
    }

    // Prune any read-only root already covered by a shallower granted root or system root.
    let mut read_only_roots = Vec::new();
    for root in ro_set {
        if covered_by_system_root(&root) {
            continue;
        }
        if read_only_roots
            .iter()
            .any(|existing: &PathBuf| root.starts_with(existing))
        {
            continue;
        }
        read_only_roots.push(root);
    }

    // Deduplicate extra PATH entries while preserving order.
    let mut dedup_paths = Vec::new();
    for dir in path_entries {
        let covered_default = dir
            .to_str()
            .is_some_and(|s| DEFAULT_PATH_ENTRIES.contains(&s));
        if !covered_default && !dedup_paths.contains(&dir) {
            dedup_paths.push(dir);
        }
    }

    ResolvedToolchains {
        presets: unique.into_iter().collect(),
        read_only_roots,
        path_entries: dedup_paths,
        env_bindings,
    }
}

fn scratch_env(name: &str, suffix: &str) -> EnvBinding {
    EnvBinding {
        name: name.to_owned(),
        value: EnvValue::Path(PathRef {
            root: RootToken::Scratch,
            path: NativeString::Text(suffix.to_owned()),
        }),
    }
}

fn native_env(name: &str, value: &Path) -> Option<EnvBinding> {
    let native = NativeString::from_bytes(value.as_os_str().as_bytes().to_vec()).ok()?;
    Some(EnvBinding {
        name: name.to_owned(),
        value: EnvValue::Native(native),
    })
}

/// A fixed, administrator-installed Xcode only. Never let a project, PATH
/// or DEVELOPER_DIR direct a recursive grant at an arbitrary host directory.
/// Swift's driver loads frameworks in Contents outside Developer.
#[cfg(target_os = "macos")]
fn xcode_contents(ctx: &DiscoveryContext<'_>) -> Option<PathBuf> {
    let root = PathBuf::from("/Applications/Xcode.app/Contents");
    for path in root.ancestors() {
        let metadata = fs::symlink_metadata(path).ok()?;
        let admin_apps = path == Path::new("/Applications") && metadata.gid() == 80;
        if !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o002 != 0
            || (!admin_apps && metadata.mode() & 0o020 != 0)
        {
            return None;
        }
    }
    for other in [ctx.workspace, ctx.config_dir, ctx.data_dir] {
        let other = fs::canonicalize(other).unwrap_or_else(|_| other.to_owned());
        if root.starts_with(&other) || other.starts_with(&root) {
            return None;
        }
    }
    for item in [
        "Developer/usr/bin/git",
        "Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc",
        "Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
    ] {
        if !fs::canonicalize(root.join(item)).ok()?.starts_with(&root) {
            return None;
        }
    }
    Some(root)
}

fn discover_rust(
    ctx: &DiscoveryContext<'_>,
    ro_set: &mut BTreeSet<PathBuf>,
    path_entries: &mut Vec<PathBuf>,
    env_bindings: &mut Vec<EnvBinding>,
) {
    // 1. Check cargo/rustc on operator PATH.
    for tool in ["cargo", "rustc", "rustup"] {
        if let Some((bin_dir, canonical_bin)) = find_on_path(tool, ctx.path_env) {
            if is_safe_ro_root(&bin_dir, ctx) {
                path_entries.push(bin_dir.clone());
                if !covered_by_system_root(&bin_dir) {
                    // Grant only the bin directory itself (never ~/.cargo wholesale,
                    // which can contain credentials.toml!).
                    ro_set.insert(bin_dir);
                }
            }
            if let Some(root) = safe_toolchain_install_root(&canonical_bin, ctx) {
                ro_set.insert(root);
            }
        }
    }

    // 2. Check ~/.cargo/bin (narrowly: NEVER ~/.cargo/credentials*).
    let cargo_bin = ctx
        .cargo_home
        .as_deref()
        .map(|p| p.join("bin"))
        .or_else(|| ctx.home.map(|h| h.join(".cargo/bin")));
    if let Some(bin) = cargo_bin
        && let Ok(canon) = fs::canonicalize(&bin)
        && is_safe_ro_root(&canon, ctx)
    {
        path_entries.push(canon.clone());
        ro_set.insert(canon);
    }

    // 3. Check ~/.rustup/toolchains and resolve the active toolchain's real
    //    `bin` directory FIRST in PATH so `rustc`/`cargo` invoke the actual
    //    toolchain binaries directly instead of rustup shims (which fail
    //    trying to create `~/.rustup/update-hashes` on a read-only mount).
    let rustup_home = ctx
        .rustup_home
        .clone()
        .or_else(|| ctx.home.map(|h| h.join(".rustup")));
    let mut active_toolchain_bin = None;
    if let Some(rh) = rustup_home
        && let Ok(canon_rh) = fs::canonicalize(&rh)
    {
        let toolchains_dir = canon_rh.join("toolchains");
        if let Ok(canon_tc) = fs::canonicalize(&toolchains_dir)
            && is_safe_ro_root(&canon_tc, ctx)
        {
            ro_set.insert(canon_tc.clone());
            let settings = canon_rh.join("settings.toml");
            let default_tc = fs::canonicalize(&settings)
                .ok()
                .filter(|p| is_safe_ro_file(p, ctx))
                .and_then(|canon_settings| {
                    ro_set.insert(canon_settings.clone());
                    parse_rustup_default_toolchain(&canon_settings)
                });
            let workspace_tc = parse_workspace_rust_toolchain(ctx.workspace);
            active_toolchain_bin = workspace_tc
                .as_deref()
                .and_then(|ch| select_rustup_toolchain_bin(&canon_tc, Some(ch)))
                .or_else(|| select_rustup_toolchain_bin(&canon_tc, default_tc.as_deref()));
            if let Some(binding) = native_env("RUSTUP_HOME", &canon_rh) {
                env_bindings.push(binding);
            }
        }
    }

    // Put the real toolchain bin dir BEFORE ~/.cargo/bin so direct binaries win.
    if let Some(tc_bin) = active_toolchain_bin {
        path_entries.insert(0, tc_bin);
    }

    // 4. Writable cargo cache inside scratch (never host ~/.cargo).
    env_bindings.push(scratch_env("CARGO_HOME", "ukai-cache/cargo"));
}

/// Reads the requested channel from `<workspace>/rust-toolchain.toml` or legacy
/// `<workspace>/rust-toolchain` (no symlink follow, bounded read).
fn parse_workspace_rust_toolchain(workspace: &Path) -> Option<String> {
    let valid_channel = |name: &str| {
        let trimmed = name.trim();
        !trimmed.is_empty()
            && !trimmed.contains('/')
            && !trimmed.contains("..")
            && !trimmed.chars().any(char::is_control)
    };
    if let Ok(Some(bytes)) =
        crate::state::read_capped(&workspace.join("rust-toolchain.toml"), 16 * 1024)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && let Ok(table) = toml::from_str::<toml::Table>(text)
        && let Some(channel) = table
            .get("toolchain")
            .and_then(toml::Value::as_table)
            .and_then(|tc| tc.get("channel"))
            .and_then(toml::Value::as_str)
        && valid_channel(channel)
    {
        return Some(channel.trim().to_owned());
    }
    if let Ok(Some(bytes)) = crate::state::read_capped(&workspace.join("rust-toolchain"), 16 * 1024)
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        if let Ok(table) = toml::from_str::<toml::Table>(text)
            && let Some(channel) = table
                .get("toolchain")
                .and_then(toml::Value::as_table)
                .and_then(|tc| tc.get("channel"))
                .and_then(toml::Value::as_str)
            && valid_channel(channel)
        {
            return Some(channel.trim().to_owned());
        }
        if let Some(first_line) = text.lines().next()
            && valid_channel(first_line)
        {
            return Some(first_line.trim().to_owned());
        }
    }
    None
}

/// Reads `default_toolchain = "..."` from a trusted `~/.rustup/settings.toml`.
fn parse_rustup_default_toolchain(settings_path: &Path) -> Option<String> {
    let text = fs::read_to_string(settings_path).ok()?;
    let table: toml::Table = toml::from_str(&text).ok()?;
    table
        .get("default_toolchain")
        .and_then(toml::Value::as_str)
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.contains(".."))
        .map(str::to_owned)
}

/// Picks the active toolchain's `bin/` directory under `~/.rustup/toolchains`.
/// Matches an exact directory name first, then `<channel>-*` (e.g. `1.98.1`
/// matching `1.98.1-x86_64-unknown-linux-gnu`), then deterministic fallback.
fn select_rustup_toolchain_bin(toolchains_dir: &Path, wanted: Option<&str>) -> Option<PathBuf> {
    if let Some(name) = wanted {
        let exact = toolchains_dir.join(name).join("bin");
        if exact.join("rustc").is_file() {
            return Some(exact);
        }
        let prefix = format!("{name}-");
        let mut prefix_matches: Vec<PathBuf> = fs::read_dir(toolchains_dir)
            .ok()?
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|dir_name| dir_name.starts_with(&prefix))
            })
            .map(|e| e.path().join("bin"))
            .filter(|bin| bin.join("rustc").is_file())
            .collect();
        prefix_matches.sort();
        if let Some(matched) = prefix_matches.into_iter().next() {
            return Some(matched);
        }
        return None;
    }
    // Fallback: pick a sorted deterministic toolchain dir containing `bin/rustc`.
    let mut entries: Vec<PathBuf> = fs::read_dir(toolchains_dir)
        .ok()?
        .flatten()
        .map(|e| e.path().join("bin"))
        .filter(|bin| bin.join("rustc").is_file())
        .collect();
    entries.sort();
    entries.into_iter().next()
}

fn discover_python(
    ctx: &DiscoveryContext<'_>,
    ro_set: &mut BTreeSet<PathBuf>,
    path_entries: &mut Vec<PathBuf>,
    env_bindings: &mut Vec<EnvBinding>,
) {
    #[cfg(target_os = "macos")]
    let start = path_entries.len();
    for tool in ["python3", "uv", "pip3"] {
        if let Some((bin_dir, canonical_bin)) = find_on_path(tool, ctx.path_env) {
            if is_safe_ro_root(&bin_dir, ctx) {
                path_entries.push(bin_dir.clone());
                if !covered_by_system_root(&bin_dir) {
                    ro_set.insert(bin_dir);
                }
            }
            if let Some(root) = safe_toolchain_install_root(&canonical_bin, ctx) {
                ro_set.insert(root);
            }
        }
    }

    // Check uv-managed Python installs (~/.local/share/uv/python).
    if let Some(home) = ctx.home {
        for candidate in [
            home.join(".local/share/uv/python"),
            home.join(".local/share/mise/installs/python"),
        ] {
            if let Ok(canon) = fs::canonicalize(&candidate)
                && is_safe_ro_root(&canon, ctx)
            {
                // On Mac, /usr/bin/python3 can be an Xcode selector stub.
                // Prefer a usable managed interpreter over the stub when a
                // real interpreter was not admitted from PATH.
                #[cfg(target_os = "macos")]
                if !path_entries[start..]
                    .iter()
                    .any(|d| d != Path::new("/usr/bin") && d.join("python3").is_file())
                {
                    let mut interpreters = fs::read_dir(&canon)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|entry| {
                            let bin = entry.path().join("bin").canonicalize().ok()?;
                            if !bin.starts_with(&canon)
                                || !bin.join("python3").is_file()
                                || !is_safe_ro_root(&bin, ctx)
                            {
                                return None;
                            }
                            let version = entry
                                .file_name()
                                .to_string_lossy()
                                .trim_start_matches("cpython-")
                                .split('-')
                                .next()?
                                .split('.')
                                .map(str::parse::<u32>)
                                .collect::<Result<Vec<_>, _>>()
                                .ok()?;
                            (version.first() == Some(&3)).then_some((version, bin))
                        })
                        .collect::<Vec<_>>();
                    interpreters.sort();
                    if let Some((_, bin)) = interpreters.pop() {
                        path_entries.insert(start, bin);
                    }
                }
                ro_set.insert(canon);
            }
        }
    }

    env_bindings.push(scratch_env("UV_CACHE_DIR", "ukai-cache/uv"));
    env_bindings.push(scratch_env("PIP_CACHE_DIR", "ukai-cache/pip"));
    env_bindings.push(scratch_env("PYTHONUSERBASE", "ukai-cache/python-user"));
}

fn discover_node(
    ctx: &DiscoveryContext<'_>,
    ro_set: &mut BTreeSet<PathBuf>,
    path_entries: &mut Vec<PathBuf>,
    env_bindings: &mut Vec<EnvBinding>,
) {
    for tool in ["node", "npm", "pnpm", "bun"] {
        if let Some((bin_dir, canonical_bin)) = find_on_path(tool, ctx.path_env) {
            if is_safe_ro_root(&bin_dir, ctx) {
                path_entries.push(bin_dir.clone());
                if !covered_by_system_root(&bin_dir) {
                    ro_set.insert(bin_dir);
                }
            }
            if let Some(root) = safe_toolchain_install_root(&canonical_bin, ctx) {
                ro_set.insert(root);
            }
        }
    }

    env_bindings.push(scratch_env("npm_config_cache", "ukai-cache/npm"));
    env_bindings.push(scratch_env("PNPM_STORE_DIR", "ukai-cache/pnpm"));
    env_bindings.push(scratch_env("BUN_INSTALL_CACHE_DIR", "ukai-cache/bun"));
}

fn discover_go(
    ctx: &DiscoveryContext<'_>,
    ro_set: &mut BTreeSet<PathBuf>,
    path_entries: &mut Vec<PathBuf>,
    env_bindings: &mut Vec<EnvBinding>,
) {
    if let Some((bin_dir, canonical_bin)) = find_on_path("go", ctx.path_env) {
        if is_safe_ro_root(&bin_dir, ctx) {
            path_entries.push(bin_dir.clone());
            if !covered_by_system_root(&bin_dir) {
                ro_set.insert(bin_dir);
            }
        }
        if let Some(root) = safe_toolchain_install_root(&canonical_bin, ctx) {
            ro_set.insert(root);
        }
    } else if Path::new("/usr/local/go/bin/go").is_file() {
        path_entries.push(PathBuf::from("/usr/local/go/bin"));
    }

    env_bindings.push(scratch_env("GOCACHE", "ukai-cache/go-build"));
    env_bindings.push(scratch_env("GOPATH", "ukai-cache/go"));
    env_bindings.push(scratch_env("GOMODCACHE", "ukai-cache/go/pkg/mod"));
}

/// Finds `tool` in absolute entries of `path_env`, returning `(canonical_bin_dir, canonical_binary)`.
fn find_on_path(tool: &str, path_env: Option<&[u8]>) -> Option<(PathBuf, PathBuf)> {
    let raw = path_env?;
    let os = OsStr::from_bytes(raw);
    for dir in std::env::split_paths(os) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(tool);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            continue;
        }
        let Ok(canon_bin) = fs::canonicalize(&candidate) else {
            continue;
        };
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        return Some((canon_dir, canon_bin));
    }
    None
}

/// Derives a safe parent install root from a canonical binary path such as
/// `<prefix>/bin/<tool>` (granting `<prefix>` when safe and outside sensitive
/// top-level directories like `$HOME`, `$HOME/.cargo`, `$HOME/.local`).
fn safe_toolchain_install_root(
    canonical_bin: &Path,
    ctx: &DiscoveryContext<'_>,
) -> Option<PathBuf> {
    let bin_dir = canonical_bin.parent()?;
    if covered_by_system_root(bin_dir) {
        return None;
    }
    if bin_dir.file_name() == Some(OsStr::new("bin"))
        && let Some(prefix) = bin_dir.parent()
        && !is_broad_user_container(prefix, ctx.home)
        && is_safe_ro_root(prefix, ctx)
    {
        return Some(prefix.to_path_buf());
    }
    if is_safe_ro_root(bin_dir, ctx) {
        return Some(bin_dir.to_path_buf());
    }
    None
}

/// Directories that are too broad to mount wholesale (because they hold user
/// credentials or unrelated state beside `bin/`).
fn is_broad_user_container(path: &Path, home: Option<&Path>) -> bool {
    if path == Path::new("/") || path == Path::new("/opt") || path == Path::new("/home") {
        return true;
    }
    let Some(home) = home else {
        return false;
    };
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if path == canon_home || canon_home.starts_with(path) {
        return true;
    }
    for container in [
        ".cargo", ".local", ".config", ".cache", ".rustup", ".bun", ".npm", ".volta",
    ] {
        if path == canon_home.join(container) {
            return true;
        }
    }
    false
}

fn covered_by_system_root(path: &Path) -> bool {
    SYSTEM_RUNTIME_ROOTS
        .iter()
        .any(|root| path.starts_with(Path::new(root)))
}

fn contains_forbidden_segment(path: &Path) -> bool {
    path.components().any(|comp| {
        let std::path::Component::Normal(part) = comp else {
            return false;
        };
        part.to_str()
            .is_some_and(|name| FORBIDDEN_BASENAMES.contains(&name))
    })
}

fn is_safe_ro_common(path: &Path, ctx: &DiscoveryContext<'_>) -> bool {
    if !path.is_absolute() || path == Path::new("/") {
        return false;
    }
    if contains_forbidden_segment(path) {
        return false;
    }
    let canon_ws = fs::canonicalize(ctx.workspace).unwrap_or_else(|_| ctx.workspace.to_path_buf());
    if path.starts_with(&canon_ws) || canon_ws.starts_with(path) {
        return false;
    }
    let canon_cfg =
        fs::canonicalize(ctx.config_dir).unwrap_or_else(|_| ctx.config_dir.to_path_buf());
    let canon_data = fs::canonicalize(ctx.data_dir).unwrap_or_else(|_| ctx.data_dir.to_path_buf());
    if path.starts_with(&canon_cfg)
        || canon_cfg.starts_with(path)
        || path.starts_with(&canon_data)
        || canon_data.starts_with(path)
    {
        return false;
    }
    if let Some(home) = ctx.home {
        let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        if path == canon_home || canon_home.starts_with(path) {
            return false;
        }
    }
    if crate::state::check_state_ancestors(path).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let uid = meta.uid();
    let gid = meta.gid();
    let euid = crate::state::effective_uid();
    if uid != 0 && uid != euid {
        return false;
    }
    // Reject world-writable or shared-group-writable roots while accepting
    // Ubuntu/Debian/Fedora default 0775 user-private-group directories.
    if crate::state::writable_by_others(meta.mode(), uid, gid) {
        return false;
    }
    true
}

fn is_safe_ro_root(path: &Path, ctx: &DiscoveryContext<'_>) -> bool {
    if is_broad_user_container(path, ctx.home) {
        return false;
    }
    is_safe_ro_common(path, ctx)
        && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

fn is_safe_ro_file(path: &Path, ctx: &DiscoveryContext<'_>) -> bool {
    is_safe_ro_common(path, ctx)
        && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

/// Applies resolved toolchain `PATH` entries and scratch cache environment
/// bindings onto `resolved`, recomputing its digest and provenance.
///
/// # Errors
/// Returns [`JailError`] if the amended snapshot cannot be canonicalized.
pub fn apply_environment(
    resolved: &mut Resolved,
    toolchains: &ResolvedToolchains,
) -> Result<(), JailError> {
    if toolchains.is_empty() {
        return Ok(());
    }
    let preset_names: Vec<&str> = toolchains.presets.iter().map(|p| p.as_str()).collect();
    let mut why = Vec::new();
    for preset in &preset_names {
        why.push(ProvenanceEntry {
            origin: format!("toolchain:{preset}"),
            key: "environment".to_owned(),
            detail: Some("toolchain preset environment".to_owned()),
        });
    }

    resolved.amend(why, |snapshot| {
        // 1. Prepend extra toolchain bin directories to PATH.
        if !toolchains.path_entries.is_empty() {
            let mut prefix = Vec::new();
            for dir in &toolchains.path_entries {
                if !prefix.is_empty() {
                    prefix.push(b':');
                }
                prefix.extend_from_slice(dir.as_os_str().as_bytes());
            }
            if let Some(path_binding) = snapshot
                .environment
                .bindings
                .iter_mut()
                .find(|b| b.name == "PATH")
            {
                if let EnvValue::Native(existing) = &path_binding.value {
                    let mut merged = prefix;
                    if !existing.as_bytes().is_empty() {
                        merged.push(b':');
                        merged.extend_from_slice(existing.as_bytes());
                    }
                    path_binding.value =
                        EnvValue::Native(NativeString::from_bytes(merged).map_err(|err| {
                            JailError::new(
                                ErrorCode::InvalidConfig,
                                ErrorStage::Resolving,
                                Remediation::Configuration,
                                err.to_string(),
                            )
                        })?);
                }
            } else {
                snapshot.environment.bindings.push(EnvBinding {
                    name: "PATH".to_owned(),
                    value: EnvValue::Native(NativeString::from_bytes(prefix).map_err(|err| {
                        JailError::new(
                            ErrorCode::InvalidConfig,
                            ErrorStage::Resolving,
                            Remediation::Configuration,
                            err.to_string(),
                        )
                    })?),
                });
            }
        }

        // 2. Add cache/runtime bindings without overriding an explicit launch profile binding.
        for binding in &toolchains.env_bindings {
            if !snapshot
                .environment
                .bindings
                .iter()
                .any(|existing| existing.name == binding.name)
            {
                snapshot.environment.bindings.push(binding.clone());
            }
        }
        snapshot
            .environment
            .bindings
            .sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use tempfile::TempDir;

    #[test]
    fn registry_groups_expand_to_tls_only_hosts() {
        assert_eq!(
            expand_registry_hosts(&[RegistryGroup::Crates]),
            vec!["crates.io", "static.crates.io", "index.crates.io"]
        );
        assert_eq!(
            expand_registry_hosts(&[RegistryGroup::Pypi, RegistryGroup::Npm, RegistryGroup::Go]),
            vec![
                "pypi.org",
                "files.pythonhosted.org",
                "registry.npmjs.org",
                "proxy.golang.org",
                "sum.golang.org",
            ]
        );
    }

    #[test]
    fn rust_discovery_grants_cargo_bin_and_rustup_toolchains_never_credentials() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cargo_bin = home.join(".cargo/bin");
        let rustup_tc = home.join(".rustup/toolchains/stable");
        let rustup_settings = home.join(".rustup/settings.toml");
        for dir in [&ws, &cfg, &data, &cargo_bin, &rustup_tc] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(home.join(".cargo/credentials.toml"), b"secret=1\n").unwrap();
        fs::write(&rustup_settings, b"default_toolchain = \"stable\"\n").unwrap();
        fs::set_permissions(&rustup_settings, fs::Permissions::from_mode(0o644)).unwrap();

        let fake_cargo = cargo_bin.join("cargo");
        fs::write(&fake_cargo, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755)).unwrap();

        let ctx = DiscoveryContext {
            path_env: Some(cargo_bin.as_os_str().as_bytes()),
            home: Some(&home),
            workspace: &ws,
            config_dir: &cfg,
            data_dir: &data,
            rustup_home: None,
            cargo_home: None,
        };
        let resolved = resolve(&[ToolchainPreset::Rust], &ctx);
        let canon_cargo = fs::canonicalize(home.join(".cargo")).unwrap();
        let canon_cargo_bin = fs::canonicalize(&cargo_bin).unwrap();
        let canon_tc = fs::canonicalize(home.join(".rustup/toolchains")).unwrap();

        assert!(
            resolved.read_only_roots.contains(&canon_cargo_bin),
            "expected ~/.cargo/bin in {:?}",
            resolved.read_only_roots
        );
        assert!(
            !resolved.read_only_roots.contains(&canon_cargo),
            "must NEVER grant ~/.cargo wholesale (contains credentials.toml)"
        );
        assert!(
            resolved.read_only_roots.contains(&canon_tc),
            "expected ~/.rustup/toolchains in {:?}",
            resolved.read_only_roots
        );
        assert!(
            resolved.env_bindings.iter().any(|b| b.name == "CARGO_HOME"),
            "CARGO_HOME must point into scratch"
        );
    }

    #[test]
    fn world_writable_and_workspace_toolchains_are_refused() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let evil_ws_bin = ws.join("bin");
        let world_writable = tmp.path().join("ww/bin");
        for dir in [&home, &ws, &cfg, &data, &evil_ws_bin, &world_writable] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
        for dir in [&evil_ws_bin, &world_writable] {
            let tool = dir.join("node");
            fs::write(&tool, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{}:{}", evil_ws_bin.display(), world_writable.display());
        let ctx = DiscoveryContext {
            path_env: Some(path.as_bytes()),
            home: Some(&home),
            workspace: &ws,
            config_dir: &cfg,
            data_dir: &data,
            rustup_home: None,
            cargo_home: None,
        };
        let resolved = resolve(&[ToolchainPreset::Node], &ctx);
        assert!(
            resolved.read_only_roots.is_empty(),
            "unsafe roots must never be granted: {:?}",
            resolved.read_only_roots
        );
    }

    #[test]
    fn workspace_rust_toolchain_toml_and_bun_container_guard() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let tc_stable_bin = home.join(".rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin");
        let tc_pinned_bin = home.join(".rustup/toolchains/1.98.1-x86_64-unknown-linux-gnu/bin");
        let bun_bin = home.join(".bun/bin");
        for dir in [&ws, &cfg, &data, &tc_stable_bin, &tc_pinned_bin, &bun_bin] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            home.join(".rustup/settings.toml"),
            b"default_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("rust-toolchain.toml"),
            b"[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        for exe in [
            tc_stable_bin.join("rustc"),
            tc_pinned_bin.join("rustc"),
            bun_bin.join("bun"),
        ] {
            fs::write(&exe, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(home.join(".bun/bunfig.toml"), b"[install.scopes]\n").unwrap();

        let ctx = DiscoveryContext {
            path_env: Some(bun_bin.as_os_str().as_bytes()),
            home: Some(&home),
            workspace: &ws,
            config_dir: &cfg,
            data_dir: &data,
            rustup_home: None,
            cargo_home: None,
        };
        let resolved = resolve(&[ToolchainPreset::Rust, ToolchainPreset::Node], &ctx);
        let canon_pinned_bin = fs::canonicalize(&tc_pinned_bin).unwrap();
        let canon_bun = fs::canonicalize(home.join(".bun")).unwrap();
        let canon_bun_bin = fs::canonicalize(&bun_bin).unwrap();

        assert_eq!(
            resolved.path_entries.first(),
            Some(&canon_pinned_bin),
            "workspace rust-toolchain.toml must take precedence over default_toolchain: {:?}",
            resolved.path_entries
        );
        assert!(resolved.read_only_roots.contains(&canon_bun_bin));
        assert!(
            !resolved.read_only_roots.contains(&canon_bun),
            "must never mount ~/.bun wholesale (may contain bunfig.toml tokens)"
        );
    }
}
