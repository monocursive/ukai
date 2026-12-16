//! Copy-on-write workspace overlay finalization, diffing, sensitive-path
//! guarding, applying, and discarding (`--isolate`).
//!
//! Isolated runs mount the host workspace as the read-only lower layer of an
//! unprivileged overlay and capture all writes in `<attempt>/overlay/upper`.
//! At settlement, [`finalize_attempt`] removes the kernel `overlay/work`
//! directory (restoring owner permissions on `0o000` work subdirs first),
//! computes a deterministic unified patch (`overlay.patch`) with its SHA-256
//! digest, classifies blocked (`.git/**`, `.ukai/**`) and sensitive paths,
//! records lowerdir base digests for drift detection, and writes
//! `<attempt>/overlay.json` (`schema: "ukai.jail.overlay/1"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
    PermissionsExt as _,
};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::records::{ErrorCode, ErrorStage, JailError, Remediation, rfc3339_utc};

/// Schema identifier for `<attempt>/overlay.json`.
pub const SCHEMA_OVERLAY: &str = "ukai.jail.overlay/1";
/// Relative filename of the overlay metadata manifest inside an attempt directory.
pub const OVERLAY_MANIFEST_NAME: &str = "overlay.json";
/// Relative filename of the unified patch inside an attempt directory.
pub const OVERLAY_PATCH_NAME: &str = "overlay.patch";
/// Relative directory holding `upper/` and `work/` inside an attempt directory.
pub const OVERLAY_DIR_NAME: &str = "overlay";

/// Entry traversal bound so a runaway child cannot stall finalization.
const MAX_ENTRIES: usize = 100_000;
/// Maximum bytes generated into `overlay.patch` before truncating diff text
/// (metadata and apply still reflect all entries).
const MAX_PATCH_BYTES: usize = 32 * 1024 * 1024;
/// Maximum file size read into memory for line-by-line text diffing.
const MAX_TEXT_DIFF_BYTES: u64 = 4 * 1024 * 1024;

/// Lifecycle status of an isolated attempt's overlay.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayStatus {
    /// Changes were captured and await `diff`, `apply`, or `discard`.
    Pending,
    /// The isolated run produced no workspace modifications.
    Empty,
    /// Working-tree changes were applied to the host workspace.
    Applied,
    /// Overlay artifacts were explicitly discarded by the operator.
    Discarded,
}

impl OverlayStatus {
    /// Wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            OverlayStatus::Pending => "pending",
            OverlayStatus::Empty => "empty",
            OverlayStatus::Applied => "applied",
            OverlayStatus::Discarded => "discarded",
        }
    }
}

/// Kind of filesystem change captured in `overlay/upper`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

/// Object type of a changed entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Symlink,
    Directory,
}

/// One workspace-relative change recorded in `overlay.json`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OverlayChange {
    /// Workspace-relative POSIX path (normalized, no leading slash).
    pub path: String,
    /// Added, modified, or deleted relative to the host lowerdir.
    pub kind: ChangeKind,
    /// File, symlink, or directory.
    pub entry: EntryKind,
    /// Permission bits (`mode & 0o777`) when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// True if the path is blocked from `apply` (`.git/**`, `.ukai/**`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub blocked: bool,
    /// True if the path triggers the sensitive-path guard.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sensitive: bool,
    /// True if a file was treated as binary in `overlay.patch`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub binary: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Durable manifest written to `<attempt>/overlay.json`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OverlayManifest {
    /// Always [`SCHEMA_OVERLAY`].
    pub schema: String,
    /// Owning attempt identifier.
    pub attempt_id: String,
    /// Canonical host workspace path.
    pub workspace: String,
    /// Current overlay lifecycle state.
    pub status: OverlayStatus,
    /// RFC 3339 UTC timestamp of finalization.
    pub created_at: String,
    /// RFC 3339 UTC timestamp when applied or discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// SHA-256 of `overlay.patch` (`sha256:<hex>`).
    pub patch_sha256: String,
    /// Byte length of `overlay.patch`.
    pub patch_bytes: u64,
    /// Count of added entries (excluding blocked paths).
    pub added: usize,
    /// Count of modified entries (excluding blocked paths).
    pub modified: usize,
    /// Count of deleted entries (excluding blocked paths).
    pub deleted: usize,
    /// All recorded changes, sorted by path.
    pub changes: Vec<OverlayChange>,
    /// Changes already applied in an earlier selective apply. The patch is historical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_paths: Vec<String>,
    /// Paths blocked from automatic apply (`.git/**`, `.ukai/**`).
    pub blocked_paths: Vec<String>,
    /// Sensitive paths requiring `--allow-sensitive` on `apply`.
    pub sensitive_paths: Vec<String>,
    /// Lowerdir digests captured at settlement for drift detection on `apply`.
    /// Key is workspace-relative path; value is `sha256:<hex>`, `symlink:<target>`, or `dir`.
    pub base_digests: BTreeMap<String, String>,
    /// True if `overlay.patch` was truncated at [`MAX_PATCH_BYTES`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub patch_truncated: bool,
}

/// Resolved overlay attempt on disk.
#[derive(Clone, Debug)]
pub struct ResolvedOverlay {
    /// Attempt directory (`<data>/attempts/<id>`).
    pub attempt_dir: PathBuf,
    /// Parsed `overlay.json`.
    pub manifest: OverlayManifest,
}

/// Result of [`apply_attempt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReport {
    /// Attempt id applied.
    pub attempt_id: String,
    /// Canonical workspace path.
    pub workspace: PathBuf,
    /// Number of files/symlinks/dirs written or removed.
    pub applied_count: usize,
    /// Blocked paths (`.git/**`, `.ukai/**`) that were intentionally NOT applied.
    pub skipped_blocked: Vec<String>,
    /// Sensitive paths that were applied (requires `allow_sensitive = true`).
    pub applied_sensitive: Vec<String>,
    /// True when `--dry-run` was requested (host untouched).
    pub dry_run: bool,
}

/// Options controlling [`apply_attempt`].
#[derive(Clone, Copy, Default, Debug)]
pub struct ApplyOptions {
    /// Permit applying paths classified as sensitive.
    pub allow_sensitive: bool,
    /// Ignore host workspace drift relative to settlement `base_digests`.
    pub force: bool,
    /// Validate everything and report what would happen without modifying host files.
    pub dry_run: bool,
}

/// Restores owner `rwx` recursively on any unsearchable directories (such as
/// Linux overlayfs's mode `0o000` `work/work` directory) without following
/// symlinks, then removes `path` if it exists.
///
/// # Errors
/// Returns an I/O error if removal fails.
pub fn remove_tree_safely(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_dir() {
        return fs::remove_file(path);
    }
    make_tree_removable(path);
    fs::remove_dir_all(path)
}

fn make_tree_removable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    if meta.permissions().mode() & 0o700 != 0o700 {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            make_tree_removable(&entry.path());
        }
    }
}

/// Removes `<attempt_dir>/overlay` safely (used on aborted/refused isolated runs).
pub fn cleanup_overlay_dir(attempt_dir: &Path) {
    let _ = remove_tree_safely(&attempt_dir.join(OVERLAY_DIR_NAME));
}

/// Classifies whether a workspace-relative path is hard-blocked from `apply`.
///
/// `.git`, `.git/**`, `.ukai`, and `.ukai/**` are never auto-applied to the
/// host checkout.
#[must_use]
pub fn is_blocked_path(rel: &str) -> bool {
    rel.split('/')
        .next()
        .is_some_and(|root| root.eq_ignore_ascii_case(".git") || root.eq_ignore_ascii_case(".ukai"))
}

/// Classifies whether a workspace-relative path triggers the sensitive-path
/// guard on `apply` (requiring `--allow-sensitive`).
#[must_use]
pub fn is_sensitive_path(rel: &str, escaping_symlink: bool) -> bool {
    let lower = rel.to_ascii_lowercase();
    if lower.split('/').any(|p| {
        matches!(
            p,
            "node_modules"
                | ".venv"
                | ".git"
                | ".ukai"
                | ".vscode"
                | ".husky"
                | ".idea"
                | ".github"
                | ".npmrc"
                | ".pypirc"
                | "package.json"
                | "cargo.toml"
                | "makefile"
                | "pyproject.toml"
                | "package.swift"
                | "go.mod"
        ) || p.starts_with(".env")
            || p.ends_with(".key")
    }) {
        return true;
    }
    if escaping_symlink {
        return true;
    }
    if rel == ".github/workflows"
        || rel.starts_with(".github/workflows/")
        || rel == ".husky"
        || rel.starts_with(".husky/")
        || rel == ".vscode"
        || rel.starts_with(".vscode/")
    {
        return true;
    }
    // Nested `.git` or `.ukai` trees (e.g. submodules/monorepo sub-repos) are
    // sensitive even though only root `.git`/`.ukai` are hard-blocked.
    if rel.split('/').any(|part| part == ".git" || part == ".ukai") {
        return true;
    }
    let basename = rel.rsplit('/').next().unwrap_or(rel);
    matches!(
        basename,
        "Makefile" | "package.json" | "pyproject.toml" | "Cargo.toml" | ".env"
    ) || basename.starts_with(".env.")
}

/// Whether a symlink target could resolve outside the workspace root.
fn symlink_escapes_workspace(rel: &str, target: &Path) -> bool {
    if target.is_absolute() {
        return true;
    }
    let mut depth: isize = rel
        .rsplit_once('/')
        .map_or(0, |(parent, _)| parent.split('/').count() as isize);
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// Whether `meta` is an overlayfs whiteout (character device with `rdev == 0`).
fn is_whiteout(meta: &Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

/// Whether `dir` carries the overlayfs opaque directory xattr (`user.overlay.opaque`
/// or `trusted.overlay.opaque` set to `"y"`).
fn is_opaque_dir(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(c_path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        for attr in [
            b"user.overlay.opaque\0".as_slice(),
            b"trusted.overlay.opaque\0".as_slice(),
        ] {
            let mut buf = [0u8; 8];
            // SAFETY: `c_path` and `attr` are NUL-terminated; `buf` is valid for `buf.len()` bytes.
            let n = unsafe {
                libc::lgetxattr(
                    c_path.as_ptr(),
                    attr.as_ptr().cast(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n == 1 && buf[0] == b'y' {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        false
    }
}

/// Computes `sha256:<hex>` of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Streams a regular file's SHA-256 without following symlinks.
fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Computes a drift-detection fingerprint for a host workspace path.
fn host_fingerprint(path: &Path) -> io::Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path)?;
        return Ok(Some(format!("symlink:{}", target.to_string_lossy())));
    }
    if meta.file_type().is_dir() {
        return Ok(Some("dir".to_owned()));
    }
    if meta.file_type().is_file() {
        return Ok(Some(file_sha256(path)?));
    }
    Ok(Some("other".to_owned()))
}

/// Validates a workspace-relative path has only normal segments and no traversal.
fn validate_rel_path(rel: &str) -> Result<PathBuf, JailError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(overlay_error(
            ErrorCode::InvalidConfig,
            "overlay path must be non-empty and free of NUL bytes",
        ));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(overlay_error(
            ErrorCode::InvalidConfig,
            format!("overlay path `{rel}` must be relative"),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            _ => {
                return Err(overlay_error(
                    ErrorCode::InvalidConfig,
                    format!("overlay path `{rel}` contains illegal path component"),
                ));
            }
        }
    }
    Ok(clean)
}

fn overlay_error(code: ErrorCode, message: impl Into<String>) -> JailError {
    JailError::new(
        code,
        ErrorStage::Reconciling,
        Remediation::Configuration,
        message.into(),
    )
}

/// Atomic mode-0600 file write inside `dir`.
fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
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
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Internal collector for walking `upper` vs `lower`.
struct Collector<'a> {
    complete_copy: bool,
    lower_root: &'a Path,
    upper_root: &'a Path,
    entries_seen: usize,
    changes: BTreeMap<String, OverlayChange>,
    base_digests: BTreeMap<String, String>,
    escaping_symlinks: BTreeSet<String>,
    forced_blocked: BTreeSet<String>,
    forced_sensitive: BTreeSet<String>,
    extra_sensitive_paths: BTreeSet<String>,
}

impl<'a> Collector<'a> {
    fn visit_dir(&mut self, rel_dir: &str, lower_is_dir: bool) -> io::Result<()> {
        let upper_dir = if rel_dir.is_empty() {
            self.upper_root.to_path_buf()
        } else {
            self.upper_root.join(rel_dir)
        };
        let lower_dir = if rel_dir.is_empty() {
            self.lower_root.to_path_buf()
        } else {
            self.lower_root.join(rel_dir)
        };

        // Ensure owner rwx on upper_dir so a child that ran `chmod 000 dir`
        // cannot DoS finalization (original mode was already recorded by parent).
        if let Ok(dir_meta) = fs::symlink_metadata(&upper_dir)
            && dir_meta.file_type().is_dir()
        {
            let dir_mode = dir_meta.permissions().mode() & 0o777;
            if dir_mode & 0o700 != 0o700 {
                let _ =
                    fs::set_permissions(&upper_dir, fs::Permissions::from_mode(dir_mode | 0o700));
            }
        }

        let opaque = self.complete_copy || (!rel_dir.is_empty() && is_opaque_dir(&upper_dir));
        let mut upper_names: BTreeSet<String> = BTreeSet::new();

        let mut entries: Vec<_> = fs::read_dir(&upper_dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);

        for entry in entries {
            self.entries_seen += 1;
            if self.entries_seen > MAX_ENTRIES {
                return Err(io::Error::other(format!(
                    "overlay exceeded {MAX_ENTRIES} modified entries"
                )));
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "overlay contains non-UTF-8 filename under `{}`",
                        if rel_dir.is_empty() { "." } else { rel_dir }
                    ),
                ));
            };
            upper_names.insert(name.to_owned());
            let rel = if rel_dir.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_dir}/{name}")
            };
            let upper_path = entry.path();
            let lower_path = lower_dir.join(&name_os);
            let upper_meta = fs::symlink_metadata(&upper_path)?;
            // Never inspect lower_path through a non-directory / symlinked lower ancestor.
            let lower_meta = if lower_is_dir {
                fs::symlink_metadata(&lower_path).ok()
            } else {
                None
            };

            if is_whiteout(&upper_meta) {
                self.record_deletion(&rel, &lower_path, lower_meta.as_ref())?;
                continue;
            }

            if upper_meta.file_type().is_dir() {
                let child_lower_is_dir =
                    lower_meta.as_ref().is_some_and(|m| m.file_type().is_dir());
                if !child_lower_is_dir {
                    // New directory (or replaced a non-directory in lower).
                    if let Some(lm) = lower_meta.as_ref() {
                        if let Some(fp) = host_fingerprint(&lower_path)? {
                            self.base_digests.insert(rel.clone(), fp);
                        }
                        if lm.file_type().is_file() || lm.file_type().is_symlink() {
                            self.insert_change(
                                rel.clone(),
                                ChangeKind::Modified,
                                EntryKind::Directory,
                                Some(upper_meta.permissions().mode() & 0o777),
                                false,
                            );
                        }
                    } else {
                        self.insert_change(
                            rel.clone(),
                            ChangeKind::Added,
                            EntryKind::Directory,
                            Some(upper_meta.permissions().mode() & 0o777),
                            false,
                        );
                    }
                }
                self.visit_dir(&rel, child_lower_is_dir)?;
            } else if upper_meta.file_type().is_symlink() {
                let target = fs::read_link(&upper_path)?;
                if self.complete_copy
                    && lower_meta.as_ref().is_some_and(|m| m.is_symlink())
                    && fs::read_link(&lower_path)? == target
                {
                    continue;
                }
                let escapes = symlink_escapes_workspace(&rel, &target);
                if escapes {
                    self.escaping_symlinks.insert(rel.clone());
                }
                let kind = if let Some(lm) = lower_meta.as_ref() {
                    if lm.file_type().is_dir() {
                        self.record_replaced_lower_dir(&rel, &lower_path)?;
                    } else if let Some(fp) = host_fingerprint(&lower_path)? {
                        self.base_digests.insert(rel.clone(), fp);
                    }
                    ChangeKind::Modified
                } else {
                    ChangeKind::Added
                };
                self.insert_change(rel, kind, EntryKind::Symlink, None, false);
            } else if upper_meta.file_type().is_file() {
                let mode = upper_meta.permissions().mode() & 0o777;
                // Ensure owner read permission on upper file so a `chmod 000` file
                // does not abort finalization or apply; `change.mode` retains `mode`.
                if mode & 0o400 == 0 {
                    let _ =
                        fs::set_permissions(&upper_path, fs::Permissions::from_mode(mode | 0o400));
                }
                let (kind, unchanged) = match lower_meta.as_ref() {
                    Some(lm) if lm.file_type().is_file() => {
                        let lower_fp = file_sha256(&lower_path)?;
                        let upper_fp = file_sha256(&upper_path)?;
                        let lower_mode = lm.permissions().mode() & 0o777;
                        if lower_fp == upper_fp && lower_mode == mode {
                            // Copy-up with identical content and mode (e.g. touch/open O_RDWR): ignore.
                            (ChangeKind::Modified, true)
                        } else {
                            self.base_digests.insert(rel.clone(), lower_fp);
                            (ChangeKind::Modified, false)
                        }
                    }
                    Some(lm) if lm.file_type().is_dir() => {
                        self.record_replaced_lower_dir(&rel, &lower_path)?;
                        (ChangeKind::Modified, false)
                    }
                    Some(_) => {
                        if let Some(fp) = host_fingerprint(&lower_path)? {
                            self.base_digests.insert(rel.clone(), fp);
                        }
                        (ChangeKind::Modified, false)
                    }
                    None => (ChangeKind::Added, false),
                };
                if !unchanged {
                    self.insert_change(rel, kind, EntryKind::File, Some(mode), false);
                }
            }
        }

        // Opaque directory: every entry in lower_dir absent from upper_names was deleted.
        // Only walk lower_dir when it is a real (non-symlink) directory.
        if opaque && lower_is_dir {
            let mut lower_entries: Vec<_> =
                fs::read_dir(&lower_dir)?.collect::<io::Result<Vec<_>>>()?;
            lower_entries.sort_by_key(fs::DirEntry::file_name);
            for entry in lower_entries {
                let name_os = entry.file_name();
                let Some(name) = name_os.to_str() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("lowerdir contains non-UTF-8 filename under `{rel_dir}`"),
                    ));
                };
                if upper_names.contains(name) {
                    continue;
                }
                let rel = if rel_dir.is_empty() {
                    name.to_owned()
                } else {
                    format!("{rel_dir}/{name}")
                };
                if self.complete_copy && fs::symlink_metadata(upper_dir.join(name)).is_ok() {
                    return Err(io::Error::other("case-only renames require manual review"));
                }
                let lower_path = entry.path();
                let lower_meta = fs::symlink_metadata(&lower_path).ok();
                self.record_deletion(&rel, &lower_path, lower_meta.as_ref())?;
            }
        }
        Ok(())
    }

    /// Walks a lowerdir directory that is being replaced wholesale by a file or
    /// symlink, recording descendant `base_digests` for drift detection and
    /// propagating any blocked/sensitive descendants up to `rel_dir`.
    fn record_replaced_lower_dir(&mut self, rel_dir: &str, lower_dir: &Path) -> io::Result<()> {
        self.base_digests
            .insert(rel_dir.to_owned(), "dir".to_owned());
        let (has_blocked, sens_desc) = self.walk_replaced_lower_dir(rel_dir, lower_dir)?;
        if has_blocked {
            self.forced_blocked.insert(rel_dir.to_owned());
        }
        if !sens_desc.is_empty() {
            self.forced_sensitive.insert(rel_dir.to_owned());
            for path in sens_desc {
                self.extra_sensitive_paths.insert(path);
            }
        }
        Ok(())
    }

    fn walk_replaced_lower_dir(
        &mut self,
        rel_dir: &str,
        lower_dir: &Path,
    ) -> io::Result<(bool, Vec<String>)> {
        let mut has_blocked = false;
        let mut sens_desc = Vec::new();
        let mut entries: Vec<_> = fs::read_dir(lower_dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            self.entries_seen += 1;
            if self.entries_seen > MAX_ENTRIES {
                return Err(io::Error::other(format!(
                    "overlay replacement exceeded {MAX_ENTRIES} entries"
                )));
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("lowerdir contains non-UTF-8 filename under `{rel_dir}`"),
                ));
            };
            let rel = format!("{rel_dir}/{name}");
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_blocked_path(&rel) {
                has_blocked = true;
            } else if is_sensitive_path(&rel, false) {
                sens_desc.push(rel.clone());
            }
            if meta.file_type().is_dir() {
                self.base_digests.insert(rel.clone(), "dir".to_owned());
                let (child_blocked, child_sens) = self.walk_replaced_lower_dir(&rel, &path)?;
                has_blocked |= child_blocked;
                sens_desc.extend(child_sens);
            } else if let Some(fp) = host_fingerprint(&path)? {
                self.base_digests.insert(rel, fp);
            }
        }
        Ok((has_blocked, sens_desc))
    }

    fn record_deletion(
        &mut self,
        rel: &str,
        lower_path: &Path,
        lower_meta: Option<&Metadata>,
    ) -> io::Result<()> {
        let Some(meta) = lower_meta else {
            return Ok(());
        };
        if meta.file_type().is_dir() {
            // Record deleted directory and all descendant files for clear diffs & drift checks.
            self.collect_deleted_lower_dir(rel, lower_path)?;
        } else if meta.file_type().is_symlink() {
            if let Some(fp) = host_fingerprint(lower_path)? {
                self.base_digests.insert(rel.to_owned(), fp);
            }
            self.insert_change(
                rel.to_owned(),
                ChangeKind::Deleted,
                EntryKind::Symlink,
                None,
                false,
            );
        } else if meta.file_type().is_file() {
            let fp = file_sha256(lower_path)?;
            self.base_digests.insert(rel.to_owned(), fp);
            self.insert_change(
                rel.to_owned(),
                ChangeKind::Deleted,
                EntryKind::File,
                Some(meta.permissions().mode() & 0o777),
                false,
            );
        }
        Ok(())
    }

    fn collect_deleted_lower_dir(&mut self, rel_dir: &str, lower_dir: &Path) -> io::Result<()> {
        let mut entries: Vec<_> = fs::read_dir(lower_dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            self.entries_seen += 1;
            if self.entries_seen > MAX_ENTRIES {
                return Err(io::Error::other(format!(
                    "overlay deletion exceeded {MAX_ENTRIES} entries"
                )));
            }
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("lowerdir contains non-UTF-8 filename under `{rel_dir}`"),
                ));
            };
            let rel = format!("{rel_dir}/{name}");
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            self.record_deletion(&rel, &path, Some(&meta))?;
        }
        self.base_digests
            .insert(rel_dir.to_owned(), "dir".to_owned());
        self.insert_change(
            rel_dir.to_owned(),
            ChangeKind::Deleted,
            EntryKind::Directory,
            None,
            false,
        );
        Ok(())
    }

    fn insert_change(
        &mut self,
        path: String,
        kind: ChangeKind,
        entry: EntryKind,
        mode: Option<u32>,
        binary: bool,
    ) {
        let blocked = is_blocked_path(&path) || self.forced_blocked.contains(&path);
        let escaping = self.escaping_symlinks.contains(&path);
        let sensitive = !blocked
            && (is_sensitive_path(&path, escaping) || self.forced_sensitive.contains(&path));
        self.changes.insert(
            path.clone(),
            OverlayChange {
                path,
                kind,
                entry,
                mode,
                blocked,
                sensitive,
                binary,
            },
        );
    }
}

/// Reads a regular file's bytes up to `limit` without following symlinks.
fn read_file_bounded(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(limit).read_to_end(&mut buf)?;
    Ok(Some(buf))
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0) || std::str::from_utf8(bytes).is_err()
}

/// Generates a standard unified diff between `old_text` and `new_text` with 3
/// lines of context. Uses exact LCS on reasonably sized files and falls back
/// to a single whole-file replacement hunk on very large files so runtime stays
/// fast and deterministic.
fn unified_diff_lines(rel: &str, old_text: Option<&str>, new_text: Option<&str>) -> String {
    let old_lines: Vec<&str> = old_text.map_or_else(Vec::new, split_lines_exact);
    let new_lines: Vec<&str> = new_text.map_or_else(Vec::new, split_lines_exact);

    let mut out = String::new();
    let _ = writeln!(out, "diff --git a/{rel} b/{rel}");
    match (old_text, new_text) {
        (None, Some(_)) => {
            let _ = writeln!(out, "--- /dev/null");
            let _ = writeln!(out, "+++ b/{rel}");
        }
        (Some(_), None) => {
            let _ = writeln!(out, "--- a/{rel}");
            let _ = writeln!(out, "+++ /dev/null");
        }
        _ => {
            let _ = writeln!(out, "--- a/{rel}");
            let _ = writeln!(out, "+++ b/{rel}");
        }
    }

    if old_lines == new_lines {
        return out;
    }

    let ops = diff_ops(&old_lines, &new_lines);
    let hunks = build_hunks(&ops, 3);
    for hunk in hunks {
        let _ = writeln!(
            out,
            "@@ -{},{} +{},{} @@",
            hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count
        );
        for op in hunk.ops {
            let (prefix, line) = match op {
                DiffOp::Equal(line) => (' ', line),
                DiffOp::Delete(line) => ('-', line),
                DiffOp::Insert(line) => ('+', line),
            };
            out.push(prefix);
            if let Some(stripped) = line.strip_suffix('\n') {
                out.push_str(stripped);
                out.push('\n');
            } else {
                out.push_str(line);
                out.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    out
}

/// Splits text into lines keeping each line's exact bytes (including `\r` and
/// trailing `\n` presence) so CRLF-only and trailing-newline-only changes diff
/// faithfully.
fn split_lines_exact(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_inclusive('\n').collect()
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Computes line edit operations with prefix/suffix trimming + DP LCS (with
/// linear fallback if `m * n > 2_000_000`).
fn diff_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < (old.len() - prefix)
        && suffix < (new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mid_old = &old[prefix..old.len() - suffix];
    let mid_new = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    let m = mid_old.len();
    let n = mid_new.len();
    if m == 0 {
        for line in mid_new {
            ops.push(DiffOp::Insert(line));
        }
    } else if n == 0 {
        for line in mid_old {
            ops.push(DiffOp::Delete(line));
        }
    } else if m.saturating_mul(n) > 2_000_000 {
        for line in mid_old {
            ops.push(DiffOp::Delete(line));
        }
        for line in mid_new {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if mid_old[i] == mid_new[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < m && j < n {
            if mid_old[i] == mid_new[j] {
                ops.push(DiffOp::Equal(mid_old[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(mid_old[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(mid_new[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(mid_old[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(mid_new[j]));
            j += 1;
        }
    }

    for line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

struct Hunk<'a> {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    ops: Vec<DiffOp<'a>>,
}

fn build_hunks<'a>(ops: &[DiffOp<'a>], context: usize) -> Vec<Hunk<'a>> {
    // Locate indices of non-equal ops.
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }

    // Group changed indices into overlapping context ranges.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    // Compute 1-based line numbers before each op.
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let (mut o, mut n) = (1usize, 1usize);
    for op in ops {
        old_pos.push(o);
        new_pos.push(n);
        match op {
            DiffOp::Equal(_) => {
                o += 1;
                n += 1;
            }
            DiffOp::Delete(_) => o += 1,
            DiffOp::Insert(_) => n += 1,
        }
    }
    old_pos.push(o);
    new_pos.push(n);

    let mut hunks = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let slice = &ops[start..end];
        let old_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_) | DiffOp::Delete(_)))
            .count();
        let new_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_) | DiffOp::Insert(_)))
            .count();
        let old_start = if old_count == 0 {
            old_pos[start].saturating_sub(1)
        } else {
            old_pos[start]
        };
        let new_start = if new_count == 0 {
            new_pos[start].saturating_sub(1)
        } else {
            new_pos[start]
        };
        hunks.push(Hunk {
            old_start,
            old_count,
            new_start,
            new_count,
            ops: slice.to_vec(),
        });
    }
    hunks
}

// Don't double count directories that merely wrap a changed file.
fn totals(changes: &[OverlayChange]) -> (usize, usize, usize) {
    let parents: BTreeSet<_> = changes
        .iter()
        .filter(|c| !c.blocked && c.entry != EntryKind::Directory)
        .flat_map(|c| Path::new(&c.path).ancestors().skip(1))
        .collect();
    let mut counts = (0, 0, 0);
    for change in changes {
        if change.blocked
            || (change.entry == EntryKind::Directory && parents.contains(Path::new(&change.path)))
        {
            continue;
        }
        match change.kind {
            ChangeKind::Added => counts.0 += 1,
            ChangeKind::Modified => counts.1 += 1,
            ChangeKind::Deleted => counts.2 += 1,
        }
    }
    counts
}

/// Finalizes an isolated attempt after verified tree death.
///
/// Removes `overlay/work` cleanly (restoring permissions on `0o000` dirs),
/// walks `overlay/upper` against `workspace`, writes `overlay.patch` and
/// `overlay.json`, and returns the persisted [`OverlayManifest`].
///
/// # Errors
/// Returns [`JailError`] if the overlay tree cannot be inspected or the
/// manifest/patch cannot be persisted.
pub fn finalize_attempt(
    attempt_dir: &Path,
    attempt_id: &str,
    workspace: &Path,
) -> Result<OverlayManifest, JailError> {
    let overlay_root = attempt_dir.join(OVERLAY_DIR_NAME);
    let upper_root = overlay_root.join("upper");
    let work_root = overlay_root.join("work");

    // Always clean up overlay/work first (Linux creates 0o000 work/work).
    if let Err(err) = remove_tree_safely(&work_root) {
        return Err(overlay_error(
            ErrorCode::StateWriteFailed,
            format!("could not remove overlay work directory: {err}"),
        ));
    }

    let base = overlay_root.join("baseline");
    let complete_copy = fs::symlink_metadata(&base).is_ok_and(|m| m.is_dir());
    // Never redirect a private attempt to a symlink substituted while it ran.
    let canonical_ws = if complete_copy {
        workspace.to_owned()
    } else {
        fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf())
    };
    let lower_root = if complete_copy { &base } else { &canonical_ws };
    let lower_root_is_dir = fs::symlink_metadata(lower_root).is_ok_and(|m| m.file_type().is_dir());

    let mut collector = Collector {
        complete_copy,
        lower_root,
        upper_root: &upper_root,
        entries_seen: 0,
        changes: BTreeMap::new(),
        base_digests: BTreeMap::new(),
        escaping_symlinks: BTreeSet::new(),
        forced_blocked: BTreeSet::new(),
        forced_sensitive: BTreeSet::new(),
        extra_sensitive_paths: BTreeSet::new(),
    };
    if upper_root.is_dir()
        && let Err(err) = collector.visit_dir("", lower_root_is_dir)
    {
        return Err(overlay_error(
            ErrorCode::StateWriteFailed,
            format!("could not inspect isolated overlay upperdir: {err}"),
        ));
    }

    let mut changes: Vec<OverlayChange> = collector.changes.into_values().collect();
    let mut patch = String::new();
    let mut patch_truncated = false;

    for change in &mut changes {
        if patch.len() >= MAX_PATCH_BYTES {
            patch_truncated = true;
            break;
        }
        let lower_safe = has_real_dir_ancestors(lower_root, Path::new(&change.path));
        let lower_path = lower_root.join(&change.path);
        let upper_path = upper_root.join(&change.path);
        let section = render_change_patch(
            change,
            lower_safe.then_some(lower_path.as_path()),
            &upper_path,
        );
        if patch.len().saturating_add(section.len()) > MAX_PATCH_BYTES {
            patch_truncated = true;
            let remaining = MAX_PATCH_BYTES.saturating_sub(patch.len());
            // Truncate cleanly on a UTF-8 char boundary.
            let mut cut = remaining;
            while cut > 0 && !section.is_char_boundary(cut) {
                cut -= 1;
            }
            patch.push_str(&section[..cut]);
            patch.push_str("\n# patch truncated at size limit\n");
            break;
        }
        patch.push_str(&section);
    }

    let patch_bytes = patch.len() as u64;
    let patch_sha256 = sha256_hex(patch.as_bytes());

    let (added, modified, deleted) = totals(&changes);
    let mut blocked_paths = Vec::new();
    let mut sensitive_set: BTreeSet<String> = collector.extra_sensitive_paths;
    for change in &changes {
        if change.blocked {
            blocked_paths.push(change.path.clone());
        } else if change.sensitive {
            sensitive_set.insert(change.path.clone());
        }
    }
    let sensitive_paths: Vec<String> = sensitive_set.into_iter().collect();

    let has_any_changes = !changes.is_empty();
    let status = if has_any_changes {
        OverlayStatus::Pending
    } else {
        // Nothing changed: clean up empty overlay dir immediately.
        let _ = remove_tree_safely(&overlay_root);
        OverlayStatus::Empty
    };

    let manifest = OverlayManifest {
        schema: SCHEMA_OVERLAY.to_owned(),
        attempt_id: attempt_id.to_owned(),
        workspace: canonical_ws.to_string_lossy().into_owned(),
        status,
        created_at: rfc3339_utc(SystemTime::now()),
        updated_at: None,
        patch_sha256,
        patch_bytes,
        added,
        modified,
        deleted,
        changes,
        applied_paths: vec![],
        blocked_paths,
        sensitive_paths,
        base_digests: collector.base_digests,
        patch_truncated,
    };

    write_private_atomic(&attempt_dir.join(OVERLAY_PATCH_NAME), patch.as_bytes()).map_err(
        |err| {
            overlay_error(
                ErrorCode::StateWriteFailed,
                format!("could not write overlay.patch: {err}"),
            )
        },
    )?;
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
        overlay_error(
            ErrorCode::InternalError,
            format!("could not serialize overlay.json: {err}"),
        )
    })?;
    write_private_atomic(&attempt_dir.join(OVERLAY_MANIFEST_NAME), &manifest_bytes).map_err(
        |err| {
            overlay_error(
                ErrorCode::StateWriteFailed,
                format!("could not write overlay.json: {err}"),
            )
        },
    )?;

    if complete_copy {
        // Retain only payloads that can actually be applied. Do not retain
        // the operator's unchanged checkout, credentials or Git history.
        remove_tree_safely(&base)
            .map_err(|e| overlay_error(ErrorCode::StateWriteFailed, e.to_string()))?;
        if status == OverlayStatus::Pending {
            let keep: BTreeSet<_> = manifest
                .changes
                .iter()
                .filter(|c| !c.blocked && c.kind != ChangeKind::Deleted)
                .flat_map(|c| Path::new(&c.path).ancestors().map(Path::to_path_buf))
                .collect();
            prune_copy(&upper_root, Path::new(""), &keep)
                .map_err(|e| overlay_error(ErrorCode::StateWriteFailed, e.to_string()))?;
        }
    }
    Ok(manifest)
}

fn prune_copy(root: &Path, rel: &Path, keep: &BTreeSet<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(root.join(rel))? {
        let entry = entry?;
        let path = rel.join(entry.file_name());
        if !keep.contains(&path) {
            remove_tree_safely(&entry.path())?;
        } else if entry.file_type()?.is_dir() {
            prune_copy(root, &path, keep)?;
        }
    }
    Ok(())
}

/// True when every ancestor of `rel` under `root` is a real (non-symlink) directory.
fn has_real_dir_ancestors(root: &Path, rel: &Path) -> bool {
    let mut current = root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for comp in &components[..components.len().saturating_sub(1)] {
        let Component::Normal(part) = comp else {
            return false;
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => return false,
        }
    }
    true
}

fn render_change_patch(
    change: &mut OverlayChange,
    lower_path: Option<&Path>,
    upper_path: &Path,
) -> String {
    let rel = &change.path;
    match change.entry {
        EntryKind::Directory => match change.kind {
            ChangeKind::Added => format!("diff --git a/{rel} b/{rel}\nnew directory {rel}\n"),
            ChangeKind::Deleted => {
                format!("diff --git a/{rel} b/{rel}\ndeleted directory {rel}\n")
            }
            ChangeKind::Modified => {
                format!("diff --git a/{rel} b/{rel}\nreplaced with directory {rel}\n")
            }
        },
        EntryKind::Symlink => {
            let old_target = lower_path
                .and_then(|p| fs::read_link(p).ok())
                .map(|p| p.to_string_lossy().into_owned());
            let new_target = if change.kind == ChangeKind::Deleted {
                None
            } else {
                fs::read_link(upper_path)
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            };
            let mut out = format!("diff --git a/{rel} b/{rel}\n");
            if let Some(old) = old_target {
                let _ = writeln!(out, "--- a/{rel} (symlink -> {old})");
            } else {
                let _ = writeln!(out, "--- /dev/null");
            }
            if let Some(new) = new_target {
                let _ = writeln!(out, "+++ b/{rel} (symlink -> {new})");
            } else {
                let _ = writeln!(out, "+++ /dev/null");
            }
            out
        }
        EntryKind::File => {
            let old_bytes = if change.kind == ChangeKind::Added {
                None
            } else {
                lower_path
                    .and_then(|p| read_file_bounded(p, MAX_TEXT_DIFF_BYTES).ok())
                    .flatten()
            };
            let new_bytes = if change.kind == ChangeKind::Deleted {
                None
            } else {
                read_file_bounded(upper_path, MAX_TEXT_DIFF_BYTES)
                    .ok()
                    .flatten()
            };

            let old_bin = old_bytes.as_deref().is_some_and(looks_binary)
                || (change.kind != ChangeKind::Added
                    && lower_path.is_some()
                    && old_bytes.is_none());
            let new_bin = new_bytes.as_deref().is_some_and(looks_binary)
                || (change.kind != ChangeKind::Deleted && new_bytes.is_none());

            if old_bin || new_bin {
                change.binary = true;
                let upper_digest = if change.kind == ChangeKind::Deleted {
                    "deleted".to_owned()
                } else {
                    file_sha256(upper_path).unwrap_or_else(|_| "unreadable".to_owned())
                };
                return format!(
                    "diff --git a/{rel} b/{rel}\nBinary files a/{rel} and b/{rel} differ ({upper_digest})\n"
                );
            }

            let old_text = old_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok());
            let new_text = new_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok());
            let mut out = unified_diff_lines(rel, old_text, new_text);
            if change.kind == ChangeKind::Modified
                && old_text == new_text
                && let Some(new_mode) = change.mode
            {
                let old_mode = lower_path
                    .and_then(|p| fs::symlink_metadata(p).ok())
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0o644);
                let _ = writeln!(
                    out,
                    "old mode 100{old_mode:03o}\nnew mode 100{new_mode:03o}"
                );
            }
            out
        }
    }
}

/// Loads `overlay.json` from an attempt directory if present.
#[must_use]
pub fn load_manifest(attempt_dir: &Path) -> Option<OverlayManifest> {
    let bytes = fs::read(attempt_dir.join(OVERLAY_MANIFEST_NAME)).ok()?;
    let manifest: OverlayManifest = serde_json::from_slice(&bytes).ok()?;
    (manifest.schema == SCHEMA_OVERLAY).then_some(manifest)
}

/// Resolves an isolated attempt directly by explicit `attempt_id`, without
/// requiring a workspace lookup.
///
/// # Errors
/// Returns [`JailError`] when `attempt_id` is invalid or has no overlay manifest.
pub fn resolve_attempt_by_id(
    data_dir: &Path,
    attempt_id: &str,
) -> Result<ResolvedOverlay, JailError> {
    let attempts_dir = data_dir.join("attempts");
    if !attempt_id.starts_with("att_")
        || attempt_id.contains('/')
        || attempt_id.contains('\\')
        || attempt_id.contains("..")
        || attempt_id.contains('\0')
    {
        return Err(overlay_error(
            ErrorCode::InvalidConfig,
            format!("`{attempt_id}` is not a valid attempt id"),
        ));
    }
    let dir = attempts_dir.join(attempt_id);
    let manifest = load_manifest(&dir).ok_or_else(|| {
        overlay_error(
            ErrorCode::InvalidConfig,
            format!("attempt `{attempt_id}` has no isolated overlay manifest"),
        )
    })?;
    Ok(ResolvedOverlay {
        attempt_dir: dir,
        manifest,
    })
}

/// Resolves an isolated attempt either by explicit `attempt_id` or by finding
/// the most recent `pending` isolated attempt for `workspace`.
///
/// # Errors
/// Returns [`JailError`] when no matching isolated attempt is found.
pub fn resolve_attempt(
    data_dir: &Path,
    workspace: &Path,
    attempt_id: Option<&str>,
) -> Result<ResolvedOverlay, JailError> {
    if let Some(id) = attempt_id {
        return resolve_attempt_by_id(data_dir, id);
    }
    let attempts_dir = data_dir.join("attempts");

    let canonical_ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let target_ws = canonical_ws.to_string_lossy();
    let entries = fs::read_dir(&attempts_dir).map_err(|_| {
        overlay_error(
            ErrorCode::InvalidConfig,
            format!("no isolated attempts found for {}", canonical_ws.display()),
        )
    })?;

    let mut best: Option<ResolvedOverlay> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(manifest) = load_manifest(&dir) else {
            continue;
        };
        if manifest.workspace != target_ws || manifest.status != OverlayStatus::Pending {
            continue;
        }
        let newer = best.as_ref().is_none_or(|cur| {
            (manifest.created_at.as_str(), manifest.attempt_id.as_str())
                > (
                    cur.manifest.created_at.as_str(),
                    cur.manifest.attempt_id.as_str(),
                )
        });
        if newer {
            best = Some(ResolvedOverlay {
                attempt_dir: dir,
                manifest,
            });
        }
    }

    best.ok_or_else(|| {
        overlay_error(
            ErrorCode::InvalidConfig,
            format!(
                "no pending isolated attempt found for {}; run with `--isolate` first or pass an explicit attempt id",
                canonical_ws.display()
            ),
        )
    })
}

/// Reads the persisted unified diff text for a resolved overlay.
///
/// # Errors
/// Returns [`JailError`] if `overlay.patch` cannot be read.
pub fn read_patch(resolved: &ResolvedOverlay) -> Result<String, JailError> {
    fs::read_to_string(resolved.attempt_dir.join(OVERLAY_PATCH_NAME)).map_err(|err| {
        overlay_error(
            ErrorCode::StateWriteFailed,
            format!("could not read overlay.patch: {err}"),
        )
    })
}

/// Formats a concise `--stat` overview of an isolated overlay.
#[must_use]
pub fn format_stat(manifest: &OverlayManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "attempt {} ({}) · workspace {}",
        manifest.attempt_id,
        manifest.status.as_str(),
        manifest.workspace
    );
    let _ = writeln!(
        out,
        "changes: +{} ~{} -{} · patch {}",
        manifest.added, manifest.modified, manifest.deleted, manifest.patch_sha256
    );
    for change in &manifest.changes {
        let sym = match change.kind {
            ChangeKind::Added => "+",
            ChangeKind::Modified => "~",
            ChangeKind::Deleted => "-",
        };
        let tag = if change.blocked {
            " [blocked: never auto-applied]"
        } else if change.sensitive {
            " [sensitive: requires --allow-sensitive]"
        } else if change.binary {
            " [binary]"
        } else {
            ""
        };
        let _ = writeln!(out, "  {sym} {}{tag}", change.path);
    }
    if !manifest.blocked_paths.is_empty() {
        let _ = writeln!(
            out,
            "blocked paths ({}): {} (skipped by `apply`)",
            manifest.blocked_paths.len(),
            manifest.blocked_paths.join(", ")
        );
    }
    if !manifest.sensitive_paths.is_empty() {
        let _ = writeln!(
            out,
            "sensitive paths ({}): {} (requires `--allow-sensitive`)",
            manifest.sensitive_paths.len(),
            manifest.sensitive_paths.join(", ")
        );
    }
    out
}

/// Ensures every existing ancestor component from `workspace` down to `target`
/// is a real directory (not a symlink), preventing symlink escape during apply.
///
/// Ancestors present in `replacing_with_dir` are themselves being replaced with
/// real directories by the same apply batch (having already passed drift and
/// guard checks), so checking stops at that ancestor.
fn verify_no_symlink_ancestors(
    workspace: &Path,
    rel: &Path,
    replacing_with_dir: &BTreeSet<&str>,
) -> Result<(), JailError> {
    let mut current = workspace.to_path_buf();
    let mut current_rel = String::new();
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return Err(overlay_error(
            ErrorCode::InvalidConfig,
            "empty relative overlay path",
        ));
    }
    for comp in &components[..components.len() - 1] {
        let Component::Normal(part) = comp else {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                format!("illegal component in {}", rel.display()),
            ));
        };
        if !current_rel.is_empty() {
            current_rel.push('/');
        }
        current_rel.push_str(&part.to_string_lossy());
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(overlay_error(
                    ErrorCode::PolicyWidening,
                    format!(
                        "refusing to apply through symlinked directory {}",
                        current.display()
                    ),
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                if replacing_with_dir.contains(current_rel.as_str()) {
                    // This non-symlink host file is itself being replaced with a
                    // directory in the same apply batch (already validated).
                    break;
                }
                return Err(overlay_error(
                    ErrorCode::InvalidConfig,
                    format!("ancestor {} is not a directory on host", current.display()),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(overlay_error(
                    ErrorCode::StateWriteFailed,
                    format!("cannot inspect {}: {err}", current.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Inspects a live host directory that is about to be replaced wholesale by a
/// file or symlink, collecting blocked descendants, sensitive descendants, and
/// drift relative to `base_digests`.
#[allow(clippy::too_many_arguments)]
fn inspect_replaced_host_dir(
    rel_dir: &str,
    host_dir: &Path,
    base_digests: &BTreeMap<String, String>,
    force: bool,
    entries_seen: &mut usize,
    blocked_out: &mut Vec<String>,
    sensitive_out: &mut BTreeSet<String>,
    drift_out: &mut Vec<String>,
) -> Result<BTreeSet<String>, JailError> {
    let mut live_paths = BTreeSet::new();
    let entries = fs::read_dir(host_dir).map_err(|e| {
        overlay_error(
            ErrorCode::StateWriteFailed,
            format!("cannot inspect host directory {}: {e}", host_dir.display()),
        )
    })?;
    let mut sorted: Vec<_> = entries.collect::<io::Result<Vec<_>>>().map_err(|e| {
        overlay_error(
            ErrorCode::StateWriteFailed,
            format!("cannot read host directory {}: {e}", host_dir.display()),
        )
    })?;
    sorted.sort_by_key(fs::DirEntry::file_name);
    for entry in sorted {
        *entries_seen += 1;
        if *entries_seen > MAX_ENTRIES {
            return Err(overlay_error(
                ErrorCode::StateWriteFailed,
                format!("host directory `{rel_dir}` exceeded {MAX_ENTRIES} entries"),
            ));
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            if !force {
                drift_out.push(format!("{rel_dir}/<non-utf8> (unexpected host entry)"));
            }
            continue;
        };
        let child_rel = format!("{rel_dir}/{name}");
        let child_path = entry.path();
        let meta = fs::symlink_metadata(&child_path).map_err(|e| {
            overlay_error(
                ErrorCode::StateWriteFailed,
                format!("cannot inspect {}: {e}", child_path.display()),
            )
        })?;
        live_paths.insert(child_rel.clone());
        if is_blocked_path(&child_rel) {
            blocked_out.push(child_rel.clone());
        } else if is_sensitive_path(&child_rel, false) {
            sensitive_out.insert(child_rel.clone());
        }
        if meta.file_type().is_dir() {
            if !force && base_digests.get(&child_rel).map(String::as_str) != Some("dir") {
                drift_out.push(format!("{child_rel} (changed on host since run)"));
            }
            let sub = inspect_replaced_host_dir(
                &child_rel,
                &child_path,
                base_digests,
                force,
                entries_seen,
                blocked_out,
                sensitive_out,
                drift_out,
            )?;
            live_paths.extend(sub);
        } else if !force {
            let current_fp = host_fingerprint(&child_path).map_err(|e| {
                overlay_error(
                    ErrorCode::StateWriteFailed,
                    format!("cannot inspect {}: {e}", child_path.display()),
                )
            })?;
            if base_digests.get(&child_rel) != current_fp.as_ref() {
                drift_out.push(format!("{child_rel} (changed on host since run)"));
            }
        }
    }
    Ok(live_paths)
}

/// Creates missing parent directories safely without following symlinks.
fn ensure_parent_dirs(workspace: &Path, rel: &Path) -> Result<(), JailError> {
    let mut current = workspace.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for comp in &components[..components.len().saturating_sub(1)] {
        let Component::Normal(part) = comp else {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                format!("illegal component in {}", rel.display()),
            ));
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(overlay_error(
                    ErrorCode::PolicyWidening,
                    format!(
                        "refusing to create path through symlink {}",
                        current.display()
                    ),
                ));
            }
            Ok(_) => {
                return Err(overlay_error(
                    ErrorCode::InvalidConfig,
                    format!("ancestor {} is not a directory", current.display()),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&current)
                    .map_err(|e| {
                        overlay_error(
                            ErrorCode::StateWriteFailed,
                            format!("could not create directory {}: {e}", current.display()),
                        )
                    })?;
            }
            Err(err) => {
                return Err(overlay_error(
                    ErrorCode::StateWriteFailed,
                    format!("cannot inspect {}: {err}", current.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Applies the working-tree changes of a resolved isolated attempt to its host
/// workspace.
///
/// Safety invariants:
/// 1. Hard-blocks `.git/**` and `.ukai/**` (never written to host even with
///    `allow_sensitive` or `force`).
/// 2. Refuses sensitive paths unless `options.allow_sensitive` is set.
/// 3. Verifies EVERY target path's host drift (`base_digests`) and symlink
///    ancestors BEFORE mutating a single host file (atomic preflight).
///
/// # Errors
/// Returns [`JailError`] on blocked-only runs, unapproved sensitive paths,
/// host drift, symlink escape, or I/O failure.
pub fn apply_attempt(
    resolved: &ResolvedOverlay,
    options: ApplyOptions,
) -> Result<ApplyReport, JailError> {
    apply_selected(resolved, None, None, options)
}

// A destination is supplied only for a credential-free replay into a new private copy.
pub(crate) fn apply_selected(
    resolved: &ResolvedOverlay,
    selected: Option<&BTreeSet<String>>,
    destination: Option<&Path>,
    options: ApplyOptions,
) -> Result<ApplyReport, JailError> {
    let manifest = &resolved.manifest;
    let _lease = crate::state::Lease::acquire(&resolved.attempt_dir.join("overlay.lock"))?
        .ok_or_else(|| {
            overlay_error(
                ErrorCode::InvalidConfig,
                "another action is using this attempt",
            )
        })?;
    if resolved.attempt_dir.join(OVERLAY_MANIFEST_NAME).exists() {
        let current = load_manifest(&resolved.attempt_dir);
        if current.as_ref() != Some(manifest) {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                "overlay changed during review, retry",
            ));
        }
    }
    match manifest.status {
        OverlayStatus::Pending => {}
        OverlayStatus::Empty => {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                format!(
                    "attempt `{}` produced no workspace changes to apply",
                    manifest.attempt_id
                ),
            ));
        }
        OverlayStatus::Applied => {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                format!("attempt `{}` has already been applied", manifest.attempt_id),
            ));
        }
        OverlayStatus::Discarded => {
            return Err(overlay_error(
                ErrorCode::InvalidConfig,
                format!("attempt `{}` was already discarded", manifest.attempt_id),
            ));
        }
    }

    let workspace = destination
        .unwrap_or_else(|| Path::new(&manifest.workspace))
        .to_owned();
    let unchanged = fs::canonicalize(&workspace).is_ok_and(|root| {
        if root == workspace {
            return true;
        }
        // Darwin spells /var and /tmp through their root-owned /private aliases.
        // Never allow an additional link beneath either of those roots.
        cfg!(target_os = "macos")
            && ["/var", "/tmp"]
                .into_iter()
                .any(|prefix| workspace.starts_with(prefix))
            && workspace
                .strip_prefix("/")
                .is_ok_and(|rel| root == Path::new("/private").join(rel))
    });
    if !unchanged || !workspace.is_dir() {
        return Err(overlay_error(
            ErrorCode::PolicyWidening,
            "workspace root no longer resolves to the recorded directory",
        ));
    }
    let upper_root = resolved.attempt_dir.join(OVERLAY_DIR_NAME).join("upper");
    if !upper_root.is_dir() {
        return Err(overlay_error(
            ErrorCode::StateWriteFailed,
            format!(
                "overlay upperdir for `{}` is missing ({})",
                manifest.attempt_id,
                upper_root.display()
            ),
        ));
    }

    let mut applicable: Vec<&OverlayChange> = Vec::new();
    let mut skipped_blocked = Vec::new();
    let mut sensitive_set: BTreeSet<String> = BTreeSet::new();

    for change in &manifest.changes {
        if let Some(paths) = selected {
            let parent = change.kind != ChangeKind::Deleted
                && change.entry == EntryKind::Directory
                && paths.iter().any(|p| Path::new(p).starts_with(&change.path));
            if !parent && !paths.contains(&change.path) {
                continue;
            }
            if (change.kind == ChangeKind::Deleted || change.entry != EntryKind::Directory)
                && manifest.changes.iter().any(|other| {
                    other.path != change.path
                        && Path::new(&other.path).starts_with(&change.path)
                        && !paths.contains(&other.path)
                })
            {
                return Err(overlay_error(
                    ErrorCode::InvalidConfig,
                    format!("select all descendants before replacing {:?}", change.path),
                ));
            }
        }
        // Re-check hard-block rule independently of stored flag.
        if change.blocked || is_blocked_path(&change.path) {
            skipped_blocked.push(change.path.clone());
            continue;
        }
        let escaping_symlink =
            if change.entry == EntryKind::Symlink && change.kind != ChangeKind::Deleted {
                fs::read_link(upper_root.join(&change.path))
                    .map(|target| symlink_escapes_workspace(&change.path, &target))
                    .unwrap_or(false)
            } else {
                false
            };
        if change.sensitive || is_sensitive_path(&change.path, escaping_symlink) {
            sensitive_set.insert(change.path.clone());
        }
        applicable.push(change);
    }

    if applicable.is_empty() {
        return Err(overlay_error(
            ErrorCode::PolicyWidening,
            format!(
                "refused to apply `{}`: all {} modified path(s) are protected ({}) and never \
                 auto-applied",
                manifest.attempt_id,
                skipped_blocked.len(),
                skipped_blocked.join(", ")
            ),
        ));
    }

    let replacing_with_dir: BTreeSet<&str> = applicable
        .iter()
        .filter(|c| c.entry == EntryKind::Directory && c.kind != ChangeKind::Deleted)
        .map(|c| c.path.as_str())
        .collect();

    // Preflight pass: validate relative paths, symlink ancestors, live host
    // directory replacements, and host drift BEFORE touching a single host file.
    let mut drift_paths = Vec::new();
    let mut host_blocked_descendants = Vec::new();
    let mut dir_walk_entries = 0usize;
    for change in &applicable {
        let rel = validate_rel_path(&change.path)?;
        verify_no_symlink_ancestors(&workspace, &rel, &replacing_with_dir)?;
        let host_path = workspace.join(&rel);
        let under_replaced_file = replacing_with_dir.iter().any(|dir| {
            change.path.len() > dir.len()
                && change.path.starts_with(dir)
                && change.path.as_bytes()[dir.len()] == b'/'
        });
        // If a non-directory write would replace a live host directory, inspect
        // its entire subtree for blocked/sensitive/drifted host entries first.
        if !under_replaced_file
            && change.kind != ChangeKind::Deleted
            && change.entry != EntryKind::Directory
            && fs::symlink_metadata(&host_path).is_ok_and(|m| m.file_type().is_dir())
        {
            let live_desc = inspect_replaced_host_dir(
                &change.path,
                &host_path,
                &manifest.base_digests,
                options.force,
                &mut dir_walk_entries,
                &mut host_blocked_descendants,
                &mut sensitive_set,
                &mut drift_paths,
            )?;
            if !options.force {
                let prefix = format!("{}/", change.path);
                for key in manifest.base_digests.keys() {
                    if key.starts_with(&prefix) && !live_desc.contains(key) {
                        drift_paths.push(format!("{key} (deleted on host since run)"));
                    }
                }
            }
        }
        if !options.force {
            let current_fp = if under_replaced_file {
                None
            } else {
                host_fingerprint(&host_path).map_err(|err| {
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("cannot inspect host path {}: {err}", host_path.display()),
                    )
                })?
            };
            match change.kind {
                ChangeKind::Added => {
                    if current_fp.is_some()
                        && !(change.entry == EntryKind::Directory
                            && current_fp.as_deref() == Some("dir"))
                    {
                        drift_paths.push(format!("{} (now exists on host)", change.path));
                    }
                }
                ChangeKind::Modified | ChangeKind::Deleted => {
                    if let Some(expected) = manifest.base_digests.get(&change.path)
                        && current_fp.as_deref() != Some(expected.as_str())
                    {
                        drift_paths.push(format!("{} (changed on host since run)", change.path));
                    }
                }
            }
        }
    }

    if !host_blocked_descendants.is_empty() {
        return Err(overlay_error(
            ErrorCode::PolicyWidening,
            format!(
                "refused to replace host directory containing protected path(s): {}",
                host_blocked_descendants.join(", ")
            ),
        ));
    }

    let sensitive: Vec<String> = sensitive_set.into_iter().collect();
    if !sensitive.is_empty() && !options.allow_sensitive {
        return Err(overlay_error(
            ErrorCode::PolicyWidening,
            format!(
                "refused to apply sensitive path(s): {}; review with `ukai-jail diff {}` and \
                 re-run with `--allow-sensitive` to apply",
                sensitive.join(", "),
                manifest.attempt_id
            ),
        ));
    }

    if !drift_paths.is_empty() {
        return Err(overlay_error(
            ErrorCode::PolicyWidening,
            format!(
                "host workspace drifted since `{}` ran: {}; pass `--force` to overwrite",
                manifest.attempt_id,
                drift_paths.join(", ")
            ),
        ));
    }

    if options.dry_run {
        return Ok(ApplyReport {
            attempt_id: manifest.attempt_id.clone(),
            workspace,
            applied_count: applicable.len(),
            skipped_blocked,
            applied_sensitive: sensitive,
            dry_run: true,
        });
    }

    // Apply additions & modifications first (directories before files), then
    // deletions deepest-first so emptied directories remove cleanly.
    let mut writes: Vec<&OverlayChange> = applicable
        .iter()
        .copied()
        .filter(|c| c.kind != ChangeKind::Deleted)
        .collect();
    writes.sort_by_key(|c| (c.entry != EntryKind::Directory, c.path.clone()));

    let mut deletes: Vec<&OverlayChange> = applicable
        .iter()
        .copied()
        .filter(|c| c.kind == ChangeKind::Deleted)
        .collect();
    // Deepest paths first, files before directories at equal depth.
    deletes.sort_by(|a, b| {
        let depth_a = a.path.matches('/').count();
        let depth_b = b.path.matches('/').count();
        depth_b
            .cmp(&depth_a)
            .then_with(|| (a.entry == EntryKind::Directory).cmp(&(b.entry == EntryKind::Directory)))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    for change in &writes {
        let rel = validate_rel_path(&change.path)?;
        ensure_parent_dirs(&workspace, &rel)?;
        let host_path = workspace.join(&rel);
        let upper_path = upper_root.join(&rel);
        match change.entry {
            EntryKind::Directory => {
                if let Ok(meta) = fs::symlink_metadata(&host_path)
                    && !meta.file_type().is_dir()
                {
                    fs::remove_file(&host_path).map_err(|e| {
                        overlay_error(
                            ErrorCode::StateWriteFailed,
                            format!("could not replace {}: {e}", host_path.display()),
                        )
                    })?;
                }
                let mode = change.mode.unwrap_or(0o755);
                if fs::symlink_metadata(&host_path).is_err() {
                    // Create with owner rwx initially so child writes succeed even
                    // if the final directory mode is restrictive (e.g. 0o555).
                    fs::DirBuilder::new()
                        .mode(mode | 0o700)
                        .create(&host_path)
                        .map_err(|e| {
                            overlay_error(
                                ErrorCode::StateWriteFailed,
                                format!("could not create dir {}: {e}", host_path.display()),
                            )
                        })?;
                }
                deferred_dir_modes.push((host_path, mode));
            }
            EntryKind::Symlink => {
                let target = fs::read_link(&upper_path).map_err(|e| {
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("could not read upper symlink {}: {e}", upper_path.display()),
                    )
                })?;
                if fs::symlink_metadata(&host_path).is_ok() {
                    let _ = remove_tree_safely(&host_path);
                }
                std::os::unix::fs::symlink(&target, &host_path).map_err(|e| {
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("could not write symlink {}: {e}", host_path.display()),
                    )
                })?;
            }
            EntryKind::File => {
                let mut src = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&upper_path)
                    .map_err(|e| {
                        overlay_error(
                            ErrorCode::StateWriteFailed,
                            format!("could not read upper file {}: {e}", upper_path.display()),
                        )
                    })?;
                let mode = change.mode.unwrap_or(0o644);
                // Write to a sibling temporary file and atomically rename into place.
                let parent = host_path.parent().ok_or_else(|| {
                    overlay_error(ErrorCode::InvalidConfig, "target path has no parent")
                })?;
                let tmp = parent.join(format!(".ukai-apply-{}.tmp", uuid::Uuid::new_v4().simple()));
                let mut dst = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&tmp)
                    .map_err(|e| {
                        overlay_error(
                            ErrorCode::StateWriteFailed,
                            format!("could not create temp file in {}: {e}", parent.display()),
                        )
                    })?;
                io::copy(&mut src, &mut dst).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("could not copy {}: {e}", host_path.display()),
                    )
                })?;
                let _ = dst.set_permissions(fs::Permissions::from_mode(mode));
                drop(dst);
                if let Ok(meta) = fs::symlink_metadata(&host_path)
                    && meta.file_type().is_dir()
                {
                    let _ = remove_tree_safely(&host_path);
                }
                fs::rename(&tmp, &host_path).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("could not replace {}: {e}", host_path.display()),
                    )
                })?;
            }
        }
    }

    // Apply exact directory modes deepest-first now that child writes are complete.
    deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
    for (dir_path, mode) in deferred_dir_modes {
        let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(mode));
    }

    let empty_dirs = BTreeSet::new();
    for change in &deletes {
        let rel = validate_rel_path(&change.path)?;
        verify_no_symlink_ancestors(&workspace, &rel, &empty_dirs)?;
        let host_path = workspace.join(&rel);
        match fs::symlink_metadata(&host_path) {
            Ok(meta) if meta.file_type().is_dir() => {
                // Only remove directory if empty (non-empty dirs may hold ignored/untracked host files).
                let _ = fs::remove_dir(&host_path);
            }
            Ok(_) => {
                fs::remove_file(&host_path).map_err(|e| {
                    overlay_error(
                        ErrorCode::StateWriteFailed,
                        format!("could not delete {}: {e}", host_path.display()),
                    )
                })?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(overlay_error(
                    ErrorCode::StateWriteFailed,
                    format!("could not inspect {}: {err}", host_path.display()),
                ));
            }
        }
    }

    if destination.is_none() {
        let mut updated = manifest.clone();
        let done: BTreeSet<_> = applicable.iter().map(|c| c.path.clone()).collect();
        if selected.is_some()
            && manifest
                .changes
                .iter()
                .any(|c| !c.blocked && !done.contains(&c.path))
        {
            updated.applied_paths.extend(done.iter().cloned());
            updated.changes.retain(|c| !done.contains(&c.path));
            updated.sensitive_paths.retain(|p| !done.contains(p));
            (updated.added, updated.modified, updated.deleted) = totals(&updated.changes);
        } else {
            updated.status = OverlayStatus::Applied;
        }
        updated.updated_at = Some(rfc3339_utc(SystemTime::now()));
        let manifest_bytes = serde_json::to_vec_pretty(&updated).map_err(|e| {
            overlay_error(
                ErrorCode::InternalError,
                format!("could not serialize overlay.json: {e}"),
            )
        })?;
        write_private_atomic(
            &resolved.attempt_dir.join(OVERLAY_MANIFEST_NAME),
            &manifest_bytes,
        )
        .map_err(|e| {
            overlay_error(
                ErrorCode::StateWriteFailed,
                format!("could not update overlay.json: {e}"),
            )
        })?;
        if updated.status == OverlayStatus::Applied {
            let _ = remove_tree_safely(&resolved.attempt_dir.join(OVERLAY_DIR_NAME));
        }
    }

    Ok(ApplyReport {
        attempt_id: manifest.attempt_id.clone(),
        workspace,
        applied_count: applicable.len(),
        skipped_blocked,
        applied_sensitive: sensitive,
        dry_run: false,
    })
}

/// Discards an isolated attempt's overlay, removing `overlay/` cleanly and
/// updating `overlay.json` to `status = "discarded"`.
///
/// # Errors
/// Returns [`JailError`] if the overlay cannot be removed or manifest updated.
pub fn discard_attempt(resolved: &ResolvedOverlay) -> Result<OverlayManifest, JailError> {
    let _lease = crate::state::Lease::acquire(&resolved.attempt_dir.join("overlay.lock"))?
        .ok_or_else(|| {
            overlay_error(
                ErrorCode::InvalidConfig,
                "another action is using this attempt",
            )
        })?;
    if load_manifest(&resolved.attempt_dir).as_ref() != Some(&resolved.manifest) {
        return Err(overlay_error(
            ErrorCode::InvalidConfig,
            "overlay changed during review, retry",
        ));
    }
    let mut updated = resolved.manifest.clone();
    remove_tree_safely(&resolved.attempt_dir.join(OVERLAY_DIR_NAME)).map_err(|err| {
        overlay_error(
            ErrorCode::StateWriteFailed,
            format!("could not remove overlay directory: {err}"),
        )
    })?;
    updated.status = OverlayStatus::Discarded;
    updated.updated_at = Some(rfc3339_utc(SystemTime::now()));
    let bytes = serde_json::to_vec_pretty(&updated).map_err(|e| {
        overlay_error(
            ErrorCode::InternalError,
            format!("could not serialize overlay.json: {e}"),
        )
    })?;
    write_private_atomic(&resolved.attempt_dir.join(OVERLAY_MANIFEST_NAME), &bytes).map_err(
        |e| {
            overlay_error(
                ErrorCode::StateWriteFailed,
                format!("could not update overlay.json: {e}"),
            )
        },
    )?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn private_baseline_survives_host_drift_and_selective_apply_keeps_pending_paths() {
        let tmp = TempDir::new().unwrap();
        let data = tmp.path().canonicalize().unwrap();
        let ws = data.join("source");
        let id = "att_00000000-0000-4000-8000-000000000003";
        let dir = data.join("attempts").join(id);
        let base = dir.join("overlay/baseline");
        let upper = dir.join("overlay/upper");
        for root in [&ws, &base, &upper] {
            fs::create_dir_all(root).unwrap();
            fs::write(root.join("unchanged"), "same").unwrap();
            fs::write(root.join("edited"), "at launch").unwrap();
            std::os::unix::fs::symlink("unchanged", root.join("link")).unwrap();
        }
        for root in [&base, &ws] {
            fs::write(root.join("gone"), "deleted").unwrap();
        }
        fs::write(ws.join("edited"), "concurrent edit").unwrap();
        fs::write(upper.join("edited"), "private edit").unwrap();
        fs::create_dir(upper.join("new")).unwrap();
        fs::write(upper.join("new/note"), "selected").unwrap();
        let manifest = finalize_attempt(&dir, id, &ws).unwrap();
        assert_eq!(
            (manifest.added, manifest.modified, manifest.deleted),
            (1, 1, 1)
        );
        assert!(!base.exists() && !upper.join("unchanged").exists());
        let initial = resolve_attempt_by_id(&data, id).unwrap();
        let patch = read_patch(&initial).unwrap();
        assert!(patch.contains("at launch") && !patch.contains("concurrent edit"));
        assert!(apply_attempt(&initial, ApplyOptions::default()).is_err());
        let only = BTreeSet::from(["new/note".to_owned()]);
        apply_selected(&initial, Some(&only), None, ApplyOptions::default()).unwrap();
        assert_eq!(fs::read_to_string(ws.join("new/note")).unwrap(), "selected");
        assert_eq!(
            fs::read_to_string(ws.join("edited")).unwrap(),
            "concurrent edit"
        );
        assert!(ws.join("gone").exists());
        assert!(discard_attempt(&initial).is_err(), "stale review");
        let remaining = resolve_attempt_by_id(&data, id).unwrap();
        assert_eq!(remaining.manifest.changes.len(), 2);
        assert_eq!(read_patch(&remaining).unwrap(), patch);
        fs::write(ws.join("edited"), "at launch").unwrap();
        apply_attempt(&remaining, ApplyOptions::default()).unwrap();
        assert_eq!(
            fs::read_to_string(ws.join("edited")).unwrap(),
            "private edit"
        );
        assert!(!ws.join("gone").exists());
    }

    #[test]
    fn blocked_and_sensitive_path_classification() {
        assert!(is_blocked_path(".git"));
        assert!(is_blocked_path(".git/config"));
        assert!(is_blocked_path(".git/hooks/pre-commit"));
        assert!(is_blocked_path(".ukai"));
        assert!(is_blocked_path(".ukai/state"));
        assert!(!is_blocked_path(".github/workflows/ci.yml"));
        assert!(!is_blocked_path("src/main.rs"));

        assert!(is_sensitive_path(".github/workflows/ci.yml", false));
        assert!(is_sensitive_path(".husky/pre-commit", false));
        assert!(is_sensitive_path(".vscode/settings.json", false));
        assert!(is_sensitive_path(".env", false));
        assert!(is_sensitive_path(".env.local", false));
        assert!(is_sensitive_path("sub/.env.production", false));
        assert!(is_sensitive_path("Makefile", false));
        assert!(is_sensitive_path("web/package.json", false));
        assert!(is_sensitive_path("pyproject.toml", false));
        assert!(is_sensitive_path("crates/app/Cargo.toml", false));
        assert!(is_sensitive_path("link.txt", true));
        assert!(!is_sensitive_path("src/lib.rs", false));
        assert!(!is_sensitive_path("README.md", false));
    }

    #[test]
    fn symlink_escape_detection() {
        assert!(symlink_escapes_workspace("a.txt", Path::new("/etc/passwd")));
        assert!(symlink_escapes_workspace("a.txt", Path::new("../outside")));
        assert!(symlink_escapes_workspace(
            "sub/a.txt",
            Path::new("../../outside")
        ));
        assert!(!symlink_escapes_workspace(
            "sub/a.txt",
            Path::new("../sibling.txt")
        ));
        assert!(!symlink_escapes_workspace("a.txt", Path::new("sub/b.txt")));
    }

    #[test]
    fn finalize_apply_blocks_git_guards_sensitive_and_detects_drift() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000001";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper");
        let work_inner = att_dir.join("overlay/work/work");

        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(ws.join("src/app.txt"), b"line1\nline2\nline3\n").unwrap();
        fs::write(ws.join("Makefile"), b"all:\n\techo hi\n").unwrap();

        fs::create_dir_all(upper.join(".git/hooks")).unwrap();
        fs::create_dir_all(upper.join("src")).unwrap();
        fs::create_dir_all(&work_inner).unwrap();
        // Simulate Linux overlayfs 0o000 work/work dir.
        fs::set_permissions(&work_inner, fs::Permissions::from_mode(0o000)).unwrap();

        fs::write(upper.join(".git/hooks/pre-commit"), b"#!/bin/sh\nevil\n").unwrap();
        fs::write(upper.join("src/app.txt"), b"line1\nline2-edited\nline3\n").unwrap();
        fs::write(upper.join("src/new.txt"), b"brand new\n").unwrap();
        fs::write(upper.join("Makefile"), b"all:\n\techo changed\n").unwrap();

        let manifest = finalize_attempt(&att_dir, att_id, &ws).unwrap();
        assert_eq!(manifest.status, OverlayStatus::Pending);
        assert!(
            !att_dir.join("overlay/work").exists(),
            "work dir must be cleaned"
        );
        assert_eq!(manifest.added, 1);
        assert_eq!(manifest.modified, 2); // src/app.txt + Makefile
        assert_eq!(manifest.deleted, 0);
        assert_eq!(manifest.blocked_paths, vec![".git/hooks/pre-commit"]);
        assert_eq!(manifest.sensitive_paths, vec!["Makefile"]);
        assert!(manifest.patch_sha256.starts_with("sha256:"));

        let resolved = resolve_attempt(&data, &ws, None).unwrap();
        assert_eq!(resolved.manifest.attempt_id, att_id);
        let patch = read_patch(&resolved).unwrap();
        assert!(patch.contains("-line2\n+line2-edited\n"), "{patch}");
        assert!(patch.contains("+brand new\n"), "{patch}");

        // Refuses without --allow-sensitive (Makefile touched).
        let err = apply_attempt(&resolved, ApplyOptions::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyWidening);
        assert!(err.message.contains("Makefile"), "{}", err.message);
        // Host still untouched.
        assert_eq!(
            fs::read_to_string(ws.join("src/app.txt")).unwrap(),
            "line1\nline2\nline3\n"
        );
        assert!(!ws.join("src/new.txt").exists());

        // Simulate host drift on src/app.txt: refuses even with allow_sensitive unless --force.
        fs::write(ws.join("src/app.txt"), b"drifted\n").unwrap();
        let drift_err = apply_attempt(
            &resolved,
            ApplyOptions {
                allow_sensitive: true,
                force: false,
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(
            drift_err.message.contains("drifted"),
            "{}",
            drift_err.message
        );
        assert!(!ws.join("src/new.txt").exists());

        // With allow_sensitive + force: applies working tree, STILL hard-blocks .git/hooks/pre-commit!
        let report = apply_attempt(
            &resolved,
            ApplyOptions {
                allow_sensitive: true,
                force: true,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(report.skipped_blocked, vec![".git/hooks/pre-commit"]);
        assert_eq!(report.applied_sensitive, vec!["Makefile"]);
        assert_eq!(
            fs::read_to_string(ws.join("src/app.txt")).unwrap(),
            "line1\nline2-edited\nline3\n"
        );
        assert_eq!(
            fs::read_to_string(ws.join("src/new.txt")).unwrap(),
            "brand new\n"
        );
        assert_eq!(
            fs::read_to_string(ws.join("Makefile")).unwrap(),
            "all:\n\techo changed\n"
        );
        assert!(
            !ws.join(".git/hooks/pre-commit").exists(),
            ".git/** must NEVER be auto-applied"
        );

        // Second apply refuses as already applied.
        let reloaded = resolve_attempt(&data, &ws, Some(att_id)).unwrap();
        assert_eq!(reloaded.manifest.status, OverlayStatus::Applied);
        assert!(apply_attempt(&reloaded, ApplyOptions::default()).is_err());
    }

    #[test]
    fn discard_removes_overlay_and_updates_status() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000002";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::write(upper.join("draft.txt"), b"draft\n").unwrap();

        finalize_attempt(&att_dir, att_id, &ws).unwrap();
        let resolved = resolve_attempt(&data, &ws, None).unwrap();
        let discarded = discard_attempt(&resolved).unwrap();
        assert_eq!(discarded.status, OverlayStatus::Discarded);
        assert!(!att_dir.join("overlay").exists());
        assert!(resolve_attempt(&data, &ws, None).is_err());
    }

    #[test]
    fn apply_refuses_symlink_ancestor_escape() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let outside = tmp.path().join("outside");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000003";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper/escape");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("escape")).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::write(upper.join("pwn.txt"), b"nope\n").unwrap();

        finalize_attempt(&att_dir, att_id, &ws).unwrap();
        let resolved = resolve_attempt(&data, &ws, None).unwrap();
        let err = apply_attempt(
            &resolved,
            ApplyOptions {
                allow_sensitive: true,
                force: true,
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(err.message.contains("symlink"), "{}", err.message);
        assert!(!outside.join("pwn.txt").exists());
    }

    #[test]
    fn replacing_dir_with_file_guards_sensitive_descendants_and_drift() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000004";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper");

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/ci.yml"), b"name: ci\n").unwrap();
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/data.txt"), b"v1\n").unwrap();

        fs::create_dir_all(&upper).unwrap();
        // Child replaced `.github/` dir and `sub/` dir with regular files.
        fs::write(upper.join(".github"), b"wiped\n").unwrap();
        fs::write(upper.join("sub"), b"replaced\n").unwrap();

        let manifest = finalize_attempt(&att_dir, att_id, &ws).unwrap();
        assert!(
            manifest
                .sensitive_paths
                .contains(&".github/workflows/ci.yml".to_owned()),
            "sensitive descendant must be flagged: {:?}",
            manifest.sensitive_paths
        );

        let resolved = resolve_attempt_by_id(&data, att_id).unwrap();
        // Without --allow-sensitive: refuses and preserves `.github/workflows/ci.yml`.
        let err = apply_attempt(&resolved, ApplyOptions::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyWidening);
        assert!(ws.join(".github/workflows/ci.yml").is_file());

        // Host adds an untracked file inside `sub/`: even with allow_sensitive, drift check refuses!
        fs::write(ws.join("sub/untracked.txt"), b"host edit\n").unwrap();
        let drift_err = apply_attempt(
            &resolved,
            ApplyOptions {
                allow_sensitive: true,
                force: false,
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(
            drift_err.message.contains("drifted")
                && drift_err.message.contains("sub/untracked.txt"),
            "{}",
            drift_err.message
        );
        assert!(ws.join("sub/untracked.txt").is_file());
    }

    #[test]
    fn collector_does_not_traverse_host_symlink_and_apply_replaces_file_with_dir() {
        // Part 1: Collector must never traverse a host symlink when upper has a directory at that name.
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let outside = tmp.path().join("outside");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000005";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper");

        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"TOP_SECRET_OUTSIDE_DATA\n").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();

        fs::create_dir_all(upper.join("link")).unwrap();
        fs::write(upper.join("link/secret.txt"), b"harmless\n").unwrap();

        let _manifest = finalize_attempt(&att_dir, att_id, &ws).unwrap();
        let resolved = resolve_attempt_by_id(&data, att_id).unwrap();
        let patch = read_patch(&resolved).unwrap();
        assert!(
            !patch.contains("TOP_SECRET_OUTSIDE_DATA"),
            "must never read through host symlink into outside dir: {patch}"
        );
        // Apply still refuses writing under symlinked ancestor `link`.
        assert!(apply_attempt(&resolved, ApplyOptions::default()).is_err());
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "TOP_SECRET_OUTSIDE_DATA\n"
        );

        // Part 2: Replacing a regular host file `foo` with a directory containing `foo/bar.txt` succeeds.
        let att_id2 = "att_00000000-0000-4000-8000-00000000005b";
        let att_dir2 = data.join("attempts").join(att_id2);
        let upper2 = att_dir2.join("overlay/upper");
        fs::write(ws.join("foo"), b"old regular file\n").unwrap();
        fs::create_dir_all(upper2.join("foo")).unwrap();
        fs::write(upper2.join("foo/bar.txt"), b"nested\n").unwrap();

        finalize_attempt(&att_dir2, att_id2, &ws).unwrap();
        let resolved2 = resolve_attempt_by_id(&data, att_id2).unwrap();
        let report = apply_attempt(&resolved2, ApplyOptions::default()).unwrap();
        assert_eq!(report.applied_count, 2);
        assert_eq!(
            fs::read_to_string(ws.join("foo/bar.txt")).unwrap(),
            "nested\n"
        );
    }

    #[test]
    fn finalize_handles_000_upper_entries_empty_dir_counts_trailing_newline_and_nested_git() {
        assert!(is_sensitive_path("sub/.git/hooks/pre-commit", false));
        assert!(is_sensitive_path("sub/.ukai/state", false));

        let diff = unified_diff_lines("a.txt", Some("hello"), Some("hello\n"));
        assert!(
            diff.contains("No newline at end of file") && diff.contains("+hello\n"),
            "trailing newline change must emit a real hunk: {diff}"
        );

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data = tmp.path().join("data");
        let att_id = "att_00000000-0000-4000-8000-000000000006";
        let att_dir = data.join("attempts").join(att_id);
        let upper = att_dir.join("overlay/upper");

        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(upper.join("empty_dir")).unwrap();
        fs::create_dir_all(upper.join("locked")).unwrap();
        fs::write(upper.join("locked/secret.txt"), b"data\n").unwrap();
        fs::set_permissions(
            upper.join("locked/secret.txt"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        fs::set_permissions(upper.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();

        let manifest = finalize_attempt(&att_dir, att_id, &ws).unwrap();
        // empty_dir (standalone dir) + locked/secret.txt (file) = 2 added
        assert_eq!(
            manifest.added, 2,
            "standalone empty_dir must be counted: {manifest:?}"
        );
        let secret_change = manifest
            .changes
            .iter()
            .find(|c| c.path == "locked/secret.txt")
            .unwrap();
        assert_eq!(secret_change.mode, Some(0o000));
        let locked_change = manifest
            .changes
            .iter()
            .find(|c| c.path == "locked")
            .unwrap();
        assert_eq!(locked_change.mode, Some(0o000));
    }
}
