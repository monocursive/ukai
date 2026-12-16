//! Native private workspaces. Only the working copy is admitted to Seatbelt.
//! A separate launch-time baseline makes concurrent edits detectable at apply.
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::platform::PreparedPlan;
use crate::policy::{RootToken, WorkspaceMode};
use crate::records::JailError;

fn clone_file(source: &Path, dest: &Path) -> io::Result<()> {
    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
        -> libc::c_int;
    }
    let from = CString::new(source.as_os_str().as_encoded_bytes())?;
    let to = CString::new(dest.as_os_str().as_encoded_bytes())?;
    // SAFETY: NUL-terminated paths live through the call. CLONE_NOFOLLOW_ANY
    // refuses a substituted link on the way to a regular input.
    if unsafe { clonefile(from.as_ptr(), to.as_ptr(), 0x0008 | 0x0002) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(libc::EXDEV | libc::ENOTSUP)) {
        return Err(err);
    }
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(source)?;
    let meta = input.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("workspace file changed during copy"));
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest)?;
    io::copy(&mut input, &mut output)?;
    output.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))
}

fn snapshot(plan: &PreparedPlan, base: &Path, upper: &Path) -> io::Result<()> {
    let mut pending = vec![PathBuf::new()];
    let mut total = 0;
    while let Some(rel) = pending.pop() {
        let dir = plan.workspace.join(&rel);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::Error::other("workspace changed during preparation"));
        }
        fs::create_dir(base.join(&rel))?;
        fs::create_dir(upper.join(&rel))?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            total += 1;
            if total > 100_000 || plan.prepare_deadline.remaining().is_zero() {
                return Err(io::Error::other(
                    "workspace exceeds private copy budget (100000 entries or preparation deadline)",
                ));
            }
            let child = rel.join(entry.file_name());
            if child
                .to_str()
                .is_none_or(|s| s.chars().any(char::is_control))
            {
                return Err(io::Error::other(
                    "private workspace requires printable UTF-8 paths",
                ));
            }
            let source = entry.path();
            let first = base.join(&child);
            let second = upper.join(&child);
            let meta = fs::symlink_metadata(&source)?;
            if sensitive_name(&child)
                || plan.request.snapshot.filesystem.deny_read.iter().any(|d| {
                    d.root == RootToken::Workspace
                        && d.path.as_bytes() == child.as_os_str().as_encoded_bytes()
                })
            {
                if meta.is_symlink() || (meta.is_file() && meta.nlink() > 1) {
                    return Err(io::Error::other(format!(
                        "aliased protected input: {child:?}"
                    )));
                }
                continue;
            }
            if meta.is_dir() {
                pending.push(child);
            } else if meta.is_file() {
                clone_file(&source, &first)?;
                clone_file(&first, &second)?;
            } else if meta.is_symlink() {
                let target = fs::read_link(source)?;
                std::os::unix::fs::symlink(&target, first)?;
                std::os::unix::fs::symlink(target, second)?;
            } else {
                return Err(io::Error::other(format!(
                    "special file in private workspace: {child:?}"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn prepare(plan: &mut PreparedPlan) -> Result<(), JailError> {
    use super::boundary::profile_error;
    let snapshot_policy = &plan.request.snapshot;
    if snapshot_policy.filesystem.workspace_mode != WorkspaceMode::Isolated {
        return Ok(());
    }
    if !matches!(
        snapshot_policy.roots.scratch,
        crate::policy::ScratchRoot::Managed
    ) || snapshot_policy
        .filesystem
        .read_write
        .iter()
        .any(|r| r.root == RootToken::Host)
    {
        return Err(profile_error(
            "isolated workspaces require managed scratch and no extra host write grants".into(),
        ));
    }
    let overlay = plan.attempt_dir.join(crate::overlay::OVERLAY_DIR_NAME);
    let upper = overlay.join("upper");
    let base = overlay.join("baseline");
    // A copy must never recursively include the supervisor's own records.
    if plan.attempt_dir.starts_with(&plan.workspace)
        || plan.workspace.starts_with(&plan.attempt_dir)
    {
        return Err(profile_error(
            "attempt storage overlaps the workspace".into(),
        ));
    }
    fs::create_dir(&overlay)
        .and_then(|()| snapshot(plan, &base, &upper))
        .map_err(|e| profile_error(format!("private workspace preparation failed: {e}")))?;
    if let Some(id) = &snapshot_policy.development.from {
        let data = plan
            .attempt_dir
            .parent()
            .and_then(Path::parent)
            .expect("attempt data");
        let previous = crate::overlay::resolve_attempt_by_id(data, id)?;
        if Path::new(&previous.manifest.workspace) != plan.workspace
            || previous
                .manifest
                .changes
                .iter()
                .any(|c| c.blocked || Path::new(&c.path).ancestors().any(sensitive_name))
        {
            return Err(profile_error(
                "replay requires the same workspace and an overlay free of protected paths".into(),
            ));
        }
        crate::overlay::apply_selected(
            &previous,
            None,
            Some(&upper),
            crate::overlay::ApplyOptions {
                allow_sensitive: true,
                force: false,
                dry_run: false,
            },
        )?;
    }
    plan.workspace = upper;
    Ok(())
}

/// Common workspace secrets. A template is intentionally usable as documentation.
pub(super) fn sensitive_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        ".env"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
            | ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | "id_rsa"
            | "id_ed25519"
            | ".git-credentials"
            | "credentials.json"
            | "service-account.json"
    ) || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".key")
        || (name.starts_with(".env.")
            && !matches!(
                name.as_str(),
                ".env.example" | ".env.template" | ".env.sample"
            ))
}
