//! The VM tier (J18, jail-macos.md §6): a warm Linux guest per operator,
//! selected with `--vm` before native preparation.
//!
//! What crosses to the guest is fixed (decision D1): the profile (`tool` or
//! `agent`), the wall, the argv, the network shape (tool offline, agent
//! proxied with the canonical allow set) and vault-mode credentials. Every
//! other element of the policy snapshot is compared, before any connection
//! or boot, with the snapshot those inputs alone resolve to on the guest
//! platform; a difference refuses with `vm:not-carried:<field>`
//! ([`policy_refusal`]). The probe answers `available` only for a
//! requirement a measured guest record backs (decision D2,
//! [`GUEST_MEASUREMENTS`] and [`NATIVE_GUEST_MEASUREMENTS`]). The signed-image measurements back
//! twelve requirements, including execution boundaries and vault credential
//! staging. Each table applies only to its measured guest disk and seed. A
//! native program additionally requires its exact catalog/entry admission. The guest
//! must also advertise the exact revocation and journal contracts before
//! any secret crosses. Owner-loss bounds and unsupported policy fields
//! continue to refuse.
//!
//! The transport below is tested with stand-ins. Its guest reports are
//! checked for consistency and binding; they are not independent host
//! measurements of guest kernel enforcement. The host supervisor's identity
//! is macOS even though policies resolve for Linux.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use sha2::Digest as _;

use crate::capability::{
    Capability, CapabilityScope, CapabilityStatus, REASON_VM_NOT_CARRIED, REASON_VM_NOT_MEASURED,
    REASON_VM_OWNER_LOSS_NOT_PROVIDED, Requirement,
};
use crate::lifecycle::{BoundaryKind, Integrity, VerificationScope};
use crate::platform::{
    BoundaryIdentity, ContinuousDeadline, Deadline, GuestFacts, LimitCause, PlanRequest, Platform,
    PlatformIdentity, PreparedExecution, PreparedPlan, ReleaseFailure, RunEvent, RunningExecution,
    Sinks, StopReason, Teardown, TreeObservation,
};
use crate::policy::{
    CredentialDecl, CredentialMode, EnvironmentSnapshot, FilesystemSnapshot, LaunchSnapshot,
    LimitCeiling, LimitKey, LimitsSnapshot, NetworkSnapshot, ObservationSnapshot, PolicySnapshot,
    ProfileName, Roots,
};
use crate::records::{
    AppliedLimit, ErrorCode, ErrorStage, JailError, NativeLifetime, Os, Remediation, rfc3339_utc,
};

use image::Install;

pub mod control;
pub mod host_proxy;
pub mod image;
mod native;
pub mod protocol;
mod pty;
pub mod record;
mod revocation;
mod sampled;
pub mod share;

/// How long starting `ukai-vm serve` may take before the run refuses: the
/// cold guest boot (EFI, kernel, cloud-init, controller handshake) measured
/// 30-90s on the qualified image; the warm path answers immediately.
pub const SERVE_TIMEOUT: Duration = Duration::from_secs(180);

/// One bounded wait step inside the run loop: long enough not to spin,
/// short enough for the wall deadline to fire between frames.
const POLL_STEP: Duration = Duration::from_secs(1);

/// Where the standard error of the last spawned `ukai-vm serve` that
/// answered stays, beneath the VM runtime directory. Each spawn writes its
/// own private file first (`serve-<random>.stderr`, created exclusively), so
/// a refusal quotes only what its own serve said even when two runs spawn
/// at once (decision D4); the file is renamed here, or to
/// [`SERVE_STDERR_FAILED`], once the wait ends.
pub const SERVE_STDERR: &str = "serve.stderr";

/// Where the standard error of the last spawned serve that did not answer
/// stays, for the operator to read past the refusal's quote.
pub const SERVE_STDERR_FAILED: &str = "serve-failed.stderr";

/// The most bytes of a dead serve's standard error a refusal quotes.
const SERVE_STDERR_QUOTED: u64 = 2048;

/// Where the guest controller stages a vault credential's value for the
/// guest jail: tmpfs, one file per credential id (`guest.py` `stage_secret`).
pub const GUEST_CREDENTIAL_ROOT: &str = "/run/ukai-vm/credentials";

/// The mechanism an available VM capability names.
const GUEST_MECHANISM: &str = "linux-bwrap-in-vm";

/// The runtime directory beneath the operator's data directory.
#[must_use]
pub fn vm_runtime_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("vm")
}

/// `ukai-jail vm stop`: asks the per-operator `ukai-vm` for an orderly stop.
///
/// A missing `ukai-vm` is not an error (§6.1: the verb reports and exits 0);
/// a peer that answers but fails is.
///
/// # Errors
/// [`JailError`] when a serving `ukai-vm` refused or the exchange failed.
pub fn stop_guest(data_dir: &Path, json: bool) -> Result<String, JailError> {
    let socket = control::control_socket(data_dir);
    match control::control_round_trip(&socket, protocol::ToControl::Stop) {
        Err(control::ControlError::Absent) => Ok("no VM is running".to_owned()),
        Err(control::ControlError::Failed(error)) => Err(JailError::new(
            ErrorCode::BackendUnavailable,
            ErrorStage::Reconciling,
            Remediation::Retry,
            format!("vm stop: {error}"),
        )),
        Ok(protocol::FromControl::Stopping { .. }) => {
            let status = "stopping: the warm guest ends with its service".to_owned();
            if json {
                Ok(format!("{}", serde_json::json!({"vm": "stopping"})))
            } else {
                Ok(status)
            }
        }
        Ok(other) => Err(JailError::new(
            ErrorCode::InternalError,
            ErrorStage::Reconciling,
            Remediation::InspectState,
            format!("vm stop: unexpected reply {other:?}"),
        )),
    }
}

/// `ukai-jail vm status [--json]`: reports the warm microVM's running state
/// and installed image readiness. Exits 0 whether warm or stopped.
///
/// # Errors
/// [`JailError`] when the control socket answered with a malformed or
/// unexpected reply.
pub fn status_guest(data_dir: &Path, json: bool) -> Result<String, JailError> {
    let socket = control::control_socket(data_dir);
    let installed = Install::discover().ok();
    match control::control_round_trip(&socket, protocol::ToControl::Status) {
        Err(control::ControlError::Absent) => {
            if json {
                Ok(serde_json::json!({
                    "running": false,
                    "installed": installed.is_some(),
                    "install_root": installed.as_ref().map(|i| i.root.display().to_string()),
                    "disk_sha256": installed.as_ref().map(|i| i.manifest.disk_sha256.clone()),
                })
                .to_string())
            } else if let Some(install) = installed {
                Ok(format!(
                    "stopped (image installed at {}, disk {})",
                    install.root.display(),
                    &install.manifest.disk_sha256[..install.manifest.disk_sha256.len().min(12)]
                ))
            } else {
                Ok("stopped (no VM image installed)".to_owned())
            }
        }
        Err(control::ControlError::Failed(error)) => Err(JailError::new(
            ErrorCode::BackendUnavailable,
            ErrorStage::Reconciling,
            Remediation::Retry,
            format!("vm status: {error}"),
        )),
        Ok(protocol::FromControl::Status {
            boot_id,
            warm,
            ready,
            attempt_live,
            kernel,
            disk_sha256,
            idle_seconds,
            live_workspace,
            guest_nat,
            live_workspace_read_only,
            host_proxy_ready,
            ..
        }) => {
            if json {
                Ok(serde_json::json!({
                    "running": true,
                    "warm": warm,
                    "ready": ready,
                    "attempt_live": attempt_live,
                    "boot_id": boot_id,
                    "kernel": kernel,
                    "disk_sha256": disk_sha256,
                    "idle_seconds": idle_seconds,
                    "live_workspace": live_workspace,
                    "live_workspace_read_only": live_workspace_read_only,
                    "host_proxy_ready": host_proxy_ready,
                    "guest_nat": guest_nat,
                })
                .to_string())
            } else {
                let state = if attempt_live {
                    "running (attempt live)"
                } else if ready {
                    "warm (ready)"
                } else {
                    "booting"
                };
                let ws = live_workspace.as_deref().unwrap_or("staged");
                let ws_mode = if live_workspace_read_only { "ro" } else { "rw" };
                let net = if host_proxy_ready && !guest_nat {
                    "host-proxy (no guest NIC)"
                } else if guest_nat {
                    "guest-nat"
                } else {
                    "offline"
                };
                Ok(format!(
                    "{state} boot={boot_id} kernel={} workspace={ws} ({ws_mode}) network={net} idle={idle_seconds}s",
                    kernel.as_deref().unwrap_or("pending"),
                ))
            }
        }
        Ok(other) => Err(JailError::new(
            ErrorCode::InternalError,
            ErrorStage::Reconciling,
            Remediation::InspectState,
            format!("vm status: unexpected reply {other:?}"),
        )),
    }
}

/// `ukai vm reset [--json]`: stop any running warm guest and remove stale
/// runtime files under `<data_dir>/vm` without removing the installed VM image.
///
/// # Errors
/// [`JailError`] if the running guest does not stop in time, or `<data_dir>/vm`
/// is unsafe (e.g. a symlink) or cannot be cleaned.
pub fn reset_guest(data_dir: &Path, json: bool) -> Result<String, JailError> {
    let socket = control::control_socket(data_dir);
    let mut stopped = false;
    if control::is_listening(&socket) {
        match control::control_round_trip(&socket, protocol::ToControl::Stop) {
            Ok(protocol::FromControl::Stopping { .. }) => {
                stopped = true;
                let deadline = Instant::now() + Duration::from_secs(5);
                while control::is_listening(&socket) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                if control::is_listening(&socket) {
                    return Err(JailError::new(
                        ErrorCode::BackendUnavailable,
                        ErrorStage::Reconciling,
                        Remediation::Retry,
                        "vm reset: warm guest did not stop within 5s (an attempt may still be live)",
                    ));
                }
            }
            Err(control::ControlError::Absent) => {}
            Err(control::ControlError::Failed(error)) => {
                return Err(JailError::new(
                    ErrorCode::BackendUnavailable,
                    ErrorStage::Reconciling,
                    Remediation::Retry,
                    format!("vm reset: {error}"),
                ));
            }
            Ok(other) => {
                return Err(JailError::new(
                    ErrorCode::InternalError,
                    ErrorStage::Reconciling,
                    Remediation::InspectState,
                    format!("vm reset: unexpected reply {other:?}"),
                ));
            }
        }
    }

    let vm_dir = vm_runtime_dir(data_dir);
    let removed = match std::fs::symlink_metadata(&vm_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0usize,
        Err(error) => {
            return Err(JailError::new(
                ErrorCode::UnsafeStatePath,
                ErrorStage::Reconciling,
                Remediation::InspectState,
                format!("vm reset: {}: {error}", vm_dir.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(JailError::new(
                    ErrorCode::UnsafeStatePath,
                    ErrorStage::Reconciling,
                    Remediation::HostSetup,
                    format!(
                        "vm reset: {} is not a private directory (refusing to follow symlink or non-directory)",
                        vm_dir.display()
                    ),
                ));
            }
            let entries = std::fs::read_dir(&vm_dir).map_err(|error| {
                JailError::new(
                    ErrorCode::UnsafeStatePath,
                    ErrorStage::Reconciling,
                    Remediation::InspectState,
                    format!("vm reset: reading {}: {error}", vm_dir.display()),
                )
            })?;
            let mut count = 0usize;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    JailError::new(
                        ErrorCode::UnsafeStatePath,
                        ErrorStage::Reconciling,
                        Remediation::InspectState,
                        format!("vm reset: entry in {}: {error}", vm_dir.display()),
                    )
                })?;
                let path = entry.path();
                let entry_meta = std::fs::symlink_metadata(&path).map_err(|error| {
                    JailError::new(
                        ErrorCode::UnsafeStatePath,
                        ErrorStage::Reconciling,
                        Remediation::InspectState,
                        format!("vm reset: {}: {error}", path.display()),
                    )
                })?;
                if entry_meta.file_type().is_dir() && !entry_meta.file_type().is_symlink() {
                    std::fs::remove_dir_all(&path).map_err(|error| {
                        JailError::new(
                            ErrorCode::UnsafeStatePath,
                            ErrorStage::Reconciling,
                            Remediation::InspectState,
                            format!("vm reset: removing {}: {error}", path.display()),
                        )
                    })?;
                } else {
                    std::fs::remove_file(&path).map_err(|error| {
                        JailError::new(
                            ErrorCode::UnsafeStatePath,
                            ErrorStage::Reconciling,
                            Remediation::InspectState,
                            format!("vm reset: removing {}: {error}", path.display()),
                        )
                    })?;
                }
                count += 1;
            }
            count
        }
    };

    if json {
        Ok(serde_json::json!({
            "vm": "reset",
            "stopped": stopped,
            "removed": removed,
        })
        .to_string())
    } else if stopped {
        Ok(format!(
            "reset complete (stopped warm guest, removed {removed} runtime entry/entries); next run will boot fresh"
        ))
    } else if removed > 0 {
        Ok(format!(
            "reset complete (removed {removed} stale runtime entry/entries); next run will boot fresh"
        ))
    } else {
        Ok("vm runtime state already clean".to_owned())
    }
}

fn refused(message: impl Into<String>) -> JailError {
    JailError::new(
        ErrorCode::UnsupportedPlatform,
        ErrorStage::Preparing,
        Remediation::Unsupported,
        message.into(),
    )
}

fn invalid(message: impl Into<String>) -> JailError {
    JailError::new(
        ErrorCode::InvalidConfig,
        ErrorStage::Resolving,
        Remediation::Configuration,
        message.into(),
    )
}

fn transport(message: impl std::fmt::Display) -> JailError {
    JailError::new(
        ErrorCode::BackendUnavailable,
        ErrorStage::Preparing,
        Remediation::Retry,
        format!("--vm: {message}"),
    )
}

/// The ready frame's facts, kept for the boundary identity and the
/// transport record.
struct ReadyFrame {
    boot_id: String,
    disk_sha256: String,
    helper_sha256: String,
    custodian_sha256: String,
    seed_sha256: String,
    vsock_port: u32,
    guest_contracts: Option<protocol::GuestContracts>,
    guest_program_catalog_sha256: Option<String>,
}

/// The `--vm` platform. It discovers the installed preview (the same paths
/// `install.sh.in` writes, or `UKAI_VM_HOME`), checks that its manifest is
/// `prepared`, and reuses the preview's custodian and VZ client binaries
/// unmodified. It hashes nothing itself: the serve it starts or finds does
/// (see [`VmPlatform::new`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VmPlatform {
    data_dir: PathBuf,
    install: Install,
}

impl VmPlatform {
    /// Discovers the installation for this operator and checks that its
    /// manifest is `prepared` ([`Install::prepared`]).
    ///
    /// The client does not hash the artifacts: it never runs them. The
    /// serve it starts hashes every artifact before it listens
    /// ([`Install::verify`]) and boots only a private copy hashed again after
    /// the copy ([`Install::verified_copy`]); the client then refuses a serve
    /// whose reported digests differ from this manifest. A `--vm` run so
    /// still never boots an image whose bytes do not match `image.json`, and
    /// a run that reuses a warm guest no longer hashes the disk for nothing.
    /// The hash was not timed on its own: the morning record's `--vm`
    /// refusals, which ran it, took about 18 s each on the 2026-11-04 spare
    /// Mac, and the evening's real client, which does not, reached its
    /// workload's first host write within 481 ms.
    ///
    /// # Errors
    /// The discovery refusal, or the manifest is not `prepared`.
    pub fn new(data_dir: &Path) -> Result<Self, JailError> {
        let install = Install::discover().map_err(|error| invalid(format!("--vm: {error}")))?;
        Self::from_install(data_dir, install)
    }

    /// [`VmPlatform::new`] for an installation already found.
    ///
    /// # Errors
    /// The manifest is not `prepared`.
    pub fn from_install(data_dir: &Path, install: Install) -> Result<Self, JailError> {
        install
            .prepared()
            .map_err(|error| invalid(format!("--vm: {error}")))?;
        Ok(VmPlatform {
            data_dir: data_dir.to_path_buf(),
            install,
        })
    }

    /// The control socket this platform drives.
    #[must_use]
    pub fn control_socket(&self) -> PathBuf {
        control::control_socket(&self.data_dir)
    }

    /// Starts `ukai-vm serve` when no instance answers, waits for the
    /// control socket (§6: "starts the guest on first use"), and checks the
    /// serving instance's status either way (decision D4): it shares exactly
    /// this workspace live, and has its NAT adapter when the policy is
    /// proxied. A listener alone proves nothing: another run may have started
    /// a serve for another tree a moment earlier.
    ///
    /// The binary is this package's `ukai-vm`, found beside this executable
    /// or on `PATH`. The child is detached: its own process group, standard
    /// input and output closed, standard error to a private file of its own
    /// beneath the VM runtime directory ([`SERVE_STDERR`]), so an operator
    /// interrupt of the run is not its exit and a serve that dies first is
    /// refused with what it said.
    /// Every wait is bounded by [`SERVE_TIMEOUT`] and by `deadline`, the
    /// attempt's preparation budget.
    ///
    /// Returns the checked serve's boot identifier: the attempt connection
    /// must come from that same serve ([`VmExecution::prepare`] compares it
    /// with `ready`), or another serve, for another tree, could have
    /// replaced the checked one in between.
    ///
    /// # Errors
    /// The refusal when no serve answers in time, the spawned one exited, or
    /// the serving instance runs another image, shares another workspace or
    /// lacks the NAT adapter a proxied policy needs.
    pub fn ensure_serving(
        &self,
        workspace: &Path,
        guest_nat: bool,
        deadline: ContinuousDeadline,
    ) -> Result<String, JailError> {
        self.ensure_serving_for(workspace, false, guest_nat, guest_nat, deadline)
    }

    /// Ensures a warm `ukai-vm serve` is running for `workspace`, share mode
    /// (`share_ro` for `--isolate`), and network mode. If an idle serve with
    /// the same verified image is currently attached to a different workspace
    /// or share mode, it is stopped and transparently respawned for this run.
    pub(crate) fn ensure_serving_for(
        &self,
        workspace: &Path,
        share_ro: bool,
        require_network: bool,
        spawn_guest_nat: bool,
        deadline: ContinuousDeadline,
    ) -> Result<String, JailError> {
        self.serve_with_options(
            workspace,
            share_ro,
            require_network,
            spawn_guest_nat,
            true,
            deadline,
            || self.serve_binary(),
        )
    }

    /// [`VmPlatform::ensure_serving`] with the program to spawn found by
    /// `program`, which runs only when no serve answers yet (no auto-recycle,
    /// preserving strict H4 race checks).
    #[cfg(test)]
    fn serve_with(
        &self,
        workspace: &Path,
        guest_nat: bool,
        deadline: ContinuousDeadline,
        program: impl FnOnce() -> Result<PathBuf, JailError>,
    ) -> Result<String, JailError> {
        self.serve_with_options(
            workspace, false, guest_nat, guest_nat, false, deadline, program,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_with_options(
        &self,
        workspace: &Path,
        share_ro: bool,
        require_network: bool,
        spawn_guest_nat: bool,
        auto_recycle: bool,
        deadline: ContinuousDeadline,
        program: impl FnOnce() -> Result<PathBuf, JailError>,
    ) -> Result<String, JailError> {
        let socket = self.control_socket();
        if control::is_listening(&socket) {
            let budget = control::CONTROL_TIMEOUT.min(deadline.remaining());
            if budget.is_zero() {
                return Err(refused(
                    "--vm: the attempt's preparation budget was spent before the serve's status \
                     could be read",
                ));
            }
            let status =
                control::control_round_trip_within(&socket, protocol::ToControl::Status, budget)
                    .map_err(transport)?;
            if auto_recycle
                && let protocol::FromControl::Status {
                    attempt_live: false,
                    disk_sha256,
                    helper_sha256,
                    custodian_sha256,
                    seed_sha256,
                    live_workspace,
                    live_workspace_read_only,
                    guest_nat: nat,
                    host_proxy_ready,
                    ..
                } = &status
            {
                let same_image = *disk_sha256 == self.install.manifest.disk_sha256
                    && *helper_sha256 == self.install.manifest.helper_sha256
                    && *custodian_sha256 == self.install.manifest.custodian_sha256
                    && *seed_sha256 == self.install.manifest.seed_sha256;
                let wanted = std::fs::canonicalize(workspace)
                    .map(|p| p.display().to_string())
                    .ok();
                let running = live_workspace.as_deref().map(|live| {
                    std::fs::canonicalize(live)
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| live.to_owned())
                });
                let needs_workspace_switch = wanted.is_some() && running != wanted;
                let needs_ro_switch = share_ro != *live_workspace_read_only;
                let needs_net_switch = require_network && !nat && !host_proxy_ready;
                if same_image && (needs_workspace_switch || needs_ro_switch || needs_net_switch) {
                    let stop_budget = Duration::from_secs(5).min(deadline.remaining());
                    if matches!(
                        control::control_round_trip_within(
                            &socket,
                            protocol::ToControl::Stop,
                            stop_budget,
                        ),
                        Ok(protocol::FromControl::Stopping { .. })
                    ) {
                        let stop_wait = Instant::now() + stop_budget;
                        while control::is_listening(&socket) && Instant::now() < stop_wait {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        if !control::is_listening(&socket) {
                            self.spawn_serve(
                                &program()?,
                                workspace,
                                share_ro,
                                spawn_guest_nat,
                                deadline,
                            )?;
                            return check_serving(
                                &socket,
                                &self.install.manifest,
                                workspace,
                                share_ro,
                                require_network,
                                deadline,
                            );
                        }
                    }
                }
            }
            return verify_status(
                &status,
                &self.install.manifest,
                workspace,
                share_ro,
                require_network,
            );
        }
        self.spawn_serve(&program()?, workspace, share_ro, spawn_guest_nat, deadline)?;
        check_serving(
            &socket,
            &self.install.manifest,
            workspace,
            share_ro,
            require_network,
            deadline,
        )
    }

    /// Spawns `program serve` for `workspace` and waits until its control
    /// socket answers, its child exits, or the budget ends.
    fn spawn_serve(
        &self,
        program: &Path,
        workspace: &Path,
        share_ro: bool,
        guest_nat: bool,
        deadline: ContinuousDeadline,
    ) -> Result<(), JailError> {
        let runtime = vm_runtime_dir(&self.data_dir);
        std::fs::create_dir_all(&runtime).map_err(|error| {
            refused(format!(
                "--vm: {} cannot be created: {error}",
                runtime.display()
            ))
        })?;
        let (stderr_path, stderr) = private_stderr(&runtime)?;
        let mut command = std::process::Command::new(program);
        command.arg("serve").arg("--live-workspace").arg(workspace);
        if share_ro {
            command.arg("--share-ro");
        }
        if guest_nat {
            command.arg("--guest-nat");
        }
        let mut child = command
            .env("UKAI_VM_HOME", &self.install.root)
            .env("UKAI_DATA_DIR", &self.data_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(stderr.try_clone().map_err(transport)?)
            .process_group(0)
            .spawn()
            .map_err(|error| {
                refused(format!("--vm: {} cannot start: {error}", program.display()))
            })?;
        let waited = wait_serving(
            &self.control_socket(),
            &mut child,
            stderr,
            SERVE_TIMEOUT.min(deadline.remaining()),
        );
        // The quote, if any, was read from this spawn's own file; where its
        // whole text stays is a convenience, so a failed rename costs only
        // that.
        let kept = if waited.is_ok() {
            SERVE_STDERR
        } else {
            SERVE_STDERR_FAILED
        };
        let _ = std::fs::rename(&stderr_path, runtime.join(kept));
        waited
    }

    fn serve_binary(&self) -> Result<PathBuf, JailError> {
        if let Ok(exe) = std::env::current_exe()
            && let Some(sibling) = exe.parent().map(|parent| parent.join("ukai-vm"))
            && sibling.is_file()
        {
            return Ok(sibling);
        }
        if let Ok(output) = std::process::Command::new("/usr/bin/which")
            .arg("ukai-vm")
            .output()
        {
            let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
            if path.is_file() {
                return Ok(path);
            }
        }
        Err(refused(
            "--vm: no ukai-vm program found beside ukai-jail or on PATH",
        ))
    }
}

/// The capability scope a requirement is measured at, as the native
/// platform spells it.
fn scope_for(requirement: Requirement) -> CapabilityScope {
    match requirement {
        Requirement::SyscallFilter => CapabilityScope::Process,
        _ => CapabilityScope::Tree,
    }
}

/// The serving instance's status must be this run's (decision D4): the
/// host-verified image, a live share of exactly `workspace`, and the NAT
/// adapter when the policy is proxied. The same checks for a reused serve
/// and a freshly spawned one, within what is left of `deadline`. Returns the
/// serve's boot identifier, which binds the attempt connection to it.
fn check_serving(
    socket: &Path,
    manifest: &image::ImageManifest,
    workspace: &Path,
    share_ro: bool,
    guest_nat: bool,
    deadline: ContinuousDeadline,
) -> Result<String, JailError> {
    let budget = control::CONTROL_TIMEOUT.min(deadline.remaining());
    if budget.is_zero() {
        return Err(refused(
            "--vm: the attempt's preparation budget was spent before the serve's status \
             could be read",
        ));
    }
    let status = control::control_round_trip_within(socket, protocol::ToControl::Status, budget)
        .map_err(transport)?;
    verify_status(&status, manifest, workspace, share_ro, guest_nat)
}

fn verify_status(
    status: &protocol::FromControl,
    manifest: &image::ImageManifest,
    workspace: &Path,
    share_ro: bool,
    guest_nat: bool,
) -> Result<String, JailError> {
    let protocol::FromControl::Status {
        boot_id,
        disk_sha256,
        helper_sha256,
        custodian_sha256,
        seed_sha256,
        vsock_port,
        live_workspace,
        guest_nat: nat,
        live_workspace_read_only,
        host_proxy_ready,
        ..
    } = status
    else {
        return Err(refused(format!(
            "--vm: the serving ukai-vm answered `status` with {status:?}"
        )));
    };
    if boot_id.is_empty()
        || *disk_sha256 != manifest.disk_sha256
        || *helper_sha256 != manifest.helper_sha256
        || *custodian_sha256 != manifest.custodian_sha256
        || *seed_sha256 != manifest.seed_sha256
        || *vsock_port != 1024
    {
        return Err(refused(
            "--vm: the serving ukai-vm runs another image than the host-verified \
             installation; stop it with `ukai-vm stop` and rerun",
        ));
    }
    if guest_nat && !nat && !host_proxy_ready {
        return Err(refused(
            "--vm: the running guest was booted without its NAT adapter or host proxy, so a \
             proxied policy cannot reach the network; stop it with `ukai-vm stop` and rerun",
        ));
    }
    if share_ro && !live_workspace_read_only {
        return Err(refused(
            "--vm: --isolate requires a read-only workspace share, but the running guest has a \
             writable share; stop it with `ukai-jail vm stop` and rerun",
        ));
    }
    if !share_ro && *live_workspace_read_only {
        return Err(refused(
            "--vm: this in-place run needs a writable workspace share, but the running guest \
             was booted read-only for --isolate; stop it with `ukai-jail vm stop` and rerun",
        ));
    }
    let live = live_workspace.as_deref().ok_or_else(|| {
        refused(
            "--vm: the running guest serves staged attempts, not a live workspace; stop \
             it with `ukai-vm stop` before a --vm run",
        )
    })?;
    let running = std::fs::canonicalize(live)
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| live.to_owned());
    let wanted = std::fs::canonicalize(workspace)
        .map(|path| path.display().to_string())
        .map_err(|error| {
            invalid(format!(
                "--vm: {} cannot be resolved: {error}",
                workspace.display()
            ))
        })?;
    if running != wanted {
        return Err(refused(format!(
            "--vm: the running guest shares {running}, not {wanted}; stop it with \
             `ukai-vm stop` or run against that workspace"
        )));
    }
    Ok(boot_id.clone())
}

/// A new private file for one spawn's standard error beneath `runtime`:
/// a random name, created exclusively, never through a link, mode 0600.
fn private_stderr(runtime: &Path) -> Result<(PathBuf, std::fs::File), JailError> {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut last = None;
    for attempt in 0..8_u32 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        hasher.write_u32(attempt);
        let path = runtime.join(format!("serve-{:016x}.stderr", hasher.finish()));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some(error);
            }
            Err(error) => {
                return Err(refused(format!(
                    "--vm: {} cannot be created: {error}",
                    path.display()
                )));
            }
        }
    }
    Err(refused(format!(
        "--vm: no private serve log could be created beneath {}: {}",
        runtime.display(),
        last.map(|error| error.to_string()).unwrap_or_default()
    )))
}

/// Waits, within `budget`, until `socket` has a listener. A child that
/// exits first is refused with the head of what it wrote to `stderr`.
fn wait_serving(
    socket: &Path,
    child: &mut std::process::Child,
    mut stderr: std::fs::File,
    budget: Duration,
) -> Result<(), JailError> {
    let started = Instant::now();
    loop {
        if control::is_listening(socket) {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut said = String::new();
            let _ = stderr.rewind();
            let _ = (&mut stderr)
                .take(SERVE_STDERR_QUOTED)
                .read_to_string(&mut said);
            let said = said.trim();
            return Err(refused(format!(
                "--vm: ukai-vm serve exited ({status}) before it answered on {}{}",
                socket.display(),
                if said.is_empty() {
                    " and wrote nothing to standard error".to_owned()
                } else {
                    format!(": {}", crate::records::escape_control(said))
                }
            )));
        }
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(refused(format!(
                "--vm: no ukai-vm answered on {} within {}s (the attempt's preparation \
                 budget bounds the wait)",
                socket.display(),
                budget.as_secs()
            )));
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

impl Platform for VmPlatform {
    fn state_identity(&self) -> PlatformIdentity {
        // State and the supervisor birth identity belong to the Mac host;
        // policy and receipts retain the guest identity returned below.
        crate::platform::macos::MacosPlatform.identity()
    }

    fn owner_identity(&self) -> Option<crate::platform::OwnerIdentity> {
        crate::platform::macos::owner_identity()
    }

    fn identity(&self) -> PlatformIdentity {
        // The policy resolves for the guest: the profile's baselines, the
        // workspace grants and the limits are the guest jail's, and the
        // receipt this platform stores is a Linux receipt. The kernel string
        // is the guest's only once it has reported one; before that it is a
        // stated unknown, never the Mac host's.
        PlatformIdentity {
            os: Os::Linux,
            arch: "aarch64".to_owned(),
            kernel: "unknown: the guest reports its kernel at prepare".to_owned(),
        }
    }

    fn program_target(
        &self,
        request: &crate::guest_program::ProgramRequest,
    ) -> Result<crate::guest_program::ProgramTarget, JailError> {
        if !request.attempt_state {
            return Err(refused(
                "--vm --from-path requires explicit --state attempt",
            ));
        }
        let (catalog, digest) = self
            .install
            .catalog()
            .map_err(|error| refused(error.to_string()))?
            .ok_or_else(|| {
                refused("--vm: installed image has no guest program catalog; no host PATH fallback")
            })?;
        let entry = catalog
            .entries
            .into_iter()
            .find(|entry| entry.alias == request.launch_name)
            .ok_or_else(|| {
                refused("--vm: launch alias is absent from the guest program catalog")
            })?;
        if request.bundled_profile_sha256.as_deref() != Some(&entry.profile_sha256)
            || request.program_root != entry.program_root
        {
            return Err(refused(
                "--vm: guest native launch requires the unchanged bundled profile and catalog root",
            ));
        }
        crate::guest_program::GuestProgram::new(
            digest,
            self.install.manifest.disk_sha256.clone(),
            self.install.manifest.seed_sha256.clone(),
            entry,
        )
        .map(|program| crate::guest_program::ProgramTarget::Guest(Box::new(program)))
        .map_err(refused)
    }

    fn validate_guest_plan(&self, plan: &PlanRequest) -> Result<(), JailError> {
        if let Some(program) = &plan.guest_program {
            let (catalog, digest) = self
                .install
                .catalog()
                .map_err(|e| refused(e.to_string()))?
                .ok_or_else(|| refused("guest native catalog disappeared"))?;
            let entry = catalog
                .entries
                .into_iter()
                .find(|entry| entry.id == program.entry.id)
                .ok_or_else(|| refused("guest native catalog entry disappeared"))?;
            let current = crate::guest_program::GuestProgram::new(
                digest,
                self.install.manifest.disk_sha256.clone(),
                self.install.manifest.seed_sha256.clone(),
                entry,
            )
            .map_err(refused)?;
            if &current != program {
                return Err(refused(
                    "guest native plan and installed catalog/image differ",
                ));
            }
        }
        match native::refusal(plan) {
            Some((_, message)) => Err(refused(message)),
            None => Ok(()),
        }
    }

    fn probe(&self, plan: &PlanRequest) -> Vec<Capability> {
        probe_rows(
            &plan.requirements,
            if plan.guest_program.is_some() {
                native::refusal(plan)
            } else {
                policy_refusal(&plan.snapshot)
            }
            .map(|(reason, _)| reason)
            .or_else(|| {
                plan.guest_program.as_ref().and_then(|program| {
                    (!native_program_admitted(&self.install.manifest, program))
                        .then(|| format!("{REASON_VM_NOT_MEASURED}guest-native-program"))
                })
            }),
            guest_measurements(&self.install.manifest),
        )
    }

    fn prepare(
        &self,
        plan: PreparedPlan,
        sinks: Sinks,
    ) -> Result<Box<dyn PreparedExecution>, JailError> {
        VmExecution::prepare(self, plan, sinks, undelivered_stdin(libc::STDIN_FILENO))
            .map(|execution| Box::new(execution) as _)
    }
}

// ---------------------------------------------------------------------------
// Decision D2: what the probe may call available
// ---------------------------------------------------------------------------

/// One guest measurement backing an `available` capability row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestMeasurement {
    /// The requirement's wire name (`limit:wall`, `network_none`, ...).
    pub requirement: &'static str,
    /// The record that measured it in the guest: a repository path with a
    /// JSON pointer to the verdict.
    pub record: &'static str,
    /// When the measurement ran, RFC 3339 UTC, as the record itself states
    /// it. A record that states no time cannot be listed.
    pub measured_at: &'static str,
}

/// Guest image identities measured on 2026-11-15. The disk and seed pin
/// the guest jail, controller and configuration. Host helpers may be rebuilt
/// and re-signed without changing these bytes; they remain trusted host code
/// requiring their own package and installed-client validation. The selected
/// installation's full four-digest identity is still checked against status
/// and Ready before use.
pub const GUEST_MEASURED_DISK_SHA256: &str =
    "81bc57865f7b9d1ea9b1fd579a3d5c1dfa69495e0d2024ff9e46a7a9c11367bf";
/// Seed paired with [`GUEST_MEASURED_DISK_SHA256`]; neither alone admits a guest.
pub const GUEST_MEASURED_SEED_SHA256: &str =
    "7a9197f33bd205636279dee4d2435915270e12d55d6e97911a8e0837fca71653";

/// The original table backing guest capability availability (decision D2).
/// `probe` uses it only for the measured disk/seed pair above. Requirements or
/// images outside both measured tables answer `vm:not-measured:<requirement>`; owner loss
/// always refuses with its dedicated reason, and unsupported policy fields
/// retain their carry refusal before any connection or boot.
///
/// The signed installed package at source 53e5605fd measured ten requirements
/// with individual live probes, through the signed Linux jail 0.1.0-rc.6.
/// Separate schema-specific records derive execution-boundary admission from
/// four resource/tree attempts and vault-only credential staging from a
/// replayable synthetic revocation run and verified signed installation.
/// Credential preparation also requires the actual guest's exact revocation
/// and journal contracts before transferring any secret.
///
/// These records do not qualify the newly admitted host client, copied or
/// program-bound credentials, refresh, vendor/TLS compatibility, owner-loss
/// guarantees, or a release. Policy carry remains restricted to the measured
/// guest shape: an explicit 1 to 300 second wall, fixed resource ceilings,
/// supported network shape and vault declarations without binary bindings.
pub const GUEST_MEASUREMENTS: &[GuestMeasurement] = &[
    GuestMeasurement {
        requirement: "limit:wall",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/limit:wall/verdict",
        measured_at: "2026-11-15T13:54:14Z",
    },
    GuestMeasurement {
        requirement: "limit:pids",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/limit:pids/verdict",
        measured_at: "2026-11-15T13:54:19Z",
    },
    GuestMeasurement {
        requirement: "limit:mem",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/limit:mem/verdict",
        measured_at: "2026-11-15T13:54:20Z",
    },
    GuestMeasurement {
        requirement: "filesystem_containment",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/filesystem_containment/verdict",
        measured_at: "2026-11-15T13:54:20Z",
    },
    GuestMeasurement {
        requirement: "network_none",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/network_none/verdict",
        measured_at: "2026-11-15T13:54:21Z",
    },
    GuestMeasurement {
        requirement: "tree_termination",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/tree_termination/verdict",
        measured_at: "2026-11-15T13:54:22Z",
    },
    GuestMeasurement {
        requirement: "closed_set_observation",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/closed_set_observation/verdict",
        measured_at: "2026-11-15T13:54:38Z",
    },
    GuestMeasurement {
        requirement: "syscall_filter",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/syscall_filter/verdict",
        measured_at: "2026-11-15T13:54:39Z",
    },
    GuestMeasurement {
        requirement: "protected_coverage:existing_and_root",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/protected_coverage:existing_and_root/verdict",
        measured_at: "2026-11-15T13:54:39Z",
    },
    GuestMeasurement {
        requirement: "network_proxy",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-capabilities/capabilities.json#/measurements/network_proxy/verdict",
        measured_at: "2026-11-15T13:54:40Z",
    },
    GuestMeasurement {
        requirement: "execution_boundary",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-execution-boundary/execution-boundary.json#/measurements/execution_boundary/verdict",
        measured_at: "2026-11-15T13:54:19Z",
    },
    GuestMeasurement {
        requirement: "credential_staging",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/handshake-credential-admission-v2/credential-staging.json#/measurements/credential_staging/verdict",
        measured_at: "2026-11-15T13:52:23Z",
    },
];

/// The export-repaired guest replaces the unreleased native-v7 image; its historical
/// records remain retained, but no longer admit that image. These
/// rows admit the existing literal policy shape; native program requests also
/// need the exact component admission below. Neither table qualifies a vendor,
/// a rebuilt host, sampled exposure, or a release.
pub const NATIVE_GUEST_MEASURED_DISK_SHA256: &str =
    "22ff8df581c05809cf516ab66a56d6655d46f324d7ff3ab61929e77742a0a681";
pub const NATIVE_GUEST_MEASURED_SEED_SHA256: &str =
    "a60149d230084c5cc8987f63b39d87fb8062bc582ced57848480b92115b7ca28";
pub const NATIVE_GUEST_MEASUREMENTS: &[GuestMeasurement] = &[
    GuestMeasurement {
        requirement: "limit:wall",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/limit:wall/verdict",
        measured_at: "2026-11-16T18:52:29Z",
    },
    GuestMeasurement {
        requirement: "limit:pids",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/limit:pids/verdict",
        measured_at: "2026-11-16T18:52:35Z",
    },
    GuestMeasurement {
        requirement: "limit:mem",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/limit:mem/verdict",
        measured_at: "2026-11-16T18:52:35Z",
    },
    GuestMeasurement {
        requirement: "filesystem_containment",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/filesystem_containment/verdict",
        measured_at: "2026-11-16T18:52:35Z",
    },
    GuestMeasurement {
        requirement: "network_none",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/network_none/verdict",
        measured_at: "2026-11-16T18:52:36Z",
    },
    GuestMeasurement {
        requirement: "tree_termination",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/tree_termination/verdict",
        measured_at: "2026-11-16T18:52:37Z",
    },
    GuestMeasurement {
        requirement: "closed_set_observation",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/closed_set_observation/verdict",
        measured_at: "2026-11-16T18:52:53Z",
    },
    GuestMeasurement {
        requirement: "syscall_filter",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/syscall_filter/verdict",
        measured_at: "2026-11-16T18:52:54Z",
    },
    GuestMeasurement {
        requirement: "protected_coverage:existing_and_root",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/protected_coverage:existing_and_root/verdict",
        measured_at: "2026-11-16T18:52:54Z",
    },
    GuestMeasurement {
        requirement: "network_proxy",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/capabilities/capabilities.json#/measurements/network_proxy/verdict",
        measured_at: "2026-11-16T18:52:55Z",
    },
    GuestMeasurement {
        requirement: "execution_boundary",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/execution-boundary/execution-boundary.json#/measurements/execution_boundary/verdict",
        measured_at: "2026-11-16T18:52:35Z",
    },
    GuestMeasurement {
        requirement: "credential_staging",
        record: "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/credential-staging/credential-staging.json#/measurements/credential_staging/verdict",
        measured_at: "2026-11-16T18:54:44Z",
    },
];

/// Additional, image-specific authorization for the guest program domain.
/// Entry names remain data: the digest binds their exact UTF-8 bytes without
/// teaching the execution core a vendor alias.
struct NativeProgramAdmission {
    catalog_sha256: &'static str,
    entry_id_sha256: &'static str,
    profile_sha256: &'static str,
    executable_sha256: &'static str,
}

/// Component-only authorization; tests bind every pin to this retained proof.
/// This record does not qualify a vendor, the new host client, or a release.
pub const NATIVE_PROGRAM_ADMISSION_RECORD: &str = "docs/benchmarks/jail/results/macos-vm-admission-2026-11-15/native-v8/native-admission.json#/measurements/native_program/verdict";

const NATIVE_PROGRAM_ADMISSION: NativeProgramAdmission = NativeProgramAdmission {
    catalog_sha256: "53de4dff6cc76d8bdfe9cf7939a76313ffec1106c3f6f76ab5d74c4c16f5fc06",
    entry_id_sha256: "52aecf2264a738f1a16899c7536da1cf26034c440a62348b402db682e0a550aa",
    profile_sha256: "e3d804e5557c5829205b5156d636a9fbcdc1e1dcff7d3bebd5b88891bbe17a24",
    executable_sha256: "2e2496c9a8065df93acb0fca2d341f59a6b8777649b2e025ab8c9bcd5eef61f3",
};

fn is_legacy_measured_image(manifest: &image::ImageManifest) -> bool {
    matches!(
        (manifest.disk_sha256.as_str(), manifest.seed_sha256.as_str()),
        (GUEST_MEASURED_DISK_SHA256, GUEST_MEASURED_SEED_SHA256)
            | (
                NATIVE_GUEST_MEASURED_DISK_SHA256,
                NATIVE_GUEST_MEASURED_SEED_SHA256
            )
    )
}

fn guest_measurements(manifest: &image::ImageManifest) -> &'static [GuestMeasurement] {
    match (manifest.disk_sha256.as_str(), manifest.seed_sha256.as_str()) {
        (GUEST_MEASURED_DISK_SHA256, GUEST_MEASURED_SEED_SHA256) => GUEST_MEASUREMENTS,
        (NATIVE_GUEST_MEASURED_DISK_SHA256, NATIVE_GUEST_MEASURED_SEED_SHA256) => {
            NATIVE_GUEST_MEASUREMENTS
        }
        _ => &[],
    }
}

fn native_program_admitted(
    manifest: &image::ImageManifest,
    program: &crate::guest_program::GuestProgram,
) -> bool {
    let pin = &NATIVE_PROGRAM_ADMISSION;
    manifest.disk_sha256 == NATIVE_GUEST_MEASURED_DISK_SHA256
        && manifest.seed_sha256 == NATIVE_GUEST_MEASURED_SEED_SHA256
        && program.disk_sha256 == manifest.disk_sha256
        && program.seed_sha256 == manifest.seed_sha256
        && manifest.guest_program_catalog_sha256.as_deref() == Some(pin.catalog_sha256)
        && program.catalog_sha256 == pin.catalog_sha256
        && crate::guest_program::sha256(program.entry.id.as_bytes()) == pin.entry_id_sha256
        && program.entry.profile_sha256 == pin.profile_sha256
        && program.entry.executable_sha256 == pin.executable_sha256
}

/// The capability rows for `requirements`: the owner-loss row always refuses
/// (K112), a policy `--vm` cannot carry refuses every other row with its
/// reason, and otherwise a row is available exactly when `measured` backs it.
fn probe_rows(
    requirements: &[Requirement],
    refusal: Option<String>,
    measured: &[GuestMeasurement],
) -> Vec<Capability> {
    requirements
        .iter()
        .map(|&requirement| {
            let name = requirement.to_string();
            let unavailable = |reason: String| Capability {
                name: name.clone(),
                status: CapabilityStatus::Unavailable,
                scope: scope_for(requirement),
                mechanism: None,
                reason_code: Some(reason),
                measured_at: None,
                evidence_ref: None,
            };
            // No kernel-bound lifetime exists inside this VM either: the
            // guest's wall is a deadline, not an owner-loss bound. K112: a
            // qualified VM backend must provide one before accepting the
            // key, so it refuses here, before any boot.
            if requirement == Requirement::OwnerLossTermination {
                return unavailable(REASON_VM_OWNER_LOSS_NOT_PROVIDED.to_owned());
            }
            if let Some(reason) = &refusal {
                return unavailable(reason.clone());
            }
            match measured.iter().find(|row| row.requirement == name) {
                Some(row) => Capability {
                    name: name.clone(),
                    status: CapabilityStatus::Available,
                    scope: scope_for(requirement),
                    mechanism: Some(GUEST_MECHANISM.to_owned()),
                    reason_code: Some("ok".to_owned()),
                    measured_at: Some(row.measured_at.to_owned()),
                    evidence_ref: Some(row.record.to_owned()),
                },
                None => unavailable(format!("{REASON_VM_NOT_MEASURED}{name}")),
            }
        })
        .collect()
}

/// One `--vm` attempt between claim and release: the guest has accepted the
/// staging and holds; the jail has not started.
struct VmExecution {
    attempt_dir: PathBuf,
    attempt_id: String,
    workspace: PathBuf,
    connection: control::AttemptConnection,
    sockets: (PathBuf, PathBuf),
    boot_id: String,
    guest_kernel: String,
    image: record::ImageDigests,
    vsock_port: u32,
    started: Instant,
    started_wall: String,
    profile: String,
    argv_digest: String,
    limits: LimitsSnapshot,
    network: image::GuestNetwork,
    /// The digest of the policy the guest jail must have resolved
    /// ([`guest_snapshot`]); the guest receipt's `policy.digest` is
    /// compared with it after the run.
    guest_policy_digest: String,
    /// Captured before transport; replacements never become a new lease.
    /// `None` when the host proxy/vault handles credentials directly on macOS.
    vault_lease: Option<revocation::Sources>,
    /// Host-side proxy and optional credential vault over vsock port 1025.
    host_proxy: Option<host_proxy::HostProxy>,
    /// Interactive PTY dimensions when the run attaches to the operator's terminal.
    pty: Option<protocol::PtySpec>,
    /// True when the run uses `--isolate` (CoW overlay exported back from guest).
    isolated: bool,
    native_program: Option<protocol::GuestLaunchIntent>,
    native_binding: Option<protocol::NativeProgramBinding>,
    stdout: std::fs::File,
    stderr: std::fs::File,
}

impl VmExecution {
    /// `stdin` is what [`undelivered_stdin`] measured of the operator's
    /// standard input.
    fn prepare(
        platform: &VmPlatform,
        plan: PreparedPlan,
        sinks: Sinks,
        stdin: Option<&'static str>,
    ) -> Result<Self, JailError> {
        // Everything that can refuse without the guest refuses first, before
        // any connection or boot (decisions D1, D3): the carry rule, the
        // standard input no non-PTY guest reads, the vault hand-off, then the
        // share's containment preflight, which is a host-side fact (measured
        // 2026-11-02: symlinks stay guest-side, but a pre-existing hardlink
        // writes through and a case-folding volume bypasses every guest denial).
        let snapshot = &plan.request.snapshot;
        if plan.request.guest_program.is_some() {
            platform.validate_guest_plan(&plan.request)?;
        } else {
            validate_policy(snapshot)?;
        }
        let attached = snapshot.terminal == Some(crate::policy::TerminalMode::Attached);
        if !attached && let Some(kind) = stdin {
            return Err(JailError::new(
                ErrorCode::InvalidConfig,
                ErrorStage::Preparing,
                Remediation::Configuration,
                format!(
                    "--vm: standard input is {kind}, and the guest jail's standard input is \
                     /dev/null: nothing written to it would reach the target; run with \
                     `</dev/null`, or without --vm"
                ),
            ));
        }
        let wall = guest_wall(snapshot)?;
        let profile = snapshot.profile.as_str().to_owned();
        let isolated = snapshot.filesystem.workspace_mode == crate::policy::WorkspaceMode::Isolated;
        let has_refresh = snapshot.launch.as_ref().is_some_and(|l| {
            l.credentials
                .iter()
                .any(|c| c.vault.as_ref().is_some_and(|v| v.refresh.is_some()))
        });
        let host_secrets = if plan.request.guest_program.is_none() {
            Some(host_vault_secrets(&plan)?)
        } else {
            None
        };
        let legacy_vault = if plan.request.guest_program.is_some() {
            Some(native::vault(&plan)?)
        } else if !has_refresh {
            Some(vault_launch(&plan)?)
        } else {
            None
        };
        let mut local_vault_lease = crate::vault::lifecycle::Lease::default();
        if let Some(launch) = &plan.launch {
            for secret in &launch.vault {
                local_vault_lease.extend(secret.staged_source_lease().map_err(|_| {
                    refused("--vm: the staged credential source changed before transport")
                })?);
            }
        }
        let raw_vault_lease = if let Some(handoff) = &plan.guest_launch {
            revocation::Sources::Guest(crate::vault::transport::SourceLease(
                handoff.sources.clone(),
            ))
        } else {
            revocation::Sources::Local(local_vault_lease)
        };
        let network = image::GuestNetwork::requested(
            snapshot.network.mode.as_str(),
            snapshot.network.allow.iter().cloned(),
            snapshot.network.tls_only.iter().cloned(),
        );
        let share_facts = share::preflight(&plan.workspace).map_err(refused)?;
        let proxied = snapshot.network.mode == crate::network::NetworkMode::Proxy;
        let spawn_guest_nat = proxied
            && (plan.request.guest_program.is_some()
                || is_legacy_measured_image(&platform.install.manifest));
        let serving = platform.ensure_serving_for(
            &plan.workspace,
            isolated,
            proxied,
            spawn_guest_nat,
            plan.prepare_deadline,
        )?;
        let socket = control::attempt_socket(&platform.data_dir);
        let mut connection = control::AttemptConnection::connect(&socket).map_err(transport)?;
        let ready = expect_ready(&mut connection, plan.prepare_deadline)?;
        verify_ready(&ready, &platform.install.manifest)?;
        // Decision D4: the attempt connection must come from the serve whose
        // status was checked (its live share, its network mode): a serve
        // replaced in between (idle exit, stop, another run's spawn for
        // another tree) answers with another boot.
        if ready.boot_id != serving {
            return Err(refused(format!(
                "--vm: the attempt socket answered from boot {}, not boot {serving}, whose \
                 status this run checked: another serve replaced it; rerun",
                crate::records::escape_control(&ready.boot_id)
            )));
        }

        let contracts = ready.guest_contracts.as_ref();
        let supports_policy =
            contracts.is_some_and(protocol::GuestContracts::supports_policy_carry);
        let supports_host_proxy =
            contracts.is_some_and(protocol::GuestContracts::supports_host_vault_proxy);
        let supports_pty = contracts.is_some_and(protocol::GuestContracts::supports_pty);
        let supports_isolate = contracts.is_some_and(protocol::GuestContracts::supports_isolate);

        if isolated && (!supports_isolate || !supports_policy) {
            return Err(refused(
                "--vm: `--isolate` requires a guest supporting policy_carry and isolate contracts; \
                 upgrade the guest image",
            ));
        }
        if attached && (!supports_pty || !supports_policy) {
            return Err(refused(
                "--vm: interactive PTY requires a guest supporting policy_carry and pty contracts; \
                 run with `--terminal detach` or upgrade the guest image",
            ));
        }
        if plan.request.guest_program.is_none()
            && !supports_policy
            && let Err(detail) = legacy_carry_compatible(snapshot, wall)
        {
            return Err(refused(format!(
                "--vm: current guest Session lacks policy_carry contract ({detail}); \
                 upgrade the guest image or restrict policy to the legacy 300s/fixed-limit shape"
            )));
        }

        let use_host_proxy = proxied && plan.request.guest_program.is_none() && supports_host_proxy;
        if has_refresh && !use_host_proxy {
            return Err(refused(
                "--vm: vault credential refresh requires a guest supporting host_vault_proxy; \
                 no credential was sent",
            ));
        }

        let policy_carry = (plan.request.guest_program.is_none() && supports_policy)
            .then(|| build_policy_carry(snapshot));
        let pty_spec = attached.then(|| pty::window_size(libc::STDIN_FILENO));

        let (host_proxy, host_proxy_spec, vault_for_wire, vault_lease) = if use_host_proxy {
            let secrets = host_secrets.unwrap_or_default();
            let hp = host_proxy::HostProxy::start(
                &plan.attempt_id,
                &plan.attempt_dir,
                &snapshot.network,
                secrets,
                sinks.trace,
            )?;
            let spec = hp.wire_spec();
            (Some(hp), Some(spec), VaultLaunch::default(), None)
        } else {
            let vault = legacy_vault.ok_or_else(|| {
                refused("--vm: credential policy requires host_vault_proxy; no credential was sent")
            })?;
            (None, None, vault, Some(raw_vault_lease))
        };

        let guest_policy_digest = if plan.request.guest_program.is_some() {
            resolve_side(
                snapshot,
                &Side::GuestLegacy { wall },
                GUEST_SHARE_MOUNT.as_bytes(),
                vault_for_wire.parsed.as_ref(),
                plan.request.guest_program.as_ref(),
            )
        } else if let Some(carry) = &policy_carry {
            resolve_side(
                snapshot,
                &Side::GuestCarried {
                    wall,
                    carry,
                    attached,
                },
                GUEST_SHARE_MOUNT.as_bytes(),
                vault_for_wire.parsed.as_ref(),
                None,
            )
        } else {
            guest_snapshot(
                snapshot,
                wall,
                vault_for_wire.parsed.as_ref(),
                GUEST_SHARE_MOUNT.as_bytes(),
            )
        }
        .and_then(|guest| guest.digest().map_err(|error| error.message))
        .map_err(|error| {
            refused(format!(
                "--vm: the policy the guest jail resolves cannot be derived: {error}"
            ))
        })?;

        let native_program = plan
            .request
            .guest_program
            .as_ref()
            .map(|program| native::intent(&plan, program, &guest_policy_digest))
            .transpose()?;
        let native_binding = native_program
            .as_ref()
            .zip(plan.request.guest_program.as_ref())
            .map(|(intent, program)| native::binding(intent, program));
        let allow_hosts = if plan.request.guest_program.is_some() {
            native::additional_hosts(
                snapshot,
                vault_for_wire
                    .parsed
                    .as_ref()
                    .expect("native launch validated"),
            )
        } else {
            guest_allow_hosts(&snapshot.network)
        };

        if let Some(intent) = &native_program
            && (ready.guest_program_catalog_sha256.as_deref() != Some(&intent.catalog_sha256)
                || !contracts.is_some_and(|contracts| {
                    contracts.native_program.as_deref() == Some(protocol::NATIVE_PROGRAM_CONTRACT)
                        && contracts.sampled_exposure.as_deref()
                            == Some(protocol::SAMPLED_EXPOSURE_CONTRACT)
                }))
        {
            return Err(refused(
                "--vm: current guest Session lacks the exact catalog/native launch contract; no credential was sent",
            ));
        }
        if !vault_for_wire.secrets.is_empty()
            && !contracts.is_some_and(protocol::GuestContracts::supports_credentials)
        {
            return Err(refused(
                "--vm: this guest did not declare the required credential revocation and journal export contracts; no credential was sent",
            ));
        }
        let expected_sources: Vec<(String, String)> = vault_for_wire
            .parsed
            .iter()
            .flat_map(|launch| &launch.credentials)
            .map(|credential| (credential.id.clone(), credential.source.to_display()))
            .collect();
        let staged = protocol::ToVm::Prepare {
            attempt_id: plan.attempt_id.clone(),
            profile: profile.clone(),
            wall_seconds: wall,
            argv: plan
                .argv
                .iter()
                .map(|argument| protocol::encode_data(argument))
                .collect(),
            secrets: vault_for_wire.secrets,
            allow_hosts,
            launch: vault_for_wire.declaration,
            native_program: native_program.clone(),
            policy: policy_carry,
            pty: pty_spec,
            host_proxy: host_proxy_spec,
        };
        if let Some(lease) = &vault_lease
            && lease.check().is_err()
        {
            return Err(refused(
                "--vm: the staged credential source changed before transport",
            ));
        }
        connection
            .send_within(&staged, plan.prepare_deadline.remaining())
            .map_err(transport)?;
        let guest_kernel =
            expect_prepared(&mut connection, plan.prepare_deadline, &expected_sources)?;
        // Live share: the workspace crosses as the virtio-fs device the
        // service attached; staging puts are refused by both ends, so none
        // are sent. The share's facts travel in the transport record below.
        debug_assert!(!share_facts.case_fold);
        for group in ["workspace", "evidence"] {
            std::fs::create_dir(plan.attempt_dir.join(group)).map_err(transport)?;
        }
        if let Some(program) = &plan.request.guest_program {
            let (_, digest, bytes) = platform
                .install
                .catalog_exact()
                .map_err(|e| refused(e.to_string()))?
                .ok_or_else(|| {
                    refused("guest native catalog disappeared before evidence retention")
                })?;
            if digest != program.catalog_sha256 {
                return Err(refused("guest native catalog identity changed"));
            }
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(plan.attempt_dir.join("guest-native-catalog.json"))
                .map_err(transport)?;
            std::io::Write::write_all(&mut file, &bytes).map_err(transport)?;
        }
        let stdout = duplicate_output(libc::STDOUT_FILENO)?;
        let stderr = duplicate_output(libc::STDERR_FILENO)?;
        Ok(VmExecution {
            attempt_dir: plan.attempt_dir,
            attempt_id: plan.attempt_id,
            workspace: plan.workspace,
            connection,
            sockets: (
                control::control_socket(&platform.data_dir),
                control::attempt_socket(&platform.data_dir),
            ),
            boot_id: ready.boot_id,
            guest_kernel,
            image: record::ImageDigests {
                disk_sha256: platform.install.manifest.disk_sha256.clone(),
                helper_sha256: platform.install.manifest.helper_sha256.clone(),
                custodian_sha256: platform.install.manifest.custodian_sha256.clone(),
                seed_sha256: platform.install.manifest.seed_sha256.clone(),
                guest_program_catalog_sha256: platform
                    .install
                    .manifest
                    .guest_program_catalog_sha256
                    .clone(),
                sampler_sha256: platform
                    .install
                    .manifest
                    .source_sha256
                    .get("guest_exposure.py")
                    .cloned(),
            },
            vsock_port: ready.vsock_port,
            started: Instant::now(),
            started_wall: rfc3339_utc(SystemTime::now()),
            profile,
            argv_digest: crate::canonical::argv_digest(&plan.argv),
            limits: snapshot.limits.clone(),
            network,
            guest_policy_digest,
            vault_lease,
            host_proxy,
            pty: pty_spec,
            isolated,
            native_program,
            native_binding,
            stdout,
            stderr,
        })
    }
}

/// What the operator's standard input would lose under `--vm`, or `None`
/// (finding F11d): the guest jail's standard input is `/dev/null`
/// (`guest.py` runs it so), so bytes on a pipe, file or socket would never
/// reach the target, and that is refused rather than dropped in silence. A
/// terminal (nothing was piped), `/dev/null` and a closed descriptor lose
/// nothing.
fn undelivered_stdin(fd: libc::c_int) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: an all-zero `stat` is a valid out-buffer for `fstat`.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` writes one `stat` record for the descriptor into the
    // valid out-buffer; an invalid descriptor is an error, not a fault.
    let status = unsafe { libc::fstat(fd, &mut stat) };
    if status != 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EBADF) => None,
            _ => Some("a descriptor that cannot be inspected"),
        };
    }
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFIFO => Some("a pipe"),
        libc::S_IFREG => Some("a file"),
        libc::S_IFSOCK => Some("a socket"),
        libc::S_IFCHR => {
            // SAFETY: `isatty` reads the descriptor's state only.
            if unsafe { libc::isatty(fd) } == 1 {
                return None;
            }
            let null = std::fs::metadata("/dev/null").map(|null| null.rdev());
            if null.is_ok_and(|rdev| rdev == u64::try_from(stat.st_rdev).unwrap_or(u64::MAX)) {
                None
            } else {
                Some("a character device other than /dev/null")
            }
        }
        _ => Some("neither a terminal nor /dev/null"),
    }
}

// ---------------------------------------------------------------------------
// Decision D1: what `--vm` carries
// ---------------------------------------------------------------------------

/// The ceilings the guest controller adds to every guest jail run
/// (`guest.py` `run_command`: `--limit mem=512MiB --limit swap=0 --limit
/// pids=64`), in the snapshot's units.
pub const GUEST_FIXED_LIMITS: [(LimitKey, u64); 3] = [
    (LimitKey::Pids, 64),
    (LimitKey::Mem, 512 * 1024 * 1024),
    (LimitKey::Swap, 0),
];

/// The values the guest jail's environment gives the contained baseline's
/// admitted names (`guest.py` `attempt_environment`): `LANG=C.UTF-8`, and
/// neither `TERM` nor `TZ`.
pub const GUEST_ADMITTED_ENVIRONMENT: [(&str, &str); 1] = [("LANG", "C.UTF-8")];

/// One snapshot element `--vm` does not carry: its key path, and what the
/// guest jail would do instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotCarried {
    /// The key path, as the snapshot spells it (`filesystem.deny_read`).
    pub field: String,
    /// Why, for the prepare-time refusal.
    pub detail: String,
}

impl NotCarried {
    fn new(field: impl Into<String>, detail: impl Into<String>) -> Self {
        NotCarried {
            field: field.into(),
            detail: detail.into(),
        }
    }

    /// `vm:not-carried:<field>`, in the reason-code alphabet: lower case,
    /// anything else as `-`.
    #[must_use]
    pub fn reason(&self) -> String {
        let mut reason = REASON_VM_NOT_CARRIED.to_owned();
        reason.extend(self.field.chars().map(|character| {
            let lower = character.to_ascii_lowercase();
            if lower.is_ascii_lowercase() || lower.is_ascii_digit() || "_.:-".contains(lower) {
                lower
            } else {
                '-'
            }
        }));
        reason
    }

    fn message(&self) -> String {
        format!(
            "--vm does not carry `{}` to the guest jail: {}; nothing was staged and no guest \
             was contacted ({})",
            self.field,
            self.detail,
            self.reason()
        )
    }
}

/// `Err` naming `field` unless `same`.
fn carried(
    field: impl Into<String>,
    same: bool,
    detail: impl Into<String>,
) -> Result<(), NotCarried> {
    if same {
        Ok(())
    } else {
        Err(NotCarried::new(field, detail))
    }
}

/// A short remedy for a `vm:not-carried:<field>` refusal, for the probing
/// message, which carries only the reason code.
#[must_use]
pub fn not_carried_hint(field: &str) -> Option<&'static str> {
    Some(match field {
        "limits.wall" => {
            "the guest takes an explicit whole-second wall of 1 to 86400 seconds \
             (`--limit wall=<seconds>s`)"
        }
        "limits.pids" | "limits.mem" | "limits.swap" | "limits.storage" | "limits.inodes"
        | "limits.cpu" => {
            "set an explicit ceiling with `--limit <key>=<value>` or use the profile baseline"
        }
        "environment.bindings" => {
            "the guest jail admits contained environment variables (LANG, TERM, TZ) only and \
             carries no extra launch-profile environment bindings"
        }
        "terminal" => "run with `--terminal detach`",
        "lifetime_boundary" => {
            "the guest's wall is a deadline, not a kernel-bound owner-loss lifetime"
        }
        _ if field.starts_with("filesystem.") => {
            "the guest jail carries workspace-relative --deny-read / --ro / --isolate and \
             root_only / existing_and_root protection; host paths outside the workspace stay refused"
        }
        _ if field.starts_with("launch.") => {
            "only vault credentials cross to the host/guest vault, without staged files or \
             host executable bindings"
        }
        _ => return None,
    })
}

/// Why `--vm` refuses `snapshot` before any connection or boot, as the
/// probe's reason code and the prepare-time message, or `None` when the
/// guest jail would apply exactly this snapshot (decision D1).
fn policy_refusal(snapshot: &PolicySnapshot) -> Option<(String, String)> {
    match snapshot.profile {
        ProfileName::Tool | ProfileName::Agent => {}
        ProfileName::Build => {
            if snapshot.filesystem.workspace_mode != crate::policy::WorkspaceMode::Isolated {
                return Some((
                    "vm:build-profile-refuses-the-live-share".to_owned(),
                    "--vm: the build profile treats the workspace as a disposable copy with no \
                     protected segments, and a live share is the operator's real directory \
                     (measured: the operator's .git was writable through it); use --isolate --rw . \
                     or --profile tool"
                        .to_owned(),
                ));
            }
        }
        ProfileName::None => {
            return Some((
                "vm:profile-unsupported:tool-and-agent-only".to_owned(),
                "--vm: profile none is unsupported; the guest jail takes `tool`, `agent`, or \
                 isolated `build`"
                    .to_owned(),
            ));
        }
    }
    not_carried(snapshot).map(|refusal| (refusal.reason(), refusal.message()))
}

/// Validates a clean workspace-relative POSIX path with no traversal or NUL.
fn clean_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\0')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Extracts a clean workspace-relative UTF-8 subpath from a `PathRef`.
fn workspace_relative(path: &crate::policy::PathRef) -> Option<String> {
    if path.root != crate::policy::RootToken::Workspace {
        return None;
    }
    match &path.path {
        crate::records::NativeString::Text(rel) if clean_relative(rel) => Some(rel.clone()),
        _ => None,
    }
}

/// Admitted contained environment variables (`LANG`, `TERM`, `TZ`) present on
/// `snapshot` with valid UTF-8 values.
fn carried_env_bindings(snapshot: &PolicySnapshot) -> Vec<(String, String)> {
    snapshot
        .environment
        .bindings
        .iter()
        .filter_map(|binding| {
            if !crate::profiles::CONTAINED_ENVIRONMENT_NAMES.contains(&binding.name.as_str()) {
                return None;
            }
            match &binding.value {
                crate::policy::EnvValue::Native(crate::records::NativeString::Text(val))
                    if !val.contains('\0') =>
                {
                    Some((binding.name.clone(), val.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// Non-baseline resource ceilings besides `wall` carried to an upgraded guest
/// via `PolicyCarry.limits` (each becomes `--limit <key>=<value>` on the guest).
fn carried_required_limits(snapshot: &PolicySnapshot) -> Vec<protocol::GuestLimitArg> {
    let baseline = crate::profiles::baseline(snapshot.profile, snapshot.platform, &|_| None).limits;
    let mut out = Vec::new();
    for (key, ceiling) in [
        (LimitKey::Pids, &snapshot.limits.pids),
        (LimitKey::Mem, &snapshot.limits.mem),
        (LimitKey::Swap, &snapshot.limits.swap),
        (LimitKey::Storage, &snapshot.limits.storage),
        (LimitKey::Inodes, &snapshot.limits.inodes),
        (LimitKey::Cpu, &snapshot.limits.cpu),
    ] {
        let Some(ceiling) = ceiling else { continue };
        let Ok(parsed) = crate::config::parse_limit_value("limit", key, &ceiling.value) else {
            continue;
        };
        if !ceiling.required
            && baseline
                .get(key)
                .as_ref()
                .is_some_and(|b| !b.required && b.value == parsed)
        {
            continue;
        }
        out.push(protocol::GuestLimitArg {
            key: key.as_str().to_owned(),
            value: ceiling.value.clone(),
            required: ceiling.required,
        });
    }
    out
}

/// Builds the [`protocol::PolicyCarry`] payload for an upgraded Phase 3 guest
/// from `snapshot`.
fn build_policy_carry(snapshot: &PolicySnapshot) -> protocol::PolicyCarry {
    let cwd = match &snapshot.roots.cwd {
        crate::records::NativeString::Text(rel) if clean_relative(rel) => Some(rel.clone()),
        _ => None,
    };
    let deny_read: Vec<String> = snapshot
        .filesystem
        .deny_read
        .iter()
        .filter_map(workspace_relative)
        .collect();
    let read_only: Vec<String> = snapshot
        .filesystem
        .read_only
        .iter()
        .filter_map(workspace_relative)
        .collect();
    let baseline_cov = crate::profiles::baseline(snapshot.profile, snapshot.platform, &|_| None)
        .protected_coverage;
    let protected_coverage = (snapshot.filesystem.protected_coverage != baseline_cov
        && matches!(
            snapshot.filesystem.protected_coverage,
            crate::policy::ProtectedCoverage::RootOnly
                | crate::policy::ProtectedCoverage::ExistingAndRoot
        ))
    .then(|| snapshot.filesystem.protected_coverage.as_str().to_owned());
    let commands =
        (!snapshot.commands.is_empty() && snapshot.commands.compile().is_ok()).then(|| {
            protocol::GuestCommands {
                deny: snapshot.commands.deny.clone(),
                forbid: snapshot.commands.forbid.clone(),
            }
        });
    protocol::PolicyCarry {
        observe: Some(
            match snapshot.observation.mode {
                crate::records::ObserveMode::On => "on",
                crate::records::ObserveMode::Off => "off",
            }
            .to_owned(),
        ),
        workspace_mode: (snapshot.filesystem.workspace_mode
            != crate::policy::WorkspaceMode::InPlace)
            .then(|| snapshot.filesystem.workspace_mode.as_str().to_owned()),
        cwd,
        deny_read,
        read_only,
        protected_coverage,
        limits: carried_required_limits(snapshot),
        env: carried_env_bindings(snapshot),
        commands,
        toolchains: Vec::new(),
    }
}

/// Checks whether `snapshot` fits inside a legacy 2026-11-15 guest that does
/// not declare `POLICY_CARRY_CONTRACT` (1..=300s wall, fixed limits,
/// `LANG=C.UTF-8` only, no extra filesystem/command/observe/cwd/isolate/PTY
/// overrides).
fn legacy_carry_compatible(snapshot: &PolicySnapshot, wall: u32) -> Result<(), String> {
    if wall > protocol::LEGACY_WALL_MAX {
        return Err(format!(
            "wall {wall}s exceeds legacy {}s limit",
            protocol::LEGACY_WALL_MAX
        ));
    }
    if snapshot.profile == ProfileName::Build {
        return Err("isolated build requires policy_carry".to_owned());
    }
    if snapshot.terminal.is_some() {
        return Err("attached terminal requires policy_carry and pty".to_owned());
    }
    if !snapshot.commands.is_empty() {
        return Err("command rules require policy_carry".to_owned());
    }
    if snapshot.roots.cwd != crate::records::NativeString::Text(String::new()) {
        return Err("non-root cwd requires policy_carry".to_owned());
    }
    if snapshot.filesystem.workspace_mode != crate::policy::WorkspaceMode::InPlace {
        return Err("--isolate requires policy_carry and isolate".to_owned());
    }
    if !snapshot.filesystem.deny_read.is_empty() {
        return Err("--deny-read requires policy_carry".to_owned());
    }
    if snapshot
        .filesystem
        .read_only
        .iter()
        .any(|p| workspace_relative(p).is_some())
    {
        return Err("workspace-relative --ro requires policy_carry".to_owned());
    }
    let baseline = crate::profiles::baseline(snapshot.profile, snapshot.platform, &|_| None);
    if snapshot.filesystem.protected_coverage != baseline.protected_coverage {
        return Err("custom protected_coverage requires policy_carry".to_owned());
    }
    if snapshot.observation.mode != baseline.observation.mode {
        return Err("custom observation.mode requires policy_carry".to_owned());
    }
    let env = carried_env_bindings(snapshot);
    let legacy_env = vec![("LANG".to_owned(), "C.UTF-8".to_owned())];
    if env != legacy_env {
        return Err("non-default LANG/TERM/TZ environment requires policy_carry".to_owned());
    }
    carried_limits_legacy(&snapshot.limits).map_err(|nc| format!("{}: {}", nc.field, nc.detail))
}

/// The first element of `snapshot` the guest jail would not apply as the
/// snapshot says, or `None` (decision D1): the launch group's own rule, then
/// a comparison with the snapshot the carried inputs alone resolve to.
#[must_use]
pub fn not_carried(snapshot: &PolicySnapshot) -> Option<NotCarried> {
    // A staged mode is the most specific refusal, and the carried shape
    // below takes only what the guest declaration can carry.
    if let Err(refusal) = carried_launch(snapshot.launch.as_ref()) {
        return Some(refusal);
    }
    match carried_shape(snapshot) {
        Ok(expected) => compare_carried(snapshot, &expected).err(),
        Err(error) => Some(NotCarried::new(
            "policy",
            format!("the carried inputs alone do not resolve: {error}"),
        )),
    }
}

/// The snapshot the guest jail resolves from what `--vm` carries and
/// nothing else: the profile's baseline on the guest platform with the
/// carried environment, the workspace the share mounts, carried filesystem
/// narrowings/mode/cwd/commands/observe/terminal, the allow set as it
/// crosses, and the vaulted launch declaration's credentials. Limits are
/// compared separately ([`carried_limits`]). Paths are the host's (its
/// workspace, its credential sources), so the result compares field by field
/// with the host snapshot; [`guest_snapshot`] is the same resolution as a
/// legacy guest jail performs it.
fn carried_shape(snapshot: &PolicySnapshot) -> Result<PolicySnapshot, String> {
    let launch = guest_launch_profile(snapshot);
    let carry = build_policy_carry(snapshot);
    let attached = snapshot.terminal == Some(crate::policy::TerminalMode::Attached);
    resolve_side(
        snapshot,
        &Side::Host {
            carry: &carry,
            attached,
        },
        snapshot.roots.workspace.as_bytes(),
        launch.as_ref(),
        None,
    )
}

/// Where the guest controller mounts the live share: the guest jail's
/// `--workspace` and working directory (`guest.py` `SHARE_MOUNT`).
pub const GUEST_SHARE_MOUNT: &str = "/mnt/workspace";

/// The `--limit` arguments a legacy guest controller adds to every guest jail
/// run besides the wall (`guest.py` `run_command` when `policy` is `None`),
/// as it spells them: [`GUEST_FIXED_LIMITS`] in the guest jail's grammar.
pub const GUEST_LIMIT_ARGUMENTS: [&str; 3] = ["mem=512MiB", "swap=0", "pids=64"];

/// The snapshot a legacy guest jail (without `PolicyCarry`) resolves for an
/// attempt of `snapshot` with `wall` seconds (finding F4).
fn guest_snapshot(
    snapshot: &PolicySnapshot,
    wall: u32,
    launch: Option<&crate::launch_profile::LaunchProfile>,
    workspace: &[u8],
) -> Result<PolicySnapshot, String> {
    resolve_side(
        snapshot,
        &Side::GuestLegacy { wall },
        workspace,
        launch,
        None,
    )
}

/// Which resolution of the carried inputs [`resolve_side`] performs.
enum Side<'a> {
    /// The host's comparison shape: no limits (compared on their own).
    Host {
        carry: &'a protocol::PolicyCarry,
        attached: bool,
    },
    /// Legacy 2026-11-15 guest jail resolution (fixed limits + `LANG=C.UTF-8`).
    GuestLegacy {
        /// The wall the attempt crosses with, in seconds.
        wall: u32,
    },
    /// Upgraded Phase 3 guest jail resolution with `PolicyCarry`.
    GuestCarried {
        /// The wall the attempt crosses with, in seconds.
        wall: u32,
        carry: &'a protocol::PolicyCarry,
        attached: bool,
    },
}

/// Resolves what `--vm` carries of `snapshot` on the guest platform, with
/// the guest's environment, `workspace` as the root and `launch` applied.
fn resolve_side(
    snapshot: &PolicySnapshot,
    side: &Side<'_>,
    workspace: &[u8],
    launch: Option<&crate::launch_profile::LaunchProfile>,
    program: Option<&crate::guest_program::GuestProgram>,
) -> Result<PolicySnapshot, String> {
    use crate::policy::{Layer, LayerOrigin, PolicyDelta, ResolveInputs, ScratchRoot};
    let carry = match side {
        Side::Host { carry, .. } | Side::GuestCarried { carry, .. } => Some(*carry),
        Side::GuestLegacy { .. } => None,
    };
    let carried_env: Option<Vec<(String, String)>> = carry.map(|c| c.env.clone());
    let lookup = move |name: &str| {
        if let Some(env) = &carried_env {
            env.iter()
                .find(|(admitted, _)| admitted == name)
                .map(|(_, value)| value.as_bytes().to_vec())
        } else {
            GUEST_ADMITTED_ENVIRONMENT
                .iter()
                .find(|(admitted, _)| *admitted == name)
                .map(|(_, value)| value.as_bytes().to_vec())
        }
    };
    let baseline = crate::profiles::baseline(snapshot.profile, snapshot.platform, &lookup);
    let limits = match side {
        Side::Host { .. } => crate::policy::Ceilings::default(),
        Side::GuestLegacy { wall } => {
            let mut arguments = vec![format!("wall={wall}s")];
            arguments.extend(
                GUEST_LIMIT_ARGUMENTS
                    .iter()
                    .map(|argument| (*argument).to_owned()),
            );
            crate::config::ceilings_from_cli(&arguments).map_err(|error| error.message)?
        }
        Side::GuestCarried { wall, carry, .. } => {
            let mut arguments = vec![format!("wall={wall}s")];
            for item in &carry.limits {
                arguments.push(format!("{}={}", item.key, item.value));
            }
            crate::config::ceilings_from_cli(&arguments).map_err(|error| error.message)?
        }
    };
    let mut delta = PolicyDelta {
        network_allow: if program.is_some() {
            launch.map_or_else(
                || guest_allow_hosts(&snapshot.network),
                |launch| native::additional_hosts(snapshot, launch),
            )
        } else {
            guest_allow_hosts(&snapshot.network)
        },
        limits,
        ..PolicyDelta::default()
    };
    if let Some(carry) = carry {
        delta.deny_read = carry
            .deny_read
            .iter()
            .map(|r| r.as_bytes().to_vec())
            .collect();
        delta.read_only = carry
            .read_only
            .iter()
            .map(|r| r.as_bytes().to_vec())
            .collect();
        if let Some(cov) = &carry.protected_coverage {
            delta.protected_coverage = crate::policy::ProtectedCoverage::parse(cov);
        }
        if let Some(mode) = &carry.workspace_mode {
            delta.workspace_mode = crate::policy::WorkspaceMode::parse(mode);
        }
        if snapshot.profile == ProfileName::Build
            && delta.workspace_mode == Some(crate::policy::WorkspaceMode::Isolated)
        {
            delta.read_write.push(workspace.to_vec());
        }
        if let Some(obs) = &carry.observe {
            delta.observe = match obs.as_str() {
                "on" => Some(crate::records::ObserveMode::On),
                "off" => Some(crate::records::ObserveMode::Off),
                _ => None,
            };
        }
    }
    // The guest jail's §6.2 order: the launch profile's own grants, then
    // the command line.
    let mut layers: Vec<Layer> = match side {
        Side::Host { .. } if program.is_none() => Vec::new(),
        _ => launch
            .and_then(crate::launch_profile::network_layer)
            .into_iter()
            .collect(),
    };
    if delta != PolicyDelta::default() {
        layers.push(Layer {
            origin: LayerOrigin::CommandLine,
            base_dir: Some(workspace.to_vec()),
            delta,
        });
    }
    if let Some(program) = program {
        layers.push(Layer {
            origin: LayerOrigin::ProgramResolution,
            base_dir: None,
            delta: PolicyDelta {
                read_only: vec![program.install_root.as_bytes().to_vec()],
                ..PolicyDelta::default()
            },
        });
    }
    let inputs = ResolveInputs {
        platform: snapshot.platform,
        base_profile: snapshot.profile,
        policy_name: snapshot.profile.as_str().to_owned(),
        baseline,
        workspace: workspace.to_vec(),
        scratch: ScratchRoot::Managed,
        vendor_state: None,
        operator_home: None,
        translation_prefixes: Vec::new(),
        layers,
    };
    let mut resolved = crate::policy::resolve(&inputs).map_err(|error| error.message)?;
    if let Some(launch) = launch {
        resolved = crate::launch_profile::apply(resolved, launch).map_err(|error| error.message)?;
    }
    if let Some(carry) = carry {
        if let Some(cwd) = &carry.cwd {
            resolved.snapshot.roots.cwd = crate::records::NativeString::Text(cwd.clone());
        }
        if let Some(cmds) = &carry.commands {
            resolved.snapshot.commands = crate::commands::Rules {
                deny: cmds.deny.clone(),
                forbid: cmds.forbid.clone(),
            };
        }
    }
    if matches!(
        side,
        Side::Host { attached: true, .. } | Side::GuestCarried { attached: true, .. }
    ) {
        resolved.snapshot.terminal = Some(crate::policy::TerminalMode::Attached);
    }
    Ok(resolved.snapshot)
}

/// The launch profile the guest's generated declaration
/// ([`guest_launch_toml`]) parses to, with the host's credential sources:
/// the vault credentials and nothing else. `None` without credentials: no
/// declaration crosses then.
fn guest_launch_profile(snapshot: &PolicySnapshot) -> Option<crate::launch_profile::LaunchProfile> {
    let launch = snapshot
        .launch
        .as_ref()
        .filter(|launch| !launch.credentials.is_empty())?;
    Some(crate::launch_profile::LaunchProfile {
        name: "vm".to_owned(),
        source: crate::launch_profile::LaunchSource::Bundled,
        bundles: Vec::new(),
        filesystem: crate::config::FilesystemSection::default(),
        jail: snapshot.profile,
        state_var: None,
        home_is_state: false,
        state_subdirs: Vec::new(),
        state: crate::launch_profile::StateKind::Attempt,
        state_discard: Vec::new(),
        environment: Vec::new(),
        credentials: launch
            .credentials
            .iter()
            .filter(|credential| credential.mode == CredentialMode::Vault)
            .cloned()
            .collect(),
        network_allow: Vec::new(),
        program_root: crate::launch_profile::PROGRAM_ROOT_DEFAULT,
        credentials_one_of: Vec::new(),
        hints: BTreeMap::new(),
    })
}

/// The launch group's rule: only vault credentials cross, without
/// executable bindings or refresh, and no vendor-state shape of its own.
fn carried_launch(launch: Option<&LaunchSnapshot>) -> Result<(), NotCarried> {
    let Some(LaunchSnapshot {
        state_var,
        home_is_state,
        state_subdirs,
        credentials,
        state_discard,
    }) = launch
    else {
        return Ok(());
    };
    let declaration = "the guest's generated launch declaration carries vault credentials only";
    carried(
        "launch.state_discard",
        state_discard.is_none(),
        "persistent vendor state stays on the host; the guest's is attempt-private",
    )?;
    carried("launch.state_var", state_var.is_none(), declaration)?;
    carried("launch.home_is_state", !*home_is_state, declaration)?;
    carried(
        "launch.state_subdirs",
        state_subdirs.is_empty(),
        declaration,
    )?;
    for credential in credentials {
        let CredentialDecl {
            vault,
            id,
            source: _,
            dest: _,
            mode,
        } = credential;
        let key = format!("launch.credentials.{id}");
        if *mode != CredentialMode::Vault {
            return Err(NotCarried::new(
                format!("{key}.mode"),
                format!(
                    "credential `{id}` uses staged mode `{}`, which would write the value into \
                     the guest's vendor state; only vault mode crosses (the guest proxy \
                     injects the value, and nothing is staged)",
                    mode.as_str()
                ),
            ));
        }
        let Some(policy) = vault else {
            return Err(NotCarried::new(
                format!("{key}.vault"),
                "a vault credential without its policy",
            ));
        };
        let crate::vault::Policy {
            hosts: _,
            allow_plaintext: _,
            header: _,
            paths: _,
            binaries,
            refresh: _,
            env: _,
        } = policy;
        carried(
            format!("{key}.vault.binaries"),
            binaries.is_empty(),
            "executable bindings pin host files the guest does not have",
        )?;
    }
    Ok(())
}

/// Compares `host` with its carried shape `expected`. Every field is named,
/// so a new snapshot field does not compile until this says whether `--vm`
/// carries it; the first difference is the refusal.
fn compare_carried(host: &PolicySnapshot, expected: &PolicySnapshot) -> Result<(), NotCarried> {
    let PolicySnapshot {
        commands,
        schema,
        profile,
        profile_version,
        platform,
        roots,
        filesystem,
        network,
        limits,
        observation,
        environment,
        launch,
        terminal,
        lifetime_boundary,
    } = host;
    carried(
        "terminal",
        *terminal == expected.terminal,
        "this terminal mode is not carried into the guest",
    )?;
    carried(
        "lifetime_boundary",
        lifetime_boundary.is_none(),
        "the guest's wall is a deadline, not an owner-loss bound",
    )?;
    carried(
        "commands",
        *commands == expected.commands,
        "the guest jail could not carry these command rules",
    )?;
    let Roots {
        workspace,
        scratch,
        vendor_state,
        cwd,
    } = roots;
    carried(
        "roots.workspace",
        *workspace == expected.roots.workspace,
        "the share mounts the workspace root",
    )?;
    carried(
        "roots.scratch",
        *scratch == expected.roots.scratch,
        "the guest jail uses its own managed scratch",
    )?;
    carried(
        "roots.vendor_state",
        *vendor_state == expected.roots.vendor_state,
        "the guest's vendor state is attempt-private; persistent state stays on the host",
    )?;
    carried(
        "roots.cwd",
        *cwd == expected.roots.cwd,
        "only clean workspace-relative working directories cross into the guest",
    )?;
    let FilesystemSnapshot {
        read_write,
        read_only,
        deny_read,
        protected_segments,
        protected_coverage,
        workspace_mode,
    } = filesystem;
    let baseline_only = "only workspace-relative narrowings and baseline roots cross to the guest";
    carried(
        "filesystem.workspace_mode",
        *workspace_mode == expected.filesystem.workspace_mode,
        "this workspace mode is not carried across the VM boundary",
    )?;
    carried(
        "filesystem.deny_read",
        *deny_read == expected.filesystem.deny_read,
        "only workspace-relative --deny-read paths cross into the guest; host paths outside the \
         workspace cannot be enforced inside the guest",
    )?;
    carried(
        "filesystem.read_write",
        *read_write == expected.filesystem.read_write,
        baseline_only,
    )?;
    carried(
        "filesystem.read_only",
        *read_only == expected.filesystem.read_only,
        "only workspace-relative --ro paths and Linux baseline roots cross into the guest",
    )?;
    carried(
        "filesystem.protected_segments",
        *protected_segments == expected.filesystem.protected_segments,
        baseline_only,
    )?;
    carried(
        "filesystem.protected_coverage",
        *protected_coverage == expected.filesystem.protected_coverage,
        "the guest jail carries root_only and existing_and_root protection only",
    )?;
    let NetworkSnapshot {
        mode,
        allow,
        tls_only,
        ruleset,
        translation_prefixes,
    } = network;
    carried(
        "network.mode",
        *mode == expected.network.mode,
        "tool/build run offline and agent runs through the proxy",
    )?;
    let respelled = "the allow set does not re-parse to the same rules in the guest";
    carried("network.allow", *allow == expected.network.allow, respelled)?;
    carried(
        "network.tls_only",
        *tls_only == expected.network.tls_only,
        respelled,
    )?;
    carried(
        "network.ruleset",
        *ruleset == expected.network.ruleset,
        respelled,
    )?;
    carried(
        "network.translation_prefixes",
        *translation_prefixes == expected.network.translation_prefixes,
        "the guest's host manifest configures no NAT64 prefixes",
    )?;
    carried_limits(*profile, *platform, limits)?;
    let ObservationSnapshot {
        learning,
        mode: observe,
        evidence,
    } = observation;
    let observed = "the guest jail carries strict observation mode (on/off) without learning";
    carried(
        "observation.learning",
        *learning == expected.observation.learning,
        observed,
    )?;
    carried(
        "observation.mode",
        *observe == expected.observation.mode,
        observed,
    )?;
    carried(
        "observation.evidence",
        *evidence == expected.observation.evidence,
        observed,
    )?;
    let EnvironmentSnapshot {
        inherit_host,
        bindings,
    } = environment;
    carried(
        "environment.inherit_host",
        *inherit_host == expected.environment.inherit_host,
        "the guest jail's environment is contained",
    )?;
    if *bindings != expected.environment.bindings {
        let theirs: BTreeSet<_> = expected.environment.bindings.iter().collect();
        let names: BTreeSet<&str> = bindings
            .iter()
            .collect::<BTreeSet<_>>()
            .symmetric_difference(&theirs)
            .map(|binding| binding.name.as_str())
            .collect();
        return Err(NotCarried::new(
            "environment.bindings",
            format!(
                "the guest jail's environment differs at {}: it admits contained variables \
                 (LANG, TERM, TZ) only and carries no extra launch-profile environment bindings",
                names.into_iter().collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    carried(
        "launch",
        *launch == expected.launch,
        "the guest's generated launch declaration resolves differently",
    )?;
    let fixed = "fixed by the carried inputs";
    carried("schema", *schema == expected.schema, fixed)?;
    carried("profile", *profile == expected.profile, fixed)?;
    carried(
        "profile_version",
        *profile_version == expected.profile_version,
        fixed,
    )?;
    carried("platform", *platform == expected.platform, fixed)?;
    Ok(())
}

/// The ceiling the legacy guest controller adds for `key`, if it adds one.
fn guest_fixed_limit(key: LimitKey) -> Option<u64> {
    GUEST_FIXED_LIMITS
        .iter()
        .find(|(fixed, _)| *fixed == key)
        .map(|(_, value)| *value)
}

/// Phase 3 limits rule: `wall` is 1..=[`protocol::WALL_MAX`] whole seconds,
/// and every additional ceiling must parse in `ukai-jail`'s limit grammar
/// (carried to the guest via `PolicyCarry.limits` unless it equals the
/// profile's baseline preferred ceiling).
fn carried_limits(
    _profile: ProfileName,
    _platform: Os,
    limits: &LimitsSnapshot,
) -> Result<(), NotCarried> {
    let LimitsSnapshot {
        wall,
        pids,
        mem,
        swap,
        storage,
        inodes,
        cpu,
    } = limits;
    wall_seconds(wall.as_ref()).map_err(|detail| NotCarried::new("limits.wall", detail))?;
    for (key, ceiling) in [
        (LimitKey::Pids, pids),
        (LimitKey::Mem, mem),
        (LimitKey::Swap, swap),
        (LimitKey::Storage, storage),
        (LimitKey::Inodes, inodes),
        (LimitKey::Cpu, cpu),
    ] {
        let Some(ceiling) = ceiling else { continue };
        let field = format!("limits.{}", key.as_str());
        crate::config::parse_limit_value(&field, key, &ceiling.value).map_err(|_| {
            NotCarried::new(field, format!("`{}` is not a valid limit", ceiling.value))
        })?;
    }
    Ok(())
}

/// Legacy limits rule for 2026-11-15 guests lacking `POLICY_CARRY_CONTRACT`:
/// the guest adds fixed pids=64, mem=512MiB and swap=0 and applies nothing else.
fn carried_limits_legacy(limits: &LimitsSnapshot) -> Result<(), NotCarried> {
    let LimitsSnapshot {
        wall,
        pids,
        mem,
        swap,
        storage,
        inodes,
        cpu,
    } = limits;
    wall_seconds(wall.as_ref()).map_err(|detail| NotCarried::new("limits.wall", detail))?;
    for (key, ceiling) in [
        (LimitKey::Pids, pids),
        (LimitKey::Mem, mem),
        (LimitKey::Swap, swap),
    ] {
        let Some(ceiling) = ceiling else { continue };
        let field = format!("limits.{}", key.as_str());
        let guest = guest_fixed_limit(key).unwrap_or_default();
        let Some(requested) = parse_size(&ceiling.value) else {
            return Err(NotCarried::new(
                field,
                format!("`{}` is not a number", ceiling.value),
            ));
        };
        if ceiling.required && requested != guest {
            return Err(NotCarried::new(
                field,
                format!(
                    "the guest applies {}={guest}, so the required {requested} would not be \
                     applied as asked",
                    key.as_str()
                ),
            ));
        }
        if guest > requested {
            return Err(NotCarried::new(
                field,
                format!(
                    "the guest applies {}={guest}, looser than the {requested} the policy asks for",
                    key.as_str()
                ),
            ));
        }
    }
    for (key, ceiling) in [
        (LimitKey::Storage, storage),
        (LimitKey::Inodes, inodes),
        (LimitKey::Cpu, cpu),
    ] {
        carried(
            format!("limits.{}", key.as_str()),
            ceiling.is_none(),
            format!("the guest jail applies no {} ceiling", key.as_str()),
        )?;
    }
    Ok(())
}

/// The guest wall in whole seconds, 1..=[`protocol::WALL_MAX`], from the
/// policy's ceiling (milliseconds): the guest grammar takes nothing else.
fn wall_seconds(wall: Option<&LimitCeiling>) -> Result<u32, String> {
    let wall_ms: u64 = wall
        .and_then(|wall| wall.value.parse().ok())
        .ok_or_else(|| {
            "the policy sets no wall ceiling; the guest grammar needs one \
             (`--limit wall=<seconds>s`)"
                .to_owned()
        })?;
    let seconds = wall_ms / 1000;
    if !wall_ms.is_multiple_of(1000) || seconds == 0 || seconds > u64::from(protocol::WALL_MAX) {
        return Err(format!(
            "the guest grammar takes a wall of 1..={} whole seconds, the policy asks for \
             {wall_ms}ms; set an explicit whole-second ceiling (`--limit wall=<seconds>s`)",
            protocol::WALL_MAX
        ));
    }
    u32::try_from(seconds).map_err(|_| format!("{seconds}s is not a guest wall"))
}

/// [`wall_seconds`] of the snapshot, as the prepare-time refusal.
fn guest_wall(snapshot: &PolicySnapshot) -> Result<u32, JailError> {
    wall_seconds(snapshot.limits.wall.as_ref()).map_err(|detail| refused(format!("--vm: {detail}")))
}

/// The allow rules as they cross to the guest, one `--allow-host` each, in
/// the snapshot's order: the canonical rule, or for a TLS-only rule (every
/// grant of it omitted its port, so `tls_only` lists it) the rule without its
/// `:443`, so the guest's grammar records it TLS-only too. The canonical
/// spelling alone would admit plaintext HTTP in the guest (network-rules.md,
/// audit 2026-10-08 L21). [`not_carried`] re-resolves exactly these
/// spellings, so one that parses differently refuses before anything
/// crosses.
fn guest_allow_hosts(network: &NetworkSnapshot) -> Vec<String> {
    network
        .allow
        .iter()
        .map(|rule| {
            if network.tls_only.contains(rule) {
                rule.strip_suffix(":443").unwrap_or(rule).to_owned()
            } else {
                rule.clone()
            }
        })
        .collect()
}

/// The prepare-time form of [`policy_refusal`]: the same rule, refused with
/// its full message, before any connection or boot.
fn validate_policy(snapshot: &PolicySnapshot) -> Result<(), JailError> {
    match policy_refusal(snapshot) {
        Some((_, message)) => Err(refused(message)),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Decision D3: the vault hand-off
// ---------------------------------------------------------------------------

/// Validates and collects the supervisor-staged vault secrets for the
/// macOS host-side vault proxy. Raw secret values are never copied or encoded
/// for wire transport; `refresh` policies are supported directly on the host.
fn host_vault_secrets(
    plan: &PreparedPlan,
) -> Result<Vec<std::sync::Arc<crate::vault::Secret>>, JailError> {
    let staged: &[std::sync::Arc<crate::vault::Secret>] = plan
        .launch
        .as_ref()
        .map_or(&[], |handoff| handoff.vault.as_slice());
    if plan
        .launch
        .as_ref()
        .is_some_and(|handoff| !handoff.binds.is_empty())
    {
        return Err(refused(
            "--vm: the supervisor staged read-only credential binds, which never cross to \
             the guest",
        ));
    }
    let Some(launch) = plan
        .request
        .snapshot
        .launch
        .as_ref()
        .filter(|launch| !launch.credentials.is_empty())
    else {
        if let Some(secret) = staged.first() {
            return Err(invalid(format!(
                "--vm: vault secret `{}` was staged for a policy that declares no credentials",
                secret.id
            )));
        }
        return Ok(Vec::new());
    };
    let mut secrets = Vec::with_capacity(launch.credentials.len());
    for credential in &launch.credentials {
        let secret = staged
            .iter()
            .find(|secret| secret.id == credential.id)
            .ok_or_else(|| {
                refused(format!(
                    "--vm: vault credential `{}` has no value the supervisor staged; the VM \
                     tier reads no credential source itself",
                    credential.id
                ))
            })?;
        secrets.push(secret.clone());
    }
    if let Some(extra) = staged.iter().find(|secret| {
        !launch
            .credentials
            .iter()
            .any(|credential| credential.id == secret.id)
    }) {
        return Err(invalid(format!(
            "--vm: vault secret `{}` was staged but the policy does not declare it",
            extra.id
        )));
    }
    Ok(secrets)
}

/// The vaulted launch of one `--vm` attempt (decision D3): the guest's launch
/// declaration, generated from the snapshot's `launch` group
/// ([`guest_launch_toml`]), and each value from the secret the supervisor
/// staged and validated for it (`PreparedPlan::launch`: a private,
/// no-follow source outside every child-writable grant). Nothing is read
/// from disk here, and every refusal comes before any connection or boot.
fn vault_launch(plan: &PreparedPlan) -> Result<VaultLaunch, JailError> {
    let staged: &[std::sync::Arc<crate::vault::Secret>] = plan
        .launch
        .as_ref()
        .map_or(&[], |handoff| handoff.vault.as_slice());
    if plan
        .launch
        .as_ref()
        .is_some_and(|handoff| !handoff.binds.is_empty())
    {
        return Err(refused(
            "--vm: the supervisor staged read-only credential binds, which never cross to \
             the guest",
        ));
    }
    let Some(launch) = plan
        .request
        .snapshot
        .launch
        .as_ref()
        .filter(|launch| !launch.credentials.is_empty())
    else {
        if let Some(secret) = staged.first() {
            return Err(invalid(format!(
                "--vm: vault secret `{}` was staged for a policy that declares no credentials",
                secret.id
            )));
        }
        return Ok(VaultLaunch::default());
    };
    let name = plan
        .launch_name
        .as_deref()
        .filter(|name| crate::launch_profile::valid_name(name))
        .ok_or_else(|| {
            invalid("--vm: the policy declares credentials without a valid launch profile name")
        })?;
    let (toml, parsed) = guest_launch_toml(name, plan.request.snapshot.profile, launch)?;
    let mut secrets = Vec::with_capacity(launch.credentials.len());
    for credential in &launch.credentials {
        let secret = staged
            .iter()
            .find(|secret| secret.id == credential.id)
            .ok_or_else(|| {
                refused(format!(
                    "--vm: vault credential `{}` has no value the supervisor staged; the VM \
                     tier reads no credential source itself",
                    credential.id
                ))
            })?;
        let (values, complete) = secret.loaded_values();
        secrets.push(protocol::SecretEntry {
            id: credential.id.clone(),
            data: protocol::encode_data(the_staged_value(&credential.id, &values, complete)?),
        });
    }
    if let Some(extra) = staged.iter().find(|secret| {
        !launch
            .credentials
            .iter()
            .any(|credential| credential.id == secret.id)
    }) {
        return Err(invalid(format!(
            "--vm: vault secret `{}` was staged but the policy does not declare it",
            extra.id
        )));
    }
    Ok(VaultLaunch {
        declaration: Some(protocol::LaunchDeclaration {
            name: name.to_owned(),
            toml,
        }),
        parsed: Some(parsed),
        secrets,
    })
}

/// What [`vault_launch`] hands the guest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VaultLaunch {
    /// The generated declaration; `None` without credentials.
    declaration: Option<protocol::LaunchDeclaration>,
    /// The declaration as the guest jail's loader reads it.
    parsed: Option<crate::launch_profile::LaunchProfile>,
    /// One staged value per declared credential, in declaration order.
    secrets: Vec<protocol::SecretEntry>,
}

/// The one value a staged secret crossed with: exactly one loaded value,
/// and the record of loaded values complete. A secret that re-read a
/// changed source, or forgot what it loaded, has no single value the
/// attempt was staged with.
fn the_staged_value<'a>(
    id: &str,
    values: &'a [zeroize::Zeroizing<Vec<u8>>],
    complete: bool,
) -> Result<&'a [u8], JailError> {
    match (values, complete) {
        ([value], true) => Ok(value.as_slice()),
        _ => Err(refused(format!(
            "--vm: vault credential `{id}` holds {} loaded values{}; exactly the one staged \
             value crosses",
            values.len(),
            if complete { "" } else { " and forgot some" }
        ))),
    }
}

/// The guest's launch declaration for `launch` (decision D3): `name`, the
/// guest profile, and each vault credential with its policy and its source
/// at the guest's tmpfs staging path ([`GUEST_CREDENTIAL_ROOT`]), in the
/// grammar the guest jail's loader parses. The text is parsed back with that
/// same loader before it is sent and must reproduce the snapshot's credential
/// declarations exactly, but for the source.
fn guest_launch_toml(
    name: &str,
    profile: ProfileName,
    launch: &LaunchSnapshot,
) -> Result<(String, crate::launch_profile::LaunchProfile), JailError> {
    #[derive(serde::Serialize)]
    struct File<'a> {
        name: &'a str,
        jail: &'a str,
        credentials: BTreeMap<&'a str, Credential<'a>>,
    }
    #[derive(serde::Serialize)]
    struct Credential<'a> {
        mode: &'static str,
        source: String,
        hosts: &'a [String],
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        allow_plaintext: bool,
        #[serde(skip_serializing_if = "no_paths")]
        paths: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        env: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        header: Option<Header<'a>>,
    }
    #[derive(serde::Serialize)]
    struct Header<'a> {
        name: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        prefix: Option<&'a str>,
    }
    fn no_paths(paths: &&[String]) -> bool {
        paths.is_empty()
    }
    let refuse = |what: String| {
        refused(format!(
            "--vm: the guest launch declaration cannot carry {what}"
        ))
    };
    let staged_source = |id: &str| format!("{GUEST_CREDENTIAL_ROOT}/{id}");
    let mut credentials = BTreeMap::new();
    for credential in &launch.credentials {
        let Some(policy) = credential
            .vault
            .as_ref()
            .filter(|_| credential.mode == CredentialMode::Vault)
        else {
            return Err(refuse(format!(
                "the {} credential `{}`",
                credential.mode.as_str(),
                credential.id
            )));
        };
        let crate::vault::Policy {
            hosts,
            allow_plaintext,
            header,
            paths,
            binaries,
            refresh,
            env,
        } = policy;
        if !binaries.is_empty() || refresh.is_some() {
            return Err(refuse(format!(
                "the executable bindings or refresh of `{}`",
                credential.id
            )));
        }
        credentials.insert(
            credential.id.as_str(),
            Credential {
                mode: CredentialMode::Vault.as_str(),
                source: staged_source(&credential.id),
                hosts,
                allow_plaintext: *allow_plaintext,
                paths,
                env: env.as_deref(),
                header: header.as_ref().map(|header| Header {
                    name: &header.name,
                    prefix: header.prefix.as_deref(),
                }),
            },
        );
    }
    let text = toml::to_string(&File {
        name,
        jail: profile.as_str(),
        credentials,
    })
    .map_err(|error| refuse(format!("its credentials ({error})")))?;
    // The guest jail's loader is this one: what it reads back must be what
    // the snapshot declares, but for the staged source.
    let parsed = crate::launch_profile::parse(
        &text,
        name,
        crate::launch_profile::LaunchSource::Bundled,
        None,
    )
    .map_err(|error| refuse(format!("a declaration its loader accepts ({error})")))?;
    let declared: Vec<CredentialDecl> = launch
        .credentials
        .iter()
        .map(|credential| CredentialDecl {
            source: crate::records::NativeString::Text(staged_source(&credential.id)),
            ..credential.clone()
        })
        .collect();
    if parsed.credentials != declared
        || parsed.jail != profile
        || parsed.state_var.is_some()
        || parsed.home_is_state
        || !parsed.state_subdirs.is_empty()
        || !parsed.environment.is_empty()
        || !parsed.network_allow.is_empty()
    {
        return Err(refuse(
            "the snapshot's credentials exactly: its loader reads the generated text back \
             differently"
                .to_owned(),
        ));
    }
    Ok((text, parsed))
}

/// Parses a size or count ceiling ("64", "256", "512MiB", "1g", "0") to its
/// plain number; `None` when the spelling is not one.
fn parse_size(value: &str) -> Option<u64> {
    let text = value.trim();
    let split = text
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number.trim().parse().ok()?;
    let multiplier = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return None,
    };
    number.checked_mul(multiplier)
}

fn duplicate_output(fd: libc::c_int) -> Result<std::fs::File, JailError> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: fcntl duplicates the caller's output before the supervisor redirects it.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(transport(std::io::Error::last_os_error()));
    }
    // SAFETY: the duplicate is newly owned.
    Ok(unsafe { std::fs::File::from_raw_fd(copy) })
}

fn verify_ready(ready: &ReadyFrame, manifest: &image::ImageManifest) -> Result<(), JailError> {
    if ready.boot_id.is_empty()
        || ready.disk_sha256 != manifest.disk_sha256
        || ready.helper_sha256 != manifest.helper_sha256
        || ready.custodian_sha256 != manifest.custodian_sha256
        || ready.seed_sha256 != manifest.seed_sha256
        || ready.vsock_port != 1024
    {
        return Err(refused(
            "--vm: ready does not match the host-verified installation",
        ));
    }
    Ok(())
}

fn verify_applied_limits(
    receipt: &Value,
    expected: &crate::policy::LimitsSnapshot,
) -> Result<(), String> {
    let rows: Vec<AppliedLimit> = serde_json::from_value(
        receipt
            .pointer("/applied/limits")
            .cloned()
            .ok_or("missing applied limits")?,
    )
    .map_err(|e| e.to_string())?;
    let expected = serde_json::to_value(expected).map_err(|e| e.to_string())?;
    let expected = expected.as_object().ok_or("invalid expected limits")?;
    if rows.is_empty() {
        return Err("the guest receipt reports no applied limits".to_owned());
    }
    // Subset with preferred semantics: a REQUIRED ceiling must be applied
    // with the requested value (wall). A PREFERRED ceiling is satisfied by
    // a guest row at least as strict (the tool baseline's pids=256 against
    // the guest's applied 64), matching how macOS records a preferred
    // ceiling the platform cannot apply exactly. The guest's additional
    // fixed limits are more enforcement, never less.
    for (key, ceiling) in expected.iter().filter(|(_, v)| !v.is_null()) {
        let required = ceiling["required"].as_bool().unwrap_or(false);
        let value = ceiling["value"].as_str().unwrap_or_default();
        let matching: Vec<_> = rows.iter().filter(|row| &row.key == key).collect();
        if matching.len() != 1 || !matching[0].applied {
            return Err(format!("guest did not apply the requested {key} ceiling"));
        }
        let row = &matching[0];
        if required {
            let same = row.requested == value
                || parse_size(&row.requested)
                    .zip(parse_size(value))
                    .is_some_and(|(a, b)| a == b);
            if !same {
                return Err(format!(
                    "guest applied {key}={}; the required ceiling is {value}",
                    row.requested
                ));
            }
        } else {
            let stricter = parse_size(&row.requested)
                .zip(parse_size(value))
                .is_some_and(|(applied, requested)| applied <= requested);
            if !stricter {
                return Err(format!(
                    "guest applied {key}={}, looser than the preferred {value}",
                    row.requested
                ));
            }
        }
    }
    Ok(())
}

/// The facts the verified guest receipt reports the guest jail applied, in
/// the host receipt's own types (decision D5), with the native details that
/// name the guest receipt they came from. A receipt whose groups do not read
/// as those types is refused like any other unverifiable one.
fn guest_facts(receipt: &Value, sha256: &str) -> Result<GuestFacts, String> {
    fn group<T: serde::de::DeserializeOwned>(receipt: &Value, pointer: &str) -> Result<T, String> {
        let value = receipt
            .pointer(pointer)
            .cloned()
            .ok_or_else(|| format!("the guest receipt has no {pointer}"))?;
        serde_json::from_value(value)
            .map_err(|error| format!("the guest receipt's {pointer} does not read: {error}"))
    }
    let mut details = serde_json::Map::new();
    details.insert(
        "guest_receipt".to_owned(),
        Value::String("evidence/jail.json".to_owned()),
    );
    details.insert(
        "guest_receipt_sha256".to_owned(),
        Value::String(format!("sha256:{sha256}")),
    );
    details.insert(
        "guest_carried".to_owned(),
        Value::from(GuestFacts::CARRIED.to_vec()),
    );
    Ok(GuestFacts {
        kernel: group(receipt, "/platform/kernel")?,
        arch: group(receipt, "/platform/arch")?,
        exec_observed: group(receipt, "/exec_observed")?,
        applied: group(receipt, "/applied")?,
        observer: group(receipt, "/observer")?,
        coverage: group(receipt, "/coverage")?,
        outcome: group(receipt, "/outcome")?,
        details,
    })
}

fn expect_ready(
    connection: &mut control::AttemptConnection,
    deadline: ContinuousDeadline,
) -> Result<ReadyFrame, JailError> {
    // The service binds its sockets before the guest finishes booting, so
    // the first frame can legally wait out a cold boot (measured 30-90s on
    // the qualified image); every later exchange stays on the short
    // handshake budget. Both are bounded by what is left of the attempt's
    // preparation budget (decision D4).
    match connection
        .next_frame_within(SERVE_TIMEOUT.min(deadline.remaining()))
        .map_err(transport)?
    {
        control::Within::Frame(protocol::FromVm::Ready {
            schema,
            boot_id,
            disk_sha256,
            helper_sha256,
            custodian_sha256,
            seed_sha256,
            vsock_port,
            guest_contracts,
            guest_program_catalog_sha256,
        }) => {
            if schema != protocol::SCHEMA_ATTEMPT {
                return Err(refused(format!(
                    "--vm: the attempt socket speaks {schema}, not {}",
                    protocol::SCHEMA_ATTEMPT
                )));
            }
            Ok(ReadyFrame {
                boot_id,
                disk_sha256,
                helper_sha256,
                custodian_sha256,
                seed_sha256,
                vsock_port,
                guest_contracts,
                guest_program_catalog_sha256,
            })
        }
        control::Within::Frame(protocol::FromVm::Error { message }) => {
            Err(refused(format!("--vm: {message}")))
        }
        control::Within::Frame(other) => Err(refused(format!(
            "--vm: the attempt socket opened with {other:?}, not `ready`"
        ))),
        control::Within::Idle => Err(refused(
            "--vm: the guest did not finish booting before the budget; try again",
        )),
        control::Within::End => Err(refused("--vm: the attempt socket closed before `ready`")),
    }
}

/// The guest's acceptance of the staging: its kernel, once it acknowledged
/// exactly the secrets `sent`, each staged where the generated declaration
/// names its source ([`GUEST_CREDENTIAL_ROOT`]); a missing, extra or
/// misplaced one is refused before the release.
fn expect_prepared(
    connection: &mut control::AttemptConnection,
    deadline: ContinuousDeadline,
    sources: &[(String, String)],
) -> Result<String, JailError> {
    match connection
        .next_frame_within(control::HANDSHAKE_TIMEOUT.min(deadline.remaining()))
        .map_err(transport)?
    {
        control::Within::Frame(protocol::FromVm::Prepared {
            kernel,
            staged_secrets,
        }) => {
            let mut acknowledged = staged_secrets;
            acknowledged.sort();
            let mut expected = sources.to_vec();
            expected.sort();
            if acknowledged != expected {
                return Err(refused(format!(
                    "--vm: the guest acknowledged the staged secrets {:?}, not the {} sent \
                     at the declaration's sources",
                    acknowledged
                        .iter()
                        .map(|(id, path)| format!("{id} at {path}"))
                        .collect::<Vec<_>>(),
                    sources.len()
                )));
            }
            Ok(kernel)
        }
        control::Within::Frame(protocol::FromVm::Error { message }) => {
            Err(refused(format!("--vm: {message}")))
        }
        control::Within::Frame(other) => Err(refused(format!(
            "--vm: the guest answered staging with {other:?}, not `prepared`"
        ))),
        control::Within::Idle => Err(refused(
            "--vm: the guest did not accept the staging within the preparation budget",
        )),
        control::Within::End => Err(refused(
            "--vm: the attempt connection ended before the guest accepted the staging",
        )),
    }
}

impl PreparedExecution for VmExecution {
    fn boundary(&self) -> BoundaryIdentity {
        // Requested guest mechanism, not a host-kernel observation: the
        // receipt below is the guest's own Linux receipt, digest- and
        // binding-verified on the host, and the boundary says what it is:
        // guest-reported, host-verified consistency.
        BoundaryIdentity {
            boundary: BoundaryKind::PidNamespace,
            verification_scope: VerificationScope::AttemptTree,
            native: Some(NativeLifetime {
                os: Os::Linux,
                details: {
                    let mut details = serde_json::Map::new();
                    details.insert(
                        "evidence_origin".to_owned(),
                        Value::String("guest_reported; host verifies consistency only".to_owned()),
                    );
                    details.insert("vm_boot_id".to_owned(), Value::String(self.boot_id.clone()));
                    details.insert(
                        "disk_sha256".to_owned(),
                        Value::String(self.image.disk_sha256.clone()),
                    );
                    details.insert("vsock_port".to_owned(), Value::from(self.vsock_port));
                    details.insert(
                        "transport".to_owned(),
                        Value::String(record::SCHEMA_TRANSPORT.to_owned()),
                    );
                    details.insert(
                        "workspace_share".to_owned(),
                        Value::String(if self.isolated {
                            "live-virtio-fs-ro+guest-overlayfs".to_owned()
                        } else {
                            "live-virtio-fs".to_owned()
                        }),
                    );
                    if self.host_proxy.is_some() {
                        details.insert(
                            "egress_proxy".to_owned(),
                            Value::String("macos-host-proxy+vsock-1025".to_owned()),
                        );
                    }
                    details.insert(
                        "share_measurements".to_owned(),
                        Value::String(
                            "docs/benchmarks/jail/results/macos-vm-share-2026-11-02/README.md"
                                .to_owned(),
                        ),
                    );
                    details
                },
            }),
            process: None,
            backend: Some("ukai-vm".to_owned()),
            backend_version: None,
        }
    }

    fn release(self: Box<Self>) -> Result<Box<dyn RunningExecution>, Box<ReleaseFailure>> {
        let mut execution = *self;
        let fail = |error: JailError| {
            // The lease is end-of-file (§6): dropping the connection is the
            // cancellation. No tree fact is claimed without the guest's own
            // verification, so a refused run records `tree_unknown`.
            Box::new(ReleaseFailure {
                error,
                teardown: Some(Teardown { tree: None }),
            })
        };
        if let Some(lease) = &execution.vault_lease
            && lease.check().is_err()
        {
            return Err(fail(refused(
                "--vm: the staged credential source changed before release",
            )));
        }
        if let Err(error) = execution.connection.send(&protocol::ToVm::Run) {
            return Err(fail(transport(error)));
        }
        let revocation = if let Some(lease) = &execution.vault_lease {
            Some(
                revocation::Watch::start(&execution.connection, lease.clone())
                    .map_err(|reason| fail(refused(reason)))?,
            )
        } else {
            None
        };
        let supervisor_pid = match execution
            .connection
            .next_frame_within(control::HANDSHAKE_TIMEOUT)
        {
            Ok(control::Within::Frame(protocol::FromVm::Released { supervisor_pid })) => {
                supervisor_pid
            }
            Ok(control::Within::Frame(protocol::FromVm::Error { message })) => {
                return Err(fail(refused(format!("--vm: {message}"))));
            }
            Ok(control::Within::Frame(other)) => {
                return Err(fail(refused(format!(
                    "--vm: the guest answered the release with {other:?}, not `released`"
                ))));
            }
            Ok(_) => {
                return Err(fail(refused("--vm: the connection ended at the release")));
            }
            Err(error) => {
                return Err(fail(transport(error)));
            }
        };
        if let Some(watch) = &revocation {
            watch.check().map_err(|reason| fail(refused(reason)))?;
        }
        let pty_session = if execution.pty.is_some()
            // SAFETY: `isatty` reads descriptor state without mutating it.
            && unsafe { libc::isatty(libc::STDIN_FILENO) } == 1
        {
            pty::HostPtySession::enter(libc::STDIN_FILENO).ok()
        } else {
            None
        };
        Ok(Box::new(VmRunning {
            inner: execution,
            supervisor_pid,
            receipt: None,
            receipt_binding: None,
            sampling_exports: 0,
            sampling_export_error: None,
            guest: None,
            stop: None,
            termination_deadline: None,
            wall_reported: false,
            finished: false,
            failed: false,
            revocation,
            pty_session,
            pty_stdin_eof: false,
        }))
    }

    fn abort(mut self: Box<Self>) -> Result<Teardown, JailError> {
        if let Some(hp) = &mut self.host_proxy {
            let _ = hp.stop();
        }
        drop(self.connection);
        Ok(Teardown { tree: None })
    }
}

/// The released attempt: the guest jail runs, and this side relays.
struct VmRunning {
    inner: VmExecution,
    /// The controller process from Released, never the receipt workload PID.
    supervisor_pid: u32,
    receipt: Option<Value>,
    receipt_binding: Option<protocol::ReceiptBinding>,
    sampling_exports: usize,
    sampling_export_error: Option<&'static str>,
    /// What the verified guest receipt reports the guest jail applied, for
    /// the host receipt to mirror (decision D5).
    guest: Option<GuestFacts>,
    /// The guest controller's own stop of the attempt, once `done` carried
    /// one that found nothing the guest jail left behind (decision D6).
    stop: Option<protocol::GuestStop>,
    /// The first stop replaces the execution wall with one bounded drain.
    /// Repeated stop requests must not extend it or prevent reading EOF.
    termination_deadline: Option<Instant>,
    wall_reported: bool,
    finished: bool,
    failed: bool,
    revocation: Option<revocation::Watch>,
    /// Active raw-mode host PTY guard; restores `termios` cleanly on drop.
    pty_session: Option<pty::HostPtySession>,
    /// Set once host stdin returns EOF so `poll()` never busy-spins on it.
    pty_stdin_eof: bool,
}

/// The cgroup the guest controller creates for each attempt
/// (`guest.py` `prepare_attempt_cgroup`), as `ukai-attempts.slice/attempt-<n>`.
const GUEST_ATTEMPT_CGROUP: &str = "ukai-attempts.slice/attempt-";

/// The guest controller's stop that `done` carried (decision D6), accepted
/// only when it covered the attempt's own cgroup and found nothing the guest
/// jail left behind. It ran outside the guest jail, after the jail exited and
/// verified its own tree, so a boundary still populated or a live process of
/// the workload account then contradicts the receipt's `tree_empty`; a
/// `done` without one, or a stop that covered no attempt cgroup, leaves that
/// claim unchecked. Either way the host settles nothing as clean.
fn checked_guest_stop(stop: Option<protocol::GuestStop>) -> Result<protocol::GuestStop, String> {
    let stop = stop.ok_or(
        "the guest reported `done` without its own stop of the attempt, so the guest jail's \
         tree_empty has no check outside the jail",
    )?;
    let covered_the_attempt = stop.boundaries.iter().any(|boundary| {
        boundary
            .strip_prefix(GUEST_ATTEMPT_CGROUP)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    if !covered_the_attempt {
        return Err(format!(
            "the guest controller's own stop covered no attempt cgroup \
             ({GUEST_ATTEMPT_CGROUP}<n>), so it checked nothing the guest jail ran in: the \
             guest receipt's tree_empty has no check outside the jail"
        ));
    }
    if let Some(survivors) = stop.survivors() {
        return Err(format!(
            "the guest controller's own stop found what the guest jail left behind \
             ({survivors}): the guest receipt's tree_empty is contradicted"
        ));
    }
    Ok(stop)
}

impl VmRunning {
    /// Writes one exported file beneath the attempt directory, never
    /// following a link: the guest names the path, so every component is
    /// descended through directory descriptors (`openat`, `O_NOFOLLOW`), the
    /// way the preview's launcher did.
    fn export(
        &self,
        group: &str,
        relative: &str,
        executable: bool,
        payload: &[u8],
    ) -> Result<(), JailError> {
        if group == "overlay" {
            return self.export_overlay(relative, executable, payload);
        }
        if group != "workspace" && group != "evidence" {
            return Err(refused(format!(
                "--vm: the guest exported unknown group `{group}`"
            )));
        }
        let root = self.inner.attempt_dir.join(group);
        Self::export_under(&root, relative, executable, payload)
    }

    /// Exports `--isolate` overlay artifacts from the Linux guest into the
    /// macOS host attempt directory so `ukai-jail diff` / `apply` / `discard`
    /// operate natively on macOS.
    fn export_overlay(
        &self,
        relative: &str,
        executable: bool,
        payload: &[u8],
    ) -> Result<(), JailError> {
        if !self.inner.isolated {
            return Err(refused(
                "--vm: unexpected overlay export for a non-isolated attempt",
            ));
        }
        if relative == crate::overlay::OVERLAY_MANIFEST_NAME {
            let mut manifest: crate::overlay::OverlayManifest = serde_json::from_slice(payload)
                .map_err(|error| {
                    refused(format!("--vm: guest overlay.json failed to parse: {error}"))
                })?;
            if manifest.schema != crate::overlay::SCHEMA_OVERLAY {
                return Err(refused(format!(
                    "--vm: guest overlay.json has unexpected schema `{}`",
                    manifest.schema
                )));
            }
            manifest.attempt_id = self.inner.attempt_id.clone();
            manifest.workspace = self.inner.workspace.display().to_string();
            let rewritten = serde_json::to_vec_pretty(&manifest).map_err(|error| {
                refused(format!(
                    "--vm: overlay.json could not be serialized: {error}"
                ))
            })?;
            return Self::export_under(
                &self.inner.attempt_dir,
                crate::overlay::OVERLAY_MANIFEST_NAME,
                false,
                &rewritten,
            );
        }
        if relative == crate::overlay::OVERLAY_PATCH_NAME {
            return Self::export_under(
                &self.inner.attempt_dir,
                crate::overlay::OVERLAY_PATCH_NAME,
                false,
                payload,
            );
        }
        if relative.starts_with("upper/") {
            let overlay_root = self
                .inner
                .attempt_dir
                .join(crate::overlay::OVERLAY_DIR_NAME);
            if !overlay_root.exists() {
                std::fs::create_dir(&overlay_root).map_err(transport)?;
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(&overlay_root, std::fs::Permissions::from_mode(0o700));
            }
            return Self::export_under(&overlay_root, relative, executable, payload);
        }
        Err(refused(format!(
            "--vm: invalid overlay export path `{relative}`"
        )))
    }

    fn export_under(
        root: &Path,
        relative: &str,
        executable: bool,
        payload: &[u8],
    ) -> Result<(), JailError> {
        use std::ffi::CString;
        use std::os::fd::FromRawFd as _;
        if relative.is_empty()
            || relative.starts_with('/')
            || relative
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(refused(format!(
                "--vm: the guest exported an invalid path `{relative}`"
            )));
        }
        let name =
            |part: &str| CString::new(part).map_err(|_| refused("--vm: an export path held a NUL"));
        let open_dir = |path: &Path| {
            let text = CString::new(path.as_os_str().as_encoded_bytes())
                .map_err(|_| refused("--vm: the attempt directory path held a NUL"))?;
            // SAFETY: `open` with a NUL-terminated path; the flags ask for a
            // directory that is not a link, and the descriptor is owned from
            // here on.
            let fd = unsafe {
                libc::open(
                    text.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(refused(format!(
                    "--vm: {} is unreadable: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `fd` is a freshly opened, owned descriptor.
            Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
        };
        let mut directory = open_dir(root)?;
        let parts: Vec<&str> = relative.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            let part = name(part)?;
            // SAFETY: `mkdirat` reads the NUL-terminated name and writes
            // nothing the caller does not own.
            let created = unsafe { libc::mkdirat(directory.as_raw_fd(), part.as_ptr(), 0o700) };
            if created != 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(refused(format!(
                    "--vm: `{relative}` cannot be created: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `openat` with a NUL-terminated name on the owned
            // descriptor; `O_NOFOLLOW` refuses a planted link.
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    part.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(refused(format!(
                    "--vm: `{relative}` cannot be descended: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `fd` is a freshly opened, owned descriptor.
            directory = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        }
        let last = name(parts[parts.len() - 1])?;
        // SAFETY: `openat` with a NUL-terminated name; the flags create the
        // file exclusively, refuse a link, and keep it private.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                last.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(refused(format!(
                "--vm: `{relative}` cannot be written: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `fd` is a freshly created, owned descriptor.
        let file = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let mut written = 0_usize;
        while written < payload.len() {
            // SAFETY: `write` reads the caller's buffer for `count` bytes.
            let count = unsafe {
                libc::write(
                    file.as_raw_fd(),
                    payload[written..].as_ptr().cast(),
                    payload.len() - written,
                )
            };
            if count < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(refused(format!(
                    "--vm: `{relative}` cannot be written: {error}"
                )));
            }
            written += count as usize;
        }
        let mode = if executable { 0o700 } else { 0o600 };
        // SAFETY: `fchmod` on the owned descriptor.
        let done = unsafe { libc::fchmod(file.as_raw_fd(), mode) };
        if done != 0 {
            return Err(refused(format!(
                "--vm: `{relative}` mode failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Verifies and stores the guest receipt; the one path to a completed
    /// attempt runs through this check (§6: the receipt is the guest's Linux
    /// receipt, verified on the host).
    fn store_receipt(
        &mut self,
        sha256: &str,
        data: &str,
        binding: &protocol::ReceiptBinding,
    ) -> Result<(), String> {
        if self.receipt.is_some() {
            return Err("duplicate guest receipt".to_owned());
        }
        let bytes = protocol::decode_data(data).map_err(|error| error.to_string())?;
        let digest = image::hex(&sha2::Sha256::digest(&bytes));
        if digest != sha256 {
            return Err(
                "the guest receipt's digest does not match its bytes; the attempt never \
                 claims a receipt it cannot verify"
                    .to_owned(),
            );
        }
        let receipt: Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("the guest receipt is not JSON: {error}"))?;
        image::verify_bound_guest_receipt(
            &receipt,
            binding,
            &image::BoundExpectation {
                attempt_id: &self.inner.attempt_id,
                boot_id: &self.inner.boot_id,
                profile: &self.inner.profile,
                argv_digest: &self.inner.argv_digest,
                network: &self.inner.network,
                native_program: self.inner.native_binding.as_ref(),
            },
        )
        .map_err(|e| e.to_string())?;
        // Finding F4: the guest jail resolved the policy this host derives
        // for it, or its baselines are another version's and nothing it
        // reports is this policy's.
        let claimed = receipt.pointer("/policy/digest").and_then(Value::as_str);
        if claimed != Some(self.inner.guest_policy_digest.as_str()) {
            return Err(format!(
                "the guest receipt's policy digest is {}, not {}, the policy this host derives \
                 for the guest jail: the guest's ukai-jail resolved another policy (another \
                 version in the image?), so nothing it reports is mirrored",
                claimed.map_or_else(|| "absent".to_owned(), crate::records::escape_control),
                self.inner.guest_policy_digest
            ));
        }
        verify_applied_limits(&receipt, &self.inner.limits)?;
        let guest = guest_facts(&receipt, &digest)?;
        self.export("evidence", "jail.json", false, &bytes)
            .map_err(|e| e.message)?;
        let binding_bytes = serde_json::to_vec(binding).map_err(|e| e.to_string())?;
        self.export("evidence", "vm-binding.json", false, &binding_bytes)
            .map_err(|e| e.message)?;
        self.receipt_binding = Some(binding.clone());
        self.receipt = Some(receipt);
        self.guest = Some(guest);
        Ok(())
    }

    /// The host event for the guest's `done` (decision D5): the verified
    /// receipt's outcome, never the `done` frame's number alone. The guest
    /// jail exits with its target's code, or 128 plus its signal, when its
    /// receipt verifies (no errors, `settled_exit_code`), so a `done` that
    /// disagrees with the receipt is refused: the host receipt would record
    /// an outcome the guest receipt it mirrors contradicts.
    fn relayed_outcome(&self, exit_code: i32) -> Result<RunEvent, String> {
        use crate::records::{Outcome, OutcomeKind};
        let receipt = self
            .receipt
            .as_ref()
            .ok_or("the guest reported `done` without a verified receipt")?;
        let outcome: Outcome = serde_json::from_value(
            receipt
                .pointer("/outcome")
                .cloned()
                .ok_or("the verified guest receipt has no outcome")?,
        )
        .map_err(|error| format!("the verified guest receipt's outcome does not read: {error}"))?;
        let (event, status) = match (outcome.kind, outcome.code, outcome.signal) {
            (OutcomeKind::Exited, Some(code), None) => {
                (RunEvent::TargetExited { code }, i32::from(code))
            }
            (OutcomeKind::Signaled, None, Some(signal)) if (1..128).contains(&signal) => (
                RunEvent::TargetSignaled { signal },
                128 + i32::try_from(signal).unwrap_or(0),
            ),
            _ => {
                return Err(format!(
                    "the verified guest receipt's outcome ({}) is not one the host relays: \
                     an exit code or a signal",
                    serde_json::to_string(&outcome).unwrap_or_default()
                ));
            }
        };
        if exit_code != status {
            return Err(format!(
                "the guest's `done` reports exit status {exit_code}, but its verified receipt's \
                 outcome means {status}; the host never records an outcome the guest receipt \
                 contradicts"
            ));
        }
        Ok(event)
    }

    /// Whether the attempt ended with a verified guest receipt, its `done`
    /// and the transport record: the one state whose guest facts the host
    /// receipt mirrors.
    fn verified(&self) -> bool {
        self.finished && !self.failed && self.receipt.is_some()
    }

    /// Writes the transport record once the verified receipt and the guest's
    /// `done` have both landed (§6, row K111).
    fn settle_record(&self) -> Result<(), String> {
        if self.failed || self.receipt.is_none() {
            return Err("no verified guest receipt".to_owned());
        }
        let bytes = std::fs::read(self.inner.attempt_dir.join("evidence/jail.json"))
            .map_err(|e| format!("guest evidence read failed: {e}"))?;
        let mut record = record::TransportRecord::new(
            self.inner.attempt_id.clone(),
            self.inner.boot_id.clone(),
            self.inner.guest_kernel.clone(),
            self.inner.image.clone(),
            self.inner.vsock_port,
            self.inner.sockets.0.display().to_string(),
            self.inner.sockets.1.display().to_string(),
            self.inner.started_wall.clone(),
            self.inner.started.elapsed().as_secs_f64(),
            image::hex(&sha2::Sha256::digest(&bytes)),
        );
        record.native_program = self.inner.native_program.clone();
        record.supervisor_pid = Some(self.supervisor_pid);
        if let Some(native) = &self.inner.native_binding
            && let (Some(receipt), Some(binding)) = (&self.receipt, &self.receipt_binding)
        {
            record.sampled_exposure_contract = Some(protocol::SAMPLED_EXPOSURE_CONTRACT.into());
            record.sampled_exposure = Some(sampled::inspect(
                &self.inner.attempt_dir,
                receipt,
                &crate::guest_program::sha256(&bytes),
                binding,
                native,
                Some(self.supervisor_pid),
                self.inner.image.sampler_sha256.as_deref(),
                self.sampling_export_error,
                Some(protocol::SAMPLED_EXPOSURE_CONTRACT),
            ));
        }
        record.guest_stop_boundaries = self
            .stop
            .as_ref()
            .map(|stop| stop.boundaries.clone())
            .ok_or("no checked guest stop")?;
        record
            .write_in(&self.inner.attempt_dir)
            .map_err(|e| format!("transport record write failed: {e}"))
    }
}

impl VmRunning {
    /// Stops the host proxy (idempotently) and merges host-verified network
    /// enforcement, `proxy.net` coverage, and vault details into `self.guest`.
    fn merge_host_proxy_facts(&mut self) {
        if let Some(hp) = &mut self.inner.host_proxy {
            let _ = hp.stop();
            if let Some(guest) = &mut self.guest {
                guest.applied.network = hp.applied_network();
                guest.coverage.proxy_net = hp.proxy_coverage_entry();
                guest.details.insert(
                    "proxy_mode".to_owned(),
                    Value::String("macos-host-proxy+vsock-1025".to_owned()),
                );
                if let Some(vault_details) = hp.vault_details() {
                    guest.details.insert("host_vault".to_owned(), vault_details);
                }
            }
        }
    }

    fn wait_frames(&mut self, deadline: Deadline) -> RunEvent {
        const PTY_POLL_STEP: Duration = Duration::from_millis(50);
        loop {
            if let Some(hp) = &mut self.inner.host_proxy {
                hp.check_alive();
            }
            if let Some(Err(reason)) = self.revocation.as_ref().map(revocation::Watch::check) {
                return RunEvent::Unknown { reason };
            }
            if let Some(pty) = &mut self.pty_session
                && let Some(size) = pty.take_resize()
            {
                let _ = self.inner.connection.send(&protocol::ToVm::Resize {
                    rows: size.rows,
                    cols: size.cols,
                });
            }
            let budget = deadline
                .at
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or(POLL_STEP);
            if budget.is_zero() {
                return RunEvent::WallExpired;
            }
            if let Some(pty) = &self.pty_session
                && !self.pty_stdin_eof
                && !self.inner.connection.has_buffered_line()
            {
                let pty_fd = pty.fd();
                match self
                    .inner
                    .connection
                    .poll_with_stdin(pty_fd, budget.min(PTY_POLL_STEP))
                {
                    Ok((socket_ready, stdin_ready)) => {
                        if stdin_ready {
                            let mut buf = [0_u8; 4096];
                            // SAFETY: `read` writes into our valid stack buffer on `pty_fd`.
                            let n =
                                unsafe { libc::read(pty_fd, buf.as_mut_ptr().cast(), buf.len()) };
                            if n > 0 {
                                let data = protocol::encode_data(&buf[..n as usize]);
                                if let Err(error) =
                                    self.inner.connection.send(&protocol::ToVm::Stdin { data })
                                {
                                    return RunEvent::Unknown {
                                        reason: format!("guest PTY stdin relay failed: {error}"),
                                    };
                                }
                            } else if n == 0 {
                                self.pty_stdin_eof = true;
                            }
                        }
                        if !socket_ready {
                            continue;
                        }
                    }
                    Err(error) => {
                        return RunEvent::Unknown {
                            reason: format!("the attempt transport poll failed: {error}"),
                        };
                    }
                }
            }
            let step = if self.pty_session.is_some() {
                PTY_POLL_STEP
            } else {
                POLL_STEP
            };
            let frame = match self.inner.connection.next_frame_within(budget.min(step)) {
                Ok(control::Within::Frame(frame)) => frame,
                Ok(control::Within::Idle) => continue,
                Ok(control::Within::End) => {
                    return RunEvent::Unknown {
                        reason: "the attempt connection ended before the guest reported its \
                                 outcome"
                            .to_owned(),
                    };
                }
                Err(error) => {
                    return RunEvent::Unknown {
                        reason: format!("the attempt transport failed: {error}"),
                    };
                }
            };
            match frame {
                protocol::FromVm::SecretsRevoked { ids } => {
                    let result = self
                        .revocation
                        .as_ref()
                        .ok_or_else(|| {
                            "unexpected credential revocation acknowledgement".to_owned()
                        })
                        .and_then(|watch| watch.acknowledge(&ids));
                    if let Err(reason) = result {
                        return RunEvent::Unknown { reason };
                    }
                }
                protocol::FromVm::Stdout { data } => {
                    let payload = match protocol::decode_data(&data) {
                        Ok(data) => data,
                        Err(error) => {
                            self.failed = true;
                            return RunEvent::Unknown {
                                reason: error.to_string(),
                            };
                        }
                    };
                    // Choose by frame before moving its payload (handled below).
                    if let Err(error) = self.inner.stdout.write_all(&payload) {
                        self.failed = true;
                        return RunEvent::Unknown {
                            reason: format!("guest stdout delivery failed: {error}"),
                        };
                    }
                }
                protocol::FromVm::Stderr { data } => {
                    let result = protocol::decode_data(&data)
                        .map_err(|e| e.to_string())
                        .and_then(|data| {
                            self.inner
                                .stderr
                                .write_all(&data)
                                .map_err(|e| e.to_string())
                        });
                    if let Err(reason) = result {
                        self.failed = true;
                        return RunEvent::Unknown { reason };
                    }
                }
                protocol::FromVm::File {
                    group,
                    path,
                    executable,
                    data,
                } => {
                    if self.inner.native_binding.is_some()
                        && group == "evidence"
                        && path == sampled::FILE
                    {
                        self.sampling_exports += 1;
                        let payload = protocol::decode_data(&data);
                        if self.sampling_exports != 1 {
                            self.sampling_export_error = Some("duplicate_report");
                        } else if executable {
                            self.sampling_export_error = Some("report_executable");
                        } else if let Ok(payload) = payload {
                            if payload.len() > protocol::MAX_FILE {
                                self.sampling_export_error = Some("report_oversize");
                            } else if self.export(&group, &path, false, &payload).is_err() {
                                self.sampling_export_error = Some("report_export_failed");
                            }
                        } else {
                            self.sampling_export_error = Some("report_encoding");
                        }
                        continue;
                    }
                    let payload = match protocol::decode_data(&data) {
                        Ok(payload) => payload,
                        Err(error) => {
                            return RunEvent::Unknown {
                                reason: format!("an export frame was malformed: {error}"),
                            };
                        }
                    };
                    if let Err(error) = self.export(&group, &path, executable, &payload) {
                        return RunEvent::Unknown {
                            reason: error.message,
                        };
                    }
                }
                protocol::FromVm::BoundReceipt {
                    sha256,
                    data,
                    binding,
                } => {
                    if let Err(reason) = self.store_receipt(&sha256, &data, &binding) {
                        self.failed = true;
                        return RunEvent::Unknown { reason };
                    }
                }
                protocol::FromVm::Receipt { .. } => {
                    self.failed = true;
                    return RunEvent::Unknown {
                        reason: "unbound guest receipt refused".to_owned(),
                    };
                }
                protocol::FromVm::Released { .. } => {}
                protocol::FromVm::Ready { .. } | protocol::FromVm::Prepared { .. } => {
                    return RunEvent::Unknown {
                        reason: "the guest repeated a staging frame mid-attempt".to_owned(),
                    };
                }
                protocol::FromVm::Error { message } => {
                    return RunEvent::Unknown { reason: message };
                }
                protocol::FromVm::Done { exit_code, stop } => {
                    // Restore host terminal attributes immediately once the guest finishes.
                    self.pty_session = None;
                    self.finished = true;
                    self.merge_host_proxy_facts();
                    match checked_guest_stop(stop) {
                        Ok(stop) => self.stop = Some(stop),
                        Err(reason) => {
                            self.failed = true;
                            return RunEvent::Unknown { reason };
                        }
                    }
                    let event = match self.relayed_outcome(exit_code) {
                        Ok(event) => event,
                        Err(reason) => {
                            self.failed = true;
                            return RunEvent::Unknown { reason };
                        }
                    };
                    if let Err(reason) = self.settle_record() {
                        self.failed = true;
                        return RunEvent::Unknown { reason };
                    }
                    if let Some(Err(reason)) =
                        self.revocation.as_ref().map(revocation::Watch::settled)
                    {
                        self.failed = true;
                        return RunEvent::Unknown { reason };
                    }
                    return event;
                }
            }
        }
    }
}

impl RunningExecution for VmRunning {
    /// The verified guest receipt's rows, and nothing before the attempt
    /// verified: a refused receipt's claims never reach the host receipt
    /// (decision D5; the mirror then replaces `applied` wholesale).
    fn final_limits(&self) -> Vec<AppliedLimit> {
        if !self.verified() {
            return Vec::new();
        }
        self.receipt
            .as_ref()
            .and_then(|receipt| receipt.pointer("/applied/limits"))
            .and_then(|limits| serde_json::from_value::<Vec<AppliedLimit>>(limits.clone()).ok())
            .unwrap_or_default()
    }

    fn limit_cause(&self) -> Option<LimitCause> {
        None
    }

    fn integrity_lost(&self) -> bool {
        self.failed
            || self
                .receipt
                .as_ref()
                .and_then(|receipt| receipt.pointer("/lifetime/integrity"))
                .and_then(Value::as_str)
                == Some("lost")
    }

    fn final_native_details(&self) -> serde_json::Map<String, Value> {
        let mut details = serde_json::Map::new();
        details.insert(
            "transport".to_owned(),
            Value::String(record::SCHEMA_TRANSPORT.to_owned()),
        );
        details.insert(
            "evidence_origin".to_owned(),
            Value::String("guest_reported; host verifies consistency only".to_owned()),
        );
        details
    }

    fn guest_facts(&self) -> Option<GuestFacts> {
        self.guest.clone().filter(|_| self.verified())
    }

    fn wait(&mut self, deadline: Deadline) -> RunEvent {
        // The supervisor keeps the execution wall after requesting stop.
        // Continue consuming the guest's final frames or EOF under the fixed
        // termination budget instead of reporting that expired wall forever.
        // Classify the selected deadline, not the clock after waiting: the
        // host may resume after both deadlines elapsed, but the earlier
        // unreported wall still needs its one hit before termination fails.
        let (deadline, wall_timeout) = match (
            self.termination_deadline,
            deadline.at.filter(|_| !self.wall_reported),
        ) {
            (Some(stop), Some(wall)) if wall <= stop => (Deadline { at: Some(wall) }, true),
            (Some(stop), _) => (Deadline { at: Some(stop) }, false),
            (None, _) => (deadline, true),
        };
        let mut event = self.wait_frames(deadline);
        if matches!(event, RunEvent::WallExpired) {
            if wall_timeout {
                self.wall_reported = true;
            } else {
                event = RunEvent::Unknown {
                    reason: "the guest outcome was not observed within the termination budget"
                        .to_owned(),
                };
            }
        }
        if matches!(
            event,
            RunEvent::Unknown { .. } | RunEvent::StdioFailed { .. }
        ) {
            self.failed = true;
        }
        event
    }

    fn request_stop(&mut self, _reason: StopReason) {
        if self.termination_deadline.is_some() {
            return;
        }
        self.termination_deadline = Some(Instant::now() + crate::supervisor::TREE_BUDGET);
        // The lease is end-of-file: half-closing the write side cancels the
        // guest attempt, and the frames that remain are still read for the
        // outcome the guest reports on its way down.
        let _ = self.inner.connection.shutdown_write();
    }

    fn wait_tree(&mut self, budget: Duration) -> TreeObservation {
        if !self.finished && !self.failed {
            let deadline = Instant::now() + budget;
            let event = self.wait_frames(Deadline {
                at: Some(
                    self.termination_deadline
                        .map_or(deadline, |at| at.min(deadline)),
                ),
            });
            if !matches!(
                event,
                RunEvent::TargetExited { .. } | RunEvent::TargetSignaled { .. }
            ) {
                self.failed = true;
            }
        }
        let verified = self.verified() && self.settle_record().is_ok();
        TreeObservation {
            tree_empty: verified.then_some(true),
            verified_at: None,
            verification_scope: VerificationScope::AttemptTree,
            integrity: if verified {
                Integrity::Verified
            } else {
                Integrity::Lost
            },
        }
    }

    fn observer_summary(&mut self) -> Option<crate::observer::CoverageSummary> {
        None
    }
}

#[cfg(test)]
#[path = "vm/tests.rs"]
mod tests;

#[cfg(test)]
#[test]
fn p2_vm_state_identity_is_the_mac_host_while_policy_identity_is_linux() {
    let platform = VmPlatform {
        data_dir: PathBuf::from("unused-data"),
        install: Install {
            root: PathBuf::from("unused-install"),
            manifest: image::ImageManifest {
                source_sha256: Default::default(),
                status: "prepared".into(),
                disk_sha256: "d".repeat(64),
                helper_sha256: "h".repeat(64),
                custodian_sha256: "c".repeat(64),
                seed_sha256: "s".repeat(64),
                guest_program_catalog_sha256: None,
            },
        },
    };
    assert_eq!(platform.identity().os, Os::Linux);
    assert_eq!(
        platform.state_identity(),
        crate::platform::macos::MacosPlatform.identity()
    );
    assert_eq!(
        platform.owner_identity(),
        crate::platform::macos::owner_identity()
    );
}

#[cfg(test)]
#[test]
fn p4_reset_guest_clears_stale_runtime_state_and_refuses_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().canonicalize().unwrap();

    // Absent runtime dir succeeds cleanly.
    let clean = reset_guest(&data_dir, true).unwrap();
    let clean_json: Value = serde_json::from_str(&clean).unwrap();
    assert_eq!(clean_json["vm"], "reset");
    assert_eq!(clean_json["stopped"], false);
    assert_eq!(clean_json["removed"], 0);

    // Stale files and boot directories are removed, sibling dirs untouched.
    let vm_dir = vm_runtime_dir(&data_dir);
    let sibling = data_dir.join("attempts");
    std::fs::create_dir_all(vm_dir.join("boot-123")).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(vm_dir.join("serve.stderr"), b"old log").unwrap();
    std::fs::write(vm_dir.join("boot-123").join("console.log"), b"boot").unwrap();
    std::fs::write(sibling.join("keep.txt"), b"keep").unwrap();

    let reset = reset_guest(&data_dir, true).unwrap();
    let reset_json: Value = serde_json::from_str(&reset).unwrap();
    assert_eq!(reset_json["removed"], 2);
    assert_eq!(std::fs::read_dir(&vm_dir).unwrap().count(), 0);
    assert_eq!(std::fs::read(sibling.join("keep.txt")).unwrap(), b"keep");

    // A symlinked vm runtime dir is refused without touching its target.
    std::fs::remove_dir(&vm_dir).unwrap();
    let target = data_dir.join("target-dir");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("precious.txt"), b"stay").unwrap();
    std::os::unix::fs::symlink(&target, &vm_dir).unwrap();

    let err = reset_guest(&data_dir, false).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsafeStatePath);
    assert_eq!(std::fs::read(target.join("precious.txt")).unwrap(), b"stay");
}
