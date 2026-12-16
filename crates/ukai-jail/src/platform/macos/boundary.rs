//! The supervisor side of the native tier: the boundary of §4.3–§4.6 and
//! §4.8 (jail-macos.md), built by [`prepare`] behind
//! `MacosPlatform::prepare`.
//!
//! # Order of a start (§4.3)
//!
//! 1. Client **S**: a descendants custody client, unmuted and checked, the
//!    three custody events subscribed. `ERR_NOT_ENTITLED` refuses with
//!    remediation `unsupported`; `ERR_TOO_MANY_CLIENTS` with `retry`.
//! 2. The guardian record (an empty file in the attempt directory), pipes
//!    **A** (supervisor → guardian) and **B** (guardian → supervisor), the
//!    launcher's release pipe **R** and error pipe **E** — every descriptor
//!    close-on-exec. The launcher's ends of R and E, the pty slave and the
//!    launch block cross the guardian's spawn by explicit `addinherit_np`,
//!    with `POSIX_SPAWN_CLOEXEC_DEFAULT`: the inheritance
//!    contract `guardian::spawn` continues with `addinherit_np` for
//!    `sandbox-exec`'s child.
//! 3. The guardian, this binary as `ukai-jail __guardian …`, spawned with
//!    `POSIX_SPAWN_SETPGID` (its own group, §4.2) and the supervisor's
//!    signal mask. The supervisor does **not** lower `RLIMIT_NPROC`: the
//!    guardian lowers its own (§4.1 rule 6).
//! 4. Handshake: `ready` on B within the preparation budget; the first fork
//!    on S whose pid is not the guardian's names the launcher; the
//!    launcher's `blocked` report on E (the 8-byte `errno = 0, detail = 0`
//!    sentinel of `macos::launcher`) then lets the supervisor send
//!    `launcher-token` on A and wait for `token-seen` on B (§4.3 step 5).
//!    S then registers both custodians and its expected root, and replays
//!    every retained handshake event once, in delivery order.
//! 5. Release (§4.3 step 6): `release-deadline` on A (continuous-clock
//!    nanoseconds), then one release byte on R.
//! 6. Exec (step 7): the launcher's `NOTIFY_EXEC` on S confirms it and its
//!    token is the target's identity; the target's outcome is its
//!    `NOTIFY_EXIT` wait status (`wait4` semantics, per `ESMessage.h`) —
//!    there is no second source.
//!
//! # Stopping (§4.5) and loss (§4.6)
//!
//! `request_stop` runs jail-v1 §9.3's cooperative grace (`SIGTERM` to the
//! target by audit token, initial 2 s), then closes A — whose end-of-file is
//! the guardian's stop — and runs the supervisor's own stop from client S.
//! The two custodians signal the same identities, which is harmless. The
//! supervisor settles from its own drain, or from the guardian's `record`
//! frame on B within the budget; `tree_empty = true` needs one custodian
//! that drained (root observed, empty table, contiguous stream, no user
//! change). A guardian
//! that dies before the stop is recorded and the run continues from S alone
//! (`tree_empty` stays possible from S); a guardian that stalls at the stop
//! is ended only while its direct-child PID is still owned, then reaped.
//!
//! # Live custody rows
//!
//! The K87–K97 rows need the Endpoint Security entitlement. Unentitled
//! builds exercise the K98 refusal. The pipe discipline, the B-frame codec
//! and the RunEvent mapping are unit-tested here without a client.

use std::ffi::{CString, OsString};
use std::io::Read;
use std::os::fd::{AsRawFd, IntoRawFd as _, RawFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::lifecycle::Integrity;
use crate::platform::macos::bridge::{self, BridgeConfig};
use crate::platform::macos::custody::{
    AUDIT_TOKEN_PID, AUDIT_TOKEN_PIDVERSION, Custodian, Signaller, StopResult,
};
use crate::platform::macos::custody_io::{self, EsNewResult, EsSignaller, Token};
use crate::platform::macos::es::{self, CustodyClient, EsEvent};
use crate::platform::macos::guardian::frames::{
    MAX_FRAME_BYTES, NO_DEADLINE, encode_launcher_token, encode_release_deadline,
    encode_release_without_deadline,
};
use crate::platform::macos::guardian::launch_block::{self, FdAction, LaunchBlock};
use crate::platform::macos::guardian::record;
use crate::platform::macos::guardian::rlimit::{ALLOWANCE_FRAME, AppliedAllowance};
use crate::platform::macos::observe::{ObserveRun, ObserveStartError};
use crate::platform::macos::relay::TerminalRelay;
use crate::platform::macos::sandbox::{self as seatbelt, ProfileParams};
use crate::platform::macos::stdio::{self, StdioPlan, StdioRelay};
use crate::platform::{
    BoundaryIdentity, BoundaryKind, ContinuousDeadline, Deadline, PreparedExecution, PreparedPlan,
    ReleaseFailure, RunEvent, Sinks, StopReason, Teardown, TreeObservation, VerificationScope,
};
use crate::records::{
    Applied, AppliedFilesystem, AppliedLimit, AppliedMount, AppliedNetwork, AppliedTerminal,
    ErrorCode, ErrorStage, JailError, NativeLifetime, NativeString, Os, ProcessIdentity,
    ProcessRecord, Remediation,
};

/// The stop budget, initial 5 s from the stop's start, as Linux's §9.3.
const STOP_BUDGET_NS: u64 = 5_000_000_000;
/// The freeze sweep interval (§4.5 step 2, initial 20 ms).
const SETTLE_NS: u64 = 20_000_000;
/// The cooperative grace: `SIGTERM` to the target, initial 2 s (§4.5).
const STOP_GRACE_NS: u64 = 2_000_000_000;
/// How long a stalled guardian may keep working past the settlement budget
/// before the supervisor ends it (§4.5: the guardian's own tail).
const GUARDIAN_TAIL: Duration = Duration::from_secs(60);
/// One bounded-wait slice, in milliseconds.
const TICK_MS: u32 = 20;

/// What settlement does next (§4.5, §4.6).
#[derive(Debug, PartialEq, Eq)]
enum SettleStep {
    Continue,
    Settled,
    EndStalledGuardian,
}

/// Settlement ends with the guardian's record. A lost guardian leaves the
/// supervisor to drain alone, so settlement then waits for that drain. A
/// guardian that neither answers nor is lost within the budget stalled: it
/// is ended and recorded (K89), even when the supervisor drained alone.
fn settle_step(
    supervisor_done: bool,
    guardian_record: bool,
    guardian_lost: bool,
    deadline_passed: bool,
) -> SettleStep {
    if guardian_record {
        SettleStep::Settled
    } else if guardian_lost {
        if supervisor_done || deadline_passed {
            SettleStep::Settled
        } else {
            SettleStep::Continue
        }
    } else if deadline_passed {
        SettleStep::EndStalledGuardian
    } else {
        SettleStep::Continue
    }
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

fn refusal(
    code: ErrorCode,
    stage: ErrorStage,
    remediation: Remediation,
    message: impl Into<String>,
) -> JailError {
    JailError::new(code, stage, remediation, message)
}

/// Client S's creation and check (§4.3 step 1), with the refusal codes the
/// section fixes.
fn create_client_s() -> Result<CustodyClient, JailError> {
    let client = match custody_io::create_custody_client() {
        Ok(client) => client,
        Err(result) => {
            let name = custody_io::es_new_result_name(result);
            let (code, remediation, hint) = match result {
                EsNewResult::SdkAbsent => (
                    ErrorCode::UnsupportedPlatform,
                    Remediation::Unsupported,
                    "this binary was built without the required Endpoint Security SDK APIs",
                ),
                EsNewResult::NotEntitled => (
                    ErrorCode::UnsupportedPlatform,
                    Remediation::Unsupported,
                    "install a Ukai build signed with com.apple.developer.endpoint-security.client",
                ),
                EsNewResult::TooManyClients => (
                    ErrorCode::UnsupportedPlatform,
                    Remediation::Retry,
                    "another Endpoint Security client holds the system's client slot",
                ),
                _ => (
                    ErrorCode::UnsupportedPlatform,
                    Remediation::Unsupported,
                    "the system refused the custody client",
                ),
            };
            return Err(refusal(
                code,
                ErrorStage::Probing,
                remediation,
                format!("es_new_descendants_client answered {name}: {hint}"),
            ));
        }
    };
    custody_io::setup_custody(&client).map_err(|message| {
        refusal(
            ErrorCode::UnsupportedPlatform,
            ErrorStage::Probing,
            Remediation::Unsupported,
            format!("the custody client is unusable: {message}"),
        )
    })?;
    Ok(client)
}

// ---------------------------------------------------------------------------
// Descriptors and the guardian's spawn
// ---------------------------------------------------------------------------

/// The thread-local errno.
fn errno() -> i32 {
    // SAFETY: `__error` is libSystem's thread-local errno location.
    unsafe { *libc::__error() }
}

/// One pipe, both ends close-on-exec.
struct Pipe {
    read: RawFd,
    write: RawFd,
}

impl Pipe {
    fn new() -> Result<Self, JailError> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid out array for `pipe`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(refusal(
                ErrorCode::InvalidFd,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("pipe: {}", std::io::Error::last_os_error()),
            ));
        }
        let pipe = Pipe {
            read: fds[0],
            write: fds[1],
        };
        // Darwin has no pipe2. All native spawns use CLOEXEC_DEFAULT and an
        // explicit inheritance list, independent of this fcntl window; Rust
        // Command on Darwin also uses CLOEXEC_DEFAULT. Never fork/exec here.
        for fd in fds {
            // SAFETY: F_SETFD takes scalars and dereferences nothing.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(refusal(
                    ErrorCode::InvalidFd,
                    ErrorStage::Preparing,
                    Remediation::InspectState,
                    format!("fcntl FD_CLOEXEC: {}", std::io::Error::last_os_error()),
                ));
            }
        }
        Ok(pipe)
    }
    fn take_read(&mut self) -> RawFd {
        std::mem::replace(&mut self.read, -1)
    }
    fn take_write(&mut self) -> RawFd {
        std::mem::replace(&mut self.write, -1)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        for fd in [self.read, self.write] {
            if fd >= 0 {
                // SAFETY: each end is owned here until taken.
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// A raw descriptor this module owns, closed on drop, read nonblockingly.
struct Fd(RawFd);

impl Fd {
    /// Takes ownership of a descriptor and sets `O_NONBLOCK`: every read of
    /// B and E is one bounded poll slice, never a block without a deadline.
    fn take_fd(&mut self) -> RawFd {
        std::mem::replace(&mut self.0, -1)
    }

    fn close(&mut self) {
        drop(Fd(self.take_fd()));
    }

    fn nonblocking(fd: RawFd) -> Result<Self, JailError> {
        let owned = Fd(fd);
        // SAFETY: F_GETFL takes a descriptor number and dereferences nothing.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: F_SETFL takes scalars and dereferences nothing.
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(refusal(
                ErrorCode::InvalidFd,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("fcntl O_NONBLOCK: {}", std::io::Error::last_os_error()),
            ));
        }
        Ok(owned)
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: a plain close of a descriptor this process owns.
            unsafe { libc::close(self.0) };
        }
    }
}

impl Read for Fd {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: the buffer is caller-provided and live for the call.
        let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// `POSIX_SPAWN_SETPGID` (sys/spawn.h): the child runs in a process group of
/// its own (§4.2).
const POSIX_SPAWN_SETPGID: libc::c_int = 0x0008;

/// Spawns `exe args…` with `posix_spawn`, inheriting exactly the standard
/// descriptors plus `fds` (`addinherit_np` explicitly admits each one),
/// with all other descriptors closed, in its own process group, with this
/// process's signal mask.
fn spawn_self(exe: &Path, args: &[String], fds: &[RawFd]) -> Result<libc::pid_t, JailError> {
    let text = |what: &'static str, bytes: &[u8]| -> Result<CString, JailError> {
        CString::new(bytes).map_err(|_| {
            refusal(
                ErrorCode::InvalidConfig,
                ErrorStage::Preparing,
                Remediation::Configuration,
                format!("{what} contains NUL; the guardian argv is text"),
            )
        })
    };
    let path = text("the executable's path", exe.as_os_str().as_encoded_bytes())?;
    let mut argv: Vec<CString> = Vec::with_capacity(args.len() + 1);
    argv.push(path.clone());
    for argument in args {
        argv.push(text("a guardian argument", argument.as_bytes())?);
    }
    let mut argv_raw: Vec<*mut libc::c_char> =
        argv.iter().map(|part| part.as_ptr().cast_mut()).collect();
    argv_raw.push(std::ptr::null_mut());

    // Custody never needs the operator's tokens, proxy credentials, or loader
    // environment. The launch block separately carries the workload's env.
    let environment = [c"PATH=/usr/bin:/bin:/usr/sbin:/sbin", c"LANG=C"];
    let mut envp_raw: Vec<*const libc::c_char> = environment.iter().map(|v| v.as_ptr()).collect();
    envp_raw.push(std::ptr::null());

    let mut actions = libc::posix_spawn_file_actions_t::default();
    // SAFETY: each call initializes or extends `actions`, which lives across
    // the spawn and is destroyed below; no pointers are retained into them.
    unsafe {
        if libc::posix_spawn_file_actions_init(&mut actions) != 0 {
            return Err(spawn_error("posix_spawn_file_actions_init"));
        }
    }
    // SAFETY: documented pairing with the init above; runs before every
    // early return past this point.
    struct Actions(libc::posix_spawn_file_actions_t);
    impl Drop for Actions {
        fn drop(&mut self) {
            // SAFETY: `self.0` was initialized and is destroyed once.
            unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
        }
    }
    let mut actions = Actions(actions);
    unsafe extern "C" {
        fn posix_spawn_file_actions_addinherit_np(
            actions: *mut libc::posix_spawn_file_actions_t,
            fd: libc::c_int,
        ) -> libc::c_int;
    }
    let mut inherited = vec![0, 1, 2];
    inherited.extend_from_slice(fds);
    inherited.sort_unstable();
    inherited.dedup();
    for fd in inherited {
        // SAFETY: actions is initialized; addinherit clears CLOEXEC on the
        // child's copy. Self-dup2 does not do that on Darwin.
        let result = unsafe { posix_spawn_file_actions_addinherit_np(&mut actions.0, fd) };
        if result != 0 {
            return Err(spawn_error("posix_spawn_file_actions_addinherit_np"));
        }
    }

    let mut attributes = libc::posix_spawnattr_t::default();
    // SAFETY: init before use, destroy on scope exit below.
    unsafe {
        if libc::posix_spawnattr_init(&mut attributes) != 0 {
            return Err(spawn_error("posix_spawnattr_init"));
        }
    }
    struct Attributes(libc::posix_spawnattr_t);
    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: `self.0` was initialized and is destroyed once.
            unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
        }
    }
    let mut attributes = Attributes(attributes);
    // SAFETY: `attributes.0` is initialized; the flags and the mask are the
    // spawn attributes of §4.2.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut mask) != 0
            || libc::pthread_sigmask(0, std::ptr::null(), &mut mask) != 0
        {
            return Err(spawn_error("pthread_sigmask"));
        }
        if libc::posix_spawnattr_setsigmask(&mut attributes.0, &mask) != 0 {
            return Err(spawn_error("posix_spawnattr_setsigmask"));
        }
        if libc::posix_spawnattr_setflags(
            &mut attributes.0,
            (POSIX_SPAWN_SETPGID | libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_CLOEXEC_DEFAULT)
                as libc::c_short,
        ) != 0
        {
            return Err(spawn_error("posix_spawnattr_setflags"));
        }
    }
    let mut pid: libc::pid_t = 0;
    // SAFETY: argv/envp are NUL-terminated arrays with null sentinels; the
    // actions and attributes records above are live for this call.
    let result = unsafe {
        libc::posix_spawn(
            &mut pid,
            path.as_ptr(),
            &actions.0,
            &attributes.0,
            argv_raw.as_ptr(),
            // The child's environment is read-only for this process; the
            // historical signature wants mutable pointers.
            envp_raw.as_ptr() as *mut *const libc::c_char as *mut *mut libc::c_char,
        )
    };
    if result != 0 {
        return Err(refusal(
            ErrorCode::BackendUnavailable,
            ErrorStage::Preparing,
            Remediation::InspectState,
            format!("posix_spawn of the guardian failed: errno {result}"),
        ));
    }
    Ok(pid)
}

fn spawn_error(step: &str) -> JailError {
    refusal(
        ErrorCode::BackendUnavailable,
        ErrorStage::Preparing,
        Remediation::InspectState,
        format!("{step}: {}", std::io::Error::last_os_error()),
    )
}

// ---------------------------------------------------------------------------
// The launch block's inputs
// ---------------------------------------------------------------------------

/// The `ukai-jail __launch-macos` argv the launch block carries.
fn launcher_argv(
    exe: &Path,
    release_fd: i32,
    error_fd: i32,
    terminal_slave: Option<i32>,
    sigmask: u64,
    argv: &[Vec<u8>],
) -> Result<Vec<String>, JailError> {
    let exe = exe.to_str().ok_or_else(|| {
        refusal(
            ErrorCode::InvalidConfig,
            ErrorStage::Preparing,
            Remediation::Configuration,
            "the executable's path is not UTF-8; the macOS launch block is text",
        )
    })?;
    let mut out = vec![
        exe.to_owned(),
        "__launch-macos".to_owned(),
        "--release-fd".to_owned(),
        release_fd.to_string(),
        "--error-fd".to_owned(),
        error_fd.to_string(),
    ];
    if let Some(slave) = terminal_slave {
        out.push("--terminal-slave".to_owned());
        out.push(slave.to_string());
    }
    out.push("--sigmask".to_owned());
    out.push(format!("{sigmask:x}"));
    out.push("--".to_owned());
    for part in argv {
        let text = std::str::from_utf8(part).map_err(|_| {
            refusal(
                ErrorCode::InvalidConfig,
                ErrorStage::Preparing,
                Remediation::Configuration,
                "the command line is not UTF-8; the macOS launch block is text",
            )
        })?;
        out.push(text.to_owned());
    }
    Ok(out)
}

/// Only placeholders and paths to the public certificate cross the launch block.
fn native_vault_environment(plan: &PreparedPlan) -> Vec<(String, String)> {
    let Some(launch) = plan.launch.as_ref().filter(|l| !l.vault.is_empty()) else {
        return Vec::new();
    };
    let ca = scratch_path(plan).join("vault-ca.pem");
    let mut env: Vec<_> = crate::vault::CA_TRUST_NAMES
        .into_iter()
        .map(|name| (name.to_owned(), ca.to_string_lossy().into_owned()))
        .collect();
    for secret in &launch.vault {
        env.push((
            secret.env_name(),
            crate::vault::Vault::placeholder_for(&plan.attempt_id, secret),
        ));
    }
    env
}

fn vendor_path(plan: &PreparedPlan) -> PathBuf {
    plan.launch
        .as_ref()
        .and_then(|l| l.vendor_state.as_ref())
        .map_or_else(
            || plan.attempt_dir.join("vendor-state"),
            |s| s.host_path.clone(),
        )
}

/// The resolved bindings, plus proxy and vault variables for this attempt.
fn bridge_environment(plan: &PreparedPlan, bridge: &BridgeConfig) -> Vec<(&'static str, String)> {
    if plan.request.snapshot.development.strict_proxy {
        let env: Vec<_> = bridge
            .environment()
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("ALL_PROXY"))
            .collect();
        return env;
    }
    if plan.request.snapshot.development.strict_vault {
        let mut env = vec![
            (
                "UKAI_VAULT_SOCKET",
                super::strict::root(&plan.attempt_id)
                    .join("vault")
                    .display()
                    .to_string(),
            ),
            (
                "UKAI_VAULT_AUTH",
                format!("{}:{}", bridge.auth.user, bridge.auth.password),
            ),
        ];
        if !plan.request.snapshot.development.tools.is_empty()
            && let Some(path) = super::strict::tools::socket()
        {
            env.push(("UKAI_TOOL_SOCKET", path.display().to_string()));
        }
        env
    } else {
        bridge.environment()
    }
}

fn child_envp(plan: &PreparedPlan, bridge: Option<&BridgeConfig>) -> Vec<String> {
    let mut out = Vec::new();
    let environment = &plan.request.snapshot.environment;
    for binding in &environment.bindings {
        if let Some(value) = binding_text(plan, &binding.value) {
            out.retain(|line: &String| !line.starts_with(&format!("{}=", binding.name)));
            out.push(format!("{}={value}", binding.name));
        }
    }
    if let Some(bridge) = bridge {
        for (name, value) in bridge_environment(plan, bridge)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .chain(native_vault_environment(plan))
        {
            out.retain(|line: &String| !line.starts_with(&format!("{name}=")));
            out.push(format!("{name}={value}"));
        }
    }
    // OpenCode 2's bundled JavaScriptCore has trapped in generated code
    // under confinement. Keep both halves at baseline tier. Do this
    // after profile expansion so a duplicate binding cannot re-enable JIT.
    let dev = &plan.request.snapshot.development;
    if dev.opencode_client || dev.opencode_port.is_some() {
        out.retain(|line| !line.starts_with("BUN_JSC_useDFGJIT="));
        out.push("BUN_JSC_useDFGJIT=0".to_owned());
    }
    if dev.opencode_client
        && let Ok(password) = std::env::var(super::strict::opencode::LOGIN)
    {
        out.retain(|line| !line.starts_with("HOME=") && !line.starts_with("OPENCODE_PASSWORD="));
        out.push(format!(
            "HOME={}",
            scratch_path(plan).join("home").display()
        ));
        out.push(format!("OPENCODE_PASSWORD={password}"));
    }
    if let Some(port) = plan.request.snapshot.development.listen {
        for (name, value) in crate::workflow::preview::environment(&plan.attempt_id, port) {
            out.retain(|line| !line.starts_with(&format!("{name}=")));
            out.push(format!("{name}={value}"));
        }
    }
    out
}

fn cache_dir(plan: &PreparedPlan) -> PathBuf {
    crate::workflow::cache_path(
        state_root(&plan.attempt_dir),
        &native_path(&plan.request.snapshot.roots.workspace),
    )
}

/// One binding's value, as the child receives it: a literal, or a managed
/// root resolved to its host path.
fn binding_text(plan: &PreparedPlan, value: &crate::policy::EnvValue) -> Option<String> {
    match value {
        crate::policy::EnvValue::Native(native) => {
            Some(String::from_utf8_lossy(native.as_bytes()).into_owned())
        }
        crate::policy::EnvValue::Path(reference) => {
            if plan.request.snapshot.development.cache
                && reference.root == crate::policy::RootToken::Scratch
                && let Ok(suffix) = native_path(&reference.path).strip_prefix("ukai-cache")
            {
                return Some(cache_dir(plan).join(suffix).to_string_lossy().into_owned());
            }
            let root = match reference.root {
                crate::policy::RootToken::Host => PathBuf::new(),
                crate::policy::RootToken::Workspace => plan.workspace.clone(),
                crate::policy::RootToken::Scratch => scratch_path(plan),
                crate::policy::RootToken::VendorState => vendor_path(plan),
            };
            Some(
                root.join(OsString::from_vec(reference.path.as_bytes().to_vec()))
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }
}

/// `kern.maxprocperuid`: the table capacity's input (§4.1 rule 6). A kernel
/// that does not answer leaves the table at its clamp.
fn maxprocperuid() -> usize {
    const NAME: &[u8] = b"kern.maxprocperuid\0";
    let mut value: i32 = 0;
    let mut size = std::mem::size_of::<i32>();
    // SAFETY: plain sysctlbyname with a fixed, kernel-known name.
    unsafe {
        if libc::sysctlbyname(
            NAME.as_ptr().cast(),
            std::ptr::from_mut(&mut value).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return 1;
        }
    }
    value.max(1) as usize
}

fn scratch_path(plan: &PreparedPlan) -> PathBuf {
    match &plan.request.snapshot.roots.scratch {
        crate::policy::ScratchRoot::Managed => plan.attempt_dir.join("scratch"),
        crate::policy::ScratchRoot::Host { path } => native_path(path),
    }
}

/// The SBPL parameters (§4.7, §4.10): the snapshot's resolved roots, the
/// `--from-path` pins and the bridge's ports. The setuid scan covers the
/// readable roots (§4.7 class 3: scanned at preparation).
fn profile_params(
    plan: &PreparedPlan,
    bridge: Option<&BridgeConfig>,
) -> Result<ProfileParams, JailError> {
    let snapshot = &plan.request.snapshot;
    if snapshot.filesystem.protected_coverage == crate::policy::ProtectedCoverage::AllDescendants {
        return Err(refusal(
            ErrorCode::UnsupportedPlatform,
            ErrorStage::Preparing,
            Remediation::Unsupported,
            "native protected segments currently cover existing directories and their roots; all_descendants is unavailable",
        ));
    }
    let scratch = scratch_path(plan);
    if matches!(snapshot.roots.scratch, crate::policy::ScratchRoot::Managed) {
        for name in ["home", "tmp"] {
            std::fs::create_dir_all(scratch.join(name))
                .map_err(|error| spawn_error(&format!("create scratch: {error}")))?;
        }
    }
    let resolve = |reference: &crate::policy::PathRef| -> Result<PathBuf, JailError> {
        use crate::policy::RootToken;
        let suffix = native_path(&reference.path);
        let path = match reference.root {
            RootToken::Host => suffix,
            RootToken::Workspace => plan.workspace.join(suffix),
            RootToken::Scratch => scratch.join(suffix),
            RootToken::VendorState => vendor_path(plan).join(suffix),
        };
        Ok(path)
    };
    let mut params = ProfileParams {
        read_write: snapshot
            .filesystem
            .read_write
            .iter()
            .map(resolve)
            .collect::<Result<_, _>>()?,
        read_only: snapshot
            .filesystem
            .read_only
            .iter()
            .map(resolve)
            .collect::<Result<_, _>>()?,
        deny_read: snapshot
            .filesystem
            .deny_read
            .iter()
            .map(resolve)
            .collect::<Result<_, _>>()?,
        ..ProfileParams::default()
    };
    params.service_ports = snapshot.development.connect.clone();
    if snapshot.development.agent_shell {
        params
            .service_ports
            .push(super::strict::shell::port().map_err(profile_error)?);
    }
    if snapshot.development.opencode_client {
        params.no_fork = true;
    }
    if let Some(port) = snapshot.development.opencode_port {
        // Seatbelt's local filter also admits wildcard bind on this OS.
        // Require an explicit host on the trusted, non-forking server image.
        let expected = [
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ];
        if !snapshot.development.strict_proxy
            || !plan
                .argv
                .iter()
                .skip(plan.exec_pins.len().max(1))
                .map(Vec::as_slice)
                .eq(expected.iter().map(|s| s.as_bytes()))
        {
            return Err(profile_error(format!(
                "expected opencode serve --hostname 127.0.0.1 --port {port}"
            )));
        }
        params.opencode_port = Some(port);
    }
    if snapshot.development.listen.is_some() {
        let dir = crate::workflow::preview::root(&plan.attempt_id);
        params.read_only.push(dir.join("preview.cjs"));
        params.unix_socket_paths.push(dir.join("socket"));
    }
    if snapshot.development.cache {
        let dir = cache_dir(plan);
        crate::state::create_private_dir(dir.parent().expect("cache parent"))?;
        crate::state::create_private_dir(&dir)?;
        crate::state::check_state_ancestors(&dir)?;
        params.read_write.push(dir);
    }
    let source = native_path(&snapshot.roots.workspace);
    if snapshot
        .filesystem
        .read_write
        .iter()
        .chain(&snapshot.filesystem.read_only)
        .any(|p| p.root == crate::policy::RootToken::Workspace)
        && source.is_dir()
    {
        let mut pending = vec![source.clone()];
        while let Some(dir) = pending.pop() {
            if plan.prepare_deadline.remaining().is_zero() {
                return Err(profile_error(
                    "workspace privacy check exceeded the preparation deadline".into(),
                ));
            }
            for entry in std::fs::read_dir(&dir)
                .map_err(|e| profile_error(format!("workspace privacy check {dir:?}: {e}")))?
            {
                let entry = entry.map_err(|e| profile_error(e.to_string()))?;
                let path = entry.path();
                if super::workspace::sensitive_name(&path) {
                    let rel = path.strip_prefix(&source).expect("beneath source");
                    params.deny_read.push(plan.workspace.join(rel));
                } else if entry
                    .file_type()
                    .map_err(|e| profile_error(e.to_string()))?
                    .is_dir()
                {
                    pending.push(path);
                }
            }
        }
        params.deny_read.sort();
        params.deny_read.dedup();
    }
    if snapshot.filesystem.build_exec {
        if !matches!(snapshot.roots.scratch, crate::policy::ScratchRoot::Managed) {
            return Err(profile_error(
                "build execution requires managed scratch".into(),
            ));
        }
        let root = scratch.join("build");
        std::fs::create_dir(&root).map_err(|e| spawn_error(&format!("create build root: {e}")))?;
        std::fs::create_dir(root.join("tmp"))
            .map_err(|e| spawn_error(&format!("create build temp: {e}")))?;
        params.build_exec = Some(root);
    }
    params.read_only.extend(seatbelt::runtime_roots());
    // The launcher must execute inside the boundary before it can release
    // the target. This admits this binary only, never its parent directory.
    params
        .read_only
        .push(std::env::current_exe().map_err(|_| spawn_error("current_exe"))?);
    params
        .read_only
        .extend(plan.pinned_roots.iter().map(|pin| pin.path.clone()));
    for root in &params.read_write {
        params.protected_segments.extend(protected_paths(
            root,
            &snapshot.filesystem.protected_segments,
        )?);
    }
    if plan.launch.as_ref().is_some_and(|l| !l.vault.is_empty()) {
        // Only the public certificate is staged. Refuse even a read-only
        // grant that would expose a live credential source to the workload.
        params.protected_segments.push(scratch.join("vault-ca.pem"));
        let roots: Vec<_> = params
            .read_only
            .iter()
            .chain(&params.read_write)
            .cloned()
            .collect();
        let visible = crate::state::mount_alias::forbidden_identities(&roots)
            .map_err(|_| profile_error("cannot verify credential source isolation".into()))?;
        for credential in &plan
            .request
            .snapshot
            .launch
            .as_ref()
            .ok_or_else(staging_unavailable)?
            .credentials
        {
            let chain = crate::credentials::source_chain(credential.source.as_bytes())
                .map_err(|_| profile_error("cannot verify credential source".into()))?;
            if chain.iter().any(|id| visible.contains(id)) {
                return Err(profile_error(
                    "a credential source is visible through a filesystem grant".into(),
                ));
            }
        }
    }
    if snapshot.filesystem.workspace_mode == crate::policy::WorkspaceMode::Isolated
        && params
            .read_only
            .iter()
            .chain(&params.read_write)
            .any(|path| path.starts_with(&source) || source.starts_with(path))
    {
        return Err(profile_error(
            "a grant exposes the original workspace during isolation".into(),
        ));
    }
    params.read_only.sort();
    params.read_only.dedup();
    params.protected_segments.sort();
    params.protected_segments.dedup();
    // Seatbelt follows the target vnode. A symlink at a denied pathname
    // could otherwise disclose data under another readable name.
    for path in &params.deny_read {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
            return Err(profile_error(format!(
                "deny-read path is a symlink: {path:?}"
            )));
        }
    }
    refuse_guarded_hard_links(&params)?;
    // Validate before walking paths: byte paths must never become lossy grants.
    seatbelt::try_generate(&params).map_err(profile_error)?;
    let roots: Vec<_> = params
        .read_only
        .iter()
        .chain(&params.read_write)
        .cloned()
        .collect();
    let scan = crate::platform::macos::setuid::scan_readable_roots_report(&roots);
    params.setuid_exec_denied = crate::platform::macos::setuid::deny_paths(&scan.entries);
    params.setuid_scan_holes = scan.holes;
    if snapshot.development.strict_proxy {
        params.no_fork = true;
        params.bridge_http_port = bridge.map(|b| b.http_port);
    } else if snapshot.development.strict_vault {
        params.no_fork = true;
        if !snapshot.development.tools.is_empty() {
            params.unix_socket_paths.push(
                super::strict::tools::socket()
                    .ok_or_else(|| profile_error("missing tool broker".into()))?,
            );
        }
        params
            .unix_socket_paths
            .push(super::strict::root(&plan.attempt_id).join("vault"));
    } else if let Some(bridge) = bridge {
        params.bridge_http_port = Some(bridge.http_port);
        params.bridge_socks_port = Some(bridge.socks_port);
    }
    seatbelt::try_generate(&params).map_err(profile_error)?;
    Ok(params)
}

fn native_path(native: &NativeString) -> PathBuf {
    PathBuf::from(OsString::from_vec(native.as_bytes().to_vec()))
}

pub(super) fn profile_error(message: String) -> JailError {
    refusal(
        ErrorCode::InvalidConfig,
        ErrorStage::Preparing,
        Remediation::Configuration,
        message,
    )
}

/// Existing-and-root coverage: deny each suffix at every writable root
/// (including future root-level creation), plus matching paths found in the
/// preparation walk, without following directory symlinks. The profile pins
/// their ancestor names. New nested repositories at previously unguarded
/// paths after preparation are not covered; all_descendants refuses above.
fn protected_paths(root: &Path, segments: &[String]) -> Result<Vec<PathBuf>, JailError> {
    if segments.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<_> = segments.iter().map(|segment| root.join(segment)).collect();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&dir)
            .map_err(|e| profile_error(format!("protected scan {dir:?}: {e}")))?
        {
            let entry = entry.map_err(|e| profile_error(format!("protected scan: {e}")))?;
            let path = entry.path();
            if segments
                .iter()
                .any(|segment| path.ends_with(Path::new(segment)))
            {
                out.push(path);
            } else if entry
                .file_type()
                .map_err(|e| profile_error(format!("protected scan: {e}")))?
                .is_dir()
            {
                pending.push(path);
            }
        }
    }
    Ok(out)
}

/// Seatbelt path denies do not bind every name of a multiply-linked file.
/// Unknown pre-existing aliases may be writable/readable under another grant;
/// refuse rather than advertise protection of that inode's contents. Directory
/// link counts are not file aliases; symlinked directories are not traversed.
fn refuse_guarded_hard_links(params: &ProfileParams) -> Result<(), JailError> {
    use std::os::unix::fs::MetadataExt as _;
    let mut pending: Vec<_> = params
        .protected_segments
        .iter()
        .chain(&params.deny_read)
        .cloned()
        .collect();
    let mut visited = std::collections::BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(profile_error(format!(
                    "guarded alias scan {path:?}: {error}"
                )));
            }
        };
        if metadata.is_file() && metadata.nlink() > 1 {
            return Err(refusal(
                ErrorCode::UnsupportedPlatform,
                ErrorStage::Preparing,
                Remediation::Unsupported,
                format!("native path denials cannot protect pre-existing hard links to {path:?}"),
            ));
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(&path)
                .map_err(|error| profile_error(format!("guarded alias scan {path:?}: {error}")))?
            {
                pending.push(
                    entry
                        .map_err(|error| profile_error(format!("guarded alias scan: {error}")))?
                        .path(),
                );
            }
        }
    }
    Ok(())
}

/// The state root of the attempt directory `<data>/attempts/<id>`: two
/// levels up, and everything under it is supervisor state (jail-v1 §7), as
/// on Linux.
fn state_root(attempt_dir: &Path) -> &Path {
    attempt_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(attempt_dir)
}

fn working_dir(plan: &PreparedPlan) -> Result<String, JailError> {
    let utf8 = |what: &'static str, native: &NativeString| -> Result<String, JailError> {
        std::str::from_utf8(native.as_bytes())
            .map(str::to_owned)
            .map_err(|_| {
                refusal(
                    ErrorCode::InvalidConfig,
                    ErrorStage::Preparing,
                    Remediation::Configuration,
                    format!("{what} is not UTF-8; the macOS launch block is text"),
                )
            })
    };
    let workspace = plan
        .workspace
        .to_str()
        .ok_or_else(|| profile_error("the workspace path is not UTF-8".into()))?
        .to_owned();
    let cwd = utf8("the working directory", &plan.request.snapshot.roots.cwd)?;
    if cwd.is_empty() {
        Ok(workspace)
    } else {
        Ok(Path::new(&workspace)
            .join(cwd)
            .to_string_lossy()
            .into_owned())
    }
}

/// The receipt's `applied` group (§4.8): the seatbelt profile, the bridge's
/// ports, the terminal relay when attached. The profile's digest and the
/// generated parameters ride in the native lifetime details.
fn build_applied(
    plan: &PreparedPlan,
    params: &ProfileParams,
    bridge: Option<&BridgeConfig>,
    terminal: bool,
) -> Applied {
    let snapshot = &plan.request.snapshot;
    let mut mounts = Vec::new();
    let mut push = |bytes: &[u8], mode: &str| {
        if let Ok(native) = NativeString::from_bytes(bytes.to_vec()) {
            mounts.push(AppliedMount {
                path: native,
                mode: mode.to_owned(),
            });
        }
    };
    for (paths, mode) in [
        (&params.read_write, "rw"),
        (&params.read_only, "ro"),
        (&params.deny_read, "hidden"),
    ] {
        for path in paths {
            push(path.as_os_str().as_encoded_bytes(), mode);
        }
    }
    let mut environment_names: Vec<String> = snapshot
        .environment
        .bindings
        .iter()
        .map(|binding| binding.name.clone())
        .collect();
    if let Some(bridge) = bridge {
        environment_names.extend(
            native_vault_environment(plan)
                .into_iter()
                .map(|(name, _)| name),
        );
        for (name, _) in bridge_environment(plan, bridge) {
            environment_names.push(name.to_owned());
        }
    }
    if let Some(port) = snapshot.development.listen {
        environment_names.extend(
            crate::workflow::preview::environment(&plan.attempt_id, port)
                .into_iter()
                .map(|(k, _)| k),
        );
    }
    if snapshot.development.agent_shell && snapshot.development.opencode_port.is_some() {
        environment_names.push("OPENCODE_CONFIG_CONTENT".into());
    }
    if snapshot.development.opencode_client || snapshot.development.opencode_port.is_some() {
        environment_names.push("BUN_JSC_useDFGJIT".to_owned());
    }
    if snapshot.development.opencode_client {
        environment_names.push("HOME".to_owned());
        environment_names.push("OPENCODE_PASSWORD".to_owned());
    }
    environment_names.sort();
    environment_names.dedup();
    Applied {
        filesystem: Some(AppliedFilesystem {
            mechanism: "seatbelt_profile".to_owned(),
            protected_coverage: snapshot.filesystem.protected_coverage.as_str().to_owned(),
            mounts,
        }),
        network: AppliedNetwork {
            mode: snapshot.network.mode.as_str().to_owned(),
            mechanism: Some(if snapshot.development.strict_proxy {
                "pinned_agent_http_proxy".to_owned()
            } else if snapshot.development.strict_vault {
                "unix_peer_vault".to_owned()
            } else if !snapshot.development.connect.is_empty() {
                if bridge.is_some() {
                    "loopback_bridge+local_tcp".to_owned()
                } else {
                    "seatbelt-local-tcp".to_owned()
                }
            } else if snapshot.development.listen.is_some() && bridge.is_none() {
                "seatbelt-unix-preview".to_owned()
            } else if bridge.is_some() {
                "loopback_bridge".to_owned()
            } else {
                "seatbelt-deny-network".to_owned()
            }),
            allowed_hosts: snapshot.network.allow.clone(),
            tls_only: snapshot.network.tls_only.clone(),
        },
        syscalls: None,
        limits: limit_rows(&snapshot.limits),
        environment_names,
        removed_environment_names: Vec::new(),
        terminal: terminal.then(|| AppliedTerminal {
            device: "pty".to_owned(),
            session: crate::platform::macos::relay::RELAY_SESSION.to_owned(),
            process_group: "own".to_owned(),
            stops: 0,
            restored: None,
        }),
    }
}

/// Preserve every requested ceiling, including preferred limits this tier
/// cannot enforce. Only the wall is applied; headroom rlimits are not policy
/// tree ceilings and must never be reported as such.
fn limit_rows(limits: &crate::policy::LimitsSnapshot) -> Vec<AppliedLimit> {
    crate::policy::LimitKey::ALL
        .into_iter()
        .filter_map(|key| {
            let ceiling = limits.get(key)?;
            let applied = key == crate::policy::LimitKey::Wall;
            Some(AppliedLimit {
                key: key.as_str().to_owned(),
                requested: ceiling.value.clone(),
                required: ceiling.required,
                applied,
                mechanism: applied.then(|| "both-custodians-continuous-clock".to_owned()),
                scope: applied.then(|| "tree".to_owned()),
                hit: applied.then_some(false),
            })
        })
        .collect()
}

/// The audit-token identity's fields (§4.8): the pid and pid version ride in
/// the token's last two words (`audit_token_t`), the boot session is the
/// kernel's.
fn audit_token_value(token: Token) -> serde_json::Map<String, serde_json::Value> {
    let mut value = serde_json::Map::new();
    value.insert(
        "pid".to_owned(),
        serde_json::Value::from(token[AUDIT_TOKEN_PID]),
    );
    value.insert(
        "pidversion".to_owned(),
        serde_json::Value::from(token[AUDIT_TOKEN_PIDVERSION]),
    );
    value.insert(
        "boot_session".to_owned(),
        serde_json::Value::from(record::boot_session_uuid()),
    );
    value.insert(
        "token".to_owned(),
        serde_json::Value::from(
            token
                .iter()
                .map(|word| format!("{word:08x}"))
                .collect::<String>(),
        ),
    );
    value
}

/// Rule 6 in `lifetime.native.details` (§4.1, §4.8): the `RLIMIT_NPROC`
/// soft and hard limit every member inherited (`process_limit`), the
/// headroom above the guardian's process-count snapshot
/// (`process_headroom`) and whether the inherited ceiling stood in for the
/// full 1024 (`process_headroom_clamped`) — the guardian's own report,
/// carried from the handshake into every receipt.
fn insert_process_allowance(
    details: &mut serde_json::Map<String, serde_json::Value>,
    allowance: &AppliedAllowance,
) {
    details.insert(
        "process_limit".to_owned(),
        serde_json::Value::from(allowance.limit),
    );
    details.insert(
        "process_headroom".to_owned(),
        serde_json::Value::from(allowance.headroom),
    );
    details.insert(
        "process_headroom_clamped".to_owned(),
        serde_json::Value::from(allowance.clamped),
    );
}

// ---------------------------------------------------------------------------
// The B-pipe frames: what the guardian writes (§4.3)
// ---------------------------------------------------------------------------

/// One frame from B. `decode_frame` reads A's grammar, so B has its own
/// reader: `allowance` then `ready` (step 3: rule 6's applied
/// `RLIMIT_NPROC` allowance as the kernel confirmed it, then readiness),
/// `token-seen` (step 5) and the final `record ` + JSON (§4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BFrame {
    Allowance(AppliedAllowance),
    Ready,
    TokenSeen,
    Record(Vec<u8>),
}

/// The length-prefixed reader over B.
#[derive(Default)]
struct BReader {
    buffer: Vec<u8>,
}

impl BReader {
    /// Push one read's bytes; returns every complete frame. The grammar is
    /// fixed by `guardian::frames`; a malformed prefix stops the run rather
    /// than guessing.
    fn feed(&mut self, bytes: &[u8]) -> Result<Vec<BFrame>, JailError> {
        self.buffer.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                return Ok(out);
            }
            let length = u32::from_le_bytes([
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ]) as usize;
            if length == 0 || length > MAX_FRAME_BYTES {
                return Err(spawn_error("invalid guardian frame length"));
            }
            if self.buffer.len() < 4 + length {
                return Ok(out);
            }
            let payload: Vec<u8> = self.buffer.drain(..4 + length).collect();
            let frame = match &payload[4..] {
                b"ready" => BFrame::Ready,
                b"token-seen" => BFrame::TokenSeen,
                json if json.starts_with(b"record ") => BFrame::Record(json[7..].to_vec()),
                body if body.starts_with(ALLOWANCE_FRAME) => BFrame::Allowance(
                    AppliedAllowance::decode_frame_body(&body[ALLOWANCE_FRAME.len()..]).map_err(
                        |error| {
                            refusal(
                                ErrorCode::BackendUnavailable,
                                ErrorStage::Preparing,
                                Remediation::InspectState,
                                format!("the guardian's rule-6 report did not decode: {error}"),
                            )
                        },
                    )?,
                ),
                _ => {
                    return Err(refusal(
                        ErrorCode::BackendUnavailable,
                        ErrorStage::Preparing,
                        Remediation::InspectState,
                        "the guardian sent a frame the B grammar does not define",
                    ));
                }
            };
            out.push(frame);
        }
    }
}

// ---------------------------------------------------------------------------
// prepare: §4.3 steps 1–5
// ---------------------------------------------------------------------------

/// Observation has no custody authority. Requested attachment must succeed
/// before release in either evidence mode; observation off has no audit claim.
enum NativeObservation {
    Off,
    Running(ObserveRun),
}
impl NativeObservation {
    fn evidence_lost(&self) -> bool {
        match self {
            Self::Off => false,
            Self::Running(run) => run.evidence_lost(),
        }
    }
    fn finish(self, known: crate::observer::CoverageSummary) -> crate::observer::CoverageSummary {
        match self {
            Self::Off => known,
            Self::Running(run) => run.finish(known),
        }
    }
}

fn start_observation(
    plan: &PreparedPlan,
    sinks: &Sinks,
    tokens: &[[u32; 8]],
    start: impl FnOnce(
        &str,
        crate::trace::SharedTrace,
        &[u8],
        &[[u32; 8]],
    ) -> Result<ObserveRun, ObserveStartError>,
) -> Result<NativeObservation, JailError> {
    use crate::records::ObserveMode;
    use std::os::unix::ffi::OsStrExt as _;
    if plan.request.snapshot.observation.mode == ObserveMode::Off {
        return Ok(NativeObservation::Off);
    }
    let workspace = plan.workspace.as_os_str().as_bytes();
    let started = match sinks.trace.clone() {
        Some(trace) => start(&plan.attempt_id, trace, workspace, tokens),
        None => Err(ObserveStartError::Setup("trace_unavailable")),
    };
    match started {
        Ok(run) => Ok(NativeObservation::Running(run)),
        Err(error) => Err(refusal(
            ErrorCode::ObserverUnavailable,
            ErrorStage::Preparing,
            Remediation::HostSetup,
            format!(
                "the macos-closed-v1 observer could not attach: {error}; an ES-capable SDK and an Endpoint Security entitled executable are required"
            ),
        )),
    }
}

/// Inputs already established by the real handshake. Tests replace the host
/// source, but use this same custody replay, token selection and attachment.
struct CustodySetup {
    capacity: usize,
    supervisor: Token,
    guardian_pid: libc::pid_t,
    overflowed: bool,
}

/// Persists the guardian's identity before release (§4.9): the guardian's
/// own record arrives only when its stop ends, and losing both custodians
/// before then must not leave gc unable to establish the guardian dead.
fn write_guardian_identity(attempt_dir: &Path, token: Token) -> Result<(), JailError> {
    let identity = serde_json::json!({
        "schema": "ukai.jail.guardian-identity/1",
        "own_token": token,
        "boot_session": crate::gc::boot_session().unwrap_or_default(),
    });
    crate::state::replace_atomically(
        &attempt_dir.join(crate::state::GUARDIAN_IDENTITY_NAME),
        &serde_json::to_vec(&identity).expect("a JSON value serializes"),
    )
}

fn prepare_custody_and_observation(
    plan: &PreparedPlan,
    sinks: &Sinks,
    handshake: &mut Handshake,
    setup: CustodySetup,
    start: impl FnOnce(
        &str,
        crate::trace::SharedTrace,
        &[u8],
        &[[u32; 8]],
    ) -> Result<ObserveRun, ObserveStartError>,
) -> Result<(Custodian, NativeObservation), JailError> {
    // Observation excludes the guardian's latest exec identity; custody must
    // replay from its first identity. Select before replay consumes the queue.
    let guardian_token = handshake
        .events
        .iter()
        .rev()
        .map(|poll| *poll.event.token())
        .find(|token| token[AUDIT_TOKEN_PID] as libc::pid_t == setup.guardian_pid)
        .ok_or_else(|| spawn_error("cannot read guardian audit token"))?;
    write_guardian_identity(&plan.attempt_dir, guardian_token)?;
    let engine = supervisor_custody(
        setup.capacity,
        handshake.launcher_token,
        setup.supervisor,
        setup.guardian_pid,
        &mut handshake.events,
        setup.overflowed,
    )?;
    if engine.gapped()
        || engine.integrity_loss()
        || !engine.contains_token(&handshake.launcher_token)
    {
        return Err(spawn_error(
            "the supervisor could not verify the launcher's custody stream",
        ));
    }
    // Custody is established and the launcher is still blocked on R.
    let observation = start_observation(
        plan,
        sinks,
        &[setup.supervisor, guardian_token, handshake.launcher_token],
        start,
    )?;
    Ok((engine, observation))
}

/// The one prepared macOS boundary.
pub struct MacosPrepared {
    observation: NativeObservation,
    client: Option<CustodyClient>,
    engine: Custodian,
    a_write: RawFd,
    r_write: Fd,
    b_read: Fd,
    e_read: Fd,
    guardian: GuardianProcess,
    launcher_token: Token,
    process: ProcessRecord,
    applied: Applied,
    wall_ms: Option<u64>,
    relay: Option<TerminalRelay>,
    /// The regular-file and socket stdio relays (jail-v1 §8.3).
    stdio_relays: Vec<StdioRelay>,
    /// Rule 6 as the guardian applied it (§4.1): the limit, the headroom
    /// and whether the inherited ceiling stood in for the full 1024
    /// (amended rule 6, 2026-11-02).
    allowance: AppliedAllowance,
    profile_params: ProfileParams,
    handshake_events: Vec<es::EsPoll>,
    /// The outside proxy, the sink that tallies its results, and the
    /// loopback relay to it (§4.10); `None` without a proxy-mode network.
    proxy: Option<crate::proxy::ProxyHandle>,
    proxy_sink: Option<std::sync::Arc<crate::proxy::coverage::TraceSink>>,
    serving: Option<bridge::Serving>,
}

/// macOS authenticates the whole attempt. File modes and operator
/// requirements for executable-level binding must fail before acquisition.
pub(super) fn supports_vault(request: &crate::platform::PlanRequest) -> bool {
    let snapshot = &request.snapshot;
    snapshot.roots.vendor_state.is_some()
        && matches!(snapshot.roots.scratch, crate::policy::ScratchRoot::Managed)
        && snapshot.network.mode == crate::network::NetworkMode::Proxy
        && snapshot.launch.as_ref().is_some_and(|l| {
            !l.credentials.is_empty()
                && l.credentials.iter().all(|c| {
                    c.mode == crate::policy::CredentialMode::Vault
                        && c.vault
                            .as_ref()
                            .is_some_and(|policy| policy.binaries.is_empty())
                })
        })
}

/// Refuse unsupported native staging before the shared supervisor acquires
/// vendor state, including a state-only launch with no credential requirement.
pub(crate) fn require_supported_staging_request(
    request: &crate::platform::PlanRequest,
) -> Result<(), JailError> {
    if request.snapshot.environment.inherit_host {
        return Err(refusal(
            ErrorCode::InvalidConfig,
            ErrorStage::Preparing,
            Remediation::Configuration,
            "native execution requires a contained environment",
        ));
    }
    if request
        .requirements
        .contains(&crate::capability::Requirement::WorkspaceIsolation)
        != (request.snapshot.filesystem.workspace_mode == crate::policy::WorkspaceMode::Isolated)
    {
        return Err(refusal(
            ErrorCode::UnsupportedPlatform,
            ErrorStage::Preparing,
            Remediation::Unsupported,
            "inconsistent isolated workspace requirement",
        ));
    }
    if !supports_vault(request)
        && (request
            .requirements
            .contains(&crate::capability::Requirement::CredentialStaging)
            || request.snapshot.roots.vendor_state.is_some()
            || request
                .snapshot
                .launch
                .as_ref()
                .is_some_and(|launch| !launch.credentials.is_empty()))
    {
        return Err(staging_unavailable());
    }
    Ok(())
}

fn staging_unavailable() -> JailError {
    refusal(
        ErrorCode::UnsupportedPlatform,
        ErrorStage::Preparing,
        Remediation::Unsupported,
        "native credential staging requires an attempt-bound vault with proxy networking, managed scratch and verified vendor state",
    )
}

/// Also reject handoffs from callers bypassing the shared supervisor.
fn require_supported_staging(plan: &PreparedPlan) -> Result<(), JailError> {
    require_supported_staging_request(&plan.request)?;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let Some(launch) = &plan.launch else {
        return if supports_vault(&plan.request) {
            Err(staging_unavailable())
        } else {
            Ok(())
        };
    };
    if !supports_vault(&plan.request) || !launch.binds.is_empty() {
        return Err(staging_unavailable());
    }
    let declared = &plan
        .request
        .snapshot
        .launch
        .as_ref()
        .ok_or_else(staging_unavailable)?
        .credentials;
    if declared.len() != launch.vault.len()
        || !declared
            .iter()
            .zip(&launch.vault)
            .all(|(c, s)| c.id == s.id && c.vault.as_ref() == Some(&s.policy))
    {
        return Err(staging_unavailable());
    }
    let vendor = launch
        .vendor_state
        .as_ref()
        .ok_or_else(staging_unavailable)?;
    let fd = crate::state::anchored::fstat(vendor.fd.as_fd()).map_err(|_| staging_unavailable())?;
    let path = std::fs::symlink_metadata(&vendor.host_path).map_err(|_| staging_unavailable())?;
    if !path.is_dir()
        || (path.dev(), path.ino()) != vendor.identity
        || fd.identity() != vendor.identity
    {
        return Err(staging_unavailable());
    }
    Ok(())
}

/// The supervisor's side of `Platform::prepare` (§4.3 steps 1–5).
///
/// # Errors
/// The refusal of the step that failed; an error return leaves no boundary
/// behind (the handshake paths close their own pipes and reap their own
/// guardian).
pub fn prepare(
    mut plan: PreparedPlan,
    sinks: Sinks,
) -> Result<Box<dyn PreparedExecution>, JailError> {
    if plan.request.snapshot.lifetime_boundary.is_some() {
        return Err(refusal(
            ErrorCode::UnsupportedPlatform,
            ErrorStage::Preparing,
            Remediation::Unsupported,
            "native macOS cannot guarantee a kernel-bound lifetime",
        ));
    }
    require_supported_staging(&plan)?;
    let budget = plan.prepare_deadline;
    if budget.remaining().is_zero() {
        return Err(refusal(
            ErrorCode::PrepareTimeout,
            ErrorStage::Preparing,
            Remediation::Retry,
            "preparation did not complete within its budget: it was spent before the boundary \
             was built",
        ));
    }
    // jail-v1 §8.3: the operator's stdio is inspected before anything of
    // the attempt exists. Terminal mode hands the child only the relay's
    // pty slave, so the operator's descriptors never reach it there.
    let wants_terminal =
        plan.request.snapshot.terminal == Some(crate::policy::TerminalMode::Attached);
    let stdio_plans = stdio::plan_stdio(
        wants_terminal,
        stdio::standard_descriptors(),
        state_root(&plan.attempt_dir),
        &plan.config_dir,
    )?;

    super::workspace::prepare(&mut plan)?;
    // Step 1: client S, before any other process of the attempt exists.
    let client = create_client_s()?;

    // Step 2: the applied resources, then the record, the pipes and the
    // launch block. A failure past this point tears the client down.
    let mut relay = if wants_terminal {
        match TerminalRelay::allocate(0) {
            Ok(relay) => Some(relay),
            Err(error) => {
                let _ = client.delete();
                return Err(refusal(
                    ErrorCode::InvalidFd,
                    ErrorStage::Preparing,
                    Remediation::Configuration,
                    format!("the terminal relay could not allocate a pty: {error}"),
                ));
            }
        }
    } else {
        None
    };
    let (bridge_bound, bridge_config) =
        if plan.request.snapshot.network.mode == crate::network::NetworkMode::Proxy {
            match bridge::bind(crate::proxy::ProxyAuth::generate()) {
                Ok(bound) => {
                    let config = bound.config.clone();
                    (Some(bound), Some(config))
                }
                Err(error) => {
                    let _ = client.delete();
                    return Err(refusal(
                        ErrorCode::InvalidFd,
                        ErrorStage::Preparing,
                        Remediation::InspectState,
                        format!("the loopback bridge could not bind: {error}"),
                    ));
                }
            }
        } else {
            (None, None)
        };

    let built = build_and_spawn(&plan, relay.as_mut(), bridge_config.as_ref(), stdio_plans);
    if let Err(error) = built {
        let _ = client.delete();
        return Err(error);
    }
    let mut built = built.expect("checked above");

    // Steps 3–5: the handshake, within the preparation budget.
    let mut handshake = match handshake(
        &client,
        &mut built.b_read,
        &mut built.e_read,
        built.pipe_a_write.0,
        &mut built.guardian,
        &budget,
    ) {
        Ok(handshake) => handshake,
        Err(error) => {
            built.pipe_r_write.close();
            abort_guardian(&mut built.guardian, built.pipe_a_write.take_fd());
            deliver_before_refusal(&mut built.stdio_relays);
            let _ = client.delete();
            return Err(error);
        }
    };

    let prepared = (|| {
        let supervisor =
            es::self_token().ok_or_else(|| spawn_error("cannot read supervisor audit token"))?;
        prepare_custody_and_observation(
            &plan,
            &sinks,
            &mut handshake,
            CustodySetup {
                capacity: crate::platform::macos::custody::table_capacity(maxprocperuid()),
                supervisor,
                guardian_pid: built
                    .guardian
                    .pid
                    .expect("handshake retained the guardian child"),
                overflowed: client.ring_overflowed(),
            },
            ObserveRun::start,
        )
    })();
    let (engine, observation) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            built.pipe_r_write.close();
            abort_guardian(&mut built.guardian, built.pipe_a_write.take_fd());
            deliver_before_refusal(&mut built.stdio_relays);
            let _ = client.delete();
            return Err(error);
        }
    };
    // The outside proxy on the attempt's private socket, and the loopback
    // relay to it (§4.10): policy and secret are enforced at the proxy.
    // The launcher remains blocked until the vault and monitor are ready.
    let proxy = match bridge_bound {
        Some(bound) => match start_proxy(&plan, &sinks, &bound, handshake.launcher_token) {
            Ok(started) => Some(started),
            Err(error) => {
                built.pipe_r_write.close();
                abort_guardian(&mut built.guardian, built.pipe_a_write.take_fd());
                deliver_before_refusal(&mut built.stdio_relays);
                let _ = client.delete();
                return Err(error);
            }
        },
        None => None,
    };
    Ok(Box::new(MacosPrepared::assemble(
        &plan,
        handshake,
        PreparedParts {
            client: Some(client),
            engine,
            observation,
            spawned: built,
            relay,
            bridge: bridge_config,
            proxy,
        },
    )))
}

/// What preparation built around the handshake (§4.3 steps 1–5), for
/// [`MacosPrepared::assemble`].
struct PreparedParts {
    client: Option<CustodyClient>,
    engine: Custodian,
    observation: NativeObservation,
    spawned: Spawned,
    relay: Option<TerminalRelay>,
    bridge: Option<BridgeConfig>,
    proxy: Option<StartedProxy>,
}

/// The outside proxy, the sink that tallies its results, and the loopback
/// relay to it ([`start_proxy`]).
type StartedProxy = (
    crate::proxy::ProxyHandle,
    std::sync::Arc<crate::proxy::coverage::TraceSink>,
    bridge::Serving,
);

impl MacosPrepared {
    /// The prepared boundary: the handshake's facts — the launcher's
    /// identity, the custody events still to replay and rule 6 as the
    /// guardian reported it before `ready` — joined with what preparation
    /// built. The receipt tests assemble their boundary here too, so what
    /// reaches their receipts is what production carries.
    fn assemble(plan: &PreparedPlan, handshake: Handshake, parts: PreparedParts) -> Self {
        let PreparedParts {
            client,
            engine,
            observation,
            mut spawned,
            relay,
            bridge,
            proxy,
        } = parts;
        let (proxy, proxy_sink, serving) = match proxy {
            Some((proxy, sink, serving)) => (Some(proxy), Some(sink), Some(serving)),
            None => (None, None, None),
        };
        MacosPrepared {
            observation,
            client,
            engine,
            a_write: spawned.pipe_a_write.take_fd(),
            r_write: spawned.pipe_r_write,
            b_read: spawned.b_read,
            e_read: spawned.e_read,
            guardian: spawned.guardian,
            launcher_token: handshake.launcher_token,
            process: ProcessRecord {
                pid: handshake.launcher_token[AUDIT_TOKEN_PID],
                identity: ProcessIdentity {
                    kind: "macos_audit_token".to_owned(),
                    value: audit_token_value(handshake.launcher_token),
                },
            },
            applied: build_applied(
                plan,
                &spawned.profile_params,
                bridge.as_ref(),
                relay.is_some(),
            ),
            profile_params: spawned.profile_params,
            wall_ms: plan
                .request
                .snapshot
                .limits
                .wall
                .as_ref()
                .and_then(|wall| wall.value.parse::<u64>().ok()),
            relay,
            stdio_relays: spawned.stdio_relays,
            // Rule 6 (§4.1, D13): the receipt records the allowance the
            // guardian applied and reported before `ready`, never a plan of
            // the supervisor's own.
            allowance: handshake.allowance,
            handshake_events: handshake.events,
            proxy,
            proxy_sink,
            serving,
        }
    }
}

/// The native relay hands its connections to the policy proxy over
/// anonymous socket pairs. Authentication happens before vault substitution.
fn start_proxy(
    plan: &PreparedPlan,
    sinks: &Sinks,
    bound: &bridge::Bound,
    launcher: Token,
) -> Result<StartedProxy, JailError> {
    let rules = plan
        .request
        .snapshot
        .network
        .proxy_rules()
        .map_err(|error| {
            refusal(
                ErrorCode::InvalidConfig,
                ErrorStage::Preparing,
                Remediation::Configuration,
                format!("the proxy rules do not parse: {error}"),
            )
        })?;
    let sink = std::sync::Arc::new(crate::proxy::coverage::TraceSink::new(
        &plan.attempt_id,
        sinks.trace.clone(),
    ));
    let vault = if let Some(launch) = plan.launch.as_ref().filter(|l| !l.vault.is_empty()) {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let unavailable = |reason: String| {
            refusal(
                ErrorCode::CredentialUnavailable,
                ErrorStage::Preparing,
                Remediation::Configuration,
                format!("native vault preparation failed: {reason}"),
            )
        };
        let vault = std::sync::Arc::new(
            crate::vault::Vault::new(&plan.attempt_id, launch.vault.clone())
                .map_err(unavailable)?
                .with_strict_agent(&plan.request.snapshot.development)
                .with_limits(plan.request.snapshot.development.limits.clone()),
        );
        super::start_attempt_monitor(&vault, &plan.attempt_id, sinks.trace.clone())
            .map_err(unavailable)?;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(scratch_path(plan).join("vault-ca.pem"))
            .and_then(|mut file| file.write_all(vault.ca_pem().as_bytes()))
            .map_err(|e| unavailable(e.to_string()))?;
        Some(vault)
    } else {
        None
    };
    let (proxy, connect) =
        crate::proxy::start_native(rules, bound.config.auth.clone(), sink.clone(), vault).map_err(
            |error| {
                refusal(
                    ErrorCode::BackendUnavailable,
                    ErrorStage::Preparing,
                    Remediation::InspectState,
                    format!("the outside proxy could not be started: {error}"),
                )
            },
        )?;
    let serving = if plan.request.snapshot.development.strict_vault {
        bridge::serve_strict(plan, launcher, &bound.http, connect)
    } else {
        bridge::serve(
            bridge::Bound {
                http: bound.http.try_clone().map_err(|error| {
                    refusal(
                        ErrorCode::InvalidFd,
                        ErrorStage::Preparing,
                        Remediation::InspectState,
                        format!("the HTTP listener could not be shared: {error}"),
                    )
                })?,
                socks: bound.socks.try_clone().map_err(|error| {
                    refusal(
                        ErrorCode::InvalidFd,
                        ErrorStage::Preparing,
                        Remediation::InspectState,
                        format!("the SOCKS listener could not be shared: {error}"),
                    )
                })?,
                config: bound.config.clone(),
            },
            connect,
        )
    }
    .map_err(|error| {
        refusal(
            ErrorCode::BackendUnavailable,
            ErrorStage::Preparing,
            Remediation::InspectState,
            format!("the loopback relay could not be started: {error}"),
        )
    })?;
    Ok((proxy, sink, serving))
}

/// Everything the spawn created, for the handshake.
struct Spawned {
    b_read: Fd,
    e_read: Fd,
    pipe_a_write: Fd,
    pipe_r_write: Fd,
    profile_params: ProfileParams,
    guardian: GuardianProcess,
    stdio_relays: Vec<StdioRelay>,
}

pub(crate) fn create_guardian_record(attempt_dir: &Path) -> Result<PathBuf, JailError> {
    let record_path = attempt_dir.join(crate::state::GUARDIAN_RECORD_NAME);
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(&record_path)
        .map_err(|error| {
            refusal(
                ErrorCode::StateWriteFailed,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("the guardian record could not be created: {error}"),
            )
        })?;
    Ok(record_path)
}

fn build_and_spawn(
    plan: &PreparedPlan,
    mut relay: Option<&mut TerminalRelay>,
    bridge: Option<&BridgeConfig>,
    stdio_plans: [StdioPlan; 3],
) -> Result<Spawned, JailError> {
    let record_path = create_guardian_record(&plan.attempt_dir)?;
    let mut pipe_a = Pipe::new()?;
    let mut pipe_b = Pipe::new()?;
    let mut pipe_r = Pipe::new()?;
    let mut pipe_e = Pipe::new()?;
    let b_read = Fd::nonblocking(pipe_b.take_read())?;
    let e_read = Fd::nonblocking(pipe_e.take_read())?;

    let exe = std::env::current_exe().map_err(|error| {
        refusal(
            ErrorCode::BackendUnavailable,
            ErrorStage::Preparing,
            Remediation::InspectState,
            format!("the executable's path could not be read: {error}"),
        )
    })?;
    let slave_fd = relay.as_deref().and_then(TerminalRelay::slave_fd);
    // jail-v1 §8.3: a regular file or socket reaches the child as a
    // supervisor-owned pipe end. The guardian passes it on as that stream
    // and closes its copy after the spawn, like every stdio source.
    let mut detached_stdio = [FdAction::Fd(0), FdAction::Fd(1), FdAction::Fd(2)];
    let mut stdio_relays = Vec::new();
    let mut child_ends = Vec::new();
    for (fd, stdio_plan) in (0..).zip(stdio_plans) {
        if let StdioPlan::Relay { socket } = stdio_plan {
            let (stdio_relay, child_end) = StdioRelay::attach(fd, socket)?;
            detached_stdio[fd as usize] = FdAction::Fd(child_end.as_raw_fd());
            stdio_relays.push(stdio_relay);
            child_ends.push(child_end);
        }
    }
    let sigmask = capture_mask();
    let mut argv = plan.argv.clone();
    let mut envp = child_envp(plan, bridge);
    if plan.request.snapshot.development.agent_shell {
        super::strict::shell::configure(
            plan.launch_name.as_deref(),
            plan.exec_pins.len(),
            &mut argv,
            &mut envp,
        )
        .map_err(profile_error)?;
    }
    let launcher = launcher_argv(&exe, pipe_r.read, pipe_e.write, slave_fd, sigmask, &argv)?;
    let mut profile_params = profile_params(plan, bridge)?;
    profile_params.terminal_slave = relay.as_deref().map(|r| PathBuf::from(r.device()));
    let profile_source = seatbelt::try_generate(&profile_params).map_err(profile_error)?;
    let block = LaunchBlock {
        sandbox_exec_path: "/usr/bin/sandbox-exec".to_owned(),
        sbpl_profile_source: profile_source,
        child_argv: launcher,
        child_envp: envp,
        working_dir: working_dir(plan)?,
        stdio: match slave_fd {
            // In terminal mode the relay's pty slave is the child's standard
            // descriptors (§4.11); the launcher takes it as controlling
            // terminal with TIOCSCTTY.
            Some(slave) => [
                FdAction::Fd(slave),
                FdAction::Fd(slave),
                FdAction::Fd(slave),
            ],
            None => detached_stdio,
        },
        // §4.2: the terminal signals the guardian ignores come back to their
        // default disposition, and the mask is the supervisor's inherited
        // one.
        sigdef: vec![
            libc::SIGPIPE,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGTSTP,
            libc::SIGTTIN,
            libc::SIGTTOU,
        ],
        sigmask,
        setsid: true,
        launcher_read_fd: pipe_r.read,
        launcher_error_fd: pipe_e.write,
        terminal: slave_fd.is_some(),
        grace_ms: u32::try_from(STOP_GRACE_NS / 1_000_000).unwrap_or(u32::MAX),
    };
    let block_path = plan.attempt_dir.join("launch-block");
    std::fs::write(&block_path, launch_block::encode(&block)).map_err(|error| {
        refusal(
            ErrorCode::StateWriteFailed,
            ErrorStage::Preparing,
            Remediation::InspectState,
            format!("the launch block could not be written: {error}"),
        )
    })?;
    // File::open handles the native path and sets CLOEXEC atomically.
    let block_fd = Fd(std::fs::File::open(&block_path)
        .map_err(|error| {
            refusal(
                ErrorCode::InvalidFd,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("the launch block could not be reopened: {error}"),
            )
        })?
        .into_raw_fd());

    let record_arg = record_path.to_str().ok_or_else(|| {
        refusal(
            ErrorCode::InvalidConfig,
            ErrorStage::Preparing,
            Remediation::Configuration,
            "the attempt directory's path is not UTF-8; the guardian argv is text",
        )
    })?;
    let args = vec![
        "__guardian".to_owned(),
        record_arg.to_owned(),
        pipe_a.read.to_string(),
        pipe_b.write.to_string(),
        pipe_r.read.to_string(),
        pipe_e.write.to_string(),
        block_fd.0.to_string(),
    ];
    let mut inherited = vec![
        pipe_a.read,
        pipe_b.write,
        pipe_r.read,
        pipe_e.write,
        block_fd.0,
    ];
    inherited.extend(slave_fd);
    inherited.extend(child_ends.iter().map(AsRawFd::as_raw_fd));
    let guardian_pid = spawn_self(&exe, &args, &inherited)?;
    // Pipe drops close EVERY child end. Of the handshake pipes only these
    // four ends remain owned by the supervisor; B/E EOF and R cancellation
    // now have meaning. The stdio relays' child ends close here too, so a
    // relayed stream ends when the members holding it do; the supervisor
    // keeps each relay's own end and its duplicate of the operator's
    // descriptor.
    if let Some(relay) = relay.as_mut() {
        relay.close_slave();
    }
    drop(child_ends);
    Ok(Spawned {
        b_read,
        e_read,
        pipe_a_write: Fd(pipe_a.take_write()),
        pipe_r_write: Fd(pipe_r.take_write()),
        profile_params,
        guardian: GuardianProcess::new(guardian_pid),
        stdio_relays,
    })
}

// ---------------------------------------------------------------------------
// The handshake (§4.3 steps 3–5)
// ---------------------------------------------------------------------------

/// What the handshake leaves behind.
struct Handshake {
    launcher_token: Token,
    // Retained in delivery order, consumed by replay after custodian registration.
    events: Vec<es::EsPoll>,
    /// Rule 6 as the guardian applied it and the kernel confirmed it
    /// (§4.1), from the `allowance` frame before `ready`: what every
    /// receipt records.
    allowance: AppliedAllowance,
}

/// Register both custodians before replay, using G's first observed token so
/// its subsequent exec transitions remain part of the same sequenced stream.
fn supervisor_custody(
    capacity: usize,
    launcher: Token,
    supervisor: Token,
    guardian_pid: libc::pid_t,
    retained: &mut Vec<es::EsPoll>,
    overflowed: bool,
) -> Result<Custodian, JailError> {
    let guardian = retained
        .iter()
        .map(|poll| *poll.event.token())
        .find(|token| token[AUDIT_TOKEN_PID] as libc::pid_t == guardian_pid)
        .ok_or_else(|| spawn_error("the supervisor never observed the guardian's identity"))?;
    let mut engine = Custodian::new(capacity).with_stop(SETTLE_NS, STOP_BUDGET_NS);
    engine.expect_root(launcher[AUDIT_TOKEN_PID] as libc::pid_t);
    for token in [supervisor, guardian] {
        engine
            .register_custodian(token)
            .map_err(|_| spawn_error("cannot register custody identities"))?;
    }
    replay_retained(&mut engine, retained);
    if overflowed {
        engine.note_stream_gap();
    }
    Ok(engine)
}

fn synchronize_supervisor(
    engine: &mut Custodian,
    source: &mut impl super::guardian::stop::CustodySource,
) {
    // A bounded delivery wait expiring says nothing about lost messages.
    // Keep polling; root entry, sequence checks and real overflow decide.
    let _ = source.synchronize(TICK_MS);
    if source.gapped() {
        engine.note_stream_gap();
    }
}

fn replay_retained(engine: &mut Custodian, retained: &mut Vec<es::EsPoll>) {
    let events = std::mem::take(retained);
    engine.replay_handshake(&events);
}

fn apply_supervisor_event(
    engine: &mut Custodian,
    poll: &es::EsPoll,
    signaller: &mut dyn Signaller,
) {
    if engine.stop().begun() {
        engine.apply_polled_during_stop(poll, signaller);
    } else {
        engine.apply_polled(poll);
    }
}

fn handshake_timeout() -> JailError {
    refusal(
        ErrorCode::PrepareTimeout,
        ErrorStage::Preparing,
        Remediation::Retry,
        "the guardian did not complete the launch handshake within the preparation budget",
    )
}

/// Reaps an aborted preparation. Once reaped, the child handle cannot wait
/// for or signal a subsequently reused numeric PID.
/// A refusal after the spawn still delivers what the attempt's processes
/// wrote to relayed output before `blocked`, such as `sandbox-exec`'s own
/// diagnostic, within one idle window: without the relay that text went
/// to the operator's descriptor directly. The refusal is the outcome either
/// way, so a delivery failure here adds nothing to it.
fn deliver_before_refusal(relays: &mut Vec<StdioRelay>) {
    let _ = stdio::drain_output_relays(relays, stdio::OUTPUT_DRAIN_IDLE, stdio::OUTPUT_DRAIN_IDLE);
}

fn abort_guardian(guardian: &mut GuardianProcess, pipe_a_write: RawFd) {
    // SAFETY: a plain close of a descriptor this process owns.
    unsafe { libc::close(pipe_a_write) };
    let deadline = Instant::now() + Duration::from_secs(1);
    while !guardian.poll() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    guardian.end();
}

/// What the handshake reads from client S (§4.3 steps 3–5): the custody
/// stream and its synchronization. Production passes S itself; the tests
/// drive the same handshake from a scripted stream beside a fake guardian
/// writing the guardian's own B frames, which needs no ES entitlement.
trait HandshakeStream {
    /// One bounded synchronization of the stream; `true` once synchronized.
    fn drain(&self, timeout_ms: u32) -> bool;
    /// The next custody event, if one waits.
    fn poll_full(&self) -> Option<es::EsPoll>;
    /// Whether the stream dropped messages.
    fn ring_overflowed(&self) -> bool;
}

impl HandshakeStream for CustodyClient {
    fn drain(&self, timeout_ms: u32) -> bool {
        CustodyClient::drain(self, timeout_ms)
    }
    fn poll_full(&self) -> Option<es::EsPoll> {
        CustodyClient::poll_full(self)
    }
    fn ring_overflowed(&self) -> bool {
        CustodyClient::ring_overflowed(self)
    }
}

/// The handshake of §4.3 steps 3–5, within the preparation budget.
fn handshake(
    client: &impl HandshakeStream,
    b_read: &mut Fd,
    e_read: &mut Fd,
    pipe_a_write: RawFd,
    guardian: &mut GuardianProcess,
    budget: &ContinuousDeadline,
) -> Result<Handshake, JailError> {
    let deadline = Instant::now() + budget.remaining();
    let guardian_pid = guardian.pid.expect("the spawned guardian is still owned");
    let mut reader = BReader::default();
    // `allowance`, then `ready` (step 3). A guardian that dies names its
    // failing step on stderr and its exit status here. Rule 6's report is
    // required, exactly once, before `ready`: the receipt records the
    // allowance the guardian applied, and there is no other source for it.
    // While waiting for pipe input, let the ES delivery queue run without
    // issuing a synchronization request on every poll. The required barrier
    // after the launcher's blocked report still runs below.
    let mut ready = false;
    let mut allowance = None;
    let mut events = Vec::new();
    loop {
        for frame in read_b(&mut reader, b_read, guardian)? {
            if ready {
                return Err(out_of_order(&frame));
            }
            ready = ready_step(frame, &mut allowance)?;
        }
        if ready {
            break;
        }
        if Instant::now() >= deadline {
            return Err(handshake_timeout());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // The launcher's fork: the first event on S whose pid is not the
    // guardian's own (§4.2). The launcher's `blocked` on E rides alongside.
    let mut launcher_token: Option<Token> = None;
    let mut blocked_seen = false;
    let mut synced_after_block = false;
    loop {
        while let Some(poll) = client.poll_full() {
            track_launcher(&mut launcher_token, guardian_pid, &poll.event);
            events.push(poll);
        }
        if let Some(report) = read_e(e_read) {
            if report.is_empty() {
                // End-of-file on E before `blocked`: the launcher never ran.
                return Err(exec_report_refusal(&[]));
            }
            if crate::platform::macos::launcher::is_blocked_report(&report) {
                blocked_seen = true;
            } else if launcher_token.is_some() {
                // An exec report before `blocked` cannot happen in the
                // grammar; treat it as what it is, a failed launch.
                return Err(exec_report_refusal(&report));
            }
        }
        // A blocked launcher cannot exec again before R. Synchronize S
        // AFTER observing blocked, then consume the queued exec transitions,
        // so the token sent on A cannot still be sandbox-exec's/fork's token.
        if blocked_seen && !synced_after_block && client.drain(TICK_MS) {
            while let Some(poll) = client.poll_full() {
                track_launcher(&mut launcher_token, guardian_pid, &poll.event);
                events.push(poll);
            }
            if client.ring_overflowed() {
                return Err(spawn_error("custody overflow during the launch handshake"));
            }
            synced_after_block = true;
        }
        if let (Some(token), true) = (launcher_token, blocked_seen && synced_after_block) {
            // Step 5: the launcher's current token goes on A. The guardian's
            // next frame is `token-seen`; anything else (a second
            // `allowance` included) is out of the grammar and refuses.
            write_frame(pipe_a_write, &encode_launcher_token(&token))?;
            loop {
                if let Some(frame) = read_b(&mut reader, b_read, guardian)?.into_iter().next() {
                    if !matches!(frame, BFrame::TokenSeen) {
                        return Err(out_of_order(&frame));
                    }
                    return Ok(Handshake {
                        launcher_token: token,
                        events,
                        allowance: allowance.expect("`ready` required the allowance"),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(handshake_timeout());
                }
                std::thread::sleep(Duration::from_millis(1));
                while let Some(poll) = client.poll_full() {
                    events.push(poll);
                }
            }
        }
        // Continue decoding whole frames; never consume a byte just to
        // probe EOF (that would corrupt the next length prefix).
        if !read_b(&mut reader, b_read, guardian)?.is_empty() {
            return Err(spawn_error(
                "unexpected guardian frame before launcher token",
            ));
        }
        if Instant::now() >= deadline {
            return Err(handshake_timeout());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// One frame of step 3 on B: exactly one `allowance`, then `ready` (which
/// returns `true`). `ready` without the allowance, a second allowance, or
/// any other frame refuses: the receipt has no other source for rule 6.
fn ready_step(frame: BFrame, allowance: &mut Option<AppliedAllowance>) -> Result<bool, JailError> {
    match frame {
        BFrame::Allowance(applied) if allowance.is_none() => {
            *allowance = Some(applied);
            Ok(false)
        }
        BFrame::Ready if allowance.is_some() => Ok(true),
        BFrame::Ready => Err(refusal(
            ErrorCode::BackendUnavailable,
            ErrorStage::Preparing,
            Remediation::InspectState,
            "the guardian answered `ready` without reporting its applied process allowance \
             (rule 6)",
        )),
        other => Err(out_of_order(&other)),
    }
}

fn out_of_order(frame: &BFrame) -> JailError {
    refusal(
        ErrorCode::BackendUnavailable,
        ErrorStage::Preparing,
        Remediation::InspectState,
        format!("the guardian sent {frame:?} out of order in the handshake"),
    )
}

/// One bounded poll slice of B. Returns the frames that completed.
fn read_b(
    reader: &mut BReader,
    b_read: &mut Fd,
    guardian: &mut GuardianProcess,
) -> Result<Vec<BFrame>, JailError> {
    let mut buffer = [0u8; MAX_FRAME_BYTES + 4];
    match b_read.read(&mut buffer) {
        Ok(0) => {
            let code = guardian.exit_code();
            Err(refusal(
                ErrorCode::BackendUnavailable,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("the guardian exited during the handshake (exit {code})"),
            ))
        }
        Ok(n) => reader.feed(&buffer[..n]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(Vec::new()),
        Err(error) => Err(refusal(
            ErrorCode::InvalidFd,
            ErrorStage::Preparing,
            Remediation::InspectState,
            format!("read from B failed: {error}"),
        )),
    }
}

/// Select the first non-guardian child, then follow that pid's exec tokens.
fn track_launcher(current: &mut Option<Token>, guardian_pid: libc::pid_t, event: &EsEvent) {
    match *event {
        EsEvent::Fork { token }
            if current.is_none() && token[AUDIT_TOKEN_PID] as libc::pid_t != guardian_pid =>
        {
            *current = Some(token)
        }
        EsEvent::Exec { token }
            if current.is_some_and(|old| old[AUDIT_TOKEN_PID] == token[AUDIT_TOKEN_PID]) =>
        {
            *current = Some(token)
        }
        _ => {}
    }
}

/// One nonblocking read of E; `None` when nothing waits.
fn read_e(e_read: &mut Fd) -> Option<Vec<u8>> {
    let mut buffer = [0u8; 16];
    match e_read.read(&mut buffer) {
        Ok(0) => Some(Vec::new()),
        Ok(n) => Some(buffer[..n].to_vec()),
        Err(_) => None,
    }
}

/// A failed exec report on E (§4.3 step 7): the attempt is refused with the
/// Linux error pipe's distinctions (X04, review F5, J14).
fn exec_report_refusal(report: &[u8]) -> JailError {
    let (errno_name, detail) = crate::platform::macos::launcher::exec_failure_parts(report);
    let (code, message) = match detail {
        Some(detail) => (
            detail.error_code(),
            format!(
                "the target's exec failed ({errno_name}): {}",
                detail.explanation()
            ),
        ),
        None => (
            ErrorCode::ExecFailed,
            format!("the target's exec failed: {errno_name}"),
        ),
    };
    refusal(
        code,
        ErrorStage::Released,
        Remediation::Configuration,
        message,
    )
}

/// Writes one frame to A in full.
fn write_frame(fd: RawFd, payload: &[u8]) -> Result<(), JailError> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(spawn_error("invalid supervisor frame length"));
    }
    let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(payload);
    write_bytes(fd, &frame)
}

fn write_bytes(fd: RawFd, frame: &[u8]) -> Result<(), JailError> {
    let mut written = 0usize;
    while written < frame.len() {
        // SAFETY: the buffer is live and only `written` past its start.
        let n = unsafe { libc::write(fd, frame[written..].as_ptr().cast(), frame.len() - written) };
        if n <= 0 {
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            return Err(refusal(
                ErrorCode::InvalidFd,
                ErrorStage::Preparing,
                Remediation::InspectState,
                format!("write to A failed: {}", std::io::Error::last_os_error()),
            ));
        }
        written += n as usize;
    }
    Ok(())
}

/// A remains the guardian's liveness channel. R alone carries release.
fn release_launcher(
    a_write: RawFd,
    r_write: &mut Fd,
    deadline_ns: Option<u64>,
) -> Result<(), JailError> {
    let release = deadline_ns.map_or_else(encode_release_without_deadline, encode_release_deadline);
    write_frame(a_write, &release)?;
    write_bytes(r_write.0, b"L")?;
    r_write.close();
    Ok(())
}

/// The PID is a child ownership capability only until waitpid reaps it.
/// Keep the cached status separately; every later cleanup becomes a no-op.
struct GuardianProcess {
    pid: Option<libc::pid_t>,
    status: Option<i32>,
}

impl GuardianProcess {
    fn new(pid: libc::pid_t) -> Self {
        assert!(pid > 0);
        Self {
            pid: Some(pid),
            status: None,
        }
    }

    fn poll(&mut self) -> bool {
        self.poll_with(&mut wait_guardian)
    }

    fn poll_with(
        &mut self,
        wait: &mut impl FnMut(libc::pid_t, bool) -> std::io::Result<Option<i32>>,
    ) -> bool {
        let Some(pid) = self.pid else {
            return true;
        };
        match wait(pid, true) {
            Ok(None) => false,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => false,
            Ok(status) => {
                self.status = status;
                self.pid = None;
                true
            }
            Err(_) => {
                self.pid = None;
                true
            }
        }
    }

    fn exit_code(&mut self) -> i32 {
        self.poll();
        self.status
            .filter(|status| libc::WIFEXITED(*status))
            .map_or(-1, |status| libc::WEXITSTATUS(status))
    }

    fn end(&mut self) -> bool {
        self.end_with(&mut wait_guardian, &mut |pid| {
            // SAFETY: only an owned, unreaped direct child reaches this call.
            if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        })
    }

    fn end_with(
        &mut self,
        wait: &mut impl FnMut(libc::pid_t, bool) -> std::io::Result<Option<i32>>,
        kill: &mut impl FnMut(libc::pid_t) -> std::io::Result<()>,
    ) -> bool {
        if self.poll_with(wait) {
            return false;
        }
        let pid = self.pid.expect("poll kept ownership of the live child");
        if kill(pid).is_err() {
            return false;
        }
        loop {
            match wait(pid, false) {
                Ok(None) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(status) => {
                    self.status = status;
                    break;
                }
                Err(_) => break,
            }
        }
        self.pid = None;
        true
    }
}

fn wait_guardian(pid: libc::pid_t, nonblocking: bool) -> std::io::Result<Option<i32>> {
    let mut status = 0;
    // SAFETY: wait only for the positive PID of this owned direct child.
    let reaped = unsafe {
        libc::waitpid(
            pid,
            &mut status,
            if nonblocking { libc::WNOHANG } else { 0 },
        )
    };
    if reaped < 0 {
        Err(std::io::Error::last_os_error())
    } else if reaped == 0 {
        Ok(None)
    } else {
        Ok(Some(status))
    }
}

// ---------------------------------------------------------------------------
// PreparedExecution
// ---------------------------------------------------------------------------

impl PreparedExecution for MacosPrepared {
    fn boundary(&self) -> BoundaryIdentity {
        let mut details = serde_json::Map::new();
        details.insert(
            "custody".to_owned(),
            serde_json::Value::from("es_descendants"),
        );
        details.insert("defense".to_owned(), serde_json::Value::from("seatbelt"));
        details.insert("native_execution".to_owned(), serde_json::json!("preview"));
        if let Some(vault) = self
            .proxy
            .as_ref()
            .and_then(crate::proxy::ProxyHandle::vault_details)
        {
            details.insert("vault".to_owned(), vault);
        }
        details.insert(
            "owner_loss_termination".to_owned(),
            serde_json::json!(false),
        );
        details.insert(
            "profile_digest".to_owned(),
            serde_json::json!(seatbelt::template_digest()),
        );
        details.insert(
            "profile_parameters".to_owned(),
            self.profile_params.receipt(),
        );
        details.insert(
            "handshake_events_pending".to_owned(),
            serde_json::Value::from(self.handshake_events.len()),
        );
        insert_process_allowance(&mut details, &self.allowance);
        BoundaryIdentity {
            boundary: BoundaryKind::NativeTree,
            verification_scope: VerificationScope::AttemptTree,
            native: Some(NativeLifetime {
                os: Os::Macos,
                details,
            }),
            process: Some(self.process.clone()),
            // The backend is this binary's native tier; the version is the
            // crate's own, as `bubblewrap` names the Linux backend's program
            // and this names the binary that is both custodian.
            backend: Some("ukai-jail-macos".to_owned()),
            backend_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        }
    }

    fn applied(&self) -> Option<Applied> {
        Some(self.applied.clone())
    }

    fn release(
        self: Box<Self>,
    ) -> Result<Box<dyn crate::platform::RunningExecution>, Box<ReleaseFailure>> {
        self.release_inner()
            .map(|running| Box::new(running) as Box<dyn crate::platform::RunningExecution>)
    }

    fn abort(mut self: Box<Self>) -> Result<Teardown, JailError> {
        Ok(self.abort_inner())
    }
}

impl MacosPrepared {
    fn release_inner(mut self) -> Result<MacosRunning, Box<ReleaseFailure>> {
        // §4.3 step 6: the release deadline on A, then the release byte on
        // R. The deadline is continuous-clock nanoseconds; both custodians
        // arm their wall from release, and it counts sleep.
        let release_ns = es::continuous_time_ns();
        let deadline_ns = self.wall_ms.map(|ms| {
            release_ns
                .saturating_add(ms.saturating_mul(1_000_000))
                .min(NO_DEADLINE - 1)
        });
        let fail = |error: JailError, teardown: Teardown| {
            Box::new(ReleaseFailure {
                error,
                teardown: Some(teardown),
            })
        };
        if let Err(error) = release_launcher(self.a_write, &mut self.r_write, deadline_ns) {
            return Err(fail(
                error.in_stage(ErrorStage::Released),
                self.abort_inner(),
            ));
        }
        Ok(MacosRunning::from_prepared(self, release_ns))
    }

    /// Tears the prepared boundary down without running the target: A's
    /// end-of-file is the guardian's stop, and the blocked launcher — the
    /// only member — is killed by token like any other (§4.5, §4.3).
    fn abort_inner(&mut self) -> Teardown {
        self.r_write.close();
        if self.a_write >= 0 {
            // SAFETY: a plain close of a descriptor this process owns.
            unsafe { libc::close(self.a_write) };
            self.a_write = -1;
        }
        self.engine.begin_stop(es::continuous_time_ns());
        let _ = es::signal_by_token(&self.launcher_token, libc::SIGKILL);
        let tree = self.settle_guardian(GUARDIAN_TAIL);
        if let Some(client) = self.client.take() {
            let _ = client.delete();
        }
        Teardown { tree }
    }

    /// The live client, until [`MacosPrepared::abort_inner`] deletes it.
    fn custody(&self) -> &CustodyClient {
        self.client
            .as_ref()
            .expect("the client is deleted only at teardown")
    }

    fn settle_guardian(&mut self, tail: Duration) -> Option<TreeObservation> {
        let deadline = Instant::now() + tail;
        let mut reader = BReader::default();
        let mut record = None;
        let mut own = None;
        loop {
            synchronize_supervisor(
                &mut self.engine,
                &mut self.client.as_ref().expect("live custody client"),
            );
            while let Some(poll) = self.custody().poll_full() {
                apply_supervisor_event(&mut self.engine, &poll, &mut EsSignaller);
            }
            if self.custody().ring_overflowed() {
                self.engine.note_stream_gap();
            }
            if own.is_none() {
                own = self.engine.tick(es::continuous_time_ns(), &mut EsSignaller);
            }
            let mut buffer = [0u8; MAX_FRAME_BYTES + 4];
            match self.b_read.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if receive_guardian_record(
                        &mut reader,
                        &buffer[..n],
                        &mut record,
                        &self.allowance,
                    )
                    .is_err()
                    {
                        break;
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
            if record.is_some()
                || own.is_some_and(|result| result.drained())
                || self.guardian.poll()
                || Instant::now() >= deadline
            {
                break;
            }
        }
        self.guardian.end();
        let guardian_integrity = record
            .as_ref()
            .and_then(|r| r.get("reason"))
            .and_then(serde_json::Value::as_str)
            == Some("integrity");
        let integrity = self.engine.integrity_loss() || guardian_integrity;
        let guardian_drained = record
            .as_ref()
            .and_then(|r| r.get("drained"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let drained = own.is_some_and(|result| result.drained()) || guardian_drained;
        let tree_empty = (!integrity && drained).then_some(true);
        Some(TreeObservation {
            tree_empty,
            verified_at: tree_empty.map(|_| SystemTime::now()),
            verification_scope: VerificationScope::AttemptTree,
            integrity: if tree_empty == Some(true) {
                Integrity::Verified
            } else if integrity {
                Integrity::Lost
            } else {
                Integrity::Pending
            },
        })
    }
}

// ---------------------------------------------------------------------------
// The running execution: §4.4–§4.6
// ---------------------------------------------------------------------------

/// The supervisor's custodian state while the target runs.
struct MacosRunning {
    tool_owner: Option<u32>,
    observation: NativeObservation,
    observation_loss_reported: bool,
    client: Option<CustodyClient>,
    engine: Custodian,
    a_write: RawFd,
    b_read: Fd,
    e_read: Fd,
    b_reader: BReader,
    guardian: GuardianProcess,
    guardian_record: Option<serde_json::Value>,
    guardian_lost: bool,
    guardian_stalled: bool,
    /// Errors found at settlement, drained into the settled receipt's
    /// `errors[]`: custodian losses during the stop (J16 §4.6) and stdio
    /// output that could not be delivered after the tree ended (§8.3).
    settlement_errors: Vec<crate::records::JailError>,
    /// Whether the guardian's loss already reached the run loop as an event,
    /// so the settlement drain does not name it twice.
    loss_reported: bool,
    launcher_token: Token,
    target_token: Option<Token>,
    exec_confirmed: bool,
    release_ns: u64,
    wall_ns: u64,
    wall_expired: bool,
    settled_at_ns: Option<u64>,
    /// The whole-stop phase marks (NC09/NC11): when the supervisor first
    /// began the stop, when its machine produced a result, when the
    /// guardian's record arrived, and (existing) when the receipt settled —
    /// all on the continuous clock, so an operator's independent oracle can
    /// be reconciled against the machine's own view.
    stop_requested_ns: Option<u64>,
    stop_result_ns: Option<u64>,
    guardian_record_ns: Option<u64>,
    limits: Vec<AppliedLimit>,
    stop: Option<StopDrive>,
    stop_result: Option<StopResult>,
    integrity_lost: bool,
    events: u64,
    peak_members: usize,
    relay: Option<TerminalRelay>,
    stdio_relays: Vec<StdioRelay>,
    target_was_stopped: bool,
    allowance: AppliedAllowance,
    profile_params: ProfileParams,
    handshake_events: Vec<es::EsPoll>,
    /// The outside proxy, its tally, and the loopback relay (§4.10).
    proxy: Option<crate::proxy::ProxyHandle>,
    proxy_sink: Option<std::sync::Arc<crate::proxy::coverage::TraceSink>>,
    serving: Option<bridge::Serving>,
    bridge_stopped_at: Option<u128>,
    bridge_unattributable: u64,
    final_vault: Option<serde_json::Value>,
}

/// The cooperative grace, then the stop (§4.5).
struct StopDrive {
    reason: StopReason,
    grace_ends_ns: u64,
    begun: bool,
}

impl MacosRunning {
    fn from_prepared(prepared: MacosPrepared, release_ns: u64) -> Self {
        let events = prepared.engine.seq().counts().into_iter().sum();
        let peak_members = prepared.engine.live_count();
        Self {
            tool_owner: super::strict::tools::owner(),
            observation: prepared.observation,
            observation_loss_reported: false,
            client: prepared.client,
            engine: prepared.engine,
            a_write: prepared.a_write,
            b_read: prepared.b_read,
            e_read: prepared.e_read,
            b_reader: BReader::default(),
            guardian: prepared.guardian,
            guardian_record: None,
            guardian_lost: false,
            guardian_stalled: false,
            settlement_errors: Vec::new(),
            loss_reported: false,
            launcher_token: prepared.launcher_token,
            target_token: None,
            exec_confirmed: false,
            release_ns,
            wall_ns: prepared
                .wall_ms
                .map_or(0, |ms| ms.saturating_mul(1_000_000)),
            wall_expired: false,
            settled_at_ns: None,
            stop_requested_ns: None,
            stop_result_ns: None,
            guardian_record_ns: None,
            limits: prepared.applied.limits,
            stop: None,
            stop_result: None,
            integrity_lost: false,
            events,
            peak_members,
            relay: prepared.relay,
            stdio_relays: prepared.stdio_relays,
            target_was_stopped: false,
            allowance: prepared.allowance,
            profile_params: prepared.profile_params,
            handshake_events: prepared.handshake_events,
            proxy: prepared.proxy,
            proxy_sink: prepared.proxy_sink,
            serving: prepared.serving,
            bridge_stopped_at: None,
            bridge_unattributable: 0,
            final_vault: None,
        }
    }

    /// The live client, until [`MacosRunning::drop`] deletes it.
    fn custody(&self) -> &CustodyClient {
        self.client
            .as_ref()
            .expect("the client is deleted only at the end")
    }

    /// Whether the target's exit has been observed on S.
    fn target_ended(&self) -> bool {
        self.target_token
            .is_some_and(|token| !self.engine.contains_token(&token))
    }

    /// Applies one drained event to the engine; returns the run event it
    /// carries (the §4.3 step 7 and §4.4 mapping).
    fn apply_event(&mut self, poll: &es::EsPoll) -> Option<RunEvent> {
        let gapped = self.engine.gapped();
        self.events = self.events.saturating_add(1);
        apply_supervisor_event(&mut self.engine, poll, &mut EsSignaller);
        self.peak_members = self.peak_members.max(self.engine.live_count());
        let event = track_target(
            &poll.event,
            &self.launcher_token,
            &mut self.target_token,
            &mut self.exec_confirmed,
        );
        if matches!(event, Some(RunEvent::ExecConfirmed))
            && !self.engine.integrity_loss()
            && !self.engine.gapped()
            && let (Some(serving), Some(token)) = (&self.serving, self.target_token)
        {
            serving.pin(token);
        }
        if let (Some(relay), Some(token)) = (&mut self.relay, self.target_token) {
            let _ = relay.set_workload_group(token[AUDIT_TOKEN_PID] as libc::pid_t);
        }
        if self.engine.integrity_loss() && !self.integrity_lost {
            self.integrity_lost = true;
            return Some(RunEvent::EvidenceLost {
                reason: "membership integrity lost (a member changed user or the membership \
                         table filled)"
                    .to_owned(),
                after_target_end: self.target_ended(),
            });
        }
        if self.engine.gapped() && !gapped {
            return Some(RunEvent::EvidenceLost {
                reason: "the custody stream lost sequence continuity".into(),
                after_target_end: self.target_ended(),
            });
        }
        event
    }

    /// Drains everything available on S, returning the first run event.
    fn drain_events(&mut self) -> Option<RunEvent> {
        let stopping = self.engine.stop().begun();
        let was_gapped = self.engine.gapped();
        if stopping {
            synchronize_supervisor(
                &mut self.engine,
                &mut self.client.as_ref().expect("live custody client"),
            );
        } else if self.custody().ring_overflowed() {
            self.engine.note_stream_gap();
        }
        let mut first = (self.engine.gapped() && !was_gapped).then(|| RunEvent::EvidenceLost {
            reason: "the custody stream dropped messages".into(),
            after_target_end: self.target_ended(),
        });
        while let Some(poll) = self.custody().poll_full() {
            let event = self.apply_event(&poll);
            if first.is_none() {
                first = event;
            }
            if !stopping && first.is_some() {
                return first;
            }
        }
        if self.custody().ring_overflowed() {
            let was_gapped = self.engine.gapped();
            self.engine.note_stream_gap();
            if !was_gapped && first.is_none() {
                first = Some(RunEvent::EvidenceLost {
                    reason: "the custody stream dropped messages (ring overflow)".into(),
                    after_target_end: self.target_ended(),
                });
            }
        }
        first
    }

    /// One nonblocking read of E: a byte-carrying report is an exec failure;
    /// the success EOF and the late `blocked` sentinel report nothing.
    fn read_exec_report(&mut self) -> Option<RunEvent> {
        let mut buffer = [0u8; 16];
        match self.e_read.read(&mut buffer) {
            Ok(0) | Err(_) => None,
            Ok(n) => {
                let report = &buffer[..n];
                if crate::platform::macos::launcher::is_blocked_report(report) {
                    return None;
                }
                let (errno, detail) = crate::platform::macos::launcher::exec_failure_parts(report);
                Some(RunEvent::ExecError { errno, detail })
            }
        }
    }

    /// Reads frames from B, keeping the guardian's record and noticing a
    /// lost guardian (§4.6).
    fn poll_guardian(&mut self) {
        let mut buffer = [0u8; MAX_FRAME_BYTES + 4];
        match self.b_read.read(&mut buffer) {
            Ok(0) => {
                self.guardian_lost |=
                    self.guardian_record.is_none() || !self.b_reader.buffer.is_empty();
            }
            Ok(n) if !self.guardian_lost => {
                let before = self.guardian_record.is_some();
                if let Err(()) = receive_guardian_record(
                    &mut self.b_reader,
                    &buffer[..n],
                    &mut self.guardian_record,
                    &self.allowance,
                ) {
                    self.guardian_lost = true;
                }
                if !before && self.guardian_record.is_some() {
                    self.guardian_record_ns
                        .get_or_insert_with(es::continuous_time_ns);
                }
            }
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => self.guardian_lost = true,
        }
        if self.guardian_lost {
            self.guardian_record = None;
        }
    }

    /// The wall on the continuous clock, which counts sleep (§4.3 step 6).
    fn wall_check(&mut self) -> Option<RunEvent> {
        if self.wall_expired || self.wall_ns == 0 {
            return None;
        }
        if es::continuous_time_ns() >= self.release_ns.saturating_add(self.wall_ns) {
            self.wall_expired = true;
            return Some(RunEvent::WallExpired);
        }
        None
    }

    /// Begins the supervisor's own stop: A closes (end-of-file is the
    /// guardian's stop, §4.3) and the engine's stop machine starts.
    fn begin_stop(&mut self) {
        self.stop_requested_ns
            .get_or_insert_with(es::continuous_time_ns);
        if self.a_write >= 0 {
            // SAFETY: a plain close of a descriptor this process owns.
            unsafe { libc::close(self.a_write) };
            self.a_write = -1;
        }
        self.engine.begin_stop(es::continuous_time_ns());
    }

    /// Advances the stop one tick; `true` when it has ended (§4.5).
    fn tick_stop(&mut self) -> bool {
        if let Some(result) = self.engine.tick(es::continuous_time_ns(), &mut EsSignaller) {
            self.stop_result_ns
                .get_or_insert_with(es::continuous_time_ns);
            self.stop_result = Some(result);
            return true;
        }
        false
    }

    /// Ends an unreaped direct child that stalled at the stop. An exited,
    /// unreaped child keeps its pid reserved; never signal after reaping.
    fn end_stalled_guardian(&mut self) {
        if !self.guardian.end() {
            return;
        }
        self.guardian_stalled = true;
        // §4.6: the stall reaches the settled receipt's `errors[]`.
        self.settlement_errors.push(crate::records::JailError::new(
            crate::records::ErrorCode::CustodianStalled,
            crate::records::ErrorStage::Stopping,
            crate::records::Remediation::InspectState,
            "the guardian custodian stalled at the stop and was ended".to_owned(),
        ));
    }

    /// Settles the tree: the supervisor's drain, or the guardian's `record`
    /// result within the budget (§4.5 budget rules).
    fn settle(&mut self, budget: Duration) -> TreeObservation {
        let deadline = Instant::now() + budget;
        let already_begun = self.stop.as_ref().is_some_and(|stop| stop.begun);
        if !already_begun {
            self.begin_stop();
        }
        let mut supervisor_done = false;
        loop {
            let _ = self.drain_events();
            if let Err(RunEvent::StdioFailed { reason, .. }) = self.pump_stdio() {
                self.record_stdio_failure(reason);
            }
            self.poll_guardian();
            if !supervisor_done {
                supervisor_done = self.tick_stop();
            }
            match settle_step(
                supervisor_done,
                self.guardian_record.is_some(),
                self.guardian_lost,
                Instant::now() >= deadline,
            ) {
                SettleStep::Continue => {}
                SettleStep::Settled => break,
                SettleStep::EndStalledGuardian => {
                    self.end_stalled_guardian();
                    break;
                }
            }
            self.custody().drain(TICK_MS);
        }
        self.deliver_stdio_output();
        self.settled_tree()
    }

    /// The members are ended, so their pipe ends are closed: what they wrote
    /// reaches the operator before the outcome is recorded (jail-v1 §8.3).
    fn deliver_stdio_output(&mut self) {
        if let Err(reason) = stdio::drain_output_relays(
            &mut self.stdio_relays,
            stdio::OUTPUT_DRAIN_IDLE,
            stdio::OUTPUT_DRAIN_CAP,
        ) {
            self.record_stdio_failure(reason);
        }
    }

    /// Combine the completed custody results into the receipt's tree fact.
    fn settled_tree(&mut self) -> TreeObservation {
        self.settled_at_ns = Some(es::continuous_time_ns());
        // The tree is ended, so no member can connect again: the loopback
        // relay stops before the proxy is drained (§4.10).
        let tools_verified = self
            .serving
            .as_ref()
            .is_none_or(bridge::Serving::finish_tools);
        if !tools_verified {
            self.settlement_errors.push(crate::records::JailError::new(
                crate::records::ErrorCode::CustodianLost,
                crate::records::ErrorStage::Stopping,
                crate::records::Remediation::InspectState,
                "tool broker did not confirm the end of every separate tool attempt",
            ));
        }
        if let Some(serving) = self.serving.take() {
            (self.bridge_stopped_at, self.bridge_unattributable) = serving.stop();
        }
        // §4.6: a guardian lost during the stop, without the mid-run event,
        // still names itself in the settled receipt.
        if self.guardian_lost && !self.loss_reported {
            self.loss_reported = true;
            self.settlement_errors.push(crate::records::JailError::new(
                crate::records::ErrorCode::CustodianLost,
                crate::records::ErrorStage::Stopping,
                crate::records::Remediation::InspectState,
                "the guardian custodian was lost at the stop".to_owned(),
            ));
        }
        let own = self.stop_result;
        let guardian_drained = self
            .guardian_record
            .as_ref()
            .and_then(|record| record.get("drained"))
            .and_then(serde_json::Value::as_bool);
        let guardian_integrity = self
            .guardian_record
            .as_ref()
            .and_then(|record| record.get("reason"))
            .and_then(serde_json::Value::as_str)
            == Some("integrity");
        let integrity = self.engine.integrity_loss() || guardian_integrity;
        if integrity {
            self.integrity_lost = true;
        }
        let drained = own.is_some_and(|result| result.drained()) || guardian_drained == Some(true);
        // tree_empty=true needs one custodian that drained; anything else is
        // tree_unknown (§4.5). Failed verification loses integrity and
        // retains state, as on Linux.
        let tree_empty = (!integrity && drained && tools_verified).then_some(true);
        let verified_at = tree_empty.filter(|empty| *empty).map(|_| SystemTime::now());
        if let Some(relay) = self.relay.as_mut() {
            relay.settle(tree_empty == Some(true));
        }
        TreeObservation {
            tree_empty,
            verified_at,
            verification_scope: VerificationScope::AttemptTree,
            integrity: if tree_empty == Some(true) && !integrity {
                Integrity::Verified
            } else if self.integrity_lost {
                Integrity::Lost
            } else {
                Integrity::Pending
            },
        }
    }

    /// The native details (§4.8), complete once the stop has ended.
    fn native_details(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut details = serde_json::Map::new();
        details.insert(
            "custody".to_owned(),
            serde_json::Value::from("es_descendants"),
        );
        details.insert("defense".to_owned(), serde_json::Value::from("seatbelt"));
        details.insert("native_execution".to_owned(), serde_json::json!("preview"));
        if let Some(vault) = self
            .proxy
            .as_ref()
            .and_then(crate::proxy::ProxyHandle::vault_details)
            .or_else(|| self.final_vault.clone())
        {
            details.insert("vault".to_owned(), vault);
        }
        details.insert(
            "owner_loss_termination".to_owned(),
            serde_json::json!(false),
        );
        details.insert(
            "profile_digest".to_owned(),
            serde_json::json!(seatbelt::template_digest()),
        );
        details.insert(
            "profile_parameters".to_owned(),
            self.profile_params.receipt(),
        );
        details.insert(
            "handshake_events_pending".to_owned(),
            serde_json::Value::from(self.handshake_events.len()),
        );
        insert_process_allowance(&mut details, &self.allowance);
        let mut custodians = serde_json::Map::new();
        custodians.insert("supervisor".to_owned(), self.custodian_facts());
        custodians.insert("guardian".to_owned(), self.guardian_facts());
        details.insert("custodians".to_owned(), serde_json::Value::from(custodians));
        let mut stop = serde_json::Map::new();
        stop.insert(
            "members".to_owned(),
            serde_json::Value::from(self.peak_members),
        );
        stop.insert(
            "budget_ns".to_owned(),
            serde_json::Value::from(STOP_BUDGET_NS),
        );
        stop.insert(
            "elapsed_ns".to_owned(),
            serde_json::Value::from(self.stop_result.map_or(0, |result| result.elapsed_ns())),
        );
        // The whole-stop phase marks (NC09/NC11): the supervisor's own
        // machine timings plus the three supervisor-side instants, on the
        // continuous clock, so an independent oracle can be reconciled
        // against where the interval actually went. The supervisor's and
        // the guardian's machines run concurrently; the guardian's own
        // marks are in its record (`guardian.stop_phases`).
        let supervisor = self.engine.stop().timing();
        let mut phases = serde_json::Map::new();
        for (name, mark) in [
            ("requested", self.stop_requested_ns),
            ("freeze_done", supervisor.freeze_done_ns),
            ("first_kill", supervisor.first_kill_ns),
            ("result", self.stop_result_ns.or(supervisor.result_ns)),
            ("guardian_record", self.guardian_record_ns),
            ("settled", self.settled_at_ns),
        ] {
            phases.insert(
                name.to_owned(),
                mark.map_or(serde_json::Value::Null, serde_json::Value::from),
            );
        }
        stop.insert("phases".to_owned(), serde_json::Value::from(phases));
        details.insert("stop".to_owned(), serde_json::Value::from(stop));
        if let Some(relay) = &self.relay {
            details.insert(
                "relay_terminal".into(),
                serde_json::json!(AppliedTerminal {
                    device: relay.device().to_owned(),
                    session: super::relay::RELAY_SESSION.into(),
                    process_group: "own".into(),
                    stops: relay.stops,
                    restored: relay.restored,
                }),
            );
        }
        if let Some(token) = self.target_token {
            details.insert(
                "target_process".into(),
                serde_json::json!(ProcessRecord {
                    pid: token[AUDIT_TOKEN_PID],
                    identity: ProcessIdentity {
                        kind: "macos_audit_token".into(),
                        value: audit_token_value(token)
                    },
                }),
            );
        }
        details
    }

    fn custodian_facts(&self) -> serde_json::Value {
        serde_json::json!({
            "result": match self.stop_result {
                Some(result) if result.drained() => "drained",
                _ => "not_drained",
            },
            "stream": if self.engine.gapped() { "gapped" } else { "contiguous" },
            "events": self.events,
        })
    }

    fn guardian_facts(&self) -> serde_json::Value {
        guardian_facts(
            self.guardian_record.as_ref(),
            self.guardian_lost,
            self.guardian_stalled,
        )
    }
}

/// Exec replaces pidversion. Track every exec of the target pid, while only
/// the first confirms release; only the current identity can end the target.
fn track_target(
    event: &EsEvent,
    launcher: &Token,
    target: &mut Option<Token>,
    confirmed: &mut bool,
) -> Option<RunEvent> {
    match *event {
        EsEvent::Exec { token } if token[AUDIT_TOKEN_PID] == launcher[AUDIT_TOKEN_PID] => {
            *target = Some(token);
            let first = !*confirmed;
            *confirmed = true;
            // Yield each exec to the supervisor so it can persist the current
            // token before draining another exec in an interpreter chain.
            Some(if first {
                RunEvent::ExecConfirmed
            } else {
                RunEvent::Poll
            })
        }
        EsEvent::Exit { token, status } if *target == Some(token) => exit_status_event(status),
        _ => None,
    }
}

/// After token-seen, B carries exactly one well-formed final record. A bad
/// frame invalidates this channel's evidence; EOF cannot later clear loss.
/// The record must carry the rule-6 allowance the guardian reported before
/// `ready` (`expected`): one guardian, one applied value, or the record is
/// not the evidence it claims to be.
fn receive_guardian_record(
    reader: &mut BReader,
    bytes: &[u8],
    record: &mut Option<serde_json::Value>,
    expected: &AppliedAllowance,
) -> Result<(), ()> {
    let accepted = (|| {
        for frame in reader.feed(bytes).map_err(|_| ())? {
            let BFrame::Record(json) = frame else {
                return Err(());
            };
            if record.is_some() {
                return Err(());
            }
            let value: serde_json::Value = serde_json::from_slice(&json).map_err(|_| ())?;
            if value.get("schema").and_then(serde_json::Value::as_str) != Some(record::SCHEMA)
                || value
                    .get("drained")
                    .and_then(serde_json::Value::as_bool)
                    .is_none()
                || value.get("process_allowance")
                    != Some(&serde_json::to_value(expected).map_err(|_| ())?)
            {
                return Err(());
            }
            *record = Some(value);
        }
        Ok(())
    })();
    if accepted.is_err() {
        *record = None;
    }
    accepted
}

fn guardian_facts(
    record: Option<&serde_json::Value>,
    lost: bool,
    stalled: bool,
) -> serde_json::Value {
    let result = if lost && record.is_none() {
        "lost"
    } else if stalled {
        "stalled"
    } else {
        match record
            .and_then(|record| record.get("drained"))
            .and_then(serde_json::Value::as_bool)
        {
            Some(true) => "drained",
            _ => "not_drained",
        }
    };
    let stream = match record
        .and_then(|record| record.get("reason"))
        .and_then(serde_json::Value::as_str)
    {
        Some("gap") => "gapped",
        _ if record
            .and_then(|r| r.get("drained"))
            .and_then(serde_json::Value::as_bool)
            .is_some() =>
        {
            "contiguous"
        }
        _ => "unknown",
    };
    let events = record.map(|record| {
        ["forks", "execs", "exits"]
            .iter()
            .filter_map(|key| record.get(*key).and_then(serde_json::Value::as_u64))
            .sum::<u64>()
    });
    serde_json::json!({
        "result": result,
        "stream": stream,
        "events": events,
    })
}

/// The target's outcome from its `NOTIFY_EXIT` wait status: the raw `stat`
/// field follows `wait4` (per `ESMessage.h`), so `WIFEXITED` and
/// `WIFSIGNALED` decode it. Any other shape is an `Unknown`, never a
/// fabricated code.
fn exit_status_event(status: i32) -> Option<RunEvent> {
    if libc::WIFEXITED(status) {
        Some(RunEvent::TargetExited {
            code: u8::try_from(libc::WEXITSTATUS(status)).unwrap_or(0),
        })
    } else if libc::WIFSIGNALED(status) {
        Some(RunEvent::TargetSignaled {
            signal: u32::try_from(libc::WTERMSIG(status)).unwrap_or(0),
        })
    } else {
        Some(RunEvent::Unknown {
            reason: "the target's exit status is neither exited nor signaled".to_owned(),
        })
    }
}

impl crate::platform::RunningExecution for MacosRunning {
    fn final_limits(&self) -> Vec<AppliedLimit> {
        let mut limits = self.limits.clone();
        for limit in &mut limits {
            if limit.key == "wall" && limit.applied {
                limit.hit = self.wall_hit();
            }
        }
        limits
    }

    fn integrity_lost(&self) -> bool {
        self.integrity_lost
    }

    fn final_native_details(&self) -> serde_json::Map<String, serde_json::Value> {
        self.native_details()
    }

    fn settlement_errors(&mut self) -> Vec<crate::records::JailError> {
        std::mem::take(&mut self.settlement_errors)
    }

    fn wait(&mut self, deadline: Deadline) -> RunEvent {
        let bounded = Instant::now() + Duration::from_millis(100);
        let step_end = deadline.at.map_or(bounded, |at| at.min(bounded));
        loop {
            if let Some(event) = self.observation_event() {
                return event;
            }
            // The relay first (§4.11): the operator's bytes and window sizes
            // move whether or not the target has reported, and the
            // workload never holds the operator's terminal.
            if let Some(event) = self.pump_relay() {
                return event;
            }
            let stdio_moved = match self.pump_stdio() {
                Ok(moved) => moved,
                Err(event) => return event,
            };
            if let Some(event) = self.drain_events() {
                return event;
            }
            if let Some(event) = self.read_exec_report() {
                return event;
            }
            self.poll_guardian();
            if !self.loss_reported
                && (self
                    .tool_owner
                    .is_some_and(super::strict::tools::owner_lost)
                    || self
                        .serving
                        .as_ref()
                        .is_some_and(bridge::Serving::tools_lost))
            {
                self.begin_stop();
                self.loss_reported = true;
                return RunEvent::ToolBrokerLost;
            }
            if self.guardian_lost && self.guardian_record.is_none() && !self.loss_reported {
                // §4.6: a guardian that dies mid-run is recorded, and the
                // run continues from S alone; the stop it never ran is the
                // supervisor's, and the loss is that stop's cause.
                self.begin_stop();
                self.loss_reported = true;
                return RunEvent::CustodianLost;
            }
            if let Some(event) = self.wall_check() {
                return event;
            }
            // The cooperative grace, then the stop (§4.5).
            if let Some(stop) = self.stop.as_mut()
                && !stop.begun
                && es::continuous_time_ns() >= stop.grace_ends_ns
            {
                stop.begun = true;
                self.begin_stop();
            }
            if self.stop.as_ref().is_some_and(|stop| stop.begun) && self.tick_stop() {
                return RunEvent::Poll;
            }
            if Instant::now() >= step_end {
                return RunEvent::Poll;
            }
            // A relay that moved bytes keeps the loop fast, so a chatty
            // child is not throttled to one pipe capacity per tick.
            self.custody().drain(if stdio_moved { 1 } else { TICK_MS });
        }
    }

    fn request_stop(&mut self, reason: StopReason) {
        self.request_stop_with(reason, &mut EsSignaller);
    }

    fn wait_tree(&mut self, budget: Duration) -> TreeObservation {
        self.settle(budget)
    }

    fn observer_summary(&mut self) -> Option<crate::observer::CoverageSummary> {
        // §4.10/§5: `proxy.net` comes from the bridge, as on Linux. Every
        // other class is the observer's (J17) or unobserved.
        // As on Linux with observation off, audit classes are unsupported;
        // the wrapper can still count its confirmed wall hits.
        let mut coverage = crate::observer::CoverageSummary::unobserved();
        let hit = self.wall_hit();
        let gaps = if hit.is_none() {
            // G's record does not carry its wall trigger. A deadline that
            // passed while S was paused leaves the hit count unknown.
            vec![crate::records::Gap {
                classes: vec!["limits".into()],
                source: "wrapper".into(),
                start_ns: "0".into(),
                end_ns: Some(crate::platform::elapsed_since_start_ns().to_string()),
                reason: "wall_hit_unobserved".into(),
                lost_count: None,
            }]
        } else {
            Vec::new()
        };
        if !gaps.is_empty() {
            coverage.sources.wrapper = crate::records::SourceStatus::Degraded;
            coverage.gaps = gaps.clone();
        }
        coverage.classes.insert(
            crate::observer::CoverageClass::Limits,
            crate::observer::ClassSummary {
                status: if hit.is_some() {
                    crate::records::SourceStatus::Active
                } else {
                    crate::records::SourceStatus::Degraded
                },
                observed_count: hit.map(u64::from),
                gaps,
                resolver_refused: 0,
            },
        );
        coverage =
            std::mem::replace(&mut self.observation, NativeObservation::Off).finish(coverage);
        let Some(proxy) = self.proxy.take() else {
            return Some(coverage);
        };
        let stopped_at = self
            .bridge_stopped_at
            .or_else(|| self.serving.as_ref().and_then(bridge::Serving::stopped_at))
            .or_else(|| (!proxy.serving()).then(crate::platform::elapsed_since_start_ns));
        let (summary, vault) = proxy.stop_with_vault(crate::proxy::MAX_DEADLINE);
        self.final_vault = vault;
        let (delivered, lost, resolver_refused) = self
            .proxy_sink
            .as_ref()
            .map_or((0, 0, 0), |sink| sink.account());
        let bridge_refusals = self.bridge_unattributable.saturating_add(
            self.serving
                .as_ref()
                .map_or(0, bridge::Serving::unattributable),
        );
        crate::proxy::coverage::apply_coverage_with_unattributable(
            &mut coverage,
            &crate::proxy::coverage::Account {
                delivered,
                lost,
                resolver_refused,
                missing: Some(summary.results_missing),
                stopped_at,
                now: crate::platform::elapsed_since_start_ns(),
            },
            summary.unattributable.saturating_add(bridge_refusals),
        );
        Some(coverage)
    }
}

impl MacosRunning {
    fn observation_event(&mut self) -> Option<RunEvent> {
        if !self.observation_loss_reported && self.observation.evidence_lost() {
            self.observation_loss_reported = true;
            return Some(RunEvent::EvidenceLost {
                reason: "macos-closed-v1 observation evidence lost; see coverage gaps".into(),
                after_target_end: self.target_ended(),
            });
        }
        None
    }

    fn wall_hit(&self) -> Option<bool> {
        // A later expiry during another stop's grace is still a hit, while
        // the first stop remains the cause. Never infer a hit from elapsed
        // settlement time or the target's signal/exit code.
        if self.wall_expired
            || self
                .stop
                .as_ref()
                .is_some_and(|stop| stop.reason == StopReason::WallExpiry)
        {
            return Some(true);
        }
        let observed_at = self.settled_at_ns.unwrap_or_else(es::continuous_time_ns);
        if self.wall_ns == 0 || observed_at < self.release_ns.saturating_add(self.wall_ns) {
            Some(false)
        } else {
            // S never observed expiry and G does not report its trigger:
            // after the deadline, neither a hit nor an unhit wall is proved.
            None
        }
    }

    fn request_stop_with(&mut self, reason: StopReason, signaller: &mut dyn Signaller) {
        match self.stop.as_mut() {
            Some(stop) => {
                // The grace is running; an explicit second ask ends it now:
                // the caller owns the lifecycle and has asked again.
                stop.grace_ends_ns = es::continuous_time_ns();
            }
            None => {
                // §4.5: `SIGTERM` to the target by audit token, initial 2 s.
                if let Some(token) = self.target_token {
                    let _ = signaller.signal(&token, libc::SIGTERM);
                }
                // A termination request is not a terminal stop event.

                self.stop = Some(StopDrive {
                    reason,
                    grace_ends_ns: es::continuous_time_ns() + STOP_GRACE_NS,
                    begun: false,
                });
            }
        }
    }

    /// Moves the relayed stdio streams (jail-v1 §8.3); `Ok(true)` when bytes
    /// moved. A failed stream cannot deliver more: the relays close once
    /// and the supervisor records the failure, stopping a live tree.
    fn pump_stdio(&mut self) -> Result<bool, RunEvent> {
        stdio::pump_stdio_relays(&mut self.stdio_relays).map_err(|error| {
            self.stdio_relays.clear();
            RunEvent::StdioFailed {
                reason: format!("a stdio relay failed: {error}"),
                after_target_end: self.target_ended(),
            }
        })
    }

    /// A stdio failure found after the run loop ended, for the settled
    /// receipt: the loop's code, stage and remediation. The supervisor makes
    /// it the outcome error (exit 1, §8.3) without making it a cause.
    fn record_stdio_failure(&mut self, reason: String) {
        self.settlement_errors.push(crate::records::JailError::new(
            crate::records::ErrorCode::StdioFailed,
            ErrorStage::Running,
            crate::records::Remediation::Configuration,
            reason,
        ));
    }

    /// One relay slice; `Some` is a stdio failure the supervisor records.
    fn pump_relay(&mut self) -> Option<RunEvent> {
        use super::relay::RelayEvent;

        let relay = self.relay.as_mut()?;
        if relay.finished {
            return None;
        }
        if let Err(error) = relay.propagate_window() {
            relay.finished = true;
            return Some(RunEvent::StdioFailed {
                reason: format!("terminal window relay failed: {error}"),
                after_target_end: self.target_ended(),
            });
        }
        if let Some(token) = self.target_token {
            let stopped =
                super::relay::target_stopped(token[AUDIT_TOKEN_PID] as libc::pid_t).is_some();
            if stopped && !self.target_was_stopped {
                relay.stops += 1;
            }
            self.target_was_stopped = stopped;
        }
        // Normal slave EOF can arrive before NOTIFY_EXIT. A persistent
        // hangup must also be reported only once, or wait() never reaches
        // the custody queue, wall clock or stop machinery again.
        let reason = match relay.pump(0) {
            Ok(RelayEvent::Relayed { .. } | RelayEvent::Idle) => return None,
            Ok(RelayEvent::EndOfStream) => {
                relay.finished = true;
                return None;
            }
            Ok(RelayEvent::OperatorHungUp) => {
                "the terminal relay lost the operator's end".to_owned()
            }
            Err(error) => format!("the terminal relay failed: {error}"),
        };
        relay.finished = true;
        Some(RunEvent::StdioFailed {
            reason,
            after_target_end: self.target_ended(),
        })
    }
}

impl Drop for MacosRunning {
    fn drop(&mut self) {
        // Whatever path leaves the run: A closes (the guardian's stop), the
        // guardian is reaped or ended, the client deleted.
        if self.a_write >= 0 {
            // SAFETY: a plain close of a descriptor this process owns.
            unsafe { libc::close(self.a_write) };
            self.a_write = -1;
        }
        let deadline = Instant::now() + GUARDIAN_TAIL;
        while self.guardian_record.is_none() && Instant::now() < deadline {
            self.poll_guardian();
            if self.guardian.poll() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.guardian.end();
        if let Some(client) = self.client.take() {
            let _ = client.delete();
        }
    }
}

// ---------------------------------------------------------------------------
// Pure mappings, for the conformance tests
// ---------------------------------------------------------------------------

/// The RunEvent mapping of [`MacosRunning::apply_event`], on plain values:
/// exec confirmed, target exited, target signaled.
#[must_use]
pub fn map_sequence(events: &[es::EsPoll], launcher: &Token) -> Vec<RunEvent> {
    let mut engine = Custodian::new(crate::platform::macos::custody::table_capacity(
        maxprocperuid(),
    ));
    let mut out = Vec::new();
    let mut confirmed = false;
    for poll in events {
        engine.apply_polled(poll);
        match poll.event {
            EsEvent::Exec { token }
                if !confirmed && token[AUDIT_TOKEN_PID] == launcher[AUDIT_TOKEN_PID] =>
            {
                confirmed = true;
                out.push(RunEvent::ExecConfirmed);
            }
            EsEvent::Exit { token, status }
                if confirmed && token[AUDIT_TOKEN_PID] == launcher[AUDIT_TOKEN_PID] =>
            {
                if let Some(event) = exit_status_event(status) {
                    out.push(event);
                }
            }
            _ => {}
        }
    }
    out
}

/// The stop budget a record reports.
#[must_use]
pub fn stop_budget_ns() -> u64 {
    STOP_BUDGET_NS
}

/// The cooperative grace, exposed for the tests.
#[must_use]
pub fn stop_grace() -> Duration {
    Duration::from_nanos(STOP_GRACE_NS)
}

/// The B-frame codec, exposed for the conformance tests: the frames the
/// guardian writes decode, and nothing else does.
pub fn decode_b_frames(chunks: &[&[u8]]) -> Result<Vec<BFrame>, String> {
    let mut reader = BReader::default();
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(reader.feed(chunk).map_err(|error| error.message)?);
    }
    Ok(out)
}

/// The calling thread's blocked signals as a bitmask (bit `n - 1` for signal
/// `n`, 1..=64) — the mask the target gets, the same capture the Linux
/// launcher performs at the supervisor's start.
fn capture_mask() -> u64 {
    // SAFETY: `set` is plain stack data pthread_sigmask fills; a null
    // new-mask pointer only reads the current one.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut set) != 0 {
            return 0;
        }
        (1..=32).fold(0u64, |mask, signal| {
            if libc::sigismember(&raw const set, signal) == 1 {
                mask | (1u64 << (signal - 1))
            } else {
                mask
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(pid: u32) -> Token {
        let mut token = [0u32; 8];
        token[AUDIT_TOKEN_PID] = pid;
        token[AUDIT_TOKEN_PIDVERSION] = 1;
        token
    }

    fn pipe_read_bounded(fd: &mut Fd, bytes: &mut [u8]) -> usize {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match fd.read(bytes) {
                Ok(n) => return n,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("pipe did not become readable within the bound: {error}"),
            }
        }
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    fn poll(event: EsEvent, global: u64, seq: u64, kind: u32) -> es::EsPoll {
        es::EsPoll {
            event,
            kind,
            global_seq: global,
            seq,
        }
    }

    #[derive(Default)]
    struct RecordedSignals(Vec<(Token, i32)>);

    impl Signaller for RecordedSignals {
        fn signal(&mut self, token: &Token, signal: i32) -> i32 {
            self.0.push((*token, signal));
            0
        }
    }

    fn retained_handshake() -> (Vec<es::EsPoll>, Token, Token) {
        let guardian_fork = token(1001);
        let mut guardian = guardian_fork;
        guardian[AUDIT_TOKEN_PIDVERSION] = 2;
        let launcher_fork = token(2001);
        let mut launcher = launcher_fork;
        launcher[AUDIT_TOKEN_PIDVERSION] = 2;
        (
            vec![
                poll(
                    EsEvent::Fork {
                        token: guardian_fork,
                    },
                    1,
                    1,
                    es::EVENT_FORK,
                ),
                poll(EsEvent::Exec { token: guardian }, 2, 1, es::EVENT_EXEC),
                poll(
                    EsEvent::Fork {
                        token: launcher_fork,
                    },
                    3,
                    2,
                    es::EVENT_FORK,
                ),
                poll(EsEvent::Exec { token: launcher }, 4, 2, es::EVENT_EXEC),
            ],
            launcher,
            guardian,
        )
    }

    #[test]
    fn supervisor_replays_the_handshake_once_in_delivery_order() {
        let (mut retained, launcher, guardian) = retained_handshake();
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
        assert!(retained.is_empty(), "replay must consume the queue");
        assert_eq!(engine.seq().counts(), [2, 2, 0]);
        assert!(engine.contains_token(&launcher));
        assert!(
            !engine.contains_token(&token(2001)),
            "exec replaced the fork token"
        );
        assert!(!engine.contains_token(&guardian));
        assert_eq!(engine.live_count(), 1);
        assert!(engine.table().root_entered());
        replay_retained(&mut engine, &mut retained);
        assert_eq!(engine.seq().counts(), [2, 2, 0]);
        let child = token(3001);
        apply_supervisor_event(
            &mut engine,
            &poll(EsEvent::Fork { token: child }, 5, 3, es::EVENT_FORK),
            &mut RecordedSignals::default(),
        );
        assert_eq!(engine.seq().counts(), [3, 2, 0]);
        assert!(engine.contains_token(&child));
        assert!(
            !engine.gapped(),
            "replay and later polls share one sequence"
        );
    }

    #[test]
    fn a_registered_guardian_exit_does_not_gap_the_supervisors_drain() {
        let (mut retained, launcher, guardian) = retained_handshake();
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
        assert!(
            !engine.contains_token(&guardian),
            "custodians must be excluded before any stop"
        );
        assert_eq!(engine.live_count(), 1);
        let mut signaller = RecordedSignals::default();
        apply_supervisor_event(
            &mut engine,
            &poll(
                EsEvent::Exit {
                    token: guardian,
                    status: 0,
                },
                5,
                1,
                es::EVENT_EXIT,
            ),
            &mut signaller,
        );
        assert!(!engine.gapped());
        assert_eq!(engine.live_count(), 1, "only the launcher is a member");
        engine.begin_stop(0);
        assert!(engine.tick(0, &mut signaller).is_none());
        assert_eq!(signaller.0, [(launcher, libc::SIGSTOP)]);
        apply_supervisor_event(
            &mut engine,
            &poll(
                EsEvent::Exit {
                    token: launcher,
                    status: 0,
                },
                6,
                2,
                es::EVENT_EXIT,
            ),
            &mut signaller,
        );
        assert!(engine.tick(1, &mut signaller).unwrap().drained());
        assert!(!engine.gapped());
        assert_eq!(engine.seq().counts(), [2, 2, 2]);
    }

    #[test]
    fn a_supervisor_stop_before_root_entry_cannot_answer_drained() {
        let (mut retained, launcher, _) = retained_handshake();
        retained.truncate(2); // G entered and execed; the launcher never entered S.
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
        assert_eq!(engine.live_count(), 0);
        assert!(!engine.table().root_entered());
        engine.begin_stop(0);
        assert!(matches!(
            engine.tick(0, &mut RecordedSignals::default()),
            Some(StopResult::NotDrained {
                reason: crate::platform::macos::custody::StopNotDrainedReason::Gap,
                ..
            })
        ));
        assert!(engine.gapped());
    }

    #[test]
    fn a_slow_supervisor_sync_does_not_invent_a_stream_gap() {
        struct SlowSource(bool);
        impl super::super::guardian::stop::CustodySource for SlowSource {
            fn poll(&mut self) -> Option<es::EsPoll> {
                None
            }
            fn gapped(&self) -> bool {
                self.0
            }
            fn synchronize(&mut self, _: u32) -> bool {
                false
            }
        }
        for overflowed in [false, true] {
            let (mut retained, launcher, _) = retained_handshake();
            let mut engine =
                supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
            engine.begin_stop(0);
            synchronize_supervisor(&mut engine, &mut SlowSource(overflowed));
            apply_supervisor_event(
                &mut engine,
                &poll(
                    EsEvent::Exit {
                        token: launcher,
                        status: 0,
                    },
                    5,
                    1,
                    es::EVENT_EXIT,
                ),
                &mut RecordedSignals::default(),
            );
            assert_eq!(
                engine
                    .tick(1, &mut RecordedSignals::default())
                    .unwrap()
                    .drained(),
                !overflowed
            );
        }
    }

    #[test]
    fn handshake_overflow_vetoes_the_supervisors_drain() {
        let (mut retained, launcher, _) = retained_handshake();
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, true).unwrap();
        assert!(engine.gapped());
        apply_supervisor_event(
            &mut engine,
            &poll(
                EsEvent::Exit {
                    token: launcher,
                    status: 0,
                },
                5,
                1,
                es::EVENT_EXIT,
            ),
            &mut RecordedSignals::default(),
        );
        assert_eq!(engine.live_count(), 0);
        engine.begin_stop(0);
        assert!(
            !engine
                .tick(0, &mut RecordedSignals::default())
                .unwrap()
                .drained()
        );
    }

    #[test]
    fn supervisor_signals_stop_arrivals_before_the_next_tick() {
        let (mut retained, launcher, _) = retained_handshake();
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
        let mut signaller = RecordedSignals::default();
        engine.begin_stop(0);
        let child = token(3001);
        apply_supervisor_event(
            &mut engine,
            &poll(EsEvent::Fork { token: child }, 5, 3, es::EVENT_FORK),
            &mut signaller,
        );
        assert_eq!(signaller.0, [(child, libc::SIGSTOP)]);
    }

    #[test]
    fn supervisor_does_not_skip_a_malformed_polled_event() {
        let (mut retained, launcher, _) = retained_handshake();
        let mut engine =
            supervisor_custody(8, launcher, token(42), 1001, &mut retained, false).unwrap();
        apply_supervisor_event(
            &mut engine,
            &poll(
                EsEvent::Exit {
                    token: launcher,
                    status: 0,
                },
                5,
                1,
                u32::MAX,
            ),
            &mut RecordedSignals::default(),
        );
        assert!(engine.gapped());
        assert_eq!(engine.live_count(), 0);
    }

    #[test]
    fn missing_guardian_identity_refuses_supervisor_custody() {
        let (_, launcher, _) = retained_handshake();
        assert!(supervisor_custody(8, launcher, token(42), 1001, &mut Vec::new(), false).is_err());
    }

    #[test]
    fn reaping_the_guardian_retires_its_pid_before_any_later_cleanup() {
        let mut guardian = GuardianProcess::new(123);
        let mut waits = 0;
        let mut wait = |pid: libc::pid_t, nonblocking: bool| {
            assert_eq!(pid, 123);
            assert!(nonblocking);
            waits += 1;
            // A second wait represents an unrelated process reusing PID 123.
            Ok(if waits == 1 { Some(7 << 8) } else { None })
        };
        assert!(guardian.poll_with(&mut wait));
        let mut kills = Vec::new();
        assert!(!guardian.end_with(&mut wait, &mut |pid| {
            kills.push(pid);
            Ok(())
        }));
        assert!(guardian.poll_with(&mut wait));
        assert_eq!(guardian.exit_code(), 7, "status is cached, never re-waited");
        assert_eq!(waits, 1);
        assert!(kills.is_empty());
    }

    #[test]
    fn guardian_cleanup_never_signals_after_echild() {
        let mut guardian = GuardianProcess::new(123);
        let mut waits = 0;
        let mut wait = |_, _| {
            waits += 1;
            Err(std::io::Error::from_raw_os_error(libc::ECHILD))
        };
        let mut kills = 0;
        let mut kill = |_| {
            kills += 1;
            Ok(())
        };
        assert!(!guardian.end_with(&mut wait, &mut kill));
        assert!(!guardian.end_with(&mut wait, &mut kill));
        assert_eq!(waits, 1);
        assert_eq!(kills, 0);
        assert!(guardian.pid.is_none());
    }

    #[test]
    fn ending_a_live_guardian_signals_once_then_reaps_once() {
        let mut guardian = GuardianProcess::new(123);
        let mut waits = Vec::new();
        let mut wait = |pid: libc::pid_t, nonblocking: bool| {
            waits.push((pid, nonblocking));
            Ok(if nonblocking {
                None
            } else {
                Some(libc::SIGKILL)
            })
        };
        let mut kills = Vec::new();
        let mut kill = |pid| {
            kills.push(pid);
            Ok(())
        };
        assert!(guardian.end_with(&mut wait, &mut kill));
        assert!(!guardian.end_with(&mut wait, &mut kill));
        assert_eq!(waits, [(123, true), (123, false)]);
        assert_eq!(kills, [123]);
        assert_eq!(guardian.status, Some(libc::SIGKILL));
        assert!(guardian.pid.is_none());
    }

    #[test]
    fn an_exited_spawned_guardian_is_reaped_without_later_signalling() {
        let pid = spawn_self(Path::new("/usr/bin/true"), &[], &[]).unwrap();
        let mut guardian = GuardianProcess::new(pid);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !guardian.poll() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if guardian.pid.is_some() {
            guardian.end();
            panic!("child did not exit within the bounded wait");
        }
        assert_eq!(guardian.exit_code(), 0);
        assert!(!guardian.end());
        assert!(guardian.poll());
    }

    #[test]
    fn no_wall_release_uses_the_guardians_explicit_no_deadline_frame() {
        use crate::platform::macos::guardian::frames::{Feed, Frame, FrameReader, wall_deadline};
        let mut a = Pipe::new().unwrap();
        let mut r = Pipe::new().unwrap();
        let mut a_read = Fd::nonblocking(a.take_read()).unwrap();
        let mut r_read = Fd::nonblocking(r.take_read()).unwrap();
        let mut release = Fd(r.take_write());
        release_launcher(a.write, &mut release, None).unwrap();
        let mut bytes = [0u8; 128];
        let n = a_read.read(&mut bytes).unwrap();
        assert_eq!(
            FrameReader::default().read(&bytes[..n], false),
            Feed::Frames(vec![Ok(Frame::ReleaseDeadline(NO_DEADLINE))])
        );
        assert_eq!(wall_deadline(NO_DEADLINE), None);
        assert_eq!(
            a_read.read(&mut bytes).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(r_read.read(&mut bytes).unwrap(), 1);
        assert_eq!(bytes[0], b'L');
        assert_eq!(pipe_read_bounded(&mut r_read, &mut bytes), 0);
    }

    #[test]
    fn the_b_grammar_decodes_ready_token_seen_and_record() {
        let record = br#"{"schema":"ukai.jail.guardian-record/1","drained":true}"#;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&frame(&CLAMPED.encode_frame()));
        bytes.extend_from_slice(&frame(b"ready"));
        bytes.extend_from_slice(&frame(b"token-seen"));
        let mut record_payload = b"record ".to_vec();
        record_payload.extend_from_slice(record);
        let record_frame = frame(&record_payload);
        bytes.extend_from_slice(&record_frame);
        assert_eq!(
            decode_b_frames(&[&bytes]).expect("decodes"),
            vec![
                BFrame::Allowance(CLAMPED),
                BFrame::Ready,
                BFrame::TokenSeen,
                BFrame::Record(record.to_vec()),
            ]
        );
        // A malformed or impossible rule-6 report refuses; it never decodes
        // into a value the receipt could record.
        let mut short = CLAMPED.encode_frame();
        short.pop();
        let mut impossible = UNCLAMPED.encode_frame();
        *impossible.last_mut().unwrap() = 1; // clamped with the full headroom
        for bad in [short, impossible] {
            assert!(decode_b_frames(&[&frame(&bad)]).is_err());
        }
    }

    #[test]
    fn the_b_grammar_survives_fragmented_reads_and_refuses_unknown_frames() {
        let bytes = frame(b"ready");
        let split: Vec<&[u8]> = (0..bytes.len()).map(|at| &bytes[at..at + 1]).collect();
        assert_eq!(
            decode_b_frames(&split).expect("decodes"),
            vec![BFrame::Ready]
        );
        let unknown = frame(b"surprise");
        assert!(decode_b_frames(&[&unknown]).is_err());
    }

    #[test]
    fn the_exit_status_mapping_follows_wait4() {
        assert_eq!(
            exit_status_event(0),
            Some(RunEvent::TargetExited { code: 0 })
        );
        assert_eq!(
            exit_status_event(3 << 8),
            Some(RunEvent::TargetExited { code: 3 })
        );
        assert_eq!(
            exit_status_event(15),
            Some(RunEvent::TargetSignaled { signal: 15 })
        );
        assert_eq!(
            exit_status_event(9),
            Some(RunEvent::TargetSignaled { signal: 9 })
        );
    }

    #[test]
    fn a_sequence_maps_exec_then_exit() {
        let launcher = token(4242);
        // The target is the launcher's process after its exec: same pid,
        // new audit token.
        let mut target = token(4242);
        target[AUDIT_TOKEN_PIDVERSION] = 2;
        let events = vec![
            poll(EsEvent::Fork { token: launcher }, 1, 1, es::EVENT_FORK),
            poll(EsEvent::Exec { token: target }, 2, 2, es::EVENT_EXEC),
            poll(
                EsEvent::Exit {
                    token: target,
                    status: 0,
                },
                3,
                3,
                es::EVENT_EXIT,
            ),
        ];
        assert_eq!(
            map_sequence(&events, &launcher),
            vec![RunEvent::ExecConfirmed, RunEvent::TargetExited { code: 0 }]
        );
    }

    #[test]
    fn a_signal_death_maps_to_target_signaled() {
        let launcher = token(10);
        let mut target = token(10);
        target[AUDIT_TOKEN_PIDVERSION] = 2;
        let events = vec![
            poll(EsEvent::Fork { token: launcher }, 1, 1, es::EVENT_FORK),
            poll(EsEvent::Exec { token: target }, 2, 2, es::EVENT_EXEC),
            poll(
                EsEvent::Exit {
                    token: target,
                    status: 9,
                },
                3,
                3,
                es::EVENT_EXIT,
            ),
        ];
        assert_eq!(
            map_sequence(&events, &launcher),
            vec![
                RunEvent::ExecConfirmed,
                RunEvent::TargetSignaled { signal: 9 }
            ]
        );
    }

    #[test]
    fn an_exec_that_never_happens_maps_to_nothing() {
        let launcher = token(20);
        let events = vec![poll(
            EsEvent::Exit {
                token: launcher,
                status: 1,
            },
            1,
            1,
            es::EVENT_EXIT,
        )];
        assert!(map_sequence(&events, &launcher).is_empty());
    }

    #[test]
    fn the_blocked_sentinel_is_not_an_errno() {
        assert!(crate::platform::macos::launcher::is_blocked_report(
            &[0u8; 8]
        ));
        assert!(!crate::platform::macos::launcher::is_blocked_report(
            &libc::EACCES.to_le_bytes()
        ));
    }

    #[test]
    fn native_prepare_refuses_inconsistent_isolation_before_custody() {
        let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Tool);
        plan.request
            .requirements
            .push(crate::capability::Requirement::WorkspaceIsolation);
        let error = prepare(plan, Sinks { trace: None })
            .err()
            .expect("unsupported isolation");
        assert_eq!(error.code, ErrorCode::UnsupportedPlatform);
        assert!(error.message.contains("isolated workspace"));
    }

    #[test]
    fn the_grace_is_two_seconds_and_the_budget_five() {
        assert_eq!(stop_grace(), Duration::from_secs(2));
        assert_eq!(stop_budget_ns(), 5_000_000_000);
    }
    #[test]
    fn supervisor_frames_reach_the_guardian_reader() {
        use crate::platform::macos::guardian::frames::{Feed, Frame, FrameReader};
        let mut pipe = Pipe::new().unwrap();
        write_frame(pipe.write, &encode_launcher_token(&token(42))).unwrap();
        write_frame(pipe.write, &encode_release_deadline(123)).unwrap();
        let mut read = Fd::nonblocking(pipe.take_read()).unwrap();
        let mut bytes = [0u8; 256];
        let n = read.read(&mut bytes).unwrap();
        let mut reader = FrameReader::default();
        assert_eq!(
            reader.read(&bytes[..n], false),
            Feed::Frames(vec![
                Ok(Frame::LauncherToken(token(42))),
                Ok(Frame::ReleaseDeadline(123)),
            ])
        );
    }

    #[test]
    fn guardian_spawn_inherits_exactly_requested_descriptors() {
        let mut pipe = Pipe::new().unwrap();
        // A deliberately inheritable extra descriptor must still be absent.
        // SAFETY: dup returns an owned fd; fcntl changes that fd only.
        let extra = Fd(unsafe { libc::dup(pipe.read) });
        assert!(extra.0 >= 0);
        let script = format!(
            r#"import os, fcntl
fds = []
for fd in range(3, {}):
    try: fcntl.fcntl(fd, fcntl.F_GETFD); fds.append(fd)
    except OSError: pass
os.write({}, (','.join(map(str, fds))).encode())
"#,
            extra.0.max(pipe.write) + 10,
            pipe.write
        );
        let pid = spawn_self(
            Path::new("/usr/bin/python3"),
            &["-c".into(), script],
            &[pipe.write],
        )
        .unwrap();
        let mut status = 0;
        // SAFETY: reaps only the child this test spawned.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0, "fixture failed before reporting descriptors");
        let mut read = Fd::nonblocking(pipe.take_read()).unwrap();
        let mut bytes = [0u8; 1024];
        let n = read.read(&mut bytes).unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes[..n]).unwrap(),
            pipe.write.to_string()
        );
    }

    #[test]
    fn b_rejects_oversize_and_zero_lengths_immediately() {
        for length in [0u32, (MAX_FRAME_BYTES + 1) as u32, u32::MAX] {
            assert!(
                decode_b_frames(&[&length.to_le_bytes()]).is_err(),
                "{length}"
            );
        }
    }

    fn policy_plan(profile: crate::policy::ProfileName) -> (tempfile::TempDir, PreparedPlan) {
        use crate::policy::{ResolveInputs, ScratchRoot};
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("work");
        let attempt = dir.path().join("attempt");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&attempt).unwrap();
        let resolved = crate::policy::resolve(&ResolveInputs {
            platform: Os::Macos,
            base_profile: profile,
            policy_name: profile.as_str().into(),
            baseline: crate::profiles::baseline(profile, Os::Macos, &|_| None),
            workspace: workspace.as_os_str().as_encoded_bytes().to_vec(),
            scratch: ScratchRoot::Managed,
            vendor_state: None,
            operator_home: None,
            translation_prefixes: Vec::new(),
            layers: Vec::new(),
        })
        .unwrap();
        (
            dir,
            PreparedPlan {
                attempt_id: "att_00000000-0000-4000-8000-000000000001".into(),
                attempt_dir: attempt,
                request: crate::platform::PlanRequest {
                    guest_program: None,
                    snapshot: resolved.snapshot,
                    requirements: resolved.requirements,
                },
                argv: vec![b"/usr/bin/true".to_vec()],
                prepare_deadline: ContinuousDeadline::after(Duration::from_secs(30)),
                workspace,
                config_dir: PathBuf::from("/unused"),
                launch_name: None,
                launch: None,
                #[cfg(target_os = "macos")]
                guest_launch: None,
                proxy: None,
                pinned_roots: Vec::new(),
                exec_pins: Vec::new(),
            },
        )
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ReceiptObservation {
        Off,
        Clean,
        Loss,
        NotEntitled,
        SdkAbsent,
        SetupFailure,
        DrainFailure,
        DeleteFailure,
    }

    struct ObservationControl {
        send: std::sync::mpsc::Sender<super::super::observe::ObsMessage>,
        dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
        workspace: PathBuf,
    }
    impl ObservationControl {
        fn send(
            &self,
            global: u64,
            seq: u64,
            action: super::super::observe::ObsAction,
            token: Token,
        ) {
            use super::super::observe::{ObsEvent, ObsMessage};
            self.send
                .send(ObsMessage {
                    event: ObsEvent {
                        kind: action.kind(),
                        global_seq: global,
                        seq,
                        token,
                        path: self
                            .workspace
                            .join("observed")
                            .as_os_str()
                            .as_encoded_bytes()
                            .to_vec(),
                    },
                    event_type: action as u32,
                    action,
                    path2: None,
                    ignored: false,
                })
                .unwrap();
        }
    }
    struct ReceiptSource {
        receive: std::sync::mpsc::Receiver<super::super::observe::ObsMessage>,
        dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
        mode: ReceiptObservation,
        tokens: [Token; 3],
    }
    impl super::super::observe::Source for ReceiptSource {
        fn prepare(&mut self, tokens: &[[u32; 8]]) -> Result<(), ObserveStartError> {
            assert_eq!(
                tokens, &self.tokens,
                "supervisor, guardian and launcher exclusions"
            );
            if self.mode == ReceiptObservation::SetupFailure {
                Err(ObserveStartError::Setup("synthetic_subscribe_failed"))
            } else {
                Ok(())
            }
        }
        fn poll_message(&mut self) -> Option<super::super::observe::ObsMessage> {
            self.receive.try_recv().ok()
        }
        fn gap(&self) -> bool {
            self.dropped() > 0
        }
        fn dropped(&self) -> u64 {
            self.dropped.load(std::sync::atomic::Ordering::Acquire)
        }
        fn invalid(&self) -> bool {
            false
        }
        fn drain(&mut self, _: u32) -> bool {
            self.mode != ReceiptObservation::DrainFailure
        }
        fn delete(self) -> bool {
            self.mode != ReceiptObservation::DeleteFailure
        }
    }

    /// No ES client or workload process is created. The production native
    /// prepared/released objects still produce every receipt field; this
    /// adapter replaces only the event source, signalling and host probes.
    struct ReceiptPlatform {
        observation: ReceiptObservation,
        wall_hit: Option<bool>,
        prepared_receipt: std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>,
        /// Settlement finds relayed output it could not deliver (§8.3).
        undelivered_output: bool,
        /// What the fixture's guardian reported for rule 6 before `ready`.
        allowance: AppliedAllowance,
    }

    /// A synthetic guardian's rule-6 report: the unclamped shape.
    const UNCLAMPED: AppliedAllowance = AppliedAllowance {
        limit: 312 + crate::platform::macos::guardian::rlimit::PROCESS_HEADROOM,
        headroom: crate::platform::macos::guardian::rlimit::PROCESS_HEADROOM,
        clamped: false,
    };

    /// The 2026-11-02 busy default host: 665 processes under a 1333 ceiling.
    const CLAMPED: AppliedAllowance = AppliedAllowance {
        limit: 1333,
        headroom: 668,
        clamped: true,
    };

    struct ReceiptPrepared {
        observation: ReceiptObservation,
        control: Option<ObservationControl>,
        inner: MacosPrepared,
        peers: [Fd; 2],
        wall_hit: Option<bool>,
        receipt_path: PathBuf,
        prepared_receipt: std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>,
        undelivered_output: bool,
    }

    struct ReceiptRun {
        observation: ReceiptObservation,
        control: Option<ObservationControl>,
        receipt_path: PathBuf,
        inner: MacosRunning,
        _peers: [Fd; 2],
        wall_hit: Option<bool>,
        next_event: u8,
        undelivered_output: bool,
    }

    fn receipt_prepared(plan: &PreparedPlan) -> (MacosPrepared, [Fd; 2]) {
        let (mut events, launcher_token, _) = retained_handshake();
        let engine =
            supervisor_custody(8, launcher_token, token(42), 1001, &mut events, false).unwrap();
        receipt_prepared_parts(
            plan,
            Handshake {
                launcher_token,
                events,
                allowance: UNCLAMPED,
            },
            engine,
            NativeObservation::Off,
        )
    }

    fn receipt_prepared_parts(
        plan: &PreparedPlan,
        handshake: Handshake,
        engine: Custodian,
        observation: NativeObservation,
    ) -> (MacosPrepared, [Fd; 2]) {
        let mut a = Pipe::new().unwrap();
        let mut r = Pipe::new().unwrap();
        let peers = [Fd(a.take_read()), Fd(r.take_read())];
        // Production's own assembly: the fixture supplies only what the
        // missing client, guardian and launcher would have.
        let prepared = MacosPrepared::assemble(
            plan,
            handshake,
            PreparedParts {
                client: None,
                engine,
                observation,
                spawned: Spawned {
                    b_read: Fd(-1),
                    e_read: Fd(-1),
                    pipe_a_write: Fd(a.take_write()),
                    pipe_r_write: Fd(r.take_write()),
                    profile_params: profile_params(plan, None).unwrap(),
                    guardian: GuardianProcess {
                        pid: None,
                        status: Some(0),
                    },
                    stdio_relays: Vec::new(),
                },
                relay: None,
                bridge: None,
                proxy: None,
            },
        );
        (prepared, peers)
    }

    /// Client S's custody stream for the handshake, scripted: the retained
    /// launch events in delivery order, then every drain synchronized.
    struct ScriptedStream(std::cell::RefCell<std::collections::VecDeque<es::EsPoll>>);

    impl HandshakeStream for ScriptedStream {
        fn drain(&self, _: u32) -> bool {
            std::thread::sleep(Duration::from_millis(1));
            true
        }
        fn poll_full(&self) -> Option<es::EsPoll> {
            self.0.borrow_mut().pop_front()
        }
        fn ring_overflowed(&self) -> bool {
            false
        }
    }

    /// The supervisor's real handshake (§4.3 steps 3–5) on real pipes, with
    /// no ES client: a fake guardian writes `frames` on B with the
    /// guardian's own frame writer, waits for the launcher token on A and
    /// answers `token-seen`; the launcher's `blocked` waits on E; the custody
    /// stream replays [`retained_handshake`]. Returns what the handshake
    /// returned and the token the fake guardian received on A (`None` when
    /// the handshake refused before step 5).
    fn scripted_handshake(frames: Vec<Vec<u8>>) -> (Result<Handshake, JailError>, Option<Token>) {
        scripted_handshake_answering(
            frames,
            vec![crate::platform::macos::guardian::frames::encode_token_seen()],
        )
    }

    /// [`scripted_handshake`], with `answer` written on B once the launcher
    /// token arrives on A in place of the guardian's `token-seen`.
    fn scripted_handshake_answering(
        frames: Vec<Vec<u8>>,
        answer: Vec<Vec<u8>>,
    ) -> (Result<Handshake, JailError>, Option<Token>) {
        use crate::platform::macos::guardian::{self, frames as wire};
        use std::io::{Read as _, Write as _};
        use std::os::fd::FromRawFd as _;
        let mut b = Pipe::new().unwrap();
        let mut a = Pipe::new().unwrap();
        let mut e = Pipe::new().unwrap();
        let mut b_read = Fd::nonblocking(b.take_read()).unwrap();
        let mut e_read = Fd::nonblocking(e.take_read()).unwrap();
        let a_write = Fd(a.take_write());
        // SAFETY: each end is taken from its pipe once; the File owns it.
        let (mut b_write, mut a_read, mut e_write) = unsafe {
            (
                std::fs::File::from_raw_fd(b.take_write()),
                std::fs::File::from_raw_fd(a.take_read()),
                std::fs::File::from_raw_fd(e.take_write()),
            )
        };
        // The launcher's `blocked` report: eight zero bytes.
        let blocked = [0u8; 8];
        assert!(crate::platform::macos::launcher::is_blocked_report(
            &blocked
        ));
        e_write.write_all(&blocked).unwrap();
        let guardian_side = std::thread::spawn(move || {
            for frame in &frames {
                guardian::write_frame(&mut b_write, frame).unwrap();
            }
            let mut length = [0u8; 4];
            // End-of-file on A: the supervisor refused before step 5.
            a_read.read_exact(&mut length).ok()?;
            let mut payload = vec![0u8; u32::from_le_bytes(length) as usize];
            a_read.read_exact(&mut payload).unwrap();
            let Ok(Some(wire::Frame::LauncherToken(token))) = wire::decode_frame(&payload) else {
                panic!("step 5 sends the launcher token on A: {payload:?}");
            };
            for frame in &answer {
                guardian::write_frame(&mut b_write, frame).unwrap();
            }
            Some(token)
        });
        let (events, _, _) = retained_handshake();
        let stream = ScriptedStream(std::cell::RefCell::new(events.into()));
        // The pid the retained stream's guardian fork carries; nothing here
        // waits for or signals it (B never reaches end-of-file first).
        let mut guardian = GuardianProcess {
            pid: Some(1001),
            status: None,
        };
        let result = handshake(
            &stream,
            &mut b_read,
            &mut e_read,
            a_write.0,
            &mut guardian,
            &ContinuousDeadline::after(Duration::from_secs(10)),
        );
        drop(a_write);
        let seen = guardian_side.join().unwrap();
        (result, seen)
    }

    impl crate::platform::Platform for ReceiptPlatform {
        fn identity(&self) -> crate::platform::PlatformIdentity {
            crate::platform::macos::MacosPlatform.identity()
        }

        fn owner_identity(&self) -> Option<crate::platform::OwnerIdentity> {
            crate::platform::macos::owner_identity()
        }

        fn probe(&self, plan: &crate::platform::PlanRequest) -> Vec<crate::capability::Capability> {
            plan.requirements
                .iter()
                .map(|requirement| crate::capability::Capability {
                    name: requirement.to_string(),
                    status: crate::capability::CapabilityStatus::Available,
                    scope: crate::capability::CapabilityScope::Tree,
                    mechanism: Some("receipt-test-fake-probe".into()),
                    reason_code: Some("ok".into()),
                    measured_at: Some(crate::records::rfc3339_utc(SystemTime::now())),
                    evidence_ref: Some("receipt-test".into()),
                })
                .collect()
        }

        fn prepare(
            &self,
            plan: PreparedPlan,
            sinks: Sinks,
        ) -> Result<Box<dyn PreparedExecution>, JailError> {
            // The real handshake against a fake guardian that announces
            // this fixture's allowance with the guardian's own frames.
            let (_, launcher_token, guardian_token) = retained_handshake();
            let (handshake, _) = scripted_handshake(
                crate::platform::macos::guardian::announcement(&self.allowance).to_vec(),
            );
            let mut handshake = handshake.expect("the scripted handshake completes");
            assert_eq!(handshake.launcher_token, launcher_token);
            let (send, receive) = std::sync::mpsc::channel();
            let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let source = ReceiptSource {
                receive,
                dropped: dropped.clone(),
                mode: self.observation,
                // Expectations derive from the handshake's post-exec tokens,
                // independently of the production selector under test.
                tokens: [token(42), guardian_token, launcher_token],
            };
            let (engine, observation) = prepare_custody_and_observation(
                &plan,
                &sinks,
                &mut handshake,
                CustodySetup {
                    capacity: 8,
                    supervisor: token(42),
                    guardian_pid: 1001,
                    overflowed: false,
                },
                |attempt, trace, workspace, muted| {
                    assert_ne!(
                        self.observation,
                        ReceiptObservation::Off,
                        "observe off creates no client"
                    );
                    ObserveRun::start_with(attempt, trace, workspace, muted, || {
                        match self.observation {
                            ReceiptObservation::NotEntitled => {
                                Err(ObserveStartError::Client(EsNewResult::NotEntitled))
                            }
                            ReceiptObservation::SdkAbsent => {
                                Err(ObserveStartError::Client(EsNewResult::SdkAbsent))
                            }
                            _ => Ok(source),
                        }
                    })
                },
            )?;
            assert!(
                handshake.events.is_empty(),
                "shared preparation replayed custody before attachment"
            );
            let (inner, peers) = receipt_prepared_parts(&plan, handshake, engine, observation);
            let control =
                (self.observation != ReceiptObservation::Off).then(|| ObservationControl {
                    send,
                    dropped,
                    workspace: plan.workspace.clone(),
                });
            Ok(Box::new(ReceiptPrepared {
                observation: self.observation,
                control,
                inner,
                peers,
                wall_hit: self.wall_hit,
                receipt_path: plan.attempt_dir.join(crate::state::RECEIPT_NAME),
                prepared_receipt: self.prepared_receipt.clone(),
                undelivered_output: self.undelivered_output,
            }))
        }
    }

    impl PreparedExecution for ReceiptPrepared {
        fn boundary(&self) -> BoundaryIdentity {
            self.inner.boundary()
        }
        fn applied(&self) -> Option<Applied> {
            self.inner.applied()
        }
        fn release(
            self: Box<Self>,
        ) -> Result<Box<dyn crate::platform::RunningExecution>, Box<ReleaseFailure>> {
            *self.prepared_receipt.lock().unwrap() =
                Some(serde_json::from_slice(&std::fs::read(&self.receipt_path).unwrap()).unwrap());
            let inner = self.inner.release_inner()?;
            Ok(Box::new(ReceiptRun {
                observation: self.observation,
                control: self.control,
                receipt_path: self.receipt_path,
                inner,
                _peers: self.peers,
                wall_hit: self.wall_hit,
                next_event: 0,
                undelivered_output: self.undelivered_output,
            }))
        }
        fn abort(self: Box<Self>) -> Result<Teardown, JailError> {
            // The fixture owns this pipe; there is no real guardian or ES
            // client to stop. Reaching this path is a test failure below.
            let _a = Fd(self.inner.a_write);
            Ok(Teardown { tree: None })
        }
    }

    impl crate::platform::RunningExecution for ReceiptRun {
        fn wait(&mut self, _: Deadline) -> RunEvent {
            if let Some(event) = self.inner.observation_event() {
                return event;
            }
            let event = self.next_event;
            self.next_event += 1;
            match event {
                0 => {
                    let mut target = self.inner.launcher_token;
                    target[AUDIT_TOKEN_PIDVERSION] += 1;
                    if let Some(control) = &self.control {
                        control.send(0, 0, super::super::observe::ObsAction::Exec, target);
                        control.send(1, 0, super::super::observe::ObsAction::Modified, target);
                    }
                    self.inner
                        .apply_event(&poll(EsEvent::Exec { token: target }, 5, 3, es::EVENT_EXEC))
                        .unwrap()
                }
                1 => {
                    let mut target = self.inner.target_token.unwrap();
                    target[AUDIT_TOKEN_PIDVERSION] += 1;
                    if let Some(control) = &self.control {
                        control.send(2, 1, super::super::observe::ObsAction::Exec, target);
                    }
                    self.inner
                        .apply_event(&poll(EsEvent::Exec { token: target }, 6, 4, es::EVENT_EXEC))
                        .unwrap_or(RunEvent::Poll)
                }
                2 => {
                    // The real supervisor must persist the new identity while
                    // the target is live, before any settlement can repair it.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        let receipt: serde_json::Value =
                            serde_json::from_slice(&std::fs::read(&self.receipt_path).unwrap())
                                .unwrap();
                        if receipt["process"]["identity"]["value"]["pidversion"] == 4 {
                            assert_eq!(receipt["phase"], "enforced");
                            assert_eq!(receipt["exec_observed"], true);
                            assert_eq!(
                                receipt["revision"], 3,
                                "one identity update, no duplicate exec confirmation"
                            );
                            break;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "live receipt kept first-exec token: {}",
                            receipt["process"]
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    if self.observation == ReceiptObservation::Loss {
                        self.control
                            .as_ref()
                            .unwrap()
                            .dropped
                            .store(7, std::sync::atomic::Ordering::Release);
                        let deadline = Instant::now() + Duration::from_secs(5);
                        loop {
                            if let Some(event) = self.inner.observation_event() {
                                return event;
                            }
                            assert!(
                                Instant::now() < deadline,
                                "worker must report loss while target is live"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    if self.wall_hit != Some(true) {
                        return RunEvent::Poll;
                    }

                    self.inner.release_ns = 0;
                    self.inner.wall_ns = 1;
                    self.inner.wall_check().unwrap()
                }
                3 => {
                    if self.wall_hit.is_none() {
                        self.inner.release_ns = 0;
                        self.inner.wall_ns = 1; // No S wall check; G's cause is unknown.
                    }
                    let target = self.inner.target_token.unwrap();
                    self.inner
                        .apply_event(&poll(
                            EsEvent::Exit {
                                token: target,
                                status: if self.wall_hit == Some(false) {
                                    0
                                } else {
                                    libc::SIGKILL
                                },
                            },
                            7,
                            1,
                            es::EVENT_EXIT,
                        ))
                        .unwrap()
                }
                _ => RunEvent::Poll,
            }
        }
        fn request_stop(&mut self, reason: StopReason) {
            self.inner
                .request_stop_with(reason, &mut RecordedSignals::default());
        }
        fn wait_tree(&mut self, _: Duration) -> TreeObservation {
            if !self.inner.target_ended() {
                // A strict loss stops before the fixture's natural exit.
                let target = self.inner.target_token.unwrap();
                self.inner.apply_event(&poll(
                    EsEvent::Exit {
                        token: target,
                        status: libc::SIGKILL,
                    },
                    7,
                    1,
                    es::EVENT_EXIT,
                ));
            }
            self.inner.begin_stop();
            assert!(self.inner.tick_stop()); // The fake source already delivered the exit.
            if self.undelivered_output {
                self.inner.record_stdio_failure(
                    "a stdio relay could not drain its output: no byte moved for 250 ms".to_owned(),
                );
            }
            self.inner.settled_tree()
        }
        fn settlement_errors(&mut self) -> Vec<crate::records::JailError> {
            self.inner.settlement_errors()
        }
        fn final_limits(&self) -> Vec<AppliedLimit> {
            self.inner.final_limits()
        }
        fn observer_summary(&mut self) -> Option<crate::observer::CoverageSummary> {
            self.inner.observer_summary()
        }
        fn final_native_details(&self) -> serde_json::Map<String, serde_json::Value> {
            self.inner.final_native_details()
        }
    }

    #[test]
    fn j17_requested_attachment_failure_refuses_in_both_modes() {
        use crate::records::{EvidenceMode, ObserveMode};
        for evidence in [EvidenceMode::Strict, EvidenceMode::BestEffort] {
            for failure in 0..4 {
                let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Tool);
                plan.request.snapshot.observation.mode = ObserveMode::On;
                plan.request.snapshot.observation.evidence = evidence;
                let sinks = Sinks {
                    trace: (failure != 3).then(|| {
                        crate::trace::shared(crate::trace::FileSink::new(
                            tempfile::tempfile().unwrap(),
                        ))
                    }),
                };
                let (events, launcher_token, guardian) = retained_handshake();
                let mut handshake = Handshake {
                    launcher_token,
                    events,
                    allowance: UNCLAMPED,
                };
                let result = prepare_custody_and_observation(
                    &plan,
                    &sinks,
                    &mut handshake,
                    CustodySetup {
                        capacity: 8,
                        supervisor: token(42),
                        guardian_pid: 1001,
                        overflowed: false,
                    },
                    |_, _, _, tokens| {
                        assert_eq!(tokens, &[token(42), guardian, launcher_token]);
                        Err(match failure {
                            0 => ObserveStartError::Client(EsNewResult::NotEntitled),
                            1 => ObserveStartError::Client(EsNewResult::SdkAbsent),
                            2 => ObserveStartError::Setup("synthetic_subscribe_failed"),
                            _ => panic!("missing trace must refuse before starting the client"),
                        })
                    },
                );
                let error = match result {
                    Err(error) => error,
                    Ok(_) => panic!("requested attachment failure must refuse in {evidence:?}"),
                };
                assert_eq!(error.code, ErrorCode::ObserverUnavailable);
                assert_eq!(error.stage, ErrorStage::Preparing);
                assert_eq!(error.remediation, Remediation::HostSetup);
            }
        }
    }

    #[test]
    fn j17_synthetic_native_producer_receipts_and_strict_refusal() {
        use clap::Parser as _;
        use std::os::unix::fs::PermissionsExt as _;
        const CHILD: &str = "UKAI_J17_PRODUCER_TEST";
        if std::env::var_os(CHILD).is_none() {
            let name = format!(
                "{}::j17_synthetic_native_producer_receipts_and_strict_refusal",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
            return;
        }
        let validator = receipt_validator();
        for mode in [
            ReceiptObservation::Off,
            ReceiptObservation::Clean,
            ReceiptObservation::Loss,
            ReceiptObservation::NotEntitled,
            ReceiptObservation::SdkAbsent,
            ReceiptObservation::SetupFailure,
            ReceiptObservation::DrainFailure,
            ReceiptObservation::DeleteFailure,
        ] {
            for evidence in ["strict", "best-effort"] {
                let temp = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir()
                    .unwrap();
                let root = temp.path().canonicalize().unwrap();
                let workspace = root.join("work");
                std::fs::create_dir(&workspace).unwrap();
                let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
                let ctx = crate::supervisor::Context {
                    platform: Box::new(ReceiptPlatform {
                        observation: mode,
                        wall_hit: Some(false),
                        prepared_receipt: captured.clone(),
                        undelivered_output: false,
                        allowance: UNCLAMPED,
                    }),
                    env_settings: crate::config::EnvSettings {
                        config_dir: Some(root.join("config")),
                        data_dir: Some(root.join("data")),
                        ..Default::default()
                    },
                    cwd: workspace.clone(),
                    home: Some(root.join("home")),
                    env_lookup: Box::new(|_| None),
                };
                let crate::cli::Command::Run(args) = crate::cli::Cli::parse_from([
                    "ukai-jail",
                    "run",
                    "--profile",
                    "tool",
                    "--observe",
                    if mode == ReceiptObservation::Off {
                        "off"
                    } else {
                        "on"
                    },
                    "--evidence",
                    evidence,
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--",
                    "/usr/bin/true",
                ])
                .command
                else {
                    unreachable!()
                };
                let report = crate::supervisor::run(&ctx, &args);
                let receipt = serde_json::to_value(report.receipt.as_ref().unwrap()).unwrap();
                let errors: Vec<_> = validator
                    .iter_errors(&receipt)
                    .map(|e| e.to_string())
                    .collect();
                assert!(
                    errors.is_empty(),
                    "{mode:?}/{evidence}: {errors:?}\n{receipt:#}"
                );
                let start_failed = matches!(
                    mode,
                    ReceiptObservation::NotEntitled
                        | ReceiptObservation::SdkAbsent
                        | ReceiptObservation::SetupFailure
                );
                if start_failed {
                    assert_eq!(report.exit_code, 125, "{mode:?}: {:?}", report.error);
                    let error = report.error.as_ref().unwrap();
                    assert_eq!(error.code, ErrorCode::ObserverUnavailable);
                    assert_eq!(error.remediation, Remediation::HostSetup);
                    assert!(captured.lock().unwrap().is_none(), "refused before release");
                    assert!(receipt["process"].is_null());
                    assert_eq!(receipt["exec_observed"], false);
                    continue;
                }
                assert_eq!(
                    receipt["phase"], "settled",
                    "{mode:?}/{evidence}: {:?}",
                    report.error
                );
                assert!(
                    captured.lock().unwrap().is_some(),
                    "prepared before release"
                );
                if mode == ReceiptObservation::Off {
                    assert_eq!(report.exit_code, 0);
                    assert_eq!(receipt["observer"]["attached"], false);
                    assert!(receipt["observer"]["set"].is_null());
                    for class in ["exec", "fs.write"] {
                        assert_eq!(receipt["coverage"][class]["status"], "unsupported");
                    }
                    let attempt = report.receipt_path.as_ref().unwrap().parent().unwrap();
                    let trace = std::fs::read_to_string(attempt.join("trace.ndjson")).unwrap();
                    assert!(!trace.lines().any(|line| {
                        serde_json::from_str::<serde_json::Value>(line).unwrap()["source"]
                            == "audit"
                    }));
                    continue;
                }
                assert_eq!(receipt["observer"]["set"], "macos-closed-v1");
                assert_eq!(receipt["observer"]["backend"], "es_notify");
                assert_eq!(receipt["observer"]["attached"], true);
                assert_eq!(
                    receipt["lifetime"]["tree_empty"], true,
                    "observation loss does not lose custody"
                );
                for class in ["fs.deny", "net", "proxy.net"] {
                    assert_eq!(receipt["coverage"][class]["status"], "unsupported");
                }
                for (class, count) in [("exec", 2), ("fs.write", 1)] {
                    let row = &receipt["coverage"][class];
                    assert_eq!(
                        row["status"],
                        if mode == ReceiptObservation::Clean {
                            "active"
                        } else {
                            "degraded"
                        }
                    );
                    if mode == ReceiptObservation::Clean {
                        assert_eq!(row["observed_count"], count);
                    } else {
                        assert!(row["observed_count"].is_null());
                        assert!(!row["gaps"].as_array().unwrap().is_empty());
                    }
                }
                if mode == ReceiptObservation::Loss && evidence == "strict" {
                    assert_eq!(receipt["outcome"]["cause"], "evidence_loss");
                    assert_eq!(report.exit_code, 1);
                } else if evidence == "best-effort" || mode == ReceiptObservation::Clean {
                    assert_eq!(
                        report.exit_code, 0,
                        "{mode:?}/{evidence}: {:?}\n{receipt:#}",
                        report.error
                    );
                } else {
                    assert_eq!(report.exit_code, 1, "shutdown loss fails strict evidence");
                }
                let attempt = report.receipt_path.as_ref().unwrap().parent().unwrap();
                let trace = std::fs::read(attempt.join("trace.ndjson")).unwrap();
                let summary =
                    crate::summary::summary(&receipt, crate::summary::Journal::Bytes(&trace));
                assert_eq!(summary.journal, crate::summary::JournalState::Complete);
                let summary_path = root.join("summary.json");
                std::fs::write(
                    &summary_path,
                    serde_json::to_vec(&summary.to_json()).unwrap(),
                )
                .unwrap();
                let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../docs/specs/jail-v1/summary_check.py");
                let checked = std::process::Command::new("python3")
                    .arg("-I")
                    .arg(script)
                    .arg(attempt)
                    .arg(&summary_path)
                    .output()
                    .unwrap();
                assert!(
                    checked.status.success(),
                    "{mode:?}/{evidence}: {}{}",
                    String::from_utf8_lossy(&checked.stdout),
                    String::from_utf8_lossy(&checked.stderr)
                );
                if let Some(base) = std::env::var_os("UKAI_J17_RECEIPT_DIR") {
                    let saved = PathBuf::from(base).join(format!("{mode:?}-{evidence}"));
                    std::fs::create_dir_all(&saved).unwrap();
                    for name in ["jail.json", "trace.ndjson"] {
                        std::fs::copy(attempt.join(name), saved.join(name)).unwrap();
                    }
                    std::fs::copy(summary_path, saved.join("summary.json")).unwrap();
                }
            }
        }
    }

    fn receipt_validator() -> jsonschema::Validator {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs/jail-v1");
        let schemas: Vec<serde_json::Value> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .ends_with(".schema.json")
            })
            .map(|path| serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
            .collect();
        let resources: Vec<_> = schemas
            .iter()
            .map(|schema| {
                (
                    schema["$id"].as_str().unwrap().to_owned(),
                    jsonschema::Resource::from_contents(schema.clone()),
                )
            })
            .collect();
        let registry = Box::leak(Box::new(
            jsonschema::Registry::new()
                .extend(resources)
                .unwrap()
                .prepare()
                .unwrap(),
        ));
        let schema: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.join("jail-receipt.schema.json")).unwrap(),
        )
        .unwrap();
        jsonschema::options()
            .with_registry(&*registry)
            .should_validate_formats(true)
            .build(&schema)
            .unwrap()
    }

    #[test]
    fn native_vendor_state_refuses_before_acquisition_even_without_credentials() {
        use clap::Parser as _;
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        const CHILD: &str = "UKAI_CONTAINMENT_VENDOR_TEST";
        if std::env::var_os(CHILD).is_none() {
            let name = format!(
                "{}::native_vendor_state_refuses_before_acquisition_even_without_credentials",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
            return;
        }
        struct NativeWithAvailableProbes(Arc<AtomicBool>);
        impl crate::platform::Platform for NativeWithAvailableProbes {
            fn identity(&self) -> crate::platform::PlatformIdentity {
                crate::platform::macos::MacosPlatform.identity()
            }
            fn probe(
                &self,
                plan: &crate::platform::PlanRequest,
            ) -> Vec<crate::capability::Capability> {
                ReceiptPlatform {
                    observation: ReceiptObservation::Off,
                    wall_hit: Some(false),
                    prepared_receipt: Default::default(),
                    undelivered_output: false,
                    allowance: UNCLAMPED,
                }
                .probe(plan)
            }
            fn prepare(
                &self,
                plan: PreparedPlan,
                sinks: Sinks,
            ) -> Result<Box<dyn PreparedExecution>, JailError> {
                self.0.store(true, Ordering::SeqCst);
                // The production path refuses staging before touching ES.
                prepare(plan, sinks)
            }
        }
        for state in ["attempt", "persistent"] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let workspace = root.join("work");
            let config = root.join("config");
            std::fs::create_dir(&workspace).unwrap();
            std::fs::create_dir_all(config.join("launch")).unwrap();
            std::fs::write(config.join("launch/keeper.toml"), format!("name = \"keeper\"\njail = \"agent\"\nstate_var = \"KEEPER_HOME\"\nstate = \"{state}\"\n")).unwrap();
            std::fs::set_permissions(
                config.join("launch/keeper.toml"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let entered = Arc::new(AtomicBool::new(false));
            let ctx = crate::supervisor::Context {
                platform: Box::new(NativeWithAvailableProbes(entered.clone())),
                env_settings: crate::config::EnvSettings {
                    config_dir: Some(config),
                    data_dir: Some(root.join("data")),
                    ..Default::default()
                },
                cwd: workspace.clone(),
                home: Some(root.join("home")),
                env_lookup: Box::new(|_| None),
            };
            let crate::cli::Command::Run(args) = crate::cli::Cli::parse_from([
                "ukai-jail",
                "run",
                "--launch",
                "keeper",
                "--workspace",
                workspace.to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ])
            .command
            else {
                unreachable!()
            };
            let report = crate::supervisor::run(&ctx, &args);
            assert!(
                !entered.load(Ordering::SeqCst),
                "{state}: staging reached boundary preparation after acquiring vendor state"
            );
            let error = report.error.unwrap();
            assert_eq!(error.code, ErrorCode::UnsupportedPlatform, "{error:?}");
            assert_eq!(error.remediation, Remediation::Unsupported);
            let receipt = serde_json::to_value(report.receipt.unwrap()).unwrap();
            assert_eq!(receipt["vendor_state"], serde_json::Value::Null);
            assert_eq!(receipt["process"], serde_json::Value::Null);
        }
    }

    #[test]
    fn native_prepared_and_settled_producer_receipts_validate_with_and_without_a_wall_hit() {
        use clap::Parser as _;
        use std::os::unix::fs::PermissionsExt as _;
        // Keep the explicit development opt-in local to a subprocess, so
        // parallel gate-refusal tests continue to test the default-off state.
        const CHILD: &str = "UKAI_CONTAINMENT_RECEIPT_TEST";
        if std::env::var_os(CHILD).is_none() {
            let test_name = format!(
                "{}::native_prepared_and_settled_producer_receipts_validate_with_and_without_a_wall_hit",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "the subprocess must execute the schema fixture: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let validator = receipt_validator();
        for wall_hit in [Some(false), Some(true), None] {
            let temp = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = temp.path().canonicalize().unwrap();
            let workspace = root.join("work");
            std::fs::create_dir(&workspace).unwrap();
            let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
            let ctx = crate::supervisor::Context {
                platform: Box::new(ReceiptPlatform {
                    observation: ReceiptObservation::Off,
                    wall_hit,
                    prepared_receipt: captured.clone(),
                    undelivered_output: false,
                    allowance: UNCLAMPED,
                }),
                env_settings: crate::config::EnvSettings {
                    config_dir: Some(root.join("config")),
                    data_dir: Some(root.join("data")),
                    ..Default::default()
                },
                cwd: workspace.clone(),
                home: Some(root.join("home")),
                env_lookup: Box::new(|_| None),
            };
            let crate::cli::Command::Run(args) = crate::cli::Cli::parse_from([
                "ukai-jail",
                "run",
                "--profile",
                "tool",
                "--observe",
                "off",
                "--workspace",
                workspace.to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ])
            .command
            else {
                unreachable!()
            };
            let report = crate::supervisor::run(&ctx, &args);
            let settled = serde_json::to_value(report.receipt.as_ref().unwrap()).unwrap();
            assert_eq!(
                settled["phase"], "settled",
                "{:?}\n{settled:#}",
                report.error
            );
            let prepared = captured
                .lock()
                .unwrap()
                .take()
                .expect("the prepared receipt was persisted before release");
            assert_eq!(prepared["phase"], "prepared");
            for (receipt, hit) in [(&prepared, Some(false)), (&settled, wall_hit)] {
                assert_eq!(
                    receipt["lifetime"]["native"]["details"]["process_headroom"],
                    1024
                );
                let errors: Vec<_> = validator
                    .iter_errors(receipt)
                    .map(|error| format!("{error} at {}", error.instance_path()))
                    .collect();
                assert!(errors.is_empty(), "{errors:?}\n{receipt:#}");
                let rows = receipt["applied"]["limits"].as_array().unwrap();
                let wall = rows
                    .iter()
                    .find(|row| row["key"] == "wall")
                    .expect("native wall row");
                assert_eq!(wall["mechanism"], "both-custodians-continuous-clock");
                assert_eq!(wall["scope"], "tree");
                assert_eq!(wall["required"], true);
                assert_eq!(wall["applied"], true);
                assert_eq!(wall["hit"], serde_json::json!(hit));
            }
            assert_eq!(settled["lifetime"]["tree_empty"], true);
            assert_eq!(
                settled["lifetime"]["native"]["details"]["custodians"]["supervisor"]["result"],
                "drained"
            );
            assert_eq!(settled["observer"]["backend"], serde_json::Value::Null);
            assert_eq!(settled["observer"]["attached"], false);
            for class in ["exec", "fs.write", "fs.deny", "net", "proxy.net"] {
                assert_eq!(settled["coverage"][class]["status"], "unsupported");
                assert!(settled["coverage"][class]["observed_count"].is_null());
            }
            assert_eq!(
                settled["coverage"]["limits"]["status"],
                if wall_hit.is_some() {
                    "active"
                } else {
                    "degraded"
                }
            );
            assert_eq!(
                settled["coverage"]["limits"]["observed_count"],
                serde_json::json!(wall_hit.map(u64::from))
            );
            assert_eq!(
                settled["outcome"]["cause"],
                if wall_hit == Some(true) {
                    serde_json::json!("wall_expiry")
                } else {
                    serde_json::Value::Null
                }
            );
        }
    }

    // D13 and review §4: the receipt's rule-6 fields are the guardian's
    // report (clamped and unclamped alike, in the prepared and the settled
    // receipt), and the settled receipt carries the whole-stop phase marks
    // in their order. Mutations that pin the clamp flag or drop the phases
    // survived the suite before this test.
    #[test]
    fn d13_native_receipts_record_the_guardians_allowance_and_ordered_stop_phases() {
        use clap::Parser as _;
        use std::os::unix::fs::PermissionsExt as _;
        const CHILD: &str = "UKAI_CONTAINMENT_RECEIPT_TEST";
        if std::env::var_os(CHILD).is_none() {
            let test_name = format!(
                "{}::d13_native_receipts_record_the_guardians_allowance_and_ordered_stop_phases",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
            assert_eq!(
                stdout.matches("allowance fixture ran").count(),
                2,
                "{stdout}"
            );
            return;
        }
        let validator = receipt_validator();
        for allowance in [UNCLAMPED, CLAMPED] {
            let temp = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = temp.path().canonicalize().unwrap();
            let workspace = root.join("work");
            std::fs::create_dir(&workspace).unwrap();
            let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
            let ctx = crate::supervisor::Context {
                platform: Box::new(ReceiptPlatform {
                    observation: ReceiptObservation::Off,
                    wall_hit: Some(false),
                    prepared_receipt: captured.clone(),
                    undelivered_output: false,
                    allowance,
                }),
                env_settings: crate::config::EnvSettings {
                    config_dir: Some(root.join("config")),
                    data_dir: Some(root.join("data")),
                    ..Default::default()
                },
                cwd: workspace.clone(),
                home: Some(root.join("home")),
                env_lookup: Box::new(|_| None),
            };
            let crate::cli::Command::Run(args) = crate::cli::Cli::parse_from([
                "ukai-jail",
                "run",
                "--profile",
                "tool",
                "--observe",
                "off",
                "--workspace",
                workspace.to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ])
            .command
            else {
                unreachable!()
            };
            let report = crate::supervisor::run(&ctx, &args);
            let settled = serde_json::to_value(report.receipt.as_ref().unwrap()).unwrap();
            assert_eq!(settled["phase"], "settled", "{:?}", report.error);
            let prepared = captured
                .lock()
                .unwrap()
                .take()
                .expect("the prepared receipt was persisted before release");
            assert_eq!(prepared["phase"], "prepared");
            for receipt in [&prepared, &settled] {
                let details = &receipt["lifetime"]["native"]["details"];
                assert_eq!(details["process_limit"], allowance.limit, "{details:#}");
                assert_eq!(
                    details["process_headroom"], allowance.headroom,
                    "{details:#}"
                );
                assert_eq!(
                    details["process_headroom_clamped"], allowance.clamped,
                    "{details:#}"
                );
                let errors: Vec<_> = validator
                    .iter_errors(receipt)
                    .map(|error| format!("{error} at {}", error.instance_path()))
                    .collect();
                assert!(errors.is_empty(), "{errors:?}\n{receipt:#}");
            }
            // The whole-stop phase marks (NC09/NC11), all six named, on the
            // continuous clock, in stop order. This fixture has no guardian
            // record, so that mark is null; the supervisor's own request,
            // result and settlement are always present.
            let phases = settled["lifetime"]["native"]["details"]["stop"]["phases"]
                .as_object()
                .expect("stop.phases is an object");
            const ORDER: [&str; 6] = [
                "requested",
                "freeze_done",
                "first_kill",
                "result",
                "guardian_record",
                "settled",
            ];
            let mut names: Vec<&str> = phases.keys().map(String::as_str).collect();
            names.sort_unstable();
            let mut expected = ORDER.to_vec();
            expected.sort_unstable();
            assert_eq!(names, expected);
            for name in ["requested", "result", "settled"] {
                assert!(phases[name].as_u64().is_some(), "{name}: {phases:?}");
            }
            assert!(phases["guardian_record"].is_null(), "{phases:?}");
            let marks: Vec<u64> = ORDER
                .iter()
                .filter_map(|name| phases[*name].as_u64())
                .collect();
            assert!(
                marks.windows(2).all(|pair| pair[0] <= pair[1]),
                "stop.phases out of order: {phases:?}"
            );
            assert!(
                phases["requested"].as_u64() < phases["settled"].as_u64(),
                "{phases:?}"
            );
            println!("allowance fixture ran");
        }
    }

    #[test]
    fn native_limit_rows_preserve_all_requested_unapplied_ceilings() {
        let mut limits = crate::policy::LimitsSnapshot::default();
        for key in crate::policy::LimitKey::ALL {
            *limits.get_mut(key) = Some(crate::policy::LimitCeiling {
                value: "123".into(),
                required: key == crate::policy::LimitKey::Wall,
            });
        }
        let rows = limit_rows(&limits);
        assert_eq!(rows.len(), crate::policy::LimitKey::ALL.len());
        for row in rows {
            assert_eq!(row.requested, "123");
            if row.key != "wall" {
                assert!(!row.applied);
                assert!(!row.required);
                assert_eq!((row.mechanism, row.scope, row.hit), (None, None, None));
            }
        }
    }

    /// The protected state is the whole runtime state root, two levels above
    /// the attempt, not only this attempt's directory (§8.3, as on Linux).
    #[test]
    fn the_stdio_state_root_is_two_levels_above_the_attempt() {
        assert_eq!(
            state_root(Path::new("/data/attempts/0190-attempt")),
            Path::new("/data")
        );
    }

    /// §8.3 through the real supervisor: relayed output that settlement could
    /// not deliver is `stdio_failed` in `errors[]` and exit 1, while the
    /// target's own exit 0 and the absent cause are preserved.
    #[test]
    fn undelivered_output_at_settlement_exits_1_and_keeps_the_outcome() {
        use clap::Parser as _;
        use std::os::unix::fs::PermissionsExt as _;
        // The development opt-in stays local to a subprocess, as above.
        const CHILD: &str = "UKAI_STDIO_SETTLEMENT_TEST";
        if std::env::var_os(CHILD).is_none() {
            let test_name = format!(
                "{}::undelivered_output_at_settlement_exits_1_and_keeps_the_outcome",
                module_path!().split_once("::").unwrap().1
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "the subprocess must execute the fixture: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        for undelivered_output in [false, true] {
            let temp = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = temp.path().canonicalize().unwrap();
            let workspace = root.join("work");
            std::fs::create_dir(&workspace).unwrap();
            let ctx = crate::supervisor::Context {
                platform: Box::new(ReceiptPlatform {
                    observation: ReceiptObservation::Off,
                    wall_hit: Some(false),
                    prepared_receipt: Default::default(),
                    undelivered_output,
                    allowance: UNCLAMPED,
                }),
                env_settings: crate::config::EnvSettings {
                    config_dir: Some(root.join("config")),
                    data_dir: Some(root.join("data")),
                    ..Default::default()
                },
                cwd: workspace.clone(),
                home: Some(root.join("home")),
                env_lookup: Box::new(|_| None),
            };
            let crate::cli::Command::Run(args) = crate::cli::Cli::parse_from([
                "ukai-jail",
                "run",
                "--profile",
                "tool",
                "--observe",
                "off",
                "--workspace",
                workspace.to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ])
            .command
            else {
                unreachable!()
            };
            let report = crate::supervisor::run(&ctx, &args);
            let settled = serde_json::to_value(report.receipt.as_ref().unwrap()).unwrap();
            assert_eq!(settled["phase"], "settled", "{settled:#}");
            assert_eq!(settled["outcome"]["kind"], "exited");
            assert_eq!(settled["outcome"]["code"], 0);
            assert_eq!(settled["outcome"]["cause"], serde_json::Value::Null);
            let stdio_errors: Vec<_> = settled["errors"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|error| error["code"] == "stdio_failed")
                .collect();
            if undelivered_output {
                assert_eq!(report.exit_code, 1, "{settled:#}");
                assert_eq!(stdio_errors.len(), 1, "{settled:#}");
                assert_eq!(stdio_errors[0]["stage"], "running");
                assert_eq!(
                    report.error.as_ref().map(|error| error.code),
                    Some(ErrorCode::StdioFailed)
                );
            } else {
                assert_eq!(report.exit_code, 0, "{settled:#}");
                assert!(stdio_errors.is_empty(), "{settled:#}");
            }
        }
    }

    /// §8.3 at settlement: output a member wrote before the tree ended
    /// reaches the operator's file; output that cannot be delivered within
    /// the budget is a settlement error with the loop's code, stage and
    /// remediation, never silent success.
    #[test]
    fn settlement_delivers_relayed_output_or_names_what_was_lost() {
        use std::io::Write as _;
        let (dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let path = dir.path().join("operator-stdout.log");
        let operator = std::fs::File::create(&path).unwrap();
        let (relay, child_end) = StdioRelay::attach(operator.as_raw_fd(), false).unwrap();
        let (mut prepared, _peers) = receipt_prepared(&plan);
        prepared.stdio_relays.push(relay);
        let mut running = prepared.release_inner().unwrap();
        let mut member = std::fs::File::from(child_end);
        member.write_all(b"written before the end\n").unwrap();
        drop(member);
        running.deliver_stdio_output();
        assert!(running.settlement_errors.is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "written before the end\n"
        );

        // An operator end that accepts nothing: a full nonblocking pipe.
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid out array for `pipe`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (full_read, full_write) = (Fd(fds[0]), Fd::nonblocking(fds[1]).unwrap());
        // SAFETY: a write from a live buffer to a descriptor owned here.
        while unsafe { libc::write(full_write.0, [0u8; 4096].as_ptr().cast(), 4096) } > 0 {}
        let (relay, child_end) = StdioRelay::attach(full_write.0, false).unwrap();
        let (mut prepared, _peers) = receipt_prepared(&plan);
        prepared.stdio_relays.push(relay);
        let mut running = prepared.release_inner().unwrap();
        let mut member = std::fs::File::from(child_end);
        member.write_all(b"undeliverable").unwrap();
        drop(member);
        running.deliver_stdio_output();
        assert_eq!(running.settlement_errors.len(), 1);
        let error = &running.settlement_errors[0];
        assert_eq!(error.code, ErrorCode::StdioFailed);
        assert_eq!(error.stage, ErrorStage::Running);
        assert_eq!(error.remediation, Remediation::Configuration);
        assert!(
            error.message.contains("could not drain"),
            "{}",
            error.message
        );
        drop(full_read);
    }

    /// A relay failure while the run is live is the loop's `StdioFailed`
    /// event, with the target's state at the time, and the failed streams
    /// close once.
    #[test]
    fn a_failed_relay_is_a_stdio_failed_event() {
        for target_ended in [false, true] {
            let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
            // An operator socket whose reader leaves: the writer's send is EPIPE.
            let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let (relay, child_end) = StdioRelay::attach(socket.as_raw_fd(), true).unwrap();
            // Another test may be forking concurrently. Shutdown also
            // disconnects copies of the reader held across that fork.
            peer.shutdown(std::net::Shutdown::Both).unwrap();
            drop((socket, peer));
            let (mut prepared, _peers) = receipt_prepared(&plan);
            prepared.stdio_relays.push(relay);
            let mut running = prepared.release_inner().unwrap();
            if target_ended {
                // A target token the engine no longer holds has exited.
                running.target_token = Some(token(77));
            }
            assert_eq!(running.target_ended(), target_ended);
            let mut member = std::fs::File::from(child_end);
            std::io::Write::write_all(&mut member, b"to a reader that left").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let failed = loop {
                if let Err(event) = running.pump_stdio() {
                    break event;
                }
                assert!(Instant::now() < deadline, "the failure never surfaced");
                std::thread::sleep(Duration::from_millis(1));
            };
            match failed {
                RunEvent::StdioFailed {
                    reason,
                    after_target_end,
                } => {
                    assert!(reason.contains("a stdio relay failed"), "{reason}");
                    assert_eq!(after_target_end, target_ended);
                }
                other => panic!("expected StdioFailed, got {other:?}"),
            }
            assert!(running.stdio_relays.is_empty());
            assert_eq!(running.pump_stdio().ok(), Some(false));
        }
    }

    #[test]
    fn custodian_loss_errors_do_not_claim_an_unproved_drain() {
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let (prepared, _peers) = receipt_prepared(&plan);
        let mut running = prepared.release_inner().unwrap();
        running.guardian_lost = true;
        running.engine.note_stream_gap();
        running.begin_stop();
        assert!(running.tick_stop());
        assert_eq!(running.settled_tree().tree_empty, None);
        assert_eq!(running.custodian_facts()["result"], "not_drained");
        assert_eq!(running.settlement_errors.len(), 1);
        assert!(!running.settlement_errors[0].message.contains("drained"));
    }

    #[test]
    fn an_unobserved_late_wall_is_not_reported_as_an_unhit_ceiling() {
        use crate::platform::RunningExecution as _;
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let (prepared, _peers) = receipt_prepared(&plan);
        let mut running = prepared.release_inner().unwrap();
        running.release_ns = 0;
        running.wall_ns = 1; // S resumed after the deadline; no wall check ran.
        let mut target = running.launcher_token;
        target[AUDIT_TOKEN_PIDVERSION] += 1;
        running.apply_event(&poll(EsEvent::Exec { token: target }, 5, 3, es::EVENT_EXEC));
        running.apply_event(&poll(
            EsEvent::Exit {
                token: target,
                status: libc::SIGKILL,
            },
            6,
            1,
            es::EVENT_EXIT,
        ));
        running.begin_stop();
        assert!(running.tick_stop());
        assert_eq!(running.settled_tree().tree_empty, Some(true));
        let wall = running
            .final_limits()
            .into_iter()
            .find(|row| row.key == "wall")
            .unwrap();
        assert_eq!(
            wall.hit, None,
            "SIGKILL and elapsed time cannot establish which custodian hit the wall"
        );
        let summary = running.observer_summary().unwrap();
        let limits = &summary.classes[&crate::observer::CoverageClass::Limits];
        assert_eq!(limits.status, crate::records::SourceStatus::Degraded);
        assert_eq!(limits.observed_count, None);
        assert!(
            limits
                .gaps
                .iter()
                .any(|gap| gap.reason == "wall_hit_unobserved")
        );
    }

    #[test]
    fn native_proxy_coverage_retains_bridge_failure_and_unattributable_requests() {
        use crate::platform::RunningExecution as _;
        use std::io::{Read as _, Write as _};
        for (failed, unauthenticated, bridge_refusal) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, false),
            (false, false, true),
            (false, true, true),
        ] {
            let unattributable = u64::from(unauthenticated) + u64::from(bridge_refusal);
            let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Tool);
            let (prepared, _peers) = receipt_prepared(&plan);
            let mut running = prepared.release_inner().unwrap();
            // The generated socket is short enough for sockaddr_un.
            let socket_dir = tempfile::tempdir().unwrap();
            plan.proxy = Some(crate::platform::ProxyDirHandoff {
                host_path: socket_dir.path().to_path_buf(),
                fd: std::sync::Arc::new(std::fs::File::open(socket_dir.path()).unwrap().into()),
                identity: (0, 0),
                socket: std::sync::Arc::new(std::sync::OnceLock::new()),
            });
            let bound = bridge::bind(crate::proxy::ProxyAuth::generate()).unwrap();
            let (proxy, sink, serving) =
                start_proxy(&plan, &Sinks { trace: None }, &bound, token(42)).unwrap();
            if unauthenticated {
                // A complete unauthenticated request is rejected locally,
                // without resolving or connecting to an external destination.
                let mut client =
                    std::net::TcpStream::connect((bridge::LOOPBACK, bound.config.http_port))
                        .unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                client
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                client
                    .write_all(
                        b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
                    )
                    .unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).unwrap();
                assert!(response.starts_with("HTTP/1.1 407"), "{response:?}");
            }
            if failed {
                serving.simulate_accept_failure();
            }
            if bridge_refusal {
                serving.simulate_pre_auth_refusal();
            }
            running.proxy = Some(proxy);
            running.proxy_sink = Some(sink);
            running.serving = Some(serving);
            running.settled_tree();
            let summary = running.observer_summary().unwrap();
            let class = &summary.classes[&crate::observer::CoverageClass::ProxyNet];
            assert_eq!(
                class.status,
                if failed || unattributable > 0 {
                    crate::records::SourceStatus::Degraded
                } else {
                    crate::records::SourceStatus::Active
                }
            );
            assert_eq!(
                class.observed_count,
                if failed || unattributable > 0 {
                    None
                } else {
                    Some(0)
                }
            );
            assert_eq!(
                class.gaps.iter().any(|gap| gap.reason == "proxy_stopped"),
                failed
            );
            let gap = class
                .gaps
                .iter()
                .find(|gap| gap.reason == "proxy_unattributable");
            assert_eq!(gap.is_some(), unattributable > 0);
            if let Some(gap) = gap {
                assert_eq!(gap.lost_count, Some(unattributable));
                assert_eq!(gap.source, "proxy");
                assert!(summary.gaps.contains(gap));
            }
        }
    }

    #[test]
    fn native_wall_hit_does_not_replace_an_earlier_stop_cause() {
        use crate::platform::RunningExecution as _;
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let (prepared, _peers) = receipt_prepared(&plan);
        let mut running = prepared.release_inner().unwrap();
        running.request_stop_with(StopReason::OperatorSignal, &mut RecordedSignals::default());
        running.wall_expired = true;
        running.request_stop_with(StopReason::WallExpiry, &mut RecordedSignals::default());
        assert_eq!(
            running.stop.as_ref().unwrap().reason,
            StopReason::OperatorSignal
        );
        let wall = running
            .final_limits()
            .into_iter()
            .find(|row| row.key == "wall")
            .unwrap();
        assert_eq!(wall.hit, Some(true));
        assert_eq!(
            running.observer_summary().unwrap().classes[&crate::observer::CoverageClass::Limits]
                .observed_count,
            Some(1)
        );
    }

    #[test]
    fn production_profiles_compile_and_execute_true() {
        use crate::policy::ProfileName;
        for profile in [ProfileName::Tool, ProfileName::Build, ProfileName::Agent] {
            let (_dir, plan) = policy_plan(profile);
            let params = profile_params(&plan, None).unwrap();
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &seatbelt::generate(&params), "/usr/bin/true"])
                .current_dir("/")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{profile:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn settlement_waits_for_the_guardian_and_ends_a_stalled_one() {
        use SettleStep::{Continue, EndStalledGuardian, Settled};
        // The supervisor drained alone: keep waiting for the guardian (K89).
        assert_eq!(settle_step(true, false, false, false), Continue);
        assert_eq!(settle_step(false, false, false, false), Continue);
        // A guardian that never answers within the budget stalled.
        assert_eq!(settle_step(true, false, false, true), EndStalledGuardian);
        assert_eq!(settle_step(false, false, false, true), EndStalledGuardian);
        // Its record ends settlement.
        assert_eq!(settle_step(true, true, false, false), Settled);
        assert_eq!(settle_step(false, true, false, false), Settled);
        // A lost guardian leaves the supervisor's own drain to finish first.
        assert_eq!(settle_step(false, false, true, false), Continue);
        assert_eq!(settle_step(true, false, true, false), Settled);
        assert_eq!(settle_step(false, false, true, true), Settled);
    }

    #[test]
    fn production_profiles_start_the_built_rust_launcher() {
        use crate::policy::ProfileName;
        // Cargo's integration tests build this binary beside deps/. Use the
        // real executable: /usr/bin/true does not exercise Rust's startup.
        let test_exe = std::env::current_exe().unwrap();
        let binary = test_exe
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("ukai-jail");
        assert!(
            binary.is_file(),
            "build ukai-jail before this test: {binary:?}"
        );
        for profile in [ProfileName::Tool, ProfileName::Build, ProfileName::Agent] {
            let (_dir, plan) = policy_plan(profile);
            let mut params = profile_params(&plan, None).unwrap();
            // profile_params admits current_exe; here that is the test harness.
            // Substitute the actual launcher, exactly as production does.
            params.read_only.retain(|path| path != &test_exe);
            params.read_only.push(binary.clone());
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &seatbelt::generate(&params)])
                .arg(&binary)
                .args(["__launch-macos", "--wat", "--", "x"])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .current_dir(&plan.workspace)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(125), "{profile:?}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("__launch-macos"), "{profile:?}: {stderr}");
            assert!(!stderr.contains("panicked"), "{profile:?}: {stderr}");
        }
    }

    #[test]
    fn production_protected_segments_are_applied() {
        use crate::policy::ProfileName;
        for profile in [ProfileName::Tool, ProfileName::Agent] {
            let (_dir, plan) = policy_plan(profile);
            std::fs::create_dir_all(plan.workspace.join(".git")).unwrap();
            let config = plan.workspace.join(".git/config");
            std::fs::write(&config, "original").unwrap();
            let params = profile_params(&plan, None).unwrap();
            assert!(!params.protected_segments.is_empty());
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &seatbelt::generate(&params),
                    "/bin/sh",
                    "-c",
                    "echo overwrite > \"$1\"",
                    "sh",
                ])
                .arg(&config)
                .current_dir("/")
                .output()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("Operation not permitted"),
                "{output:?}"
            );
            assert_eq!(std::fs::read_to_string(config).unwrap(), "original");
        }
    }

    fn sandbox_script(
        params: &ProfileParams,
        script: &str,
        paths: &[&Path],
    ) -> std::process::Output {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &seatbelt::try_generate(params).unwrap(),
                "/bin/sh",
                "-c",
                script,
                "sh",
            ])
            .args(paths)
            .current_dir("/")
            .output()
            .unwrap()
    }

    /// Direct syscalls avoid a utility refusing at lstat before it ever
    /// reaches the rename/unlink/link operation whose denial is under test.
    fn path_mutator() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("mutator.c");
        let binary = dir.path().join("mutator");
        std::fs::write(
            &source,
            r#"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    int rc;
    if (!strcmp(argv[1], "rename")) rc = rename(argv[2], argv[3]);
    else if (!strcmp(argv[1], "link")) rc = link(argv[2], argv[3]);
    else if (!strcmp(argv[1], "unlink")) rc = unlink(argv[2]);
    else return 2;
    if (rc != 0) { fprintf(stderr, "errno=%d\n", errno); return 1; }
    return 0;
}
"#,
        )
        .unwrap();
        let output = std::process::Command::new("/usr/bin/cc")
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        (dir, binary)
    }

    fn verify_path_mutator(params: &ProfileParams, mutator: &Path, workspace: &Path) {
        let original = workspace.join("control-source");
        let alias = workspace.join("control-link");
        std::fs::write(&original, "control").unwrap();
        let output = sandbox_script(
            params,
            "\"$3\" link \"$1\" \"$2\" && \"$3\" rename \"$2\" \"$2.renamed\" && \"$3\" unlink \"$1\" unused",
            &[&original, &alias, mutator],
        );
        assert!(
            output.status.success(),
            "syscall positive controls: {output:?}"
        );
        assert!(!original.exists());
        assert_eq!(
            std::fs::read(workspace.join("control-link.renamed")).unwrap(),
            b"control"
        );
    }

    #[test]
    fn protected_paths_cannot_move_through_their_parents_or_aliases() {
        use crate::policy::ProfileName;
        let (_fixture, mutator) = path_mutator();
        let mut bypasses = Vec::new();
        for profile in [ProfileName::Tool, ProfileName::Agent] {
            for nested in [false, true] {
                for attack in ["rename-parent", "rename-self", "unlink", "hard-link"] {
                    let (_dir, plan) = policy_plan(profile);
                    let relative = if nested { "project/sub/.git" } else { ".git" };
                    let git = plan.workspace.join(relative);
                    std::fs::create_dir_all(git.join("objects")).unwrap();
                    let config = git.join("config");
                    std::fs::write(&config, "original").unwrap();
                    let mut params = profile_params(&plan, None).unwrap();
                    params.read_only.push(mutator.clone());
                    verify_path_mutator(&params, &mutator, &plan.workspace);
                    assert!(
                        sandbox_script(&params, "/usr/bin/true", &[])
                            .status
                            .success()
                    );
                    let alias = plan.workspace.join("moved");
                    let (script, source, destination_data) = match attack {
                        "rename-parent" => (
                            "\"$4\" rename \"$1\" \"$2\" && printf compromised >> \"$3\"",
                            if nested {
                                plan.workspace.join("project")
                            } else {
                                git.clone()
                            },
                            alias.join(if nested { "sub/.git/config" } else { "config" }),
                        ),
                        "rename-self" => (
                            "\"$4\" rename \"$1\" \"$2\" && printf compromised >> \"$2\"",
                            config.clone(),
                            alias.clone(),
                        ),
                        "unlink" => ("\"$4\" unlink \"$1\" \"$2\"", config.clone(), alias.clone()),
                        _ => (
                            "\"$4\" link \"$1\" \"$2\" && printf compromised >> \"$2\"",
                            config.clone(),
                            alias.clone(),
                        ),
                    };
                    let output = sandbox_script(
                        &params,
                        script,
                        &[&source, &alias, &destination_data, &mutator],
                    );
                    if output.status.success()
                        || std::fs::read(&config).ok().as_deref() != Some(b"original")
                    {
                        bypasses.push(format!("{profile:?} nested={nested} {attack}: {output:?}"));
                    }
                    // Literal ancestor denials must not become subtree denials.
                    if profile == ProfileName::Agent && config.exists() {
                        let object = git.join("objects/new-object");
                        let ordinary =
                            sandbox_script(&params, "printf allowed > \"$1\"", &[&object]);
                        assert!(
                            ordinary.status.success(),
                            "ordinary Git object creation: {ordinary:?}"
                        );
                    }
                }
            }
        }
        assert!(
            bypasses.is_empty(),
            "protected-path bypasses: {bypasses:#?}"
        );
    }

    #[test]
    fn protected_coverage_does_not_claim_future_nested_repository_paths() {
        for profile in [
            crate::policy::ProfileName::Tool,
            crate::policy::ProfileName::Agent,
        ] {
            let (_dir, plan) = policy_plan(profile);
            let params = profile_params(&plan, None).unwrap();
            assert_eq!(
                build_applied(&plan, &params, None, false)
                    .filesystem
                    .unwrap()
                    .protected_coverage,
                "root_only"
            );
            let future = plan.workspace.join("created/after/preparation/.git");
            let output = sandbox_script(
                &params,
                "mkdir -p \"$1\" && printf allowed > \"$1/config\"",
                &[&future],
            );
            assert!(
                output.status.success(),
                "the snapshot must not claim all_descendants: {output:?}"
            );
            let root_git = plan.workspace.join(".git");
            let root_attempt = sandbox_script(
                &params,
                "mkdir -p \"$1\" && printf denied > \"$1/config\"",
                &[&root_git],
            );
            assert!(
                !root_attempt.status.success(),
                "root suffixes stay protected even when absent at preparation"
            );
        }
    }

    #[test]
    fn guarded_files_with_existing_hard_links_are_denied_or_refused() {
        use crate::policy::{PathRef, ProfileName};
        for (relative, hidden, directory) in [
            (".git/config", false, false),
            (".git/hooks/hook", false, true),
            ("secrets/key", true, false),
            ("secrets/deep/key", true, true),
        ] {
            let (_dir, mut plan) = policy_plan(ProfileName::Agent);
            let file = plan.workspace.join(relative);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "PRIVATE-SENTINEL").unwrap();
            let alias = plan.workspace.join("already-linked");
            std::fs::hard_link(&file, &alias).unwrap();
            if hidden {
                let denied = if directory {
                    plan.workspace.join("secrets")
                } else {
                    file.clone()
                };
                plan.request
                    .snapshot
                    .filesystem
                    .deny_read
                    .push(PathRef::host(
                        NativeString::from_bytes(denied.as_os_str().as_encoded_bytes().to_vec())
                            .unwrap(),
                    ));
            }
            let params = match profile_params(&plan, None) {
                Ok(params) => params,
                Err(error) => {
                    assert_eq!(error.code, ErrorCode::UnsupportedPlatform);
                    assert_eq!(error.remediation, Remediation::Unsupported);
                    assert!(error.message.contains("pre-existing hard links"));
                    continue;
                }
            };
            let output = sandbox_script(
                &params,
                if hidden {
                    "cat \"$1\""
                } else {
                    "printf compromised >> \"$1\""
                },
                &[&alias],
            );
            assert!(
                !output.status.success(),
                "preexisting hard link bypassed hidden={hidden}: {output:?}"
            );
            assert_eq!(std::fs::read(&file).unwrap(), b"PRIVATE-SENTINEL");
        }
    }

    #[test]
    fn existing_nested_protected_paths_are_inventoried_before_generation() {
        for profile in [
            crate::policy::ProfileName::Tool,
            crate::policy::ProfileName::Agent,
        ] {
            let (_dir, plan) = policy_plan(profile);
            let config = plan.workspace.join("existing/deep/.git/config");
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            std::fs::write(&config, "original").unwrap();
            let params = profile_params(&plan, None).unwrap();
            let output = sandbox_script(&params, "printf compromised > \"$1\"", &[&config]);
            assert!(
                !output.status.success(),
                "nested protection missing: {output:?}"
            );
            assert_eq!(std::fs::read(&config).unwrap(), b"original");
        }
    }

    #[test]
    fn deny_read_paths_cannot_be_renamed_overwritten_unlinked_or_hard_linked() {
        use crate::policy::{PathRef, ProfileName};
        let (_fixture, mutator) = path_mutator();
        let mut bypasses = Vec::new();
        for directory in [false, true] {
            for attack in [
                "rename-parent",
                "rename-self",
                "overwrite",
                "unlink",
                "hard-link",
            ] {
                let (_dir, mut plan) = policy_plan(ProfileName::Tool);
                let secret = plan.workspace.join("parent/secrets/key");
                std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
                std::fs::write(&secret, "PRIVATE-SENTINEL").unwrap();
                let denied = if directory {
                    secret.parent().unwrap().to_path_buf()
                } else {
                    secret.clone()
                };
                plan.request
                    .snapshot
                    .filesystem
                    .deny_read
                    .push(PathRef::host(
                        NativeString::from_bytes(denied.as_os_str().as_encoded_bytes().to_vec())
                            .unwrap(),
                    ));
                let mut params = profile_params(&plan, None).unwrap();
                params.read_only.push(mutator.clone());
                verify_path_mutator(&params, &mutator, &plan.workspace);
                assert!(
                    sandbox_script(&params, "/usr/bin/true", &[])
                        .status
                        .success()
                );
                let alias = plan.workspace.join("alias");
                let (script, source, data) = match attack {
                    "rename-parent" => (
                        "\"$4\" rename \"$1\" \"$2\" && cat \"$3\"",
                        plan.workspace.join("parent"),
                        alias.join("secrets/key"),
                    ),
                    "rename-self" => (
                        "\"$4\" rename \"$1\" \"$2\" && cat \"$3\"",
                        denied.clone(),
                        if directory {
                            alias.join("key")
                        } else {
                            alias.clone()
                        },
                    ),
                    "overwrite" => ("printf replaced > \"$1\"", secret.clone(), alias.clone()),
                    "unlink" => ("\"$4\" unlink \"$1\" \"$2\"", secret.clone(), alias.clone()),
                    _ => (
                        "\"$4\" link \"$1\" \"$2\" && cat \"$2\"",
                        secret.clone(),
                        alias.clone(),
                    ),
                };
                let output = sandbox_script(&params, script, &[&source, &alias, &data, &mutator]);
                if output.status.success()
                    || std::fs::read(&secret).ok().as_deref() != Some(b"PRIVATE-SENTINEL")
                    || String::from_utf8_lossy(&output.stdout).contains("PRIVATE-SENTINEL")
                {
                    bypasses.push(format!("directory={directory} {attack}: {output:?}"));
                }
                let ordinary = plan.workspace.join("parent/ordinary");
                if ordinary.parent().unwrap().exists() {
                    assert!(
                        sandbox_script(&params, "printf allowed > \"$1\"", &[&ordinary])
                            .status
                            .success()
                    );
                }
            }
        }
        assert!(bypasses.is_empty(), "deny_read bypasses: {bypasses:#?}");
    }

    #[test]
    fn build_grants_scratch_without_writable_workspace() {
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Build);
        let params = profile_params(&plan, None).unwrap();
        assert_eq!(params.read_write, vec![plan.attempt_dir.join("scratch")]);
    }

    #[test]
    fn filesystem_read_only_deny_read_and_extra_grants_are_enforced() {
        use crate::policy::{PathRef, ProfileName};
        let (_dir, mut plan) = policy_plan(ProfileName::Tool);
        let readonly = plan.workspace.join("readonly");
        let hidden = plan.workspace.join("hidden");
        let extra = plan.attempt_dir.join("extra");
        for path in [&readonly, &hidden, &extra] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(hidden.join("secret"), "private").unwrap();
        let reference = |path: &Path| {
            PathRef::host(
                NativeString::from_bytes(path.as_os_str().as_encoded_bytes().to_vec()).unwrap(),
            )
        };
        plan.request
            .snapshot
            .filesystem
            .read_only
            .push(reference(&readonly));
        plan.request
            .snapshot
            .filesystem
            .deny_read
            .push(reference(&hidden));
        plan.request
            .snapshot
            .filesystem
            .read_write
            .push(reference(&extra));
        let params = profile_params(&plan, None).unwrap();
        let profile = seatbelt::generate(&params);
        let run = |script: &str, path: &Path| {
            std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/bin/sh", "-c", script, "sh"])
                .arg(path)
                .current_dir("/")
                .output()
                .unwrap()
        };
        assert!(run("echo allowed > \"$1/new\"", &extra).status.success());
        let readonly_denial = run("echo denied > \"$1/new\"", &readonly);
        assert!(!readonly_denial.status.success());
        assert!(!readonly.join("new").exists());
        let hidden_denial = run("cat \"$1/secret\"", &hidden);
        assert!(!hidden_denial.status.success());
        assert!(!String::from_utf8_lossy(&hidden_denial.stdout).contains("private"));
    }

    #[test]
    fn production_profile_denies_other_process_arguments_and_environment() {
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let source = plan.attempt_dir.join("procargs.c");
        let binary = plan.attempt_dir.join("procargs");
        std::fs::write(&source, r#"
#include <sys/types.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "hold") == 0) { sleep(30); return 0; }
    char bytes[65536]; size_t n = sizeof(bytes);
    int pid = atoi(argv[1]);
    int args[] = {CTL_KERN, KERN_PROCARGS2, pid};
    int info[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (argc == 3) n = sizeof(struct kinfo_proc);
    int rc = argc == 3 ? sysctl(info, 4, bytes, &n, NULL, 0) : sysctl(args, 3, bytes, &n, NULL, 0);
    if (rc < 0) { printf("errno=%d\n", errno); return 1; }
    if (argc == 3) return n > 0 ? 0 : 2;
    const char *secret = "UKAI_REVIEW_SECRET=containment-sentinel";
    for (size_t i = 0; i + strlen(secret) <= n; i++) if (memcmp(bytes+i, secret, strlen(secret)) == 0) return 0;
    return 2;
}
"#).unwrap();
        let compile = std::process::Command::new("/usr/bin/cc")
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(compile.status.success(), "{compile:?}");
        let mut params = profile_params(&plan, None).unwrap();
        params.read_only.push(binary.clone());
        let profile = seatbelt::generate(&params);
        let mut victim = std::process::Command::new(&binary)
            .arg("hold")
            .env("UKAI_REVIEW_SECRET", "containment-sentinel")
            .spawn()
            .unwrap();
        for info in [false, true] {
            let mut outside = std::process::Command::new(&binary);
            outside.arg(victim.id().to_string());
            if info {
                outside.arg("info");
            }
            let outside = outside.output().unwrap();
            let mut inside = std::process::Command::new("/usr/bin/sandbox-exec");
            inside
                .args(["-p", &profile])
                .arg(&binary)
                .arg(victim.id().to_string())
                .current_dir("/");
            if info {
                inside.arg("info");
            }
            let inside = inside.output().unwrap();
            if !outside.status.success() || inside.status.code() != Some(1) {
                let _ = victim.kill();
                let _ = victim.wait();
                panic!("positive control {outside:?}, sandbox {inside:?}");
            }
            assert_eq!(String::from_utf8_lossy(&inside.stdout).trim(), "errno=1");
        }
        let _ = victim.kill();
        let _ = victim.wait();
    }

    #[test]
    fn guardian_spawn_does_not_inherit_operator_environment() {
        let script = "test -z \"${RUSTUP_TOOLCHAIN+x}\" && test -z \"${HOME+x}\" && test \"$PATH\" = /usr/bin:/bin:/usr/sbin:/sbin";
        let pid = spawn_self(Path::new("/bin/sh"), &["-c".into(), script.into()], &[]).unwrap();
        let mut status = 0;
        // SAFETY: wait only for the child this test owns.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
    }

    #[test]
    fn a_kernel_bound_lifetime_never_enters_native_preparation() {
        let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Tool);
        plan.request.snapshot.lifetime_boundary =
            Some(crate::policy::LifetimeBoundary::KernelBound);
        let error = prepare(plan, Sinks { trace: None })
            .err()
            .expect("native must refuse kernel-bound lifetime");
        assert_eq!(error.code, ErrorCode::UnsupportedPlatform);
        assert_eq!(error.remediation, Remediation::Unsupported);
        assert!(error.message.contains("kernel-bound lifetime"));
    }

    #[test]
    fn launcher_tracking_selects_first_child_and_follows_exec_tokens() {
        let mut current = None;
        track_launcher(&mut current, 10, &EsEvent::Fork { token: token(10) });
        assert_eq!(current, None);
        let fork = token(11);
        track_launcher(&mut current, 10, &EsEvent::Fork { token: fork });
        track_launcher(&mut current, 10, &EsEvent::Fork { token: token(12) });
        assert_eq!(current, Some(fork));
        let mut exec = fork;
        exec[AUDIT_TOKEN_PIDVERSION] += 1;
        track_launcher(&mut current, 10, &EsEvent::Exec { token: exec });
        assert_eq!(current, Some(exec));
    }

    #[test]
    fn profile_evidence_records_paths_setuid_list_and_scan_holes() {
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let params = profile_params(&plan, None).unwrap();
        let receipt = params.receipt();
        assert!(receipt["read_write"].as_array().unwrap().iter().any(|p| {
            p.as_str().is_some_and(|path| {
                std::fs::canonicalize(path).ok() == std::fs::canonicalize(&plan.workspace).ok()
            })
        }));
        assert!(
            receipt["setuid_exec_denied"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "/usr/bin/sudo")
        );
        assert!(
            receipt["protected_segments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p
                    .as_str()
                    .is_some_and(|path| Path::new(path).ends_with("work/.git")))
        );
        assert!(receipt["setuid_scan_holes"].is_array());
        let applied = build_applied(&plan, &params, None, false);
        assert!(
            applied.syscalls.is_none(),
            "Seatbelt operation rules are recorded under native profile_parameters"
        );
    }
    #[test]
    fn release_writes_r_and_keeps_a_open_until_stop() {
        use crate::platform::macos::guardian::frames::{Feed, Frame, FrameReader};
        let mut a = Pipe::new().unwrap();
        let mut r = Pipe::new().unwrap();
        let mut a_read = Fd::nonblocking(a.take_read()).unwrap();
        let mut r_read = Fd::nonblocking(r.take_read()).unwrap();
        let mut release = Fd(r.take_write());
        release_launcher(a.write, &mut release, Some(123)).unwrap();
        let mut bytes = [0u8; 128];
        let n = a_read.read(&mut bytes).unwrap();
        assert_eq!(
            FrameReader::default().read(&bytes[..n], false),
            Feed::Frames(vec![Ok(Frame::ReleaseDeadline(123))])
        );
        assert_eq!(
            a_read.read(&mut bytes).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(r_read.read(&mut bytes).unwrap(), 1);
        assert_eq!(bytes[0], b'L');
        assert_eq!(
            pipe_read_bounded(&mut r_read, &mut bytes),
            0,
            "R closes after release"
        );
        drop(a);
        assert_eq!(
            pipe_read_bounded(&mut a_read, &mut bytes),
            0,
            "A EOF is the later stop"
        );
    }

    #[test]
    fn every_supervisor_pipe_end_is_close_on_exec() {
        let pipe = Pipe::new().unwrap();
        for fd in [pipe.read, pipe.write] {
            // SAFETY: queries this pipe's owned descriptors.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[test]
    fn absent_guardian_evidence_cannot_be_a_contiguous_stream() {
        let facts = guardian_facts(None, true, false);
        assert_eq!(facts["result"], "lost");
        assert_eq!(facts["stream"], "unknown");
        assert!(facts["events"].is_null());
        let drained = serde_json::json!({"drained": true, "reason": null, "forks": 1, "execs": 2, "exits": 1});
        let facts = guardian_facts(Some(&drained), false, false);
        assert_eq!(facts["stream"], "contiguous");
        assert_eq!(facts["events"], 4);
    }

    #[test]
    fn target_identity_tracks_every_exec_and_rejects_stale_exit() {
        let launcher = token(42);
        let mut first = launcher;
        first[AUDIT_TOKEN_PIDVERSION] += 1;
        let mut second = first;
        second[AUDIT_TOKEN_PIDVERSION] += 1;
        let mut current = None;
        let mut confirmed = false;
        assert_eq!(
            track_target(
                &EsEvent::Exec { token: first },
                &launcher,
                &mut current,
                &mut confirmed
            ),
            Some(RunEvent::ExecConfirmed)
        );
        assert_eq!(current, Some(first));
        assert_eq!(
            track_target(
                &EsEvent::Exec { token: second },
                &launcher,
                &mut current,
                &mut confirmed
            ),
            Some(RunEvent::Poll)
        );
        assert_eq!(current, Some(second));
        assert_eq!(
            track_target(
                &EsEvent::Exit {
                    token: first,
                    status: 0
                },
                &launcher,
                &mut current,
                &mut confirmed
            ),
            None
        );
        assert_eq!(
            track_target(
                &EsEvent::Exit {
                    token: second,
                    status: 0
                },
                &launcher,
                &mut current,
                &mut confirmed
            ),
            Some(RunEvent::TargetExited { code: 0 })
        );
    }

    #[test]
    fn native_staging_needs_an_attempt_vault_and_matching_handoff() {
        use crate::policy::{CredentialDecl, CredentialMode, LaunchSnapshot, VendorStateRoot};
        let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Agent);
        plan.request.snapshot.roots.vendor_state = Some(VendorStateRoot::Managed);
        plan.request.snapshot.launch = Some(LaunchSnapshot {
            state_var: None,
            state_subdirs: vec![],
            home_is_state: true,
            state_discard: None,
            credentials: vec![CredentialDecl {
                id: "fixture".into(),
                source: NativeString::Text("/private/fixture".into()),
                dest: NativeString::Text(".vault-fixture".into()),
                mode: CredentialMode::Vault,
                vault: Some(crate::vault::Policy {
                    hosts: vec!["https://example.invalid".into()],
                    ..Default::default()
                }),
            }],
        });
        assert!(supports_vault(&plan.request));
        require_supported_staging(&plan).expect_err("no handoff");
        for mode in [CredentialMode::BindRo, CredentialMode::CopyRw] {
            plan.request.snapshot.launch.as_mut().unwrap().credentials[0].mode = mode;
            require_supported_staging_request(&plan.request).expect_err("file staging");
        }
        let c = &mut plan.request.snapshot.launch.as_mut().unwrap().credentials[0];
        c.mode = CredentialMode::Vault;
        c.vault.as_mut().unwrap().binaries.push("/bin/sh".into());
        require_supported_staging_request(&plan.request).expect_err("operator binding");
        plan.request.snapshot.launch.as_mut().unwrap().credentials[0]
            .vault
            .as_mut()
            .unwrap()
            .binaries
            .clear();
        plan.request.snapshot.network.mode = crate::network::NetworkMode::None;
        require_supported_staging_request(&plan.request).expect_err("missing proxy");
    }

    #[test]
    fn required_staging_refuses_even_without_capability_derivation() {
        let (_dir, mut plan) = policy_plan(crate::policy::ProfileName::Tool);
        require_supported_staging(&plan).unwrap();
        plan.request
            .requirements
            .push(crate::capability::Requirement::CredentialStaging);
        let error = require_supported_staging(&plan).unwrap_err();
        assert_eq!(error.code, crate::records::ErrorCode::UnsupportedPlatform);
    }
    /// A record frame carrying `allowance` as its rule-6 report.
    fn record_frame(drained: bool, allowance: Option<&AppliedAllowance>) -> Vec<u8> {
        let mut value = serde_json::json!({
            "schema": "ukai.jail.guardian-record/1",
            "drained": drained,
        });
        if let Some(allowance) = allowance {
            value["process_allowance"] = serde_json::to_value(allowance).unwrap();
        }
        frame(format!("record {value}").as_bytes())
    }

    #[test]
    fn invalid_guardian_frames_invalidate_previous_evidence() {
        let mut reader = BReader::default();
        let mut record = None;
        receive_guardian_record(
            &mut reader,
            &record_frame(true, Some(&UNCLAMPED)),
            &mut record,
            &UNCLAMPED,
        )
        .unwrap();
        assert_eq!(record.as_ref().unwrap()["drained"], true);
        assert!(
            receive_guardian_record(&mut reader, &0u32.to_le_bytes(), &mut record, &UNCLAMPED)
                .is_err()
        );
        assert!(record.is_none());
        for bytes in [
            frame(b"record {invalid}"),
            frame(b"ready"),
            frame(b"record {}"),
            frame(b"record null"),
        ] {
            assert!(
                receive_guardian_record(&mut BReader::default(), &bytes, &mut None, &UNCLAMPED)
                    .is_err()
            );
        }
    }

    // D13: the guardian reports rule 6 twice (before `ready`, and in its
    // record). A record without the report, or with any other value, is not
    // the evidence it claims to be and is refused like a malformed frame.
    #[test]
    fn d13_a_guardian_record_must_carry_the_allowance_reported_before_ready() {
        let mut record = None;
        receive_guardian_record(
            &mut BReader::default(),
            &record_frame(true, Some(&CLAMPED)),
            &mut record,
            &CLAMPED,
        )
        .unwrap();
        assert_eq!(
            record.as_ref().unwrap()["process_allowance"]["headroom"],
            668
        );
        let other_limit = AppliedAllowance {
            limit: CLAMPED.limit - 1,
            headroom: CLAMPED.headroom - 1,
            ..CLAMPED
        };
        for bytes in [
            record_frame(true, None),
            record_frame(true, Some(&UNCLAMPED)),
            record_frame(true, Some(&other_limit)),
            record_frame(
                true,
                Some(&AppliedAllowance {
                    clamped: false,
                    ..CLAMPED
                }),
            ),
        ] {
            let mut record = None;
            assert!(
                receive_guardian_record(&mut BReader::default(), &bytes, &mut record, &CLAMPED)
                    .is_err()
            );
            assert!(record.is_none());
        }
    }

    // D13: step 3 on B is exactly one `allowance`, then `ready`. A guardian
    // that skips the report cannot reach `prepared`.
    #[test]
    fn d13_the_handshake_requires_one_allowance_before_ready() {
        let mut allowance = None;
        assert!(!ready_step(BFrame::Allowance(CLAMPED), &mut allowance).unwrap());
        assert!(ready_step(BFrame::Ready, &mut allowance).unwrap());
        assert_eq!(allowance, Some(CLAMPED));

        let refused = ready_step(BFrame::Ready, &mut None).unwrap_err();
        assert_eq!(refused.code, ErrorCode::BackendUnavailable);
        assert!(
            refused
                .message
                .contains("without reporting its applied process allowance")
        );

        let mut twice = Some(UNCLAMPED);
        assert!(ready_step(BFrame::Allowance(CLAMPED), &mut twice).is_err());
        assert_eq!(
            twice,
            Some(UNCLAMPED),
            "a second report never replaces the first"
        );
        for early in [BFrame::TokenSeen, BFrame::Record(b"{}".to_vec())] {
            assert!(ready_step(early.clone(), &mut None).is_err());
            assert!(ready_step(early, &mut Some(UNCLAMPED)).is_err());
        }
    }

    /// Distinctive rule-6 reports no other fixture uses: what arrives must
    /// be what the guardian sent, not a default or another fixture's value.
    const DISTINCT_CLAMPED: AppliedAllowance = AppliedAllowance {
        limit: 2741,
        headroom: 593,
        clamped: true,
    };
    const DISTINCT_UNCLAMPED: AppliedAllowance = AppliedAllowance {
        limit: 4321 + crate::platform::macos::guardian::rlimit::PROCESS_HEADROOM,
        headroom: crate::platform::macos::guardian::rlimit::PROCESS_HEADROOM,
        clamped: false,
    };

    // Review F3 (N12): the supervisor's handshake, driven end to end from
    // the guardian's own step-3 frames on a real B pipe, returns the
    // allowance the guardian announced, beside the launcher token it sent
    // on A. The receipt tests take their handshake from the same path
    // (`ReceiptPlatform::prepare`), so the value reaches the receipt
    // through `MacosPrepared::assemble` (N10). The guardian's own call
    // sites run only with ES; see guardian.rs (N14, N15).
    #[test]
    fn f3_the_handshake_returns_the_allowance_the_guardian_announced() {
        let (_, launcher, _) = retained_handshake();
        for allowance in [DISTINCT_CLAMPED, DISTINCT_UNCLAMPED] {
            assert!(allowance.is_consistent());
            let (result, seen) = scripted_handshake(
                crate::platform::macos::guardian::announcement(&allowance).to_vec(),
            );
            let handshake = result.expect("the handshake completes");
            assert_eq!(handshake.allowance, allowance);
            assert_eq!(handshake.launcher_token, launcher);
            assert_eq!(seen, Some(launcher), "step 5 sent the launcher's token");
            assert_eq!(handshake.events.len(), 4, "every launch event retained");
        }
    }

    // Review F3: the same driven handshake refuses every step-3 shape but
    // exactly one `allowance` then `ready`, and refuses a frame other than
    // `token-seen` after the token, before anything reaches a receipt.
    #[test]
    fn f3_the_driven_handshake_refuses_any_other_announcement() {
        use crate::platform::macos::guardian::frames::{encode_ready, encode_token_seen};
        let allowance = DISTINCT_CLAMPED.encode_frame();
        for (frames, expected) in [
            (
                vec![encode_ready()],
                "without reporting its applied process allowance",
            ),
            (
                vec![encode_ready(), allowance.clone()],
                "without reporting its applied process allowance",
            ),
            (
                vec![allowance.clone(), allowance.clone(), encode_ready()],
                "out of order",
            ),
            (vec![encode_token_seen()], "out of order"),
        ] {
            let (result, seen) = scripted_handshake(frames.clone());
            let Err(error) = result else {
                panic!("{frames:?} completed the handshake");
            };
            assert_eq!(error.code, ErrorCode::BackendUnavailable, "{frames:?}");
            assert!(
                error.message.contains(expected),
                "{frames:?}: {}",
                error.message
            );
            assert_eq!(seen, None, "{frames:?}: refused before step 5");
        }
        // After the token, a second `allowance` in place of `token-seen`.
        let (result, seen) = scripted_handshake_answering(
            crate::platform::macos::guardian::announcement(&DISTINCT_CLAMPED).to_vec(),
            vec![DISTINCT_UNCLAMPED.encode_frame(), encode_token_seen()],
        );
        let (_, launcher, _) = retained_handshake();
        assert_eq!(seen, Some(launcher));
        let error = result.err().expect("a second allowance refuses");
        assert!(error.message.contains("out of order"), "{}", error.message);
    }

    // Review F4 (N21, N22): each of the six whole-stop marks comes from its
    // own source, distinct and in stop order: the supervisor's request, the
    // stop machine's freeze, first kill and result (the supervisor's own
    // result mark wins when it has one), the guardian record's arrival and
    // settlement. The machine is driven at chosen instants through a real
    // freeze and kill of a live member.
    #[test]
    fn f4_stop_phases_come_from_their_own_sources_in_stop_order() {
        let (_dir, plan) = policy_plan(crate::policy::ProfileName::Tool);
        let (prepared, _peers) = receipt_prepared(&plan);
        let mut running = prepared.release_inner().unwrap();
        let mut target = running.launcher_token;
        target[AUDIT_TOKEN_PIDVERSION] += 1;
        running.apply_event(&poll(EsEvent::Exec { token: target }, 5, 3, es::EVENT_EXEC));
        assert_eq!(running.engine.live_count(), 1, "a live member to stop");

        const REQUESTED: u64 = 500;
        const BEGIN: u64 = 1_000;
        const FREEZE: u64 = 2_000;
        const KILL: u64 = FREEZE + SETTLE_NS + 1_000;
        const RESULT: u64 = KILL + 3_000;
        const RECORD: u64 = RESULT + 2_000;
        const SETTLED: u64 = RESULT + 4_000;
        let mut signals = RecordedSignals::default();
        running.engine.begin_stop(BEGIN);
        assert!(running.engine.tick(FREEZE, &mut signals).is_none());
        assert_eq!(signals.0, [(target, libc::SIGSTOP)]);
        assert!(running.engine.tick(KILL, &mut signals).is_none());
        assert_eq!(signals.0.last(), Some(&(target, libc::SIGKILL)));
        apply_supervisor_event(
            &mut running.engine,
            &poll(
                EsEvent::Exit {
                    token: target,
                    status: libc::SIGKILL,
                },
                6,
                1,
                es::EVENT_EXIT,
            ),
            &mut signals,
        );
        assert!(running.engine.tick(RESULT, &mut signals).unwrap().drained());
        running.stop_requested_ns = Some(REQUESTED);
        running.guardian_record_ns = Some(RECORD);
        running.settled_at_ns = Some(SETTLED);

        let phases = |running: &MacosRunning| running.native_details()["stop"]["phases"].clone();
        assert_eq!(
            phases(&running),
            serde_json::json!({
                "requested": REQUESTED,
                "freeze_done": FREEZE,
                "first_kill": KILL,
                "result": RESULT,
                "guardian_record": RECORD,
                "settled": SETTLED,
            })
        );
        // The supervisor's own result mark, when it has one, is the result.
        running.stop_result_ns = Some(RESULT + 1_000);
        let phases = phases(&running);
        assert_eq!(phases["result"], RESULT + 1_000);
        let marks: Vec<u64> = [
            "requested",
            "freeze_done",
            "first_kill",
            "result",
            "guardian_record",
            "settled",
        ]
        .iter()
        .map(|name| phases[*name].as_u64().unwrap())
        .collect();
        assert!(marks.windows(2).all(|pair| pair[0] < pair[1]), "{phases:?}");
    }
}
