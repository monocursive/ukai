//! The command line, exactly as jail-v1 §6.1 spells it.
//!
//! `PROGRAM` is mandatory except with `--label-only`, and everything after `--`
//! is taken as literal OS argument bytes: the value parser is `OsString`, so a
//! non-UTF-8 argument reaches the child unchanged and is hashed unchanged.
//! There is no shell command string anywhere.
//!
//! Usage errors exit 2 with clap's own message on stderr (§6.4).

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::records::{EvidenceMode, ObserveMode};

/// `ukai`: zero-secret-exposure sandbox for coding agents and command-line tools.
#[derive(Debug, Parser)]
#[command(
    name = "ukai",
    about = "Run a command under an explicit policy and record what was applied.",
    disable_version_flag = true
)]
#[cfg_attr(
    target_os = "macos",
    command(
        after_help = "Native agent shortcuts (from a Git checkout):\n  ukai claude                     Private copy, strict proxy and offline shell\n  ukai opencode run \"task\"        Same boundary with OpenCode 2\n  ukai review                     Inspect the result before applying changes\nUse --shell-toolchain node (or python, go, rust, xcode) before client arguments.\nThe offline shell runs commands without further approval. Use --strict-proxy alone to omit it."
    )
)]
pub struct Cli {
    /// The verb.
    #[command(subcommand)]
    pub command: Command,
}

/// The verbs: §6.1's `run`, `explain`, `doctor`, `gc` and `version`, and
/// jail-v2's `tail` and `learn`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Everyday development workflows.
    #[command(flatten)]
    Workflow(crate::workflow::Command),
    /// Prepare a boundary and run PROGRAM under it.
    Run(Box<RunArgs>),
    /// Replay an attempt's original journal, optionally following it live.
    #[command(visible_alias = "log")]
    Tail(TailArgs),
    /// Run contained with read observation and derive a reviewable policy proposal.
    Learn(Box<LearnArgs>),
    // Boxed: `ExplainArgs` carries the full override set and dwarfs the
    // rest. A `//` comment, not `///`: clap renders doc comments as help.
    /// Render the requested policy without probing or executing.
    Explain(Box<ExplainArgs>),
    /// Probe the capabilities the requested plan needs.
    Doctor(DoctorArgs),
    /// Report on registered attempt state.
    Gc(GcArgs),
    /// Print versions and the schema identifiers this build announces.
    Version(VersionArgs),
    /// List, store or remove credential sources under the config directory.
    #[command(subcommand, visible_alias = "auth")]
    Credential(CredentialCommand),
    /// List, show or remove persistent agent state.
    #[command(subcommand)]
    State(StateCommand),
    /// Show the copy-on-write diff produced by an isolated run.
    Diff(DiffArgs),
    /// Apply the working-tree diff from an isolated run to the host workspace.
    Apply(ApplyArgs),
    /// Discard the copy-on-write overlay of an isolated run.
    Discard(DiscardArgs),
    /// Detect project toolchains and draft a commented project config file.
    Init(InitArgs),
    /// Approve project requests or add host and path grants to operator config.
    #[command(subcommand)]
    Allow(AllowCommand),
    /// Inspect, stop or reset the per-operator warm Linux guest.
    #[command(subcommand)]
    #[cfg(target_os = "macos")]
    Vm(VmCommand),
}

/// The verbs `ukai-jail NAME` never takes as a launch name (J12,
/// jail-launch-and-summary.md §3.1): every built-in verb, clap's `help`
/// and the hidden subcommands.
pub const VERBS: &[&str] = &[
    "try",
    "install",
    "test",
    "dev",
    "build",
    "review",
    "compare",
    "sessions",
    "recover",
    "stop",
    "cache",
    "permissions",
    "run",
    "tail",
    "log",
    "learn",
    "explain",
    "doctor",
    "gc",
    "version",
    "help",
    "credential",
    "auth",
    "state",
    "diff",
    "apply",
    "discard",
    "init",
    "allow",
    #[cfg(target_os = "macos")]
    "vm",
];

/// `ukai-jail vm` (J18, jail-macos.md §6): the per-operator warm guest,
/// served by the `ukai-vm` host program.
#[derive(Debug, Subcommand)]
pub enum VmCommand {
    /// Inspect the per-operator warm guest state and image readiness; exits 0
    /// whether warm or stopped.
    Status(VmStatusArgs),
    /// Ask the running `ukai-vm` to stop its warm guest; exits 0 when none
    /// is running.
    Stop(VmStopArgs),
    /// Stop the warm guest and clear stale runtime state under the data directory
    /// without removing the installed VM image.
    Reset(VmResetArgs),
}

/// `ukai vm status`.
#[derive(Debug, Args)]
pub struct VmStatusArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai vm stop`.
#[derive(Debug, Args)]
pub struct VmStopArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai vm reset`.
#[derive(Debug, Args)]
pub struct VmResetArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai-jail state` (J14, jail-interactive-sessions.md §4.9): the
/// persistent vendor state kept per launch profile and workspace.
#[derive(Debug, Subcommand)]
pub enum StateCommand {
    /// List every persistent state: launch name, workspace, generation.
    #[command(visible_alias = "ls")]
    List(StateListArgs),
    /// Show one state's metadata and generation log.
    Show(StateNameArgs),
    /// Remove one state; refused while an attempt holds it.
    Rm(StateNameArgs),
}

/// `ukai-jail state list`.
#[derive(Debug, Args)]
pub struct StateListArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai-jail state show NAME` and `state rm NAME`.
#[derive(Debug, Args)]
pub struct StateNameArgs {
    /// The launch profile name.
    #[arg(value_name = "NAME")]
    pub name: String,
    /// The workspace; defaults to the repository top level of the invocation
    /// directory, as `ukai-jail NAME` resolves it. An absolute path may name
    /// a workspace that no longer exists.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
}

/// `ukai-jail diff [ATTEMPT_ID]`: inspect changes from an `--isolate` run.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Attempt id; defaults to the latest pending isolated attempt for the workspace.
    #[arg(value_name = "ATTEMPT_ID")]
    pub attempt_id: Option<String>,
    /// Workspace to match when no attempt id is given; defaults to the repository root.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
    /// Show the file stat summary and guard warnings instead of the full patch.
    #[arg(long)]
    pub stat: bool,
    /// Print the overlay manifest JSON on stdout.
    #[arg(long, conflicts_with = "stat")]
    pub json: bool,
}

/// `ukai-jail apply [ATTEMPT_ID]`: merge changes from an `--isolate` run into the host workspace.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Choose individual files at a terminal. Unchosen changes remain pending.
    #[arg(long, short = 'i', conflicts_with = "only")]
    pub interactive: bool,
    /// Apply only this exact relative path (repeatable), leaving others pending.
    #[arg(long, value_name = "PATH")]
    pub only: Vec<String>,
    /// Attempt id; defaults to the latest pending isolated attempt for the workspace.
    #[arg(value_name = "ATTEMPT_ID")]
    pub attempt_id: Option<String>,
    /// Workspace to match when no attempt id is given; defaults to the repository root.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
    /// Permit applying sensitive paths (`.github/workflows/**`, `.husky/**`,
    /// `.vscode/**`, `.env*`, `Makefile`, `package.json`, `pyproject.toml`,
    /// `Cargo.toml`). Protected paths (`.git/**`, `.ukai/**`) are never auto-applied.
    #[arg(long = "allow-sensitive")]
    pub allow_sensitive: bool,
    /// Apply even if host files changed since the isolated run settled.
    #[arg(long)]
    pub force: bool,
    /// Validate guards and drift without modifying any host files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

/// `ukai-jail discard [ATTEMPT_ID]`: delete an `--isolate` overlay without applying it.
#[derive(Debug, Args)]
pub struct DiscardArgs {
    /// Attempt id; defaults to the latest pending isolated attempt for the workspace.
    #[arg(value_name = "ATTEMPT_ID")]
    pub attempt_id: Option<String>,
    /// Workspace to match when no attempt id is given; defaults to the repository root.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
}

/// `ukai-jail init`: detect project toolchains and draft a commented `ukai.toml`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Workspace root where `ukai.toml` will be created; defaults to repository root.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
    /// Overwrite an existing `ukai.toml`.
    #[arg(long)]
    pub force: bool,
}

/// `ukai-jail allow`: manage operator grants and digest-pinned project approvals.
#[derive(Debug, Subcommand)]
pub enum AllowCommand {
    /// Allow a proxy host (`HOST[:PORT]`) in operator config (or `--repo` grants).
    Host(AllowHostArgs),
    /// Allow a read-only (or `--rw`) host path in operator config (or `--repo` grants).
    Path(AllowPathArgs),
    /// Approve (by exact SHA-256 digest) or revoke `<workspace>/ukai.toml` `[requests]`.
    Project(AllowProjectArgs),
}

/// `ukai-jail allow host <HOST[:PORT]>`.
#[derive(Debug, Args)]
pub struct AllowHostArgs {
    /// Hostname (TLS-only `:443`) or `HOST:PORT`.
    #[arg(value_name = "HOST[:PORT]")]
    pub host: String,
    /// Scope the grant to this repository (`<config>/repos/<hash>.toml`, default).
    #[arg(long, conflicts_with = "global")]
    pub repo: bool,
    /// Write the grant to global `<config>/config.toml` instead of the current repository.
    #[arg(long, conflicts_with = "repo")]
    pub global: bool,
    /// Workspace to scope the repo grant to; defaults to repository root.
    #[arg(long, value_name = "PATH", conflicts_with = "global")]
    pub workspace: Option<PathBuf>,
}

/// `ukai-jail allow path <PATH>`.
#[derive(Debug, Args)]
pub struct AllowPathArgs {
    /// Host path to grant.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Grant read-write instead of read-only.
    #[arg(long)]
    pub rw: bool,
    /// Scope the grant to this repository (`<config>/repos/<hash>.toml`, default).
    #[arg(long, conflicts_with = "global")]
    pub repo: bool,
    /// Write the grant to global `<config>/config.toml` instead of the current repository.
    #[arg(long, conflicts_with = "repo")]
    pub global: bool,
    /// Workspace to scope the repo grant to; defaults to repository root.
    #[arg(long, value_name = "PATH", conflicts_with = "global")]
    pub workspace: Option<PathBuf>,
}

/// `ukai-jail allow project`.
#[derive(Debug, Args)]
pub struct AllowProjectArgs {
    /// Workspace containing `ukai.toml`; defaults to repository root.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
    /// Revoke the stored digest approval for this workspace.
    #[arg(long)]
    pub revoke: bool,
}

/// `ukai-jail credential` (J12, §3.5): operator verbs that write the files a
/// launch profile's `@config/credentials/ID` sources name.
#[derive(Debug, Subcommand)]
pub enum CredentialCommand {
    /// List stored credential ids (never prints values).
    #[command(visible_alias = "ls")]
    List(CredentialListArgs),
    /// Read one value from stdin and store it as config/credentials/ID.
    Set(CredentialSetArgs),
    /// Remove config/credentials/ID.
    Rm(CredentialRmArgs),
}

/// `ukai credential list` / `ukai auth ls`.
#[derive(Debug, Args)]
pub struct CredentialListArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai-jail credential set ID`.
#[derive(Debug, Args)]
pub struct CredentialSetArgs {
    /// The credential id, as a launch profile names it.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Replace an existing value.
    #[arg(long)]
    pub force: bool,
}

/// `ukai-jail credential rm ID`.
#[derive(Debug, Args)]
pub struct CredentialRmArgs {
    /// The credential id, as a launch profile names it.
    #[arg(value_name = "ID")]
    pub id: String,
}

/// The policy a command selects and the roots it applies to (§6.1): every
/// verb that resolves a plan takes these, `doctor` included.
#[derive(Clone, Debug, Default, Args)]
pub struct Selection {
    /// Built-in profile name or a policy file path.
    #[arg(long, value_name = "agent|tool|build|FILE")]
    pub profile: Option<String>,
    /// Launch profile name.
    #[arg(long, value_name = "NAME")]
    pub launch: Option<String>,
    /// The writable workspace root; defaults to the invocation directory.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,
    /// An explicit scratch directory; defaults to a private attempt directory.
    #[arg(long, value_name = "PATH")]
    pub scratch: Option<PathBuf>,
    /// Resolve the launch name on PATH as the program, grant its install
    /// root read-only, and default the workspace to the repository top level.
    #[arg(long = "from-path", requires = "launch")]
    pub from_path: bool,
}

/// Policy selection and override flags, shared by `run` and `explain`
/// (§6.1). `doctor` takes the [`Selection`] alone.
#[derive(Debug, Default, Args)]
pub struct PolicyArgs {
    /// Native development grants and restrictions.
    #[command(flatten)]
    pub development: crate::workflow::Development,
    /// The selected policy and roots.
    #[command(flatten)]
    pub selection: Selection,
    /// Grant a writable path.
    #[arg(long = "rw", value_name = "PATH")]
    pub rw: Vec<PathBuf>,
    /// Grant a visible read-only path.
    #[arg(long = "ro", value_name = "PATH")]
    pub ro: Vec<PathBuf>,
    /// On native macOS, allow programs in private, disposable build output
    /// (Cargo target, SwiftPM build directory and build TMPDIR) to execute.
    #[arg(long)]
    pub build_exec: bool,
    /// Deny reads beneath a path.
    #[arg(long = "deny-read", value_name = "PATH")]
    pub deny_read: Vec<PathBuf>,
    /// Allow a proxied destination.
    #[arg(long = "allow-host", value_name = "HOST[:PORT]")]
    pub allow_host: Vec<String>,
    /// Set a ceiling: `wall`, `pids`, `mem`, `swap`, `storage`, `inodes` or `cpu`.
    #[arg(long = "limit", value_name = "KEY=VALUE")]
    pub limit: Vec<String>,
    /// Observation mode; the default is `off` (chokepoint mode: proxy and
    /// limits enforced, syscall tracing off). Pass `--trace` or `--observe on`
    /// to attach the ptrace closed-set observer.
    #[cfg_attr(
        target_os = "macos",
        arg(
            help = "Native Endpoint Security observation defaults to on. The Linux guest defaults to off."
        )
    )]
    #[arg(long, value_name = "on|off", value_enum)]
    pub observe: Option<Observe>,
    /// Attach the ptrace syscall observer (shorthand for `--observe on`).
    #[cfg_attr(
        target_os = "macos",
        arg(help = "Enable observation for the selected backend")
    )]
    #[arg(long, conflicts_with = "observe")]
    pub trace: bool,
    /// Evidence mode; the default is `strict`.
    #[arg(long, value_name = "strict|best-effort", value_enum)]
    pub evidence: Option<Evidence>,
    /// Where the launch profile's agent state lives: `attempt` (created
    /// empty, removed at the end) or `persistent` (kept per launch profile
    /// and workspace); the default is the launch profile's.
    #[arg(long, value_name = "attempt|persistent", value_enum)]
    pub state: Option<StateChoice>,
    /// Run the workspace under a copy-on-write overlay so host files stay
    /// untouched until reviewed and applied (`diff` / `apply` / `discard`).
    #[arg(long, conflicts_with = "in_place")]
    pub isolate: bool,
    /// Mutate the workspace in place (overrides `workspace_mode = "isolated"`).
    #[arg(long = "in-place", conflicts_with = "isolate")]
    pub in_place: bool,
    /// Enable a host language toolchain preset read-only with scratch caches
    /// (never mounts user credentials such as ~/.npmrc or ~/.cargo/credentials*).
    #[cfg_attr(target_os = "macos", arg(value_name = "rust|python|node|go|xcode"))]
    #[cfg_attr(not(target_os = "macos"), arg(value_name = "rust|python|node|go"))]
    #[arg(long = "toolchain", value_enum)]
    pub toolchain: Vec<crate::toolchains::ToolchainPreset>,
    /// Allow TLS-only access to an opt-in package registry group (`agent` profile only).
    #[arg(long = "registry", value_name = "crates|pypi|npm|go", value_enum)]
    pub registry: Vec<crate::toolchains::RegistryGroup>,
}

/// `--state`, spelled as a launch profile spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum StateChoice {
    Attempt,
    Persistent,
}

impl PolicyArgs {
    /// Effective observation override from `--trace` or `--observe`.
    #[must_use]
    pub fn effective_observe(&self) -> Option<ObserveMode> {
        if self.trace {
            Some(ObserveMode::On)
        } else {
            self.observe.map(Into::into)
        }
    }

    /// Effective workspace mutation mode override from `--isolate` or `--in-place`.
    #[must_use]
    pub fn effective_workspace_mode(&self) -> Option<crate::policy::WorkspaceMode> {
        if self.isolate {
            Some(crate::policy::WorkspaceMode::Isolated)
        } else if self.in_place {
            Some(crate::policy::WorkspaceMode::InPlace)
        } else {
            None
        }
    }
}

impl From<StateChoice> for crate::launch_profile::StateKind {
    fn from(choice: StateChoice) -> Self {
        match choice {
            StateChoice::Attempt => crate::launch_profile::StateKind::Attempt,
            StateChoice::Persistent => crate::launch_profile::StateKind::Persistent,
        }
    }
}

/// `--observe`, spelled as the policy spells observation modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Observe {
    On,
    Off,
}

impl From<Observe> for ObserveMode {
    fn from(observe: Observe) -> Self {
        match observe {
            Observe::On => ObserveMode::On,
            Observe::Off => ObserveMode::Off,
        }
    }
}

/// `--evidence`, spelled as the policy spells evidence modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Evidence {
    Strict,
    BestEffort,
}

impl From<Evidence> for EvidenceMode {
    fn from(evidence: Evidence) -> Self {
        match evidence {
            Evidence::Strict => EvidenceMode::Strict,
            Evidence::BestEffort => EvidenceMode::BestEffort,
        }
    }
}

/// `ukai-jail run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Refuse if the resolved policy differs from this approved digest.
    #[arg(long, hide = true)]
    pub expect_policy: Option<String>,
    /// Policy selection and overrides.
    #[command(flatten)]
    pub policy: PolicyArgs,
    /// Write an additional atomically replaced receipt copy here. An
    /// existing file is replaced only when it is itself a prior receipt
    /// copy; any other file, symlink or device refuses.
    #[arg(long, value_name = "PATH")]
    pub receipt: Option<PathBuf>,
    /// Inherited descriptor for the event stream.
    #[arg(long = "trace-fd", value_name = "N")]
    pub trace_fd: Option<i32>,
    /// Inherited descriptor for control messages.
    #[arg(long = "control-fd", value_name = "N")]
    pub control_fd: Option<i32>,
    /// Inherited descriptor carrying the managed release frame.
    #[arg(long = "gate-fd", value_name = "N", conflicts_with = "label_only")]
    pub gate_fd: Option<i32>,
    /// Bind this attempt to an owner's pre-existing reservation.
    #[arg(
        long = "attempt-id",
        value_name = "ID",
        requires = "gate_fd",
        conflicts_with_all = ["label_only", "from_path"]
    )]
    pub attempt_id: Option<String>,
    /// Resolve, probe and print the proposed label without executing.
    #[arg(long = "label-only")]
    pub label_only: bool,
    /// Print neither the end-of-run summary nor the receipt line; errors
    /// still print.
    #[arg(long)]
    pub quiet: bool,
    /// `auto` attaches the operator's terminal when stdin is the controlling
    /// pseudo-terminal and the jail is the foreground job; `detach` never
    /// does. The default is `auto`, or `[jail] terminal` in config.toml.
    #[arg(long, value_name = "auto|detach", value_enum)]
    pub terminal: Option<crate::terminal::Choice>,
    /// J18 (jail-macos.md §6): require a kernel-bound attempt lifetime. Only
    /// `kernel-bound` is defined; anything else is a usage error. On macOS
    /// without --vm this refuses naming --vm; on Linux a contained profile
    /// provides it and `none` refuses.
    // Preserve the shipped Linux help. The native Mac tier has no usable
    // VM fallback in this build, so its help must not recommend that flag.
    #[cfg_attr(
        target_os = "macos",
        arg(
            help = "Require a kernel-bound attempt lifetime; not provided on native macOS or inside the warm VM"
        )
    )]
    #[arg(long = "lifetime", value_name = "kernel-bound", value_parser = ["kernel-bound"])]
    pub lifetime_boundary: Option<String>,
    /// Run in the installed Linux microVM instead of on native macOS.
    #[cfg(target_os = "macos")]
    #[arg(long = "vm")]
    pub vm: bool,
    /// PROGRAM and its arguments, after `--`; with --from-path, the
    /// arguments the resolved program gets.
    #[arg(
        last = true,
        value_name = "PROGRAM",
        allow_hyphen_values = true,
        value_parser = clap::value_parser!(OsString)
    )]
    pub argv: Vec<OsString>,
}

impl RunArgs {
    /// Whether this run asks for the VM tier. Portable code asks this; the
    /// flag itself exists only on macOS, so the answer is always false where
    /// `--vm` is a usage error.
    #[must_use]
    pub fn requests_vm(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.vm
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }
}

/// Expand leading Ukai flags only. The separator hands the rest to the client.
/// Mac shortcuts keep their private workspace and provider binding even when
/// a caller only supplies vendor arguments. Long-form runs remain explicit.
#[must_use]
pub fn alias_argv(args: &[OsString]) -> Option<Vec<OsString>> {
    let first = args.get(1)?;
    let word = first.to_str();
    if word.is_some_and(|word| word.starts_with('-') || VERBS.contains(&word)) {
        return None;
    }
    let mut argv = vec![
        args[0].clone(),
        OsString::from("run"),
        OsString::from("--launch"),
        first.clone(),
        OsString::from("--from-path"),
    ];
    let mut rest = &args[2..];
    let mut strict = false;
    while let Some(word) = rest.first().and_then(|s| s.to_str()) {
        let n = match word.split_once('=').map_or(word, |(name, _)| name) {
            "--isolate" | "--strict-proxy" | "--agent-shell" => 1,
            "--strict-vault" => {
                strict = true;
                1
            }
            "--tool" if !strict => break,
            "--shell-toolchain" | "--tool" | "--vault-ttl" | "--vault-uses" | "--vault-origin"
            | "--vault-path" => {
                if word.contains('=') {
                    1
                } else {
                    2.min(rest.len())
                }
            }
            "--" => {
                rest = &rest[1..];
                break;
            }
            _ => break,
        };
        argv.extend(rest[..n].iter().cloned());
        rest = &rest[n..];
    }
    #[cfg(target_os = "macos")]
    if matches!(word, Some("claude" | "opencode")) && !strict {
        let has = |flag: &str| argv[5..].iter().any(|arg| arg == flag);
        let isolate = has("--isolate");
        let proxy = has("--strict-proxy");
        let shell = has("--agent-shell");
        let info = matches!(
            rest.first().and_then(|s| s.to_str()),
            Some("--version" | "-v" | "--help" | "-h")
        );
        if !isolate {
            argv.push("--isolate".into());
        }
        if !proxy {
            argv.push("--strict-proxy".into());
            if !shell && !info {
                argv.push("--agent-shell".into());
            }
        }
    }
    argv.push("--".into());
    argv.extend(rest.iter().cloned());
    Some(argv)
}

/// `ukai-jail explain`.
#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Inspect the installed Linux microVM instead of native macOS.
    #[cfg(target_os = "macos")]
    #[arg(long)]
    pub vm: bool,
    /// Policy selection and overrides.
    #[command(flatten)]
    pub policy: PolicyArgs,
    /// The terminal choice `run` would be given.
    #[arg(long, value_name = "auto|detach", value_enum)]
    pub terminal: Option<crate::terminal::Choice>,
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `ukai-jail doctor`.
///
/// §6.1 spells `doctor [--profile NAME|FILE] [--launch NAME] [--json]`;
/// `--workspace` and `--scratch` are the same roots `run` accepts, so a
/// doctor call can check the exact plan a launch script will run instead of
/// whichever directory it was invoked from (issue: doctor --launch used the
/// current directory as the workspace).
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Inspect the installed Linux microVM instead of native macOS.
    #[cfg(target_os = "macos")]
    #[arg(long)]
    pub vm: bool,
    /// The selected policy and roots, as `run` takes them.
    #[command(flatten)]
    pub selection: Selection,
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
    /// Print copy-pasteable host setup remediation steps for unavailable
    /// requirements (never modifies the host).
    #[arg(long, conflicts_with = "json")]
    pub fix: bool,
}

impl DoctorArgs {
    /// The plan this doctor call checks: the policy `run` would resolve from
    /// the same selection, with no override (§6.1's doctor grammar has none).
    #[must_use]
    pub fn policy(&self) -> PolicyArgs {
        PolicyArgs {
            selection: self.selection.clone(),
            ..PolicyArgs::default()
        }
    }
}

/// `ukai-jail gc`.
#[derive(Debug, Args)]
pub struct GcArgs {
    /// Report what would be done without doing it.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
    /// J16 (jail-macos.md §4.9): accept the named attempt's unverified end:
    /// record `gc_abandoned` and release its lease and resources (macOS
    /// only, after both custodians are confirmed gone). With --dry-run,
    /// reports what an abandon would do and changes nothing.
    #[arg(long, value_name = "ATTEMPT")]
    pub abandon: Option<String>,
}

/// `ukai-jail version`.
#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Print JSON on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Read-only journal selection.
#[derive(Debug, Args)]
pub struct TailArgs {
    /// Attempt ID; defaults to the most recently updated attempt directory.
    #[arg(long)]
    pub attempt: Option<String>,
    /// Follow until the supervisor releases its attempt lock.
    #[arg(long)]
    pub follow: bool,
    /// Write original NDJSON envelopes without re-encoding them; with
    /// --summary, the summary as one ukai.jail.summary/1 object.
    #[arg(long)]
    pub json: bool,
    /// Include events at or after this UTC timestamp.
    #[arg(long)]
    pub since: Option<String>,
    /// Print the attempt's end-of-run summary, computed from its receipt and
    /// journal, instead of its events.
    #[arg(long, conflicts_with_all = ["follow", "since"])]
    pub summary: bool,
}

/// Candidate-policy generation. Proposals never load automatically.
#[derive(Debug, Args)]
pub struct LearnArgs {
    #[command(flatten)]
    pub policy: PolicyArgs,
    /// Proposal TOML output; default is config/learned/ATTEMPT.toml.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Review and adopt the proposals through an interactive terminal.
    #[arg(long)]
    pub adopt: bool,
    /// Minimum observations before proposing an exact path or destination.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    pub min_hits: u32,
    /// Literal command and arguments.
    #[arg(last = true, required = true, allow_hyphen_values = true)]
    pub argv: Vec<OsString>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn the_definition_is_internally_consistent() {
        Cli::command().debug_assert();
    }

    /// Help text is operator-facing: every subcommand's summary is its own
    /// sentence, with no implementation note carried over from a doc comment.
    #[test]
    fn subcommand_help_carries_no_implementation_notes() {
        let command = Cli::command();
        for sub in command.get_subcommands() {
            let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
            for leak in ["Boxed", "`", "dwarfs"] {
                assert!(
                    !about.contains(leak),
                    "`{}` help leaks an implementation note: {about}",
                    sub.get_name()
                );
            }
        }
    }

    /// `doctor` checks the plan `run` resolves from the same selection
    /// flags and roots.
    #[test]
    fn doctor_checks_the_policy_run_would_resolve() {
        let selection = [
            "--profile",
            "build",
            "--launch",
            "an-agent",
            "--workspace",
            "/w",
            "--scratch",
            "/s",
        ];
        let parse = |verb: &str, rest: &[&str]| {
            let mut arguments = vec!["ukai-jail", verb];
            arguments.extend(selection);
            arguments.extend(rest);
            Cli::try_parse_from(arguments).expect("parses").command
        };
        let Command::Doctor(doctor) = parse("doctor", &[]) else {
            panic!("not doctor");
        };
        assert!(!doctor.fix);
        let Command::Doctor(doctor_fix) = parse("doctor", &["--fix"]) else {
            panic!("not doctor --fix");
        };
        assert!(doctor_fix.fix);
        assert!(
            Cli::try_parse_from(["ukai-jail", "doctor", "--fix", "--json"]).is_err(),
            "--fix and --json must conflict"
        );
        let Command::Run(run) = parse("run", &["--", "/bin/true"]) else {
            panic!("not run");
        };
        assert_eq!(
            format!("{:?}", doctor.policy()),
            format!("{:?}", run.policy)
        );
    }

    #[test]
    fn label_only_rejects_the_gate_and_the_attempt_id() {
        for arguments in [
            vec!["ukai-jail", "run", "--label-only", "--gate-fd", "7"],
            vec![
                "ukai-jail",
                "run",
                "--label-only",
                "--attempt-id",
                "att_00000000-0000-4000-8000-000000000001",
            ],
        ] {
            let error = Cli::try_parse_from(arguments).expect_err("a usage error");
            assert_eq!(error.exit_code(), 2);
        }
    }

    #[test]
    fn an_attempt_id_without_a_gate_is_a_usage_error() {
        let error = Cli::try_parse_from([
            "ukai-jail",
            "run",
            "--attempt-id",
            "att_00000000-0000-4000-8000-000000000001",
            "--",
            "/bin/true",
        ])
        .expect_err("a usage error");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn argv_after_the_separator_is_taken_literally() {
        let cli = Cli::try_parse_from([
            "ukai-jail",
            "run",
            "--",
            "/bin/echo",
            "--profile",
            "-x",
            "a b",
        ])
        .expect("parses");
        let Command::Run(args) = cli.command else {
            panic!("expected run")
        };
        assert_eq!(
            args.argv,
            vec![
                OsString::from("/bin/echo"),
                OsString::from("--profile"),
                OsString::from("-x"),
                OsString::from("a b"),
            ],
            "flags after `--` belong to the child, not to the jail"
        );
        assert_eq!(args.policy.selection.profile, None);
    }

    /// `--observe` and `--evidence` parse to the policy's own modes, with
    /// the spellings the configuration files use.
    #[test]
    fn the_mode_flags_parse_to_the_policy_modes() {
        let cli = Cli::try_parse_from([
            "ukai-jail",
            "explain",
            "--observe",
            "off",
            "--evidence",
            "best-effort",
        ])
        .expect("parses");
        let Command::Explain(args) = cli.command else {
            panic!("expected explain")
        };
        assert_eq!(
            args.policy.observe.map(ObserveMode::from),
            Some(ObserveMode::Off)
        );
        assert_eq!(
            args.policy.evidence.map(EvidenceMode::from),
            Some(EvidenceMode::BestEffort)
        );
        for (flag, value) in [("--observe", "on"), ("--evidence", "strict")] {
            Cli::try_parse_from(["ukai-jail", "explain", flag, value]).expect(value);
        }
        let error = Cli::try_parse_from(["ukai-jail", "explain", "--evidence", "best_effort"])
            .expect_err("only the documented spelling");
        assert_eq!(error.exit_code(), 2);

        let traced = Cli::try_parse_from(["ukai-jail", "explain", "--trace"]).expect("--trace");
        let Command::Explain(traced_args) = traced.command else {
            panic!("expected explain")
        };
        assert_eq!(
            traced_args.policy.effective_observe(),
            Some(ObserveMode::On)
        );

        let conflict = Cli::try_parse_from(["ukai-jail", "explain", "--trace", "--observe", "off"])
            .expect_err("--trace conflicts with --observe");
        assert_eq!(conflict.exit_code(), 2);
    }

    #[test]
    fn an_unknown_observation_mode_is_a_usage_error() {
        let error =
            Cli::try_parse_from(["ukai-jail", "run", "--observe", "maybe", "--", "/bin/true"])
                .expect_err("a usage error");
        assert_eq!(error.exit_code(), 2);
    }

    /// J18: `--lifetime` takes exactly the one defined value; the `vm` verb
    /// takes `stop`.
    #[test]
    fn the_lifetime_flag_and_vm_verb_parse_their_one_shape() {
        let cli = Cli::try_parse_from([
            "ukai-jail",
            "run",
            "--lifetime",
            "kernel-bound",
            "--",
            "/bin/true",
        ])
        .expect("parses");
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert_eq!(args.lifetime_boundary.as_deref(), Some("kernel-bound"));
        assert!(!args.requests_vm(), "no --vm was given");

        #[cfg(target_os = "macos")]
        {
            let cli = Cli::try_parse_from(["ukai", "vm", "stop"]).expect("parses");
            assert!(matches!(cli.command, Command::Vm(VmCommand::Stop(_))));
            let cli = Cli::try_parse_from(["ukai", "vm", "status", "--json"]).expect("parses");
            assert!(matches!(cli.command, Command::Vm(VmCommand::Status(_))));
            let cli = Cli::try_parse_from(["ukai", "vm", "reset", "--json"]).expect("parses");
            assert!(matches!(cli.command, Command::Vm(VmCommand::Reset(_))));
        }

        let auth_ls = Cli::try_parse_from(["ukai", "auth", "ls", "--json"]).expect("auth ls");
        assert!(matches!(
            auth_ls.command,
            Command::Credential(CredentialCommand::List(CredentialListArgs { json: true }))
        ));
        let log_cmd = Cli::try_parse_from(["ukai", "log", "--summary"]).expect("log");
        assert!(matches!(
            log_cmd.command,
            Command::Tail(TailArgs { summary: true, .. })
        ));
        let state_ls = Cli::try_parse_from(["ukai", "state", "ls"]).expect("state ls");
        assert!(matches!(
            state_ls.command,
            Command::State(StateCommand::List(_))
        ));
        for verb in ["auth", "log"] {
            let argv = vec![OsString::from("ukai"), OsString::from(verb)];
            assert_eq!(alias_argv(&argv), None, "{verb} must be a built-in verb");
        }

        let error = Cli::try_parse_from([
            "ukai-jail",
            "run",
            "--lifetime",
            "best-effort",
            "--",
            "/bin/true",
        ])
        .expect_err("only the defined value");
        assert_eq!(error.exit_code(), 2);
        let error = Cli::try_parse_from(["ukai-jail", "vm", "start"]).expect_err("no such verb");
        assert_eq!(error.exit_code(), 2);
    }

    /// `--vm` exists on macOS only: elsewhere it is a usage refusal, the
    /// grammar the Linux lane documents (J18 §6.1).
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn the_vm_flag_does_not_exist_off_macos() {
        let error = Cli::try_parse_from(["ukai-jail", "run", "--vm", "--", "/bin/true"])
            .expect_err("a usage error");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_vm_flag_parses_on_macos() {
        let cli =
            Cli::try_parse_from(["ukai-jail", "run", "--vm", "--", "/bin/true"]).expect("parses");
        let Command::Run(args) = cli.command else {
            panic!("expected run");
        };
        assert!(args.requests_vm());
    }
}
