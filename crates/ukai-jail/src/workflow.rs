//! Everyday developer workflows on top of normal policy resolution and receipts.
use crate::{policy, state, supervisor::Context};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(target_os = "macos")]
pub(crate) mod preview;
mod projects;
mod sessions;

type Result<T> = std::result::Result<T, String>;

/// Additional limits that can only narrow the launch profile's grants.
#[derive(Default, Debug, PartialEq, Eq, Clone, Args, Serialize)]
pub struct VaultLimits {
    /// Expire new credential injections after this many seconds.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    pub vault_ttl: Option<u64>,
    /// Maximum credential placements across all requests and descendants.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    pub vault_uses: Option<u64>,
    /// Exact permitted origin (repeatable), intersected with existing bindings.
    #[arg(long)]
    pub vault_origin: Vec<String>,
    /// Additional exact path or slash-terminated prefix (repeatable).
    #[arg(long)]
    pub vault_path: Vec<String>,
}

/// One operator-defined tool. No arguments are supplied by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolGrant {
    /// The only string the client may submit.
    pub name: String,
    /// Fixed command, including arguments.
    pub argv: Vec<String>,
    /// Optional read-only native toolchain.
    #[serde(default)]
    pub toolchain: Option<String>,
    /// Write to the agent's private workspace instead of a disposable copy.
    #[serde(default)]
    pub write: bool,
    /// Exact additional proxied destinations. Empty selects offline mode.
    #[serde(default)]
    pub allow_host: Vec<String>,
}
impl std::str::FromStr for ToolGrant {
    type Err = String;
    fn from_str(s: &str) -> Result<Self> {
        if s.len() > 8192 {
            return Err("tool grant exceeds 8192 bytes".into());
        }
        let grant: Self = serde_json::from_str(s).map_err(|e| format!("invalid tool grant {e}"))?;
        if grant.name.is_empty()
            || grant.name.len() > 48
            || !grant
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || grant.argv.is_empty()
            || grant.argv[0].is_empty()
            || grant.argv.iter().any(|a| a.contains('\0'))
            || grant
                .toolchain
                .as_deref()
                .is_some_and(|s| !matches!(s, "node" | "go" | "python" | "rust" | "xcode"))
            || grant.allow_host.len() > 16
            || grant.allow_host.iter().any(|h| {
                h.is_empty()
                    || h.starts_with('-')
                    || h.contains('*')
                    || h.chars().any(char::is_whitespace)
            })
        {
            return Err("invalid tool name, argv, toolchain or allow_host".into());
        }
        Ok(grant)
    }
}

/// Explicit macOS options, digest-bound, absent from ordinary snapshots.
#[derive(Default, Debug, PartialEq, Eq, Clone, Args, Serialize)]
pub struct Development {
    /// Forward a browser preview from 127.0.0.1 to a Node server.
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    pub listen: Option<u16>,
    /// Allow direct loopback TCP connections to this service port (repeatable).
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    pub connect: Vec<u16>,
    /// Share toolchain download caches with other runs of this workspace.
    #[arg(long)]
    pub cache: bool,
    /// Replay pending edits in a new private workspace without credentials.
    #[arg(long, value_name = "ATTEMPT_ID")]
    pub from: Option<String>,
    /// Bind the native broker to a single, non-forking Unix-socket client.
    #[arg(long)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_vault: bool,
    /// Bind an HTTP(S) proxy to the single, non-forking native client.
    #[arg(long, conflicts_with = "strict_vault")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_proxy: bool,
    /// Offer an offline shell via MCP inside the private workspace. Agent stays non-forking.
    #[arg(long, requires = "strict_proxy")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub agent_shell: bool,
    /// Optional toolchain exposed only to the offline shell.
    #[arg(long, requires="agent_shell", value_parser=["node","python","go","rust","xcode"])]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell_toolchain: Option<String>,
    /// Dedicated port for a strict, isolated OpenCode serve process on 127.0.0.1.
    #[arg(long, hide=true, requires="strict_proxy", value_parser=clap::value_parser!(u16).range(1024..))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opencode_port: Option<u16>,
    /// Internal credential-free OpenCode frontend.
    #[arg(long, hide = true)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub opencode_client: bool,
    /// Fixed credential-free command grant as JSON. Requires --strict-vault --isolate.
    #[arg(long = "tool", value_name = "JSON")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolGrant>,
    /// Per-attempt credential limits.
    #[command(flatten)]
    pub limits: VaultLimits,
}
impl Development {
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }
    pub(crate) fn validate(
        &mut self,
        mac: bool,
        snapshot: &policy::PolicySnapshot,
        credentials: bool,
    ) -> Result<()> {
        if !mac {
            return Err("these flags require native macOS".into());
        }
        if (self.cache || self.listen.is_some() || !self.connect.is_empty() || self.from.is_some())
            && credentials
        {
            return Err("use a separate credential-free run for caches, local services, previews and replay".into());
        }
        if self.opencode_client
            && (credentials || self.connect.len() != 1 || self.strict_proxy || self.strict_vault)
        {
            return Err("invalid OpenCode frontend policy".into());
        }
        if self.opencode_port.is_some()
            && (!self.strict_proxy
                || snapshot.filesystem.workspace_mode != policy::WorkspaceMode::Isolated)
        {
            return Err("--opencode-port requires --strict-proxy --isolate".into());
        }
        if self.agent_shell
            && (!self.strict_proxy
                || snapshot.filesystem.workspace_mode != policy::WorkspaceMode::Isolated)
        {
            return Err("--agent-shell requires --strict-proxy --isolate".into());
        }
        if self.strict_proxy {
            self.strict_vault = true;
            if !self.tools.is_empty() {
                return Err("--tool requires the Unix-socket adapter".into());
            }
        }
        if !self.tools.is_empty() {
            let names: BTreeSet<_> = self.tools.iter().map(|t| &t.name).collect();
            if !self.strict_vault
                || snapshot.filesystem.workspace_mode != policy::WorkspaceMode::Isolated
                || self.tools.len() > 16
                || names.len() != self.tools.len()
            {
                return Err(
                    "--tool requires --strict-vault --isolate and up to 16 unique tool names"
                        .into(),
                );
            }
        }
        if self.strict_vault
            && (!credentials
                || !snapshot.launch.as_ref().is_some_and(|l| {
                    !l.credentials.is_empty()
                        && l.credentials
                            .iter()
                            .all(|c| c.mode == policy::CredentialMode::Vault)
                }))
        {
            return Err("--strict-vault requires a native vault-only launch profile".into());
        }
        if self.limits != VaultLimits::default()
            && !snapshot.launch.as_ref().is_some_and(|l| {
                l.credentials
                    .iter()
                    .any(|c| c.mode == policy::CredentialMode::Vault)
            })
        {
            return Err("vault limits require a vault launch credential".into());
        }
        for origin in &self.limits.vault_origin {
            crate::vault::origin(origin)?;
        }
        for path in &self.limits.vault_path {
            crate::vault::validate_path(path)?;
        }
        for list in [&mut self.limits.vault_origin, &mut self.limits.vault_path] {
            list.sort();
            list.dedup();
        }
        self.connect.sort_unstable();
        self.connect.dedup();
        if self.connect.len() > 32 {
            return Err("at most 32 service ports".into());
        }
        if let Some(id) = &self.from {
            state::AttemptId::parse(id).map_err(|e| e.to_string())?;
            if snapshot.filesystem.workspace_mode != policy::WorkspaceMode::Isolated
                || snapshot.launch.is_some()
                || snapshot
                    .filesystem
                    .read_write
                    .iter()
                    .any(|r| r.root == policy::RootToken::Host)
            {
                return Err(
                    "--from requires --isolate without a launch profile or host write grants"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

/// Guided project tasks.
#[derive(Debug, Args)]
pub struct Task {
    /// Project root. Defaults to the current directory.
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Print the proposed invocation without executing anything.
    #[arg(long)]
    plan: bool,
    /// Allow once without a prompt.
    #[arg(short, long, conflicts_with = "save")]
    yes: bool,
    /// Remember this command, project inputs and grants until they change.
    #[arg(long)]
    save: bool,
    /// Work directly in the checkout, including hot reload of host edits.
    #[arg(long, conflicts_with = "from")]
    in_place: bool,
    /// Reuse this workspace's package cache.
    #[arg(long)]
    cache: bool,
    /// Allow one local TCP service port, repeatable.
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    connect: Vec<u16>,
    /// Start with the pending changes of this isolated attempt.
    #[arg(long)]
    from: Option<String>,
    /// Extra arguments for the selected command. For try, the complete command.
    #[arg(last = true)]
    args: Vec<String>,
}
/// Session inspection options.
#[derive(Debug, Args)]
pub struct Inspect {
    /// Attempt ID. Defaults to the latest in this project.
    id: Option<String>,
    /// Emit JSON.
    #[arg(long)]
    json: bool,
}
/// Project actions backed by ordinary contained attempts.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Try a local project or an HTTPS Git checkout in isolation.
    Try {
        /// HTTPS Git repository to clone into a new temporary directory.
        url: Option<String>,
        #[command(flatten)]
        task: Task,
    },
    /// Install dependencies into a private checkout.
    Install(Task),
    /// Run the project's test suite in a private checkout by default.
    Test(Task),
    /// Build in a private checkout.
    Build(Task),
    /// Start a private Node dev server with a loopback browser preview.
    Dev {
        /// Loopback browser port.
        #[arg(long,default_value="5173",value_parser=clap::value_parser!(u16).range(1..))]
        port: u16,
        #[command(flatten)]
        task: Task,
    },
    /// Show outcome, exceptions, cleanup, changes and denials.
    Review(Inspect),
    /// Compare two attempts. Defaults to the two latest in this project.
    Compare {
        /// First attempt.
        left: Option<String>,
        /// Second attempt.
        right: Option<String>,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify interrupted native attempts and release proven-safe scratch.
    Recover {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// List live attempts, optionally including history.
    Sessions {
        /// Include completed attempts.
        #[arg(long)]
        all: bool,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Request a supervised stop of one running attempt.
    Stop {
        /// Attempt ID.
        id: String,
    },
    /// Inspect or clear this project's persistent package cache.
    Cache {
        /// Remove cached package data for this workspace.
        #[arg(long)]
        clear: bool,
    },
    /// Inspect or forget this project's saved workflow approvals.
    Permissions {
        /// Forget all saved workflow approvals for this project.
        #[arg(long)]
        forget: bool,
    },
}

pub(crate) fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '�'
            } else {
                c
            }
        })
        .collect()
}
fn ask(question: &str) -> Result<bool> {
    use std::io::BufRead as _;
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "a terminal is required for confirmation")?;
    write!(tty, "{} [y/N] ", printable(question)).map_err(|e| e.to_string())?;
    let mut response = String::new();
    io::BufReader::new(tty)
        .read_line(&mut response)
        .map_err(|e| e.to_string())?;
    Ok(matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
pub(crate) fn selection(
    args: &crate::cli::ApplyArgs,
    m: &crate::overlay::OverlayManifest,
) -> Result<Option<BTreeSet<String>>> {
    if !args.interactive && args.only.is_empty() {
        return Ok(None);
    }
    let mut selected: BTreeSet<_> = args.only.iter().cloned().collect();
    if args.interactive {
        for c in m.changes.iter().filter(|c| !c.blocked) {
            if ask(&format!(
                "Apply {:?} {:?}{}?",
                c.kind,
                c.path,
                if c.sensitive { " [sensitive]" } else { "" }
            ))? {
                selected.insert(c.path.clone());
            }
        }
    }
    for p in &selected {
        if !m.changes.iter().any(|c| !c.blocked && &c.path == p) {
            return Err(format!("unknown or protected path {p:?}"));
        }
    }
    if selected.is_empty() {
        return Err("no changes selected".into());
    }
    Ok(Some(selected))
}

pub(crate) fn cache_path(data: &Path, workspace: &Path) -> PathBuf {
    data.join("tool-cache")
        .join(crate::repo_approval::repo_key(workspace))
}
fn data(ctx: &Context) -> Result<PathBuf> {
    state::data_dir(&ctx.env_settings, ctx.home.as_deref()).map_err(|e| e.to_string())
}
fn execute(ctx: &Context, cmd: Command) -> Result<()> {
    use Command as C;
    match cmd {
        C::Try { task, url } => projects::launch(ctx, task, "try", None, url),
        C::Test(task) => projects::launch(ctx, task, "test", None, None),
        C::Build(task) => projects::launch(ctx, task, "build", None, None),
        C::Dev { task, port } => projects::launch(ctx, task, "dev", Some(port), None),
        C::Install(task) => projects::launch(ctx, task, "install", None, None),
        C::Cache { clear } => projects::manage(ctx, true, clear),
        C::Permissions { forget } => projects::manage(ctx, false, forget),
        _ => sessions::inspect(ctx, cmd),
    }
}
pub(crate) fn dispatch(ctx: &Context, cmd: Command) -> ExitCode {
    match execute(ctx, cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            crate::diag!("ukai: {}", printable(&e));
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command as JailCommand, alias_argv};
    use clap::Parser;
    #[test]
    fn tool_grants_accept_only_fixed_commands() {
        let grant: ToolGrant = r#"{"name":"test","argv":["node","--test"]}"#.parse().unwrap();
        assert!(!grant.write && grant.allow_host.is_empty());
        for invalid in [
            r#"{"name":"a/b","argv":["test"]}"#,
            r#"{"name":"x","argv":[]}"#,
            r#"{"name":"x","argv":["ok"],"env":{"TOKEN":"x"}}"#,
            r#"{"name":"x","argv":["ok"],"allow_host":["*"]}"#,
        ] {
            assert!(invalid.parse::<ToolGrant>().is_err());
        }
        let plain = serde_json::to_value(Development::default()).unwrap();
        assert!(plain.get("tools").is_none() && plain.get("strict_vault").is_none());
    }
    #[test]
    fn shell_flags_are_explicit_and_never_forwarded_to_the_client() {
        let words = [
            "ukai",
            "claude",
            "--agent-shell",
            "--strict-proxy",
            "--shell-toolchain",
            "node",
            "--isolate",
            "--",
            "exec",
            "--agent-shell",
        ]
        .map(Into::into);
        let JailCommand::Run(run) = Cli::try_parse_from(alias_argv(&words).unwrap())
            .unwrap()
            .command
        else {
            panic!()
        };
        let dev = run.policy.development;
        assert!(dev.agent_shell && dev.strict_proxy);
        assert_eq!(dev.shell_toolchain.as_deref(), Some("node"));
        assert_eq!(run.argv, ["exec", "--agent-shell"]);
        for flag in ["--agent-shell", "--codex-preferences", "--codex-policy"] {
            assert!(Cli::try_parse_from(["ukai", "run", flag]).is_err());
        }
        assert!(Cli::try_parse_from(["ukai", "run", "--shell-toolchain", "node"]).is_err());
    }
    #[test]
    fn explicit_proxy_without_shell_preserves_the_client_argv() {
        for name in ["claude", "opencode"] {
            let args = [
                "ukai",
                name,
                "--strict-proxy",
                "--isolate",
                "--",
                "run",
                "--vault-uses",
                "1",
            ]
            .map(Into::into);
            let JailCommand::Run(run) = Cli::try_parse_from(alias_argv(&args).unwrap())
                .unwrap()
                .command
            else {
                panic!()
            };
            assert!(run.policy.development.strict_proxy && run.policy.isolate);
            assert!(!run.policy.development.agent_shell);
            assert_eq!(run.argv, ["run", "--vault-uses", "1"]);
            assert_eq!(run.policy.development.limits.vault_uses, None);
        }
        assert!(Cli::try_parse_from(["ukai", "run", "--strict-vault", "--strict-proxy"]).is_err());
    }

    #[test]
    fn native_shortcuts_default_to_isolated_agent_and_offline_commands() {
        for name in ["claude", "opencode", "custom"] {
            for tail in [vec![], vec!["--version"], vec!["--", "run", "--isolate"]] {
                let args: Vec<_> = ["ukai", name]
                    .into_iter()
                    .chain(tail.iter().copied())
                    .map(Into::into)
                    .collect();
                let JailCommand::Run(run) = Cli::try_parse_from(alias_argv(&args).unwrap())
                    .unwrap()
                    .command
                else {
                    panic!()
                };
                let stock = cfg!(target_os = "macos") && name != "custom";
                assert_eq!(run.policy.isolate, stock);
                assert_eq!(run.policy.development.strict_proxy, stock);
                assert_eq!(
                    run.policy.development.agent_shell,
                    stock && tail != ["--version"]
                );
                assert_eq!(run.argv, tail.strip_prefix(&["--"]).unwrap_or(&tail));
            }
        }
    }

    #[test]
    fn alias_stops_at_the_first_agent_word_or_separator() {
        let args = [
            "ukai",
            "claude",
            "--isolate",
            "--vault-uses",
            "3",
            "--vault-ttl=60",
            "-p",
            "--connect",
            "5432",
        ]
        .map(Into::into);
        let JailCommand::Run(run) = Cli::try_parse_from(alias_argv(&args).unwrap())
            .unwrap()
            .command
        else {
            panic!()
        };
        assert!(run.policy.isolate);
        assert_eq!(run.policy.development.limits.vault_uses, Some(3));
        assert_eq!(run.policy.development.limits.vault_ttl, Some(60));
        assert!(run.policy.development.connect.is_empty());
        assert_eq!(run.argv, ["-p", "--connect", "5432"]);
        let args = ["ukai", "claude", "--", "--isolate"].map(Into::into);
        let JailCommand::Run(run) = Cli::try_parse_from(alias_argv(&args).unwrap())
            .unwrap()
            .command
        else {
            panic!()
        };
        assert_eq!(run.policy.isolate, cfg!(target_os = "macos"));
        assert_eq!(run.argv, ["--isolate"]);
    }
    #[test]
    fn actions_cannot_be_shadowed_and_malformed_grants_refuse() {
        for action in [
            "try",
            "install",
            "test",
            "build",
            "dev",
            "cache",
            "review",
            "compare",
            "sessions",
            "permissions",
            "stop",
        ] {
            assert!(alias_argv(&["ukai".into(), action.into()]).is_none());
        }
        for option in ["--connect", "--listen", "--vault-uses", "--vault-ttl"] {
            assert!(Cli::try_parse_from(["ukai", "run", option, "0", "--", "true"]).is_err());
        }
        assert!(Cli::try_parse_from(["ukai", "test", "--from", "id", "--in-place"]).is_err());
        assert!(Cli::try_parse_from(["ukai", "apply", "-i", "--only", "a"]).is_err());
        assert!(Development::default().is_empty());
    }
}
