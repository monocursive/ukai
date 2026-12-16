//! The `ukai-jail` binary: dispatch, rendering and the §6.4 exit codes.
//!
//! Inspection JSON goes to stdout; diagnostics go to stderr in one line per
//! error (§6.1). `run` preserves the child's stdout and stderr byte streams and
//! has no JSON stdout mode.

use std::io::Write as _;
use std::process::ExitCode;

use crate::capability::Capability;
#[cfg(target_os = "macos")]
use crate::cli::VmCommand;
use crate::cli::{
    AllowCommand, ApplyArgs, Cli, Command, CredentialCommand, DiffArgs, DiscardArgs, DoctorArgs,
    ExplainArgs, GcArgs, InitArgs, RunArgs, StateCommand, TailArgs, VersionArgs,
};
use crate::config;
#[cfg(any(test, not(target_os = "macos"), ukai_es_sdk_absent))]
use crate::observer::CoverageSummary;
use crate::platform;
use crate::records::{
    self, JailError, PlatformRecord, SCHEMA_CONTROL, SCHEMA_EVENT, SCHEMA_GATE, SCHEMA_NETWORK,
    SCHEMA_POLICY, SCHEMA_POLICY_FILE, SCHEMA_POLICY_SNAPSHOT, SCHEMA_RECEIPT,
};
use crate::supervisor::{self, Context, DoctorReport, ExplainReport};
use clap::Parser as _;

// J5-D: the build provenance rules build.rs applies (one rule, three users:
// build.rs and xtask use the tree walk, this binary the validation)
use crate::build_provenance;

/// CLI entrypoint shared by the `ukai` primary binary and `ukai-jail` compatibility alias.
pub fn main() -> ExitCode {
    if let Some(code) = internal_subcommand() {
        return code;
    }
    // Native agent aliases inject their policy before passing client arguments.
    // Built-in verbs win, and a word that is
    // neither a verb nor a launch profile is a usage error naming both.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let cli = match crate::cli::alias_argv(&args) {
        Some(argv) => {
            if let Err(code) = check_alias(&args[1]) {
                return code;
            }
            Cli::parse_from(argv)
        }
        None => Cli::parse(),
    };
    #[cfg(target_os = "macos")]
    if let Command::Run(run) = &cli.command
        && matches!(
            args.get(1).and_then(|s| s.to_str()),
            Some("claude" | "opencode")
        )
        && run.policy.development.agent_shell
        && platform::macos::strict::tools::is_operator()
    {
        crate::diag!(
            "ukai: native private copy · strict provider proxy · offline shell with automatic command approval. Review changes with `ukai review`."
        );
    }
    #[cfg(target_os = "macos")]
    if let Command::Run(run) = &cli.command
        && (!run.policy.development.tools.is_empty() || run.policy.development.agent_shell)
        && !platform::macos::strict::opencode::requested(run)
        && !run.label_only
        && platform::macos::strict::tools::is_operator()
    {
        return platform::macos::strict::tools::run(run).unwrap_or_else(|e| {
            crate::diag!("ukai: tool broker failed: {e}");
            ExitCode::from(125)
        });
    }
    // jail-v1 §6.1: the channel descriptors are taken before this process
    // opens anything it keeps (the context pins `bwrap`), so a number the
    // operator closed is still closed when the channels are checked.
    let channels = match &cli.command {
        Command::Run(args) => supervisor::OperatorChannels::take(args),
        _ => supervisor::OperatorChannels::default(),
    };
    // J4 autoscope: jail-v1 §9.3 — `run` and `doctor` enter a delegated user
    // scope themselves when started outside one, first, before any thread or
    // other resource exists, so an attempt gets its execution leaf. The step
    // runs `busctl` as a child and never re-executes this process; it never
    // fails the command, and every receipt and `doctor` report what it did.
    #[cfg(target_os = "linux")]
    if matches!(
        cli.command,
        Command::Run(_) | Command::Learn(_) | Command::Doctor(_)
    ) {
        let _ = crate::platform::linux::scope::enter();
    }
    let context = match build_context() {
        Ok(context) => context,
        Err(error) => return fail(&error),
    };
    // Resolve the backend once for inspection and execution. Installing a
    // guest image must never change the meaning of an ordinary command.
    #[cfg(target_os = "macos")]
    let context = match select_backend(context, &cli.command) {
        Ok(context) => context,
        Err(error) => return fail(&error),
    };
    #[cfg(target_os = "macos")]
    if let Command::Run(run) = &cli.command
        && platform::macos::strict::opencode::requested(run)
    {
        return platform::macos::strict::opencode::run(&context, run, &args).unwrap_or_else(|e| {
            crate::diag!("ukai: OpenCode launch failed: {e}");
            ExitCode::from(125)
        });
    }
    #[cfg(target_os = "macos")]
    if let Command::Run(run) = &cli.command
        && !run.requests_vm()
        && !run.label_only
    {
        // Overlap the sealed system scan with policy and workspace setup.
        // The profile always waits for the same LazyLock, even if spawning
        // failed. Operator descriptors were already acquired above.
        let _ = std::thread::Builder::new().spawn(platform::macos::setuid::system_entries);
    }
    match cli.command {
        Command::Workflow(args) => crate::workflow::dispatch(&context, args),
        Command::Version(args) => version(&context, &args),
        Command::Explain(args) => explain(&context, &args),
        Command::Doctor(args) => doctor(&context, &args),
        Command::Gc(args) => gc(&context, &args),
        Command::Run(args) => run(&context, &args, channels),
        Command::Learn(args) => match crate::learn::run(&context, *args) {
            Ok(code) => exit(code),
            Err(e) => {
                crate::diag!("learn: {e}");
                ExitCode::from(2)
            }
        },
        Command::Tail(args) => tail(&context, &args),
        Command::Credential(command) => credential(&context, &command),
        Command::State(command) => state(&context, &command),
        Command::Diff(args) => overlay_diff(&context, &args),
        Command::Apply(args) => overlay_apply(&context, &args),
        Command::Discard(args) => overlay_discard(&context, &args),
        Command::Init(args) => project_init(&context, &args),
        Command::Allow(command) => operator_allow(&context, &command),
        #[cfg(target_os = "macos")]
        Command::Vm(command) => vm(&context, &command),
    }
}

#[cfg(target_os = "macos")]
fn select_backend(mut context: Context, command: &Command) -> Result<Context, JailError> {
    let use_vm = match command {
        Command::Run(args) => args.requests_vm(),
        Command::Doctor(args) => args.vm,
        Command::Explain(args) => args.vm,
        _ => false,
    };
    if use_vm {
        let data_dir = crate::state::data_dir(&context.env_settings, context.home.as_deref())?;
        let platform = platform::macos::vm::VmPlatform::new(&data_dir).map_err(|mut error| {
            error.code = records::ErrorCode::BackendUnavailable;
            error.stage = records::ErrorStage::Probing;
            error.remediation = records::Remediation::HostSetup;
            error
        })?;
        context.platform = Box::new(platform);
    }
    Ok(context)
}

/// J12: the first word of an alias names a launch profile, an operator file
/// or a bundled one; otherwise exit 2 naming both readings (§3.1).
fn check_alias(word: &std::ffi::OsStr) -> Result<(), ExitCode> {
    let shown = records::escape_control(&word.to_string_lossy());
    let refuse = |why: String| {
        crate::diag!("ukai-jail: {why}");
        Err(ExitCode::from(2))
    };
    let Some(name) = word.to_str() else {
        return refuse(format!("no verb or launch profile `{shown}`"));
    };
    let config_dir = config::env_settings(&|name| std::env::var_os(name)).and_then(|settings| {
        crate::state::config_dir(
            &settings,
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .as_deref(),
        )
    });
    let exists = config_dir
        .as_ref()
        .is_ok_and(|dir| crate::launch_profile::exists(dir, name));
    if exists {
        return Ok(());
    }
    refuse(format!(
        "no verb or launch profile `{shown}` (verbs: {}; launch profiles: bundled, or \
         <config-dir>/launch/{shown}.toml)",
        crate::cli::VERBS.join(", ")
    ))
}

// ---------------------------------------------------------------------------
// credential
// ---------------------------------------------------------------------------

/// `ukai credential list|set|rm` / `ukai auth ls|set|rm` (J12, §3.5): 0 when
/// done, 1 when refused, 2 for a malformed id. Values are read from stdin only
/// and never printed.
fn credential(context: &Context, command: &CredentialCommand) -> ExitCode {
    use crate::credential_store;
    let config_dir = match crate::state::config_dir(&context.env_settings, context.home.as_deref())
    {
        Ok(dir) => dir,
        Err(error) => return fail(&error),
    };
    if let CredentialCommand::List(args) = command {
        return match credential_store::list(&config_dir) {
            Ok(ids) => {
                if args.json {
                    print_json(&serde_json::json!(ids));
                } else {
                    for id in ids {
                        println!("{}", records::escape_control(&id));
                    }
                }
                ExitCode::SUCCESS
            }
            Err(why) => {
                crate::diag!("ukai-jail: credential: {}", records::escape_control(&why));
                ExitCode::from(1)
            }
        };
    }
    let id = match command {
        CredentialCommand::Set(args) => &args.id,
        CredentialCommand::Rm(args) => &args.id,
        CredentialCommand::List(_) => unreachable!(),
    };
    if let Err(why) = credential_store::check_id(id) {
        crate::diag!("ukai-jail: credential: {why}");
        return ExitCode::from(2);
    }
    let result = match command {
        CredentialCommand::Set(args) => {
            let value = EchoOff::for_stdin().and_then(|guard| {
                if guard.is_some() {
                    crate::diag!(
                        "ukai-jail: paste the value of `{}`, then press Enter and Ctrl-D \
                         (it is not shown)",
                        args.id
                    );
                }
                credential_store::read_value(&mut std::io::stdin().lock())
            });
            match value {
                Err(error) => Err(format!("the value cannot be read: {error}")),
                Ok(Err(refusal)) => Err(refusal.to_string()),
                Ok(Ok(value)) => credential_store::set(&config_dir, &args.id, &value, args.force)
                    .map(|path| format!("stored credential `{}` in {}", args.id, path.display())),
            }
        }
        CredentialCommand::Rm(args) => credential_store::remove(&config_dir, &args.id)
            .map(|path| format!("removed credential `{}` ({})", args.id, path.display())),
        CredentialCommand::List(_) => unreachable!(),
    };
    match result {
        Ok(done) => {
            crate::diag!("ukai-jail: {}", records::escape_control(&done));
            ExitCode::SUCCESS
        }
        Err(why) => {
            crate::diag!("ukai-jail: credential: {}", records::escape_control(&why));
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// state (J14, jail-interactive-sessions.md §4.9), vm (J18, jail-macos.md §6)
// ---------------------------------------------------------------------------

/// `ukai-jail vm` (J18, jail-macos.md §6): the warm-guest verbs. `status`
/// reports readiness and running state; `stop` asks the per-operator `ukai-vm`
/// for an orderly stop and exits 0 when no VM is running. This verb exists
/// only on macOS; elsewhere `vm` remains available as a launch-profile shortcut.
#[cfg(target_os = "macos")]
fn vm(context: &Context, command: &VmCommand) -> ExitCode {
    let data_dir = match crate::state::data_dir(&context.env_settings, context.home.as_deref()) {
        Ok(dir) => dir,
        Err(error) => return fail(&error),
    };
    let (json, result) = match command {
        VmCommand::Status(args) => (
            args.json,
            platform::macos::vm::status_guest(&data_dir, args.json),
        ),
        VmCommand::Stop(args) => (
            args.json,
            platform::macos::vm::stop_guest(&data_dir, args.json),
        ),
        VmCommand::Reset(args) => (
            args.json,
            platform::macos::vm::reset_guest(&data_dir, args.json),
        ),
    };
    match result {
        Ok(message) => {
            if json {
                println!("{}", records::escape_control(&message));
            } else {
                crate::diag!("ukai-jail: vm: {}", records::escape_control(&message));
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error),
    }
}

/// `ukai-jail state` (J14, jail-interactive-sessions.md §4.9): the
/// persistent vendor state kept per launch profile and workspace.
fn state(context: &Context, command: &StateCommand) -> ExitCode {
    use crate::persistent;
    let data_dir = match crate::state::data_dir(&context.env_settings, context.home.as_deref()) {
        Ok(dir) => dir,
        Err(error) => return fail(&error),
    };
    match command {
        StateCommand::List(args) => match persistent::list(&data_dir) {
            Ok(listed) => {
                if args.json {
                    print_json(&serde_json::Value::Array(
                        listed.iter().map(state_json).collect(),
                    ));
                } else {
                    for state in &listed {
                        println!("{}", state_line(state));
                    }
                }
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        StateCommand::Show(args) | StateCommand::Rm(args) => {
            if !crate::launch_profile::valid_name(&args.name) {
                crate::diag!(
                    "ukai-jail: state: `{}` is not a launch profile name",
                    records::escape_control(&args.name)
                );
                return ExitCode::from(2);
            }
            let workspace = match supervisor::state_workspace(context, args.workspace.as_deref()) {
                Ok(workspace) => workspace,
                Err(error) => return fail(&error),
            };
            let shown = records::escape_control(&workspace.to_string_lossy());
            if let StateCommand::Rm(_) = command {
                return match persistent::remove(&data_dir, &args.name, &workspace) {
                    Ok(persistent::Removed::Removed { path }) => {
                        crate::diag!(
                            "ukai-jail: removed the persistent state of `{}` for {shown} ({})",
                            args.name,
                            records::escape_control(&path.to_string_lossy())
                        );
                        ExitCode::SUCCESS
                    }
                    Ok(persistent::Removed::Leased) => {
                        crate::diag!(
                            "ukai-jail: state: an attempt holds the persistent state of `{}` \
                             for {shown}; nothing was removed",
                            args.name
                        );
                        ExitCode::from(1)
                    }
                    Ok(persistent::Removed::Absent) => {
                        crate::diag!(
                            "ukai-jail: state: no persistent state of `{}` for {shown}",
                            args.name
                        );
                        ExitCode::from(1)
                    }
                    Err(error) => fail(&error),
                };
            }
            match persistent::show(&data_dir, &args.name, &workspace) {
                Ok(Some(state)) => {
                    print!("{}", state_show_text(&state));
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    crate::diag!(
                        "ukai-jail: state: no persistent state of `{}` for {shown}",
                        args.name
                    );
                    ExitCode::from(1)
                }
                Err(error) => fail(&error),
            }
        }
    }
}

/// One `state list` line.
fn state_line(state: &crate::persistent::Listed) -> String {
    let mut parts = vec![records::escape_control(&state.launch)];
    if state.removing {
        parts.push(format!(
            "key {} removal stopped: run ukai-jail gc to finish it",
            state.key
        ));
        return parts.join("  ");
    }
    match &state.record {
        Ok(record) => {
            parts.push(records::escape_control(&record.workspace.to_display()));
            parts.push(record.state_id.clone());
            parts.push(format!("generation {}", record.generation));
            parts.push(state.size.map_or_else(
                || "size unavailable".to_owned(),
                |bytes| format!("{bytes} bytes"),
            ));
            if let Some(last) = &record.last_release {
                parts.push(format!("last {}", last.attempt));
            }
            if record.quarantine.is_some() {
                parts.push("QUARANTINED".to_owned());
            }
        }
        Err(why) => parts.push(format!(
            "key {} unreadable: {}",
            state.key,
            records::escape_control(why)
        )),
    }
    match &state.leased {
        Ok(true) => parts.push("held now".to_owned()),
        Ok(false) => {}
        Err(why) => parts.push(format!(
            "lease unreadable: {}",
            records::escape_control(why)
        )),
    }
    parts.join("  ")
}

/// One state as `state list --json` prints it: no file name below it.
fn state_json(state: &crate::persistent::Listed) -> serde_json::Value {
    let record = state.record.as_ref().ok();
    serde_json::json!({
        "launch": state.launch,
        "key": state.key,
        "workspace": record.map(|record| record.workspace.to_display()),
        "state_id": record.map(|record| record.state_id.clone()),
        "generation": record.map(|record| record.generation),
        "size": state.size,
        "last_attempt": record
            .and_then(|record| record.last_release.as_ref())
            .map(|last| last.attempt.clone()),
        "quarantined": record.map(|record| record.quarantine.is_some()),
        "held": state.leased.as_ref().ok(),
        "lease_error": state.leased.as_ref().err(),
        "removing": state.removing,
        "error": state.record.as_ref().err(),
    })
}

/// `state show`: the metadata and the generation log; a quarantine's file
/// names, which only this host's operator sees.
fn state_show_text(state: &crate::persistent::Listed) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "launch {}", records::escape_control(&state.launch));
    let _ = writeln!(out, "key {}", state.key);
    let record = match &state.record {
        Ok(record) => record,
        Err(why) => {
            let _ = writeln!(out, "record unreadable: {}", records::escape_control(why));
            return out;
        }
    };
    let _ = writeln!(
        out,
        "workspace {}",
        records::escape_control(&record.workspace.to_display())
    );
    let _ = writeln!(out, "state {}", record.state_id);
    let _ = writeln!(out, "created {}", record.created_at);
    let _ = writeln!(out, "generation {}", record.generation);
    let _ = writeln!(
        out,
        "size {}",
        state.size.map_or_else(
            || "unavailable (past the bound or unreadable)".to_owned(),
            |bytes| format!("{bytes} bytes")
        )
    );
    let _ = match &state.leased {
        Ok(held) => writeln!(out, "held now {}", if *held { "yes" } else { "no" }),
        Err(why) => writeln!(out, "held now unknown: {}", records::escape_control(why)),
    };
    if let Some(holder) = &record.holder {
        let _ = writeln!(
            out,
            "holder {} {}",
            holder.attempt,
            if holder.released {
                "released"
            } else {
                "NOT released (run ukai-jail gc)"
            }
        );
    }
    if let Some(last) = &record.last_release {
        let _ = writeln!(
            out,
            "last release {} at {} digest {}",
            last.attempt,
            last.at,
            last.digest
                .clone()
                .or_else(|| last.digest_unavailable.clone())
                .unwrap_or_else(|| "none".to_owned())
        );
    }
    if let Some(quarantine) = &record.quarantine {
        let _ = writeln!(
            out,
            "QUARANTINED {} at the release of {} ({})",
            quarantine.reason, quarantine.attempt, quarantine.at
        );
        for file in &quarantine.files {
            let _ = writeln!(
                out,
                "quarantine file {}",
                records::escape_control(&file.to_display())
            );
        }
        if quarantine.files_omitted > 0 {
            let _ = writeln!(
                out,
                "quarantine files not named {}",
                quarantine.files_omitted
            );
        }
    }
    for generation in &record.log {
        let _ = writeln!(
            out,
            "generation {} {} by {} at {} discarded {} scan {} matches_release {}",
            generation.generation,
            generation.attempt,
            generation.by,
            generation.at,
            generation.discarded,
            generation.secret_scan,
            generation
                .matches_release
                .map_or("unknown", |matches| if matches { "true" } else { "false" })
        );
    }
    out
}

// ---------------------------------------------------------------------------
// diff / apply / discard (--isolate)
// ---------------------------------------------------------------------------

fn resolve_overlay_for_cli(
    context: &Context,
    attempt_id: Option<&str>,
    workspace: Option<&std::path::Path>,
) -> Result<crate::overlay::ResolvedOverlay, JailError> {
    let data_dir = crate::state::data_dir(&context.env_settings, context.home.as_deref())?;
    if let Some(id) = attempt_id {
        return crate::overlay::resolve_attempt_by_id(&data_dir, id);
    }
    let ws = supervisor::state_workspace(context, workspace).or_else(|e| {
        if workspace.is_none() {
            Ok(context.cwd.clone())
        } else {
            Err(e)
        }
    })?;
    crate::overlay::resolve_attempt(&data_dir, &ws, None)
}

fn overlay_diff(context: &Context, args: &DiffArgs) -> ExitCode {
    let resolved = match resolve_overlay_for_cli(
        context,
        args.attempt_id.as_deref(),
        args.workspace.as_deref(),
    ) {
        Ok(resolved) => resolved,
        Err(error) => return fail(&error),
    };
    if args.json {
        match serde_json::to_value(&resolved.manifest) {
            Ok(value) => print_json(&value),
            Err(err) => {
                crate::diag!("ukai-jail: diff: could not encode JSON: {err}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::SUCCESS;
    }
    if args.stat {
        print!(
            "{}",
            crate::workflow::printable(&crate::overlay::format_stat(&resolved.manifest))
        );
        return ExitCode::SUCCESS;
    }
    if !resolved.manifest.applied_paths.is_empty() {
        crate::diag!(
            "Original patch includes previously applied files. See diff --stat for remaining paths."
        );
    }
    let patch = match crate::overlay::read_patch(&resolved) {
        Ok(patch) => patch,
        Err(error) => return fail(&error),
    };
    if !resolved.manifest.blocked_paths.is_empty() {
        crate::diag!(
            "ukai-jail: warning: blocked path(s) touched (never auto-applied): {}",
            resolved.manifest.blocked_paths.join(", ")
        );
    }
    if !resolved.manifest.sensitive_paths.is_empty() {
        crate::diag!(
            "ukai-jail: warning: sensitive path(s) touched (requires --allow-sensitive on apply): {}",
            resolved.manifest.sensitive_paths.join(", ")
        );
    }
    use std::io::IsTerminal as _;
    if std::io::stdout().is_terminal() {
        print!("{}", crate::workflow::printable(&patch));
    } else {
        let _ = std::io::stdout().write_all(patch.as_bytes());
    }
    ExitCode::SUCCESS
}

fn overlay_apply(context: &Context, args: &ApplyArgs) -> ExitCode {
    let resolved = match resolve_overlay_for_cli(
        context,
        args.attempt_id.as_deref(),
        args.workspace.as_deref(),
    ) {
        Ok(resolved) => resolved,
        Err(error) => return fail(&error),
    };
    let selected = match crate::workflow::selection(args, &resolved.manifest) {
        Ok(s) => s,
        Err(e) => {
            crate::diag!("ukai: {e}");
            return ExitCode::from(2);
        }
    };
    let report = match crate::overlay::apply_selected(
        &resolved,
        selected.as_ref(),
        None,
        crate::overlay::ApplyOptions {
            allow_sensitive: args.allow_sensitive,
            force: args.force,
            dry_run: args.dry_run,
        },
    ) {
        Ok(report) => report,
        Err(error) => return fail(&error),
    };
    if !report.skipped_blocked.is_empty() {
        crate::diag!(
            "ukai-jail: blocked {} protected path(s) (not applied): {}",
            report.skipped_blocked.len(),
            report.skipped_blocked.join(", ")
        );
    }
    if report.dry_run {
        crate::diag!(
            "ukai-jail: dry-run: would apply {} change(s) from {} to {}",
            report.applied_count,
            report.attempt_id,
            report.workspace.display()
        );
    } else {
        crate::diag!(
            "ukai-jail: applied {} change(s) from {} to {}",
            report.applied_count,
            report.attempt_id,
            report.workspace.display()
        );
    }
    ExitCode::SUCCESS
}

fn overlay_discard(context: &Context, args: &DiscardArgs) -> ExitCode {
    let resolved = match resolve_overlay_for_cli(
        context,
        args.attempt_id.as_deref(),
        args.workspace.as_deref(),
    ) {
        Ok(resolved) => resolved,
        Err(error) => return fail(&error),
    };
    match crate::overlay::discard_attempt(&resolved) {
        Ok(manifest) => {
            crate::diag!(
                "ukai-jail: discarded isolated overlay for {}",
                manifest.attempt_id
            );
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error),
    }
}

// ---------------------------------------------------------------------------
// init / allow (project [requests] approval and operator grant helpers)
// ---------------------------------------------------------------------------

fn project_init(context: &Context, args: &InitArgs) -> ExitCode {
    let workspace = match supervisor::state_workspace(context, args.workspace.as_deref()) {
        Ok(ws) => ws,
        Err(error) => return fail(&error),
    };
    match crate::repo_approval::init_project(&workspace, args.force) {
        Ok((path, detected)) => {
            if detected.is_empty() {
                crate::diag!(
                    "ukai-jail: wrote {} (no toolchains detected; edit as needed)",
                    path.display()
                );
            } else {
                let names: Vec<&str> = detected.iter().map(|t| t.as_str()).collect();
                crate::diag!(
                    "ukai-jail: wrote {} (detected toolchains: {})",
                    path.display(),
                    names.join(", ")
                );
                crate::diag!(
                    "ukai-jail: review {} and run `ukai-jail allow project --workspace {}` to \
                     approve its [requests]",
                    path.display(),
                    workspace.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error),
    }
}

fn operator_allow(context: &Context, command: &AllowCommand) -> ExitCode {
    let config_dir = match crate::state::config_dir(&context.env_settings, context.home.as_deref())
    {
        Ok(dir) => dir,
        Err(error) => return fail(&error),
    };
    match command {
        AllowCommand::Host(args) => {
            let repo_ws = if args.global {
                None
            } else {
                match supervisor::state_workspace(context, args.workspace.as_deref()) {
                    Ok(ws) => Some(ws),
                    Err(error) => return fail(&error),
                }
            };
            match crate::repo_approval::allow_host(&config_dir, repo_ws.as_deref(), &args.host) {
                Ok((path, host, added)) => {
                    if added {
                        crate::diag!("ukai-jail: allowed host `{host}` in {}", path.display());
                    } else {
                        crate::diag!(
                            "ukai-jail: host `{host}` is already allowed in {}",
                            path.display()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error),
            }
        }
        AllowCommand::Path(args) => {
            let repo_ws = if args.global {
                None
            } else {
                match supervisor::state_workspace(context, args.workspace.as_deref()) {
                    Ok(ws) => Some(ws),
                    Err(error) => return fail(&error),
                }
            };
            match crate::repo_approval::allow_path(
                &config_dir,
                &context.cwd,
                repo_ws.as_deref(),
                &args.path,
                args.rw,
            ) {
                Ok((path, stored, added)) => {
                    let kind = if args.rw { "read_write" } else { "read_only" };
                    if added {
                        crate::diag!(
                            "ukai-jail: allowed {kind} path `{stored}` in {}",
                            path.display()
                        );
                    } else {
                        crate::diag!(
                            "ukai-jail: {kind} path `{stored}` is already allowed in {}",
                            path.display()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error),
            }
        }
        AllowCommand::Project(args) => {
            let workspace = match supervisor::state_workspace(context, args.workspace.as_deref()) {
                Ok(ws) => ws,
                Err(error) => return fail(&error),
            };
            match crate::repo_approval::approve_project(&config_dir, &workspace, args.revoke) {
                Ok((path, Some(normalized))) => {
                    crate::diag!(
                        "ukai-jail: approved project [requests] ({}) · digest {} · saved to {}",
                        crate::repo_approval::format_requests_summary(&normalized),
                        normalized.digest,
                        path.display()
                    );
                    ExitCode::SUCCESS
                }
                Ok((path, None)) => {
                    crate::diag!(
                        "ukai-jail: revoked project [requests] approval in {}",
                        path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error),
            }
        }
    }
}

/// Terminal echo turned off on stdin for as long as this lives (a pasted
/// credential is never shown), restored when dropped.
struct EchoOff(libc::termios);

impl EchoOff {
    fn for_stdin() -> std::io::Result<Option<Self>> {
        // SAFETY: termios is plain data that tcgetattr fills; all-zero is a
        // valid value to start from.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: descriptor 0 and a live termios buffer.
        if unsafe { libc::tcgetattr(0, &raw mut saved) } != 0 {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::ENOTTY) {
                Ok(None) // A pipe or regular file has no terminal echo.
            } else {
                Err(error)
            };
        }
        let mut quiet = saved;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // Review I3: Ctrl-C (or a hang-up, or a TERM) ends the process
        // without unwinding, so `Drop` would never put echo back; the
        // handler does, then lets the signal take its default course.
        let _ = ECHO_SAVED.set(saved);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            // SAFETY: installing a handler that only calls the
            // async-signal-safe tcsetattr, signal and raise.
            if unsafe {
                libc::signal(
                    signal,
                    restore_echo_and_reraise as extern "C" fn(libc::c_int) as libc::sighandler_t,
                )
            } == libc::SIG_ERR
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        let guard = Self(saved);
        // SAFETY: descriptor 0 and a live termios value.
        if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &raw const quiet) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // A terminal may apply only some requested attributes.
        // SAFETY: descriptor 0 and a live termios buffer.
        if unsafe { libc::tcgetattr(0, &raw mut quiet) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if quiet.c_lflag & (libc::ECHO | libc::ECHONL) != 0 {
            return Err(std::io::Error::other("terminal echo could not be disabled"));
        }
        Ok(Some(guard))
    }
}

/// The terminal settings [`EchoOff`] replaced, for its signal handler.
static ECHO_SAVED: std::sync::OnceLock<libc::termios> = std::sync::OnceLock::new();

/// Puts the terminal's settings back, then re-raises `signal` with its
/// default disposition, so the process ends as the signal says.
extern "C" fn restore_echo_and_reraise(signal: libc::c_int) {
    if let Some(saved) = ECHO_SAVED.get() {
        // SAFETY: tcsetattr, signal and raise are async-signal-safe; the
        // termios value was set before the handler was installed.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, saved) };
    }
    // SAFETY: as above.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: descriptor 0 and the termios value read before.
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &raw const self.0) };
        crate::diag!("");
    }
}

fn stderr_is_a_terminal() -> bool {
    // SAFETY: isatty takes a descriptor number and dereferences nothing.
    unsafe { libc::isatty(2) == 1 }
}

fn build_context() -> Result<Context, JailError> {
    let env_settings = config::env_settings(&|name| std::env::var_os(name))?;
    let cwd = std::env::current_dir().map_err(|error| {
        JailError::new(
            records::ErrorCode::InvalidConfig,
            records::ErrorStage::Resolving,
            records::Remediation::Configuration,
            format!("the invocation directory cannot be read: {error}"),
        )
    })?;
    Ok(Context {
        platform: platform::current(),
        env_settings,
        cwd,
        home: std::env::var_os("HOME").map(std::path::PathBuf::from),
        env_lookup: Box::new(supervisor::env_bytes),
    })
}

fn fail(error: &JailError) -> ExitCode {
    crate::diag!("{error}");
    exit(error.exit_code())
}

/// The process status for a §6.4 exit code. Every code this binary computes
/// fits a byte; one that does not is this tool's own failure, so it is 1.
fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn print_json(value: &serde_json::Value) {
    let mut stdout = std::io::stdout().lock();
    let _ = serde_json::to_writer_pretty(&mut stdout, value);
    let _ = stdout.write_all(b"\n");
}

// ---------------------------------------------------------------------------
// version
// ---------------------------------------------------------------------------

/// The schema identifiers this build announces, by name, in the order the
/// text rendering prints them (§4: "the schema identifiers that `ukai
/// version --json` announces are constants tested against those files").
const SCHEMAS: [(&str, &str); 11] = [
    ("receipt", SCHEMA_RECEIPT),
    ("event", SCHEMA_EVENT),
    ("policy", SCHEMA_POLICY),
    ("policy_snapshot", SCHEMA_POLICY_SNAPSHOT),
    ("policy_file", SCHEMA_POLICY_FILE),
    ("gate", SCHEMA_GATE),
    ("control", SCHEMA_CONTROL),
    ("network", SCHEMA_NETWORK),
    ("learned_policy", records::SCHEMA_LEARNED_POLICY),
    ("doctor", SCHEMA_DOCTOR),
    // J13: `tail --summary --json`
    ("summary", crate::summary::SCHEMA_SUMMARY),
];

fn schema_identifiers() -> serde_json::Value {
    SCHEMAS
        .iter()
        .map(|(name, value)| ((*name).to_owned(), serde_json::Value::from(*value)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

// Build provenance (§16) and the doctor record's identifier
/// The identifier of the `doctor --json` record, whose schema is
/// `docs/specs/jail-v1/jail-doctor.schema.json` (§3.2: it is the host
/// manifest every conformance run records).
const SCHEMA_DOCTOR: &str = "ukai.jail.doctor/1";

/// The revision and dirty flag as build.rs validated them (it fails the
/// build on a malformed or contradictory pair, so an error here cannot
/// happen in a built binary; it would read as unknown).
fn build_claims() -> build_provenance::Claims {
    build_provenance::validate(
        option_env!("UKAI_BUILD_REVISION"),
        option_env!("UKAI_BUILD_DIRTY"),
    )
    .unwrap_or(build_provenance::Claims {
        revision: None,
        dirty: None,
    })
}

/// What built this binary (§16's "build provenance"), measured where it can
/// be (review F8): the compiler's `rustc -V`, the target, the opt-level and
/// debug assertions the code was actually compiled with, and the digest of
/// the build inputs (`build_provenance`). The revision and dirty flag are
/// the build environment's validated claims, null when it made none; the
/// inputs digest is what checks them.
fn build_json() -> serde_json::Value {
    let claims = build_claims();
    serde_json::json!({
        "revision": claims.revision,
        "dirty": claims.dirty,
        "rustc": env!("UKAI_BUILD_RUSTC"),
        "target": env!("UKAI_BUILD_TARGET"),
        "opt_level": env!("UKAI_BUILD_OPT_LEVEL"),
        "debug_assertions": cfg!(debug_assertions),
        "inputs": env!("UKAI_BUILD_INPUTS"),
    })
}

/// The `build` object as text lines, for `version` without `--json`.
fn print_build_text() {
    let claims = build_claims();
    let unknown = || "unknown".to_owned();
    println!("build {}", env!("UKAI_BUILD_RUSTC"));
    println!(
        "build target {} opt-level {} debug-assertions {}",
        env!("UKAI_BUILD_TARGET"),
        env!("UKAI_BUILD_OPT_LEVEL"),
        cfg!(debug_assertions)
    );
    println!(
        "build revision {} dirty {}",
        claims.revision.unwrap_or_else(unknown),
        claims.dirty.map_or_else(unknown, |dirty| dirty.to_string())
    );
    println!("build inputs {}", env!("UKAI_BUILD_INPUTS"));
}

fn platform_json(platform: &PlatformRecord) -> serde_json::Value {
    serde_json::json!({
        "os": platform.os.as_str(),
        "arch": platform.arch,
        "kernel": platform.kernel,
    })
}

// The running platform's closed set (§3.2)
/// The closed set this build observes: `linux-closed-v1` on Linux built for
/// an architecture the syscall tables cover; macos-closed-v1 on a macOS build
/// with the required SDK APIs. This is not an entitlement/live-run claim.
fn closed_set() -> Option<&'static str> {
    #[cfg(all(target_os = "macos", not(ukai_es_sdk_absent)))]
    return Some(platform::macos::observe::OBSERVATION_SET);
    #[cfg(not(all(target_os = "macos", not(ukai_es_sdk_absent))))]
    closed_set_for(cfg!(target_os = "linux"), std::env::consts::ARCH)
}

/// [`closed_set`] for a stated OS and architecture.
#[cfg(any(test, not(target_os = "macos"), ukai_es_sdk_absent))]
fn closed_set_for(linux: bool, arch: &str) -> Option<&'static str> {
    (linux && crate::platform::linux::seccomp::tables_cover(arch))
        .then(CoverageSummary::linux_closed_set)
}

fn version(context: &Context, args: &VersionArgs) -> ExitCode {
    let platform = supervisor::platform_record(context);
    if args.json {
        print_json(&serde_json::json!({
            "component": "ukai-jail",
            "version": env!("CARGO_PKG_VERSION"),
            "platform": platform_json(&platform),
            "schemas": schema_identifiers(),
            // J5-C: the announced wire identifiers are frozen (jail-v1 §13)
            "frozen": crate::records::SCHEMAS_FROZEN,
            "observation": { "closed_set": closed_set() },
            // J5-D
            "build": build_json(),
        }));
    } else {
        println!("ukai-jail {}", env!("CARGO_PKG_VERSION"));
        println!(
            "platform {} {} ({})",
            platform.os.as_str(),
            platform.arch,
            platform.kernel
        );
        println!("closed set {}", closed_set().unwrap_or("none"));
        for (name, value) in SCHEMAS {
            println!("schema {name} {value}");
        }
        if crate::records::SCHEMAS_FROZEN {
            println!("schemas frozen (milestone 1)");
        }
        // J5-D
        print_build_text();
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// explain
// ---------------------------------------------------------------------------

fn explain(context: &Context, args: &ExplainArgs) -> ExitCode {
    let report = match supervisor::explain(context, args) {
        Ok(report) => report,
        Err(error) => return fail(&error),
    };
    if args.json {
        match explain_json(&report) {
            Ok(value) => print_json(&value),
            Err(error) => return fail(&error),
        }
    } else {
        print_explain_text(&report);
    }
    ExitCode::SUCCESS
}

/// Removes every environment binding's value, leaving its name.
///
/// §13.2 and §12: receipts and traces carry environment names, never values,
/// and inspection output is held to the same rule. The digest is printed
/// beside the snapshot, so an operator can still check identity without the
/// values being pasted into a bug report.
fn redact_environment(snapshot: &mut serde_json::Value) {
    let Some(bindings) = snapshot
        .get_mut("environment")
        .and_then(|environment| environment.get_mut("bindings"))
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for binding in bindings.iter_mut() {
        if let Some(object) = binding.as_object_mut() {
            object.remove("value");
        }
    }
}

// Credential sources are private operational state (§12)
/// Removes every credential `source` from the snapshot's `launch` group,
/// leaving the profile's own names: `id`, `mode` and `dest`.
///
/// §12: "Source identity/paths and credential contents stay in private
/// operational state"; §14.1 holds inspection output to "without printing
/// values or user-specific paths". The digest printed beside the snapshot
/// still identifies the full policy, sources included.
fn redact_launch(snapshot: &mut serde_json::Value) {
    let Some(credentials) = snapshot
        .get_mut("launch")
        .and_then(|launch| launch.get_mut("credentials"))
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for credential in credentials.iter_mut() {
        if let Some(object) = credential.as_object_mut() {
            object.remove("source");
        }
    }
}

/// Renders `explain --json`.
fn explain_json(report: &ExplainReport) -> Result<serde_json::Value, JailError> {
    let mut snapshot = report.resolved.snapshot.to_canonical_value()?;
    redact_environment(&mut snapshot);
    redact_launch(&mut snapshot);
    let requirements: Vec<serde_json::Value> = report
        .resolved
        .requirements
        .iter()
        .map(|name| {
            let mut row = serde_json::json!({
                "name": name,
                // `explain` does not probe (§6.1), so every capability is
                // explicitly unmeasured rather than assumed available.
                "measurement": "unmeasured",
            });
            if let Some(reason) = crate::capability::build_unavailability(report.platform.os, *name)
            {
                row["status"] = "unavailable".into();
                row["reason_code"] = reason.into();
            }
            row
        })
        .collect();
    Ok(serde_json::json!({
        "component": "ukai-jail",
        "version": env!("CARGO_PKG_VERSION"),
        "probed": false,
        "platform": platform_json(&report.platform),
        "policy": {
            "name": report.resolved.policy_name,
            "digest": report.resolved.digest,
            // The snapshot with environment values removed; `environment_values`
            // says so rather than leaving a reader to infer it.
            "snapshot": snapshot,
            "environment_values": "omitted",
            "credential_sources": "omitted",
        },
        "requirements": requirements,
        "capabilities": {
            "measured": false,
            "note": "explain resolves and renders policy; it probes nothing and executes nothing",
        },
        "provenance": report.resolved.provenance,
        // J12 §3.3 step 6: the resolved program, the argv prefix the
        // operator's arguments follow and every derived root.
        "program": report.program.as_ref().map(|(program, roots)| program_json(program, roots)),
        // J14 §3.7: the terminal mode `run` would get here, and why.
        "terminal": terminal_json(&report.terminal),
    }))
}

/// J14: a terminal decision as `explain --json` prints it.
fn terminal_json(decision: &crate::terminal::Decision) -> serde_json::Value {
    match decision {
        crate::terminal::Decision::Attached { device } => serde_json::json!({
            "mode": "attached",
            "device": device,
            "reason": null,
        }),
        crate::terminal::Decision::Detached(reason) => serde_json::json!({
            "mode": "detached",
            "device": null,
            "reason": reason.map(crate::terminal::Detached::as_str),
        }),
    }
}

/// J14: a terminal decision as `explain` and `doctor` print it.
fn terminal_text(decision: &crate::terminal::Decision) -> String {
    match decision {
        crate::terminal::Decision::Attached { device } => format!(
            "terminal attached ({}): ^C and ^Z go to the command, not the jail; end the attempt \
             through the command or with kill -INT on the supervisor",
            records::escape_control(device)
        ),
        crate::terminal::Decision::Detached(Some(reason)) => {
            format!("terminal detached ({})", reason.as_str())
        }
        crate::terminal::Decision::Detached(None) => "terminal detached".to_owned(),
    }
}

/// J12: the resolved program as `explain --json` and the doctor text show
/// it.
fn program_json(
    program: &crate::program::Program,
    roots: &[crate::supervisor::from_path::DerivedRoot],
) -> serde_json::Value {
    serde_json::json!({
        "name": program.name,
        "path": program.program.path.to_string_lossy(),
        "format": program.format.as_str(),
        "interpreter": program
            .interpreter
            .as_ref()
            .map(|interpreter| interpreter.path.to_string_lossy()),
        "argv": program
            .argv_prefix()
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect::<Vec<_>>(),
        "roots": roots
            .iter()
            .map(|root| serde_json::json!({
                "path": root.path.to_string_lossy(),
                "status": if root.granted { "granted" } else { "covered" },
                "by": if root.granted { Some("program_resolution") } else { None },
                "covered_by": root.covered_by,
                // Review F6: a deny_read over it leaves the child nothing.
                "denied_by": root.denied_by,
            }))
            .collect::<Vec<_>>(),
    })
}

/// J12: the resolved program's text lines, shared by `explain` and
/// `doctor`; every path escaped (audit M1).
fn program_text(
    out: &mut String,
    program: &crate::program::Program,
    roots: &[crate::supervisor::from_path::DerivedRoot],
) {
    use std::fmt::Write as _;
    let escape = |path: &std::path::Path| records::escape_control(&path.to_string_lossy());
    let _ = writeln!(
        out,
        "program {} = {} format={}",
        records::escape_control(&program.name),
        escape(&program.program.path),
        program.format.as_str()
    );
    if let Some(interpreter) = &program.interpreter {
        let _ = writeln!(out, "program interpreter {}", escape(&interpreter.path));
    }
    let argv: Vec<String> = program
        .argv_prefix()
        .iter()
        .map(|word| records::escape_control(&String::from_utf8_lossy(word)))
        .collect();
    let _ = writeln!(out, "program argv {}", argv.join(" "));
    for root in roots {
        // Review F6: the grant or cover gives the child nothing under a
        // deny_read, and the program cannot be read inside.
        if let Some(by) = &root.denied_by {
            let _ = writeln!(
                out,
                "program read_only {} denied_by={} (the program cannot be read inside)",
                escape(&root.path),
                records::escape_control(by)
            );
            continue;
        }
        match (&root.covered_by, root.granted) {
            (_, true) => {
                let _ = writeln!(
                    out,
                    "program read_only {} by=program_resolution",
                    escape(&root.path)
                );
            }
            (Some(by), false) => {
                let _ = writeln!(
                    out,
                    "program read_only {} covered_by={} (already readable, not a new grant)",
                    escape(&root.path),
                    records::escape_control(by)
                );
            }
            (None, false) => {
                let _ = writeln!(out, "program read_only {} not_granted", escape(&root.path));
            }
        }
    }
}

// Security 2026-10-08 (audit M1): the text rendering is a pure function, so
// the escaping of untrusted strings is unit-testable; every field a workspace
// `ukai.toml` or a child-chosen name can carry goes through
// `records::escape_control` before it reaches the terminal.
fn print_explain_text(report: &ExplainReport) {
    print!("{}", explain_text(report));
}

fn explain_text(report: &ExplainReport) -> String {
    use std::fmt::Write as _;
    let snapshot = &report.resolved.snapshot;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "policy {}",
        records::escape_control(&report.resolved.policy_name)
    );
    let _ = writeln!(out, "profile {}", snapshot.profile.as_str());
    let _ = writeln!(out, "platform {}", snapshot.platform.as_str());
    if !snapshot.development.is_empty() {
        let _ = writeln!(out, "development {:?}", snapshot.development);
    }
    let _ = writeln!(out, "digest {}", report.resolved.digest);
    let _ = writeln!(
        out,
        "observation mode={} evidence={}",
        match snapshot.observation.mode {
            records::ObserveMode::On => "on",
            records::ObserveMode::Off => "off",
        },
        match snapshot.observation.evidence {
            records::EvidenceMode::Strict => "strict",
            records::EvidenceMode::BestEffort => "best-effort",
        }
    );
    let _ = writeln!(out, "network {}", snapshot.network.mode.as_str());
    // J14 §3.7: the terminal mode and the condition that decided it.
    let _ = writeln!(out, "{}", terminal_text(&report.terminal));
    for reference in &snapshot.filesystem.read_write {
        let _ = writeln!(
            out,
            "read_write {}",
            records::escape_control(&reference.to_display())
        );
    }
    for reference in &snapshot.filesystem.read_only {
        let _ = writeln!(
            out,
            "read_only {}",
            records::escape_control(&reference.to_display())
        );
    }
    if snapshot.filesystem.build_exec {
        let _ = writeln!(out, "build_exec scratch:build (private, disposable)");
    }
    for reference in &snapshot.filesystem.deny_read {
        let _ = writeln!(
            out,
            "deny_read {}",
            records::escape_control(&reference.to_display())
        );
    }
    let _ = writeln!(
        out,
        "protected_coverage {}",
        snapshot.filesystem.protected_coverage.as_str()
    );
    if !snapshot.filesystem.workspace_mode.is_in_place() {
        let _ = writeln!(
            out,
            "workspace_mode {}",
            snapshot.filesystem.workspace_mode.as_str()
        );
    }
    for key in crate::policy::LimitKey::ALL {
        if let Some(ceiling) = snapshot.limits.get(key) {
            let _ = writeln!(
                out,
                "limit {}={} required={}",
                key.as_str(),
                ceiling.value,
                ceiling.required
            );
        }
    }
    // The launch group by the profile's own names only
    if let Some(launch) = &snapshot.launch {
        let _ = writeln!(
            out,
            "launch state_var={} home_is_state={}",
            match &launch.state_var {
                Some(state_var) => records::escape_control(state_var),
                None => "none".to_owned(),
            },
            launch.home_is_state
        );
        for subdir in &launch.state_subdirs {
            let _ = writeln!(
                out,
                "launch state_subdir {}",
                records::escape_control(&subdir.to_display())
            );
        }
        if snapshot.development.agent_shell {
            let _ = writeln!(
                out,
                "agent shell: offline MCP tool, separate sandbox, writable private workspace"
            );
        }
        if snapshot.development.strict_proxy {
            let _ = writeln!(
                out,
                "native vault binding checks the first agent exec and live TCP socket ownership. Fork and subsequent exec denied."
            );
        } else if snapshot.development.strict_vault {
            let _ = writeln!(
                out,
                "native vault binding is the first agent exec via Unix peer audit token. Fork and subsequent exec denied."
            );
        } else if snapshot.platform == records::Os::Macos && !launch.credentials.is_empty() {
            let _ = writeln!(
                out,
                "native vault binding is attempt-wide, including descendants"
            );
        }
        for credential in &launch.credentials {
            let _ = writeln!(
                out,
                "launch credential {} mode={} dest={} source=omitted",
                records::escape_control(&credential.id),
                credential.mode.as_str(),
                records::escape_control(&credential.dest.to_display())
            );
        }
        // J14 §4: persistent state and what its release discards.
        if let Some(discard) = &launch.state_discard {
            let _ = writeln!(out, "launch state=persistent");
            for entry in discard {
                let _ = writeln!(
                    out,
                    "launch state_discard {}",
                    records::escape_control(&entry.to_display())
                );
            }
        }
    }
    // J12: `roots.cwd`, when the child does not start at the workspace root
    if !snapshot.roots.cwd.as_bytes().is_empty() {
        let _ = writeln!(
            out,
            "cwd workspace:{}",
            records::escape_control(&snapshot.roots.cwd.to_display())
        );
    }
    if let Some((program, roots)) = &report.program {
        program_text(&mut out, program, roots);
    }
    if let Some(outer) = &report.nested_in {
        let _ = writeln!(
            out,
            "workspace nested_in {} (a nested repository: the outer one's ukai.toml does not \
             apply; pass --workspace to choose it)",
            records::escape_control(&outer.to_string_lossy())
        );
    }
    for requirement in &report.resolved.requirements {
        if let Some(reason) =
            crate::capability::build_unavailability(report.platform.os, *requirement)
        {
            let _ = writeln!(
                out,
                "requirement {requirement} unavailable ({reason}; build-time)"
            );
        } else {
            let _ = writeln!(out, "requirement {requirement} unmeasured");
        }
    }
    let _ = writeln!(out, "capabilities unmeasured (explain does not probe)");
    out
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

fn capability_json(capability: &Capability) -> serde_json::Value {
    serde_json::to_value(capability).unwrap_or(serde_json::Value::Null)
}

fn doctor(context: &Context, args: &DoctorArgs) -> ExitCode {
    let report = match supervisor::doctor(context, args) {
        Ok(report) => report,
        Err(error) => return fail(&error),
    };
    if args.json {
        print_json(&doctor_json(&report));
    } else {
        print_doctor_text(&report);
        if args.fix {
            print!("{}", doctor_fix_text(&report));
        }
    }
    // §6.4: `doctor` uses 125 when the requested execution plan is unsupported
    // or unavailable, including macOS execution.
    if report.ready {
        ExitCode::SUCCESS
    } else {
        exit(125)
    }
}

fn doctor_json(report: &DoctorReport) -> serde_json::Value {
    let mut value = serde_json::json!({
        // J5-D: a versioned record (§3.2), with what built this binary
        "schema": SCHEMA_DOCTOR,
        "build": build_json(),
        "component": "ukai-jail",
        "version": env!("CARGO_PKG_VERSION"),
        "platform": platform_json(&report.platform),
        "requirements": report.requirements,
        "capabilities": report
            .capabilities
            .iter()
            .map(capability_json)
            .collect::<Vec<_>>(),
        "ready": report.ready,
        // §14.1 launch readiness, names and statuses only
        "launch": report.launch.as_ref().map(|launch| serde_json::json!({
            "name": launch.name,
            "support": launch.support,
            "support_reason": launch.support_reason,
            "resolution": launch.resolution,
            "credentials": launch
                .credentials
                .iter()
                .map(|check| serde_json::json!({
                    "id": check.id,
                    "mode": check.mode.as_str(),
                    "dest": check.dest,
                    "status": if check.available { "available" } else { "unavailable" },
                    "reason_code": check.reason_code,
                }))
                .collect::<Vec<_>>(),
        })),
    });
    // jail-launch-and-summary.md §8 item 5: a workspace no contained run
    // grants is reported, by reason code, not refused.
    if let Some(home) = &report.workspace
        && let Some(object) = value.as_object_mut()
    {
        object.insert(
            "workspace".to_owned(),
            serde_json::json!({
                "status": "unusable",
                "reason_code": home.why.kind.reason_code(),
            }),
        );
    }
    // J4 autoscope: what the supervisor scope step did for this `doctor`
    // (the `supervisor_scope` capability row carries its state too).
    #[cfg(target_os = "linux")]
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "supervisor_scope".to_owned(),
            crate::platform::linux::scope::details(),
        );
    }
    // The host manifest (§3.2) and the binaries (§14.1)
    if let Some(object) = value.as_object_mut() {
        object.insert("binaries".to_owned(), binaries_json());
        #[cfg(target_os = "linux")]
        object.insert("host".to_owned(), crate::platform::linux::host::manifest());
    }
    value
}

/// The binaries this `doctor` vouches for: itself, and on Linux the
/// bubblewrap the platform resolved. The resolution is made once per
/// process (`resolved_bwrap`), so the record names exactly the file every
/// probe and run executes, not a second lookup.
fn binaries_json() -> serde_json::Value {
    let mut binaries = serde_json::Map::new();
    binaries.insert(
        "ukai-jail".to_owned(),
        crate::platform::linux::host::own_binary(),
    );
    #[cfg(target_os = "linux")]
    binaries.insert(
        "bwrap".to_owned(),
        crate::platform::linux::host::bwrap_binary(
            crate::platform::linux::platform::resolved_bwrap().ok(),
        ),
    );
    serde_json::Value::Object(binaries)
}

// Security 2026-10-08 (audit M1): the launch-profile name and credential
// fields come from a workspace `launch.toml`, so they are escaped like every
// other text rendering; the pure helper is unit-testable.
fn print_doctor_text(report: &DoctorReport) {
    print!("{}", doctor_text(report));
}

fn doctor_text(report: &DoctorReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "platform {} {} ({})",
        report.platform.os.as_str(),
        report.platform.arch,
        report.platform.kernel
    );
    for capability in &report.capabilities {
        let _ = writeln!(out, "{}", capability_line(capability));
    }
    // §14.1 launch readiness, names and statuses only
    if let Some(launch) = &report.launch {
        let _ = writeln!(
            out,
            "launch {} {} reason={}",
            records::escape_control(&launch.name),
            launch.support,
            launch.support_reason
        );
        if report.platform.os == records::Os::Macos
            && report
                .requirements
                .contains(&crate::capability::Requirement::CredentialStaging)
        {
            let _ = writeln!(
                out,
                "native vault credentials are attempt-wide. Any child with proxy access and a placeholder can use them at permitted destinations. File credentials and executable restrictions are unsupported."
            );
        }
        for check in &launch.credentials {
            let _ = writeln!(
                out,
                "credential {} mode={} dest={} {} reason={}",
                records::escape_control(&check.id),
                check.mode.as_str(),
                records::escape_control(&check.dest.to_display()),
                if check.available {
                    "available"
                } else {
                    "unavailable"
                },
                check.reason_code
            );
            // J12 §3.4: how to provide a missing source
            if !check.available
                && let Some(hint) = launch.hints.get(&check.id)
            {
                let _ = writeln!(
                    out,
                    "credential {} hint: {}",
                    records::escape_control(&check.id),
                    records::escape_control(hint)
                );
            }
        }
        if !launch.one_of.is_empty() {
            let _ = writeln!(
                out,
                "credentials one_of {}: the first present is staged, the rest skipped",
                launch
                    .one_of
                    .iter()
                    .map(|id| records::escape_control(id))
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        // J12 §3.1: a profile named like a verb is reachable only through
        // `run --launch`.
        if launch.shadowed_by_verb {
            let _ = writeln!(
                out,
                "launch {name} shadowed: `ukai-jail {name}` runs the built-in verb; use \
                 `ukai-jail run --launch {name}`",
                name = records::escape_control(&launch.name)
            );
        }
        // J12 §3.7: the support claim is headless
        let _ = writeln!(
            out,
            "launch {} interactive_sessions unrecorded (no recorded interactive run; headless \
             runs such as `-p` are the claim)",
            records::escape_control(&launch.name)
        );
        if let Some((program, roots)) = &launch.program {
            program_text(&mut out, program, roots);
            if report.platform.os != records::Os::Macos
                && let Some(interpreter) = &program.interpreter
            {
                let _ = writeln!(
                    out,
                    "program binding: a credential bound to `@program` is bound to the \
                     interpreter {}, so any script it runs could present it",
                    records::escape_control(&interpreter.path.to_string_lossy())
                );
            }
        }
        if let Some(note) = &launch.worktree {
            let _ = writeln!(out, "workspace {note}");
        }
        if let Some(outer) = &launch.nested_in {
            let _ = writeln!(
                out,
                "workspace nested_in {} (a nested repository: the outer one's ukai.toml does \
                 not apply; pass --workspace to choose it)",
                records::escape_control(&outer.to_string_lossy())
            );
        }
    }
    // jail-launch-and-summary.md §8 item 5: reported, not refused; it does
    // not change `ready`.
    if let Some(home) = &report.workspace {
        let _ = writeln!(out, "{}", home.doctor_line(report.launch.is_some()));
    }
    // J14 §5: whether a run here attaches its terminal, which barrier stops
    // TIOCSTI, and the launch profile's persistent state (text only; the
    // doctor record is unchanged). A platform that executes nothing has no
    // terminal mode to report.
    if report.platform.os == records::Os::Linux {
        let _ = writeln!(out, "{}", terminal_text(&report.terminal));
        match report.legacy_tiocsti.as_deref() {
            Some("0") => {
                let _ = writeln!(
                    out,
                    "terminal legacy_tiocsti=0: the kernel refuses TIOCSTI as well as the filter"
                );
            }
            Some("1") => {
                let _ = writeln!(
                    out,
                    "terminal legacy_tiocsti=1: the filter's EPERM is the only barrier to TIOCSTI"
                );
            }
            _ => {
                let _ = writeln!(out, "terminal legacy_tiocsti unmeasured");
            }
        }
    }
    // J16 (jail-macos.md §4.10): the macOS host facts `doctor` measured —
    // the ES entitlement, the sandbox-exec profile compile, the loopback
    // binds and the boot sysctls. Each names the probe row it came from;
    // a probe that did not answer names its reason.
    if report.platform.os == records::Os::Macos {
        let _ = writeln!(
            out,
            "native macOS preview: the supervisor and guardian clean up descendants. If both stop, processes can survive."
        );
        let find = |name: &str| {
            report
                .capabilities
                .iter()
                .find(|capability| capability.name == name)
        };
        let line = |capability: Option<&Capability>, label: &str| match capability {
            Some(capability) => format!(
                "macos_{label} status={} reason={}{}",
                capability.status.as_str(),
                capability.reason_code.as_deref().unwrap_or("unmeasured"),
                capability
                    .evidence_ref
                    .as_deref()
                    .map(|evidence| format!(" evidence={}", records::escape_control(evidence)))
                    .unwrap_or_default()
            ),
            None => format!("macos_{label} unmeasured"),
        };
        for name in [
            "es_descendants",
            "es_notify",
            "seatbelt_profile",
            "loopback_bind",
        ] {
            let _ = writeln!(out, "{}", line(find(name), name));
        }
        let _ = writeln!(out, "{}", line(find("bootsessionuuid"), "bootsessionuuid"));
        let _ = writeln!(out, "{}", line(find("maxprocperuid"), "maxprocperuid"));
    }
    if let Some(state) = &report.persistent_state {
        let _ = writeln!(
            out,
            "{}",
            doctor_state_line(state.as_ref().map(Option::as_ref))
        );
    }
    let _ = writeln!(out, "ready {}", report.ready);
    out
}

/// Guided, copy-pasteable host remediation printed by `doctor --fix`.
/// Never modifies the host; matches the exact probe reasons reported above.
fn doctor_fix_text(report: &DoctorReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let missing_credentials: Vec<_> = report
        .launch
        .as_ref()
        .map(|launch| {
            launch
                .credentials
                .iter()
                .filter(|check| !check.available)
                .map(|check| (&check.id, launch.hints.get(&check.id)))
                .collect()
        })
        .unwrap_or_default();

    if report.ready && missing_credentials.is_empty() {
        let _ = writeln!(out, "\nremediation: host is ready; no action needed");
        return out;
    }

    let _ = writeln!(
        out,
        "\nremediation (dry-run guidance; run commands yourself):"
    );
    for (id, hint) in &missing_credentials {
        let escaped_id = records::escape_control(id);
        match hint {
            Some(hint) => {
                let _ = writeln!(
                    out,
                    "- credential `{escaped_id}`: {}",
                    records::escape_control(hint)
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "- credential `{escaped_id}`: store it with `ukai-jail credential set {escaped_id}`"
                );
            }
        }
    }

    if report.platform.os == records::Os::Macos {
        let _ = writeln!(
            out,
            "- Native execution requires macOS 27 or later and a Ukai build signed with the Endpoint Security entitlement."
        );
        let _ = writeln!(
            out,
            "- Use vault-only profiles with managed scratch and proxy networking. Native macOS cannot enforce per-executable credential restrictions or file credentials."
        );
        let _ = writeln!(
            out,
            "- To inspect a separately installed Linux guest, use `ukai doctor --vm` and select it explicitly with `ukai run --vm`."
        );
        return out;
    }

    let has_reason = |needle: &str| {
        report
            .capabilities
            .iter()
            .filter(|cap| !cap.satisfies())
            .any(|cap| cap.reason_code.as_deref() == Some(needle))
    };
    let has_reason_prefix = |prefix: &str| {
        report
            .capabilities
            .iter()
            .filter(|cap| !cap.satisfies())
            .any(|cap| {
                cap.reason_code
                    .as_deref()
                    .is_some_and(|code| code.starts_with(prefix))
            })
    };
    let has_unavailable_cap = |name: &str| {
        report
            .capabilities
            .iter()
            .any(|cap| !cap.satisfies() && cap.name == name)
    };
    let has_unavailable_prefix = |prefix: &str| {
        report
            .capabilities
            .iter()
            .any(|cap| !cap.satisfies() && cap.name.starts_with(prefix))
    };

    let mut printed = false;

    if has_reason_prefix("vm:not-measured:") {
        printed = true;
        let _ = writeln!(
            out,
            "- VM guest image: the installed guest image has not been measured for this build's \
             requirements. Update or rebuild the VM image to match this ukai-jail version."
        );
    }

    if has_reason("bwrap_too_old") || has_reason("backend_unavailable") {
        printed = true;
        let _ = writeln!(
            out,
            "- bubblewrap >= 0.10.0 required for descriptor-pinned `--bind-fd` mounts \
             (Ubuntu 24.04 ships 0.9.0; do not downgrade security):"
        );
        let _ = writeln!(
            out,
            "    sudo apt-get update && sudo apt-get install -y meson ninja-build pkg-config libcap-dev gcc"
        );
        let _ = writeln!(
            out,
            "    curl -fsSL https://github.com/containers/bubblewrap/releases/download/v0.11.1/bubblewrap-0.11.1.tar.xz | tar -xJ"
        );
        let _ = writeln!(
            out,
            "    cd bubblewrap-0.11.1 && meson setup _build --prefix=/usr/local && ninja -C _build && sudo ninja -C _build install"
        );
        let _ = writeln!(
            out,
            "  Then authorize ONLY `/usr/local/bin/bwrap` under Ubuntu 24.04+ AppArmor \
             (never globally disable `kernel.apparmor_restrict_unprivileged_userns`):"
        );
        let _ = writeln!(out, "sudo tee /etc/apparmor.d/ukai-bwrap <<'EOF'");
        let _ = writeln!(out, "abi <abi/4.0>,");
        let _ = writeln!(out, "include <tunables/global>");
        let _ = writeln!(
            out,
            "profile ukai-bwrap /usr/local/bin/bwrap flags=(unconfined) {{"
        );
        let _ = writeln!(out, "  userns,");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "EOF");
        let _ = writeln!(out, "sudo apparmor_parser -r /etc/apparmor.d/ukai-bwrap");
    } else if has_unavailable_cap("filesystem_containment")
        || has_unavailable_cap("network_none")
        || has_unavailable_cap("tree_termination")
    {
        printed = true;
        let _ = writeln!(
            out,
            "- unprivileged user namespaces / AppArmor (Ubuntu 24.04+ blocks unprivileged userns \
             unless the bwrap binary has a narrow profile):"
        );
        let _ = writeln!(out, "BWRAP=$(command -v bwrap)");
        let _ = writeln!(out, "sudo tee /etc/apparmor.d/ukai-bwrap <<EOF");
        let _ = writeln!(out, "abi <abi/4.0>,");
        let _ = writeln!(out, "include <tunables/global>");
        let _ = writeln!(out, "profile ukai-bwrap $BWRAP flags=(unconfined) {{");
        let _ = writeln!(out, "  userns,");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "EOF");
        let _ = writeln!(out, "sudo apparmor_parser -r /etc/apparmor.d/ukai-bwrap");
        let _ = writeln!(
            out,
            "  On Debian or hardened kernels, also ensure `sysctl kernel.unprivileged_userns_clone` is 1."
        );
    }

    if has_reason("no_linger")
        || has_reason("cgroup_unavailable")
        || has_reason("cgroup_probe_failed")
        || has_unavailable_cap("execution_boundary")
        || has_unavailable_prefix("limit:")
    {
        printed = true;
        let _ = writeln!(
            out,
            "- delegated cgroup v2 scope (needed for memory/pids/cpu limits):"
        );
        let _ = writeln!(out, "    sudo loginctl enable-linger \"$USER\"");
        let _ = writeln!(
            out,
            "  Verify delegated controllers with: systemd-run --user --scope -p Delegate=yes true"
        );
    }

    if has_reason("overlayfs_unavailable") || has_unavailable_cap("workspace_isolation") {
        printed = true;
        let _ = writeln!(
            out,
            "- isolated workspace mode (`--isolate`): requires Linux >= 5.11 unprivileged overlayfs \
             and bubblewrap >= 0.10.0 on a local filesystem (tmpfs/ext4/xfs/btrfs)."
        );
        let _ = writeln!(
            out,
            "  Verify your kernel supports userns overlay mounts (`uname -r`) and ensure your data \
             directory (`UKAI_DATA_DIR`) is on a filesystem supporting overlayfs upperdir."
        );
    }

    if has_reason("ptrace_denied") || has_unavailable_cap("closed_set_observation") {
        printed = true;
        let _ = writeln!(
            out,
            "- syscall tracing (`--trace` / `--observe on`): default chokepoint mode needs no ptrace."
        );
        let _ = writeln!(
            out,
            "  To enable `--trace`, ensure `sysctl kernel.yama.ptrace_scope` is 0 or 1 \
             (values 2 and 3 block descendant tracing)."
        );
    }

    printed |= !missing_credentials.is_empty();

    if !printed {
        let _ = writeln!(
            out,
            "- inspect the unavailable capability reason codes above and re-run `ukai-jail doctor`"
        );
    }

    out
}

/// J14: the launch profile's persistent state for this workspace, as
/// `doctor` reports it: present, generation, held, quarantined; or why it
/// is unusable, which a `run` would refuse with.
fn doctor_state_line(state: Result<Option<&crate::persistent::Listed>, &JailError>) -> String {
    let state = match state {
        Ok(Some(state)) => state,
        Ok(None) => return "state persistent: none yet for this workspace".to_owned(),
        Err(error) => {
            return format!(
                "state persistent: unusable ({}): {}",
                error.code.as_str(),
                records::escape_control(&error.message)
            );
        }
    };
    match &state.record {
        Ok(record) => format!(
            "state persistent: present, generation {}, {}{}{}",
            record.generation,
            match &state.leased {
                Ok(true) => "held now".to_owned(),
                Ok(false) => "not held".to_owned(),
                Err(why) => format!("lease unreadable: {}", records::escape_control(why)),
            },
            if record
                .holder
                .as_ref()
                .is_some_and(|holder| !holder.released)
                && state.leased == Ok(false)
            {
                ", NOT released (run ukai-jail gc)"
            } else {
                ""
            },
            if record.quarantine.is_some() {
                ", QUARANTINED (ukai-jail state show)"
            } else {
                ""
            }
        ),
        Err(why) => format!(
            "state persistent: present, record unreadable: {}",
            records::escape_control(why)
        ),
    }
}

// ---------------------------------------------------------------------------
// gc
// ---------------------------------------------------------------------------

fn gc(context: &Context, args: &GcArgs) -> ExitCode {
    // J4-G: the report of `gc::gc`, whose shape adds the reconciliation
    // fields (owner, cgroup, scratch, recorded), the S7 budget and the S9
    // seams to J3's.
    let report = match crate::gc::gc(context, args) {
        Ok(report) => report,
        // §6.4: `gc` uses 1 for failed cleanup or state access, whatever the
        // underlying code's usual mapping would be.
        Err(error) => {
            crate::diag!("{error}");
            return ExitCode::from(1);
        }
    };
    if args.json {
        print_json(&gc_json(&report));
    } else {
        print!("{}", gc_text(&report));
    }
    // §6.4 — a cleanup that stopped again exits 1, after the
    // report is printed (J3 review L1).
    if !report.incomplete.is_empty() {
        crate::diag!(
            "ukai-jail: cleanup did not complete for: {}",
            report.incomplete.join(", ")
        );
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

// J5-D: the text rendering as a function, so its keys are unit-tested
/// Renders `gc`'s text report, one line per fact.
fn gc_text(report: &crate::gc::Report) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for entry in &report.entries {
        // Security 2026-10-08 (audit M1): the attempt id and the path-like
        // fields are child-chosen or observed on disk, so they are escaped
        // before reaching the terminal; `action` and `reason` are this
        // crate's own spellings.
        let attempt_id = records::escape_control(&entry.attempt_id);
        let _ = writeln!(out, "{} {} {}", attempt_id, entry.action, entry.reason);
        if let Some(proxy_dir) = &entry.proxy_dir {
            let _ = writeln!(
                out,
                "{} proxy_dir {}",
                attempt_id,
                records::escape_control(proxy_dir)
            );
        }
        for (key, value) in [
            ("owner", &entry.owner),
            // J5-D: the portable name of what became of the execution
            // boundary (on Linux, the recorded cgroup leaf).
            ("execution_boundary", &entry.cgroup),
            ("scratch", &entry.scratch),
        ] {
            if let Some(value) = value {
                let _ = writeln!(
                    out,
                    "{} {key} {}",
                    attempt_id,
                    records::escape_control(value)
                );
            }
        }
        for action in &entry.recorded {
            let _ = writeln!(out, "{} recorded {action}", attempt_id);
        }
        for name in &entry.leftover_temp_files {
            let _ = writeln!(
                out,
                "{} leftover_temp_file {}",
                attempt_id,
                records::escape_control(name)
            );
        }
        if let Some(temp_files) = &entry.temp_files {
            let _ = writeln!(
                out,
                "{} temp_files {}",
                attempt_id,
                records::escape_control(temp_files)
            );
        }
        // jail-v1 §13.3: the receipt note gc appended, or why not
        if let Some(journal) = &entry.journal {
            let _ = writeln!(
                out,
                "{} journal {}",
                attempt_id,
                records::escape_control(journal)
            );
        }
        // J14 §4.9: what became of the persistent state the attempt held
        if let Some(persistent) = &entry.persistent_state {
            let _ = writeln!(
                out,
                "{} persistent_state {}",
                attempt_id,
                records::escape_control(persistent)
            );
        }
    }
    // J14 §4.9: a `state rm` that stopped, finished
    for removal in &report.state_removals {
        let _ = writeln!(out, "state_removal {}", records::escape_control(removal));
    }
    let _ = writeln!(out, "scanned {}", report.entries.len());
    // S7, S9
    let _ = writeln!(
        out,
        "entries {} of {}{}",
        report.budget.charged,
        report.budget.max_entries,
        if report.budget.listing_complete {
            ""
        } else {
            " (listing incomplete)"
        }
    );
    for (name, value) in &report.test_seams {
        let _ = writeln!(out, "test_seam {name}={value}");
    }
    out
}

fn gc_json(report: &crate::gc::Report) -> serde_json::Value {
    serde_json::json!({
        "component": "ukai-jail",
        "dry_run": report.dry_run,
        "entries": report
            .entries
            .iter()
            .map(|entry| serde_json::json!({
                "attempt_id": entry.attempt_id,
                "action": entry.action,
                "reason": entry.reason,
                "proxy_dir": entry.proxy_dir,
                "owner": entry.owner,
                // J5-D: portable key; the value is the platform's report
                "execution_boundary": entry.cgroup,
                "scratch": entry.scratch,
                "recorded": entry.recorded,
                // J4 W2-S: leftover `.tmp` files a crash left (§7)
                "leftover_temp_files": entry.leftover_temp_files,
                "temp_files": entry.temp_files,
                // jail-v1 §13.3: the receipt note gc appended, or why not
                "journal": entry.journal,
                // J14 §4.9: what became of the persistent state it held
                "persistent_state": entry.persistent_state,
            }))
            .collect::<Vec<_>>(),
        // S7 and S9
        "budget": {
            "max_entries": report.budget.max_entries,
            "charged": report.budget.charged,
            "exhausted": report.budget.exhausted,
            "listing_complete": report.budget.listing_complete,
        },
        "test_seams": report.test_seams,
        // J14 §4.9: a `state rm` that stopped, finished
        "state_removals": report.state_removals,
    })
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

fn run(context: &Context, args: &RunArgs, channels: supervisor::OperatorChannels) -> ExitCode {
    // J5-B1: X05.3 — this binary's stdout is the target's (§8.3).
    supervisor::release_stdout_after_prepare();
    let report = supervisor::run_with_channels(context, args, channels);
    // §6.1: `--label-only` prints the proposed execution label and describes
    // each capability; it executes nothing and copies no credential.
    if let Some(label) = &report.label {
        // Security 2026-10-08 (audit M1): the label carries child-chosen
        // names (target path, profile), so it is escaped like every other
        // text rendering.
        println!("{}", records::escape_control(label));
    }
    for capability in &report.capabilities {
        println!("{}", capability_line(capability));
    }
    if let Some(error) = &report.error {
        crate::diag!("{error}");
    }
    // J4 W3, P5: every error no durable receipt carries reaches stderr.
    for error in &report.unrecorded {
        crate::diag!("{error}");
    }
    // I05: evidence health is a separate fact from the attempt's outcome, so a
    // trace failure gets its own diagnostic line rather than replacing one.
    if let Some(error) = &report.trace_error {
        crate::diag!("{error}");
    }
    // J4-G: control messages the consumer never took are reported, never
    // waited on (§13.3); the count comes from `RunReport.control_dropped`.
    if report.control_dropped > 0 {
        crate::diag!(
            "ukai-jail: {} control message(s) were dropped: the --control-fd consumer did not \
             read them",
            report.control_dropped
        );
    }
    if let Some(path) = &report.receipt_path
        && report.receipt.is_some()
        && !(args.quiet || report.quiet)
        && stderr_is_a_terminal()
    {
        // §8.3: the child's stderr is inherited without capture. Writing the
        // supervisor's own diagnostic into it would make the stream differ
        // from direct execution (X05), so the summary and the receipt line go
        // out only when a terminal is watching, where no byte comparison is
        // being made. J13: the summary is computed from the final receipt and
        // journal on disk alone, as `tail --summary` computes it, so the two
        // print the same lines; the receipt line stays last. The exit code
        // never depends on it. J18 (jail-macos.md §6): a `--vm` attempt's
        // summary carries its guest facts and its transport line itself, so
        // `tail --summary` prints the same lines.
        print_summary(path);
    }
    exit(report.exit_code)
}

/// J13: the end-of-run summary of the attempt whose canonical receipt is
/// `receipt`, then the receipt line. A summary that cannot be computed is
/// said so in one line; the receipt line still prints.
fn print_summary(receipt: &std::path::Path) {
    let lines = receipt
        .parent()
        .ok_or_else(|| "the receipt has no attempt directory".to_owned())
        .and_then(crate::summary::summarize_attempt);
    match lines {
        Ok(summary) => {
            for line in summary.terminal(receipt) {
                crate::diag!("{line}");
            }
            if summary.overlay.is_none()
                && let Some(host) = crate::summary::first_denied_host(&summary)
            {
                crate::diag!(
                    "ukai-jail: next: allow blocked host with `ukai-jail allow host {host}`"
                );
            }
        }
        Err(error) => {
            crate::diag!("ukai-jail: summary unavailable: {error}");
            crate::diag!("ukai-jail: receipt {}", receipt.display());
        }
    }
}

/// One capability as `doctor` and `run --label-only` print it.
fn capability_line(capability: &Capability) -> String {
    format!(
        "capability {} {} scope={} reason={}",
        capability.name,
        capability.status.as_str(),
        capability.scope.as_str(),
        capability.reason_code.as_deref().unwrap_or("none")
    )
}

// ---------------------------------------------------------------------------
// tail
// ---------------------------------------------------------------------------

fn tail(context: &Context, args: &TailArgs) -> ExitCode {
    if args.summary {
        return tail_summary(context, args);
    }
    let result = crate::state::data_dir(&context.env_settings, context.home.as_deref())
        .map_err(|error| error.message)
        .and_then(|data| crate::journal::attempt_path(&data, args.attempt.as_deref()))
        .and_then(|attempt| {
            crate::journal::tail(
                &attempt,
                args.follow,
                args.json,
                args.since.as_deref(),
                &mut std::io::stdout().lock(),
            )
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            crate::diag!("tail: {error}");
            ExitCode::from(2)
        }
    }
}

/// `tail --summary [--json]` (J13, §4.5): the summary of a recorded attempt
/// on stdout, from its receipt and journal alone, through the same function
/// as the live run. 0 when it printed one, 1 when the attempt cannot be read;
/// never the agent's exit code.
fn tail_summary(context: &Context, args: &TailArgs) -> ExitCode {
    let result = crate::state::data_dir(&context.env_settings, context.home.as_deref())
        .map_err(|error| error.message)
        .and_then(|data| crate::journal::attempt_path(&data, args.attempt.as_deref()))
        .and_then(|attempt| {
            crate::summary::summarize_attempt(&attempt).map(|summary| (attempt, summary))
        });
    let (attempt, summary) = match result {
        Ok(found) => found,
        Err(error) => {
            crate::diag!("tail: {error}");
            return ExitCode::from(1);
        }
    };
    let mut stdout = std::io::stdout().lock();
    let written = if args.json {
        writeln!(stdout, "{}", crate::summary::json_text(&summary.to_json()))
    } else {
        summary
            .terminal(&crate::summary::receipt_path(&attempt))
            .iter()
            .try_for_each(|line| writeln!(stdout, "{line}"))
    };
    match written.and_then(|()| stdout.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            drop(stdout);
            crate::diag!("tail: the output: {error}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// internal subcommands
// ---------------------------------------------------------------------------

/// The hidden subcommands the Linux platform reaches by re-executing this
/// binary: the inside launcher (`__launch`, jail-v1 §8.1 step 3), the doctor
/// probes' inside helper (`__probe-inside`, §14.1) and the seccomp table
/// printer kept as conformance evidence (`__seccomp-table`, §9.2). They take
/// no policy input and grant nothing the caller lacks; `None` means an
/// ordinary invocation that clap parses.
fn internal_subcommand() -> Option<ExitCode> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let first = args.get(1)?;
    match first.to_str()? {
        #[cfg(target_os = "macos")]
        "__guardian" => Some(platform::macos::guardian::guardian_main(&args[2..])),
        #[cfg(target_os = "macos")]
        "__launch-macos" => platform::macos::launcher::launch_main(&args[2..]),
        #[cfg(target_os = "linux")]
        "__watch" => crate::platform::linux::watch::watcher_main(&args[2..]),
        #[cfg(target_os = "linux")]
        "__backend" => crate::platform::linux::watch::bootstrap_main(&args[2..]),
        #[cfg(target_os = "linux")]
        "__launch" => crate::platform::linux::launch::launch_main(&args[2..]),
        #[cfg(target_os = "linux")]
        "__probe-inside" => crate::platform::linux::probe::probe_inside_main(&args[2..]),
        // The table describes a Linux ABI, so the subcommand that prints it
        // exists only where that ABI does.
        #[cfg(target_os = "linux")]
        "__seccomp-table" => {
            use crate::platform::linux::seccomp;
            // The agent tables beside the tool one
            let table = match args.get(2).and_then(|arg| arg.to_str()) {
                None | Some("tool") => seccomp::tool_baseline_table(),
                Some("agent") => {
                    seccomp::agent_baseline_table(seccomp::AgentVariant::UnprivilegedInner)
                }
                Some("agent-namespace") => {
                    seccomp::agent_baseline_table(seccomp::AgentVariant::NamespaceInner)
                }
                Some("terminal") => seccomp::terminal_filter_table(),
                Some(_) => return Some(ExitCode::from(2)),
            };
            print!("{table}");
            Some(ExitCode::SUCCESS)
        }
        // The in-namespace loopback bridge (jail-v1 §10)
        #[cfg(target_os = "linux")]
        "__bridge" => crate::platform::linux::bridge::bridge_main(&args[2..]),
        _ => None,
    }
}

// Unit tests of the renderings this binary owns
#[cfg(test)]
mod tests {
    use super::*;

    fn gc_report(boundary: Option<&str>) -> crate::gc::Report {
        crate::gc::Report {
            entries: vec![crate::gc::Entry {
                attempt_id: "att_00000000-0000-4000-8000-000000000001".to_owned(),
                action: "retained".to_owned(),
                reason: "a reason".to_owned(),
                cgroup: boundary.map(str::to_owned),
                ..crate::gc::Entry::default()
            }],
            dry_run: true,
            incomplete: Vec::new(),
            budget: crate::gc::Budget {
                max_entries: 10,
                charged: 1,
                exhausted: false,
                listing_complete: true,
            },
            test_seams: std::collections::BTreeMap::new(),
            state_removals: Vec::new(),
        }
    }

    /// Decision 2026-09-24: gc names what became of the execution boundary
    /// in portable terms, in both renderings; a Linux cgroup is the value's
    /// business, not the key's.
    #[test]
    fn gc_names_the_execution_boundary_in_both_renderings() {
        let report = gc_report(Some("removed"));
        let json = gc_json(&report);
        let entry = json["entries"][0].as_object().expect("an entry");
        assert_eq!(entry["execution_boundary"], "removed", "{json:#}");
        assert!(!entry.contains_key("cgroup"), "{json:#}");

        let text = gc_text(&report);
        assert!(
            text.lines().any(|line| line
                == "att_00000000-0000-4000-8000-000000000001 execution_boundary removed"),
            "{text}"
        );
        assert!(!text.contains(" cgroup "), "{text}");

        // Absent is rendered as null in JSON and as no line in text.
        let report = gc_report(None);
        assert_eq!(
            gc_json(&report)["entries"][0]["execution_boundary"],
            serde_json::Value::Null
        );
        assert!(!gc_text(&report).contains("execution_boundary"));
    }

    // Security 2026-10-08 (audit M1): a resolved policy carrying a hostile
    // workspace `ukai.toml` string must never render raw terminal control
    // bytes. `minimal_resolved` mirrors `supervisor`'s own test helper.
    fn m1_resolved() -> crate::policy::Resolved {
        let profile = crate::policy::ProfileName::Tool;
        let baseline = crate::profiles::baseline(profile, records::Os::Macos, &|_| None);
        let inputs = crate::policy::ResolveInputs {
            platform: records::Os::Macos,
            base_profile: profile,
            policy_name: profile.as_str().to_owned(),
            baseline,
            workspace: b"/work".to_vec(),
            scratch: crate::policy::ScratchRoot::Managed,
            vendor_state: None,
            operator_home: None,
            translation_prefixes: Vec::new(),
            layers: Vec::new(),
        };
        crate::policy::resolve(&inputs).expect("resolves")
    }

    fn m1_explain(mut resolved: crate::policy::Resolved) -> ExplainReport {
        resolved
            .snapshot
            .filesystem
            .deny_read
            .push(crate::policy::PathRef::host(
                records::NativeString::from_bytes("sec\u{1b}]52;c;SGVsbG8=\u{7}ret")
                    .expect("valid"),
            ));
        ExplainReport {
            resolved,
            platform: m1_platform(),
            program: None,
            nested_in: None,
            terminal: crate::terminal::Decision::Detached(None),
        }
    }

    fn m1_platform() -> PlatformRecord {
        PlatformRecord {
            os: records::Os::Macos,
            arch: std::env::consts::ARCH.to_owned(),
            kernel: "test".to_owned(),
        }
    }

    /// J14 §3.7: `explain` and `doctor` show the terminal decision with the
    /// condition that decided it; a device name is escaped like every other
    /// host-chosen string in text, and kept as it is in JSON.
    #[test]
    fn the_terminal_decision_is_shown_with_its_reason() {
        use crate::terminal::{Decision, Detached};
        let attached = Decision::Attached {
            device: "/dev/pts/\u{1b}3".to_owned(),
        };
        let text = terminal_text(&attached);
        assert!(
            text.starts_with(
                "terminal attached (/dev/pts/<U+001B>3): ^C and ^Z go to the command, not the jail"
            ),
            "{text}"
        );
        assert_eq!(
            terminal_json(&attached),
            serde_json::json!({"mode": "attached", "device": "/dev/pts/\u{1b}3", "reason": null})
        );
        for reason in [
            Detached::NotATerminal,
            Detached::NotControlling,
            Detached::Background,
            Detached::NotPty,
        ] {
            let decision = Decision::Detached(Some(reason));
            assert_eq!(
                terminal_text(&decision),
                format!("terminal detached ({})", reason.as_str())
            );
            assert_eq!(
                terminal_json(&decision),
                serde_json::json!({"mode": "detached", "device": null, "reason": reason.as_str()})
            );
        }
        assert_eq!(
            terminal_text(&Decision::Detached(None)),
            "terminal detached"
        );
        assert_eq!(
            terminal_json(&Decision::Detached(None))["reason"],
            serde_json::Value::Null
        );
    }

    /// J14 §5: `doctor` reports the launch profile's state for this
    /// workspace: none yet, or present with its generation, whether it is
    /// held now, an unreleased holder and a quarantine.
    #[test]
    fn doctor_says_what_the_persistent_state_is() {
        use crate::persistent::{Holder, Identity, Listed, Quarantine, Record};
        assert_eq!(
            doctor_state_line(Ok(None)),
            "state persistent: none yet for this workspace"
        );
        let unsafe_path = JailError::new(
            records::ErrorCode::UnsafeStatePath,
            records::ErrorStage::Preparing,
            records::Remediation::HostSetup,
            "/d/state/keeper/k: is a symbolic link\u{1b}",
        );
        assert_eq!(
            doctor_state_line(Err(&unsafe_path)),
            "state persistent: unusable (unsafe_state_path): /d/state/keeper/k: is a symbolic \
             link<U+001B>"
        );
        let record = |released: bool, quarantined: bool| Record {
            schema: "ukai.jail.persistent-state/1".to_owned(),
            state_id: "st_x".to_owned(),
            launch: "keeper".to_owned(),
            workspace: records::NativeString::from_bytes(b"/w".to_vec()).unwrap(),
            workspace_identity: Identity((1, 2)),
            created_at: "2026-10-19T00:00:00Z".to_owned(),
            generation: 4,
            last_release: None,
            holder: Some(Holder {
                attempt: "att_x".to_owned(),
                released,
            }),
            quarantine: quarantined.then(|| Quarantine {
                reason: "credential_persisted".to_owned(),
                attempt: "att_x".to_owned(),
                at: "2026-10-19T00:00:00Z".to_owned(),
                files: Vec::new(),
                files_omitted: 0,
            }),
            log: Vec::new(),
        };
        let listed = |record: Result<Record, String>, leased: Result<bool, String>| Listed {
            launch: "keeper".to_owned(),
            key: "k".to_owned(),
            record,
            size: Some(0),
            leased,
            removing: false,
        };
        for (state, line) in [
            (
                listed(Ok(record(true, false)), Ok(false)),
                "state persistent: present, generation 4, not held",
            ),
            (
                listed(Ok(record(false, false)), Ok(true)),
                "state persistent: present, generation 4, held now",
            ),
            (
                listed(Ok(record(false, false)), Ok(false)),
                "state persistent: present, generation 4, not held, NOT released (run ukai-jail gc)",
            ),
            (
                listed(Ok(record(true, true)), Ok(false)),
                "state persistent: present, generation 4, not held, QUARANTINED (ukai-jail state \
                 show)",
            ),
            (
                listed(Ok(record(false, false)), Err("lease\u{1b}".to_owned())),
                "state persistent: present, generation 4, lease unreadable: lease<U+001B>",
            ),
            (
                listed(Err("bad\u{1b}".to_owned()), Ok(false)),
                "state persistent: present, record unreadable: bad<U+001B>",
            ),
        ] {
            assert_eq!(doctor_state_line(Ok(Some(&state))), line);
        }
    }

    /// Audit M1: an OSC-52 payload from a workspace `ukai.toml`
    /// `deny_read` entry rendered through `explain`'s text output carries no
    /// raw ESC or BEL — the same class A6 fixed on stderr.
    #[test]
    fn an_osc52_deny_read_entry_is_escaped_in_explain_text() {
        let text = explain_text(&m1_explain(m1_resolved()));
        assert!(
            text.contains("deny_read host:sec<U+001B>]52;c;SGVsbG8=<U+0007>ret"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "a raw ESC reached stdout: {text}");
        assert!(!text.contains('\u{7}'), "a raw BEL reached stdout: {text}");
    }

    /// Audit M1: bidi controls in child-chosen names are escaped, and clean
    /// ASCII renders byte-identically to the pre-M1 output.
    #[test]
    fn bidi_controls_are_escaped_and_clean_text_is_unchanged() {
        let mut resolved = m1_resolved();
        resolved
            .snapshot
            .filesystem
            .read_only
            .push(crate::policy::PathRef::host(
                records::NativeString::from_bytes("sec\u{202e}ret").expect("valid"),
            ));
        let text = explain_text(&ExplainReport {
            resolved,
            platform: m1_platform(),
            program: None,
            nested_in: None,
            terminal: crate::terminal::Decision::Detached(None),
        });
        assert!(text.contains("read_only host:sec<U+202E>ret"), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");

        // Clean input: byte-identical to the pre-M1 renderer.
        let clean = explain_text(&ExplainReport {
            resolved: m1_resolved(),
            platform: m1_platform(),
            program: None,
            nested_in: None,
            terminal: crate::terminal::Decision::Detached(None),
        });
        assert!(clean.starts_with("policy tool\nprofile tool\n"), "{clean}");
        assert!(
            clean
                .lines()
                .any(|line| line == "capabilities unmeasured (explain does not probe)"),
            "{clean}"
        );
        assert!(
            clean.chars().all(|c| c.is_ascii() || !c.is_control()),
            "{clean}"
        );
    }

    /// Every ceiling the snapshot sets is printed, swap, storage and inodes
    /// included, in the keys' one order.
    #[test]
    fn explain_text_prints_every_limit_the_snapshot_sets() {
        use crate::policy::{LimitCeiling, LimitKey};
        let mut resolved = m1_resolved();
        for (index, key) in LimitKey::ALL.into_iter().enumerate() {
            *resolved.snapshot.limits.get_mut(key) = Some(LimitCeiling {
                value: format!("{}", index + 1),
                required: index % 2 == 0,
            });
        }
        let text = explain_text(&ExplainReport {
            resolved,
            platform: m1_platform(),
            program: None,
            nested_in: None,
            terminal: crate::terminal::Decision::Detached(None),
        });
        let limits: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("limit "))
            .collect();
        assert_eq!(
            limits,
            [
                "limit wall=1 required=true",
                "limit pids=2 required=false",
                "limit mem=3 required=true",
                "limit swap=4 required=false",
                "limit storage=5 required=true",
                "limit inodes=6 required=false",
                "limit cpu=7 required=true",
            ],
            "{text}"
        );
    }

    /// jail-v1 §13.3: what a replaced receipt's journal got is one `journal`
    /// value in both renderings, absent from both when no receipt was
    /// replaced, and escaped in the text one.
    #[test]
    fn gc_reports_what_the_journal_got_in_both_renderings() {
        let mut report = gc_report(None);
        assert_eq!(
            gc_json(&report)["entries"][0]["journal"],
            serde_json::Value::Null
        );
        assert!(!gc_text(&report).contains(" journal "));
        report.entries[0].journal = Some("unchanged: \u{1b}[2J".to_owned());
        assert_eq!(
            gc_json(&report)["entries"][0]["journal"],
            "unchanged: \u{1b}[2J"
        );
        let text = gc_text(&report);
        assert!(
            text.contains(
                "att_00000000-0000-4000-8000-000000000001 journal unchanged: <U+001B>[2J"
            ),
            "{text}"
        );
    }

    /// Audit M1: a hostile attempt id in `gc`'s text rendering is escaped
    /// (the same renderer the A6 fix does not cover).
    #[test]
    fn gc_text_escapes_a_hostile_attempt_id() {
        let mut report = gc_report(Some("removed"));
        report.entries[0].attempt_id = "att\u{1b}]52;c;YQ==\u{7}".to_owned();
        let text = gc_text(&report);
        assert!(
            text.contains("att<U+001B>]52;c;YQ==<U+0007> retained"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "{text}");

        // And a bidi control in a leftover temp file name.
        let mut report = gc_report(None);
        report.entries[0].leftover_temp_files = vec!["\u{202e}tmp".to_owned()];
        let text = gc_text(&report);
        assert!(text.contains("leftover_temp_file <U+202E>tmp"), "{text}");
    }

    /// The capability line spells status and scope as the JSON does.
    #[test]
    fn the_capability_line_uses_the_wire_spellings() {
        use crate::capability::{CapabilityScope, CapabilityStatus};
        for status in [
            CapabilityStatus::Available,
            CapabilityStatus::Unavailable,
            CapabilityStatus::Unsupported,
            CapabilityStatus::Error,
            CapabilityStatus::Skipped,
        ] {
            assert_eq!(serde_json::json!(status), status.as_str());
        }
        for scope in [
            CapabilityScope::Process,
            CapabilityScope::Tree,
            CapabilityScope::Host,
        ] {
            assert_eq!(serde_json::json!(scope), scope.as_str());
        }
        let line = capability_line(&Capability::unsupported(
            "syscall_filter",
            CapabilityScope::Process,
            "unsupported_platform",
        ));
        assert_eq!(
            line,
            "capability syscall_filter unsupported scope=process reason=unsupported_platform"
        );
    }

    /// `version` announces every schema once, in JSON and in text alike.
    #[test]
    fn the_schema_identifiers_are_one_table() {
        let json = schema_identifiers();
        let object = json.as_object().expect("an object");
        assert_eq!(object.len(), SCHEMAS.len(), "no name is announced twice");
        for (name, value) in SCHEMAS {
            assert_eq!(object[name], value, "{name}");
        }
        assert_eq!(object["doctor"], "ukai.jail.doctor/1");
    }

    /// Review F7: `version` announces the closed set only where this build
    /// can observe it: Linux on an architecture the syscall tables cover.
    #[test]
    fn the_closed_set_is_announced_only_where_the_build_can_observe_it() {
        assert_eq!(closed_set_for(true, "x86_64"), Some("linux-closed-v1"));
        assert_eq!(closed_set_for(true, "aarch64"), Some("linux-closed-v1"));
        for arch in ["riscv64", "x86", ""] {
            assert_eq!(closed_set_for(true, arch), None, "{arch}");
        }
        for arch in ["x86_64", "aarch64"] {
            assert_eq!(closed_set_for(false, arch), None, "macOS {arch}");
        }
        #[cfg(all(target_os = "macos", not(ukai_es_sdk_absent)))]
        assert_eq!(closed_set(), Some("macos-closed-v1"));
        #[cfg(not(all(target_os = "macos", not(ukai_es_sdk_absent))))]
        assert_eq!(
            closed_set(),
            closed_set_for(cfg!(target_os = "linux"), std::env::consts::ARCH)
        );
    }

    /// §16 build provenance: the build environment's claims are validated
    /// (build.rs fails the build with these same errors; review F8).
    #[test]
    fn build_claims_are_a_full_commit_and_a_consistent_flag() {
        use build_provenance::{Claims, validate};
        let full = "48a229ceaefd4985c50990b14116b6d856af0985";
        assert_eq!(
            validate(Some(full), Some("false")),
            Ok(Claims {
                revision: Some(full.to_owned()),
                dirty: Some(false)
            })
        );
        assert_eq!(
            validate(Some(&full.to_ascii_uppercase()), Some("1"))
                .unwrap()
                .revision
                .as_deref(),
            Some(full),
            "hex is recorded lowercased"
        );
        assert_eq!(
            validate(Some(&format!(" {full}\n")), None),
            Ok(Claims {
                revision: Some(full.to_owned()),
                dirty: None
            })
        );
        // Unset and empty are unknown, never an error.
        for (revision, dirty) in [(None, None), (Some(""), Some("")), (Some(""), None)] {
            assert_eq!(
                validate(revision, dirty),
                Ok(Claims {
                    revision: None,
                    dirty: None
                })
            );
        }
        // Malformed or contradictory claims are refused.
        for revision in [
            "48a229cea",
            "48a229ceaefd4985c50990b14116b6d856af09850",
            "g8a229ceaefd4985c50990b14116b6d856af0985",
            "HEAD",
            "0000000000000000000000000000000000000000",
        ] {
            assert!(validate(Some(revision), None).is_err(), "{revision}");
        }
        for dirty in ["yes", "dirty", "no"] {
            assert!(validate(Some(full), Some(dirty)).is_err(), "{dirty}");
        }
        assert!(
            validate(None, Some("false")).is_err(),
            "a clean claim about no revision"
        );
        assert!(validate(Some(""), Some("true")).is_err());
    }

    /// The inputs digest is the documented construction.
    #[test]
    fn the_inputs_digest_is_the_documented_construction() {
        use sha2::Digest as _;
        let files: [(&str, &[u8]); 2] = [("a", b"xy"), ("b/c", b"")];
        let mut expected = Vec::new();
        expected.extend_from_slice(b"a\0");
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(b"xy");
        expected.extend_from_slice(b"b/c\0");
        expected.extend_from_slice(&0u64.to_le_bytes());
        let hex: String = sha2::Sha256::digest(&expected)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(build_provenance::digest(files), format!("sha256:{hex}"));
        // A different path or content is a different digest.
        assert_ne!(
            build_provenance::digest([("a", &b"xy"[..])]),
            build_provenance::digest([("A", &b"xy"[..])])
        );
    }

    #[test]
    fn doctor_fix_emits_targeted_ubuntu_24_04_and_macos_guidance() {
        use crate::capability::{Capability, CapabilityScope, CapabilityStatus};
        use crate::records::{Os, PlatformRecord};

        let make_report = |os: Os, capabilities: Vec<Capability>, ready: bool| DoctorReport {
            platform: PlatformRecord {
                os,
                arch: "x86_64".to_owned(),
                kernel: "6.8.0".to_owned(),
            },
            requirements: Vec::new(),
            capabilities,
            ready,
            launch: None,
            workspace: None,
            terminal: crate::terminal::Decision::Detached(None),
            legacy_tiocsti: None,
            persistent_state: None,
        };

        let ready = doctor_fix_text(&make_report(Os::Linux, Vec::new(), true));
        assert!(ready.contains("host is ready"), "{ready}");

        let ubuntu_old_bwrap = doctor_fix_text(&make_report(
            Os::Linux,
            vec![
                Capability {
                    name: "filesystem_containment".to_owned(),
                    status: CapabilityStatus::Unavailable,
                    scope: CapabilityScope::Tree,
                    mechanism: None,
                    reason_code: Some("bwrap_too_old".to_owned()),
                    measured_at: None,
                    evidence_ref: None,
                },
                Capability {
                    name: "execution_boundary".to_owned(),
                    status: CapabilityStatus::Unavailable,
                    scope: CapabilityScope::Tree,
                    mechanism: None,
                    reason_code: Some("no_linger".to_owned()),
                    measured_at: None,
                    evidence_ref: None,
                },
            ],
            false,
        ));
        assert!(
            ubuntu_old_bwrap.contains("bubblewrap-0.11.1")
                && ubuntu_old_bwrap.contains("/etc/apparmor.d/ukai-bwrap")
                && ubuntu_old_bwrap.contains("loginctl enable-linger"),
            "{ubuntu_old_bwrap}"
        );

        let macos = doctor_fix_text(&make_report(
            Os::Macos,
            vec![Capability::unsupported(
                "tree_termination",
                CapabilityScope::Tree,
                "unsupported_platform",
            )],
            false,
        ));
        assert!(macos.contains("--vm"), "{macos}");
        assert!(
            !macos.contains("bwrap") && !macos.contains("apparmor") && !macos.contains("cgroup"),
            "macOS remediation must not mention Linux mechanisms: {macos}"
        );
    }
}
