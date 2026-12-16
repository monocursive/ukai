//! OpenCode 2's "run" normally starts a second process. Run the server as
//! the only credential holder. The CLI has its own supervisor and can only
//! contact that server, using its one-session password.
use crate::{cli::RunArgs, state, supervisor::Context};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read as _, Write as _},
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};
pub(crate) const LOGIN: &str = "UKAI_INTERNAL_OPENCODE_LOGIN";

pub(crate) fn requested(run: &RunArgs) -> bool {
    run.policy.development.strict_proxy
        && run.policy.development.opencode_port.is_none()
        && !run.label_only
        && run.policy.selection.from_path
        && run.policy.selection.launch.as_deref() == Some("opencode")
        && run.argv.first().is_none_or(|s| s == "run")
}

struct Job(Child);
impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn startup(child: &mut Child, url: &str, broker: bool) -> io::Result<(u32, String)> {
    let owner = child.id();
    use std::os::fd::AsRawFd as _;
    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| io::Error::other("missing server channel"))?;
    let mut buffer = [0u8; 1024];
    let mut n = 0;
    let start = Instant::now();
    while n < buffer.len() && start.elapsed() < Duration::from_secs(30) {
        let mut fd = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: stdout stays open during the bounded poll of this one descriptor.
        if unsafe { libc::poll(&raw mut fd, 1, 100) } <= 0 {
            continue;
        }
        let size = stdout.read(&mut buffer[n..])?;
        if size == 0 {
            break;
        }
        n += size;
        if buffer[..n].iter().filter(|b| **b == b'\n').count() >= if broker { 3 } else { 2 } {
            let text = std::str::from_utf8(&buffer[..n]).unwrap_or("");
            let mut lines = text.lines();
            let supervisor = if broker {
                lines
                    .next()
                    .and_then(|l| l.strip_prefix("ukai supervisor "))
                    .and_then(|pid| pid.parse::<u32>().ok())
                    .ok_or_else(|| io::Error::other("missing server supervisor"))?
            } else {
                owner
            };
            if lines.next() == Some(&format!("server listening on {url}"))
                && let Some(s) = lines
                    .next()
                    .and_then(|line| line.strip_prefix("server password "))
                && (24..=128).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_graphic())
            {
                return Ok((supervisor, s.to_owned()));
            }
            break;
        }
    }
    Err(io::Error::other(
        "could not authenticate the isolated OpenCode 2 server",
    ))
}

fn attempt(ctx: &Context, job: &mut Child, port: u16, supervisor: u32) -> io::Result<PathBuf> {
    let data = state::data_dir(&ctx.env_settings, ctx.home.as_deref())
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut found = None;
    for item in fs::read_dir(data.join("attempts"))? {
        let item = item?;
        if !item.file_type()?.is_dir()
            || state::AttemptId::parse(&item.file_name().to_string_lossy()).is_err()
        {
            continue;
        }
        let file = item.path().join("jail-state.json");
        if state::check_state_file(&file).is_err() {
            continue;
        }
        let Ok(Some(bytes)) = state::read_capped(&file, crate::cleanup::RECEIPT_MAX) else {
            continue;
        };
        let Ok(j) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if j["owner"]["pid"] == supervisor
            && j["attempt_id"] == item.file_name().to_string_lossy().as_ref()
            && item.path().join("overlay/upper").is_dir()
            && matching_server(&item.path(), port)
            && found.replace(item.path()).is_some()
        {
            return Err(io::Error::other("ambiguous OpenCode attempt"));
        }
    }
    if job.try_wait()?.is_some() {
        return Err(io::Error::other("OpenCode stopped at startup"));
    }
    found.ok_or_else(|| io::Error::other("missing OpenCode workspace"))
}

fn matching_server(dir: &Path, port: u16) -> bool {
    let path = dir.join("policy.json");
    state::check_state_file(&path).is_ok()
        && state::read_capped(&path, crate::cleanup::RECEIPT_MAX)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|p| p["snapshot"]["development"]["opencode_port"] == port)
}

const FRONTEND: &str = r#"name = "opencode"
jail = "tool"
[environment]
OPENCODE_DISABLE_AUTOUPDATE = "true"
OPENCODE_DISABLE_MODELS_FETCH = "true"
OPENCODE_DISABLE_DEFAULT_PLUGINS = "true"
"#;

fn client(
    run: &RunArgs,
    dir: &Path,
    url: &str,
    port: u16,
    login: String,
    server: &mut Child,
) -> io::Result<ExitCode> {
    let work = dir.join("overlay/upper");
    let tools = dir.join("tools");
    fs::DirBuilder::new().mode(0o700).create(&tools)?;
    let base = tools.join(uuid::Uuid::new_v4().to_string());
    let config = base.join("config");
    for path in [&base, &config, &config.join("launch")] {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(config.join("launch/opencode.toml"))?
        .write_all(FRONTEND.as_bytes())?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.env_clear()
        .current_dir(&work)
        .env("UKAI_DATA_DIR", base.join("data"))
        .env("UKAI_CONFIG_DIR", config)
        .env(super::tools::OWNER, std::process::id().to_string())
        .env(LOGIN, login);
    for key in ["PATH", "HOME"] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let interactive = run.argv.is_empty();
    let mut ui = Job(cmd
        .args([
            "run",
            "--launch",
            "opencode",
            "--from-path",
            "--opencode-client",
            "--workspace",
        ])
        .arg(&work)
        .args([
            "--terminal",
            if interactive { "auto" } else { "detach" },
            "--in-place",
            "--connect",
            &port.to_string(),
            "--",
        ])
        .args((!interactive).then_some("run"))
        .args(["--server", url])
        .args(run.argv.iter().skip(1))
        .spawn()?);
    loop {
        if let Some(status) = ui.0.try_wait()? {
            if !status.success() {
                return Ok(ExitCode::from(status.code().unwrap_or(125) as u8));
            }
            if !super::tools::all_verified(&tools) {
                return Err(io::Error::other("OpenCode client cleanup not verified"));
            }
            return Ok(ExitCode::SUCCESS);
        }
        if server.try_wait()?.is_some() {
            return Err(io::Error::other("OpenCode server exited during run"));
        }
        thread::sleep(super::TICK);
    }
}

fn verify(dir: &Path) -> io::Result<()> {
    let bytes = fs::read(dir.join("jail.json"))?;
    let j: serde_json::Value = serde_json::from_slice(&bytes)?;
    if j["lifetime"]["tree_empty"] != true || j["lifetime"]["integrity"] != "verified" {
        return Err(io::Error::other("OpenCode cleanup not verified"));
    }
    Ok(())
}

pub(crate) fn run(ctx: &Context, run: &RunArgs, args: &[OsString]) -> io::Result<ExitCode> {
    if run.requests_vm()
        || !run.policy.isolate
        || run.gate_fd.is_some()
        || run.control_fd.is_some()
        || run.trace_fd.is_some()
        || run.receipt.is_some()
        || run.argv.iter().skip(1).any(|s| {
            let word = s.to_string_lossy();
            matches!(
                word.split('=').next(),
                Some("--server" | "--standalone" | "--service" | "--wizard" | "--completions")
            )
        })
    {
        return Err(io::Error::other(
            "use --strict-proxy --isolate and a local OpenCode run without a server override",
        ));
    }
    let expanded = crate::cli::alias_argv(args);
    let argv = expanded.as_deref().unwrap_or(args);
    let split = argv
        .len()
        .checked_sub(run.argv.len() + 1)
        .filter(|&n| n > 0 && argv[n] == "--")
        .ok_or_else(|| io::Error::other("expected an OpenCode run command"))?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let url = format!("http://127.0.0.1:{port}");
    let mut server = Job(Command::new(env::current_exe()?)
        .args(&argv[1..split])
        .args([
            "--opencode-port",
            &port.to_string(),
            "--",
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .env(super::tools::OWNER, std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?);
    let (supervisor, login) = startup(&mut server.0, &url, run.policy.development.agent_shell)?;
    let dir = attempt(ctx, &mut server.0, port, supervisor)?;
    let result = client(run, &dir, &url, port, login, &mut server.0);
    if server.0.try_wait()?.is_some() {
        return Err(io::Error::other("server exited before session close"));
    }
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("stop-request"))?;
    let start = Instant::now();
    while server.0.try_wait()?.is_none() {
        if start.elapsed() > Duration::from_secs(12) {
            return Err(io::Error::other("timed out stopping OpenCode server"));
        }
        thread::sleep(super::TICK);
    }
    verify(&dir)?;
    result
}
