//! The operator process stays outside the agent supervisor's Endpoint Security
//! subtree. It runs only grants from its own CLI, with independent custody.
use super::{TICK, Token, peer, shell};
use crate::{cli::RunArgs, workflow::ToolGrant};
use std::{
    env, fs,
    io::{self, BufRead as _, Read as _, Write as _},
    os::{
        fd::AsRawFd as _,
        unix::{
            fs::DirBuilderExt as _,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::Duration,
};

pub(super) const OWNER: &str = "UKAI_INTERNAL_TOOL_OWNER";
pub(crate) fn owner() -> Option<u32> {
    env::var(OWNER).ok().and_then(|v| v.parse().ok())
}
pub(crate) fn owner_lost(pid: u32) -> bool {
    // SAFETY: getppid returns the current parent without any arguments.
    unsafe { libc::getppid() as u32 != pid }
}

const BROKER: &str = "UKAI_INTERNAL_BROKER_ID";
const WAIT: Duration = Duration::from_secs(2);
pub(crate) fn is_operator() -> bool {
    env::var_os(BROKER).is_none()
}
fn dir(id: uuid::Uuid) -> PathBuf {
    PathBuf::from(format!("/private/tmp/ukai-tools-{id}"))
}
pub(crate) fn socket() -> Option<PathBuf> {
    Some(dir(env::var(BROKER).ok()?.parse().ok()?).join("tool"))
}

pub(crate) struct Control(UnixStream);
impl Control {
    pub(super) fn connect(plan: &crate::platform::PreparedPlan) -> io::Result<Self> {
        let mut s = UnixStream::connect(
            socket()
                .ok_or_else(|| io::Error::other("missing tool channel"))?
                .with_file_name("control"),
        )?;
        // SAFETY: getppid has no pointers or preconditions.
        if peer(&s)?[5] != unsafe { libc::getppid() } as u32 {
            return Err(io::Error::other("unrecognized operator"));
        }
        s.set_write_timeout(Some(WAIT))?;
        s.set_read_timeout(Some(WAIT))?;
        serde_json::to_writer(&s, &(&plan.attempt_dir, &plan.workspace))?;
        s.write_all(b"\n")?;
        let mut ack = [0];
        s.read_exact(&mut ack)?;
        if ack != [1] {
            return Err(io::Error::other("operator did not acknowledge"));
        }
        Ok(Self(s))
    }
    pub(crate) fn publish(&self, token: Token) -> io::Result<()> {
        let mut writer = &self.0;
        writer.write_all(&token.map(u32::to_ne_bytes).concat())
    }
    /// Wait for the worker to stop touching the private workspace before
    /// the supervisor computes the final diff or claims verified cleanup.
    pub(crate) fn finish(&self) -> bool {
        let mut reader = &self.0;
        let mut ack = [0];
        reader.shutdown(std::net::Shutdown::Write).is_ok()
            && reader
                .set_read_timeout(Some(Duration::from_secs(6)))
                .is_ok()
            && reader.read_exact(&mut ack).is_ok()
            && ack == [1]
    }
    pub(crate) fn lost(&self) -> bool {
        ready(&self.0)
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        if self.lost()
            && let Some(path) = socket().and_then(|p| p.parent().map(Path::to_owned))
            && crate::state::check_state_dir(&path).is_ok()
        {
            drop(Directory(path));
        }
    }
}

fn ready(s: &UnixStream) -> bool {
    let mut p = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: p is a single live descriptor slot, timeout zero.
    let n = unsafe { libc::poll(&raw mut p, 1, 0) };
    n > 0 || n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
}
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        for name in ["control", "tool"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
struct Supervised(Child);
impl Drop for Supervised {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

pub(crate) fn run(args: &RunArgs) -> io::Result<ExitCode> {
    if args.control_fd.is_some() || args.trace_fd.is_some() || args.gate_fd.is_some() || args.vm {
        return Err(io::Error::other(
            "the tool broker requires an unmanaged native session",
        ));
    }
    let id = uuid::Uuid::new_v4();
    fs::DirBuilder::new().mode(0o700).create(dir(id))?;
    let root = Directory(dir(id));
    let control = UnixListener::bind(root.0.join("control"))?;
    let tool = UnixListener::bind(root.0.join("tool"))?;
    control.set_nonblocking(true)?;
    tool.set_nonblocking(true)?;
    let dev = &args.policy.development;
    let http = dev
        .agent_shell
        .then(|| std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)))
        .transpose()?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(env::args_os().skip(1)).env(BROKER, id.to_string());
    if let Some(http) = &http {
        http.set_nonblocking(true)?;
        cmd.env(shell::PORT, http.local_addr()?.port().to_string())
            .env(OWNER, std::process::id().to_string());
    }
    let mut child = Supervised(cmd.spawn()?);
    if dev.opencode_port.is_some() && dev.agent_shell {
        // The OpenCode wrapper needs the actual server supervisor PID.
        writeln!(io::stdout().lock(), "ukai supervisor {}", child.0.id())?;
    }
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if owner().is_some_and(owner_lost) {
            return Err(io::Error::other("operator exited"));
        }
        match control.accept() {
            Ok((s, _)) if peer(&s).is_ok_and(|t| t[5] == child.0.id()) => {
                serve(s, &tool, dev, http.as_ref())?;
                break child.0.wait()?;
            }
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) => return Err(e),
        }
    };
    Ok(ExitCode::from(status.code().unwrap_or(125) as u8))
}

fn serve(
    mut control: UnixStream,
    listener: &UnixListener,
    dev: &crate::workflow::Development,
    http: Option<&std::net::TcpListener>,
) -> io::Result<()> {
    control.set_nonblocking(false)?;
    control.set_read_timeout(Some(WAIT))?;
    control.set_write_timeout(Some(WAIT))?;
    let mut line = String::new();
    io::BufReader::new((&control).take(32768)).read_line(&mut line)?;
    let (attempt, work): (PathBuf, PathBuf) = serde_json::from_str(&line)?;
    if !attempt.is_absolute()
        || work != attempt.join(crate::overlay::OVERLAY_DIR_NAME).join("upper")
    {
        return Err(io::Error::other("expected private tool workspace"));
    }
    let receipts = attempt.join(if http.is_some() { "shells" } else { "tools" });
    fs::DirBuilder::new().mode(0o700).create(&receipts)?;
    control.write_all(&[1])?;
    control.set_read_timeout(None)?;
    let mut token = [0; 32];
    // Admission may fail before the supervisor publishes any token. Confirm
    // that the broker did no work, but never acknowledge a truncated token.
    let first = control.read(&mut token)?;
    if first == 0 {
        let empty = crate::state::check_state_dir(&receipts).is_ok()
            && fs::read_dir(&receipts).is_ok_and(|mut jobs| jobs.next().is_none());
        return control.write_all(&[u8::from(empty)]);
    }
    control.read_exact(&mut token[first..])?;
    let mut allowance = 32;
    let mut words = [0; 8];
    for (word, chunk) in words.iter_mut().zip(token.as_chunks::<4>().0) {
        *word = u32::from_ne_bytes(*chunk);
    }
    while !ready(&control) {
        if owner().is_some_and(owner_lost) {
            return Err(io::Error::other("operator exited"));
        }
        if let Some(http) = http {
            match http.accept() {
                Ok((s, _)) if super::owned(&s, &words) => {
                    let _ = shell::request(s, |command| {
                        if allowance == 0 || ready(&control) {
                            return Err(io::Error::other("shell budget exhausted"));
                        }
                        allowance -= 1;
                        let grant = ToolGrant {
                            name: "shell".into(),
                            argv: vec!["/bin/sh".into(), "-c".into(), command],
                            toolchain: dev.shell_toolchain.clone(),
                            write: true,
                            allow_host: vec![],
                        };
                        execute(&grant, &control, &receipts, &work)
                    });
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                Err(e) => return Err(e),
            }
            continue;
        }
        match listener.accept() {
            Ok((s, _)) if peer(&s).is_ok_and(|t| t == words) => {
                let _ = request(s, &control, &dev.tools, &receipts, &work, &mut allowance);
            }
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) => return Err(e),
        }
    }
    let verified = all_verified(&receipts);
    let _ = control.write_all(&[u8::from(verified)]);
    Ok(())
}

/// Tools are independent attempts. The agent guardian alone cannot
/// establish that a sibling tool finished. Never traverse a symlink.
pub(crate) fn all_verified(receipts: &Path) -> bool {
    if crate::state::check_state_dir(receipts).is_err() {
        return false;
    }
    let Ok(mut jobs) = fs::read_dir(receipts) else {
        return false;
    };
    for (index, entry) in jobs.by_ref().take(33).enumerate() {
        let Ok(entry) = entry else { return false };
        if index >= 32 || uuid::Uuid::try_parse(&entry.file_name().to_string_lossy()).is_err() {
            return false;
        }
        let dir = entry.path();
        let data = dir.join("data");
        let attempts = data.join("attempts");
        if [&dir, &data, &attempts]
            .iter()
            .any(|p| crate::state::check_state_dir(p).is_err())
        {
            return false;
        }
        let Ok(mut children) = fs::read_dir(&attempts) else {
            return false;
        };
        let Some(Ok(child)) = children.next() else {
            return false;
        };
        if children.next().is_some() || crate::state::check_state_dir(&child.path()).is_err() {
            return false;
        }
        let path = child.path().join("jail.json");
        if crate::state::check_state_file(&path).is_err() {
            return false;
        }
        let Ok(Some(bytes)) = crate::state::read_capped(&path, crate::cleanup::RECEIPT_MAX) else {
            return false;
        };
        if !crate::gc::view::parse_receipt(&bytes, &child.file_name().to_string_lossy())
            .is_ok_and(|r| r.proves_tree_end())
        {
            return false;
        }
    }
    true
}

fn request(
    mut s: UnixStream,
    control: &UnixStream,
    grants: &[ToolGrant],
    receipts: &Path,
    work: &Path,
    allowance: &mut usize,
) -> io::Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    let mut name = String::new();
    // Read a bounded name and no program arguments. Deadline bounds slow senders.
    let start = std::time::Instant::now();
    for _ in 0..49 {
        let mut b = [0];
        s.read_exact(&mut b)?;
        if start.elapsed() >= WAIT {
            return Ok(());
        }
        name.push(char::from(b[0]));
        if b[0] == b'\n' {
            break;
        }
    }
    let grant = name
        .strip_suffix('\n')
        .and_then(|n| grants.iter().find(|g| g.name == n));
    let Some(grant) = grant.filter(|_| *allowance > 0 && !ready(control)) else {
        return s.write_all(b"{\"error\":\"tool denied\"}\n");
    };
    *allowance -= 1;
    let reply = execute(grant, control, receipts, work)?;
    serde_json::to_writer(&s, &reply)?;
    s.write_all(b"\n")
}

fn execute(
    grant: &ToolGrant,
    control: &UnixStream,
    receipts: &Path,
    work: &Path,
) -> io::Result<serde_json::Value> {
    let id = uuid::Uuid::new_v4().to_string();
    let root = receipts.join(&id);
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    use std::os::unix::fs::OpenOptionsExt as _;
    let grant_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("grant.json"))?;
    serde_json::to_writer(grant_file, grant)?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.env_clear()
        .current_dir(work)
        .env(OWNER, std::process::id().to_string())
        .env("UKAI_DATA_DIR", root.join("data"))
        .env("UKAI_CONFIG_DIR", root.join("config"))
        .args([
            "run",
            "--terminal",
            "detach",
            "--limit",
            "wall=60s",
            "--profile",
            if grant.allow_host.is_empty() {
                "tool"
            } else {
                "agent"
            },
        ])
        .arg(if grant.write {
            "--in-place"
        } else {
            "--isolate"
        });
    for key in ["HOME", "PATH"] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if let Some(tc) = &grant.toolchain {
        cmd.arg("--toolchain").arg(tc);
    }
    for host in &grant.allow_host {
        cmd.arg("--allow-host").arg(host);
    }
    let mut job = Supervised(
        cmd.arg("--")
            .args(&grant.argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let output = job.0.stdout.take().unwrap();
    let errors = job.0.stderr.take().unwrap();
    let reply = thread::scope(|scope| -> io::Result<serde_json::Value> {
        let out = scope.spawn(|| capture(output));
        let err = scope.spawn(|| capture(errors));
        let mut stopping = None;
        let status = loop {
            if let Some(status) = job.0.try_wait()? {
                break status;
            }
            if ready(control) || owner().is_some_and(owner_lost) {
                let start = stopping.get_or_insert_with(std::time::Instant::now);
                if let Ok(dirs) = fs::read_dir(root.join("data/attempts")) {
                    for entry in dirs.flatten() {
                        let _ = fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(entry.path().join("stop-request"));
                    }
                }
                if start.elapsed() > WAIT {
                    job.0.kill()?;
                    break job.0.wait()?;
                }
            }
            thread::sleep(TICK);
        };
        let (stdout, a) = out.join().map_err(|_| io::Error::other("tool stdout"))?;
        let (stderr, b) = err.join().map_err(|_| io::Error::other("tool stderr"))?;
        Ok(
            serde_json::json!({"id":id,"name":grant.name,"exit":status.code(),"stdout":stdout,"stderr":stderr,"truncated":a||b}),
        )
    })?;
    Ok(reply)
}

fn capture(mut stream: impl io::Read) -> (String, bool) {
    let mut bytes = Vec::new();
    let _ = stream.by_ref().take(32768).read_to_end(&mut bytes);
    let extra = io::copy(&mut stream, &mut io::sink()).unwrap_or(1);
    (String::from_utf8_lossy(&bytes).into_owned(), extra > 0)
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn broker_confirms_an_unused_channel_but_not_partial_admission() {
        for (prefix, expected) in [(0, true), (7, false)] {
            let dir = tempfile::tempdir().unwrap();
            let attempt = dir.path();
            let work = attempt.join(crate::overlay::OVERLAY_DIR_NAME).join("upper");
            let listener = UnixListener::bind(dir.path().join("broker")).unwrap();
            let (mut client, server) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve(
                        server,
                        &listener,
                        &crate::workflow::Development::default(),
                        None,
                    )
                });
                serde_json::to_writer(&client, &(attempt, work)).unwrap();
                client.write_all(b"\n").unwrap();
                let mut ack = [0];
                client.read_exact(&mut ack).unwrap();
                assert_eq!(ack, [1]);
                client.write_all(&[0; 32][..prefix]).unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                assert_eq!(client.read_exact(&mut ack).is_ok() && ack == [1], expected);
                assert_eq!(worker.join().unwrap().is_ok(), expected);
            });
        }
    }
}
