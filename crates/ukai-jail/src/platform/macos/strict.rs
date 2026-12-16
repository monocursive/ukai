//! Single-image vault transports. Unix uses a Darwin peer token. TCP checks
//! descriptor ownership at admission, independently of client-provided headers.
use super::bridge::copy_direction;
use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    os::{
        fd::AsRawFd as _,
        unix::{
            fs::DirBuilderExt as _,
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};
pub(crate) mod opencode;
pub(super) mod shell;
pub(crate) mod tools;
type Token = [u32; 8];
type Pin = Arc<OnceLock<Token>>;
const TICK: Duration = Duration::from_millis(20);

pub(super) fn root(id: &str) -> PathBuf {
    PathBuf::from(format!("/private/tmp/ukai-vault-{id}"))
}

/// A killed supervisor cannot run Drop. Only remove the exact socket
/// in this attempt's owner-only directory after verified tree death.
pub(crate) fn remove_stale_endpoint(id: &str) {
    use std::os::unix::fs::FileTypeExt as _;
    let dir = root(id);
    if crate::state::check_state_dir(&dir).is_ok() {
        for name in ["vault", "policy"] {
            let socket = dir.join(name);
            if fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
                let _ = fs::remove_file(socket);
            }
        }
        let _ = fs::remove_dir(dir);
    }
}

pub(super) enum Listener {
    Unix(UnixListener),
    Http(TcpListener),
}
enum Client {
    Unix(UnixStream),
    Http(TcpStream),
}

impl Listener {
    fn accept(&self) -> io::Result<Client> {
        match self {
            Self::Unix(listener) => listener.accept().map(|(s, _)| Client::Unix(s)),
            Self::Http(listener) => listener.accept().map(|(s, _)| Client::Http(s)),
        }
    }
}

#[cfg(not(ukai_es_sdk_absent))]
fn owned(client: &TcpStream, token: &Token) -> bool {
    unsafe extern "C" {
        fn ukai_agent_owns_loopback(fd: i32, token: *const u32) -> bool;
    }
    // SAFETY: the connected stream and eight-word audit token remain
    // borrowed until the synchronous descriptor inspection returns.
    unsafe { ukai_agent_owns_loopback(client.as_raw_fd(), token.as_ptr()) }
}
#[cfg(ukai_es_sdk_absent)]
fn owned(_: &TcpStream, _: &Token) -> bool {
    false
}

pub(super) struct Endpoint {
    dir: Option<PathBuf>,
    _guard: super::es::CustodyClient,
    pub(super) pin: Pin,
    pub(super) tools: Option<tools::Control>,
}
impl Endpoint {
    pub(super) fn bind(
        plan: &crate::platform::PreparedPlan,
        launcher: Token,
        http: &TcpListener,
    ) -> io::Result<(Self, Listener)> {
        // An independent one-shot guard stays with the broker if the
        // guardian dies. Both authorizers must allow the initial exec.
        let guard = super::es::CustodyClient::new()
            .map_err(|_| io::Error::other("strict agent guard unavailable"))?;
        super::custody_io::setup_guard(&guard).map_err(io::Error::other)?;
        if !guard.protect(&launcher, true) {
            return Err(io::Error::other("strict agent exec guard refused"));
        }
        let mut endpoint = Self {
            dir: None,
            _guard: guard,
            pin: Default::default(),
            tools: None,
        };
        if plan.request.snapshot.development.strict_proxy {
            if plan.request.snapshot.development.agent_shell {
                endpoint.tools = Some(tools::Control::connect(plan)?);
            }
            let http = http.try_clone()?;
            http.set_nonblocking(true)?;
            return Ok((endpoint, Listener::Http(http)));
        }
        let dir = root(&plan.attempt_id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        endpoint.dir = Some(dir.clone());
        if !plan.request.snapshot.development.tools.is_empty() {
            endpoint.tools = Some(tools::Control::connect(plan)?);
        }
        let listener = UnixListener::bind(dir.join("vault"))?;
        listener.set_nonblocking(true)?;
        Ok((endpoint, Listener::Unix(listener)))
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Some(dir) = &self.dir {
            let _ = fs::remove_file(dir.join("vault"));
            let _ = fs::remove_dir(dir);
        }
    }
}
fn peer(client: &UnixStream) -> io::Result<Token> {
    let mut token = [0; 8];
    let mut len = std::mem::size_of::<Token>() as libc::socklen_t;
    // Darwin sys/un.h: SOL_LOCAL, LOCAL_PEERTOKEN. SAFETY: fd is borrowed
    // and both outputs are live for the entire call, with exact byte length.
    if unsafe {
        libc::getsockopt(
            client.as_raw_fd(),
            0,
            0x006,
            token.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<Token>() || token[5] <= 1 {
        return Err(io::Error::other("missing peer audit token"));
    }
    Ok(token)
}

pub(super) fn serve(
    listener: Listener,
    pin: Pin,
    stop: &AtomicBool,
    connect: Arc<impl Fn() -> io::Result<UnixStream> + Send + Sync>,
) -> io::Result<()> {
    thread::scope(|scope| {
        let mut workers: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
        while !stop.load(SeqCst) {
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    let _ = workers.swap_remove(i).join();
                } else {
                    i += 1;
                }
            }
            // The first ES NOTIFY_EXEC may arrive after connect. Leave
            // queued clients unopened until the supervisor pins that image.
            let Some(token) = pin.get() else {
                thread::sleep(TICK);
                continue;
            };
            let client = match listener.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(TICK);
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    stop.store(true, SeqCst);
                    return Err(e);
                }
            };
            if workers.len() >= 64
                || !match &client {
                    Client::Unix(s) => peer(s).is_ok_and(|t| t == *token),
                    Client::Http(s) => owned(s, token),
                }
            {
                continue;
            }
            let connect = connect.clone();
            let worker = thread::Builder::new()
                .name("ukai-strict-relay".into())
                .spawn_scoped(scope, move || {
                    if let Ok(upstream) = connect() {
                        match client {
                            Client::Unix(s) => {
                                let _ = relay(s, upstream, stop);
                            }
                            Client::Http(s) => super::bridge::relay(s, upstream, stop),
                        }
                    }
                });
            match worker {
                Ok(w) => workers.push(w),
                Err(e) => {
                    stop.store(true, SeqCst);
                    return Err(e);
                }
            }
        }
        Ok(())
    })
}
fn relay(client: UnixStream, upstream: UnixStream, stop: &AtomicBool) -> io::Result<()> {
    use std::net::Shutdown;
    for stream in [&client, &upstream] {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(TICK))?;
        stream.set_write_timeout(Some(TICK))?;
    }
    thread::scope(|scope| {
        let sender = thread::Builder::new().spawn_scoped(scope, || {
            copy_direction(&client, &upstream, stop);
            let _ = upstream.shutdown(Shutdown::Write);
        })?;
        copy_direction(&upstream, &client, stop);
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = sender.join();
        Ok(())
    })
}

#[cfg(all(test, not(ukai_es_sdk_absent)))]
mod tests {
    use super::*;
    #[test]
    fn only_a_live_connection_owned_by_the_pinned_process_is_admitted() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (client, _) = listener.accept().unwrap();
        let mut token = super::super::es::self_token().unwrap();
        assert!(owned(&client, &token));
        token[7] = token[7].wrapping_add(1);
        assert!(!owned(&client, &token));
        token = super::super::es::self_token().unwrap();
        // Keep the genuine peer open during the identity check above.
        drop(peer);
        assert!(!owned(&client, &token));
    }
}
