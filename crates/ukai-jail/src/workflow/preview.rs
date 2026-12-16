//! The only listening TCP socket belongs to the supervisor. The guest connects
//! to an exact private Unix socket and receives a byte before each byte stream.
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
pub(crate) fn root(id: &str) -> PathBuf {
    PathBuf::from("/private/tmp").join(format!("ukai-preview-{id}"))
}
pub(crate) fn environment(id: &str, port: u16) -> Vec<(String, String)> {
    let dir = root(id);
    vec![
        (
            "NODE_OPTIONS".into(),
            format!("--require={}", dir.join("preview.cjs").display()),
        ),
        (
            "UKAI_PREVIEW_SOCKET".into(),
            dir.join("socket").display().to_string(),
        ),
        ("UKAI_PREVIEW_PORT".into(), port.to_string()),
        ("PORT".into(), port.to_string()),
        ("HOST".into(), "127.0.0.1".into()),
    ]
}
pub(crate) struct Preview {
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Drop for Preview {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_file(self.dir.join("socket"));
        let _ = fs::remove_file(self.dir.join("preview.cjs"));
        let _ = fs::remove_dir(&self.dir);
    }
}
impl Preview {
    pub(crate) fn start(id: &str, port: u16) -> io::Result<Self> {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let dir = root(id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut preview = Self {
            dir,
            stop: stop.clone(),
            worker: None,
        };
        let unix = UnixListener::bind(preview.dir.join("socket"))?;
        fs::write(
            preview.dir.join("preview.cjs"),
            include_bytes!("preview.cjs"),
        )?;
        tcp.set_nonblocking(true)?;
        unix.set_nonblocking(true)?;
        preview.worker = Some(thread::Builder::new().name("ukai-preview".into()).spawn(
            move || {
                let mut active = Vec::<Pair>::new();
                let mut pending = None;
                while !stop.load(Ordering::Acquire) {
                    let mut busy = false;
                    if pending.is_none()
                        && active.len() < 64
                        && let Ok((client, _)) = tcp.accept()
                        && client.set_nonblocking(true).is_ok()
                    {
                        pending = Some((client, Instant::now()));
                    }
                    if let Some((client, start)) = pending.take() {
                        if let Ok((mut server, _)) = unix.accept() {
                            // Drop stale reservations left by a restarted framework.
                            if server.set_nonblocking(true).is_ok()
                                && server
                                    .read(&mut [0])
                                    .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
                            {
                                active.push(Pair {
                                    client,
                                    server,
                                    inbound: vec![1],
                                    outbound: Vec::new(),
                                });
                            } else if start.elapsed() < Duration::from_secs(30) {
                                pending = Some((client, start));
                            }
                        } else if start.elapsed() < Duration::from_secs(30) {
                            pending = Some((client, start));
                        }
                    }
                    active.retain_mut(|p| p.pump(&mut busy).is_ok());
                    if !busy {
                        thread::sleep(Duration::from_millis(if active.is_empty() {
                            15
                        } else {
                            3
                        }));
                    }
                }
            },
        )?);
        Ok(preview)
    }
}
struct Pair {
    client: TcpStream,
    server: UnixStream,
    inbound: Vec<u8>,
    outbound: Vec<u8>,
}
impl Pair {
    fn pump(&mut self, busy: &mut bool) -> io::Result<()> {
        transfer(&mut self.client, &mut self.server, &mut self.inbound, busy)?;
        transfer(&mut self.server, &mut self.client, &mut self.outbound, busy)
    }
}
fn transfer(
    input: &mut impl Read,
    output: &mut impl Write,
    buf: &mut Vec<u8>,
    busy: &mut bool,
) -> io::Result<()> {
    if buf.is_empty() {
        let mut tmp = [0; 16384];
        match input.read(&mut tmp) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    match output.write(buf) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(n) => {
            buf.drain(..n);
            *busy = true;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
    }
}
