//! The host side of the two sockets (J18): the control client `ukai-jail vm
//! stop` uses, and the attempt connection the `--vm` execution path drives.
//!
//! The module is shared: the `ukai-vm` binary
//! and the stand-in tests include it by path, so both ends of the socket
//! share one definition of a conversation.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use super::protocol::{self, FrameError, FromControl, FromVm, ToControl, ToVm, decode, encode};

/// How long one connect may take before the peer counts as absent.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long one control round trip may take.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one handshake frame (ready, prepared, released) may take: the
/// staging crosses a live guest, not a cold boot, because `ukai-vm serve`
/// binds the attempt socket only after the guest is up.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// The sentinel a bounded read returns on: the caller translates it, and it
/// is never a protocol byte sequence.
const IDLE: &str = "\u{0}idle\u{0}";

/// Send on an internal socket with one absolute deadline. The internal socket
/// stays nonblocking, including all its clones; never pass user standard I/O.
/// A trickle reader cannot restart the total budget after each partial write.
///
/// # Errors
/// Socket setup or send failure, cancellation, or the absolute deadline.
pub fn write_before(
    stream: &UnixStream,
    bytes: &[u8],
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // Darwin AF_UNIX sends may block despite MSG_DONTWAIT on a blocking socket.
    // This socket belongs exclusively to the internal protocol, so changing
    // its shared file-description flags cannot affect operator standard I/O.
    stream.set_nonblocking(true)?;
    let mut written = 0;
    while written < bytes.len() {
        if cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "socket send cancelled",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "socket send deadline elapsed",
            ));
        }
        // SAFETY: the live socket and remaining caller-owned byte slice stay
        // valid for send; both flags apply only to this call on Linux/macOS.
        let count = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if count > 0 {
            written += count as usize;
            continue;
        }
        if count == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error);
        }
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = remaining.min(Duration::from_millis(20)).as_millis().max(1) as i32;
        // SAFETY: poll receives one live descriptor and writable record.
        if unsafe { libc::poll(&mut descriptor, 1, millis) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// Wait for readable bytes or EOF without changing SO_RCVTIMEO. Darwin
/// rejects setsockopt after peer close even when unread bytes remain.
///
/// # Errors
/// A poll failure other than an interrupted wait.
pub fn wait_readable(stream: &UnixStream, timeout: Duration) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX);
    // SAFETY: poll receives one writable descriptor record with a live fd.
    let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
    if ready < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    Ok(ready > 0)
}

/// The control socket's path beneath the runtime state directory.
#[must_use]
pub fn control_socket(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("vm").join("control.sock")
}

/// The attempt socket's path beneath the runtime state directory.
#[must_use]
pub fn attempt_socket(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("vm").join("attempt.sock")
}

/// Whether a socket has a live listener: the file alone says nothing, since
/// a killed `ukai-vm` leaves its socket path behind.
pub fn is_listening(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

/// One control request, answered or not.
///
/// # Errors
/// [`FrameError`] (via [`ControlError`]) when the peer is absent, the
/// exchange fails, or the reply is not the protocol's.
#[derive(Debug)]
pub enum ControlError {
    /// No listener answered: no `ukai-vm` is serving this operator.
    Absent,
    /// The exchange failed or the peer left the protocol.
    Failed(FrameError),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlError::Absent => f.write_str("no ukai-vm is serving this operator"),
            ControlError::Failed(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ControlError {}

/// Asks the control socket one thing and reads one reply.
///
/// # Errors
/// [`ControlError::Absent`] when nothing listens (the caller decides what
/// that means: `vm stop` exits 0); [`ControlError::Failed`] for everything
/// else.
pub fn control_round_trip(path: &Path, request: ToControl) -> Result<FromControl, ControlError> {
    control_round_trip_within(path, request, CONTROL_TIMEOUT)
}

/// [`control_round_trip`] within `budget` instead of [`CONTROL_TIMEOUT`]:
/// a caller with its own deadline (an attempt's preparation) spends no more
/// than what is left of it.
///
/// # Errors
/// As [`control_round_trip`]; a reply that does not arrive within `budget`
/// is [`ControlError::Failed`].
pub fn control_round_trip_within(
    path: &Path,
    request: ToControl,
    budget: Duration,
) -> Result<FromControl, ControlError> {
    let budget = budget.max(Duration::from_millis(1));
    let started = std::time::Instant::now();
    let mut stream = UnixStream::connect(path).map_err(|_| ControlError::Absent)?;
    let _ = stream.set_read_timeout(Some(budget));
    let _ = stream.set_write_timeout(Some(budget));
    let line = encode(&request).map_err(ControlError::Failed)?;
    stream.write_all(&line).map_err(|error| {
        ControlError::Failed(FrameError(format!("the control request failed: {error}")))
    })?;
    let deadline = started + budget;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(ControlError::Failed(FrameError(
                "control reply timed out".to_owned(),
            )));
        }
        if !wait_readable(&stream, remaining)
            .map_err(|e| ControlError::Failed(FrameError(e.to_string())))?
        {
            continue;
        }
        let read = stream.read(&mut chunk).map_err(|error| {
            ControlError::Failed(FrameError(format!("the control reply failed: {error}")))
        })?;
        if read == 0 {
            break;
        }
        let newline = chunk[..read].iter().position(|b| *b == b'\n');
        let length = buffer.len() + newline.unwrap_or(read);
        buffer.extend_from_slice(&chunk[..read]);
        if length > protocol::MAX_FRAME {
            return Err(ControlError::Failed(FrameError(
                "oversized control reply".to_owned(),
            )));
        }
        if newline.is_some() {
            break;
        }
    }
    if !buffer.contains(&b'\n') {
        return Err(ControlError::Failed(FrameError(
            "truncated control reply".to_owned(),
        )));
    }
    let line = buffer
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    decode::<FromControl>(line).map_err(ControlError::Failed)
}

/// One attempt connection, and with it the attempt's lease: the peer
/// cancels the guest attempt when this stream ends before `done`.
pub struct AttemptConnection {
    stream: UnixStream,
    buffer: Vec<u8>,
    total: u64,
    eof: bool,
}

/// What one bounded read established.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // One bounded decoded frame, never a queued array.
pub enum Within {
    /// One complete frame.
    Frame(FromVm),
    /// The timeout elapsed with the peer silent; the attempt is neither
    /// over nor failed.
    Idle,
    /// The peer closed its end; no further frame can arrive.
    End,
}

impl AttemptConnection {
    /// Connects to the attempt socket.
    ///
    /// # Errors
    /// [`FrameError`] when the socket does not answer.
    pub fn connect(path: &Path) -> Result<Self, FrameError> {
        let stream = UnixStream::connect(path)
            .map_err(|error| FrameError(format!("the attempt socket does not answer: {error}")))?;
        stream.set_nonblocking(true).map_err(|error| {
            FrameError(format!(
                "the attempt socket cannot become nonblocking: {error}"
            ))
        })?;
        Ok(AttemptConnection {
            stream,
            buffer: Vec::new(),
            total: 0,
            eof: false,
        })
    }

    /// Sends one frame.
    ///
    /// # Errors
    /// [`FrameError`] when the write fails.
    pub fn send(&mut self, frame: &ToVm) -> Result<(), FrameError> {
        self.send_within(frame, HANDSHAKE_TIMEOUT)
    }

    /// [`AttemptConnection::send`] whose write may block no longer than
    /// `budget` (a peer that stops reading cannot hold the caller past its
    /// own deadline); later sends get [`HANDSHAKE_TIMEOUT`] again.
    ///
    /// # Errors
    /// [`FrameError`] when the write fails or does not complete in time.
    pub fn send_within(&mut self, frame: &ToVm, budget: Duration) -> Result<(), FrameError> {
        let line = encode(frame)?;
        write_before(&self.stream, &line, Instant::now() + budget, || false).map_err(|error| {
            FrameError(format!(
                "the attempt stream failed to write within {}ms: {error}",
                budget.as_millis()
            ))
        })
    }

    /// A writer for the independent credential watch. After Run, the watch
    /// is the only frame writer; cancellation may half-close either clone.
    pub(super) fn clone_writer(&self) -> std::io::Result<UnixStream> {
        self.stream.try_clone()
    }

    /// Half-closes the write side: the lease's end-of-file, which cancels
    /// the guest attempt while leaving the peer free to report the outcome.
    ///
    /// # Errors
    /// The shutdown error; a caller mid-cancellation ignores it.
    pub fn shutdown_write(&self) -> std::io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Write)
    }

    /// Whether a complete NDJSON line is already buffered in memory.
    #[must_use]
    pub fn has_buffered_line(&self) -> bool {
        self.buffer.contains(&b'\n')
    }

    /// Polls both this attempt socket and an interactive terminal descriptor
    /// `stdin_fd` until either is readable, a signal interrupts `poll`
    /// (`SIGWINCH`), or `timeout` expires. Returns `(socket_ready, stdin_ready)`.
    ///
    /// # Errors
    /// A `poll` error other than `EINTR`.
    pub fn poll_with_stdin(
        &self,
        stdin_fd: std::os::fd::RawFd,
        timeout: Duration,
    ) -> std::io::Result<(bool, bool)> {
        use std::os::fd::AsRawFd as _;
        let millis = if self.has_buffered_line() {
            0
        } else {
            i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX)
        };
        let mut fds = [
            libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stdin_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid 2-element `pollfd` array with live fds.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                return Ok((self.has_buffered_line(), false));
            }
            return Err(error);
        }
        let sock_ready = self.has_buffered_line()
            || (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0;
        let stdin_ready = (fds[1].revents & libc::POLLIN) != 0;
        Ok((sock_ready, stdin_ready))
    }

    /// Reads one frame, or reports silence or end, within `timeout`.
    ///
    /// # Errors
    /// [`FrameError`] when the stream fails or the peer leaves the
    /// protocol. A peer error frame decodes as [`FromVm::Error`] and is the
    /// caller's to decide on; only the transport itself errors here.
    pub fn next_frame_within(&mut self, timeout: Duration) -> Result<Within, FrameError> {
        match self.next_line(Some(timeout)) {
            Err(error) if error.0 == IDLE => Ok(Within::Idle),
            Err(error) => Err(error),
            Ok(None) => Ok(Within::End),
            Ok(Some(line)) => decode::<FromVm>(&line).map(Within::Frame),
        }
    }

    /// Reads one frame, blocking until the peer answers, ends, or fails:
    /// the handshake's shape, bounded by [`HANDSHAKE_TIMEOUT`].
    ///
    /// # Errors
    /// [`FrameError`] when the stream fails, the peer leaves the protocol,
    /// or it stays silent past the handshake budget.
    pub fn next_frame(&mut self) -> Result<Option<FromVm>, FrameError> {
        match self.next_line(Some(HANDSHAKE_TIMEOUT)) {
            Err(error) if error.0 == IDLE => Err(FrameError(format!(
                "the peer answered no frame within {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            ))),
            Err(error) => Err(error),
            Ok(None) => Ok(None),
            Ok(Some(line)) => decode::<FromVm>(&line).map(Some),
        }
    }

    fn next_line(&mut self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, FrameError> {
        let deadline = timeout.map(|budget| std::time::Instant::now() + budget);
        loop {
            if let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=position).collect();
                line.pop();
                if line.len() > protocol::MAX_FRAME {
                    return Err(FrameError("oversized frame".to_owned()));
                }
                return Ok(Some(line));
            }
            if self.buffer.len() > protocol::MAX_FRAME {
                return Err(FrameError("oversized frame".to_owned()));
            }
            if self.eof {
                return Ok(None);
            }
            let remaining =
                deadline.map(|at| at.saturating_duration_since(std::time::Instant::now()));
            if remaining.is_some_and(|d| d.is_zero()) {
                return Err(FrameError(IDLE.to_owned()));
            }
            if let Some(remaining) = remaining
                && !wait_readable(&self.stream, remaining).map_err(|e| FrameError(e.to_string()))?
            {
                return Err(FrameError(IDLE.to_owned()));
            }
            let mut chunk = [0u8; 16384];
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    self.eof = true;
                    if !self.buffer.is_empty() {
                        return Err(FrameError("truncated attempt frame".to_owned()));
                    }
                    return Ok(None);
                }
                Ok(read) => {
                    self.total += read as u64;
                    if self.total > protocol::MAX_TOTAL {
                        return Err(FrameError("total transport limit exceeded".to_owned()));
                    }
                    self.buffer.extend_from_slice(&chunk[..read]);
                }
                // One bounded read's silence is not a failure; the caller
                // decides between idle and expired.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(FrameError(IDLE.to_owned()));
                }
                Err(error) => {
                    return Err(FrameError(format!("the attempt stream failed: {error}")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// Stands in for `ukai-vm`: answers one control request with a scripted
    /// reply, the Rust form of `test_attempt.py`'s fake custodian.
    struct FakeServer {
        path: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    impl FakeServer {
        fn answering(reply: &'static str) -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("permissions");
            let path = dir.path().join("control.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path).expect("binds");
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buffer = [0u8; 512];
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            FakeServer { path, _dir: dir }
        }
    }

    #[test]
    fn a_stop_request_is_answered_by_the_scripted_peer() {
        let server = FakeServer::answering(
            "{\"event\":\"stopping\",\"schema\":\"ukai.jail.vm-control/1\"}\n",
        );
        let reply = control_round_trip(&server.path, ToControl::Stop).expect("replies");
        assert_eq!(
            reply,
            FromControl::Stopping {
                schema: protocol::SCHEMA_CONTROL.to_owned(),
            }
        );
    }

    #[test]
    fn an_absent_socket_is_absent_and_not_a_protocol_failure() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("control.sock");
        assert!(matches!(
            control_round_trip(&path, ToControl::Status),
            Err(ControlError::Absent)
        ));
    }

    #[test]
    fn a_peer_that_leaves_the_protocol_is_a_failure_not_absence() {
        let server = FakeServer::answering("not the protocol\n");
        assert!(matches!(
            control_round_trip(&server.path, ToControl::Status),
            Err(ControlError::Failed(_))
        ));
    }

    #[test]
    fn an_attempt_connection_frames_both_directions() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("attempt.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("binds");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let read = stream.read(&mut chunk).expect("reads");
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(1).any(|window| window == b"\n") {
                    break;
                }
            }
            let frame = decode::<ToVm>(&buffer).expect("the host spoke the protocol");
            assert_eq!(frame, ToVm::Run);
            let ready = FromVm::Ready {
                guest_program_catalog_sha256: None,
                schema: protocol::SCHEMA_ATTEMPT.to_owned(),
                boot_id: "boot-1".to_owned(),
                disk_sha256: "d".repeat(64),
                helper_sha256: "h".repeat(64),
                custodian_sha256: "c".repeat(64),
                seed_sha256: "s".repeat(64),
                vsock_port: 1024,
                guest_contracts: Some(protocol::GuestContracts {
                    sampled_exposure: None,
                    native_program: None,
                    secret_revocation: Some(protocol::SECRET_REVOCATION_CONTRACT.into()),
                    journal_export: Some(protocol::JOURNAL_EXPORT_CONTRACT.into()),
                    ..protocol::GuestContracts::default()
                }),
            };
            let line = encode(&ready).expect("encodes");
            stream.write_all(&line).expect("writes");
        });
        let mut connection = AttemptConnection::connect(&path).expect("connects");
        connection.send(&ToVm::Run).expect("sends");
        let frame = connection.next_frame().expect("reads").expect("a frame");
        assert!(matches!(frame, FromVm::Ready { .. }));
    }
}

#[cfg(test)]
mod bound_regressions {
    use super::*;

    #[test]
    fn partial_control_writes_do_not_restart_the_absolute_budget() {
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let received = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&received);
        let drain = std::thread::spawn(move || {
            let mut buffer = [0; 16384];
            while let Ok(n) = reader.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                count.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        let result = write_before(
            &writer,
            &vec![b'x'; 4 * 1024 * 1024],
            start + Duration::from_millis(100),
            || false,
        );
        let elapsed = start.elapsed();
        writer.shutdown(std::net::Shutdown::Both).unwrap();
        drain.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        assert!(received.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    fn pair() -> (AttemptConnection, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        (
            AttemptConnection {
                stream: a,
                buffer: Vec::new(),
                total: 0,
                eof: false,
            },
            b,
        )
    }

    #[test]
    fn attempt_line_tail_total_and_truncation_are_independent_bounds() {
        let (mut connection, _) = pair();
        connection.buffer = vec![b'x'; protocol::MAX_FRAME + 1];
        assert!(
            connection
                .next_line(Some(Duration::from_millis(10)))
                .unwrap_err()
                .0
                .contains("oversized")
        );
        connection.buffer.push(b'\n');
        assert!(
            connection
                .next_line(Some(Duration::from_millis(10)))
                .unwrap_err()
                .0
                .contains("oversized")
        );
        let (mut connection, mut peer) = pair();
        connection.total = protocol::MAX_TOTAL;
        peer.write_all(b"\n").unwrap();
        assert!(
            connection
                .next_line(Some(Duration::from_millis(10)))
                .unwrap_err()
                .0
                .contains("total transport")
        );
        let (mut connection, mut peer) = pair();
        peer.write_all(b"{\"event\":\"done\",\"exit_code\":0}")
            .unwrap();
        drop(peer);
        let error = connection.next_frame().unwrap_err();
        assert!(error.0.contains("truncated"), "{error}");
    }

    #[test]
    fn trickled_bytes_do_not_restart_attempt_deadline() {
        let (mut connection, mut peer) = pair();
        let sender = std::thread::spawn(move || {
            for _ in 0..40 {
                if peer.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let start = std::time::Instant::now();
        assert!(matches!(
            connection
                .next_frame_within(Duration::from_millis(40))
                .unwrap(),
            Within::Idle
        ));
        assert!(start.elapsed() < Duration::from_millis(150));
        drop(connection);
        sender.join().unwrap();
    }

    #[test]
    fn oversized_control_reply_is_refused_before_decoding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let sender = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut request = [0u8; 64];
            let _ = peer.read(&mut request);
            let _ = peer.write_all(&vec![b' '; protocol::MAX_FRAME + 1]);
            let _ = peer.write_all(b"\n");
        });
        let error = control_round_trip(&path, ToControl::Status).unwrap_err();
        assert!(
            error.to_string().contains("oversized control reply"),
            "{error}"
        );
        sender.join().unwrap();
    }
}
