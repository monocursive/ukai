//! Host-side interactive PTY relay session for the macOS warm microVM.
//!
//! When an interactive attempt runs inside the warm Linux guest (`PTY_CONTRACT`),
//! the macOS supervisor puts the operator's controlling terminal into raw mode,
//! watches `SIGWINCH` for window-size changes, relays keystrokes (`ToVm::Stdin`)
//! and resizes (`ToVm::Resize`) over the attempt socket, and guarantees clean
//! `termios` + terminal-attribute restoration on drop.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::protocol::PtySpec;

/// Default fallback dimensions when `TIOCGWINSZ` reports zeroes.
const DEFAULT_ROWS: u16 = 24;
const DEFAULT_COLS: u16 = 80;

/// Best-effort ANSI cleanup written on interactive session exit so a crashed
/// or interrupted TUI inside the guest never leaves mouse tracking, bracketed
/// paste, or hidden caret enabled on the operator's terminal.
const TERMINAL_RESET: &[u8] =
    b"\x1b[0m\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l";

static WINCH_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigwinch(_signal: libc::c_int) {
    WINCH_PENDING.store(true, Ordering::SeqCst);
}

/// Queries the terminal window dimensions of `fd` via `TIOCGWINSZ`, falling
/// back to 24×80 when unavailable or zero.
#[must_use]
pub(crate) fn window_size(fd: RawFd) -> PtySpec {
    // SAFETY: `winsize` is a plain POD struct filled by `ioctl(TIOCGWINSZ)`.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `ioctl` writes only into `ws` for the given descriptor.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) };
    if rc == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        PtySpec {
            rows: ws.ws_row,
            cols: ws.ws_col,
        }
    } else {
        PtySpec {
            rows: DEFAULT_ROWS,
            cols: DEFAULT_COLS,
        }
    }
}

/// Active host-side raw-mode PTY guard. Restores original `termios` and the
/// prior `SIGWINCH` handler unconditionally when dropped.
pub(crate) struct HostPtySession {
    fd: RawFd,
    saved_termios: libc::termios,
    saved_winch: Option<libc::sigaction>,
    last_size: PtySpec,
}

impl HostPtySession {
    /// Enters raw mode on `fd` and installs the `SIGWINCH` handler.
    ///
    /// # Errors
    /// Returns an I/O error if `fd` is not a terminal or `tcgetattr`/`tcsetattr`
    /// fails.
    pub(crate) fn enter(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: `termios` is writable POD storage filled by `tcgetattr`.
        let mut saved_termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `tcgetattr` reads terminal attributes of `fd` into `saved_termios`.
        if unsafe { libc::tcgetattr(fd, &raw mut saved_termios) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut raw = saved_termios;
        // SAFETY: `cfmakeraw` modifies only the caller-owned `termios` struct.
        unsafe { libc::cfmakeraw(&raw mut raw) };
        // Keep `VMIN = 1, VTIME = 0`; `poll()` gates every read so we never
        // mutate the operator's terminal `O_NONBLOCK` flag.
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: `tcsetattr` applies the valid `raw` termios to `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw const raw) } != 0 {
            return Err(std::io::Error::last_os_error());
        }

        WINCH_PENDING.store(false, Ordering::SeqCst);
        // SAFETY: `sigaction` is POD storage; `handle_sigwinch` only sets an atomic.
        let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: `sigaction` is POD storage zero-initialized before populating fields.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_sigwinch as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `sigemptyset` initializes `sa_mask`.
        unsafe { libc::sigemptyset(&raw mut action.sa_mask) };
        // SAFETY: installs async-signal-safe `SIGWINCH` handler and stores prior action.
        let saved_winch =
            if unsafe { libc::sigaction(libc::SIGWINCH, &raw const action, &raw mut prev) } == 0 {
                Some(prev)
            } else {
                None
            };

        let last_size = window_size(fd);
        Ok(Self {
            fd,
            saved_termios,
            saved_winch,
            last_size,
        })
    }

    /// The underlying terminal descriptor (`STDIN_FILENO` in production).
    #[must_use]
    pub(crate) fn fd(&self) -> RawFd {
        self.fd
    }

    /// Returns the new window size if `SIGWINCH` fired and dimensions changed.
    pub(crate) fn take_resize(&mut self) -> Option<PtySpec> {
        if !WINCH_PENDING.swap(false, Ordering::SeqCst) {
            return None;
        }
        let current = window_size(self.fd);
        if current != self.last_size {
            self.last_size = current;
            Some(current)
        } else {
            None
        }
    }
}

impl Drop for HostPtySession {
    fn drop(&mut self) {
        if let Some(prev) = &self.saved_winch {
            // SAFETY: restores the prior `SIGWINCH` handler captured in `enter`.
            unsafe {
                libc::sigaction(libc::SIGWINCH, prev, std::ptr::null_mut());
            }
        }
        // SAFETY: restores original `termios` captured in `enter`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSAFLUSH, &raw const self.saved_termios);
            let _ = libc::write(
                self.fd,
                TERMINAL_RESET.as_ptr().cast(),
                TERMINAL_RESET.len(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    fn open_pty_pair() -> (OwnedFd, OwnedFd) {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` populates `master` and `slave` with fresh descriptors.
        let rc = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());
        // SAFETY: descriptors were freshly allocated by `openpty`.
        unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
    }

    #[test]
    fn raw_mode_resize_and_restore_on_real_pty() {
        let (master, slave) = open_pty_pair();
        let initial = libc::winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `ioctl(TIOCSWINSZ)` sets window size on our owned PTY master.
        let set_rc =
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const initial) };
        assert_eq!(set_rc, 0);
        assert_eq!(
            window_size(slave.as_raw_fd()),
            PtySpec {
                rows: 30,
                cols: 100
            }
        );

        // SAFETY: `termios` is POD storage initialized by `tcgetattr`.
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: reads termios of our owned PTY slave.
        let rc = unsafe { libc::tcgetattr(slave.as_raw_fd(), &raw mut before) };
        assert_eq!(rc, 0);
        assert_ne!(before.c_lflag & libc::ICANON, 0, "starts canonical");

        {
            let mut session = HostPtySession::enter(slave.as_raw_fd()).expect("enters raw mode");
            // SAFETY: `termios` is POD storage initialized by `tcgetattr`.
            let mut during: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: reads termios of our owned PTY slave.
            let rc = unsafe { libc::tcgetattr(slave.as_raw_fd(), &raw mut during) };
            assert_eq!(rc, 0);
            assert_eq!(during.c_lflag & libc::ICANON, 0, "raw mode disables ICANON");
            assert_eq!(during.c_lflag & libc::ECHO, 0, "raw mode disables ECHO");

            let resized = libc::winsize {
                ws_row: 48,
                ws_col: 160,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: updates window size on our owned PTY master.
            let resize_rc =
                unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const resized) };
            assert_eq!(resize_rc, 0);
            WINCH_PENDING.store(true, Ordering::SeqCst);
            assert_eq!(
                session.take_resize(),
                Some(PtySpec {
                    rows: 48,
                    cols: 160
                })
            );
            assert_eq!(session.take_resize(), None);
        }

        // SAFETY: `termios` is POD storage initialized by `tcgetattr`.
        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: verifies termios restored after drop.
        let rc = unsafe { libc::tcgetattr(slave.as_raw_fd(), &raw mut after) };
        assert_eq!(rc, 0);
        assert_eq!(
            after.c_lflag & libc::ICANON,
            before.c_lflag & libc::ICANON,
            "termios canonical flag restored on drop"
        );
    }
}
