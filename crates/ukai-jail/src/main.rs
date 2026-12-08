//! Compatibility alias binary for `ukai`.
//!
//! All CLI dispatch, rendering, and §6.4 exit codes live in [`ukai_jail::app`].

fn main() -> std::process::ExitCode {
    ukai_jail::app::main()
}
