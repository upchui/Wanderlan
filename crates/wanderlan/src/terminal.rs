//! What the commands print. `println!` and its like mean these macros in
//! the whole program (this module is the first of `main.rs`): nothing they
//! print is anything a terminal acts on but a line break or a tab, wherever
//! a text came from ([`wanderlan_core::text`]: the status, the log and the
//! configuration hold what other sites sent). The terminal UI draws with
//! ratatui, which leaves control characters out.
//!
//! A reader that goes before the end (`wanderlan history | head`) ends the
//! program, as it ends every other one.

use std::io::{ErrorKind, Write as _, stderr, stdout};
use std::sync::atomic::{AtomicBool, Ordering};

/// How the shell sees a program that a pipe without a reader ends (SIGPIPE,
/// which Rust programs ignore).
const PIPE_CLOSED: i32 = 128 + 13;

/// Set once what a script may wait for is printed ([`rest_may_go`]).
static REST_MAY_GO: AtomicBool = AtomicBool::new(false);

/// From here on a reader that has what it wanted is no error: the rest comes
/// after a wait, during which a script that takes one line of it
/// (`wanderlan invite | awk '...; exit'`) is long gone.
pub fn rest_may_go() {
    REST_MAY_GO.store(true, Ordering::Relaxed);
}

/// Prints `text` as it is.
pub fn out(text: &str) {
    if let Err(e) = stdout().write_all(text.as_bytes()) {
        if e.kind() == ErrorKind::BrokenPipe {
            let done = REST_MAY_GO.load(Ordering::Relaxed);
            std::process::exit(if done { 0 } else { PIPE_CLOSED });
        }
        err(&format!("wanderlan: cannot print: {e}\n"));
        std::process::exit(1);
    }
}

/// Prints `text` as it is to the standard error, if anybody reads that.
pub fn err(text: &str) {
    let _ = stderr().write_all(text.as_bytes());
}

macro_rules! print {
    ($($arg:tt)*) => {
        $crate::terminal::out(&::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}

macro_rules! println {
    () => { $crate::terminal::out("\n") };
    ($($arg:tt)*) => {
        $crate::terminal::out(&(::wanderlan_core::text::lines(&::std::format!($($arg)*)) + "\n"))
    };
}

macro_rules! eprint {
    ($($arg:tt)*) => {
        $crate::terminal::err(&::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}

macro_rules! eprintln {
    () => { $crate::terminal::err("\n") };
    ($($arg:tt)*) => {
        $crate::terminal::err(&(::wanderlan_core::text::lines(&::std::format!($($arg)*)) + "\n"))
    };
}
