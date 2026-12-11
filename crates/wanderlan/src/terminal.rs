//! What the commands print. `println!` and its like mean these macros in
//! the whole program (this module is the first of `main.rs`): nothing they
//! print is anything a terminal acts on but a line break or a tab, wherever
//! a text came from ([`wanderlan_core::text`]: the status, the log and the
//! configuration hold what other sites sent). The terminal UI draws with
//! ratatui, which leaves control characters out.

macro_rules! print {
    ($($arg:tt)*) => {
        ::std::print!("{}", ::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}

macro_rules! println {
    () => { ::std::println!() };
    ($($arg:tt)*) => {
        ::std::println!("{}", ::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}

macro_rules! eprint {
    ($($arg:tt)*) => {
        ::std::eprint!("{}", ::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}

macro_rules! eprintln {
    () => { ::std::eprintln!() };
    ($($arg:tt)*) => {
        ::std::eprintln!("{}", ::wanderlan_core::text::lines(&::std::format!($($arg)*)))
    };
}
