//! `wanderlan`, terminal UI and command line of wanderlan.

// Before the others: the macros that print.
#[macro_use]
mod terminal;

mod backup;
mod cli;
mod client;
mod hostinfo;
mod problems;
mod report;
mod service;
mod tui;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let args = match cli::Args::try_parse() {
        Ok(args) => args,
        Err(e) => {
            let line: Vec<String> = std::env::args_os()
                .skip(1)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return cli::parse_failed(&e, &line);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let why = format!("cannot start the async runtime: {e}");
            if let Some(code) = cli::check_failed(&args, &why) {
                return code;
            }
            eprintln!("wanderlan: {why}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(cli::run(args)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("wanderlan: {e:#}");
            ExitCode::FAILURE
        }
    }
}
