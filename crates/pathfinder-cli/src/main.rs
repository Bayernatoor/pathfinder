//! Entry point for the `pathfinder` CLI binary.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

mod args;
mod backend;
mod commands;
mod render;

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;

use crate::args::{Cli, Command};
use crate::commands::{run_audit, run_health, run_plan, run_psbt, run_trace};
use crate::render::sanitize_terminal;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let color =
        !cli.no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal();

    let result = match cli.command {
        Command::Health(args) => run_health(args, color).await,
        Command::Audit(args) => run_audit(args, color).await,
        Command::Trace(args) => run_trace(args, color).await,
        Command::Psbt(args) => run_psbt(args, color),
        Command::Plan(args) => run_plan(args, color),
    };

    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {}", sanitize_terminal(&msg));
            ExitCode::FAILURE
        }
    }
}
