mod cache;
mod cli;
mod config;
mod core;
mod diagnostics;
mod dns;
mod dpi;
mod gui;
mod logging;
mod resolver;
mod server;
mod sysdns;
mod validation;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::Command::parse(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("Ошибка аргументов: {error}");
            eprintln!("Запустите `obscura-local help` для справки.");
            return ExitCode::FAILURE;
        }
    };
    match command.execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Ошибка: {error:#}");
            ExitCode::FAILURE
        }
    }
}