// Release builds use the Windows GUI subsystem so no console window opens
// when the app is started from Explorer or a shortcut. CLI commands launched
// from a terminal attach to the parent console to keep printing output.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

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

/// Release builds have no console of their own. When the binary is invoked
/// with command-line arguments (CLI mode), attach to the console of the
/// launching terminal and point stdout/stderr at it.
#[cfg(all(windows, not(debug_assertions)))]
mod console {
    use std::ffi::c_void;

    type Handle = *mut c_void;

    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn SetStdHandle(which: u32, handle: Handle) -> i32;
    }

    pub fn attach_parent_console() {
        unsafe {
            if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
                return;
            }
            let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
            let handle = CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if !handle.is_null() && handle as isize != -1 {
                SetStdHandle(STD_OUTPUT_HANDLE, handle);
                SetStdHandle(STD_ERROR_HANDLE, handle);
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    #[cfg(all(windows, not(debug_assertions)))]
    if !args.is_empty() {
        console::attach_parent_console();
    }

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