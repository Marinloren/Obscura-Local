//! Windows packet backend built on WinDivert.
//!
//! The DLL is loaded dynamically at runtime (no link-time dependency), so the
//! program builds and runs on machines without WinDivert installed; the engine
//! simply reports that DPI circumvention is unavailable until `WinDivert.dll`
//! and `WinDivert64.sys` are placed next to the executable.

use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::OnceLock;

use anyhow::{bail, Context, Result};

use crate::dpi::engine::{Backend, Packet};

type HMODULE = *mut c_void;
type LPCSTR = *const c_char;
type HANDLE = *mut c_void;
type BOOL = i32;

const INVALID_HANDLE: isize = -1;
const SHUTDOWN_BOTH: u32 = 3;
const MAX_PACKET: usize = 65536;
const ADDR_SIZE: usize = 128;
/// `WINDIVERT_PARAM_QUEUE_TIME` from the WinDivert 2.x API.
const PARAM_QUEUE_TIME: i32 = 1;
/// How long captured packets may wait in the queue, in milliseconds. The
/// per-host probe holds the first ClientHello for about a second while it
/// picks a strategy, so the default of 2 s is too tight.
const QUEUE_TIME_MS: u64 = 5000;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(name: LPCSTR) -> HMODULE;
    fn GetProcAddress(module: HMODULE, name: LPCSTR) -> *mut c_void;
    fn FreeLibrary(module: HMODULE) -> BOOL;
    fn GetLastError() -> u32;
}

type WinDivertOpenFn = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> HANDLE;
type WinDivertRecvFn =
    unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut c_void) -> BOOL;
type WinDivertSendFn =
    unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const c_void) -> BOOL;
type WinDivertShutdownFn = unsafe extern "system" fn(HANDLE, u32) -> BOOL;
type WinDivertCloseFn = unsafe extern "system" fn(HANDLE) -> BOOL;
type WinDivertSetParamFn = unsafe extern "system" fn(HANDLE, i32, u64) -> BOOL;

/// Resolved WinDivert entry points.
struct Funcs {
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
    send: WinDivertSendFn,
    shutdown: WinDivertShutdownFn,
    close: WinDivertCloseFn,
    set_param: Option<WinDivertSetParamFn>,
}

/// A live WinDivert handle.
pub struct WinDivertBackend {
    lib: HMODULE,
    funcs: Funcs,
    /// WinDivert handle as an atomic integer; zero means "closed". Stored
    /// atomically so `close` can release the capture from the controller
    /// thread even while background probe threads still hold an `Arc` to the
    /// backend (dropping the last `Arc` would keep the capture attached).
    handle: AtomicIsize,
}

// The handle is only used from the engine thread plus `shutdown`, which is
// documented as safe to call from another thread.
unsafe impl Send for WinDivertBackend {}
unsafe impl Sync for WinDivertBackend {}

impl WinDivertBackend {
    /// Open a handle with the given WinDivert filter.
    pub fn open(filter: &str) -> Result<Self> {
        let (lib, funcs) = load_library()?;
        let c_filter = CString::new(filter).context("invalid filter string")?;
        let handle = unsafe { (funcs.open)(c_filter.as_ptr(), 0, 0, 0) };
        if handle as isize == INVALID_HANDLE {
            let error = last_error();
            unsafe { FreeLibrary(lib) };
            bail!("WinDivertOpen failed: {error}");
        }
        if let Some(set_param) = funcs.set_param {
            // Best effort: older DLLs may not support the call.
            unsafe {
                set_param(handle, PARAM_QUEUE_TIME, QUEUE_TIME_MS);
            }
        }
        Ok(Self {
            lib,
            funcs,
            handle: AtomicIsize::new(handle as isize),
        })
    }

    /// Current handle, or `None` once `close` has run.
    fn current_handle(&self) -> Option<HANDLE> {
        let handle = self.handle.load(Ordering::SeqCst);
        if handle == 0 || handle == INVALID_HANDLE {
            None
        } else {
            Some(handle as HANDLE)
        }
    }

    /// Close the WinDivert handle exactly once, releasing the capture.
    fn close_handle(&self) {
        let handle = self.handle.swap(0, Ordering::SeqCst);
        if handle != 0 && handle != INVALID_HANDLE {
            unsafe {
                (self.funcs.close)(handle as HANDLE);
            }
        }
    }
}

impl Backend for WinDivertBackend {
    fn recv(&self) -> Option<Packet> {
        let handle = self.current_handle()?;
        let mut buffer = vec![0u8; MAX_PACKET];
        let mut received: u32 = 0;
        let mut addr = vec![0u8; ADDR_SIZE];
        let ok = unsafe {
            (self.funcs.recv)(
                handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut received,
                addr.as_mut_ptr() as *mut c_void,
            )
        };
        if ok == 0 {
            return None;
        }
        buffer.truncate(received as usize);
        Some(Packet { data: buffer, addr })
    }

    fn send(&self, packet: &Packet) -> Result<()> {
        let Some(handle) = self.current_handle() else {
            bail!("WinDivert handle is closed");
        };
        let ok = unsafe {
            (self.funcs.send)(
                handle,
                packet.data.as_ptr() as *const c_void,
                packet.data.len() as u32,
                ptr::null_mut(),
                packet.addr.as_ptr() as *const c_void,
            )
        };
        if ok == 0 {
            bail!("WinDivertSend failed: {}", last_error());
        }
        Ok(())
    }

    fn shutdown(&self) {
        if let Some(handle) = self.current_handle() {
            unsafe {
                (self.funcs.shutdown)(handle, SHUTDOWN_BOTH);
            }
        }
    }

    fn close(&self) {
        self.close_handle();
    }
}

impl Drop for WinDivertBackend {
    fn drop(&mut self) {
        self.close_handle();
        unsafe {
            FreeLibrary(self.lib);
        }
    }
}

/// Load `WinDivert.dll` and resolve the entry points we use.
fn load_library() -> Result<(HMODULE, Funcs)> {
    let path = locate_dll().context("WinDivert.dll не найден рядом с приложением")?;
    let c_path = CString::new(path.to_string_lossy().as_bytes().to_vec())
        .context("invalid WinDivert.dll path")?;
    let lib = unsafe { LoadLibraryA(c_path.as_ptr()) };
    if lib.is_null() {
        bail!("не удалось загрузить WinDivert.dll: {}", last_error());
    }

    let open = resolve::<WinDivertOpenFn>(lib, "WinDivertOpen");
    let recv = resolve::<WinDivertRecvFn>(lib, "WinDivertRecv");
    let send = resolve::<WinDivertSendFn>(lib, "WinDivertSend");
    let shutdown = resolve::<WinDivertShutdownFn>(lib, "WinDivertShutdown");
    let close = resolve::<WinDivertCloseFn>(lib, "WinDivertClose");
    let set_param = resolve::<WinDivertSetParamFn>(lib, "WinDivertSetParam");
    let (Some(open), Some(recv), Some(send), Some(shutdown), Some(close)) =
        (open, recv, send, shutdown, close)
    else {
        unsafe { FreeLibrary(lib) };
        bail!("в WinDivert.dll отсутствуют необходимые функции");
    };
    Ok((
        lib,
        Funcs {
            open,
            recv,
            send,
            shutdown,
            close,
            set_param,
        },
    ))
}

/// Resolve one exported function, returning `None` when it is missing.
fn resolve<T: Copy>(lib: HMODULE, name: &str) -> Option<T> {
    let c_name = CString::new(name).ok()?;
    let raw = unsafe { GetProcAddress(lib, c_name.as_ptr()) };
    if raw.is_null() {
        return None;
    }
    Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&raw) })
}

/// Search for `WinDivert.dll` in the usual locations.
fn locate_dll() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("WINDIVERT_PATH") {
        candidates.push(PathBuf::from(dir).join("WinDivert.dll"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("WinDivert.dll"));
            candidates.push(dir.join("windivert").join("WinDivert.dll"));
            candidates.push(dir.join("vendor").join("windivert").join("x64").join("WinDivert.dll"));
        }
    }
    candidates.into_iter().find(|path| path.is_file())
}

fn last_error() -> String {
    let code = unsafe { GetLastError() };
    format!("os error {code}")
}

/// Whether the WinDivert DLL can be located. Used by the UI to explain why
/// the feature is unavailable.
pub fn available() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| locate_dll().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_dll_is_safe_to_call() {
        // Must not panic even when the DLL is absent.
        let _ = locate_dll();
    }
}