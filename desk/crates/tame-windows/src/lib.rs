//! Windows adapter.
//!
//! Today: the named-pipe transport for the hook shim (Rust std has no named-pipe server).
//! Next (design A.3): ETW consumers (ferrisetw), WFP user-mode filters, App Control for Business policy,
//! TPM 2.0 key via CNG. No kernel driver in v1.
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::os::windows::io::FromRawHandle;
use std::sync::Arc;
use std::time::Duration;
use std::{io, ptr, thread};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

pub const DEFAULT_SOCKET: &str = r"\\.\pipe\tamed";

/// This computer's name, for its default device ID.
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// SYSTEM and Administrators: full control. Authenticated Users: read/write, because they run the hook shim.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

/// Client side: open the pipe, retrying briefly while every instance is busy.
/// ponytail: the shim trusts whoever owns the pipe name; verify the server is SYSTEM
/// (GetNamedPipeServerProcessId + token check) before enforcement goes live, against pipe squatting.
pub fn connect(path: &str) -> io::Result<File> {
    for _ in 0..50 {
        match OpenOptions::new().read(true).write(true).open(path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => thread::sleep(Duration::from_millis(10)),
            other => return other,
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY as i32))
}

/// Server side: accept forever, handing each connection and its client PID to `handle` on its own thread.
pub fn serve<F>(path: &str, handle: F) -> io::Result<()>
where
    F: Fn(Option<u32>, &File) + Send + Sync + 'static,
{
    let handle = Arc::new(handle);
    let name: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let sddl: Vec<u16> = SDDL.encode_utf16().chain([0]).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // The descriptor lives as long as the process, so it is never LocalFree'd.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    // The first instance must be ours: fail instead of joining a name another process already created.
    let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    loop {
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        first = 0;
        let connected = unsafe { ConnectNamedPipe(h, ptr::null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected {
            unsafe { CloseHandle(h) };
            continue;
        }
        let mut pid = 0u32;
        let pid = (unsafe { GetNamedPipeClientProcessId(h, &mut pid) } != 0).then_some(pid);
        let pipe = unsafe { File::from_raw_handle(h) };
        let handle = Arc::clone(&handle);
        thread::spawn(move || handle(pid, &pipe));
    }
}
