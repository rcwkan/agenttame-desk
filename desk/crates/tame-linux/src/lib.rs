//! Linux adapter.
//!
//! Today: kernel peer credentials for the hook socket.
//! Next (design A.3): eBPF CO-RE programs (restricted C) loaded with libbpf-rs, fanotify permission events,
//! cgroup-BPF connect filters, TPM 2.0 device key.
#![cfg(target_os = "linux")]

use std::os::fd::RawFd;

/// Root-owned directory, so no other user can pre-create (squat) the socket.
pub const DEFAULT_SOCKET: &str = "/run/tamed.sock";

/// The daemon's own user: it, and root, may change device settings.
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// This computer's name, for its default device ID.
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if ok { String::from_utf8_lossy(&buf[..end]).into_owned() } else { String::new() }
}

/// (uid, pid) of the process on the other end of a Unix socket, as reported by the kernel.
pub fn peer(fd: RawFd) -> (Option<u32>, Option<u32>) {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let ok = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) } == 0;
    if ok { (Some(cred.uid), Some(cred.pid as u32)) } else { (None, None) }
}
