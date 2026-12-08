//! macOS (Apple silicon) adapter.
//!
//! Today: kernel peer credentials for the hook socket.
//! Next (design A.3): Endpoint Security client via the `endpoint-sec` crate (needs Apple's ES entitlement),
//! Network Extension content filter in the Swift host app, Secure Enclave device key, FSEvents/Spotlight sensors.
#![cfg(target_os = "macos")]

use std::os::fd::RawFd;

/// Root-owned directory, so no other user can pre-create (squat) the socket.
pub const DEFAULT_SOCKET: &str = "/var/run/tamed.sock";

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
    let (mut uid, mut gid) = (0, 0);
    let uid = (unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0).then_some(uid);
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    let ok = unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len) } == 0;
    (uid, ok.then_some(pid as u32))
}
