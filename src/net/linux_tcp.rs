//! Linux-specific TCP socket helpers (unsafe FFI isolated here).

#![allow(unsafe_code)]

use std::os::unix::io::AsRawFd;

use tokio::net::TcpSocket;

/// Best-effort `TCP_FASTOPEN_CONNECT` on an outbound connect socket.
pub fn enable_fastopen_connect(socket: &TcpSocket) {
    const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
    let fd = socket.as_raw_fd();
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_FASTOPEN_CONNECT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}
