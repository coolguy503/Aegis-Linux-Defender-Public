//! `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` protocol between `aegisd` and `aegis-scand`,
//! plus the manifest schema for privilege-separated feed validation.

use serde::{Deserialize, Serialize};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr;
use std::time::Duration;

/// Maximum packet size for `SOCK_SEQPACKET` control messages between `aegisd` and `aegis-scand`.
pub const MAX_SEQPACKET_BYTES: usize = 16_384;

/// Request sent from `aegisd` to `aegis-scand` over `SOCK_SEQPACKET`.
/// When `op == ScandOp::ScanFd`, an open read-only file descriptor is attached via `SCM_RIGHTS`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScandRequest {
    pub req_id: u64,
    pub op: ScandOp,
}

/// Operation requested from `aegis-scand`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScandOp {
    /// Scan the attached `SCM_RIGHTS` file descriptor.
    ScanFd {
        max_file_size_bytes: u64,
        filename_hint: String,
    },
    /// Query worker readiness, loaded YARA file count, hash count, and `clamd` state.
    Ping,
    /// Reload YARA rules and read-only SHA256 feed database from `/var/lib/aegis/feeds`.
    Reload,
}

/// Response returned from `aegis-scand` to `aegisd` over `SOCK_SEQPACKET`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScandResponse {
    pub req_id: u64,
    pub verdict: ScandVerdict,
}

/// Verdict variants returned by `aegis-scand`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ScandVerdict {
    Clean {
        sha256: String,
    },
    Skipped {
        reason: String,
    },
    Malicious {
        sha256: String,
        engine: String,
        signature: String,
    },
    Pong {
        pid: u32,
        yara_files_loaded: usize,
        threat_hashes_count: u64,
        clamd_available: bool,
    },
    Reloaded {
        yara_files_loaded: usize,
        threat_hashes_count: u64,
    },
    Error {
        message: String,
    },
}

/// Manifest written by the unprivileged validator (`aegis-scand --validate-staging`)
/// into `/var/lib/aegis/staging/verified/VALIDATED.manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedManifest {
    pub validator_uid: u32,
    pub validated_at_rfc3339: String,
    pub entries: Vec<ValidatedFeedEntry>,
    pub preserved_notes: Vec<(String, String)>,
}

/// Single verified artifact entry inside `ValidatedManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedFeedEntry {
    pub feed_name: String,
    pub verified_rel_path: String,
    pub live_rel_path: String,
    pub item_count: u64,
    pub sha256: String,
    pub copy_to_system_clamav: bool,
}

/// Binds a listening `AF_UNIX` `SOCK_SEQPACKET` socket at `path`.
pub fn bind_seqpacket_listener(path: &Path, backlog: i32) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let (addr, addr_len) = make_sockaddr_un(path)?;
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let lrc = unsafe { libc::listen(fd, backlog) };
    if lrc < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(owned)
}

/// Connects to an `AF_UNIX` `SOCK_SEQPACKET` socket at `path` and configures send/recv timeouts.
pub fn connect_seqpacket(path: &Path, timeout: Duration) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_socket_timeout(fd, timeout)?;

    let (addr, addr_len) = make_sockaddr_un(path)?;
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(owned)
}

/// Accepts an incoming connection on a `SOCK_SEQPACKET` listener.
pub fn accept_seqpacket(listener_fd: RawFd, timeout: Duration) -> io::Result<OwnedFd> {
    let client_fd = unsafe {
        libc::accept4(
            listener_fd,
            ptr::null_mut(),
                      ptr::null_mut(),
                      libc::SOCK_CLOEXEC,
        )
    };
    if client_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(client_fd) };
    set_socket_timeout(client_fd, timeout)?;
    Ok(owned)
}

/// Configures `SO_RCVTIMEO` and `SO_SNDTIMEO` on `fd`.
pub fn set_socket_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &tv as *const libc::timeval as *const libc::c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Sends a `SOCK_SEQPACKET` datagram with an optional `SCM_RIGHTS` file descriptor attached.
pub fn send_seqpacket(
    sock_fd: RawFd,
    payload: &[u8],
    attached_fd: Option<RawFd>,
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };

    #[repr(C)]
    union CmsgSpace {
        hdr: libc::cmsghdr,
        buf: [u8; 64],
    }

    let mut cmsg_space: CmsgSpace = unsafe { zeroed() };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if let Some(fd_to_send) = attached_fd {
        let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
        msg.msg_control = unsafe { cmsg_space.buf.as_mut_ptr() as *mut libc::c_void };
        msg.msg_controllen = space;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null() {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize;
                let data_ptr = libc::CMSG_DATA(cmsg) as *mut RawFd;
                ptr::write_unaligned(data_ptr, fd_to_send);
            }
        }
    }

    let sent = unsafe { libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete SOCK_SEQPACKET write",
        ));
    }
    Ok(())
}

/// Receives a `SOCK_SEQPACKET` datagram and extracts an optional `SCM_RIGHTS` file descriptor.
pub fn recv_seqpacket(
    sock_fd: RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };

    #[repr(C)]
    union CmsgSpace {
        hdr: libc::cmsghdr,
        buf: [u8; 64],
    }

    let mut cmsg_space: CmsgSpace = unsafe { zeroed() };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_space.buf.as_mut_ptr() as *mut libc::c_void };
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;

    let n = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "SOCK_SEQPACKET peer closed connection",
        ));
    }

    let mut received_fd: Option<OwnedFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                let raw_fd = ptr::read_unaligned(data_ptr);
                if raw_fd >= 0 {
                    if received_fd.is_none() {
                        received_fd = Some(OwnedFd::from_raw_fd(raw_fd));
                    } else {
                        libc::close(raw_fd);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok((n as usize, received_fd))
}

fn make_sockaddr_un(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut addr: libc::sockaddr_un = unsafe { zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket path exceeds sun_path maximum length",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let len = (size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
    Ok((addr, len))
}
