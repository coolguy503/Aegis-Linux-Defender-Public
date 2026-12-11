//! Unix domain socket client from `aegisd` to `aegis-netd` (`/run/aegis-netd/netd.sock`).
//!
//! Enforces 5 s read/write socket timeouts, a 256 KiB response line cap, and clean EOF checks.

use aegis_common::ipc::BlockedIpDto;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_NETD_SOCK: &str = "/run/aegis-netd/netd.sock";

/// Maximum response line length accepted from `aegis-netd` (256 KiB).
pub const MAX_NETD_RESPONSE_BYTES: u64 = 256 * 1024;

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum NetdReq<'a> {
    BlockIp {
        ip: &'a str,
        timeout_secs: Option<u64>,
        reason: &'a str,
        dry_run: bool,
    },
    UnblockIp {
        ip: &'a str,
        dry_run: bool,
    },
    ListBlocked,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum NetdResp {
    Ok {
        message: String,
        #[serde(default)]
        entries: Vec<BlockedIpDto>,
    },
    Error {
        message: String,
    },
}

fn resolve_netd_socket() -> PathBuf {
    std::env::var("AEGIS_NETD_SOCK")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NETD_SOCK))
}

fn send_netd_at(
    socket_path: &Path,
    req: &NetdReq<'_>,
    max_resp_bytes: u64,
) -> Result<(String, Vec<BlockedIpDto>)> {
    let mut stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "failed to connect to aegis-netd at {}",
            socket_path.display()
        )
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let cap = max_resp_bytes.max(64);
    let mut reader = BufReader::new(stream.take(cap));
    let mut line = String::new();
    let bytes_read = reader.read_line(&mut line)?;
    if bytes_read == 0 {
        bail!("aegis-netd closed the connection without responding");
    }
    if bytes_read as u64 >= cap && !line.ends_with('\n') {
        bail!("aegis-netd response exceeded {} byte cap", cap);
    }

    match serde_json::from_str::<NetdResp>(line.trim())
        .context("failed to parse JSON response from aegis-netd")?
    {
        NetdResp::Ok { message, entries } => Ok((message, entries)),
        NetdResp::Error { message } => bail!("{}", message),
    }
}

pub fn request_block_ip(
    ip: &str,
    timeout_secs: Option<u64>,
    reason: &str,
    dry_run: bool,
) -> Result<(String, Vec<BlockedIpDto>)> {
    let sock = resolve_netd_socket();
    request_block_ip_at(&sock, ip, timeout_secs, reason, dry_run)
}

pub fn request_block_ip_at(
    socket_path: &Path,
    ip: &str,
    timeout_secs: Option<u64>,
    reason: &str,
    dry_run: bool,
) -> Result<(String, Vec<BlockedIpDto>)> {
    send_netd_at(
        socket_path,
        &NetdReq::BlockIp {
            ip,
            timeout_secs,
            reason,
            dry_run,
        },
        MAX_NETD_RESPONSE_BYTES,
    )
}

pub fn request_unblock_ip(ip: &str, dry_run: bool) -> Result<String> {
    let sock = resolve_netd_socket();
    request_unblock_ip_at(&sock, ip, dry_run)
}

pub fn request_unblock_ip_at(socket_path: &Path, ip: &str, dry_run: bool) -> Result<String> {
    let (msg, _) = send_netd_at(
        socket_path,
        &NetdReq::UnblockIp { ip, dry_run },
        MAX_NETD_RESPONSE_BYTES,
    )?;
    Ok(msg)
}

pub fn request_list_blocked() -> Result<Vec<BlockedIpDto>> {
    let sock = resolve_netd_socket();
    request_list_blocked_at(&sock)
}

pub fn request_list_blocked_at(socket_path: &Path) -> Result<Vec<BlockedIpDto>> {
    let (_, entries) = send_netd_at(socket_path, &NetdReq::ListBlocked, MAX_NETD_RESPONSE_BYTES)?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::thread;
    use uuid::Uuid;

    #[test]
    fn test_netd_client_block_list_unblock_and_error_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-netclient-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let sock_path = tmp_dir.join("netd.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock netd socket");

        let now = Utc::now();
        let sample_entry = BlockedIpDto {
            ip: "198.51.100.42".to_string(),
            reason: "unit-test".to_string(),
            blocked_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            dry_run: true,
        };
        let sample_entry_server = sample_entry.clone();

        let server = thread::spawn(move || {
            for step in 0..4 {
                let (mut stream, _) = listener.accept().expect("accept client");
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("read request");
                let req_val: serde_json::Value =
                    serde_json::from_str(req_line.trim()).expect("valid request JSON");

                let resp = match step {
                    0 => {
                        assert_eq!(req_val["op"], "block_ip");
                        assert_eq!(req_val["ip"], "198.51.100.42");
                        assert_eq!(req_val["timeout_secs"], 60);
                        assert_eq!(req_val["dry_run"], true);
                        serde_json::json!({
                            "status": "ok",
                            "message": "would_block_ip 198.51.100.42 for 60s",
                            "entries": [sample_entry_server],
                        })
                    }
                    1 => {
                        assert_eq!(req_val["op"], "list_blocked");
                        serde_json::json!({
                            "status": "ok",
                            "message": "1 active blocked IP(s)",
                            "entries": [sample_entry_server],
                        })
                    }
                    2 => {
                        assert_eq!(req_val["op"], "unblock_ip");
                        assert_eq!(req_val["ip"], "198.51.100.42");
                        assert_eq!(req_val["dry_run"], true);
                        serde_json::json!({
                            "status": "ok",
                            "message": "would_unblock_ip 198.51.100.42",
                            "entries": [],
                        })
                    }
                    _ => serde_json::json!({
                        "status": "error",
                        "message": "refused to block IP '127.0.0.1': loopback is protected",
                    }),
                };
                let mut out = serde_json::to_string(&resp).expect("serialize resp");
                out.push('\n');
                stream.write_all(out.as_bytes()).expect("write resp");
            }
        });

        let (msg, entries) =
            request_block_ip_at(&sock_path, "198.51.100.42", Some(60), "unit-test", true)
                .expect("block_ip must succeed");
        assert_eq!(msg, "would_block_ip 198.51.100.42 for 60s");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "198.51.100.42");

        let listed = request_list_blocked_at(&sock_path).expect("list_blocked must succeed");
        assert_eq!(listed.len(), 1);

        let unblock_msg =
            request_unblock_ip_at(&sock_path, "198.51.100.42", true).expect("unblock must succeed");
        assert_eq!(unblock_msg, "would_unblock_ip 198.51.100.42");

        let err = request_block_ip_at(&sock_path, "127.0.0.1", None, "bad", true)
            .expect_err("error status must propagate");
        assert!(err.to_string().contains("refused to block IP"));

        server.join().expect("join mock server");
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_netd_client_rejects_empty_eof_and_oversized_response() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-netclient-cap-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let sock_path = tmp_dir.join("netd.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock netd socket");

        let server = thread::spawn(move || {
            // 1. Read the request line, then close without writing any response (clean EOF).
            let (stream1, _) = listener.accept().expect("accept 1");
            let mut reader1 = BufReader::new(stream1.try_clone().expect("clone 1"));
            let mut req1 = String::new();
            let _ = reader1.read_line(&mut req1);
            drop(reader1);
            drop(stream1);

            // 2. Oversized line without trailing newline.
            let (mut stream2, _) = listener.accept().expect("accept 2");
            let mut reader = BufReader::new(stream2.try_clone().expect("clone"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let big = vec![b'x'; 512];
            let _ = stream2.write_all(&big);
        });

        let eof_err = send_netd_at(&sock_path, &NetdReq::ListBlocked, 128)
            .expect_err("empty EOF must fail");
        assert!(eof_err
            .to_string()
            .contains("closed the connection without responding"));

        let cap_err = send_netd_at(&sock_path, &NetdReq::ListBlocked, 128)
            .expect_err("oversized response must fail");
        assert!(cap_err.to_string().contains("exceeded 128 byte cap"));

        server.join().expect("join mock server");
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
