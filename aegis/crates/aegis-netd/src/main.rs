//! `aegis-netd`: Minimal `CAP_NET_ADMIN` micro-daemon managing the dedicated `inet aegis`
//! nftables table and timeout sets over `/run/aegis-netd/netd.sock`.
//!
//! Security boundaries:
//! - Socket directory is `0700 root:root`, socket is `0600 root:root`, and `SO_PEERCRED`
//!   accepts ONLY `uid == 0 && pid > 0` (`aegisd`/root). Arbitrary local users and non-root
//!   members of group `aegis` cannot connect directly or bypass `aegisd`/Polkit/dry-run.
//! - Request lines are capped at 16 KiB with 5 s read/write timeouts.
//! - Strictly parses `IpAddr` (no shell, no raw string interpolation) and refuses loopback,
//!   unspecified, multicast, broadcast, link-local, RFC1918 private, CGNAT, IPv6 ULA,
//!   IPv4-mapped IPv6, dynamic system gateways, and configured DNS resolvers.
//! - Performs zero kernel `nft` mutations in `dry_run` mode (lazy atomic `nft -f -` table setup
//!   on first enforce block, serialized with a mutex and bounded by a 5 s kill+reap timeout).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{chown, Gid, Uid};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

const DEFAULT_SOCKET_PATH: &str = "/run/aegis-netd/netd.sock";
const NFT_BIN: &str = "/usr/sbin/nft";
const DEFAULT_TIMEOUT_SECS: u64 = 3600;
const MIN_TIMEOUT_SECS: u64 = 10;
const MAX_TIMEOUT_SECS: u64 = 86_400;
const MAX_NETD_LINE_BYTES: u64 = 16_384;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);
const NFT_EXEC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_NFT_OUTPUT_BYTES: usize = 64 * 1024;

/// Static kernel-atomic ruleset piped to `nft -f -` to create/repair the isolated `inet aegis`
/// table without disturbing `firewalld` or clearing existing blocked set elements.
const NFT_INIT_RULESET: &str = "\
add table inet aegis\n\
add set inet aegis blocked_ipv4 { type ipv4_addr; flags timeout; }\n\
add set inet aegis blocked_ipv6 { type ipv6_addr; flags timeout; }\n\
add chain inet aegis output { type filter hook output priority 0; policy accept; }\n\
add chain inet aegis input  { type filter hook input  priority 0; policy accept; }\n\
flush chain inet aegis output\n\
flush chain inet aegis input\n\
add rule inet aegis output ip daddr @blocked_ipv4 drop\n\
add rule inet aegis input  ip saddr @blocked_ipv4 drop\n\
add rule inet aegis output ip6 daddr @blocked_ipv6 drop\n\
add rule inet aegis input  ip6 saddr @blocked_ipv6 drop\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NetdRequest {
    BlockIp {
        ip: String,
        timeout_secs: Option<u64>,
        reason: String,
        dry_run: bool,
    },
    UnblockIp {
        ip: String,
        dry_run: bool,
    },
    ListBlocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedIpEntry {
    pub ip: String,
    pub reason: String,
    pub blocked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NetdResponse {
    Ok {
        message: String,
        #[serde(default)]
        entries: Vec<BlockedIpEntry>,
    },
    Error {
        message: String,
    },
}

struct NetdState {
    entries: Mutex<HashMap<IpAddr, BlockedIpEntry>>,
    /// Serializes all `nft` mutations and records whether `inet aegis` has been initialized.
    nft_initialized: Mutex<bool>,
}

impl NetdState {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            nft_initialized: Mutex::new(false),
        }
    }
}

/// Authorizes a Unix socket peer from `SO_PEERCRED`.
/// Strictly permits ONLY root (`uid == 0`) with a valid positive PID (`pid > 0`).
pub fn authorize_netd_peer(uid: u32, pid: i32) -> Result<u32> {
    if uid != 0 || pid <= 0 {
        bail!(
            "aegis-netd: rejecting non-root or invalid peer (uid={}, pid={})",
            uid,
            pid
        );
    }
    Ok(pid as u32)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let sock_path = std::env::var("AEGIS_NETD_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH));

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        let _ = chown(parent, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)));
    }
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    let _ = chown(&sock_path, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)));

    info!(
        socket = %sock_path.display(),
        "aegis-netd listening for root/aegisd IP block requests (lazy nft init)"
    );
    let state = Arc::new(NetdState::new());

    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, st).await {
                warn!(error = %err, "aegis-netd client session ended with error");
            }
        });
    }
}

async fn handle_client(stream: UnixStream, state: Arc<NetdState>) -> Result<()> {
    let creds = getsockopt(&stream, PeerCredentials).context("failed to read SO_PEERCRED")?;
    let uid = creds.uid();
    let pid = creds.pid();
    let (read_half, mut write_half) = stream.into_split();

    if let Err(err) = authorize_netd_peer(uid, pid) {
        let resp = NetdResponse::Error {
            message: err.to_string(),
        };
        let _ = send_response_timed(&mut write_half, &resp).await;
        return Err(err);
    }

    let mut limited_reader = BufReader::new(read_half.take(MAX_NETD_LINE_BYTES));
    let mut line = String::new();
    let read_res = tokio::time::timeout(SOCKET_IO_TIMEOUT, limited_reader.read_line(&mut line))
        .await
        .context("timed out reading request from peer")?;
    let bytes_read = read_res.context("failed reading request line")?;
    if bytes_read == 0 {
        return Ok(());
    }
    if bytes_read as u64 >= MAX_NETD_LINE_BYTES && !line.ends_with('\n') {
        let resp = NetdResponse::Error {
            message: format!("request line exceeded {} byte cap", MAX_NETD_LINE_BYTES),
        };
        send_response_timed(&mut write_half, &resp).await?;
        return Ok(());
    }

    let req: NetdRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let resp = NetdResponse::Error {
                message: format!("invalid request JSON: {}", e),
            };
            send_response_timed(&mut write_half, &resp).await?;
            return Ok(());
        }
    };

    let resp = tokio::task::spawn_blocking(move || process_request(req, &state))
        .await
        .unwrap_or_else(|err| {
            error!(error = %err, "aegis-netd blocking task join failed");
            NetdResponse::Error {
                message: format!("internal task error: {}", err),
            }
        });

    send_response_timed(&mut write_half, &resp).await?;
    Ok(())
}

async fn send_response_timed(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &NetdResponse,
) -> Result<()> {
    let mut payload = serde_json::to_string(resp)?;
    payload.push('\n');
    tokio::time::timeout(SOCKET_IO_TIMEOUT, async {
        writer.write_all(payload.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .context("timed out writing response to peer")??;
    Ok(())
}

fn clamp_timeout_secs(timeout_secs: Option<u64>) -> u64 {
    timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS)
}

fn process_request(req: NetdRequest, state: &NetdState) -> NetdResponse {
    process_request_with_backend(
        req,
        state,
        |ip, timeout| nft_add_blocked_ip(state, ip, timeout),
        |ip| nft_delete_blocked_ip(state, ip),
    )
}

fn process_request_with_backend<A, D>(
    req: NetdRequest,
    state: &NetdState,
    add_backend: A,
    delete_backend: D,
) -> NetdResponse
where
    A: FnOnce(IpAddr, u64) -> Result<()>,
    D: FnOnce(IpAddr) -> Result<()>,
{
    match req {
        NetdRequest::BlockIp {
            ip,
            timeout_secs,
            reason,
            dry_run,
        } => {
            let timeout = clamp_timeout_secs(timeout_secs);
            match validate_ip_safe_to_block(&ip) {
                Ok(parsed_ip) => {
                    if !dry_run {
                        if let Err(err) = add_backend(parsed_ip, timeout) {
                            return NetdResponse::Error {
                                message: format!("nft block failed for {}: {:#}", parsed_ip, err),
                            };
                        }
                    }
                    let now = Utc::now();
                    let entry = BlockedIpEntry {
                        ip: parsed_ip.to_string(),
                        reason,
                        blocked_at: now,
                        expires_at: now + ChronoDuration::seconds(timeout as i64),
                        dry_run,
                    };
                    if let Ok(mut map) = state.entries.lock() {
                        map.retain(|_, v| v.expires_at > now);
                        map.insert(parsed_ip, entry.clone());
                    }
                    let prefix = if dry_run {
                        "would_block_ip"
                    } else {
                        "blocked_ip"
                    };
                    NetdResponse::Ok {
                        message: format!("{} {} for {}s", prefix, parsed_ip, timeout),
                        entries: vec![entry],
                    }
                }
                Err(err) => NetdResponse::Error {
                    message: format!("refused to block IP '{}': {}", ip, err),
                },
            }
        }
        NetdRequest::UnblockIp { ip, dry_run } => {
            let parsed_ip: IpAddr = match ip.trim().parse() {
                Ok(a) => a,
                Err(_) => {
                    return NetdResponse::Error {
                        message: format!("invalid IP address '{}'", ip),
                    }
                }
            };
            if !dry_run {
                if let Err(err) = delete_backend(parsed_ip) {
                    return NetdResponse::Error {
                        message: format!("nft unblock failed for {}: {:#}", parsed_ip, err),
                    };
                }
            }
            if let Ok(mut map) = state.entries.lock() {
                map.remove(&parsed_ip);
            }
            let message = if dry_run {
                format!("would_unblock_ip {}", parsed_ip)
            } else {
                format!("unblocked {}", parsed_ip)
            };
            NetdResponse::Ok {
                message,
                entries: Vec::new(),
            }
        }
        NetdRequest::ListBlocked => {
            let now = Utc::now();
            let mut list = Vec::new();
            if let Ok(mut map) = state.entries.lock() {
                map.retain(|_, v| v.expires_at > now);
                list.extend(map.values().cloned());
            }
            list.sort_by(|a, b| b.blocked_at.cmp(&a.blocked_at));
            NetdResponse::Ok {
                message: format!("{} active blocked IP(s)", list.len()),
                entries: list,
            }
        }
    }
}

/// Validates that `ip_str` is a valid IPv4/IPv6 literal and is NOT:
/// - Loopback (`127.0.0.0/8`, `::1`)
/// - Unspecified (`0.0.0.0`, `::`), Multicast, or IPv4 Broadcast
/// - Link-local (`169.254.0.0/16`, `fe80::/10`)
/// - RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - CGNAT (`100.64.0.0/10`)
/// - IPv6 ULA (`fc00::/7`) or IPv4-mapped IPv6 (`::ffff:0:0/96`)
/// - Any dynamic gateway in `/proc/net/route` or `/proc/net/ipv6_route`
/// - Any configured DNS server in `/etc/resolv.conf` or `/run/systemd/resolve/*`
///
/// RFC 5737 TEST-NET (`198.51.100.0/24`, `203.0.113.0/24`) is intentionally allowed for dry-run tests.
pub fn validate_ip_safe_to_block(ip_str: &str) -> Result<IpAddr> {
    let gateways = read_system_gateways();
    let dns = read_configured_dns_servers();
    validate_ip_safe_with_sets(ip_str, &gateways, &dns)
}

pub fn validate_ip_safe_with_sets(
    ip_str: &str,
    protected_gateways: &HashSet<IpAddr>,
    protected_dns: &HashSet<IpAddr>,
) -> Result<IpAddr> {
    let trimmed = ip_str.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        bail!("invalid IP literal '{}'", ip_str);
    }
    let ip: IpAddr = trimmed
        .parse()
        .with_context(|| format!("invalid IP literal '{}'", ip_str))?;

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        bail!(
            "loopback, unspecified, or multicast address ({}) is protected",
            ip
        );
    }

    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() {
                bail!("IPv4 link-local or broadcast address ({}) is protected", v4);
            }
            if v4.is_private() {
                bail!("RFC1918 private IPv4 address ({}) is protected", v4);
            }
            let oct = v4.octets();
            if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
                bail!("CGNAT IPv4 address ({}) is protected", v4);
            }
        }
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                bail!("IPv4-mapped IPv6 address ({}) is protected", v6);
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                bail!("IPv6 link-local address ({}) is protected", v6);
            }
            if (v6.segments()[0] & 0xfe00) == 0xfc00 {
                bail!("IPv6 ULA private address ({}) is protected", v6);
            }
        }
    }

    if protected_gateways.contains(&ip) {
        bail!("default/local gateway IP ({}) is protected", ip);
    }

    if protected_dns.contains(&ip) {
        bail!("configured DNS resolver IP ({}) is protected", ip);
    }

    Ok(ip)
}

fn parse_ipv4_route_gateways(content: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            if let Ok(gw_hex) = u32::from_str_radix(cols[2], 16) {
                if gw_hex != 0 {
                    // `/proc/net/route` prints `in_addr.s_addr` in host byte order;
                    // `to_ne_bytes()` recovers network-order octets on both LE and BE hosts.
                    let gw_ip = Ipv4Addr::from(gw_hex.to_ne_bytes());
                    set.insert(IpAddr::V4(gw_ip));
                }
            }
        }
    }
    set
}

fn parse_ipv6_route_gateways(content: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[4] != "00000000000000000000000000000000" {
            if let Ok(raw) = u128::from_str_radix(cols[4], 16) {
                let gw6 = Ipv6Addr::from(raw);
                if !gw6.is_unspecified() {
                    set.insert(IpAddr::V6(gw6));
                }
            }
        }
    }
    set
}

fn read_system_gateways() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        set.extend(parse_ipv4_route_gateways(&content));
    }
    if let Ok(content) = fs::read_to_string("/proc/net/ipv6_route") {
        set.extend(parse_ipv6_route_gateways(&content));
    }
    set
}

fn parse_resolv_conf_servers(content: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in content.lines() {
        let no_comment = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        let mut parts = no_comment.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(raw_token) = parts.next() {
                let ip_token = raw_token.split('%').next().unwrap_or("");
                if let Ok(ip) = ip_token.parse::<IpAddr>() {
                    set.insert(ip);
                }
            }
        }
    }
    set
}

fn read_configured_dns_servers() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for path in [
        "/etc/resolv.conf",
        "/run/systemd/resolve/resolv.conf",
        "/run/systemd/resolve/stub-resolv.conf",
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            set.extend(parse_resolv_conf_servers(&content));
        }
    }
    set
}

fn resolve_nft_bin() -> &'static str {
    if Path::new(NFT_BIN).exists() {
        NFT_BIN
    } else {
        "/bin/nft"
    }
}

/// Runs `nft_bin` with fixed `args` (no shell), optional `stdin_data` (written and explicitly
/// closed BEFORE the deadline wait loop so `nft -f -` sees EOF), non-blocking stderr drain,
/// and strict wall-clock kill+reap timeout.
fn run_nft_with_stdin_and_timeout(
    nft_bin: &str,
    args: &[&str],
    stdin_data: Option<&str>,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut cmd = Command::new(nft_bin);
    cmd.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to execute {} {:?}", nft_bin, args))?;

    // Write stdin payload and explicitly drop/close stdin BEFORE entering the deadline wait loop.
    if let Some(payload) = stdin_data {
        if let Some(mut stdin_pipe) = child.stdin.take() {
            if let Err(err) = stdin_pipe.write_all(payload.as_bytes()).and_then(|_| stdin_pipe.flush()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).context("failed to write ruleset to nft stdin");
            }
            drop(stdin_pipe);
        }
    }

    let mut stderr_buf = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        let fd = stderr.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let mut chunk = [0u8; 4096];
        loop {
            let now = Instant::now();
            if now >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("nft {:?} timed out after {}ms", args, timeout.as_millis());
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 25) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            let mut eof = false;
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let space = MAX_NFT_OUTPUT_BYTES.saturating_sub(stderr_buf.len());
                        if space > 0 {
                            stderr_buf.extend_from_slice(&chunk[..n.min(space)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
            if eof {
                break;
            }
        }
    }

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let stderr_str = String::from_utf8_lossy(&stderr_buf);
                bail!("nft {:?} failed: {}", args, stderr_str.trim());
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("nft {:?} timed out after {}ms", args, timeout.as_millis());
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(5)),
                );
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).context("failed waiting for nft child");
            }
        }
    }
}

fn ensure_nft_table_initialized_locked(initialized: &mut bool) -> Result<()> {
    if *initialized {
        return Ok(());
    }
    run_nft_with_stdin_and_timeout(
        resolve_nft_bin(),
        &["-f", "-"],
        Some(NFT_INIT_RULESET),
        NFT_EXEC_TIMEOUT,
    )?;
    *initialized = true;
    Ok(())
}

fn nft_add_blocked_ip(state: &NetdState, ip: IpAddr, timeout_secs: u64) -> Result<()> {
    let mut initialized = state
        .nft_initialized
        .lock()
        .map_err(|_| anyhow::anyhow!("nft mutex poisoned"))?;
    ensure_nft_table_initialized_locked(&mut initialized)?;

    let set_name = match ip {
        IpAddr::V4(_) => "blocked_ipv4",
        IpAddr::V6(_) => "blocked_ipv6",
    };
    let elem = format!("{{ {} timeout {}s }}", ip, timeout_secs);
    let nft_bin = resolve_nft_bin();

    if let Err(first_err) = run_nft_with_stdin_and_timeout(
        nft_bin,
        &["add", "element", "inet", "aegis", set_name, &elem],
        None,
        NFT_EXEC_TIMEOUT,
    ) {
        // If `inet aegis` was externally flushed, re-initialize once atomically and retry.
        *initialized = false;
        ensure_nft_table_initialized_locked(&mut initialized)?;
        run_nft_with_stdin_and_timeout(
            nft_bin,
            &["add", "element", "inet", "aegis", set_name, &elem],
            None,
            NFT_EXEC_TIMEOUT,
        )
        .with_context(|| format!("retry after table re-init failed (first error: {})", first_err))?;
    }
    Ok(())
}

fn nft_delete_blocked_ip(state: &NetdState, ip: IpAddr) -> Result<()> {
    let _initialized = state
        .nft_initialized
        .lock()
        .map_err(|_| anyhow::anyhow!("nft mutex poisoned"))?;

    let set_name = match ip {
        IpAddr::V4(_) => "blocked_ipv4",
        IpAddr::V6(_) => "blocked_ipv6",
    };
    let elem = format!("{{ {} }}", ip);
    let res = run_nft_with_stdin_and_timeout(
        resolve_nft_bin(),
        &["delete", "element", "inet", "aegis", set_name, &elem],
        None,
        NFT_EXEC_TIMEOUT,
    );
    if let Err(e) = res {
        if !e.to_string().contains("No such file or directory") {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_refuses_loopback_link_local_and_dns() {
        assert!(validate_ip_safe_to_block("127.0.0.1").is_err());
        assert!(validate_ip_safe_to_block("::1").is_err());
        assert!(validate_ip_safe_to_block("169.254.1.10").is_err());
        assert!(validate_ip_safe_to_block("fe80::1").is_err());
        assert!(validate_ip_safe_to_block("0.0.0.0").is_err());
        assert!(validate_ip_safe_to_block("not-an-ip").is_err());
        assert!(validate_ip_safe_to_block("198.51.100.42").is_ok());
    }

    #[test]
    fn test_refuses_all_protected_ip_ranges_malformed_and_allows_test_net() {
        let empty = HashSet::new();
        let protected = [
            // Loopback
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            // Unspecified, multicast, broadcast
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "239.255.255.250",
            "ff02::1",
            "255.255.255.255",
            // Link-local
            "169.254.1.10",
            "fe80::1",
            "febf::1234",
            // RFC1918 private
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.50",
            // CGNAT
            "100.64.0.1",
            "100.127.255.254",
            // IPv6 ULA
            "fc00::1",
            "fd12:3456::1",
            // IPv4-mapped IPv6
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:198.51.100.1",
            // Malformed / flag / command injection
            "",
            "   ",
            "--help",
            "-f",
            "198.51.100.1; id",
            "198.51.100.1 timeout 1s",
            "not-an-ip",
        ];
        for ip in protected {
            assert!(
                validate_ip_safe_with_sets(ip, &empty, &empty).is_err(),
                "expected '{}' to be refused",
                ip
            );
        }

        // RFC 5737 TEST-NET and non-protected IPv6 must remain allowed for dry-run host testing.
        for allowed in ["198.51.100.42", "203.0.113.7", "2001:db8::1"] {
            assert!(
                validate_ip_safe_with_sets(allowed, &empty, &empty).is_ok(),
                "expected '{}' to be allowed",
                allowed
            );
        }
    }

    #[test]
    fn test_route_gateway_endianness_and_dns_parsing_and_refusal() {
        // Verify `/proc/net/route` host-byte-order hex decoding:
        // On little-endian hosts, `192.168.1.1` is encoded as `0101A8C0`, and `198.51.100.1` as `016433C6`.
        let pub_gw_hex = format!("{:08X}", u32::from_ne_bytes([198, 51, 100, 1]));
        let priv_gw_hex = format!("{:08X}", u32::from_ne_bytes([192, 168, 1, 1]));
        #[cfg(target_endian = "little")]
        {
            assert_eq!(priv_gw_hex, "0101A8C0");
            assert_eq!(pub_gw_hex, "016433C6");
        }

        let proc_route = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t{}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth1\t00000000\t{}\t0003\t0\t0\t200\t00000000\t0\t0\t0\n\
             eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
            priv_gw_hex, pub_gw_hex
        );
        let mut gateways = parse_ipv4_route_gateways(&proc_route);
        assert!(gateways.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(gateways.contains(&"198.51.100.1".parse::<IpAddr>().unwrap()));
        assert!(!gateways.contains(&"1.1.168.192".parse::<IpAddr>().unwrap()));

        let proc_ipv6_route = "\
            00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n\
            fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";
        gateways.extend(parse_ipv6_route_gateways(proc_ipv6_route));
        assert!(gateways.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));

        let resolv_conf = "\
            # generated by NetworkManager\n\
            nameserver 1.1.1.1 # primary\n\
            nameserver 2606:4700:4700::1111; secondary\n\
            nameserver fe80::1%eth0\n\
            search example.local\n";
        let dns = parse_resolv_conf_servers(resolv_conf);
        assert!(dns.contains(&"1.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(dns.contains(&"2606:4700:4700::1111".parse::<IpAddr>().unwrap()));
        assert!(dns.contains(&"fe80::1".parse::<IpAddr>().unwrap()));

        assert!(validate_ip_safe_with_sets("198.51.100.1", &gateways, &dns).is_err());
        assert!(validate_ip_safe_with_sets("2001:db8::1", &gateways, &dns).is_err());
        assert!(validate_ip_safe_with_sets("1.1.1.1", &gateways, &dns).is_err());
        assert!(validate_ip_safe_with_sets("2606:4700:4700::1111", &gateways, &dns).is_err());
        assert!(validate_ip_safe_with_sets("198.51.100.42", &gateways, &dns).is_ok());
    }

    #[test]
    fn test_peer_auth_and_timeout_clamping() {
        assert_eq!(authorize_netd_peer(0, 1234).unwrap(), 1234);
        assert!(authorize_netd_peer(1000, 1234).is_err());
        assert!(authorize_netd_peer(0, 0).is_err());
        assert!(authorize_netd_peer(0, -1).is_err());

        assert_eq!(clamp_timeout_secs(None), DEFAULT_TIMEOUT_SECS);
        assert_eq!(clamp_timeout_secs(Some(0)), MIN_TIMEOUT_SECS);
        assert_eq!(clamp_timeout_secs(Some(1)), MIN_TIMEOUT_SECS);
        assert_eq!(clamp_timeout_secs(Some(120)), 120);
        assert_eq!(clamp_timeout_secs(Some(999_999)), MAX_TIMEOUT_SECS);
    }

    #[test]
    fn test_dry_run_block_list_unblock_zero_nft_and_expired_pruning() {
        let state = NetdState::new();

        // 1. Dry-run block must NOT call nft backend.
        let resp = process_request_with_backend(
            NetdRequest::BlockIp {
                ip: "198.51.100.42".to_string(),
                timeout_secs: Some(60),
                reason: "dry-run test".to_string(),
                dry_run: true,
            },
            &state,
            |_, _| panic!("nft add must not run in dry_run"),
            |_| panic!("nft delete must not run in dry_run"),
        );
        match resp {
            NetdResponse::Ok { message, entries } => {
                assert_eq!(message, "would_block_ip 198.51.100.42 for 60s");
                assert_eq!(entries.len(), 1);
                assert!(entries[0].dry_run);
            }
            NetdResponse::Error { message } => panic!("unexpected error: {}", message),
        }

        // 2. Insert an expired entry and verify `ListBlocked` prunes it from the map.
        let expired_ip: IpAddr = "203.0.113.9".parse().unwrap();
        let past = Utc::now() - ChronoDuration::seconds(60);
        state.entries.lock().unwrap().insert(
            expired_ip,
            BlockedIpEntry {
                ip: expired_ip.to_string(),
                reason: "expired".to_string(),
                blocked_at: past - ChronoDuration::seconds(60),
                expires_at: past,
                dry_run: true,
            },
        );
        match process_request_with_backend(
            NetdRequest::ListBlocked,
            &state,
            |_, _| panic!("nft add must not run on ListBlocked"),
            |_| panic!("nft delete must not run on ListBlocked"),
        ) {
            NetdResponse::Ok { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].ip, "198.51.100.42");
            }
            NetdResponse::Error { message } => panic!("unexpected error: {}", message),
        }
        assert!(!state.entries.lock().unwrap().contains_key(&expired_ip));

        // 3. Insert another expired entry and verify `BlockIp` also prunes it.
        let expired_ip2: IpAddr = "203.0.113.10".parse().unwrap();
        state.entries.lock().unwrap().insert(
            expired_ip2,
            BlockedIpEntry {
                ip: expired_ip2.to_string(),
                reason: "expired2".to_string(),
                blocked_at: past - ChronoDuration::seconds(60),
                expires_at: past,
                dry_run: true,
            },
        );
        let _ = process_request_with_backend(
            NetdRequest::BlockIp {
                ip: "198.51.100.43".to_string(),
                timeout_secs: Some(30),
                reason: "prune check".to_string(),
                dry_run: true,
            },
            &state,
            |_, _| panic!("nft add must not run in dry_run"),
            |_| panic!("nft delete must not run in dry_run"),
        );
        assert!(!state.entries.lock().unwrap().contains_key(&expired_ip2));

        // 4. Dry-run unblock must NOT call nft backend and must return `would_unblock_ip <ip>`.
        match process_request_with_backend(
            NetdRequest::UnblockIp {
                ip: "198.51.100.42".to_string(),
                dry_run: true,
            },
            &state,
            |_, _| panic!("nft add must not run on unblock"),
            |_| panic!("nft delete must not run in dry_run"),
        ) {
            NetdResponse::Ok { message, entries } => {
                assert_eq!(message, "would_unblock_ip 198.51.100.42");
                assert!(entries.is_empty());
            }
            NetdResponse::Error { message } => panic!("unexpected error: {}", message),
        }
        assert!(!state
            .entries
            .lock()
            .unwrap()
            .contains_key(&"198.51.100.42".parse::<IpAddr>().unwrap()));

        // 5. Enforce block/unblock invokes backends with exact IP and clamped timeout.
        let add_calls = Arc::new(AtomicUsize::new(0));
        let del_calls = Arc::new(AtomicUsize::new(0));
        let add_c = Arc::clone(&add_calls);
        match process_request_with_backend(
            NetdRequest::BlockIp {
                ip: "203.0.113.7".to_string(),
                timeout_secs: Some(5),
                reason: "enforce test".to_string(),
                dry_run: false,
            },
            &state,
            move |ip, timeout| {
                assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
                assert_eq!(timeout, MIN_TIMEOUT_SECS);
                add_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            |_| panic!("delete must not run on block"),
        ) {
            NetdResponse::Ok { message, entries } => {
                assert_eq!(message, "blocked_ip 203.0.113.7 for 10s");
                assert!(!entries[0].dry_run);
            }
            NetdResponse::Error { message } => panic!("unexpected error: {}", message),
        }
        assert_eq!(add_calls.load(Ordering::SeqCst), 1);

        let del_c = Arc::clone(&del_calls);
        match process_request_with_backend(
            NetdRequest::UnblockIp {
                ip: "203.0.113.7".to_string(),
                dry_run: false,
            },
            &state,
            |_, _| panic!("add must not run on unblock"),
            move |ip| {
                assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
                del_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        ) {
            NetdResponse::Ok { message, .. } => assert_eq!(message, "unblocked 203.0.113.7"),
            NetdResponse::Error { message } => panic!("unexpected error: {}", message),
        }
        assert_eq!(del_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_run_nft_with_stdin_eof_error_and_timeout_kill_reap() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "aegis-netd-nft-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");

        let write_script = |name: &str, body: &str| -> String {
            let p = tmp_dir.join(name);
            fs::write(&p, body).expect("write mock script");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod script");
            p.to_string_lossy().to_string()
        };

        // 1. Stdin EOF clean delivery (script reads stdin to EOF and asserts expected content).
        let ok_script = write_script(
            "ok_stdin.py",
            "#!/usr/bin/python3\nimport sys\ndata = sys.stdin.read()\nif 'add table inet aegis' not in data:\n    sys.stderr.write('missing ruleset\\n')\n    sys.exit(2)\n",
        );
        run_nft_with_stdin_and_timeout(
            &ok_script,
            &["-f", "-"],
            Some(NFT_INIT_RULESET),
            Duration::from_secs(2),
        )
        .expect("stdin EOF mock must succeed");

        // 2. Non-zero exit surfaces stderr.
        let fail_script = write_script(
            "fail_stderr.py",
            "#!/usr/bin/python3\nimport sys\nsys.stderr.write('Error: element does not exist\\n')\nsys.exit(1)\n",
        );
        let err = run_nft_with_stdin_and_timeout(
            &fail_script,
            &["add", "element"],
            None,
            Duration::from_secs(2),
        )
        .expect_err("failing mock must return error");
        assert!(err.to_string().contains("element does not exist"));

        // 3. Hung process is killed and reaped within the deadline.
        let hang_script = write_script(
            "hang.py",
            "#!/usr/bin/python3\nimport time\ntime.sleep(30)\n",
        );
        let start = Instant::now();
        let timeout_err = run_nft_with_stdin_and_timeout(
            &hang_script,
            &["-f", "-"],
            Some("add table inet aegis\n"),
            Duration::from_millis(150),
        )
        .expect_err("hung mock must time out");
        assert!(timeout_err.to_string().contains("timed out"));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout kill+reap took too long: {:?}",
            start.elapsed()
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
