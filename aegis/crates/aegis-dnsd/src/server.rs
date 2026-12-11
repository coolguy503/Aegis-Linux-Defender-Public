//! Loopback-only async UDP + TCP forwarding DNS server for `aegis-dnsd`.
//!
//! Safety guarantees:
//! - Refuses any non-loopback bind address and refuses self-forwarding loops (`upstream == listen`).
//! - Silently drops UDP packets `< 12` bytes or with `QR == 1` (zero amplification).
//! - Returns minimal 12-byte header-only `FORMERR` on malformed packets `>= 12` bytes.
//! - Uses `.connect(upstream_addr)` on upstream UDP sockets and verifies `TXID` + `QR == 1`.
//! - Strict `dry-run` contract: ALWAYS forwards to upstream and returns the real answer in `dry-run`.
//! - Bounded concurrency (`Semaphore`) and periodic `mtime/ino` blocklist hot-reload.

use crate::blocklist::{is_protected_domain, snapshot_file_stamps, DomainBlocklist};
use crate::dga::detect_dga;
use crate::reporter::{DnsEventReport, DnsReporter};
use crate::wire::{
    build_header_error, build_nxdomain, build_zero_ip, parse_query, validate_upstream_response,
    ParsedQuery, WireError, DNS_HEADER_LEN, MAX_TCP_DNS_BYTES, MAX_UDP_DNS_BYTES, RCODE_SERVFAIL,
};
use aegis_common::config::DnsBlockResponse;
use aegis_common::ipc::DnsReportAction;
use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, info, warn};

const TCP_CLIENT_TIMEOUT: Duration = Duration::from_secs(3);

/// Validated runtime settings for an `aegis-dnsd` server instance.
#[derive(Debug, Clone)]
pub struct ResolverRuntimeConfig {
    pub listen_addr: SocketAddr,
    pub upstream_addr: SocketAddr,
    pub upstream_timeout: Duration,
    pub max_in_flight: usize,
    pub dry_run: bool,
    pub block_response: DnsBlockResponse,
    pub dga_enabled: bool,
    pub dga_block_in_enforce: bool,
    pub blocklist_paths: Vec<PathBuf>,
    pub allowlist_path: PathBuf,
    pub reload_interval: Duration,
    pub aegis_socket_path: PathBuf,
}

/// Shared resolver state accessed concurrently by UDP, TCP, and reloader tasks.
struct ResolverEngine {
    upstream_addr: SocketAddr,
    upstream_timeout: Duration,
    dry_run: bool,
    block_response: DnsBlockResponse,
    dga_enabled: bool,
    dga_block_in_enforce: bool,
    blocklist: RwLock<Arc<DomainBlocklist>>,
    reporter: DnsReporter,
}

impl ResolverEngine {
    fn snapshot_blocklist(&self) -> Arc<DomainBlocklist> {
        match self.blocklist.read() {
            Ok(g) => Arc::clone(&g),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn swap_blocklist(&self, next: Arc<DomainBlocklist>) {
        match self.blocklist.write() {
            Ok(mut g) => *g = next,
            Err(mut poisoned) => **poisoned.get_mut() = next,
        }
    }

    /// Evaluates policy for a parsed query; returns `Some(synthesized_response)` ONLY in `enforce` mode
    /// when a non-protected, non-allowlisted domain is blocked. Always returns `None` (forward) in `dry-run`.
    fn evaluate_policy(&self, query: &ParsedQuery, client_ip: IpAddr) -> Option<Vec<u8>> {
        if is_protected_domain(&query.domain) {
            return None;
        }

        let bl = self.snapshot_blocklist();
        if bl.is_allowlisted(&query.domain) {
            return None;
        }

        // 1. Offline domain blocklist match (exact or parent suffix).
        if let Some(hit) = bl.match_blocked(&query.domain) {
            let action = if self.dry_run {
                DnsReportAction::WouldBlockDomain
            } else {
                DnsReportAction::BlockedDomain
            };
            let reason = format!(
                "matched blocklist '{}' (entry '{}')",
                hit.source, hit.matched_domain
            );
            self.reporter.try_report(DnsEventReport {
                domain: query.domain.clone(),
                qtype: query.qtype_name().into_owned(),
                action,
                reason,
                matched_rule: Some(hit.source),
                dry_run: self.dry_run,
                client_ip: Some(client_ip.to_string()),
            });

            if self.dry_run {
                return None;
            }
            return Some(self.synthesize_block_response(query));
        }

        // 2. Lightweight multi-signal DGA detector (alert-only by default even in enforce).
        if self.dga_enabled {
            if let Some(dga_hit) = detect_dga(&query.domain) {
                let reason = format!(
                    "high-entropy DGA pattern on label '{}' (H={:.2}, score={:.0})",
                    dga_hit.label, dga_hit.entropy, dga_hit.score
                );
                self.reporter.try_report(DnsEventReport {
                    domain: query.domain.clone(),
                    qtype: query.qtype_name().into_owned(),
                    action: DnsReportAction::DgaDetected,
                    reason,
                    matched_rule: Some("dga_heuristic".to_string()),
                    dry_run: self.dry_run,
                    client_ip: Some(client_ip.to_string()),
                });

                if !self.dry_run && self.dga_block_in_enforce {
                    return Some(self.synthesize_block_response(query));
                }
            }
        }

        None
    }

    fn synthesize_block_response(&self, query: &ParsedQuery) -> Vec<u8> {
        match self.block_response {
            DnsBlockResponse::Nxdomain => build_nxdomain(query),
            DnsBlockResponse::ZeroIp => build_zero_ip(query),
        }
    }
}

/// Handle to a bound and running loopback UDP + TCP `aegis-dnsd` server.
pub struct RunningDnsServer {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningDnsServer {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Validates loopback safety rails, loads initial blocklists, binds UDP + TCP listeners, and starts serving.
pub async fn start_dns_server(
    cfg: ResolverRuntimeConfig,
    shutdown_tx: watch::Sender<bool>,
) -> Result<RunningDnsServer> {
    if !cfg.listen_addr.ip().is_loopback() {
        bail!(
            "refusing to bind aegis-dnsd to non-loopback address {}",
            cfg.listen_addr
        );
    }

    let udp_sock = UdpSocket::bind(cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind UDP socket at {}", cfg.listen_addr))?;
    let udp_addr = udp_sock.local_addr()?;

    // Bind TCP on the exact same loopback IP & port (works with ephemeral port `0` in tests too).
    let tcp_listener = TcpListener::bind(udp_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener at {}", udp_addr))?;
    let tcp_addr = tcp_listener.local_addr()?;

    if cfg.upstream_addr == udp_addr || cfg.upstream_addr == tcp_addr {
        bail!(
            "refusing to forward upstream to own listen address {}",
            cfg.upstream_addr
        );
    }

    let initial_bl = Arc::new(DomainBlocklist::load_from_paths(
        &cfg.blocklist_paths,
        &cfg.allowlist_path,
    ));
    info!(
        udp = %udp_addr,
        tcp = %tcp_addr,
        upstream = %cfg.upstream_addr,
        dry_run = cfg.dry_run,
        blocked_domains = initial_bl.blocked_count(),
        allowlist_domains = initial_bl.allowlist_count(),
        "aegis-dnsd listening on loopback"
    );

    let reporter = DnsReporter::spawn(cfg.aegis_socket_path.clone());
    let engine = Arc::new(ResolverEngine {
        upstream_addr: cfg.upstream_addr,
        upstream_timeout: cfg.upstream_timeout,
        dry_run: cfg.dry_run,
        block_response: cfg.block_response,
        dga_enabled: cfg.dga_enabled,
        dga_block_in_enforce: cfg.dga_block_in_enforce,
        blocklist: RwLock::new(initial_bl),
        reporter,
    });

    let semaphore = Arc::new(Semaphore::new(cfg.max_in_flight.max(1)));
    let udp_sock = Arc::new(udp_sock);

    let mut tasks = Vec::new();

    // 1. UDP query loop
    {
        let eng = Arc::clone(&engine);
        let sock = Arc::clone(&udp_sock);
        let sem = Arc::clone(&semaphore);
        let mut rx = shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_DNS_BYTES + 64];
            loop {
                tokio::select! {
                    recv_res = sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((len, peer)) => {
                                // Silently drop short packets (< 12 B) to guarantee zero amplification.
                                if len < DNS_HEADER_LEN {
                                    continue;
                                }
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    warn!(peer = %peer, "aegis-dnsd concurrency cap reached; dropping UDP query");
                                    continue;
                                };
                                let pkt = buf[..len].to_vec();
                                let eng_c = Arc::clone(&eng);
                                let sock_c = Arc::clone(&sock);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Some(resp) = handle_udp_packet(&eng_c, &pkt, peer.ip()).await {
                                        let _ = sock_c.send_to(&resp, peer).await;
                                    }
                                });
                            }
                            Err(err) => {
                                debug!(error = %err, "UDP recv_from error");
                            }
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        }));
    }

    // 2. TCP fallback loop
    {
        let eng = Arc::clone(&engine);
        let sem = Arc::clone(&semaphore);
        let mut rx = shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = tcp_listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    warn!(peer = %peer, "aegis-dnsd concurrency cap reached; rejecting TCP client");
                                    continue;
                                };
                                let eng_c = Arc::clone(&eng);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_tcp_client(&eng_c, stream, peer.ip()).await;
                                });
                            }
                            Err(err) => {
                                debug!(error = %err, "TCP accept error");
                            }
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        }));
    }

    // 3. Periodic mtime/ino feed reloader
    {
        let eng = Arc::clone(&engine);
        let bl_paths = cfg.blocklist_paths.clone();
        let allow_path = cfg.allowlist_path.clone();
        let interval = cfg.reload_interval;
        let mut rx = shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            let mut last_stamps = snapshot_file_stamps(&bl_paths, &allow_path);
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // consume immediate first tick
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let cur_stamps = snapshot_file_stamps(&bl_paths, &allow_path);
                        if cur_stamps != last_stamps {
                            let bp = bl_paths.clone();
                            let ap = allow_path.clone();
                            if let Ok(reloaded) = tokio::task::spawn_blocking(move || {
                                DomainBlocklist::load_from_paths(&bp, &ap)
                            }).await {
                                info!(
                                    blocked_domains = reloaded.blocked_count(),
                                    allowlist_domains = reloaded.allowlist_count(),
                                    "reloaded DNS blocklist/allowlist after feed change"
                                );
                                eng.swap_blocklist(Arc::new(reloaded));
                                last_stamps = cur_stamps;
                            }
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        }));
    }

    Ok(RunningDnsServer {
        udp_addr,
        tcp_addr,
        shutdown_tx,
        tasks,
    })
}

async fn handle_udp_packet(
    engine: &ResolverEngine,
    pkt: &[u8],
    client_ip: IpAddr,
) -> Option<Vec<u8>> {
    let query = match parse_query(pkt, MAX_UDP_DNS_BYTES) {
        Ok(q) => q,
        Err(WireError::TooShort(_)) | Err(WireError::NotAQuery) => return None,
        Err(err) => return err.to_error_response().map(|h| h.to_vec()),
    };

    if let Some(synth) = engine.evaluate_policy(&query, client_ip) {
        return Some(synth);
    }

    match forward_udp(pkt, query.id, engine.upstream_addr, engine.upstream_timeout).await {
        Ok(resp) => Some(resp),
        Err(err) => {
            debug!(
                domain = %query.domain,
                upstream = %engine.upstream_addr,
                error = %err,
                "UDP upstream forward failed; returning SERVFAIL"
            );
            Some(build_header_error(query.id, query.flags, RCODE_SERVFAIL).to_vec())
        }
    }
}

async fn handle_tcp_client(
    engine: &ResolverEngine,
    mut stream: TcpStream,
    client_ip: IpAddr,
) -> Result<()> {
    tokio::time::timeout(TCP_CLIENT_TIMEOUT, async {
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_TCP_DNS_BYTES {
            return Ok(());
        }
        let mut pkt = vec![0u8; msg_len];
        stream.read_exact(&mut pkt).await?;

        let response = match parse_query(&pkt, MAX_TCP_DNS_BYTES) {
            Ok(query) => {
                if let Some(synth) = engine.evaluate_policy(&query, client_ip) {
                    Some(synth)
                } else {
                    match forward_tcp(&pkt, query.id, engine.upstream_addr, engine.upstream_timeout)
                        .await
                    {
                        Ok(resp) => Some(resp),
                        Err(_) => {
                            Some(build_header_error(query.id, query.flags, RCODE_SERVFAIL).to_vec())
                        }
                    }
                }
            }
            Err(err) => err.to_error_response().map(|h| h.to_vec()),
        };

        if let Some(resp) = response {
            if resp.len() <= u16::MAX as usize {
                let out_len = (resp.len() as u16).to_be_bytes();
                stream.write_all(&out_len).await?;
                stream.write_all(&resp).await?;
                stream.flush().await?;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP client deadline exceeded"))??;

    Ok(())
}

/// Forwards a raw DNS query over a `.connect()`-bound ephemeral UDP socket and validates `TXID` + `QR == 1`.
async fn forward_udp(
    raw_query: &[u8],
    expected_txid: u16,
    upstream_addr: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let bind_addr: SocketAddr = match upstream_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        }
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        }
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(upstream_addr).await?;
    sock.send(raw_query).await?;

    let mut resp_buf = vec![0u8; MAX_UDP_DNS_BYTES];
    let n = tokio::time::timeout(timeout, sock.recv(&mut resp_buf))
        .await
        .map_err(|_| anyhow::anyhow!("upstream UDP timeout"))??;
    resp_buf.truncate(n);

    if !validate_upstream_response(&resp_buf, expected_txid) {
        bail!("upstream UDP response failed TXID or QR validation");
    }
    Ok(resp_buf)
}

/// Forwards a raw DNS query over TCP framing and validates `TXID` + `QR == 1`.
async fn forward_tcp(
    raw_query: &[u8],
    expected_txid: u16,
    upstream_addr: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if raw_query.len() > MAX_TCP_DNS_BYTES {
        bail!("TCP query exceeds cap");
    }
    tokio::time::timeout(timeout, async {
        let mut upstream = TcpStream::connect(upstream_addr).await?;
        let req_len = (raw_query.len() as u16).to_be_bytes();
        upstream.write_all(&req_len).await?;
        upstream.write_all(raw_query).await?;
        upstream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        upstream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len < DNS_HEADER_LEN || resp_len > MAX_TCP_DNS_BYTES {
            bail!("invalid upstream TCP DNS response length {}", resp_len);
        }
        let mut resp = vec![0u8; resp_len];
        upstream.read_exact(&mut resp).await?;
        if !validate_upstream_response(&resp, expected_txid) {
            bail!("upstream TCP response failed TXID or QR validation");
        }
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow::anyhow!("upstream TCP timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        encode_query, response_rcode, QCLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_TXT, RCODE_FORMERR,
        RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL,
    };
    use aegis_common::ipc::IpcRequest;
    use std::fs::{self, File};
    use std::io::Write as StdWrite;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::AsyncBufReadExt;
    use tokio::net::UnixListener;

    /// Builds a real upstream `A` answer (`203.0.113.77`) for any single-question query.
    fn build_mock_upstream_answer(raw_query: &[u8]) -> Vec<u8> {
        let q = parse_query(raw_query, MAX_TCP_DNS_BYTES).expect("mock upstream parse query");
        let mut out = Vec::new();
        out.extend_from_slice(&q.id.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        out.extend_from_slice(&q.question_bytes);
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[203, 0, 113, 77]);
        out
    }

    async fn spawn_mock_upstream() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let (stop_tx, _) = watch::channel(false);

        let hits_u = Arc::clone(&hits);
        let mut stop_u = stop_tx.subscribe();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    res = udp.recv_from(&mut buf) => {
                        if let Ok((n, peer)) = res {
                            hits_u.fetch_add(1, Ordering::SeqCst);
                            if let Ok(q) = parse_query(&buf[..n], MAX_UDP_DNS_BYTES) {
                                if q.domain == "timeout.example" {
                                    // Intentionally do not reply to exercise timeout -> SERVFAIL.
                                    continue;
                                }
                                let ans = build_mock_upstream_answer(&buf[..n]);
                                let _ = udp.send_to(&ans, peer).await;
                            }
                        }
                    }
                    _ = stop_u.changed() => break,
                }
            }
        });

        let hits_t = Arc::clone(&hits);
        let mut stop_t = stop_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = tcp.accept() => {
                        if let Ok((mut stream, _)) = res {
                            let h = Arc::clone(&hits_t);
                            tokio::spawn(async move {
                                let mut lb = [0u8; 2];
                                if stream.read_exact(&mut lb).await.is_ok() {
                                    let len = u16::from_be_bytes(lb) as usize;
                                    let mut body = vec![0u8; len];
                                    if stream.read_exact(&mut body).await.is_ok() {
                                        h.fetch_add(1, Ordering::SeqCst);
                                        let ans = build_mock_upstream_answer(&body);
                                        let _ = stream.write_all(&(ans.len() as u16).to_be_bytes()).await;
                                        let _ = stream.write_all(&ans).await;
                                    }
                                }
                            });
                        }
                    }
                    _ = stop_t.changed() => break,
                }
            }
        });

        (addr, hits, stop_tx)
    }

    async fn spawn_mock_aegisd(
        sock_path: PathBuf,
    ) -> (Arc<Mutex<Vec<IpcRequest>>>, watch::Sender<bool>) {
        let listener = UnixListener::bind(&sock_path).unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_c = Arc::clone(&received);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let r = Arc::clone(&rec_c);
                            tokio::spawn(async move {
                                let (rh, mut wh) = stream.into_split();
                                let mut reader = tokio::io::BufReader::new(rh);
                                let mut line = String::new();
                                if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                                    if let Ok(req) = serde_json::from_str::<IpcRequest>(line.trim()) {
                                        r.lock().unwrap().push(req);
                                    }
                                    let _ = wh.write_all(b"{\"status\":\"ok\",\"message\":\"recorded\"}\n").await;
                                }
                            });
                        }
                    }
                    _ = stop_rx.changed() => break,
                }
            }
        });

        (received, stop_tx)
    }

    async fn udp_query(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(server_addr).await.unwrap();
        sock.send(query).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .expect("UDP client recv timed out")
            .unwrap();
        buf.truncate(n);
        buf
    }

    async fn tcp_query(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(server_addr).await.unwrap();
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(query).await.unwrap();
        stream.flush().await.unwrap();
        let mut lb = [0u8; 2];
        stream.read_exact(&mut lb).await.unwrap();
        let len = u16::from_be_bytes(lb) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        buf
    }

    fn write_test_lists(dir: &std::path::Path) -> (PathBuf, PathBuf) {
        let bl_path = dir.join("stevenblack_hosts.txt");
        {
            let mut f = File::create(&bl_path).unwrap();
            writeln!(f, "0.0.0.0 evil.example allowed.example").unwrap();
        }
        let allow_path = dir.join("dns-allowlist.txt");
        {
            let mut f = File::create(&allow_path).unwrap();
            writeln!(f, "allowed.example").unwrap();
        }
        (bl_path, allow_path)
    }

    #[tokio::test]
    async fn test_dry_run_forwards_and_reports_blocklist_and_dga_without_blackholing() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-dnsd-dry-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let (bl_path, allow_path) = write_test_lists(&tmp);
        let sock_path = tmp.join("aegis.sock");

        let (upstream_addr, upstream_hits, stop_up) = spawn_mock_upstream().await;
        let (reports, stop_ipc) = spawn_mock_aegisd(sock_path.clone()).await;

        let (stop_tx, _) = watch::channel(false);
        let srv = start_dns_server(
            ResolverRuntimeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_addr,
                upstream_timeout: Duration::from_millis(400),
                max_in_flight: 32,
                dry_run: true,
                block_response: DnsBlockResponse::Nxdomain,
                dga_enabled: true,
                dga_block_in_enforce: false,
                blocklist_paths: vec![bl_path],
                allowlist_path: allow_path,
                reload_interval: Duration::from_secs(60),
                aegis_socket_path: sock_path,
            },
            stop_tx,
        )
        .await
        .unwrap();

        // 1. Blocked domain in dry-run MUST still forward and return real upstream 203.0.113.77.
        let q1 = encode_query(0x1001, "sub.evil.example", QTYPE_A).unwrap();
        let r1 = udp_query(srv.udp_addr, &q1).await;
        assert_eq!(response_rcode(&r1), Some(RCODE_NOERROR));
        assert_eq!(&r1[r1.len() - 4..], &[203, 0, 113, 77]);

        // 2. DGA domain in dry-run MUST also forward and return real upstream answer.
        let q2 = encode_query(0x1002, "xk9q2m7vz4p1rt.com", QTYPE_A).unwrap();
        let r2 = udp_query(srv.udp_addr, &q2).await;
        assert_eq!(response_rcode(&r2), Some(RCODE_NOERROR));
        assert_eq!(&r2[r2.len() - 4..], &[203, 0, 113, 77]);

        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

        // Wait briefly for async non-blocking reporter delivery.
        for _ in 0..40 {
            if reports.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let got = reports.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert!(got.iter().any(|r| matches!(
            r,
            IpcRequest::ReportDnsEvent { domain, action: DnsReportAction::WouldBlockDomain, dry_run: true, .. }
            if domain == "sub.evil.example"
        )));
        assert!(got.iter().any(|r| matches!(
            r,
            IpcRequest::ReportDnsEvent { domain, action: DnsReportAction::DgaDetected, dry_run: true, .. }
            if domain == "xk9q2m7vz4p1rt.com"
        )));

        srv.shutdown().await;
        let _ = stop_up.send(true);
        let _ = stop_ipc.send(true);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_enforce_nxdomain_zero_ip_allowlist_protected_tcp_timeout_and_fail_open() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-dnsd-enf-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let (bl_path, allow_path) = write_test_lists(&tmp);
        // Deliberately point at a NON-EXISTENT aegisd socket to verify strict fail-open!
        let missing_sock = tmp.join("missing-aegis.sock");

        let (upstream_addr, upstream_hits, stop_up) = spawn_mock_upstream().await;

        // A. Enforce with NXDOMAIN
        let (stop_tx, _) = watch::channel(false);
        let srv_nx = start_dns_server(
            ResolverRuntimeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_addr,
                upstream_timeout: Duration::from_millis(250),
                max_in_flight: 32,
                dry_run: false,
                block_response: DnsBlockResponse::Nxdomain,
                dga_enabled: true,
                dga_block_in_enforce: false,
                blocklist_paths: vec![bl_path.clone()],
                allowlist_path: allow_path.clone(),
                reload_interval: Duration::from_secs(60),
                aegis_socket_path: missing_sock.clone(),
            },
            stop_tx,
        )
        .await
        .unwrap();

        // 1. Blocked domain -> NXDOMAIN with ZERO upstream queries!
        let q_bad = encode_query(0x2001, "evil.example", QTYPE_A).unwrap();
        let r_bad = udp_query(srv_nx.udp_addr, &q_bad).await;
        assert_eq!(response_rcode(&r_bad), Some(RCODE_NXDOMAIN));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // 2. TCP blocked domain -> TCP-framed NXDOMAIN with ZERO upstream queries!
        let r_bad_tcp = tcp_query(srv_nx.tcp_addr, &q_bad).await;
        assert_eq!(response_rcode(&r_bad_tcp), Some(RCODE_NXDOMAIN));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // 3. Allowlisted & protected (.local, .arpa) domains ALWAYS forward even in enforce!
        for safe_domain in [
            "sub.allowed.example",
            "printer.local",
            "1.0.0.127.in-addr.arpa",
        ] {
            let q = encode_query(0x2002, safe_domain, QTYPE_A).unwrap();
            let r = udp_query(srv_nx.udp_addr, &q).await;
            assert_eq!(response_rcode(&r), Some(RCODE_NOERROR));
            assert_eq!(&r[r.len() - 4..], &[203, 0, 113, 77]);
        }
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

        // 4. Clean domain over TCP forwards cleanly.
        let q_ok_tcp = encode_query(0x2003, "clean.example", QTYPE_A).unwrap();
        let r_ok_tcp = tcp_query(srv_nx.tcp_addr, &q_ok_tcp).await;
        assert_eq!(response_rcode(&r_ok_tcp), Some(RCODE_NOERROR));
        assert_eq!(&r_ok_tcp[r_ok_tcp.len() - 4..], &[203, 0, 113, 77]);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 4);

        // 5. Upstream timeout -> minimal 12-byte SERVFAIL.
        let q_to = encode_query(0x2004, "timeout.example", QTYPE_A).unwrap();
        let r_to = udp_query(srv_nx.udp_addr, &q_to).await;
        assert_eq!(r_to.len(), DNS_HEADER_LEN);
        assert_eq!(response_rcode(&r_to), Some(RCODE_SERVFAIL));

        // 6. Malformed 12-byte QDCOUNT=0 -> minimal 12-byte FORMERR.
        let q_mal = [0x99, 0x88, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let r_mal = udp_query(srv_nx.udp_addr, &q_mal).await;
        assert_eq!(r_mal.len(), DNS_HEADER_LEN);
        assert_eq!(response_rcode(&r_mal), Some(RCODE_FORMERR));

        srv_nx.shutdown().await;

        // B. Enforce with ZeroIp (`0.0.0.0` for A, `::` for AAAA, `NODATA` for TXT)
        let before_zero_hits = upstream_hits.load(Ordering::SeqCst);
        let (stop_tx2, _) = watch::channel(false);
        let srv_zero = start_dns_server(
            ResolverRuntimeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                upstream_addr,
                upstream_timeout: Duration::from_millis(250),
                max_in_flight: 32,
                dry_run: false,
                block_response: DnsBlockResponse::ZeroIp,
                dga_enabled: false,
                dga_block_in_enforce: false,
                blocklist_paths: vec![bl_path],
                allowlist_path: allow_path,
                reload_interval: Duration::from_secs(60),
                aegis_socket_path: missing_sock,
            },
            stop_tx2,
        )
        .await
        .unwrap();

        let ra = udp_query(
            srv_zero.udp_addr,
            &encode_query(0x3001, "evil.example", QTYPE_A).unwrap(),
        )
        .await;
        assert_eq!(response_rcode(&ra), Some(RCODE_NOERROR));
        assert_eq!(&ra[ra.len() - 4..], &[0, 0, 0, 0]);

        let raaaa = udp_query(
            srv_zero.udp_addr,
            &encode_query(0x3002, "evil.example", QTYPE_AAAA).unwrap(),
        )
        .await;
        assert_eq!(response_rcode(&raaaa), Some(RCODE_NOERROR));
        assert_eq!(&raaaa[raaaa.len() - 16..], &[0u8; 16]);

        let rtxt = udp_query(
            srv_zero.udp_addr,
            &encode_query(0x3003, "evil.example", QTYPE_TXT).unwrap(),
        )
        .await;
        assert_eq!(response_rcode(&rtxt), Some(RCODE_NOERROR));
        assert_eq!(u16::from_be_bytes([rtxt[6], rtxt[7]]), 0); // ANCOUNT=0 NODATA

        // Zero upstream queries for all 3 blocked ZeroIp queries!
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before_zero_hits);

        srv_zero.shutdown().await;
        let _ = stop_up.send(true);
        let _ = fs::remove_dir_all(&tmp);
    }
}
