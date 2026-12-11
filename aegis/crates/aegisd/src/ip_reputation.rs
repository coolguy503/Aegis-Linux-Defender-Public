//! Offline IP/CIDR reputation matcher and safety rails for `aegisd`.
//!
//! Loads Feodo Tracker (`feodo_ipblocklist.txt`), Spamhaus DROP (`spamhaus_drop.txt` with
//! `; SBL...` comments), Emerging Threats (`emerging_block_ips.txt`), and optional local
//! `/etc/aegis/ip-blocklist.txt` + `/etc/aegis/ip-allowlist.txt` using a streaming
//! byte-bounded parser.
//!
//! Security & performance properties:
//! - Canonicalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4(a.b.c.d)` before
//!   safety checks, matching, alerting, and `aegis-netd` dispatch.
//! - Hardcoded safety rails (loopback, RFC1918, link-local, CGNAT, multicast, broadcast,
//!   unspecified, IPv6 ULA/link-local, dynamic gateways, configured DNS servers) plus
//!   allowlisted IPs/CIDRs are ALWAYS checked before matching.
//! - Rejects overly broad CIDRs (`< /8` IPv4, `< /16` IPv6, including `/0`).
//! - Uses `Arc<ParsedFeedData>` internally so periodic gateway/DNS refreshes swap an
//!   updated snapshot in O(1) without re-parsing feed files.

#![allow(dead_code)]

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;

/// Maximum bytes accepted for a single feed/allowlist line.
pub const MAX_LINE_BYTES: usize = 1_024;
/// Maximum size accepted for any single feed/allowlist file (32 MiB).
pub const MAX_FEED_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Hard ceiling on total distinct exact IPs loaded across all feeds.
pub const MAX_IP_ENTRIES: usize = 250_000;
/// Hard ceiling on total distinct CIDR prefixes loaded across all feeds.
pub const MAX_CIDR_ENTRIES: usize = 100_000;
/// Hard ceiling on total allowlist entries (exact IPs + CIDRs).
pub const MAX_ALLOW_ENTRIES: usize = 50_000;
/// Minimum allowed CIDR prefix length for IPv4 blocklist entries (rejects `/0`..`/7`).
pub const MIN_BLOCK_IPV4_PREFIX: u8 = 8;
/// Minimum allowed CIDR prefix length for IPv6 blocklist entries (rejects `/0`..`/15`).
pub const MIN_BLOCK_IPV6_PREFIX: u8 = 16;

/// Metadata fingerprint used to detect atomic feed swaps (`aegis-update apply`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub path: PathBuf,
    pub meta: Option<(u64, u64, u64, i64, i64)>,
}

/// Captures `(dev, ino, size, mtime_sec, mtime_nsec)` across all configured feed & allowlist paths.
pub fn snapshot_file_stamps(feed_paths: &[PathBuf], allowlist_path: &Path) -> Vec<FileStamp> {
    let mut stamps = Vec::with_capacity(feed_paths.len() + 1);
    for path in feed_paths
        .iter()
        .cloned()
        .chain(std::iter::once(allowlist_path.to_path_buf()))
    {
        let meta = fs::metadata(&path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()));
        stamps.push(FileStamp { path, meta });
    }
    stamps
}

/// Match result returned when a canonicalized destination IP hits a reputation feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpReputationMatch {
    pub canonical_ip: IpAddr,
    pub matched_feed: String,
    pub matched_cidr: String,
}

#[derive(Debug, Default)]
struct ParsedFeedData {
    sources: Vec<String>,
    exact_v4: HashMap<Ipv4Addr, u16>,
    exact_v6: HashMap<Ipv6Addr, u16>,
    /// Populated IPv4 CIDR prefix buckets sorted most-specific first: `(prefix_len, mask, net -> src_idx)`.
    cidrs_v4: Vec<(u8, u32, HashMap<u32, u16>)>,
    /// Populated IPv6 CIDR prefix buckets sorted most-specific first: `(prefix_len, mask, net -> src_idx)`.
    cidrs_v6: Vec<(u8, u128, HashMap<u128, u16>)>,
    allow_exact_v4: HashSet<Ipv4Addr>,
    allow_exact_v6: HashSet<Ipv6Addr>,
    allow_cidrs_v4: Vec<(u8, u32, HashSet<u32>)>,
    allow_cidrs_v6: Vec<(u8, u128, HashSet<u128>)>,
    cidr_count: usize,
    allowlist_count: usize,
    malformed_lines_skipped: u64,
    cap_truncated: bool,
}

/// Immutable, lock-free-swappable IP reputation snapshot with dynamic system gateway/DNS protection.
#[derive(Debug, Clone, Default)]
pub struct IpReputationSnapshot {
    feeds: Arc<ParsedFeedData>,
    protected_gateways: HashSet<IpAddr>,
    protected_dns: HashSet<IpAddr>,
}

impl IpReputationSnapshot {
    pub fn exact_count(&self) -> usize {
        self.feeds.exact_v4.len() + self.feeds.exact_v6.len()
    }

    pub fn cidr_count(&self) -> usize {
        self.feeds.cidr_count
    }

    pub fn allowlist_count(&self) -> usize {
        self.feeds.allowlist_count
    }

    pub fn malformed_lines_skipped(&self) -> u64 {
        self.feeds.malformed_lines_skipped
    }

    pub fn cap_truncated(&self) -> bool {
        self.feeds.cap_truncated
    }

    pub fn protected_gateways(&self) -> &HashSet<IpAddr> {
        &self.protected_gateways
    }

    pub fn protected_dns(&self) -> &HashSet<IpAddr> {
        &self.protected_dns
    }

    /// Loads configured IP reputation feeds + allowlist along with live host gateways & DNS resolvers.
    pub fn load_from_paths(feed_paths: &[PathBuf], allowlist_path: &Path) -> Self {
        let gateways = read_system_gateways();
        let dns = read_configured_dns_servers();
        Self::load_from_paths_with_sets_and_caps(
            feed_paths,
            allowlist_path,
            gateways,
            dns,
            MAX_IP_ENTRIES,
            MAX_CIDR_ENTRIES,
        )
    }

    /// Loads feeds + allowlist with injected gateway/DNS sets and entry caps (for deterministic offline tests).
    pub fn load_from_paths_with_sets_and_caps(
        feed_paths: &[PathBuf],
        allowlist_path: &Path,
        protected_gateways: HashSet<IpAddr>,
        protected_dns: HashSet<IpAddr>,
        max_ips: usize,
        max_cidrs: usize,
    ) -> Self {
        let mut builder = FeedBuilder::new(max_ips, max_cidrs);
        if allowlist_path.is_file() {
            builder.load_allowlist_file(allowlist_path);
        }
        for path in feed_paths {
            if path.is_file() {
                builder.load_feed_file(path);
            }
        }
        let canon_gw = protected_gateways.into_iter().map(canonicalize_ip).collect();
        let canon_dns = protected_dns.into_iter().map(canonicalize_ip).collect();

        Self {
            feeds: Arc::new(builder.finish()),
            protected_gateways: canon_gw,
            protected_dns: canon_dns,
        }
    }

    /// Reuses already-parsed feed tables (`Arc::clone`, zero file I/O or feed re-parsing) if
    /// system gateways or DNS servers changed (e.g. Wi-Fi/VPN switch). Returns `None` if unchanged.
    pub fn with_refreshed_system_protected(
        &self,
        new_gateways: HashSet<IpAddr>,
        new_dns: HashSet<IpAddr>,
    ) -> Option<Self> {
        let canon_gw: HashSet<IpAddr> = new_gateways.into_iter().map(canonicalize_ip).collect();
        let canon_dns: HashSet<IpAddr> = new_dns.into_iter().map(canonicalize_ip).collect();
        if canon_gw == self.protected_gateways && canon_dns == self.protected_dns {
            return None;
        }
        Some(Self {
            feeds: Arc::clone(&self.feeds),
            protected_gateways: canon_gw,
            protected_dns: canon_dns,
        })
    }

    /// Convenience helper refreshing against live host `/proc/net/*route` and `resolv.conf`.
    pub fn refresh_live_system_protected(&self) -> Option<Self> {
        self.with_refreshed_system_protected(read_system_gateways(), read_configured_dns_servers())
    }

    /// Returns `true` if `canonical_ip` is protected by hardcoded ranges, dynamic gateways, or DNS servers.
    pub fn is_protected(&self, raw_ip: IpAddr) -> bool {
        let ip = canonicalize_ip(raw_ip);
        is_hardcoded_protected_ip(ip)
            || self.protected_gateways.contains(&ip)
            || self.protected_dns.contains(&ip)
    }

    /// Returns `true` if `raw_ip` matches any allowlisted exact IP or CIDR.
    pub fn is_allowlisted(&self, raw_ip: IpAddr) -> bool {
        let ip = canonicalize_ip(raw_ip);
        match ip {
            IpAddr::V4(v4) => {
                if self.feeds.allow_exact_v4.contains(&v4) {
                    return true;
                }
                let bits = u32::from(v4);
                for &(_plen, mask, ref set) in &self.feeds.allow_cidrs_v4 {
                    if set.contains(&(bits & mask)) {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(v6) => {
                if self.feeds.allow_exact_v6.contains(&v6) {
                    return true;
                }
                let bits = u128::from(v6);
                for &(_plen, mask, ref set) in &self.feeds.allow_cidrs_v6 {
                    if set.contains(&(bits & mask)) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Matches a destination `IpAddr` against exact IPs and prefix-bucketed CIDRs.
    /// Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) first and ALWAYS refuses protected or allowlisted IPs.
    pub fn match_ip(&self, raw_ip: IpAddr) -> Option<IpReputationMatch> {
        let ip = canonicalize_ip(raw_ip);
        if self.is_protected(ip) || self.is_allowlisted(ip) {
            return None;
        }

        match ip {
            IpAddr::V4(v4) => {
                if let Some(&src_idx) = self.feeds.exact_v4.get(&v4) {
                    return Some(IpReputationMatch {
                        canonical_ip: ip,
                        matched_feed: self.source_name(src_idx),
                        matched_cidr: v4.to_string(),
                    });
                }
                let bits = u32::from(v4);
                for &(plen, mask, ref map) in &self.feeds.cidrs_v4 {
                    let net_bits = bits & mask;
                    if let Some(&src_idx) = map.get(&net_bits) {
                        let net_ip = Ipv4Addr::from(net_bits);
                        return Some(IpReputationMatch {
                            canonical_ip: ip,
                            matched_feed: self.source_name(src_idx),
                            matched_cidr: format!("{}/{}", net_ip, plen),
                        });
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                if let Some(&src_idx) = self.feeds.exact_v6.get(&v6) {
                    return Some(IpReputationMatch {
                        canonical_ip: ip,
                        matched_feed: self.source_name(src_idx),
                        matched_cidr: v6.to_string(),
                    });
                }
                let bits = u128::from(v6);
                for &(plen, mask, ref map) in &self.feeds.cidrs_v6 {
                    let net_bits = bits & mask;
                    if let Some(&src_idx) = map.get(&net_bits) {
                        let net_ip = Ipv6Addr::from(net_bits);
                        return Some(IpReputationMatch {
                            canonical_ip: ip,
                            matched_feed: self.source_name(src_idx),
                            matched_cidr: format!("{}/{}", net_ip, plen),
                        });
                    }
                }
                None
            }
        }
    }

    /// Parses `ip_str` safely and evaluates it via `match_ip`.
    pub fn match_ip_str(&self, ip_str: &str) -> Option<IpReputationMatch> {
        let parsed: IpAddr = ip_str.trim().parse().ok()?;
        self.match_ip(parsed)
    }

    fn source_name(&self, idx: u16) -> String {
        self.feeds
            .sources
            .get(idx as usize)
            .cloned()
            .unwrap_or_else(|| "ip_reputation".to_string())
    }
}

/// Canonicalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4(a.b.c.d)`.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

/// Hardcoded non-blockable safety rails aligned 1:1 with `aegis-netd`:
/// - Loopback (`127.0.0.0/8`, `::1`), Unspecified (`0.0.0.0`, `::`), Multicast, Broadcast
/// - RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - Link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`)
///
/// RFC 5737 TEST-NET (`198.51.100.0/24`, `203.0.113.0/24`) is intentionally allowed for dry-run tests.
pub fn is_hardcoded_protected_ip(raw_ip: IpAddr) -> bool {
    let ip = canonicalize_ip(raw_ip);
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() || v4.is_private() {
                return true;
            }
            let oct = v4.octets();
            // CGNAT 100.64.0.0/10
            oct[0] == 100 && (oct[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // fe80::/10 link-local or fc00::/7 ULA
            (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix_len)
    }
}

enum ParsedIpLine {
    Exact(IpAddr),
    Net(IpNet),
}

fn parse_ip_or_cidr_line(raw_line: &str) -> Option<ParsedIpLine> {
    let stripped = raw_line
        .split(['#', ';'])
        .next()
        .unwrap_or("")
        .trim();
    if stripped.is_empty() {
        return None;
    }
    // Take first whitespace token if line has trailing annotations; reject multi-token junk otherwise.
    let token = stripped.split_whitespace().next()?;
    if token.contains('/') {
        let net: IpNet = token.parse().ok()?;
        Some(ParsedIpLine::Net(net))
    } else {
        let ip: IpAddr = token.parse().ok()?;
        Some(ParsedIpLine::Exact(canonicalize_ip(ip)))
    }
}

struct FeedBuilder {
    max_ips: usize,
    max_cidrs: usize,
    sources: Vec<String>,
    exact_v4: HashMap<Ipv4Addr, u16>,
    exact_v6: HashMap<Ipv6Addr, u16>,
    cidrs_v4: BTreeMap<u8, HashMap<u32, u16>>,
    cidrs_v6: BTreeMap<u8, HashMap<u128, u16>>,
    allow_exact_v4: HashSet<Ipv4Addr>,
    allow_exact_v6: HashSet<Ipv6Addr>,
    allow_cidrs_v4: BTreeMap<u8, HashSet<u32>>,
    allow_cidrs_v6: BTreeMap<u8, HashSet<u128>>,
    cidr_count: usize,
    allowlist_count: usize,
    malformed_lines_skipped: u64,
    cap_truncated: bool,
}

impl FeedBuilder {
    fn new(max_ips: usize, max_cidrs: usize) -> Self {
        Self {
            max_ips,
            max_cidrs,
            sources: Vec::new(),
            exact_v4: HashMap::new(),
            exact_v6: HashMap::new(),
            cidrs_v4: BTreeMap::new(),
            cidrs_v6: BTreeMap::new(),
            allow_exact_v4: HashSet::new(),
            allow_exact_v6: HashSet::new(),
            allow_cidrs_v4: BTreeMap::new(),
            allow_cidrs_v6: BTreeMap::new(),
            cidr_count: 0,
            allowlist_count: 0,
            malformed_lines_skipped: 0,
            cap_truncated: false,
        }
    }

    fn register_source(&mut self, name: String) -> u16 {
        if let Some(pos) = self.sources.iter().position(|s| s == &name) {
            return pos as u16;
        }
        let idx = self.sources.len().min(u16::MAX as usize) as u16;
        if self.sources.len() < u16::MAX as usize {
            self.sources.push(name);
        }
        idx
    }

    fn total_exact(&self) -> usize {
        self.exact_v4.len() + self.exact_v6.len()
    }

    fn load_allowlist_file(&mut self, path: &Path) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() > MAX_FEED_FILE_BYTES {
            warn!(path = %path.display(), bytes = meta.len(), "skipping oversized IP allowlist file");
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        let mut reader = BufReader::new(file.take(MAX_FEED_FILE_BYTES));
        let mut buf = Vec::with_capacity(128);

        while let Ok(true) = read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES) {
            let Ok(line) = std::str::from_utf8(&buf) else {
                self.malformed_lines_skipped += 1;
                continue;
            };
            let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if self.allowlist_count >= MAX_ALLOW_ENTRIES {
                self.cap_truncated = true;
                break;
            }
            match parse_ip_or_cidr_line(line) {
                Some(ParsedIpLine::Exact(IpAddr::V4(v4))) => {
                    if self.allow_exact_v4.insert(v4) {
                        self.allowlist_count += 1;
                    }
                }
                Some(ParsedIpLine::Exact(IpAddr::V6(v6))) => {
                    if self.allow_exact_v6.insert(v6) {
                        self.allowlist_count += 1;
                    }
                }
                Some(ParsedIpLine::Net(IpNet::V4(net))) => {
                    let plen = net.prefix_len();
                    if plen == 32 {
                        if self.allow_exact_v4.insert(net.network()) {
                            self.allowlist_count += 1;
                        }
                    } else if plen >= 1 {
                        let mask = ipv4_prefix_mask(plen);
                        let base = u32::from(net.network()) & mask;
                        if self.allow_cidrs_v4.entry(plen).or_default().insert(base) {
                            self.allowlist_count += 1;
                        }
                    } else {
                        self.malformed_lines_skipped += 1;
                    }
                }
                Some(ParsedIpLine::Net(IpNet::V6(net))) => {
                    let plen = net.prefix_len();
                    if plen == 128 {
                        let ip = canonicalize_ip(IpAddr::V6(net.network()));
                        match ip {
                            IpAddr::V4(v4) => {
                                if self.allow_exact_v4.insert(v4) {
                                    self.allowlist_count += 1;
                                }
                            }
                            IpAddr::V6(v6) => {
                                if self.allow_exact_v6.insert(v6) {
                                    self.allowlist_count += 1;
                                }
                            }
                        }
                    } else if plen >= 1 {
                        let mask = ipv6_prefix_mask(plen);
                        let base = u128::from(net.network()) & mask;
                        if self.allow_cidrs_v6.entry(plen).or_default().insert(base) {
                            self.allowlist_count += 1;
                        }
                    } else {
                        self.malformed_lines_skipped += 1;
                    }
                }
                None => {
                    self.malformed_lines_skipped += 1;
                }
            }
        }
    }

    fn load_feed_file(&mut self, path: &Path) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() > MAX_FEED_FILE_BYTES {
            warn!(path = %path.display(), bytes = meta.len(), "skipping oversized IP reputation feed");
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        let source_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("ip_reputation")
            .to_string();
        let src_idx = self.register_source(source_name);

        let mut reader = BufReader::new(file.take(MAX_FEED_FILE_BYTES));
        let mut buf = Vec::with_capacity(128);

        while let Ok(true) = read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES) {
            let Ok(line) = std::str::from_utf8(&buf) else {
                self.malformed_lines_skipped += 1;
                continue;
            };
            let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_ip_or_cidr_line(line) {
                Some(ParsedIpLine::Exact(ip)) => {
                    if is_hardcoded_protected_ip(ip) {
                        continue;
                    }
                    self.insert_exact(ip, src_idx);
                }
                Some(ParsedIpLine::Net(IpNet::V4(net))) => {
                    self.insert_v4_net(net, src_idx);
                }
                Some(ParsedIpLine::Net(IpNet::V6(net))) => {
                    self.insert_v6_net(net, src_idx);
                }
                None => {
                    self.malformed_lines_skipped += 1;
                }
            }
        }
    }

    fn insert_exact(&mut self, ip: IpAddr, src_idx: u16) {
        if self.total_exact() >= self.max_ips {
            self.cap_truncated = true;
            return;
        }
        match ip {
            IpAddr::V4(v4) => {
                self.exact_v4.entry(v4).or_insert(src_idx);
            }
            IpAddr::V6(v6) => {
                self.exact_v6.entry(v6).or_insert(src_idx);
            }
        }
    }

    fn insert_v4_net(&mut self, net: Ipv4Net, src_idx: u16) {
        let plen = net.prefix_len();
        if plen == 32 {
            let ip = IpAddr::V4(net.network());
            if !is_hardcoded_protected_ip(ip) {
                self.insert_exact(ip, src_idx);
            }
            return;
        }
        // Safety rail: reject `/0`..`/7` so a corrupt feed can never blackhole huge swathes of IPv4.
        if plen < MIN_BLOCK_IPV4_PREFIX {
            self.malformed_lines_skipped += 1;
            return;
        }
        if self.cidr_count >= self.max_cidrs {
            self.cap_truncated = true;
            return;
        }
        let mask = ipv4_prefix_mask(plen);
        let base = u32::from(net.network()) & mask;
        let bucket = self.cidrs_v4.entry(plen).or_default();
        if !bucket.contains_key(&base) {
            bucket.insert(base, src_idx);
            self.cidr_count += 1;
        }
    }

    fn insert_v6_net(&mut self, net: Ipv6Net, src_idx: u16) {
        let plen = net.prefix_len();
        if plen == 128 {
            let ip = canonicalize_ip(IpAddr::V6(net.network()));
            if !is_hardcoded_protected_ip(ip) {
                self.insert_exact(ip, src_idx);
            }
            return;
        }
        // Safety rail: reject `/0`..`/15` for IPv6 blocklist entries.
        if plen < MIN_BLOCK_IPV6_PREFIX {
            self.malformed_lines_skipped += 1;
            return;
        }
        if self.cidr_count >= self.max_cidrs {
            self.cap_truncated = true;
            return;
        }
        let mask = ipv6_prefix_mask(plen);
        let base = u128::from(net.network()) & mask;
        let bucket = self.cidrs_v6.entry(plen).or_default();
        if !bucket.contains_key(&base) {
            bucket.insert(base, src_idx);
            self.cidr_count += 1;
        }
    }

    fn recount_cidrs(&mut self) {
        let v4: usize = self.cidrs_v4.values().map(|m| m.len()).sum();
        let v6: usize = self.cidrs_v6.values().map(|m| m.len()).sum();
        self.cidr_count = v4 + v6;
    }

    fn finish(self) -> ParsedFeedData {
        // Store buckets sorted most-specific prefix first (e.g. /31 -> /8).
        let cidrs_v4: Vec<(u8, u32, HashMap<u32, u16>)> = self
            .cidrs_v4
            .into_iter()
            .rev()
            .map(|(plen, map)| (plen, ipv4_prefix_mask(plen), map))
            .collect();
        let cidrs_v6: Vec<(u8, u128, HashMap<u128, u16>)> = self
            .cidrs_v6
            .into_iter()
            .rev()
            .map(|(plen, map)| (plen, ipv6_prefix_mask(plen), map))
            .collect();
        let allow_cidrs_v4: Vec<(u8, u32, HashSet<u32>)> = self
            .allow_cidrs_v4
            .into_iter()
            .rev()
            .map(|(plen, set)| (plen, ipv4_prefix_mask(plen), set))
            .collect();
        let allow_cidrs_v6: Vec<(u8, u128, HashSet<u128>)> = self
            .allow_cidrs_v6
            .into_iter()
            .rev()
            .map(|(plen, set)| (plen, ipv6_prefix_mask(plen), set))
            .collect();

        ParsedFeedData {
            sources: self.sources,
            exact_v4: self.exact_v4,
            exact_v6: self.exact_v6,
            cidrs_v4,
            cidrs_v6,
            allow_exact_v4: self.allow_exact_v4,
            allow_exact_v6: self.allow_exact_v6,
            allow_cidrs_v4,
            allow_cidrs_v6,
            cidr_count: self.cidr_count,
            allowlist_count: self.allowlist_count,
            malformed_lines_skipped: self.malformed_lines_skipped,
            cap_truncated: self.cap_truncated,
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<bool> {
    out.clear();
    let mut saw_any = false;
    let mut truncated = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(saw_any);
        }
        saw_any = true;
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..nl];
            let space = max_bytes.saturating_sub(out.len());
            if !truncated {
                if chunk.len() <= space {
                    out.extend_from_slice(chunk);
                } else {
                    out.extend_from_slice(&chunk[..space]);
                    truncated = true;
                }
            }
            reader.consume(nl + 1);
            if truncated {
                out.clear();
                out.push(0xFF);
            }
            return Ok(true);
        } else {
            let len = avail.len();
            let space = max_bytes.saturating_sub(out.len());
            if !truncated {
                if len <= space {
                    out.extend_from_slice(avail);
                } else {
                    out.extend_from_slice(&avail[..space]);
                    truncated = true;
                }
            }
            reader.consume(len);
        }
    }
}

pub fn parse_ipv4_route_gateways(content: &str) -> HashSet<IpAddr> {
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

pub fn parse_ipv6_route_gateways(content: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[4] != "00000000000000000000000000000000" {
            if let Ok(raw) = u128::from_str_radix(cols[4], 16) {
                let gw6 = Ipv6Addr::from(raw);
                if !gw6.is_unspecified() {
                    set.insert(canonicalize_ip(IpAddr::V6(gw6)));
                }
            }
        }
    }
    set
}

pub fn read_system_gateways() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        set.extend(parse_ipv4_route_gateways(&content));
    }
    if let Ok(content) = fs::read_to_string("/proc/net/ipv6_route") {
        set.extend(parse_ipv6_route_gateways(&content));
    }
    set
}

pub fn parse_resolv_conf_servers(content: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in content.lines() {
        let no_comment = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = no_comment.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(raw_token) = parts.next() {
                let ip_token = raw_token.split('%').next().unwrap_or("");
                if let Ok(ip) = ip_token.parse::<IpAddr>() {
                    set.insert(canonicalize_ip(ip));
                }
            }
        }
    }
    set
}

pub fn read_configured_dns_servers() -> HashSet<IpAddr> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use uuid::Uuid;

    #[test]
    fn test_feodo_spamhaus_emerging_malformed_lines_and_ipv4_mapped_matching() {
        let tmp = std::env::temp_dir().join(format!("aegis-iprep-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        let feodo = tmp.join("feodo_ipblocklist.txt");
        {
            let mut f = File::create(&feodo).unwrap();
            writeln!(f, "# Feodo Tracker").unwrap();
            writeln!(f, "198.51.100.42").unwrap();
            writeln!(f, "127.0.0.1").unwrap(); // hardcoded protected -> ignored
            writeln!(f, "not_an_ip").unwrap();
            f.write_all(b"\xFF\xFEinvalid_utf8\n").unwrap();
            let oversized = format!("198.51.100.99 #{}\n", "x".repeat(2048));
            f.write_all(oversized.as_bytes()).unwrap();
        }

        let spamhaus = tmp.join("spamhaus_drop.txt");
        {
            let mut f = File::create(&spamhaus).unwrap();
            writeln!(f, "; Spamhaus DROP List").unwrap();
            writeln!(f, "203.0.113.0/24 ; SBL256894").unwrap();
            writeln!(f, "0.0.0.0/0 ; corrupt catch-all").unwrap(); // rejected (< /8)
            writeln!(f, "192.0.0.0/4 ; too broad").unwrap(); // rejected (< /8)
            writeln!(f, "2001:db8:dead::/48 ; ipv6 test cidr").unwrap();
            writeln!(f, "::/0 ; corrupt v6").unwrap(); // rejected (< /16)
        }

        let emerging = tmp.join("emerging_block_ips.txt");
        {
            let mut f = File::create(&emerging).unwrap();
            writeln!(f, "# Emerging Threats").unwrap();
            writeln!(f, "198.51.100.128/25").unwrap();
            writeln!(f, "198.51.100.200/32").unwrap(); // normalized to exact
            writeln!(f, "2001:db8:cafe::1").unwrap();
        }

        let allowlist = tmp.join("ip-allowlist.txt");
        {
            let mut f = File::create(&allowlist).unwrap();
            writeln!(f, "# Operator allowlist").unwrap();
            writeln!(f, "203.0.113.50").unwrap();
            writeln!(f, "198.51.100.192/28").unwrap();
        }

        let mut gateways = HashSet::new();
        gateways.insert("203.0.113.1".parse().unwrap());
        let mut dns = HashSet::new();
        dns.insert("203.0.113.53".parse().unwrap());

        let snap = IpReputationSnapshot::load_from_paths_with_sets_and_caps(
            &[feodo, spamhaus, emerging],
            &allowlist,
            gateways,
            dns,
            MAX_IP_ENTRIES,
            MAX_CIDR_ENTRIES,
        );

        assert_eq!(snap.exact_count(), 3); // 198.51.100.42, 198.51.100.200, 2001:db8:cafe::1
        assert_eq!(snap.cidr_count(), 3); // 203.0.113.0/24, 198.51.100.128/25, 2001:db8:dead::/48
        assert_eq!(snap.allowlist_count(), 2);
        assert!(snap.malformed_lines_skipped() >= 5);

        // 1. Exact IPv4 match
        let hit1 = snap.match_ip_str("198.51.100.42").expect("feodo exact hit");
        assert_eq!(hit1.canonical_ip, "198.51.100.42".parse::<IpAddr>().unwrap());
        assert_eq!(hit1.matched_feed, "feodo_ipblocklist");
        assert_eq!(hit1.matched_cidr, "198.51.100.42");

        // 2. IPv4-mapped IPv6 (`::ffff:198.51.100.42`) unwraps cleanly to canonical IPv4!
        let hit_mapped = snap
            .match_ip_str("::ffff:198.51.100.42")
            .expect("mapped v6 must hit v4 feed");
        assert_eq!(
            hit_mapped.canonical_ip,
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(hit_mapped.matched_feed, "feodo_ipblocklist");

        // 3. Spamhaus DROP CIDR match (including mapped v6)
        let hit2 = snap.match_ip_str("203.0.113.99").expect("spamhaus cidr hit");
        assert_eq!(hit2.matched_feed, "spamhaus_drop");
        assert_eq!(hit2.matched_cidr, "203.0.113.0/24");

        let hit2_mapped = snap
            .match_ip_str("::ffff:203.0.113.99")
            .expect("mapped v6 spamhaus hit");
        assert_eq!(
            hit2_mapped.canonical_ip,
            "203.0.113.99".parse::<IpAddr>().unwrap()
        );

        // 4. IPv6 exact & CIDR match
        let hit_v6_exact = snap.match_ip_str("2001:db8:cafe::1").expect("v6 exact hit");
        assert_eq!(hit_v6_exact.matched_feed, "emerging_block_ips");
        let hit_v6_cidr = snap
            .match_ip_str("2001:db8:dead::42")
            .expect("v6 cidr hit");
        assert_eq!(hit_v6_cidr.matched_feed, "spamhaus_drop");
        assert_eq!(hit_v6_cidr.matched_cidr, "2001:db8:dead::/48");

        // 5. Allowlist (exact + CIDR) overrides feeds!
        assert!(snap.match_ip_str("203.0.113.50").is_none());
        assert!(snap.match_ip_str("198.51.100.200").is_none()); // inside 198.51.100.192/28
        assert!(snap.match_ip_str("::ffff:203.0.113.50").is_none());

        // 6. Dynamic gateways, configured DNS, and hardcoded protected ranges NEVER match!
        for protected in [
            "203.0.113.1",   // dynamic gateway
            "203.0.113.53",  // configured DNS
            "127.0.0.1",     // loopback
            "::ffff:127.0.0.1",
            "::1",
            "10.1.2.3",      // RFC1918
            "172.16.5.5",    // RFC1918
            "192.168.1.1",   // RFC1918
            "169.254.1.1",   // link-local
            "100.64.0.1",    // CGNAT
            "fe80::1",       // IPv6 link-local
            "fd12:3456::1",  // IPv6 ULA
            "0.0.0.0",
            "224.0.0.251",   // multicast
            "255.255.255.255",
        ] {
            assert!(
                snap.match_ip_str(protected).is_none(),
                "protected IP {} must never match",
                protected
            );
        }

        // 7. Cheap gateway/DNS refresh swaps protected sets WITHOUT re-parsing feeds!
        let mut new_gw = HashSet::new();
        new_gw.insert("203.0.113.99".parse().unwrap()); // now becomes gateway!
        let refreshed = snap
            .with_refreshed_system_protected(new_gw.clone(), HashSet::new())
            .expect("changed protected sets must produce refreshed snapshot");
        assert_eq!(refreshed.exact_count(), snap.exact_count());
        assert_eq!(refreshed.cidr_count(), snap.cidr_count());
        assert!(refreshed.match_ip_str("203.0.113.99").is_none()); // newly protected gateway
        assert!(refreshed.match_ip_str("203.0.113.53").is_some()); // old DNS no longer protected
        assert!(refreshed
            .with_refreshed_system_protected(new_gw, HashSet::new())
            .is_none()); // unchanged -> None

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ip_reputation_caps_bound_memory() {
        let tmp = std::env::temp_dir().join(format!("aegis-iprep-cap-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        let feed = tmp.join("big.txt");
        {
            let mut f = File::create(&feed).unwrap();
            for i in 1..=30 {
                writeln!(f, "198.51.100.{}", i).unwrap();
            }
            for i in 0..20 {
                writeln!(f, "198.51.{}.0/24", 100 + i).unwrap();
            }
        }

        let snap = IpReputationSnapshot::load_from_paths_with_sets_and_caps(
            &[feed],
            &tmp.join("none"),
            HashSet::new(),
            HashSet::new(),
            10,
            5,
        );
        assert_eq!(snap.exact_count(), 10);
        assert_eq!(snap.cidr_count(), 5);
        assert!(snap.cap_truncated());
        let _ = fs::remove_dir_all(&tmp);
    }
}
