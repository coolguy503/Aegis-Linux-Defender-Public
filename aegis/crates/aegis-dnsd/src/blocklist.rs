//! Bounded offline domain blocklist/allowlist loader and safety rails for `aegis-dnsd`.
//!
//! Supports:
//! - Hosts files (`0.0.0.0 a.example b.example`, `127.0.0.1 bad.example`)
//! - URLhaus URL lists (`https://user:pass@evil.example:8443/drop.bin`, skipping IP literals)
//! - Plain domain lists (one domain per line, optional leading `.` suffix marker, `#` comments)
//!
//! Safety rails:
//! - Hardcoded protected domains (`localhost`, `*.localhost`, `*.local`, `*.localdomain`,
//!   `*.lan`, `*.home.arpa`, `*.arpa`, single-label names, root `.`) can NEVER be blocked.
//! - Allowlisted domains (exact or parent suffix) ALWAYS override blocklists.
//! - Streaming bounded line & entry caps prevent memory exhaustion on corrupted/oversized feeds.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tracing::warn;

/// Maximum bytes read for a single line in any blocklist/allowlist file.
pub const MAX_LINE_BYTES: usize = 1024;
/// Maximum file size accepted for a single feed file (64 MiB).
pub const MAX_FEED_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling on total distinct blocked domains held in memory.
pub const MAX_BLOCKED_DOMAINS: usize = 500_000;
/// Hard ceiling on total distinct allowlisted domains held in memory.
pub const MAX_ALLOWLIST_DOMAINS: usize = 50_000;

const HOSTS_IGNORED_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// Metadata fingerprint used to detect atomic feed swaps (`aegis-update apply`) without re-reading unchanged files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub path: PathBuf,
    pub meta: Option<(u64, u64, u64, i64, i64)>, // (dev, ino, size, mtime_sec, mtime_nsec)
}

/// Captures current `(dev, ino, size, mtime)` stamps across all configured blocklist/allowlist paths.
pub fn snapshot_file_stamps(blocklist_paths: &[PathBuf], allowlist_path: &Path) -> Vec<FileStamp> {
    let mut stamps = Vec::with_capacity(blocklist_paths.len() + 1);
    for path in blocklist_paths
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

/// Result of a domain blocklist hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMatch {
    pub matched_domain: String,
    pub source: String,
}

/// In-memory domain blocklist + allowlist snapshot with exact and subdomain suffix lookup.
#[derive(Debug, Clone, Default)]
pub struct DomainBlocklist {
    sources: Vec<String>,
    /// Normalized lowercase domain -> index into `sources`.
    blocked: HashMap<String, u16>,
    /// Normalized lowercase allowlisted domains (exact + subdomain suffix).
    allowlist: HashSet<String>,
    malformed_lines_skipped: u64,
    cap_truncated: bool,
}

impl DomainBlocklist {
    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    pub fn allowlist_count(&self) -> usize {
        self.allowlist.len()
    }

    pub fn malformed_lines_skipped(&self) -> u64 {
        self.malformed_lines_skipped
    }

    pub fn cap_truncated(&self) -> bool {
        self.cap_truncated
    }

    /// Loads all configured blocklist files and the optional allowlist file cleanly.
    /// Missing files are skipped silently; malformed/binary/oversized lines are skipped safely.
    pub fn load_from_paths(blocklist_paths: &[PathBuf], allowlist_path: &Path) -> Self {
        Self::load_from_paths_with_cap(blocklist_paths, allowlist_path, MAX_BLOCKED_DOMAINS)
    }

    pub fn load_from_paths_with_cap(
        blocklist_paths: &[PathBuf],
        allowlist_path: &Path,
        max_blocked: usize,
    ) -> Self {
        let mut bl = Self::default();
        if allowlist_path.is_file() {
            bl.load_allowlist_file(allowlist_path);
        }
        for path in blocklist_paths {
            if path.is_file() {
                bl.load_blocklist_file(path, max_blocked);
            }
        }
        bl
    }

    /// Returns `true` if `domain` (or any parent suffix) is explicitly allowlisted.
    pub fn is_allowlisted(&self, domain: &str) -> bool {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        if self.allowlist.contains(&norm) {
            return true;
        }
        let mut rest = norm.as_str();
        while let Some(dot) = rest.find('.') {
            let parent = &rest[dot + 1..];
            if !parent.contains('.') {
                // Only match single-label allowlist entries on exact match above, never bare TLDs.
                break;
            }
            if self.allowlist.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }

    /// Checks whether `domain` should be blocked (exact or parent-suffix match).
    /// Always returns `None` for protected local/mDNS/reverse domains and allowlisted domains.
    pub fn match_blocked(&self, domain: &str) -> Option<BlockMatch> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_protected_domain(&norm) || self.is_allowlisted(&norm) {
            return None;
        }

        let mut candidate = norm.as_str();
        loop {
            if let Some(&src_idx) = self.blocked.get(candidate) {
                let source = self
                    .sources
                    .get(src_idx as usize)
                    .cloned()
                    .unwrap_or_else(|| "blocklist".to_string());
                return Some(BlockMatch {
                    matched_domain: candidate.to_string(),
                    source,
                });
            }
            match candidate.find('.') {
                Some(dot) => {
                    let parent = &candidate[dot + 1..];
                    // Never match a bare TLD (must contain at least one dot).
                    if !parent.contains('.') {
                        break;
                    }
                    candidate = parent;
                }
                None => break,
            }
        }
        None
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

    fn load_allowlist_file(&mut self, path: &Path) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() > MAX_FEED_FILE_BYTES {
            warn!(path = %path.display(), bytes = meta.len(), "skipping oversized DNS allowlist file");
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        let mut reader = BufReader::new(file.take(MAX_FEED_FILE_BYTES));
        let mut line_buf = Vec::with_capacity(256);

        while let Ok(read_ok) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            if !read_ok {
                break;
            }
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                self.malformed_lines_skipped += 1;
                continue;
            };
            let stripped = line.split('#').next().unwrap_or("").trim();
            if stripped.is_empty() {
                continue;
            }
            if let Some(norm) = normalize_domain_token(stripped, true) {
                if self.allowlist.len() < MAX_ALLOWLIST_DOMAINS {
                    self.allowlist.insert(norm);
                }
            } else {
                self.malformed_lines_skipped += 1;
            }
        }
    }

    fn load_blocklist_file(&mut self, path: &Path, max_blocked: usize) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() > MAX_FEED_FILE_BYTES {
            warn!(path = %path.display(), bytes = meta.len(), "skipping oversized DNS blocklist file");
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        let source_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("blocklist")
            .to_string();
        let src_idx = self.register_source(source_name);

        let mut reader = BufReader::new(file.take(MAX_FEED_FILE_BYTES));
        let mut line_buf = Vec::with_capacity(256);

        while let Ok(read_ok) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            if !read_ok {
                break;
            }
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                self.malformed_lines_skipped += 1;
                continue;
            };
            let extracted = parse_blocklist_line(line);
            if extracted.is_empty() {
                let trimmed = line.trim();
                if !trimmed.is_empty()
                    && !trimmed.starts_with('#')
                    && !trimmed.starts_with(';')
                    && !is_benign_hosts_header_line(trimmed)
                {
                    self.malformed_lines_skipped += 1;
                }
                continue;
            }
            for domain in extracted {
                if is_protected_domain(&domain) {
                    continue;
                }
                if self.blocked.len() >= max_blocked {
                    if !self.cap_truncated {
                        self.cap_truncated = true;
                        warn!(
                            max_blocked,
                            path = %path.display(),
                            "DNS blocklist reached maximum in-memory domain cap; ignoring excess entries"
                        );
                    }
                    return;
                }
                self.blocked.entry(domain).or_insert(src_idx);
            }
        }
    }
}

/// Returns `true` for hardcoded local, mDNS, reverse-DNS, and single-label domains that MUST NEVER be blocked.
pub fn is_protected_domain(domain: &str) -> bool {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || !norm.contains('.') {
        return true;
    }
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    if norm.ends_with(".local")
        || norm.ends_with(".localdomain")
        || norm.ends_with(".lan")
        || norm.ends_with(".home.arpa")
        || norm.ends_with(".arpa")
    {
        return true;
    }
    false
}

fn is_benign_hosts_header_line(trimmed: &str) -> bool {
    let before_comment = trimmed.split('#').next().unwrap_or("").trim();
    let mut parts = before_comment.split_whitespace();
    let Some(first) = parts.next() else {
        return true;
    };
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1" | "fe80::1%lo0" | "ff00::0" | "ff02::1" | "ff02::2" | "ff02::3" | "255.255.255.255") {
        return true;
    }
    false
}

/// Extracts zero or more valid normalized domains from a hosts line, URLhaus URL line, or plain domain line.
pub fn parse_blocklist_line(raw_line: &str) -> Vec<String> {
    let before_comment = raw_line.split('#').next().unwrap_or("").trim();
    if before_comment.is_empty() || before_comment.starts_with(';') {
        return Vec::new();
    }

    // 1. URLhaus / URL list (`http://...` or `https://...`)
    if let Some(after_scheme) = before_comment
        .strip_prefix("http://")
        .or_else(|| before_comment.strip_prefix("https://"))
        .or_else(|| before_comment.strip_prefix("HTTP://"))
        .or_else(|| before_comment.strip_prefix("HTTPS://"))
    {
        if let Some(host) = extract_url_hostname(after_scheme) {
            return vec![host];
        }
        return Vec::new();
    }

    // 2. Hosts file (`0.0.0.0 a.example b.example` or `127.0.0.1 bad.example` or `::1 ...`)
    let mut parts = before_comment.split_whitespace();
    let Some(first) = parts.next() else {
        return Vec::new();
    };
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        let mut out = Vec::new();
        for tok in parts {
            let lower = tok.trim_end_matches('.').to_ascii_lowercase();
            if HOSTS_IGNORED_NAMES.contains(&lower.as_str()) {
                continue;
            }
            if let Some(norm) = normalize_domain_token(&lower, false) {
                out.push(norm);
            }
        }
        return out;
    }

    // 3. Plain domain line (single token, optional leading `.`)
    if parts.next().is_none() {
        if let Some(norm) = normalize_domain_token(first, false) {
            return vec![norm];
        }
    }

    Vec::new()
}

/// Extracts a normalized domain hostname from a URL authority (after `http(s)://`),
/// stripping optional `userinfo@`, `:port`, path/query/fragment, and rejecting IPv4/IPv6 literals.
fn extract_url_hostname(after_scheme: &str) -> Option<String> {
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    // Strip optional `userinfo@` (use rsplit_once so `@` inside password is stripped too).
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }
    // Reject bracketed IPv6 literals `[::1]:8080`.
    if host_port.starts_with('[') {
        return None;
    }
    let host = match host_port.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            h
        }
        None => host_port,
    };
    normalize_domain_token(host, false)
}

/// Normalizes and validates a candidate ASCII DNS domain token.
/// Rejects IP literals, control chars, whitespace, empty labels, labels > 63 bytes, or names > 253 chars.
pub fn normalize_domain_token(raw: &str, allow_single_label: bool) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    // Reject IPv4/IPv6 literals (including raw IP URLs in URLhaus).
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !allow_single_label && !trimmed.contains('.') {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    // Reject all-numeric final TLD (catches weird numeric pseudo-IPs like `123.456`).
    if let Some(tld) = trimmed.rsplit('.').next() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    Some(trimmed)
}

/// Reads a single `\n`-terminated line up to `max_bytes`, discarding any trailing bytes beyond `max_bytes`
/// so one gigantic line never allocates unbounded memory. Returns `Ok(false)` at EOF.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<bool> {
    out.clear();
    let mut total = 0usize;
    let mut truncated = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(total > 0);
        }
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
                // Force caller to treat oversized line as malformed/skipped safely.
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
            total += len;
            reader.consume(len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_hosts_multi_hostname_urlhaus_userinfo_and_malformed_lines() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-dnsd-bl-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let hosts_path = tmp.join("stevenblack_hosts.txt");
        {
            let mut f = File::create(&hosts_path).unwrap();
            writeln!(f, "# Comment line").unwrap();
            writeln!(f, "127.0.0.1 localhost localhost.localdomain").unwrap();
            writeln!(f, "0.0.0.0 bad-one.example bad-two.example # inline comment").unwrap();
            writeln!(f, "127.0.0.1 Upper.Evil.Org").unwrap();
            writeln!(f, "0.0.0.0 printer.local").unwrap(); // protected -> ignored
            writeln!(f, "0.0.0.0 1.2.3.4").unwrap(); // IP literal -> ignored
            // Write invalid UTF-8 bytes directly to ensure zero panics.
            f.write_all(b"0.0.0.0 \xFF\xFEbad.example\n").unwrap();
            // Oversized line (> 1024 bytes) -> skipped safely.
            let huge = format!("0.0.0.0 {}.example\n", "a".repeat(2048));
            f.write_all(huge.as_bytes()).unwrap();
        }

        let urlhaus_path = tmp.join("urlhaus_online.txt");
        {
            let mut f = File::create(&urlhaus_path).unwrap();
            writeln!(f, "# URLhaus online").unwrap();
            writeln!(f, "http://malware-drop.example/bin/stage2").unwrap();
            writeln!(f, "https://user:p@ss@phish.example:8443/login?x=1").unwrap();
            writeln!(f, "http://198.51.100.42:8080/payload.elf").unwrap(); // IPv4 -> skipped
            writeln!(f, "http://[2001:db8::1]/payload.elf").unwrap(); // IPv6 -> skipped
            writeln!(f, "not a valid line !!!").unwrap();
        }

        let allow_path = tmp.join("dns-allowlist.txt");
        {
            let mut f = File::create(&allow_path).unwrap();
            writeln!(f, "# Operator allowlist").unwrap();
            writeln!(f, ".bad-two.example").unwrap();
        }

        let bl = DomainBlocklist::load_from_paths(&[hosts_path, urlhaus_path], &allow_path);
        assert_eq!(bl.allowlist_count(), 1);
        assert!(bl.malformed_lines_skipped() >= 2);

        // Exact & multi-level subdomain matching
        let m1 = bl.match_blocked("bad-one.example").expect("exact match");
        assert_eq!(m1.matched_domain, "bad-one.example");
        assert_eq!(m1.source, "stevenblack_hosts");

        let m2 = bl
            .match_blocked("a.b.c.UPPER.EVIL.ORG.")
            .expect("subdomain suffix match");
        assert_eq!(m2.matched_domain, "upper.evil.org");

        // Non-matching sibling must NOT match
        assert!(bl.match_blocked("notbad-one.example").is_none());

        // URLhaus host with `userinfo@` and `:port` extracted cleanly
        let m3 = bl
            .match_blocked("sub.phish.example")
            .expect("urlhaus userinfo host match");
        assert_eq!(m3.matched_domain, "phish.example");
        assert_eq!(m3.source, "urlhaus_online");
        assert!(bl.match_blocked("malware-drop.example").is_some());

        // Allowlist overrides blocklist (exact and subdomain)
        assert!(bl.match_blocked("bad-two.example").is_none());
        assert!(bl.match_blocked("sub.bad-two.example").is_none());

        // Protected safety rails NEVER blocked
        for protected in [
            "localhost",
            "foo.localhost",
            "printer.local",
            "router.lan",
            "box.localdomain",
            "1.0.0.127.in-addr.arpa",
            "host.home.arpa",
            "singlelabel",
            "",
        ] {
            assert!(is_protected_domain(protected), "{} must be protected", protected);
            assert!(bl.match_blocked(protected).is_none());
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_blocklist_domain_cap_bounds_memory() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-dnsd-cap-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let list_path = tmp.join("custom.txt");
        {
            let mut f = File::create(&list_path).unwrap();
            for i in 0..25 {
                writeln!(f, "evil-{}.example", i).unwrap();
            }
        }
        let bl = DomainBlocklist::load_from_paths_with_cap(&[list_path], &tmp.join("none"), 10);
        assert_eq!(bl.blocked_count(), 10);
        assert!(bl.cap_truncated());
        let _ = fs::remove_dir_all(&tmp);
    }
}
