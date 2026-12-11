//! Stage 6c userspace network anomaly detectors (strictly alert-only):
//! - Outbound C2 Beaconing detector (`BeaconTracker`)
//! - Outbound Vertical Port-Scan & Horizontal Host-Sweep detector (`ScanSweepTracker`)
//! - Passive `/proc/net/arp` + `/proc/net/route` ARP spoofing monitor (added in Commit 3)
//!
//! Security & AGENTS.md compliance:
//! - Zero kernel/BPF changes; operates purely on userspace `EVT_NET_CONNECT` and `/proc/net/*`.
//! - Never identifies programs by `comm`; trust decisions use verified `ExeIdentity`
//!   (`rpm_verified && host_inode_matches && !exe_deleted`) + resolved `exe_path` + `AllowlistSnapshot`.
//! - Strictly alert-only: NEVER calls `aegis-netd`, mutates `nftables`, or signals processes.

#![allow(dead_code)]

use crate::ip_reputation::canonicalize_ip;
use crate::proc_tree::ExeIdentity;
use crate::state::AllowlistSnapshot;
use aegis_common::config::NetworkConfig;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

/// Binary verification marker embedded into `aegisd` for Stage 10 Flatpak browser FP tuning.
pub const STAGE10_FLATPAK_MARKER: &str = "aegisd_stage10_flatpak_v1";

/// Curated Flatpak browser `app_id`s eligible for web-port (`80`/`443`) horizontal sweep skip
/// ONLY when cross-verified via kernel cgroup v2 scope + host `/run/user/<uid>/.flatpak/<id>/info`.
/// Never checked via `comm`, and never exempts non-web ports, vertical port scans, or `/tmp` exes.
const VERIFIED_FLATPAK_BROWSER_APP_IDS: &[&str] = &[
    "com.brave.Browser",
    "org.mozilla.firefox",
    "org.chromium.Chromium",
    "com.google.Chrome",
    "com.vivaldi.Vivaldi",
    "io.gitlab.librewolf-community",
    "app.zen_browser.zen",
    "org.gnome.Epiphany",
    "com.microsoft.Edge",
    "com.opera.Opera",
    "one.ablaze.floorp",
    "net.mullvad.MullvadBrowser",
    "io.github.ungoogled_software.ungoogled_chromium",
];

/// Hard memory ceiling on tracked `(exe_key, canonical_ip, dest_port)` beaconing keys.
pub const MAX_BEACON_KEYS: usize = 4_096;
/// Maximum timestamps retained per beaconing key.
pub const MAX_TIMESTAMPS_PER_KEY: usize = 16;
/// Hard memory ceiling on tracked scan/sweep actors (`exe_key`).
pub const MAX_SCAN_ACTORS: usize = 2_048;
/// Maximum recent connect tuples retained per scan/sweep actor inside the sliding window.
pub const MAX_SCAN_SAMPLES_PER_ACTOR: usize = 512;
/// Cooldown between repeated anomaly alerts for the same key (10 minutes).
pub const ANOMALY_COOLDOWN_MS: u64 = 600_000;
const MAX_COOLDOWN_ENTRIES: usize = 4_096;

/// Canonical resolved executable basenames that are script interpreters or generic network transfer
/// tools — never exempted from beaconing alerts merely because the host binary is RPM-verified.
const INTERPRETER_OR_NET_CLI_BASENAMES: &[&str] = &[
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "bash",
    "sh",
    "dash",
    "zsh",
    "ksh",
    "fish",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "busybox",
];

/// Live snapshot of `[network]` anomaly settings read per event/poll so `RulesReload` takes effect immediately.
#[derive(Debug, Clone)]
pub struct ConnectAnomalySettings {
    pub enabled: bool,
    pub beaconing_enabled: bool,
    pub beacon_min_samples: usize,
    pub beacon_max_cv: f64,
    pub beacon_min_interval_secs: u64,
    pub beacon_max_interval_secs: u64,
    pub port_scan_enabled: bool,
    pub port_scan_window_secs: u64,
    pub port_scan_threshold: usize,
    pub host_sweep_threshold: usize,
    pub host_sweep_web_threshold: usize,
    pub allowlist_paths: Vec<PathBuf>,
}

impl From<&NetworkConfig> for ConnectAnomalySettings {
    fn from(cfg: &NetworkConfig) -> Self {
        Self {
            enabled: cfg.anomaly_detection_enabled,
            beaconing_enabled: cfg.beaconing_enabled,
            beacon_min_samples: cfg.beacon_min_samples,
            beacon_max_cv: cfg.beacon_max_cv,
            beacon_min_interval_secs: cfg.beacon_min_interval_secs,
            beacon_max_interval_secs: cfg.beacon_max_interval_secs,
            port_scan_enabled: cfg.port_scan_enabled,
            port_scan_window_secs: cfg.port_scan_window_secs,
            port_scan_threshold: cfg.port_scan_threshold,
            host_sweep_threshold: cfg.host_sweep_threshold,
            host_sweep_web_threshold: cfg.host_sweep_web_threshold,
            allowlist_paths: cfg.anomaly_allowlist_paths.clone(),
        }
    }
}

/// Outbound connect observation fed into `ConnectAnomalyDetector`.
#[derive(Debug, Clone)]
pub struct ConnectObservation<'a> {
    pub exe_key: &'a str,
    pub exe_identity: &'a ExeIdentity,
    /// Cross-verified Flatpak `app_id` (from `proc_tree::resolve_flatpak_instance`), if any.
    pub flatpak_app_id: Option<&'a str>,
    pub dest_ip: IpAddr,
    pub dest_port: u16,
    /// Monotonic event timestamp in milliseconds.
    pub ts_ms: u64,
}

/// Structured anomaly hit returned by `ConnectAnomalyDetector` (strictly alert-only).
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectAnomalyHit {
    Beaconing {
        dest_ip: IpAddr,
        dest_port: u16,
        sample_count: usize,
        median_interval_secs: f64,
        cv: f64,
    },
    PortScan {
        dest_ip: IpAddr,
        distinct_ports: usize,
        window_secs: u64,
    },
    HostSweep {
        dest_port: u16,
        distinct_hosts: usize,
        window_secs: u64,
    },
}

impl ConnectAnomalyHit {
    pub fn anomaly_kind(&self) -> &'static str {
        match self {
            Self::Beaconing { .. } => "c2_beaconing",
            Self::PortScan { .. } => "port_scan",
            Self::HostSweep { .. } => "host_sweep",
        }
    }
}

/// Returns `true` if the canonical destination IP is loopback, unspecified, multicast, or link-local
/// (never treated as external C2 beaconing or scan/sweep targets).
fn is_local_or_special_dest(ip: IpAddr) -> bool {
    let canon = canonicalize_ip(ip);
    if canon.is_loopback() || canon.is_unspecified() || canon.is_multicast() {
        return true;
    }
    match canon {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Returns `true` when `exe_identity` is a verified host RPM binary that is NOT a script
/// interpreter or generic network CLI tool (identified strictly by resolved `exe_path`, never `comm`).
pub fn is_verified_non_interpreter(exe: &ExeIdentity) -> bool {
    if !exe.rpm_verified || !exe.host_inode_matches || exe.exe_deleted {
        return false;
    }
    let Some(base) = Path::new(&exe.exe_path)
        .file_name()
        .and_then(|s| s.to_str())
    else {
        return false;
    };
    let lower = base.to_ascii_lowercase();
    for &interp in INTERPRETER_OR_NET_CLI_BASENAMES {
        if lower == interp || lower.starts_with(&format!("{}.", interp)) {
            return false;
        }
    }
    true
}

/// Returns `true` ONLY when `flatpak_app_id` was cross-verified via kernel cgroup v2 + host
/// `.flatpak-info` `(dev, ino)` AND matches a known Flatpak browser `app_id`, with a non-deleted,
/// non-temp/memfd executable path. Never inspects `comm`.
pub fn is_verified_flatpak_browser(exe: &ExeIdentity, flatpak_app_id: Option<&str>) -> bool {
    let Some(app_id) = flatpak_app_id else {
        return false;
    };
    if exe.exe_deleted || exe.exe_path.is_empty() {
        return false;
    }
    if exe.exe_path.starts_with("/tmp/")
        || exe.exe_path.starts_with("/var/tmp/")
        || exe.exe_path.starts_with("/dev/shm/")
        || exe.exe_path.starts_with("/memfd:")
    {
        return false;
    }
    VERIFIED_FLATPAK_BROWSER_APP_IDS.contains(&app_id)
}

fn is_exe_allowlisted(
    exe: &ExeIdentity,
    settings: &ConnectAnomalySettings,
    allowlist: &AllowlistSnapshot,
) -> bool {
    if allowlist.is_path_or_hash_allowlisted(&exe.exe_path, exe.sha256.as_deref()) {
        return true;
    }
    if let Some(ref pkg) = exe.rpm_package {
        if exe.rpm_verified && exe.host_inode_matches && allowlist.is_rpm_allowlisted(pkg) {
            return true;
        }
    }
    if !exe.exe_path.is_empty() {
        let p = Path::new(&exe.exe_path);
        if settings.allowlist_paths.iter().any(|allowed| allowed == p) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
struct BeaconEntry {
    timestamps: VecDeque<u64>,
    last_seen_ms: u64,
    last_alert_ms: Option<u64>,
}

/// Bounded LRU periodic C2 beaconing tracker keyed by `(exe_key, canonical_ip, dest_port)`.
pub struct BeaconTracker {
    entries: HashMap<(String, IpAddr, u16), BeaconEntry>,
    max_keys: usize,
}

impl Default for BeaconTracker {
    fn default() -> Self {
        Self::new(MAX_BEACON_KEYS)
    }
}

impl BeaconTracker {
    pub fn new(max_keys: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_keys: max_keys.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn evict_if_full(&mut self) {
        if self.entries.len() < self.max_keys {
            return;
        }
        // Evict oldest ~10% (at least 1) by `last_seen_ms` to keep memory strictly bounded.
        let remove_count = (self.max_keys / 10).max(1);
        let mut by_age: Vec<((String, IpAddr, u16), u64)> = self
            .entries
            .iter()
            .map(|(k, v)| (k.clone(), v.last_seen_ms))
            .collect();
        by_age.sort_by_key(|(_, ts)| *ts);
        for (k, _) in by_age.into_iter().take(remove_count) {
            self.entries.remove(&k);
        }
    }

    pub fn observe(
        &mut self,
        obs: &ConnectObservation<'_>,
        settings: &ConnectAnomalySettings,
        trusted_non_interp: bool,
    ) -> Option<ConnectAnomalyHit> {
        if !settings.beaconing_enabled || trusted_non_interp {
            return None;
        }
        let canon_ip = canonicalize_ip(obs.dest_ip);
        if is_local_or_special_dest(canon_ip)
            || matches!(obs.dest_port, 0 | 53 | 123 | 853)
        {
            return None;
        }

        let key = (obs.exe_key.to_string(), canon_ip, obs.dest_port);
        if !self.entries.contains_key(&key) {
            self.evict_if_full();
        }

        let max_gap_ms = settings.beacon_max_interval_secs.saturating_mul(1_000);
        let entry = self.entries.entry(key).or_insert_with(|| BeaconEntry {
            timestamps: VecDeque::with_capacity(MAX_TIMESTAMPS_PER_KEY),
            last_seen_ms: obs.ts_ms,
            last_alert_ms: None,
        });

        // Adjustment #1: gap-based reset (preserves slow beacons like 1800 s while bounding history to 16).
        if let Some(prev_ts) = entry.timestamps.back().copied() {
            if obs.ts_ms < prev_ts {
                // Out-of-order / backward clock sample: ignore safely without underflow.
                return None;
            }
            if obs.ts_ms - prev_ts > max_gap_ms {
                entry.timestamps.clear();
            }
        }

        entry.timestamps.push_back(obs.ts_ms);
        while entry.timestamps.len() > MAX_TIMESTAMPS_PER_KEY {
            entry.timestamps.pop_front();
        }
        entry.last_seen_ms = obs.ts_ms;

        let min_samples = settings.beacon_min_samples.max(4);
        if entry.timestamps.len() < min_samples {
            return None;
        }

        let mut deltas_secs: Vec<f64> = Vec::with_capacity(entry.timestamps.len() - 1);
        for i in 0..(entry.timestamps.len() - 1) {
            let diff_ms = entry.timestamps[i + 1].saturating_sub(entry.timestamps[i]);
            deltas_secs.push((diff_ms as f64) / 1_000.0);
        }

        let mean = deltas_secs.iter().sum::<f64>() / (deltas_secs.len() as f64);
        if !mean.is_finite() || mean <= 0.0 {
            return None;
        }

        let mut sorted = deltas_secs.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let mid = sorted.len() / 2;
        let median = if sorted.len() % 2 == 1 {
            sorted[mid]
        } else {
            (sorted[mid - 1] + sorted[mid]) / 2.0
        };

        if median < (settings.beacon_min_interval_secs as f64)
            || median > (settings.beacon_max_interval_secs as f64)
        {
            return None;
        }

        let variance = deltas_secs
            .iter()
            .map(|&d| {
                let diff = d - mean;
                diff * diff
            })
            .sum::<f64>()
            / (deltas_secs.len() as f64);
        let stddev = variance.sqrt();
        let cv = stddev / mean;

        if !cv.is_finite() || cv > settings.beacon_max_cv {
            return None;
        }

        if let Some(prev_alert) = entry.last_alert_ms {
            if obs.ts_ms.saturating_sub(prev_alert) < ANOMALY_COOLDOWN_MS {
                return None;
            }
        }
        entry.last_alert_ms = Some(obs.ts_ms);

        Some(ConnectAnomalyHit::Beaconing {
            dest_ip: canon_ip,
            dest_port: obs.dest_port,
            sample_count: entry.timestamps.len(),
            median_interval_secs: median,
            cv,
        })
    }
}

#[derive(Debug, Default)]
struct ScanActorState {
    samples: VecDeque<(u64, IpAddr, u16)>,
    last_seen_ms: u64,
}

/// Bounded sliding-window vertical port-scan and horizontal host-sweep detector.
pub struct ScanSweepTracker {
    actors: HashMap<String, ScanActorState>,
    cooldowns: HashMap<(String, &'static str, String), u64>,
    max_actors: usize,
}

impl Default for ScanSweepTracker {
    fn default() -> Self {
        Self::new(MAX_SCAN_ACTORS)
    }
}

impl ScanSweepTracker {
    pub fn new(max_actors: usize) -> Self {
        Self {
            actors: HashMap::new(),
            cooldowns: HashMap::new(),
            max_actors: max_actors.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.actors.len()
    }

    fn evict_actors_if_full(&mut self) {
        if self.actors.len() < self.max_actors {
            return;
        }
        let remove_count = (self.max_actors / 10).max(1);
        let mut by_age: Vec<(String, u64)> = self
            .actors
            .iter()
            .map(|(k, v)| (k.clone(), v.last_seen_ms))
            .collect();
        by_age.sort_by_key(|(_, ts)| *ts);
        for (k, _) in by_age.into_iter().take(remove_count) {
            self.actors.remove(&k);
        }
    }

    fn check_cooldown(
        &mut self,
        exe_key: &str,
        kind: &'static str,
        target: String,
        now_ms: u64,
    ) -> bool {
        if self.cooldowns.len() > MAX_COOLDOWN_ENTRIES {
            self.cooldowns
                .retain(|_, &mut ts| now_ms.saturating_sub(ts) < ANOMALY_COOLDOWN_MS);
            if self.cooldowns.len() > MAX_COOLDOWN_ENTRIES {
                self.cooldowns.clear();
            }
        }
        let key = (exe_key.to_string(), kind, target);
        if let Some(&prev) = self.cooldowns.get(&key) {
            if now_ms.saturating_sub(prev) < ANOMALY_COOLDOWN_MS {
                return false;
            }
        }
        self.cooldowns.insert(key, now_ms);
        true
    }

    pub fn observe(
        &mut self,
        obs: &ConnectObservation<'_>,
        settings: &ConnectAnomalySettings,
        trusted_non_interp: bool,
    ) -> Vec<ConnectAnomalyHit> {
        let mut hits = Vec::new();
        if !settings.port_scan_enabled {
            return hits;
        }
        let canon_ip = canonicalize_ip(obs.dest_ip);
        if is_local_or_special_dest(canon_ip) || matches!(obs.dest_port, 0 | 53) {
            return hits;
        }

        if !self.actors.contains_key(obs.exe_key) {
            self.evict_actors_if_full();
        }

        let window_ms = settings.port_scan_window_secs.saturating_mul(1_000);
        let cutoff_ms = obs.ts_ms.saturating_sub(window_ms);

        let (distinct_ports_for_ip, distinct_hosts_for_port) = {
            let actor = self
                .actors
                .entry(obs.exe_key.to_string())
                .or_default();

            while let Some(&(front_ts, _, _)) = actor.samples.front() {
                if front_ts < cutoff_ms {
                    actor.samples.pop_front();
                } else {
                    break;
                }
            }
            actor.samples.push_back((obs.ts_ms, canon_ip, obs.dest_port));
            while actor.samples.len() > MAX_SCAN_SAMPLES_PER_ACTOR {
                actor.samples.pop_front();
            }
            actor.last_seen_ms = actor.last_seen_ms.max(obs.ts_ms);

            let mut ports: HashSet<u16> = HashSet::new();
            let mut hosts: HashSet<IpAddr> = HashSet::new();
            for &(_, ip, port) in &actor.samples {
                if ip == canon_ip {
                    ports.insert(port);
                }
                if port == obs.dest_port {
                    hosts.insert(ip);
                }
            }
            (ports.len(), hosts.len())
        };

        // 1. Vertical port scan: many distinct ports to one host within window.
        if distinct_ports_for_ip >= settings.port_scan_threshold
            && self.check_cooldown(obs.exe_key, "port_scan", canon_ip.to_string(), obs.ts_ms)
        {
            hits.push(ConnectAnomalyHit::PortScan {
                dest_ip: canon_ip,
                distinct_ports: distinct_ports_for_ip,
                window_secs: settings.port_scan_window_secs,
            });
        }

        // 2. Horizontal host sweep: many distinct hosts on one port within window.
        // Guard: skip RPM-verified non-interpreter binaries and kernel-verified Flatpak browsers
        // fanning out on web ports 80/443, and apply the dedicated higher `host_sweep_web_threshold`
        // (default 60) on ports 80/443 for other unverified processes while keeping non-web ports
        // (SSH/SMB/RDP) strict (20) and vertical port scans strict for everyone.
        let is_web_port = matches!(obs.dest_port, 80 | 443);
        let verified_flatpak_browser =
            is_verified_flatpak_browser(obs.exe_identity, obs.flatpak_app_id);
        let skip_web_sweep = (trusted_non_interp || verified_flatpak_browser) && is_web_port;
        let effective_sweep_threshold = if is_web_port {
            settings.host_sweep_web_threshold.max(settings.host_sweep_threshold)
        } else {
            settings.host_sweep_threshold
        };
        if !skip_web_sweep
            && distinct_hosts_for_port >= effective_sweep_threshold
            && self.check_cooldown(
                obs.exe_key,
                "host_sweep",
                obs.dest_port.to_string(),
                obs.ts_ms,
            )
        {
            hits.push(ConnectAnomalyHit::HostSweep {
                dest_port: obs.dest_port,
                distinct_hosts: distinct_hosts_for_port,
                window_secs: settings.port_scan_window_secs,
            });
        }

        hits
    }
}

/// Combined connect-pattern anomaly engine evaluated on `EVT_NET_CONNECT`.
#[derive(Default)]
pub struct ConnectAnomalyDetector {
    pub beacon: BeaconTracker,
    pub scan_sweep: ScanSweepTracker,
}

impl ConnectAnomalyDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_connect(
        &mut self,
        obs: &ConnectObservation<'_>,
        settings: &ConnectAnomalySettings,
        allowlist: &AllowlistSnapshot,
    ) -> Vec<ConnectAnomalyHit> {
        if !settings.enabled || is_exe_allowlisted(obs.exe_identity, settings, allowlist) {
            return Vec::new();
        }
        let trusted_non_interp = is_verified_non_interpreter(obs.exe_identity);
        let mut hits = Vec::new();
        if let Some(b) = self.beacon.observe(obs, settings, trusted_non_interp) {
            hits.push(b);
        }
        hits.extend(self.scan_sweep.observe(obs, settings, trusted_non_interp));
        hits
    }
}

/// Wall-vs-monotonic clock drift threshold (30 s) indicating laptop suspend/resume.
pub const SUSPEND_RESUME_DRIFT_MS: u64 = 30_000;

/// Virtual, container, and hypervisor interface prefixes skipped by ARP spoofing checks.
const VIRTUAL_INTERFACE_PREFIXES: &[&str] = &[
    "docker",
    "podman",
    "br-",
    "veth",
    "virbr",
    "cni",
    "flannel",
    "cali",
    "vnet",
    "vboxnet",
    "vmnet",
    "lxc",
    "incus",
];

/// Returns `true` for loopback or virtual/container/hypervisor interfaces where shared MACs are expected.
pub fn is_virtual_interface(iface: &str) -> bool {
    let trimmed = iface.trim();
    if trimmed.is_empty() || trimmed == "lo" {
        return true;
    }
    VIRTUAL_INTERFACE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

/// Parsed complete unicast ARP entry from `/proc/net/arp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub flags: u32,
    pub mac: String,
    pub device: String,
}

/// Structured anomaly hit returned by `ArpMonitor` (strictly alert-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArpAnomalyHit {
    GatewayMacChange {
        interface: String,
        gateway_ip: Ipv4Addr,
        old_mac: String,
        new_mac: String,
    },
    DuplicateMac {
        interface: String,
        mac: String,
        duplicate_ips: Vec<Ipv4Addr>,
    },
}

impl ArpAnomalyHit {
    pub fn anomaly_kind(&self) -> &'static str {
        match self {
            Self::GatewayMacChange { .. } => "arp_gateway_mac_change",
            Self::DuplicateMac { .. } => "arp_duplicate_mac",
        }
    }
}

fn parse_valid_unicast_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut octets = [0u8; 6];
    for (slot, part) in octets.iter_mut().zip(parts.iter()) {
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    // Reject all-zero (incomplete), broadcast, and multicast MACs (`octet[0] & 0x01 != 0`).
    if octets == [0u8; 6] || octets == [0xFFu8; 6] || (octets[0] & 0x01) != 0 {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u32::from_str_radix(hex, 16).ok()
}

/// Parses active IPv4 default gateways `(iface, gateway_ip)` from `/proc/net/route`.
/// Requires `Destination == 00000000`, `Gateway != 00000000`, `Flags & (RTF_UP | RTF_GATEWAY) == 0x3`,
/// and skips virtual interfaces.
pub fn parse_default_gateways_from_route(content: &str) -> HashSet<(String, Ipv4Addr)> {
    let mut out = HashSet::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        if is_virtual_interface(iface) {
            continue;
        }
        let Ok(dest_hex) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw_hex) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Some(flags) = parse_hex_u32(cols[3]) else {
            continue;
        };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if dest_hex == 0 && gw_hex != 0 && (flags & 0x3) == 0x3 {
            let gw_ip = Ipv4Addr::from(gw_hex.to_ne_bytes());
            out.insert((iface.to_string(), gw_ip));
        }
    }
    out
}

/// Parses complete unicast ARP entries from `/proc/net/arp`.
/// Checks `(flags & 0x2) != 0` (`ATF_COM`) so both dynamic (`0x2`) and permanent (`0x6`)
/// complete entries are evaluated while incomplete (`0x0`), zero, multicast, and virtual-interface
/// entries are ignored.
pub fn parse_arp_table(content: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Some(flags) = parse_hex_u32(cols[2]) else {
            continue;
        };
        // ATF_COM (0x2): completed entry (includes permanent 0x6 = ATF_COM | ATF_PERM).
        if (flags & 0x2) == 0 {
            continue;
        }
        let Some(mac) = parse_valid_unicast_mac(cols[3]) else {
            continue;
        };
        let device = cols[5];
        if is_virtual_interface(device) {
            continue;
        }
        out.push(ArpEntry {
            ip,
            flags,
            mac,
            device: device.to_string(),
        });
    }
    out
}

/// Stateful passive ARP spoofing & gateway MAC change monitor with suspend/resume hygiene.
#[derive(Default)]
pub struct ArpMonitor {
    /// Active `(iface, gateway_ip) -> baseline_mac`.
    gateway_baselines: HashMap<(String, Ipv4Addr), String>,
    /// Cooldown map: `(kind, key) -> last_alert_mono_ms`.
    cooldowns: HashMap<(&'static str, String), u64>,
    last_mono_ms: Option<u64>,
    last_wall_ms: Option<u64>,
}

impl ArpMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Silently resets tracked gateway MAC baselines (e.g. after laptop suspend/resume).
    pub fn on_resume(&mut self) {
        self.gateway_baselines.clear();
    }

    fn check_cooldown(&mut self, kind: &'static str, key: String, mono_ms: u64) -> bool {
        if self.cooldowns.len() > MAX_COOLDOWN_ENTRIES {
            self.cooldowns
                .retain(|_, &mut ts| mono_ms.saturating_sub(ts) < ANOMALY_COOLDOWN_MS);
            if self.cooldowns.len() > MAX_COOLDOWN_ENTRIES {
                self.cooldowns.clear();
            }
        }
        let map_key = (kind, key);
        if let Some(&prev) = self.cooldowns.get(&map_key) {
            if mono_ms.saturating_sub(prev) < ANOMALY_COOLDOWN_MS {
                return false;
            }
        }
        self.cooldowns.insert(map_key, mono_ms);
        true
    }

    /// Reads `/proc/net/route` and `/proc/net/arp` from the host and evaluates ARP anomalies.
    pub fn poll_host(&mut self, mono_ms: u64, wall_ms: u64) -> Vec<ArpAnomalyHit> {
        let route_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let arp_text = fs::read_to_string("/proc/net/arp").unwrap_or_default();
        self.evaluate_snapshot_at(&route_text, &arp_text, mono_ms, wall_ms)
    }

    /// Evaluates one `(route_text, arp_text)` snapshot at `(mono_ms, wall_ms)`.
    /// Detects suspend/resume via wall-vs-monotonic drift `> 30 s` and resets gateway baselines cleanly.
    pub fn evaluate_snapshot_at(
        &mut self,
        route_text: &str,
        arp_text: &str,
        mono_ms: u64,
        wall_ms: u64,
    ) -> Vec<ArpAnomalyHit> {
        if let (Some(prev_mono), Some(prev_wall)) = (self.last_mono_ms, self.last_wall_ms) {
            let mono_delta = mono_ms.saturating_sub(prev_mono);
            let wall_delta = wall_ms.saturating_sub(prev_wall);
            if wall_delta > mono_delta.saturating_add(SUSPEND_RESUME_DRIFT_MS) {
                self.on_resume();
            }
        }
        self.last_mono_ms = Some(mono_ms);
        self.last_wall_ms = Some(wall_ms);

        let active_gateways = parse_default_gateways_from_route(route_text);
        let entries = parse_arp_table(arp_text);

        // Drop baselines for any gateway/interface no longer active (roaming, link-down, VPN switch).
        self.gateway_baselines
            .retain(|k, _| active_gateways.contains(k));

        let mut arp_by_dev_ip: HashMap<(&str, Ipv4Addr), &str> = HashMap::new();
        let mut ips_by_dev_mac: HashMap<(&str, &str), BTreeSet<Ipv4Addr>> = HashMap::new();
        for e in &entries {
            arp_by_dev_ip.insert((e.device.as_str(), e.ip), e.mac.as_str());
            ips_by_dev_mac
                .entry((e.device.as_str(), e.mac.as_str()))
                .or_default()
                .insert(e.ip);
        }

        let mut hits = Vec::new();

        // 1. Default gateway MAC change detection on active `(iface, gateway_ip)`.
        for (iface, gw_ip) in active_gateways {
            if let Some(&cur_mac) = arp_by_dev_ip.get(&(iface.as_str(), gw_ip)) {
                let key = (iface.clone(), gw_ip);
                if let Some(prev_mac) = self.gateway_baselines.get(&key).cloned() {
                    if prev_mac != cur_mac {
                        self.gateway_baselines.insert(key, cur_mac.to_string());
                        let cd_key = format!("{}:{}:{}", iface, gw_ip, cur_mac);
                        if self.check_cooldown("arp_gateway_mac_change", cd_key, mono_ms) {
                            hits.push(ArpAnomalyHit::GatewayMacChange {
                                interface: iface,
                                gateway_ip: gw_ip,
                                old_mac: prev_mac,
                                new_mac: cur_mac.to_string(),
                            });
                        }
                    }
                } else {
                    self.gateway_baselines.insert(key, cur_mac.to_string());
                }
            }
        }

        // 2. Duplicate MAC / ARP poisoning: >= 2 distinct IPv4s claiming the same unicast MAC on one iface.
        let mut dup_candidates: Vec<(String, String, Vec<Ipv4Addr>)> = ips_by_dev_mac
            .into_iter()
            .filter(|(_, ips)| ips.len() >= 2)
            .map(|((dev, mac), ips)| (dev.to_string(), mac.to_string(), ips.into_iter().collect()))
            .collect();
        dup_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (iface, mac, duplicate_ips) in dup_candidates {
            let cd_key = format!("{}:{}", iface, mac);
            if self.check_cooldown("arp_duplicate_mac", cd_key, mono_ms) {
                hits.push(ArpAnomalyHit::DuplicateMac {
                    interface: iface,
                    mac,
                    duplicate_ips,
                });
            }
        }

        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn default_settings() -> ConnectAnomalySettings {
        ConnectAnomalySettings::from(&NetworkConfig::default())
    }

    fn untrusted_exe(path: &str) -> ExeIdentity {
        ExeIdentity {
            exe_path: path.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        }
    }

    fn rpm_exe(path: &str, pkg: &str) -> ExeIdentity {
        ExeIdentity {
            exe_path: path.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: Some(pkg.to_string()),
            rpm_verified: true,
        }
    }

    #[test]
    fn test_beaconing_periodic_and_slow_1800s_with_gap_reset_and_underflow_guard() {
        let mut det = ConnectAnomalyDetector::new();
        let settings = default_settings();
        let allow = AllowlistSnapshot::default();
        let exe = untrusted_exe("/tmp/c2_implant");
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        // 1. Periodic 60 s beacon with ±1 s jitter triggers on sample 6, then respects 10-min cooldown.
        let offsets_ms = [0u64, 60_500, 119_500, 180_200, 240_100, 300_000, 360_000];
        let mut fired = Vec::new();
        for &ts in &offsets_ms {
            let obs = ConnectObservation {
                exe_key: "/tmp/c2_implant",
                exe_identity: &exe,
                flatpak_app_id: None,
                dest_ip: ip,
                dest_port: 4444,
                ts_ms: 1_000_000 + ts,
            };
            fired.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(fired.len(), 1);
        match &fired[0] {
            ConnectAnomalyHit::Beaconing {
                dest_ip,
                dest_port,
                sample_count,
                median_interval_secs,
                cv,
            } => {
                assert_eq!(*dest_ip, ip);
                assert_eq!(*dest_port, 4444);
                assert_eq!(*sample_count, 6);
                assert!((*median_interval_secs - 60.0).abs() < 2.0);
                assert!(*cv <= 0.15);
            }
            other => panic!("expected Beaconing hit, got {:?}", other),
        }

        // 2. Out-of-order / backward timestamp must NOT panic or corrupt history.
        let backward = ConnectObservation {
            exe_key: "/tmp/c2_implant",
            exe_identity: &exe,
            flatpak_app_id: None,
            dest_ip: ip,
            dest_port: 4444,
            ts_ms: 500_000,
        };
        assert!(det.observe_connect(&backward, &settings, &allow).is_empty());

        // 3. Slow 1800 s (30-min) beacon MUST still be detected (Adjustment #1: gap reset, not rolling eviction!).
        let ip_slow = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut slow_hits = Vec::new();
        for i in 0..6u64 {
            let obs = ConnectObservation {
                exe_key: "/tmp/c2_implant",
                exe_identity: &exe,
                flatpak_app_id: None,
                dest_ip: ip_slow,
                dest_port: 8443,
                ts_ms: 10_000_000 + i * 1_800_000,
            };
            slow_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(slow_hits.len(), 1);

        // 4. Gap > max_interval_secs (3600 s) clears deque so 1 new connect does NOT alert immediately.
        let after_big_gap = ConnectObservation {
            exe_key: "/tmp/c2_implant",
            exe_identity: &exe,
            flatpak_app_id: None,
            dest_ip: ip_slow,
            dest_port: 8443,
            ts_ms: 10_000_000 + 6 * 1_800_000 + 5_000_000, // > 3600 s gap
        };
        assert!(det.observe_connect(&after_big_gap, &settings, &allow).is_empty());
    }

    #[test]
    fn test_beaconing_false_positive_guards_and_interpreter_exception() {
        let mut det = ConnectAnomalyDetector::new();
        let settings = default_settings();
        let allow = AllowlistSnapshot::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55));

        // 1. Human / jittery browsing intervals -> high CV -> NO alert.
        let exe = untrusted_exe("/tmp/human_app");
        let jittery = [0u64, 6_000, 55_000, 62_000, 210_000, 218_000, 450_000];
        for &ts in &jittery {
            let obs = ConnectObservation {
                exe_key: "/tmp/human_app",
                exe_identity: &exe,
                flatpak_app_id: None,
                dest_ip: ip,
                dest_port: 443,
                ts_ms: 1_000_000 + ts,
            };
            assert!(det.observe_connect(&obs, &settings, &allow).is_empty());
        }

        // 2. RPM-verified browser/daemon (`firefox`) -> exempted even on periodic polling.
        let firefox = rpm_exe("/usr/lib64/firefox/firefox", "firefox-131.0-1.fc43.x86_64");
        for i in 0..8u64 {
            let obs = ConnectObservation {
                exe_key: "/usr/lib64/firefox/firefox",
                exe_identity: &firefox,
                flatpak_app_id: None,
                dest_ip: ip,
                dest_port: 443,
                ts_ms: 2_000_000 + i * 30_000,
            };
            assert!(det.observe_connect(&obs, &settings, &allow).is_empty());
        }

        // 3. Loopback, DNS (53), NTP (123) -> never alert.
        for (target_ip, port) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), 4444u16),
            (ip, 53),
            (ip, 123),
        ] {
            for i in 0..8u64 {
                let obs = ConnectObservation {
                    exe_key: "/tmp/c2_skip",
                    exe_identity: &exe,
                    flatpak_app_id: None,
                    dest_ip: target_ip,
                    dest_port: port,
                    ts_ms: 3_000_000 + i * 30_000,
                };
                assert!(det.observe_connect(&obs, &settings, &allow).is_empty());
            }
        }

        // 4. RPM-verified script interpreter (`python3`) running a C2 beacon MUST STILL alert!
        let py3 = rpm_exe("/usr/bin/python3.14", "python3-3.14.0-1.fc43.x86_64");
        let mut py_hits = Vec::new();
        for i in 0..6u64 {
            let obs = ConnectObservation {
                exe_key: "/usr/bin/python3.14",
                exe_identity: &py3,
                flatpak_app_id: None,
                dest_ip: ip,
                dest_port: 8443,
                ts_ms: 4_000_000 + i * 20_000,
            };
            py_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(py_hits.len(), 1);
    }

    #[test]
    fn test_vertical_port_scan_horizontal_host_sweep_browser_guard_and_lru_caps() {
        let mut det = ConnectAnomalyDetector::new();
        let settings = default_settings();
        let allow = AllowlistSnapshot::default();
        let scanner = untrusted_exe("/tmp/scanner");

        // 1. Vertical port scan: 20 distinct ports to one IP in 15 s -> 1 alert (then cooldown).
        let target = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25));
        let mut scan_hits = Vec::new();
        for p in 1000..1025u16 {
            let obs = ConnectObservation {
                exe_key: "/tmp/scanner",
                exe_identity: &scanner,
                flatpak_app_id: None,
                dest_ip: target,
                dest_port: p,
                ts_ms: 1_000_000 + (p as u64 - 1000) * 200,
            };
            scan_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(scan_hits.len(), 1);
        assert!(matches!(
            scan_hits[0],
            ConnectAnomalyHit::PortScan {
                distinct_ports: 20,
                ..
            }
        ));

        // 2. Horizontal host sweep: 20 distinct IPs on port 22 in 15 s -> 1 alert.
        let mut sweep_hits = Vec::new();
        for h in 1..=25u8 {
            let obs = ConnectObservation {
                exe_key: "/tmp/scanner",
                exe_identity: &scanner,
                flatpak_app_id: None,
                dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, h)),
                dest_port: 22,
                ts_ms: 2_000_000 + (h as u64) * 200,
            };
            sweep_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(sweep_hits.len(), 1);
        assert!(matches!(
            sweep_hits[0],
            ConnectAnomalyHit::HostSweep {
                dest_port: 22,
                distinct_hosts: 20,
                ..
            }
        ));

        // 3. RPM-verified browser fanning out to 25 HTTPS (443) CDN IPs -> NO host-sweep alert.
        let browser = rpm_exe("/usr/lib64/firefox/firefox", "firefox-131.0");
        for h in 1..=25u8 {
            let obs = ConnectObservation {
                exe_key: "/usr/lib64/firefox/firefox",
                exe_identity: &browser,
                flatpak_app_id: None,
                dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, h)),
                dest_port: 443,
                ts_ms: 3_000_000 + (h as u64) * 100,
            };
            assert!(det.observe_connect(&obs, &settings, &allow).is_empty());
        }

        // 4. LRU memory cap strictly bounds BeaconTracker & ScanSweepTracker key counts.
        let mut small_beacon = BeaconTracker::new(8);
        for i in 1..=40u8 {
            let obs = ConnectObservation {
                exe_key: "/tmp/flood",
                exe_identity: &scanner,
                flatpak_app_id: None,
                dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)),
                dest_port: 8080,
                ts_ms: 5_000_000 + (i as u64) * 100,
            };
            let _ = small_beacon.observe(&obs, &settings, false);
            assert!(small_beacon.len() <= 8);
        }

        let mut small_scan = ScanSweepTracker::new(6);
        for i in 0..30usize {
            let key = format!("/tmp/actor_{}", i);
            let obs = ConnectObservation {
                exe_key: &key,
                exe_identity: &scanner,
                flatpak_app_id: None,
                dest_ip: target,
                dest_port: 8080,
                ts_ms: 6_000_000 + (i as u64) * 100,
            };
            let _ = small_scan.observe(&obs, &settings, false);
            assert!(small_scan.len() <= 6);
        }
    }

    fn make_route_line(iface: &str, gw_ip: Ipv4Addr) -> String {
        let gw_hex = u32::from_ne_bytes(gw_ip.octets());
        format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             {}\t00000000\t{:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            iface, gw_hex
        )
    }

    #[test]
    fn test_arp_gateway_mac_change_permanent_flags_duplicate_mac_and_cooldown() {
        let mut mon = ArpMonitor::new();
        let route = make_route_line("wlp2s0", Ipv4Addr::new(192, 168, 1, 1));

        // Poll 1: learn baseline (dynamic 0x2) — zero alerts.
        let arp1 = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        wlp2s0
192.168.1.20     0x1         0x2         12:34:56:78:9a:bc     *        wlp2s0
";
        assert!(mon
            .evaluate_snapshot_at(&route, arp1, 10_000, 1_700_000_010_000)
            .is_empty());

        // Poll 2: gateway MAC changes (using permanent 0x6 = ATF_COM|ATF_PERM!) AND duplicate MAC poisoning!
        let arp2 = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x6         de:ad:be:ef:00:02     *        wlp2s0
192.168.1.20     0x1         0x2         de:ad:be:ef:00:02     *        wlp2s0
";
        let hits = mon.evaluate_snapshot_at(&route, arp2, 20_000, 1_700_000_020_000);
        assert_eq!(hits.len(), 2);
        assert!(hits.contains(&ArpAnomalyHit::GatewayMacChange {
            interface: "wlp2s0".to_string(),
            gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
            old_mac: "aa:bb:cc:dd:ee:01".to_string(),
            new_mac: "de:ad:be:ef:00:02".to_string(),
        }));
        assert!(hits.contains(&ArpAnomalyHit::DuplicateMac {
            interface: "wlp2s0".to_string(),
            mac: "de:ad:be:ef:00:02".to_string(),
            duplicate_ips: vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 20)],
        }));

        // Poll 3 (10 s later): cooldown suppresses repeat duplicate-MAC alert.
        assert!(mon
            .evaluate_snapshot_at(&route, arp2, 30_000, 1_700_000_030_000)
            .is_empty());
    }

    #[test]
    fn test_arp_ignores_incomplete_multicast_virtual_ifaces_roaming_and_suspend_resume() {
        let mut mon = ArpMonitor::new();
        let route_eth = make_route_line("enp3s0", Ipv4Addr::new(192, 168, 1, 1));

        // 1. Incomplete (0x0), zero MAC, multicast MAC, virtual interfaces (docker/veth/vnet/vboxnet/vmnet/lxc/incus),
        //    and same MAC on two DIFFERENT physical interfaces must produce ZERO alerts.
        let noisy_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        enp3s0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        enp3s0
192.168.1.3      0x1         0x0         aa:bb:cc:dd:ee:01     *        enp3s0
192.168.1.4      0x1         0x2         01:00:5e:00:00:01     *        enp3s0
192.168.1.5      0x1         0x2         ff:ff:ff:ff:ff:ff     *        enp3s0
10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:01     *        wlp2s0
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0
172.17.0.3       0x1         0x2         02:42:ac:11:00:02     *        docker0
192.168.122.2    0x1         0x2         52:54:00:11:22:33     *        vnet0
192.168.122.3    0x1         0x2         52:54:00:11:22:33     *        vnet0
192.168.56.2     0x1         0x2         08:00:27:11:22:33     *        vboxnet0
192.168.56.3     0x1         0x2         08:00:27:11:22:33     *        vboxnet0
192.168.99.2     0x1         0x2         00:50:56:11:22:33     *        vmnet8
192.168.99.3     0x1         0x2         00:50:56:11:22:33     *        vmnet8
10.10.0.2        0x1         0x2         00:16:3e:11:22:33     *        lxcbr0
10.10.0.3        0x1         0x2         00:16:3e:11:22:33     *        lxcbr0
10.20.0.2        0x1         0x2         00:16:3e:44:55:66     *        incusbr0
10.20.0.3        0x1         0x2         00:16:3e:44:55:66     *        incusbr0
";
        assert!(mon
            .evaluate_snapshot_at(&route_eth, noisy_arp, 10_000, 1_700_000_010_000)
            .is_empty());

        // 2. Interface switch / roaming (enp3s0 -> wlp2s0 with same 192.168.1.1, different MAC) -> ZERO false alarm!
        let route_wifi = make_route_line("wlp2s0", Ipv4Addr::new(192, 168, 1, 1));
        let arp_wifi = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         22:33:44:55:66:01     *        wlp2s0
";
        assert!(mon
            .evaluate_snapshot_at(&route_wifi, arp_wifi, 20_000, 1_700_000_020_000)
            .is_empty());

        // 3. Laptop suspend/resume (Adjustment #3): wall clock jumps +120 s while monotonic advances +10 s
        //    (drift = 110 s > 30 s). Waking on a different Wi-Fi router with same `wlp2s0` + `192.168.1.1`
        //    and a different MAC MUST reset baseline silently (ZERO false alarm!).
        let arp_after_resume = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         66:77:88:99:aa:bb     *        wlp2s0
";
        assert!(mon
            .evaluate_snapshot_at(&route_wifi, arp_after_resume, 30_000, 1_700_000_140_000)
            .is_empty());
    }

    #[test]
    fn test_host_sweep_web_port_threshold_vs_strict_non_web_ports() {
        let mut det = ConnectAnomalyDetector::new();
        let settings = default_settings();
        assert_eq!(settings.host_sweep_threshold, 20);
        assert_eq!(settings.host_sweep_web_threshold, 60);
        let allow = AllowlistSnapshot::default();

        // 1. Flatpak / non-RPM browser connecting to 25 distinct hosts on port 80 and 443 in 15s -> QUIET!
        let flatpak_brave = untrusted_exe("/app/brave/brave");
        for port in [80u16, 443u16] {
            for h in 1..=25u8 {
                let obs = ConnectObservation {
                    exe_key: "/app/brave/brave",
                    exe_identity: &flatpak_brave,
                    flatpak_app_id: None,
                    dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, h)),
                    dest_port: port,
                    ts_ms: 1_000_000 + (h as u64) * 100,
                };
                assert!(
                    det.observe_connect(&obs, &settings, &allow).is_empty(),
                    "25 hosts on web port {} should stay below web threshold 60",
                    port
                );
            }
        }

        // 2. Non-RPM binary hitting 60 distinct hosts on port 80 in 15s -> ALERTS at 60!
        let mut web_hits = Vec::new();
        for h in 26..=65u8 {
            let obs = ConnectObservation {
                exe_key: "/app/brave/brave",
                exe_identity: &flatpak_brave,
                flatpak_app_id: None,
                dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, h)),
                dest_port: 80,
                ts_ms: 1_005_000 + (h as u64) * 50,
            };
            web_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(web_hits.len(), 1);
        assert!(matches!(
            web_hits[0],
            ConnectAnomalyHit::HostSweep {
                dest_port: 80,
                distinct_hosts: 60,
                ..
            }
        ));

        // 3. RPM-verified Brave (`/opt/brave.com/brave/brave`) on port 80/443 -> skipped even at 70 hosts!
        let rpm_brave = rpm_exe("/opt/brave.com/brave/brave", "brave-browser");
        for h in 1..=70u8 {
            let obs = ConnectObservation {
                exe_key: "/opt/brave.com/brave/brave",
                exe_identity: &rpm_brave,
                flatpak_app_id: None,
                dest_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, h)),
                dest_port: 80,
                ts_ms: 2_000_000 + (h as u64) * 50,
            };
            assert!(det.observe_connect(&obs, &settings, &allow).is_empty());
        }

        // 4. Non-web ports (SSH 22, SMB 445) MUST stay strict and alert immediately at 20 hosts!
        let worm = untrusted_exe("/tmp/lateral_worm");
        for port in [22u16, 445u16] {
            let mut hits = Vec::new();
            for h in 1..=20u8 {
                let obs = ConnectObservation {
                    exe_key: "/tmp/lateral_worm",
                    exe_identity: &worm,
                    flatpak_app_id: None,
                    dest_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, h)),
                    dest_port: port,
                    ts_ms: 3_000_000 + (h as u64) * 100,
                };
                hits.extend(det.observe_connect(&obs, &settings, &allow));
            }
            assert_eq!(hits.len(), 1, "port {} must alert at strict threshold 20", port);
            assert!(matches!(
                hits[0],
                ConnectAnomalyHit::HostSweep {
                    dest_port,
                    distinct_hosts: 20,
                    ..
                } if dest_port == port
            ));
        }
    }

    #[test]
    fn test_verified_flatpak_browser_skips_web_sweep_but_keeps_non_web_and_port_scan_strict() {
        let mut det = ConnectAnomalyDetector::new();
        let settings = default_settings();
        let allow = AllowlistSnapshot::default();

        // 1. Kernel-verified Flatpak Brave & LibreWolf (dotted + hyphenated app_id) fanning out
        //    to 75 hosts on ports 80 and 443 -> ZERO host_sweep alert!
        let flatpak_brave = ExeIdentity {
            exe_path: "/app/brave/brave".to_string(),
            exe_deleted: false,
            other_mount_ns: true,
            host_inode_matches: false,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };
        for (exe_key, app_id) in [
            ("/app/brave/brave", "com.brave.Browser"),
            ("/app/lib/librewolf/librewolf", "io.gitlab.librewolf-community"),
        ] {
            for port in [80u16, 443u16] {
                for h in 1..=75u8 {
                    let obs = ConnectObservation {
                        exe_key,
                        exe_identity: &flatpak_brave,
                        flatpak_app_id: Some(app_id),
                        dest_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, h)),
                        dest_port: port,
                        ts_ms: 1_000_000 + (h as u64) * 50,
                    };
                    assert!(
                        det.observe_connect(&obs, &settings, &allow).is_empty(),
                        "verified Flatpak browser {} on port {} should not alert on web host_sweep",
                        app_id,
                        port
                    );
                }
            }
        }

        // 2. Same verified Flatpak browser scanning 20 hosts on SSH (22) -> STILL ALERTS!
        let mut ssh_hits = Vec::new();
        for h in 1..=20u8 {
            let obs = ConnectObservation {
                exe_key: "/app/brave/brave",
                exe_identity: &flatpak_brave,
                flatpak_app_id: Some("com.brave.Browser"),
                dest_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, h)),
                dest_port: 22,
                ts_ms: 2_000_000 + (h as u64) * 100,
            };
            ssh_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(ssh_hits.len(), 1);
        assert!(matches!(
            ssh_hits[0],
            ConnectAnomalyHit::HostSweep { dest_port: 22, distinct_hosts: 20, .. }
        ));

        // 3. Same verified Flatpak browser doing a vertical port_scan (20 ports on 1 IP) -> STILL ALERTS!
        let mut pscan_hits = Vec::new();
        let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        for p in 3000..3020u16 {
            let obs = ConnectObservation {
                exe_key: "/app/brave/brave",
                exe_identity: &flatpak_brave,
                flatpak_app_id: Some("com.brave.Browser"),
                dest_ip: target,
                dest_port: p,
                ts_ms: 3_000_000 + (p as u64 - 3000) * 100,
            };
            pscan_hits.extend(det.observe_connect(&obs, &settings, &allow));
        }
        assert_eq!(pscan_hits.len(), 1);
        assert!(matches!(
            pscan_hits[0],
            ConnectAnomalyHit::PortScan { distinct_ports: 20, .. }
        ));

        // 4. Non-browser Flatpak app or /tmp/deleted exe is NEVER exempted.
        assert!(!is_verified_flatpak_browser(&flatpak_brave, Some("com.example.RandomApp")));
        assert!(!is_verified_flatpak_browser(&untrusted_exe("/tmp/evil"), Some("com.brave.Browser")));
        let mut deleted_brave = flatpak_brave.clone();
        deleted_brave.exe_deleted = true;
        assert!(!is_verified_flatpak_browser(&deleted_brave, Some("com.brave.Browser")));
    }
}
