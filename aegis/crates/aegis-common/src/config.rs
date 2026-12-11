//! Configuration schema and loader for `/etc/aegis/config.toml`.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default eBPF kernel ring buffer size (4 MiB).
pub const EBPF_RINGBUF_DEFAULT_BYTES: usize = 4 * 1024 * 1024;
/// Minimum allowed eBPF kernel ring buffer size (512 KiB).
pub const EBPF_RINGBUF_MIN_BYTES: usize = 512 * 1024;
/// Maximum allowed eBPF kernel ring buffer size (64 MiB).
pub const EBPF_RINGBUF_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default userspace single-FIFO eBPF event queue capacity.
pub const EBPF_EVENT_QUEUE_DEFAULT_CAPACITY: usize = 65_536;
/// Minimum allowed userspace eBPF event queue capacity.
pub const EBPF_EVENT_QUEUE_MIN_CAPACITY: usize = 1_024;
/// Maximum allowed userspace eBPF event queue capacity.
pub const EBPF_EVENT_QUEUE_MAX_CAPACITY: usize = 1_048_576;

/// Default shared deadline (ms) for RPM ownership/verification lookup (`rpm -qf` + `rpm -Vf`).
pub const EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS: u64 = 500;
/// Minimum allowed RPM lookup timeout (ms).
pub const EBPF_RPM_LOOKUP_MIN_TIMEOUT_MS: u64 = 50;
/// Maximum allowed RPM lookup timeout (ms).
pub const EBPF_RPM_LOOKUP_MAX_TIMEOUT_MS: u64 = 5_000;

/// Default loopback bind address for `aegis-dnsd` (avoids Fedora Avahi on 5353 and `systemd-resolved` on `127.0.0.53:53`/`127.0.0.54:53`).
pub const DNS_DEFAULT_LISTEN_ADDR: &str = "127.0.0.55:5354";
/// Default upstream DNS resolver address (`systemd-resolved` stub).
pub const DNS_DEFAULT_UPSTREAM_ADDR: &str = "127.0.0.53:53";
/// Default upstream DNS query timeout (ms).
pub const DNS_UPSTREAM_TIMEOUT_DEFAULT_MS: u64 = 2_000;
pub const DNS_UPSTREAM_TIMEOUT_MIN_MS: u64 = 200;
pub const DNS_UPSTREAM_TIMEOUT_MAX_MS: u64 = 10_000;
/// Default maximum concurrent in-flight DNS queries.
pub const DNS_MAX_IN_FLIGHT_DEFAULT: usize = 128;
pub const DNS_MAX_IN_FLIGHT_MIN: usize = 8;
pub const DNS_MAX_IN_FLIGHT_MAX: usize = 1_024;
/// Default periodic blocklist/allowlist stat-reload interval (seconds).
pub const DNS_RELOAD_INTERVAL_DEFAULT_SECS: u64 = 60;
pub const DNS_RELOAD_INTERVAL_MIN_SECS: u64 = 5;
pub const DNS_RELOAD_INTERVAL_MAX_SECS: u64 = 86_400;

/// Default auto-block TTL (seconds) for IP reputation matches in `enforce` mode (matches `aegis-netd` bounds).
pub const IP_REPUTATION_BLOCK_TIMEOUT_DEFAULT_SECS: u64 = 3_600;
pub const IP_REPUTATION_BLOCK_TIMEOUT_MIN_SECS: u64 = 10;
pub const IP_REPUTATION_BLOCK_TIMEOUT_MAX_SECS: u64 = 86_400;

/// Stage 6c network anomaly detection defaults and validation bounds.
pub const ANOMALY_BEACON_MIN_SAMPLES_DEFAULT: usize = 6;
pub const ANOMALY_BEACON_MIN_SAMPLES_MIN: usize = 4;
pub const ANOMALY_BEACON_MIN_SAMPLES_MAX: usize = 16;
pub const ANOMALY_BEACON_MAX_CV_DEFAULT: f64 = 0.15;
pub const ANOMALY_BEACON_MAX_CV_MIN: f64 = 0.01;
pub const ANOMALY_BEACON_MAX_CV_MAX: f64 = 0.50;
pub const ANOMALY_BEACON_MIN_INTERVAL_DEFAULT_SECS: u64 = 5;
pub const ANOMALY_BEACON_MIN_INTERVAL_MIN_SECS: u64 = 1;
pub const ANOMALY_BEACON_MIN_INTERVAL_MAX_SECS: u64 = 600;
pub const ANOMALY_BEACON_MAX_INTERVAL_DEFAULT_SECS: u64 = 3_600;
pub const ANOMALY_BEACON_MAX_INTERVAL_MIN_SECS: u64 = 60;
pub const ANOMALY_BEACON_MAX_INTERVAL_MAX_SECS: u64 = 86_400;
pub const ANOMALY_PORT_SCAN_WINDOW_DEFAULT_SECS: u64 = 15;
pub const ANOMALY_PORT_SCAN_WINDOW_MIN_SECS: u64 = 5;
pub const ANOMALY_PORT_SCAN_WINDOW_MAX_SECS: u64 = 300;
pub const ANOMALY_PORT_SCAN_THRESHOLD_DEFAULT: usize = 20;
pub const ANOMALY_HOST_SWEEP_THRESHOLD_DEFAULT: usize = 20;
pub const ANOMALY_HOST_SWEEP_WEB_THRESHOLD_DEFAULT: usize = 60;
pub const ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MIN: usize = 20;
pub const ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MAX: usize = 2_000;
pub const ANOMALY_SCAN_THRESHOLD_MIN: usize = 5;
pub const ANOMALY_SCAN_THRESHOLD_MAX: usize = 500;
pub const ANOMALY_ARP_POLL_INTERVAL_DEFAULT_SECS: u64 = 10;
pub const ANOMALY_ARP_POLL_INTERVAL_MIN_SECS: u64 = 2;
pub const ANOMALY_ARP_POLL_INTERVAL_MAX_SECS: u64 = 300;

/// Stage 7a anti-ransomware detection defaults and validation bounds.
pub const RANSOMWARE_BURST_WINDOW_DEFAULT_SECS: u64 = 10;
pub const RANSOMWARE_BURST_WINDOW_MIN_SECS: u64 = 3;
pub const RANSOMWARE_BURST_WINDOW_MAX_SECS: u64 = 120;
pub const RANSOMWARE_MASS_WRITE_THRESHOLD_DEFAULT: usize = 15;
pub const RANSOMWARE_MASS_WRITE_THRESHOLD_MIN: usize = 5;
pub const RANSOMWARE_MASS_WRITE_THRESHOLD_MAX: usize = 500;
pub const RANSOMWARE_HIGH_ENTROPY_MIN_FILES_DEFAULT: usize = 10;
pub const RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MIN: usize = 3;
pub const RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MAX: usize = 500;
pub const RANSOMWARE_MASS_RENAME_THRESHOLD_DEFAULT: usize = 15;
pub const RANSOMWARE_MASS_RENAME_THRESHOLD_MIN: usize = 5;
pub const RANSOMWARE_MASS_RENAME_THRESHOLD_MAX: usize = 500;
pub const RANSOMWARE_ENTROPY_THRESHOLD_DEFAULT: f64 = 7.5;
pub const RANSOMWARE_ENTROPY_THRESHOLD_MIN: f64 = 5.0;
pub const RANSOMWARE_ENTROPY_THRESHOLD_MAX: f64 = 7.99;
pub const RANSOMWARE_MIN_ENTROPY_FILE_BYTES_DEFAULT: u64 = 4_096;
pub const RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MIN: u64 = 512;
pub const RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MAX: u64 = 1_048_576;
pub const RANSOMWARE_ENTROPY_SAMPLE_BYTES_DEFAULT: usize = 16_384;
pub const RANSOMWARE_ENTROPY_SAMPLE_BYTES_MIN: usize = 1_024;
pub const RANSOMWARE_ENTROPY_SAMPLE_BYTES_MAX: usize = 65_536;

/// Stage 7b Btrfs snapshot & rollback defaults and validation bounds.
pub const BTRFS_SNAPSHOT_INTERVAL_DEFAULT_MINS: u64 = 60;
pub const BTRFS_SNAPSHOT_INTERVAL_MIN_MINS: u64 = 5;
pub const BTRFS_SNAPSHOT_INTERVAL_MAX_MINS: u64 = 1_440;
pub const BTRFS_MAX_SNAPSHOTS_DEFAULT: usize = 12;
pub const BTRFS_MAX_SNAPSHOTS_MIN: usize = 2;
pub const BTRFS_MAX_SNAPSHOTS_MAX: usize = 128;
pub const BTRFS_MAX_INCIDENT_SNAPSHOTS_DEFAULT: usize = 4;
pub const BTRFS_MAX_INCIDENT_SNAPSHOTS_MIN: usize = 1;
pub const BTRFS_MAX_INCIDENT_SNAPSHOTS_MAX: usize = 64;
pub const BTRFS_MIN_FREE_PERCENT_DEFAULT: u8 = 15;
pub const BTRFS_MIN_FREE_PERCENT_MIN: u8 = 5;
pub const BTRFS_MIN_FREE_PERCENT_MAX: u8 = 80;
pub const BTRFS_MIN_FREE_BYTES_DEFAULT: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub const BTRFS_MIN_FREE_BYTES_MIN: u64 = 256 * 1024 * 1024; // 256 MiB
pub const BTRFS_MIN_FREE_BYTES_MAX: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB
pub const BTRFS_COMMAND_TIMEOUT_DEFAULT_SECS: u64 = 15;
pub const BTRFS_COMMAND_TIMEOUT_MIN_SECS: u64 = 3;
pub const BTRFS_COMMAND_TIMEOUT_MAX_SECS: u64 = 120;
pub const BTRFS_INCIDENT_COOLDOWN_DEFAULT_SECS: u64 = 300;
pub const BTRFS_INCIDENT_COOLDOWN_MIN_SECS: u64 = 10;
pub const BTRFS_INCIDENT_COOLDOWN_MAX_SECS: u64 = 3_600;

/// Stage 8 read-only audit pipeline & security hygiene defaults and validation bounds.
pub const AUDIT_COMMAND_TIMEOUT_DEFAULT_SECS: u64 = 300;
pub const AUDIT_COMMAND_TIMEOUT_MIN_SECS: u64 = 10;
pub const AUDIT_COMMAND_TIMEOUT_MAX_SECS: u64 = 1_800;
pub const AUDIT_MAX_OUTPUT_DEFAULT_BYTES: usize = 524_288; // 512 KiB
pub const AUDIT_MAX_OUTPUT_MIN_BYTES: usize = 16_384; // 16 KiB
pub const AUDIT_MAX_OUTPUT_MAX_BYTES: usize = 4_194_304; // 4 MiB
pub const AUDIT_FEED_STALE_DEFAULT_DAYS: u64 = 7;
pub const AUDIT_FEED_STALE_MIN_DAYS: u64 = 1;
pub const AUDIT_FEED_STALE_MAX_DAYS: u64 = 90;
pub const AUDIT_RECENCY_WARN_DEFAULT_DAYS: u64 = 14;
pub const AUDIT_RECENCY_WARN_MIN_DAYS: u64 = 1;
pub const AUDIT_RECENCY_WARN_MAX_DAYS: u64 = 180;

/// Validates `ebpf.ringbuf_bytes`: must be a power of two between 512 KiB and 64 MiB inclusive.
pub fn validate_ebpf_ringbuf_bytes(bytes: usize) -> Result<usize, String> {
    if bytes < EBPF_RINGBUF_MIN_BYTES || bytes > EBPF_RINGBUF_MAX_BYTES {
        return Err(format!(
            "ebpf.ringbuf_bytes ({} bytes) must be between {} bytes (512 KiB) and {} bytes (64 MiB)",
            bytes, EBPF_RINGBUF_MIN_BYTES, EBPF_RINGBUF_MAX_BYTES
        ));
    }
    if !bytes.is_power_of_two() {
        return Err(format!(
            "ebpf.ringbuf_bytes ({} bytes) must be a power of two",
            bytes
        ));
    }
    Ok(bytes)
}

/// Validates `ebpf.event_queue_capacity`: must be between 1,024 and 1,048,576 inclusive.
pub fn validate_ebpf_event_queue_capacity(cap: usize) -> Result<usize, String> {
    if cap < EBPF_EVENT_QUEUE_MIN_CAPACITY || cap > EBPF_EVENT_QUEUE_MAX_CAPACITY {
        return Err(format!(
            "ebpf.event_queue_capacity ({}) must be between {} and {}",
            cap, EBPF_EVENT_QUEUE_MIN_CAPACITY, EBPF_EVENT_QUEUE_MAX_CAPACITY
        ));
    }
    Ok(cap)
}

/// Validates `ebpf.rpm_lookup_timeout_ms`: must be between 50 ms and 5,000 ms inclusive.
pub fn validate_ebpf_rpm_lookup_timeout_ms(ms: u64) -> Result<u64, String> {
    if ms < EBPF_RPM_LOOKUP_MIN_TIMEOUT_MS || ms > EBPF_RPM_LOOKUP_MAX_TIMEOUT_MS {
        return Err(format!(
            "ebpf.rpm_lookup_timeout_ms ({} ms) must be between {} ms and {} ms",
            ms, EBPF_RPM_LOOKUP_MIN_TIMEOUT_MS, EBPF_RPM_LOOKUP_MAX_TIMEOUT_MS
        ));
    }
    Ok(ms)
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file at {path}: {source}")]
    ReadError {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration at {path}: {source}")]
    ParseError {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid configuration at {path}: {message}")]
    ValidationError { path: PathBuf, message: String },
}

/// Top-level daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AegisConfig {
    pub general: GeneralConfig,
    pub ipc: IpcConfig,
    pub database: DatabaseConfig,
    pub scanner: ScannerConfig,
    pub ebpf: EbpfConfig,
    pub behavior: BehaviorConfig,
    pub network: NetworkConfig,
    pub dns: DnsConfig,
    pub ransomware: RansomwareConfig,
    pub audit: AuditConfig,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            ipc: IpcConfig::default(),
            database: DatabaseConfig::default(),
            scanner: ScannerConfig::default(),
            ebpf: EbpfConfig::default(),
            behavior: BehaviorConfig::default(),
            network: NetworkConfig::default(),
            dns: DnsConfig::default(),
            ransomware: RansomwareConfig::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl AegisConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_scanner_config(&self.scanner)?;
        validate_ebpf_ringbuf_bytes(self.ebpf.ringbuf_bytes)?;
        validate_ebpf_event_queue_capacity(self.ebpf.event_queue_capacity)?;
        validate_ebpf_rpm_lookup_timeout_ms(self.ebpf.rpm_lookup_timeout_ms)?;
        validate_network_config(&self.network)?;
        validate_dns_config(&self.dns)?;
        validate_ransomware_config(&self.ransomware)?;
        validate_audit_config(&self.audit)?;
        Ok(())
    }

    pub fn from_toml_str(raw: &str, path: &Path) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw).map_err(|source| ConfigError::ParseError {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate().map_err(|message| ConfigError::ValidationError {
            path: path.to_path_buf(),
            message,
        })?;
        Ok(cfg)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadError {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw, path)
    }
}

/// Daemon enforcement mode. Defaults explicitly to `DryRun` (`"dry-run"`).
/// Active process signaling/quarantine requires `mode = "enforce"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunMode {
    DryRun,
    Enforce,
}

impl Default for RunMode {
    fn default() -> Self {
        Self::DryRun
    }
}

impl RunMode {
    pub fn is_dry_run(&self) -> bool {
        matches!(self, Self::DryRun)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DryRun => "dry-run",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub mode: RunMode,
    pub log_level: String,
    pub quarantine_dir: PathBuf,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            mode: RunMode::DryRun,
            log_level: "info".to_string(),
            quarantine_dir: PathBuf::from("/var/lib/aegis/quarantine"),
        }
    }
}

impl GeneralConfig {
    pub fn is_dry_run(&self) -> bool {
        self.mode.is_dry_run()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    pub socket_path: PathBuf,
    pub control_group: String,
    pub allow_group_control: bool,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/aegis/aegis.sock"),
            control_group: "aegis".to_string(),
            allow_group_control: false,
        }
    }
}

/// SQLite persistence, retention, in-memory ring buffer, and JSONL size-rotation settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub db_path: PathBuf,
    pub event_log_path: PathBuf,
    pub event_log_max_size_mb: u64,
    pub event_log_max_files: usize,
    pub memory_event_buffer_size: usize,
    pub alerts_retention_days: u64,
    pub alerts_max_rows: usize,
    pub explanations_retention_days: u64,
    pub alert_dedup_window_secs: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("/var/lib/aegis/aegis.db"),
            event_log_path: PathBuf::from("/var/lib/aegis/events.jsonl"),
            event_log_max_size_mb: 10,
            event_log_max_files: 5,
            memory_event_buffer_size: 4096,
            alerts_retention_days: 30,
            alerts_max_rows: 20_000,
            explanations_retention_days: 90,
            alert_dedup_window_secs: 600,
        }
    }
}

fn default_fanotify_watch_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/dev/shm"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/home"),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub fanotify_enabled: bool,
    pub fanotify_timeout_ms: u64,
    pub fanotify_mounts: Vec<PathBuf>,
    #[serde(default = "default_fanotify_watch_paths")]
    pub fanotify_watch_paths: Vec<PathBuf>,
    pub scand_socket: PathBuf,
    pub clamd_socket: PathBuf,
    pub feeds_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub yara_rules_dir: PathBuf,
    pub custom_yara_dir: PathBuf,
    pub max_scan_file_size_mb: u64,
    pub scheduled_scan_interval_hours: u64,
    pub scheduled_scan_paths: Vec<PathBuf>,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            fanotify_enabled: true,
            fanotify_timeout_ms: 2000,
            fanotify_mounts: vec![
                PathBuf::from("/"),
                PathBuf::from("/home"),
                PathBuf::from("/tmp"),
                PathBuf::from("/dev/shm"),
                PathBuf::from("/var"),
            ],
            fanotify_watch_paths: default_fanotify_watch_paths(),
            scand_socket: PathBuf::from("/run/aegis-scand/scand.sock"),
            clamd_socket: PathBuf::from("/run/clamd.scan/clamd.sock"),
            feeds_dir: PathBuf::from("/var/lib/aegis/feeds"),
            staging_dir: PathBuf::from("/var/lib/aegis/staging"),
            yara_rules_dir: PathBuf::from("/var/lib/aegis/feeds/yara"),
            custom_yara_dir: PathBuf::from("/etc/aegis/yara.d"),
            max_scan_file_size_mb: 64,
            scheduled_scan_interval_hours: 24,
            scheduled_scan_paths: vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")],
        }
    }
}

/// Validates `[scanner]` configuration fields (including `fanotify_watch_paths` safety).
pub fn validate_scanner_config(cfg: &ScannerConfig) -> Result<(), String> {
    for p in &cfg.fanotify_watch_paths {
        if !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "scanner.fanotify_watch_paths entry '{}' must be an absolute path without '..'",
                p.display()
            ));
        }
    }
    Ok(())
}

/// eBPF sensor and process-tree settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EbpfConfig {
    pub enabled: bool,
    pub btf_path: PathBuf,
    pub per_pid_burst: u32,
    pub per_pid_rate_per_sec: u32,
    pub max_tracked_processes: usize,
    pub ringbuf_bytes: usize,
    pub event_queue_capacity: usize,
    pub rpm_lookup_timeout_ms: u64,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            btf_path: PathBuf::from("/sys/kernel/btf/vmlinux"),
            per_pid_burst: 25,
            per_pid_rate_per_sec: 10,
            max_tracked_processes: 16384,
            ringbuf_bytes: EBPF_RINGBUF_DEFAULT_BYTES,
            event_queue_capacity: EBPF_EVENT_QUEUE_DEFAULT_CAPACITY,
            rpm_lookup_timeout_ms: EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BehaviorConfig {
    pub rules_dir: PathBuf,
    pub threshold_warn: u32,
    pub threshold_suspend: u32,
    pub threshold_kill: u32,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            rules_dir: PathBuf::from("/etc/aegis/rules.d"),
            threshold_warn: 40,
            threshold_suspend: 70,
            threshold_kill: 100,
        }
    }
}

fn default_host_sweep_web_threshold() -> usize {
    ANOMALY_HOST_SWEEP_WEB_THRESHOLD_DEFAULT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub app_firewall_prompt: bool,
    pub suricata_eve_path: PathBuf,
    /// Enable offline IP/CIDR reputation matching on outbound `EVT_NET_CONNECT` events.
    pub ip_reputation_enabled: bool,
    /// Automatically dispatch matched IPs to `aegis-netd` when running in `mode = "enforce"`.
    /// Never blocks in `mode = "dry-run"`.
    pub ip_reputation_auto_block: bool,
    /// Temporary nftables block TTL (seconds) in `enforce` mode (clamped `[10..=86400]`).
    pub ip_reputation_block_timeout_secs: u64,
    /// Offline IP/CIDR reputation feed files loaded into `aegisd`.
    pub ip_reputation_feeds: Vec<PathBuf>,
    /// Optional operator IP/CIDR allowlist file overriding all reputation feeds.
    pub ip_allowlist_path: PathBuf,
    /// Master switch for Stage 6c userspace network anomaly detection (strictly alert-only).
    pub anomaly_detection_enabled: bool,
    /// Enable outbound periodic C2 beaconing detection.
    pub beaconing_enabled: bool,
    /// Minimum connect samples to evaluate periodic beaconing (`[4..=16]`, default `6`).
    pub beacon_min_samples: usize,
    /// Maximum coefficient of variation (`stddev / mean`) for periodic beaconing (`[0.01..=0.50]`, default `0.15`).
    pub beacon_max_cv: f64,
    /// Minimum median interval (seconds) for periodic beaconing (`[1..=600]`, default `5`).
    pub beacon_min_interval_secs: u64,
    /// Maximum median interval (seconds) for periodic beaconing (`[60..=86400]`, default `3600`).
    pub beacon_max_interval_secs: u64,
    /// Enable outbound vertical port-scan and horizontal host-sweep detection.
    pub port_scan_enabled: bool,
    /// Sliding window (seconds) for port-scan and host-sweep detection (`[5..=300]`, default `15`).
    pub port_scan_window_secs: u64,
    /// Distinct destination ports to a single IP within window to alert (`[5..=500]`, default `20`).
    pub port_scan_threshold: usize,
    /// Distinct destination IPs on a single non-web port within window to alert (`[5..=500]`, default `20`).
    pub host_sweep_threshold: usize,
    /// Distinct destination IPs on web ports (`80`/`443`) within window for non-RPM binaries (`[20..=2000]`, default `60`).
    #[serde(default = "default_host_sweep_web_threshold")]
    pub host_sweep_web_threshold: usize,
    /// Enable passive `/proc/net/arp` gateway MAC change and ARP poisoning monitor.
    pub arp_monitor_enabled: bool,
    /// Poll interval (seconds) for the ARP spoofing monitor (`[2..=300]`, default `10`).
    pub arp_poll_interval_secs: u64,
    /// Additional executable paths exempt from connect-pattern anomaly heuristics.
    pub anomaly_allowlist_paths: Vec<PathBuf>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            app_firewall_prompt: false,
            suricata_eve_path: PathBuf::from("/var/log/suricata/eve.json"),
            ip_reputation_enabled: true,
            ip_reputation_auto_block: true,
            ip_reputation_block_timeout_secs: IP_REPUTATION_BLOCK_TIMEOUT_DEFAULT_SECS,
            ip_reputation_feeds: vec![
                PathBuf::from("/var/lib/aegis/feeds/network/feodo_ipblocklist.txt"),
                PathBuf::from("/var/lib/aegis/feeds/network/spamhaus_drop.txt"),
                PathBuf::from("/var/lib/aegis/feeds/network/emerging_block_ips.txt"),
                PathBuf::from("/etc/aegis/ip-blocklist.txt"),
            ],
            ip_allowlist_path: PathBuf::from("/etc/aegis/ip-allowlist.txt"),
            anomaly_detection_enabled: true,
            beaconing_enabled: true,
            beacon_min_samples: ANOMALY_BEACON_MIN_SAMPLES_DEFAULT,
            beacon_max_cv: ANOMALY_BEACON_MAX_CV_DEFAULT,
            beacon_min_interval_secs: ANOMALY_BEACON_MIN_INTERVAL_DEFAULT_SECS,
            beacon_max_interval_secs: ANOMALY_BEACON_MAX_INTERVAL_DEFAULT_SECS,
            port_scan_enabled: true,
            port_scan_window_secs: ANOMALY_PORT_SCAN_WINDOW_DEFAULT_SECS,
            port_scan_threshold: ANOMALY_PORT_SCAN_THRESHOLD_DEFAULT,
            host_sweep_threshold: ANOMALY_HOST_SWEEP_THRESHOLD_DEFAULT,
            host_sweep_web_threshold: ANOMALY_HOST_SWEEP_WEB_THRESHOLD_DEFAULT,
            arp_monitor_enabled: true,
            arp_poll_interval_secs: ANOMALY_ARP_POLL_INTERVAL_DEFAULT_SECS,
            anomaly_allowlist_paths: Vec::new(),
        }
    }
}

/// Validates `[network]` configuration fields (IP reputation timeout & anomaly detector bounds).
pub fn validate_network_config(cfg: &NetworkConfig) -> Result<(), String> {
    if cfg.ip_reputation_block_timeout_secs < IP_REPUTATION_BLOCK_TIMEOUT_MIN_SECS
        || cfg.ip_reputation_block_timeout_secs > IP_REPUTATION_BLOCK_TIMEOUT_MAX_SECS
    {
        return Err(format!(
            "network.ip_reputation_block_timeout_secs ({} s) must be between {} s and {} s",
            cfg.ip_reputation_block_timeout_secs,
            IP_REPUTATION_BLOCK_TIMEOUT_MIN_SECS,
            IP_REPUTATION_BLOCK_TIMEOUT_MAX_SECS
        ));
    }

    if cfg.beacon_min_samples < ANOMALY_BEACON_MIN_SAMPLES_MIN
        || cfg.beacon_min_samples > ANOMALY_BEACON_MIN_SAMPLES_MAX
    {
        return Err(format!(
            "network.beacon_min_samples ({}) must be between {} and {}",
            cfg.beacon_min_samples, ANOMALY_BEACON_MIN_SAMPLES_MIN, ANOMALY_BEACON_MIN_SAMPLES_MAX
        ));
    }

    if !cfg.beacon_max_cv.is_finite()
        || cfg.beacon_max_cv < ANOMALY_BEACON_MAX_CV_MIN
        || cfg.beacon_max_cv > ANOMALY_BEACON_MAX_CV_MAX
    {
        return Err(format!(
            "network.beacon_max_cv ({}) must be a finite number between {} and {}",
            cfg.beacon_max_cv, ANOMALY_BEACON_MAX_CV_MIN, ANOMALY_BEACON_MAX_CV_MAX
        ));
    }

    if cfg.beacon_min_interval_secs < ANOMALY_BEACON_MIN_INTERVAL_MIN_SECS
        || cfg.beacon_min_interval_secs > ANOMALY_BEACON_MIN_INTERVAL_MAX_SECS
    {
        return Err(format!(
            "network.beacon_min_interval_secs ({} s) must be between {} s and {} s",
            cfg.beacon_min_interval_secs,
            ANOMALY_BEACON_MIN_INTERVAL_MIN_SECS,
            ANOMALY_BEACON_MIN_INTERVAL_MAX_SECS
        ));
    }

    if cfg.beacon_max_interval_secs < ANOMALY_BEACON_MAX_INTERVAL_MIN_SECS
        || cfg.beacon_max_interval_secs > ANOMALY_BEACON_MAX_INTERVAL_MAX_SECS
    {
        return Err(format!(
            "network.beacon_max_interval_secs ({} s) must be between {} s and {} s",
            cfg.beacon_max_interval_secs,
            ANOMALY_BEACON_MAX_INTERVAL_MIN_SECS,
            ANOMALY_BEACON_MAX_INTERVAL_MAX_SECS
        ));
    }

    if cfg.beacon_min_interval_secs >= cfg.beacon_max_interval_secs {
        return Err(format!(
            "network.beacon_min_interval_secs ({} s) must be less than network.beacon_max_interval_secs ({} s)",
            cfg.beacon_min_interval_secs, cfg.beacon_max_interval_secs
        ));
    }

    if cfg.port_scan_window_secs < ANOMALY_PORT_SCAN_WINDOW_MIN_SECS
        || cfg.port_scan_window_secs > ANOMALY_PORT_SCAN_WINDOW_MAX_SECS
    {
        return Err(format!(
            "network.port_scan_window_secs ({} s) must be between {} s and {} s",
            cfg.port_scan_window_secs,
            ANOMALY_PORT_SCAN_WINDOW_MIN_SECS,
            ANOMALY_PORT_SCAN_WINDOW_MAX_SECS
        ));
    }

    if cfg.port_scan_threshold < ANOMALY_SCAN_THRESHOLD_MIN
        || cfg.port_scan_threshold > ANOMALY_SCAN_THRESHOLD_MAX
    {
        return Err(format!(
            "network.port_scan_threshold ({}) must be between {} and {}",
            cfg.port_scan_threshold, ANOMALY_SCAN_THRESHOLD_MIN, ANOMALY_SCAN_THRESHOLD_MAX
        ));
    }

    if cfg.host_sweep_threshold < ANOMALY_SCAN_THRESHOLD_MIN
        || cfg.host_sweep_threshold > ANOMALY_SCAN_THRESHOLD_MAX
    {
        return Err(format!(
            "network.host_sweep_threshold ({}) must be between {} and {}",
            cfg.host_sweep_threshold, ANOMALY_SCAN_THRESHOLD_MIN, ANOMALY_SCAN_THRESHOLD_MAX
        ));
    }

    if cfg.host_sweep_web_threshold < ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MIN
        || cfg.host_sweep_web_threshold > ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MAX
    {
        return Err(format!(
            "network.host_sweep_web_threshold ({}) must be between {} and {}",
            cfg.host_sweep_web_threshold,
            ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MIN,
            ANOMALY_HOST_SWEEP_WEB_THRESHOLD_MAX
        ));
    }

    if cfg.arp_poll_interval_secs < ANOMALY_ARP_POLL_INTERVAL_MIN_SECS
        || cfg.arp_poll_interval_secs > ANOMALY_ARP_POLL_INTERVAL_MAX_SECS
    {
        return Err(format!(
            "network.arp_poll_interval_secs ({} s) must be between {} s and {} s",
            cfg.arp_poll_interval_secs,
            ANOMALY_ARP_POLL_INTERVAL_MIN_SECS,
            ANOMALY_ARP_POLL_INTERVAL_MAX_SECS
        ));
    }

    Ok(())
}

/// Synthesized DNS response type when `aegis-dnsd` blocks a domain in `enforce` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsBlockResponse {
    Nxdomain,
    ZeroIp,
}

impl Default for DnsBlockResponse {
    fn default() -> Self {
        Self::Nxdomain
    }
}

/// Local filtering DNS resolver (`aegis-dnsd`) configuration (`[dns]` section).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub upstream_addr: String,
    pub upstream_timeout_ms: u64,
    pub max_in_flight: usize,
    pub block_response: DnsBlockResponse,
    pub dga_enabled: bool,
    pub dga_block_in_enforce: bool,
    pub blocklist_paths: Vec<PathBuf>,
    pub allowlist_path: PathBuf,
    pub reload_interval_secs: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: DNS_DEFAULT_LISTEN_ADDR.to_string(),
            upstream_addr: DNS_DEFAULT_UPSTREAM_ADDR.to_string(),
            upstream_timeout_ms: DNS_UPSTREAM_TIMEOUT_DEFAULT_MS,
            max_in_flight: DNS_MAX_IN_FLIGHT_DEFAULT,
            block_response: DnsBlockResponse::Nxdomain,
            dga_enabled: true,
            dga_block_in_enforce: false,
            blocklist_paths: vec![
                PathBuf::from("/var/lib/aegis/feeds/network/stevenblack_hosts.txt"),
                PathBuf::from("/var/lib/aegis/feeds/network/urlhaus_online.txt"),
                PathBuf::from("/etc/aegis/dns-blocklist.txt"),
            ],
            allowlist_path: PathBuf::from("/etc/aegis/dns-allowlist.txt"),
            reload_interval_secs: DNS_RELOAD_INTERVAL_DEFAULT_SECS,
        }
    }
}

/// Validates `[dns]` configuration: loopback-only bind, valid non-self upstream, and safe bounds.
pub fn validate_dns_config(cfg: &DnsConfig) -> Result<(), String> {
    let listen: std::net::SocketAddr = cfg.listen_addr.parse().map_err(|err| {
        format!(
            "dns.listen_addr ('{}') is not a valid socket address: {}",
            cfg.listen_addr, err
        )
    })?;
    if !listen.ip().is_loopback() {
        return Err(format!(
            "dns.listen_addr ('{}') must bind strictly to a loopback IP (127.0.0.0/8 or ::1)",
            cfg.listen_addr
        ));
    }
    if listen.port() == 0 {
        return Err("dns.listen_addr port must be non-zero".to_string());
    }

    let upstream: std::net::SocketAddr = cfg.upstream_addr.parse().map_err(|err| {
        format!(
            "dns.upstream_addr ('{}') is not a valid socket address: {}",
            cfg.upstream_addr, err
        )
    })?;
    if upstream.port() == 0 {
        return Err("dns.upstream_addr port must be non-zero".to_string());
    }
    if upstream == listen {
        return Err(format!(
            "dns.upstream_addr ('{}') must not equal dns.listen_addr (forwarding loop)",
            cfg.upstream_addr
        ));
    }

    if cfg.upstream_timeout_ms < DNS_UPSTREAM_TIMEOUT_MIN_MS
        || cfg.upstream_timeout_ms > DNS_UPSTREAM_TIMEOUT_MAX_MS
    {
        return Err(format!(
            "dns.upstream_timeout_ms ({} ms) must be between {} ms and {} ms",
            cfg.upstream_timeout_ms, DNS_UPSTREAM_TIMEOUT_MIN_MS, DNS_UPSTREAM_TIMEOUT_MAX_MS
        ));
    }

    if cfg.max_in_flight < DNS_MAX_IN_FLIGHT_MIN || cfg.max_in_flight > DNS_MAX_IN_FLIGHT_MAX {
        return Err(format!(
            "dns.max_in_flight ({}) must be between {} and {}",
            cfg.max_in_flight, DNS_MAX_IN_FLIGHT_MIN, DNS_MAX_IN_FLIGHT_MAX
        ));
    }

    if cfg.reload_interval_secs < DNS_RELOAD_INTERVAL_MIN_SECS
        || cfg.reload_interval_secs > DNS_RELOAD_INTERVAL_MAX_SECS
    {
        return Err(format!(
            "dns.reload_interval_secs ({} s) must be between {} s and {} s",
            cfg.reload_interval_secs, DNS_RELOAD_INTERVAL_MIN_SECS, DNS_RELOAD_INTERVAL_MAX_SECS
        ));
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RansomwareConfig {
    /// Existing canary enable toggle (no-op unless `canary_dirs` is explicitly populated).
    pub enable_canaries: bool,
    /// Existing Stage 7b btrfs snapshot hook toggle.
    pub enable_btrfs_snapshots: bool,
    /// Master Stage 7a anti-ransomware engine switch.
    pub enabled: bool,
    /// Explicit opt-in directories for canary file placement (empty by default so `aegisd` never litters `$HOME`).
    pub canary_dirs: Vec<PathBuf>,
    /// Enable high-entropy mass-write burst detection (`FAN_CLOSE_WRITE`).
    pub mass_write_enabled: bool,
    /// Enable extension-mutating mass-rename burst detection (`FAN_RENAME` / `FAN_MOVED_*`).
    pub mass_rename_enabled: bool,
    /// Mount / directory prefixes scoped for mass-write and mass-rename monitoring.
    pub watch_mounts: Vec<PathBuf>,
    /// Sliding burst window (seconds) (`[3..=120]`, default `10`).
    pub burst_window_secs: u64,
    /// Distinct modified user files within window required for mass-write burst (`[5..=500]`, default `15`).
    pub mass_write_threshold: usize,
    /// Minimum high-entropy files among modified files to trigger mass-write burst (`[3..=500]`, `<= mass_write_threshold`, default `10`).
    pub high_entropy_min_files: usize,
    /// Distinct extension-mutated renamed files within window required for mass-rename burst (`[5..=500]`, default `15`).
    pub mass_rename_threshold: usize,
    /// Shannon entropy threshold (bits/byte) for high-entropy payload classification (finite `[5.0..=7.99]`, default `7.5`).
    pub entropy_threshold: f64,
    /// Minimum file size in bytes before computing Shannon entropy (`[512..=1048576]`, default `4096`).
    pub min_entropy_file_bytes: u64,
    /// Bounded sample prefix size in bytes read for Shannon entropy (`[1024..=65536]`, default `16384`).
    pub entropy_sample_bytes: usize,
    /// Additional executable paths exempt from anti-ransomware triggers.
    pub allowlist_paths: Vec<PathBuf>,
    /// Source Btrfs subvolume to snapshot (default `"/home"`).
    pub btrfs_source_subvol: PathBuf,
    /// Directory / nested subvolume on the same Btrfs filesystem storing read-only snapshots (default `"/home/.aegis-snapshots"`).
    pub btrfs_snapshot_dir: PathBuf,
    /// Periodic clean baseline snapshot interval in minutes (`[5..=1440]`, default `60`).
    pub btrfs_snapshot_interval_mins: u64,
    /// Maximum total Aegis-managed snapshots retained (`[2..=128]`, default `12`).
    pub btrfs_max_snapshots: usize,
    /// Maximum recent incident snapshots protected during retention pruning (`[1..=64]`, `<= btrfs_max_snapshots`, default `4`).
    pub btrfs_max_incident_snapshots: usize,
    /// Minimum free filesystem percentage required before creating a snapshot (`[5..=80]`, default `15`).
    pub btrfs_min_free_percent: u8,
    /// Minimum free filesystem bytes required before creating a snapshot (`[256 MiB..=1 TiB]`, default `4 GiB`).
    pub btrfs_min_free_bytes: u64,
    /// Timeout (seconds) for `btrfs` subprocess execution (`[3..=120]`, default `15`).
    pub btrfs_command_timeout_secs: u64,
    /// Cooldown (seconds) between automatic incident snapshots (`[10..=3600]`, default `300`).
    pub btrfs_incident_cooldown_secs: u64,
}

impl Default for RansomwareConfig {
    fn default() -> Self {
        Self {
            enable_canaries: true,
            enable_btrfs_snapshots: true,
            enabled: true,
            canary_dirs: Vec::new(),
            mass_write_enabled: true,
            mass_rename_enabled: true,
            watch_mounts: vec![PathBuf::from("/home")],
            burst_window_secs: RANSOMWARE_BURST_WINDOW_DEFAULT_SECS,
            mass_write_threshold: RANSOMWARE_MASS_WRITE_THRESHOLD_DEFAULT,
            high_entropy_min_files: RANSOMWARE_HIGH_ENTROPY_MIN_FILES_DEFAULT,
            mass_rename_threshold: RANSOMWARE_MASS_RENAME_THRESHOLD_DEFAULT,
            entropy_threshold: RANSOMWARE_ENTROPY_THRESHOLD_DEFAULT,
            min_entropy_file_bytes: RANSOMWARE_MIN_ENTROPY_FILE_BYTES_DEFAULT,
            entropy_sample_bytes: RANSOMWARE_ENTROPY_SAMPLE_BYTES_DEFAULT,
            allowlist_paths: Vec::new(),
            btrfs_source_subvol: PathBuf::from("/home"),
            btrfs_snapshot_dir: PathBuf::from("/home/.aegis-snapshots"),
            btrfs_snapshot_interval_mins: BTRFS_SNAPSHOT_INTERVAL_DEFAULT_MINS,
            btrfs_max_snapshots: BTRFS_MAX_SNAPSHOTS_DEFAULT,
            btrfs_max_incident_snapshots: BTRFS_MAX_INCIDENT_SNAPSHOTS_DEFAULT,
            btrfs_min_free_percent: BTRFS_MIN_FREE_PERCENT_DEFAULT,
            btrfs_min_free_bytes: BTRFS_MIN_FREE_BYTES_DEFAULT,
            btrfs_command_timeout_secs: BTRFS_COMMAND_TIMEOUT_DEFAULT_SECS,
            btrfs_incident_cooldown_secs: BTRFS_INCIDENT_COOLDOWN_DEFAULT_SECS,
        }
    }
}

/// Validates `[ransomware]` configuration bounds, finite entropy threshold, and safe paths.
pub fn validate_ransomware_config(cfg: &RansomwareConfig) -> Result<(), String> {
    if cfg.burst_window_secs < RANSOMWARE_BURST_WINDOW_MIN_SECS
        || cfg.burst_window_secs > RANSOMWARE_BURST_WINDOW_MAX_SECS
    {
        return Err(format!(
            "ransomware.burst_window_secs ({} s) must be between {} s and {} s",
            cfg.burst_window_secs,
            RANSOMWARE_BURST_WINDOW_MIN_SECS,
            RANSOMWARE_BURST_WINDOW_MAX_SECS
        ));
    }

    if cfg.mass_write_threshold < RANSOMWARE_MASS_WRITE_THRESHOLD_MIN
        || cfg.mass_write_threshold > RANSOMWARE_MASS_WRITE_THRESHOLD_MAX
    {
        return Err(format!(
            "ransomware.mass_write_threshold ({}) must be between {} and {}",
            cfg.mass_write_threshold,
            RANSOMWARE_MASS_WRITE_THRESHOLD_MIN,
            RANSOMWARE_MASS_WRITE_THRESHOLD_MAX
        ));
    }

    if cfg.high_entropy_min_files < RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MIN
        || cfg.high_entropy_min_files > RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MAX
    {
        return Err(format!(
            "ransomware.high_entropy_min_files ({}) must be between {} and {}",
            cfg.high_entropy_min_files,
            RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MIN,
            RANSOMWARE_HIGH_ENTROPY_MIN_FILES_MAX
        ));
    }

    if cfg.high_entropy_min_files > cfg.mass_write_threshold {
        return Err(format!(
            "ransomware.high_entropy_min_files ({}) must be <= ransomware.mass_write_threshold ({})",
            cfg.high_entropy_min_files, cfg.mass_write_threshold
        ));
    }

    if cfg.mass_rename_threshold < RANSOMWARE_MASS_RENAME_THRESHOLD_MIN
        || cfg.mass_rename_threshold > RANSOMWARE_MASS_RENAME_THRESHOLD_MAX
    {
        return Err(format!(
            "ransomware.mass_rename_threshold ({}) must be between {} and {}",
            cfg.mass_rename_threshold,
            RANSOMWARE_MASS_RENAME_THRESHOLD_MIN,
            RANSOMWARE_MASS_RENAME_THRESHOLD_MAX
        ));
    }

    if !cfg.entropy_threshold.is_finite()
        || cfg.entropy_threshold < RANSOMWARE_ENTROPY_THRESHOLD_MIN
        || cfg.entropy_threshold > RANSOMWARE_ENTROPY_THRESHOLD_MAX
    {
        return Err(format!(
            "ransomware.entropy_threshold ({}) must be a finite number between {} and {}",
            cfg.entropy_threshold,
            RANSOMWARE_ENTROPY_THRESHOLD_MIN,
            RANSOMWARE_ENTROPY_THRESHOLD_MAX
        ));
    }

    if cfg.min_entropy_file_bytes < RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MIN
        || cfg.min_entropy_file_bytes > RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MAX
    {
        return Err(format!(
            "ransomware.min_entropy_file_bytes ({}) must be between {} and {}",
            cfg.min_entropy_file_bytes,
            RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MIN,
            RANSOMWARE_MIN_ENTROPY_FILE_BYTES_MAX
        ));
    }

    if cfg.entropy_sample_bytes < RANSOMWARE_ENTROPY_SAMPLE_BYTES_MIN
        || cfg.entropy_sample_bytes > RANSOMWARE_ENTROPY_SAMPLE_BYTES_MAX
    {
        return Err(format!(
            "ransomware.entropy_sample_bytes ({}) must be between {} and {}",
            cfg.entropy_sample_bytes,
            RANSOMWARE_ENTROPY_SAMPLE_BYTES_MIN,
            RANSOMWARE_ENTROPY_SAMPLE_BYTES_MAX
        ));
    }

    for dir in &cfg.canary_dirs {
        if !dir.is_absolute()
            || dir == Path::new("/")
            || dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "ransomware.canary_dirs entry '{}' must be a clean absolute non-root path",
                dir.display()
            ));
        }
    }

    for mount in &cfg.watch_mounts {
        if !mount.is_absolute()
            || mount
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "ransomware.watch_mounts entry '{}' must be a clean absolute path",
                mount.display()
            ));
        }
    }

    for (label, path) in [
        ("ransomware.btrfs_source_subvol", &cfg.btrfs_source_subvol),
        ("ransomware.btrfs_snapshot_dir", &cfg.btrfs_snapshot_dir),
    ] {
        if !path.is_absolute()
            || path == Path::new("/")
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "{} ('{}') must be a clean absolute non-root path",
                label,
                path.display()
            ));
        }
    }
    if cfg.btrfs_source_subvol == cfg.btrfs_snapshot_dir {
        return Err(
            "ransomware.btrfs_snapshot_dir must not equal ransomware.btrfs_source_subvol"
                .to_string(),
        );
    }

    if cfg.btrfs_snapshot_interval_mins < BTRFS_SNAPSHOT_INTERVAL_MIN_MINS
        || cfg.btrfs_snapshot_interval_mins > BTRFS_SNAPSHOT_INTERVAL_MAX_MINS
    {
        return Err(format!(
            "ransomware.btrfs_snapshot_interval_mins ({}) must be between {} and {}",
            cfg.btrfs_snapshot_interval_mins,
            BTRFS_SNAPSHOT_INTERVAL_MIN_MINS,
            BTRFS_SNAPSHOT_INTERVAL_MAX_MINS
        ));
    }

    if cfg.btrfs_max_snapshots < BTRFS_MAX_SNAPSHOTS_MIN
        || cfg.btrfs_max_snapshots > BTRFS_MAX_SNAPSHOTS_MAX
    {
        return Err(format!(
            "ransomware.btrfs_max_snapshots ({}) must be between {} and {}",
            cfg.btrfs_max_snapshots, BTRFS_MAX_SNAPSHOTS_MIN, BTRFS_MAX_SNAPSHOTS_MAX
        ));
    }

    if cfg.btrfs_max_incident_snapshots < BTRFS_MAX_INCIDENT_SNAPSHOTS_MIN
        || cfg.btrfs_max_incident_snapshots > BTRFS_MAX_INCIDENT_SNAPSHOTS_MAX
    {
        return Err(format!(
            "ransomware.btrfs_max_incident_snapshots ({}) must be between {} and {}",
            cfg.btrfs_max_incident_snapshots,
            BTRFS_MAX_INCIDENT_SNAPSHOTS_MIN,
            BTRFS_MAX_INCIDENT_SNAPSHOTS_MAX
        ));
    }

    if cfg.btrfs_max_incident_snapshots > cfg.btrfs_max_snapshots {
        return Err(format!(
            "ransomware.btrfs_max_incident_snapshots ({}) must be <= ransomware.btrfs_max_snapshots ({})",
            cfg.btrfs_max_incident_snapshots, cfg.btrfs_max_snapshots
        ));
    }

    if cfg.btrfs_min_free_percent < BTRFS_MIN_FREE_PERCENT_MIN
        || cfg.btrfs_min_free_percent > BTRFS_MIN_FREE_PERCENT_MAX
    {
        return Err(format!(
            "ransomware.btrfs_min_free_percent ({}%) must be between {}% and {}%",
            cfg.btrfs_min_free_percent,
            BTRFS_MIN_FREE_PERCENT_MIN,
            BTRFS_MIN_FREE_PERCENT_MAX
        ));
    }

    if cfg.btrfs_min_free_bytes < BTRFS_MIN_FREE_BYTES_MIN
        || cfg.btrfs_min_free_bytes > BTRFS_MIN_FREE_BYTES_MAX
    {
        return Err(format!(
            "ransomware.btrfs_min_free_bytes ({}) must be between {} and {}",
            cfg.btrfs_min_free_bytes, BTRFS_MIN_FREE_BYTES_MIN, BTRFS_MIN_FREE_BYTES_MAX
        ));
    }

    if cfg.btrfs_command_timeout_secs < BTRFS_COMMAND_TIMEOUT_MIN_SECS
        || cfg.btrfs_command_timeout_secs > BTRFS_COMMAND_TIMEOUT_MAX_SECS
    {
        return Err(format!(
            "ransomware.btrfs_command_timeout_secs ({} s) must be between {} s and {} s",
            cfg.btrfs_command_timeout_secs,
            BTRFS_COMMAND_TIMEOUT_MIN_SECS,
            BTRFS_COMMAND_TIMEOUT_MAX_SECS
        ));
    }

    if cfg.btrfs_incident_cooldown_secs < BTRFS_INCIDENT_COOLDOWN_MIN_SECS
        || cfg.btrfs_incident_cooldown_secs > BTRFS_INCIDENT_COOLDOWN_MAX_SECS
    {
        return Err(format!(
            "ransomware.btrfs_incident_cooldown_secs ({} s) must be between {} s and {} s",
            cfg.btrfs_incident_cooldown_secs,
            BTRFS_INCIDENT_COOLDOWN_MIN_SECS,
            BTRFS_INCIDENT_COOLDOWN_MAX_SECS
        ));
    }

    Ok(())
}

/// Stage 8 read-only audit pipeline and host security hygiene configuration (`[audit]` section).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    /// Master switch for the Stage 8 read-only audit pipeline.
    pub enabled: bool,
    /// Per-tool wall-clock execution timeout (seconds) (`[10..=1800]`, default `300`).
    pub command_timeout_secs: u64,
    /// Maximum captured stdout+stderr bytes per audit tool run (`[16 KiB..=4 MiB]`, default `512 KiB`).
    pub max_output_bytes: usize,
    /// Age threshold (days) after which threat intelligence feeds are flagged stale (`[1..=90]`, default `7`).
    pub feed_stale_days: u64,
    /// Age threshold (days) after which security audit recency is flagged stale (`[1..=180]`, default `14`).
    pub recency_warn_days: u64,
    /// Allow read-only audit tool execution when daemon is in `mode = "dry-run"` (default `true`; tools perform zero host mutations).
    pub allow_runs_in_dry_run: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            command_timeout_secs: AUDIT_COMMAND_TIMEOUT_DEFAULT_SECS,
            max_output_bytes: AUDIT_MAX_OUTPUT_DEFAULT_BYTES,
            feed_stale_days: AUDIT_FEED_STALE_DEFAULT_DAYS,
            recency_warn_days: AUDIT_RECENCY_WARN_DEFAULT_DAYS,
            allow_runs_in_dry_run: true,
        }
    }
}

/// Validates `[audit]` configuration bounds.
pub fn validate_audit_config(cfg: &AuditConfig) -> Result<(), String> {
    if cfg.command_timeout_secs < AUDIT_COMMAND_TIMEOUT_MIN_SECS
        || cfg.command_timeout_secs > AUDIT_COMMAND_TIMEOUT_MAX_SECS
    {
        return Err(format!(
            "audit.command_timeout_secs ({} s) must be between {} s and {} s",
            cfg.command_timeout_secs,
            AUDIT_COMMAND_TIMEOUT_MIN_SECS,
            AUDIT_COMMAND_TIMEOUT_MAX_SECS
        ));
    }

    if cfg.max_output_bytes < AUDIT_MAX_OUTPUT_MIN_BYTES
        || cfg.max_output_bytes > AUDIT_MAX_OUTPUT_MAX_BYTES
    {
        return Err(format!(
            "audit.max_output_bytes ({} bytes) must be between {} bytes and {} bytes",
            cfg.max_output_bytes, AUDIT_MAX_OUTPUT_MIN_BYTES, AUDIT_MAX_OUTPUT_MAX_BYTES
        ));
    }

    if cfg.feed_stale_days < AUDIT_FEED_STALE_MIN_DAYS
        || cfg.feed_stale_days > AUDIT_FEED_STALE_MAX_DAYS
    {
        return Err(format!(
            "audit.feed_stale_days ({} days) must be between {} and {} days",
            cfg.feed_stale_days, AUDIT_FEED_STALE_MIN_DAYS, AUDIT_FEED_STALE_MAX_DAYS
        ));
    }

    if cfg.recency_warn_days < AUDIT_RECENCY_WARN_MIN_DAYS
        || cfg.recency_warn_days > AUDIT_RECENCY_WARN_MAX_DAYS
    {
        return Err(format!(
            "audit.recency_warn_days ({} days) must be between {} and {} days",
            cfg.recency_warn_days, AUDIT_RECENCY_WARN_MIN_DAYS, AUDIT_RECENCY_WARN_MAX_DAYS
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ebpf_ringbuf_default_and_valid_powers_of_two() {
        assert_eq!(
            EbpfConfig::default().ringbuf_bytes,
            EBPF_RINGBUF_DEFAULT_BYTES
        );
        assert_eq!(EBPF_RINGBUF_DEFAULT_BYTES, 4 * 1024 * 1024);

        let dummy_path = Path::new("/etc/aegis/config.toml");

        // Omitted ringbuf_bytes applies the 4 MiB default
        let empty_cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert_eq!(empty_cfg.ebpf.ringbuf_bytes, 4 * 1024 * 1024);

        let partial_cfg =
            AegisConfig::from_toml_str("[ebpf]\nenabled = true\n", dummy_path)
                .expect("partial [ebpf] valid");
        assert_eq!(partial_cfg.ebpf.ringbuf_bytes, 4 * 1024 * 1024);

        // Every power of two from 512 KiB through 64 MiB is accepted
        for valid_bytes in [
            512 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
            4 * 1024 * 1024,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            32 * 1024 * 1024,
            64 * 1024 * 1024,
        ] {
            let raw = format!("[ebpf]\nringbuf_bytes = {}\n", valid_bytes);
            let cfg = AegisConfig::from_toml_str(&raw, dummy_path)
                .unwrap_or_else(|e| panic!("expected {} bytes to be valid: {}", valid_bytes, e));
            assert_eq!(cfg.ebpf.ringbuf_bytes, valid_bytes);
        }
    }

    #[test]
    fn test_ebpf_ringbuf_validation_rejects_bad_sizes() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        for invalid_bytes in [
            0usize,
            4096,
            256 * 1024,          // below 512 KiB min
            512 * 1024 - 1,      // just below min
            768 * 1024,          // non-power-of-two inside range
            1_000_000,           // non-power-of-two inside range
            3 * 1024 * 1024,     // non-power-of-two inside range
            4 * 1024 * 1024 + 1, // non-power-of-two inside range
            64 * 1024 * 1024 + 1,
            128 * 1024 * 1024,   // above 64 MiB max
        ] {
            let raw = format!("[ebpf]\nringbuf_bytes = {}\n", invalid_bytes);
            let err = AegisConfig::from_toml_str(&raw, dummy_path)
                .expect_err(&format!("expected {} bytes to be rejected", invalid_bytes));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {} bytes, got {:?}",
                invalid_bytes,
                err
            );
        }
    }

    #[test]
    fn test_ebpf_queue_capacity_and_rpm_timeout_defaults_and_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        assert_eq!(
            EbpfConfig::default().event_queue_capacity,
            EBPF_EVENT_QUEUE_DEFAULT_CAPACITY
        );
        assert_eq!(EBPF_EVENT_QUEUE_DEFAULT_CAPACITY, 65_536);
        assert_eq!(
            EbpfConfig::default().rpm_lookup_timeout_ms,
            EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS
        );
        assert_eq!(EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS, 500);

        let empty_cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert_eq!(empty_cfg.ebpf.event_queue_capacity, 65_536);
        assert_eq!(empty_cfg.ebpf.rpm_lookup_timeout_ms, 500);

        for valid_cap in [1_024usize, 16_384, 65_536, 1_048_576] {
            let raw = format!("[ebpf]\nevent_queue_capacity = {}\n", valid_cap);
            let cfg = AegisConfig::from_toml_str(&raw, dummy_path).expect("valid queue cap");
            assert_eq!(cfg.ebpf.event_queue_capacity, valid_cap);
        }

        for invalid_cap in [0usize, 1, 1_023, 1_048_577, 2_097_152] {
            let raw = format!("[ebpf]\nevent_queue_capacity = {}\n", invalid_cap);
            let err = AegisConfig::from_toml_str(&raw, dummy_path)
                .expect_err("out-of-range queue capacity must be rejected");
            assert!(matches!(err, ConfigError::ValidationError { .. }));
        }

        for valid_ms in [50u64, 250, 500, 5_000] {
            let raw = format!("[ebpf]\nrpm_lookup_timeout_ms = {}\n", valid_ms);
            let cfg = AegisConfig::from_toml_str(&raw, dummy_path).expect("valid rpm timeout");
            assert_eq!(cfg.ebpf.rpm_lookup_timeout_ms, valid_ms);
        }

        for invalid_ms in [0u64, 10, 49, 5_001, 60_000] {
            let raw = format!("[ebpf]\nrpm_lookup_timeout_ms = {}\n", invalid_ms);
            let err = AegisConfig::from_toml_str(&raw, dummy_path)
                .expect_err("out-of-range rpm timeout must be rejected");
            assert!(matches!(err, ConfigError::ValidationError { .. }));
        }
    }

    #[test]
    fn test_dns_config_defaults_and_safety_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        // Omitting [dns] applies safe defaults without touching dry-run mode.
        let cfg = AegisConfig::from_toml_str("", dummy_path).expect("default config valid");
        assert!(cfg.general.is_dry_run());
        assert!(!cfg.dns.enabled);
        assert_eq!(cfg.dns.listen_addr, "127.0.0.55:5354");
        assert_eq!(cfg.dns.upstream_addr, "127.0.0.53:53");
        assert_eq!(cfg.dns.upstream_timeout_ms, 2_000);
        assert_eq!(cfg.dns.max_in_flight, 128);
        assert_eq!(cfg.dns.block_response, DnsBlockResponse::Nxdomain);
        assert!(cfg.dns.dga_enabled);
        assert!(!cfg.dns.dga_block_in_enforce);

        // Valid loopback IPv6 + zero-ip response accepted.
        let valid_v6 = r#"
[dns]
enabled = true
listen_addr = "[::1]:5354"
upstream_addr = "127.0.0.53:53"
block_response = "zero-ip"
upstream_timeout_ms = 500
max_in_flight = 64
reload_interval_secs = 30
"#;
        let cfg_v6 = AegisConfig::from_toml_str(valid_v6, dummy_path).expect("valid IPv6 loopback");
        assert!(cfg_v6.dns.enabled);
        assert_eq!(cfg_v6.dns.block_response, DnsBlockResponse::ZeroIp);

        // Non-loopback bind, port 0, self-loop upstream, and out-of-range bounds MUST be rejected.
        for bad_toml in [
            "[dns]\nlisten_addr = \"0.0.0.0:5353\"\n",
            "[dns]\nlisten_addr = \"[::]:5353\"\n",
            "[dns]\nlisten_addr = \"192.168.1.10:5353\"\n",
            "[dns]\nlisten_addr = \"127.0.0.54:0\"\n",
            "[dns]\nlisten_addr = \"127.0.0.54:5353\"\nupstream_addr = \"127.0.0.54:5353\"\n",
            "[dns]\nupstream_addr = \"127.0.0.53:0\"\n",
            "[dns]\nupstream_timeout_ms = 50\n",
            "[dns]\nupstream_timeout_ms = 20000\n",
            "[dns]\nmax_in_flight = 2\n",
            "[dns]\nmax_in_flight = 4096\n",
            "[dns]\nreload_interval_secs = 1\n",
        ] {
            let err = AegisConfig::from_toml_str(bad_toml, dummy_path)
                .expect_err(&format!("expected invalid dns config to fail: {}", bad_toml));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {}, got {:?}",
                bad_toml,
                err
            );
        }
    }

    #[test]
    fn test_network_ip_reputation_config_defaults_and_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        let cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert!(cfg.network.ip_reputation_enabled);
        assert!(cfg.network.ip_reputation_auto_block);
        assert_eq!(cfg.network.ip_reputation_block_timeout_secs, 3_600);
        assert_eq!(cfg.network.ip_reputation_feeds.len(), 4);
        assert_eq!(
            cfg.network.ip_allowlist_path,
            PathBuf::from("/etc/aegis/ip-allowlist.txt")
        );

        let custom = r#"
[network]
ip_reputation_enabled = false
ip_reputation_auto_block = false
ip_reputation_block_timeout_secs = 60
"#;
        let cfg2 = AegisConfig::from_toml_str(custom, dummy_path).expect("custom network config valid");
        assert!(!cfg2.network.ip_reputation_enabled);
        assert!(!cfg2.network.ip_reputation_auto_block);
        assert_eq!(cfg2.network.ip_reputation_block_timeout_secs, 60);

        for bad in [
            "[network]\nip_reputation_block_timeout_secs = 0\n",
            "[network]\nip_reputation_block_timeout_secs = 9\n",
            "[network]\nip_reputation_block_timeout_secs = 86401\n",
        ] {
            let err = AegisConfig::from_toml_str(bad, dummy_path)
                .expect_err(&format!("expected invalid network timeout to fail: {}", bad));
            assert!(matches!(err, ConfigError::ValidationError { .. }));
        }
    }

    #[test]
    fn test_network_anomaly_config_defaults_and_finite_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        let cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert!(cfg.network.anomaly_detection_enabled);
        assert!(cfg.network.beaconing_enabled);
        assert_eq!(cfg.network.beacon_min_samples, 6);
        assert!((cfg.network.beacon_max_cv - 0.15).abs() < f64::EPSILON);
        assert_eq!(cfg.network.beacon_min_interval_secs, 5);
        assert_eq!(cfg.network.beacon_max_interval_secs, 3_600);
        assert!(cfg.network.port_scan_enabled);
        assert_eq!(cfg.network.port_scan_window_secs, 15);
        assert_eq!(cfg.network.port_scan_threshold, 20);
        assert_eq!(cfg.network.host_sweep_threshold, 20);
        assert_eq!(cfg.network.host_sweep_web_threshold, 60);
        assert!(cfg.network.arp_monitor_enabled);
        assert_eq!(cfg.network.arp_poll_interval_secs, 10);
        assert!(cfg.network.anomaly_allowlist_paths.is_empty());

        let custom = r#"
[network]
anomaly_detection_enabled = true
beaconing_enabled = false
beacon_min_samples = 8
beacon_max_cv = 0.20
beacon_min_interval_secs = 10
beacon_max_interval_secs = 1800
port_scan_enabled = true
port_scan_window_secs = 20
port_scan_threshold = 30
host_sweep_threshold = 25
host_sweep_web_threshold = 90
arp_monitor_enabled = false
arp_poll_interval_secs = 15
anomaly_allowlist_paths = ["/usr/bin/nmap"]
"#;
        let cfg2 = AegisConfig::from_toml_str(custom, dummy_path).expect("custom anomaly config valid");
        assert!(!cfg2.network.beaconing_enabled);
        assert_eq!(cfg2.network.beacon_min_samples, 8);
        assert_eq!(cfg2.network.host_sweep_web_threshold, 90);
        assert!(!cfg2.network.arp_monitor_enabled);
        assert_eq!(
            cfg2.network.anomaly_allowlist_paths,
            vec![PathBuf::from("/usr/bin/nmap")]
        );

        // Reject NaN/Inf CV, out-of-range thresholds, and min >= max interval.
        for bad in [
            "[network]\nbeacon_max_cv = nan\n",
            "[network]\nbeacon_max_cv = inf\n",
            "[network]\nbeacon_max_cv = -inf\n",
            "[network]\nbeacon_max_cv = 0.0\n",
            "[network]\nbeacon_max_cv = 0.8\n",
            "[network]\nbeacon_min_samples = 3\n",
            "[network]\nbeacon_min_samples = 17\n",
            "[network]\nbeacon_min_interval_secs = 0\n",
            "[network]\nbeacon_max_interval_secs = 30\n",
            "[network]\nbeacon_min_interval_secs = 120\nbeacon_max_interval_secs = 120\n",
            "[network]\nport_scan_window_secs = 4\n",
            "[network]\nport_scan_threshold = 4\n",
            "[network]\nhost_sweep_threshold = 501\n",
            "[network]\nhost_sweep_web_threshold = 19\n",
            "[network]\nhost_sweep_web_threshold = 2001\n",
            "[network]\narp_poll_interval_secs = 1\n",
        ] {
            let err = AegisConfig::from_toml_str(bad, dummy_path)
                .expect_err(&format!("expected invalid anomaly config to fail: {}", bad));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {}, got {:?}",
                bad,
                err
            );
        }
    }

    #[test]
    fn test_ransomware_config_defaults_and_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        let cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert!(cfg.general.is_dry_run());
        assert!(cfg.ransomware.enable_canaries);
        assert!(cfg.ransomware.enable_btrfs_snapshots);
        assert!(cfg.ransomware.enabled);
        assert!(cfg.ransomware.canary_dirs.is_empty());
        assert!(cfg.ransomware.mass_write_enabled);
        assert!(cfg.ransomware.mass_rename_enabled);
        assert_eq!(cfg.ransomware.watch_mounts, vec![PathBuf::from("/home")]);
        assert_eq!(cfg.ransomware.burst_window_secs, 10);
        assert_eq!(cfg.ransomware.mass_write_threshold, 15);
        assert_eq!(cfg.ransomware.high_entropy_min_files, 10);
        assert_eq!(cfg.ransomware.mass_rename_threshold, 15);
        assert!((cfg.ransomware.entropy_threshold - 7.5).abs() < f64::EPSILON);
        assert_eq!(cfg.ransomware.min_entropy_file_bytes, 4_096);
        assert_eq!(cfg.ransomware.entropy_sample_bytes, 16_384);
        assert!(cfg.ransomware.allowlist_paths.is_empty());
        assert_eq!(cfg.ransomware.btrfs_source_subvol, PathBuf::from("/home"));
        assert_eq!(
            cfg.ransomware.btrfs_snapshot_dir,
            PathBuf::from("/home/.aegis-snapshots")
        );
        assert_eq!(cfg.ransomware.btrfs_snapshot_interval_mins, 60);
        assert_eq!(cfg.ransomware.btrfs_max_snapshots, 12);
        assert_eq!(cfg.ransomware.btrfs_max_incident_snapshots, 4);
        assert_eq!(cfg.ransomware.btrfs_min_free_percent, 15);
        assert_eq!(cfg.ransomware.btrfs_min_free_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(cfg.ransomware.btrfs_command_timeout_secs, 15);
        assert_eq!(cfg.ransomware.btrfs_incident_cooldown_secs, 300);

        // Legacy [ransomware] section from existing config.toml parses cleanly without touching defaults.
        let legacy = "[ransomware]\nenable_canaries = true\nenable_btrfs_snapshots = true\n";
        let cfg_legacy = AegisConfig::from_toml_str(legacy, dummy_path).expect("legacy config valid");
        assert!(cfg_legacy.ransomware.canary_dirs.is_empty());
        assert!(cfg_legacy.ransomware.enabled);

        let custom = r#"
[ransomware]
enabled = true
enable_canaries = true
canary_dirs = ["/home/alice/Documents", "/home/alice/Pictures"]
watch_mounts = ["/home"]
burst_window_secs = 20
mass_write_threshold = 25
high_entropy_min_files = 12
mass_rename_threshold = 20
entropy_threshold = 7.6
min_entropy_file_bytes = 2048
entropy_sample_bytes = 8192
allowlist_paths = ["/usr/bin/borg"]
"#;
        let cfg2 = AegisConfig::from_toml_str(custom, dummy_path).expect("custom ransomware config valid");
        assert_eq!(cfg2.ransomware.canary_dirs.len(), 2);
        assert_eq!(cfg2.ransomware.mass_write_threshold, 25);
        assert_eq!(cfg2.ransomware.high_entropy_min_files, 12);
        assert!((cfg2.ransomware.entropy_threshold - 7.6).abs() < f64::EPSILON);

        for bad in [
            "[ransomware]\nentropy_threshold = nan\n",
            "[ransomware]\nentropy_threshold = inf\n",
            "[ransomware]\nentropy_threshold = -inf\n",
            "[ransomware]\nentropy_threshold = 4.9\n",
            "[ransomware]\nentropy_threshold = 8.0\n",
            "[ransomware]\nburst_window_secs = 2\n",
            "[ransomware]\nburst_window_secs = 121\n",
            "[ransomware]\nmass_write_threshold = 4\n",
            "[ransomware]\nmass_write_threshold = 501\n",
            "[ransomware]\nhigh_entropy_min_files = 2\n",
            "[ransomware]\nmass_write_threshold = 10\nhigh_entropy_min_files = 11\n",
            "[ransomware]\nmass_rename_threshold = 4\n",
            "[ransomware]\nmin_entropy_file_bytes = 256\n",
            "[ransomware]\nentropy_sample_bytes = 512\n",
            "[ransomware]\ncanary_dirs = [\"/\"]\n",
            "[ransomware]\ncanary_dirs = [\"relative/dir\"]\n",
            "[ransomware]\ncanary_dirs = [\"/home/alice/../bob\"]\n",
            "[ransomware]\nwatch_mounts = [\"relative/mount\"]\n",
            "[ransomware]\nbtrfs_source_subvol = \"/\"\n",
            "[ransomware]\nbtrfs_snapshot_dir = \"relative/snaps\"\n",
            "[ransomware]\nbtrfs_source_subvol = \"/home\"\nbtrfs_snapshot_dir = \"/home\"\n",
            "[ransomware]\nbtrfs_snapshot_interval_mins = 4\n",
            "[ransomware]\nbtrfs_max_snapshots = 1\n",
            "[ransomware]\nbtrfs_max_snapshots = 4\nbtrfs_max_incident_snapshots = 5\n",
            "[ransomware]\nbtrfs_min_free_percent = 4\n",
            "[ransomware]\nbtrfs_min_free_bytes = 1024\n",
            "[ransomware]\nbtrfs_command_timeout_secs = 2\n",
            "[ransomware]\nbtrfs_incident_cooldown_secs = 5\n",
        ] {
            let err = AegisConfig::from_toml_str(bad, dummy_path)
                .expect_err(&format!("expected invalid ransomware config to fail: {}", bad));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {}, got {:?}",
                bad,
                err
            );
        }
    }

    #[test]
    fn test_audit_config_defaults_and_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");

        let cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert!(cfg.general.is_dry_run());
        assert!(cfg.audit.enabled);
        assert_eq!(cfg.audit.command_timeout_secs, 300);
        assert_eq!(cfg.audit.max_output_bytes, 524_288);
        assert_eq!(cfg.audit.feed_stale_days, 7);
        assert_eq!(cfg.audit.recency_warn_days, 14);
        assert!(cfg.audit.allow_runs_in_dry_run);

        let custom = r#"
[audit]
enabled = true
command_timeout_secs = 120
max_output_bytes = 65536
feed_stale_days = 5
recency_warn_days = 21
allow_runs_in_dry_run = false
"#;
        let cfg2 = AegisConfig::from_toml_str(custom, dummy_path).expect("custom audit config valid");
        assert_eq!(cfg2.audit.command_timeout_secs, 120);
        assert_eq!(cfg2.audit.max_output_bytes, 65_536);
        assert_eq!(cfg2.audit.feed_stale_days, 5);
        assert_eq!(cfg2.audit.recency_warn_days, 21);
        assert!(!cfg2.audit.allow_runs_in_dry_run);

        for bad in [
            "[audit]\ncommand_timeout_secs = 9\n",
            "[audit]\ncommand_timeout_secs = 1801\n",
            "[audit]\nmax_output_bytes = 1024\n",
            "[audit]\nmax_output_bytes = 10000000\n",
            "[audit]\nfeed_stale_days = 0\n",
            "[audit]\nfeed_stale_days = 91\n",
            "[audit]\nrecency_warn_days = 0\n",
            "[audit]\nrecency_warn_days = 181\n",
        ] {
            let err = AegisConfig::from_toml_str(bad, dummy_path)
                .expect_err(&format!("expected invalid audit config to fail: {}", bad));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {}, got {:?}",
                bad,
                err
            );
        }
    }

    #[test]
    fn test_scanner_fanotify_watch_paths_defaults_and_validation() {
        let dummy_path = Path::new("/etc/aegis/config.toml");
        let default_cfg = AegisConfig::from_toml_str("", dummy_path).expect("empty TOML valid");
        assert_eq!(
            default_cfg.scanner.fanotify_watch_paths,
            vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/dev/shm"),
                PathBuf::from("/var/tmp"),
                PathBuf::from("/home"),
            ]
        );

        let custom = "[scanner]\nfanotify_watch_paths = [\"/tmp\", \"/home\", \"/opt/downloads\"]\n";
        let cfg2 = AegisConfig::from_toml_str(custom, dummy_path).expect("valid custom watch_paths");
        assert_eq!(cfg2.scanner.fanotify_watch_paths.len(), 3);

        for bad in [
            "[scanner]\nfanotify_watch_paths = [\"relative/path\"]\n",
            "[scanner]\nfanotify_watch_paths = [\"/tmp/../etc\"]\n",
            "[scanner]\nfanotify_watch_paths = [\"../home\"]\n",
        ] {
            let err = AegisConfig::from_toml_str(bad, dummy_path)
                .expect_err(&format!("expected invalid watch_paths to fail: {}", bad));
            assert!(
                matches!(err, ConfigError::ValidationError { .. }),
                "expected ValidationError for {}, got {:?}",
                bad,
                err
            );
        }
    }
}
