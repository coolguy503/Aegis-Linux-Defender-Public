//! Stage 3.5 CO-RE eBPF sensor manager, `(pid, start_time_ns)` process tree updater,
//! high-signal preservation / low-signal aggregator, and ring-buffer drop finding generator.

use crate::net_anomaly::{ConnectAnomalyDetector, ConnectAnomalySettings, ConnectObservation};
use crate::proc_tree::{ProcessKey, ProcessTreeView};
use crate::state::{ebpf_event_kind_name, DaemonState, EBPF_EVENT_KIND_MAX};
use aegis_common::config::{
    validate_ebpf_event_queue_capacity, validate_ebpf_ringbuf_bytes,
    EBPF_EVENT_QUEUE_DEFAULT_CAPACITY, EBPF_RINGBUF_DEFAULT_BYTES,
};
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::FindingEntryDto;
use chrono::Utc;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, RingBufferBuilder};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fs;
use std::mem::{size_of, MaybeUninit};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{info, warn};

mod aegis_bpf {
    include!(concat!(env!("OUT_DIR"), "/aegis.skel.rs"));
}

use aegis_bpf::*;

const TOTAL_BPF_HOOKS: usize = 13;

const EVT_EXEC: u32 = 1;
const EVT_OPEN_SENSITIVE: u32 = 2;
const EVT_PTRACE: u32 = 3;
const EVT_MEMFD_CREATE: u32 = 4;
const EVT_MPROTECT_EXEC: u32 = 5;
const EVT_MMAP_EXEC: u32 = 6;
const EVT_CHMOD_EXEC: u32 = 7;
const EVT_OPEN_PERSISTENCE_WRITE: u32 = 8;
const EVT_NET_CONNECT: u32 = 9;
const EVT_DUP_STDIO: u32 = 10;
const EVT_FORK: u32 = 11;
const EVT_EXIT: u32 = 12;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawBpfEvent {
    ts_ns: u64,
    start_time_ns: u64,
    parent_start_time_ns: u64,
    kind: u32,
    pid: u32,
    tgid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    target_pid: u32,
    flags_or_mode: u32,
    aux_value: u64,
    net_family: u16,
    net_port: u16,
    net_addr: [u8; 16],
    comm: [u8; 16],
    parent_comm: [u8; 16],
    aux_str: [u8; 64],
    path: [u8; 256],
    fd_is_socket: u8,
    _pad: u8,
    fd_socket_family: u16,
}

fn is_inet_socket_dup(raw: &RawBpfEvent) -> bool {
    raw.fd_is_socket != 0
        && matches!(raw.fd_socket_family as i32, libc::AF_INET | libc::AF_INET6)
}

/// Overflow shedding tier for the single bounded userspace FIFO queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueTier {
    /// Shed first when queue depth >= 75% watermark (`mmap`, `mprotect`, `memfd`, non-inet `dup2`).
    Tier1,
    /// Shed near hard cap when queue depth >= 95% watermark (`net_connect`), reserving headroom for Tier 3.
    Tier2,
    /// Never drop silently (`exec`, `exit`, `fork`, `ptrace`, `chmod_exec`, persistence/sensitive open,
    /// inet-socket `dup2`, and any unrecognized event kind).
    Tier3,
}

/// Classifies a raw BPF event into its userspace queue overflow tier.
/// `EVT_CHMOD_EXEC` and any unrecognized event kind explicitly default to `Tier3`.
fn classify_event_tier(raw: &RawBpfEvent) -> QueueTier {
    match raw.kind {
        EVT_MMAP_EXEC | EVT_MPROTECT_EXEC | EVT_MEMFD_CREATE => QueueTier::Tier1,
        EVT_DUP_STDIO if !is_inet_socket_dup(raw) => QueueTier::Tier1,
        EVT_NET_CONNECT => QueueTier::Tier2,
        EVT_EXEC
        | EVT_EXIT
        | EVT_FORK
        | EVT_PTRACE
        | EVT_CHMOD_EXEC
        | EVT_OPEN_PERSISTENCE_WRITE
        | EVT_OPEN_SENSITIVE => QueueTier::Tier3,
        EVT_DUP_STDIO => QueueTier::Tier3,
        _ => QueueTier::Tier3,
    }
}

/// Result of attempting to enqueue one raw BPF event into `EbpfEventQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnqueueOutcome {
    Enqueued,
    ShedTier1,
    ShedTier2,
    DroppedHardCapTier3,
}

struct QueueInner {
    buf: VecDeque<RawBpfEvent>,
    closed: bool,
}

/// Single bounded FIFO event queue decoupling the non-blocking BPF ring-buffer callback from
/// the single sequential processing thread (`aegis-ebpf-proc`), preserving strict causal order
/// (`fork -> exec -> exit` and `connect -> dup2 -> exec`) across all tiers.
struct EbpfEventQueue {
    inner: Mutex<QueueInner>,
    condvar: Condvar,
    capacity: usize,
    tier1_watermark: usize,
    tier2_watermark: usize,
}

impl EbpfEventQueue {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let tier1_watermark = (cap * 3) / 4;
        let tier2_watermark = ((cap * 95) / 100).max(tier1_watermark).min(cap);
        Self {
            inner: Mutex::new(QueueInner {
                buf: VecDeque::with_capacity(cap.min(8192)),
                closed: false,
            }),
            condvar: Condvar::new(),
            capacity: cap,
            tier1_watermark,
            tier2_watermark,
        }
    }

    /// Cheap, non-blocking enqueue invoked directly by the BPF ring-buffer callback.
    fn enqueue(&self, raw: RawBpfEvent, state: &DaemonState) -> EnqueueOutcome {
        let tier = classify_event_tier(&raw);
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let len = inner.buf.len();
        if tier == QueueTier::Tier1 && len >= self.tier1_watermark {
            drop(inner);
            state.record_ebpf_userspace_drop(raw.kind, false);
            return EnqueueOutcome::ShedTier1;
        }
        if tier == QueueTier::Tier2 && len >= self.tier2_watermark {
            drop(inner);
            state.record_ebpf_userspace_drop(raw.kind, false);
            return EnqueueOutcome::ShedTier2;
        }
        if len >= self.capacity {
            drop(inner);
            state.record_ebpf_userspace_drop(raw.kind, true);
            return EnqueueOutcome::DroppedHardCapTier3;
        }

        inner.buf.push_back(raw);
        let new_len = inner.buf.len();
        let should_notify = new_len == 1;
        state.ebpf_queue_depth.store(new_len, Ordering::Relaxed);
        drop(inner);

        if should_notify {
            self.condvar.notify_one();
        }
        EnqueueOutcome::Enqueued
    }

    /// Pops up to `max_batch` events in strict FIFO order, waiting up to `wait_timeout` if empty.
    /// Returns `false` only once the queue is closed AND completely drained.
    fn pop_batch(
        &self,
        out: &mut Vec<RawBpfEvent>,
        max_batch: usize,
        wait_timeout: Duration,
        state: &DaemonState,
    ) -> bool {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if inner.buf.is_empty() && !inner.closed {
            let (guard, _) = match self.condvar.wait_timeout(inner, wait_timeout) {
                Ok(res) => res,
                Err(poisoned) => poisoned.into_inner(),
            };
            inner = guard;
        }

        let count = inner.buf.len().min(max_batch.max(1));
        for _ in 0..count {
            if let Some(ev) = inner.buf.pop_front() {
                out.push(ev);
            }
        }
        let remaining = inner.buf.len();
        state.ebpf_queue_depth.store(remaining, Ordering::Relaxed);
        !(inner.closed && remaining == 0)
    }

    /// Marks the queue closed so the processing thread drains remaining events and exits cleanly.
    fn close(&self) {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.closed = true;
        drop(inner);
        self.condvar.notify_all();
    }
}

/// Checks for new Tier-3 userspace queue hard-cap drops and records/updates the formal
/// `ebpf-userspace-queue-drop-spike` finding with the per-kind drop breakdown.
fn process_userspace_queue_drop_stats(
    state: &DaemonState,
    prev_tier3_drops: &mut u64,
) -> bool {
    let cur_tier3 = state.ebpf_userspace_tier3_dropped.load(Ordering::Relaxed);
    if cur_tier3 <= *prev_tier3_drops {
        return false;
    }

    let newly_dropped_t3 = cur_tier3 - *prev_tier3_drops;
    *prev_tier3_drops = cur_tier3;

    let total_dropped = state.ebpf_userspace_dropped_events.load(Ordering::Relaxed);
    let queue_cap = state.ebpf_queue_capacity.load(Ordering::Relaxed);
    let by_kind = state.snapshot_ebpf_userspace_dropped_by_kind();
    let breakdown = format_drop_breakdown(&by_kind);
    let breakdown_clause = if breakdown.is_empty() {
        String::new()
    } else {
        format!(" Per-kind drops: {}.", breakdown)
    };

    warn!(
        newly_dropped_tier3 = newly_dropped_t3,
        total_tier3_dropped = cur_tier3,
        total_userspace_dropped = total_dropped,
        queue_capacity = queue_cap,
        per_kind = %breakdown,
        "userspace eBPF FIFO hit hard cap and dropped Tier 3 events"
    );

    state.record_finding(FindingEntryDto {
        id: "ebpf-userspace-queue-drop-spike".to_string(),
        timestamp: Utc::now(),
        module: "ebpf_sensor".to_string(),
        severity: "HIGH".to_string(),
        title: "Userspace eBPF event queue hard-cap overflow (Tier 3 events dropped)".to_string(),
        description: format!(
            "The userspace single-FIFO eBPF event queue (capacity={}) hit its hard cap and dropped {} new Tier 3 event(s) ({} Tier 3 total, {} userspace queue drops total).{}",
            queue_cap, newly_dropped_t3, cur_tier3, total_dropped, breakdown_clause
        ),
        remediation: "Inspect sustained process/RPM activity with `aegisctl status` and increase `ebpf.event_queue_capacity` in /etc/aegis/config.toml if needed.".to_string(),
    });
    true
}

/// Sequential event processor thread (`aegis-ebpf-proc`) draining `EbpfEventQueue` in strict FIFO order.
fn run_ebpf_event_processor(
    queue: Arc<EbpfEventQueue>,
    state: Arc<DaemonState>,
    limiter: Arc<Mutex<SmartRateLimiter>>,
) {
    const MAX_BATCH: usize = 256;
    let mut batch = Vec::with_capacity(MAX_BATCH);
    let mut last_periodic_check = Instant::now();
    let mut prev_tier3_drops = 0u64;

    loop {
        batch.clear();
        let keep_running = queue.pop_batch(&mut batch, MAX_BATCH, Duration::from_millis(250), &state);

        if !batch.is_empty() {
            for raw in batch.drain(..) {
                handle_raw_bpf_event_with_flush(&raw, &state, &limiter, false);
            }
            state.flush_jsonl();
        }

        if last_periodic_check.elapsed() >= Duration::from_secs(2) {
            last_periodic_check = Instant::now();
            if let Ok(mut lim) = limiter.lock() {
                lim.flush_expired(&state);
            }
            process_userspace_queue_drop_stats(&state, &mut prev_tier3_drops);
            state.flush_jsonl();
        }

        if !keep_running {
            break;
        }
    }

    if let Ok(mut lim) = limiter.lock() {
        lim.flush_expired(&state);
    }
    process_userspace_queue_drop_stats(&state, &mut prev_tier3_drops);
    state.flush_jsonl();
}

fn format_socket_family(family: u16) -> &'static str {
    match family as i32 {
        libc::AF_INET => "AF_INET",
        libc::AF_INET6 => "AF_INET6",
        libc::AF_UNIX => "AF_UNIX",
        _ => "unknown",
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Clone)]
struct AggregatedBatch {
    comm: String,
    count: u64,
    first_seen: Instant,
}

const CONNECT_DEDUP_WINDOW: Duration = Duration::from_secs(60);
const CONNECT_DEDUP_MAX_ENTRIES: usize = 8192;
const IP_REP_DEDUP_WINDOW: Duration = Duration::from_secs(60);
const IP_REP_DEDUP_MAX_ENTRIES: usize = 8192;
const MAX_FLATPAK_APP_CACHE: usize = 1024;

/// Rate limiter that never drops high-signal events, deduplicates repetitive outbound
/// connects per `(exe, dest_ip, dest_port)` and IP-reputation alerts per `(exe, canonical_ip)`,
/// caches bounded verified Flatpak `app_id` lookups, and aggregates low-signal bursts.
struct SmartRateLimiter {
    buckets: HashMap<ProcessKey, TokenBucket>,
    aggregated: HashMap<(ProcessKey, u32), AggregatedBatch>,
    connect_dedup: HashMap<(String, String, u16), Instant>,
    ip_rep_dedup: HashMap<(String, String), Instant>,
    flatpak_app_cache: HashMap<ProcessKey, (Option<String>, Instant)>,
    anomaly_detector: ConnectAnomalyDetector,
    burst: f64,
    rate_per_sec: f64,
}

impl SmartRateLimiter {
    fn new(burst: u32, rate_per_sec: u32) -> Self {
        Self {
            buckets: HashMap::new(),
            aggregated: HashMap::new(),
            connect_dedup: HashMap::new(),
            ip_rep_dedup: HashMap::new(),
            flatpak_app_cache: HashMap::new(),
            anomaly_detector: ConnectAnomalyDetector::new(),
            burst: (burst.max(1)) as f64,
            rate_per_sec: (rate_per_sec.max(1)) as f64,
        }
    }

    /// Resolves and caches the verified Flatpak `app_id` for `(pid, start_time_ns)` with a hard
    /// cap of `MAX_FLATPAK_APP_CACHE` entries (evicting the oldest 10% when full).
    fn resolve_cached_flatpak_app_id<F>(&mut self, key: ProcessKey, resolver: F) -> Option<String>
    where
        F: FnOnce(u32) -> Option<String>,
    {
        let now = Instant::now();
        if let Some((cached, touched)) = self.flatpak_app_cache.get_mut(&key) {
            *touched = now;
            return cached.clone();
        }
        if self.flatpak_app_cache.len() >= MAX_FLATPAK_APP_CACHE {
            let remove_count = (MAX_FLATPAK_APP_CACHE / 10).max(1);
            let mut by_age: Vec<(ProcessKey, Instant)> = self
                .flatpak_app_cache
                .iter()
                .map(|(&k, (_, ts))| (k, *ts))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (old_k, _) in by_age.into_iter().take(remove_count) {
                self.flatpak_app_cache.remove(&old_k);
            }
        }
        let resolved = resolver(key.pid);
        self.flatpak_app_cache.insert(key, (resolved.clone(), now));
        resolved
    }

    /// Returns `true` if `(exe_key, canonical_ip)` has not triggered an IP reputation alert
    /// within `IP_REP_DEDUP_WINDOW`; returns `false` when deduplicated.
    fn check_ip_rep_dedup(&mut self, exe_key: &str, canonical_ip: &str) -> bool {
        let now = Instant::now();
        if self.ip_rep_dedup.len() > IP_REP_DEDUP_MAX_ENTRIES {
            self.ip_rep_dedup
                .retain(|_, seen| now.duration_since(*seen) < IP_REP_DEDUP_WINDOW);
            if self.ip_rep_dedup.len() > IP_REP_DEDUP_MAX_ENTRIES {
                self.ip_rep_dedup.clear();
            }
        }

        let key = (exe_key.to_string(), canonical_ip.to_string());
        if self
            .ip_rep_dedup
            .get(&key)
            .is_some_and(|&last_seen| now.duration_since(last_seen) < IP_REP_DEDUP_WINDOW)
        {
            return false;
        }
        self.ip_rep_dedup.insert(key, now);
        true
    }

    /// Returns `true` if this `(exe, dest_ip, dest_port)` tuple has not been seen within
    /// `CONNECT_DEDUP_WINDOW`; returns `false` when suppressed as a duplicate.
    fn check_connect_dedup(&mut self, exe_key: &str, dest_ip: &str, dest_port: u16) -> bool {
        let now = Instant::now();
        if self.connect_dedup.len() > CONNECT_DEDUP_MAX_ENTRIES {
            self.connect_dedup
                .retain(|_, seen| now.duration_since(*seen) < CONNECT_DEDUP_WINDOW);
            if self.connect_dedup.len() > CONNECT_DEDUP_MAX_ENTRIES {
                self.connect_dedup.clear();
            }
        }

        let key = (exe_key.to_string(), dest_ip.to_string(), dest_port);
        if self
            .connect_dedup
            .get(&key)
            .is_some_and(|&last_seen| now.duration_since(last_seen) < CONNECT_DEDUP_WINDOW)
        {
            return false;
        }
        self.connect_dedup.insert(key, now);
        true
    }

    fn check_low_signal(&mut self, key: ProcessKey, kind: u32, comm: &str) -> bool {
        let now = Instant::now();
        if self.buckets.len() > 8192 {
            self.buckets
            .retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(60));
        }

        let bucket = self.buckets.entry(key).or_insert(TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            let entry = self
            .aggregated
            .entry((key, kind))
            .or_insert_with(|| AggregatedBatch {
                comm: comm.to_string(),
                            count: 0,
                            first_seen: now,
            });
            entry.count = entry.count.saturating_add(1);
            false
        }
    }

    fn flush_for_process(&mut self, key: ProcessKey, state: &Arc<DaemonState>) {
        let keys_to_flush: Vec<(ProcessKey, u32)> = self
        .aggregated
        .keys()
        .filter(|(k, _)| *k == key)
        .copied()
        .collect();

        for k in keys_to_flush {
            if let Some(batch) = self.aggregated.remove(&k) {
                emit_aggregated_event(k.0, k.1, batch, state);
            }
        }
        self.buckets.remove(&key);
    }

    fn flush_expired(&mut self, state: &Arc<DaemonState>) {
        let now = Instant::now();
        let ready: Vec<(ProcessKey, u32)> = self
        .aggregated
        .iter()
        .filter(|(_, b)| now.duration_since(b.first_seen) >= Duration::from_secs(10))
        .map(|(k, _)| *k)
        .collect();

        for k in ready {
            if let Some(batch) = self.aggregated.remove(&k) {
                emit_aggregated_event(k.0, k.1, batch, state);
            }
        }
    }
}

fn emit_aggregated_event(
    key: ProcessKey,
    kind: u32,
    batch: AggregatedBatch,
    state: &Arc<DaemonState>,
) {
    state
    .aggregated_low_signal_count
    .fetch_add(batch.count, Ordering::Relaxed);
    let sensor_name = match kind {
        EVT_MPROTECT_EXEC => "sys_enter_mprotect",
        EVT_MMAP_EXEC => "sys_enter_mmap",
        EVT_CHMOD_EXEC => "sys_enter_chmod",
        EVT_NET_CONNECT => "security_socket_connect",
        EVT_DUP_STDIO => "sys_enter_dup2",
        _ => "low_signal_sensor",
    };

    state.publish_event(AegisEvent::new(
        EventSource::EbpfSensor,
        Severity::Low,
        Some(key.pid),
                                        Some(batch.comm.clone()),
                                        format!(
                                            "aggregated low-signal telemetry: {} (pid={}) triggered {} {} additional times",
                                                batch.comm, key.pid, sensor_name, batch.count
                                        ),
                                        serde_json::json!({
                                            "sensor": sensor_name,
                                            "aggregated": true,
                                            "suppressed_count": batch.count,
                                            "pid": key.pid,
                                            "start_time_ns": key.start_time_ns,
                                            "comm": batch.comm,
                                        }),
    ));
}

pub fn start_ebpf_monitor(state: Arc<DaemonState>, mut shutdown_rx: watch::Receiver<bool>) {
    let (enabled, cfg_btf_path, burst, rate, raw_ringbuf_bytes, raw_queue_cap) =
        match state.config.read() {
            Ok(c) => (
                c.ebpf.enabled,
                c.ebpf.btf_path.clone(),
                c.ebpf.per_pid_burst,
                c.ebpf.per_pid_rate_per_sec,
                c.ebpf.ringbuf_bytes,
                c.ebpf.event_queue_capacity,
            ),
            Err(_) => return,
        };

    let ringbuf_bytes = match validate_ebpf_ringbuf_bytes(raw_ringbuf_bytes) {
        Ok(valid) => valid,
        Err(reason) => {
            warn!(
                ringbuf_bytes = raw_ringbuf_bytes,
                reason = %reason,
                default_bytes = EBPF_RINGBUF_DEFAULT_BYTES,
                "invalid ebpf.ringbuf_bytes; falling back to default"
            );
            EBPF_RINGBUF_DEFAULT_BYTES
        }
    };
    state
        .ebpf_ringbuf_bytes
        .store(ringbuf_bytes, Ordering::Relaxed);

    let queue_capacity = match validate_ebpf_event_queue_capacity(raw_queue_cap) {
        Ok(valid) => valid,
        Err(reason) => {
            warn!(
                event_queue_capacity = raw_queue_cap,
                reason = %reason,
                default_capacity = EBPF_EVENT_QUEUE_DEFAULT_CAPACITY,
                "invalid ebpf.event_queue_capacity; falling back to default"
            );
            EBPF_EVENT_QUEUE_DEFAULT_CAPACITY
        }
    };
    state
        .ebpf_queue_capacity
        .store(queue_capacity, Ordering::Relaxed);

    state
    .ebpf_total_hooks
    .store(TOTAL_BPF_HOOKS, Ordering::SeqCst);

    if !enabled {
        state.set_ebpf_status("DISABLED (by config.toml)");
        info!("eBPF sensor suite is disabled in configuration");
        return;
    }

    let btf_path = env::var("AEGIS_BTF_PATH")
    .map(PathBuf::from)
    .unwrap_or(cfg_btf_path);

    if !btf_path.exists() {
        let msg = format!(
            "DEGRADED (0/{} hooks: BTF missing at {})",
                          TOTAL_BPF_HOOKS,
                          btf_path.display()
        );
        warn!(btf = %btf_path.display(), "kernel BTF file missing; eBPF sensors failing open in degraded mode");
        state.set_ebpf_status(msg);
        return;
    }

    std::thread::Builder::new()
    .name("aegis-ebpf".to_string())
    .spawn(move || {
        run_ebpf_worker(
            state,
            btf_path,
            burst,
            rate,
            ringbuf_bytes,
            queue_capacity,
            &mut shutdown_rx,
        );
    })
    .ok();
}

fn run_ebpf_worker(
    state: Arc<DaemonState>,
    btf_path: PathBuf,
    burst: u32,
    rate: u32,
    ringbuf_bytes: usize,
    queue_capacity: usize,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }

    let skel_builder = AegisSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();

    let mut open_skel = match skel_builder.open(&mut open_object) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!(
                "DEGRADED (0/{} hooks: open failed: {})",
                              TOTAL_BPF_HOOKS, err
            );
            warn!(error = %err, "failed to open BPF skeleton; failing open");
            state.set_ebpf_status(msg);
            return;
        }
    };

    if let Err(err) = open_skel
        .maps
        .events_rb
        .set_max_entries(ringbuf_bytes as u32)
    {
        let msg = format!(
            "DEGRADED (0/{} hooks: failed to set events_rb size to {} bytes: {})",
            TOTAL_BPF_HOOKS, ringbuf_bytes, err
        );
        warn!(
            error = %err,
            ringbuf_bytes,
            "failed to configure eBPF ring buffer size before load; failing open"
        );
        state.set_ebpf_status(msg);
        return;
    }

    let skel = match open_skel.load() {
        Ok(s) => s,
        Err(err) => {
            let msg = format!(
                "DEGRADED (0/{} hooks: verifier/load failed: {})",
                              TOTAL_BPF_HOOKS, err
            );
            warn!(error = %err, btf = %btf_path.display(), "failed to load BPF programs into kernel; failing open");
            state.set_ebpf_status(msg);
            return;
        }
    };
    state
        .ebpf_ringbuf_bytes
        .store(ringbuf_bytes, Ordering::Relaxed);
    info!(ringbuf_bytes, "loaded eBPF programs with configured ring buffer size");

    let self_pid = std::process::id();
    let one: u8 = 1;
    for pid in [1u32, 2u32, self_pid] {
        let _ = skel
        .maps
        .ignored_pids
        .update(&pid.to_ne_bytes(), &[one], MapFlags::ANY);
    }
    let mut last_scand_pid: Option<u32> = state.scanner.scand_pid();
    if let Some(spid) = last_scand_pid {
        let _ = skel
        .maps
        .ignored_pids
        .update(&spid.to_ne_bytes(), &[one], MapFlags::ANY);
    }

    let mut links: Vec<Link> = Vec::with_capacity(TOTAL_BPF_HOOKS);
    let mut failed_hooks: Vec<&'static str> = Vec::new();

    macro_rules! try_attach {
        ($prog:expr, $name:literal) => {
            match $prog.attach() {
                Ok(link) => {
                    links.push(link);
                    info!(hook = $name, "attached eBPF sensor hook");
                }
                Err(err) => {
                    warn!(hook = $name, error = %err, "failed to attach eBPF hook; continuing without it");
                    failed_hooks.push($name);
                }
            }
        };
    }

    try_attach!(skel.progs.handle_sched_process_fork, "tp_btf/sched_process_fork");
    try_attach!(skel.progs.handle_sched_process_exec, "tp_btf/sched_process_exec");
    try_attach!(skel.progs.handle_sched_process_exit, "tp_btf/sched_process_exit");
    try_attach!(skel.progs.handle_security_file_open, "fentry/security_file_open");
    try_attach!(skel.progs.handle_security_socket_connect, "fentry/security_socket_connect");
    try_attach!(skel.progs.handle_sys_enter_dup2, "tp/syscalls/sys_enter_dup2");
    try_attach!(skel.progs.handle_sys_enter_dup3, "tp/syscalls/sys_enter_dup3");
    try_attach!(skel.progs.handle_sys_enter_ptrace, "tp/syscalls/sys_enter_ptrace");
    try_attach!(skel.progs.handle_sys_enter_memfd_create, "tp/syscalls/sys_enter_memfd_create");
    try_attach!(skel.progs.handle_sys_enter_mprotect, "tp/syscalls/sys_enter_mprotect");
    try_attach!(skel.progs.handle_sys_enter_mmap, "tp/syscalls/sys_enter_mmap");
    try_attach!(skel.progs.handle_sys_enter_fchmodat, "tp/syscalls/sys_enter_fchmodat");
    try_attach!(skel.progs.handle_sys_enter_chmod, "tp/syscalls/sys_enter_chmod");

    let attached_count = links.len();
    state
    .ebpf_attached_hooks
    .store(attached_count, Ordering::SeqCst);

    if attached_count == TOTAL_BPF_HOOKS {
        state.set_ebpf_status(format!(
            "ACTIVE ({}/{} CO-RE hooks attached)",
                                      attached_count, TOTAL_BPF_HOOKS
        ));
    } else if attached_count > 0 {
        state.set_ebpf_status(format!(
            "DEGRADED ({}/{} hooks attached; failed: {})",
                                      attached_count,
                                      TOTAL_BPF_HOOKS,
                                      failed_hooks.join(", ")
        ));
    } else {
        state.set_ebpf_status(format!("DEGRADED (0/{} hooks attached)", TOTAL_BPF_HOOKS));
        return;
    }

    let queue = Arc::new(EbpfEventQueue::new(queue_capacity));
    let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(burst, rate)));

    let proc_queue = Arc::clone(&queue);
    let proc_state = Arc::clone(&state);
    let proc_limiter = Arc::clone(&limiter);
    let proc_handle = match std::thread::Builder::new()
        .name("aegis-ebpf-proc".to_string())
        .spawn(move || {
            run_ebpf_event_processor(proc_queue, proc_state, proc_limiter);
        }) {
        Ok(h) => h,
        Err(err) => {
            warn!(error = %err, "failed to spawn eBPF event processor thread");
            state.set_ebpf_status("DEGRADED (processor thread spawn failed)");
            return;
        }
    };

    let cb_state = Arc::clone(&state);
    let cb_queue = Arc::clone(&queue);

    let mut rb_builder = RingBufferBuilder::new();
    if let Err(err) = rb_builder.add(&skel.maps.events_rb, move |data: &[u8]| {
        if data.len() >= size_of::<RawBpfEvent>() {
            let raw = unsafe { *(data.as_ptr() as *const RawBpfEvent) };
            let _ = cb_queue.enqueue(raw, &cb_state);
        }
        0
    }) {
        warn!(error = %err, "failed to register eBPF ring buffer callback");
        state.set_ebpf_status("DEGRADED (ring buffer registration failed)");
        queue.close();
        let _ = proc_handle.join();
        return;
    }

    let ringbuf = match rb_builder.build() {
        Ok(rb) => rb,
        Err(err) => {
            warn!(error = %err, "failed to build eBPF ring buffer");
            state.set_ebpf_status("DEGRADED (ring buffer build failed)");
            queue.close();
            let _ = proc_handle.join();
            return;
        }
    };

    let mut last_periodic_check = Instant::now();
    let mut prev_drops = 0u64;
    let mut prev_drops_by_kind = [0u64; EBPF_EVENT_KIND_MAX];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let _ = ringbuf.poll(Duration::from_millis(200));

        if last_periodic_check.elapsed() >= Duration::from_secs(2) {
            last_periodic_check = Instant::now();

            let cur_scand = state.scanner.scand_pid();
            if cur_scand != last_scand_pid {
                if let Some(old_pid) = last_scand_pid {
                    let _ = skel.maps.ignored_pids.delete(&old_pid.to_ne_bytes());
                }
                if let Some(new_pid) = cur_scand {
                    let _ = skel
                    .maps
                    .ignored_pids
                    .update(&new_pid.to_ne_bytes(), &[one], MapFlags::ANY);
                }
                last_scand_pid = cur_scand;
            }

            let mut cur_drops_by_kind = [0u64; EBPF_EVENT_KIND_MAX];
            for (idx, slot) in cur_drops_by_kind.iter_mut().enumerate() {
                let kind_key = (idx as u32).to_ne_bytes();
                if let Ok(Some(bytes)) = skel
                    .maps
                    .drop_counts_by_kind
                    .lookup(&kind_key, MapFlags::ANY)
                {
                    if bytes.len() >= 8 {
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(&bytes[..8]);
                        *slot = u64::from_ne_bytes(arr);
                    }
                }
            }

            let zero_key = 0u32.to_ne_bytes();
            if let Ok(Some(bytes)) = skel.maps.stats_map.lookup(&zero_key, MapFlags::ANY) {
                if bytes.len() >= 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&bytes[..8]);
                    let drops = u64::from_ne_bytes(arr);
                    process_ringbuf_drop_stats(
                        &state,
                        drops,
                        &mut prev_drops,
                        &cur_drops_by_kind,
                        &mut prev_drops_by_kind,
                    );
                }
            }
        }
    }

    drop(links);
    queue.close();
    let _ = proc_handle.join();
    info!("eBPF sensor monitor stopped");
}

pub(crate) fn format_drop_breakdown(by_kind: &BTreeMap<String, u64>) -> String {
    let mut items: Vec<(&str, u64)> = by_kind
        .iter()
        .filter(|(_, &cnt)| cnt > 0)
        .map(|(name, &cnt)| (name.as_str(), cnt))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    items
        .into_iter()
        .map(|(name, cnt)| format!("{}={}", name, cnt))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Syncs kernel ring-buffer drop counters (total and per-event-kind) into `DaemonState`
/// and records an updated `ebpf-ringbuf-drop-spike` finding whenever `drops > *prev_drops`.
pub(crate) fn process_ringbuf_drop_stats(
    state: &DaemonState,
    drops: u64,
    prev_drops: &mut u64,
    cur_by_kind: &[u64; EBPF_EVENT_KIND_MAX],
    prev_by_kind: &mut [u64; EBPF_EVENT_KIND_MAX],
) -> bool {
    state.ebpf_dropped_events.store(drops, Ordering::Relaxed);
    state.set_ebpf_dropped_by_kind(cur_by_kind);

    if drops <= *prev_drops {
        return false;
    }

    let newly_dropped = drops - *prev_drops;
    let mut spike_by_kind = BTreeMap::new();
    let mut total_by_kind = BTreeMap::new();
    for idx in 0..EBPF_EVENT_KIND_MAX {
        let cur = cur_by_kind[idx];
        let prev = prev_by_kind[idx];
        if cur > 0 {
            total_by_kind.insert(ebpf_event_kind_name(idx as u32), cur);
        }
        let delta = cur.saturating_sub(prev);
        if delta > 0 {
            spike_by_kind.insert(ebpf_event_kind_name(idx as u32), delta);
        }
    }

    *prev_drops = drops;
    *prev_by_kind = *cur_by_kind;

    let spike_str = format_drop_breakdown(&spike_by_kind);
    let total_str = format_drop_breakdown(&total_by_kind);
    let breakdown_clause = if !spike_str.is_empty() && newly_dropped < drops && !total_str.is_empty()
    {
        format!(
            " Spike breakdown: {}; total breakdown: {}.",
            spike_str, total_str
        )
    } else if !spike_str.is_empty() {
        format!(" Breakdown: {}.", spike_str)
    } else if !total_str.is_empty() {
        format!(" Total breakdown: {}.", total_str)
    } else {
        String::new()
    };

    warn!(
        dropped_total = drops,
        newly_dropped,
        breakdown = %total_str,
        "eBPF ring buffer drop spike detected; recording finding"
    );
    state.record_finding(FindingEntryDto {
        id: "ebpf-ringbuf-drop-spike".to_string(),
        timestamp: Utc::now(),
        module: "ebpf_sensor".to_string(),
        severity: "high".to_string(),
        title: "eBPF Kernel Ring Buffer Event Drop Spike".to_string(),
        description: format!(
            "The eBPF sensor ring buffer dropped {} events ({} total since daemon start) due to an extreme syscall burst.{}",
            newly_dropped, drops, breakdown_clause
        ),
        remediation: "Inspect active processes for fork/syscall floods or increase ebpf.ringbuf_bytes in /etc/aegis/config.toml.".to_string(),
    });
    true
}

fn sanitize_bpf_cstr(bytes: &[u8]) -> String {
    let nul_pos = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let lossy = String::from_utf8_lossy(&bytes[..nul_pos]);
    lossy
    .chars()
    .filter(|&c| !c.is_control())
    .take(256)
    .collect()
}

/// Returns `true` when `path` is a procfs self-exe symlink alias (`/proc/self/exe`,
/// `/proc/thread-self/exe`, or `/proc/<digits>/exe`) commonly passed to `execve()` by
/// Chromium/Electron apps when spawning helper/zygote/network child processes.
pub(crate) fn is_proc_exe_self_alias(path: &str) -> bool {
    if path == "/proc/self/exe" || path == "/proc/thread-self/exe" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/proc/") {
        if let Some(pid_part) = rest.strip_suffix("/exe") {
            return !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn resolve_exec_path_with_reader<F>(
    pid: u32,
    raw_bprm_path: &str,
    aux_dname: &str,
    parent_exe_fallback: Option<&str>,
    read_proc_exe: F,
) -> String
where
    F: FnOnce(u32) -> Option<String>,
{
    if aux_dname.starts_with("memfd:") {
        return format!("/memfd:{}", aux_dname.trim_start_matches("memfd:"));
    }
    let is_self_alias = is_proc_exe_self_alias(raw_bprm_path);
    if raw_bprm_path.starts_with('/')
        && !raw_bprm_path.starts_with("/dev/fd/")
        && !raw_bprm_path.starts_with("/proc/self/fd/")
        && !raw_bprm_path.starts_with("/proc/thread-self/fd/")
        && !is_self_alias
    {
        return raw_bprm_path.to_string();
    }
    if let Some(exe) = read_proc_exe(pid) {
        if !exe.is_empty() {
            return exe;
        }
    }
    if is_self_alias {
        if let Some(parent_exe) = parent_exe_fallback {
            let trimmed = parent_exe.trim();
            if !trimmed.is_empty()
                && !trimmed.ends_with(" (deleted)")
                && !is_proc_exe_self_alias(trimmed)
            {
                return trimmed.to_string();
            }
        }
    }
    if !raw_bprm_path.is_empty() {
        raw_bprm_path.to_string()
    } else {
        aux_dname.to_string()
    }
}

fn resolve_exec_path(
    pid: u32,
    raw_bprm_path: &str,
    aux_dname: &str,
    parent_exe_fallback: Option<&str>,
) -> String {
    resolve_exec_path_with_reader(pid, raw_bprm_path, aux_dname, parent_exe_fallback, |p| {
        fs::read_link(format!("/proc/{}/exe", p))
            .ok()
            .map(|pb| pb.to_string_lossy().to_string())
    })
}

fn format_ip_addr(family: u16, bytes: &[u8; 16]) -> String {
    match family as i32 {
        libc::AF_INET => {
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            ip.to_string()
        }
        libc::AF_INET6 => {
            let ip = Ipv6Addr::from(*bytes);
            ip.to_string()
        }
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
fn handle_raw_bpf_event(
    raw: &RawBpfEvent,
    state: &Arc<DaemonState>,
    limiter_mutex: &Arc<Mutex<SmartRateLimiter>>,
) {
    handle_raw_bpf_event_with_flush(raw, state, limiter_mutex, true);
}

fn handle_raw_bpf_event_with_flush(
    raw: &RawBpfEvent,
    state: &Arc<DaemonState>,
    limiter_mutex: &Arc<Mutex<SmartRateLimiter>>,
    flush_jsonl: bool,
) {
    let pid = raw.tgid;
    let comm = sanitize_bpf_cstr(&raw.comm);
    let parent_comm = sanitize_bpf_cstr(&raw.parent_comm);
    let raw_path = sanitize_bpf_cstr(&raw.path);
    let aux_dname = sanitize_bpf_cstr(&raw.aux_str);

    if comm == "aegisd" || comm == "aegis-scand" || Some(pid) == state.scanner.scand_pid() {
        return;
    }

    let proc_key = ProcessKey {
        pid,
        start_time_ns: raw.start_time_ns,
    };
    let parent_key = if raw.ppid > 0 {
        Some(ProcessKey {
            pid: raw.ppid,
            start_time_ns: raw.parent_start_time_ns,
        })
    } else {
        None
    };

    // Handle process tree lifecycle events first
    match raw.kind {
        EVT_FORK => {
            if let Ok(mut tree) = state.proc_tree.lock() {
                tree.upsert_process(proc_key, parent_key, raw.uid, raw.gid, &comm, None);
            }
            return;
        }
        EVT_EXIT => {
            // Only remove the process when the thread-group leader exits (`pid == tgid`);
            // individual worker thread exits must never evict the running process.
            if raw.pid != raw.tgid {
                return;
            }
            if let Ok(mut tree) = state.proc_tree.lock() {
                tree.remove_exited(proc_key);
            }
            state.on_process_exited(proc_key);
            if let Ok(mut lim) = limiter_mutex.lock() {
                lim.flush_for_process(proc_key, state);
            }
            return;
        }
        _ => {}
    }

    let parent_exe_fallback = if raw.kind == EVT_EXEC && is_proc_exe_self_alias(&raw_path) {
        parent_key.and_then(|pk| {
            state.proc_tree.lock().ok().and_then(|tree| {
                let node = tree
                    .get_node(pk)
                    .or_else(|| tree.latest_key_for_pid(pk.pid).and_then(|k| tree.get_node(k)))?;
                if !node.identity.exe_deleted && !node.identity.exe_path.is_empty() {
                    Some(node.identity.exe_path.clone())
                } else {
                    None
                }
            })
        })
    } else {
        None
    };

    let exec_resolved_path = if raw.kind == EVT_EXEC {
        Some(resolve_exec_path(
            pid,
            &raw_path,
            &aux_dname,
            parent_exe_fallback.as_deref(),
        ))
    } else {
        None
    };

// Update userspace process tree and resolve binary identity + full ancestor chain
    let (exe_identity, full_lineage, suspicious_lineage) =
        if let Ok(mut tree) = state.proc_tree.lock() {
            let ident = tree.upsert_process(
                proc_key,
                parent_key,
                raw.uid,
                raw.gid,
                &comm,
                exec_resolved_path.as_deref(),
            );
            if raw.kind == EVT_NET_CONNECT {
                tree.mark_net_connect(proc_key);
            }
            let lin = tree.resolve_full_lineage(proc_key);
            let susp = tree.has_suspicious_lineage_for(proc_key, &lin);
            (ident, lin, susp)
        } else {
            (
                crate::proc_tree::ExeIdentity::default(),
                Vec::new(),
                false,
            )
        };

    // Non-socket or non-INET (e.g. AF_UNIX journal/D-Bus/Wayland/systemd stdio) dup2/dup3
    // onto stdio must never create an alert; count it only in the aggregated low-signal counter.
    let fd_is_inet_socket = is_inet_socket_dup(raw);
    if raw.kind == EVT_DUP_STDIO && !fd_is_inet_socket {
        state
            .aggregated_low_signal_count
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let verified_flatpak_app_id: Option<String> = if exe_identity.other_mount_ns
        && !exe_identity.exe_deleted
        && !exe_identity.host_inode_matches
        && matches!(
            raw.kind,
            EVT_NET_CONNECT | EVT_MPROTECT_EXEC | EVT_MMAP_EXEC
        ) {
        limiter_mutex.lock().ok().and_then(|mut lim| {
            lim.resolve_cached_flatpak_app_id(proc_key, |p| {
                crate::proc_tree::resolve_flatpak_instance(p).map(|id| id.app_id)
            })
        })
    } else {
        None
    };

    // Evaluate offline IP reputation BEFORE both `check_connect_dedup` and `check_low_signal`
    // so noisy processes cannot evade IP-reputation alerting/blocking by exhausting buckets.
    // Then deduplicate repetitive outbound connects per (exe, dest_ip, dest_port) before
    // applying the per-PID low-signal rate limiter so browsers cannot flood telemetry.
    let connect_dest_ip = if raw.kind == EVT_NET_CONNECT {
        let dest_ip = format_ip_addr(raw.net_family, &raw.net_addr);
        let exe_key = if !exe_identity.exe_path.is_empty() {
            exe_identity.exe_path.clone()
        } else {
            format!("pid:{}", pid)
        };

        let (ip_rep_enabled, auto_block, block_timeout_secs, dry_run, anomaly_settings) = state
            .config
            .read()
            .map(|c| {
                (
                    c.network.ip_reputation_enabled,
                    c.network.ip_reputation_auto_block,
                    c.network.ip_reputation_block_timeout_secs,
                    c.general.is_dry_run(),
                    ConnectAnomalySettings::from(&c.network),
                )
            })
            .unwrap_or_else(|_| {
                (
                    true,
                    true,
                    3_600,
                    true,
                    ConnectAnomalySettings::from(&aegis_common::config::NetworkConfig::default()),
                )
            });

        if ip_rep_enabled {
            let ip_rep = state.ip_reputation_snapshot();
            if let Some(hit) = ip_rep.match_ip_str(&dest_ip) {
                let canon_ip = hit.canonical_ip.to_string();
                let should_emit = limiter_mutex
                    .lock()
                    .map(|mut lim| lim.check_ip_rep_dedup(&exe_key, &canon_ip))
                    .unwrap_or(true);
                if should_emit {
                    let action = if dry_run {
                        "would_block_ip"
                    } else if auto_block {
                        "blocked_ip"
                    } else {
                        "alert_only"
                    };
                    let prefix = if dry_run { "[dry-run] " } else { "" };
                    let summary = format!(
                        "{}IP reputation match ({}): {} (pid={}) -> {}:{} ({})",
                        prefix, hit.matched_feed, comm, pid, canon_ip, raw.net_port, action
                    );
                    state.publish_event(AegisEvent::new(
                        EventSource::NetworkDefense,
                        Severity::High,
                        Some(pid),
                        Some(comm.clone()),
                        summary,
                        serde_json::json!({
                            "action": action,
                            "rule_id": format!("ip_reputation:{}", hit.matched_feed),
                            "pid": pid,
                            "exe_path": exe_identity.exe_path,
                            "comm": comm,
                            "dest_ip": canon_ip,
                            "dest_port": raw.net_port,
                            "matched_feed": hit.matched_feed,
                            "matched_cidr": hit.matched_cidr,
                            "dry_run": dry_run,
                            "schema": "aegisd_stage6b_ip_reputation_v1",
                        }),
                    ));

                    if !dry_run && auto_block {
                        let reason = format!(
                            "ip reputation match ({}: {}) by {} (pid={})",
                            hit.matched_feed, hit.matched_cidr, exe_key, pid
                        );
                        state.enqueue_ip_block(canon_ip, block_timeout_secs, reason);
                    }
                }
            }
        }

        // Stage 6c userspace connect-pattern anomalies (C2 beaconing + port-scan / host-sweep),
        // evaluated BEFORE check_connect_dedup & check_low_signal; strictly alert-only.
        if anomaly_settings.enabled {
            if let Ok(parsed_ip) = dest_ip.parse::<std::net::IpAddr>() {
                let ts_ms = if raw.ts_ns > 0 {
                    raw.ts_ns / 1_000_000
                } else {
                    state.started_at.elapsed().as_millis() as u64
                };
                let allowlist = state.allowlist_snapshot();
                let obs = ConnectObservation {
                    exe_key: &exe_key,
                    exe_identity: &exe_identity,
                    flatpak_app_id: verified_flatpak_app_id.as_deref(),
                    dest_ip: parsed_ip,
                    dest_port: raw.net_port,
                    ts_ms,
                };
                let anomaly_hits = limiter_mutex
                    .lock()
                    .map(|mut lim| {
                        lim.anomaly_detector
                            .observe_connect(&obs, &anomaly_settings, &allowlist)
                    })
                    .unwrap_or_default();
                for hit in anomaly_hits {
                    state.publish_connect_anomaly(
                        pid,
                        &comm,
                        &exe_identity.exe_path,
                        &hit,
                        dry_run,
                    );
                }
            }
        }

        if let Ok(mut lim) = limiter_mutex.lock() {
            if !lim.check_connect_dedup(&exe_key, &dest_ip, raw.net_port) {
                state
                    .aggregated_low_signal_count
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        Some(dest_ip)
    } else {
        None
    };

    // High-signal classification: NEVER drop ptrace, memfd_create, sensitive_open,
    // persistence_write, execve, or AF_INET/AF_INET6 socket dup2 onto stdio. Outbound connects
    // are always rate-limited and deduplicated regardless of lineage.
    let is_high_signal = matches!(
        raw.kind,
        EVT_EXEC
        | EVT_OPEN_SENSITIVE
        | EVT_OPEN_PERSISTENCE_WRITE
        | EVT_PTRACE
        | EVT_MEMFD_CREATE
    ) || (raw.kind == EVT_DUP_STDIO && fd_is_inet_socket);

    if !is_high_signal {
        if let Ok(mut lim) = limiter_mutex.lock() {
            if !lim.check_low_signal(proc_key, raw.kind, &comm) {
                return;
            }
        }
    }

    let (severity, summary, details) = match raw.kind {
        EVT_EXEC => {
            let path = exec_resolved_path.unwrap_or(raw_path);
            let sev = if path.starts_with("/tmp/")
            || path.starts_with("/dev/shm/")
            || path.starts_with("/var/tmp/")
            || path.starts_with("/memfd:")
            {
                Severity::Medium
            } else {
                Severity::Info
            };
            (
                sev,
             format!(
                 "execve: {} (pid={}, ppid={} {}) -> {}",
                     comm, pid, raw.ppid, parent_comm, path
             ),
             serde_json::json!({
                 "sensor": "sched_process_exec",
                 "pid": pid,
                 "start_time_ns": raw.start_time_ns,
                 "ppid": raw.ppid,
                 "parent_start_time_ns": raw.parent_start_time_ns,
                 "uid": raw.uid,
                 "gid": raw.gid,
                 "comm": comm,
                 "parent_comm": parent_comm,
                 "path": path,
                 "bprm_dentry": aux_dname,
                 "lineage": full_lineage,
             }),
            )
        }

        EVT_OPEN_SENSITIVE => (
            Severity::Info,
            format!(
                "sensitive file open: {} (pid={}, uid={}) accessed {}",
                    comm, pid, raw.uid, raw_path
            ),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "sensitive_read",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "path": raw_path,
                "f_mode": raw.flags_or_mode,
                "f_flags": raw.aux_value,
                "lineage": full_lineage,
            }),
        ),

        EVT_OPEN_PERSISTENCE_WRITE => (
            Severity::Info,
            format!(
                "persistence write open: {} (pid={}, uid={}) opened {} with FMODE_WRITE",
                    comm, pid, raw.uid, raw_path
            ),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "persistence_write",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "path": raw_path,
                "f_mode": raw.flags_or_mode,
                "f_flags": raw.aux_value,
                "lineage": full_lineage,
            }),
        ),

        EVT_NET_CONNECT => {
            let dest_ip = connect_dest_ip.unwrap_or_else(|| format_ip_addr(raw.net_family, &raw.net_addr));
            (
                Severity::Info,
             format!(
                 "net connect: {} (pid={}, uid={}) -> {}:{}",
                     comm, pid, raw.uid, dest_ip, raw.net_port
             ),
             serde_json::json!({
                 "sensor": "security_socket_connect",
                 "pid": pid,
                 "start_time_ns": raw.start_time_ns,
                 "ppid": raw.ppid,
                 "parent_start_time_ns": raw.parent_start_time_ns,
                 "uid": raw.uid,
                 "comm": comm,
                 "parent_comm": parent_comm,
                 "family": if raw.net_family as i32 == libc::AF_INET6 { "AF_INET6" } else { "AF_INET" },
                 "dest_ip": dest_ip,
                 "dest_port": raw.net_port,
                 "suspicious_lineage": suspicious_lineage,
                 "lineage": full_lineage,
             }),
            )
        }

        EVT_DUP_STDIO => (
            Severity::High,
            format!(
                "dup2 {} socket stdio redirect: {} (pid={}) redirected socket fd {} -> stdio fd {}",
                    format_socket_family(raw.fd_socket_family),
                    comm, pid, raw.target_pid, raw.flags_or_mode
            ),
            serde_json::json!({
                "sensor": "sys_enter_dup2",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "oldfd": raw.target_pid,
                "newfd": raw.flags_or_mode,
                "fd_is_socket": fd_is_inet_socket,
                "fd_socket_family": format_socket_family(raw.fd_socket_family),
                "fd_socket_family_num": raw.fd_socket_family,
                "suspicious_lineage": suspicious_lineage,
                "lineage": full_lineage,
            }),
        ),

        EVT_PTRACE => {
            let same_flatpak_instance =
                crate::proc_tree::are_same_flatpak_instance(pid, raw.target_pid);
            (
                Severity::Medium,
                format!(
                    "ptrace: {} (pid={}) called ptrace(req={}, target_pid={})",
                    comm, pid, raw.flags_or_mode, raw.target_pid
                ),
                serde_json::json!({
                    "sensor": "sys_enter_ptrace",
                    "pid": pid,
                    "start_time_ns": raw.start_time_ns,
                    "ppid": raw.ppid,
                    "parent_start_time_ns": raw.parent_start_time_ns,
                    "uid": raw.uid,
                    "comm": comm,
                    "parent_comm": parent_comm,
                    "request": raw.flags_or_mode,
                    "target_pid": raw.target_pid,
                    "ptrace_same_flatpak_instance": same_flatpak_instance,
                    "lineage": full_lineage,
                }),
            )
        }

        EVT_MEMFD_CREATE => (
            Severity::Info,
            format!(
                "memfd_create: {} (pid={}) created anonymous memfd '{}'",
                    comm, pid, raw_path
            ),
            serde_json::json!({
                "sensor": "sys_enter_memfd_create",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "memfd_name": raw_path,
                "flags": raw.flags_or_mode,
                "lineage": full_lineage,
            }),
        ),

        EVT_MPROTECT_EXEC => (
            Severity::Medium,
            format!(
                "mprotect PROT_EXEC: {} (pid={}) marked {} bytes executable (prot=0x{:x})",
                    comm, pid, raw.aux_value, raw.flags_or_mode
            ),
            serde_json::json!({
                "sensor": "sys_enter_mprotect",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "len_bytes": raw.aux_value,
                "prot": raw.flags_or_mode,
                "lineage": full_lineage,
            }),
        ),

        EVT_MMAP_EXEC => (
            Severity::Medium,
            format!(
                "mmap RWX: {} (pid={}) allocated {} bytes with PROT_WRITE|PROT_EXEC",
                    comm, pid, raw.aux_value
            ),
            serde_json::json!({
                "sensor": "sys_enter_mmap",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "len_bytes": raw.aux_value,
                "prot": raw.flags_or_mode,
                "mmap_flags": raw.target_pid,
                "lineage": full_lineage,
            }),
        ),

        EVT_CHMOD_EXEC => (
            Severity::Medium,
            format!(
                "chmod +x: {} (pid={}) set executable mode 0{:o} on {}",
                    comm, pid, raw.flags_or_mode, raw_path
            ),
            serde_json::json!({
                "sensor": "sys_enter_chmod",
                "pid": pid,
                "start_time_ns": raw.start_time_ns,
                "ppid": raw.ppid,
                "parent_start_time_ns": raw.parent_start_time_ns,
                "uid": raw.uid,
                "comm": comm,
                "parent_comm": parent_comm,
                "path": raw_path,
                "mode": raw.flags_or_mode,
                "lineage": full_lineage,
            }),
        ),

        _ => return,
    };
    let mut enriched_details = details;
    if let Some(obj) = enriched_details.as_object_mut() {
        let effective_exe = if !exe_identity.exe_path.is_empty() {
            exe_identity.exe_path.clone()
        } else {
            obj.get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        obj.insert("exe_path".to_string(), serde_json::json!(effective_exe));
        obj.insert(
            "exe_deleted".to_string(),
            serde_json::json!(exe_identity.exe_deleted),
        );
        obj.insert(
            "other_mount_ns".to_string(),
            serde_json::json!(exe_identity.other_mount_ns),
        );
        obj.insert(
            "host_inode_matches".to_string(),
            serde_json::json!(exe_identity.host_inode_matches),
        );
        obj.insert(
            "exe_sha256".to_string(),
            serde_json::json!(exe_identity.sha256),
        );
        obj.insert(
            "rpm_package".to_string(),
            serde_json::json!(exe_identity.rpm_package),
        );
        obj.insert(
            "rpm_verified".to_string(),
            serde_json::json!(exe_identity.rpm_verified),
        );
        if let Some(ref app_id) = verified_flatpak_app_id {
            obj.insert("flatpak_app_id".to_string(), serde_json::json!(app_id));
        }
    }
    let ev = AegisEvent::new(
        EventSource::EbpfSensor,
        severity,
        Some(pid),
        Some(comm),
        summary,
        enriched_details,
    );
    if flush_jsonl {
        state.publish_event(ev);
    } else {
        state.publish_event_buffered(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::proc_tree::ProcessTreeView;
    use aegis_common::config::AegisConfig;
    use std::sync::Mutex;
    use uuid::Uuid;

    fn make_ebpf_test_state() -> (Arc<DaemonState>, PathBuf) {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-ebpf-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

        let mut cfg = AegisConfig::default();
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = tmp_dir.join("rules.d");

        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        (state, tmp_dir)
    }

    fn make_raw_event(kind: u32, pid: u32, start_time_ns: u64, comm: &str) -> RawBpfEvent {
        let mut raw = RawBpfEvent {
            ts_ns: 1_000_000,
            start_time_ns,
            parent_start_time_ns: 100_000,
            kind,
            pid,
            tgid: pid,
            ppid: 3000,
            uid: 1000,
            gid: 1000,
            target_pid: 0,
            flags_or_mode: 0,
            aux_value: 0,
            net_family: 0,
            net_port: 0,
            net_addr: [0u8; 16],
            comm: [0u8; 16],
            parent_comm: [0u8; 16],
            aux_str: [0u8; 64],
            path: [0u8; 256],
            fd_is_socket: 0,
            _pad: 0,
            fd_socket_family: 0,
        };
        let bytes = comm.as_bytes();
        let n = bytes.len().min(raw.comm.len() - 1);
        raw.comm[..n].copy_from_slice(&bytes[..n]);
        raw
    }

    #[test]
    fn test_raw_bpf_event_layout_size() {
        assert_eq!(size_of::<RawBpfEvent>(), 440);
        assert_eq!(std::mem::offset_of!(RawBpfEvent, fd_is_socket), 436);
        assert_eq!(std::mem::offset_of!(RawBpfEvent, fd_socket_family), 438);
    }

    #[test]
    fn test_non_socket_dup2_creates_no_alert_and_increments_aggregated_counter() {
        let (state, tmp_dir) = make_ebpf_test_state();
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(10, 10)));

        // Simulate `exec 3>&1`: oldfd=3 (pipe/file, NOT a socket), newfd=1
        let mut raw = make_raw_event(EVT_DUP_STDIO, 8101, 500_000, "bash");
        raw.target_pid = 3;
        raw.flags_or_mode = 1;
        raw.fd_is_socket = 0;

        handle_raw_bpf_event(&raw, &state, &limiter);

        assert_eq!(
            state.aggregated_low_signal_count.load(Ordering::Relaxed),
            1,
            "non-socket dup2 onto stdio must increment aggregated_low_signal_count"
        );
        assert!(
            state.recent_events.lock().expect("lock recent").is_empty(),
            "non-socket dup2 onto stdio must not publish an alert/event"
        );
        assert!(
            state
                .db
                .lock()
                .expect("lock db")
                .list_events(50)
                .expect("list events")
                .is_empty(),
            "non-socket dup2 onto stdio must not write an alert to SQLite"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_socket_dup2_is_high_signal_undroppable_and_sets_fd_is_socket() {
        let (state, tmp_dir) = make_ebpf_test_state();
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(1, 1)));

        // Exhaust the low-signal token bucket for pid 8102 so non-high-signal events would be dropped
        let proc_key = ProcessKey {
            pid: 8102,
            start_time_ns: 900_000,
        };
        {
            let mut lim = limiter.lock().expect("lock limiter");
            assert!(lim.check_low_signal(proc_key, EVT_MPROTECT_EXEC, "python3"));
            assert!(!lim.check_low_signal(proc_key, EVT_MPROTECT_EXEC, "python3"));
        }

        // AF_INET socket dup2 onto stdin (oldfd=4, newfd=0, fd_is_socket=1, AF_INET) must NEVER be dropped
        let mut raw = make_raw_event(EVT_DUP_STDIO, 8102, 900_000, "python3");
        raw.target_pid = 4;
        raw.flags_or_mode = 0;
        raw.fd_is_socket = 1;
        raw.fd_socket_family = libc::AF_INET as u16;

        handle_raw_bpf_event(&raw, &state, &limiter);

        assert_eq!(
            state.aggregated_low_signal_count.load(Ordering::Relaxed),
            0,
            "socket dup2 must not be routed to non-socket low-signal suppression"
        );
        let recent = state.recent_events.lock().expect("lock recent");
        let dup_ev = recent
            .iter()
            .find(|e| e.details.get("sensor").and_then(|v| v.as_str()) == Some("sys_enter_dup2"))
            .expect("socket dup2 must be published even when low-signal bucket is exhausted");
        assert_eq!(
            dup_ev.details.get("fd_is_socket").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            dup_ev.details.get("oldfd").and_then(|v| v.as_u64()),
            Some(4)
        );
        assert_eq!(
            dup_ev.details.get("newfd").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            dup_ev.severity,
            Severity::High,
            "socket dup2 onto stdio is a sensor-established combination and may be High"
        );
        assert!(
            state
                .db
                .lock()
                .expect("lock db")
                .list_events(50)
                .expect("list events")
                .is_empty(),
            "raw eBPF sensor events must never be written to the SQLite events table"
        );

        drop(recent);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_sensor_connect_and_sensitive_open_are_info_deduped_and_never_in_sqlite() {
        let (state, tmp_dir) = make_ebpf_test_state();
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(2, 1)));

        // 1. Outbound connect: Info severity, in RAM + JSONL, NEVER in SQLite
        let mut conn_raw = make_raw_event(EVT_NET_CONNECT, 8201, 700_000, "firefox");
        conn_raw.net_family = libc::AF_INET as u16;
        conn_raw.net_port = 443;
        conn_raw.net_addr[0..4].copy_from_slice(&[198, 51, 100, 20]);

        handle_raw_bpf_event(&conn_raw, &state, &limiter);

        // 2. Repeated identical (exe, dest_ip, dest_port) connects are deduplicated
        for _ in 0..5 {
            handle_raw_bpf_event(&conn_raw, &state, &limiter);
        }
        assert_eq!(
            state.aggregated_low_signal_count.load(Ordering::Relaxed),
            5,
            "5 duplicate connects to the same (exe, ip, port) must be deduplicated"
        );

        // 3. Distinct destinations from the same process are bounded by SmartRateLimiter (burst=2)
        for octet in 21u8..30u8 {
            let mut distinct = conn_raw;
            distinct.net_addr[3] = octet;
            handle_raw_bpf_event(&distinct, &state, &limiter);
        }

        // 4. Sensitive file open (/etc/shadow) by itself is Info telemetry, NEVER High or in SQLite
        let mut shadow_raw = make_raw_event(EVT_OPEN_SENSITIVE, 8202, 700_100, "cat");
        let path_bytes = b"/etc/shadow";
        shadow_raw.path[..path_bytes.len()].copy_from_slice(path_bytes);
        handle_raw_bpf_event(&shadow_raw, &state, &limiter);

        let recent = state.recent_events.lock().expect("lock recent");
        let connect_events: Vec<&AegisEvent> = recent
            .iter()
            .filter(|e| {
                e.details.get("sensor").and_then(|v| v.as_str()) == Some("security_socket_connect")
            })
            .collect();
        assert_eq!(
            connect_events.len(),
            2,
            "burst=2 rate limit + dedup must cap connect telemetry to 2 events, got {}",
            connect_events.len()
        );
        for ev in &connect_events {
            assert_eq!(
                ev.severity,
                Severity::Info,
                "outbound connect by itself must be Info telemetry, never High"
            );
        }

        let shadow_ev = recent
            .iter()
            .find(|e| e.details.get("path").and_then(|v| v.as_str()) == Some("/etc/shadow"))
            .expect("sensitive open telemetry must be recorded in memory buffer");
        assert_eq!(
            shadow_ev.severity,
            Severity::Info,
            "opening /etc/shadow by itself must be Info telemetry, never High"
        );
        drop(recent);

        // Verify SQLite events table has ZERO rows for raw sensor connect & /etc/shadow open
        let db = state.db.lock().expect("lock db");
        assert!(
            db.list_events(50).expect("list sqlite events").is_empty(),
            "raw sensor connect and sensitive open must produce zero SQLite rows"
        );

        // Verify events.jsonl DID capture the telemetry for `aegisctl events`
        let jsonl = db
            .read_recent_jsonl_events(50)
            .expect("read events.jsonl");
        assert!(
            jsonl
                .iter()
                .any(|e| e.details.get("sensor").and_then(|v| v.as_str())
                    == Some("security_socket_connect")),
            "sensor connect telemetry must be written to events.jsonl"
        );
        drop(db);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ebpf_exit_removes_node_while_thread_exit_preserves_process() {
        let (state, tmp_dir) = make_ebpf_test_state();
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(10, 10)));

        let proc_key = ProcessKey {
            pid: 8401,
            start_time_ns: 777_000_000,
        };

        // Fork inserts the process into the tree
        let fork_ev = make_raw_event(EVT_FORK, 8401, 777_000_000, "worker_app");
        handle_raw_bpf_event(&fork_ev, &state, &limiter);
        assert!(
            state
                .proc_tree
                .lock()
                .expect("lock tree")
                .get_node(proc_key)
                .is_some(),
            "EVT_FORK must insert process node"
        );

        // Worker thread exit (`pid != tgid`) must NOT remove the process
        let mut thread_exit = make_raw_event(EVT_EXIT, 8401, 777_000_000, "worker_thread");
        thread_exit.pid = 8499; // thread tid != tgid
        thread_exit.tgid = 8401;
        handle_raw_bpf_event(&thread_exit, &state, &limiter);
        assert!(
            state
                .proc_tree
                .lock()
                .expect("lock tree")
                .get_node(proc_key)
                .is_some(),
            "worker thread exit (pid != tgid) must NOT remove the process node"
        );

        // Thread-group leader exit (`pid == tgid`) MUST remove the process node
        let leader_exit = make_raw_event(EVT_EXIT, 8401, 777_000_000, "worker_app");
        handle_raw_bpf_event(&leader_exit, &state, &limiter);
        assert!(
            state
                .proc_tree
                .lock()
                .expect("lock tree")
                .get_node(proc_key)
                .is_none(),
            "leader exit (pid == tgid) must remove the process node"
        );

        // Status snapshot reports tree size, cap, and evictions
        let status = state.status_snapshot().expect("status snapshot");
        assert!(status.proc_tree_max_entries >= 512);
        assert_eq!(status.proc_tree_evictions, 0);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_af_unix_dup2_never_alerts_while_af_inet_and_af_inet6_dup2_match() {
        let (state, tmp_dir) = make_ebpf_test_state();
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(10, 10)));

        // 1. AF_UNIX socket redirected onto stdio (journal/D-Bus/Wayland/systemd stdout) -> NO alert
        let mut unix_dup = make_raw_event(EVT_DUP_STDIO, 8501, 800_000, "plasmashell");
        unix_dup.target_pid = 5;
        unix_dup.flags_or_mode = 1;
        unix_dup.fd_is_socket = 1;
        unix_dup.fd_socket_family = libc::AF_UNIX as u16;
        handle_raw_bpf_event(&unix_dup, &state, &limiter);

        assert_eq!(
            state.aggregated_low_signal_count.load(Ordering::Relaxed),
            1,
            "AF_UNIX socket dup2 onto stdio must only increment aggregated_low_signal_count"
        );
        assert!(
            state.recent_events.lock().expect("lock recent").is_empty(),
            "AF_UNIX socket dup2 onto stdio must not publish any event or alert"
        );

        // 2. AF_INET6 socket redirected onto stdio -> high-signal event published with AF_INET6
        let mut inet6_dup = make_raw_event(EVT_DUP_STDIO, 8502, 800_100, "python3");
        inet6_dup.target_pid = 4;
        inet6_dup.flags_or_mode = 0;
        inet6_dup.fd_is_socket = 1;
        inet6_dup.fd_socket_family = libc::AF_INET6 as u16;
        handle_raw_bpf_event(&inet6_dup, &state, &limiter);

        let recent = state.recent_events.lock().expect("lock recent");
        assert_eq!(recent.len(), 1);
        assert_eq!(
            recent[0].details.get("fd_is_socket").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            recent[0]
                .details
                .get("fd_socket_family")
                .and_then(|v| v.as_str()),
            Some("AF_INET6")
        );
        assert_eq!(recent[0].severity, Severity::High);
        drop(recent);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_per_kind_drop_counters_status_exposure_and_drop_spike_finding() {
        let (state, tmp_dir) = make_ebpf_test_state();

        // Initially zero drops -> empty per-kind map and default 4 MiB ring buffer size
        let initial_status = state.status_snapshot().expect("initial status snapshot");
        assert_eq!(initial_status.ebpf_dropped_events, 0);
        assert!(initial_status.ebpf_dropped_by_kind.is_empty());
        assert_eq!(initial_status.ebpf_ringbuf_bytes, 4 * 1024 * 1024);

        let mut prev_drops = 0u64;
        let mut prev_by_kind = [0u64; EBPF_EVENT_KIND_MAX];

        // No-drop tick does not emit a finding
        let zero_by_kind = [0u64; EBPF_EVENT_KIND_MAX];
        assert!(!process_ringbuf_drop_stats(
            &state,
            0,
            &mut prev_drops,
            &zero_by_kind,
            &mut prev_by_kind,
        ));
        assert!(state
            .db
            .lock()
            .expect("lock db")
            .list_findings()
            .expect("list findings")
            .is_empty());

        // First drop spike across mprotect_exec, fork, exec
        let mut first_by_kind = [0u64; EBPF_EVENT_KIND_MAX];
        first_by_kind[EVT_MPROTECT_EXEC as usize] = 120;
        first_by_kind[EVT_FORK as usize] = 45;
        first_by_kind[EVT_EXEC as usize] = 30;

        assert!(process_ringbuf_drop_stats(
            &state,
            195,
            &mut prev_drops,
            &first_by_kind,
            &mut prev_by_kind,
        ));

        let status1 = state.status_snapshot().expect("status after first spike");
        assert_eq!(status1.ebpf_dropped_events, 195);
        assert_eq!(status1.ebpf_dropped_by_kind.len(), 3);
        assert_eq!(status1.ebpf_dropped_by_kind.get("mprotect_exec"), Some(&120));
        assert_eq!(status1.ebpf_dropped_by_kind.get("fork"), Some(&45));
        assert_eq!(status1.ebpf_dropped_by_kind.get("exec"), Some(&30));
        assert!(!status1.ebpf_dropped_by_kind.contains_key("ptrace"));

        {
            let db = state.db.lock().expect("lock db");
            let findings = db.list_findings().expect("list findings");
            let spike = findings
                .iter()
                .find(|f| f.id == "ebpf-ringbuf-drop-spike")
                .expect("drop spike finding must be recorded");
            assert_eq!(spike.severity, "high");
            assert!(
                spike.description.contains("195 events (195 total"),
                "unexpected description: {}",
                spike.description
            );
            assert!(
                spike
                    .description
                    .contains("Breakdown: mprotect_exec=120, fork=45, exec=30."),
                "finding description must include sorted per-kind breakdown: {}",
                spike.description
            );
            assert!(
                !spike.description.contains("ptrace="),
                "zero-count kinds must not appear in breakdown: {}",
                spike.description
            );
        }

        // Unchanged drop count does not record a new finding
        assert!(!process_ringbuf_drop_stats(
            &state,
            195,
            &mut prev_drops,
            &first_by_kind,
            &mut prev_by_kind,
        ));

        // Second spike adds 10 fork and 5 dup_stdio drops (15 newly dropped, 210 total)
        let mut second_by_kind = first_by_kind;
        second_by_kind[EVT_FORK as usize] = 55;
        second_by_kind[EVT_DUP_STDIO as usize] = 5;

        assert!(process_ringbuf_drop_stats(
            &state,
            210,
            &mut prev_drops,
            &second_by_kind,
            &mut prev_by_kind,
        ));

        let status2 = state.status_snapshot().expect("status after second spike");
        assert_eq!(status2.ebpf_dropped_events, 210);
        assert_eq!(status2.ebpf_dropped_by_kind.len(), 4);
        assert_eq!(status2.ebpf_dropped_by_kind.get("fork"), Some(&55));
        assert_eq!(status2.ebpf_dropped_by_kind.get("dup_stdio"), Some(&5));

        {
            let db = state.db.lock().expect("lock db");
            let findings = db.list_findings().expect("list findings");
            let spike = findings
                .iter()
                .find(|f| f.id == "ebpf-ringbuf-drop-spike")
                .expect("drop spike finding must be updated");
            assert!(
                spike.description.contains("15 events (210 total"),
                "unexpected description: {}",
                spike.description
            );
            assert!(
                spike
                    .description
                    .contains("Spike breakdown: fork=10, dup_stdio=5"),
                "finding description must include per-kind spike delta: {}",
                spike.description
            );
            assert!(
                spike
                    .description
                    .contains("total breakdown: mprotect_exec=120, fork=55, exec=30, dup_stdio=5"),
                "finding description must include cumulative per-kind breakdown: {}",
                spike.description
            );
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_status_reports_configured_ringbuf_bytes() {
        for configured_bytes in [512 * 1024usize, 8 * 1024 * 1024usize] {
            let tmp_dir =
                std::env::temp_dir().join(format!("aegis-rb-cfg-test-{}", Uuid::new_v4()));
            fs::create_dir_all(&tmp_dir).expect("create temp test dir");
            let db_path = tmp_dir.join("aegis.db");
            let log_path = tmp_dir.join("events.jsonl");
            let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

            let mut cfg = AegisConfig::default();
            cfg.database.db_path = db_path;
            cfg.database.event_log_path = log_path;
            cfg.behavior.rules_dir = tmp_dir.join("rules.d");
            cfg.ebpf.ringbuf_bytes = configured_bytes;

            let state = DaemonState::new(tmp_dir.join("config.toml"), cfg, db);
            let status = state.status_snapshot().expect("status snapshot");
            assert_eq!(status.ebpf_ringbuf_bytes, configured_bytes);

            let _ = fs::remove_dir_all(&tmp_dir);
        }
    }

    #[test]
    fn test_queue_tier_classification_includes_chmod_and_unknown_in_tier3() {
        // Tier 1: mmap, mprotect, memfd, non-inet dup2 (pipe + AF_UNIX)
        for kind in [EVT_MMAP_EXEC, EVT_MPROTECT_EXEC, EVT_MEMFD_CREATE] {
            assert_eq!(
                classify_event_tier(&make_raw_event(kind, 100, 1, "app")),
                QueueTier::Tier1
            );
        }
        let non_sock_dup = make_raw_event(EVT_DUP_STDIO, 100, 1, "sh");
        assert_eq!(classify_event_tier(&non_sock_dup), QueueTier::Tier1);
        let mut unix_dup = make_raw_event(EVT_DUP_STDIO, 100, 1, "sh");
        unix_dup.fd_is_socket = 1;
        unix_dup.fd_socket_family = libc::AF_UNIX as u16;
        assert_eq!(classify_event_tier(&unix_dup), QueueTier::Tier1);

        // Tier 2: outbound inet connect
        assert_eq!(
            classify_event_tier(&make_raw_event(EVT_NET_CONNECT, 100, 1, "curl")),
            QueueTier::Tier2
        );

        // Tier 3: exec, exit, fork, ptrace, chmod_exec, persistence/sensitive open, inet dup2,
        // and ANY unrecognized event kind.
        for kind in [
            EVT_EXEC,
            EVT_EXIT,
            EVT_FORK,
            EVT_PTRACE,
            EVT_CHMOD_EXEC,
            EVT_OPEN_PERSISTENCE_WRITE,
            EVT_OPEN_SENSITIVE,
            0,
            13,
            999,
        ] {
            assert_eq!(
                classify_event_tier(&make_raw_event(kind, 100, 1, "proc")),
                QueueTier::Tier3,
                "kind {} must be classified as Tier 3",
                kind
            );
        }

        let mut inet_dup = make_raw_event(EVT_DUP_STDIO, 100, 1, "sh");
        inet_dup.fd_is_socket = 1;
        inet_dup.fd_socket_family = libc::AF_INET as u16;
        assert_eq!(classify_event_tier(&inet_dup), QueueTier::Tier3);

        let mut inet6_dup = make_raw_event(EVT_DUP_STDIO, 100, 1, "sh");
        inet6_dup.fd_is_socket = 1;
        inet6_dup.fd_socket_family = libc::AF_INET6 as u16;
        assert_eq!(classify_event_tier(&inet6_dup), QueueTier::Tier3);
    }

    #[test]
    fn test_single_fifo_ordering_three_tier_shedding_and_tier3_finding() {
        let (state, tmp_dir) = make_ebpf_test_state();
        state.ebpf_queue_capacity.store(20, Ordering::Relaxed);
        let queue = Arc::new(EbpfEventQueue::new(20));

        // 1. Strict FIFO ordering verification: fork -> exec -> exit and connect -> dup2 -> exec.
        let seq_kinds = [
            EVT_FORK,
            EVT_EXEC,
            EVT_EXIT,
            EVT_NET_CONNECT,
            EVT_DUP_STDIO,
            EVT_EXEC,
        ];
        for (i, &kind) in seq_kinds.iter().enumerate() {
            let mut ev = make_raw_event(kind, 5000 + i as u32, 1000 + i as u64, "sh");
            if kind == EVT_DUP_STDIO {
                ev.fd_is_socket = 1;
                ev.fd_socket_family = libc::AF_INET as u16;
            }
            assert_eq!(queue.enqueue(ev, &state), EnqueueOutcome::Enqueued);
        }
        let mut drained = Vec::new();
        assert!(queue.pop_batch(&mut drained, 64, Duration::from_millis(10), &state));
        let drained_kinds: Vec<u32> = drained.iter().map(|e| e.kind).collect();
        assert_eq!(drained_kinds, seq_kinds);
        assert_eq!(state.ebpf_queue_depth.load(Ordering::Relaxed), 0);

        // 2. Watermark shedding with capacity=20 (tier1=15 [75%], tier2=19 [95%], hard cap=20):
        for i in 0..15u32 {
            assert_eq!(
                queue.enqueue(make_raw_event(EVT_MMAP_EXEC, 100 + i, 1, "app"), &state),
                EnqueueOutcome::Enqueued
            );
        }
        assert_eq!(state.ebpf_queue_depth.load(Ordering::Relaxed), 15);

        // At 75% (len=15): Tier 1 events shed, Tier 2 and Tier 3 still admitted.
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_MMAP_EXEC, 200, 1, "app"), &state),
            EnqueueOutcome::ShedTier1
        );
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_MPROTECT_EXEC, 201, 1, "app"), &state),
            EnqueueOutcome::ShedTier1
        );
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_MEMFD_CREATE, 202, 1, "app"), &state),
            EnqueueOutcome::ShedTier1
        );
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_DUP_STDIO, 203, 1, "sh"), &state),
            EnqueueOutcome::ShedTier1
        );

        for i in 0..4u32 {
            assert_eq!(
                queue.enqueue(make_raw_event(EVT_NET_CONNECT, 300 + i, 1, "curl"), &state),
                EnqueueOutcome::Enqueued
            );
        }
        assert_eq!(state.ebpf_queue_depth.load(Ordering::Relaxed), 19);

        // At 95% (len=19): Tier 2 sheds, Tier 3 is still admitted up to 20.
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_NET_CONNECT, 350, 1, "curl"), &state),
            EnqueueOutcome::ShedTier2
        );
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_CHMOD_EXEC, 400, 1, "chmod"), &state),
            EnqueueOutcome::Enqueued
        );
        assert_eq!(state.ebpf_queue_depth.load(Ordering::Relaxed), 20);

        // At 100% hard cap (len=20): Tier 3 hard-cap drop increments counters and triggers finding.
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_EXEC, 401, 1, "sh"), &state),
            EnqueueOutcome::DroppedHardCapTier3
        );
        assert_eq!(
            queue.enqueue(make_raw_event(EVT_CHMOD_EXEC, 402, 1, "chmod"), &state),
            EnqueueOutcome::DroppedHardCapTier3
        );

        let mut prev_t3 = 0u64;
        assert!(
            process_userspace_queue_drop_stats(&state, &mut prev_t3),
            "Tier 3 hard-cap overflow must raise ebpf-userspace-queue-drop-spike finding"
        );
        assert_eq!(prev_t3, 2);

        let status = state.status_snapshot().expect("status snapshot");
        assert_eq!(status.ebpf_queue_capacity, 20);
        assert_eq!(status.ebpf_queue_depth, 20);
        assert_eq!(status.ebpf_userspace_dropped_events, 7);
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("mmap_exec"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("mprotect_exec"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("memfd_create"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("dup_stdio"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("net_connect"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("exec"), Some(&1));
        assert_eq!(status.ebpf_userspace_dropped_by_kind.get("chmod_exec"), Some(&1));

        {
            let db = state.db.lock().expect("lock db");
            let findings = db.list_findings().expect("list findings");
            let spike = findings
                .iter()
                .find(|f| f.id == "ebpf-userspace-queue-drop-spike")
                .expect("userspace queue drop-spike finding must be recorded");
            assert!(spike.description.contains("2 new Tier 3 event(s)"));
            assert!(spike.description.contains("exec=1"));
            assert!(spike.description.contains("chmod_exec=1"));
        }

        // Verify processor thread drains and exits cleanly on queue.close().
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(25, 10)));
        let proc_q = Arc::clone(&queue);
        let proc_s = Arc::clone(&state);
        let proc_l = Arc::clone(&limiter);
        let handle = std::thread::spawn(move || {
            run_ebpf_event_processor(proc_q, proc_s, proc_l);
        });
        queue.close();
        handle.join().expect("processor thread must drain and exit cleanly");
        assert_eq!(state.ebpf_queue_depth.load(Ordering::Relaxed), 0);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_ip_reputation_ebpf_connect_dry_run_vs_enforce_mapped_v6_dedup_and_bypass() {
        use crate::db::Database;
        use crate::state::{start_netd_block_worker_with_dispatcher, IpBlockJob};
        use aegis_common::config::{AegisConfig, RunMode};
        use std::io::Write;
        use uuid::Uuid;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-ebpf-iprep-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let feed_path = tmp_dir.join("feodo_ipblocklist.txt");
        let spamhaus_path = tmp_dir.join("spamhaus_drop.txt");
        let allow_path = tmp_dir.join("ip-allowlist.txt");

        {
            let mut f = fs::File::create(&feed_path).unwrap();
            writeln!(f, "198.51.100.42").unwrap();
        }
        {
            let mut f = fs::File::create(&spamhaus_path).unwrap();
            writeln!(f, "203.0.113.0/24 ; SBL55555").unwrap();
        }
        {
            let mut f = fs::File::create(&allow_path).unwrap();
            writeln!(f, "203.0.113.50").unwrap();
        }

        let db = Database::open_and_init(&db_path, &log_path, 1, 2).unwrap();
        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.network.ip_reputation_enabled = true;
        cfg.network.ip_reputation_auto_block = true;
        cfg.network.ip_reputation_block_timeout_secs = 120;
        cfg.network.ip_reputation_feeds = vec![feed_path, spamhaus_path];
        cfg.network.ip_allowlist_path = allow_path;

        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let dispatched: Arc<Mutex<Vec<IpBlockJob>>> = Arc::new(Mutex::new(Vec::new()));
        let disp_c = Arc::clone(&dispatched);
        let worker = start_netd_block_worker_with_dispatcher(
            Arc::clone(&state),
            shutdown_rx,
            move |job| {
                disp_c.lock().unwrap().push(job.clone());
                Ok(format!("blocked_ip {}", job.ip))
            },
        );

        let make_connect_v4 = |pid: u32, ip: Ipv4Addr, port: u16| -> RawBpfEvent {
            let mut raw = make_raw_event(EVT_NET_CONNECT, pid, 1000 + pid as u64, "curl");
            raw.net_family = libc::AF_INET as u16;
            raw.net_port = port;
            raw.net_addr[..4].copy_from_slice(&ip.octets());
            raw
        };
        let make_connect_v6 = |pid: u32, ip: Ipv6Addr, port: u16| -> RawBpfEvent {
            let mut raw = make_raw_event(EVT_NET_CONNECT, pid, 1000 + pid as u64, "curl");
            raw.net_family = libc::AF_INET6 as u16;
            raw.net_port = port;
            raw.net_addr.copy_from_slice(&ip.octets());
            raw
        };

        // Deliberately use burst=1 so low-signal bucket is immediately exhausted, proving
        // IP reputation runs BEFORE check_connect_dedup & check_low_signal!
        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(1, 1)));

        // 1. Dry-run: IPv4 exact hit + repeat on another port (deduped) + mapped IPv6 CIDR hit.
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(198, 51, 100, 42), 443),
            &state,
            &limiter,
        );
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(198, 51, 100, 42), 80),
            &state,
            &limiter,
        );
        let mapped_99: Ipv6Addr = "::ffff:203.0.113.99".parse().unwrap();
        handle_raw_bpf_event(&make_connect_v6(5001, mapped_99, 8443), &state, &limiter);

        // Protected + allowlisted IPs MUST produce zero alerts.
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(127, 0, 0, 1), 8080),
            &state,
            &limiter,
        );
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(192, 168, 1, 1), 443),
            &state,
            &limiter,
        );
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(203, 0, 113, 50), 443),
            &state,
            &limiter,
        );

        // Disabled flag honored cleanly.
        state.config.write().unwrap().network.ip_reputation_enabled = false;
        handle_raw_bpf_event(
            &make_connect_v4(5001, Ipv4Addr::new(203, 0, 113, 77), 443),
            &state,
            &limiter,
        );
        state.config.write().unwrap().network.ip_reputation_enabled = true;

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            dispatched.lock().unwrap().is_empty(),
            "dry-run MUST dispatch ZERO aegis-netd BlockIp jobs"
        );

        let dry_alerts = state.db.lock().unwrap().list_events(20).unwrap();
        assert_eq!(dry_alerts.len(), 2);
        for ev in &dry_alerts {
            assert_eq!(ev.source, EventSource::NetworkDefense);
            assert_eq!(ev.severity, Severity::High);
            assert!(ev.summary.starts_with("[dry-run] "));
            assert_eq!(ev.details["action"], "would_block_ip");
            assert_eq!(ev.details["dry_run"], true);
            assert_eq!(ev.details["schema"], "aegisd_stage6b_ip_reputation_v1");
        }
        assert!(dry_alerts
            .iter()
            .any(|e| e.details["dest_ip"] == "198.51.100.42"
                && e.details["matched_feed"] == "feodo_ipblocklist"));
        assert!(dry_alerts
            .iter()
            .any(|e| e.details["dest_ip"] == "203.0.113.99"
                && e.details["matched_feed"] == "spamhaus_drop"
                && e.details["matched_cidr"] == "203.0.113.0/24"));

        // 2. Enforce mode: mapped IPv6 (`::ffff:203.0.113.88`) emits `blocked_ip` alert AND
        //    dispatches canonical unwrapped IPv4 (`203.0.113.88`) once to mock `aegis-netd` worker.
        state.config.write().unwrap().general.mode = RunMode::Enforce;
        let mapped_88: Ipv6Addr = "::ffff:203.0.113.88".parse().unwrap();
        handle_raw_bpf_event(&make_connect_v6(5002, mapped_88, 4444), &state, &limiter);
        handle_raw_bpf_event(&make_connect_v6(5002, mapped_88, 4445), &state, &limiter);

        for _ in 0..40 {
            if !dispatched.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let jobs = dispatched.lock().unwrap().clone();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].ip, "203.0.113.88");
        assert_eq!(jobs[0].timeout_secs, 120);

        let all_alerts = state.db.lock().unwrap().list_events(20).unwrap();
        let enforce_alert = all_alerts
            .iter()
            .find(|e| e.details["dest_ip"] == "203.0.113.88")
            .expect("enforce blocked_ip alert persisted");
        assert!(!enforce_alert.summary.starts_with("[dry-run] "));
        assert_eq!(enforce_alert.details["action"], "blocked_ip");
        assert_eq!(enforce_alert.details["dry_run"], false);

        let _ = shutdown_tx.send(true);
        let _ = worker.await;
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_net_anomaly_ebpf_beacon_port_scan_host_sweep_alert_only_and_live_toggle() {
        use crate::db::Database;
        use crate::state::{start_netd_block_worker_with_dispatcher, IpBlockJob};
        use aegis_common::config::{AegisConfig, RunMode};
        use uuid::Uuid;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-ebpf-anom-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).unwrap();

        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.network.ip_reputation_enabled = false; // isolate Stage 6c anomaly assertions
        cfg.network.anomaly_detection_enabled = true;
        cfg.network.beaconing_enabled = true;
        cfg.network.port_scan_enabled = true;

        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let dispatched: Arc<Mutex<Vec<IpBlockJob>>> = Arc::new(Mutex::new(Vec::new()));
        let disp_c = Arc::clone(&dispatched);
        let worker = start_netd_block_worker_with_dispatcher(
            Arc::clone(&state),
            shutdown_rx,
            move |job| {
                disp_c.lock().unwrap().push(job);
                Ok("blocked".to_string())
            },
        );

        let make_connect = |pid: u32, ip: Ipv4Addr, port: u16, ts_ms: u64| -> RawBpfEvent {
            let mut raw = make_raw_event(EVT_NET_CONNECT, pid, 2000 + pid as u64, "implant");
            raw.ts_ns = ts_ms * 1_000_000;
            raw.net_family = libc::AF_INET as u16;
            raw.net_port = port;
            raw.net_addr[..4].copy_from_slice(&ip.octets());
            raw
        };

        let limiter = Arc::new(Mutex::new(SmartRateLimiter::new(1, 1)));

        // 1. Periodic C2 beacon (6 connects spaced 30 s apart) -> triggers c2_beaconing in dry-run.
        for i in 0..6u64 {
            handle_raw_bpf_event(
                &make_connect(6001, Ipv4Addr::new(198, 51, 100, 10), 4444, 1_000_000 + i * 30_000),
                &state,
                &limiter,
            );
        }

        // 2. Vertical port scan (20 distinct ports to 1 IP in 4 s) -> triggers port_scan.
        for p in 2000..2020u16 {
            handle_raw_bpf_event(
                &make_connect(
                    6002,
                    Ipv4Addr::new(203, 0, 113, 10),
                    p,
                    2_000_000 + (p as u64 - 2000) * 100,
                ),
                &state,
                &limiter,
            );
        }

        // 3. Horizontal host sweep (20 distinct IPs on port 22 in 4 s) -> triggers host_sweep.
        for h in 1..=20u8 {
            handle_raw_bpf_event(
                &make_connect(
                    6003,
                    Ipv4Addr::new(198, 51, 100, h),
                    22,
                    3_000_000 + (h as u64) * 100,
                ),
                &state,
                &limiter,
            );
        }

        // 4. Live toggle: disabling anomaly_detection_enabled silences further alerts immediately.
        state.config.write().unwrap().network.anomaly_detection_enabled = false;
        for p in 3000..3025u16 {
            handle_raw_bpf_event(
                &make_connect(
                    6004,
                    Ipv4Addr::new(203, 0, 113, 44),
                    p,
                    4_000_000 + (p as u64 - 3000) * 100,
                ),
                &state,
                &limiter,
            );
        }

        // 5. Enforce mode: re-enable & trigger port_scan -> alert persisted WITHOUT [dry-run],
        //    AND strictly ZERO aegis-netd BlockIp jobs dispatched (alert-only contract!).
        {
            let mut c = state.config.write().unwrap();
            c.general.mode = RunMode::Enforce;
            c.network.anomaly_detection_enabled = true;
        }
        for p in 4000..4020u16 {
            handle_raw_bpf_event(
                &make_connect(
                    6005,
                    Ipv4Addr::new(203, 0, 113, 55),
                    p,
                    5_000_000 + (p as u64 - 4000) * 100,
                ),
                &state,
                &limiter,
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            dispatched.lock().unwrap().is_empty(),
            "anomaly heuristics MUST NEVER call aegis-netd (even in enforce mode)"
        );

        let rows = state.db.lock().unwrap().list_events(20).unwrap();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().any(|r| {
            r.details["anomaly_kind"] == "c2_beaconing"
                && r.summary.starts_with("[dry-run] ")
                && r.details["schema"] == "aegisd_stage6c_net_anomaly_v1"
        }));
        assert!(rows.iter().any(|r| {
            r.details["anomaly_kind"] == "port_scan"
                && r.details["dest_ip"] == "203.0.113.10"
                && r.summary.starts_with("[dry-run] ")
        }));
        assert!(rows.iter().any(|r| {
            r.details["anomaly_kind"] == "host_sweep"
                && r.details["dest_port"] == 22
                && r.summary.starts_with("[dry-run] ")
        }));
        assert!(rows.iter().any(|r| {
            r.details["anomaly_kind"] == "port_scan"
                && r.details["dest_ip"] == "203.0.113.55"
                && !r.summary.starts_with("[dry-run] ")
                && r.details["dry_run"] == false
        }));

        let _ = shutdown_tx.send(true);
        let _ = worker.await;
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_resolve_exec_path_resolves_proc_self_exe_and_falls_back_to_parent_on_exit() {
        // 1. Live child executing `/proc/self/exe`, `/proc/thread-self/exe`, or `/proc/<pid>/exe`
        //    must resolve via `/proc/<pid>/exe` instead of storing `/proc/self/exe` verbatim.
        for alias in ["/proc/self/exe", "/proc/thread-self/exe", "/proc/4242/exe"] {
            assert!(is_proc_exe_self_alias(alias), "expected alias for {}", alias);
            let resolved = resolve_exec_path_with_reader(
                4242,
                alias,
                "custom-ide",
                Some("/opt/custom-ide/Custom IDE/custom-ide"),
                |_| Some("/opt/brave.com/brave/brave".to_string()),
            );
            assert_eq!(resolved, "/opt/brave.com/brave/brave");
        }

        // 2. Short-lived child exited before readlink(`/proc/<pid>/exe`) succeeded ->
        //    falls back to non-deleted parent exe path.
        let fallback = resolve_exec_path_with_reader(
            4243,
            "/proc/self/exe",
            "brave",
            Some("/opt/brave.com/brave/brave"),
            |_| None,
        );
        assert_eq!(fallback, "/opt/brave.com/brave/brave");

        // 3. Deleted parent exe is NEVER inherited as clean fallback; memfd still resolves to `/memfd:*`.
        let deleted_parent = resolve_exec_path_with_reader(
            4244,
            "/proc/self/exe",
            "evil",
            Some("/tmp/evil (deleted)"),
            |_| None,
        );
        assert_eq!(deleted_parent, "/proc/self/exe");

        let memfd = resolve_exec_path_with_reader(
            4245,
            "/proc/self/exe",
            "memfd:payload",
            Some("/opt/brave.com/brave/brave"),
            |_| Some("/opt/brave.com/brave/brave".to_string()),
        );
        assert_eq!(memfd, "/memfd:payload");

        // 4. Normal absolute paths pass through untouched without calling readlink.
        let normal = resolve_exec_path_with_reader(
            4246,
            "/usr/bin/startplasma-wayland",
            "startplasma-wayland",
            None,
            |_| panic!("normal path should not read /proc/pid/exe"),
        );
        assert_eq!(normal, "/usr/bin/startplasma-wayland");
    }

    #[test]
    fn test_flatpak_app_cache_reuses_entries_and_enforces_hard_cap() {
        let mut lim = SmartRateLimiter::new(10, 5);
        let mut calls = 0usize;
        let k1 = ProcessKey {
            pid: 5001,
            start_time_ns: 100,
        };
        let first = lim.resolve_cached_flatpak_app_id(k1, |_| {
            calls += 1;
            Some("com.brave.Browser".to_string())
        });
        let second = lim.resolve_cached_flatpak_app_id(k1, |_| {
            calls += 1;
            Some("should-not-run".to_string())
        });
        assert_eq!(first.as_deref(), Some("com.brave.Browser"));
        assert_eq!(second.as_deref(), Some("com.brave.Browser"));
        assert_eq!(calls, 1, "cache hit must avoid re-reading /proc");

        // Insert > MAX_FLATPAK_APP_CACHE distinct ProcessKeys and confirm bounded eviction.
        for i in 0..(MAX_FLATPAK_APP_CACHE + 250) {
            let k = ProcessKey {
                pid: 10_000 + i as u32,
                start_time_ns: 1_000 + i as u64,
            };
            let res = lim.resolve_cached_flatpak_app_id(k, |_| {
                Some("io.gitlab.librewolf-community".to_string())
            });
            assert_eq!(res.as_deref(), Some("io.gitlab.librewolf-community"));
            assert!(
                lim.flatpak_app_cache.len() <= MAX_FLATPAK_APP_CACHE,
                "flatpak_app_cache exceeded MAX_FLATPAK_APP_CACHE"
            );
        }
    }
}
