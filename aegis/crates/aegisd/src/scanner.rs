//! Privilege-separated static scanner coordinator in `aegisd`.
//!
//! `aegisd` never parses untrusted file contents and never links `yara-x`.
//! Instead, it passes an already-open read-only file descriptor (`RawFd`) over
//! `/run/aegis-scand/scand.sock` (`SOCK_SEQPACKET`) using `SCM_RIGHTS` to `aegis-scand`.

use crate::proc_tree::{
    run_command_with_deadline, CommandDeadlineOutcome, RPM_TIMEOUT_COOLDOWN,
};
use crate::state::DaemonState;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{ScanDetectionDto, ScanReportDto};
use aegis_common::scand_ipc::{
    connect_seqpacket, recv_seqpacket, send_seqpacket, set_socket_timeout, ScandOp, ScandRequest,
    ScandResponse, ScandVerdict, MAX_SEQPACKET_BYTES,
};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

/// Outcome of scanning a single file or file descriptor.
#[derive(Debug, Clone)]
pub enum FileVerdict {
    Clean,
    Skipped { reason: String },
    Malicious {
        sha256: String,
        engine: String,
        signature: String,
    },
}

type InodeKey = (u64, u64, i64);

struct BackoffConnection {
    conn: Option<OwnedFd>,
    consecutive_failures: u32,
    next_retry_at: Option<Instant>,
}

struct ScannerRpmCacheEntry {
    owner: Option<String>,
    expires_at: Option<Instant>,
}

/// Manages the `SOCK_SEQPACKET` connection pool/channel to `aegis-scand` and RPM allowlist cache.
pub struct StaticScanner {
    req_counter: AtomicU64,
    /// Lock-free cached PID of `aegis-scand` (0 = unknown); never requires locking `worker`.
    scand_pid: AtomicU32,
    worker: Mutex<BackoffConnection>,
    rpm_cache: Mutex<HashMap<InodeKey, ScannerRpmCacheEntry>>,
}

impl StaticScanner {
    pub fn new() -> Self {
        Self {
            req_counter: AtomicU64::new(1),
            scand_pid: AtomicU32::new(0),
            worker: Mutex::new(BackoffConnection {
                conn: None,
                consecutive_failures: 0,
                next_retry_at: None,
            }),
            rpm_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the last known PID of `aegis-scand` lock-free so `fanotify` and eBPF never block on `worker`.
    pub fn scand_pid(&self) -> Option<u32> {
        let pid = self.scand_pid.load(Ordering::Relaxed);
        if pid == 0 {
            None
        } else {
            Some(pid)
        }
    }

    #[cfg(test)]
    pub fn set_scand_pid_for_test(&self, pid: Option<u32>) {
        self.scand_pid.store(pid.unwrap_or(0), Ordering::Relaxed);
    }

    /// Queries `aegis-scand` health (`Ping`) without blocking if in backoff.
    pub fn query_worker_status(&self, state: &DaemonState) -> (bool, Option<u32>, usize, u64, bool) {
        let (scand_sock, timeout_ms) = match state.config.read() {
            Ok(c) => (
                c.scanner.scand_socket.clone(),
                      c.scanner.fanotify_timeout_ms.min(1000),
            ),
            Err(_) => return (false, None, 0, 0, false),
        };

        let req = ScandRequest {
            req_id: self.req_counter.fetch_add(1, Ordering::Relaxed),
            op: ScandOp::Ping,
        };

        match self.exchange_with_worker(&scand_sock, &req, None, Duration::from_millis(timeout_ms))
        {
            Ok(ScandVerdict::Pong {
                pid,
                yara_files_loaded,
                threat_hashes_count,
                clamd_available,
            }) => (
                true,
                Some(pid),
                   yara_files_loaded,
                   threat_hashes_count,
                   clamd_available,
            ),
            _ => (false, None, 0, 0, false),
        }
    }

    /// Instructs `aegis-scand` to reload YARA rules and `hashes.db`.
    pub fn reload_worker(&self, state: &DaemonState) -> Result<usize> {
        if let Ok(mut cache) = self.rpm_cache.lock() {
            cache.clear();
        }
        let scand_sock = state
        .config
        .read()
        .map(|c| c.scanner.scand_socket.clone())
        .unwrap_or_default();

        let req = ScandRequest {
            req_id: self.req_counter.fetch_add(1, Ordering::Relaxed),
            op: ScandOp::Reload,
        };

        match self.exchange_with_worker(&scand_sock, &req, None, Duration::from_millis(2000)) {
            Ok(ScandVerdict::Reloaded {
                yara_files_loaded, ..
            }) => Ok(yara_files_loaded),
            Ok(ScandVerdict::Error { message }) => bail!("aegis-scand reload error: {}", message),
            Ok(other) => bail!("unexpected response from aegis-scand: {:?}", other),
            Err(err) => bail!("failed to communicate with aegis-scand: {}", err),
        }
    }

    /// Evaluates an already-open file descriptor (`fd`) via `aegis-scand` over `SCM_RIGHTS`.
    /// Immutable-path and RPM allowlist fast-path skips are trusted ONLY when `(dev, ino)`
    /// of `raw_fd` matches `(dev, ino)` of the canonical host path (and path is not deleted).
    pub fn scan_open_fd(
        &self,
        raw_fd: RawFd,
        target_path: &Path,
        state: &DaemonState,
    ) -> FileVerdict {
        let host_canonical =
            crate::proc_tree::fd_matches_host_canonical_path(raw_fd, target_path);
        let path_str = host_canonical
            .as_deref()
            .unwrap_or(target_path)
            .to_string_lossy();
        if host_canonical.is_some() && is_self_or_immutable_path(&path_str) {
            return FileVerdict::Skipped {
                reason: "immutable/self path".to_string(),
            };
        }

        let (scand_sock, max_bytes, timeout_ms, rpm_timeout_ms) = match state.config.read() {
            Ok(c) => (
                c.scanner.scand_socket.clone(),
                c.scanner.max_scan_file_size_mb * 1024 * 1024,
                c.scanner.fanotify_timeout_ms,
                c.ebpf.rpm_lookup_timeout_ms,
            ),
            Err(_) => {
                return FileVerdict::Skipped {
                    reason: "config lock error".to_string(),
                }
            }
        };

        // Fast-path path & RPM allowlist check via lock-free in-memory snapshot (only when fd matches host inode)
        let allowlist = state.allowlist_snapshot();
        if let Some(ref canonical_path) = host_canonical {
            if allowlist.is_path_or_hash_allowlisted(&path_str, None) {
                return FileVerdict::Skipped {
                    reason: "allowlisted path".to_string(),
                };
            }

            if allowlist.has_rpm_allowlist() {
                if let Ok(meta) = fs::metadata(canonical_path) {
                    let key = (meta.dev(), meta.ino(), meta.mtime());
                    if let Some(pkg) = self.resolve_verified_rpm_owner(
                        canonical_path,
                        key,
                        Duration::from_millis(rpm_timeout_ms),
                    ) {
                        if allowlist.is_rpm_allowlisted(&pkg) {
                            return FileVerdict::Skipped {
                                reason: format!("allowlisted rpm ({})", pkg),
                            };
                        }
                    }
                }
            }
        }

        let filename_hint = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

        let req = ScandRequest {
            req_id: self.req_counter.fetch_add(1, Ordering::Relaxed),
            op: ScandOp::ScanFd {
                max_file_size_bytes: max_bytes,
                filename_hint,
            },
        };

        let verdict = match self.exchange_with_worker(
            &scand_sock,
            &req,
            Some(raw_fd),
                                                      Duration::from_millis(timeout_ms),
        ) {
            Ok(v) => v,
            Err(err) => {
                warn!(
                    path = %target_path.display(),
                      error = %err,
                      "aegis-scand unavailable or timed out; failing open (ALLOW)"
                );
                return FileVerdict::Skipped {
                    reason: format!("scand fail-open: {}", err),
                };
            }
        };

        match verdict {
            ScandVerdict::Clean { sha256 } => {
                if allowlist.is_path_or_hash_allowlisted(&path_str, Some(&sha256)) {
                    return FileVerdict::Skipped {
                        reason: "allowlisted sha256".to_string(),
                    };
                }
                // Also check local SQLite threat_hashes in aegis.db in case custom hashes were added
                if let Ok(db) = state.db.lock() {
                    if let Ok(Some(local_sig)) = db.lookup_threat_hash(&sha256) {
                        return FileVerdict::Malicious {
                            sha256,
                            engine: "sha256_feed".to_string(),
                            signature: local_sig,
                        };
                    }
                }
                FileVerdict::Clean
            }
            ScandVerdict::Skipped { reason } => FileVerdict::Skipped { reason },
            ScandVerdict::Malicious {
                sha256,
                engine,
                signature,
            } => {
                if allowlist.is_path_or_hash_allowlisted(&path_str, Some(&sha256)) {
                    return FileVerdict::Skipped {
                        reason: "allowlisted sha256".to_string(),
                    };
                }
                FileVerdict::Malicious {
                    sha256,
                    engine,
                    signature,
                }
            }
            ScandVerdict::Error { message } => {
                warn!(path = %target_path.display(), %message, "aegis-scand returned error; failing open");
                FileVerdict::Skipped {
                    reason: format!("worker error: {}", message),
                }
            }
            _ => FileVerdict::Clean,
        }
    }

    /// Opens a file read-only (`O_RDONLY | O_CLOEXEC | O_NOFOLLOW`) and delegates to `scan_open_fd`.
    pub fn scan_file_path(&self, path: &Path, state: &DaemonState) -> FileVerdict {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => {
                return FileVerdict::Skipped {
                    reason: "stat failed".to_string(),
                }
            }
        };
        if !meta.is_file() {
            return FileVerdict::Skipped {
                reason: "not a regular file".to_string(),
            };
        }

        let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        {
            Ok(f) => f,
            Err(err) => {
                return FileVerdict::Skipped {
                    reason: format!("open failed: {}", err),
                }
            }
        };

        self.scan_open_fd(file.as_raw_fd(), path, state)
    }

    /// Walks a file or directory tree for `aegisctl scan` or the scheduled scanner.
    pub fn scan_path_tree(&self, target: &Path, state: &DaemonState, origin: &str) -> ScanReportDto {
        let start = Instant::now();
        let mut files_scanned = 0u64;
        let mut files_skipped = 0u64;
        let mut skipped_oversized = 0u64;
        let mut detections = Vec::new();

        for entry in WalkDir::new(target).follow_links(false).into_iter().flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            match self.scan_file_path(path, state) {
                FileVerdict::Clean => {
                    files_scanned += 1;
                }
                FileVerdict::Skipped { reason } => {
                    files_skipped += 1;
                    if reason.starts_with("skipped: too large") {
                        skipped_oversized += 1;
                        let path_str = path.to_string_lossy().to_string();
                        info!(path = %path_str, %reason, "oversized file skipped during static scan");
                        state.publish_event(AegisEvent::new(
                            EventSource::StaticScanner,
                            Severity::Info,
                            None,
                            Some(origin.to_string()),
                                                            format!("{} ({})", reason, path_str),
                                                                serde_json::json!({
                                                                    "path": path_str,
                                                                    "reason": reason,
                                                                    "scan_origin": origin,
                                                                }),
                        ));
                    }
                }
                FileVerdict::Malicious {
                    sha256,
                    engine,
                    signature,
                } => {
                    files_scanned += 1;
                    let path_str = path.to_string_lossy().to_string();
                    state.publish_event(AegisEvent::new(
                        EventSource::StaticScanner,
                        Severity::Critical,
                        None,
                        Some(origin.to_string()),
                                                        format!(
                                                            "Malicious file detected by {} [{}]: {}",
                                                            engine, signature, path_str
                                                        ),
                                                        serde_json::json!({
                                                            "path": path_str,
                                                            "sha256": sha256,
                                                            "engine": engine,
                                                            "signature": signature,
                                                            "scan_origin": origin,
                                                        }),
                    ));
                    detections.push(ScanDetectionDto {
                        path: path_str,
                        sha256,
                        engine,
                        signature,
                    });
                }
            }
        }

        ScanReportDto {
            target_path: target.to_string_lossy().to_string(),
            files_scanned,
            files_skipped,
            skipped_oversized,
            duration_ms: start.elapsed().as_millis() as u64,
            detections,
        }
    }

    /// Sends a request over `SOCK_SEQPACKET` (with optional `SCM_RIGHTS` FD) and awaits the matching `req_id`.
    /// If `aegis-scand` died, records backoff, triggers a non-blocking systemd respawn, and fails open.
    fn exchange_with_worker(
        &self,
        socket_path: &Path,
        req: &ScandRequest,
        attached_fd: Option<RawFd>,
        timeout: Duration,
    ) -> Result<ScandVerdict> {
        let payload = serde_json::to_vec(req)?;
        let mut guard = self
        .worker
        .lock()
        .map_err(|_| anyhow::anyhow!("worker mutex poisoned"))?;

        if guard.conn.is_none() {
            if let Some(retry_at) = guard.next_retry_at {
                if Instant::now() < retry_at {
                    bail!("aegis-scand in reconnect backoff window");
                }
            }
            match connect_seqpacket(socket_path, timeout) {
                Ok(fd) => {
                    guard.conn = Some(fd);
                    guard.consecutive_failures = 0;
                    guard.next_retry_at = None;
                    debug!("connected to aegis-scand SOCK_SEQPACKET worker");
                }
                Err(err) => {
                    Self::record_failure_and_respawn(&mut guard);
                    bail!("failed to connect to aegis-scand: {}", err);
                }
            }
        }

        let sock_fd = guard.conn.as_ref().unwrap().as_raw_fd();
        let _ = set_socket_timeout(sock_fd, timeout);

        if send_seqpacket(sock_fd, &payload, attached_fd).is_err() {
            // Cached connection was closed (e.g., aegis-scand restarted); reconnect once immediately
            guard.conn = None;
            let new_fd = connect_seqpacket(socket_path, timeout)?;
            let new_raw = new_fd.as_raw_fd();
            let _ = set_socket_timeout(new_raw, timeout);
            send_seqpacket(new_raw, &payload, attached_fd)?;
            guard.conn = Some(new_fd);
        }
        let active_fd = guard.conn.as_ref().unwrap().as_raw_fd();

        let mut buf = vec![0u8; MAX_SEQPACKET_BYTES];
        let (n, _opt_fd) = match recv_seqpacket(active_fd, &mut buf) {
            Ok(res) => res,
            Err(err) => {
                guard.conn = None;
                Self::record_failure_and_respawn(&mut guard);
                bail!("recv_seqpacket from aegis-scand failed: {}", err);
            }
        };

        let resp: ScandResponse = serde_json::from_slice(&buf[..n])?;
        if resp.req_id != req.req_id {
            guard.conn = None;
            bail!(
                "mismatched req_id from aegis-scand (expected {}, got {})",
                  req.req_id,
                  resp.req_id
            );
        }

        if let ScandVerdict::Pong { pid, .. } = resp.verdict {
            self.scand_pid.store(pid, Ordering::Relaxed);
        }

        Ok(resp.verdict)
    }

    fn record_failure_and_respawn(guard: &mut BackoffConnection) {
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        let backoff_ms = (100u64 << guard.consecutive_failures.min(5)).min(2000);
        guard.next_retry_at = Some(Instant::now() + Duration::from_millis(backoff_ms));

        // Spawn non-blocking systemctl start in case systemd hasn't restarted aegis-scand yet
        std::thread::spawn(|| {
            let _ = Command::new("/usr/bin/systemctl")
            .args(["start", "--no-block", "aegis-scand.service"])
            .status();
        });
    }

    fn resolve_verified_rpm_owner(
        &self,
        path: &Path,
        key: InodeKey,
        timeout: Duration,
    ) -> Option<String> {
        let now = Instant::now();
        if let Ok(cache) = self.rpm_cache.lock() {
            if let Some(cached) = cache.get(&key) {
                if cached.expires_at.is_none_or(|exp| now < exp) {
                    return cached.owner.clone();
                }
            }
        }

        let path_str = path.to_string_lossy();
        let deadline = now + timeout;
        let (owner, expires_at) =
            match run_command_with_deadline("/usr/bin/rpm", &["-qf", "--queryformat", "%{NAME}", &path_str], deadline) {
                CommandDeadlineOutcome::TimedOut => (None, Some(Instant::now() + RPM_TIMEOUT_COOLDOWN)),
                CommandDeadlineOutcome::SpawnFailed => (None, None),
                CommandDeadlineOutcome::Completed { success: false, .. } => (None, None),
                CommandDeadlineOutcome::Completed {
                    success: true,
                    stdout,
                } => {
                    let pkg_name = String::from_utf8_lossy(&stdout).trim().to_string();
                    if pkg_name.is_empty() {
                        (None, None)
                    } else {
                        match run_command_with_deadline("/usr/bin/rpm", &["-Vf", &path_str], deadline) {
                            CommandDeadlineOutcome::TimedOut => {
                                (None, Some(Instant::now() + RPM_TIMEOUT_COOLDOWN))
                            }
                            CommandDeadlineOutcome::Completed {
                                success: true,
                                stdout: verify_stdout,
                            } if verify_stdout.is_empty() => (Some(pkg_name), None),
                            CommandDeadlineOutcome::Completed { .. }
                            | CommandDeadlineOutcome::SpawnFailed => (None, None),
                        }
                    }
                }
            };

        if let Ok(mut cache) = self.rpm_cache.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(
                key,
                ScannerRpmCacheEntry {
                    owner: owner.clone(),
                    expires_at,
                },
            );
        }
        owner
    }
}

fn is_self_or_immutable_path(path_str: &str) -> bool {
    path_str == "/usr/local/sbin/aegisd"
    || path_str == "/usr/local/sbin/aegis-scand"
    || path_str == "/usr/local/sbin/aegis-update"
    || path_str == "/usr/local/bin/aegisctl"
    || path_str.starts_with("/proc/")
    || path_str.starts_with("/sys/")
    || path_str.starts_with("/dev/pts")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scand_pid_is_lock_free_while_worker_mutex_is_held() {
        let scanner = StaticScanner::new();
        assert_eq!(scanner.scand_pid(), None);

        // Hold `worker` mutex on the current thread: if `scand_pid()` tried to acquire `worker`,
        // this would deadlock immediately.
        let _guard = scanner.worker.lock().expect("lock worker mutex");
        scanner.set_scand_pid_for_test(Some(4242));
        assert_eq!(scanner.scand_pid(), Some(4242));
        scanner.set_scand_pid_for_test(None);
        assert_eq!(scanner.scand_pid(), None);
    }
}
