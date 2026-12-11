//! `fanotify` (`FAN_OPEN_EXEC_PERM`) real-time execution hook with 2-second fail-open timeout.
//! Passes open file descriptors to `aegis-scand` via `SCM_RIGHTS`.

use crate::scanner::FileVerdict;
use crate::state::DaemonState;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, info, warn};

/// Filesystem deduplication key for `FAN_MARK_FILESYSTEM` so multiple watch paths sharing
/// one superblock (e.g., Fedora Btrfs subvolumes with identical `f_fsid`) are marked once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FsDedupKey {
    Fsid([i32; 2]),
    Dev(u64),
}

fn mount_fs_dedup_key(path: &Path) -> Option<FsDedupKey> {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } == 0 {
            let fsid: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };
            if fsid != [0, 0] {
                return Some(FsDedupKey::Fsid(fsid));
            }
        }
    }
    fs::metadata(path).ok().map(|m| FsDedupKey::Dev(m.dev()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecMarkApplied {
    Filesystem,
    MountFallback,
    AlreadyMarkedFs,
}

/// Applies a `FAN_OPEN_EXEC_PERM` mark preferring `FAN_MARK_FILESYSTEM` (cross-mount-namespace
/// superblock coverage for systemd-sandboxed `aegisd`), deduplicated per superblock, falling
/// back to `FAN_MARK_MOUNT` only if `FAN_MARK_FILESYSTEM` fails.
fn apply_exec_mark_with<F>(
    fs_key: Option<FsDedupKey>,
    seen_fs: &mut HashSet<FsDedupKey>,
    mut mark_fn: F,
) -> std::result::Result<ExecMarkApplied, (i32, i32)>
where
    F: FnMut(libc::c_uint) -> std::result::Result<(), i32>,
{
    if let Some(key) = fs_key {
        if seen_fs.contains(&key) {
            return Ok(ExecMarkApplied::AlreadyMarkedFs);
        }
    }
    match mark_fn(libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM) {
        Ok(()) => {
            if let Some(key) = fs_key {
                seen_fs.insert(key);
            }
            Ok(ExecMarkApplied::Filesystem)
        }
        Err(fs_errno) => match mark_fn(libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT) {
            Ok(()) => Ok(ExecMarkApplied::MountFallback),
            Err(mount_errno) => Err((fs_errno, mount_errno)),
        },
    }
}

/// Returns `true` when an execution target path falls inside one of the configured
/// `watch_paths` (component-aware prefix check, stripping trailing `" (deleted)"` so
/// unlinked payloads under `/tmp`, `/dev/shm`, `/var/tmp`, or `/home` are still scanned).
/// Paths outside `watch_paths` (such as `/usr/bin/*` on a shared Btrfs root superblock)
/// return `false` and are fast-allowed immediately without spawning a scan thread.
pub(crate) fn should_scan_exec_path(target_path: &Path, watch_paths: &[PathBuf]) -> bool {
    if watch_paths.is_empty() {
        return true;
    }
    let raw = target_path.to_string_lossy();
    let effective = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
    let clean = Path::new(effective);
    watch_paths.iter().any(|prefix| clean.starts_with(prefix))
}

/// Initializes `fanotify` on configured watch paths/mounts and spawns the verdict loop.
pub fn start_fanotify_monitor(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (enabled, mounts, watch_paths, timeout_ms) = {
        let cfg = state
            .config
            .read()
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        (
            cfg.scanner.fanotify_enabled,
            cfg.scanner.fanotify_mounts.clone(),
            cfg.scanner.fanotify_watch_paths.clone(),
            cfg.scanner.fanotify_timeout_ms,
        )
    };

    if !enabled {
        info!("fanotify execution monitor is disabled in configuration");
        return Ok(());
    }

    let raw_fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
        )
    };

    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        bail!("fanotify_init(FAN_CLASS_CONTENT) failed: {}", err);
    }

    let fan_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mark_targets = if !watch_paths.is_empty() {
        &watch_paths
    } else {
        &mounts
    };
    let mut seen_fs: HashSet<FsDedupKey> = HashSet::new();
    let mut marked_count = 0usize;

    for target in mark_targets {
        if !target.exists() {
            continue;
        }
        let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) else {
            continue;
        };
        let fs_key = mount_fs_dedup_key(target);
        match apply_exec_mark_with(fs_key, &mut seen_fs, |flags| {
            let rc = unsafe {
                libc::fanotify_mark(
                    fan_fd.as_raw_fd(),
                    flags,
                    libc::FAN_OPEN_EXEC_PERM,
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL))
            }
        }) {
            Ok(ExecMarkApplied::Filesystem) => {
                marked_count += 1;
                info!(
                    path = %target.display(),
                    "applied cross-mount-ns fanotify FAN_OPEN_EXEC_PERM filesystem mark"
                );
            }
            Ok(ExecMarkApplied::AlreadyMarkedFs) => {
                marked_count += 1;
                info!(
                    path = %target.display(),
                    "fanotify FAN_OPEN_EXEC_PERM superblock already marked; deduplicated"
                );
            }
            Ok(ExecMarkApplied::MountFallback) => {
                marked_count += 1;
                info!(
                    path = %target.display(),
                    "FAN_MARK_FILESYSTEM unavailable; fell back to FAN_MARK_MOUNT for FAN_OPEN_EXEC_PERM"
                );
            }
            Err((fs_errno, mount_errno)) => {
                warn!(
                    path = %target.display(),
                    fs_error = %std::io::Error::from_raw_os_error(fs_errno),
                    mount_error = %std::io::Error::from_raw_os_error(mount_errno),
                    "failed to mark path with fanotify FAN_OPEN_EXEC_PERM"
                );
            }
        }
    }

    if marked_count == 0 {
        bail!("fanotify failed to mark any watch paths or mounts");
    }

    state.fanotify_active.store(true, Ordering::SeqCst);
    let self_pid = std::process::id() as i32;

    std::thread::Builder::new()
        .name("aegis-fanotify".to_string())
        .spawn(move || {
            run_fanotify_loop(
                fan_fd,
                state,
                self_pid,
                timeout_ms,
                watch_paths,
                &mut shutdown_rx,
            );
        })?;

    Ok(())
}

fn run_fanotify_loop(
    fan_fd: OwnedFd,
    state: Arc<DaemonState>,
    self_pid: i32,
    timeout_ms: u64,
    watch_paths: Vec<PathBuf>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let raw_fan_fd = fan_fd.as_raw_fd();
    let mut buf = [0u8; 8192];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let mut pfd = libc::pollfd {
            fd: raw_fan_fd,
            events: libc::POLLIN,
            revents: 0,
        };

        let poll_rc = unsafe { libc::poll(&mut pfd, 1, 500) };
        if poll_rc <= 0 {
            continue;
        }

        let bytes_read = unsafe {
            libc::read(
                raw_fan_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };

        if bytes_read <= 0 {
            continue;
        }

        let mut offset = 0usize;
        let total = bytes_read as usize;
        let meta_size = size_of::<libc::fanotify_event_metadata>();

        while offset + meta_size <= total {
            let meta = unsafe {
                *(buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata)
            };

            if meta.event_len as usize == 0 {
                break;
            }

            if meta.vers == libc::FANOTIFY_METADATA_VERSION && meta.fd >= 0 {
                // RAII wrap guarantees `meta.fd` is ALWAYS closed on every return path or panic.
                let event_fd = unsafe { OwnedFd::from_raw_fd(meta.fd) };
                handle_single_exec_event(
                    raw_fan_fd,
                    event_fd,
                    meta.pid,
                    &state,
                    self_pid,
                    timeout_ms,
                    &watch_paths,
                );
            }

            offset += meta.event_len as usize;
        }
    }

    state.fanotify_active.store(false, Ordering::SeqCst);
    info!("fanotify execution monitor stopped");
}

fn handle_single_exec_event(
    raw_fan_fd: RawFd,
    event_fd: OwnedFd,
    pid: i32,
    state: &Arc<DaemonState>,
    self_pid: i32,
    timeout_ms: u64,
    watch_paths: &[PathBuf],
) {
    let raw_event_fd = event_fd.as_raw_fd();

    // Never hold or block PID 1, kthreadd (PID 2), aegisd itself, or aegis-scand
    if pid <= 2 || pid == self_pid || state.scanner.scand_pid() == Some(pid as u32) {
        write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
        return;
    }

    let fd_link = format!("/proc/self/fd/{}", raw_event_fd);
    let target_path: PathBuf = match fs::read_link(&fd_link) {
        Ok(p) => p,
        Err(_) => {
            write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
            return;
        }
    };

    // Fast-allow paths outside configured watch_paths immediately (zero thread spawn, zero scand IPC)
    // so `/usr/*` binaries on a shared Btrfs root superblock never stall.
    if !should_scan_exec_path(&target_path, watch_paths) {
        write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
        return;
    }

    if let Some(canonical) =
        crate::proc_tree::fd_matches_host_canonical_path(raw_event_fd, &target_path)
    {
        let path_str = canonical.to_string_lossy();
        if path_str == "/usr/local/sbin/aegisd"
            || path_str == "/usr/local/sbin/aegis-scand"
            || path_str == "/usr/local/sbin/aegis-update"
            || path_str == "/usr/local/bin/aegisctl"
            || path_str.starts_with("/usr/lib/systemd/")
        {
            write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
            return;
        }
    }

    // Duplicate event_fd so the worker thread can safely send it via SCM_RIGHTS
    // even if the outer thread times out and drops `event_fd`.
    let dup_fd = unsafe { libc::fcntl(raw_event_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
        return;
    }
    let owned_dup = unsafe { OwnedFd::from_raw_fd(dup_fd) };

    let (tx, rx) = mpsc::channel();
    let state_clone = Arc::clone(state);
    let scan_path = target_path.clone();

    std::thread::spawn(move || {
        let verdict = state_clone
            .scanner
            .scan_open_fd(owned_dup.as_raw_fd(), &scan_path, &state_clone);
        let _ = tx.send(verdict);
    });

    let verdict = match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
        Ok(v) => v,
        Err(_) => {
            let timeouts = state
                .fanotify_exec_timeouts
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            warn!(
                path = %target_path.display(),
                pid,
                timeout_ms,
                total_timeouts = timeouts,
                "fanotify scan timed out; failing open (FAN_ALLOW)"
            );
            write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
            return;
        }
    };

    match verdict {
        FileVerdict::Clean => {
            write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
        }
        FileVerdict::Skipped { reason } => {
            if reason.starts_with("skipped: too large") {
                info!(path = %target_path.display(), pid, %reason, "fanotify skipped oversized binary");
            }
            write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
        }
        FileVerdict::Malicious {
            sha256,
            engine,
            signature,
        } => {
            let dry_run = state
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);

            let proc_comm = fs::read_to_string(format!("/proc/{}/comm", pid))
                .map(|s| s.trim().to_string())
                .ok();

            let action_taken = if dry_run {
                "DRY_RUN_ALLOW"
            } else {
                "ENFORCE_DENY"
            };

            state.publish_event(AegisEvent::new(
                EventSource::StaticScanner,
                Severity::Critical,
                Some(pid as u32),
                proc_comm,
                format!(
                    "fanotify exec verdict [{}]: {} matched {} ({}) on {}",
                    action_taken,
                    engine,
                    signature,
                    &sha256[..16.min(sha256.len())],
                    target_path.display()
                ),
                serde_json::json!({
                    "path": target_path,
                    "sha256": sha256,
                    "engine": engine,
                    "signature": signature,
                    "pid": pid,
                    "dry_run": dry_run,
                    "verdict": action_taken,
                }),
            ));

            if dry_run {
                write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_ALLOW);
            } else {
                write_verdict(raw_fan_fd, raw_event_fd, libc::FAN_DENY);
            }
        }
    }
}

fn write_verdict(raw_fan_fd: RawFd, event_fd: RawFd, response_code: u32) {
    let resp = libc::fanotify_response {
        fd: event_fd,
        response: response_code,
    };
    let rc = unsafe {
        libc::write(
            raw_fan_fd,
            &resp as *const libc::fanotify_response as *const libc::c_void,
            size_of::<libc::fanotify_response>(),
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        error!(error = %err, event_fd, "failed to write fanotify verdict");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exec_fanotify_mark_prefers_filesystem_dedups_falls_back_to_mount_and_scopes_paths() {
        let mut seen = HashSet::new();
        let mut recorded_flags: Vec<libc::c_uint> = Vec::new();
        let shared_btrfs_fs = Some(FsDedupKey::Fsid([111, 222]));

        // 1. First path on shared Btrfs superblock uses FAN_MARK_FILESYSTEM.
        let r1 = apply_exec_mark_with(shared_btrfs_fs, &mut seen, |flags| {
            recorded_flags.push(flags);
            Ok(())
        });
        assert_eq!(r1, Ok(ExecMarkApplied::Filesystem));
        assert_eq!(
            recorded_flags,
            vec![libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM]
        );

        // 2. Second path on the SAME superblock is deduplicated with zero extra syscalls.
        let r2 = apply_exec_mark_with(shared_btrfs_fs, &mut seen, |flags| {
            recorded_flags.push(flags);
            Ok(())
        });
        assert_eq!(r2, Ok(ExecMarkApplied::AlreadyMarkedFs));
        assert_eq!(recorded_flags.len(), 1);

        // 3. Different superblock where FAN_MARK_FILESYSTEM fails falls back to FAN_MARK_MOUNT.
        let mut fb_flags = Vec::new();
        let r3 = apply_exec_mark_with(Some(FsDedupKey::Dev(999)), &mut seen, |flags| {
            fb_flags.push(flags);
            if (flags & libc::FAN_MARK_FILESYSTEM) != 0 {
                Err(libc::EINVAL)
            } else {
                Ok(())
            }
        });
        assert_eq!(r3, Ok(ExecMarkApplied::MountFallback));
        assert_eq!(
            fb_flags,
            vec![
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
            ]
        );

        // 4. Path-prefix scoping fast-allows system paths and scans watched + deleted watch paths.
        let watch = vec![
            PathBuf::from("/tmp"),
            PathBuf::from("/dev/shm"),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/home"),
        ];
        assert!(!should_scan_exec_path(Path::new("/usr/bin/ls"), &watch));
        assert!(!should_scan_exec_path(
            Path::new("/usr/libexec/kf6/kconf_update"),
            &watch
        ));
        assert!(!should_scan_exec_path(Path::new("/tmp2/not_tmp"), &watch));
        assert!(should_scan_exec_path(Path::new("/tmp/payload"), &watch));
        assert!(should_scan_exec_path(Path::new("/dev/shm/drop"), &watch));
        assert!(should_scan_exec_path(Path::new("/var/tmp/x"), &watch));
        assert!(should_scan_exec_path(
            Path::new("/home/alice/Downloads/bin"),
            &watch
        ));
        assert!(should_scan_exec_path(
            Path::new("/tmp/drop (deleted)"),
            &watch
        ));
    }
}
