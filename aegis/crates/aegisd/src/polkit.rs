//! Polkit (`org.freedesktop.PolicyKit1`) authorization helper for permissive IPC actions.
//!
//! Binds Polkit checks to kernel `SO_PEERCRED` (`pid`, `uid`) + verified `/proc/<pid>/stat`
//! start-time ticks, enforces an explicit `org.aegis.*` action allowlist, and runs
//! `/usr/bin/pkcheck` with fixed argv under a bounded 60 s interactive timeout (kill+reap,
//! fail-closed on any timeout or error).

use crate::proc_tree::{run_command_with_deadline, CommandDeadlineOutcome};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

/// Interactive wall-clock timeout for `/usr/bin/pkcheck` (allows human password entry while
/// preventing an abandoned Polkit dialog from pinning a Tokio blocking worker indefinitely).
pub const POLKIT_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(60);

/// Explicit allowlist of declared `org.aegis.*` Polkit actions (mirrors `config/org.aegis.policy`).
pub const ALLOWED_POLKIT_ACTIONS: &[&str] = &[
    "org.aegis.allow.manage",
    "org.aegis.quarantine.restore",
    "org.aegis.process.resume",
    "org.aegis.rules.manage",
];

/// Returns true iff `action_id` is one of the declared `org.aegis.*` Polkit actions.
pub fn is_allowed_polkit_action(action_id: &str) -> bool {
    ALLOWED_POLKIT_ACTIONS.contains(&action_id)
}

/// Reads field 22 (`starttime` in clock ticks) of `/proc/<pid>/stat` and cross-checks
/// `/proc/<pid>/status` real UID against `SO_PEERCRED`'s `expected_uid` to prevent PID reuse.
pub fn read_proc_start_ticks_verified(pid: i32, expected_uid: u32) -> Result<u64> {
    read_proc_start_ticks_verified_in_root(Path::new("/proc"), pid, expected_uid)
}

/// Injectable `/proc` root variant of `read_proc_start_ticks_verified` for offline unit tests.
pub fn read_proc_start_ticks_verified_in_root(
    proc_root: &Path,
    pid: i32,
    expected_uid: u32,
) -> Result<u64> {
    if pid <= 0 {
        bail!("invalid peer PID {} from SO_PEERCRED", pid);
    }
    let pid_dir = proc_root.join(pid.to_string());

    let status_raw = fs::read_to_string(pid_dir.join("status"))
        .with_context(|| format!("failed to read {}/status for polkit verification", pid_dir.display()))?;
    let proc_real_uid = parse_status_real_uid(&status_raw)
        .ok_or_else(|| anyhow::anyhow!("missing Uid line in {}/status", pid_dir.display()))?;
    if proc_real_uid != expected_uid {
        bail!(
            "peer UID mismatch for PID {} (SO_PEERCRED uid={}, /proc real uid={})",
            pid,
            expected_uid,
            proc_real_uid
        );
    }

    let stat_raw = fs::read_to_string(pid_dir.join("stat"))
        .with_context(|| format!("failed to read {}/stat for polkit check", pid_dir.display()))?;
    let close_paren = stat_raw
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("malformed {}/stat", pid_dir.display()))?;
    let rest: Vec<&str> = stat_raw[close_paren + 2..].split_whitespace().collect();
    let ticks = rest
        .get(19)
        .ok_or_else(|| anyhow::anyhow!("missing starttime in {}/stat", pid_dir.display()))?
        .parse::<u64>()
        .with_context(|| format!("invalid starttime in {}/stat", pid_dir.display()))?;

    // Re-check status UID after reading stat to shrink the PID-reuse race window.
    let status_after = fs::read_to_string(pid_dir.join("status")).with_context(|| {
        format!(
            "peer PID {} exited during polkit start-time verification",
            pid
        )
    })?;
    let uid_after = parse_status_real_uid(&status_after)
        .ok_or_else(|| anyhow::anyhow!("missing Uid line in {}/status", pid_dir.display()))?;
    if uid_after != expected_uid {
        bail!(
            "peer UID changed during verification for PID {} (expected {}, got {})",
            pid,
            expected_uid,
            uid_after
        );
    }

    Ok(ticks)
}

fn parse_status_real_uid(status_raw: &str) -> Option<u32> {
    for line in status_raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

/// Authorizes a permissive action (`org.aegis.*`) against Polkit using pre-verified `start_ticks`
/// captured at `SO_PEERCRED` time.
///
/// Root (`peer_uid == 0`) is permitted directly after validating `action_id`.
/// Non-root peers are checked via `/usr/bin/pkcheck` with fixed argv and a 60 s bounded timeout.
pub fn authorize_polkit_action_with_ticks(
    peer_pid: u32,
    start_ticks: u64,
    peer_uid: u32,
    action_id: &str,
) -> Result<()> {
    authorize_polkit_with_bin_and_timeout(
        "/usr/bin/pkcheck",
        peer_pid,
        start_ticks,
        peer_uid,
        action_id,
        POLKIT_INTERACTIVE_TIMEOUT,
    )
}

/// Authorizes a permissive action (`org.aegis.*`) by reading and verifying `/proc/<pid>`
/// start ticks and UID on demand.
#[allow(dead_code)]
pub fn authorize_polkit_action(peer_pid: u32, peer_uid: u32, action_id: &str) -> Result<()> {
    if !is_allowed_polkit_action(action_id) {
        bail!("Polkit action '{}' is not in the Aegis allowlist", action_id);
    }
    if peer_uid == 0 {
        return Ok(());
    }
    let start_ticks = read_proc_start_ticks_verified(peer_pid as i32, peer_uid)?;
    authorize_polkit_action_with_ticks(peer_pid, start_ticks, peer_uid, action_id)
}

/// Injectable-binary and timeout variant of Polkit authorization for offline unit testing.
/// Always fails closed on invalid action ID, invalid PID, spawn error, timeout, or non-zero exit.
pub fn authorize_polkit_with_bin_and_timeout(
    pkcheck_bin: &str,
    peer_pid: u32,
    start_ticks: u64,
    peer_uid: u32,
    action_id: &str,
    timeout: Duration,
) -> Result<()> {
    if !is_allowed_polkit_action(action_id) {
        bail!("Polkit action '{}' is not in the Aegis allowlist", action_id);
    }
    if peer_uid == 0 {
        return Ok(());
    }
    if peer_pid == 0 {
        bail!(
            "Polkit authorization denied for action '{}': invalid peer PID 0",
            action_id
        );
    }

    let proc_arg = format!("{},{},{}", peer_pid, start_ticks, peer_uid);
    let deadline = Instant::now() + timeout;

    match run_command_with_deadline(
        pkcheck_bin,
        &[
            "--action-id",
            action_id,
            "--process",
            &proc_arg,
            "--allow-user-interaction",
        ],
        deadline,
    ) {
        CommandDeadlineOutcome::Completed { success: true, .. } => Ok(()),
        CommandDeadlineOutcome::Completed {
            success: false,
            stdout,
        } => {
            let detail = String::from_utf8_lossy(&stdout).trim().to_string();
            if detail.is_empty() {
                bail!(
                    "Polkit authorization denied for action '{}' (uid={}, pid={})",
                    action_id,
                    peer_uid,
                    peer_pid
                );
            }
            bail!(
                "Polkit authorization denied for action '{}' (uid={}, pid={}): {}",
                action_id,
                peer_uid,
                peer_pid,
                detail
            );
        }
        CommandDeadlineOutcome::TimedOut => {
            bail!(
                "Polkit authorization timed out after {}ms for action '{}' (uid={}, pid={})",
                timeout.as_millis(),
                action_id,
                peer_uid,
                peer_pid
            );
        }
        CommandDeadlineOutcome::SpawnFailed => {
            bail!(
                "failed to execute '{}' for Polkit action '{}' (uid={}, pid={})",
                pkcheck_bin,
                action_id,
                peer_uid,
                peer_pid
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use uuid::Uuid;

    #[test]
    fn test_read_proc_start_ticks_verified_checks_pid_and_uid() {
        // Reject invalid PIDs immediately.
        assert!(read_proc_start_ticks_verified(0, 1000).is_err());
        assert!(read_proc_start_ticks_verified(-42, 1000).is_err());

        let tmp = std::env::temp_dir().join(format!("aegis-polkit-proc-{}", Uuid::new_v4()));
        let pid_dir = tmp.join("4242");
        fs::create_dir_all(&pid_dir).expect("create fake /proc/4242");
        fs::write(
            pid_dir.join("status"),
            "Name:\taegisctl\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("write fake status");
        fs::write(
            pid_dir.join("stat"),
            "4242 (aegis ctl) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 987654 0 0\n",
        )
        .expect("write fake stat");

        let ticks =
            read_proc_start_ticks_verified_in_root(&tmp, 4242, 1000).expect("matching uid valid");
        assert_eq!(ticks, 987654);

        let err = read_proc_start_ticks_verified_in_root(&tmp, 4242, 1001)
            .expect_err("mismatched uid must fail closed");
        assert!(err.to_string().contains("UID mismatch"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_polkit_allowlist_root_bypass_deny_and_timeout_kills_child() {
        let tmp = std::env::temp_dir().join(format!("aegis-polkit-bin-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).expect("create temp dir");

        // 1. Disallowed action ID is rejected even for uid == 0.
        assert!(authorize_polkit_with_bin_and_timeout(
            "/nonexistent",
            1234,
            555,
            0,
            "org.freedesktop.evil",
            Duration::from_secs(1)
        )
        .is_err());

        // 2. Root (uid == 0) is allowed directly for valid org.aegis.* action without spawning pkcheck.
        assert!(authorize_polkit_with_bin_and_timeout(
            "/nonexistent",
            1234,
            555,
            0,
            "org.aegis.quarantine.restore",
            Duration::from_secs(1)
        )
        .is_ok());

        // 3. Invalid PID 0 for non-root fails closed.
        assert!(authorize_polkit_with_bin_and_timeout(
            "/nonexistent",
            0,
            555,
            1000,
            "org.aegis.allow.manage",
            Duration::from_secs(1)
        )
        .is_err());

        // 4. Mock pkcheck that verifies exact argv and exits 0.
        let ok_bin = tmp.join("mock_pkcheck_ok.py");
        fs::write(
            &ok_bin,
            "#!/usr/bin/python3\nimport sys\nassert sys.argv[1:] == ['--action-id', 'org.aegis.quarantine.restore', '--process', '4321,777888,1000', '--allow-user-interaction'], sys.argv\nsys.exit(0)\n",
        )
        .expect("write mock ok");
        fs::set_permissions(&ok_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(authorize_polkit_with_bin_and_timeout(
            &ok_bin.to_string_lossy(),
            4321,
            777888,
            1000,
            "org.aegis.quarantine.restore",
            Duration::from_secs(2)
        )
        .is_ok());

        // 5. Mock pkcheck that denies (exit 1) fails closed.
        let deny_bin = tmp.join("mock_pkcheck_deny.py");
        fs::write(&deny_bin, "#!/usr/bin/python3\nimport sys\nprint('Not authorized.')\nsys.exit(1)\n")
            .expect("write mock deny");
        fs::set_permissions(&deny_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let deny_err = authorize_polkit_with_bin_and_timeout(
            &deny_bin.to_string_lossy(),
            4321,
            777888,
            1000,
            "org.aegis.allow.manage",
            Duration::from_secs(2),
        )
        .expect_err("exit 1 must deny");
        assert!(deny_err.to_string().contains("Polkit authorization denied"));

        // 6. Hung pkcheck hits bounded timeout, kills+reaps child, and fails closed.
        let slow_bin = tmp.join("mock_pkcheck_slow.py");
        fs::write(&slow_bin, "#!/usr/bin/python3\nimport time\ntime.sleep(5)\n")
            .expect("write mock slow");
        fs::set_permissions(&slow_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let started = Instant::now();
        let timeout_err = authorize_polkit_with_bin_and_timeout(
            &slow_bin.to_string_lossy(),
            4321,
            777888,
            1000,
            "org.aegis.rules.manage",
            Duration::from_millis(150),
        )
        .expect_err("hung pkcheck must time out and fail closed");
        assert!(timeout_err.to_string().contains("timed out"));
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "timeout must bound pkcheck execution (elapsed {:?})",
            started.elapsed()
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
