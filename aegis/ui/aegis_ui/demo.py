"""Offline synthetic data provider for `aegis-ui --demo` and headless UI tests.

Includes realistic Aegis DTOs matching `crates/aegis-common/src/ipc.rs` plus intentional
HTML-injection and control-character payloads (`<img src=x>`, `<b>evil</b>`, ANSI escapes)
to exercise plain-text safety across every view.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

DEMO_ALERT_ID_REV_SHELL = "11111111-2222-4333-8444-555555555551"
DEMO_ALERT_ID_RWX = "11111111-2222-4333-8444-555555555552"
DEMO_ALERT_ID_UNEXPLAINED = "11111111-2222-4333-8444-555555555553"


class DemoDataProvider:
    """Produces consistent synthetic status, report, rule stats, events, and alert explanations."""

    def __init__(self) -> None:
        self._base_time = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)
        self._tick = 0

    def _ts(self, offset_secs: int) -> str:
        return (self._base_time + timedelta(seconds=offset_secs)).isoformat().replace("+00:00", "Z")

    def get_status(self) -> Dict[str, Any]:
        return {
            "type": "daemon_status",
            "version": "0.4.5",
            "mode": "dry-run",
            "dry_run": True,
            "uptime_seconds": 3642 + self._tick * 3,
            "fanotify_active": True,
            "fanotify_exec_timeouts": 1,
            "scand_online": True,
            "scand_pid": 4120,
            "ebpf_status": "ACTIVE (13/13 CO-RE hooks attached)",
            "ebpf_attached_hooks": 13,
            "ebpf_total_hooks": 13,
            "ebpf_ringbuf_bytes": 4 * 1024 * 1024,
            "ebpf_queue_capacity": 65536,
            "ebpf_queue_depth": 14,
            "ebpf_dropped_events": 3,
            "ebpf_dropped_by_kind": {"mmap_exec": 2, "fork": 1},
            "ebpf_userspace_dropped_events": 2,
            "ebpf_userspace_dropped_by_kind": {"mprotect_exec": 2},
            "tracked_processes_count": 318,
            "proc_tree_max_entries": 16384,
            "proc_tree_evictions": 0,
            "behavior_rules_loaded": 9,
            "active_behavior_trees": 2,
            "suspended_trees_count": None,
            "dropped_alert_snapshots": 0,
            "ipc_stream_lagged_events": 0,
            "aggregated_low_signal_count": 1482,
            "deduplicated_alerts_count": 5,
            "memory_events_count": 64,
            "yara_rules_files_loaded": 18,
            "threat_hashes_count": 92410,
            "ip_reputation_exact_count": 1420,
            "ip_reputation_cidr_count": 885,
            "btrfs_available": True,
            "btrfs_snapshots_count": 1,
            "clamd_available": False,
            "total_events_recorded": 4,
            "quarantined_files_count": 0,
            "allowlist_count": 2,
            "open_findings_count": 2,
        }

    def get_feeds(self) -> List[Dict[str, Any]]:
        return [
            {
                "feed_name": "malwarebazaar_sha256",
                "last_updated": self._ts(-1800),
                "item_count": 92410,
                "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
                "status": "ok",
            },
            {
                "feed_name": "yara_community",
                "last_updated": self._ts(-1790),
                "item_count": 18,
                "sha256": "0fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321",
                "status": "ok",
            },
        ]

    def get_findings(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "ebpf-ringbuf-drop-spike",
                "timestamp": self._ts(-300),
                "module": "ebpf_sensor",
                "severity": "medium",
                "title": "Transient kernel ring-buffer drops during startup",
                "description": (
                    "eBPF ringbuf dropped 3 events (mmap_exec=2, fork=1) "
                    "while verifying <img src=x onerror=alert(1)> payload safety."
                ),
                "remediation": "Inspect `aegisctl status` and verify ebpf.ringbuf_bytes >= 4 MiB.",
            },
            {
                "id": "clamd-offline",
                "timestamp": self._ts(-120),
                "module": "static_scanner",
                "severity": "low",
                "title": "ClamAV socket unavailable (fallback active)",
                "description": "Proceeding with SHA-256 + YARA-X in aegis-scand (<b>evil</b> tag test).",
                "remediation": "Enable clamd@scan.service if local AV scanning is desired.",
            },
        ]

    def get_initial_events(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "demo-ev-001",
                "timestamp": self._ts(10),
                "source": "ebpf_sensor",
                "severity": "info",
                "pid": 1402,
                "process_name": "curl",
                "summary": "Outbound connect to 198.51.100.24:443 by /usr/bin/curl",
                "details": {
                    "sensor": "security_socket_connect",
                    "dest_ip": "198.51.100.24",
                    "dest_port": 443,
                    "exe_path": "/usr/bin/curl",
                    "rpm_package": "curl",
                    "rpm_verified": True,
                },
            },
            {
                "id": "demo-ev-002",
                "timestamp": self._ts(25),
                "source": "ebpf_sensor",
                "severity": "low",
                "pid": 2088,
                "process_name": "<b>evil</b>",
                "summary": "Exec from /tmp/<img src=x onerror=alert(1)>/dropper\x1b[31m",
                "details": {
                    "sensor": "sched_process_exec",
                    "path": "/tmp/<img src=x onerror=alert(1)>/dropper",
                    "exe_path": "/tmp/<img src=x onerror=alert(1)>/dropper",
                    "rpm_package": None,
                    "rpm_verified": False,
                    "host_inode_matches": True,
                },
            },
            {
                "id": DEMO_ALERT_ID_RWX,
                "timestamp": self._ts(40),
                "source": "behavior_engine",
                "severity": "high",
                "pid": 2088,
                "process_name": "<b>evil</b>",
                "summary": "Rule suspicious_rwx_or_mprotect_exec (would_warn, +40)",
                "details": {
                    "alert_id": DEMO_ALERT_ID_RWX,
                    "rule_id": "suspicious_rwx_or_mprotect_exec",
                    "action": "would_warn",
                    "score_added": 40,
                    "cumulative_score": 40.0,
                    "target_exe": "/tmp/<img src=x>/dropper",
                    "promoted_by": {
                        "event_kind": "net_connect",
                        "pid": 2088,
                        "timestamp": self._ts(38),
                    },
                },
            },
            {
                "id": DEMO_ALERT_ID_REV_SHELL,
                "timestamp": self._ts(55),
                "source": "behavior_engine",
                "severity": "critical",
                "pid": 2099,
                "process_name": "bash",
                "summary": "Rule reverse_shell_sequence (would_kill, +80) [DRY-RUN]",
                "details": {
                    "alert_id": DEMO_ALERT_ID_REV_SHELL,
                    "rule_id": "reverse_shell_sequence",
                    "action": "would_kill",
                    "score_added": 80,
                    "cumulative_score": 120.0,
                    "target_exe": "/usr/bin/bash",
                },
            },
            {
                "id": DEMO_ALERT_ID_UNEXPLAINED,
                "timestamp": self._ts(65),
                "source": "behavior_engine",
                "severity": "medium",
                "pid": 3100,
                "process_name": "python3",
                "summary": "Rule persistence_write_untrusted (explanation expired test)",
                "details": {
                    "alert_id": DEMO_ALERT_ID_UNEXPLAINED,
                    "rule_id": "persistence_write_untrusted",
                    "path": "/home/user/.config/autostart/<b>evil</b>.desktop",
                    "action": "would_warn",
                },
            },
            {
                "id": "demo-ev-006",
                "timestamp": self._ts(75),
                "source": "static_scanner",
                "severity": "high",
                "pid": 4410,
                "process_name": "eicar-test",
                "summary": "Static detection: EICAR-Test-File in /tmp/eicar.com (DRY-RUN)",
                "details": {
                    "path": "/tmp/eicar.com",
                    "engine": "sha256_feed",
                    "signature": "EICAR-Test-File",
                    "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                },
            },
        ]

    def get_report(self) -> Dict[str, Any]:
        return {
            "type": "report",
            "generated_at": self._ts(80 + self._tick * 3),
            "status": self.get_status(),
            "feeds": self.get_feeds(),
            "findings": self.get_findings(),
            "recent_events": self.get_initial_events(),
        }

    def get_rules_stats(self) -> List[Dict[str, Any]]:
        return [
            {
                "rule_id": "reverse_shell_sequence",
                "description": "Outbound AF_INET/AF_INET6 connect + socket dup2 to stdio + shell exec",
                "severity": "critical",
                "score": 80,
                "enabled": True,
                "hits_count": 1,
                "last_hit_at": self._ts(55),
                "top_processes": [
                    {
                        "exe_path": "/usr/bin/bash",
                        "display_comm": "bash",
                        "count": 1,
                    }
                ],
            },
            {
                "rule_id": "suspicious_rwx_or_mprotect_exec",
                "description": "Anonymous RWX mmap/mprotect promoted by corroborating tree signal",
                "severity": "high",
                "score": 40,
                "enabled": True,
                "hits_count": 2,
                "last_hit_at": self._ts(40),
                "top_processes": [
                    {
                        "exe_path": "/tmp/<img src=x>/dropper",
                        "display_comm": "<b>evil</b>",
                        "count": 2,
                    }
                ],
            },
            {
                "rule_id": "persistence_write_untrusted",
                "description": "Write to autostart/systemd persistence location by unverified binary",
                "severity": "medium",
                "score": 35,
                "enabled": True,
                "hits_count": 1,
                "last_hit_at": self._ts(65),
                "top_processes": [
                    {
                        "exe_path": "/usr/bin/python3.14",
                        "display_comm": "python3",
                        "count": 1,
                    }
                ],
            },
        ]

    def explain_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        if alert_id == DEMO_ALERT_ID_REV_SHELL:
            return {
                "alert_id": DEMO_ALERT_ID_REV_SHELL,
                "rule_id": "reverse_shell_sequence",
                "description": "Outbound inet socket connect, dup2 onto stdio, and shell exec",
                "severity": "critical",
                "tree_id": 2088,
                "target_pid": 2099,
                "target_start_time_ns": 98765432100,
                "target_comm": "bash",
                "target_exe": "/usr/bin/bash",
                "target_sha256": None,
                "target_rpm": "bash",
                "target_rpm_verified": True,
                "score_added": 80,
                "cumulative_score": 120.0,
                "action": "would_kill",
                "reason": "Matched 3-step sequence within 30s window (dry-run; no signal sent)",
                "promoted_by": None,
                "matched_events": [
                    {
                        "event_id": "demo-step-1",
                        "timestamp": self._ts(51),
                        "event_type": "net_connect",
                        "pid": 2088,
                        "start_time_ns": 98765000000,
                        "comm": "<b>evil</b>",
                        "exe_path": "/tmp/<img src=x>/dropper",
                        "exe_sha256": None,
                        "rpm_package": None,
                        "rpm_verified": False,
                        "path": "203.0.113.10:4444",
                        "summary": "Outbound AF_INET connect to 203.0.113.10:4444",
                    },
                    {
                        "event_id": "demo-step-2",
                        "timestamp": self._ts(52),
                        "event_type": "dup_stdio",
                        "pid": 2088,
                        "start_time_ns": 98765000000,
                        "comm": "<b>evil</b>",
                        "exe_path": "/tmp/<img src=x>/dropper",
                        "exe_sha256": None,
                        "rpm_package": None,
                        "rpm_verified": False,
                        "path": "fd 3 -> 0 (AF_INET)",
                        "summary": "Socket dup2 onto stdin/stdout",
                    },
                    {
                        "event_id": "demo-step-3",
                        "timestamp": self._ts(55),
                        "event_type": "exec",
                        "pid": 2099,
                        "start_time_ns": 98765432100,
                        "comm": "bash",
                        "exe_path": "/usr/bin/bash",
                        "exe_sha256": None,
                        "rpm_package": "bash",
                        "rpm_verified": True,
                        "path": "/usr/bin/bash",
                        "summary": "Executed interactive shell /usr/bin/bash",
                    },
                ],
                "lineage": [
                    {
                        "pid": 2088,
                        "start_time_ns": 98765000000,
                        "comm": "<b>evil</b>",
                        "exe_path": "/tmp/<img src=x>/dropper",
                        "exe_deleted": False,
                        "other_mount_ns": False,
                        "host_inode_matches": True,
                        "exe_sha256": None,
                        "rpm_package": None,
                        "rpm_verified": False,
                    },
                    {
                        "pid": 1200,
                        "start_time_ns": 1122334400,
                        "comm": "systemd",
                        "exe_path": "/usr/lib/systemd/systemd",
                        "exe_deleted": False,
                        "other_mount_ns": False,
                        "host_inode_matches": True,
                        "exe_sha256": None,
                        "rpm_package": "systemd",
                        "rpm_verified": True,
                    },
                ],
            }
        if alert_id == DEMO_ALERT_ID_RWX:
            return {
                "alert_id": DEMO_ALERT_ID_RWX,
                "rule_id": "suspicious_rwx_or_mprotect_exec",
                "description": "Anonymous RWX allocation promoted by outbound connect",
                "severity": "high",
                "tree_id": 2088,
                "target_pid": 2088,
                "target_start_time_ns": 98765000000,
                "target_comm": "<b>evil</b>",
                "target_exe": "/tmp/<img src=x>/dropper",
                "target_sha256": None,
                "target_rpm": None,
                "target_rpm_verified": False,
                "score_added": 40,
                "cumulative_score": 40.0,
                "action": "would_warn",
                "reason": "Score-only standalone rule promoted by net_connect in same tree",
                "promoted_by": {
                    "event_kind": "net_connect",
                    "pid": 2088,
                    "timestamp": self._ts(38),
                },
                "matched_events": [],
                "lineage": [],
            }
        return None

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        return [
            {
                "ip": "198.51.100.77",
                "reason": "ip reputation match (feodo_tracker: 198.51.100.77/32)",
                "blocked_at": self._ts(-240),
                "expires_at": self._ts(3360),
                "dry_run": True,
            }
        ]

    def get_suspended_trees(self) -> List[Dict[str, Any]]:
        return [
            {
                "tree_id": 2088,
                "root_pid": 2088,
                "root_start_time_ns": 98765000000,
                "root_exe": "/tmp/<img src=x>/dropper",
                "members": [
                    {
                        "pid": 2088,
                        "start_time_ns": 98765000000,
                        "comm": "<b>evil</b>",
                        "exe_path": "/tmp/<img src=x>/dropper",
                    },
                    {
                        "pid": 2099,
                        "start_time_ns": 98765432100,
                        "comm": "bash",
                        "exe_path": "/usr/bin/bash",
                    },
                ],
                "protected_skipped": 0,
                "rule_id": "reverse_shell_sequence",
                "alert_id": DEMO_ALERT_ID_REV_SHELL,
                "score": 120.0,
                "suspended_at": self._ts(55),
                "kept_suspended": False,
                "dry_run": True,
            }
        ]

    def get_snapshots(self) -> Dict[str, Any]:
        return {
            "btrfs_available": True,
            "source_subvol": "/home",
            "snapshot_dir": "/home/.aegis-snapshots",
            "free_bytes": 42 * 1024 * 1024 * 1024,
            "free_percent": 44.2,
            "snapshots": [
                {
                    "name": "aegis-periodic-20261128T100000Z-abcdef01",
                    "kind": "periodic",
                    "created_at": self._ts(-600),
                    "path": "/home/.aegis-snapshots/aegis-periodic-20261128T100000Z-abcdef01",
                    "read_only": True,
                }
            ],
        }

    def get_rollback_plan(self, name: str) -> Dict[str, Any]:
        return {
            "snapshot_name": name,
            "snapshot_path": f"/home/.aegis-snapshots/{name}",
            "source_subvol": "/home",
            "read_only": True,
            "warning": "Full subvolume rollback is manual; never automated by aegisd.",
            "steps": [
                "1. Boot a Fedora live image or emergency root shell.",
                f"2. Mount Btrfs top-level subvolume and replace @home with a writable clone of {name}.",
            ],
        }

    def get_audit_status(self) -> Dict[str, Any]:
        return {
            "running_tools": [],
            "latest_runs": [
                {
                    "id": "demo-audit-aide",
                    "tool": "aide",
                    "started_at": self._ts(-900),
                    "finished_at": self._ts(-860),
                    "status": "clean",
                    "exit_code": 0,
                    "warnings_count": 0,
                    "score": None,
                    "summary": "AIDE check clean (0 unexpected file changes)",
                    "dry_run": True,
                },
                {
                    "id": "demo-audit-lynis",
                    "tool": "lynis",
                    "started_at": self._ts(-850),
                    "finished_at": self._ts(-800),
                    "status": "warnings",
                    "exit_code": 0,
                    "warnings_count": 2,
                    "score": 81,
                    "summary": "Lynis hardening index 81/100 (2 warnings)",
                    "dry_run": True,
                },
                {
                    "id": "demo-audit-rkhunter",
                    "tool": "rkhunter",
                    "started_at": self._ts(-790),
                    "finished_at": self._ts(-760),
                    "status": "clean",
                    "exit_code": 0,
                    "warnings_count": 0,
                    "score": None,
                    "summary": "rkhunter clean (0 suspect files)",
                    "dry_run": True,
                },
                {
                    "id": "demo-audit-chkrootkit",
                    "tool": "chkrootkit",
                    "started_at": self._ts(-750),
                    "finished_at": self._ts(-730),
                    "status": "clean",
                    "exit_code": 0,
                    "warnings_count": 0,
                    "score": None,
                    "summary": "chkrootkit clean (0 infected binaries)",
                    "dry_run": True,
                },
            ],
            "history": [],
        }

    def get_audit_hygiene(self) -> Dict[str, Any]:
        return {
            "checked_at": self._ts(-30),
            "checks": [
                {
                    "id": "selinux_enforcing",
                    "title": "SELinux Enforcement",
                    "status": "pass",
                    "summary": "SELinux is active in Enforcing mode.",
                    "recommendation": "",
                },
                {
                    "id": "firewall_active",
                    "title": "Host Firewall",
                    "status": "pass",
                    "summary": "Host firewall is active (firewalld).",
                    "recommendation": "",
                },
                {
                    "id": "disk_encryption_luks",
                    "title": "Disk Encryption (LUKS)",
                    "status": "pass",
                    "summary": "Detected 1 dm-crypt/LUKS volume(s).",
                    "recommendation": "",
                },
                {
                    "id": "threat_feeds_fresh",
                    "title": "Threat Intelligence Freshness",
                    "status": "pass",
                    "summary": "All local feeds updated within 24 hours.",
                    "recommendation": "",
                },
                {
                    "id": "audit_recency",
                    "title": "Security Audit Recency",
                    "status": "pass",
                    "summary": "Latest host security audit completed < 7 days ago.",
                    "recommendation": "",
                },
                {
                    "id": "kernel_reboot_pending",
                    "title": "Kernel Reboot Status",
                    "status": "warn",
                    "summary": "Newer kernel installed in /boot than running kernel.",
                    "recommendation": "Reboot workstation at next convenience to apply kernel updates.",
                },
            ],
        }

    def get_db_status(self) -> Dict[str, Any]:
        return {
            "db_path": "/var/lib/aegis/aegis.db",
            "db_size_bytes": 524288,
            "wal_size_bytes": 16384,
            "page_size": 4096,
            "page_count": 128,
            "freelist_count": 4,
            "reclaimable_bytes": 16384,
            "auto_vacuum_mode": "incremental",
        }

    def next_live_event(self) -> Dict[str, Any]:
        self._tick += 1
        return copy.deepcopy(
            {
                "id": f"demo-live-{self._tick:04d}",
                "timestamp": self._ts(100 + self._tick * 2),
                "source": "ebpf_sensor",
                "severity": "info",
                "pid": 5000 + self._tick,
                "process_name": "firefox",
                "summary": f"Demo live telemetry tick #{self._tick} (safe <script>alert(1)</script>)",
                "details": {
                    "sensor": "security_socket_connect",
                    "tick": self._tick,
                    "dest_ip": "198.51.100.42",
                    "dest_port": 443,
                    "raw_label": "<img src=x>",
                },
            }
        )
