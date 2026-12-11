"""Offline unittest suite for Stage 5d `aegis-notify`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import py_compile
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

NOTIFY_ROOT = Path(__file__).resolve().parent.parent
if str(NOTIFY_ROOT) not in sys.path:
    sys.path.insert(0, str(NOTIFY_ROOT))

from aegis_notify.agent import (  # noqa: E402
    COALESCE_WINDOW_SECS,
    EXCESS_GENERATION_COOLDOWN_SECS,
    MIN_NOTIFY_INTERVAL_SECS,
    AegisNotifyAgent,
)
from aegis_notify.dbus_backend import (  # noqa: E402
    DEFAULT_STDBUF_BIN,
    GdbusNotificationBackend,
    GioDbusBindings,
    GioDbusNotificationBackend,
    NotificationBackend,
    NotificationBackendError,
    NotificationSpec,
    build_gdbus_monitor_argv,
    build_gdbus_notify_argv,
    build_notify_gvariant_text,
    parse_gdbus_monitor_line,
    parse_gdbus_notify_return,
)
from aegis_notify.ipc_client import (  # noqa: E402
    ACTION_TIMEOUT_SECS,
    POLKIT_ACTION_TIMEOUT_SECS,
    BoundedLineReader,
    IpcAllowlistError,
    IpcLineTooLongError,
    NotifyIpcClient,
)
from aegis_notify.sanitizer import (  # noqa: E402
    escape_markup_field,
    gvariant_hints_dict,
    gvariant_quote_string,
    gvariant_string_array,
    sanitize_body_lines,
    sanitize_summary,
    validate_quarantine_target_path,
)


class MockNotificationBackend(NotificationBackend):
    """In-memory mock of `org.freedesktop.Notifications` for deterministic offline testing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_id = 1
        self.sent: List[Tuple[int, NotificationSpec]] = []
        self.closed: List[int] = []

    def notify(self, spec: NotificationSpec) -> int:
        with self._lock:
            nid = spec.replaces_id if spec.replaces_id > 0 else self._next_id
            if spec.replaces_id == 0:
                self._next_id += 1
            self.sent.append((nid, spec))
            return nid

    def close(self, notification_id: int) -> None:
        with self._lock:
            self.closed.append(notification_id)

    def start_signal_listener(
        self,
        on_action: Callable[[int, str], None],
        on_closed: Callable[[int, int], None],
        stop_event: threading.Event,
    ) -> None:
        _ = (on_action, on_closed, stop_event)

    def stop(self) -> None:
        pass


class MockAegisdServer:
    """Local AF_UNIX JSON-lines mock server emulating `aegisd` IPC endpoints."""

    def __init__(
        self,
        sock_path: str,
        handler: Callable[[Dict[str, Any], socket.socket], Optional[Dict[str, Any]]],
    ) -> None:
        self.sock_path = sock_path
        self._handler = handler
        self._stop = threading.Event()
        self.received: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            reader = BoundedLineReader(conn, max_line_bytes=1024 * 1024)
            raw = reader.readline()
            if not raw:
                return
            req = json.loads(raw)
            with self._lock:
                self.received.append(req)
            resp = self._handler(req, conn)
            if resp is not None:
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _make_suspended_event(
    *,
    tree_id: int = 4242,
    exe: str = "/tmp/evil_dropper",
    dry_run: bool = True,
    summary: str = "[dry-run] Behavior alert [persistence_write_untrusted] (would_suspend)",
    alert_id: str = "alert-uuid-42",
) -> Dict[str, Any]:
    return {
        "id": alert_id,
        "timestamp": "2026-11-28T14:00:00Z",
        "source": "behavior_engine",
        "severity": "high",
        "pid": tree_id,
        "process_name": "dropper",
        "summary": summary,
        "details": {
            "alert_id": alert_id,
            "rule_id": "persistence_write_untrusted",
            "tree_id": tree_id,
            "target_pid": tree_id,
            "target_comm": "dropper",
            "target_exe": exe,
            "cumulative_score": 75.0,
            "action": "would_suspend" if dry_run else "suspend",
            "requires_operator_action": True,
            "persistent_notification": True,
            "dry_run": dry_run,
        },
    }


class TestSanitizerAndGVariant(unittest.TestCase):
    def test_markup_and_control_char_escaping_and_caps(self) -> None:
        evil = "\x1b[31m<img src='file:///etc/passwd'>\x00<b>FAKE</b> & <a href=\"http://x\">\x85\n\talert"
        escaped = escape_markup_field(evil, max_len=200)
        self.assertNotIn("<img", escaped)
        self.assertNotIn("<b>", escaped)
        self.assertNotIn("<a ", escaped)
        self.assertNotIn("\x1b", escaped)
        self.assertNotIn("\x00", escaped)
        self.assertNotIn("\x85", escaped)
        self.assertIn("&lt;img", escaped)
        self.assertIn("&amp;", escaped)
        self.assertIn("&#x27;", escaped)
        self.assertIn("&quot;", escaped)

        long_text = "A" * 500
        self.assertEqual(len(sanitize_summary(long_text, max_len=160)), 160)
        self.assertTrue(sanitize_summary(long_text, max_len=160).endswith("..."))

        # Entity-safe truncation never splits `&lt;` mid-entity.
        body = sanitize_body_lines(["&lt;" * 30], max_body_len=25)
        self.assertLessEqual(len(body), 25)
        self.assertFalse(body.rstrip(".").endswith("&"))
        self.assertFalse(body.rstrip(".").endswith("&l"))
        self.assertFalse(body.rstrip(".").endswith("&lt"))

    def test_gvariant_encoding_and_quarantine_path_validation(self) -> None:
        quoted = gvariant_quote_string("a'b\\c\nd\x00e")
        self.assertEqual(quoted, "'a\\'b\\\\c\\nde'")
        self.assertEqual(gvariant_string_array([]), "@as []")
        self.assertEqual(gvariant_string_array(["kill", "Kill"]), "['kill', 'Kill']")
        hints = gvariant_hints_dict(
            {"urgency": ("byte", 2), "resident": ("boolean", True), "category": ("string", "security.alert")}
        )
        self.assertEqual(
            hints,
            "{'urgency': <byte 2>, 'resident': <true>, 'category': <'security.alert'>}",
        )

        self.assertEqual(validate_quarantine_target_path("/tmp/dropper"), "/tmp/dropper")
        self.assertIsNone(validate_quarantine_target_path("/memfd:stage2"))
        self.assertIsNone(validate_quarantine_target_path("/tmp/dropper (deleted)"))
        self.assertIsNone(validate_quarantine_target_path("/proc/1234/exe"))
        self.assertIsNone(validate_quarantine_target_path("/sys/kernel/btf/vmlinux"))
        self.assertIsNone(validate_quarantine_target_path("/dev/shm_bad\x00"))
        self.assertIsNone(validate_quarantine_target_path("relative/path"))
        self.assertIsNone(validate_quarantine_target_path(""))


class TestIpcClientSecurityAndReconnect(unittest.TestCase):
    def test_strict_ipc_allowlist_rejects_forbidden_commands_before_socket(self) -> None:
        client = NotifyIpcClient("/nonexistent/should-never-connect.sock")
        for forbidden in [
            {"cmd": "allow_add", "kind": "path", "value": "/tmp/x", "comment": "bad"},
            {"cmd": "allow_remove", "value": "/tmp/x"},
            {"cmd": "quarantine_restore", "id": "q1"},
            {"cmd": "net_block_ip", "ip": "198.51.100.1", "reason": "x"},
            {"cmd": "net_unblock_ip", "ip": "198.51.100.1"},
            {"cmd": "rule_disable", "rule_id": "r1"},
            {"cmd": "tree_keep_suspended", "tree_id": 1},
            {"cmd": "subscribe_events"},
            {"cmd": ""},
            "not-a-dict",
        ]:
            with self.assertRaises(IpcAllowlistError):
                client.send_request(forbidden)  # type: ignore[arg-type]

        self.assertEqual(client.polkit_timeout, POLKIT_ACTION_TIMEOUT_SECS)
        self.assertEqual(client.polkit_timeout, 70.0)
        self.assertEqual(client.action_timeout, ACTION_TIMEOUT_SECS)
        self.assertEqual(client.action_timeout, 10.0)

    def test_stream_reconnect_and_oversized_line_cap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis-notify-reconn-") as tmp:
            sock_path = os.path.join(tmp, "aegis.sock")
            sub_count = {"n": 0}

            def handler(req: Dict[str, Any], conn: socket.socket) -> Optional[Dict[str, Any]]:
                cmd = req.get("cmd")
                if cmd == "status":
                    return {"status": "ok", "message": "ok", "data": {"dry_run": True}}
                if cmd == "subscribe_events":
                    sub_count["n"] += 1
                    n = sub_count["n"]
                    conn.sendall(b'{"status":"ok","message":"subscribed"}\n')
                    if n == 1:
                        ev1 = _make_suspended_event(tree_id=101, alert_id="ev-1")
                        conn.sendall(
                            (json.dumps({"status": "stream_event", "event": ev1}) + "\n").encode("utf-8")
                        )
                        # Close connection to force reconnect (no replay).
                        return None
                    if n == 2:
                        # Emit an oversized line exceeding 1024 byte cap -> triggers clean reconnect.
                        conn.sendall(b"{" + b"A" * 2048 + b"}\n")
                        return None
                    ev2 = _make_suspended_event(tree_id=202, alert_id="ev-2")
                    conn.sendall(
                        (json.dumps({"status": "stream_event", "event": ev2}) + "\n").encode("utf-8")
                    )
                    time.sleep(0.2)
                    return None
                return {"status": "error", "message": "unexpected"}

            srv = MockAegisdServer(sock_path, handler)
            try:
                client = NotifyIpcClient(sock_path, max_line_bytes=1024)
                stop = threading.Event()
                seen: List[str] = []

                def on_event(ev: Dict[str, Any]) -> None:
                    seen.append(str(ev.get("id")))
                    if len(seen) >= 2:
                        stop.set()

                t = threading.Thread(
                    target=client.stream_events,
                    args=(stop, on_event),
                    kwargs={"backoff_schedule": (0.02, 0.05), "poll_timeout": 0.05},
                    daemon=True,
                )
                t.start()
                self.assertTrue(stop.wait(timeout=4.0), f"expected 2 events across reconnects, got {seen}")
                t.join(timeout=2.0)
                self.assertEqual(seen, ["ev-1", "ev-2"])
                self.assertGreaterEqual(sub_count["n"], 3)
            finally:
                srv.close()

    def test_bounded_line_reader_rejects_oversized_line(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(b"x" * 300 + b"\n")
            reader = BoundedLineReader(s1, max_line_bytes=128)
            with self.assertRaises(IpcLineTooLongError):
                reader.readline()
        finally:
            s1.close()
            s2.close()


class TestAgentPolicyActionsAndRateLimit(unittest.TestCase):
    def test_filter_policy_persistent_urgency_and_markup_escaping(self) -> None:
        backend = MockNotificationBackend()
        client = NotifyIpcClient("/nonexistent.sock")
        agent = AegisNotifyAgent(client, backend, min_notify_interval_secs=0.0)

        # Ignored noisy events
        for ignored in [
            {"source": "ebpf_sensor", "severity": "medium", "summary": "exec", "details": {}},
            {"source": "core", "severity": "info", "summary": "started", "details": {}},
            {"source": "static_scanner", "severity": "low", "summary": "clean", "details": {}},
            {"source": "network_defense", "severity": "info", "summary": "unblocked", "details": {}},
            {
                "source": "behavior_engine",
                "severity": "info",
                "summary": "operator kill echo",
                "details": {"action": "tree_kill"},
            },
            {
                "source": "behavior_engine",
                "severity": "low",
                "summary": "logged only",
                "details": {"action": "logged"},
            },
            {
                "source": "behavior_engine",
                "severity": "high",
                "summary": "repeat",
                "details": {"action": "would_warn", "dedup_of_alert_id": "orig-1"},
            },
        ]:
            self.assertIsNone(agent.handle_event(ignored), f"should ignore {ignored}")

        # Persistent suspended-tree alert with attacker markup in exe + summary
        ev = _make_suspended_event(
            tree_id=4242,
            exe="/tmp/<img src=x onerror=1>",
            dry_run=True,
            summary="[dry-run] <b>spoof</b> & <a href='http://evil'>click</a>",
        )
        nid = agent.handle_event(ev)
        self.assertIsNotNone(nid)
        self.assertEqual(len(backend.sent), 1)
        _, spec = backend.sent[0]
        self.assertTrue(spec.summary.startswith("[DRY-RUN] "))
        self.assertEqual(spec.urgency, 2)
        self.assertTrue(spec.resident)
        self.assertEqual(spec.expire_timeout_ms, 0)
        self.assertEqual(
            [k for k, _ in spec.actions],
            ["default", "kill", "quarantine", "allow_once", "details"],
        )
        self.assertNotIn("<img", spec.body)
        self.assertNotIn("<b>", spec.body)
        self.assertIn("&lt;img", spec.body)

        # Non-suspended critical scanner alert omits kill & allow_once, keeps default, quarantine & details.
        scan_ev = {
            "id": "scan-1",
            "source": "static_scanner",
            "severity": "critical",
            "summary": "fanotify exec verdict [DRY_RUN_ALLOW]: yara matched EvilRule",
            "details": {
                "path": "/tmp/malware.elf",
                "signature": "EvilRule",
                "action_taken": "DRY_RUN_ALLOW",
            },
        }
        nid2 = agent.handle_event(scan_ev)
        self.assertIsNotNone(nid2)
        _, spec2 = backend.sent[1]
        self.assertFalse(spec2.resident)
        self.assertEqual(spec2.expire_timeout_ms, 10_000)
        self.assertEqual([k for k, _ in spec2.actions], ["default", "quarantine", "details"])

        # Network defense alert emits BOTH default ("Open Aegis") and details ("Details") so
        # KDE renders a visible Details button AND supports notification body-click.
        net_ev = {
            "id": "net-1",
            "source": "network_defense",
            "severity": "high",
            "summary": "[dry-run] Network IP block: would_block_ip 198.51.100.42 for 60s",
            "details": {
                "action": "net_block_ip",
                "ip": "198.51.100.42",
                "reason": "notify smoke test",
                "dry_run": True,
            },
        }
        nid3 = agent.handle_event(net_ev)
        self.assertIsNotNone(nid3)
        _, spec3 = backend.sent[2]
        self.assertEqual(
            spec3.actions,
            [("default", "Open Aegis"), ("details", "Details")],
        )
        net_argv = build_gdbus_notify_argv(spec3)
        self.assertIn("['default', 'Open Aegis', 'details', 'Details']", net_argv)
        agent.shutdown()

    def test_action_dispatch_kill_quarantine_allow_once_details_and_stale_ids(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis-notify-act-") as tmp:
            sock_path = os.path.join(tmp, "aegis.sock")

            def handler(req: Dict[str, Any], _conn: socket.socket) -> Dict[str, Any]:
                cmd = req.get("cmd")
                if cmd == "tree_kill":
                    return {"status": "ok", "message": f"[dry-run] would kill tree {req['tree_id']}"}
                if cmd == "tree_resume":
                    return {"status": "ok", "message": f"[dry-run] would resume tree {req['tree_id']}"}
                if cmd == "quarantine_file":
                    return {"status": "ok", "message": f"[dry-run] would quarantine '{req['path']}'"}
                if cmd == "rules_explain":
                    return {
                        "status": "ok",
                        "message": "ok",
                        "data": {
                            "hit": {
                                "rule_id": "persistence_write_untrusted",
                                "action": "would_suspend",
                                "cumulative_score": 75.0,
                                "target_exe": "/tmp/evil",
                                "reason": "matched <a href='http://bad'>chain</a>",
                                "matched_events": [{"event_type": "persistence_write"}],
                            }
                        },
                    }
                return {"status": "error", "message": "unknown"}

            srv = MockAegisdServer(sock_path, handler)
            try:
                backend = MockNotificationBackend()
                client = NotifyIpcClient(sock_path)
                launched_ui: List[List[str]] = []

                # Case 1: --ui-bin missing -> Details falls back to rules_explain toast.
                agent = AegisNotifyAgent(
                    client,
                    backend,
                    ui_bin=os.path.join(tmp, "missing-aegis-ui"),
                    ui_launcher=launched_ui.append,
                )

                # Suspended alert with valid path -> test quarantine, details (rules_explain), and kill.
                nid1 = agent.handle_event(_make_suspended_event(tree_id=501, exe="/tmp/evil", alert_id="a-501"))
                assert nid1 is not None

                f_q = agent.handle_action_invoked(nid1, "quarantine")
                assert f_q is not None
                f_q.result(timeout=3.0)

                f_d = agent.handle_action_invoked(nid1, "details")
                assert f_d is not None
                f_d.result(timeout=3.0)
                self.assertEqual(launched_ui, [])
                # Verify explanation toast escaped `<a href=...>`
                explain_specs = [s for _, s in backend.sent if "Explanation" in s.summary]
                self.assertEqual(len(explain_specs), 1)
                self.assertNotIn("<a ", explain_specs[0].body)
                self.assertIn("&lt;a ", explain_specs[0].body)

                f_k = agent.handle_action_invoked(nid1, "kill")
                assert f_k is not None
                f_k.result(timeout=3.0)
                self.assertIn(nid1, backend.closed)

                # Stale notification ID after close must be ignored with ZERO new IPC calls.
                prev_count = len(srv.received)
                self.assertIsNone(agent.handle_action_invoked(nid1, "kill"))
                self.assertIsNone(agent.handle_action_invoked(999999, "kill"))
                self.assertEqual(len(srv.received), prev_count)

                # Suspended alert on /memfd:stage2 -> Quarantine button NOT offered; Allow-once -> tree_resume.
                nid2 = agent.handle_event(_make_suspended_event(tree_id=502, exe="/memfd:stage2", alert_id="a-502"))
                assert nid2 is not None
                spec2 = [s for i, s in backend.sent if i == nid2][-1]
                self.assertNotIn("quarantine", [k for k, _ in spec2.actions])
                self.assertIsNone(agent.handle_action_invoked(nid2, "quarantine"))

                f_r = agent.handle_action_invoked(nid2, "allow_once")
                assert f_r is not None
                f_r.result(timeout=3.0)
                self.assertIn(nid2, backend.closed)

                cmds_sent = [r["cmd"] for r in srv.received]
                self.assertEqual(cmds_sent, ["quarantine_file", "rules_explain", "tree_kill", "tree_resume"])
                self.assertNotIn("allow_add", cmds_sent)
                agent.shutdown()

                # Case 2: --ui-bin exists & is executable -> both `default` (body click) and `details`
                # launch `aegis-ui --socket <socket_path> --alert-id <safe_id>` with fixed argv,
                # while rejecting unsafe/leading-dash alert_ids.
                fake_ui = os.path.join(tmp, "aegis-ui")
                Path(fake_ui).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(fake_ui, 0o755)
                agent2 = AegisNotifyAgent(
                    client,
                    backend,
                    ui_bin=fake_ui,
                    ui_launcher=launched_ui.append,
                )
                nid3 = agent2.handle_event(_make_suspended_event(tree_id=503, exe="/tmp/evil;id", alert_id="a-503"))
                assert nid3 is not None
                f_ui = agent2.handle_action_invoked(nid3, "details")
                assert f_ui is not None
                f_ui.result(timeout=3.0)

                f_def = agent2.handle_action_invoked(nid3, "default")
                assert f_def is not None
                f_def.result(timeout=3.0)

                # Unsafe alert_ids (leading `-` or whitespace/metacharacters) MUST be omitted from argv.
                nid_bad1 = agent2.handle_event(_make_suspended_event(tree_id=504, exe="/tmp/evil", alert_id="--demo"))
                assert nid_bad1 is not None
                f_b1 = agent2.handle_action_invoked(nid_bad1, "details")
                assert f_b1 is not None
                f_b1.result(timeout=3.0)

                nid_bad2 = agent2.handle_event(_make_suspended_event(tree_id=505, exe="/tmp/evil", alert_id="id;rm -rf /"))
                assert nid_bad2 is not None
                f_b2 = agent2.handle_action_invoked(nid_bad2, "details")
                assert f_b2 is not None
                f_b2.result(timeout=3.0)

                self.assertEqual(
                    launched_ui,
                    [
                        [fake_ui, "--socket", sock_path, "--alert-id", "a-503"],
                        [fake_ui, "--socket", sock_path, "--alert-id", "a-503"],
                        [fake_ui, "--socket", sock_path],
                        [fake_ui, "--socket", sock_path],
                    ],
                )
                agent2.shutdown()
            finally:
                srv.close()

    def test_burst_rate_limit_dedup_replaces_id_and_persistent_bypass(self) -> None:
        fake_now = [100.0]
        backend = MockNotificationBackend()
        client = NotifyIpcClient("/nonexistent.sock")
        agent = AegisNotifyAgent(
            client,
            backend,
            clock=lambda: fake_now[0],
            burst_capacity=5.0,
            refill_interval_secs=3.0,
            min_notify_interval_secs=0.0,
        )

        # Duplicate alert while active reuses `replaces_id`.
        ev_dup = {
            "id": "w-1",
            "source": "behavior_engine",
            "severity": "medium",
            "summary": "warn 1",
            "details": {"rule_id": "r_warn", "target_exe": "/tmp/a", "action": "would_warn"},
        }
        nid_first = agent.handle_event(ev_dup)
        nid_second = agent.handle_event(ev_dup)
        self.assertEqual(nid_first, nid_second)
        self.assertEqual(backend.sent[1][1].replaces_id, nid_first)

        # Burst 20 distinct normal alerts -> only remaining 3 tokens (5 total burst) pass!
        delivered = 2
        for i in range(20):
            ev = {
                "id": f"b-{i}",
                "source": "behavior_engine",
                "severity": "high",
                "summary": f"burst {i}",
                "details": {"rule_id": f"rule_{i}", "target_exe": f"/tmp/b_{i}", "action": "would_warn"},
            }
            if agent.handle_event(ev) is not None:
                delivered += 1
        self.assertEqual(delivered, 5)

        # Token bucket is now 0, yet a persistent suspended-tree alert MUST bypass immediately!
        nid_susp = agent.handle_event(_make_suspended_event(tree_id=777, dry_run=False))
        self.assertIsNotNone(nid_susp)
        _, susp_spec = backend.sent[-1]
        self.assertEqual(susp_spec.urgency, 2)
        self.assertTrue(susp_spec.resident)
        self.assertEqual(susp_spec.expire_timeout_ms, 0)

        # Advancing clock by 3 s refills 1 token for normal alerts.
        fake_now[0] += 3.0
        ev_after = {
            "id": "after-refill",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "after refill",
            "details": {"rule_id": "rule_after", "target_exe": "/tmp/after", "action": "would_warn"},
        }
        self.assertIsNotNone(agent.handle_event(ev_after))
        agent.shutdown()

    def test_burst_coalescing_distinct_tmp_paths_and_global_rate_cap(self) -> None:
        fake_now = [100.0]
        backend = MockNotificationBackend()
        client = NotifyIpcClient("/nonexistent.sock")
        # Uses production defaults: 10 s coalesce window, 0.5 s global rate cap.
        agent = AegisNotifyAgent(client, backend, clock=lambda: fake_now[0])
        self.assertEqual(COALESCE_WINDOW_SECS, 10.0)
        self.assertEqual(MIN_NOTIFY_INTERVAL_SECS, 0.5)

        # Simulate a `cargo test` storm: 20 rapid alerts with distinct `/tmp/<uuid>` paths
        # under the same `(source, rule_id)` arriving within 0.2 s.
        nids: List[Optional[int]] = []
        for i in range(20):
            ev = {
                "id": f"storm-{i}",
                "source": "behavior_engine",
                "severity": "high",
                "summary": f"[dry-run] test storm {i}",
                "details": {
                    "rule_id": "persistence_write_untrusted",
                    "target_exe": f"/tmp/aegis-test-uuid-{i:04x}",
                    "action": "would_warn",
                    "dry_run": True,
                },
            }
            nids.append(agent.handle_event(ev))
            fake_now[0] += 0.01

        # Global 0.5 s rate cap + coalescing collapses all 20 into ONE initial notification.
        self.assertEqual(len(backend.sent), 1)
        first_nid = nids[0]
        self.assertIsNotNone(first_nid)
        assert first_nid is not None
        self.assertTrue(all(x is None for x in nids[1:]))

        # 0.6 s later (past 0.5 s cap, within 10 s coalesce window), another distinct `/tmp/<uuid>`
        # path under the same `(source, rule_id)` updates in-place via `replaces_id`.
        fake_now[0] += 0.6
        ev_21 = {
            "id": "storm-20",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "[dry-run] test storm 20",
            "details": {
                "rule_id": "persistence_write_untrusted",
                "target_exe": "/tmp/aegis-test-uuid-00ff",
                "action": "would_warn",
                "dry_run": True,
            },
        }
        nid_21 = agent.handle_event(ev_21)
        self.assertEqual(nid_21, first_nid)
        self.assertEqual(len(backend.sent), 2)
        _, updated_spec = backend.sent[1]
        self.assertEqual(updated_spec.replaces_id, first_nid)
        self.assertIn("21 matching alerts", updated_spec.body)

        # Another distinct `/tmp/<uuid>` path 0.6 s later STILL updates the exact same notification.
        fake_now[0] += 0.6
        ev_22 = {
            "id": "storm-21",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "[dry-run] test storm 21",
            "details": {
                "rule_id": "persistence_write_untrusted",
                "target_exe": "/tmp/aegis-test-uuid-0100",
                "action": "would_warn",
                "dry_run": True,
            },
        }
        nid_22 = agent.handle_event(ev_22)
        self.assertEqual(nid_22, first_nid)
        self.assertEqual(backend.sent[2][1].replaces_id, first_nid)
        # Across 22 distinct `/tmp/<uuid>` events, only 1 unique notification ID was ever created.
        unique_ids = {nid for nid, _ in backend.sent}
        self.assertEqual(unique_ids, {first_nid})
        agent.shutdown()

    def test_excess_notification_generation_triggers_cooldown_without_spam(self) -> None:
        class FlakyExcessBackend(MockNotificationBackend):
            def __init__(self) -> None:
                super().__init__()
                self.calls = 0
                self.fail_excess = True

            def notify(self, spec: NotificationSpec) -> int:
                self.calls += 1
                if self.fail_excess:
                    raise NotificationBackendError(
                        "GDBus.Error:org.freedesktop.Notifications.Error.ExcessNotificationGeneration: Too many notifications"
                    )
                return super().notify(spec)

        fake_now = [200.0]
        backend = FlakyExcessBackend()
        client = NotifyIpcClient("/nonexistent.sock")
        agent = AegisNotifyAgent(client, backend, clock=lambda: fake_now[0])
        self.assertEqual(EXCESS_GENERATION_COOLDOWN_SECS, 10.0)

        ev1 = {
            "id": "ex-1",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "first alert",
            "details": {"rule_id": "r1", "target_exe": "/tmp/e1", "action": "would_warn"},
        }
        # First call hits ExcessNotificationGeneration -> returns None, does NOT crash.
        self.assertIsNone(agent.handle_event(ev1))
        self.assertEqual(backend.calls, 1)

        # During the 10 s cooldown, further alerts MUST NOT call backend.notify (zero retry spam).
        fake_now[0] += 1.0
        ev2 = {
            "id": "ex-2",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "second alert during cooldown",
            "details": {"rule_id": "r2", "target_exe": "/tmp/e2", "action": "would_warn"},
        }
        self.assertIsNone(agent.handle_event(ev2))
        fake_now[0] += 4.0
        self.assertIsNone(agent.handle_event(_make_suspended_event(tree_id=888)))
        self.assertEqual(backend.calls, 1)

        # After 10 s cooldown expires, delivery resumes cleanly.
        backend.fail_excess = False
        fake_now[0] += 5.5  # total elapsed = 10.5 s > 10.0 s
        ev3 = {
            "id": "ex-3",
            "source": "behavior_engine",
            "severity": "high",
            "summary": "alert after cooldown",
            "details": {"rule_id": "r3", "target_exe": "/tmp/e3", "action": "would_warn"},
        }
        nid = agent.handle_event(ev3)
        self.assertIsNotNone(nid)
        self.assertEqual(backend.calls, 2)
        agent.shutdown()


class TestGdbusParsersMonitorAndPackaging(unittest.TestCase):
    def test_gdbus_notify_return_and_monitor_parsers_with_and_without_uint32(self) -> None:
        self.assertEqual(parse_gdbus_notify_return("(uint32 42,)\n"), 42)
        self.assertEqual(parse_gdbus_notify_return("(42,)"), 42)

        self.assertEqual(
            parse_gdbus_monitor_line(
                "/org/freedesktop/Notifications: org.freedesktop.Notifications.ActionInvoked (uint32 42, 'kill')"
            ),
            ("ActionInvoked", 42, "kill"),
        )
        self.assertEqual(
            parse_gdbus_monitor_line(
                "/org/freedesktop/Notifications: org.freedesktop.Notifications.ActionInvoked (42, 'allow_once')"
            ),
            ("ActionInvoked", 42, "allow_once"),
        )
        self.assertEqual(
            parse_gdbus_monitor_line(
                "/org/freedesktop/Notifications: org.freedesktop.Notifications.NotificationClosed (uint32 42, uint32 2)"
            ),
            ("NotificationClosed", 42, 2),
        )
        self.assertEqual(
            parse_gdbus_monitor_line(
                "/org/freedesktop/Notifications: org.freedesktop.Notifications.NotificationClosed (42, 2)"
            ),
            ("NotificationClosed", 42, 2),
        )
        self.assertIsNone(parse_gdbus_monitor_line("Monitoring signals from all objects owned by org.freedesktop.Notifications"))

        argv = build_gdbus_notify_argv(
            NotificationSpec(
                summary="Aegis",
                body="Line 1",
                actions=[("kill", "Kill"), ("details", "Details")],
                urgency=2,
                resident=True,
                expire_timeout_ms=0,
            )
        )
        self.assertEqual(argv[0], "/usr/bin/gdbus")
        self.assertIn("uint32 0", argv)
        self.assertIn("['kill', 'Kill', 'details', 'Details']", argv)
        self.assertTrue(any("<byte 2>" in a and "<true>" in a for a in argv))
        self.assertEqual(argv[-1], "int32 0")

        # Verify `build_gdbus_monitor_argv` wraps with `stdbuf -oL` when present, and falls back cleanly.
        if os.path.isfile(DEFAULT_STDBUF_BIN) and os.access(DEFAULT_STDBUF_BIN, os.X_OK):
            mon_argv = build_gdbus_monitor_argv()
            self.assertEqual(mon_argv[:3], [DEFAULT_STDBUF_BIN, "-oL", "/usr/bin/gdbus"])
        mon_no_stdbuf = build_gdbus_monitor_argv(stdbuf_bin="/nonexistent/stdbuf")
        self.assertEqual(mon_no_stdbuf[:2], ["/usr/bin/gdbus", "monitor"])

    def test_gdbus_monitor_restarts_automatically_after_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis-gdbus-mock-") as tmp:
            counter_file = os.path.join(tmp, "runs.txt")
            mock_gdbus = os.path.join(tmp, "mock_gdbus")
            script = (
                "#!/usr/bin/python3\n"
                "import sys, time\n"
                f"p = {counter_file!r}\n"
                "try:\n"
                "    n = int(open(p).read().strip()) + 1\n"
                "except Exception:\n"
                "    n = 1\n"
                "open(p, 'w').write(str(n))\n"
                "if n == 1:\n"
                "    print(\"/org/freedesktop/Notifications: org.freedesktop.Notifications.ActionInvoked (uint32 10, 'kill')\", flush=True)\n"
                "    sys.exit(1)\n"
                "else:\n"
                "    print(\"/org/freedesktop/Notifications: org.freedesktop.Notifications.NotificationClosed (10, 2)\", flush=True)\n"
                "    time.sleep(2)\n"
            )
            Path(mock_gdbus).write_text(script, encoding="utf-8")
            os.chmod(mock_gdbus, 0o755)

            backend = GdbusNotificationBackend(
                gdbus_bin=mock_gdbus, monitor_backoff=(0.05,)
            )
            stop = threading.Event()
            got_action: List[Tuple[int, str]] = []
            got_closed: List[Tuple[int, int]] = []
            done = threading.Event()

            def on_act(nid: int, key: str) -> None:
                got_action.append((nid, key))

            def on_cls(nid: int, reason: int) -> None:
                got_closed.append((nid, reason))
                done.set()

            backend.start_signal_listener(on_act, on_cls, stop)
            try:
                self.assertTrue(
                    done.wait(timeout=4.0),
                    f"expected monitor restart and second signal, got action={got_action} closed={got_closed}",
                )
                self.assertEqual(got_action, [(10, "kill")])
                self.assertEqual(got_closed, [(10, 2)])
            finally:
                stop.set()
                backend.stop()

    def test_user_service_draft_cli_argparse_and_py_compile(self) -> None:
        unit_text = (NOTIFY_ROOT / "aegis-notify.service").read_text(encoding="utf-8")
        self.assertIn("NoNewPrivileges=true", unit_text)
        self.assertIn("UMask=0077", unit_text)
        self.assertIn("Restart=on-failure", unit_text)
        self.assertIn("RestartSec=3s", unit_text)
        # Must NOT contain directives that fail in unprivileged `systemd --user` with 226/NAMESPACE.
        self.assertNotIn("ProtectSystem=strict", unit_text)
        self.assertNotIn("PrivateTmp=true", unit_text)
        self.assertNotIn("ReadOnlyPaths=/", unit_text)

        # CLI entrypoint parse_args check
        loader = importlib.machinery.SourceFileLoader(
            "aegis_notify_cli", str(NOTIFY_ROOT / "aegis-notify")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        args = mod.parse_args(["--socket", "/tmp/s.sock", "--ui-bin", "/tmp/ui", "--log-level", "DEBUG"])
        self.assertEqual(args.socket, "/tmp/s.sock")
        self.assertEqual(args.ui_bin, "/tmp/ui")
        self.assertEqual(args.log_level, "DEBUG")
        self.assertEqual(args.backend, "gio")

        # Entrypoint must be executable
        mode = os.stat(NOTIFY_ROOT / "aegis-notify").st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR))

        # py_compile every Python file under notify/ into a temp .pyc path (zero __pycache__ in repo).
        py_files = [
            NOTIFY_ROOT / "aegis-notify",
            NOTIFY_ROOT / "aegis_notify" / "__init__.py",
            NOTIFY_ROOT / "aegis_notify" / "sanitizer.py",
            NOTIFY_ROOT / "aegis_notify" / "ipc_client.py",
            NOTIFY_ROOT / "aegis_notify" / "dbus_backend.py",
            NOTIFY_ROOT / "aegis_notify" / "agent.py",
            NOTIFY_ROOT / "tests" / "test_notify.py",
        ]
        with tempfile.TemporaryDirectory(prefix="aegis-notify-pyc-") as ctmp:
            for idx, src in enumerate(py_files):
                py_compile.compile(str(src), cfile=os.path.join(ctmp, f"m_{idx}.pyc"), doraise=True)

    def test_gio_dbus_library_loads_and_parses_full_notify_gvariant_tuple(self) -> None:
        import ctypes

        lib = GioDbusBindings()
        # Construct backend offline (must not touch live session bus until notify/listener starts).
        backend = GioDbusNotificationBackend(bindings=lib)
        self.assertIsNotNone(backend)

        lib.glib.g_variant_get_variant.argtypes = [ctypes.c_void_p]
        lib.glib.g_variant_get_variant.restype = ctypes.c_void_p
        lib.glib.g_variant_get_byte.argtypes = [ctypes.c_void_p]
        lib.glib.g_variant_get_byte.restype = ctypes.c_ubyte
        lib.glib.g_variant_get_boolean.argtypes = [ctypes.c_void_p]
        lib.glib.g_variant_get_boolean.restype = ctypes.c_int

        spec = NotificationSpec(
            app_name="Aegis",
            replaces_id=42,
            app_icon="dialog-warning",
            summary="[DRY-RUN] Aegis: Process Tree Suspended",
            body="Rule: persistence_write_untrusted\nTarget: /tmp/evil's\\path",
            actions=[
                ("default", "Open Aegis"),
                ("kill", "Kill"),
                ("details", "Details"),
            ],
            urgency=2,
            resident=True,
            category="security.alert",
            expire_timeout_ms=0,
        )
        text = build_notify_gvariant_text(spec)
        variant = lib.parse_variant(b"(susssasa{sv}i)", text)
        try:
            self.assertEqual(lib.glib.g_variant_get_type_string(variant), b"(susssasa{sv}i)")
            self.assertEqual(lib.glib.g_variant_n_children(variant), 8)

            # Child 0: app_name (s)
            c0 = lib.glib.g_variant_get_child_value(variant, 0)
            try:
                self.assertEqual(lib.glib.g_variant_get_string(c0, None), b"Aegis")
            finally:
                lib.variant_unref(c0)

            # Child 1: replaces_id (u)
            c1 = lib.glib.g_variant_get_child_value(variant, 1)
            try:
                self.assertEqual(lib.glib.g_variant_get_uint32(c1), 42)
            finally:
                lib.variant_unref(c1)

            # Child 5: actions (as) -> ['default', 'Open Aegis', 'kill', 'Kill', 'details', 'Details']
            c5 = lib.glib.g_variant_get_child_value(variant, 5)
            try:
                n_act = lib.glib.g_variant_n_children(c5)
                self.assertEqual(n_act, 6)
                parsed_actions: List[str] = []
                for idx in range(n_act):
                    item = lib.glib.g_variant_get_child_value(c5, idx)
                    try:
                        parsed_actions.append(lib.glib.g_variant_get_string(item, None).decode("utf-8"))
                    finally:
                        lib.variant_unref(item)
                self.assertEqual(
                    parsed_actions,
                    ["default", "Open Aegis", "kill", "Kill", "details", "Details"],
                )
            finally:
                lib.variant_unref(c5)

            # Child 6: hints (a{sv}) -> verify exact byte 2 urgency & boolean resident=True
            c6 = lib.glib.g_variant_get_child_value(variant, 6)
            try:
                self.assertEqual(lib.glib.g_variant_get_type_string(c6), b"a{sv}")
                self.assertEqual(lib.glib.g_variant_n_children(c6), 4)
                parsed_hints: Dict[str, Any] = {}
                for idx in range(lib.glib.g_variant_n_children(c6)):
                    entry = lib.glib.g_variant_get_child_value(c6, idx)
                    try:
                        k_var = lib.glib.g_variant_get_child_value(entry, 0)
                        v_box = lib.glib.g_variant_get_child_value(entry, 1)
                        try:
                            key = lib.glib.g_variant_get_string(k_var, None).decode("utf-8")
                            inner = lib.glib.g_variant_get_variant(v_box)
                            try:
                                tsig = lib.glib.g_variant_get_type_string(inner)
                                if tsig == b"y":
                                    parsed_hints[key] = int(lib.glib.g_variant_get_byte(inner))
                                elif tsig == b"b":
                                    parsed_hints[key] = bool(lib.glib.g_variant_get_boolean(inner))
                                elif tsig == b"s":
                                    parsed_hints[key] = lib.glib.g_variant_get_string(inner, None).decode("utf-8")
                            finally:
                                lib.variant_unref(inner)
                        finally:
                            lib.variant_unref(k_var)
                            lib.variant_unref(v_box)
                    finally:
                        lib.variant_unref(entry)
                self.assertEqual(parsed_hints["urgency"], 2)
                self.assertIs(parsed_hints["resident"], True)
                self.assertEqual(parsed_hints["category"], "security.alert")
                self.assertEqual(parsed_hints["desktop-entry"], "aegis-ui")
            finally:
                lib.variant_unref(c6)

            # Child 7: expire_timeout_ms (i)
            c7 = lib.glib.g_variant_get_child_value(variant, 7)
            try:
                self.assertEqual(lib.glib.g_variant_get_int32(c7), 0)
            finally:
                lib.variant_unref(c7)
        finally:
            lib.variant_unref(variant)

        # Also verify signal unpackers & CloseNotification `(u)` parsing via real GLib GVariant.
        act_v = lib.parse_variant(b"(us)", "(uint32 42, 'details')")
        try:
            self.assertEqual(lib.unpack_action_invoked(act_v), (42, "details"))
        finally:
            lib.variant_unref(act_v)

        cls_v = lib.parse_variant(b"(uu)", "(uint32 42, uint32 2)")
        try:
            self.assertEqual(lib.unpack_notification_closed(cls_v), (42, 2))
        finally:
            lib.variant_unref(cls_v)

        close_v = lib.parse_variant(b"(u)", "(uint32 42,)")
        try:
            self.assertEqual(lib.extract_uint32_tuple_first(close_v), 42)
        finally:
            lib.variant_unref(close_v)


if __name__ == "__main__":
    unittest.main()
