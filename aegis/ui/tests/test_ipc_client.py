"""Tests for ReadOnlyIpcClient, bounded line reading, EventStreamWorker, and PollerWorker."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List

_UI_ROOT = str(Path(__file__).resolve().parents[1])
if _UI_ROOT not in sys.path:
    sys.path.insert(0, _UI_ROOT)

from PySide6.QtWidgets import QApplication

from aegis_ui.demo import DEMO_ALERT_ID_REV_SHELL, DemoDataProvider
from aegis_ui.ipc_client import (
    ALLOWED_OPERATOR_ACTION_CMDS,
    ALLOWED_READ_ONLY_CMDS,
    ActionWorker,
    EventStreamWorker,
    IpcClientError,
    OperatorActionViolationError,
    OperatorIpcClient,
    PollerWorker,
    ReadOnlyIpcClient,
    ReadOnlyViolationError,
)
from aegis_ui.models import EventTableModel


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


def _pump_until(predicate, timeout_sec: float = 3.0) -> bool:
    app = _ensure_qapp()
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())


class MockAegisServer:
    """Minimal AF_UNIX JSON-lines mock server mimicking aegisd IPC framing."""

    def __init__(self, sock_path: str, *, drop_first_stream: bool = False, oversize: bool = False) -> None:
        self.sock_path = sock_path
        self.drop_first_stream = drop_first_stream
        self.oversize = oversize
        self.demo = DemoDataProvider()
        self.lock = threading.Lock()
        self.received_cmds: List[str] = []
        self.stream_connections = 0
        self.backfill_served = threading.Event()
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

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

    def _send_line(self, conn: socket.socket, obj: Dict[str, Any]) -> None:
        raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        conn.sendall(raw)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            data = b""
            while b"\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            req = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
            cmd = req.get("cmd", "")
            with self.lock:
                self.received_cmds.append(cmd)

            if self.oversize:
                conn.sendall(b'{"status":"ok","message":"' + (b"A" * 1024) + b'"}\n')
                return

            if cmd == "status":
                self._send_line(conn, {"status": "ok", "message": "running", "data": self.demo.get_status()})
                return
            if cmd == "report":
                self._send_line(conn, {"status": "ok", "message": "report", "data": self.demo.get_report()})
                return
            if cmd == "rules_stats":
                self._send_line(
                    conn,
                    {
                        "status": "ok",
                        "message": "stats",
                        "data": {"type": "rule_stats_report", "rules": self.demo.get_rules_stats()},
                    },
                )
                return
            if cmd == "rules_explain":
                aid = req.get("alert_id", "")
                hit = self.demo.explain_alert(aid)
                if hit is not None:
                    self._send_line(
                        conn,
                        {
                            "status": "ok",
                            "message": "explained",
                            "data": {"type": "alert_explanation", "hit": hit},
                        },
                    )
                else:
                    self._send_line(conn, {"status": "error", "message": f"alert '{aid}' not found"})
                return
            if cmd == "net_list_blocked":
                self._send_line(
                    conn,
                    {
                        "status": "ok",
                        "message": "ok",
                        "data": {"type": "blocked_ips", "entries": self.demo.get_blocked_ips()},
                    },
                )
                return
            if cmd == "tree_list":
                self._send_line(
                    conn,
                    {
                        "status": "ok",
                        "message": "ok",
                        "data": {"type": "suspended_trees", "trees": self.demo.get_suspended_trees()},
                    },
                )
                return
            if cmd == "snapshot_list":
                self._send_line(
                    conn,
                    {"status": "ok", "message": "ok", "data": self.demo.get_snapshots()},
                )
                return
            if cmd == "snapshot_rollback_plan":
                name = req.get("name", "")
                self._send_line(
                    conn,
                    {"status": "ok", "message": "ok", "data": self.demo.get_rollback_plan(name)},
                )
                return
            if cmd == "audit_status":
                self._send_line(
                    conn,
                    {"status": "ok", "message": "ok", "data": self.demo.get_audit_status()},
                )
                return
            if cmd == "audit_hygiene":
                self._send_line(
                    conn,
                    {"status": "ok", "message": "ok", "data": self.demo.get_audit_hygiene()},
                )
                return
            if cmd == "db_status":
                self._send_line(
                    conn,
                    {"status": "ok", "message": "ok", "data": self.demo.get_db_status()},
                )
                return
            if cmd in ALLOWED_OPERATOR_ACTION_CMDS:
                self._send_line(
                    conn,
                    {"status": "ok", "message": f"[dry-run] executed {cmd}", "data": {"cmd": cmd}},
                )
                return
            if cmd == "list_events":
                events = [
                    {
                        "id": "ev-old-1",
                        "timestamp": "2026-11-28T10:00:01Z",
                        "source": "ebpf_sensor",
                        "severity": "info",
                        "pid": 100,
                        "process_name": "sh",
                        "summary": "oldest backfill event",
                        "details": {},
                    },
                    {
                        "id": "ev-overlap-2",
                        "timestamp": "2026-11-28T10:00:02Z",
                        "source": "ebpf_sensor",
                        "severity": "low",
                        "pid": 101,
                        "process_name": "curl",
                        "summary": "overlapping event in both backfill and stream",
                        "details": {},
                    },
                ]
                self._send_line(
                    conn,
                    {
                        "status": "ok",
                        "message": "fetched",
                        "data": {"type": "events", "events": events},
                    },
                )
                self.backfill_served.set()
                return
            if cmd == "subscribe_events":
                with self.lock:
                    self.stream_connections += 1
                    conn_num = self.stream_connections
                self._send_line(
                    conn,
                    {"status": "ok", "message": f"subscribed #{conn_num}"},
                )
                if conn_num == 1:
                    # Wait briefly until backfill request hits server, then push overlapping + new live event.
                    self.backfill_served.wait(timeout=1.5)
                    self._send_line(
                        conn,
                        {
                            "status": "stream_event",
                            "event": {
                                "id": "ev-overlap-2",
                                "timestamp": "2026-11-28T10:00:02Z",
                                "source": "ebpf_sensor",
                                "severity": "low",
                                "pid": 101,
                                "process_name": "curl",
                                "summary": "overlapping event in both backfill and stream",
                                "details": {},
                            },
                        },
                    )
                    self._send_line(
                        conn,
                        {
                            "status": "stream_event",
                            "event": {
                                "id": "ev-live-3",
                                "timestamp": "2026-11-28T10:00:03Z",
                                "source": "ebpf_sensor",
                                "severity": "info",
                                "pid": 102,
                                "process_name": "python3",
                                "summary": "live event before drop",
                                "details": {},
                            },
                        },
                    )
                    if self.drop_first_stream:
                        time.sleep(0.05)
                        return  # Force disconnect to test exponential reconnect
                else:
                    self._send_line(
                        conn,
                        {
                            "status": "stream_event",
                            "event": {
                                "id": "ev-reconnected-4",
                                "timestamp": "2026-11-28T10:00:04Z",
                                "source": "behavior_engine",
                                "severity": "high",
                                "pid": 103,
                                "process_name": "bash",
                                "summary": "event delivered after reconnect",
                                "details": {},
                            },
                        },
                    )
                while not self._stop.is_set():
                    time.sleep(0.05)
                return

            self._send_line(conn, {"status": "error", "message": f"unknown cmd {cmd}"})
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class TestReadOnlyIpcClient(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_qapp()
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="aegis-ui-ipc-test-")
        self.sock_path = os.path.join(self.tmp_dir.name, "aegis.sock")

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_read_only_allowlist_strictly_enforced_before_socket(self) -> None:
        self.assertEqual(
            ALLOWED_READ_ONLY_CMDS,
            frozenset(
                {
                    "status",
                    "list_events",
                    "subscribe_events",
                    "report",
                    "rules_stats",
                    "rules_explain",
                    "net_list_blocked",
                    "tree_list",
                    "snapshot_list",
                    "snapshot_rollback_plan",
                    "audit_status",
                    "audit_hygiene",
                    "db_status",
                }
            ),
        )
        self.assertEqual(
            ALLOWED_OPERATOR_ACTION_CMDS,
            frozenset(
                {
                    "net_unblock_ip",
                    "tree_resume",
                    "tree_kill",
                    "snapshot_create",
                    "snapshot_restore_file",
                    "audit_run",
                    "db_vacuum",
                }
            ),
        )
        # Non-existent socket proves rejection happens BEFORE any socket open/connect.
        client = ReadOnlyIpcClient("/nonexistent/never-opened.sock")
        forbidden_read_only_cmds = [
            "scan",
            "allow_add",
            "allow_remove",
            "allow_list",
            "quarantine_list",
            "quarantine_file",
            "quarantine_restore",
            "rules_reload",
            "rules_test",
            "rule_disable",
            "rule_enable",
            "tree_kill",
            "tree_keep_suspended",
            "tree_resume",
            "net_block_ip",
            "net_unblock_ip",
            "snapshot_create",
            "snapshot_delete",
            "snapshot_restore_file",
            "audit_run",
            "db_vacuum",
            "update",
            "",
            "arbitrary_cmd",
        ]
        for cmd in forbidden_read_only_cmds:
            with self.assertRaises(ReadOnlyViolationError, msg=f"cmd={cmd!r} must be rejected"):
                client.send_request({"cmd": cmd})
        with self.assertRaises(ReadOnlyViolationError):
            client.send_request("not-a-dict")  # type: ignore[arg-type]

        # OperatorIpcClient rejects any command outside the 7 explicit operator actions BEFORE socket.
        op_client = OperatorIpcClient("/nonexistent/never-opened.sock")
        for cmd in ("allow_add", "quarantine_restore", "snapshot_delete", "status", "", "evil"):
            with self.assertRaises(OperatorActionViolationError, msg=f"action cmd={cmd!r} must be rejected"):
                op_client.send_action({"cmd": cmd})
        with self.assertRaises(OperatorActionViolationError):
            op_client.send_action("not-a-dict")  # type: ignore[arg-type]

    def test_bounded_line_cap_rejects_oversized_response(self) -> None:
        srv = MockAegisServer(self.sock_path, oversize=True)
        srv.start()
        try:
            client = ReadOnlyIpcClient(self.sock_path, max_line_bytes=256)
            with self.assertRaises(IpcClientError) as ctx:
                client.get_status()
            self.assertIn("exceeded 256 byte cap", str(ctx.exception))
        finally:
            srv.stop()

    def test_read_only_commands_and_error_handling_against_mock_server(self) -> None:
        srv = MockAegisServer(self.sock_path)
        srv.start()
        try:
            client = ReadOnlyIpcClient(self.sock_path)
            status = client.get_status()
            self.assertTrue(status["dry_run"])
            self.assertEqual(status["ebpf_queue_capacity"], 65536)

            events = client.list_events(limit=500)
            self.assertEqual(len(events), 2)

            report = client.get_report()
            self.assertEqual(len(report["findings"]), 2)
            self.assertEqual(len(report["feeds"]), 2)

            rules = client.get_rules_stats()
            self.assertGreaterEqual(len(rules), 3)

            hit = client.explain_alert(DEMO_ALERT_ID_REV_SHELL)
            self.assertEqual(hit["rule_id"], "reverse_shell_sequence")

            with self.assertRaises(IpcClientError) as ctx:
                client.explain_alert("missing-alert-uuid")
            self.assertIn("not found", str(ctx.exception))
        finally:
            srv.stop()

    def test_event_stream_worker_subscribes_before_backfill_dedups_and_reconnects(self) -> None:
        srv = MockAegisServer(self.sock_path, drop_first_stream=True)
        srv.start()
        model = EventTableModel(max_rows=100)
        connected_msgs: List[str] = []
        disconnected_msgs: List[str] = []

        client = ReadOnlyIpcClient(self.sock_path)
        worker = EventStreamWorker(
            client,
            backfill_limit=500,
            initial_backoff_sec=0.05,
            max_backoff_sec=0.2,
            read_timeout_sec=0.05,
        )
        worker.connected.connect(connected_msgs.append)
        worker.disconnected.connect(disconnected_msgs.append)
        worker.backfill_received.connect(model.add_events)
        worker.event_received.connect(model.add_event)
        worker.start()

        try:
            ok = _pump_until(
                lambda: any(ev.get("id") == "ev-reconnected-4" for ev in model.all_events()),
                timeout_sec=4.0,
            )
            self.assertTrue(ok, "worker must reconnect and receive ev-reconnected-4")

            # Verify subscribe_events ALWAYS happened before list_events backfill on first connect.
            with srv.lock:
                cmds = list(srv.received_cmds)
            self.assertGreaterEqual(len(cmds), 2)
            self.assertEqual(cmds[0], "subscribe_events")
            self.assertEqual(cmds[1], "list_events")

            # Verify exact event.id deduplication across backfill + live stream + reconnect.
            ids = [ev["id"] for ev in model.all_events()]
            self.assertEqual(len(ids), len(set(ids)), f"duplicate event ids found: {ids}")
            self.assertEqual(
                set(ids),
                {"ev-old-1", "ev-overlap-2", "ev-live-3", "ev-reconnected-4"},
            )
            self.assertGreaterEqual(len(connected_msgs), 2)
            self.assertGreaterEqual(len(disconnected_msgs), 1)
        finally:
            worker.stop()
            worker.wait(2500)
            srv.stop()

    def test_poller_worker_polls_report_rules_and_explains(self) -> None:
        srv = MockAegisServer(self.sock_path)
        srv.start()
        reports: List[Dict[str, Any]] = []
        stats: List[List[Dict[str, Any]]] = []
        explained: List[Dict[str, Any]] = []
        explain_errors: List[str] = []

        client = ReadOnlyIpcClient(self.sock_path)
        poller = PollerWorker(client, poll_interval_ms=200)
        poller.report_received.connect(reports.append)
        poller.rules_stats_received.connect(stats.append)
        poller.explain_received.connect(lambda _aid, hit: explained.append(hit))
        poller.explain_failed.connect(lambda _aid, msg: explain_errors.append(msg))
        poller.start()

        try:
            poller.request_explain(DEMO_ALERT_ID_REV_SHELL)
            poller.request_explain("nonexistent-id")
            ok = _pump_until(
                lambda: bool(reports and stats and explained and explain_errors),
                timeout_sec=3.0,
            )
            self.assertTrue(ok, "poller must deliver report, rules_stats, explain, and error")
            self.assertEqual(explained[0]["rule_id"], "reverse_shell_sequence")
            self.assertIn("not found", explain_errors[0])
        finally:
            poller.stop()
            poller.wait(2500)
            srv.stop()

    def test_stages6_to_9_read_only_poller_and_operator_action_worker(self) -> None:
        srv = MockAegisServer(self.sock_path)
        srv.start()
        try:
            op_client = OperatorIpcClient(self.sock_path)
            self.assertEqual(len(op_client.list_blocked_ips()), 1)
            self.assertEqual(len(op_client.list_suspended_trees()), 1)
            snaps = op_client.list_snapshots()
            self.assertTrue(snaps["btrfs_available"])
            plan = op_client.get_snapshot_rollback_plan(snaps["snapshots"][0]["name"])
            self.assertEqual(plan["source_subvol"], "/home")
            self.assertEqual(len(op_client.get_audit_status()["latest_runs"]), 4)
            self.assertEqual(len(op_client.get_audit_hygiene()["checks"]), 6)
            self.assertEqual(op_client.get_db_status()["auto_vacuum_mode"], "incremental")

            # Poller delivers all new Stages 6-9 read-only signals + on-demand rollback plan.
            blocked_res: List[Any] = []
            trees_res: List[Any] = []
            snaps_res: List[Any] = []
            audit_res: List[Any] = []
            hygiene_res: List[Any] = []
            db_res: List[Any] = []
            plans_res: List[Any] = []

            poller = PollerWorker(op_client, poll_interval_ms=200)
            poller.blocked_ips_received.connect(blocked_res.append)
            poller.suspended_trees_received.connect(trees_res.append)
            poller.snapshots_received.connect(snaps_res.append)
            poller.audit_status_received.connect(audit_res.append)
            poller.audit_hygiene_received.connect(hygiene_res.append)
            poller.db_status_received.connect(db_res.append)
            poller.rollback_plan_received.connect(lambda _n, p: plans_res.append(p))
            poller.start()
            try:
                poller.request_rollback_plan(snaps["snapshots"][0]["name"])
                ok = _pump_until(
                    lambda: all((blocked_res, trees_res, snaps_res, audit_res, hygiene_res, db_res, plans_res)),
                    timeout_sec=3.0,
                )
                self.assertTrue(ok, "poller must deliver all Stages 6-9 read-only payloads")
            finally:
                poller.stop()
                poller.wait(2500)

            # ActionWorker executes allowlisted Polkit actions off the GUI thread.
            done: List[Any] = []
            worker = ActionWorker(op_client, {"cmd": "net_unblock_ip", "ip": "198.51.100.77"})
            worker.action_succeeded.connect(lambda cmd, msg, data: done.append((cmd, msg, data)))
            worker.start()
            try:
                self.assertTrue(_pump_until(lambda: bool(done), timeout_sec=3.0))
                self.assertEqual(done[0][0], "net_unblock_ip")
                self.assertIn("dry-run", done[0][1])
            finally:
                worker.wait(2500)

            # Direct helper sanity across remaining allowlisted actions
            self.assertIn("tree_resume", op_client.tree_resume(2088)["message"])
            self.assertIn("tree_kill", op_client.tree_kill(2088)["message"])
            self.assertIn("snapshot_create", op_client.snapshot_create("pre-enforce")["message"])
            self.assertIn(
                "snapshot_restore_file",
                op_client.snapshot_restore_file("snap-1", "alice/doc.txt")["message"],
            )
            self.assertIn("audit_run", op_client.audit_run("aide")["message"])
            self.assertIn("db_vacuum", op_client.db_vacuum()["message"])
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
