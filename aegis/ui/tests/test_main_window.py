"""Offscreen PySide6 widget smoke tests for AegisMainWindow, plain-text safety, explain fallback, and tray."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_UI_ROOT = str(Path(__file__).resolve().parents[1])
if _UI_ROOT not in sys.path:
    sys.path.insert(0, _UI_ROOT)

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit, QPushButton

from aegis_ui.demo import (
    DEMO_ALERT_ID_REV_SHELL,
    DEMO_ALERT_ID_RWX,
    DEMO_ALERT_ID_UNEXPLAINED,
)
from aegis_ui.main_window import AegisMainWindow


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


class TestMainWindowOffscreen(unittest.TestCase):
    def setUp(self) -> None:
        self.app = _ensure_qapp()
        self.win = AegisMainWindow(demo=True, start_workers=False)

    def tearDown(self) -> None:
        self.win.shutdown()
        self.win.close()
        self.app.processEvents()

    def test_demo_smoke_all_eight_tabs_and_tray_and_action_buttons(self) -> None:
        # 8 tabs in exact order (Stages 1-10)
        tab_titles = [self.win.tabs.tabText(i) for i in range(self.win.tabs.count())]
        self.assertEqual(
            tab_titles,
            [
                "Overview",
                "Live Events",
                "Alerts",
                "Rules Stats",
                "Findings",
                "Network & DNS",
                "Ransomware & Snapshots",
                "Audits, Hygiene & DB",
            ],
        )

        # Switch through all 8 tabs cleanly
        for i in range(8):
            self.win.tabs.setCurrentIndex(i)
            self.app.processEvents()

        # Overview displays status, drops, queue, fanotify, proc-tree, scand
        self.assertIn("DRY-RUN", self.win._overview_labels["mode"].text())
        self.assertIn("1 timeouts", self.win._overview_labels["fanotify"].text())
        self.assertIn("14/65536", self.win._overview_labels["ebpf_queue"].text())
        self.assertIn("mmap_exec=2", self.win._overview_labels["dropped_kernel_rb"].text())
        self.assertIn("mprotect_exec=2", self.win._overview_labels["dropped_userspace_queue"].text())
        self.assertIn("318/16384", self.win._overview_labels["proc_tree"].text())
        self.assertIn("ONLINE (pid=4120", self.win._overview_labels["scand_worker"].text())

        # Rules Stats & Findings tabs populated
        self.assertEqual(self.win.rule_stats_model.rowCount(), 3)
        self.win.rules_stats_view.setCurrentIndex(self.win.rule_stats_model.index(0, 0))
        self.assertIn("reverse_shell_sequence", self.win.rule_detail_panel.toPlainText())

        self.assertEqual(self.win.findings_model.rowCount(), 2)
        self.assertEqual(self.win.feeds_model.rowCount(), 2)
        self.win.findings_view.setCurrentIndex(self.win.findings_model.index(0, 0))
        self.assertIn("ebpf-ringbuf-drop-spike", self.win.finding_detail_panel.toPlainText())

        # Network & DNS tab populated
        self.assertIn("1420 exact IPs", self.win.network_summary_label.text())
        self.assertEqual(self.win.blocked_ips_model.rowCount(), 1)

        # Ransomware & Snapshots tab populated + rollback plan viewer
        self.assertIn("ACTIVE (/home", self.win.ransomware_summary_label.text())
        self.assertEqual(self.win.suspended_trees_model.rowCount(), 1)
        self.assertEqual(self.win.snapshots_model.rowCount(), 1)
        self.win.snapshots_view.setCurrentIndex(self.win.snapshots_model.index(0, 0))
        self.win._on_view_rollback_plan_clicked()
        self.assertIn("Manual Recovery Steps", self.win.snapshot_plan_panel.toPlainText())

        # Audits, Hygiene & DB tab populated + Enforce Readiness (doctor) summary
        self.assertEqual(self.win.audit_runs_model.rowCount(), 4)
        self.assertEqual(self.win.hygiene_checks_model.rowCount(), 6)
        self.win.hygiene_checks_view.setCurrentIndex(self.win.hygiene_checks_model.index(5, 0))
        self.assertIn("Reboot workstation", self.win.hygiene_detail_panel.toPlainText())
        self.assertIn("auto_vacuum=incremental", self.win.db_status_label.text())
        self.assertIn("READY WITH WARNINGS", self.win.doctor_summary_panel.toPlainText())
        self.assertIn("kernel_reboot_pending (warn)", self.win.doctor_summary_panel.toPlainText())

        # Tray icon tooltip & menu: ONLY Show/Hide and Quit
        self.assertIn("DRY-RUN", self.win.tray_icon.toolTip())
        menu_texts = [a.text() for a in self.win.tray_menu.actions() if not a.isSeparator()]
        self.assertEqual(menu_texts, ["Show / Hide", "Quit"])

        # Confirm explicit operator action buttons exist and are confirmation-gated with [DRY-RUN]
        buttons = [b.text() for b in self.win.findChildren(QPushButton)]
        for expected in (
            "Pause",
            "Unblock Selected IP (Polkit)",
            "Resume Tree (Polkit)",
            "Kill Tree",
            "Create Snapshot (Polkit)",
            "View Rollback Plan",
            "Restore File... (Polkit)",
            "Compact DB / Vacuum (Polkit)",
            "Run Audit (Polkit)",
        ):
            self.assertIn(expected, buttons)

    def test_strict_plain_text_everywhere_and_html_injection_safety(self) -> None:
        # Every single QLabel in the dashboard MUST enforce Qt.TextFormat.PlainText.
        labels = self.win.findChildren(QLabel)
        self.assertGreater(len(labels), 10)
        for lbl in labels:
            self.assertEqual(
                lbl.textFormat(),
                Qt.TextFormat.PlainText,
                f"QLabel {lbl.text()!r} must use Qt.TextFormat.PlainText",
            )

        # Every detail viewer is a read-only QPlainTextEdit.
        for pane in (
            self.win.live_event_detail,
            self.win.alert_explain_panel,
            self.win.rule_detail_panel,
            self.win.finding_detail_panel,
            self.win.network_event_detail,
            self.win.snapshot_plan_panel,
            self.win.doctor_summary_panel,
            self.win.hygiene_detail_panel,
        ):
            self.assertIsInstance(pane, QPlainTextEdit)
            self.assertTrue(pane.isReadOnly())

        # Select the HTML-injection event in Live Events and confirm literal plain-text rendering
        # with ANSI escape stripped.
        target_row = None
        for r in range(self.win.live_events_proxy.rowCount()):
            idx = self.win.live_events_proxy.index(r, 4)
            if self.win.live_events_proxy.data(idx) == "<b>evil</b>":
                target_row = r
                break
        self.assertIsNotNone(target_row, "demo <b>evil</b> event must exist in Live Events")
        self.win.live_events_view.setCurrentIndex(
            self.win.live_events_proxy.index(target_row, 0)  # type: ignore[arg-type]
        )
        detail_text = self.win.live_event_detail.toPlainText()
        self.assertIn("<img src=x", detail_text)
        self.assertIn("<b>evil</b>", detail_text)
        self.assertNotIn("\x1b", detail_text)

    def test_alerts_tab_rules_explain_and_error_fallback(self) -> None:
        def select_alert_by_id(alert_id: str) -> None:
            for r in range(self.win.alerts_proxy.rowCount()):
                src_idx = self.win.alerts_proxy.mapToSource(self.win.alerts_proxy.index(r, 0))
                ev = self.win.alerts_model.event_at(src_idx.row())
                if ev and ev.get("id") == alert_id:
                    self.win.alerts_view.setCurrentIndex(self.win.alerts_proxy.index(r, 0))
                    return
            self.fail(f"alert {alert_id} not found in alerts_model")

        # 1. Full explanation with matched_events and lineage
        select_alert_by_id(DEMO_ALERT_ID_REV_SHELL)
        txt1 = self.win.alert_explain_panel.toPlainText()
        self.assertIn("=== Behavior Alert Explanation ===", txt1)
        self.assertIn("reverse_shell_sequence", txt1)
        self.assertIn("Snapshotted Ancestor Lineage:", txt1)
        self.assertIn("Matched Event Chain:", txt1)
        self.assertIn("/tmp/<img src=x>/dropper", txt1)

        # 2. Score-only rule explanation includes promoted_by
        select_alert_by_id(DEMO_ALERT_ID_RWX)
        txt2 = self.win.alert_explain_panel.toPlainText()
        self.assertIn("Promoted By", txt2)
        self.assertIn("net_connect", txt2)

        # 3. Missing explanation gracefully falls back to raw details JSON
        select_alert_by_id(DEMO_ALERT_ID_UNEXPLAINED)
        txt3 = self.win.alert_explain_panel.toPlainText()
        self.assertIn("rules_explain unavailable", txt3)
        self.assertIn("persistence_write_untrusted", txt3)
        self.assertIn("<b>evil</b>.desktop", txt3)

        # 4. Live IPC explain_failed slot also renders graceful fallback
        self.win._on_explain_failed(DEMO_ALERT_ID_UNEXPLAINED, "socket timeout")
        txt4 = self.win.alert_explain_panel.toPlainText()
        self.assertIn("socket timeout", txt4)
        self.assertIn("persistence_write_untrusted", txt4)

    def test_pause_resume_and_reconnect_banner(self) -> None:
        initial_rows = self.win.live_events_model.rowCount()
        self.win.pause_button.setChecked(True)
        for i in range(3):
            self.win._on_live_event_received(
                {
                    "id": f"paused-ev-{i}",
                    "timestamp": f"2026-11-28T11:00:0{i}Z",
                    "source": "ebpf_sensor",
                    "severity": "info",
                    "pid": 900 + i,
                    "process_name": "cat",
                    "summary": f"paused event {i}",
                    "details": {},
                }
            )
        self.assertEqual(self.win.live_events_model.rowCount(), initial_rows)
        self.assertIn("3 buffered", self.win.pause_button.text())

        self.win.pause_button.setChecked(False)
        self.assertEqual(self.win.live_events_model.rowCount(), initial_rows + 3)
        self.assertEqual(self.win.pause_button.text(), "Pause")

        # Disconnect & reconnect banner + tray tooltip updates
        self.win._on_stream_disconnected("permission denied: not in group 'aegis'")
        self.assertIn("Disconnected", self.win.status_banner.text())
        self.assertIn("permission denied", self.win.status_banner.text())
        self.assertIn("Disconnected", self.win.tray_icon.toolTip())

        self.win._on_stream_connected("reconnected")
        self.assertIn("DRY-RUN", self.win.status_banner.text())
        self.assertNotIn("Disconnected", self.win.tray_icon.toolTip())

    def test_alert_id_jump_and_single_instance_local_server_handoff(self) -> None:
        import importlib.machinery
        import importlib.util
        import time
        import uuid
        from aegis_ui.main_window import (
            SingleInstanceBridge,
            try_notify_existing_instance,
            validate_alert_id,
        )

        # 1. Verify CLI `--alert-id` parsing in `ui/aegis-ui`
        cli_path = str(Path(__file__).resolve().parents[1] / "aegis-ui")
        loader = importlib.machinery.SourceFileLoader("aegis_ui_cli_mod", cli_path)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        cli_mod = importlib.util.module_from_spec(spec)
        loader.exec_module(cli_mod)
        ns = cli_mod.parse_args(["--demo", "--alert-id", DEMO_ALERT_ID_REV_SHELL])
        self.assertEqual(ns.alert_id, DEMO_ALERT_ID_REV_SHELL)

        # 2. Verify receiver-side alert_id validation rejects leading dashes, whitespace, and >128 chars
        self.assertEqual(validate_alert_id(DEMO_ALERT_ID_REV_SHELL), DEMO_ALERT_ID_REV_SHELL)
        self.assertIsNone(validate_alert_id("--demo"))
        self.assertIsNone(validate_alert_id("bad id"))
        self.assertIsNone(validate_alert_id("a" * 129))

        # 3. Direct focus_alert switches to Alerts tab and renders rules_explain
        self.win.tabs.setCurrentIndex(0)
        found = self.win.focus_alert(DEMO_ALERT_ID_REV_SHELL)
        self.assertTrue(found)
        self.assertEqual(self.win.tabs.currentIndex(), self.win.alerts_tab_index)
        self.assertIn("reverse_shell_sequence", self.win.alert_explain_panel.toPlainText())

        # 4. Hardened single-instance QLocalServer handoff (UserAccessOption, 4096 cap, re-validation)
        srv_name = f"aegis-ui-test-{uuid.uuid4().hex[:12]}"
        received: list = []
        bridge = SingleInstanceBridge(
            srv_name,
            lambda aid: (received.append(aid), self.win.focus_alert(aid)),
            parent=self.win,
        )
        self.assertTrue(bridge.start())
        try:
            # A second bridge MUST NOT steal an active server
            bridge2 = SingleInstanceBridge(srv_name, lambda _a: None)
            self.assertFalse(bridge2.start())

            self.win.tabs.setCurrentIndex(0)
            self.assertTrue(try_notify_existing_instance(srv_name, DEMO_ALERT_ID_RWX))
            deadline = time.monotonic() + 2.0
            while not received and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.assertEqual(received, [DEMO_ALERT_ID_RWX])
            self.assertEqual(self.win.tabs.currentIndex(), self.win.alerts_tab_index)
            self.assertIn("suspicious_rwx_or_mprotect_exec", self.win.alert_explain_panel.toPlainText())
        finally:
            bridge.stop()

    def test_confirmation_gated_operator_actions_show_dry_run_prefix(self) -> None:
        prompts: list = []

        def fake_confirm(title: str, msg: str) -> bool:
            prompts.append((title, msg))
            return True

        win2 = AegisMainWindow(
            demo=True,
            start_workers=False,
            confirm_fn=fake_confirm,
            prompt_text_fn=lambda _t, _l, _d: "alice/Documents/test.txt",
        )
        try:
            win2.blocked_ips_view.setCurrentIndex(win2.blocked_ips_model.index(0, 0))
            win2._on_unblock_ip_clicked()
            self.assertIn("net_unblock_ip", win2.action_feedback_label.text())

            win2.suspended_trees_view.setCurrentIndex(win2.suspended_trees_model.index(0, 0))
            win2._on_resume_tree_clicked()
            self.assertIn("tree_resume", win2.action_feedback_label.text())
            win2._on_kill_tree_clicked()
            self.assertIn("tree_kill", win2.action_feedback_label.text())

            win2.snapshots_view.setCurrentIndex(win2.snapshots_model.index(0, 0))
            win2._on_create_snapshot_clicked()
            self.assertIn("snapshot_create", win2.action_feedback_label.text())
            win2._on_restore_file_clicked()
            self.assertIn("snapshot_restore_file", win2.action_feedback_label.text())

            win2._on_run_audit_clicked()
            self.assertIn("audit_run", win2.action_feedback_label.text())
            win2._on_db_vacuum_clicked()
            self.assertIn("db_vacuum", win2.action_feedback_label.text())

            # Every confirmation dialog MUST carry `[DRY-RUN]` when daemon is in dry-run mode
            self.assertEqual(len(prompts), 7)
            for title, msg in prompts:
                self.assertIn("[DRY-RUN]", title)
                self.assertIn("[DRY-RUN]", msg)
        finally:
            win2.shutdown()
            win2.close()
            self.app.processEvents()

    def test_svg_logo_loading_and_missing_icon_fallback_safety(self) -> None:
        from aegis_ui.main_window import (
            _create_tray_icon,
            load_aegis_app_icon,
            resolve_aegis_logo_path,
        )

        # 1. Repo-relative SVG logo resolves cleanly and loads as a non-null QIcon
        logo_path = resolve_aegis_logo_path()
        self.assertIsNotNone(logo_path)
        assert logo_path is not None
        self.assertTrue(logo_path.is_file())
        self.assertFalse(load_aegis_app_icon().isNull())

        # 2. Missing icon paths gracefully fall back to Qt standard/rendered icon without raising
        missing = [Path("/nonexistent/path/aegis-missing.svg")]
        self.assertIsNone(resolve_aegis_logo_path(missing))
        fallback_app_icon = load_aegis_app_icon(missing)
        self.assertFalse(fallback_app_icon.isNull())
        fallback_tray = _create_tray_icon(connected=False, has_alerts=True, search_paths=missing)
        self.assertFalse(fallback_tray.isNull())


if __name__ == "__main__":
    unittest.main()
