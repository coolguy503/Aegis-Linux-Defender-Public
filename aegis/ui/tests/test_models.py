"""Tests for bounded deduplicated models, filtering, and plain-text sanitization."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_UI_ROOT = str(Path(__file__).resolve().parents[1])
if _UI_ROOT not in sys.path:
    sys.path.insert(0, _UI_ROOT)

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from aegis_ui.demo import DemoDataProvider
from aegis_ui.ipc_client import sanitize_plain_text
from aegis_ui.models import (
    DEFAULT_ALERTS_MAX,
    DEFAULT_LIVE_EVENTS_MAX,
    AuditRunsModel,
    BlockedIpsModel,
    EventFilterProxyModel,
    EventTableModel,
    FeedsModel,
    FindingsModel,
    HygieneChecksModel,
    RuleStatsModel,
    SnapshotsModel,
    SuspendedTreesModel,
    evaluate_doctor_checks,
    format_doctor_report_plain,
    format_rollback_plan_plain,
    is_alert_event,
)


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


class TestModels(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_qapp()

    def test_bounded_eviction_and_id_deduplication(self) -> None:
        self.assertEqual(DEFAULT_LIVE_EVENTS_MAX, 2000)
        self.assertEqual(DEFAULT_ALERTS_MAX, 1000)

        model = EventTableModel(max_rows=5)
        for i in range(1, 9):
            added = model.add_event(
                {
                    "id": f"ev-{i}",
                    "timestamp": f"2026-11-28T10:00:{i:02d}Z",
                    "source": "ebpf_sensor",
                    "severity": "info",
                    "pid": 100 + i,
                    "process_name": "sh",
                    "summary": f"event #{i}",
                    "details": {},
                }
            )
            self.assertTrue(added)

        self.assertEqual(model.rowCount(), 5)
        # Newest-first: ev-8 .. ev-4 retained; ev-1 .. ev-3 evicted.
        ids = [ev["id"] for ev in model.all_events()]
        self.assertEqual(ids, ["ev-8", "ev-7", "ev-6", "ev-5", "ev-4"])

        # Duplicate id is ignored and does not evict anything.
        dup_added = model.add_event(
            {
                "id": "ev-6",
                "timestamp": "2026-11-28T10:00:06Z",
                "source": "ebpf_sensor",
                "severity": "info",
                "pid": 106,
                "process_name": "sh",
                "summary": "duplicate",
                "details": {},
            }
        )
        self.assertFalse(dup_added)
        self.assertEqual([ev["id"] for ev in model.all_events()], ids)

        # Batch add_events also enforces dedup and max_rows cap.
        batch_added = model.add_events(
            [
                {"id": "ev-7", "timestamp": "2026-11-28T10:00:07Z", "summary": "dup"},
                {"id": "ev-9", "timestamp": "2026-11-28T10:00:09Z", "summary": "new9"},
                {"id": "ev-10", "timestamp": "2026-11-28T10:00:10Z", "summary": "new10"},
            ]
        )
        self.assertEqual(batch_added, 2)
        self.assertEqual(model.rowCount(), 5)
        self.assertEqual(
            [ev["id"] for ev in model.all_events()],
            ["ev-10", "ev-9", "ev-8", "ev-7", "ev-6"],
        )

    def test_event_filter_proxy_severity_source_and_text(self) -> None:
        demo = DemoDataProvider()
        model = EventTableModel(max_rows=100)
        model.add_events(demo.get_initial_events())

        proxy = EventFilterProxyModel()
        proxy.setSourceModel(model)
        self.assertEqual(proxy.rowCount(), 6)

        # Severity threshold filter: High+ matches high & critical (3 demo items)
        proxy.set_severity_filter("high+")
        self.assertEqual(proxy.rowCount(), 3)

        # Exact severity filter: critical matches only reverse_shell_sequence
        proxy.set_severity_filter("critical")
        self.assertEqual(proxy.rowCount(), 1)

        # Source filter
        proxy.set_severity_filter("all")
        proxy.set_source_filter("behavior_engine")
        self.assertEqual(proxy.rowCount(), 3)

        # Plain-text search across summary and details JSON
        proxy.set_source_filter("all")
        proxy.set_text_filter("<img src=x")
        self.assertGreaterEqual(proxy.rowCount(), 2)

        proxy.set_text_filter("eicar-test-file")
        self.assertEqual(proxy.rowCount(), 1)

    def test_plain_text_sanitization_and_html_literal_preservation(self) -> None:
        raw = "\x1b[31m<img src=x onerror=alert(1)>\x00<b>evil</b>\x07\r\nnext"
        single_line = sanitize_plain_text(raw, allow_newlines=False)
        self.assertNotIn("\x1b", single_line)
        self.assertNotIn("\x00", single_line)
        self.assertNotIn("\x07", single_line)
        self.assertNotIn("\n", single_line)
        self.assertIn("<img src=x onerror=alert(1)>", single_line)
        self.assertIn("<b>evil</b>", single_line)
        self.assertIn("\\x00", single_line)
        self.assertIn("\\x07", single_line)

        model = EventTableModel(max_rows=10)
        model.add_event(
            {
                "id": "xss-1",
                "timestamp": "2026-11-28T10:00:00Z",
                "source": "ebpf_sensor",
                "severity": "low",
                "pid": 42,
                "process_name": "<b>evil</b>\x07",
                "summary": "<img src=x>\x1b[31mboom",
                "details": {},
            }
        )
        proc_cell = model.data(model.index(0, 4), int(Qt.ItemDataRole.DisplayRole))
        sum_cell = model.data(model.index(0, 5), int(Qt.ItemDataRole.DisplayRole))
        self.assertEqual(proc_cell, "<b>evil</b>\\x07")
        self.assertEqual(sum_cell, "<img src=x>boom")

    def test_alert_classification_and_other_models(self) -> None:
        self.assertFalse(is_alert_event({"source": "ebpf_sensor", "severity": "high"}))
        self.assertFalse(is_alert_event({"source": "core", "severity": "info"}))
        self.assertTrue(is_alert_event({"source": "behavior_engine", "severity": "medium"}))
        self.assertTrue(is_alert_event({"source": "system_audit", "severity": "low"}))
        self.assertTrue(is_alert_event({"source": "quarantine", "severity": "info"}))
        self.assertFalse(is_alert_event({"source": "static_scanner", "severity": "info"}))
        self.assertTrue(is_alert_event({"source": "static_scanner", "severity": "high"}))

        demo = DemoDataProvider()
        rules_m = RuleStatsModel()
        rules_m.set_rules(demo.get_rules_stats())
        self.assertEqual(rules_m.rowCount(), 3)
        self.assertEqual(rules_m.columnCount(), 7)
        self.assertEqual(
            rules_m.data(rules_m.index(0, 0), int(Qt.ItemDataRole.DisplayRole)),
            "reverse_shell_sequence",
        )

        findings_m = FindingsModel()
        findings_m.set_findings(demo.get_findings())
        self.assertEqual(findings_m.rowCount(), 2)
        self.assertEqual(
            findings_m.data(findings_m.index(0, 1), int(Qt.ItemDataRole.DisplayRole)),
            "ebpf_sensor",
        )

        feeds_m = FeedsModel()
        feeds_m.set_feeds(demo.get_feeds())
        self.assertEqual(feeds_m.rowCount(), 2)
        self.assertEqual(
            feeds_m.data(feeds_m.index(0, 0), int(Qt.ItemDataRole.DisplayRole)),
            "malwarebazaar_sha256",
        )

    def test_stages6_to_9_models_and_doctor_evaluator(self) -> None:
        demo = DemoDataProvider()

        blocked_m = BlockedIpsModel()
        blocked_m.set_entries(demo.get_blocked_ips())
        self.assertEqual(blocked_m.rowCount(), 1)
        self.assertEqual(blocked_m.data(blocked_m.index(0, 0)), "198.51.100.77")

        trees_m = SuspendedTreesModel()
        trees_m.set_trees(demo.get_suspended_trees())
        self.assertEqual(trees_m.rowCount(), 1)
        self.assertEqual(trees_m.data(trees_m.index(0, 0)), "2088")

        snaps_m = SnapshotsModel()
        snaps_m.set_snapshots(demo.get_snapshots()["snapshots"])
        self.assertEqual(snaps_m.rowCount(), 1)
        self.assertIn("aegis-periodic", snaps_m.data(snaps_m.index(0, 0)))

        audits_m = AuditRunsModel()
        audits_m.set_runs(demo.get_audit_status()["latest_runs"])
        self.assertEqual(audits_m.rowCount(), 4)
        self.assertEqual(audits_m.data(audits_m.index(1, 0)), "lynis")
        self.assertIsNotNone(audits_m.data(audits_m.index(1, 1), int(Qt.ItemDataRole.ForegroundRole)))

        hyg_m = HygieneChecksModel()
        hyg_m.set_checks(demo.get_audit_hygiene()["checks"])
        self.assertEqual(hyg_m.rowCount(), 6)
        self.assertEqual(hyg_m.data(hyg_m.index(0, 0)), "PASS")
        self.assertEqual(hyg_m.data(hyg_m.index(5, 0)), "WARN")
        self.assertIsNotNone(hyg_m.data(hyg_m.index(5, 0), int(Qt.ItemDataRole.ForegroundRole)))

        plan_txt = format_rollback_plan_plain(demo.get_rollback_plan("snap-1"))
        self.assertIn("Manual Recovery Steps", plan_txt)

        # Doctor evaluator matches live `ACTIVE (13/13 CO-RE hooks attached)` and hygiene note
        rep_warn = evaluate_doctor_checks(
            demo.get_status(),
            demo.get_audit_hygiene(),
            demo.get_snapshots(),
            demo.get_db_status(),
            demo.get_rules_stats(),
        )
        self.assertEqual(rep_warn["verdict"], "READY WITH WARNINGS")
        self.assertIn("kernel_reboot_pending (warn)", rep_warn["hygiene_summary_note"] or "")
        self.assertIn("Hygiene Note:", format_doctor_report_plain(rep_warn))

        # Clean status + all-pass hygiene -> READY FOR ENFORCE
        clean_st = dict(demo.get_status())
        clean_st["ebpf_dropped_events"] = 0
        clean_st["ebpf_userspace_dropped_events"] = 0
        clean_st["fanotify_exec_timeouts"] = 0
        clean_hyg = {"checks": [dict(c, status="pass") for c in demo.get_audit_hygiene()["checks"]]}
        rep_ok = evaluate_doctor_checks(
            clean_st, clean_hyg, demo.get_snapshots(), demo.get_db_status(), demo.get_rules_stats()
        )
        self.assertEqual(rep_ok["verdict"], "READY FOR ENFORCE")
        self.assertIsNone(rep_ok["hygiene_summary_note"])

        # Degraded eBPF -> NOT READY FOR ENFORCE
        bad_st = dict(clean_st, ebpf_status="DEGRADED (10/13 CO-RE hooks attached)", ebpf_attached_hooks=10)
        rep_fail = evaluate_doctor_checks(
            bad_st, clean_hyg, demo.get_snapshots(), demo.get_db_status(), demo.get_rules_stats()
        )
        self.assertEqual(rep_fail["verdict"], "NOT READY FOR ENFORCE")


if __name__ == "__main__":
    unittest.main()
