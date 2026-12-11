"""Bounded, deduplicated Qt table models and filters for the read-only Aegis UI.

All display strings pass through `sanitize_plain_text()` and are served strictly via
`Qt.ItemDataRole.DisplayRole` (never HTML/rich text).
"""

from __future__ import annotations

import json
from collections import deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Set

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor

from .ipc_client import sanitize_plain_text

DEFAULT_LIVE_EVENTS_MAX: int = 2000
DEFAULT_ALERTS_MAX: int = 1000

SEVERITY_RANK: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SEVERITY_COLORS: Dict[str, QColor] = {
    "critical": QColor("#d32f2f"),
    "high": QColor("#e65100"),
    "medium": QColor("#b28704"),
    "low": QColor("#1565c0"),
}

RAW_EVENT_ROLE = int(Qt.ItemDataRole.UserRole) + 1


def is_alert_event(event: Dict[str, Any]) -> bool:
    """Matches `AegisEvent::is_alert()` in `crates/aegis-common/src/event.rs`."""
    source = str(event.get("source") or "").lower()
    severity = str(event.get("severity") or "info").lower()
    if source == "ebpf_sensor" or source == "core":
        return False
    if source in {"behavior_engine", "system_audit", "quarantine", "anti_ransomware"}:
        return True
    if source in {"static_scanner", "network_defense"}:
        return severity in {"high", "critical"}
    return False


def format_event_details_plain(event: Dict[str, Any]) -> str:
    """Formats an event dictionary into sanitized multi-line plain text."""
    lines = [
        f"Event ID : {sanitize_plain_text(event.get('id', ''))}",
        f"Timestamp: {sanitize_plain_text(event.get('timestamp', ''))}",
        f"Source   : {sanitize_plain_text(event.get('source', ''))}",
        f"Severity : {sanitize_plain_text(str(event.get('severity', 'info')).upper())}",
        f"PID      : {sanitize_plain_text(event.get('pid') if event.get('pid') is not None else '-')}",
        f"Process  : {sanitize_plain_text(event.get('process_name') or '-')}",
        f"Summary  : {sanitize_plain_text(event.get('summary', ''))}",
        "",
        "Details (JSON):",
    ]
    details = event.get("details", {})
    try:
        pretty = json.dumps(details, indent=2, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        pretty = str(details)
    lines.append(sanitize_plain_text(pretty, allow_newlines=True))
    return "\n".join(lines)


def format_rule_explanation_plain(hit: Dict[str, Any]) -> str:
    """Formats a `RuleHitDto` from `rules_explain` into sanitized multi-line plain text."""
    lines = [
        "=== Behavior Alert Explanation ===",
        f"Alert ID        : {sanitize_plain_text(hit.get('alert_id', ''))}",
        (
            f"Rule ID         : {sanitize_plain_text(hit.get('rule_id', ''))} "
            f"({sanitize_plain_text(str(hit.get('severity', '')).upper())})"
        ),
        f"Description     : {sanitize_plain_text(hit.get('description', ''))}",
        (
            f"Target Process  : {sanitize_plain_text(hit.get('target_exe', ''))} "
            f"[comm={sanitize_plain_text(hit.get('target_comm', ''))}] "
            f"(pid={sanitize_plain_text(hit.get('target_pid', ''))}, "
            f"tree={sanitize_plain_text(hit.get('tree_id', ''))})"
        ),
        (
            f"RPM Ownership   : pkg={sanitize_plain_text(hit.get('target_rpm') or 'unowned')} "
            f"(verified={bool(hit.get('target_rpm_verified'))}) "
            f"sha256={sanitize_plain_text(hit.get('target_sha256') or 'n/a')}"
        ),
        (
            f"Score           : +{sanitize_plain_text(hit.get('score_added', 0))} "
            f"-> cumulative {sanitize_plain_text(hit.get('cumulative_score', 0))}"
        ),
        f"Action          : {sanitize_plain_text(hit.get('action', ''))}",
        f"Reason          : {sanitize_plain_text(hit.get('reason', ''))}",
    ]

    promoted_by = hit.get("promoted_by")
    if isinstance(promoted_by, dict):
        lines.append(
            "Promoted By     : "
            f"kind={sanitize_plain_text(promoted_by.get('event_kind', ''))}, "
            f"pid={sanitize_plain_text(promoted_by.get('pid', ''))}, "
            f"ts={sanitize_plain_text(promoted_by.get('timestamp', ''))}"
        )

    lineage = hit.get("lineage")
    if isinstance(lineage, list) and lineage:
        lines.append("")
        lines.append("Snapshotted Ancestor Lineage:")
        for idx, hop in enumerate(lineage, 1):
            if not isinstance(hop, dict):
                continue
            lines.append(
                f"  {idx}. pid={sanitize_plain_text(hop.get('pid', ''))} "
                f"exe='{sanitize_plain_text(hop.get('exe_path', ''))}' "
                f"[comm={sanitize_plain_text(hop.get('comm', ''))}, "
                f"rpm={sanitize_plain_text(hop.get('rpm_package') or 'unowned')}, "
                f"verified={bool(hop.get('rpm_verified'))}, "
                f"host_inode={bool(hop.get('host_inode_matches', True))}, "
                f"deleted={bool(hop.get('exe_deleted', False))}]"
            )

    steps = hit.get("matched_events")
    if isinstance(steps, list) and steps:
        lines.append("")
        lines.append("Matched Event Chain:")
        for idx, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                continue
            lines.append(
                f"  {idx}. [{sanitize_plain_text(step.get('timestamp', ''))}] "
                f"type={sanitize_plain_text(step.get('event_type', ''))} "
                f"pid={sanitize_plain_text(step.get('pid', ''))} "
                f"({sanitize_plain_text(step.get('comm', ''))}) "
                f"path='{sanitize_plain_text(step.get('path', ''))}'"
            )
            summary = sanitize_plain_text(step.get("summary", ""))
            if summary:
                lines.append(f"     summary: {summary}")

    return "\n".join(lines)


class EventTableModel(QAbstractTableModel):
    """Bounded, `event.id`-deduplicated table model storing newest events at row 0."""

    COLUMNS = ("Timestamp", "Severity", "Source", "PID", "Process", "Summary")

    def __init__(
        self,
        *,
        max_rows: int = DEFAULT_LIVE_EVENTS_MAX,
        parent: Optional[Any] = None,
    ) -> None:
        super().__init__(parent)
        self._max_rows = max(1, int(max_rows))
        # Stored newest-first: index 0 is most recent, index -1 is oldest (evicted first).
        self._events: Deque[Dict[str, Any]] = deque()
        self._seen_ids: Set[str] = set()

    @property
    def max_rows(self) -> int:
        return self._max_rows

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._events)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role != int(Qt.ItemDataRole.DisplayRole):
            return None
        if orientation == Qt.Orientation.Horizontal and 0 <= section < len(self.COLUMNS):
            return self.COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._events):
            return None
        ev = self._events[row]

        if role == RAW_EVENT_ROLE:
            return ev

        if role == int(Qt.ItemDataRole.ForegroundRole) and col == 1:
            sev = str(ev.get("severity") or "info").lower()
            return _SEVERITY_COLORS.get(sev)

        if role != int(Qt.ItemDataRole.DisplayRole):
            return None

        if col == 0:
            return sanitize_plain_text(ev.get("timestamp", ""))
        if col == 1:
            return sanitize_plain_text(str(ev.get("severity", "info")).upper())
        if col == 2:
            return sanitize_plain_text(ev.get("source", ""))
        if col == 3:
            pid = ev.get("pid")
            return "-" if pid is None else sanitize_plain_text(pid)
        if col == 4:
            return sanitize_plain_text(ev.get("process_name") or "-")
        if col == 5:
            return sanitize_plain_text(ev.get("summary", ""))
        return None

    def event_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._events):
            return self._events[row]
        return None

    def all_events(self) -> List[Dict[str, Any]]:
        return list(self._events)

    def clear(self) -> None:
        self.beginResetModel()
        self._events.clear()
        self._seen_ids.clear()
        self.endResetModel()

    def add_event(self, event: Dict[str, Any]) -> bool:
        """Inserts one live event at the top (row 0), deduplicating by `event.id` and evicting oldest."""
        if not isinstance(event, dict):
            return False
        ev_id = str(event.get("id") or "")
        if ev_id and ev_id in self._seen_ids:
            return False

        self.beginInsertRows(QModelIndex(), 0, 0)
        self._events.appendleft(event)
        if ev_id:
            self._seen_ids.add(ev_id)
        self.endInsertRows()

        if len(self._events) > self._max_rows:
            last_row = len(self._events) - 1
            self.beginRemoveRows(QModelIndex(), last_row, last_row)
            evicted = self._events.pop()
            evicted_id = str(evicted.get("id") or "")
            if evicted_id:
                self._seen_ids.discard(evicted_id)
            self.endRemoveRows()
        return True

    def add_events(self, events: Iterable[Dict[str, Any]]) -> int:
        """Merges a chronological batch (oldest -> newest) with `event.id` deduplication and cap."""
        new_items: List[Dict[str, Any]] = []
        batch_ids: Set[str] = set()
        for ev in events:
            if not isinstance(ev, dict):
                continue
            ev_id = str(ev.get("id") or "")
            if ev_id and (ev_id in self._seen_ids or ev_id in batch_ids):
                continue
            if ev_id:
                batch_ids.add(ev_id)
            new_items.append(ev)

        if not new_items:
            return 0

        self.beginResetModel()
        # Combine existing + new in chronological order, sort stably by timestamp string,
        # keep only the most recent `max_rows`, and store newest-first.
        combined = list(reversed(self._events)) + new_items
        combined.sort(key=lambda item: str(item.get("timestamp") or ""))
        if len(combined) > self._max_rows:
            combined = combined[-self._max_rows :]

        self._events = deque(reversed(combined))
        self._seen_ids = {
            str(ev.get("id"))
            for ev in self._events
            if ev.get("id")
        }
        self.endResetModel()
        return len(new_items)


class EventFilterProxyModel(QSortFilterProxyModel):
    """Filters an `EventTableModel` by severity, source, and plain-text substring."""

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._severity_filter: str = "all"
        self._source_filter: str = "all"
        self._text_filter: str = ""

    def _update_row_filter(self, attr: str, value: str) -> None:
        if hasattr(self, "beginFilterChange") and hasattr(self, "endFilterChange"):
            self.beginFilterChange()
            setattr(self, attr, value)
            rows_dir = getattr(getattr(QSortFilterProxyModel, "Direction", None), "Rows", None)
            if rows_dir is not None:
                self.endFilterChange(rows_dir)
            else:
                self.endFilterChange()
        else:
            setattr(self, attr, value)
            self.invalidateFilter()

    def set_severity_filter(self, severity: str) -> None:
        normalized = (severity or "all").strip().lower()
        if normalized != self._severity_filter:
            self._update_row_filter("_severity_filter", normalized)

    def set_source_filter(self, source: str) -> None:
        normalized = (source or "all").strip().lower()
        if normalized != self._source_filter:
            self._update_row_filter("_source_filter", normalized)

    def set_text_filter(self, text: str) -> None:
        normalized = (text or "").strip().lower()
        if normalized != self._text_filter:
            self._update_row_filter("_text_filter", normalized)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model = self.sourceModel()
        if model is None:
            return True
        idx = model.index(source_row, 0, source_parent)
        ev = model.data(idx, RAW_EVENT_ROLE)
        if not isinstance(ev, dict):
            return True

        # Severity filter: supports "all", exact ("high"), or minimum ("high+")
        if self._severity_filter and self._severity_filter != "all":
            ev_sev = str(ev.get("severity") or "info").lower()
            if self._severity_filter.endswith("+"):
                min_rank = SEVERITY_RANK.get(self._severity_filter[:-1], 0)
                if SEVERITY_RANK.get(ev_sev, 0) < min_rank:
                    return False
            elif ev_sev != self._severity_filter:
                return False

        # Source filter
        if self._source_filter and self._source_filter != "all":
            ev_src = str(ev.get("source") or "").lower()
            if ev_src != self._source_filter:
                return False

        # Substring plain-text search across key fields + details JSON
        if self._text_filter:
            haystack_parts = [
                str(ev.get("id") or ""),
                str(ev.get("timestamp") or ""),
                str(ev.get("source") or ""),
                str(ev.get("severity") or ""),
                str(ev.get("pid") if ev.get("pid") is not None else ""),
                str(ev.get("process_name") or ""),
                str(ev.get("summary") or ""),
            ]
            details = ev.get("details")
            if details is not None:
                try:
                    haystack_parts.append(json.dumps(details, ensure_ascii=False))
                except (TypeError, ValueError):
                    haystack_parts.append(str(details))
            haystack = " ".join(haystack_parts).lower()
            if self._text_filter not in haystack:
                return False

        return True


class RuleStatsModel(QAbstractTableModel):
    """Table model for `RuleStatsReportDto.rules` from `rules_stats`."""

    COLUMNS = ("Rule ID", "Severity", "Score", "Hits", "Last Hit", "Top Executables", "Description")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._rules: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rules)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_rules(self, rules: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rules = [r for r in rules if isinstance(r, dict)]
        self.endResetModel()

    def rule_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._rules):
            return self._rules[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._rules):
            return None
        rule = self._rules[row]

        if role == int(Qt.ItemDataRole.ForegroundRole) and col == 1:
            return _SEVERITY_COLORS.get(str(rule.get("severity") or "").lower())

        if role != int(Qt.ItemDataRole.DisplayRole):
            return None

        if col == 0:
            return sanitize_plain_text(rule.get("rule_id", ""))
        if col == 1:
            return sanitize_plain_text(str(rule.get("severity", "")).upper())
        if col == 2:
            return f"+{sanitize_plain_text(rule.get('score', 0))}"
        if col == 3:
            return sanitize_plain_text(rule.get("hits_count", 0))
        if col == 4:
            return sanitize_plain_text(rule.get("last_hit_at") or "never")
        if col == 5:
            top = rule.get("top_processes") or []
            if not isinstance(top, list) or not top:
                return "-"
            parts = []
            for tp in top[:3]:
                if isinstance(tp, dict):
                    parts.append(
                        f"{sanitize_plain_text(tp.get('exe_path', ''))} "
                        f"({sanitize_plain_text(tp.get('count', 0))})"
                    )
            return ", ".join(parts) if parts else "-"
        if col == 6:
            return sanitize_plain_text(rule.get("description", ""))
        return None


class FindingsModel(QAbstractTableModel):
    """Table model for `UnifiedReportDto.findings`."""

    COLUMNS = ("Severity", "Module", "Title", "Timestamp", "ID")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._findings: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._findings)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_findings(self, findings: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._findings = [f for f in findings if isinstance(f, dict)]
        self.endResetModel()

    def finding_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._findings):
            return self._findings[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._findings):
            return None
        f = self._findings[row]

        if role == int(Qt.ItemDataRole.ForegroundRole) and col == 0:
            return _SEVERITY_COLORS.get(str(f.get("severity") or "").lower())

        if role != int(Qt.ItemDataRole.DisplayRole):
            return None

        if col == 0:
            return sanitize_plain_text(str(f.get("severity", "")).upper())
        if col == 1:
            return sanitize_plain_text(f.get("module", ""))
        if col == 2:
            return sanitize_plain_text(f.get("title", ""))
        if col == 3:
            return sanitize_plain_text(f.get("timestamp", ""))
        if col == 4:
            return sanitize_plain_text(f.get("id", ""))
        return None


class FeedsModel(QAbstractTableModel):
    """Table model for `UnifiedReportDto.feeds`."""

    COLUMNS = ("Feed Name", "Status", "Items", "Last Updated", "SHA-256")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._feeds: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._feeds)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_feeds(self, feeds: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._feeds = [f for f in feeds if isinstance(f, dict)]
        self.endResetModel()

    def feed_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._feeds):
            return self._feeds[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._feeds):
            return None
        feed = self._feeds[row]

        if role != int(Qt.ItemDataRole.DisplayRole):
            return None

        if col == 0:
            return sanitize_plain_text(feed.get("feed_name", ""))
        if col == 1:
            return sanitize_plain_text(feed.get("status", ""))
        if col == 2:
            return sanitize_plain_text(feed.get("item_count", 0))
        if col == 3:
            return sanitize_plain_text(feed.get("last_updated", ""))
        if col == 4:
            sha = sanitize_plain_text(feed.get("sha256", ""))
            return f"{sha[:16]}..." if len(sha) > 16 else sha
        return None


_STATUS_BADGE_COLORS: Dict[str, QColor] = {
    "pass": QColor("#2e7d32"),
    "clean": QColor("#2e7d32"),
    "warn": QColor("#b28704"),
    "warnings": QColor("#b28704"),
    "fail": QColor("#d32f2f"),
    "error": QColor("#d32f2f"),
    "timeout": QColor("#e65100"),
    "unknown": QColor("#616161"),
    "unavailable": QColor("#616161"),
}


class BlockedIpsModel(QAbstractTableModel):
    """Table model for `net_list_blocked` entries."""

    COLUMNS = ("IP", "Reason", "Blocked At", "Expires At", "Mode")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._entries: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._entries)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_entries(self, entries: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._entries = [e for e in entries if isinstance(e, dict)]
        self.endResetModel()

    def entry_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._entries):
            return self._entries[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid() or role != int(Qt.ItemDataRole.DisplayRole):
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._entries):
            return None
        e = self._entries[row]
        if col == 0:
            return sanitize_plain_text(e.get("ip", ""))
        if col == 1:
            return sanitize_plain_text(e.get("reason", ""))
        if col == 2:
            return sanitize_plain_text(e.get("blocked_at", ""))
        if col == 3:
            return sanitize_plain_text(e.get("expires_at", ""))
        if col == 4:
            return "DRY-RUN" if e.get("dry_run") else "ENFORCE"
        return None


class SuspendedTreesModel(QAbstractTableModel):
    """Table model for `tree_list` suspended process trees."""

    COLUMNS = ("Tree ID", "Root PID", "Root Executable", "Members", "Rule ID", "Score", "State")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._trees: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._trees)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_trees(self, trees: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._trees = [t for t in trees if isinstance(t, dict)]
        self.endResetModel()

    def tree_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._trees):
            return self._trees[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid() or role != int(Qt.ItemDataRole.DisplayRole):
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._trees):
            return None
        t = self._trees[row]
        if col == 0:
            return sanitize_plain_text(t.get("tree_id", ""))
        if col == 1:
            return sanitize_plain_text(t.get("root_pid", ""))
        if col == 2:
            return sanitize_plain_text(t.get("root_exe", ""))
        if col == 3:
            members = t.get("members")
            return sanitize_plain_text(len(members) if isinstance(members, list) else 0)
        if col == 4:
            return sanitize_plain_text(t.get("rule_id", ""))
        if col == 5:
            return sanitize_plain_text(t.get("score", 0))
        if col == 6:
            state = "KEPT SUSPENDED" if t.get("kept_suspended") else "SUSPENDED"
            return f"{state} (DRY-RUN)" if t.get("dry_run") else state
        return None


class SnapshotsModel(QAbstractTableModel):
    """Table model for `snapshot_list` Btrfs snapshots."""

    COLUMNS = ("Snapshot Name", "Kind", "Created At", "Read-Only", "Path")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._snapshots: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._snapshots)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_snapshots(self, snapshots: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._snapshots = [s for s in snapshots if isinstance(s, dict)]
        self.endResetModel()

    def snapshot_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._snapshots):
            return self._snapshots[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid() or role != int(Qt.ItemDataRole.DisplayRole):
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._snapshots):
            return None
        s = self._snapshots[row]
        if col == 0:
            return sanitize_plain_text(s.get("name", ""))
        if col == 1:
            return sanitize_plain_text(s.get("kind", ""))
        if col == 2:
            return sanitize_plain_text(s.get("created_at", ""))
        if col == 3:
            return "Yes" if s.get("read_only", True) else "No"
        if col == 4:
            return sanitize_plain_text(s.get("path", ""))
        return None


class AuditRunsModel(QAbstractTableModel):
    """Table model for `audit_status.latest_runs` (aide, lynis, rkhunter, chkrootkit)."""

    COLUMNS = ("Tool", "Status", "Warnings", "Score", "Finished At", "Summary")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._runs: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._runs)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_runs(self, runs: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._runs = [r for r in runs if isinstance(r, dict)]
        self.endResetModel()

    def run_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._runs):
            return self._runs[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._runs):
            return None
        r = self._runs[row]
        if role == int(Qt.ItemDataRole.ForegroundRole) and col == 1:
            return _STATUS_BADGE_COLORS.get(str(r.get("status", "")).lower())
        if role != int(Qt.ItemDataRole.DisplayRole):
            return None
        if col == 0:
            return sanitize_plain_text(r.get("tool", ""))
        if col == 1:
            return sanitize_plain_text(str(r.get("status", "unknown")).upper())
        if col == 2:
            return sanitize_plain_text(r.get("warnings_count", 0))
        if col == 3:
            score = r.get("score")
            return "-" if score is None else sanitize_plain_text(score)
        if col == 4:
            return sanitize_plain_text(r.get("finished_at", ""))
        if col == 5:
            return sanitize_plain_text(r.get("summary", ""))
        return None


class HygieneChecksModel(QAbstractTableModel):
    """Table model for `audit_hygiene.checks` with color-coded status badges."""

    COLUMNS = ("Status", "Check", "Summary", "Recommendation")

    def __init__(self, parent: Optional[Any] = None) -> None:
        super().__init__(parent)
        self._checks: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._checks)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = int(Qt.ItemDataRole.DisplayRole),
    ) -> Any:
        if role == int(Qt.ItemDataRole.DisplayRole) and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def set_checks(self, checks: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._checks = [c for c in checks if isinstance(c, dict)]
        self.endResetModel()

    def check_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._checks):
            return self._checks[row]
        return None

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> Any:
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._checks):
            return None
        c = self._checks[row]
        if role == int(Qt.ItemDataRole.ForegroundRole) and col == 0:
            return _STATUS_BADGE_COLORS.get(str(c.get("status", "unknown")).lower())
        if role != int(Qt.ItemDataRole.DisplayRole):
            return None
        if col == 0:
            return sanitize_plain_text(str(c.get("status", "unknown")).upper())
        if col == 1:
            return sanitize_plain_text(c.get("title") or c.get("id", ""))
        if col == 2:
            return sanitize_plain_text(c.get("summary", ""))
        if col == 3:
            return sanitize_plain_text(c.get("recommendation", ""))
        return None


def format_rollback_plan_plain(plan: Dict[str, Any]) -> str:
    """Formats a `RollbackPlanDto` into sanitized plain text."""
    lines = [
        "=== Btrfs Full-Subvolume Recovery Plan (Read-Only) ===",
        f"Snapshot     : {sanitize_plain_text(plan.get('snapshot_name', ''))}",
        f"Snapshot Path: {sanitize_plain_text(plan.get('snapshot_path', ''))}",
        f"Source Subvol: {sanitize_plain_text(plan.get('source_subvol', ''))}",
        f"Read-Only    : {bool(plan.get('read_only', True))}",
    ]
    warning = sanitize_plain_text(plan.get("warning", ""))
    if warning:
        lines.append(f"Warning      : {warning}")
    steps = plan.get("steps")
    if isinstance(steps, list) and steps:
        lines.append("")
        lines.append("Manual Recovery Steps:")
        for step in steps:
            lines.append(f"  {sanitize_plain_text(step)}")
    return "\n".join(lines)


def evaluate_doctor_checks(
    status: Optional[Dict[str, Any]],
    hygiene: Optional[Dict[str, Any]],
    snapshots: Optional[Dict[str, Any]],
    db_status: Optional[Dict[str, Any]],
    rules_stats: Optional[List[Dict[str, Any]]],
    *,
    max_rule_hits: int = 10,
) -> Dict[str, Any]:
    """Read-only enforce-readiness evaluator mirroring `aegisctl doctor`."""
    checks: List[Dict[str, str]] = []

    def add(cid: str, title: str, level: str, detail: str, rec: str = "") -> None:
        checks.append(
            {
                "id": cid,
                "title": title,
                "status": level,
                "detail": detail,
                "recommendation": rec,
            }
        )

    mode = "unknown"
    if not status:
        add("daemon_status", "Daemon Connectivity", "fail", "No daemon status received yet")
    else:
        mode = str(status.get("mode", "unknown"))
        add(
            "daemon_status",
            "Daemon Connectivity",
            "pass",
            f"aegisd v{sanitize_plain_text(status.get('version', '?'))} (mode={sanitize_plain_text(mode)})",
        )

        ebpf_status = str(status.get("ebpf_status", "UNKNOWN"))
        attached = int(status.get("ebpf_attached_hooks") or 0)
        total = int(status.get("ebpf_total_hooks") or 0)
        k_drops = int(status.get("ebpf_dropped_events") or 0)
        u_drops = int(status.get("ebpf_userspace_dropped_events") or 0)
        ebpf_active = (
            ebpf_status.strip().upper().startswith("ACTIVE")
            and total > 0
            and attached == total
        )
        if not ebpf_active:
            add("ebpf_sensor", "eBPF Kernel Sensor", "fail", f"eBPF={ebpf_status} ({attached}/{total})")
        elif k_drops > 0 or u_drops > 0:
            add(
                "ebpf_sensor",
                "eBPF Kernel Sensor",
                "warn",
                f"eBPF active ({attached}/{total}) with drops (kernel={k_drops}, userspace={u_drops})",
            )
        else:
            add("ebpf_sensor", "eBPF Kernel Sensor", "pass", f"eBPF active ({attached}/{total}, 0 drops)")

        fan_active = bool(status.get("fanotify_active", False))
        fan_to = int(status.get("fanotify_exec_timeouts") or 0)
        if not fan_active:
            add("fanotify_exec", "Fanotify Exec Monitor", "fail", "Fanotify monitor inactive")
        elif fan_to > 0:
            add("fanotify_exec", "Fanotify Exec Monitor", "warn", f"Fanotify active ({fan_to} timeout(s))")
        else:
            add("fanotify_exec", "Fanotify Exec Monitor", "pass", "Fanotify active (0 timeouts)")

        if not bool(status.get("scand_online", False)):
            add("scand_worker", "Scan Worker (aegis-scand)", "fail", "aegis-scand offline")
        else:
            add("scand_worker", "Scan Worker (aegis-scand)", "pass", f"aegis-scand online (pid={status.get('scand_pid')})")

    hygiene_note: Optional[str] = None
    if hygiene is None:
        add("selinux_enforcing", "SELinux Enforcement", "warn", "audit_hygiene unavailable")
    else:
        raw_checks = hygiene.get("checks", [])
        if not isinstance(raw_checks, list):
            raw_checks = []
        by_id = {str(c.get("id", "")): c for c in raw_checks if isinstance(c, dict)}
        non_pass = [
            f"{c.get('id', 'unknown')} ({c.get('status', 'unknown')})"
            for c in raw_checks
            if isinstance(c, dict) and str(c.get("status", "unknown")).lower() != "pass"
        ]
        if non_pass:
            hygiene_note = f"{len(non_pass)} host hygiene check(s) non-pass: {', '.join(non_pass)}"

        se = by_id.get("selinux_enforcing")
        se_st = str(se.get("status", "unknown")).lower() if isinstance(se, dict) else "unknown"
        if se_st == "pass":
            add("selinux_enforcing", "SELinux Enforcement", "pass", str(se.get("summary", "Enforcing")))
        elif se_st == "fail":
            add("selinux_enforcing", "SELinux Enforcement", "fail", str(se.get("summary", "Not Enforcing")))
        else:
            add("selinux_enforcing", "SELinux Enforcement", "warn", f"SELinux status={se_st}")

        other_non_pass = [
            f"{c.get('id', 'unknown')} ({c.get('status', 'unknown')})"
            for c in raw_checks
            if isinstance(c, dict)
            and str(c.get("id", "")) != "selinux_enforcing"
            and str(c.get("status", "unknown")).lower() != "pass"
        ]
        if other_non_pass:
            add("host_hygiene", "Host Security Hygiene", "warn", ", ".join(other_non_pass))
        else:
            add("host_hygiene", "Host Security Hygiene", "pass", f"All {len(raw_checks)} checks passed")

    if rules_stats is None:
        add("behavior_rules_noise", "Behavior Rule Noise", "warn", "rules_stats unavailable")
    else:
        noisy = [
            f"{r.get('rule_id', '?')} ({int(r.get('hits_count', 0))} hits)"
            for r in rules_stats
            if isinstance(r, dict) and r.get("enabled", True) and int(r.get("hits_count", 0)) > max_rule_hits
        ]
        if noisy:
            add("behavior_rules_noise", "Behavior Rule Noise", "warn", f"Noisy rules (>{max_rule_hits}): {', '.join(noisy)}")
        else:
            add("behavior_rules_noise", "Behavior Rule Noise", "pass", f"{len(rules_stats)} rules within noise cap")

    if snapshots is None:
        add("btrfs_snapshots", "Btrfs Snapshots", "warn", "snapshot_list unavailable")
    else:
        avail = bool(snapshots.get("btrfs_available", False))
        snaps = snapshots.get("snapshots", [])
        n_snaps = len(snaps) if isinstance(snaps, list) else 0
        free_pct = snapshots.get("free_percent")
        if not avail:
            add("btrfs_snapshots", "Btrfs Snapshots", "warn", "Btrfs snapshots unavailable")
        elif free_pct is not None and float(free_pct) < 10.0:
            add("btrfs_snapshots", "Btrfs Snapshots", "warn", f"Low free space ({float(free_pct):.1f}%)")
        elif n_snaps == 0:
            add("btrfs_snapshots", "Btrfs Snapshots", "warn", "0 Aegis snapshots exist yet")
        else:
            add("btrfs_snapshots", "Btrfs Snapshots", "pass", f"{n_snaps} read-only snapshot(s) ready")

    if db_status is None:
        add("sqlite_health", "SQLite Database", "warn", "db_status unavailable")
    else:
        wal = int(db_status.get("wal_size_bytes") or 0)
        reclaim = int(db_status.get("reclaimable_bytes") or 0)
        av = str(db_status.get("auto_vacuum_mode", "unknown"))
        if wal > 64 * 1024 * 1024 or reclaim > 64 * 1024 * 1024 or av != "incremental":
            add("sqlite_health", "SQLite Database", "warn", f"auto_vacuum={av}, wal={wal}B, reclaimable={reclaim}B")
        else:
            add("sqlite_health", "SQLite Database", "pass", f"healthy (auto_vacuum={av}, wal={wal}B)")

    pass_n = sum(1 for c in checks if c["status"] == "pass")
    warn_n = sum(1 for c in checks if c["status"] == "warn")
    fail_n = sum(1 for c in checks if c["status"] == "fail")
    if fail_n > 0:
        verdict = "NOT READY FOR ENFORCE"
    elif warn_n > 0:
        verdict = "READY WITH WARNINGS"
    else:
        verdict = "READY FOR ENFORCE"

    return {
        "verdict": verdict,
        "mode": mode,
        "pass_count": pass_n,
        "warn_count": warn_n,
        "fail_count": fail_n,
        "checks": checks,
        "hygiene_summary_note": hygiene_note,
    }


def format_doctor_report_plain(report: Dict[str, Any]) -> str:
    """Formats an `evaluate_doctor_checks` report into sanitized plain text."""
    lines = [
        f"Enforce Readiness Verdict: {sanitize_plain_text(report.get('verdict', 'UNKNOWN'))} "
        f"(PASS={report.get('pass_count', 0)}, WARN={report.get('warn_count', 0)}, FAIL={report.get('fail_count', 0)})",
        "",
    ]
    for c in report.get("checks", []):
        if isinstance(c, dict):
            tag = sanitize_plain_text(str(c.get("status", "unknown")).upper())
            lines.append(
                f"[{tag}] {sanitize_plain_text(c.get('title', ''))}: "
                f"{sanitize_plain_text(c.get('detail', ''))}"
            )
    note = report.get("hygiene_summary_note")
    if note:
        lines.append("")
        lines.append(f"Hygiene Note: {sanitize_plain_text(note)}")
    return "\n".join(lines)
