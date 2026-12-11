"""PySide6 desktop dashboard and KDE system tray icon for `aegis-ui` (Stages 1-10).

HARD GUARANTEES:
- Tiered IPC security: background polling uses strictly read-only commands; explicit operator
  actions require user confirmation, route through `OperatorIpcClient` (`ActionWorker` off the
  GUI thread), and rely on `aegisd` for `SO_PEERCRED`, Polkit, and `dry-run` enforcement.
- Strictly plain-text everywhere: every QLabel uses Qt.TextFormat.PlainText, every detail
  pane is a read-only QPlainTextEdit, and all untrusted strings pass through sanitize_plain_text.
"""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence

from PySide6.QtCore import QModelIndex, QObject, Qt
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStyle,
    QSystemTrayIcon,
    QTabWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .demo import DemoDataProvider
from .ipc_client import (
    DEFAULT_SOCKET_PATH,
    ActionWorker,
    DemoStreamWorker,
    EventStreamWorker,
    OperatorIpcClient,
    PollerWorker,
    sanitize_plain_text,
)
from .models import (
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
    format_event_details_plain,
    format_rollback_plan_plain,
    format_rule_explanation_plain,
    is_alert_event,
)

_SEVERITY_FILTER_ITEMS = (
    ("All severities", "all"),
    ("Critical", "critical"),
    ("High+", "high+"),
    ("Medium+", "medium+"),
    ("Low+", "low+"),
    ("High only", "high"),
    ("Medium only", "medium"),
    ("Low only", "low"),
    ("Info only", "info"),
)

_SOURCE_FILTER_ITEMS = (
    ("All sources", "all"),
    ("ebpf_sensor", "ebpf_sensor"),
    ("behavior_engine", "behavior_engine"),
    ("static_scanner", "static_scanner"),
    ("system_audit", "system_audit"),
    ("quarantine", "quarantine"),
    ("network_defense", "network_defense"),
    ("anti_ransomware", "anti_ransomware"),
    ("core", "core"),
)


_SAFE_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
MAX_SINGLE_INSTANCE_BYTES: int = 4096


def validate_alert_id(raw: Optional[str]) -> Optional[str]:
    """Validates an alert/event ID (1..128 safe chars, never starting with `-`)."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or candidate.startswith("-"):
        return None
    if not _SAFE_ALERT_ID_RE.match(candidate):
        return None
    return candidate


def default_instance_server_name() -> str:
    """Returns a per-user `QLocalServer` name for single-instance focus handoff."""
    return f"aegis-ui-{os.getuid()}"


def try_notify_existing_instance(
    server_name: str,
    alert_id: Optional[str] = None,
    *,
    timeout_ms: int = 400,
) -> bool:
    """Connects to an already-running `aegis-ui` local server and requests focus/alert jump."""
    sock = QLocalSocket()
    sock.connectToServer(server_name)
    if not sock.waitForConnected(timeout_ms):
        sock.abort()
        return False
    safe_id = validate_alert_id(alert_id)
    payload = json.dumps({"focus": True, "alert_id": safe_id}, separators=(",", ":")) + "\n"
    raw = payload.encode("utf-8")[:MAX_SINGLE_INSTANCE_BYTES]
    sock.write(raw)
    sock.flush()
    sock.waitForBytesWritten(timeout_ms)
    sock.disconnectFromServer()
    return True


class SingleInstanceBridge(QObject):
    """Hardened per-user `QLocalServer` for raising an existing `aegis-ui` window on `--alert-id`.

    Security guarantees:
    - Uses `QLocalServer.SocketOption.UserAccessOption` (same-UID access only).
    - Cleans up a stale socket ONLY after a connect probe fails (never steals an active server).
    - Caps incoming payload reads at `MAX_SINGLE_INSTANCE_BYTES` (4096 bytes).
    - Re-validates `alert_id` against `^[A-Za-z0-9._-]{1,128}$` (no leading `-`).
    """

    def __init__(
        self,
        server_name: str,
        on_focus: Callable[[Optional[str]], None],
        *,
        parent: Optional[QObject] = None,
    ) -> None:
        super().__init__(parent)
        self.server_name = server_name
        self._on_focus = on_focus
        self._server: Optional[QLocalServer] = None

    def start(self) -> bool:
        if self._server is not None:
            return True
        # Probe first: if another live instance owns `server_name`, do NOT remove it.
        probe = QLocalSocket()
        probe.connectToServer(self.server_name)
        if probe.waitForConnected(150):
            probe.disconnectFromServer()
            return False
        probe.abort()

        QLocalServer.removeServer(self.server_name)
        srv = QLocalServer(self)
        srv.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        if not srv.listen(self.server_name):
            return False
        srv.newConnection.connect(self._on_new_connection)
        self._server = srv
        return True

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.close()
            finally:
                self._server = None

    def _on_new_connection(self) -> None:
        if self._server is None:
            return
        while self._server.hasPendingConnections():
            conn = self._server.nextPendingConnection()
            if conn is None:
                continue
            buf = bytearray()

            def _consume(sock: QLocalSocket = conn, acc: bytearray = buf) -> None:
                remaining = MAX_SINGLE_INSTANCE_BYTES - len(acc)
                if remaining > 0:
                    acc.extend(bytes(sock.read(remaining)))
                if len(acc) >= MAX_SINGLE_INSTANCE_BYTES or b"\n" in acc:
                    self._dispatch_payload(bytes(acc))
                    sock.disconnectFromServer()
                    sock.deleteLater()

            def _on_disc(sock: QLocalSocket = conn, acc: bytearray = buf) -> None:
                if acc and b"\n" not in acc and len(acc) < MAX_SINGLE_INSTANCE_BYTES:
                    self._dispatch_payload(bytes(acc))
                sock.deleteLater()

            conn.readyRead.connect(_consume)
            conn.disconnected.connect(_on_disc)
            if conn.bytesAvailable() > 0:
                _consume()

    def _dispatch_payload(self, raw: bytes) -> None:
        line = raw[:MAX_SINGLE_INSTANCE_BYTES].split(b"\n", 1)[0]
        alert_id: Optional[str] = None
        try:
            obj = json.loads(line.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                alert_id = validate_alert_id(obj.get("alert_id"))
        except (ValueError, TypeError):
            alert_id = None
        self._on_focus(alert_id)


def _plain_label(text: str = "", *, bold: bool = False) -> QLabel:
    lbl = QLabel()
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setText(sanitize_plain_text(text))
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if bold:
        font = lbl.font()
        font.setBold(True)
        lbl.setFont(font)
    return lbl


def _format_ringbuf_size(rb_bytes: int) -> str:
    if rb_bytes <= 0:
        return "4 MiB"
    if rb_bytes >= 1024 * 1024 and rb_bytes % (1024 * 1024) == 0:
        return f"{rb_bytes // (1024 * 1024)} MiB"
    return f"{rb_bytes // 1024} KiB"


def _format_kind_breakdown(by_kind: Any) -> str:
    if not isinstance(by_kind, dict):
        return ""
    items = []
    for k, v in by_kind.items():
        try:
            count = int(v)
        except (TypeError, ValueError):
            continue
        if count > 0:
            items.append((sanitize_plain_text(k), count))
    items.sort(key=lambda item: (-item[1], item[0]))
    return ", ".join(f"{name}={count}" for name, count in items)


DEFAULT_LOGO_SEARCH_PATHS: Sequence[Path] = (
    Path("/usr/share/icons/hicolor/scalable/apps/aegis.svg"),
    Path(__file__).resolve().parents[3] / "assets" / "aegis-logo.svg",
    Path(__file__).resolve().parents[2] / "assets" / "aegis-logo.svg",
)


def resolve_aegis_logo_path(search_paths: Optional[Sequence[Path]] = None) -> Optional[Path]:
    """Returns the first existing Aegis SVG logo path, or None if unavailable."""
    for candidate in (DEFAULT_LOGO_SEARCH_PATHS if search_paths is None else search_paths):
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def load_aegis_app_icon(search_paths: Optional[Sequence[Path]] = None) -> QIcon:
    """Loads `aegis-logo.svg` for window/tray icons, falling back cleanly to a Qt standard icon."""
    logo_path = resolve_aegis_logo_path(search_paths)
    if logo_path is not None:
        icon = QIcon(str(logo_path))
        if not icon.isNull():
            return icon
    app = QApplication.instance()
    if app is not None and app.style() is not None:
        std_icon = app.style().standardIcon(QStyle.StandardPixmap.SP_VistaShield)
        if not std_icon.isNull():
            return std_icon
    return _create_tray_icon(connected=True, has_alerts=False, use_logo=False)


def _create_tray_icon(
    connected: bool = True,
    has_alerts: bool = False,
    *,
    use_logo: bool = True,
    search_paths: Optional[Sequence[Path]] = None,
) -> QIcon:
    """Renders the Aegis SVG shield tray icon with optional status badge (falls back offline)."""
    pm = QPixmap(32, 32)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    drew_logo = False
    if use_logo:
        logo_path = resolve_aegis_logo_path(search_paths)
        if logo_path is not None:
            logo_icon = QIcon(str(logo_path))
            logo_pm = logo_icon.pixmap(32, 32)
            if not logo_pm.isNull():
                painter.drawPixmap(0, 0, logo_pm)
                drew_logo = True

    if drew_logo:
        # Overlay a crisp status dot in the bottom-right corner when disconnected or alerted.
        if not connected or has_alerts:
            dot_color = QColor("#757575") if not connected else QColor("#e65100")
            painter.setBrush(dot_color)
            painter.setPen(QPen(QColor("#ffffff"), 1.5))
            painter.drawEllipse(20, 20, 10, 10)
        painter.end()
        return QIcon(pm)

    if not connected:
        fill = QColor("#757575")
    elif has_alerts:
        fill = QColor("#e65100")
    else:
        fill = QColor("#2e7d32")
    painter.setBrush(fill)
    painter.setPen(QPen(QColor("#ffffff"), 2))
    painter.drawRoundedRect(4, 4, 24, 24, 6, 6)
    painter.end()
    return QIcon(pm)


def _configure_table(view: QTableView) -> None:
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setAlternatingRowColors(True)
    view.setWordWrap(False)
    view.verticalHeader().setVisible(False)
    header = view.horizontalHeader()
    header.setStretchLastSection(True)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)


class AegisMainWindow(QMainWindow):
    """8-tab Qt dashboard for monitoring and Polkit-gated control of `aegisd`."""

    def __init__(
        self,
        *,
        socket_path: str = DEFAULT_SOCKET_PATH,
        demo: bool = False,
        poll_ms: int = 3000,
        start_workers: bool = True,
        initial_alert_id: Optional[str] = None,
        confirm_fn: Optional[Callable[[str, str], bool]] = None,
        prompt_text_fn: Optional[Callable[[str, str, str], Optional[str]]] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.socket_path = socket_path
        self.demo_mode = bool(demo)
        self.poll_ms = max(250, min(60_000, int(poll_ms)))
        self._confirm_fn = confirm_fn
        self._prompt_text_fn = prompt_text_fn

        self._connected = False
        self._last_status: Dict[str, Any] = {}
        self._last_feeds: List[Dict[str, Any]] = []
        self._last_rules_stats: Optional[List[Dict[str, Any]]] = None
        self._last_hygiene: Optional[Dict[str, Any]] = None
        self._last_snapshots: Optional[Dict[str, Any]] = None
        self._last_db_status: Optional[Dict[str, Any]] = None
        self._live_paused = False
        self._paused_buffer: Deque[Dict[str, Any]] = deque(maxlen=DEFAULT_LIVE_EVENTS_MAX)
        self._selected_alert_id: Optional[str] = None
        self._selected_alert_event: Optional[Dict[str, Any]] = None
        self._pending_alert_id: Optional[str] = None
        self._single_instance_bridge: Optional[SingleInstanceBridge] = None
        self._active_action_workers: List[ActionWorker] = []
        self._shutting_down = False

        self._demo_provider: Optional[DemoDataProvider] = DemoDataProvider() if self.demo_mode else None
        self._client: Optional[OperatorIpcClient] = (
            None if self.demo_mode else OperatorIpcClient(self.socket_path)
        )
        self._stream_worker: Optional[EventStreamWorker] = None
        self._poller_worker: Optional[PollerWorker] = None
        self._demo_worker: Optional[DemoStreamWorker] = None

        self.setWindowTitle("Aegis Dynamic Defence — Dashboard")
        self.resize(1240, 800)
        self.setWindowIcon(load_aegis_app_icon())

        # Bounded, deduplicated models
        self.live_events_model = EventTableModel(max_rows=DEFAULT_LIVE_EVENTS_MAX, parent=self)
        self.live_events_proxy = EventFilterProxyModel(parent=self)
        self.live_events_proxy.setSourceModel(self.live_events_model)

        self.alerts_model = EventTableModel(max_rows=DEFAULT_ALERTS_MAX, parent=self)
        self.alerts_proxy = EventFilterProxyModel(parent=self)
        self.alerts_proxy.setSourceModel(self.alerts_model)

        self.network_events_proxy = EventFilterProxyModel(parent=self)
        self.network_events_proxy.setSourceModel(self.live_events_model)
        self.network_events_proxy.set_source_filter("network_defense")

        self.rule_stats_model = RuleStatsModel(parent=self)
        self.findings_model = FindingsModel(parent=self)
        self.feeds_model = FeedsModel(parent=self)
        self.blocked_ips_model = BlockedIpsModel(parent=self)
        self.suspended_trees_model = SuspendedTreesModel(parent=self)
        self.snapshots_model = SnapshotsModel(parent=self)
        self.audit_runs_model = AuditRunsModel(parent=self)
        self.hygiene_checks_model = HygieneChecksModel(parent=self)

        self._overview_labels: Dict[str, QLabel] = {}
        self._build_ui()
        self._build_tray()

        if self.demo_mode and self._demo_provider is not None:
            self._apply_demo_snapshot()

        if start_workers:
            self.start_background_workers()

        if initial_alert_id:
            self.focus_alert(initial_alert_id)

    def attach_single_instance_bridge(self, bridge: SingleInstanceBridge) -> None:
        self._single_instance_bridge = bridge

    # ------------------------------------------------------------------ UI setup

    def _build_ui(self) -> None:
        central = QWidget(self)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        # Top connection / mode / reconnect error banner (strictly plain text)
        self.status_banner = _plain_label(
            "Initializing read-only connection to aegisd...", bold=True
        )
        self.status_banner.setWordWrap(True)
        self.status_banner.setContentsMargins(8, 6, 8, 6)
        self._style_banner(connected=False, error=False)
        root_layout.addWidget(self.status_banner)

        # 8 Tabs covering Stages 1-10
        self.tabs = QTabWidget(self)
        self.tabs.addTab(self._build_overview_tab(), "Overview")
        self.tabs.addTab(self._build_live_events_tab(), "Live Events")
        self.alerts_tab_index = self.tabs.addTab(self._build_alerts_tab(), "Alerts")
        self.tabs.addTab(self._build_rules_stats_tab(), "Rules Stats")
        self.tabs.addTab(self._build_findings_tab(), "Findings")
        self.network_tab_index = self.tabs.addTab(self._build_network_dns_tab(), "Network & DNS")
        self.ransomware_tab_index = self.tabs.addTab(
            self._build_ransomware_snapshots_tab(), "Ransomware & Snapshots"
        )
        self.audits_tab_index = self.tabs.addTab(
            self._build_audits_hygiene_db_tab(), "Audits, Hygiene & DB"
        )
        root_layout.addWidget(self.tabs, stretch=1)

        # Plain-text operator action feedback footer
        self.action_feedback_label = _plain_label(
            "Ready. Mutating actions require confirmation and Polkit/aegisd authorization."
        )
        self.action_feedback_label.setContentsMargins(4, 2, 4, 2)
        root_layout.addWidget(self.action_feedback_label)

        self.setCentralWidget(central)

    def _style_banner(self, *, connected: bool, error: bool) -> None:
        if self.demo_mode:
            self.status_banner.setStyleSheet(
                "QLabel { background-color: #1e3a5f; color: #ffffff; border-radius: 4px; padding: 6px; }"
            )
        elif error or not connected:
            self.status_banner.setStyleSheet(
                "QLabel { background-color: #7f1d1d; color: #ffffff; border-radius: 4px; padding: 6px; }"
            )
        else:
            self.status_banner.setStyleSheet(
                "QLabel { background-color: #1b5e20; color: #ffffff; border-radius: 4px; padding: 6px; }"
            )

    def _build_overview_tab(self) -> QWidget:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        container = QWidget(scroll)
        layout = QVBoxLayout(container)
        layout.setSpacing(10)

        sections = [
            (
                "Daemon & Mode",
                [
                    ("version", "Version"),
                    ("mode", "Mode"),
                    ("uptime", "Uptime"),
                    ("fanotify", "fanotify Exec Hook"),
                ],
            ),
            (
                "eBPF Sensors, Queue & Drops",
                [
                    ("ebpf_sensors", "eBPF Sensors"),
                    ("ebpf_queue", "eBPF Event Queue"),
                    ("dropped_kernel_rb", "Dropped (Kernel RB)"),
                    ("dropped_userspace_queue", "Dropped (Userspace queue)"),
                    ("dropped_userspace_other", "Dropped (Userspace)"),
                    ("suppressed_limiter", "Suppressed (Limiter)"),
                ],
            ),
            (
                "Process Tree, Behavior Engine & Static Scanner",
                [
                    ("proc_tree", "Process Tree (LRU)"),
                    ("behavior_engine", "Behavior Engine"),
                    ("scand_worker", "aegis-scand Worker"),
                    ("static_engines", "Static Engines"),
                    ("storage_counts", "Alerts & State"),
                ],
            ),
        ]

        for group_title, rows in sections:
            group = QGroupBox(group_title, container)
            form = QFormLayout(group)
            form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            for key, label_text in rows:
                key_lbl = _plain_label(f"{label_text}:", bold=True)
                val_lbl = _plain_label("-")
                val_lbl.setWordWrap(True)
                form.addRow(key_lbl, val_lbl)
                self._overview_labels[key] = val_lbl
            layout.addWidget(group)

        layout.addStretch(1)
        scroll.setWidget(container)
        return scroll

    def _build_filter_bar(
        self,
        *,
        include_pause: bool,
        proxy: EventFilterProxyModel,
    ) -> QHBoxLayout:
        bar = QHBoxLayout()
        bar.setSpacing(8)

        if include_pause:
            self.pause_button = QPushButton("Pause", self)
            self.pause_button.setCheckable(True)
            self.pause_button.toggled.connect(self._on_pause_toggled)
            bar.addWidget(self.pause_button)

        bar.addWidget(_plain_label("Severity:"))
        sev_combo = QComboBox(self)
        for display, value in _SEVERITY_FILTER_ITEMS:
            sev_combo.addItem(display, value)
        sev_combo.currentIndexChanged.connect(
            lambda _i, c=sev_combo, p=proxy: p.set_severity_filter(str(c.currentData() or "all"))
        )
        bar.addWidget(sev_combo)

        bar.addWidget(_plain_label("Source:"))
        src_combo = QComboBox(self)
        for display, value in _SOURCE_FILTER_ITEMS:
            src_combo.addItem(display, value)
        src_combo.currentIndexChanged.connect(
            lambda _i, c=src_combo, p=proxy: p.set_source_filter(str(c.currentData() or "all"))
        )
        bar.addWidget(src_combo)

        bar.addWidget(_plain_label("Filter:"))
        search_edit = QLineEdit(self)
        search_edit.setPlaceholderText("Plain-text search (summary, process, pid, details)...")
        search_edit.textChanged.connect(proxy.set_text_filter)
        bar.addWidget(search_edit, stretch=1)

        if include_pause:
            self.live_sev_combo = sev_combo
            self.live_src_combo = src_combo
            self.live_search_edit = search_edit
        else:
            self.alerts_sev_combo = sev_combo
            self.alerts_src_combo = src_combo
            self.alerts_search_edit = search_edit

        return bar

    def _build_live_events_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.addLayout(self._build_filter_bar(include_pause=True, proxy=self.live_events_proxy))

        splitter = QSplitter(Qt.Orientation.Vertical, tab)
        self.live_events_view = QTableView(splitter)
        self.live_events_view.setModel(self.live_events_proxy)
        _configure_table(self.live_events_view)
        self.live_events_view.selectionModel().currentRowChanged.connect(
            self._on_live_event_selected
        )

        self.live_event_detail = QPlainTextEdit(splitter)
        self.live_event_detail.setReadOnly(True)
        self.live_event_detail.setPlaceholderText(
            "Select an event to inspect its plain-text details."
        )

        splitter.addWidget(self.live_events_view)
        splitter.addWidget(self.live_event_detail)
        splitter.setSizes([440, 200])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_alerts_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.addLayout(self._build_filter_bar(include_pause=False, proxy=self.alerts_proxy))

        splitter = QSplitter(Qt.Orientation.Vertical, tab)
        self.alerts_view = QTableView(splitter)
        self.alerts_view.setModel(self.alerts_proxy)
        _configure_table(self.alerts_view)
        self.alerts_view.selectionModel().currentRowChanged.connect(self._on_alert_selected)

        self.alert_explain_panel = QPlainTextEdit(splitter)
        self.alert_explain_panel.setReadOnly(True)
        self.alert_explain_panel.setPlaceholderText(
            "Select an alert to view its `rules_explain` breakdown (or raw plain-text details)."
        )

        splitter.addWidget(self.alerts_view)
        splitter.addWidget(self.alert_explain_panel)
        splitter.setSizes([380, 260])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_rules_stats_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        splitter = QSplitter(Qt.Orientation.Vertical, tab)
        self.rules_stats_view = QTableView(splitter)
        self.rules_stats_view.setModel(self.rule_stats_model)
        _configure_table(self.rules_stats_view)
        self.rules_stats_view.selectionModel().currentRowChanged.connect(self._on_rule_selected)

        self.rule_detail_panel = QPlainTextEdit(splitter)
        self.rule_detail_panel.setReadOnly(True)
        self.rule_detail_panel.setPlaceholderText(
            "Select a behavior rule to inspect full description and top triggering executables."
        )

        splitter.addWidget(self.rules_stats_view)
        splitter.addWidget(self.rule_detail_panel)
        splitter.setSizes([420, 200])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_findings_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        splitter = QSplitter(Qt.Orientation.Vertical, tab)

        findings_box = QGroupBox("Audit & Runtime Findings", splitter)
        f_layout = QVBoxLayout(findings_box)
        self.findings_view = QTableView(findings_box)
        self.findings_view.setModel(self.findings_model)
        _configure_table(self.findings_view)
        self.findings_view.selectionModel().currentRowChanged.connect(self._on_finding_selected)
        f_layout.addWidget(self.findings_view, stretch=2)

        self.finding_detail_panel = QPlainTextEdit(findings_box)
        self.finding_detail_panel.setReadOnly(True)
        self.finding_detail_panel.setPlaceholderText(
            "Select a finding to view description and remediation."
        )
        f_layout.addWidget(self.finding_detail_panel, stretch=1)

        feeds_box = QGroupBox("Threat Intelligence Feeds", splitter)
        feeds_layout = QVBoxLayout(feeds_box)
        self.feeds_view = QTableView(feeds_box)
        self.feeds_view.setModel(self.feeds_model)
        _configure_table(self.feeds_view)
        feeds_layout.addWidget(self.feeds_view)

        splitter.addWidget(findings_box)
        splitter.addWidget(feeds_box)
        splitter.setSizes([430, 210])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_network_dns_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        self.network_summary_label = _plain_label(
            "IP Reputation: - | DNS Feeds: - | Active Blocked IPs: 0", bold=True
        )
        self.network_summary_label.setWordWrap(True)
        layout.addWidget(self.network_summary_label)

        splitter = QSplitter(Qt.Orientation.Vertical, tab)

        blocks_box = QGroupBox("Active nftables IP Blocks (aegis-netd)", splitter)
        b_layout = QVBoxLayout(blocks_box)
        btn_row = QHBoxLayout()
        self.unblock_ip_button = QPushButton("Unblock Selected IP (Polkit)", blocks_box)
        self.unblock_ip_button.clicked.connect(self._on_unblock_ip_clicked)
        btn_row.addWidget(self.unblock_ip_button)
        btn_row.addStretch(1)
        b_layout.addLayout(btn_row)

        self.blocked_ips_view = QTableView(blocks_box)
        self.blocked_ips_view.setModel(self.blocked_ips_model)
        _configure_table(self.blocked_ips_view)
        b_layout.addWidget(self.blocked_ips_view)

        net_events_box = QGroupBox("Recent Network Anomalies & DNS Events", splitter)
        ne_layout = QVBoxLayout(net_events_box)
        self.network_events_view = QTableView(net_events_box)
        self.network_events_view.setModel(self.network_events_proxy)
        _configure_table(self.network_events_view)
        self.network_events_view.selectionModel().currentRowChanged.connect(
            self._on_network_event_selected
        )
        ne_layout.addWidget(self.network_events_view, stretch=2)

        self.network_event_detail = QPlainTextEdit(net_events_box)
        self.network_event_detail.setReadOnly(True)
        self.network_event_detail.setPlaceholderText(
            "Select a network anomaly or DNS event to inspect plain-text details."
        )
        ne_layout.addWidget(self.network_event_detail, stretch=1)

        splitter.addWidget(blocks_box)
        splitter.addWidget(net_events_box)
        splitter.setSizes([240, 380])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_ransomware_snapshots_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        self.ransomware_summary_label = _plain_label(
            "Btrfs Snapshots: - | Suspended Process Trees: 0", bold=True
        )
        self.ransomware_summary_label.setWordWrap(True)
        layout.addWidget(self.ransomware_summary_label)

        splitter = QSplitter(Qt.Orientation.Vertical, tab)

        trees_box = QGroupBox("Suspended Process Trees", splitter)
        t_layout = QVBoxLayout(trees_box)
        t_btns = QHBoxLayout()
        self.resume_tree_button = QPushButton("Resume Tree (Polkit)", trees_box)
        self.resume_tree_button.clicked.connect(self._on_resume_tree_clicked)
        self.kill_tree_button = QPushButton("Kill Tree", trees_box)
        self.kill_tree_button.clicked.connect(self._on_kill_tree_clicked)
        t_btns.addWidget(self.resume_tree_button)
        t_btns.addWidget(self.kill_tree_button)
        t_btns.addStretch(1)
        t_layout.addLayout(t_btns)

        self.suspended_trees_view = QTableView(trees_box)
        self.suspended_trees_view.setModel(self.suspended_trees_model)
        _configure_table(self.suspended_trees_view)
        t_layout.addWidget(self.suspended_trees_view)

        snaps_box = QGroupBox("Read-Only Btrfs Snapshots & Safe File Restore", splitter)
        s_layout = QVBoxLayout(snaps_box)
        s_btns = QHBoxLayout()
        self.create_snapshot_button = QPushButton("Create Snapshot (Polkit)", snaps_box)
        self.create_snapshot_button.clicked.connect(self._on_create_snapshot_clicked)
        self.rollback_plan_button = QPushButton("View Rollback Plan", snaps_box)
        self.rollback_plan_button.clicked.connect(self._on_view_rollback_plan_clicked)
        self.restore_file_button = QPushButton("Restore File... (Polkit)", snaps_box)
        self.restore_file_button.clicked.connect(self._on_restore_file_clicked)
        s_btns.addWidget(self.create_snapshot_button)
        s_btns.addWidget(self.rollback_plan_button)
        s_btns.addWidget(self.restore_file_button)
        s_btns.addStretch(1)
        s_layout.addLayout(s_btns)

        self.snapshots_view = QTableView(snaps_box)
        self.snapshots_view.setModel(self.snapshots_model)
        _configure_table(self.snapshots_view)
        s_layout.addWidget(self.snapshots_view, stretch=2)

        self.snapshot_plan_panel = QPlainTextEdit(snaps_box)
        self.snapshot_plan_panel.setReadOnly(True)
        self.snapshot_plan_panel.setPlaceholderText(
            "Select a snapshot and click 'View Rollback Plan' to inspect manual recovery instructions."
        )
        s_layout.addWidget(self.snapshot_plan_panel, stretch=1)

        splitter.addWidget(trees_box)
        splitter.addWidget(snaps_box)
        splitter.setSizes([240, 380])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_audits_hygiene_db_tab(self) -> QWidget:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        splitter = QSplitter(Qt.Orientation.Vertical, tab)

        # 1. Enforce Readiness (`doctor`) & SQLite DB bar
        top_box = QGroupBox("Enforce Readiness (Read-Only Doctor) & SQLite Database", splitter)
        top_layout = QVBoxLayout(top_box)

        db_bar = QHBoxLayout()
        self.db_status_label = _plain_label("SQLite DB: awaiting status...", bold=True)
        self.db_status_label.setWordWrap(True)
        self.db_vacuum_button = QPushButton("Compact DB / Vacuum (Polkit)", top_box)
        self.db_vacuum_button.clicked.connect(self._on_db_vacuum_clicked)
        db_bar.addWidget(self.db_status_label, stretch=1)
        db_bar.addWidget(self.db_vacuum_button)
        top_layout.addLayout(db_bar)

        self.doctor_summary_panel = QPlainTextEdit(top_box)
        self.doctor_summary_panel.setReadOnly(True)
        self.doctor_summary_panel.setPlaceholderText(
            "Enforce-readiness preflight summary will appear once telemetry loads."
        )
        top_layout.addWidget(self.doctor_summary_panel)

        # 2. Security Audit Tools (aide, lynis, rkhunter, chkrootkit)
        audit_box = QGroupBox("Security Audit Tools (Read-Only Wrappers)", splitter)
        a_layout = QVBoxLayout(audit_box)
        a_bar = QHBoxLayout()
        a_bar.addWidget(_plain_label("Tool:"))
        self.audit_tool_combo = QComboBox(audit_box)
        for tool in ("aide", "lynis", "rkhunter", "chkrootkit", "all"):
            self.audit_tool_combo.addItem(tool, tool)
        a_bar.addWidget(self.audit_tool_combo)
        self.run_audit_button = QPushButton("Run Audit (Polkit)", audit_box)
        self.run_audit_button.clicked.connect(self._on_run_audit_clicked)
        a_bar.addWidget(self.run_audit_button)
        self.audit_running_label = _plain_label("Running: none")
        a_bar.addWidget(self.audit_running_label, stretch=1)
        a_layout.addLayout(a_bar)

        self.audit_runs_view = QTableView(audit_box)
        self.audit_runs_view.setModel(self.audit_runs_model)
        _configure_table(self.audit_runs_view)
        a_layout.addWidget(self.audit_runs_view)

        # 3. Host Security Hygiene Checks (6 checks + tips)
        hygiene_box = QGroupBox("Host Security Hygiene Checks", splitter)
        h_layout = QVBoxLayout(hygiene_box)
        self.hygiene_checks_view = QTableView(hygiene_box)
        self.hygiene_checks_view.setModel(self.hygiene_checks_model)
        _configure_table(self.hygiene_checks_view)
        self.hygiene_checks_view.selectionModel().currentRowChanged.connect(
            self._on_hygiene_check_selected
        )
        h_layout.addWidget(self.hygiene_checks_view, stretch=2)

        self.hygiene_detail_panel = QPlainTextEdit(hygiene_box)
        self.hygiene_detail_panel.setReadOnly(True)
        self.hygiene_detail_panel.setPlaceholderText(
            "Select a hygiene check to view full status and actionable recommendation."
        )
        h_layout.addWidget(self.hygiene_detail_panel, stretch=1)

        splitter.addWidget(top_box)
        splitter.addWidget(audit_box)
        splitter.addWidget(hygiene_box)
        splitter.setSizes([210, 210, 260])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_tray(self) -> None:
        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setIcon(_create_tray_icon(connected=self.demo_mode))

        self.tray_menu = QMenu(self)
        self.tray_toggle_action = QAction("Show / Hide", self)
        self.tray_toggle_action.triggered.connect(self.toggle_visibility)
        self.tray_quit_action = QAction("Quit", self)
        self.tray_quit_action.triggered.connect(self._quit_app)
        self.tray_menu.addAction(self.tray_toggle_action)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(self.tray_quit_action)

        self.tray_icon.setContextMenu(self.tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self._update_tray_tooltip()
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon.show()

    # ------------------------------------------------------------------ Workers

    def start_background_workers(self) -> None:
        if self.demo_mode and self._demo_provider is not None:
            if self._demo_worker is None:
                self._demo_worker = DemoStreamWorker(
                    self._demo_provider.get_initial_events(),
                    self._demo_provider.next_live_event,
                    interval_ms=self.poll_ms,
                    parent=self,
                )
                self._demo_worker.connected.connect(self._on_stream_connected)
                self._demo_worker.backfill_received.connect(self._on_backfill_received)
                self._demo_worker.event_received.connect(self._on_live_event_received)
                self._demo_worker.start()
            return

        if self._client is None:
            return

        if self._stream_worker is None:
            self._stream_worker = EventStreamWorker(self._client, parent=self)
            self._stream_worker.connected.connect(self._on_stream_connected)
            self._stream_worker.disconnected.connect(self._on_stream_disconnected)
            self._stream_worker.backfill_received.connect(self._on_backfill_received)
            self._stream_worker.event_received.connect(self._on_live_event_received)
            self._stream_worker.start()

        if self._poller_worker is None:
            self._poller_worker = PollerWorker(
                self._client,
                poll_interval_ms=self.poll_ms,
                parent=self,
            )
            self._poller_worker.report_received.connect(self._on_report_received)
            self._poller_worker.rules_stats_received.connect(self._on_rules_stats_received)
            self._poller_worker.blocked_ips_received.connect(self._on_blocked_ips_received)
            self._poller_worker.suspended_trees_received.connect(self._on_suspended_trees_received)
            self._poller_worker.snapshots_received.connect(self._on_snapshots_received)
            self._poller_worker.audit_status_received.connect(self._on_audit_status_received)
            self._poller_worker.audit_hygiene_received.connect(self._on_audit_hygiene_received)
            self._poller_worker.db_status_received.connect(self._on_db_status_received)
            self._poller_worker.explain_received.connect(self._on_explain_received)
            self._poller_worker.explain_failed.connect(self._on_explain_failed)
            self._poller_worker.rollback_plan_received.connect(self._on_rollback_plan_received)
            self._poller_worker.rollback_plan_failed.connect(self._on_rollback_plan_failed)
            self._poller_worker.poll_error.connect(self._on_poll_error)
            self._poller_worker.start()

    def shutdown(self) -> None:
        """Stops all background worker threads cleanly."""
        if self._shutting_down:
            return
        self._shutting_down = True
        if self._single_instance_bridge is not None:
            self._single_instance_bridge.stop()
            self._single_instance_bridge = None
        for worker in (self._stream_worker, self._poller_worker, self._demo_worker):
            if worker is not None:
                worker.stop()
                worker.wait(2500)
        for act_worker in list(self._active_action_workers):
            act_worker.wait(2500)
        self._active_action_workers.clear()
        self.tray_icon.hide()

    def closeEvent(self, event: Any) -> None:
        self.shutdown()
        super().closeEvent(event)

    def _quit_app(self) -> None:
        self.shutdown()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def toggle_visibility(self) -> None:
        if self.isVisible():
            self.hide()
        else:
            self.show()
            self.raise_()
            self.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.toggle_visibility()

    # ------------------------------------------------------------------ Demo / Slots

    def _apply_demo_snapshot(self) -> None:
        if self._demo_provider is None:
            return
        self._connected = True
        self._on_report_received(self._demo_provider.get_report())
        self._on_rules_stats_received(self._demo_provider.get_rules_stats())
        self._on_backfill_received(self._demo_provider.get_initial_events())
        self._on_blocked_ips_received(self._demo_provider.get_blocked_ips())
        self._on_suspended_trees_received(self._demo_provider.get_suspended_trees())
        self._on_snapshots_received(self._demo_provider.get_snapshots())
        self._on_audit_status_received(self._demo_provider.get_audit_status())
        self._on_audit_hygiene_received(self._demo_provider.get_audit_hygiene())
        self._on_db_status_received(self._demo_provider.get_db_status())
        self._update_banner_connected()

    def _on_stream_connected(self, _msg: str) -> None:
        self._connected = True
        self._update_banner_connected()
        self._update_tray_tooltip()

    def _on_stream_disconnected(self, err_msg: str) -> None:
        self._connected = False
        safe_err = sanitize_plain_text(err_msg)
        self.status_banner.setText(f"Disconnected ({self.socket_path}): {safe_err} — retrying...")
        self._style_banner(connected=False, error=True)
        self._update_tray_tooltip(error_text=safe_err)

    def _on_poll_error(self, err_msg: str) -> None:
        if not self._connected:
            safe_err = sanitize_plain_text(err_msg)
            self.status_banner.setText(
                f"Disconnected ({self.socket_path}): {safe_err} — retrying..."
            )
            self._style_banner(connected=False, error=True)
            self._update_tray_tooltip(error_text=safe_err)

    def _update_banner_connected(self) -> None:
        mode = "DRY-RUN (log only)" if self._last_status.get("dry_run", True) else "ENFORCING"
        if self.demo_mode:
            self.status_banner.setText(
                f"DEMO MODE (synthetic offline data; read-only) | Mode: {mode}"
            )
            self._style_banner(connected=True, error=False)
        else:
            self.status_banner.setText(
                f"Connected (read-only): {sanitize_plain_text(self.socket_path)} | Mode: {mode}"
            )
            self._style_banner(connected=True, error=False)

    def _update_tray_tooltip(self, *, error_text: Optional[str] = None) -> None:
        if error_text is not None or not self._connected:
            tip = f"Aegis UI (Read-Only): Disconnected — {sanitize_plain_text(error_text or 'waiting for aegisd')}"
            self.tray_icon.setToolTip(tip)
            self.tray_icon.setIcon(_create_tray_icon(connected=False))
            return

        mode = "DRY-RUN" if self._last_status.get("dry_run", True) else "ENFORCING"
        findings_n = int(self._last_status.get("open_findings_count") or 0)
        alerts_n = int(self._last_status.get("total_events_recorded") or 0)
        prefix = "Aegis UI [DEMO]" if self.demo_mode else "Aegis UI (Read-Only)"
        tip = f"{prefix} | Mode: {mode} | Alerts: {alerts_n} | Open Findings: {findings_n}"
        self.tray_icon.setToolTip(sanitize_plain_text(tip))
        self.tray_icon.setIcon(
            _create_tray_icon(connected=True, has_alerts=(alerts_n > 0 or findings_n > 0))
        )

    def _on_report_received(self, report: Dict[str, Any]) -> None:
        if not isinstance(report, dict):
            return
        status = report.get("status")
        if isinstance(status, dict):
            self._last_status = status
            self._update_overview(status)
            if self._connected or self.demo_mode:
                self._update_banner_connected()
            self._update_tray_tooltip()

        findings = report.get("findings")
        if isinstance(findings, list):
            self.findings_model.set_findings(findings)

        feeds = report.get("feeds")
        if isinstance(feeds, list):
            self._last_feeds = [f for f in feeds if isinstance(f, dict)]
            self.feeds_model.set_feeds(self._last_feeds)
        self._refresh_network_summary()
        self._refresh_doctor_summary()

    def _update_overview(self, data: Dict[str, Any]) -> None:
        mode_str = "DRY-RUN (log only)" if data.get("dry_run", True) else "ENFORCING"
        fan_timeouts = int(data.get("fanotify_exec_timeouts") or 0)
        fan_str = (
            f"ACTIVE (FAN_OPEN_EXEC_PERM, {fan_timeouts} timeouts)"
            if data.get("fanotify_active")
            else f"INACTIVE ({fan_timeouts} timeouts)"
        )
        rb_bytes = int(data.get("ebpf_ringbuf_bytes") or (4 * 1024 * 1024))
        rb_str = _format_ringbuf_size(rb_bytes)
        ebpf_str = f"{sanitize_plain_text(data.get('ebpf_status', 'UNKNOWN'))} (ringbuf={rb_str})"

        q_depth = int(data.get("ebpf_queue_depth") or 0)
        q_cap = int(data.get("ebpf_queue_capacity") or 0)
        queue_str = f"{q_depth}/{q_cap} pending" if q_cap > 0 else f"{q_depth} pending"

        krb_drops = int(data.get("ebpf_dropped_events") or 0)
        krb_breakdown = _format_kind_breakdown(data.get("ebpf_dropped_by_kind"))
        krb_suffix = f"; {krb_breakdown}" if krb_breakdown else ""
        krb_str = f"{krb_drops} (events_rb={rb_str} reserve failures{krb_suffix})"

        usq_drops = int(data.get("ebpf_userspace_dropped_events") or 0)
        usq_breakdown = _format_kind_breakdown(data.get("ebpf_userspace_dropped_by_kind"))
        usq_str = f"{usq_drops} ({usq_breakdown})" if usq_breakdown else str(usq_drops)

        us_other_str = (
            f"{int(data.get('dropped_alert_snapshots') or 0)} alert snapshots, "
            f"{int(data.get('ipc_stream_lagged_events') or 0)} IPC stream lagged"
        )
        limiter_str = (
            f"{int(data.get('aggregated_low_signal_count') or 0)} low-signal telemetry, "
            f"{int(data.get('deduplicated_alerts_count') or 0)} repeat alerts deduped"
        )

        tree_size = int(data.get("tracked_processes_count") or 0)
        tree_cap = int(data.get("proc_tree_max_entries") or 0)
        tree_evict = int(data.get("proc_tree_evictions") or 0)
        tree_str = (
            f"{tree_size}/{tree_cap} active processes ({tree_evict} evictions)"
            if tree_cap
            else f"{tree_size} active processes ({tree_evict} evictions)"
        )

        behavior_str = (
            f"{int(data.get('behavior_rules_loaded') or 0)} rules active "
            f"({int(data.get('active_behavior_trees') or 0)} scored trees)"
        )
        scand_pid = data.get("scand_pid")
        scand_str = (
            f"ONLINE (pid={sanitize_plain_text(scand_pid)}, unprivileged SCM_RIGHTS worker)"
            if data.get("scand_online")
            else "OFFLINE (degraded fail-open)"
        )
        clam_str = "CONNECTED" if data.get("clamd_available") else "OFFLINE (SHA256+YARA fallback)"
        static_str = (
            f"{int(data.get('yara_rules_files_loaded') or 0)} YARA files, "
            f"{int(data.get('threat_hashes_count') or 0)} SHA256 hashes, ClamAV: {clam_str}"
        )
        storage_str = (
            f"{int(data.get('total_events_recorded') or 0)} alerts in SQLite | "
            f"{int(data.get('memory_events_count') or 0)} RAM buffer | "
            f"{int(data.get('quarantined_files_count') or 0)} quarantined | "
            f"{int(data.get('allowlist_count') or 0)} allowlisted | "
            f"{int(data.get('open_findings_count') or 0)} open findings"
        )

        updates = {
            "version": sanitize_plain_text(data.get("version", "-")),
            "mode": mode_str,
            "uptime": f"{int(data.get('uptime_seconds') or 0)}s",
            "fanotify": fan_str,
            "ebpf_sensors": ebpf_str,
            "ebpf_queue": queue_str,
            "dropped_kernel_rb": krb_str,
            "dropped_userspace_queue": usq_str,
            "dropped_userspace_other": us_other_str,
            "suppressed_limiter": limiter_str,
            "proc_tree": tree_str,
            "behavior_engine": behavior_str,
            "scand_worker": scand_str,
            "static_engines": static_str,
            "storage_counts": storage_str,
        }
        for key, value in updates.items():
            lbl = self._overview_labels.get(key)
            if lbl is not None:
                lbl.setText(sanitize_plain_text(value))

    def _on_rules_stats_received(self, rules: List[Dict[str, Any]]) -> None:
        self._last_rules_stats = rules
        self.rule_stats_model.set_rules(rules)
        self._refresh_doctor_summary()

    def _on_blocked_ips_received(self, entries: List[Dict[str, Any]]) -> None:
        self.blocked_ips_model.set_entries(entries)
        self._refresh_network_summary()

    def _on_suspended_trees_received(self, trees: List[Dict[str, Any]]) -> None:
        self.suspended_trees_model.set_trees(trees)
        self._refresh_ransomware_summary()

    def _on_snapshots_received(self, data: Dict[str, Any]) -> None:
        if isinstance(data, dict):
            self._last_snapshots = data
            snaps = data.get("snapshots", [])
            self.snapshots_model.set_snapshots(snaps if isinstance(snaps, list) else [])
            self._refresh_ransomware_summary()
            self._refresh_doctor_summary()

    def _on_audit_status_received(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        runs = data.get("latest_runs", [])
        self.audit_runs_model.set_runs(runs if isinstance(runs, list) else [])
        running = data.get("running_tools", [])
        running_txt = ", ".join(sanitize_plain_text(t) for t in running) if running else "none"
        self.audit_running_label.setText(f"Running: {running_txt}")

    def _on_audit_hygiene_received(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        self._last_hygiene = data
        checks = data.get("checks", [])
        self.hygiene_checks_model.set_checks(checks if isinstance(checks, list) else [])
        self._refresh_doctor_summary()

    def _on_db_status_received(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        self._last_db_status = data
        db_size = int(data.get("db_size_bytes") or 0)
        wal_size = int(data.get("wal_size_bytes") or 0)
        reclaim = int(data.get("reclaimable_bytes") or 0)
        freelist = int(data.get("freelist_count") or 0)
        av_mode = sanitize_plain_text(data.get("auto_vacuum_mode", "unknown"))
        path = sanitize_plain_text(data.get("db_path", "-"))
        self.db_status_label.setText(
            f"SQLite DB: {path} | DB={db_size}B | WAL={wal_size}B | "
            f"Freelist={freelist} pages ({reclaim}B reclaimable) | auto_vacuum={av_mode}"
        )
        self._refresh_doctor_summary()

    def _refresh_network_summary(self) -> None:
        exact = int(self._last_status.get("ip_reputation_exact_count") or 0)
        cidr = int(self._last_status.get("ip_reputation_cidr_count") or 0)
        dns_feeds = [
            f"{sanitize_plain_text(f.get('feed_name', ''))}={int(f.get('item_count') or 0)}"
            for f in self._last_feeds
            if str(f.get("feed_name", "")) in {"stevenblack_hosts", "urlhaus", "feodo_tracker", "spamhaus_drop"}
        ]
        dns_txt = ", ".join(dns_feeds) if dns_feeds else "no network/DNS feed metadata yet"
        self.network_summary_label.setText(
            f"IP Reputation: {exact} exact IPs, {cidr} CIDRs | "
            f"Active Blocked IPs: {self.blocked_ips_model.rowCount()} | "
            f"Feeds: {dns_txt}"
        )

    def _refresh_ransomware_summary(self) -> None:
        snap_data = self._last_snapshots or {}
        avail = bool(snap_data.get("btrfs_available", self._last_status.get("btrfs_available", False)))
        subvol = sanitize_plain_text(snap_data.get("source_subvol", "/home"))
        free_pct = snap_data.get("free_percent")
        free_str = f"{float(free_pct):.1f}% free" if free_pct is not None else "free space n/a"
        btrfs_txt = (
            f"ACTIVE ({subvol}, {self.snapshots_model.rowCount()} snapshots, {free_str})"
            if avail
            else "UNAVAILABLE (non-Btrfs or disabled)"
        )
        self.ransomware_summary_label.setText(
            f"Btrfs Snapshots: {btrfs_txt} | "
            f"Suspended Process Trees: {self.suspended_trees_model.rowCount()}"
        )

    def _refresh_doctor_summary(self) -> None:
        report = evaluate_doctor_checks(
            self._last_status or None,
            self._last_hygiene,
            self._last_snapshots,
            self._last_db_status,
            self._last_rules_stats,
        )
        self.doctor_summary_panel.setPlainText(format_doctor_report_plain(report))

    def _select_alert_row_by_id(self, alert_id: str) -> bool:
        """Selects the row matching `alert_id` in the Alerts view, returning True if found."""
        for r in range(self.alerts_proxy.rowCount()):
            proxy_idx = self.alerts_proxy.index(r, 0)
            src_idx = self.alerts_proxy.mapToSource(proxy_idx)
            ev = self.alerts_model.event_at(src_idx.row())
            if not isinstance(ev, dict):
                continue
            details = ev.get("details")
            det_aid = details.get("alert_id") if isinstance(details, dict) else None
            if ev.get("id") == alert_id or det_aid == alert_id:
                self.alerts_view.setCurrentIndex(proxy_idx)
                self.alerts_view.scrollTo(proxy_idx)
                return True
        return False

    def focus_alert(self, alert_id: Optional[str] = None) -> bool:
        """Raises the window and jumps directly to `alert_id` in the Alerts tab + explanation."""
        self.show()
        self.raise_()
        self.activateWindow()

        safe_id = validate_alert_id(alert_id)
        if safe_id is None:
            return False

        self.tabs.setCurrentIndex(self.alerts_tab_index)
        # Clear active alert filters so the target alert is never hidden by a prior filter.
        self.alerts_sev_combo.setCurrentIndex(0)
        self.alerts_src_combo.setCurrentIndex(0)
        self.alerts_search_edit.clear()

        if self._select_alert_row_by_id(safe_id):
            self._pending_alert_id = None
            return True

        # Alert not in table yet (e.g. cold launch before backfill completes): record pending ID
        # and eagerly query `rules_explain` so forensic details appear immediately.
        self._pending_alert_id = safe_id
        self._selected_alert_id = safe_id
        self._selected_alert_event = None
        if self.demo_mode and self._demo_provider is not None:
            hit = self._demo_provider.explain_alert(safe_id)
            if hit is not None:
                self.alert_explain_panel.setPlainText(format_rule_explanation_plain(hit))
            else:
                self.alert_explain_panel.setPlainText(
                    f"Alert '{safe_id}' not found in demo snapshot."
                )
            return False

        self.alert_explain_panel.setPlainText(
            f"Fetching `rules_explain` for {sanitize_plain_text(safe_id)}..."
        )
        if self._poller_worker is not None:
            self._poller_worker.request_explain(safe_id)
        elif self._client is not None:
            try:
                hit = self._client.explain_alert(safe_id)
                self._on_explain_received(safe_id, hit)
            except Exception as exc:
                self._on_explain_failed(safe_id, sanitize_plain_text(str(exc)))
        return False

    def _on_backfill_received(self, events: List[Dict[str, Any]]) -> None:
        self.live_events_model.add_events(events)
        alerts = [ev for ev in events if isinstance(ev, dict) and is_alert_event(ev)]
        if alerts:
            self.alerts_model.add_events(alerts)
        if self._pending_alert_id and self._select_alert_row_by_id(self._pending_alert_id):
            self._pending_alert_id = None

    def _on_live_event_received(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        if is_alert_event(event):
            self.alerts_model.add_event(event)
            if self._pending_alert_id and self._select_alert_row_by_id(self._pending_alert_id):
                self._pending_alert_id = None
        if self._live_paused:
            self._paused_buffer.append(event)
            self.pause_button.setText(f"Resume ({len(self._paused_buffer)} buffered)")
        else:
            self.live_events_model.add_event(event)

    def _on_pause_toggled(self, checked: bool) -> None:
        self._live_paused = bool(checked)
        if self._live_paused:
            self.pause_button.setText("Resume (0 buffered)")
        else:
            if self._paused_buffer:
                buffered = list(self._paused_buffer)
                self._paused_buffer.clear()
                self.live_events_model.add_events(buffered)
            self.pause_button.setText("Pause")

    # ------------------------------------------------------------------ Selection handlers

    def _on_live_event_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        src_idx = self.live_events_proxy.mapToSource(current)
        ev = self.live_events_model.event_at(src_idx.row())
        if ev is not None:
            self.live_event_detail.setPlainText(format_event_details_plain(ev))

    def _on_alert_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        src_idx = self.alerts_proxy.mapToSource(current)
        ev = self.alerts_model.event_at(src_idx.row())
        if ev is None:
            return

        alert_id = str(ev.get("id") or "")
        self._selected_alert_id = alert_id
        self._selected_alert_event = ev

        source = str(ev.get("source") or "").lower()
        if source != "behavior_engine" or not alert_id:
            self.alert_explain_panel.setPlainText(format_event_details_plain(ev))
            return

        if self.demo_mode and self._demo_provider is not None:
            hit = self._demo_provider.explain_alert(alert_id)
            if hit is not None:
                self.alert_explain_panel.setPlainText(format_rule_explanation_plain(hit))
            else:
                self._render_explain_fallback(
                    f"behavior alert '{alert_id}' has no stored explanation snapshot",
                    ev,
                )
            return

        self.alert_explain_panel.setPlainText(
            f"Fetching `rules_explain` for {sanitize_plain_text(alert_id)}..."
        )
        if self._poller_worker is not None:
            self._poller_worker.request_explain(alert_id)
        elif self._client is not None:
            try:
                hit = self._client.explain_alert(alert_id)
                self._on_explain_received(alert_id, hit)
            except Exception as exc:
                self._on_explain_failed(alert_id, sanitize_plain_text(str(exc)))

    def _render_explain_fallback(self, reason: str, event: Dict[str, Any]) -> None:
        header = f"rules_explain unavailable: {sanitize_plain_text(reason)}\nShowing raw alert details:\n\n"
        self.alert_explain_panel.setPlainText(header + format_event_details_plain(event))

    def _on_explain_received(self, alert_id: str, hit: Dict[str, Any]) -> None:
        if alert_id == self._selected_alert_id:
            self.alert_explain_panel.setPlainText(format_rule_explanation_plain(hit))

    def _on_explain_failed(self, alert_id: str, err_msg: str) -> None:
        if alert_id == self._selected_alert_id:
            if self._selected_alert_event is not None:
                self._render_explain_fallback(err_msg, self._selected_alert_event)
            else:
                self.alert_explain_panel.setPlainText(
                    f"rules_explain unavailable for '{sanitize_plain_text(alert_id)}': "
                    f"{sanitize_plain_text(err_msg)}"
                )

    def _on_rule_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        rule = self.rule_stats_model.rule_at(current.row())
        if rule is None:
            return
        lines = [
            f"Rule ID    : {sanitize_plain_text(rule.get('rule_id', ''))}",
            f"Severity   : {sanitize_plain_text(str(rule.get('severity', '')).upper())}",
            f"Score      : +{sanitize_plain_text(rule.get('score', 0))}",
            f"Enabled    : {bool(rule.get('enabled', True))}",
            f"Hits       : {sanitize_plain_text(rule.get('hits_count', 0))}",
            f"Last Hit   : {sanitize_plain_text(rule.get('last_hit_at') or 'never')}",
            f"Description: {sanitize_plain_text(rule.get('description', ''))}",
            "",
            "Top Triggering Executables:",
        ]
        top = rule.get("top_processes") or []
        if isinstance(top, list) and top:
            for tp in top:
                if isinstance(tp, dict):
                    lines.append(
                        f"  - {sanitize_plain_text(tp.get('exe_path', ''))} "
                        f"[comm={sanitize_plain_text(tp.get('display_comm', ''))}] "
                        f"({sanitize_plain_text(tp.get('count', 0))} hits)"
                    )
        else:
            lines.append("  (none)")
        self.rule_detail_panel.setPlainText("\n".join(lines))

    def _on_finding_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        f = self.findings_model.finding_at(current.row())
        if f is None:
            return
        lines = [
            f"Finding ID : {sanitize_plain_text(f.get('id', ''))}",
            f"Severity   : {sanitize_plain_text(str(f.get('severity', '')).upper())}",
            f"Module     : {sanitize_plain_text(f.get('module', ''))}",
            f"Timestamp  : {sanitize_plain_text(f.get('timestamp', ''))}",
            f"Title      : {sanitize_plain_text(f.get('title', ''))}",
            "",
            "Description:",
            sanitize_plain_text(f.get("description", ""), allow_newlines=True),
            "",
            "Remediation:",
            sanitize_plain_text(f.get("remediation", ""), allow_newlines=True),
        ]
        self.finding_detail_panel.setPlainText("\n".join(lines))

    def _on_network_event_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        src_idx = self.network_events_proxy.mapToSource(current)
        ev = self.live_events_model.event_at(src_idx.row())
        if ev is not None:
            self.network_event_detail.setPlainText(format_event_details_plain(ev))

    def _on_hygiene_check_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        chk = self.hygiene_checks_model.check_at(current.row())
        if chk is None:
            return
        lines = [
            f"Check ID      : {sanitize_plain_text(chk.get('id', ''))}",
            f"Title         : {sanitize_plain_text(chk.get('title', ''))}",
            f"Status        : {sanitize_plain_text(str(chk.get('status', 'unknown')).upper())}",
            "",
            "Summary:",
            sanitize_plain_text(chk.get("summary", ""), allow_newlines=True),
            "",
            "Recommendation:",
            sanitize_plain_text(chk.get("recommendation") or "No action required.", allow_newlines=True),
        ]
        self.hygiene_detail_panel.setPlainText("\n".join(lines))

    def _on_rollback_plan_received(self, _name: str, plan: Dict[str, Any]) -> None:
        self.snapshot_plan_panel.setPlainText(format_rollback_plan_plain(plan))

    def _on_rollback_plan_failed(self, name: str, err_msg: str) -> None:
        self.snapshot_plan_panel.setPlainText(
            f"Failed to fetch rollback plan for '{sanitize_plain_text(name)}': "
            f"{sanitize_plain_text(err_msg)}"
        )

    # ------------------------------------------------------------------ Operator Actions

    def _confirm_action(self, title: str, message: str) -> bool:
        dry_run = bool(self._last_status.get("dry_run", True))
        prefix = "[DRY-RUN] " if dry_run else ""
        full_title = sanitize_plain_text(f"{prefix}{title}")
        full_msg = sanitize_plain_text(f"{prefix}{message}", allow_newlines=True)
        if self._confirm_fn is not None:
            return bool(self._confirm_fn(full_title, full_msg))
        reply = QMessageBox.question(
            self,
            full_title,
            full_msg,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return reply == QMessageBox.StandardButton.Yes

    def _prompt_text(self, title: str, label: str, default: str = "") -> Optional[str]:
        if self._prompt_text_fn is not None:
            return self._prompt_text_fn(title, label, default)
        text, ok = QInputDialog.getText(self, title, label, text=default)
        return text if ok else None

    def _dispatch_operator_action(self, payload: Dict[str, Any]) -> None:
        cmd = sanitize_plain_text(payload.get("cmd", ""))
        if self.demo_mode:
            self.action_feedback_label.setText(
                f"[DEMO / DRY-RUN] Simulated operator action '{cmd}' (zero daemon mutation)."
            )
            return
        if self._client is None:
            self.action_feedback_label.setText(f"Action '{cmd}' unavailable: IPC client not initialized.")
            return

        self.action_feedback_label.setText(
            f"Executing '{cmd}' via aegisd (complete Polkit prompt if requested)..."
        )
        worker = ActionWorker(self._client, payload, parent=self)
        self._active_action_workers.append(worker)

        def _cleanup(w: ActionWorker = worker) -> None:
            if w in self._active_action_workers:
                self._active_action_workers.remove(w)
            w.deleteLater()

        worker.action_succeeded.connect(self._on_action_succeeded)
        worker.action_failed.connect(self._on_action_failed)
        worker.finished.connect(_cleanup)
        worker.start()

    def _on_action_succeeded(self, cmd: str, message: str, _data: Dict[str, Any]) -> None:
        self.action_feedback_label.setText(
            f"Action '{sanitize_plain_text(cmd)}' succeeded: {sanitize_plain_text(message)}"
        )
        if self._poller_worker is not None:
            self._poller_worker.request_refresh()

    def _on_action_failed(self, cmd: str, err_msg: str) -> None:
        self.action_feedback_label.setText(
            f"Action '{sanitize_plain_text(cmd)}' failed: {sanitize_plain_text(err_msg)}"
        )

    def _on_unblock_ip_clicked(self) -> None:
        idx = self.blocked_ips_view.currentIndex()
        entry = self.blocked_ips_model.entry_at(idx.row()) if idx.isValid() else None
        if entry is None:
            self.action_feedback_label.setText("Select a blocked IP row first.")
            return
        ip = str(entry.get("ip") or "").strip()
        if not ip:
            return
        if self._confirm_action("Unblock IP", f"Unblock IP {ip} via aegis-netd? (Polkit required for non-root)"):
            self._dispatch_operator_action({"cmd": "net_unblock_ip", "ip": ip})

    def _on_resume_tree_clicked(self) -> None:
        idx = self.suspended_trees_view.currentIndex()
        tree = self.suspended_trees_model.tree_at(idx.row()) if idx.isValid() else None
        if tree is None:
            self.action_feedback_label.setText("Select a suspended process tree row first.")
            return
        tid = int(tree.get("tree_id") or 0)
        if tid <= 0:
            return
        if self._confirm_action(
            "Resume Suspended Tree",
            f"Send SIGCONT to suspended tree {tid} ({tree.get('root_exe', '')})? (Polkit required)",
        ):
            self._dispatch_operator_action({"cmd": "tree_resume", "tree_id": tid})

    def _on_kill_tree_clicked(self) -> None:
        idx = self.suspended_trees_view.currentIndex()
        tree = self.suspended_trees_model.tree_at(idx.row()) if idx.isValid() else None
        if tree is None:
            self.action_feedback_label.setText("Select a suspended process tree row first.")
            return
        tid = int(tree.get("tree_id") or 0)
        if tid <= 0:
            return
        if self._confirm_action(
            "Terminate Suspended Tree",
            f"Send SIGKILL to suspended tree {tid} ({tree.get('root_exe', '')})?",
        ):
            self._dispatch_operator_action({"cmd": "tree_kill", "tree_id": tid})

    def _on_create_snapshot_clicked(self) -> None:
        reason = self._prompt_text("Create Btrfs Snapshot", "Optional snapshot reason:", "manual-ui")
        if reason is None:
            return
        if self._confirm_action(
            "Create Btrfs Snapshot",
            f"Create a read-only Btrfs snapshot (reason={reason!r})? (Polkit required)",
        ):
            payload: Dict[str, Any] = {"cmd": "snapshot_create"}
            if reason.strip():
                payload["reason"] = reason.strip()
            self._dispatch_operator_action(payload)

    def _on_view_rollback_plan_clicked(self) -> None:
        idx = self.snapshots_view.currentIndex()
        snap = self.snapshots_model.snapshot_at(idx.row()) if idx.isValid() else None
        if snap is None:
            self.action_feedback_label.setText("Select a snapshot row first.")
            return
        name = str(snap.get("name") or "").strip()
        if not name:
            return
        if self.demo_mode and self._demo_provider is not None:
            self._on_rollback_plan_received(name, self._demo_provider.get_rollback_plan(name))
            return
        self.snapshot_plan_panel.setPlainText(
            f"Fetching read-only rollback plan for {sanitize_plain_text(name)}..."
        )
        if self._poller_worker is not None:
            self._poller_worker.request_rollback_plan(name)
        elif self._client is not None:
            try:
                self._on_rollback_plan_received(name, self._client.get_snapshot_rollback_plan(name))
            except Exception as exc:
                self._on_rollback_plan_failed(name, sanitize_plain_text(str(exc)))

    def _on_restore_file_clicked(self) -> None:
        idx = self.snapshots_view.currentIndex()
        snap = self.snapshots_model.snapshot_at(idx.row()) if idx.isValid() else None
        if snap is None:
            self.action_feedback_label.setText("Select a snapshot row first.")
            return
        name = str(snap.get("name") or "").strip()
        if not name:
            return
        rel_path = self._prompt_text(
            "Safe File Restore from Snapshot",
            f"Relative file path inside snapshot '{name}' (e.g. alice/Documents/file.txt):",
            "",
        )
        if not rel_path or not rel_path.strip():
            return
        if self._confirm_action(
            "Restore File from Snapshot",
            f"Safely restore '{rel_path.strip()}' from snapshot '{name}'? (Polkit required)",
        ):
            self._dispatch_operator_action(
                {"cmd": "snapshot_restore_file", "name": name, "rel_path": rel_path.strip()}
            )

    def _on_run_audit_clicked(self) -> None:
        tool = str(self.audit_tool_combo.currentData() or "aide")
        if self._confirm_action(
            "Queue Security Audit",
            f"Queue read-only security audit '{tool}' in background? (Polkit required)",
        ):
            self._dispatch_operator_action({"cmd": "audit_run", "tool": tool})

    def _on_db_vacuum_clicked(self) -> None:
        if self._confirm_action(
            "Compact SQLite Database",
            "Run incremental compaction / VACUUM and WAL checkpoint on aegis.db? (Polkit required)",
        ):
            self._dispatch_operator_action({"cmd": "db_vacuum"})
