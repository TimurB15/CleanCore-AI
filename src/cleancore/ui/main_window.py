"""Main window: sidebar navigation over eight pages, and the GUI entry point ``run()``."""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from cleancore.core.config import Settings
from cleancore.ui.ai_page import AIPage
from cleancore.ui.analysis_page import AnalysisPage
from cleancore.ui.common import label, set_rows
from cleancore.ui.dashboard import DashboardPage
from cleancore.ui.history_page import HistoryPage
from cleancore.ui.quarantine_page import QuarantinePage
from cleancore.ui.recovery_page import RecoveryPage
from cleancore.ui.scan_page import ScanPage
from cleancore.ui.settings_page import SettingsPage
from cleancore.ui.state import LOADING_MESSAGE, AppState
from cleancore.ui.theme import STYLESHEET

PAGES: list[tuple[str, str, type[QWidget]]] = [
    ("dashboard", "Dashboard", DashboardPage),
    ("scan", "Analyze & Clean", ScanPage),
    ("analysis", "Analysis", AnalysisPage),
    ("ai", "AI Analyst", AIPage),
    ("recovery", "Recovery Center", RecoveryPage),
    ("quarantine", "Quarantine", QuarantinePage),
    ("history", "History", HistoryPage),
    ("settings", "Settings", SettingsPage),
]
PAGE_KEYS = [key for key, _, _ in PAGES]


class MainWindow(QMainWindow):
    def __init__(self, state: AppState | None = None) -> None:
        super().__init__()
        self.state = state or AppState()
        self.setWindowTitle("CleanCore AI — malware analysis & verifiable safe recovery")
        self.resize(1280, 820)
        self.setMinimumSize(980, 640)

        central = QWidget()
        central.setObjectName("page")
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        side = QWidget()
        side.setFixedWidth(230)
        side.setStyleSheet("background: #111a2e;")
        side_lay = QVBoxLayout(side)
        side_lay.setContentsMargins(0, 0, 0, 0)
        side_lay.setSpacing(0)
        side_lay.addWidget(label("CleanCore AI", "brand", wrap=False))
        side_lay.addWidget(label("ANALYZE · RECOVER · VERIFY", "brandSub", wrap=False))
        self.sidebar = QListWidget()
        self.sidebar.setObjectName("sidebar")
        side_lay.addWidget(self.sidebar, 1)
        layout.addWidget(side)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.pages: dict[str, QWidget] = {}
        for key, title, cls in PAGES:
            page = cls(self.state)
            self.pages[key] = page
            self.stack.addWidget(page)
            item = QListWidgetItem(title)
            item.setData(Qt.ItemDataRole.UserRole, key)
            self.sidebar.addItem(item)
        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.sidebar.setCurrentRow(0)
        self.setCentralWidget(central)

        self.state.navigate.connect(self.navigate)
        self.state.service_changed.connect(self._update_status)
        self.state.busy_changed.connect(lambda _b: self._update_status())
        self.state.loading_changed.connect(lambda _b: self._update_status())
        self._update_status()

    def navigate(self, key: str) -> None:
        if key in PAGE_KEYS:
            self.sidebar.setCurrentRow(PAGE_KEYS.index(key))

    def current_key(self) -> str:
        return PAGE_KEYS[self.stack.currentIndex()]

    def _update_status(self) -> None:
        if self.state.loading:
            msg = LOADING_MESSAGE
        elif self.state.service is None:
            msg = f"Service unavailable: {self.state.service_error or 'not started'}"
        elif self.state.busy:
            msg = "Working…"
        else:
            msg = f"Ready · AI: {self.state.settings.ai_mode} · Output: {self.state.settings.output_dir}"
        self.statusBar().showMessage(msg)
        self._sync_loading_hints()

    def _sync_loading_hints(self) -> None:
        """Tell the user why Analyze & Clean and the engine list are empty/disabled while the engines load."""
        status = getattr(self.pages.get("scan"), "status", None)
        if status is not None:
            if self.state.loading:
                status.setText(LOADING_MESSAGE)
            elif status.text() == LOADING_MESSAGE:
                status.setText("Ready.")
        table = getattr(self.pages.get("dashboard"), "engine_table", None)
        if table is not None and self.state.loading:
            set_rows(table, [[LOADING_MESSAGE, "", "", ""]])

    def closeEvent(self, event: QCloseEvent) -> None:
        self.state.wait_all(10_000)
        super().closeEvent(event)


def create_app(argv: list[str] | None = None) -> QApplication:
    app = QApplication.instance() or QApplication(argv if argv is not None else sys.argv)
    assert isinstance(app, QApplication)
    app.setApplicationName("CleanCore AI")
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    return app


def run(argv: list[str] | None = None, service_factory: Callable[[Settings], Any] | None = None) -> int:
    app = create_app(argv)
    # The service (engines, YARA rules, database) is built on a worker thread after the window is shown.
    window = MainWindow(AppState(Settings.load(), service_factory, background=True))
    window.show()
    return app.exec()
