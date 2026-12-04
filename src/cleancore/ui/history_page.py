"""History: past scans from the database, with access to their reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cleancore.ui import common
from cleancore.ui.common import enum_name, field, label, make_table, page_header, selected_payload, set_rows
from cleancore.ui.state import AppState


class HistoryPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(page_header("History", "Every file CleanCore has analyzed."))
        self.table = make_table(["When", "File", "Verdict", "Outcome", "Output", "SHA-256"])
        self.table.itemSelectionChanged.connect(self._sync_buttons)
        self.table.doubleClicked.connect(lambda _i: self.open_selected_report())
        root.addWidget(self.table, 1)
        self.status = label("", "muted")
        root.addWidget(self.status)
        row = QHBoxLayout()
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        self.open_btn = QPushButton("Open report")
        self.open_btn.setObjectName("primary")
        self.open_btn.clicked.connect(self.open_selected_report)
        row.addWidget(self.refresh_btn)
        row.addStretch(1)
        row.addWidget(self.open_btn)
        root.addLayout(row)
        state.data_changed.connect(self.refresh)
        state.service_changed.connect(self.refresh)
        self.refresh()

    def _sync_buttons(self) -> None:
        self.open_btn.setEnabled(selected_payload(self.table) is not None)

    def refresh(self) -> None:
        scans: list[Any] = []
        service = self.state.service
        if service is None:
            self.status.setText("Service unavailable.")
        else:
            try:
                scans = list(service.db.list_scans())
                self.status.setText(f"{len(scans)} scan(s).")
            except Exception as exc:  # noqa: BLE001 - shown to the user
                self.status.setText(f"Could not read history: {exc}")
        rows = []
        for s in scans:
            when = field(s, "time") or field(s, "finished")
            rows.append(
                [
                    str(when or "")[:19].replace("T", " "),
                    field(s, "file_name") or field(s, "name") or "",
                    enum_name(field(s, "verdict")).replace("_", " ").lower(),
                    enum_name(field(s, "plan_outcome") or field(s, "outcome")).replace("_", " ").lower(),
                    field(s, "output_path") or "",
                    field(s, "sha256") or "",
                ]
            )
        set_rows(self.table, rows, payloads=scans)
        self._sync_buttons()

    def report_path(self, scan: Any) -> Path | None:
        explicit = field(scan, "report_html_path") or field(scan, "report_html")
        if explicit:
            return Path(explicit)
        name, sha = field(scan, "file_name") or field(scan, "name"), field(scan, "sha256")
        if not name or not sha:
            return None
        return Path(self.state.settings.output_dir) / "reports" / f"{Path(name).name}.{sha[:12]}.html"

    def open_selected_report(self) -> None:
        scan = selected_payload(self.table)
        if scan is None:
            return
        path = self.report_path(scan)
        if path is None or not common.open_path(path):
            common.notify(self, "Report", f"Report not found{f': {path}' if path else ''}.", error=True)
