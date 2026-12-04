"""Analysis: verdict, findings table with filter and detail pane, engines that ran."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from cleancore.ui import theme
from cleancore.ui.common import enum_name, label, make_table, page_header, selected_payload, set_rows
from cleancore.ui.state import AppState


class AnalysisPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(page_header("Analysis", "Normalized findings from every engine for the latest file."))

        self.summary = label("No file analyzed yet. Use Analyze & Clean first.", "h2", selectable=True)
        self.identity = label("", "muted", selectable=True)
        root.addWidget(self.summary)
        root.addWidget(self.identity)

        filters = QHBoxLayout()
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter findings (title, category, source, location)…")
        self.filter_edit.textChanged.connect(self._apply_filter)
        self.kind_combo = QComboBox()
        self.kind_combo.addItems(["All kinds", "detection", "indicator", "info"])
        self.kind_combo.currentIndexChanged.connect(self._apply_filter)
        filters.addWidget(self.filter_edit, 1)
        filters.addWidget(self.kind_combo)
        root.addLayout(filters)

        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["Severity", "Kind", "Category", "Source", "Location", "Title"])
        self.table.itemSelectionChanged.connect(self._show_detail)
        split.addWidget(self.table)
        bottom = QSplitter(Qt.Orientation.Horizontal)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("log")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a finding to see its evidence.")
        bottom.addWidget(self.detail)
        self.engines = make_table(["Engine", "Ran", "Status"])
        bottom.addWidget(self.engines)
        bottom.setSizes([600, 300])
        split.addWidget(bottom)
        split.setSizes([380, 260])
        root.addWidget(split, 1)

        state.report_changed.connect(self.refresh)
        self.refresh()

    def refresh(self) -> None:
        report = self.state.latest_report
        if report is None:
            set_rows(self.table, [])
            set_rows(self.engines, [])
            return
        result = report.result
        ident = result.identity
        verdict = enum_name(result.verdict)
        self.summary.setText(
            f"{ident.name} — verdict: {verdict.replace('_', ' ')} · risk score {result.score}/100"
        )
        self.identity.setText(
            f"{enum_name(ident.file_type)} · {ident.size:,} bytes · SHA-256 {ident.sha256}"
            + (f" · {ident.description}" if ident.description else "")
        )
        findings = sorted(result.findings, key=lambda f: (-int(f.severity), f.kind))
        rows = [
            [
                f.severity.name if hasattr(f.severity, "name") else f.severity,
                f.kind,
                enum_name(f.category).lower(),
                f.source,
                f.location or "file",
                f.title,
            ]
            for f in findings
        ]
        set_rows(self.table, rows, payloads=findings)
        for r, f in enumerate(findings):
            color = theme.SEVERITY_COLORS.get(enum_name(f.severity))
            item = self.table.item(r, 0)
            if color and item:
                item.setForeground(QColor(color))
        set_rows(
            self.engines,
            [
                [
                    e.name,
                    "yes" if e.ran else "no",
                    ("available" if e.available else "missing") + (f" — {e.detail}" if e.detail else ""),
                ]
                for e in result.engines
            ],
        )
        self.detail.clear()
        self._apply_filter()

    def _apply_filter(self) -> None:
        text = self.filter_edit.text().strip().lower()
        kind = self.kind_combo.currentText()
        for r in range(self.table.rowCount()):
            cells = [
                self.table.item(r, c).text().lower()
                for c in range(self.table.columnCount())
                if self.table.item(r, c)
            ]
            visible = (not text or any(text in c for c in cells)) and (
                kind == "All kinds" or (len(cells) > 1 and cells[1] == kind)
            )
            self.table.setRowHidden(r, not visible)

    def _show_detail(self) -> None:
        finding: Any = selected_payload(self.table)
        if finding is None:
            return
        data = finding.model_dump(mode="json") if hasattr(finding, "model_dump") else dict(finding)
        self.detail.setPlainText(json.dumps(data, indent=2, ensure_ascii=False, default=str))
