"""Recovery Center: plan outcome, strategy, rationale, steps, verification checks and reports."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cleancore.ui import common
from cleancore.ui.common import (
    Card,
    as_text,
    enum_name,
    field,
    label,
    make_table,
    page_header,
    pretty,
    set_rows,
)
from cleancore.ui.state import AppState


class RecoveryPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(
            page_header("Recovery Center", "How CleanCore decided, and how the result was verified.")
        )

        self.plan_card = Card()
        self.outcome = label("No recovery plan yet. Analyze a file first.", "h2")
        self.plan_text = label("", selectable=True)
        self.plan_card.body.addWidget(self.outcome)
        self.plan_card.body.addWidget(self.plan_text)
        root.addWidget(self.plan_card)

        self.result_text = label("", "muted", selectable=True)
        root.addWidget(self.result_text)
        root.addWidget(label("Verification checks", "h2"))
        self.checks = make_table(["Check", "Result", "Detail"])
        root.addWidget(self.checks, 1)

        row = QHBoxLayout()
        self.open_html_btn = QPushButton("Open HTML report")
        self.open_html_btn.setObjectName("primary")
        self.open_html_btn.clicked.connect(self.open_html)
        self.export_btn = QPushButton("Export report…")
        self.export_btn.clicked.connect(self.export_report)
        self.open_out_btn = QPushButton("Open output folder")
        self.open_out_btn.clicked.connect(self.open_output)
        for b in (self.open_html_btn, self.export_btn, self.open_out_btn):
            row.addWidget(b)
        row.addStretch(1)
        root.addLayout(row)

        state.report_changed.connect(self.refresh)
        self.refresh()

    def refresh(self) -> None:
        report = self.state.latest_report
        has = report is not None
        self.open_html_btn.setEnabled(has and bool(field(report, "report_html")))
        self.export_btn.setEnabled(has and bool(field(report, "report_html") or field(report, "report_json")))
        recovery = field(report, "recovery")
        self.open_out_btn.setEnabled(bool(field(recovery, "output_path")))
        if not has:
            set_rows(self.checks, [])
            return
        plan = report.plan
        outcome = enum_name(field(plan, "outcome"))
        tone = {
            "NOT_NEEDED": "info",
            "REPAIRABLE": "success",
            "REBUILDABLE": "success",
            "UNCERTAIN": "warning",
            "UNRECOVERABLE": "danger",
        }.get(outcome, "")
        self.plan_card.set_tone(tone)
        self.outcome.setText(f"{pretty(outcome)} — {field(plan, 'title', '') or ''}".rstrip(" —"))
        lines = [
            f"Strategy: {field(plan, 'strategy') or '—'}",
            f"Requires approval: {'yes' if field(plan, 'requires_approval') else 'no'}",
            "",
            "Rationale:",
            as_text(field(plan, "rationale")) or "—",
        ]
        steps = list(field(plan, "steps") or [])
        if steps:
            lines += ["", "Steps:"] + [f"  {i}. {s}" for i, s in enumerate(steps, 1)]
        warnings = list(field(plan, "warnings") or [])
        if warnings:
            lines += ["", "Warnings:"] + [f"  • {w}" for w in warnings]
        if report.quarantine_id:
            lines += ["", f"Original preserved in quarantine: item {report.quarantine_id}"]
        self.plan_text.setText("\n".join(lines))

        if recovery is None:
            self.result_text.setText("No recovery was executed for this file.")
            set_rows(self.checks, [])
            return
        verification = field(recovery, "verification")
        status = "succeeded" if field(recovery, "success") else "failed"
        verified = "verified" if field(recovery, "verified", False) else "NOT verified"
        self.result_text.setText(
            f"Recovery {status} ({verified}). {field(recovery, 'message', '') or ''}\n"
            f"Output: {field(recovery, 'output_path') or '—'}\n"
            f"SHA-256 before: {field(recovery, 'original_sha256') or report.result.identity.sha256}\n"
            f"SHA-256 after:  {field(recovery, 'output_sha256') or '—'}\n"
            f"Remaining detections after cleaning: {self._remaining(verification)}"
        )
        checks = list(field(verification, "checks") or [])
        set_rows(
            self.checks,
            [
                [field(c, "name", ""), "PASS" if field(c, "passed") else "FAIL", field(c, "detail", "")]
                for c in checks
            ],
        )

    @staticmethod
    def _remaining(verification: Any) -> str:
        remaining = field(verification, "remaining_detections")
        if remaining is None:
            return "—"
        if isinstance(remaining, (list, tuple)):
            return str(len(remaining))
        return str(remaining)

    def open_html(self) -> None:
        path = field(self.state.latest_report, "report_html")
        if not path or not common.open_path(path):
            common.notify(self, "Report", "The HTML report file was not found.", error=True)

    def export_report(self) -> None:
        report = self.state.latest_report
        if report is None:
            return
        html, js = field(report, "report_html"), field(report, "report_json")
        default = html or js
        target, chosen = QFileDialog.getSaveFileName(
            self,
            "Export report",
            str(Path.home() / Path(default).name),
            "HTML report (*.html);;JSON report (*.json)",
        )
        if target:
            self.export_to(target, chosen)

    def export_to(self, target: str, chosen_filter: str = "") -> None:
        report = self.state.latest_report
        html, js = field(report, "report_html"), field(report, "report_json")
        source = js if (target.lower().endswith(".json") or "JSON" in chosen_filter) and js else html
        try:
            shutil.copyfile(source, target)
        except (OSError, TypeError) as exc:
            common.notify(self, "Export failed", str(exc), error=True)
            return
        common.notify(self, "Report exported", f"Saved to {target}")

    def open_output(self) -> None:
        out = field(field(self.state.latest_report, "recovery"), "output_path")
        if not out or not common.open_path(Path(out).parent):
            common.notify(self, "Output folder", "Output folder not found.", error=True)
