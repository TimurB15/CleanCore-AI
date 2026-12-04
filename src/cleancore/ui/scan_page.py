"""Analyze & Clean: the main flow. Drop a file, get back the same file cleaned or a clear refusal."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from cleancore.core.policy import Approval, PolicyViolation
from cleancore.ui import common
from cleancore.ui.common import Card, as_text, enum_name, field, label, page_header
from cleancore.ui.state import AppState

NO_THREAT_CAVEAT = (
    "No engine found evidence of malicious content. This is not a guarantee: new or targeted malware may "
    "evade every engine. The file was not modified and no copy was needed."
)


class PolicyRefusal:
    """Returned (not raised) by the background task when the recovery policy refused the request."""

    def __init__(self, message: str) -> None:
        self.message = message


class DropZone(QFrame):
    file_dropped = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = label("Drop a file here", "h2")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint = label("The original is never modified — it is preserved in quarantine.", "muted")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.browse_btn = QPushButton("Browse for a file…")
        self.browse_btn.setObjectName("primary")
        lay.addWidget(title)
        lay.addWidget(hint)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self.browse_btn)
        row.addStretch(1)
        lay.addLayout(row)

    def _set_active(self, active: bool) -> None:
        self.setProperty("active", "true" if active else "false")
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        urls = event.mimeData().urls() if event.mimeData().hasUrls() else []
        if len(urls) == 1 and urls[0].isLocalFile() and self.isEnabled():
            event.acceptProposedAction()
            self._set_active(True)
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        self._set_active(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self._set_active(False)
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile():
            event.acceptProposedAction()
            self.file_dropped.emit(urls[0].toLocalFile())


class ScanPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self.current_path: str | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        inner = QWidget()
        inner.setObjectName("page")
        scroll.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(14)
        root.addWidget(
            page_header(
                "Analyze & Clean",
                "Analyze a file and, if removal is provably safe, get back the same file cleaned.",
            )
        )

        self.drop = DropZone()
        self.drop.file_dropped.connect(self.start)
        self.drop.browse_btn.clicked.connect(self.browse)
        root.addWidget(self.drop)

        out_row = QHBoxLayout()
        out_row.addWidget(label("Output folder:", "muted", wrap=False))
        self.output_label = label("", selectable=True)
        out_row.addWidget(self.output_label, 1)
        self.change_out_btn = QPushButton("Change…")
        self.change_out_btn.clicked.connect(self.change_output)
        out_row.addWidget(self.change_out_btn)
        root.addLayout(out_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.status = label("Ready.", "muted")
        root.addWidget(self.progress)
        root.addWidget(self.status)

        self.card = Card()
        self.card_title = label("", "h2")
        self.card_text = label("", selectable=True)
        self.card_details = label("", "muted", selectable=True)
        self.card.body.addWidget(self.card_title)
        self.card.body.addWidget(self.card_text)
        self.card.body.addWidget(self.card_details)
        btns = QHBoxLayout()
        self.open_out_btn = QPushButton("Open output folder")
        self.open_out_btn.setObjectName("primary")
        self.open_out_btn.clicked.connect(self.open_output_folder)
        self.approve_btn = QPushButton("Approve and produce unverified copy")
        self.approve_btn.setObjectName("primary")
        self.approve_btn.clicked.connect(self.approve)
        self.details_btn = QPushButton("View findings")
        self.details_btn.clicked.connect(lambda: state.navigate.emit("analysis"))
        self.recovery_btn = QPushButton("Recovery details")
        self.recovery_btn.clicked.connect(lambda: state.navigate.emit("recovery"))
        self.report_btn = QPushButton("Open report")
        self.report_btn.clicked.connect(self.open_report)
        for b in (self.open_out_btn, self.approve_btn, self.details_btn, self.recovery_btn, self.report_btn):
            btns.addWidget(b)
        btns.addStretch(1)
        self.card.body.addLayout(btns)
        self.card.hide()
        root.addWidget(self.card)

        root.addWidget(label("Live log", "h2"))
        self.log = QPlainTextEdit()
        self.log.setObjectName("log")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(160)
        root.addWidget(self.log, 1)

        state.service_changed.connect(self._sync)
        state.busy_changed.connect(lambda _b: self._sync())
        self._sync()

    # ---- state ----------------------------------------------------------------------------------------
    def _output_dir(self) -> str:
        return self.state.settings.output_dir

    def _sync(self) -> None:
        self.output_label.setText(self._output_dir())
        ready = self.state.service is not None and not self.state.busy
        self.drop.setEnabled(ready)
        self.drop.browse_btn.setEnabled(ready)
        self.change_out_btn.setEnabled(not self.state.busy)
        self.approve_btn.setEnabled(ready)
        if self.state.service is None and self.state.service_error:
            self.status.setText(f"Service unavailable: {self.state.service_error}")

    def _log(self, text: str) -> None:
        self.log.appendPlainText(f"[{datetime.now():%H:%M:%S}] {text}")

    # ---- actions --------------------------------------------------------------------------------------
    def browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file to analyze")
        if path:
            self.start(path)

    def change_output(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose output folder", self._output_dir())
        if folder:
            self.set_output_dir(folder)

    def set_output_dir(self, folder: str) -> None:
        self.state.settings.output_dir = folder
        try:
            self.state.settings.save()
        except OSError as exc:
            common.notify(self, "Settings", f"Could not save the output folder: {exc}", error=True)
        self.state.settings_changed.emit()
        self._sync()

    def start(self, path: str, approval: Approval | None = None) -> None:
        service = self.state.service
        if service is None:
            common.notify(
                self, "Service unavailable", self.state.service_error or "Service not ready.", error=True
            )
            return
        if self.state.busy:
            return
        p = Path(path)
        if not p.is_file():
            common.notify(self, "Not a file", f"{path} is not a regular file.", error=True)
            return
        self.current_path = str(p)
        self.card.hide()
        self.progress.setValue(0)
        out_dir = self._output_dir()
        self._log(("Re-running with your approval: " if approval else "Analyzing: ") + str(p))
        self.status.setText("Working…")

        def run(progress: Any) -> Any:
            try:
                return service.clean(p, approval, progress, out_dir)
            except PolicyViolation as exc:  # a policy refusal is an answer, not a failure
                return PolicyRefusal(str(exc))

        self.state.run_task(
            run,
            self._done,
            self._failed,
            self._on_progress,
            exclusive=True,
        )

    def _on_progress(self, message: str, percent: int) -> None:
        self.progress.setValue(max(0, min(100, percent)))
        self.status.setText(message)
        self._log(message)

    def _failed(self, message: str) -> None:
        self.progress.setValue(0)
        self.status.setText("Failed.")
        self._log(f"ERROR: {message}")
        self._show_card(
            "danger", "ANALYSIS FAILED", message, "The original file was not modified.", buttons=()
        )

    def _done(self, report: Any) -> None:
        self.progress.setValue(100)
        if isinstance(report, PolicyRefusal):
            self.status.setText("Refused by policy.")
            self._log(f"Policy refused the request: {report.message}")
            self._show_card(
                "warning",
                "RECOVERY REFUSED",
                report.message or "The recovery policy refused this request.",
                "No output file was written and the original file was not modified.",
                buttons=(),
            )
            return
        self.status.setText("Done.")
        self.state.set_report(report, self.current_path)
        self.render_report(report)

    # ---- outcome card ---------------------------------------------------------------------------------
    def _show_card(
        self, tone: str, title: str, text: str, details: str, buttons: tuple[QPushButton, ...]
    ) -> None:
        self.card.set_tone(tone)
        self.card_title.setText(title)
        self.card_text.setText(text)
        self.card_details.setText(details)
        self.card_details.setVisible(bool(details))
        for b in (self.open_out_btn, self.approve_btn, self.details_btn, self.recovery_btn, self.report_btn):
            b.setVisible(b in buttons)
        self.card.show()
        self._log(f"Outcome: {title}")

    def render_report(self, report: Any) -> None:
        result, plan, recovery = report.result, report.plan, report.recovery
        outcome = enum_name(field(plan, "outcome"))
        rationale = as_text(field(plan, "rationale"))
        warnings = [str(w) for w in (field(plan, "warnings") or [])]
        qid = report.quarantine_id
        quarantine_note = f"The original is preserved in quarantine (item {qid})." if qid else ""
        common_btns = (self.details_btn, self.recovery_btn, self.report_btn)

        if recovery is not None and field(recovery, "success"):
            verified = bool(field(recovery, "verified", True))
            out = field(recovery, "output_path")
            details = (
                f"Cleaned file: {out}\n"
                f"SHA-256 before: {field(recovery, 'original_sha256') or result.identity.sha256}\n"
                f"SHA-256 after:  {field(recovery, 'output_sha256')}\n{quarantine_note}"
            )
            if verified:
                self._show_card(
                    "success",
                    "CLEANED + VERIFIED",
                    f"{field(plan, 'title', '') or 'Threat removed'}. The cleaned copy was re-analyzed "
                    "and passed every verification check.",
                    details,
                    (self.open_out_btn, *common_btns),
                )
            else:
                self._show_card(
                    "warning",
                    "CLEANED — UNVERIFIED (approved by you)",
                    "A copy was produced with your approval. It could not be fully verified; treat it "
                    "with care.",
                    details,
                    (self.open_out_btn, *common_btns),
                )
            return
        if recovery is not None:
            self._show_card(
                "danger",
                "RECOVERY FAILED VERIFICATION",
                str(field(recovery, "message", "") or "The cleaned candidate failed verification."),
                "No output file was written. " + quarantine_note,
                common_btns,
            )
            return
        if outcome == "NOT_NEEDED":
            verdict = enum_name(result.verdict)
            coverage = (getattr(result, "details", None) or {}).get("coverage_warning")
            if verdict == "NO_THREAT_DETECTED" and coverage:
                self._show_card(
                    "warning",
                    "NO THREAT DETECTED — LIMITED COVERAGE",
                    f"{coverage}\n\n{NO_THREAT_CAVEAT}",
                    rationale,
                    common_btns,
                )
            elif verdict == "NO_THREAT_DETECTED":
                self._show_card("info", "NO THREAT DETECTED", NO_THREAT_CAVEAT, rationale, common_btns)
            else:
                self._show_card(
                    "info",
                    f"NO CLEANING NEEDED (verdict: {verdict.replace('_', ' ').lower()})",
                    rationale or "Only indicators were found; nothing to remove.",
                    "The file was not modified. Review the findings to decide yourself.",
                    common_btns,
                )
            return
        if outcome == "UNCERTAIN":
            text = rationale or "Removal could not be proven safe automatically."
            if warnings:
                text += "\n\nWarnings:\n" + "\n".join(f"• {w}" for w in warnings)
            self._show_card(
                "warning",
                "NEEDS YOUR APPROVAL",
                text,
                "Approving produces a copy marked UNVERIFIED. " + quarantine_note,
                (self.approve_btn, *common_btns),
            )
            return
        if outcome == "UNRECOVERABLE":
            self._show_card(
                "danger",
                "NOT RECOVERABLE",
                rationale or "This file has no legitimate part that can be safely recovered.",
                quarantine_note + " Delete the file from its original location and obtain a "
                "clean copy from the vendor.",
                common_btns,
            )
            return
        self._show_card(
            "warning",
            f"NO CLEAN COPY PRODUCED ({outcome or 'unknown'})",
            rationale or "No recovery was performed.",
            quarantine_note,
            common_btns,
        )

    def approve(self) -> None:
        report = self.state.latest_report
        if report is None or self.current_path is None:
            return
        plan_id = str(field(report.plan, "id", ""))
        if not common.confirm(
            self,
            "Approve unverified recovery",
            "CleanCore could not prove this recovery is safe.\n\nIf you continue, a copy will be produced "
            "and marked UNVERIFIED. The original stays in quarantine.\n\nApprove?",
        ):
            return
        self.start(self.current_path, Approval(plan_id=plan_id, approved_by="user"))

    def open_output_folder(self) -> None:
        report = self.state.latest_report
        out = field(field(report, "recovery"), "output_path") if report else None
        folder = Path(out).parent if out else Path(self._output_dir())
        if not common.open_path(folder):
            common.notify(self, "Output folder", f"Folder not found: {folder}", error=True)

    def open_report(self) -> None:
        report = self.state.latest_report
        path = field(report, "report_html")
        if not path or not common.open_path(path):
            common.notify(self, "Report", "The HTML report is not available.", error=True)
