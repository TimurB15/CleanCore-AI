"""AI Analyst page: advisory assessment of the latest analysis. AI can never approve or change a plan."""

from __future__ import annotations

from typing import Any

from PySide6.QtWidgets import QHBoxLayout, QPushButton, QScrollArea, QVBoxLayout, QWidget

from cleancore.ai.schemas import AIAssessment, AIUnavailable, ConsentRequired
from cleancore.ui.common import Card, label, page_header
from cleancore.ui.state import AppState

ADVISORY_TEXT = (
    "AI output is advisory only. It cannot approve, change or execute any recovery — only verified "
    "deterministic strategies and your explicit approval can. Evidence sent to the AI is minimized metadata; "
    "file contents are never uploaded."
)


def ai_status_text(settings: Any) -> tuple[bool, str]:
    mode = (settings.ai_mode or "off").lower()
    if mode == "off":
        return False, "AI analyst is OFF. Enable local or cloud AI in Settings."
    if mode == "local":
        return (
            True,
            f"Local AI: {settings.ollama_model} at {settings.ollama_url} (nothing leaves your network).",
        )
    if mode == "cloud":
        if not settings.cloud_consent:
            return (
                False,
                "Cloud AI selected, but consent is missing. Give explicit consent in Settings first.",
            )
        if not settings.cloud_base_url.startswith("https://"):
            return False, "Cloud AI selected, but the cloud URL is not an https:// URL."
        sends = (
            "metadata and extracted strings" if settings.cloud_send_strings else "metadata only (no strings)"
        )
        return True, f"Cloud AI: {settings.cloud_model} at {settings.cloud_base_url}; sends {sends}."
    return False, f"Unknown AI mode {mode!r}."


class AIPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self.assessment: AIAssessment | None = None
        self._running = False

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
        root.setSpacing(12)
        root.addWidget(page_header("AI Analyst", "A second opinion on the latest analysis."))
        root.addWidget(label(ADVISORY_TEXT, "advisory"))

        self.status = label("", "muted", selectable=True)
        root.addWidget(self.status)
        row = QHBoxLayout()
        self.run_btn = QPushButton("Run AI assessment")
        self.run_btn.setObjectName("primary")
        self.run_btn.clicked.connect(self.run_assessment)
        self.check_btn = QPushButton("Test AI connection")
        self.check_btn.clicked.connect(self.check_connection)
        self.settings_btn = QPushButton("AI settings")
        self.settings_btn.clicked.connect(lambda: state.navigate.emit("settings"))
        row.addWidget(self.run_btn)
        row.addWidget(self.check_btn)
        row.addWidget(self.settings_btn)
        row.addStretch(1)
        root.addLayout(row)

        self.result_card = Card()
        self.result_title = label("", "h2")
        self.result_body = label("", selectable=True)
        self.result_card.body.addWidget(self.result_title)
        self.result_card.body.addWidget(self.result_body)
        self.result_card.hide()
        root.addWidget(self.result_card)
        root.addStretch(1)

        state.report_changed.connect(self._on_new_report)
        state.service_changed.connect(self.sync)
        self.sync()

    def _on_new_report(self) -> None:
        self.assessment = None
        self.result_card.hide()
        self.sync()

    def sync(self) -> None:
        ok, text = ai_status_text(self.state.settings)
        has_report = self.state.latest_report is not None
        if ok and not has_report:
            text += "\nAnalyze a file first, then run the assessment."
        self.status.setText(text)
        self.run_btn.setEnabled(ok and has_report and not self._running)
        self.check_btn.setEnabled(ok and not self._running)

    # ---- actions --------------------------------------------------------------------------------------
    def check_connection(self) -> None:
        settings = self.state.settings.model_copy(deep=True)

        def work(_p: Any) -> str:
            if settings.ai_mode == "local":
                from cleancore.ai.local_provider import LocalProvider

                ok, detail = LocalProvider(settings).available()
                return ("Connected: " if ok else "Not available: ") + detail
            from cleancore.ai.cloud_provider import CloudProvider, get_api_key

            CloudProvider(settings)  # validates consent, https and model
            return "Cloud configuration valid; API key " + ("found." if get_api_key() else "NOT found.")

        self._set_running(True, "Testing AI connection…")
        self.state.run_task(work, self._check_done, self._check_failed)

    def _check_done(self, message: str) -> None:
        self._set_running(False)
        self._show("info", "AI connection", message)

    def _check_failed(self, message: str) -> None:
        self._set_running(False)
        self._show("danger", "AI connection failed", message)

    def run_assessment(self) -> None:
        report = self.state.latest_report
        if report is None:
            return
        settings = self.state.settings.model_copy(deep=True)

        def work(_p: Any) -> AIAssessment:
            from cleancore.ai.analyst import AIAnalyst

            return AIAnalyst(settings).assess(report.result, report.plan)

        self._set_running(True, "Asking the AI analyst…")
        self.state.run_task(work, self._assessed, self._assess_failed)

    def _set_running(self, running: bool, message: str = "") -> None:
        self._running = running
        self.sync()
        if running and message:
            self.status.setText(message)

    def _assess_failed(self, message: str) -> None:
        self._set_running(False)
        kind = message.split(":", 1)[0]
        title = {
            AIUnavailable.__name__: "AI unavailable",
            ConsentRequired.__name__: "Consent required",
            "AIOutputError": "AI returned invalid output (rejected)",
        }.get(kind, "AI assessment failed")
        self._show("danger" if kind != ConsentRequired.__name__ else "warning", title, message)

    def _assessed(self, assessment: AIAssessment) -> None:
        self._set_running(False)
        self.assessment = assessment
        self.result_card.set_tone("info")
        self.result_title.setText(f"AI assessment (confidence {assessment.confidence:.0%}) — advisory")
        self.result_body.setText(self.format_assessment(assessment))
        self.result_card.show()

    def format_assessment(self, a: AIAssessment) -> str:
        titles: dict[str, str] = {}
        report = self.state.latest_report
        if report is not None:
            titles = {f.id: f.title for f in report.result.findings}
        parts = [f"Summary\n{a.summary}"]
        if a.likely_false_positives:
            parts.append(
                "Likely false positives\n"
                + "\n".join(
                    f"• {titles.get(fp.finding_id, fp.finding_id)}: {fp.reason}"
                    for fp in a.likely_false_positives
                )
            )
        if a.correlations:
            parts.append("Correlations\n" + "\n".join(f"• {c}" for c in a.correlations))
        if a.component_explanations:
            parts.append("Components\n" + "\n".join(f"• {c}" for c in a.component_explanations))
        if a.legit_vs_malicious:
            parts.append(f"Legitimate vs. malicious\n{a.legit_vs_malicious}")
        if a.recovery_recommendation:
            parts.append(f"Recovery advice\n{a.recovery_recommendation}")
        if a.recovery_impossible_reason:
            parts.append(f"Why recovery may be impossible\n{a.recovery_impossible_reason}")
        parts.append(a.disclaimer)
        return "\n\n".join(parts)

    def _show(self, tone: str, title: str, text: str) -> None:
        self.result_card.set_tone(tone)
        self.result_title.setText(title)
        self.result_body.setText(text)
        self.result_card.show()
