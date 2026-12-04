"""Dashboard: engine availability, scan statistics and a quick entry into the main flow."""

from __future__ import annotations

from collections import Counter
from typing import Any

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cleancore.ui.common import Card, enum_name, field, label, make_table, page_header, set_rows
from cleancore.ui.state import AppState


class DashboardPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(14)
        root.addWidget(page_header("Dashboard", "Engine health and recent activity."))

        self.error_banner = label("", "banner", selectable=True)
        self.error_banner.hide()
        self.open_settings_btn = QPushButton("Open Settings")
        self.open_settings_btn.clicked.connect(lambda: state.navigate.emit("settings"))
        self.open_settings_btn.hide()
        err_row = QHBoxLayout()
        err_row.addWidget(self.error_banner, 1)
        err_row.addWidget(self.open_settings_btn)
        root.addLayout(err_row)

        # Signature coverage: warn when no third-party signature source (rule pack / ClamAV) is available.
        self.coverage_banner = label("", "banner", selectable=True)
        self.coverage_banner.hide()
        self.coverage_settings_btn = QPushButton("Install rule pack…")
        self.coverage_settings_btn.clicked.connect(lambda: state.navigate.emit("settings"))
        self.coverage_settings_btn.hide()
        cov_row = QHBoxLayout()
        cov_row.addWidget(self.coverage_banner, 1)
        cov_row.addWidget(self.coverage_settings_btn)
        root.addLayout(cov_row)
        self._last_statuses: list[Any] | None = None

        hero = Card("info")
        hero.body.addWidget(label("Give it a file, get back the same file — clean.", "h2"))
        hero.body.addWidget(
            label(
                "CleanCore analyzes the file, keeps the original safe in quarantine and only writes a cleaned "
                "copy when removal can be proven safe.",
                "muted",
            )
        )
        self.clean_btn = QPushButton("Clean a file")
        self.clean_btn.setObjectName("primary")
        self.clean_btn.clicked.connect(lambda: state.navigate.emit("scan"))
        row = QHBoxLayout()
        row.addWidget(self.clean_btn)
        row.addStretch(1)
        hero.body.addLayout(row)
        root.addWidget(hero)

        stats = QGridLayout()
        stats.setSpacing(12)
        self.stat_labels: dict[str, Any] = {}
        for col, (key, title) in enumerate(
            [
                ("total", "Files analyzed"),
                ("malicious", "Malicious"),
                ("cleaned", "Cleaned copies"),
                ("quarantine", "In quarantine"),
            ]
        ):
            card = Card()
            value = label("–", "statValue")
            card.body.addWidget(value)
            card.body.addWidget(label(title, "muted"))
            self.stat_labels[key] = value
            stats.addWidget(card, 0, col)
        root.addLayout(stats)

        eng_head = QHBoxLayout()
        eng_head.addWidget(label("Analysis engines", "h2"))
        eng_head.addStretch(1)
        self.refresh_btn = QPushButton("Re-check engines")
        self.refresh_btn.clicked.connect(lambda: self.refresh_engines(force=True))
        eng_head.addWidget(self.refresh_btn)
        root.addLayout(eng_head)
        self.engine_table = make_table(["Engine", "Status", "Version", "Detail"])
        root.addWidget(self.engine_table, 1)
        self.packs_label = label("", "muted")
        root.addWidget(self.packs_label)

        state.service_changed.connect(self.refresh_all)
        state.data_changed.connect(self.refresh_stats)
        state.data_changed.connect(self.refresh_coverage)
        self.refresh_all()

    def refresh_all(self) -> None:
        if self.state.service_error:
            self.error_banner.setText(f"The analysis service could not start: {self.state.service_error}")
            self.error_banner.show()
            self.open_settings_btn.show()
        else:
            self.error_banner.hide()
            self.open_settings_btn.hide()
        self.clean_btn.setEnabled(self.state.service is not None)
        self.refresh_btn.setEnabled(self.state.service is not None)
        self.refresh_engines(force=False)
        self.refresh_stats()
        self.refresh_coverage()

    def refresh_engines(self, force: bool) -> None:
        service = self.state.service
        if service is None:
            set_rows(self.engine_table, [])
            return
        self.refresh_btn.setEnabled(False)
        set_rows(self.engine_table, [["Checking engines…", "", "", ""]])
        self.state.run_task(
            lambda _p: service.analyzer.engine_statuses(refresh=force),
            self._show_engines,
            self._engines_failed,
        )

    def _show_engines(self, statuses: list[Any]) -> None:
        self.refresh_btn.setEnabled(self.state.service is not None)
        rows = []
        for s in statuses:
            status = "available" if s.available else ("missing (optional)" if s.optional else "MISSING")
            rows.append([s.name, status, s.version or "", s.detail or ""])
        set_rows(self.engine_table, rows)
        self._last_statuses = list(statuses)
        self.refresh_coverage()

    def _usable_packs(self) -> list[Any]:
        from cleancore.detection.rule_packs import list_installed_packs

        if not getattr(self.state.settings, "enable_rule_packs", True):
            return []
        return list_installed_packs()

    def refresh_coverage(self) -> None:
        """Pack/rule counts and the 'only built-in heuristics' warning (shown once engines were checked)."""
        from cleancore.detection.rule_packs import coverage_warning

        packs = self._usable_packs()
        rules = sum(int(getattr(p, "rule_count", 0) or 0) for p in packs)
        if not getattr(self.state.settings, "enable_rule_packs", True):
            self.packs_label.setText("Signature rule packs: disabled in Settings.")
        else:
            self.packs_label.setText(f"Signature rule packs: {len(packs)} installed, {rules} rules.")
        warning = None
        if self._last_statuses is not None and self.state.service is not None:
            warning = coverage_warning(self._last_statuses, packs)
        self.coverage_banner.setText(warning or "")
        self.coverage_banner.setVisible(bool(warning))
        self.coverage_settings_btn.setVisible(bool(warning))

    def _engines_failed(self, message: str) -> None:
        self.refresh_btn.setEnabled(self.state.service is not None)
        set_rows(self.engine_table, [["Engine check failed", message, "", ""]])

    def refresh_stats(self) -> None:
        service = self.state.service
        scans: list[Any] = []
        quarantined = 0
        if service is not None:
            try:
                scans = list(service.db.list_scans())
            except Exception:  # noqa: BLE001 - stats are best-effort; never break the dashboard
                scans = []
            try:
                quarantined = len(list(service.quarantine.list()))
            except Exception:  # noqa: BLE001 - stats are best-effort; never break the dashboard
                quarantined = 0
        verdicts = Counter(enum_name(field(s, "verdict")) for s in scans)
        cleaned = sum(1 for s in scans if field(s, "output_path") or field(s, "recovery_success"))
        self.stat_labels["total"].setText(str(len(scans)))
        self.stat_labels["malicious"].setText(str(verdicts.get("MALICIOUS", 0)))
        self.stat_labels["cleaned"].setText(str(cleaned))
        self.stat_labels["quarantine"].setText(str(quarantined))
