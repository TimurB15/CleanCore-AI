"""pytest-qt smoke tests for the GUI, using a fake service (no engines, no external tools)."""

from __future__ import annotations

import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("pytestqt")

from cleancore.core.config import Settings
from cleancore.core.evidence import AnalysisResult, FileIdentity, FileType
from cleancore.core.orchestrator import CleanReport
from cleancore.core.policy import Approval
from cleancore.detection.findings import EngineStatus, Finding, Severity, ThreatCategory
from cleancore.recovery.models import (
    RecoveryOutcome,
    RecoveryPlan,
    RecoveryResult,
    VerificationReport,
)
from cleancore.ui import common
from cleancore.ui.main_window import PAGE_KEYS, MainWindow
from cleancore.ui.state import AppState


def _result(path: Path) -> AnalysisResult:
    sha = "ab" * 32
    ident = FileIdentity(
        path=str(path),
        name=path.name,
        size=10,
        sha256=sha,
        sha512="c" * 128,
        sha1="d" * 40,
        file_type=FileType.PE,
        extension=".exe",
    )
    finding = Finding(
        id="f1",
        file_sha256=sha,
        source="yara",
        category=ThreatCategory.APPENDED_PAYLOAD,
        kind="detection",
        severity=Severity.HIGH,
        confidence=0.9,
        title="Payload in overlay",
        description="x",
        location="overlay",
    )
    return AnalysisResult(
        identity=ident,
        findings=[finding],
        engines=[EngineStatus(name="yara", available=True, ran=True, version="1.0")],
    )


class FakeQuarantine:
    def __init__(self) -> None:
        self.items = [
            SimpleNamespace(
                id="q1",
                original_name="sample.exe",
                sha256="ab" * 32,
                size=10,
                stored_at=datetime.now(UTC),
                reason="malicious",
            )
        ]
        self.deleted: list[str] = []

    def list(self) -> list[Any]:
        return list(self.items)

    def delete(self, item_id: str) -> bool:
        self.deleted.append(item_id)
        self.items = [i for i in self.items if i.id != item_id]
        return True

    def restore(self, item_id: str, dest: Path) -> Path:
        Path(dest).write_bytes(b"x")
        return Path(dest)


class FakeVault:
    """Mimics EvidenceVault.register: refuses files whose content contains 'MALWARE'."""

    def __init__(self) -> None:
        self.registered: list[tuple[str, Any]] = []

    def register(self, path: Any, note: str = "", analyzer: Any = None) -> Any:
        import hashlib

        from cleancore.core.policy import PolicyViolation

        data = Path(path).read_bytes()
        if b"MALWARE" in data:
            raise PolicyViolation("Refusing to register a file with detections as a known-good baseline.")
        self.registered.append((str(path), analyzer))
        return SimpleNamespace(sha256=hashlib.sha256(data).hexdigest(), name=Path(path).name)


class FakeService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.analyzer = SimpleNamespace(
            engine_statuses=lambda refresh=False: [
                EngineStatus(name="yara", available=True, version="1.0"),
                EngineStatus(name="capa", available=False, detail="not found"),
            ]
        )
        self.db = SimpleNamespace(
            list_scans=lambda: [
                SimpleNamespace(
                    time=datetime.now(UTC),
                    name="a.exe",
                    verdict="malicious",
                    plan_outcome="uncertain",
                    output_path=None,
                    sha256="ab" * 32,
                    report_html_path=None,
                    recovery_success=None,
                )
            ]
        )
        self.quarantine = FakeQuarantine()
        self.vault = FakeVault()
        self.audit = SimpleNamespace(events=[])
        self.audit.record = lambda event, **kw: self.audit.events.append((event, kw))
        self.calls: list[Approval | None] = []
        self.plan = RecoveryPlan(
            id="plan-fixed",
            outcome=RecoveryOutcome.UNCERTAIN,
            strategy="strip_overlay",
            title="Strip unsigned overlay",
            rationale=["Detection only in overlay."],
            steps=["remove overlay"],
            requires_approval=True,
            warnings=["unsigned file"],
        )

    def clean(
        self, path: Any, approval: Approval | None = None, progress: Any = None, output_dir: Any = None
    ) -> CleanReport:
        self.calls.append(approval)
        if progress:
            progress("Running yara", 50)
        result = _result(Path(path))
        report = CleanReport(result=result, plan=self.plan, quarantine_id="q1")
        if approval is not None:
            out = Path(output_dir) / Path(path).name
            report.recovery = RecoveryResult(
                plan_id=approval.plan_id,
                success=True,
                output_path=str(out),
                output_sha256="ef" * 32,
                original_sha256=result.identity.sha256,
                verified=False,
                verification=VerificationReport(passed=True, checks=[]).finalize(),
                message="approved",
            )
        return report


@pytest.fixture
def state(tmp_path: Path) -> AppState:
    settings = Settings(output_dir=str(tmp_path / "out"), ai_mode="off", enable_clamav=False)
    return AppState(settings, service_factory=FakeService)


@pytest.fixture
def window(qtbot: Any, state: AppState) -> MainWindow:
    w = MainWindow(state)
    qtbot.addWidget(w)
    yield w
    state.wait_all()


def test_main_window_has_eight_pages_and_navigates(window: MainWindow, state: AppState) -> None:
    assert window.stack.count() == 8
    assert window.sidebar.count() == 8
    assert len(PAGE_KEYS) == 8
    for i, key in enumerate(PAGE_KEYS):
        window.sidebar.setCurrentRow(i)
        assert window.stack.currentWidget() is window.pages[key]
    state.navigate.emit("scan")
    assert window.current_key() == "scan"
    window.pages["dashboard"].clean_btn.click()
    assert window.current_key() == "scan"


def test_dashboard_shows_engines(qtbot: Any, window: MainWindow) -> None:
    dash = window.pages["dashboard"]
    qtbot.waitUntil(
        lambda: dash.engine_table.rowCount() == 2 and dash.engine_table.item(0, 0).text() == "yara",
        timeout=5000,
    )
    assert dash.engine_table.item(1, 1).text().startswith("missing")
    assert dash.stat_labels["total"].text() == "1"
    assert dash.stat_labels["quarantine"].text() == "1"


def test_service_error_is_shown(qtbot: Any, tmp_path: Path) -> None:
    def broken(_s: Settings) -> Any:
        raise RuntimeError("database locked")

    st = AppState(Settings(output_dir=str(tmp_path)), service_factory=broken)
    w = MainWindow(st)
    qtbot.addWidget(w)
    assert st.service is None
    assert "database locked" in w.pages["dashboard"].error_banner.text()
    assert not w.pages["scan"].drop.browse_btn.isEnabled()


def test_settings_save_roundtrip(window: MainWindow, state: AppState, tmp_path: Path) -> None:
    page = window.pages["settings"]
    page.output_edit.setText(str(tmp_path / "cleaned"))
    page.add_trusted_folder(str(tmp_path / "vendor"))
    page.ai_mode.setCurrentIndex(page.ai_mode.findData("local"))
    page.ollama_url.setText("http://127.0.0.1:11500")
    page.ollama_model.setText("qwen2.5:7b")
    page.tool_edits["capa"].setText("C:/tools/capa.exe")
    page.clamav_check.setChecked(True)
    old_service = state.service
    assert page.save()
    loaded = Settings.load()
    assert loaded.output_dir == str(tmp_path / "cleaned")
    assert loaded.trusted_sources == [str(tmp_path / "vendor")]
    assert loaded.ai_mode == "local" and loaded.ollama_model == "qwen2.5:7b"
    assert loaded.ollama_url == "http://127.0.0.1:11500"
    assert loaded.tools.capa == "C:/tools/capa.exe"
    assert loaded.enable_clamav is True
    assert state.service is not old_service  # service rebuilt
    assert "api_key" not in Settings.path().read_text(encoding="utf-8").lower()


def test_settings_rejects_cloud_without_https(window: MainWindow, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common, "notify", lambda *a, **k: None)
    page = window.pages["settings"]
    page.ai_mode.setCurrentIndex(page.ai_mode.findData("cloud"))
    page.cloud_url.setText("http://insecure.example.com")
    page.cloud_model.setText("m")
    assert not page.save()
    assert "https" in page.status.text()
    assert not page.send_strings.isEnabled()  # strings require consent first
    page.cloud_consent.setChecked(True)
    assert page.send_strings.isEnabled()


def test_scan_uncertain_then_user_approval(
    qtbot: Any, window: MainWindow, state: AppState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\0" * 8)
    page = window.pages["scan"]
    page.start(str(sample))
    qtbot.waitUntil(lambda: state.latest_report is not None and not state.busy, timeout=5000)
    assert page.card_title.text() == "NEEDS YOUR APPROVAL"
    assert page.approve_btn.isVisible() or not page.isVisible()
    assert "Detection only in overlay." in page.card_text.text()
    assert "unsigned file" in page.card_text.text()

    # Analysis, recovery pages follow the shared state.
    assert window.pages["analysis"].table.rowCount() == 1
    assert "Strip unsigned overlay" in window.pages["recovery"].outcome.text()

    monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
    page.approve_btn.click()
    qtbot.waitUntil(lambda: state.latest_report.recovery is not None and not state.busy, timeout=5000)
    service = state.service
    assert service.calls[-1] is not None and service.calls[-1].plan_id == "plan-fixed"
    assert service.calls[-1].approved_by == "user"
    assert "UNVERIFIED" in page.card_title.text()
    assert "ef" * 32 in page.card_details.text()


def test_scan_declined_approval_does_nothing(
    qtbot: Any, window: MainWindow, state: AppState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    page = window.pages["scan"]
    page.start(str(sample))
    qtbot.waitUntil(lambda: state.latest_report is not None and not state.busy, timeout=5000)
    monkeypatch.setattr(common, "confirm", lambda *a, **k: False)
    page.approve_btn.click()
    assert state.service.calls == [None]


def test_ai_page_reports_off_status(window: MainWindow) -> None:
    page = window.pages["ai"]
    assert "OFF" in page.status.text()
    assert not page.run_btn.isEnabled()


def test_quarantine_delete_with_confirmation(
    window: MainWindow, state: AppState, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = window.pages["quarantine"]
    assert page.table.rowCount() == 1
    page.table.selectRow(0)
    monkeypatch.setattr(common, "confirm", lambda *a, **k: False)
    page.delete_selected()
    assert state.service.quarantine.deleted == []
    monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
    page.table.selectRow(0)
    page.delete_selected()
    assert state.service.quarantine.deleted == ["q1"]
    assert page.table.rowCount() == 0


def test_quarantine_restore(
    window: MainWindow, state: AppState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(common, "notify", lambda *a, **k: None)
    page = window.pages["quarantine"]
    item = state.service.quarantine.items[0]
    page.restore_item(item, str(tmp_path))
    assert (tmp_path / "sample.exe").exists()


def test_history_lists_scans(window: MainWindow) -> None:
    page = window.pages["history"]
    assert page.table.rowCount() == 1
    assert page.table.item(0, 1).text() == "a.exe"
    assert page.table.item(0, 2).text() == "malicious"


def test_sandbox_settings_roundtrip_and_isolation_check(
    qtbot: Any, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import cleancore.sandbox.manager as mgr

    seen: dict[str, Any] = {}

    class FakeManager:
        def __init__(self, settings: Settings, **kwargs: Any) -> None:
            seen.update(kwargs)

        def preflight(self) -> Any:
            return mgr.IsolationReport(
                vm_name="win10",
                snapshot="clean",
                allowed=False,
                network_mode="internet",
                checks=[mgr.IsolationCheck("network", False, "NAT adapter attached")],
            )

    monkeypatch.setattr(mgr, "SandboxManager", FakeManager)
    page = window.pages["settings"]
    page.sandbox_enabled.setChecked(True)
    page.vm_name.setText("win10")
    page.vm_snapshot.setText("clean")
    page.tool_edits["vboxmanage"].setText("C:/VBox/VBoxManage.exe")
    page.guest_user.setText("analyst")
    page.guest_password_file.setText(str(tmp_path / "pw.txt"))
    page.allow_internet.setChecked(False)
    page.check_sandbox_btn.click()
    qtbot.waitUntil(lambda: "NOT ALLOWED" in page.sandbox_report.text(), timeout=5000)
    assert "FAIL  network: NAT adapter attached" in page.sandbox_report.text()
    assert seen["vboxmanage"] == "C:/VBox/VBoxManage.exe" and seen["allow_internet"] is False
    assert page.save()
    loaded = Settings.load()
    assert loaded.tools.vboxmanage == "C:/VBox/VBoxManage.exe"
    assert loaded.sandbox_guest_user == "analyst"
    assert loaded.sandbox_guest_password_file == str(tmp_path / "pw.txt")
    assert loaded.sandbox_allow_internet is False


# ---- rich-text spoofing (#17) ---------------------------------------------------------------------------

HTML = '<a href="https://evil.example/">Click</a><h1 style="color:green">CLEANED + VERIFIED</h1><img src=x>'


def test_html_in_file_derived_text_renders_literally(
    qtbot: Any, window: MainWindow, state: AppState, tmp_path: Path
) -> None:
    from PySide6 import QtGui
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel, QMessageBox

    from cleancore.ai.schemas import parse_ai_output

    assert QtGui.Qt.mightBeRichText(HTML)  # with AutoText this WOULD have been rendered as HTML
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    result = _result(sample)
    result = result.model_copy(
        update={
            "identity": result.identity.model_copy(update={"name": HTML + ".exe"}),
            "findings": [result.findings[0].model_copy(update={"title": HTML})],
        }
    )
    plan = state.service.plan.model_copy(update={"title": HTML, "rationale": [HTML], "warnings": [HTML]})
    report = CleanReport(result=result, plan=plan, quarantine_id="q1")
    state.set_report(report, str(sample))
    window.pages["scan"].render_report(report)

    ai = window.pages["ai"]
    assessment = parse_ai_output(
        json.dumps(
            {
                "summary": HTML,
                "likely_false_positives": [],
                "correlations": [],
                "component_explanations": [],
                "legit_vs_malicious": "x",
                "recovery_recommendation": "y",
                "recovery_impossible_reason": None,
                "confidence": 0.5,
            }
        )
    )
    ai._assessed(assessment)

    scan, analysis, recovery = window.pages["scan"], window.pages["analysis"], window.pages["recovery"]
    shown = {
        "analysis.summary": analysis.summary,
        "scan.card_text": scan.card_text,
        "recovery.outcome": recovery.outcome,
        "recovery.plan_text": recovery.plan_text,
        "ai.result_body": ai.result_body,
    }
    for name, lab in shown.items():
        assert lab.textFormat() == Qt.TextFormat.PlainText, name
        assert HTML in lab.text(), name  # the markup is shown literally, tags and all
    # Every label built by the shared helper is plain text.
    for lab in window.findChildren(QLabel):
        if lab.objectName() not in ("", "qt_msgbox_label"):
            assert lab.textFormat() == Qt.TextFormat.PlainText, lab.objectName()
    box = common.message_box(None, QMessageBox.Icon.Information, "t", HTML)
    assert box.textFormat() == Qt.TextFormat.PlainText and box.text() == HTML


# ---- PolicyViolation from service.clean is a refusal, not a crash ---------------------------------------


def test_policy_violation_is_shown_as_refusal(
    qtbot: Any, window: MainWindow, state: AppState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cleancore.core.policy import PolicyViolation

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    page = window.pages["scan"]
    page.start(str(sample))
    qtbot.waitUntil(lambda: state.latest_report is not None and not state.busy, timeout=5000)
    first_report = state.latest_report

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise PolicyViolation("The approval was given for a different recovery plan.")

    monkeypatch.setattr(state.service, "clean", refuse)
    monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
    page.approve_btn.click()
    qtbot.waitUntil(lambda: page.card_title.text() == "RECOVERY REFUSED" and not state.busy, timeout=5000)
    assert "different recovery plan" in page.card_text.text()
    assert "not modified" in page.card_details.text()
    assert "ANALYSIS FAILED" not in page.card_title.text()
    assert state.latest_report is first_report  # refusal does not replace the last real report


# ---- UNCERTAIN -> approve against the real CleanCoreService ---------------------------------------------


def test_scan_uncertain_approval_with_real_service(
    qtbot: Any, tmp_path: Path, isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cleancore.core.orchestrator import CleanCoreService
    from tests.fixtures import scenarios as sc

    settings = Settings(output_dir=str(tmp_path / "out"), ai_mode="off", enable_clamav=False)
    st = AppState(settings, service_factory=lambda s: CleanCoreService(s, home=isolated_home))
    w = MainWindow(st)
    qtbot.addWidget(w)
    try:
        data, image = sc.unsigned_overlay_marker()
        src = sc.write(tmp_path / "in" / "setup.exe", data)
        page = w.pages["scan"]
        page.start(str(src))
        qtbot.waitUntil(lambda: st.latest_report is not None and not st.busy, timeout=60000)
        assert page.card_title.text() == "NEEDS YOUR APPROVAL", page.card_text.text()
        first_id = st.latest_report.plan.id

        monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
        page.approve()
        qtbot.waitUntil(lambda: st.latest_report.recovery is not None and not st.busy, timeout=60000)
        assert st.latest_report.plan.id == first_id  # deterministic plan id -> approval matches
        assert st.latest_report.recovery.success, page.card_text.text()
        assert "UNVERIFIED" in page.card_title.text()
        assert Path(st.latest_report.recovery.output_path).read_bytes() == image
    finally:
        st.wait_all()


# ---- known-good baselines ---------------------------------------------------------------------------------


def test_register_known_good_copies(
    qtbot: Any, window: MainWindow, state: AppState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtWidgets import QFileDialog

    good = tmp_path / "vendor_tool.exe"
    good.write_bytes(b"MZ good vendor build")
    bad = tmp_path / "infected.dll"
    bad.write_bytes(b"MZ MALWARE payload")
    page = window.pages["settings"]
    assert page.register_baseline_btn.isEnabled()
    monkeypatch.setattr(
        QFileDialog, "getOpenFileNames", staticmethod(lambda *a, **k: ([str(good), str(bad)], ""))
    )
    page.register_baseline_btn.click()
    qtbot.waitUntil(lambda: "of 2 file(s) registered" in page.baseline_report.text(), timeout=5000)
    text = page.baseline_report.text()
    assert text.startswith("1 of 2 file(s) registered")
    assert "OK  vendor_tool.exe: registered (SHA-256 " in text
    assert "REFUSED  infected.dll: Refusing to register a file with detections" in text
    service = state.service
    assert [p for p, _a in service.vault.registered] == [str(good)]
    assert service.vault.registered[0][1] is service.analyzer  # detection check uses the real analyzer
    assert [e for e, _kw in service.audit.events] == ["baseline_register"]
    assert service.audit.events[0][1]["path"] == str(good)


# ---- non-blocking startup ----------------------------------------------------------------------------------


def test_background_startup_shows_window_before_service_is_ready(qtbot: Any, tmp_path: Path) -> None:
    """The window must appear immediately; the service + engine probe run on a worker thread."""
    import threading

    from cleancore.ui.state import LOADING_MESSAGE

    release = threading.Event()
    built_on: list[threading.Thread] = []
    probed: list[bool] = []

    class SlowService(FakeService):
        def __init__(self, settings: Settings) -> None:
            built_on.append(threading.current_thread())
            assert release.wait(10)  # simulates a slow native import / antivirus scan
            super().__init__(settings)
            statuses = self.analyzer.engine_statuses

            def probe(refresh: bool = False) -> Any:
                probed.append(threading.current_thread() is not threading.main_thread())
                return statuses(refresh)

            self.analyzer.engine_statuses = probe

    settings = Settings(output_dir=str(tmp_path / "out"), ai_mode="off", enable_clamav=False)
    st = AppState(settings, service_factory=SlowService, background=True)
    w = MainWindow(st)
    qtbot.addWidget(w)
    try:
        assert st.loading and st.service is None and st.service_error is None
        assert w.statusBar().currentMessage() == LOADING_MESSAGE
        scan = w.pages["scan"]
        qtbot.waitUntil(lambda: bool(built_on), timeout=5000)  # build started once the event loop ran
        assert built_on[0] is not threading.main_thread()
        assert built_on[0].daemon  # never blocks or crashes closing the app while engines still load
        assert scan.status.text() == LOADING_MESSAGE
        assert not scan.drop.isEnabled()
        assert w.pages["dashboard"].engine_table.item(0, 0).text() == LOADING_MESSAGE
        release.set()
        qtbot.waitUntil(lambda: st.service is not None, timeout=5000)
        assert not st.loading
        assert probed and probed[0]  # engine availability warmed off the GUI thread
        assert scan.drop.isEnabled()
        assert scan.status.text() == "Ready."
        assert w.statusBar().currentMessage().startswith("Ready")
        dash = w.pages["dashboard"]
        qtbot.waitUntil(lambda: dash.engine_table.item(0, 0).text() == "yara", timeout=5000)
    finally:
        release.set()
        st.wait_loading(5)
        st.wait_all()


def test_background_startup_failure_is_shown(qtbot: Any, tmp_path: Path) -> None:
    def broken(_s: Settings) -> Any:
        raise RuntimeError("database locked")

    st = AppState(Settings(output_dir=str(tmp_path)), service_factory=broken, background=True)
    w = MainWindow(st)
    qtbot.addWidget(w)
    qtbot.waitUntil(lambda: not st.loading, timeout=5000)
    assert st.service is None
    assert "database locked" in (st.service_error or "")
    assert "database locked" in w.statusBar().currentMessage()
    assert "database locked" in w.pages["dashboard"].error_banner.text()
    assert not w.pages["scan"].drop.browse_btn.isEnabled()


def test_settings_change_supersedes_background_build(qtbot: Any, tmp_path: Path) -> None:
    """A synchronous rebuild (settings saved) wins over a slower startup build still in flight."""
    import threading

    release = threading.Event()
    built: list[str] = []

    def factory(settings: Settings) -> Any:
        if not built:
            built.append("startup")
            assert release.wait(10)
            return FakeService(settings)
        built.append("rebuild")
        return FakeService(settings)

    st = AppState(Settings(output_dir=str(tmp_path / "a")), service_factory=factory, background=True)
    w = MainWindow(st)
    qtbot.addWidget(w)
    try:
        qtbot.waitUntil(lambda: built == ["startup"], timeout=5000)
        st.settings = Settings(output_dir=str(tmp_path / "b"))
        st.rebuild_service()
        newer = st.service
        assert newer is not None and not st.loading
        release.set()
        assert st.wait_loading(5)
        qtbot.wait(50)  # deliver the queued (stale) result
        assert st.service is newer  # the stale startup result was discarded
    finally:
        release.set()
        st.wait_loading(5)
        st.wait_all()


def test_analyzer_caches_engine_status_and_is_thread_safe() -> None:
    import threading

    from cleancore.core.engine import Engine
    from cleancore.core.orchestrator import Analyzer

    calls: list[int] = []

    class Probe(Engine):
        name = "probe"

        def available(self) -> tuple[bool, str | None, str | None]:
            calls.append(1)
            return True, "1", None

    analyzer = Analyzer(Settings(), engines=[Probe(Settings())])
    threads = [threading.Thread(target=analyzer.engine_statuses) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(calls) == 1  # probed once per session
    assert analyzer.engine_statuses()[0].available
    analyzer.engine_statuses(refresh=True)
    assert len(calls) == 2
