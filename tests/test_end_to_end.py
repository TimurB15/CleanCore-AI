"""End-to-end tests of the main promise: give a file, get back the same file cleaned - or a refusal.

All inputs are harmless synthetic data (tests/fixtures/scenarios.py). Nothing is ever executed.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from tests.fixtures import scenarios as sc


# --------------------------------------------------------------------------- helpers
@pytest.fixture
def service(settings, isolated_home):
    from cleancore.core.orchestrator import CleanCoreService

    return CleanCoreService(settings, home=isolated_home)


@pytest.fixture
def out_dir(settings) -> Path:
    return Path(settings.output_dir)


@pytest.fixture
def signed_python() -> bytes:
    data = sc.signed_python_bytes()
    if data is None:
        pytest.skip("official python.exe is not validly Authenticode-signed on this machine")
    return data


def outcome(report) -> str:
    return report.plan.outcome.value


def output_files(out: Path) -> list[Path]:
    """Cleaned outputs (excludes reports/ and any manifest files)."""
    if not out.exists():
        return []
    return sorted(p for p in out.iterdir()
                  if p.is_file() and not p.name.endswith((".manifest.json", ".cleancore.json")))


def assert_reports(report) -> None:
    assert report.report_json and Path(report.report_json).is_file()
    assert report.report_html and Path(report.report_html).is_file()
    doc = json.loads(Path(report.report_json).read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    html = Path(report.report_html).read_text(encoding="utf-8")
    assert "<html" in html.lower()


def assert_quarantined(service, report, original: bytes, tmp_path: Path) -> None:
    assert report.quarantine_id, "original must be preserved in quarantine"
    item = service.quarantine.get(report.quarantine_id)
    assert item is not None
    assert item.sha256 == sc.sha256(original)
    dest_dir = tmp_path / "restored"
    dest_dir.mkdir(exist_ok=True)
    restored = service.quarantine.restore(report.quarantine_id, dest_dir / f"{report.quarantine_id}.bin")
    assert sc.file_sha256(restored) == sc.sha256(original)


def assert_success(report, out: Path, name: str, *, verified: bool = True):
    rec = report.recovery
    assert rec is not None, f"no recovery executed: plan={report.plan!r}"
    assert rec.success, f"recovery failed: {rec.message} / {rec.verification}"
    assert rec.verified is verified
    assert rec.output_path
    p = Path(rec.output_path)
    assert p.parent.resolve() == out.resolve(), "cleaned copy must be written to the output folder"
    assert p.name == name, "cleaned copy must keep the original file name"
    assert p.is_file()
    assert rec.output_sha256 == sc.file_sha256(p)
    return p


# --------------------------------------------------------------------------- 1. clean PE
def test_clean_pe_not_needed(service, tmp_path, out_dir):
    data = sc.clean_pe()
    src = sc.write(tmp_path / "in" / "hello.exe", data)
    report = service.clean(src)
    assert report.result.verdict.value == "no_threat_detected"
    assert outcome(report) == "not_needed"
    assert report.recovery is None
    assert report.quarantine_id is None
    assert service.quarantine.list() == []
    assert output_files(out_dir) == []
    assert_reports(report)
    assert sc.file_sha256(src) == sc.sha256(data)


# --------------------------------------------------------------------------- 2. ZIP member removal
def test_zip_remove_marked_member(service, tmp_path, out_dir):
    data, harmless = sc.zip_with_marker()
    src = sc.write(tmp_path / "in" / "bundle.zip", data)
    before = sc.file_sha256(src)

    report = service.clean(src)
    assert report.result.verdict.value == "malicious"
    assert outcome(report) == "repairable"
    assert report.plan.strategy == "archive_remove_members"
    out = assert_success(report, out_dir, "bundle.zip")

    with zipfile.ZipFile(io.BytesIO(out.read_bytes())) as zf:
        assert zf.namelist() == ["notes.txt"]
        assert zf.read("notes.txt") == harmless
        assert zf.testzip() is None

    assert sc.file_sha256(src) == before, "original must never be modified"
    assert_quarantined(service, report, data, tmp_path)
    assert_reports(report)

    # the cleaned copy re-analyzes clean
    again = service.analyze(out)
    assert again.detections == []


# --------------------------------------------------------------------------- 3. PDF disarm
def test_pdf_disarm(service, tmp_path, out_dir):
    data = sc.pdf_with_js()
    src = sc.write(tmp_path / "in" / "invoice.pdf", data)
    report = service.clean(src)
    assert outcome(report) == "repairable"
    assert report.plan.strategy == "pdf_disarm"
    out = assert_success(report, out_dir, "invoice.pdf")
    cleaned = out.read_bytes()
    assert len(cleaned) == len(data), "pdf_disarm must preserve byte length (xref offsets unchanged)"
    assert cleaned.startswith(b"%PDF-")

    again = service.analyze(out)
    assert again.detections == []
    kw = again.details.get("document", {}).get("keywords", {})
    for name in ("JavaScript", "JS", "OpenAction", "AA", "Launch"):
        assert kw.get(name, 0) == 0, f"active name /{name} remains after disarm: {kw}"
    assert sc.file_sha256(src) == sc.sha256(data)
    assert_quarantined(service, report, data, tmp_path)


# --------------------------------------------------------------------------- 4. signed PE + appended payload
def test_signed_pe_strip_appended(service, tmp_path, out_dir, signed_python):
    data = sc.signed_with_appended(signed_python)
    src = sc.write(tmp_path / "in" / "python.exe", data)
    report = service.clean(src)
    assert outcome(report) == "repairable", report.plan.rationale
    assert report.plan.strategy == "strip_appended_data"
    out = assert_success(report, out_dir, "python.exe", verified=True)
    assert out.read_bytes() == signed_python
    assert report.recovery.verification is not None and report.recovery.verification.passed
    assert sc.file_sha256(src) == sc.sha256(data)
    assert_quarantined(service, report, data, tmp_path)


# --------------------------------------------------------------------------- 5. prepender
def test_prepender_extract_signed_host(service, tmp_path, out_dir, signed_python):
    data = sc.prepender(signed_python)
    # The host's version resource names python.exe, which binds it to this file name (security review #3:
    # a validly signed embedded program is only REPAIRABLE when it is tied to the file it was found in).
    src = sc.write(tmp_path / "in" / "python.exe", data)
    report = service.clean(src)
    assert report.plan.strategy == "extract_embedded_host", report.plan.rationale
    assert outcome(report) == "repairable"
    out = assert_success(report, out_dir, "python.exe", verified=True)
    assert out.read_bytes() == signed_python
    assert_quarantined(service, report, data, tmp_path)


# --------------------------------------------------------------------------- 6. code infection, no source
def test_code_section_infection_unrecoverable(service, tmp_path, out_dir):
    data = sc.code_infected_pe()
    src = sc.write(tmp_path / "in" / "app.exe", data)
    report = service.clean(src)
    assert report.result.verdict.value == "malicious"
    assert outcome(report) == "unrecoverable"
    assert report.recovery is None
    assert output_files(out_dir) == []
    assert report.plan.rationale, "a refusal must explain why"
    assert sc.file_sha256(src) == sc.sha256(data)
    assert_quarantined(service, report, data, tmp_path)
    assert_reports(report)


# --------------------------------------------------------------------------- 7. trusted rebuild
def test_trusted_rebuild_from_vendor_original(settings, isolated_home, tmp_path, signed_python):
    from cleancore.core.orchestrator import CleanCoreService

    trusted = tmp_path / "vendor"
    sc.write(trusted / "Python312" / "python.exe", signed_python)
    settings.trusted_sources = [str(trusted)]
    service = CleanCoreService(settings, home=isolated_home)
    out_dir = Path(settings.output_dir)

    data = sc.code_infected_python(signed_python)
    src = sc.write(tmp_path / "in" / "python.exe", data)
    report = service.clean(src)
    assert report.result.verdict.value == "malicious"
    assert outcome(report) == "rebuildable", report.plan.rationale
    assert report.plan.strategy == "trusted_rebuild"
    out = assert_success(report, out_dir, "python.exe", verified=True)
    assert out.read_bytes() == signed_python
    assert sc.file_sha256(src) == sc.sha256(data)
    assert_quarantined(service, report, data, tmp_path)


def test_code_infected_signed_program_without_source_is_unrecoverable(service, tmp_path, out_dir, signed_python):
    data = sc.code_infected_python(signed_python)
    src = sc.write(tmp_path / "in" / "python.exe", data)
    report = service.clean(src)
    assert outcome(report) == "unrecoverable"
    assert report.recovery is None
    assert output_files(out_dir) == []


# --------------------------------------------------------------------------- 8. standalone script
def test_standalone_script_unrecoverable(service, tmp_path, out_dir):
    data = sc.PS1_CRADLE.encode()
    src = sc.write(tmp_path / "in" / "update.ps1", data)
    report = service.clean(src)
    assert report.result.detections, "download cradle must be detected"
    assert outcome(report) == "unrecoverable"
    assert report.recovery is None
    assert output_files(out_dir) == []
    assert_quarantined(service, report, data, tmp_path)


def test_standalone_script_high_severity_unrecoverable(service, tmp_path, out_dir):
    data = sc.PS1_ENCODED_CRADLE.encode()
    src = sc.write(tmp_path / "in" / "run.ps1", data)
    report = service.clean(src)
    assert report.result.verdict.value == "malicious"
    assert outcome(report) == "unrecoverable"
    assert report.recovery is None
    assert output_files(out_dir) == []


# --------------------------------------------------------------------------- 9. UNCERTAIN + approval
def test_uncertain_requires_approval(service, tmp_path, out_dir):
    from cleancore.core.policy import Approval

    data, image = sc.unsigned_overlay_marker()
    src = sc.write(tmp_path / "in" / "setup.exe", data)

    first = service.clean(src)
    assert outcome(first) == "uncertain", first.plan.rationale
    assert first.plan.strategy == "strip_overlay"
    assert first.plan.requires_approval
    assert first.recovery is None
    assert output_files(out_dir) == []
    assert first.quarantine_id

    # The only way to approve through the public API: plan once, then clean again with an approval
    # for that plan (exactly what the GUI and `cleancore clean --approve-uncertain` do).
    second = service.clean(src, approval=Approval(first.plan.id, "user"))
    out = assert_success(second, out_dir, "setup.exe", verified=False)
    assert out.read_bytes() == image
    assert sc.file_sha256(src) == sc.sha256(data)


def test_ai_cannot_construct_approval():
    from cleancore.core.policy import Approval, PolicyViolation

    with pytest.raises(PolicyViolation):
        Approval("x", "ai")


# --------------------------------------------------------------------------- 10. output name collision
def test_output_name_collision(service, tmp_path, out_dir):
    data, _harmless = sc.zip_with_marker()
    src = sc.write(tmp_path / "in" / "bundle.zip", data)
    existing = sc.write(out_dir / "bundle.zip", b"user's own unrelated file")
    report = service.clean(src)
    out = assert_success(report, out_dir, "bundle (cleaned 1).zip")
    assert existing.read_bytes() == b"user's own unrelated file"
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist() == ["notes.txt"]


# --------------------------------------------------------------------------- 11. missing external tools
EXTERNAL = ("capa", "floss", "die", "clamav", "ghidra")


def test_missing_external_tools(settings, isolated_home, tmp_path, monkeypatch):
    from cleancore.core.orchestrator import CleanCoreService

    empty = tmp_path / "emptybin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.chdir(empty)
    settings.enable_clamav = True
    settings.enable_ghidra = True
    settings.tools.capa = str(tmp_path / "nope" / "capa.exe")
    settings.tools.floss = str(tmp_path / "nope" / "floss.exe")
    settings.tools.diec = str(tmp_path / "nope" / "diec.exe")
    settings.tools.clamscan = str(tmp_path / "nope" / "clamscan.exe")
    settings.tools.ghidra_headless = str(tmp_path / "nope" / "ghidra")
    service = CleanCoreService(settings, home=isolated_home)

    data, _ = sc.zip_with_marker()
    src = sc.write(tmp_path / "in" / "bundle.zip", data)
    report = service.clean(src)
    statuses = {e.name: e for e in report.result.engines}
    for name in EXTERNAL:
        assert name in statuses, f"engine {name} missing from report: {sorted(statuses)}"
        assert statuses[name].available is False
        assert statuses[name].ran is False
    assert statuses["yara"].ran is True
    assert outcome(report) == "repairable"
    assert report.recovery is not None and report.recovery.success
    doc = Path(report.report_json).read_text(encoding="utf-8")
    for name in EXTERNAL:
        assert name in doc, "reports must say which engines did not run"


# --------------------------------------------------------------------------- misc invariants
def test_scan_recorded_in_history(service, tmp_path):
    data, _ = sc.zip_with_marker()
    src = sc.write(tmp_path / "in" / "bundle.zip", data)
    service.clean(src)
    assert service.db.count_scans() == 1


def test_limited_coverage_warning_when_no_signature_source(tmp_path, settings):
    """With no rule pack and no ClamAV, a 'no threat' result must say only heuristics ran."""
    import json

    from cleancore.core.orchestrator import CleanCoreService
    from tests.fixtures.builders import make_pe

    settings.enable_clamav = False
    sample = tmp_path / "plain.exe"
    sample.write_bytes(make_pe())
    svc = CleanCoreService(settings, home=tmp_path / "home")
    report = svc.clean(sample, output_dir=tmp_path / "out")
    warning = report.result.details.get("coverage_warning")
    assert warning and "rule pack" in warning.lower()
    from pathlib import Path

    data = json.loads(Path(report.report_json).read_text(encoding="utf-8"))
    assert data["coverage_warning"] == warning
    assert "Limited coverage" in Path(report.report_html).read_text(encoding="utf-8")
