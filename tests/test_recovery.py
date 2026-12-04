"""Recovery: strategies, planner rules, verification, executor policy and storage.

All inputs are harmless synthetic data. Nothing is executed.
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from cleancore.core import policy
from cleancore.core.evidence import AnalysisResult, FileIdentity, FileType
from cleancore.detection.findings import EngineStatus, Finding, Severity, ThreatCategory
from cleancore.recovery import strategies
from cleancore.recovery.executor import execute_plan
from cleancore.recovery.models import RecoveryError, RecoveryOutcome, RecoveryPlan
from cleancore.recovery.planner import plan_recovery
from cleancore.recovery.verification import _xref_problems
from tests.fixtures.builders import DATA, SYNTHETIC_MARKER, TEXT, make_pdf, make_pe, make_zip
from tests.fixtures.doc_builders import make_docx

CERT = b"\x30\x3e" + b"\x11" * 62  # well-formed DER length, but never verifies


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------ helpers
class StubAnalyzer:
    """Deterministic content analyzer: SYNTHETIC_MARKER anywhere -> HIGH detection by 'stub'."""

    def __init__(self, always_detect: bool = False) -> None:
        self.always_detect = always_detect
        self.calls = 0

    def analyze_bytes(self, data: bytes, name: str) -> AnalysisResult:
        self.calls += 1
        res = AnalysisResult(identity=identity(data, name, f"<memory>/{name}"),
                             engines=[EngineStatus(name="stub", available=True, ran=True)])
        if self.always_detect or SYNTHETIC_MARKER in data:
            res.findings.append(det(data, "file"))
        return res


def identity(data: bytes, name: str, path: str, ftype: FileType | None = None) -> FileIdentity:
    if ftype is None:
        from cleancore.inspection.identification import identify

        ftype = identify(data, name)[0]
    return FileIdentity(path=path, name=name, size=len(data), sha256=sha(data),
                        sha512=hashlib.sha512(data).hexdigest(), sha1=hashlib.sha1(data).hexdigest(),
                        file_type=ftype, extension=Path(name).suffix.lower())


def det(data: bytes, location: str, source: str = "stub", severity: Severity = Severity.HIGH,
        kind: str = "detection", **evidence: object) -> Finding:
    return Finding(file_sha256=sha(data), source=source, category=ThreatCategory.TEST_SIGNATURE, kind=kind,
                   severity=severity, confidence=0.95, title=f"test {kind}", description="synthetic",
                   location=location, evidence=dict(evidence))


def result_for(path: Path, findings: list[Finding], details: dict | None = None,
               ftype: FileType | None = None) -> AnalysisResult:
    data = path.read_bytes()
    return AnalysisResult(identity=identity(data, path.name, str(path), ftype), findings=findings,
                          details=details or {})


def pe_details(data: bytes) -> dict:
    """details['pe'] computed by the real PE analyzer."""
    from cleancore.core.config import Settings
    from cleancore.core.orchestrator import Analyzer
    from cleancore.inspection.pe_analyzer import PEAnalyzerEngine

    a = Analyzer(Settings(ai_mode="off"), engines=[PEAnalyzerEngine(Settings())])
    return a.analyze_bytes(data, "x.exe").details["pe"]


@pytest.fixture
def out(tmp_path: Path) -> Path:
    return tmp_path / "out"


def write(p: Path, data: bytes) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


# ------------------------------------------------------------------------------------------ strategies: PE
def test_strip_appended_data_truncates_to_signed_end():
    clean = make_pe(certificate=CERT)
    infected = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    out = strategies.strip_appended_data(infected, {"signed_end": len(clean)})
    assert out == clean
    assert SYNTHETIC_MARKER not in out
    assert strategies.pe_layout(out).signed_end == len(out)


def test_strip_appended_data_preconditions():
    with pytest.raises(RecoveryError):
        strategies.strip_appended_data(make_pe(overlay=SYNTHETIC_MARKER))  # unsigned
    with pytest.raises(RecoveryError):
        strategies.strip_appended_data(make_pe(certificate=CERT))  # nothing appended
    infected = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    with pytest.raises(RecoveryError):
        strategies.strip_appended_data(infected, {"signed_end": 123})  # analysis disagrees with headers
    with pytest.raises(RecoveryError):
        strategies.strip_appended_data(b"not a pe at all" * 10)


def test_extract_embedded_host_from_prepender():
    host = make_pe(sections=[(".text", b"\xc3" * 32, TEXT), (".data", b"original host\x00", DATA)])
    infected = make_pe(sections=[(".text", b"\xc3" + SYNTHETIC_MARKER, TEXT)], overlay=SYNTHETIC_MARKER + host)
    off = infected.index(host)
    assert strategies.extract_embedded_host(infected, off) == host
    with pytest.raises(RecoveryError):
        strategies.extract_embedded_host(infected, 0)
    with pytest.raises(RecoveryError):
        strategies.extract_embedded_host(infected, off + 1)
    with pytest.raises(RecoveryError):
        strategies.extract_embedded_host(infected, 0x200)  # inside the outer sections, not its overlay


def test_strip_overlay_unsigned_only():
    image = make_pe()
    infected = image + SYNTHETIC_MARKER
    assert strategies.strip_overlay(infected, len(image)) == image
    with pytest.raises(RecoveryError):
        strategies.strip_overlay(infected, len(image) - 1)
    with pytest.raises(RecoveryError):
        strategies.strip_overlay(make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER), len(image))
    with pytest.raises(RecoveryError):
        strategies.strip_overlay(image, len(image))


# ------------------------------------------------------------------------------------------ strategies: PDF
def test_pdf_disarm_is_length_preserving_and_keeps_xref_valid():
    pdf = make_pdf(javascript="app.alert('" + SYNTHETIC_MARKER.decode() + "');")
    out = strategies.pdf_disarm(pdf)
    assert len(out) == len(pdf)
    assert b"/JavaScript" not in out and b"/OpenAction" not in out and b"/JS " not in out
    assert b"/jAVAsCRIPT" in out and b"/oPENaCTION" in out
    assert SYNTHETIC_MARKER not in out, "inline JavaScript text must be blanked"
    assert strategies.pdf_active_names(out) == {}
    assert _xref_problems(pdf) == [] and _xref_problems(out) == []


def test_pdf_disarm_hex_encoded_names():
    pdf = make_pdf(javascript="x").replace(b"/S /JavaScript", b"/S /J#61vaScript")
    assert strategies.pdf_active_names(pdf)["JavaScript"] == 1
    out = strategies.pdf_disarm(pdf)
    assert len(out) == len(pdf)
    assert b"/j#41VAsCRIPT" in out
    assert strategies.pdf_active_names(out) == {}


def test_pdf_disarm_preconditions():
    with pytest.raises(RecoveryError):
        strategies.pdf_disarm(make_pdf())  # nothing active
    with pytest.raises(RecoveryError):
        strategies.pdf_disarm(b"plain text")
    hidden = zlib.compress(b"<< /S /JavaScript /JS (app.alert(1)) >>")
    pdf = make_pdf() + b"9 0 obj\n<< /Type /ObjStm /Filter /FlateDecode >>\nstream\n" + hidden + b"\nendstream\n"
    with pytest.raises(RecoveryError, match="compressed"):
        strategies.pdf_disarm(pdf)


# ------------------------------------------------------------------------------------------ strategies: ZIP
def _raw_member(data: bytes, name: str) -> bytes:
    for e in strategies.zip_entries(data)[0]:
        if e.name == name:
            n, x = struct.unpack_from("<HH", data, e.local_offset + 26)
            start = e.local_offset + 30 + n + x
            return data[start:start + e.compressed_size]
    raise KeyError(name)


def test_archive_remove_members_copies_raw_bytes():
    z = make_zip({"a.txt": b"alpha " * 100, "dir/evil.exe": SYNTHETIC_MARKER * 3, "b.txt": b"bravo " * 50})
    out = strategies.archive_remove_members(z, ["dir/evil.exe"])
    zf = zipfile.ZipFile(io.BytesIO(out))
    assert zf.testzip() is None
    assert zf.namelist() == ["a.txt", "b.txt"]  # order preserved
    for n in ("a.txt", "b.txt"):
        assert _raw_member(out, n) == _raw_member(z, n), "members must not be recompressed"
    assert SYNTHETIC_MARKER not in zf.read("a.txt") + zf.read("b.txt")


def test_archive_remove_members_preconditions():
    z = make_zip({"a.txt": b"a", "b.txt": b"b"})
    with pytest.raises(RecoveryError):
        strategies.archive_remove_members(z, ["missing.exe"])
    with pytest.raises(RecoveryError):
        strategies.archive_remove_members(b"JUNK" + z, ["a.txt"])  # unaccounted prefix data
    corrupt = bytearray(z)
    idx = corrupt.index(b"PK\x01\x02")
    struct.pack_into("<I", corrupt, idx + 16, 0xDEADBEEF)  # wrong CRC in the central directory
    with pytest.raises(RecoveryError):
        strategies.archive_remove_members(bytes(corrupt), ["b.txt"])


# ------------------------------------------------------------------------------------------ strategies: OOXML
CT_DOCM = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
           b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
           b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
           b'<Default Extension="xml" ContentType="application/xml"/>'
           b'<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
           b'<Override PartName="/word/document.xml" '
           b'ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
           b'<Override PartName="/word/vbaData.xml" ContentType="application/vnd.ms-word.vbaData+xml"/>'
           b'<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.'
           b'wordprocessingml.styles+xml"/></Types>')
DOC_RELS = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            b'styles" Target="styles.xml"/>'
            b'<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" '
            b'Target="vbaProject.bin"/>'
            b'<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            b'oleObject" Target="http://example.invalid/x.bin" TargetMode="External"/>'
            b'</Relationships>')


def make_docm() -> bytes:
    members = [
        ("[Content_Types].xml", CT_DOCM, zipfile.ZIP_DEFLATED),
        ("_rels/.rels", (b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/'
                        b'2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
                        b'officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                        b'</Relationships>'), zipfile.ZIP_DEFLATED),
        ("word/document.xml", b'<?xml version="1.0"?><w:document xmlns:w="urn:w"><w:body>Report text'
                              b'</w:body></w:document>' * 3, zipfile.ZIP_DEFLATED),
        ("word/styles.xml", b'<?xml version="1.0"?><w:styles xmlns:w="urn:w"/>', zipfile.ZIP_STORED),
        ("word/_rels/document.xml.rels", DOC_RELS, zipfile.ZIP_DEFLATED),
        ("word/vbaProject.bin", b"\xd0\xcf\x11\xe0fake-vba" + SYNTHETIC_MARKER, zipfile.ZIP_DEFLATED),
        ("word/_rels/vbaProject.bin.rels", (b'<?xml version="1.0"?><Relationships xmlns="http://schemas.'
                                           b'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" '
                                           b'Type="http://schemas.microsoft.com/office/2006/relationships/'
                                           b'wordVbaData" Target="vbaData.xml"/></Relationships>'),
         zipfile.ZIP_DEFLATED),
        ("word/vbaData.xml", b'<?xml version="1.0"?><wne:vbaSuppData xmlns:wne="urn:wne"/>', zipfile.ZIP_DEFLATED),
    ]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, method in members:
            zf.writestr(zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0)), data, compress_type=method)
    return buf.getvalue()


def test_ooxml_remove_macros_surgery_docm_name():
    docm = make_docm()
    out = strategies.ooxml_remove_macros(docm, filename="report.docm")
    zf = zipfile.ZipFile(io.BytesIO(out))
    assert zf.testzip() is None
    names = zf.namelist()
    assert names == ["[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml",
                     "word/_rels/document.xml.rels"]
    # untouched parts: raw compressed bytes identical, compression method preserved
    for n in ("_rels/.rels", "word/document.xml", "word/styles.xml"):
        assert _raw_member(out, n) == _raw_member(docm, n)
    assert zf.getinfo("word/styles.xml").compress_type == zipfile.ZIP_STORED
    ct = zf.read("[Content_Types].xml").decode()
    assert "vbaProject" not in ct and "vbaData" not in ct
    assert "macroEnabled.main+xml" in ct, ".docm keeps its macro-enabled content type (valid without VBA)"
    rels = zf.read("word/_rels/document.xml.rels").decode()
    assert "vbaProject" not in rels and "oleObject" not in rels and 'Target="styles.xml"' in rels
    assert SYNTHETIC_MARKER not in out


def test_ooxml_remove_macros_converts_content_type_for_docx_name():
    out = strategies.ooxml_remove_macros(make_docm(), filename="report.docx")
    ct = zipfile.ZipFile(io.BytesIO(out)).read("[Content_Types].xml").decode()
    assert "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" in ct
    assert "macroEnabled" not in ct


def test_ooxml_remove_macros_with_real_vba_template_and_activex():
    docx = make_docx(vba_modules={"Module1": "Sub AutoOpen()\r\nShell \"calc\"\r\nEnd Sub\r\n"},
                     external_template="http://example.invalid/t.dotm", activex=True)
    out = strategies.ooxml_remove_macros(docx, filename="letter.docm")
    zf = zipfile.ZipFile(io.BytesIO(out))
    assert zf.testzip() is None
    assert not strategies.ooxml_removable_parts(zf.namelist())
    assert "attachedTemplate" not in zf.read("word/_rels/settings.xml.rels").decode()
    assert "vbaProject" not in zf.read("[Content_Types].xml").decode()
    with pytest.raises(RecoveryError):
        strategies.ooxml_remove_macros(out, filename="letter.docm")  # already clean: nothing to remove
    with pytest.raises(RecoveryError):
        strategies.ooxml_remove_macros(make_zip({"a.txt": b"x"}))  # not OOXML


def test_ooxml_refuses_doctype():
    src = zipfile.ZipFile(io.BytesIO(make_docm()))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "[Content_Types].xml":
                data = data.replace(b"<Types", b'<!DOCTYPE x [<!ENTITY a "b">]><Types', 1)
            zf.writestr(info.filename, data)
    with pytest.raises(RecoveryError, match="DOCTYPE"):
        strategies.ooxml_remove_macros(buf.getvalue())


# ------------------------------------------------------------------------------------------ planner
def test_planner_not_needed_explains_absence_is_not_proof(tmp_path, settings):
    p = write(tmp_path / "clean.exe", make_pe())
    plan = plan_recovery(result_for(p, []), settings)
    assert plan.outcome == RecoveryOutcome.NOT_NEEDED and plan.strategy is None
    assert any("not proof" in r for r in plan.rationale)


def test_planner_strip_appended(tmp_path, settings):
    data = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    p = write(tmp_path / "app.exe", data)
    res = result_for(p, [det(data, "appended_after_signature", source="yara",
                             locations=["appended_after_signature"])], {"pe": pe_details(data)})
    plan = plan_recovery(res, settings)
    assert plan.outcome == RecoveryOutcome.REPAIRABLE and plan.strategy == "strip_appended_data"
    assert not plan.requires_approval
    assert plan_recovery(res, settings).id == plan.id, "plan id must be deterministic"


def test_planner_checks_all_yara_locations(tmp_path, settings):
    data = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    p = write(tmp_path / "app.exe", data)
    f = det(data, "appended_after_signature", source="yara",
            locations=["appended_after_signature", "section:.text"])
    plan = plan_recovery(result_for(p, [f], {"pe": pe_details(data)}), settings)
    assert plan.outcome == RecoveryOutcome.UNRECOVERABLE


def test_planner_code_section_unrecoverable(tmp_path, settings):
    data = make_pe(sections=[(".text", b"\xc3" + SYNTHETIC_MARKER, TEXT)])
    p = write(tmp_path / "tool.exe", data)
    plan = plan_recovery(result_for(p, [det(data, "section:.text")], {"pe": pe_details(data)}), settings)
    assert plan.outcome == RecoveryOutcome.UNRECOVERABLE
    assert any("cannot be reliably separated" in r for r in plan.rationale)


def test_planner_unlocated_clamav(tmp_path, settings):
    data = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    p = write(tmp_path / "app.exe", data)
    details = {"pe": pe_details(data)}
    only_clam = plan_recovery(result_for(p, [det(data, "file", source="clamav")], details), settings)
    assert only_clam.outcome == RecoveryOutcome.UNRECOVERABLE
    both = plan_recovery(result_for(p, [det(data, "file", source="clamav"),
                                        det(data, "appended_after_signature", source="yara")], details), settings)
    assert both.strategy == "strip_appended_data"
    assert any("clamav" in w for w in both.warnings)


def test_planner_prepender_unsigned_host_is_uncertain(tmp_path, settings):
    host = make_pe(sections=[(".text", b"\xc3" * 32, TEXT), (".data", b"original host\x00", DATA)])
    data = make_pe(sections=[(".text", b"\xc3" + SYNTHETIC_MARKER, TEXT)], overlay=host)
    p = write(tmp_path / "game.exe", data)
    plan = plan_recovery(result_for(p, [det(data, "section:.text")], {"pe": pe_details(data)}), settings)
    assert plan.strategy == "extract_embedded_host"
    assert plan.outcome == RecoveryOutcome.UNCERTAIN and plan.requires_approval


@pytest.mark.parametrize(("name", "data", "loc", "details"), [
    ("run.ps1", b"IEX (New-Object Net.WebClient).DownloadString('x')", "file", {}),
    ("old.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504, "ole:vba:Module1", {"document": {"kind": "ole"}}),
])
def test_planner_unrecoverable_types(tmp_path, settings, name, data, loc, details):
    p = write(tmp_path / name, data)
    plan = plan_recovery(result_for(p, [det(data, loc)], details), settings)
    assert plan.outcome == RecoveryOutcome.UNRECOVERABLE and plan.strategy is None
    assert plan.rationale


def test_planner_suspicious_macro_needs_approval(tmp_path, settings):
    data = make_docm()
    p = write(tmp_path / "memo.docm", data)
    ind = [det(data, "ooxml:vba", kind="indicator", severity=Severity.MEDIUM),
           det(data, "ooxml:vba:Module1", kind="indicator", severity=Severity.MEDIUM),
           det(data, "ooxml:external_rel", kind="indicator", severity=Severity.MEDIUM)]
    res = result_for(p, ind, {"document": {"kind": "ooxml", "has_macros": True}})
    assert str(res.verdict) == "suspicious"
    plan = plan_recovery(res, settings)
    assert plan.outcome == RecoveryOutcome.UNCERTAIN and plan.requires_approval
    assert plan.strategy == "ooxml_remove_macros"


def test_planner_ignores_ai_findings(tmp_path, settings):
    data = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    p = write(tmp_path / "app.exe", data)
    res = result_for(p, [det(data, "appended_after_signature", source="ai_analyst")], {"pe": pe_details(data)})
    plan = plan_recovery(res, settings)
    assert plan.strategy is None and plan.outcome == RecoveryOutcome.UNRECOVERABLE


def test_planner_zip_and_pdf(tmp_path, settings):
    z = make_zip({"ok.txt": b"fine", "bad.js": SYNTHETIC_MARKER})
    pz = write(tmp_path / "bundle.zip", z)
    plan = plan_recovery(result_for(pz, [det(z, "zip:bad.js")]), settings)
    assert plan.strategy == "archive_remove_members" and plan.params["members"] == ["bad.js"]
    only = make_zip({"bad.js": SYNTHETIC_MARKER})
    po = write(tmp_path / "only.zip", only)
    assert plan_recovery(result_for(po, [det(only, "zip:bad.js")]), settings).outcome == RecoveryOutcome.UNRECOVERABLE
    pdf = make_pdf(javascript=SYNTHETIC_MARKER.decode())
    pp = write(tmp_path / "doc.pdf", pdf)
    plan = plan_recovery(result_for(pp, [det(pdf, "pdf:JavaScript")]), settings)
    assert plan.strategy == "pdf_disarm" and plan.outcome == RecoveryOutcome.REPAIRABLE
    b64 = plan_recovery(result_for(pp, [det(pdf, "base64@120")]), settings)
    assert b64.outcome == RecoveryOutcome.UNRECOVERABLE


# ------------------------------------------------------------------------------------------ executor
def _strip_case(tmp_path: Path, settings, name: str = "app.exe"):
    data = make_pe(certificate=CERT, after_certificate=SYNTHETIC_MARKER)
    p = write(tmp_path / "in" / name, data)
    res = result_for(p, [det(data, "appended_after_signature")], {"pe": pe_details(data)})
    return p, data, res, plan_recovery(res, settings)


def test_executor_pdf_end_to_end_with_manifest(tmp_path, settings, out):
    pdf = make_pdf(javascript=SYNTHETIC_MARKER.decode())
    p = write(tmp_path / "in" / "invoice.pdf", pdf)
    res = result_for(p, [det(pdf, "pdf:JavaScript")])
    plan = plan_recovery(res, settings)
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out)
    assert rr.success and rr.verified, rr.message
    assert Path(rr.output_path) == out / "invoice.pdf"
    assert p.read_bytes() == pdf, "original must be untouched"
    manifest = json.loads(Path(rr.manifest_path).read_text(encoding="utf-8"))
    assert manifest["original"]["sha256"] == sha(pdf)
    assert manifest["output"]["sha256"] == sha(Path(rr.output_path).read_bytes())
    assert Path(rr.manifest_path).parent == out / "reports"
    assert {c["name"] for c in manifest["verification"]["checks"]} >= {"rescan_no_detections", "xref_offsets_valid"}


def test_executor_zip_and_name_collision(tmp_path, settings, out):
    z = make_zip({"ok.txt": b"fine", "bad.js": SYNTHETIC_MARKER})
    p = write(tmp_path / "in" / "bundle.zip", z)
    res = result_for(p, [det(z, "zip:bad.js")])
    plan = plan_recovery(res, settings)
    write(out / "bundle.zip", b"pre-existing user file")
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out)
    assert rr.success
    assert Path(rr.output_path).name == "bundle (cleaned 1).zip"
    assert (out / "bundle.zip").read_bytes() == b"pre-existing user file"
    assert zipfile.ZipFile(rr.output_path).namelist() == ["ok.txt"]


def test_executor_ooxml(tmp_path, settings, out):
    data = make_docm()
    p = write(tmp_path / "in" / "memo.docm", data)
    res = result_for(p, [det(data, "ooxml:vba:Module1")], {"document": {"kind": "ooxml", "has_macros": True}})
    rr = execute_plan(plan_recovery(res, settings), res, settings, StubAnalyzer(), out)
    assert rr.success and rr.verified, rr.message
    assert Path(rr.output_path).name == "memo.docm"
    assert any(r.get("name") == "word/vbaProject.bin" for r in rr.removed)


def test_executor_refuses_unrecoverable_and_not_needed(tmp_path, settings, out):
    data = make_pe()
    p = write(tmp_path / "a.exe", data)
    res = result_for(p, [])
    for outcome in (RecoveryOutcome.UNRECOVERABLE, RecoveryOutcome.NOT_NEEDED):
        plan = RecoveryPlan(outcome=outcome, title="x", strategy="strip_overlay")
        with pytest.raises(policy.PolicyViolation):
            execute_plan(plan, res, settings, StubAnalyzer(), out, policy.Approval(plan.id, "user"))
    assert not out.exists()


def test_executor_uncertain_requires_matching_user_approval(tmp_path, settings, out):
    image = make_pe()
    data = image + SYNTHETIC_MARKER
    p = write(tmp_path / "in" / "setup.exe", data)
    res = result_for(p, [det(data, "overlay")], {"pe": pe_details(data)})
    plan = plan_recovery(res, settings)
    assert plan.outcome == RecoveryOutcome.UNCERTAIN and plan.strategy == "strip_overlay"
    with pytest.raises(policy.PolicyViolation):
        execute_plan(plan, res, settings, StubAnalyzer(), out)
    with pytest.raises(policy.PolicyViolation):
        execute_plan(plan, res, settings, StubAnalyzer(), out, policy.Approval("someotherplan", "user"))
    with pytest.raises(policy.PolicyViolation):
        policy.Approval(plan.id, "ai")
    assert not out.exists()
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out, policy.Approval(plan.id, "user"))
    assert rr.success and rr.verified is False
    assert "UNVERIFIED" in rr.message
    assert Path(rr.output_path).read_bytes() == image


def test_executor_aborts_when_original_changed(tmp_path, settings, out):
    p, data, res, plan = _strip_case(tmp_path, settings)
    p.write_bytes(data + b"tampered")
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out)
    assert not rr.success and "changed" in rr.message
    assert not out.exists() or not any(out.iterdir())


def test_executor_writes_nothing_when_verification_fails(tmp_path, settings, out):
    pdf = make_pdf(javascript="x")
    p = write(tmp_path / "in" / "f.pdf", pdf)
    res = result_for(p, [det(pdf, "pdf:JavaScript")])
    rr = execute_plan(plan_recovery(res, settings), res, settings, StubAnalyzer(always_detect=True), out)
    assert not rr.success and "Verification failed" in rr.message
    assert rr.verification is not None and rr.verification.remaining_detections == 1
    assert not (out / "f.pdf").exists()


def test_executor_requires_detecting_engine_to_recheck(tmp_path, settings, out):
    pdf = make_pdf(javascript="x")
    p = write(tmp_path / "in" / "f.pdf", pdf)
    res = result_for(p, [det(pdf, "pdf:JavaScript", source="clamav")])
    rr = execute_plan(plan_recovery(res, settings), res, settings, StubAnalyzer(), out)
    assert not rr.success and "detecting_engines_rechecked" in rr.message


def test_executor_signature_required_for_strip_appended(tmp_path, settings, out):
    p, data, res, plan = _strip_case(tmp_path, settings)
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out)
    # the synthetic certificate never verifies: no "verified" output may be produced
    assert not rr.success and "authenticode_valid" in rr.message
    assert p.read_bytes() == data


# ------------------------------------------------------------------------------------------ trusted restore / rebuild
def test_trusted_restore_from_vault(tmp_path, settings, out, isolated_home):
    from cleancore.storage.database import Database
    from cleancore.storage.evidence_vault import EvidenceVault

    good = b"known good configuration\n" * 10
    vault = EvidenceVault(tmp_path / "vault", Database(tmp_path / "db.sqlite3"))
    write(tmp_path / "baseline" / "settings.ini", good)
    vault.register(tmp_path / "baseline" / "settings.ini", analyzer=StubAnalyzer())
    infected = good + SYNTHETIC_MARKER
    p = write(tmp_path / "in" / "settings.ini", infected)
    res = result_for(p, [det(infected, "file")])
    plan = plan_recovery(res, settings, vault=vault)
    assert plan.strategy == "trusted_restore" and plan.outcome == RecoveryOutcome.REPAIRABLE
    # bound by name only (registered from elsewhere, no version identity): needs the user's confirmation
    assert plan.requires_approval and plan.params["binding"] == "name"
    with pytest.raises(policy.PolicyViolation):
        execute_plan(plan, res, settings, StubAnalyzer(), out, vault=vault)
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out, policy.Approval(plan.id, "user"), vault=vault)
    assert rr.success and rr.verified
    assert Path(rr.output_path).read_bytes() == good
    with pytest.raises(policy.PolicyViolation):
        vault.register(p, analyzer=StubAnalyzer())  # infected files are never baselines


def test_trusted_restore_bound_by_location_runs_automatically(tmp_path, settings, out):
    from cleancore.storage.database import Database
    from cleancore.storage.evidence_vault import EvidenceVault

    good = b"known good configuration\n" * 10
    vault = EvidenceVault(tmp_path / "vault", Database(tmp_path / "db.sqlite3"))
    p = write(tmp_path / "in" / "settings.ini", good)
    vault.register(p)
    infected = good + SYNTHETIC_MARKER
    p.write_bytes(infected)
    res = result_for(p, [det(infected, "file")])
    plan = plan_recovery(res, settings, vault=vault)
    assert plan.strategy == "trusted_restore" and plan.params["binding"] == "path"
    assert not plan.requires_approval
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out, vault=vault)
    assert rr.success and rr.verified and Path(rr.output_path).read_bytes() == good


def test_trusted_rebuild_helpers(tmp_path):
    from cleancore.recovery.trusted_rebuild import identity_matches, iter_named_files

    a = {"CompanyName": "Vendor", "ProductName": "Tool", "OriginalFilename": "tool.exe"}
    assert identity_matches(a, dict(a))
    assert not identity_matches(a, {**a, "CompanyName": "Other"})
    assert not identity_matches({}, a)
    write(tmp_path / "src" / "deep" / "Tool.EXE", b"x")
    write(tmp_path / "src" / "other.exe", b"y")
    found = list(iter_named_files([str(tmp_path / "src")], "tool.exe"))
    assert [f.name for f in found] == ["Tool.EXE"]
    try:
        (tmp_path / "link").symlink_to(tmp_path / "src", target_is_directory=True)
    except OSError:
        return  # symlink creation needs privileges on Windows
    assert list(iter_named_files([str(tmp_path / "link")], "tool.exe")) == []


# ------------------------------------------------------------------------------------------ real Authenticode
def test_real_signature_survives_strip_appended(tmp_path, settings, out):
    import sys

    try:
        from cleancore.inspection.signatures import verify_bytes, verify_file
    except ImportError:
        pytest.skip("signatures module not available")
    exe = Path(getattr(sys, "_base_executable", None) or sys.executable)
    if sys.platform != "win32" or not exe.is_file() or verify_file(exe).status != "valid":
        pytest.skip("python.exe is not validly signed on this machine")
    original = exe.read_bytes()
    infected = original + b"\x00" * 8 + SYNTHETIC_MARKER
    stripped = strategies.strip_appended_data(infected)
    assert stripped == original
    assert verify_bytes(stripped, ".exe").status == "valid"

    p = write(tmp_path / "in" / "python.exe", infected)
    res = result_for(p, [det(infected, "appended_after_signature")], {"pe": pe_details(infected)})
    plan = plan_recovery(res, settings)
    assert plan.strategy == "strip_appended_data"
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out)
    assert rr.success and rr.verified, rr.message
    assert rr.verification.signature_status == "valid"
    assert Path(rr.output_path).read_bytes() == original


# ------------------------------------------------------------------------------------------ database
def test_database_records_and_baselines(tmp_path):
    import threading

    from cleancore.storage.database import Database

    db = Database(tmp_path / "db.sqlite3")
    data = make_pe()
    p = write(tmp_path / "a.exe", data)
    res = result_for(p, [det(data, "section:.text")])
    plan = RecoveryPlan(outcome=RecoveryOutcome.UNRECOVERABLE, title="t")

    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(5):
                db.record_scan(res, plan, None, None)
        except BaseException as exc:  # pragma: no cover - reported below  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    scans = db.list_scans(100)
    assert len(scans) == 20 and db.count_scans() == 20
    got = db.get_scan(scans[0].id)
    assert got is not None and got.verdict == "malicious" and got.plan_outcome == "unrecoverable"
    assert got.findings[0]["location"] == "section:.text"
    b = db.add_baseline(name="A.exe", sha256="a" * 64, size=1)
    assert db.add_baseline(name="a.EXE", sha256="a" * 64, size=1).id == b.id
    assert [x.sha256 for x in db.find_baselines("a.exe")] == ["a" * 64]


# ------------------------------------------------------------------------------------------ security review regressions
_HIDDEN = b"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>"


def _hex_objstm_pdf(eol: bytes = b"\n") -> bytes:
    """Visible decoy /JS plus /OpenAction JavaScript hidden in an ASCIIHexDecode object stream (inert)."""
    pdf = b"%PDF-1.7\n1 0 obj << /Decoy /JS (x) /OpenAction 2 0 R >> endobj\n"
    pdf += (b"3 0 obj << /Type /ObjStm /Filter /ASCIIHexDecode /N 1 /First 4 >>\nstream" + eol
            + _HIDDEN.hex().encode() + b">\nendstream endobj\n%%EOF\n")
    return pdf


def _verify_pdf(candidate: bytes, original: bytes):
    from cleancore.recovery import verification
    from cleancore.recovery.models import VerificationReport

    rep = VerificationReport()
    plan = RecoveryPlan(outcome=RecoveryOutcome.REPAIRABLE, strategy="pdf_disarm", title="t")
    verification._v_pdf(rep, candidate, plan, None, original)
    return {c.name: c.passed for c in rep.checks}


@pytest.mark.parametrize("eol", [b"\n", b"\r", b"\r\n"])
def test_pdf_disarm_refuses_js_hidden_in_ascii_hex_object_stream(eol):
    pdf = _hex_objstm_pdf(eol)
    with pytest.raises(RecoveryError, match="encoded streams"):
        strategies.pdf_disarm(pdf)
    # a naive candidate (visible names renamed, hidden stream untouched) must fail verification
    naive = pdf.replace(b"/JS (x)", b"/js (x)").replace(b"/OpenAction 2", b"/oPENaCTION 2")
    checks = _verify_pdf(naive, pdf)
    assert checks["no_active_names"] is False


def test_pdf_disarm_and_verifier_refuse_undecodable_streams():
    pdf = make_pdf(javascript="x") + b"9 0 obj\n<< /N 1 /First 4 /Filter /UnknownDecode >>\nstream\nxx\nendstream\n"
    with pytest.raises(RecoveryError, match="cannot be fully inspected"):
        strategies.pdf_disarm(pdf)
    clean = strategies.pdf_disarm(make_pdf(javascript="x"))
    assert _verify_pdf(clean, make_pdf(javascript="x"))["fully_inspected"] is True
    bad = clean + b"9 0 obj\n<< /Filter /Crypt >>\nstream\nxx\nendstream\n"
    assert _verify_pdf(bad, None)["fully_inspected"] is False


def test_planner_refuses_unprovable_pdf_end_to_end(tmp_path, settings):
    from cleancore.core.orchestrator import Analyzer
    from cleancore.inspection.document_analyzer import DocumentEngine

    pdf = _hex_objstm_pdf()
    p = write(tmp_path / "h.pdf", pdf)
    res = Analyzer(settings, engines=[DocumentEngine(settings)]).analyze_bytes(pdf, "h.pdf")
    res.identity = identity(pdf, "h.pdf", str(p))
    assert res.details["document"]["names_in_streams"]
    plan = plan_recovery(res, settings)
    assert plan.outcome == RecoveryOutcome.UNRECOVERABLE and plan.strategy != "pdf_disarm"
    und = make_pdf(javascript="x") + b"9 0 obj\n<< /N 1 /First 4 /Filter /FooDecode >>\nstream\nxx\nendstream\n"
    pu = write(tmp_path / "u.pdf", und)
    res = Analyzer(settings, engines=[DocumentEngine(settings)]).analyze_bytes(und, "u.pdf")
    res.identity = identity(und, "u.pdf", str(pu))
    assert plan_recovery(res, settings).outcome == RecoveryOutcome.UNRECOVERABLE


_GT_RELS = (b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" '
            b'Target="vbaProject.bin"/>'
            b'<Relationship Id="rId2" Target="http://evil.example/t.dotm?a=>" '
            b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            b'TargetMode="&#69;xternal"/>'
            b'<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            b'styles" Target="styles.xml"/></Relationships>')
_PROBE_CT = (b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             b'<Default Extension="xml" ContentType="application/xml"/>'
             b'<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
             b'</Types>')


def _pkg(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return buf.getvalue()


def _verify_ooxml(candidate: bytes, original: bytes | None):
    from cleancore.recovery import verification
    from cleancore.recovery.models import VerificationReport

    rep = VerificationReport()
    plan = RecoveryPlan(outcome=RecoveryOutcome.REPAIRABLE, strategy="ooxml_remove_macros", title="t")
    verification._v_ooxml(rep, candidate, plan, None, original)
    return {c.name: (c.passed, c.detail) for c in rep.checks}


def test_ooxml_gt_in_attribute_relationship_is_removed_and_verified():
    from cleancore.inspection import ooxml_parse

    orig = _pkg({"[Content_Types].xml": _PROBE_CT, "word/document.xml": b"<w:document xmlns:w='x'/>",
                 "word/styles.xml": b"<w:styles xmlns:w='x'/>",
                 "word/_rels/document.xml.rels": _GT_RELS, "word/vbaProject.bin": b"\xd0\xcf\x11\xe0dummy"})
    # the verifier must flag the hostile original
    assert _verify_ooxml(orig, None)["package_consistent"][0] is False
    out = strategies.ooxml_remove_macros(orig, "a.docx")
    zf = zipfile.ZipFile(io.BytesIO(out))
    _root, rels = ooxml_parse.parse_rels(zf.read("word/_rels/document.xml.rels"))
    assert [(r.id, r.target) for r in rels] == [("rId3", "styles.xml")]
    assert "word/vbaProject.bin" not in zf.namelist()
    assert b"vbaproject" not in zf.read("[Content_Types].xml").lower()
    assert all(passed for passed, _d in _verify_ooxml(out, orig).values())


def test_ooxml_renamed_vba_parts_are_removed_and_verified():
    from tests.fixtures.doc_builders import build_vba_project

    vba = build_vba_project({"Module1": "Sub AutoOpen()\r\nEnd Sub\r\n"})
    rels = (b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
            b'relationships"><Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/'
            b'vbaProject" Target="foo.bin"/></Relationships>')
    ct = (b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          b'<Default Extension="xml" ContentType="application/xml"/>'
          b'<Default Extension="png" ContentType="image/png"/></Types>')
    orig = _pkg({"[Content_Types].xml": ct, "word/document.xml": b"<w:document xmlns:w='x'/>",
                 "word/_rels/document.xml.rels": rels, "word/foo.bin": vba,
                 "word/media/image1.png": vba})  # second copy found only by OLE parsing
    # a candidate that kept the renamed parts must fail verification
    assert _verify_ooxml(orig, None)["no_macro_parts"][0] is False
    out = strategies.ooxml_remove_macros(orig, "r.docx")
    names = zipfile.ZipFile(io.BytesIO(out)).namelist()
    assert "word/foo.bin" not in names and "word/media/image1.png" not in names
    assert all(passed for passed, _d in _verify_ooxml(out, orig).values())


def test_ooxml_remove_macros_refuses_unparseable_parts():
    base = {"[Content_Types].xml": _PROBE_CT, "word/document.xml": b"<w:document xmlns:w='x'/>",
            "word/vbaProject.bin": b"\xd0\xcf\x11\xe0dummy"}
    dtd = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "x">]>'
           b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>')
    with pytest.raises(RecoveryError, match="cannot be parsed"):
        strategies.ooxml_remove_macros(_pkg({**base, "word/_rels/settings.xml.rels": dtd}), "a.docx")
    with pytest.raises(RecoveryError, match="cannot be parsed"):
        strategies.ooxml_remove_macros(_pkg({**base, "word/embeddings/x.bin": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1bad"}),
                                       "a.docx")
