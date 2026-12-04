"""Security properties: quarantine format, output path safety, report escaping, audit log integrity."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cleancore.core import policy
from cleancore.core.audit import AuditLog
from cleancore.core.evidence import AnalysisResult
from cleancore.detection.findings import EngineStatus
from cleancore.recovery.executor import execute_plan, sanitize_filename
from cleancore.recovery.models import RecoveryOutcome, RecoveryPlan, RecoveryResult, VerificationReport
from cleancore.recovery.planner import plan_recovery
from cleancore.recovery.quarantine import MAGIC, Quarantine, QuarantineError
from cleancore.reports import html_report, json_report
from tests.fixtures.builders import SYNTHETIC_MARKER, make_pdf, make_pe
from tests.test_recovery import StubAnalyzer, det, identity, write


# ------------------------------------------------------------------------------------------ quarantine
@pytest.fixture
def quarantine(tmp_path):
    from cleancore.storage.database import Database

    db = Database(tmp_path / "db.sqlite3")
    return Quarantine(tmp_path / "q", db), db


def test_quarantine_roundtrip_preserves_hash(tmp_path, quarantine):
    q, db = quarantine
    data = make_pe(overlay=SYNTHETIC_MARKER)
    src = write(tmp_path / "in" / "evil.exe", data)
    digest = hashlib.sha256(data).hexdigest()
    item = q.store(src, digest, reason="malicious")
    assert src.read_bytes() == data, "the original is copied, never moved or modified"

    blob = Path(item.blob_path)
    raw = blob.read_bytes()
    assert raw[:4] == MAGIC and raw[:2] != b"MZ"
    assert SYNTHETIC_MARKER not in raw and data not in raw
    assert blob.name == f"{item.id}.ccq" and "evil" not in blob.name

    assert [i.id for i in q.list()] == [item.id]
    assert q.get(item.id).sha256 == digest
    assert [r.id for r in db.list_quarantine()] == [item.id]

    dest = q.restore(item.id, tmp_path / "restored" / "evil.exe")
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == digest


def test_quarantine_restore_never_overwrites(tmp_path, quarantine):
    q, _ = quarantine
    src = write(tmp_path / "a.bin", b"payload")
    item = q.store(src)
    existing = write(tmp_path / "dest.bin", b"precious")
    with pytest.raises(FileExistsError):
        q.restore(item.id, existing)
    assert existing.read_bytes() == b"precious"


def test_quarantine_rejects_changed_file_and_tampering(tmp_path, quarantine):
    q, db = quarantine
    src = write(tmp_path / "a.bin", b"payload")
    with pytest.raises(QuarantineError):
        q.store(src, "0" * 64)
    item = q.store(src)
    blob = Path(item.blob_path)
    raw = bytearray(blob.read_bytes())
    raw[-1] ^= 0xFF
    blob.write_bytes(bytes(raw))
    with pytest.raises(QuarantineError):
        q.restore(item.id, tmp_path / "out.bin")
    assert not (tmp_path / "out.bin").exists()
    with pytest.raises(QuarantineError):
        q.get("../../etc/passwd")
    assert q.delete(item.id) and not blob.exists()
    assert db.list_quarantine() == []


# ------------------------------------------------------------------------------------------ output paths
@pytest.mark.parametrize(("raw", "expected"), [
    ("..\\..\\Windows\\evil.exe", "evil.exe"),
    ("../../etc/passwd", "passwd"),
    ("C:\\Users\\x\\doc.pdf", "doc.pdf"),
    ("CON.txt", "_CON.txt"),
    ("a<b>c|d?.pdf", "a_b_c_d_.pdf"),
    ("name.  ", "name"),
    ("..", "recovered.bin"),
    ("", "recovered.bin"),
    ("bad\x00name\u202e.exe", "bad_name.exe"),
])
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_traversal_name_stays_in_output_folder(tmp_path, settings):
    pdf = make_pdf(javascript=SYNTHETIC_MARKER.decode())
    src = write(tmp_path / "in" / "x.pdf", pdf)
    hostile = "..\\..\\..\\pwned.pdf"
    res = AnalysisResult(identity=identity(pdf, hostile, str(src)), findings=[det(pdf, "pdf:JavaScript")])
    out = tmp_path / "out"
    rr = execute_plan(plan_recovery(res, settings), res, settings, StubAnalyzer(), out)
    assert rr.success, rr.message
    assert Path(rr.output_path).parent == out and Path(rr.output_path).name == "pwned.pdf"
    assert not (tmp_path / "pwned.pdf").exists()
    assert src.read_bytes() == pdf


def test_output_never_overwrites_original_when_out_dir_is_source_folder(tmp_path, settings):
    pdf = make_pdf(javascript=SYNTHETIC_MARKER.decode())
    src = write(tmp_path / "f.pdf", pdf)
    res = AnalysisResult(identity=identity(pdf, "f.pdf", str(src)), findings=[det(pdf, "pdf:JavaScript")])
    rr = execute_plan(plan_recovery(res, settings), res, settings, StubAnalyzer(), tmp_path)
    assert rr.success
    assert Path(rr.output_path).name == "f (cleaned 1).pdf"
    assert src.read_bytes() == pdf


def test_approval_cannot_come_from_ai():
    with pytest.raises(policy.PolicyViolation):
        policy.Approval(plan_id="x", approved_by="ai")
    with pytest.raises(policy.PolicyViolation):
        policy.Approval(plan_id="x", approved_by="assistant")


def test_plan_requires_approval_flag_is_enforced(tmp_path, settings):
    pdf = make_pdf(javascript="x")
    src = write(tmp_path / "f.pdf", pdf)
    res = AnalysisResult(identity=identity(pdf, "f.pdf", str(src)), findings=[det(pdf, "pdf:JavaScript")])
    plan = plan_recovery(res, settings).model_copy(update={"requires_approval": True})
    with pytest.raises(policy.PolicyViolation):
        execute_plan(plan, res, settings, StubAnalyzer(), tmp_path / "out")


# ------------------------------------------------------------------------------------------ reports
HOSTILE = '<script>alert("x")</script><img src=x onerror=alert(1)>&"\''


def _hostile_report():
    data = b"MZ" + HOSTILE.encode()
    res = AnalysisResult(identity=identity(data, HOSTILE + ".exe", "C:/in/" + HOSTILE),
                         findings=[det(data, HOSTILE, source=HOSTILE)],
                         engines=[EngineStatus(name=HOSTILE, available=False, detail=HOSTILE)],
                         details={"pe": {"version_info": {"CompanyName": HOSTILE}}})
    res.findings[0].title = HOSTILE
    res.findings[0].description = HOSTILE
    plan = RecoveryPlan(outcome=RecoveryOutcome.UNRECOVERABLE, title=HOSTILE, rationale=[HOSTILE],
                        warnings=[HOSTILE], candidate_source=HOSTILE)
    rec = RecoveryResult(plan_id=plan.id, success=True, output_path=HOSTILE, output_sha256="ab" * 32,
                         message=HOSTILE, removed=[{"name": HOSTILE}],
                         verification=VerificationReport(signature_status=HOSTILE))
    rec.verification.add(HOSTILE, False, HOSTILE)
    return res, plan, rec


def test_html_report_escapes_everything():
    res, plan, rec = _hostile_report()
    page = html_report.render(res, plan, rec)
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()
    assert "onerror=alert" not in page.replace("onerror=alert(1)&gt;", "")  # only escaped occurrences
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page
    assert "not proof" in page
    # recovery may be absent
    assert "No recovery was performed" in html_report.render(res, plan, None)


def test_json_report_roundtrip():
    res, plan, rec = _hostile_report()
    doc = json.loads(json_report.dumps(res, plan, rec))
    assert doc["file"]["name"] == HOSTILE + ".exe"
    assert doc["plan"]["outcome"] == "unrecoverable"
    assert doc["hashes"]["after"]["sha256"] == "ab" * 32
    assert json.loads(json_report.dumps(res, plan, None))["recovery"] is None


# ------------------------------------------------------------------------------------------ audit log
def test_audit_log_chain_and_tamper_detection(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    for i in range(5):
        log.record("action", index=i, value=HOSTILE)
    assert log.verify()
    lines = log.path.read_text(encoding="utf-8").splitlines()

    modified = json.loads(lines[2])
    modified["data"]["index"] = 99
    log.path.write_text("\n".join([*lines[:2], json.dumps(modified, sort_keys=True), *lines[3:]]) + "\n",
                        encoding="utf-8")
    assert not log.verify(), "modified entry must break the chain"

    log.path.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")
    assert not log.verify(), "deleted entry must break the chain"

    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert log.verify()


# ------------------------------------------------------------------------------------------ security review
def _signed_python() -> bytes:
    import sys

    try:
        from cleancore.inspection.signatures import verify_file
    except ImportError:
        pytest.skip("signatures module not available")
    exe = Path(getattr(sys, "_base_executable", None) or sys.executable)
    if sys.platform != "win32" or not exe.is_file() or verify_file(exe).status != "valid":
        pytest.skip("python.exe is not validly signed on this machine")
    return exe.read_bytes()


def _prepender_result(tmp_path: Path, name: str, host: bytes) -> AnalysisResult:
    from tests.fixtures.builders import DATA, TEXT
    from tests.test_recovery import pe_details, result_for

    data = make_pe(sections=[(".text", b"\xc3" + SYNTHETIC_MARKER, TEXT), (".data", b"x\x00", DATA)], overlay=host)
    p = write(tmp_path / "in" / name, data)
    return result_for(p, [det(data, "section:.text")], {"pe": pe_details(data)})


def test_review3_signed_but_unrelated_embedded_program_is_not_verified(tmp_path, settings):
    """A dropper named invoice.exe carrying a validly signed, unrelated program must not be 'restored'."""
    host = _signed_python()
    res = _prepender_result(tmp_path, "invoice.exe", host)
    plan = plan_recovery(res, settings)
    assert plan.strategy == "extract_embedded_host"
    assert plan.outcome == RecoveryOutcome.UNCERTAIN and plan.requires_approval
    assert any("second-stage payload" in w for w in plan.warnings)
    out = tmp_path / "out"
    with pytest.raises(policy.PolicyViolation):
        execute_plan(plan, res, settings, StubAnalyzer(), out)
    rr = execute_plan(plan, res, settings, StubAnalyzer(), out, policy.Approval(plan.id, "user"))
    assert rr.success and rr.verified is False


def test_review3_embedded_program_bound_by_name_is_repairable(tmp_path, settings):
    host = _signed_python()
    res = _prepender_result(tmp_path, "python.exe", host)
    plan = plan_recovery(res, settings)
    assert plan.outcome == RecoveryOutcome.REPAIRABLE and not plan.requires_approval
    rr = execute_plan(plan, res, settings, StubAnalyzer(), tmp_path / "out")
    assert rr.success and rr.verified, rr.message
    assert any(c.name == "host_identity_bound" and c.passed for c in rr.verification.checks)


def test_review3_identity_binding_rules():
    from cleancore.recovery.trusted_rebuild import embedded_identity_binding, normalize_program_name

    assert normalize_program_name("Setup.EXE") == normalize_program_name("setup") == "setup"
    plain = make_pe()  # no version resource
    assert embedded_identity_binding(plain, "invoice.exe", {}) is None
    assert embedded_identity_binding(plain, "invoice.exe", {}, {hashlib.sha256(plain).hexdigest()})


class _EngineAnalyzer(StubAnalyzer):
    def __init__(self, **status: object) -> None:
        super().__init__()
        self.status = status
        self.budget = status.pop("budget_exhausted", None)

    def analyze_bytes(self, data: bytes, name: str) -> AnalysisResult:
        res = super().analyze_bytes(data, name)
        res.engines = [EngineStatus(name="stub", **{"available": True, "ran": True, **self.status})]
        if self.budget:
            res.details["budget_exhausted"] = self.budget
        return res


@pytest.mark.parametrize("status", [
    {"ran": False, "detail": "error: EngineError timeout"},
    {"ran": True, "detail": "error: scan failed"},
    {"available": False, "ran": False},
    {"budget_exhausted": "member scan budget"},
])
def test_review9_detecting_engine_must_complete_recheck(tmp_path, settings, status):
    pdf = make_pdf(javascript="x")
    src = write(tmp_path / "f.pdf", pdf)
    res = AnalysisResult(identity=identity(pdf, "f.pdf", str(src)), findings=[det(pdf, "pdf:JavaScript")])
    rr = execute_plan(plan_recovery(res, settings), res, settings, _EngineAnalyzer(**status), tmp_path / "out")
    assert not rr.success
    assert not (tmp_path / "out" / "f.pdf").exists()
    failed = {c.name for c in rr.verification.checks if not c.passed}
    assert failed & {"detecting_engines_rechecked", "rescan_complete"}


def test_review13_hidden_data_inside_certificate_table():
    import struct

    from cleancore.recovery import strategies
    from cleancore.recovery.models import RecoveryError

    der = bytes([0x30, 0x3E]) + b"\x11" * 62
    # dwLength claims 64 more bytes than the PKCS#7 structure holds: data hidden inside the signed table
    hidden = der + b"HIDDEN-PAYLOAD".ljust(64, b"!")
    data = make_pe(certificate=hidden, after_certificate=SYNTHETIC_MARKER)
    assert strategies.certificate_table_problem(data)
    with pytest.raises(RecoveryError, match="certificate table"):
        strategies.strip_appended_data(data)
    clean = make_pe(certificate=der, after_certificate=SYNTHETIC_MARKER)
    assert strategies.certificate_table_problem(clean) is None
    # non-zero alignment padding
    der_short = bytes([0x30, 0x3B]) + b"\x11" * 59  # 61 bytes -> 3 bytes of alignment padding
    tampered = bytearray(make_pe(certificate=der_short, after_certificate=SYNTHETIC_MARKER))
    layout = strategies.pe_layout(bytes(tampered))
    assert strategies.certificate_table_problem(bytes(tampered)) is None
    length = struct.unpack_from("<I", tampered, layout.security_offset)[0]
    tampered[layout.security_offset + length] = 0x41
    assert strategies.certificate_table_problem(bytes(tampered))


def test_review13_real_signature_table_is_clean():
    from cleancore.recovery import strategies

    assert strategies.certificate_table_problem(_signed_python()) is None


def test_review14_name_only_baseline_requires_confirmation(tmp_path, settings):
    from cleancore.storage.database import Database
    from cleancore.storage.evidence_vault import EvidenceVault

    vault = EvidenceVault(tmp_path / "vault", Database(tmp_path / "db.sqlite3"))
    vault.register(write(tmp_path / "elsewhere" / "report.txt", b"some other report"))
    infected = b"quarterly numbers " + SYNTHETIC_MARKER
    p = write(tmp_path / "in" / "report.txt", infected)
    res = AnalysisResult(identity=identity(infected, "report.txt", str(p)), findings=[det(infected, "file")])
    plan = plan_recovery(res, settings, vault=vault)
    assert plan.strategy == "trusted_restore" and plan.requires_approval
    assert any("file name" in w for w in plan.warnings)


def test_review18_local_header_must_match_central_directory():
    import io
    import struct
    import zipfile

    from cleancore.recovery import strategies
    from cleancore.recovery.models import RecoveryError
    from tests.fixtures.builders import make_zip

    z = make_zip({"a.txt": b"alpha" * 20, "b.txt": b"bravo" * 20})
    assert len(strategies.zip_entries(z)[0]) == 2
    for field_offset, value in ((14, 0xDEADBEEF), (18, 1), (22, 999), (8, 0)):
        bad = bytearray(z)
        if field_offset == 8:
            struct.pack_into("<H", bad, 8, 0)  # local method: stored vs central deflate
        else:
            struct.pack_into("<I", bad, field_offset, value)
        with pytest.raises(RecoveryError, match="local header"):
            strategies.zip_entries(bytes(bad))
    # overlapping entries: two central records pointing at the same local header
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"x")
        zf.writestr("b.txt", b"y")
    raw = bytearray(buf.getvalue())
    second = raw.index(b"PK\x01\x02", raw.index(b"PK\x01\x02") + 4)
    struct.pack_into("<I", raw, second + 42, 0)
    with pytest.raises(RecoveryError):
        strategies.zip_entries(bytes(raw))
