"""DLL side-loading, masquerade signals and correlation.

Synthetic fixtures reproduce the structure of a real side-loading kit (signed host + "libcurl.dll" payload with
curl_* exports, no imports, foreign version identity, 248-byte stub certificate, odd section, inflated .rdata).
They are inert: never executed, contain no code. False-positive tests only READ real signed binaries.
"""

from __future__ import annotations

import glob
import os
import random
import shutil
import struct
import sys
from pathlib import Path

import pytest

from cleancore.core.correlation import DETECTION_TITLE, SUSPICIOUS_TITLE, correlate
from cleancore.core.evidence import Verdict, compute_verdict
from cleancore.core.orchestrator import Analyzer
from cleancore.detection.findings import Finding, Severity, ThreatCategory
from cleancore.inspection import pe_analyzer as pa
from cleancore.inspection.pe_analyzer import PEAnalyzerEngine
from cleancore.inspection.sideload import SideloadEngine, is_system_directory
from cleancore.inspection.signatures import SignatureEngine, verify_file
from tests.fixtures.builders import DATA, TEXT, make_pe
from tests.test_inspection import run_engine

WIN = sys.platform == "win32"
ADATUM = {"OriginalFilename": "tschlp.dll", "InternalName": "tschlp", "CompanyName": "Adatum Software",
          "ProductName": "Thumbnail Provider", "FileDescription": "Thumbnail Provider"}
CURL_EXPORTS = [f"curl_{n}" for n in ("easy_init", "easy_perform", "easy_cleanup", "easy_setopt", "easy_getinfo",
                                      "global_init", "global_cleanup", "slist_append", "slist_free_all", "version")]
STUB_CERT = b"\x30\x82\x00\xec" + b"\x00" * 236  # WIN_CERTIFICATE total 248 bytes, like the real kit
RDATA = 0x40000040  # initialized data, read-only


def _low_entropy_blob(n: int) -> bytes:
    return bytes(0x41 + ((i * 2654435761) >> 7) % 16 for i in range(n))  # ~4 bits/byte, like an encoded blob


def payload_dll(rdata_size: int = 2 * 1024 * 1024) -> bytes:
    sections = [(".text", bytes(range(256)) * 32, TEXT), (".rdata", _low_entropy_blob(rdata_size), RDATA),
                (".data", b"\x00" * 64, DATA), ("trcadvna", b"\x90" * 4096, DATA)]
    return make_pe(sections=sections, dll=True, exports=CURL_EXPORTS, version_info=ADATUM, certificate=STUB_CERT)


def host_exe(imports: dict[str, list[str]] | None = None, version_info: dict[str, str] | None = None) -> bytes:
    return make_pe(imports=imports if imports is not None else {"libcurl.dll": ["curl_easy_init"],
                                                                "kernel32.dll": ["ExitProcess"]},
                   version_info=version_info)


def analyzer(settings) -> Analyzer:
    return Analyzer(settings, engines=[SignatureEngine(settings), PEAnalyzerEngine(settings), SideloadEngine(settings)])


def by_source(result, source: str) -> list[Finding]:
    return [f for f in result.findings if f.source == source]


# ============================================================================ PE signals + correlation
def test_payload_dll_signals_and_correlated_detection(settings):
    findings, ctx, _ = run_engine(PEAnalyzerEngine, payload_dll(), "libcurl.dll", settings)
    pe = ctx.details["pe"]
    assert pe["export_count"] == len(CURL_EXPORTS) and sorted(pe["exports"]) == sorted(CURL_EXPORTS)
    assert pe["imports"] == {} and pe["delay_imports"] == []
    assert set(pe["signals"]) == {pa.SIGNAL_FORGED_SIGNATURE, pa.SIGNAL_ZERO_IMPORT_DLL, pa.SIGNAL_LIBRARY_MIMICRY,
                                  pa.SIGNAL_IDENTITY_MASQUERADE, pa.SIGNAL_NONSTANDARD_SECTION,
                                  pa.SIGNAL_FILE_INFLATION}
    assert pe["signals"][pa.SIGNAL_LIBRARY_MIMICRY]["library"] == "libcurl"
    assert pe["signals"][pa.SIGNAL_NONSTANDARD_SECTION]["sections"] == ["trcadvna"]
    titles = {f.title: f for f in findings}
    forged = titles["Forged or stub Authenticode signature"]
    assert forged.kind == "indicator" and forged.severity == Severity.HIGH
    assert titles["DLL exports functions but imports nothing (resolves APIs dynamically)"].severity == Severity.MEDIUM
    assert titles["File name does not match its version identity"].severity == Severity.LOW
    assert titles["Non-standard section names"].severity == Severity.LOW
    assert titles["File inflation (evades size-limited scanners)"].severity == Severity.LOW
    det = [f for f in findings if f.kind == "detection"]
    assert len(det) == 1 and det[0].title == DETECTION_TITLE and det[0].confidence == 0.75
    assert det[0].severity == Severity.HIGH and len(det[0].evidence["signals"]) == 5
    assert compute_verdict(findings) == Verdict.MALICIOUS
    assert ctx.details["correlation"]["file"]


def test_each_signal_alone_is_only_an_indicator(settings):
    cases = {
        "forged": make_pe(certificate=STUB_CERT),
        "masquerade": make_pe(version_info={"OriginalFilename": "other.exe"}),
        "zero_import": make_pe(sections=[(".text", b"\xc3" * 8192, TEXT)], dll=True, exports=["Foo", "Bar"]),
        "odd_section": make_pe(sections=[(".text", b"\xc3", TEXT), ("trcadvna", b"x" * 64, DATA)]),
    }
    for label, data in cases.items():
        findings, ctx, _ = run_engine(PEAnalyzerEngine, data, "lure.exe" if label != "zero_import" else "a.dll",
                                      settings)
        assert len(ctx.details["pe"]["signals"]) == 1, label
        assert not any(f.kind == "detection" or f.source == "correlation" for f in findings), label
        assert compute_verdict(findings) == Verdict.NO_THREAT_DETECTED, label


def test_two_strong_signals_are_suspicious_not_malicious(settings):
    data = make_pe(version_info={"OriginalFilename": "other.exe"}, certificate=STUB_CERT)
    findings, _, _ = run_engine(PEAnalyzerEngine, data, "lure.exe", settings)
    corr = [f for f in findings if f.source == "correlation"]
    assert len(corr) == 1 and corr[0].kind == "indicator" and corr[0].title == SUSPICIOUS_TITLE
    assert corr[0].evidence["correlated"] is True
    assert compute_verdict(findings) == Verdict.SUSPICIOUS


def test_correlate_is_pure_idempotent_and_groups_embedded(settings):
    findings, _, _ = run_engine(PEAnalyzerEngine, payload_dll(), "libcurl.dll", settings)
    base = [f for f in findings if f.source != "correlation"]
    first = correlate(base)
    assert len(first) == 1 and first[0].kind == "detection"
    assert correlate(base + first) == []  # idempotent
    # the same signals re-labelled from an embedded sub-scan form their own group, never mixed with top level
    embedded = [f.model_copy(update={"location": f"zip:x.dll|{f.location}",
                                     "evidence": {**f.evidence, "embedded_sha256": "e" * 64}}) for f in base]
    out = correlate(embedded)
    assert len(out) == 1 and out[0].location == "zip:x.dll"
    assert correlate(embedded + out) == []
    # one strong signal top-level + others embedded -> nothing at top level
    top_one = [f for f in base if f.evidence.get("signal") == pa.SIGNAL_FORGED_SIGNATURE]
    assert correlate(top_one + embedded + out) == []


def test_single_low_or_medium_indicator_never_suspicious():
    def ind(sev: Severity, **ev) -> Finding:
        return Finding(file_sha256="0" * 64, source="t", category=ThreatCategory.INFORMATION, kind="indicator",
                       severity=sev, confidence=0.5, title="x", description="x", evidence=ev)

    assert compute_verdict([ind(Severity.MEDIUM)]) == Verdict.NO_THREAT_DETECTED
    assert compute_verdict([ind(Severity.LOW), ind(Severity.MEDIUM)]) == Verdict.NO_THREAT_DETECTED
    assert compute_verdict([ind(Severity.HIGH)]) == Verdict.NO_THREAT_DETECTED
    assert compute_verdict([ind(Severity.HIGH, correlated=True)]) == Verdict.SUSPICIOUS
    assert compute_verdict([ind(Severity.MEDIUM, correlated=True)]) == Verdict.NO_THREAT_DETECTED


# ============================================================================ helper units
def _plausible_cert(size: int = 2048) -> bytes:
    inner = pa._OID_SIGNED_DATA + b"\xa0\x82" + struct.pack(">H", size - 24) + b"\x00" * (size - 24)
    seq = b"\x30\x82" + struct.pack(">H", len(inner)) + inner
    return struct.pack("<IHH", 8 + len(seq), 0x0200, 0x0002) + seq


def test_certificate_problem():
    assert pa.certificate_problem(_plausible_cert()) is None
    assert "248 bytes" in pa.certificate_problem(b"\x00" * 248)
    good = bytearray(_plausible_cert())
    good[6] = 1  # certificate type X509
    assert "PKCS_SIGNED_DATA" in pa.certificate_problem(bytes(good))
    bad_oid = bytearray(_plausible_cert())
    bad_oid[8 + 4 + 5] ^= 0xFF
    assert "signedData" in pa.certificate_problem(bytes(bad_oid))
    assert "DER SEQUENCE" in pa.certificate_problem(struct.pack("<IHH", 2048, 0x200, 2) + b"\x31" * 2040)
    assert "length" in pa.certificate_problem(struct.pack("<IHH", 99999, 0x200, 2) + b"\x30" * 2040)
    over = struct.pack("<IHH", 2048, 0x200, 2) + b"\x30\x84\x7f\xff\xff\xff" + b"\x00" * 2034
    assert "exceeds" in pa.certificate_problem(over)
    rng = random.Random(3)
    for _ in range(300):  # hostile input never raises
        pa.certificate_problem(bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 1500))))


def test_identity_mismatch_rules():
    vi = {"OriginalFilename": "py.exe", "InternalName": "Python Launcher"}
    assert pa.identity_mismatch("python.exe", vi) is None  # venv launcher copy
    assert pa.identity_mismatch("pythonw.exe", vi) is None
    assert pa.identity_mismatch("setup (2).exe", {"OriginalFilename": "setup.exe"}) is None
    assert pa.identity_mismatch("LIBCURL-x64.DLL", {"OriginalFilename": "libcurl.dll"}) is None
    assert pa.identity_mismatch("Microsoft.Uev.ModernAppAgent.dll", {"OriginalFilename": "ModernAppAgent.dll"}) is None
    assert pa.identity_mismatch("a.exe", {}) is None
    hit = pa.identity_mismatch("LeagueClient.exe", {"OriginalFilename": "gup.exe", "InternalName": "GUP"})
    assert hit and hit["claimed"]["OriginalFilename"] == "gup.exe"
    assert pa.identity_mismatch("libcurl.dll", ADATUM)


def test_library_mimicry_rules():
    assert pa.library_mimicry(CURL_EXPORTS, ADATUM)["library"] == "libcurl"
    assert pa.library_mimicry(CURL_EXPORTS, {"ProductName": "libcurl shared library"}) is None
    assert pa.library_mimicry(CURL_EXPORTS, {}) is None  # no identity claim
    assert pa.library_mimicry(CURL_EXPORTS[:3], ADATUM) is None  # too few
    mixed = CURL_EXPORTS + [f"own_{i}" for i in range(40)]
    assert pa.library_mimicry(mixed, ADATUM) is None  # not dominated by curl_*
    proxy = ["GetFileVersionInfoW", "GetFileVersionInfoSizeW", "VerQueryValueW", "GetFileVersionInfoA"]
    assert pa.library_mimicry(proxy, ADATUM)["library"] == "version.dll"
    assert pa.library_mimicry(proxy, {"OriginalFilename": "VERSION.DLL"}) is None


def test_zero_import_exclusions():
    code = [{"name": ".text", "executable": True, "raw_size": 8192, "entropy": 6.0}]
    assert pa.zero_import_dll(True, False, 5, 0, code)
    assert not pa.zero_import_dll(True, False, 5, 5, code)  # forwarder-only (api-ms-win-*)
    assert not pa.zero_import_dll(True, True, 5, 0, code)
    assert not pa.zero_import_dll(False, False, 5, 0, code)
    assert not pa.zero_import_dll(True, False, 5, 0, code, subsystem=1)  # native: keyboard layouts, kd_*.dll
    assert not pa.zero_import_dll(True, False, 1, 0, [{**code[0], "raw_size": 512}])  # almost no code


def test_file_inflation_and_sections():
    big = [{"name": ".rdata", "executable": False, "raw_size": 9 * 2**20, "entropy": 4.0}]
    assert pa.file_inflation(big, 10 * 2**20)
    assert pa.file_inflation([{**big[0], "entropy": 7.9}], 10 * 2**20) is None  # compressed: packer checks
    assert pa.file_inflation([{**big[0], "name": ".rsrc"}], 10 * 2**20) is None
    assert pa.file_inflation(big, 100 * 2**20) is None  # one big section in a much bigger program
    assert pa.nonstandard_sections([{"name": n} for n in (".text", "UPX0", "/4", "PAGEwx", ".00cfg", "evil")]) == [
        "evil"]


# ============================================================================ side-loading engine
def test_sideload_dll_with_unsigned_host_import(settings, tmp_path):
    (tmp_path / "host.exe").write_bytes(host_exe())
    (tmp_path / "other.exe").write_bytes(make_pe())
    (tmp_path / "readme.txt").write_text("x")
    dll = tmp_path / "libcurl.dll"
    dll.write_bytes(payload_dll())
    result = analyzer(settings).analyze_path(dll)
    sl = result.details["sideload"]
    assert sl["role"] == "dll" and sl["siblings_examined"] == 2
    assert [h["name"] for h in sl["hosts"]] == ["host.exe"] and sl["hosts"][0]["relation"] == "imports this DLL"
    side = by_source(result, "sideload")
    if WIN:
        assert len(side) == 1 and side[0].kind == "indicator" and side[0].category == ThreatCategory.SIDELOADING
    assert result.verdict == Verdict.MALICIOUS  # by correlation of the DLL's own signals
    assert any(f.title == DETECTION_TITLE for f in result.findings)


def test_sideload_known_host_by_version_identity(settings, tmp_path):
    # renamed WinGup-like host that does not import libcurl.dll statically
    (tmp_path / "LeagueClient.exe").write_bytes(host_exe(imports={"kernel32.dll": ["ExitProcess"]},
                                                         version_info={"OriginalFilename": "gup.exe"}))
    dll = tmp_path / "libcurl.dll"
    dll.write_bytes(payload_dll())
    result = analyzer(settings).analyze_path(dll)
    hosts = result.details["sideload"]["hosts"]
    assert hosts and hosts[0]["relation"] == "known side-loading host for this DLL name"


def _python_dll_name() -> str:
    return f"python{sys.version_info.major}{sys.version_info.minor}.dll"


def _signed_python(tmp_path: Path, name: str) -> Path:
    base = Path(sys._base_executable)
    if not WIN or not base.is_file() or verify_file(base).status != "valid":
        pytest.skip("needs an Authenticode-valid python.exe on Windows")
    host = tmp_path / name
    shutil.copyfile(base, host)
    return host


def test_sideload_detection_next_to_validly_signed_host(settings, tmp_path):
    host = _signed_python(tmp_path, "LeagueClient.exe")
    dll = tmp_path / _python_dll_name()
    dll.write_bytes(payload_dll())
    result = analyzer(settings).analyze_path(dll)
    det = [f for f in by_source(result, "sideload") if f.kind == "detection"]
    assert len(det) == 1
    d = det[0]
    assert d.severity == Severity.HIGH and d.confidence == 0.8 and d.category == ThreatCategory.SIDELOADING
    assert d.title == f"DLL side-loading payload next to signed host {host.name}"
    assert d.evidence["host"]["signature"] == "valid" and d.evidence["host"]["relation"] == "imports this DLL"
    assert "forged/stub signature" in d.evidence["reasons"]
    assert result.verdict == Verdict.MALICIOUS


def test_exe_flags_suspicious_sibling_dll_and_rename(settings, tmp_path):
    host = _signed_python(tmp_path, "LeagueClient.exe")
    (tmp_path / _python_dll_name()).write_bytes(payload_dll())
    result = analyzer(settings).analyze_path(host)
    side = {f.title: f for f in by_source(result, "sideload")}
    load = side[f"Loads a suspicious side-loaded DLL: {_python_dll_name()}"]
    assert load.kind == "indicator" and load.severity == Severity.HIGH and load.evidence["correlated"] is True
    assert "likely a legitimate signed host" in load.recommended_action
    renamed = side["Renamed signed program (common side-loading lure)"]
    assert renamed.kind == "indicator" and renamed.severity == Severity.MEDIUM
    assert not result.detections
    assert result.verdict == Verdict.SUSPICIOUS
    checked = result.details["sideload"]["imported_siblings"]
    assert [c["name"] for c in checked] == [_python_dll_name()] and checked[0]["suspicious"]


def test_exe_with_genuine_sibling_dll_is_clean(settings, tmp_path):
    host = _signed_python(tmp_path, "python.exe")
    real = Path(sys._base_executable).parent / _python_dll_name()
    if not real.is_file():
        pytest.skip("python DLL not found next to the base interpreter")
    shutil.copyfile(real, tmp_path / real.name)
    result = analyzer(settings).analyze_path(host)
    assert result.verdict == Verdict.NO_THREAT_DETECTED
    assert by_source(result, "sideload") == [] and by_source(result, "correlation") == []
    assert result.details["sideload"]["imported_siblings"][0]["suspicious"] is False


def test_sideload_bounds_and_applicability(settings, tmp_path):
    engine = SideloadEngine(settings)
    _, ctx, _ = run_engine(PEAnalyzerEngine, payload_dll(4096), "libcurl.dll", settings)
    assert not engine.applies(ctx)  # in-memory: no original folder
    for i in range(260):
        (tmp_path / f"h{i:03}.exe").write_bytes(host_exe())
    dll = tmp_path / "libcurl.dll"
    dll.write_bytes(payload_dll(4096))
    result = analyzer(settings).analyze_path(dll)
    sl = result.details["sideload"]
    assert sl["truncated"] is True and sl["siblings_examined"] <= 200


@pytest.mark.skipif(not WIN, reason="Windows system directory")
def test_system_directory_is_not_sideloading(settings):
    sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    assert is_system_directory(sysdir) and is_system_directory(sysdir / "drivers")
    target = sysdir / "version.dll"
    if not target.is_file():
        pytest.skip("version.dll not present")
    result = analyzer(settings).analyze_path(target)
    assert result.details["sideload"]["skipped"]
    assert result.verdict == Verdict.NO_THREAT_DETECTED


def test_sideload_survives_hostile_siblings(settings, tmp_path):
    rng = random.Random(11)
    for i in range(20):
        blob = bytearray(host_exe())
        for _ in range(30):
            blob[rng.randrange(len(blob))] = rng.getrandbits(8)
        (tmp_path / f"f{i}.exe").write_bytes(bytes(blob))
    (tmp_path / "trunc.exe").write_bytes(host_exe()[:300])
    (tmp_path / "notpe.exe").write_bytes(b"hello")
    dll = tmp_path / "libcurl.dll"
    dll.write_bytes(payload_dll(4096))
    result = analyzer(settings).analyze_path(dll)
    assert result.details["sideload"]["siblings_examined"] >= 1
    assert all(e.ran for e in result.engines if e.name == "sideload")


# ============================================================================ false positives on real software
VENV = Path(sys.prefix)
BASE = Path(sys.base_prefix)
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def _real_samples() -> list[Path]:
    picks = [VENV / "Scripts" / "python.exe", VENV / "Scripts" / "pythonw.exe", BASE / "python.exe",
             BASE / "pythonw.exe", BASE / _python_dll_name(), BASE / "python3.dll", BASE / "vcruntime140.dll",
             SYSTEM32 / "notepad.exe", SYSTEM32 / "version.dll", SYSTEM32 / "kernel32.dll",
             SYSTEM32 / "dbghelp.dll", SYSTEM32 / "winhttp.dll", SYSTEM32 / "uxtheme.dll", SYSTEM32 / "cmd.exe"]
    site = VENV / "Lib" / "site-packages"
    for pattern in ("PySide6/Qt6Core.dll", "PySide6/Qt6Gui.dll", "PySide6/Qt6Widgets.dll", "PySide6/QtCore.pyd",
                    "PySide6/*.exe", "shiboken6/*.dll", "lief/*.pyd", "yara_x/*.pyd", "pydantic_core/*.pyd"):
        picks += sorted(Path(p) for p in glob.glob(str(site / pattern)))[:3]
    return [p for p in picks if p.is_file() and p.stat().st_size < 200 * 1024 * 1024]


def _assert_clean(result, path: Path) -> None:
    bad = [f.title for f in result.findings if f.source in ("sideload", "correlation") or f.kind == "detection"]
    assert result.verdict == Verdict.NO_THREAT_DETECTED and not bad, f"{path}: {result.verdict} {bad}"


@pytest.mark.skipif(not WIN, reason="real Windows binaries")
def test_real_signed_software_stays_clean(settings):
    samples = _real_samples()
    if len(samples) < 5:
        pytest.skip("not enough real binaries found")
    an = analyzer(settings)
    for p in samples:
        _assert_clean(an.analyze_path(p), p)


@pytest.mark.skipif(not WIN, reason="real Windows binaries")
def test_random_real_binaries_sample_stays_clean(settings):
    rng = random.Random(20261204)
    pool: list[Path] = []
    for pattern, n in ((str(SYSTEM32 / "*.dll"), 60), (str(SYSTEM32 / "*.exe"), 30),
                       (str(VENV / "Lib" / "site-packages" / "**" / "*.dll"), 25),
                       (str(VENV / "Lib" / "site-packages" / "**" / "*.pyd"), 25)):
        found = sorted(glob.glob(pattern, recursive=True))
        rng.shuffle(found)
        pool += [Path(p) for p in found[:n]]
    pool = [p for p in pool if p.is_file() and p.stat().st_size < 64 * 1024 * 1024]
    if len(pool) < 20:
        pytest.skip("not enough real binaries found")
    an = analyzer(settings)
    for p in pool:
        try:
            result = an.analyze_path(p)
        except (PermissionError, OSError):
            continue
        _assert_clean(result, p)
