"""Unit tests for the inspection engines. All inputs are synthetic and inert."""

from __future__ import annotations

import base64
import io
import os
import random
import struct
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

from cleancore.core.engine import ScanContext
from cleancore.core.evidence import FileIdentity, FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory
from cleancore.inspection.archive_analyzer import ArchiveEngine, deceptive_name, is_unsafe_path
from cleancore.inspection.document_analyzer import (
    DocumentEngine,
    VBAFormatError,
    analyze_macro,
    count_pdf_names,
    decompress_vba,
    extract_vba,
)
from cleancore.inspection.hashing import hash_bytes
from cleancore.inspection.identification import identify
from cleancore.inspection.pe_analyzer import PEAnalyzerEngine, find_embedded_pes, match_api_groups
from cleancore.inspection.signatures import SignatureEngine, verify_bytes, verify_file
from cleancore.inspection.strings import StringsEngine, extract_iocs, extract_strings
from tests.fixtures.builders import DATA, SYNTHETIC_MARKER, TEXT, make_pdf, make_pe, make_zip
from tests.fixtures.doc_builders import build_vba_project, compress_vba, make_docx

MALICIOUS_MACRO = (
    'Attribute VB_Name = "Module1"\r\n'
    "Sub AutoOpen()\r\n"
    '    Set sh = CreateObject("WScript.Shell")\r\n'
    '    sh.Run "powershell -nop -w hidden -c echo harmless-test"\r\n'
    "End Sub\r\n"
)
BENIGN_MACRO = 'Attribute VB_Name = "Module2"\r\nSub FormatTable()\r\n    Selection.Font.Bold = True\r\nEnd Sub\r\n'


class Recorder:
    """Stand-in for ctx.scan_embedded: records calls; returns a fake detection when the marker is present."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes]] = []

    def __call__(self, label: str, blob: bytes) -> list[Finding]:
        self.calls.append((label, blob))
        if SYNTHETIC_MARKER in blob:
            return [Finding(file_sha256="x" * 64, source="test", category=ThreatCategory.TEST_SIGNATURE,
                            kind="detection", severity=Severity.HIGH, confidence=1.0, title="marker",
                            description="synthetic marker", location=label)]
        return []

    @property
    def labels(self) -> list[str]:
        return [c[0] for c in self.calls]


def make_ctx(data: bytes, name: str, settings, path: Path | None = None) -> tuple[ScanContext, Recorder]:
    h = hash_bytes(data)
    ftype, desc = identify(data, name)
    identity = FileIdentity(path=str(path or f"<memory>/{name}"), name=name, size=len(data), sha256=h["sha256"],
                            sha512=h["sha512"], sha1=h["sha1"], file_type=ftype, description=desc,
                            extension=Path(name).suffix.lower())
    rec = Recorder()
    return ScanContext(data=data, identity=identity, settings=settings, path=path, scan_embedded=rec), rec


def run_engine(engine_cls, data: bytes, name: str, settings, path: Path | None = None):
    ctx, rec = make_ctx(data, name, settings, path)
    engine = engine_cls(settings)
    assert engine.applies(ctx)
    return engine.run(ctx), ctx, rec


# ============================================================================ identification
@pytest.mark.parametrize(
    ("data", "name", "expected"),
    [
        (make_pe(), "a.exe", FileType.PE),
        (make_pe(dll=True), "a.dll", FileType.PE),
        (b"\x7fELF\x02\x01\x01" + b"\x00" * 60, "x", FileType.ELF),
        (b"\xcf\xfa\xed\xfe" + b"\x00" * 60, "x", FileType.MACHO),
        (make_zip({"a.txt": b"hello"}), "a.zip", FileType.ZIP),
        (make_docx(), "a.docx", FileType.OOXML),
        (build_vba_project({"M": "Sub X()\r\nEnd Sub\r\n"}), "a.doc", FileType.OLE),
        (make_pdf(), "a.pdf", FileType.PDF),
        (b"Write-Host hi", "a.ps1", FileType.SCRIPT),
        (b"@echo off", "a.BAT", FileType.SCRIPT),
        (b"WScript.Echo 1", "a.vbs", FileType.SCRIPT),
        (b"#!/bin/sh\necho hi\n", "noext", FileType.SCRIPT),
        (b"just some plain text\n", "readme", FileType.TEXT),
        (bytes(range(256)) * 4, "blob.bin", FileType.UNKNOWN),
        (b"", "empty", FileType.UNKNOWN),
        (make_pe(), "disguised.pdf", FileType.PE),
    ],
)
def test_identify(data, name, expected):
    ftype, desc = identify(data, name)
    assert ftype == expected
    assert isinstance(desc, str) and desc


def test_identify_pe_description_and_dll():
    assert "DLL" in identify(make_pe(dll=True), "x.dll")[1]
    assert "PE32" in identify(make_pe(), "x.exe")[1]


@pytest.mark.parametrize("data", [b"MZ", b"MZ" + b"\xff" * 100, b"PK\x03\x04garbage", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
                                  b"\xca\xfe\xba\xbe", b"%PDF-", b"\x00" * 10, b"\xff\xfe"])
def test_identify_never_raises_on_garbage(data):
    ftype, _ = identify(data, "x")
    assert isinstance(ftype, FileType)


def test_identify_fuzz():
    rnd = random.Random(1234)
    for _ in range(300):
        blob = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 300)))
        prefix = rnd.choice([b"", b"MZ", b"PK\x03\x04", b"%PDF-", b"\x7fELF"])
        identify(prefix + blob, rnd.choice(["a", "a.js", "a.exe", ""]))


# ============================================================================ signatures
def test_verify_file_signed_python(tmp_path):
    exe = Path(sys._base_executable)
    info = verify_file(exe)
    if info.status != "valid":
        pytest.skip(f"python.exe is not Authenticode-valid on this machine: {info}")
    assert info.present and info.code == 0
    # verify_bytes must work on the same content (used by the recovery module)
    assert verify_bytes(exe.read_bytes()).status == "valid"


@pytest.mark.skipif(sys.platform != "win32", reason="WinVerifyTrust is Windows-only")
def test_verify_unsigned_and_invalid(tmp_path):
    unsigned = verify_bytes(make_pe())
    assert unsigned.status == "unsigned" and not unsigned.present
    invalid = verify_bytes(make_pe(certificate=b"\x30\x82\x01\x00" + b"\x00" * 252))
    assert invalid.present and invalid.status == "invalid"
    text = tmp_path / "a.txt"
    text.write_text("hello")
    assert verify_file(text).status == "unsigned"


@pytest.mark.skipif(sys.platform != "win32", reason="WinVerifyTrust is Windows-only")
def test_signature_engine_findings(settings, tmp_path):
    p = tmp_path / "u.exe"
    p.write_bytes(make_pe())
    findings, ctx, _ = run_engine(SignatureEngine, p.read_bytes(), "u.exe", settings, path=p)
    assert ctx.details["signature"]["status"] == "unsigned"
    assert set(ctx.details["signature"]) == {"present", "status", "code", "message"}
    assert [f.kind for f in findings] == ["indicator"] and findings[0].severity == Severity.LOW

    findings, ctx, _ = run_engine(SignatureEngine, make_pe(certificate=b"\x30" * 64), "bad.exe", settings)
    assert ctx.details["signature"]["status"] == "invalid"
    assert findings[0].kind == "indicator" and findings[0].severity == Severity.MEDIUM


# ============================================================================ PE analyzer
PE_KEYS = {"machine", "is_64", "is_dll", "timestamp", "entry_point_rva", "entry_section", "sections", "imports",
           "overlay_offset", "overlay_size", "security_dir", "signed_end", "appended_after_signature",
           "embedded_pe", "version_info", "exports", "export_count", "delay_imports", "signals"}
SECTION_KEYS = {"name", "virtual_address", "virtual_size", "raw_offset", "raw_size", "entropy", "executable",
                "writable"}


def test_pe_details_schema(settings):
    findings, ctx, _ = run_engine(PEAnalyzerEngine, make_pe(), "a.exe", settings)
    pe = ctx.details["pe"]
    assert set(pe) == PE_KEYS
    assert pe["machine"] == "x86" and pe["is_64"] is False and pe["is_dll"] is False
    assert [s["name"] for s in pe["sections"]] == [".text", ".data"]
    assert all(set(s) == SECTION_KEYS for s in pe["sections"])
    assert pe["sections"][0]["executable"] and not pe["sections"][0]["writable"]
    assert pe["entry_section"] == ".text"
    assert pe["overlay_offset"] is None and pe["overlay_size"] == 0
    assert pe["security_dir"] is None and pe["signed_end"] is None and pe["appended_after_signature"] is None
    assert pe["embedded_pe"] == []
    assert not any(f.kind == "detection" for f in findings)


def test_pe_overlay_and_embedded_pe(settings):
    inner = make_pe(sections=[(".text", b"\xc3" + SYNTHETIC_MARKER, TEXT)])
    host = make_pe(overlay=b"\x00" * 32 + inner)
    findings, ctx, rec = run_engine(PEAnalyzerEngine, host, "dropper.exe", settings)
    pe = ctx.details["pe"]
    image_end = len(make_pe())
    assert pe["overlay_offset"] == image_end and pe["overlay_size"] == 32 + len(inner)
    assert pe["embedded_pe"] == [{"offset": image_end + 32, "size": len(inner), "valid": True}]
    label = f"embedded_pe@{image_end + 32}"
    assert rec.labels == [label] and rec.calls[0][1] == inner
    assert any(f.location == label and f.kind == "indicator" for f in findings)
    assert any(f.location == label and f.kind == "detection" for f in findings)  # from the recursive scan


def test_pe_appended_after_signature(settings):
    payload = b"APPENDED" + SYNTHETIC_MARKER
    data = make_pe(certificate=b"\x30" * 64, after_certificate=payload)
    findings, ctx, rec = run_engine(PEAnalyzerEngine, data, "signed.exe", settings)
    pe = ctx.details["pe"]
    assert pe["security_dir"] is not None
    assert pe["signed_end"] == pe["security_dir"]["offset"] + pe["security_dir"]["size"]
    assert pe["signed_end"] == len(data) - len(payload)
    assert pe["appended_after_signature"] == {"offset": pe["signed_end"], "size": len(payload), "all_zero": False}
    assert rec.calls == [("appended_after_signature", payload)]
    ind = [f for f in findings if f.location == "appended_after_signature" and f.kind == "indicator"]
    assert ind and ind[0].severity == Severity.MEDIUM


def test_pe_signature_padding_is_not_appended_data(settings):
    data = make_pe(certificate=b"\x30" * 61, after_certificate=b"\x00" * 7)
    _, ctx, rec = run_engine(PEAnalyzerEngine, data, "signed.exe", settings)
    assert ctx.details["pe"]["appended_after_signature"] is None
    assert rec.calls == []
    data = make_pe(certificate=b"\x30" * 64, after_certificate=b"\x00" * 64)
    findings, ctx, _ = run_engine(PEAnalyzerEngine, data, "signed.exe", settings)
    assert ctx.details["pe"]["appended_after_signature"]["all_zero"] is True
    assert all(f.kind != "indicator" for f in findings if f.location == "appended_after_signature")


def test_pe_packer_and_entropy_are_indicators(settings):
    rnd = random.Random(7)
    packed = bytes(rnd.getrandbits(8) for _ in range(8192))
    data = make_pe(sections=[("UPX0", b"", TEXT | 0x80000000), ("UPX1", packed, TEXT | 0x80000000),
                             (".rsrc", b"r" * 16, DATA)])
    findings, ctx, _ = run_engine(PEAnalyzerEngine, data, "p.exe", settings)
    cats = {(f.category, f.kind) for f in findings}
    assert (ThreatCategory.PACKER, "indicator") in cats
    assert ctx.details["pe"]["sections"][1]["entropy"] > 7.5
    data = make_pe(sections=[(".text", packed, TEXT)])
    findings, _, _ = run_engine(PEAnalyzerEngine, data, "e.exe", settings)
    assert any(f.category == ThreatCategory.OBFUSCATION and f.kind == "indicator" for f in findings)
    assert not any(f.kind == "detection" for f in findings)


def test_pe_entry_point_in_last_writable_section(settings):
    data = bytearray(make_pe(sections=[(".text", b"\xc3" * 16, TEXT), (".evil", b"\x90" * 16, TEXT | 0x80000000)]))
    struct.pack_into("<I", data, 0x40 + 4 + 20 + 16, 0x2000)  # AddressOfEntryPoint -> second section
    findings, ctx, _ = run_engine(PEAnalyzerEngine, bytes(data), "inf.exe", settings)
    assert ctx.details["pe"]["entry_section"] == ".evil"
    assert any(f.category == ThreatCategory.FILE_INFECTOR and f.kind == "indicator" for f in findings)


def test_pe_entry_point_in_data_section(settings):
    data = make_pe(sections=[(".data", b"x" * 16, DATA), (".text", b"\xc3", TEXT)])
    findings, _, _ = run_engine(PEAnalyzerEngine, data, "x.exe", settings)
    assert any("non-executable" in f.title for f in findings)


@pytest.mark.parametrize("cut", [2, 0x40, 0x80, 0x100, 0x1F0])
def test_pe_truncated_never_crashes(settings, cut):
    data = make_pe()[:cut]
    ctx, _ = make_ctx(data, "t.exe", settings)
    findings = PEAnalyzerEngine(settings).run(ctx)
    assert all(f.kind != "detection" for f in findings)
    if "pe" not in ctx.details:
        assert any(f.category == ThreatCategory.MALFORMED for f in findings)


def test_pe_fuzz_mutations_never_crash(settings):
    base = make_pe(overlay=make_pe(), certificate=b"\x30" * 40, after_certificate=b"tail")
    rnd = random.Random(99)
    engine = PEAnalyzerEngine(settings)
    for _ in range(150):
        m = bytearray(base)
        for _ in range(rnd.randint(1, 20)):
            m[rnd.randrange(2, 0x200)] = rnd.getrandbits(8)
        ctx, _ = make_ctx(bytes(m), "f.exe", settings)
        engine.run(ctx)


def test_api_groups():
    imports = {"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent"],
               "urlmon.dll": ["URLDownloadToFileW"], "shell32.dll": ["ShellExecuteA"]}
    hits = match_api_groups(imports)
    assert set(hits) == {"process_injection", "download_execute"}
    assert "anti_debug" not in match_api_groups({"kernel32.dll": ["IsDebuggerPresent"]})


def test_find_embedded_pes_ignores_plain_mz():
    data = b"MZ junk " * 100 + make_pe()
    found = find_embedded_pes(data, 0)
    assert [e["offset"] for e in found] == [800]


# ============================================================================ archives
def test_archive_members_and_recursion(settings):
    inner = make_pe()
    data = make_zip({"docs/readme.txt": b"hello there", "bin/tool.exe": inner, "dir/": b""})
    findings, ctx, rec = run_engine(ArchiveEngine, data, "a.zip", settings)
    arc = ctx.details["archive"]
    assert arc["bomb"] is False and arc["truncated"] is False
    by_name = {m["name"]: m for m in arc["members"]}
    assert by_name["bin/tool.exe"]["file_type"] == "pe"
    assert by_name["bin/tool.exe"]["sha256"] == hash_bytes(inner)["sha256"]
    for m in arc["members"]:
        assert {"name", "size", "compressed_size", "is_dir", "file_type", "sha256", "unsafe_path"} <= set(m)
    assert sorted(rec.labels) == ["zip:bin/tool.exe", "zip:docs/readme.txt"]
    assert findings == []


def test_archive_traversal_and_double_extension(settings):
    data = make_zip({"../../evil.txt": b"x", "/etc/abs": b"y", "C:/win.txt": b"z", "invoice.pdf.exe": b"MZ"})
    findings, ctx, _ = run_engine(ArchiveEngine, data, "a.zip", settings)
    unsafe = {m["name"] for m in ctx.details["archive"]["members"] if m["unsafe_path"]}
    assert {"../../evil.txt", "C:/win.txt"} <= unsafe
    locs = {f.location for f in findings if f.category == ThreatCategory.ARCHIVE_ABUSE}
    assert "zip:../../evil.txt" in locs and "zip:invoice.pdf.exe" in locs
    assert all(f.kind != "detection" for f in findings)


def test_path_helpers():
    assert is_unsafe_path("..\\x") and is_unsafe_path("\\\\server\\share") and is_unsafe_path("D:x")
    assert not is_unsafe_path("a/b..c/d.txt")
    assert deceptive_name("photo.jpg.scr")
    assert deceptive_name("report\u202etxt.exe")
    assert deceptive_name("setup.exe") is None and deceptive_name("archive.tar.gz") is None


def test_archive_zip_bomb_ratio(settings):
    data = make_zip({"bomb.bin": b"\x00" * (8 * 1024 * 1024), "ok.txt": b"fine"})
    findings, ctx, rec = run_engine(ArchiveEngine, data, "b.zip", settings)
    assert ctx.details["archive"]["bomb"] is True
    assert "zip:bomb.bin" not in rec.labels and "zip:ok.txt" in rec.labels
    assert any(f.category == ThreatCategory.ARCHIVE_ABUSE and "bomb" in f.title.lower() for f in findings)


def test_archive_encrypted_member(settings):
    data = bytearray(make_zip({"secret.txt": b"hidden"}))
    cd = data.find(b"PK\x01\x02")
    struct.pack_into("<H", data, cd + 8, struct.unpack_from("<H", data, cd + 8)[0] | 1)
    findings, ctx, rec = run_engine(ArchiveEngine, bytes(data), "e.zip", settings)
    assert ctx.details["archive"]["members"][0]["encrypted"] is True
    assert rec.calls == [] and any("Encrypted" in f.title for f in findings)


def test_archive_corrupt(settings):
    ctx, _ = make_ctx(b"PK\x03\x04" + b"\x01" * 200, "c.zip", settings)
    findings = ArchiveEngine(settings).run(ctx)
    assert findings and findings[0].category == ThreatCategory.MALFORMED and findings[0].kind == "info"


# ============================================================================ strings
def test_extract_strings_ascii_and_utf16():
    data = b"\x00\x01hello world\x00\x02" + "wide string here".encode("utf-16-le") + b"\x00abc\x00"
    s = extract_strings(data)
    assert "hello world" in s and "wide string here" in s and "abc" not in s
    assert len(extract_strings(b"abcdefgh\x00" * 100, limit=10)) == 10


def test_iocs():
    iocs = extract_iocs([
        "GET http://evil.example.com/payload.bin now",
        "connect 203.0.113.7:443 and 999.1.1.1",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\x",
        r"drop to C:\Users\Public\a.exe or %APPDATA%\b.dll",
        "kernel32.dll c2.badhost.ru",
    ])
    assert iocs["urls"] == ["http://evil.example.com/payload.bin"]
    assert iocs["ips"] == ["203.0.113.7"]
    assert "c2.badhost.ru" in iocs["domains"] and "evil.example.com" in iocs["domains"]
    assert not any("kernel32" in d for d in iocs["domains"])
    assert iocs["registry"] and iocs["paths"] == [r"C:\Users\Public\a.exe", r"%APPDATA%\b.dll"]


def test_strings_engine_base64_and_xor(settings):
    ps = base64.b64encode("powershell -nop IEX (New-Object Net.WebClient).DownloadString('x')".encode("utf-16-le"))
    pe_b64 = base64.b64encode(make_pe())
    xored = bytes(b ^ 0x5A for b in b"http://hidden.example.net/x")
    data = b"junk " + ps + b" more " + pe_b64 + b" pad " + xored + b" visit https://example.org/a "
    findings, ctx, rec = run_engine(StringsEngine, data, "blob.txt", settings)
    st = ctx.details["strings"]
    assert set(st) == {"count", "iocs", "decoded", "sample"}
    assert set(st["iocs"]) == {"urls", "ips", "domains", "registry", "paths"}
    kinds = {d["kind"] for d in st["decoded"]}
    assert {"pe", "text-utf16"} <= kinds
    assert any(d.get("method") == "xor" and d["key"] == 0x5A for d in st["decoded"])
    titles = {f.title for f in findings}
    assert "Base64-encoded executable" in titles and "XOR-obfuscated strings" in titles
    assert all(f.kind in ("indicator", "info") for f in findings)
    assert any(lbl.startswith("base64@") for lbl in rec.labels)


def test_strings_engine_plain_pe_no_false_xor(settings):
    findings, _, _ = run_engine(StringsEngine, make_pe(), "a.exe", settings)
    assert not any(f.category == ThreatCategory.OBFUSCATION for f in findings)


# ============================================================================ documents: VBA
def test_ovba_spec_examples():
    # MS-OVBA 3.2.1 (no compression) and 3.2.2 (normal compression) worked examples
    assert decompress_vba(bytes.fromhex(
        "01 19 B0 00 61 62 63 64 65 66 67 68 00 69 6A 6B 6C 6D 6E 6F 70 00 71 72 73 74 75 76 2E"
    )) == b"abcdefghijklmnopqrstuv."
    assert decompress_vba(bytes.fromhex(
        "01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30 6D 6E 6F 70 06"
        " 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C"
    )) == b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"


def test_ovba_roundtrip_and_garbage():
    text = os.urandom(10000)
    assert decompress_vba(compress_vba(text)) == text
    with pytest.raises(VBAFormatError):
        decompress_vba(b"\x02abc")
    rnd = random.Random(5)
    for _ in range(300):
        blob = b"\x01" + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 200)))
        try:
            decompress_vba(blob)
        except VBAFormatError:
            pass


def test_extract_vba_modules():
    projects = extract_vba(build_vba_project({"Module1": MALICIOUS_MACRO, "Module2": BENIGN_MACRO}))
    assert len(projects) == 1 and projects[0].error is None
    mods = {m.name: m.source for m in projects[0].modules}
    assert mods == {"Module1": MALICIOUS_MACRO, "Module2": BENIGN_MACRO}


def test_analyze_macro():
    autoexec, labels, strong = analyze_macro(MALICIOUS_MACRO)
    assert autoexec == ["AutoOpen"] and strong
    assert {"CreateObject", "WScript.Shell", "Run", "powershell"} <= set(labels)
    assert analyze_macro(BENIGN_MACRO) == ([], [], False)
    chr_chain = "Sub Document_Open()\r\nx = " + " & ".join(f"Chr({i})" for i in range(65, 80)) + "\r\nEnd Sub"
    assert analyze_macro(chr_chain)[1] == ["Chr() chains"]


def test_docm_malicious_macro_is_detection(settings):
    data = make_docx(vba_modules={"Module1": MALICIOUS_MACRO, "Module2": BENIGN_MACRO})
    findings, ctx, rec = run_engine(DocumentEngine, data, "invoice.docm", settings)
    doc = ctx.details["document"]
    assert doc["kind"] == "ooxml" and doc["has_macros"] and doc["vba_parts"] == ["word/vbaProject.bin"]
    assert {m["name"] for m in doc["macro_modules"]} == {"Module1", "Module2"}
    det = [f for f in findings if f.kind == "detection"]
    assert len(det) == 1 and det[0].location == "ooxml:vba:Module1"
    assert det[0].severity == Severity.HIGH and det[0].confidence == pytest.approx(0.8)
    assert det[0].category == ThreatCategory.MACRO
    assert sorted(rec.labels) == ["ooxml:vba:Module1", "ooxml:vba:Module2"]
    assert rec.calls[0][1].startswith(b"Attribute VB_Name")


def test_docm_benign_macro_is_indicator(settings):
    findings, _, _ = run_engine(DocumentEngine, make_docx(vba_modules={"Module2": BENIGN_MACRO}), "a.docm",
                                  settings)
    assert [(f.kind, f.location, f.severity) for f in findings] == [("indicator", "ooxml:vba", Severity.MEDIUM)]


def test_docx_external_template_and_activex(settings):
    data = make_docx(external_template="http://203.0.113.9/template.dotm", activex=True)
    findings, ctx, _ = run_engine(DocumentEngine, data, "a.docx", settings)
    doc = ctx.details["document"]
    assert doc["has_macros"] is False
    assert doc["external_relationships"] == [{"part": "word/_rels/settings.xml.rels",
                                              "target": "http://203.0.113.9/template.dotm",
                                              "type": "attachedTemplate"}]
    det = [f for f in findings if f.kind == "detection"]
    assert len(det) == 1 and det[0].location == "ooxml:external_rel" and det[0].severity == Severity.HIGH
    assert any(f.location == "ooxml:activex" and f.kind == "indicator" for f in findings)


def test_clean_docx_has_no_findings(settings):
    findings, ctx, _ = run_engine(DocumentEngine, make_docx(), "a.docx", settings)
    assert findings == [] and ctx.details["document"]["has_macros"] is False


def test_legacy_ole_macros(settings):
    findings, ctx, _ = run_engine(DocumentEngine, build_vba_project({"Module1": MALICIOUS_MACRO}), "a.doc",
                                    settings)
    assert ctx.details["document"]["kind"] == "ole" and ctx.details["document"]["has_macros"]
    assert any(f.kind == "detection" and f.location == "ole:vba:Module1" for f in findings)
    findings, _, _ = run_engine(DocumentEngine, build_vba_project({"Module2": BENIGN_MACRO}), "b.xls", settings)
    assert [f.kind for f in findings] == ["indicator"]


def test_corrupt_ooxml_and_ole_do_not_crash(settings):
    good = make_docx(vba_modules={"Module1": MALICIOUS_MACRO})
    zf = zipfile.ZipFile(io.BytesIO(good))
    vba = bytearray(zf.read("word/vbaProject.bin"))
    rnd = random.Random(3)
    engine = DocumentEngine(settings)
    for _ in range(60):
        m = bytearray(vba)
        for _ in range(rnd.randint(1, 30)):
            m[rnd.randrange(len(m))] = rnd.getrandbits(8)
        ctx, _ = make_ctx(bytes(m), "x.doc", settings)
        if engine.applies(ctx):
            engine.run(ctx)
    ctx, _ = make_ctx(good[: len(good) // 2], "x.docm", settings)
    if engine.applies(ctx):
        engine.run(ctx)


# ============================================================================ documents: PDF
def test_pdf_openaction_javascript_detection(settings):
    findings, ctx, _ = run_engine(DocumentEngine, make_pdf(javascript="app.alert('test')"), "a.pdf", settings)
    kw = ctx.details["document"]["keywords"]
    assert ctx.details["document"]["kind"] == "pdf"
    assert kw["JavaScript"] == 1 and kw["JS"] == 1 and kw["OpenAction"] == 1
    det = [f for f in findings if f.kind == "detection"]
    assert len(det) == 1 and det[0].location == "pdf" and det[0].confidence == pytest.approx(0.75)
    assert det[0].category == ThreatCategory.EXPLOIT_DOCUMENT


def test_pdf_clean(settings):
    findings, ctx, _ = run_engine(DocumentEngine, make_pdf(), "a.pdf", settings)
    assert findings == []
    assert set(ctx.details["document"]["keywords"]) >= {"JavaScript", "JS", "OpenAction", "AA", "Launch",
                                                       "EmbeddedFile", "RichMedia", "XFA", "AcroForm"}


def test_pdf_hex_escaped_names(settings):
    counts, escaped = count_pdf_names(b"<< /Open#41ction 4 0 R /S /J#61vaScript /J#53 (x) >>")
    assert counts["OpenAction"] == 1 and counts["JavaScript"] == 1 and counts["JS"] == 1 and escaped == 3
    data = make_pdf().replace(b"/Type /Catalog", b"/Type /Catalog /AA << /O << /S /Launch /F (cmd) >> >>")
    findings, _, _ = run_engine(DocumentEngine, data, "l.pdf", settings)
    assert any(f.kind == "detection" and "launch" in f.title.lower() for f in findings)


def test_pdf_names_inside_compressed_stream(settings):
    hidden = zlib.compress(b"<< /OpenAction << /S /JavaScript /JS (x) >> >>")
    data = make_pdf() + b"9 0 obj\n<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(hidden) + hidden + \
        b"\nendstream\nendobj\n"
    findings, ctx, _ = run_engine(DocumentEngine, data, "h.pdf", settings)
    assert ctx.details["document"]["keywords"]["JS"] == 1
    assert any(f.kind == "detection" for f in findings)


def test_pdf_embedded_file_indicator(settings):
    data = make_pdf().replace(b"/Type /Pages", b"/Type /Pages /EmbeddedFile 5 0 R")
    findings, _, _ = run_engine(DocumentEngine, data, "e.pdf", settings)
    assert [(f.kind, f.location) for f in findings] == [("indicator", "pdf:EmbeddedFile")]


# ============================================================================ robustness
@pytest.mark.parametrize("engine_cls", [PEAnalyzerEngine, ArchiveEngine, StringsEngine, DocumentEngine])
def test_engines_survive_hostile_input(settings, engine_cls):
    rnd = random.Random(42)
    engine = engine_cls(settings)
    prefixes = [b"MZ", b"PK\x03\x04", b"%PDF-1.7\n", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b""]
    for _ in range(80):
        data = rnd.choice(prefixes) + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 2000)))
        ctx, _ = make_ctx(data, "fuzz.bin", settings)
        if engine.applies(ctx):
            engine.run(ctx)


# ============================================================================ security review: ReDoS (#6)
def test_ioc_extraction_is_linear_on_hostile_strings():
    import time

    hostile = [
        "a." * 2048,  # old domain regex: ~1 s per string (catastrophic backtracking)
        "a-" * 2048 + ".",
        "a" * 4095 + ".",
        "C:" + "\\" * 4000,
        "%AA%\\" * 800,
        "1." * 2048,
        "HKLM\\" * 800,
    ]
    strings = [hostile[i % len(hostile)] for i in range(200)]
    t0 = time.perf_counter()
    extract_iocs(strings)
    assert time.perf_counter() - t0 < 1.0


def test_domain_extraction_semantics():
    from cleancore.inspection.strings import find_domains

    assert find_domains("see c2.badhost.ru, Evil.Example.COM. and kernel32.dll x_evil.com") == [
        "c2.badhost.ru",
        "evil.example.com",
    ]
    assert find_domains("-bad.com a.a.a.a.a") == ["bad.com"]
    assert find_domains("bad-.example.com") == ["example.com"]
    long_label = "a" * 64 + ".example.org"
    assert find_domains(long_label) == ["example.org"]
    assert all(len(d) <= 253 for d in find_domains(("abc." * 300) + "com"))


def test_deceptive_name_linear_on_whitespace():
    import time

    t0 = time.perf_counter()
    for _ in range(200):
        deceptive_name("a" + " \t" * 2000 + "x.exe")
    assert time.perf_counter() - t0 < 1.0
    assert deceptive_name("invoice" + " " * 8 + ".exe")


# ============================================================================ security review: amplification (#7)
def _overlapping_zip() -> bytes:
    """Two central-directory entries that point at the same local header (overlapping entries)."""
    base = make_zip({"a.txt": b"x" * 5000})
    eocd = base.rfind(b"PK\x05\x06")
    cd_size, cd_off = struct.unpack_from("<II", base, eocd + 12)
    cd = base[cd_off : cd_off + cd_size]
    return base[:cd_off] + cd + cd + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 2, 2, 2 * cd_size, cd_off, 0)


def test_overlapping_zip_entries_flagged_and_not_decompressed(settings):
    from cleancore.inspection.archive_analyzer import overlapping_entries

    data = _overlapping_zip()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert overlapping_entries(data, zf.infolist()) == ["a.txt"]
    findings, ctx, rec = run_engine(ArchiveEngine, data, "o.zip", settings)
    assert ctx.details["archive"]["bomb"] is True
    assert rec.calls == []  # nothing decompressed
    f = next(f for f in findings if "Overlapping" in f.title)
    assert f.kind == "indicator" and f.severity == Severity.HIGH
    normal = make_zip({"a.txt": b"1", "b.txt": b"2"})
    with zipfile.ZipFile(io.BytesIO(normal)) as zf:
        assert overlapping_entries(normal, zf.infolist()) == []


class _CountingEngine:
    """Content engine that counts how often content is scanned (by sha256 of the data)."""

    name = "counter"
    optional = True
    content_engine = True

    def __init__(self) -> None:
        self.seen: list[bytes] = []

    def status(self):
        from cleancore.detection.findings import EngineStatus

        return EngineStatus(name=self.name, available=True)

    def applies(self, ctx):
        return True

    def run(self, ctx):
        self.seen.append(ctx.data)
        if SYNTHETIC_MARKER in ctx.data:
            return [ctx.finding(source="counter", category=ThreatCategory.TEST_SIGNATURE, kind="detection",
                                severity=Severity.HIGH, confidence=1.0, title="marker", description="m")]
        return []


def test_identical_embedded_content_scanned_once_and_relabelled(settings):
    from cleancore.core.orchestrator import Analyzer

    inner = make_zip({"payload.txt": b"inert " + SYNTHETIC_MARKER})
    outer = make_zip({f"copy{i}.zip": inner for i in range(20)})
    counter = _CountingEngine()
    result = Analyzer(settings, engines=[ArchiveEngine(settings), counter]).analyze_bytes(outer, "outer.zip")
    assert counter.seen.count(inner) == 1  # nested copy analyzed once per top-level scan
    hits = sorted(f.location for f in result.findings if f.kind == "detection")
    assert hits == sorted(f"zip:copy{i}.zip|zip:payload.txt" for i in range(20))
    assert len({f.id for f in result.findings}) == len(result.findings)
    assert result.details["budget_exhausted"] is False


def test_shared_budget_exhaustion_is_reported(settings, monkeypatch):
    from cleancore.core import orchestrator
    from cleancore.core.engine import ScanBudget
    from cleancore.core.orchestrator import Analyzer

    monkeypatch.setattr(orchestrator, "ScanBudget", lambda: ScanBudget(max_bytes=3000))
    # each nested archive is within its own per-archive limit; together they exceed the shared budget
    inner = [make_zip({"m.bin": bytes([i]) * 1000 + os.urandom(16)}) for i in range(6)]
    outer = make_zip({f"n{i}.zip": z for i, z in enumerate(inner)})
    result = Analyzer(settings, engines=[ArchiveEngine(settings)]).analyze_bytes(outer, "outer.zip")
    assert result.details["budget_exhausted"] is True
    assert result.details["budget"]["reasons"]
    f = next(f for f in result.findings if f.source == "orchestrator")
    assert f.kind == "indicator" and "incomplete" in f.title
    assert result.details["archive"]["truncated"] is True


def test_embedded_scan_count_budget(settings, monkeypatch):
    from cleancore.core import orchestrator
    from cleancore.core.engine import ScanBudget
    from cleancore.core.orchestrator import Analyzer

    monkeypatch.setattr(orchestrator, "ScanBudget", lambda: ScanBudget(max_scans=3))
    outer = make_zip({f"f{i}.txt": f"distinct {i}".encode() for i in range(10)})
    counter = _CountingEngine()
    result = Analyzer(settings, engines=[ArchiveEngine(settings), counter]).analyze_bytes(outer, "o.zip")
    assert len(counter.seen) == 1 + 3  # top-level + 3 sub-scans
    assert result.details["budget_exhausted"] is True
    assert any("sub-scans" in r for r in result.details["budget"]["reasons"])


def test_budget_deadline(settings, monkeypatch):
    from cleancore.core import orchestrator
    from cleancore.core.engine import ScanBudget
    from cleancore.core.orchestrator import Analyzer

    monkeypatch.setattr(orchestrator, "ScanBudget", lambda: ScanBudget(seconds=-1))
    outer = make_zip({"a.txt": b"one", "b.txt": b"two"})
    result = Analyzer(settings, engines=[ArchiveEngine(settings)]).analyze_bytes(outer, "o.zip")
    assert result.details["budget_exhausted"] is True


# ============================================================================ security review regressions (documents)
_HIDDEN_ACTION = b"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>"


def _pdf_with_stream(sdict: bytes, body: bytes, eol: bytes = b"\n") -> bytes:
    return (b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n3 0 obj " + sdict + b"\nstream" + eol + body
            + b"\nendstream endobj\n%%EOF\n")


def _lzw_encode(data: bytes) -> bytes:
    """Minimal PDF LZW encoder (literal codes only, table reset every 200 codes so widths stay 9 bits)."""
    codes = [256]
    for i, b in enumerate(data):
        codes.append(b)
        if (i + 1) % 200 == 0:
            codes.append(256)
    codes.append(257)
    bits = "".join(format(c, "09b") for c in codes)
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _png_up(data: bytes, columns: int) -> bytes:
    rows = [data[i:i + columns].ljust(columns, b"\x00") for i in range(0, len(data), columns)]
    out, prev = bytearray(), bytes(columns)
    for r in rows:
        out += b"\x02" + bytes((r[i] - prev[i]) & 0xFF for i in range(columns))
        prev = r
    return bytes(out)


@pytest.mark.parametrize(("sdict", "body", "eol"), [
    (b"<< /Type /ObjStm /N 1 /First 4 /Filter /ASCIIHexDecode >>", _HIDDEN_ACTION.hex().encode() + b">", b"\n"),
    (b"<< /Type /ObjStm /N 1 /First 4 /Filter /AHx >>", _HIDDEN_ACTION.hex().encode() + b">", b"\r"),
    (b"<< /N 1 /First 4 /Filter [/ASCII85Decode /FlateDecode] >>",
     base64.a85encode(zlib.compress(_HIDDEN_ACTION)) + b"~>", b"\r\n"),
    (b"<< /N 1 /First 4 /Filter /LZWDecode >>", _lzw_encode(_HIDDEN_ACTION), b"\n"),
    (b"<< /N 1 /First 4 /Filter /RunLengthDecode >>", bytes([len(_HIDDEN_ACTION) - 1]) + _HIDDEN_ACTION + b"\x80",
     b"\n"),
    (b"<< /N 1 /First 4 /Filter /Fl#61teDecode /DecodeParms << /Predictor 12 /Columns 7 >> >>",
     zlib.compress(_png_up(_HIDDEN_ACTION, 7)), b"\n"),
])
def test_pdf_hidden_js_in_encoded_streams_is_detected(settings, sdict, body, eol):
    data = _pdf_with_stream(sdict, body, eol)
    findings, ctx, _ = run_engine(DocumentEngine, data, "h.pdf", settings)
    doc = ctx.details["document"]
    assert doc["names_in_streams"].get("JS") == 1 and doc["names_in_streams"].get("OpenAction") == 1
    assert doc["undecodable_count"] == 0 and doc["provable"] is True
    assert any(f.kind == "detection" and f.title == "PDF runs JavaScript automatically" for f in findings)


@pytest.mark.parametrize(("sdict", "body"), [
    (b"<< /N 1 /First 4 /Filter /FooDecode >>", b"opaque"),
    (b"<< /N 1 /First 4 /Filter /Crypt >>", b"opaque"),
    (b"<< /N 1 /First 4 /Filter /FlateDecode >>", zlib.compress(_HIDDEN_ACTION)[:-6]),  # partial inflate
    (b"<< /N 1 /First 4 /Filter /FlateDecode >>", b"not zlib at all"),
    (b"<< /N 1 /First 4 /Filter 9 0 R >>", b"x"),
    (b"<< /N 1 /First 4 /Filter /ASCIIHexDecode >>", b"zz-not-hex>"),
])
def test_pdf_undecodable_streams_are_reported(settings, sdict, body):
    findings, ctx, _ = run_engine(DocumentEngine, _pdf_with_stream(sdict, body), "u.pdf", settings)
    doc = ctx.details["document"]
    assert doc["undecodable_count"] == 1 and doc["provable"] is False
    assert doc["undecodable_streams"][0]["reason"]
    assert any(f.kind == "indicator" and f.location == "pdf:undecodable" for f in findings)


def test_pdf_parse_budget_encryption_images_and_ambiguity():
    from cleancore.inspection import pdf_parse

    big = _pdf_with_stream(b"<< /Filter /FlateDecode >>", zlib.compress(b"A" * 100_000))
    scan = pdf_parse.scan_pdf(big, budget=1000)
    assert scan.budget_exhausted and not scan.provable
    enc = _pdf_with_stream(b"<< /Filter /FlateDecode >>", zlib.compress(b"x")) + b"trailer << /Encrypt 5 0 R >>"
    assert pdf_parse.scan_pdf(enc).encrypted and not pdf_parse.scan_pdf(enc).provable
    img = _pdf_with_stream(b"<< /Subtype /Image /Filter /DCTDecode >>", b"\xff\xd8/JS (x) junk")
    s = pdf_parse.scan_pdf(img)
    assert s.provable and s.streams[0].status == "opaque"
    amb = _pdf_with_stream(b"<< /Length 20 >>", b"0123endstream5678901")
    assert not pdf_parse.scan_pdf(amb).provable
    assert pdf_parse.scan_pdf(make_pdf(javascript="x")).provable
    trunc = pdf_parse.scan_pdf(make_pdf(), limit=10)
    assert trunc.truncated and not trunc.provable


_EXT_TEMPLATE_RELS = (
    b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    b'<Relationship Id="rId2" Target="http://evil.example/t.dotm?a=>" '
    b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
    b'TargetMode="&#69;xternal"/></Relationships>')


def _docx_with(extra: dict[str, bytes], ct: bytes | None = None) -> bytes:
    base = zipfile.ZipFile(io.BytesIO(make_docx()))
    members = {n: base.read(n) for n in base.namelist()}
    if ct is not None:
        members["[Content_Types].xml"] = ct
    members.update(extra)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_ooxml_gt_and_charref_in_attributes_do_not_hide_template_injection(settings):
    data = _docx_with({"word/_rels/settings.xml.rels": _EXT_TEMPLATE_RELS, "word/settings.xml": b"<w:settings/>"})
    findings, _ctx, _ = run_engine(DocumentEngine, data, "t.docx", settings)
    det = [f for f in findings if f.kind == "detection" and f.location == "ooxml:external_rel"]
    assert len(det) == 1 and det[0].evidence["target"] == "http://evil.example/t.dotm?a=>"


def test_ooxml_renamed_vba_project_found_by_relationship_and_ole(settings):
    rels = (b'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
            b'relationships"><Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/'
            b'vbaProject" Target="foo.dat"/></Relationships>')
    data = _docx_with({"word/foo.dat": build_vba_project({"Module1": MALICIOUS_MACRO}),
                       "word/_rels/document.xml.rels": rels,
                       "word/media/image9.png": build_vba_project({"Module2": BENIGN_MACRO})})
    findings, ctx, _ = run_engine(DocumentEngine, data, "r.docx", settings)
    doc = ctx.details["document"]
    assert set(doc["vba_parts"]) == {"word/foo.dat", "word/media/image9.png"}
    assert doc["vba_part_reasons"]["word/media/image9.png"] == "OLE part contains VBA storages"
    assert doc["has_macros"] and any(f.kind == "detection" and f.location == "ooxml:vba:Module1" for f in findings)


def test_ooxml_unparseable_rels_is_indicator(settings):
    bad = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "x">]><Relationships xmlns="urn:x">&e;</Relationships>'
    data = _docx_with({"word/_rels/settings.xml.rels": bad})
    findings, ctx, _ = run_engine(DocumentEngine, data, "b.docx", settings)
    assert ctx.details["document"]["unparseable_parts"][0]["part"] == "word/_rels/settings.xml.rels"
    assert any(f.kind == "indicator" and f.location == "ooxml:unparseable" for f in findings)


def test_identify_zip_with_leading_data_and_sfx_pe():
    z = make_zip({"a.txt": b"hello"})
    assert identify(b"\x00JUNK" * 200 + z, "a.bin")[0] == FileType.ZIP
    assert identify(b"STUB" * 50 + make_docx(), "a.bin")[0] == FileType.OOXML
    ftype, desc = identify(make_pe() + z, "setup.exe")
    assert ftype == FileType.PE and "ZIP" in desc
    assert identify(make_pe(), "plain.exe")[1].find("ZIP") < 0
    assert identify(b"\x00" * 100 + b"PK\x05\x06" + b"\x00" * 18, "x")[0] != FileType.ZIP  # empty/garbage EOCD


# ============================================================================ PE exports / identity signals
def test_pe_exports_imports_and_version_info_from_builder(settings):
    data = make_pe(dll=True, imports={"KERNEL32.dll": ["GetProcAddress"]}, exports=["Zeta", "Alpha"],
                   version_info={"OriginalFilename": "widget.dll", "ProductName": "Widget"})
    findings, ctx, _ = run_engine(PEAnalyzerEngine, data, "widget.dll", settings)
    pe = ctx.details["pe"]
    assert pe["exports"] == ["Alpha", "Zeta"] and pe["export_count"] == 2
    assert pe["imports"] == {"kernel32.dll": ["GetProcAddress"]}
    assert pe["version_info"]["OriginalFilename"] == "widget.dll"
    assert pe["signals"] == {}
    assert not any(f.kind in ("indicator", "detection") for f in findings)


def test_pe_stub_certificate_is_high_indicator_only(settings):
    findings, _ctx, _ = run_engine(PEAnalyzerEngine, make_pe(certificate=b"\x30" * 64), "a.exe", settings)
    forged = [f for f in findings if f.evidence.get("signal") == "forged_signature"]
    assert len(forged) == 1 and forged[0].kind == "indicator" and forged[0].severity == Severity.HIGH
    assert not any(f.kind == "detection" for f in findings)


def test_pe_identity_signals_survive_fuzzing(settings):
    base = make_pe(dll=True, exports=[f"curl_{i}" for i in range(20)], certificate=b"\x30" * 300,
                   version_info={"OriginalFilename": "x.dll", "InternalName": "x"},
                   imports={"a.dll": ["b"]})
    rng = random.Random(5)
    engine = PEAnalyzerEngine(settings)
    for _ in range(150):
        blob = bytearray(base)
        for _ in range(rng.randrange(1, 40)):
            blob[rng.randrange(len(blob))] = rng.getrandbits(8)
        ctx, _ = make_ctx(bytes(blob), "libcurl.dll", settings)
        if engine.applies(ctx):
            engine.run(ctx)  # must never raise
