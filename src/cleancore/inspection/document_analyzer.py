"""Document inspection: OOXML (VBA macros, external template injection, ActiveX), legacy OLE macros, PDF.

VBA source is recovered without Office: the OLE compound file is read with olefile, the ``dir`` stream is
decompressed (MS-OVBA 2.4.1) and parsed to find each module's source offset, then the module source is
decompressed. Package XML (.rels, [Content_Types].xml) is parsed by the shared ``ooxml_parse`` module
(DOCTYPE/ENTITY declarations refused, so no entity expansion); PDF streams are located and decoded by the
shared ``pdf_parse`` module, the same code the recovery strategy and verifier use.
"""

from __future__ import annotations

import io
import logging
import re
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any

from cleancore.core import policy
from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory
from cleancore.inspection import ooxml_parse, pdf_parse

log = logging.getLogger(__name__)

MAX_DECOMPRESSED = 16 * 1024 * 1024
MAX_MODULES = 256
MAX_RELS_SIZE = 4 * 1024 * 1024
MAX_PDF_SCAN = pdf_parse.MAX_SCAN
MAX_PDF_INFLATE_TOTAL = pdf_parse.DECODE_BUDGET
MAX_PDF_STREAMS = pdf_parse.MAX_STREAMS


# --------------------------------------------------------------------------- MS-OVBA decompression
class VBAFormatError(ValueError):
    pass


def decompress_vba(data: bytes, max_size: int = MAX_DECOMPRESSED) -> bytes:
    """Decompress an MS-OVBA CompressedContainer (signature byte 0x01 followed by chunks)."""
    if not data or data[0] != 0x01:
        raise VBAFormatError("missing CompressedContainer signature byte")
    out = bytearray()
    pos, n = 1, len(data)
    while pos + 2 <= n:
        header = struct.unpack_from("<H", data, pos)[0]
        chunk_size = (header & 0x0FFF) + 3
        compressed = bool(header & 0x8000)
        chunk_end = min(pos + chunk_size, n)
        pos += 2
        chunk_start = len(out)
        if not compressed:
            out += data[pos : pos + 4096]
            pos += 4096
        else:
            while pos < chunk_end:
                flags = data[pos]
                pos += 1
                for bit in range(8):
                    if pos >= chunk_end:
                        break
                    if not (flags >> bit) & 1:
                        out.append(data[pos])
                        pos += 1
                        continue
                    if pos + 2 > chunk_end:
                        raise VBAFormatError("truncated copy token")
                    token = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    diff = len(out) - chunk_start
                    bit_count = max((diff - 1).bit_length(), 4) if diff > 0 else 4
                    length_mask = 0xFFFF >> bit_count
                    length = (token & length_mask) + 3
                    offset = (token >> (16 - bit_count)) + 1
                    if offset > diff:
                        raise VBAFormatError("copy token points before the chunk start")
                    src = len(out) - offset
                    for i in range(length):
                        out.append(out[src + i])
            pos = chunk_end
        if len(out) > max_size:
            raise VBAFormatError("decompressed data exceeds limit")
    return bytes(out)


# --------------------------------------------------------------------------- VBA project parsing
@dataclass
class VBAModule:
    name: str
    stream: str
    offset: int = 0
    source: str = ""


@dataclass
class VBAProject:
    storage: list[str]
    codepage: int = 1252
    modules: list[VBAModule] = field(default_factory=list)
    error: str | None = None


def _codec(codepage: int) -> str:
    if codepage in (65001,):
        return "utf-8"
    if codepage in (1200,):
        return "utf-16-le"
    name = f"cp{codepage}"
    try:
        "".encode(name)
        return name
    except LookupError:
        return "latin-1"


def parse_dir_stream(dir_data: bytes) -> tuple[int, list[VBAModule]]:
    """Parse the decompressed ``dir`` stream; return (codepage, modules with stream names/offsets)."""
    pos, n = 0, len(dir_data)
    codepage = 1252
    modules: list[VBAModule] = []
    current: VBAModule | None = None
    while pos + 6 <= n:
        rec_id, size = struct.unpack_from("<HI", dir_data, pos)
        pos += 6
        if rec_id == 0x0009:  # PROJECTVERSION: Size field is reserved (4) but 6 bytes follow
            size = 6
        body = dir_data[pos : pos + size]
        pos += size
        if rec_id == 0x0003 and len(body) >= 2:
            codepage = struct.unpack_from("<H", body)[0]
        elif rec_id == 0x0019:  # MODULENAME
            current = VBAModule(name=body.decode(_codec(codepage), "replace"), stream="")
            if len(modules) < MAX_MODULES:
                modules.append(current)
        elif rec_id == 0x0047 and current is not None and body:  # MODULENAMEUNICODE
            current.name = body.decode("utf-16-le", "replace") or current.name
        elif rec_id == 0x001A and current is not None:  # MODULESTREAMNAME
            current.stream = body.decode(_codec(codepage), "replace")
        elif rec_id == 0x0032 and current is not None and body:  # MODULESTREAMNAMEUNICODE
            current.stream = body.decode("utf-16-le", "replace") or current.stream
        elif rec_id == 0x0031 and current is not None and len(body) >= 4:  # MODULEOFFSET
            current.offset = struct.unpack_from("<I", body)[0]
        elif rec_id == 0x002B:  # MODULE terminator
            current = None
        elif rec_id == 0x0010:  # dir stream terminator
            break
    return codepage, [m for m in modules if m.stream or m.name]


def _vba_storages(ole: Any) -> list[list[str]]:
    out = []
    for entry in ole.listdir(streams=True, storages=False):
        if len(entry) >= 2 and entry[-1].lower() == "dir" and entry[-2].lower() == "vba":
            out.append(entry[:-1])
    return out


def extract_vba(ole_bytes: bytes) -> list[VBAProject]:
    """Recover VBA module source from an OLE compound file (vbaProject.bin, .doc, .xls...)."""
    import olefile

    projects: list[VBAProject] = []
    try:
        ole = olefile.OleFileIO(io.BytesIO(ole_bytes))
    except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
        return [VBAProject(storage=[], error=f"not a readable OLE file: {exc}")]
    try:
        for storage in _vba_storages(ole):
            project = VBAProject(storage=storage)
            projects.append(project)
            try:
                dir_data = decompress_vba(ole.openstream(storage + ["dir"]).read())
                project.codepage, project.modules = parse_dir_stream(dir_data)
            except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
                project.error = f"dir stream: {exc}"
            for mod in project.modules:
                try:
                    raw = ole.openstream(storage + [mod.stream or mod.name]).read()
                    mod.source = decompress_vba(raw[mod.offset :]).decode(_codec(project.codepage), "replace")
                except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
                    log.debug("module %s: %s", mod.name, exc)
            if not any(m.source for m in project.modules):
                project.modules = _scan_module_streams(ole, storage, project.codepage) or project.modules
    finally:
        ole.close()
    return projects


def _scan_module_streams(ole: Any, storage: list[str], codepage: int) -> list[VBAModule]:
    """Fallback when the dir stream is damaged: look for compressed 'Attribute VB_' source in each stream."""
    out: list[VBAModule] = []
    skip = {"dir", "_vba_project"}
    for entry in ole.listdir(streams=True, storages=False):
        if entry[:-1] != storage or entry[-1].lower() in skip or entry[-1].lower().startswith("__srp_"):
            continue
        try:
            raw = ole.openstream(entry).read()
        except Exception:
            log.debug("stream %s unreadable", entry, exc_info=True)
            continue
        idx = raw.find(b"\x00Attribut")
        if idx < 3:
            continue
        try:
            src = decompress_vba(raw[idx - 3 :]).decode(_codec(codepage), "replace")
        except Exception:
            log.debug("stream %s holds no VBA source", entry, exc_info=True)
            continue
        out.append(VBAModule(name=entry[-1], stream=entry[-1], offset=idx - 3, source=src))
        if len(out) >= MAX_MODULES:
            break
    return out


# --------------------------------------------------------------------------- macro heuristics
AUTOEXEC_RE = re.compile(
    r"(?im)^[ \t]*(?:(?:Private|Public|Static|Friend)[ \t]+)*(?:Sub|Function)[ \t]+("
    r"Auto_?Open|Auto_?Close|AutoExec|AutoExit|AutoNew|"
    r"Document_(?:Open|Close|New|BeforeClose|ContentControlOnEnter|ContentControlOnExit)|"
    r"DocumentOpen|DocumentBeforeClose|DocumentChange|"
    r"Workbook_(?:Open|Activate|BeforeClose|Deactivate|WindowActivate)|"
    r"Presentation_?Open|App_\w+|"
    r"\w+_(?:Layout|Painted|Resize|GotFocus|LostFocus|MouseHover|MouseMove))\b"
)

# (label, pattern, strong) - strong keywords indicate execution, download or native code
SUSPICIOUS_KEYWORDS: list[tuple[str, re.Pattern[str], bool]] = [
    (label, re.compile(pat, re.IGNORECASE), strong)
    for label, pat, strong in [
        ("Shell", r"(?<![\w.])Shell\s*[(\s]", True),
        ("WScript.Shell", r"WScript\.Shell", True),
        ("Shell.Application", r"Shell\.Application", True),
        ("ShellExecute", r"ShellExecute", True),
        ("CreateObject", r"\bCreateObject\s*\(", False),
        ("GetObject", r"\bGetObject\s*\(", False),
        ("URLDownloadToFile", r"URLDownloadToFile", True),
        ("XMLHTTP", r"XMLHTTP", True),
        ("WinHttpRequest", r"WinHttp\.WinHttpRequest", True),
        ("ADODB.Stream", r"ADODB\.Stream", True),
        ("SaveToFile", r"\.SaveToFile\b", False),
        ("Run", r"\.Run\b", True),
        ("Exec", r"\.Exec\b", True),
        ("Environ", r"\bEnviron\$?\s*\(", False),
        ("powershell", r"powershell", True),
        ("cmd", r"\bcmd(?:\.exe)?\s*/[ck]\b", True),
        ("CallByName", r"\bCallByName\b", True),
        ("StrReverse", r"\bStrReverse\b", False),
        ("Win32 API declaration", r"\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\b", True),
        ("Memory/thread API", r"\b(?:VirtualAlloc(?:Ex)?|RtlMoveMemory|CreateThread|EnumSystemCodePages)\b", True),
        ("ExecuteExcel4Macro", r"ExecuteExcel4Macro", True),
        ("MacScript", r"\bMacScript\b", True),
        ("mshta/regsvr32/rundll32", r"\b(?:mshta|regsvr32|rundll32|certutil|bitsadmin)\b", True),
        ("Base64", r"base64", False),
        ("Kill/file write", r"\bOpen\s+\S+\s+For\s+(?:Binary|Output)\b", False),
    ]
]
_CHR_RE = re.compile(r"\bChrW?\$?\s*\(", re.IGNORECASE)
CHR_CHAIN_THRESHOLD = 8


def analyze_macro(source: str) -> tuple[list[str], list[str], bool]:
    """Return (autoexec names, suspicious keyword labels, any_strong)."""
    autoexec = sorted({m.group(1) for m in AUTOEXEC_RE.finditer(source)})
    labels: list[str] = []
    strong = False
    for label, pat, is_strong in SUSPICIOUS_KEYWORDS:
        if pat.search(source):
            labels.append(label)
            strong = strong or is_strong
    if len(_CHR_RE.findall(source)) >= CHR_CHAIN_THRESHOLD:
        labels.append("Chr() chains")
        strong = True
    return autoexec, labels, strong


# --------------------------------------------------------------------------- OOXML relationships
INJECTION_REL_TYPES = ooxml_parse.INJECTION_REL_TYPES


def parse_relationships(xml: bytes) -> list[dict[str, str]]:
    """Parsed attributes of every Relationship element (raises ooxml_parse.OOXMLParseError if unparseable)."""
    _root, rels = ooxml_parse.parse_rels(xml)
    return [dict(r.element.attrib) for r in rels][:10_000]


# --------------------------------------------------------------------------- PDF
PDF_KEYWORDS = ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "RichMedia", "XFA", "AcroForm")


def count_pdf_names(data: bytes) -> tuple[dict[str, int], int]:
    """Count active-content names (with #xx escapes resolved). Returns (counts, escaped occurrences)."""
    return pdf_parse.count_names(data, PDF_KEYWORDS)


def inflate_pdf_streams(data: bytes) -> list[bytes]:
    """Decoded bodies of every encoded stream (all standard filters, bounded). Streams that cannot be
    decoded are reported by :func:`pdf_parse.scan_pdf`; use it directly when that matters."""
    return pdf_parse.scan_pdf(data).decoded


# --------------------------------------------------------------------------- scan budget
def _budget_left(ctx: ScanContext) -> bool:
    """True while the shared per-scan budget (if any) has bytes and time left."""
    b = getattr(ctx, "budget", None)
    return b is None or (b.bytes_left() > 0 and not b.expired())


def _charge(ctx: ScanContext, n: int) -> bool:
    b = getattr(ctx, "budget", None)
    return True if b is None else bool(b.consume_bytes(n))


# --------------------------------------------------------------------------- engine
class DocumentEngine(Engine):
    name = "document"
    optional = False
    content_engine = True

    def available(self) -> tuple[bool, str | None, str | None]:
        try:
            import olefile

            return True, getattr(olefile, "__version__", None), None
        except ImportError as exc:
            return False, None, f"olefile not installed: {exc}"

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.identity.file_type in (FileType.OOXML, FileType.OLE, FileType.PDF)

    def run(self, ctx: ScanContext) -> list[Finding]:
        ft = ctx.identity.file_type
        if ft == FileType.OOXML:
            return self._ooxml(ctx)
        if ft == FileType.OLE:
            return self._ole(ctx)
        return self._pdf(ctx)

    # ------------------------------------------------------------------ macros (shared)
    def _macro_findings(self, ctx: ScanContext, projects: list[VBAProject], prefix: str,
                        modules_out: list[dict[str, Any]]) -> list[Finding]:
        findings: list[Finding] = []
        for project in projects:
            for mod in project.modules:
                autoexec, labels, strong = analyze_macro(mod.source)
                modules_out.append({"name": mod.name, "autoexec": autoexec, "suspicious": labels})
                loc = f"{prefix}:{mod.name}"
                if autoexec and (strong or len(labels) >= 2):
                    findings.append(ctx.finding(
                        source=self.name, category=ThreatCategory.MACRO, kind="detection", severity=Severity.HIGH,
                        confidence=0.8, title="Auto-executing macro with dangerous behavior",
                        description=f"Module '{mod.name}' runs automatically ({', '.join(autoexec)}) and uses "
                                    f"{', '.join(labels)}.",
                        evidence={"module": mod.name, "autoexec": autoexec, "keywords": labels},
                        location=loc, recommended_action="Remove the VBA project from the document."))
                if mod.source and ctx.scan_embedded is not None:
                    findings.extend(ctx.scan_embedded(loc, mod.source.encode("utf-8", "replace")))
        return findings

    def _macro_presence(self, ctx: ScanContext, loc: str, modules: list[dict[str, Any]],
                        errors: list[str]) -> Finding:
        names = [m["name"] for m in modules]
        desc = f"The document contains a VBA project ({len(names)} module(s): {', '.join(names[:10]) or 'unreadable'})."
        if errors:
            desc += " Parsing issues: " + "; ".join(errors[:3])
        return ctx.finding(source=self.name, category=ThreatCategory.MACRO, kind="indicator",
                           severity=Severity.MEDIUM, confidence=0.6, title="Document contains macros",
                           description=desc[:500], evidence={"modules": modules[:20]}, location=loc)

    # ------------------------------------------------------------------ OOXML
    def _ooxml(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        doc: dict[str, Any] = {"kind": "ooxml", "has_macros": False, "vba_parts": [], "macro_modules": [],
                               "external_relationships": [], "activex_parts": [], "unparseable_parts": []}
        ctx.details["document"] = doc
        try:
            zf = zipfile.ZipFile(io.BytesIO(ctx.data))
        except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
            return [self._malformed(ctx, f"OOXML container could not be opened: {exc}")]
        with zf:
            infos = zf.infolist()[: policy.MAX_ARCHIVE_MEMBERS]
            names = [i.filename for i in infos]
            raw_read, peek = ooxml_parse.zipfile_readers(zf)
            truncated = [False]

            def read(name: str, limit: int) -> bytes | None:
                if not _budget_left(ctx):
                    truncated[0] = True
                    return None
                blob = raw_read(name, limit)
                if blob is not None and not _charge(ctx, len(blob)):
                    truncated[0] = True
                return blob

            package = ooxml_parse.inspect_package(names, read, peek)
            vba = dict(package.vba_parts)
            for info in infos:
                lname = info.filename.lower()
                if lname.endswith("vbaproject.bin"):
                    vba.setdefault(info.filename, "file name")
                if "/activex/" in f"/{lname}":
                    doc["activex_parts"].append(info.filename)
            doc["vba_parts"] = [n for n in names if n in vba]
            doc["vba_part_reasons"] = {n: vba[n] for n in doc["vba_parts"]}
            doc["unparseable_parts"] = [{"part": n, "reason": r[:300]}
                                        for n, r in package.unparseable.items() if n not in vba]

            projects: list[VBAProject] = []
            errors: list[str] = []
            for part in doc["vba_parts"]:
                if not _budget_left(ctx):
                    truncated[0] = True
                    errors.append(f"{part}: not analyzed (scan budget exhausted)")
                    continue
                blob = self._read(zf, part, policy.MAX_ARCHIVE_MEMBER_SCAN)
                if blob is None:
                    errors.append(f"{part}: unreadable")
                    continue
                _charge(ctx, len(blob))
                for p in extract_vba(blob):
                    projects.append(p)
                    if not _charge(ctx, sum(len(m.source) for m in p.modules)):
                        truncated[0] = True
                    if p.error:
                        errors.append(f"{part}: {p.error}")
            doc["has_macros"] = bool(doc["vba_parts"])
            macro_findings = self._macro_findings(ctx, projects, "ooxml:vba", doc["macro_modules"])
            findings += macro_findings
            if doc["has_macros"] and not any(f.kind == "detection" for f in macro_findings):
                findings.append(self._macro_presence(ctx, "ooxml:vba", doc["macro_modules"], errors))

            for part, rel in package.external:
                rtype = rel.type_name
                entry = {"part": part, "target": rel.target[:2048], "type": rtype}
                doc["external_relationships"].append(entry)
                if rel.injection:
                    findings.append(ctx.finding(
                        source=self.name, category=ThreatCategory.EXPLOIT_DOCUMENT, kind="detection",
                        severity=Severity.HIGH, confidence=0.8,
                        title=f"Remote {rtype} relationship (template injection)",
                        description=f"'{part}' loads '{entry['target'][:200]}' from outside the "
                                    "document when it is opened. This is used to fetch malicious templates "
                                    "or OLE objects.",
                        evidence=entry, location="ooxml:external_rel",
                        recommended_action="Remove the external relationship."))

            doc["truncated"] = truncated[0]
        if doc.get("truncated"):
            findings.append(self._truncated(ctx, "ooxml:truncated"))
        if doc["unparseable_parts"]:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.MALFORMED, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.6, title="Document package parts could not be parsed",
                description=(f"{len(doc['unparseable_parts'])} relationship, content-type or OLE part(s) could "
                             "not be parsed safely, so external references or macros inside them cannot be "
                             "ruled out: " + "; ".join(f"{u['part']}: {u['reason']}"
                                                        for u in doc["unparseable_parts"][:3]))[:500],
                evidence={"parts": doc["unparseable_parts"][:20]}, location="ooxml:unparseable"))
        if doc["activex_parts"]:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.EXPLOIT_DOCUMENT, kind="indicator",
                severity=Severity.MEDIUM, confidence=0.5, title="ActiveX controls embedded",
                description=f"{len(doc['activex_parts'])} ActiveX part(s); ActiveX controls can run code or "
                            "trigger macros.", evidence={"parts": doc["activex_parts"][:20]},
                location="ooxml:activex"))
        return findings

    @staticmethod
    def _read(zf: zipfile.ZipFile, name: str, limit: int) -> bytes | None:
        try:
            info = zf.getinfo(name)
            if info.file_size > limit or info.flag_bits & 0x1:
                return None
            with zf.open(info) as fh:
                return fh.read(limit + 1)[:limit]
        except Exception:  # noqa: BLE001 - hostile input must never break the scan
            return None

    # ------------------------------------------------------------------ legacy OLE
    def _ole(self, ctx: ScanContext) -> list[Finding]:
        doc: dict[str, Any] = {"kind": "ole", "has_macros": False, "vba_parts": [], "macro_modules": [],
                               "external_relationships": [], "activex_parts": []}
        ctx.details["document"] = doc
        projects = extract_vba(ctx.data)
        real = [p for p in projects if p.storage]
        if not real:
            if projects and projects[0].error:
                return [self._malformed(ctx, projects[0].error)]
            return []
        doc["has_macros"] = True
        doc["vba_parts"] = ["/".join(p.storage) for p in real]
        findings = self._macro_findings(ctx, real, "ole:vba", doc["macro_modules"])
        errors = [p.error for p in real if p.error]
        if not any(f.kind == "detection" for f in findings):
            findings.append(self._macro_presence(ctx, "ole:vba", doc["macro_modules"], errors))
        return findings

    # ------------------------------------------------------------------ PDF
    def _pdf(self, ctx: ScanContext) -> list[Finding]:
        data = ctx.data
        budget = getattr(ctx, "budget", None)
        limit = pdf_parse.DECODE_BUDGET if budget is None else min(pdf_parse.DECODE_BUDGET, budget.bytes_left())
        scan = pdf_parse.scan_pdf(data, budget=limit,
                                  should_stop=None if budget is None else (lambda: not _budget_left(ctx)))
        if not _charge(ctx, sum(len(b) for b in scan.decoded)) or scan.budget_exhausted:
            scan.truncated = True
            scan.truncation_reason = scan.truncation_reason or "scan decompression budget exhausted"
        counts, escaped = scan.all_names(data[:MAX_PDF_SCAN], PDF_KEYWORDS)
        in_streams, _ = scan.decoded_names(PDF_KEYWORDS)
        undecodable = scan.undecodable
        ctx.details["document"] = {
            "kind": "pdf", "keywords": counts, "escaped_names": escaped,
            "names_in_streams": {k: v for k, v in in_streams.items() if v},
            "streams": len(scan.streams), "undecodable_count": len(undecodable),
            "undecodable_streams": [s.as_dict() for s in undecodable[:50]],
            "encrypted": scan.encrypted, "truncated": scan.truncated,
            "truncation_reason": scan.truncation_reason, "provable": scan.provable,
        }

        findings: list[Finding] = []
        has_js = counts["JavaScript"] + counts["JS"] > 0
        auto = counts["OpenAction"] + counts["AA"] > 0
        active = {k: v for k, v in counts.items() if v}

        def detection(title: str, desc: str) -> Finding:
            return ctx.finding(source=self.name, category=ThreatCategory.EXPLOIT_DOCUMENT, kind="detection",
                               severity=Severity.HIGH, confidence=0.75, title=title, description=desc,
                               evidence={"keywords": active}, location="pdf",
                               recommended_action="Disarm the active content (pdf_disarm).")

        def indicator(key: str, sev: Severity, title: str) -> Finding:
            return ctx.finding(source=self.name, category=ThreatCategory.EXPLOIT_DOCUMENT, kind="indicator",
                               severity=sev, confidence=0.5, title=title,
                               description=f"/{key} appears {counts[key]} time(s).",
                               evidence={"keyword": key, "count": counts[key]}, location=f"pdf:{key}")

        if has_js and auto:
            findings.append(detection("PDF runs JavaScript automatically",
                                      "The PDF combines JavaScript with an automatic action (/OpenAction or /AA), "
                                      "so script runs as soon as the document is opened."))
        elif has_js:
            findings.append(indicator("JavaScript" if counts["JavaScript"] else "JS", Severity.MEDIUM,
                                      "PDF contains JavaScript"))
        if counts["Launch"]:
            findings.append(detection("PDF launch action",
                                      "The PDF contains a /Launch action that can start external programs."))
        if counts["EmbeddedFile"]:
            findings.append(indicator("EmbeddedFile", Severity.MEDIUM, "PDF contains embedded files"))
        if counts["RichMedia"]:
            findings.append(indicator("RichMedia", Severity.MEDIUM, "PDF contains rich media (Flash/3D)"))
        if counts["XFA"]:
            findings.append(indicator("XFA", Severity.LOW, "PDF contains an XFA form"))
        if escaped:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.OBFUSCATION, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.6, title="Hex-escaped PDF names",
                description=f"{escaped} active-content names are written with #xx escapes to evade simple "
                            "scanners.", evidence={"escaped": escaped}, location="pdf"))
        if not scan.provable:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.OBFUSCATION, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.6, title="PDF content could not be fully inspected",
                description=("Part of the PDF could not be decoded, so active content hidden there cannot be ruled "
                             "out: " + "; ".join(scan.problems()))[:500],
                evidence={"undecodable": [s.as_dict() for s in undecodable[:10]], "encrypted": scan.encrypted,
                          "truncated": scan.truncated},
                location="pdf:undecodable"))
        return findings

    def _truncated(self, ctx: ScanContext, loc: str) -> Finding:
        return ctx.finding(source=self.name, category=ThreatCategory.MALFORMED, kind="indicator",
                           severity=Severity.MEDIUM, confidence=0.6, title="Document analysis incomplete",
                           description="The scan time or decompression budget was exhausted before the whole "
                                       "document was inspected, so hidden active content cannot be ruled out.",
                           location=loc)

    def _malformed(self, ctx: ScanContext, msg: str) -> Finding:
        return ctx.finding(source=self.name, category=ThreatCategory.MALFORMED, kind="info", severity=Severity.INFO,
                           confidence=0.5, title="Document structure could not be parsed",
                           description=msg[:500], location="file")
