"""Optional LIEF secondary parser.

Used for cross-validation of the primary PE parser (pefile, ``details["pe"]``) and for basic
ELF / Mach-O identification. LIEF is a native parser of untrusted data: every call is wrapped,
input size is bounded, and LIEF is never used to write repaired binaries.
"""

from __future__ import annotations

import contextlib
import io
import logging
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory

log = logging.getLogger(__name__)

MAX_LIEF_INPUT = 256 * 1024 * 1024
MAX_SECTIONS_REPORTED = 96

_UNLOADED: Any = object()
_lief: Any = _UNLOADED
"""The lief module, loaded lazily on first scan: importing its large native library can take tens of
seconds the first time (antivirus scanning), which must not delay application start-up."""


def _get_lief() -> Any:
    global _lief
    if _lief is _UNLOADED:
        try:  # optional at runtime
            import lief

            with contextlib.suppress(AttributeError):
                lief.logging.disable()
            _lief = lief
        except ImportError:  # pragma: no cover - depends on environment
            _lief = None
    return _lief


def _lief_installed() -> tuple[bool, str | None]:
    """Check availability without importing the native module."""
    if _lief is not _UNLOADED:
        return _lief is not None, (str(getattr(_lief, "__version__", "")) or None) if _lief else None
    import importlib.metadata
    import importlib.util

    if importlib.util.find_spec("lief") is None:
        return False, None
    try:
        return True, importlib.metadata.version("lief")
    except importlib.metadata.PackageNotFoundError:
        return True, None

_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


def _enum_name(v: Any) -> str:
    name = getattr(v, "name", None)
    if isinstance(name, str):
        return name
    s = str(v)
    return s.split(".")[-1]


def _safe(fn: Any, default: Any = None) -> Any:
    try:
        return fn()
    except Exception:  # noqa: BLE001 - native parser bindings may raise anything on hostile input
        return default


def _sections(binary: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for s in list(_safe(lambda: binary.sections, []) or [])[:MAX_SECTIONS_REPORTED]:
        out.append(
            {
                "name": str(_safe(lambda s=s: s.name, "?"))[:64],
                "offset": _safe(lambda s=s: int(s.offset)),
                "size": _safe(lambda s=s: int(s.size)),
                "virtual_address": _safe(lambda s=s: int(s.virtual_address)),
                "entropy": _safe(lambda s=s: round(float(s.entropy), 3)),
            }
        )
    return out


def describe_pe(binary: Any) -> dict[str, Any]:
    imports = list(_safe(lambda: binary.imports, []) or [])
    return {
        "format": "PE",
        "machine": _safe(lambda: _enum_name(binary.header.machine)),
        "pe_type": _safe(lambda: _enum_name(binary.optional_header.magic)),
        "entry_point_rva": _safe(lambda: int(binary.optional_header.addressof_entrypoint)),
        "section_count": _safe(lambda: len(binary.sections), 0),
        "sections": _sections(binary),
        "imported_libraries": [str(_safe(lambda i=i: i.name, ""))[:128] for i in imports[:256]],
        "import_function_count": sum(len(list(_safe(lambda i=i: i.entries, []) or [])) for i in imports),
        "export_count": _safe(lambda: len(binary.get_export().entries) if binary.has_exports else 0, 0),
        "has_signatures": bool(_safe(lambda: binary.has_signatures, False)),
        "has_tls": bool(_safe(lambda: binary.has_tls, False)),
        "overlay_size": _safe(lambda: len(binary.overlay), 0),
    }


def describe_generic(binary: Any) -> dict[str, Any]:
    fmt = _safe(lambda: _enum_name(binary.format), "unknown")
    info: dict[str, Any] = {
        "format": fmt,
        "entrypoint": _safe(lambda: int(binary.entrypoint)),
        "section_count": _safe(lambda: len(binary.sections), 0),
        "sections": _sections(binary),
        "libraries": [str(x)[:128] for x in list(_safe(lambda: binary.libraries, []) or [])[:128]],
        "is_pie": _safe(lambda: bool(binary.is_pie)),
    }
    header = _safe(lambda: binary.header)
    if header is not None:
        info["machine"] = _safe(lambda: _enum_name(header.machine_type)) or _safe(
            lambda: _enum_name(header.cpu_type)
        )
        info["file_type"] = _safe(lambda: _enum_name(header.file_type))
    if fmt == "ELF":
        info["interpreter"] = _safe(lambda: binary.interpreter if binary.has_interpreter else None)
        info["segment_count"] = _safe(lambda: len(binary.segments), 0)
    return info


def parse_bytes(data: bytes) -> Any:
    """Parse with LIEF from memory. Returns a LIEF binary or None. Never raises."""
    lief = _get_lief()
    if lief is None or len(data) > MAX_LIEF_INPUT:
        return None
    try:
        if data[:2] == b"MZ":
            return lief.PE.parse(io.BytesIO(data))
        return lief.parse(io.BytesIO(data))
    except Exception as exc:  # noqa: BLE001 - native parser on hostile input
        log.debug("lief parse failed: %s", exc)
        return None


def cross_check(lief_info: dict[str, Any], pe: dict[str, Any]) -> list[str]:
    """Compare LIEF's view with pefile's ``details['pe']``; return human readable mismatches."""
    problems: list[str] = []
    pe_sections = pe.get("sections")
    lief_count = lief_info.get("section_count")
    if isinstance(pe_sections, list) and isinstance(lief_count, int) and len(pe_sections) != lief_count:
        problems.append(
            f"section count differs (pefile {len(pe_sections)}, LIEF {lief_info['section_count']})"
        )
    ep_pe, ep_lief = pe.get("entry_point_rva"), lief_info.get("entry_point_rva")
    if isinstance(ep_pe, int) and isinstance(ep_lief, int) and ep_pe != ep_lief:
        problems.append(f"entry point differs (pefile {ep_pe:#x}, LIEF {ep_lief:#x})")
    if isinstance(pe_sections, list) and not problems:
        lief_names = [s.get("name") for s in lief_info.get("sections", [])]
        pe_names = [s.get("name") for s in pe_sections if isinstance(s, dict)]
        if (
            pe_names
            and lief_names
            and [n.rstrip("\x00") for n in pe_names if isinstance(n, str)]
            != [n.rstrip("\x00") for n in lief_names if isinstance(n, str)]
        ):
            problems.append("section names differ between parsers")
    return problems


class LiefEngine(Engine):
    name = "lief"
    optional = True
    content_engine = True

    def available(self) -> tuple[bool, str | None, str | None]:
        ok, version = _lief_installed()
        if not ok:
            return False, None, "LIEF Python module not installed (pip install lief)"
        return True, version, None

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.identity.file_type in (FileType.PE, FileType.ELF, FileType.MACHO) or ctx.data[
            :4
        ].startswith(_MAGICS)

    def run(self, ctx: ScanContext) -> list[Finding]:
        pe = ctx.details.get("pe") if isinstance(ctx.details.get("pe"), dict) else None
        lief = _get_lief()
        if lief is None:
            raise EngineError("LIEF Python module not available")
        if len(ctx.data) > MAX_LIEF_INPUT:
            raise EngineError(f"file larger than the {MAX_LIEF_INPUT} byte LIEF input limit")
        binary = parse_bytes(ctx.data)
        if binary is None:
            ctx.details["lief"] = {"parsed": False}
            if pe:
                return [
                    ctx.finding(
                        source=self.name,
                        category=ThreatCategory.MALFORMED,
                        kind="indicator",
                        severity=Severity.LOW,
                        confidence=0.5,
                        title="LIEF could not parse a PE that pefile accepted",
                        description=(
                            "Two independent parsers disagree on whether this is a valid PE. Malformed "
                            "headers are sometimes used to confuse analysis tools."
                        ),
                        location="header",
                    )
                ]
            return []
        is_pe = isinstance(binary, lief.PE.Binary)
        info = describe_pe(binary) if is_pe else describe_generic(binary)
        info["parsed"] = True
        findings: list[Finding] = []
        if is_pe and pe:
            problems = cross_check(info, pe)
            info["cross_check"] = problems
            if problems:
                findings.append(
                    ctx.finding(
                        source=self.name,
                        category=ThreatCategory.MALFORMED,
                        kind="indicator",
                        severity=Severity.MEDIUM,
                        confidence=0.5,
                        title="PE parsers disagree about the file structure",
                        description=(
                            "pefile and LIEF interpret this file differently: "
                            + "; ".join(problems)
                            + ". This can indicate a malformed file or deliberate parser confusion "
                            "(anti-analysis). It is not proof of malware."
                        ),
                        evidence={"mismatches": problems},
                        location="header",
                    )
                )
        ctx.details["lief"] = info
        findings.append(
            ctx.finding(
                source=self.name,
                category=ThreatCategory.INFORMATION,
                kind="info",
                severity=Severity.INFO,
                confidence=1.0,
                title=f"LIEF parsed {info.get('format', 'binary')}",
                description=(
                    f"{info.get('section_count', 0)} sections; machine {info.get('machine') or 'unknown'}."
                ),
            )
        )
        return findings
