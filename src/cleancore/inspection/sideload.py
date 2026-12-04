"""DLL side-loading analysis: relate the analyzed PE to the programs/DLLs next to it on disk.

DLL side-loading abuses a legitimate, validly signed program (the *host*) that loads a DLL from its own folder.
The attacker ships the signed host (often renamed as a lure) plus a payload DLL with the expected file name.
Static signs of the payload: it is unsigned / carries a forged signature, its version identity does not match
its file name, it mimics the export names of the real library and often imports nothing.

Safety: only the user's ORIGINAL folder (``ctx.identity.path``; ``ctx.path`` is a private temp copy) is read.
Sibling files are only read (headers, import/export tables, version info, certificate table) and verified with
WinVerifyTrust; nothing is ever loaded or executed. Work is bounded: at most ``MAX_SIBLINGS`` candidate files,
``MAX_SIBLING_BYTES`` per file, ``MAX_TOTAL_BYTES`` overall and the shared scan deadline.

Reasoning for the single detection this engine emits: a validly signed host that imports (or is a known
side-load host for) a DLL whose own signature is missing/invalid/forged AND whose identity is inconsistent
(renamed, mimicked exports, or no imports at all) is the side-loading pattern itself, not one weak indicator.
"""

from __future__ import annotations

import functools
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory
from cleancore.inspection import pe_analyzer as pa
from cleancore.inspection.signatures import security_directory, verify_file

log = logging.getLogger(__name__)

MAX_SIBLINGS = 200
MAX_DIR_ENTRIES = 5000
MAX_SIBLING_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_CERT_TABLE = 1024 * 1024
MAX_CHECKED_IMPORTS = 32
PE_SUFFIXES = (".exe", ".dll")

# DLL name -> program identities (file name or OriginalFilename, lower case) known to load it from their own
# folder and publicly documented as abused for side-loading. Import-table matching covers everything else.
KNOWN_SIDELOAD_HOSTS: dict[str, frozenset[str]] = {
    "libcurl.dll": frozenset({"gup.exe"}),               # Notepad++ WinGup updater
    "mpclient.dll": frozenset({"msmpeng.exe"}),          # Defender engine copied out of its folder
    "wsc.dll": frozenset({"wsc_proxy.exe"}),             # Avast
    "goopdate.dll": frozenset({"googleupdate.exe"}),
    "libvlc.dll": frozenset({"vlc.exe"}),
    "vmtools.dll": frozenset({"vmtoolsd.exe"}),
    "version.dll": frozenset(),
}

_FALLBACK_KNOWN_DLLS = frozenset({
    "advapi32.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll", "coml2.dll", "difxapi.dll", "gdi32.dll",
    "gdiplus.dll", "imagehlp.dll", "imm32.dll", "kernel32.dll", "kernelbase.dll", "msctf.dll", "msvcrt.dll",
    "normaliz.dll", "nsi.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll", "psapi.dll", "rpcrt4.dll",
    "sechost.dll", "setupapi.dll", "shcore.dll", "shell32.dll", "shlwapi.dll", "user32.dll", "wldap32.dll",
    "wow64.dll", "wow64win.dll", "ws2_32.dll", "win32u.dll", "gdi32full.dll", "ucrtbase.dll", "msvcp_win.dll",
})


@functools.lru_cache(maxsize=1)
def known_dlls() -> frozenset[str]:
    """KnownDLLs are always loaded from System32, so a copy next to a program cannot be side-loaded."""
    names = set(_FALLBACK_KNOWN_DLLS)
    if sys.platform == "win32":
        try:
            import winreg

            key = r"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                for i in range(256):
                    try:
                        _, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    if isinstance(value, str) and value.lower().endswith(".dll"):
                        names.add(value.lower())
        except OSError:
            log.debug("KnownDLLs registry key unavailable", exc_info=True)
    return frozenset(names)


def is_system_directory(folder: Path) -> bool:
    """System32/SysWOW64/WinSxS: DLLs there are where Windows expects them; that is not side-loading."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    try:
        f = os.path.normcase(str(folder.resolve()))
    except OSError:
        f = os.path.normcase(str(folder))
    for sub in ("System32", "SysWOW64", "WinSxS", "Sysnative"):
        base = os.path.normcase(os.path.join(root, sub))
        if f == base or f.startswith(base + os.sep):
            return True
    return False


@dataclass
class _Budget:
    bytes_left: int = MAX_TOTAL_BYTES
    reads: int = 0
    truncated: bool = False
    reasons: list[str] = field(default_factory=list)


@dataclass
class PEFacts:
    """What the side-loading logic needs to know about one sibling PE (never executed)."""

    path: Path
    name: str
    is_dll: bool
    imports: set[str]
    version_info: dict[str, str]
    signals: dict[str, Any]

    @property
    def original_filename(self) -> str:
        return self.version_info.get("OriginalFilename", "").strip().lower()


def assess_pe_file(path: Path, *, with_signals: bool, budget: _Budget | None = None) -> PEFacts | None:
    """Parse a sibling PE from disk (bounded read, hostile-input safe). Returns None if it is not a PE."""
    import pefile

    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(4096)
            if head[:2] != b"MZ":
                return None
            want = min(size, MAX_SIBLING_BYTES)
            if budget is not None:
                if budget.bytes_left < want:
                    budget.truncated = True
                    budget.reasons.append(f"read budget exhausted at {path.name}")
                    return None
                budget.bytes_left -= want
                budget.reads += 1
            fh.seek(0)
            data = fh.read(want)
            cert_table: bytes | None = None
            sec = security_directory(head)
            if with_signals and sec is not None:
                off, sz = sec
                if off + sz <= len(data):
                    cert_table = data[off : off + sz]
                elif off < size:
                    fh.seek(off)
                    cert_table = fh.read(min(sz, MAX_CERT_TABLE))
    except OSError:
        log.debug("cannot read sibling %s", path, exc_info=True)
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:  # noqa: BLE001 - hostile input must never break the scan
        return None
    try:
        try:
            pe.parse_data_directories(directories=pa.parsed_directories())
        except Exception:
            log.debug("sibling directories failed to parse", exc_info=True)
        is_dll = bool(int(pe.FILE_HEADER.Characteristics) & 0x2000)
        imports = set(pa.PEAnalyzerEngine._imports(pe)) | set(pa.delay_import_dlls(pe))
        version_info = pa.PEAnalyzerEngine._version_info(pe)
        signals: dict[str, Any] = {}
        if with_signals:
            sections = []
            for s in pe.sections:
                raw_off, raw_size = int(s.PointerToRawData), int(s.SizeOfRawData)
                lo, hi = min(raw_off, len(data)), min(raw_off + raw_size, len(data))
                ch = int(s.Characteristics)
                sections.append({"name": pa._section_name(s.Name), "raw_size": raw_size,
                                 "entropy": round(pa.shannon_entropy(data[lo:hi]), 4),
                                 "executable": bool(ch & (pa.SCN_MEM_EXECUTE | pa.SCN_CNT_CODE))})
            exports, total, forwarded = pa.pe_exports(pe)
            signals = pa.compute_signals(
                file_name=path.name, is_dll=is_dll, has_imports=pa.has_import_directory(pe), exports=exports,
                export_total=total, forwarded=forwarded, version_info=version_info, sections=sections,
                file_size=size, cert_table=cert_table, subsystem=int(pe.OPTIONAL_HEADER.Subsystem))
        return PEFacts(path=path, name=path.name, is_dll=is_dll, imports=imports, version_info=version_info,
                       signals=signals)
    except Exception:
        log.debug("sibling analysis failed", exc_info=True)
        return None
    finally:
        pe.close()


def payload_reasons(signals: dict[str, Any]) -> list[str]:
    """Identity inconsistencies that make an untrusted DLL look like a side-loading payload."""
    labels = {
        pa.SIGNAL_IDENTITY_MASQUERADE: "file name does not match its version identity",
        pa.SIGNAL_LIBRARY_MIMICRY: "exports mimic another library under a different identity",
        pa.SIGNAL_ZERO_IMPORT_DLL: "exports functions but imports nothing",
    }
    return [label for key, label in labels.items() if key in signals]


def untrusted(sig_status: str | None, signals: dict[str, Any]) -> bool:
    return sig_status in ("unsigned", "invalid") or pa.SIGNAL_FORGED_SIGNATURE in signals


def _list_siblings(folder: Path, self_name: str) -> tuple[dict[str, Path], bool]:
    """lower-case name -> path for .exe/.dll files next to the analyzed file (bounded)."""
    out: dict[str, Path] = {}
    truncated = False
    seen = 0
    try:
        with os.scandir(folder) as it:
            for entry in it:
                seen += 1
                if seen > MAX_DIR_ENTRIES or len(out) >= MAX_SIBLINGS:
                    truncated = True
                    break
                name = entry.name
                low = name.lower()
                if low == self_name or not low.endswith(PE_SUFFIXES):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                out[low] = Path(entry.path)
    except OSError:
        log.debug("cannot list %s", folder, exc_info=True)
    return out, truncated


class SideloadEngine(Engine):
    name = "sideload"
    optional = False
    content_engine = False

    def applies(self, ctx: ScanContext) -> bool:
        if ctx.identity.file_type != FileType.PE or ctx.depth != 0 or ctx.path is None:
            return False
        return "pe" in ctx.details and not ctx.identity.path.startswith("<memory>")

    def run(self, ctx: ScanContext) -> list[Finding]:
        original = Path(ctx.identity.path)
        folder = original.parent
        pe = ctx.details.get("pe") or {}
        info: dict[str, Any] = {"role": "dll" if pe.get("is_dll") else "exe", "folder": str(folder),
                                "siblings_examined": 0, "truncated": False}
        ctx.details["sideload"] = info
        if not folder.is_dir():
            info["skipped"] = "original folder is not accessible"
            return []
        if is_system_directory(folder):
            info["skipped"] = "file is in a Windows system directory"
            return []
        siblings, truncated = _list_siblings(folder, original.name.lower())
        info["truncated"] = truncated
        budget = _Budget()
        try:
            if pe.get("is_dll"):
                return self._as_dll(ctx, original, siblings, info, budget)
            return self._as_exe(ctx, siblings, info, budget)
        finally:
            info["bytes_read"] = MAX_TOTAL_BYTES - budget.bytes_left
            if budget.truncated:
                info["truncated"] = True
                info["budget_reasons"] = budget.reasons[:5]

    def _expired(self, ctx: ScanContext) -> bool:
        return ctx.budget is not None and ctx.budget.expired()

    # ------------------------------------------------------------ analyzed file is a DLL
    def _as_dll(self, ctx: ScanContext, original: Path, siblings: dict[str, Path], info: dict[str, Any],
                budget: _Budget) -> list[Finding]:
        dll_name = original.name.lower()
        known = KNOWN_SIDELOAD_HOSTS.get(dll_name, frozenset())
        signals = ctx.details["pe"].get("signals") or {}
        sig_status = (ctx.details.get("signature") or {}).get("status")
        hosts: list[dict[str, Any]] = []
        for low, path in siblings.items():
            if not low.endswith(".exe"):
                continue
            if self._expired(ctx):
                info["truncated"] = True
                break
            facts = assess_pe_file(path, with_signals=False, budget=budget)
            info["siblings_examined"] += 1
            if facts is None or facts.is_dll:
                continue
            relation = None
            if dll_name in facts.imports:
                relation = "imports this DLL"
            elif low in known or facts.original_filename in known:
                relation = "known side-loading host for this DLL name"
            if relation is None:
                continue
            sig = verify_file(path)
            hosts.append({"name": path.name, "relation": relation, "signature": sig.status,
                          "identity": {k: facts.version_info[k] for k in
                                       ("OriginalFilename", "CompanyName", "ProductName") if k in facts.version_info}})
        info["hosts"] = hosts
        info["dll_signature"] = sig_status
        reasons = payload_reasons(signals)
        is_untrusted = untrusted(sig_status, signals)
        info["payload_reasons"] = reasons
        if not hosts or not is_untrusted or not reasons:
            return []
        trust_reason = ("forged/stub signature" if pa.SIGNAL_FORGED_SIGNATURE in signals
                        else f"signature {sig_status}")
        all_reasons = [trust_reason, *reasons]
        signed = [h for h in hosts if h["signature"] == "valid"]
        out: list[Finding] = []
        if signed:
            host = signed[0]
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.SIDELOADING, kind="detection", severity=Severity.HIGH,
                confidence=0.8, title=f"DLL side-loading payload next to signed host {host['name']}",
                description=(f"'{original.name}' sits next to the validly signed program '{host['name']}', which "
                             f"{host['relation']}. The DLL itself is not trustworthy: " + "; ".join(all_reasons)
                             + ". Starting the signed program would load and run this DLL.")[:800],
                evidence={"host": host, "other_hosts": signed[1:5], "dll_signature": sig_status,
                          "reasons": all_reasons},
                location="file",
                recommended_action=(f"Do not run '{host['name']}' from this folder. The signed program is likely "
                                    "legitimate; this DLL is the payload. Quarantine the DLL.")))
        else:
            host = hosts[0]
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.SIDELOADING, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.5, title=f"Untrusted DLL is loaded by sibling program {host['name']}",
                description=(f"'{host['name']}' ({host['relation']}; signature {host['signature']}) would load "
                             f"'{original.name}', and the DLL is not trustworthy: " + "; ".join(all_reasons)
                             + ".")[:800],
                evidence={"host": host, "dll_signature": sig_status, "reasons": all_reasons}, location="file"))
        return out

    # ------------------------------------------------------------ analyzed file is an EXE
    def _as_exe(self, ctx: ScanContext, siblings: dict[str, Path], info: dict[str, Any],
                budget: _Budget) -> list[Finding]:
        pe = ctx.details["pe"]
        out: list[Finding] = []
        sig_status = (ctx.details.get("signature") or {}).get("status")
        signals = pe.get("signals") or {}
        if sig_status == "valid" and pa.SIGNAL_IDENTITY_MASQUERADE in signals:
            claimed = signals[pa.SIGNAL_IDENTITY_MASQUERADE]["claimed"]
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.SIDELOADING, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.5, title="Renamed signed program (common side-loading lure)",
                description=(f"This validly signed program was renamed to '{ctx.identity.name}' but its version "
                             f"information says {claimed}. Side-loading kits rename a trusted signed program to "
                             "something enticing; check the DLLs next to it.")[:800],
                evidence={"signal": "renamed_signed_program", "claimed": claimed}, location="file"))

        imported = list(dict.fromkeys([*pe.get("imports", {}), *pe.get("delay_imports", [])]))
        kd = known_dlls()
        checked: list[dict[str, Any]] = []
        for dll in imported:
            low = dll.lower()
            if len(checked) >= MAX_CHECKED_IMPORTS:
                info["truncated"] = True
                break
            if low.startswith(("api-ms-", "ext-ms-")) or low in kd or low not in siblings:
                continue
            if self._expired(ctx):
                info["truncated"] = True
                break
            path = siblings[low]
            facts = assess_pe_file(path, with_signals=True, budget=budget)
            info["siblings_examined"] += 1
            if facts is None:
                continue
            sig = verify_file(path)
            reasons = payload_reasons(facts.signals)
            bad = untrusted(sig.status, facts.signals) and bool(reasons)
            checked.append({"name": path.name, "signature": sig.status, "signals": sorted(facts.signals),
                            "suspicious": bad})
            if not bad:
                continue
            trust = ("forged/stub signature" if pa.SIGNAL_FORGED_SIGNATURE in facts.signals
                     else f"signature {sig.status}")
            all_reasons = [trust, *reasons]
            # Correlated: a signed/unsigned program that loads an untrusted, identity-inconsistent DLL from its own
            # folder is the side-loading setup; reported as an indicator on the EXE (the EXE may be legitimate)
            # but strong enough for a SUSPICIOUS verdict.
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.SIDELOADING, kind="indicator", severity=Severity.HIGH,
                confidence=0.7, title=f"Loads a suspicious side-loaded DLL: {path.name}",
                description=(f"This program imports '{path.name}', and a file of that name next to it is not "
                             "trustworthy: " + "; ".join(all_reasons) + ".")[:800],
                evidence={"correlated": True, "dll": path.name, "dll_signature": sig.status,
                          "dll_identity": {k: facts.version_info[k] for k in
                                           ("OriginalFilename", "InternalName", "CompanyName", "ProductName")
                                           if k in facts.version_info},
                          "reasons": all_reasons, "exe_signature": sig_status},
                location="file",
                recommended_action=(f"This program is likely a legitimate {'signed ' if sig_status == 'valid' else ''}"
                                    f"host abused for DLL side-loading; '{path.name}' is the likely payload. Do not "
                                    "run the program from this folder; analyze and quarantine the DLL.")))
        info["imported_siblings"] = checked
        return out
