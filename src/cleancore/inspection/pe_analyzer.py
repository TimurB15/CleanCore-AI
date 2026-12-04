"""Structural PE analysis (pefile): sections, imports, overlay, certificate table, embedded executables.

Everything reported here except embedded-content detections is an *indicator* or *info*: packing,
entropy, imports and section layout are never proof of malice on their own.
"""

from __future__ import annotations

import logging
import math
import struct
from collections import Counter
from typing import Any

from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory

log = logging.getLogger(__name__)

SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000

MAX_IMPORT_DLLS = 512
MAX_IMPORTS_PER_DLL = 4096
MAX_EMBEDDED_CANDIDATES = 4096
MAX_EMBEDDED_PE = 16
MAX_ENTROPY_BYTES = 16 * 1024 * 1024
HIGH_ENTROPY = 7.2

MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C0: "arm", 0x1C4: "armnt", 0x200: "ia64"}

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", "upx!": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack", "aspack": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack", "nsp0": "NsPack", "nsp1": "NsPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".petite": "Petite", "petite": "Petite",
    ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".enigma1": "Enigma", ".enigma2": "Enigma",
    "pec2": "PECompact", "pecompact2": "PECompact", ".pec": "PECompact", ".pec1": "PECompact",
    ".packed": "generic packer", ".perplex": "Perplex", ".yp": "Y0da", ".y0da": "Y0da",
    ".kkrunchy": "kkrunchy", "fsg!": "FSG", ".boom": "Boomerang", ".ccg": "CCG",
}

# Each group: every listed set must contain at least one imported function (A/W suffix ignored).
API_GROUPS: dict[str, dict[str, Any]] = {
    "process_injection": {
        "title": "Process injection API combination",
        "severity": Severity.MEDIUM,
        "requires": [
            {"VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"},
            {"WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"},
            {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
             "QueueUserAPC", "SetThreadContext"},
        ],
    },
    "keylogging": {
        "title": "Keyboard capture API combination",
        "severity": Severity.LOW,
        "requires": [
            {"SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "RegisterRawInputDevices"},
            {"GetForegroundWindow", "GetWindowText", "CallNextHookEx", "MapVirtualKey", "ToUnicode", "ToAscii"},
        ],
    },
    "anti_debug": {
        "title": "Anti-debugging API usage",
        "severity": Severity.LOW,
        "requires": [
            {"CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "ZwQueryInformationProcess"},
            {"NtSetInformationThread", "ZwSetInformationThread", "OutputDebugString", "NtQuerySystemInformation",
             "CheckRemoteDebuggerPresent", "DebugActiveProcess"},
        ],
    },
    "download_execute": {
        "title": "Download-and-execute API combination",
        "severity": Severity.MEDIUM,
        "requires": [
            {"URLDownloadToFile", "URLDownloadToCacheFile", "InternetOpenUrl", "InternetReadFile",
             "HttpSendRequest", "WinHttpSendRequest", "WinHttpReadData"},
            {"WinExec", "ShellExecute", "ShellExecuteEx", "CreateProcess"},
        ],
    },
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:MAX_ENTROPY_BYTES]
    n = len(sample)
    return -sum((c / n) * math.log2(c / n) for c in Counter(sample).values())


def _section_name(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")


def _normalized_api_names(imports: dict[str, list[str]]) -> set[str]:
    names: set[str] = set()
    for funcs in imports.values():
        for f in funcs:
            names.add(f)
            if len(f) > 1 and f[-1] in "AW":
                names.add(f[:-1])
    return names


def match_api_groups(imports: dict[str, list[str]]) -> dict[str, list[str]]:
    """Return group -> matched functions for every suspicious API group fully satisfied."""
    names = _normalized_api_names(imports)
    hits: dict[str, list[str]] = {}
    for group, spec in API_GROUPS.items():
        matched: list[str] = []
        for required in spec["requires"]:
            found = sorted(required & names)
            if not found:
                break
            matched.extend(found)
        else:
            hits[group] = sorted(set(matched))
    return hits


def _pe_header_at(data: bytes, off: int) -> bool:
    """Cheap check: MZ at off whose e_lfanew points at a PE signature within 64 KiB."""
    if data[off : off + 2] != b"MZ" or off + 0x40 > len(data):
        return False
    e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew > 0x10000:
        return False
    return data[off + e_lfanew : off + e_lfanew + 4] == b"PE\x00\x00"


def embedded_pe_extent(blob: bytes) -> tuple[int, bool]:
    """Return (size, parsed_ok) of a PE image that starts at blob[0].

    The size is the end of the last section's raw data (or SizeOfHeaders), bounded by len(blob).
    """
    import pefile

    try:
        pe = pefile.PE(data=blob, fast_load=True)
    except Exception:  # noqa: BLE001 - hostile input must never break the scan
        return len(blob), False
    try:
        end = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        for s in pe.sections:
            if s.SizeOfRawData and s.PointerToRawData:
                end = max(end, int(s.PointerToRawData) + int(s.SizeOfRawData))
        if end <= 0 or end > len(blob):
            return len(blob), end <= len(blob)
        # Include the embedded program's own Authenticode certificate table so the carved image (and its
        # sub-scan) covers exactly what recovery would extract.
        from cleancore.inspection.signatures import security_directory

        sec = security_directory(blob[: min(len(blob), 0x10000)])
        if sec is not None:
            cert_off, cert_size = sec
            if cert_off >= end and cert_off + cert_size <= len(blob):
                end = cert_off + cert_size
        return end, True
    except Exception:  # noqa: BLE001 - hostile input must never break the scan
        return len(blob), False
    finally:
        pe.close()


def find_embedded_pes(data: bytes, start: int, end: int | None = None) -> list[dict[str, Any]]:
    """Locate PE images inside data[start:end] (absolute offsets)."""
    end = len(data) if end is None else min(end, len(data))
    found: list[dict[str, Any]] = []
    pos = start
    candidates = 0
    while pos < end and candidates < MAX_EMBEDDED_CANDIDATES and len(found) < MAX_EMBEDDED_PE:
        idx = data.find(b"MZ", pos, end)
        if idx < 0:
            break
        candidates += 1
        if _pe_header_at(data, idx):
            size, ok = embedded_pe_extent(data[idx:end])
            found.append({"offset": idx, "size": size, "valid": ok})
            pos = idx + max(size, 2)
        else:
            pos = idx + 1
    return found


class PEAnalyzerEngine(Engine):
    name = "pe"
    optional = False
    content_engine = True

    def available(self) -> tuple[bool, str | None, str | None]:
        try:
            import pefile

            return True, getattr(pefile, "__version__", None), None
        except ImportError as exc:
            return False, None, f"pefile not installed: {exc}"

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.identity.file_type == FileType.PE

    # ------------------------------------------------------------------ run
    def run(self, ctx: ScanContext) -> list[Finding]:
        import pefile

        data = ctx.data
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
            return [self._malformed(ctx, f"The PE headers could not be parsed: {exc}")]
        try:
            return self._analyze(ctx, pe)
        finally:
            pe.close()

    def _malformed(self, ctx: ScanContext, msg: str, location: str = "header") -> Finding:
        return ctx.finding(source=self.name, category=ThreatCategory.MALFORMED, kind="info",
                           severity=Severity.INFO, confidence=0.6, title="Malformed PE structure",
                           description=msg[:500], location=location)

    def _analyze(self, ctx: ScanContext, pe: Any) -> list[Finding]:
        import pefile

        data = ctx.data
        size = len(data)
        findings: list[Finding] = []

        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            ])
        except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
            findings.append(self._malformed(ctx, f"Data directories could not be parsed: {exc}"))

        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        is_64 = oh.Magic == 0x20B
        ep = int(oh.AddressOfEntryPoint)

        sections: list[dict[str, Any]] = []
        image_end = min(int(oh.SizeOfHeaders), size)
        for s in pe.sections:
            raw_off, raw_size = int(s.PointerToRawData), int(s.SizeOfRawData)
            lo, hi = min(raw_off, size), min(raw_off + raw_size, size)
            if raw_size and raw_off < size:
                image_end = max(image_end, hi)
            ch = int(s.Characteristics)
            sections.append({
                "name": _section_name(s.Name),
                "virtual_address": int(s.VirtualAddress),
                "virtual_size": int(s.Misc_VirtualSize),
                "raw_offset": raw_off,
                "raw_size": raw_size,
                "entropy": round(shannon_entropy(data[lo:hi]), 4),
                "executable": bool(ch & (SCN_MEM_EXECUTE | SCN_CNT_CODE)),
                "writable": bool(ch & SCN_MEM_WRITE),
            })

        entry_idx = None
        for i, s in enumerate(sections):
            span = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= ep < s["virtual_address"] + span:
                entry_idx = i
                break

        imports = self._imports(pe)
        version_info = self._version_info(pe)

        sec_off = sec_size = 0
        try:
            d = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            sec_off, sec_size = int(d.VirtualAddress), int(d.Size)
        except (IndexError, AttributeError):
            pass
        security_dir = {"offset": sec_off, "size": sec_size} if sec_off and sec_size else None
        signed_end = None
        if security_dir:
            if sec_off + sec_size <= size and sec_off >= image_end:
                signed_end = sec_off + sec_size
            else:
                findings.append(self._malformed(
                    ctx, "The certificate table points outside the file or into the image body.", "overlay"))

        overlay_offset = image_end if image_end < size else None
        overlay_size = size - image_end if overlay_offset is not None else 0

        appended = None
        if signed_end is not None and signed_end < size:
            tail = data[signed_end:]
            all_zero = not any(tail)
            # up to 7 zero bytes after the table are just 8-byte alignment padding
            if not (all_zero and len(tail) < 8):
                appended = {"offset": signed_end, "size": len(tail), "all_zero": all_zero}

        embedded: list[dict[str, Any]] = []
        if overlay_offset is not None:
            embedded = find_embedded_pes(data, overlay_offset)
            if security_dir and signed_end is not None:
                # an MZ inside the PKCS#7 blob is not an appended program
                embedded = [e for e in embedded if not (sec_off <= e["offset"] < signed_end)]

        ctx.details["pe"] = {
            "machine": MACHINES.get(int(fh.Machine), f"0x{int(fh.Machine):04x}"),
            "is_64": is_64,
            "is_dll": bool(int(fh.Characteristics) & 0x2000),
            "timestamp": int(fh.TimeDateStamp),
            "entry_point_rva": ep,
            "entry_section": sections[entry_idx]["name"] if entry_idx is not None else None,
            "sections": sections,
            "imports": imports,
            "overlay_offset": overlay_offset,
            "overlay_size": overlay_size,
            "security_dir": security_dir,
            "signed_end": signed_end,
            "appended_after_signature": appended,
            "embedded_pe": embedded,
            "version_info": version_info,
        }

        findings += self._section_findings(ctx, sections)
        findings += self._entry_findings(ctx, sections, entry_idx, ep, bool(int(fh.Characteristics) & 0x2000))
        findings += self._api_findings(ctx, imports)
        findings += self._embedded_findings(ctx, embedded, appended)
        findings += self._appended_findings(ctx, appended)

        warnings = [w for w in pe.get_warnings() if w][:10]
        if warnings:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.MALFORMED, kind="info", severity=Severity.INFO,
                confidence=0.5, title="PE structure anomalies", description="; ".join(warnings)[:500],
                evidence={"warnings": warnings}, location="header"))
        return findings

    # -------------------------------------------------------------- helpers
    @staticmethod
    def _imports(pe: Any) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:MAX_IMPORT_DLLS]:
            try:
                dll = entry.dll.decode("latin-1", "replace").lower() if entry.dll else "<unnamed>"
            except Exception:
                log.debug("bad import entry", exc_info=True)
                continue
            funcs = out.setdefault(dll, [])
            for imp in entry.imports[:MAX_IMPORTS_PER_DLL]:
                if imp.name:
                    funcs.append(imp.name.decode("latin-1", "replace")[:256])
                elif imp.ordinal is not None:
                    funcs.append(f"ord_{imp.ordinal}")
        return out

    @staticmethod
    def _version_info(pe: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            for fileinfo in getattr(pe, "FileInfo", []) or []:
                for info in fileinfo:
                    if getattr(info, "Key", b"") != b"StringFileInfo":
                        continue
                    for table in info.StringTable:
                        for k, v in table.entries.items():
                            if len(out) >= 64:
                                return out
                            key = k.decode("utf-8", "replace")[:64] if isinstance(k, bytes) else str(k)[:64]
                            val = v.decode("utf-8", "replace")[:256] if isinstance(v, bytes) else str(v)[:256]
                            out.setdefault(key, val)
        except Exception:
            log.debug("version info parse failed", exc_info=True)
        return out

    def _section_findings(self, ctx: ScanContext, sections: list[dict[str, Any]]) -> list[Finding]:
        out: list[Finding] = []
        for s in sections:
            name = s["name"]
            packer = PACKER_SECTIONS.get(name.lower())
            if packer:
                out.append(ctx.finding(
                    source=self.name, category=ThreatCategory.PACKER, kind="indicator", severity=Severity.MEDIUM,
                    confidence=0.7, title=f"Packer section name ({packer})",
                    description=f"Section '{name}' is typical of {packer}. Packing hides code but is also used "
                                "by legitimate software; it is not proof of malware.",
                    evidence={"section": name, "packer": packer}, location=f"section:{name}"))
            elif s["executable"] and s["raw_size"] >= 512 and s["entropy"] >= HIGH_ENTROPY:
                out.append(ctx.finding(
                    source=self.name, category=ThreatCategory.OBFUSCATION, kind="indicator", severity=Severity.LOW,
                    confidence=0.5, title="High-entropy executable section",
                    description=f"Executable section '{name}' has entropy {s['entropy']:.2f}, which suggests "
                                "compressed or encrypted code (packing/obfuscation).",
                    evidence={"section": name, "entropy": s["entropy"]}, location=f"section:{name}"))
        return out

    def _entry_findings(self, ctx: ScanContext, sections: list[dict[str, Any]], idx: int | None,
                        ep: int, is_dll: bool) -> list[Finding]:
        if ep == 0 and is_dll:
            return []
        common = {"source": self.name, "category": ThreatCategory.FILE_INFECTOR, "kind": "indicator"}
        if idx is None:
            return [ctx.finding(**common, severity=Severity.MEDIUM, confidence=0.5,
                                title="Entry point outside all sections",
                                description=f"The entry point RVA 0x{ep:x} is not inside any section.",
                                evidence={"entry_point_rva": ep}, location="header")]
        s = sections[idx]
        out: list[Finding] = []
        if not s["executable"]:
            out.append(ctx.finding(**common, severity=Severity.MEDIUM, confidence=0.5,
                                   title="Entry point in non-executable section",
                                   description=f"Execution starts in section '{s['name']}', which is not marked "
                                               "as code.",
                                   evidence={"entry_section": s["name"]}, location=f"section:{s['name']}"))
        if len(sections) > 1 and idx == len(sections) - 1 and s["writable"]:
            out.append(ctx.finding(**common, severity=Severity.MEDIUM, confidence=0.55,
                                   title="Entry point in last writable section",
                                   description=f"Execution starts in the last section '{s['name']}', which is "
                                               "writable. File infectors commonly append their code this way.",
                                   evidence={"entry_section": s["name"]}, location=f"section:{s['name']}"))
        return out

    def _api_findings(self, ctx: ScanContext, imports: dict[str, list[str]]) -> list[Finding]:
        out: list[Finding] = []
        for group, apis in match_api_groups(imports).items():
            spec = API_GROUPS[group]
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.SUSPICIOUS_API, kind="indicator",
                severity=spec["severity"], confidence=0.4, title=spec["title"],
                description="Imports " + ", ".join(apis) + ". Legitimate software may use these APIs; this is "
                            "context, not proof.",
                evidence={"group": group, "apis": apis}, location="file"))
        return out

    def _embedded_findings(self, ctx: ScanContext, embedded: list[dict[str, Any]],
                           appended: dict[str, Any] | None) -> list[Finding]:
        out: list[Finding] = []
        # content after the signature is scanned as a whole under 'appended_after_signature'
        appended_start = appended["offset"] if appended and not appended["all_zero"] else None
        for e in embedded:
            label = f"embedded_pe@{e['offset']}"
            out.append(ctx.finding(
                source=self.name, category=ThreatCategory.DROPPER, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.6, title="Embedded executable in overlay",
                description=f"A {'valid' if e['valid'] else 'damaged'} PE image of {e['size']} bytes is stored "
                            f"in the overlay at offset {e['offset']}. Installers do this legitimately; droppers "
                            "and prepending file infectors do too.",
                evidence=dict(e), location=label))
            inside_appended = appended_start is not None and e["offset"] >= appended_start
            if ctx.scan_embedded is not None and not inside_appended:
                blob = ctx.data[e["offset"] : e["offset"] + e["size"]]
                out.extend(ctx.scan_embedded(label, blob))
        return out

    def _appended_findings(self, ctx: ScanContext, appended: dict[str, Any] | None) -> list[Finding]:
        if not appended:
            return []
        loc = "appended_after_signature"
        if appended["all_zero"]:
            return [ctx.finding(source=self.name, category=ThreatCategory.APPENDED_PAYLOAD, kind="info",
                                severity=Severity.INFO, confidence=0.5, title="Zero padding after signature",
                                description=f"{appended['size']} zero bytes follow the certificate table.",
                                evidence=dict(appended), location=loc)]
        out = [ctx.finding(
            source=self.name, category=ThreatCategory.APPENDED_PAYLOAD, kind="indicator", severity=Severity.MEDIUM,
            confidence=0.6, title="Data appended after the Authenticode signature",
            description=f"{appended['size']} bytes follow the certificate table at offset {appended['offset']}. "
                        "This data is outside the signed content and can be removed without touching the "
                        "signed program.",
            evidence=dict(appended), location=loc)]
        if ctx.scan_embedded is not None:
            out.extend(ctx.scan_embedded(loc, ctx.data[appended["offset"] :]))
        return out
