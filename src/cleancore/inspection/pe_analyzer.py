"""Structural PE analysis (pefile): sections, imports, overlay, certificate table, embedded executables.

Everything reported here except embedded-content detections is an *indicator* or *info*: packing,
entropy, imports, section layout, renamed files and odd signatures are never proof of malice on their own.
The one exception is the correlation step (core/correlation.py): several STRONG identity/masquerade signals
in the same PE (forged signature stub + zero-import DLL + library-mimicking exports + ...) together form a
detection, because legitimate software practically never combines them.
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


# =============================================================== identity / masquerade signals
# These helpers are pure functions over already-parsed data so the side-loading engine can apply the same
# logic to sibling files. Every signal on its own is an INDICATOR (legitimate software can show any one of
# them); only strong signals that co-occur in the same PE are escalated by core/correlation.py.

MAX_EXPORT_NAMES = 512
"""Export names kept in details["pe"]["exports"] (pefile itself stops at 8192 symbols)."""

SIGNAL_FORGED_SIGNATURE = "forged_signature"
SIGNAL_ZERO_IMPORT_DLL = "zero_import_dll"
SIGNAL_LIBRARY_MIMICRY = "library_mimicry"
SIGNAL_IDENTITY_MASQUERADE = "identity_masquerade"
SIGNAL_NONSTANDARD_SECTION = "nonstandard_section"
SIGNAL_FILE_INFLATION = "file_inflation"

_PE_EXTENSIONS = (".dll", ".exe", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".pyd", ".mui", ".com", ".ax",
                  ".tlb", ".winmd", ".node")

# Section names emitted by common compilers, linkers and runtimes (MSVC, clang/lld, MinGW/GCC, Delphi, Go,
# Rust, .NET, drivers, Detours). Anything else is merely *unusual* (LOW). Packer names are handled separately.
KNOWN_SECTIONS = frozenset({
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".pdata", ".xdata", ".rsrc", ".reloc", ".tls",
    ".crt", ".debug", ".didat", ".gfids", ".giats", ".gljmp", ".gxfg", ".gehcont", ".00cfg", ".retplne",
    ".voltbl", ".mrdata", ".orpc", ".ndr64", ".wpp_sf", ".sxdata", ".textbss", ".rodata", ".eh_fram",
    ".eh_frame", ".fptable", "fothk", "_rdata", ".shared", ".sdata", ".srdata", ".cfguard", ".hexpthk",
    ".a64xrm", ".tm", ".detourc", ".detourd", ".itext", ".didata", "code", "data", "bss", ".symtab",
    ".noptrda", ".noptrbs", ".typelin", ".itablin", ".gopclnt", ".gosymta", ".buildid", ".zdebug", ".cormeta",
    ".sbss", ".init", ".fini", ".ctors", ".dtors", ".jcr", ".gcc_exc", ".stab", ".stabstr", ".rtc", ".cdata",
    ".nep", ".imrsiv", ".isoapis", ".rodata1", ".data1", ".ndata", ".qtmetad", ".qtmimed", ".qtversi",
    ".rodata.", "init", "page", ".edata1", ".pdata1", ".minatl", "minatl", ".atl", "atl", ".mixcrt",
    ".rtext", ".tracesu", ".bootdat", ".guids", ".lpdata", ".xbld", ".kdata", "_text", "_data", "_bss",
    ".wixburn", ".tls$", ".chpe", ".hybrid_", ".apiset", ".imports", ".stub", ".rossym", ".freestd",
    ".cfg", ".msvcjmc", ".jmc", "gfids", "_wpp_sf", ".no_bbt", ".drt", "pyruntim",
})
_KNOWN_SECTION_PREFIXES = ("page", ".debug_", ".zdebug_", "/", ".text$", ".data$", ".rdata$", ".idata$",
                           ".gnu", ".rela", ".note", ".llvm", ".go.", ".lto_")

INFLATION_MIN_SECTION = 8 * 1024 * 1024
INFLATION_MIN_FILE = 1024 * 1024
INFLATION_MAX_ENTROPY = 6.5
MIN_REAL_AUTHENTICODE = 1024
"""A real Authenticode PKCS#7 (signer certificate + chain + signed attributes) is several KiB."""

_OID_SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")  # 1.2.840.113549.1.7.2

# Exports that make a DLL look like a well-known third-party library. prefixes, product keywords that a
# genuine build of that library carries in its version info, and the minimum number of matching exports.
LIBRARY_EXPORT_PREFIXES: list[dict[str, Any]] = [
    {"library": "libcurl", "prefixes": ("curl_",), "keywords": ("curl",), "min": 5},
    {"library": "sqlite3", "prefixes": ("sqlite3_",), "keywords": ("sqlite",), "min": 10},
    {"library": "python", "prefixes": ("Py", "_Py"), "keywords": ("python",), "min": 50},
    {"library": "lua", "prefixes": ("lua_", "luaL_", "luaopen_"), "keywords": ("lua",), "min": 10},
]
# Export sets of system DLLs that are commonly side-loaded / proxied next to a signed host.
SYSTEM_DLL_EXPORTS: dict[str, frozenset[str]] = {
    "version": frozenset({"GetFileVersionInfoA", "GetFileVersionInfoW", "GetFileVersionInfoSizeA",
                          "GetFileVersionInfoSizeW", "GetFileVersionInfoExA", "GetFileVersionInfoExW",
                          "GetFileVersionInfoSizeExA", "GetFileVersionInfoSizeExW", "VerQueryValueA",
                          "VerQueryValueW", "VerFindFileA", "VerFindFileW", "VerInstallFileA", "VerInstallFileW",
                          "VerLanguageNameA", "VerLanguageNameW", "GetFileVersionInfoByHandle"}),
    "dbghelp": frozenset({"MiniDumpWriteDump", "MiniDumpReadDumpStream", "SymInitialize", "SymInitializeW",
                          "SymCleanup", "SymFromAddr", "SymFromAddrW", "StackWalk64", "StackWalkEx",
                          "SymGetModuleInfo64", "SymLoadModuleEx", "SymLoadModuleExW", "SymSetOptions",
                          "SymGetOptions", "SymFunctionTableAccess64", "SymGetModuleBase64", "ImageNtHeader",
                          "UnDecorateSymbolName", "SymGetLineFromAddr64", "SymSetSearchPathW"}),
    "winhttp": frozenset({"WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest",
                          "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpCloseHandle", "WinHttpQueryHeaders",
                          "WinHttpSetOption", "WinHttpQueryOption", "WinHttpCrackUrl", "WinHttpGetProxyForUrl",
                          "WinHttpSetTimeouts", "WinHttpWriteData", "WinHttpQueryDataAvailable"}),
    "wtsapi32": frozenset({"WTSEnumerateSessionsW", "WTSEnumerateSessionsA", "WTSQuerySessionInformationW",
                           "WTSQuerySessionInformationA", "WTSFreeMemory", "WTSQueryUserToken",
                           "WTSRegisterSessionNotification", "WTSUnRegisterSessionNotification", "WTSOpenServerW",
                           "WTSCloseServer", "WTSSendMessageW", "WTSEnumerateProcessesW"}),
    "userenv": frozenset({"CreateEnvironmentBlock", "DestroyEnvironmentBlock", "GetUserProfileDirectoryW",
                          "GetUserProfileDirectoryA", "LoadUserProfileW", "UnloadUserProfile",
                          "ExpandEnvironmentStringsForUserW", "GetProfilesDirectoryW", "GetProfileType",
                          "GetAllUsersProfileDirectoryW", "GetDefaultUserProfileDirectoryW"}),
    "cryptbase": frozenset({"SystemFunction001", "SystemFunction002", "SystemFunction003", "SystemFunction004",
                            "SystemFunction005", "SystemFunction028", "SystemFunction029", "SystemFunction034",
                            "SystemFunction036", "SystemFunction040", "SystemFunction041"}),
    "dwmapi": frozenset({"DwmExtendFrameIntoClientArea", "DwmIsCompositionEnabled", "DwmSetWindowAttribute",
                         "DwmGetWindowAttribute", "DwmEnableBlurBehindWindow", "DwmFlush", "DwmDefWindowProc",
                         "DwmGetColorizationColor", "DwmEnableComposition", "DwmInvalidateIconicBitmaps"}),
    "uxtheme": frozenset({"OpenThemeData", "CloseThemeData", "DrawThemeBackground", "DrawThemeText",
                          "GetThemeColor", "IsThemeActive", "SetWindowTheme", "IsAppThemed", "GetThemePartSize",
                          "GetThemeMargins", "DrawThemeParentBackground", "EnableThemeDialogTexture",
                          "GetWindowTheme", "OpenThemeDataForDpi", "BufferedPaintInit"}),
    "msimg32": frozenset({"AlphaBlend", "GradientFill", "TransparentBlt", "vSetDdrawflag", "DllInitialize"}),
    "winmm": frozenset({"timeGetTime", "timeBeginPeriod", "timeEndPeriod", "PlaySoundW", "PlaySoundA",
                        "waveOutOpen", "waveOutWrite", "waveOutClose", "mciSendStringW", "midiOutOpen",
                        "timeSetEvent", "timeKillEvent", "waveInOpen"}),
}
SYSTEM_DLL_MIN_HITS = 3
LIBRARY_DOMINANCE = 0.5
"""Fraction of the DLL's named exports that must belong to the mimicked library."""


def name_stem(name: str) -> str:
    """Lower-case file name without PE-ish extensions, download suffixes ' (1)' and non-alphanumerics."""
    n = name.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    changed = True
    while changed:
        changed = False
        for ext in _PE_EXTENSIONS:
            if n.endswith(ext) and len(n) > len(ext):
                n, changed = n[: -len(ext)], True
    n = n.rstrip()
    if n.endswith(")") and " (" in n:
        head, _, tail = n.rpartition(" (")
        if tail[:-1].isdigit():
            n = head
    return "".join(ch for ch in n if ch.isalnum())


def _stems_match(a: str, b: str) -> bool:
    if not a or not b:
        return False
    if a == b:
        return True
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    # 'python' vs 'pythonlauncher', 'libcurl' vs 'libcurlx64', 'py' vs 'python';
    # 'microsoftuevmodernappagent' vs 'modernappagent' (namespace-prefixed renames)
    return (len(short) >= 2 and long_.startswith(short)) or (len(short) >= 4 and long_.endswith(short))


def identity_mismatch(file_name: str, version_info: dict[str, str]) -> dict[str, Any] | None:
    """Return evidence when the file name matches neither OriginalFilename nor InternalName (or None).

    Renaming happens legitimately (download managers, installers), so this is only ever a LOW indicator on
    its own. It is a building block of the side-loading and correlation logic.
    """
    claimed = {k: version_info.get(k, "") for k in ("OriginalFilename", "InternalName") if version_info.get(k)}
    if not claimed:
        return None
    stem = name_stem(file_name)
    if not stem:
        return None
    stems = {k: name_stem(v) for k, v in claimed.items()}
    if any(_stems_match(stem, s) for s in stems.values() if s):
        return None
    return {"file_name": file_name[:256], "claimed": {k: v[:256] for k, v in claimed.items()}}


def _identity_text(version_info: dict[str, str]) -> str:
    keys = ("OriginalFilename", "InternalName", "ProductName", "FileDescription")
    return " ".join(version_info.get(k, "") for k in keys).lower()


def library_mimicry(export_names: list[str], version_info: dict[str, str]) -> dict[str, Any] | None:
    """Exports dominated by a well-known library's API while the version identity claims another product.

    No version info means the file makes no identity claim, so nothing is reported (the side-loading engine
    covers that case through the host relationship).
    """
    if not export_names or not version_info:
        return None
    named = [n for n in export_names if n]
    if not named:
        return None
    text = _identity_text(version_info)
    stems = {name_stem(version_info.get(k, "")) for k in ("OriginalFilename", "InternalName")} - {""}
    if not text.strip():
        return None
    for spec in LIBRARY_EXPORT_PREFIXES:
        hits = [n for n in named if n.startswith(spec["prefixes"])]
        if len(hits) >= spec["min"] and len(hits) >= LIBRARY_DOMINANCE * len(named):
            if any(k in text for k in spec["keywords"]):
                return None
            return {"library": spec["library"], "matching_exports": len(hits), "examples": sorted(hits)[:8],
                    "claimed_identity": {k: version_info[k][:256] for k in
                                         ("OriginalFilename", "InternalName", "ProductName", "CompanyName")
                                         if version_info.get(k)}}
    names = set(named)
    for lib, exports in SYSTEM_DLL_EXPORTS.items():
        hits = sorted(names & exports)
        if len(hits) >= SYSTEM_DLL_MIN_HITS and len(hits) >= LIBRARY_DOMINANCE * len(names):
            if lib in stems or lib in text:
                return None
            return {"library": f"{lib}.dll", "matching_exports": len(hits), "examples": hits[:8],
                    "claimed_identity": {k: version_info[k][:256] for k in
                                         ("OriginalFilename", "InternalName", "ProductName", "CompanyName")
                                         if version_info.get(k)}}
    return None


def nonstandard_sections(sections: list[dict[str, Any]]) -> list[str]:
    out = []
    for s in sections:
        name = s["name"]
        low = name.lower().strip()
        if not low or low in KNOWN_SECTIONS or low in PACKER_SECTIONS or low.startswith(_KNOWN_SECTION_PREFIXES):
            continue
        out.append(name)
    return out[:16]


def file_inflation(sections: list[dict[str, Any]], file_size: int) -> dict[str, Any] | None:
    """One non-resource data section dominating a large file with low/mid entropy (padding or encoded blob).

    Inflated files evade scanners and sandboxes with upload/size limits. High-entropy blobs are left to the
    packer/entropy checks.
    """
    if file_size < INFLATION_MIN_FILE:
        return None
    for s in sections:
        if s["executable"] or s["name"].lower() == ".rsrc":
            continue
        raw = s["raw_size"]
        share = raw / file_size if file_size else 0.0
        big = raw >= INFLATION_MIN_SECTION and share >= 0.6
        dominant = share > 0.9
        if (big or dominant) and s["entropy"] < INFLATION_MAX_ENTROPY:
            return {"section": s["name"], "raw_size": raw, "file_size": file_size, "share": round(share, 3),
                    "entropy": s["entropy"]}
    return None


def _der_length(buf: bytes, pos: int) -> tuple[int, int] | None:
    """Return (length, header end) for the DER length at buf[pos], or None."""
    if pos >= len(buf):
        return None
    first = buf[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    if n == 0 or n > 4 or pos + 1 + n > len(buf):
        return None
    return int.from_bytes(buf[pos + 1 : pos + 1 + n], "big"), pos + 1 + n


def certificate_problem(table: bytes) -> str | None:
    """Return why a certificate table cannot be a real Authenticode signature, or None if it is plausible.

    Plausible = WIN_CERTIFICATE of type PKCS_SIGNED_DATA, total >= 1 KiB, whose payload is a DER SEQUENCE
    (fitting in the table) that starts with the PKCS#7 signedData OID. This is a structural sanity check
    only; cryptographic validity is WinVerifyTrust's job.
    """
    if len(table) < MIN_REAL_AUTHENTICODE:
        return f"certificate table is only {len(table)} bytes (a real Authenticode signature is several KiB)"
    if len(table) < 8:
        return "certificate table is truncated"
    length, _revision, ctype = struct.unpack_from("<IHH", table, 0)
    if length < 8 or length > len(table):
        return f"WIN_CERTIFICATE length {length} is inconsistent with the table size {len(table)}"
    if ctype != 0x0002:
        return f"certificate type 0x{ctype:04x} is not PKCS_SIGNED_DATA"
    blob = table[8:length]
    if not blob or blob[0] != 0x30:
        return "certificate payload is not a DER SEQUENCE"
    parsed = _der_length(blob, 1)
    if parsed is None:
        return "certificate payload has an invalid DER length"
    seq_len, hdr_end = parsed
    if hdr_end + seq_len > len(blob):
        return "certificate payload DER length exceeds the certificate table"
    if blob[hdr_end : hdr_end + len(_OID_SIGNED_DATA)] != _OID_SIGNED_DATA:
        return "certificate payload is not PKCS#7 signedData"
    return None


def pe_exports(pe: Any) -> tuple[list[str], int, int]:
    """Return (export names capped, total export count, forwarded export count)."""
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is None:
        return [], 0, 0
    names: list[str] = []
    total = forwarded = 0
    for sym in getattr(exp, "symbols", []) or []:
        total += 1
        if getattr(sym, "forwarder", None):
            forwarded += 1
        if sym.name and len(names) < MAX_EXPORT_NAMES:
            names.append(sym.name.decode("latin-1", "replace")[:256])
    return names, total, forwarded


GUI_CUI_SUBSYSTEMS = (2, 3)
"""IMAGE_SUBSYSTEM_WINDOWS_GUI / _CUI. Native, EFI and boot images legitimately import nothing."""


def zero_import_dll(is_dll: bool, has_imports: bool, export_total: int, forwarded: int,
                    sections: list[dict[str, Any]], subsystem: int = 2) -> bool:
    """A code-bearing DLL that exports functions but imports nothing at all.

    Compiled DLLs always import at least kernel32/ntdll; having none means every API is resolved at run time
    (PEB walking / hashing), which is typical of shellcode loaders. Forwarder-only DLLs (api-ms-win-*) and
    resource-only DLLs are excluded, as are native/boot images (keyboard layouts, kernel debugger transports)
    and DLLs with almost no code.
    """
    if not is_dll or has_imports or export_total == 0 or export_total == forwarded:
        return False
    if subsystem not in GUI_CUI_SUBSYSTEMS:
        return False
    return any(s["executable"] and s["raw_size"] >= 4096 for s in sections)


def parsed_directories() -> list[int]:
    """Data directories parsed by the analyzer (imports, delay imports, exports, resources/version info)."""
    import pefile

    return [pefile.DIRECTORY_ENTRY[k] for k in (
        "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
        "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_RESOURCE")]


def delay_import_dlls(pe: Any) -> list[str]:
    out: list[str] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])[:MAX_IMPORT_DLLS]:
        try:
            if entry.dll:
                out.append(entry.dll.decode("latin-1", "replace").lower()[:256])
        except Exception:
            log.debug("bad delay import entry", exc_info=True)
    return out


def has_import_directory(pe: Any) -> bool:
    """True if the PE declares any (regular or delay-load) imports."""
    return bool(getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None))


def compute_signals(*, file_name: str, is_dll: bool, has_imports: bool, exports: list[str], export_total: int,
                    forwarded: int, version_info: dict[str, str], sections: list[dict[str, Any]],
                    file_size: int, cert_table: bytes | None, subsystem: int = 2) -> dict[str, Any]:
    """All identity/masquerade signals of one PE: signal name -> evidence dict (absent = not present)."""
    signals: dict[str, Any] = {}
    if cert_table is not None:
        problem = certificate_problem(cert_table)
        if problem:
            signals[SIGNAL_FORGED_SIGNATURE] = {"reason": problem, "table_size": len(cert_table)}
    if zero_import_dll(is_dll, has_imports, export_total, forwarded, sections, subsystem):
        signals[SIGNAL_ZERO_IMPORT_DLL] = {"exports": export_total, "examples": exports[:8]}
    if is_dll:
        mim = library_mimicry(exports, version_info)
        if mim:
            signals[SIGNAL_LIBRARY_MIMICRY] = mim
    mis = identity_mismatch(file_name, version_info)
    if mis:
        signals[SIGNAL_IDENTITY_MASQUERADE] = mis
    odd = nonstandard_sections(sections)
    if odd:
        signals[SIGNAL_NONSTANDARD_SECTION] = {"sections": odd}
    infl = file_inflation(sections, file_size)
    if infl:
        signals[SIGNAL_FILE_INFLATION] = infl
    return signals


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
        # No heavy import at start-up: run() imports pefile when a PE is actually analyzed.
        import importlib.metadata
        import importlib.util

        if importlib.util.find_spec("pefile") is None:
            return False, None, "pefile not installed"
        try:
            return True, importlib.metadata.version("pefile"), None
        except importlib.metadata.PackageNotFoundError:
            return True, None, None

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
            pe.parse_data_directories(directories=parsed_directories())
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

        is_dll = bool(int(fh.Characteristics) & 0x2000)
        exports, export_total, forwarded = pe_exports(pe)
        cert_table = data[sec_off : min(size, sec_off + sec_size)] if security_dir else None
        signals = compute_signals(
            file_name=ctx.identity.name, is_dll=is_dll, has_imports=has_import_directory(pe), exports=exports,
            export_total=export_total, forwarded=forwarded, version_info=version_info, sections=sections,
            file_size=size, cert_table=cert_table, subsystem=int(oh.Subsystem))
        ctx.details["pe"].update({
            "exports": exports,
            "export_count": export_total,
            "delay_imports": delay_import_dlls(pe),
            "signals": signals,
        })

        findings += self._section_findings(ctx, sections)
        findings += self._identity_findings(ctx, signals)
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
        # Escalate only when several STRONG masquerade signals co-occur in this PE (see core/correlation.py).
        # Embedded sub-scan findings were already correlated inside their own scan and are skipped there.
        from cleancore.core.correlation import correlate

        findings += correlate(findings, ctx.details)
        return findings

    def _identity_findings(self, ctx: ScanContext, signals: dict[str, Any]) -> list[Finding]:
        """One indicator per signal. None of these is proof on its own (see module docstring)."""
        out: list[Finding] = []

        def add(signal: str, category: ThreatCategory, severity: Severity, confidence: float, title: str,
                description: str, location: str = "file", action: str = "") -> None:
            ev = {"signal": signal, **signals[signal]}
            out.append(ctx.finding(source=self.name, category=category, kind="indicator", severity=severity,
                                   confidence=confidence, title=title, description=description[:600],
                                   evidence=ev, location=location, recommended_action=action))

        if SIGNAL_FORGED_SIGNATURE in signals:
            add(SIGNAL_FORGED_SIGNATURE, ThreatCategory.SIGNATURE, Severity.HIGH, 0.7,
                "Forged or stub Authenticode signature",
                "The certificate table cannot be a real Authenticode signature: "
                f"{signals[SIGNAL_FORGED_SIGNATURE]['reason']}. Malware adds such stubs so the file 'looks "
                "signed' in Explorer properties.",
                action="Do not trust this file's signature; compare with a vendor-original copy.")
        if SIGNAL_ZERO_IMPORT_DLL in signals:
            add(SIGNAL_ZERO_IMPORT_DLL, ThreatCategory.OBFUSCATION, Severity.MEDIUM, 0.6,
                "DLL exports functions but imports nothing (resolves APIs dynamically)",
                f"The DLL has {signals[SIGNAL_ZERO_IMPORT_DLL]['exports']} exports but no import table. Compiled "
                "libraries normally import at least kernel32; resolving every API at run time is typical of "
                "shellcode loaders.")
        if SIGNAL_LIBRARY_MIMICRY in signals:
            m = signals[SIGNAL_LIBRARY_MIMICRY]
            add(SIGNAL_LIBRARY_MIMICRY, ThreatCategory.OBFUSCATION, Severity.MEDIUM, 0.6,
                f"Exports mimic {m['library']} but the version identity claims another product",
                f"{m['matching_exports']} exports look like {m['library']} (e.g. {', '.join(m['examples'][:3])}), "
                f"yet the version information says {m['claimed_identity']}. Side-loading payloads copy the "
                "export names of the DLL a signed program expects.")
        if SIGNAL_IDENTITY_MASQUERADE in signals:
            m = signals[SIGNAL_IDENTITY_MASQUERADE]
            add(SIGNAL_IDENTITY_MASQUERADE, ThreatCategory.INFORMATION, Severity.LOW, 0.4,
                "File name does not match its version identity",
                f"'{m['file_name']}' claims to be {m['claimed']} in its version information. Renamed files are "
                "common (download suffixes, installers), but renaming is also used to disguise payloads.")
        if SIGNAL_NONSTANDARD_SECTION in signals:
            names = signals[SIGNAL_NONSTANDARD_SECTION]["sections"]
            add(SIGNAL_NONSTANDARD_SECTION, ThreatCategory.OBFUSCATION, Severity.LOW, 0.3,
                "Non-standard section names",
                f"Section(s) {', '.join(repr(n) for n in names)} are not produced by common compilers or "
                "linkers. Custom tool chains do this too; it is context, not proof.",
                location=f"section:{names[0]}")
        if SIGNAL_FILE_INFLATION in signals:
            m = signals[SIGNAL_FILE_INFLATION]
            add(SIGNAL_FILE_INFLATION, ThreatCategory.OBFUSCATION, Severity.LOW, 0.4,
                "File inflation (evades size-limited scanners)",
                f"Section '{m['section']}' is {m['raw_size']} bytes ({m['share']:.0%} of the file) with low/medium "
                f"entropy {m['entropy']:.2f}: padding or an encoded blob that makes the file too big for many "
                "scanners and sandboxes.", location=f"section:{m['section']}")
        return out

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
