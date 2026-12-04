"""Magic-based file type identification. Never trusts the extension for binary formats; never raises."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import PurePath

from cleancore.core.evidence import FileType

SCRIPT_EXTENSIONS: dict[str, str] = {
    ".ps1": "PowerShell script",
    ".psm1": "PowerShell module",
    ".bat": "Windows batch script",
    ".cmd": "Windows command script",
    ".vbs": "VBScript",
    ".vbe": "Encoded VBScript",
    ".js": "JScript/JavaScript",
    ".jse": "Encoded JScript",
    ".wsf": "Windows Script File",
    ".hta": "HTML Application",
    ".py": "Python script",
    ".sh": "Shell script",
}

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARMv7", 0x200: "IA64"}
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit (big-endian)",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit (big-endian)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit",
}
_OOXML_KINDS = {"word/": "Word", "xl/": "Excel", "ppt/": "PowerPoint"}


def identify(data: bytes, name: str) -> tuple[FileType, str]:
    """Return (file type, human readable description). Robust against empty or hostile input."""
    try:
        return _identify(data or b"", name or "")
    except Exception:  # noqa: BLE001 - pragma: no cover - defensive: identification must never break a scan
        return FileType.UNKNOWN, "Unidentified data"


def _identify(data: bytes, name: str) -> tuple[FileType, str]:
    ext = PurePath(name).suffix.lower() if name else ""
    if not data:
        return FileType.UNKNOWN, "Empty file"
    if data[:2] == b"MZ":
        desc = _describe_pe(data)
        if _trailing_zip(data):  # SFX installer / ZIP overlay: still a PE, but say so
            desc += " with an appended ZIP archive (self-extracting?)"
        return FileType.PE, desc
    if data[:4] == b"\x7fELF":
        bits = {1: "32-bit", 2: "64-bit"}.get(data[4] if len(data) > 4 else 0, "unknown-class")
        return FileType.ELF, f"ELF {bits} executable"
    if data[:4] in _MACHO_MAGICS:
        return FileType.MACHO, _MACHO_MAGICS[data[:4]]
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 0 < nfat < 20:  # Java class files share this magic but carry a version >= 45 here
            return FileType.MACHO, f"Mach-O universal binary ({nfat} architectures)"
    if data[:8] == _OLE_MAGIC:
        return FileType.OLE, _describe_ole(ext)
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return _describe_zip(data, ext)
    if b"%PDF-" in data[:1024]:
        idx = data.find(b"%PDF-", 0, 1024)
        version = data[idx + 5 : idx + 8].decode("ascii", "replace")
        extra = " with an appended ZIP archive" if _trailing_zip(data) else ""
        return FileType.PDF, f"PDF document (version {version}){extra}"
    if _trailing_zip(data):  # ZIP with leading data (prefixed / SFX stub that is not a PE)
        ftype, desc = _describe_zip(data, ext)
        return ftype, desc + " with leading data before the archive"
    if ext in SCRIPT_EXTENSIONS:
        return FileType.SCRIPT, SCRIPT_EXTENSIONS[ext]
    if data[:2] == b"#!":
        line = data[: data.find(b"\n") if b"\n" in data[:256] else 256][:256]
        return FileType.SCRIPT, "Script with interpreter " + line[2:].decode("utf-8", "replace").strip()
    if _looks_like_text(data):
        return FileType.TEXT, "Text"
    return FileType.UNKNOWN, "Unidentified binary data"


def _describe_pe(data: bytes) -> str:
    if len(data) < 0x40:
        return "MZ executable (truncated DOS header)"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return "MZ executable without a valid PE header (malformed or DOS program)"
    machine, _n, _ts, _p, _s, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    arch = _MACHINES.get(machine, f"machine 0x{machine:04x}")
    kind = "DLL" if chars & 0x2000 else "executable"
    fmt = "PE"
    if opt_size >= 2 and e_lfanew + 26 <= len(data):
        magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
        fmt = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, "PE")
        # .NET: CLR runtime header directory (index 14) non-zero
        dir_base = e_lfanew + 24 + (96 if magic == 0x10B else 112)
        clr = dir_base + 14 * 8
        if (magic in (0x10B, 0x20B) and clr + 8 <= len(data) and opt_size >= (clr - e_lfanew - 24 + 8)
                and struct.unpack_from("<II", data, clr) != (0, 0)):
            kind = ".NET " + kind
    return f"{fmt} {kind} ({arch})"


def _describe_ole(ext: str) -> str:
    return {
        ".doc": "OLE2 compound file (Word 97-2003 document)",
        ".dot": "OLE2 compound file (Word 97-2003 template)",
        ".xls": "OLE2 compound file (Excel 97-2003 workbook)",
        ".ppt": "OLE2 compound file (PowerPoint 97-2003 presentation)",
        ".msi": "OLE2 compound file (Windows Installer package)",
        ".msg": "OLE2 compound file (Outlook message)",
    }.get(ext, "OLE2 compound file")


def _describe_zip(data: bytes, ext: str) -> tuple[FileType, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()[:20_000]
    except Exception:  # noqa: BLE001 - hostile input must never break the scan
        return FileType.ZIP, "ZIP archive (damaged or unreadable central directory)"
    lower = {n.lower() for n in names}
    if "[content_types].xml" in lower:
        kind = "Office Open XML"
        for prefix, label in _OOXML_KINDS.items():
            if any(n.startswith(prefix) for n in lower):
                kind = f"Office Open XML {label} document"
                break
        if any(n.endswith("vbaproject.bin") for n in lower) or _declares_vba(zf_bytes=data):
            kind += " (macro-enabled)"
        return FileType.OOXML, kind
    if "meta-inf/manifest.mf" in lower or ext == ".jar":
        return FileType.ZIP, f"Java archive (JAR, {len(names)} entries)"
    return FileType.ZIP, f"ZIP archive ({len(names)} entries)"


_EOCD = b"PK"


def _trailing_zip(data: bytes) -> bool:
    """True if a valid ZIP end-of-central-directory record sits in the last 64 KiB + 22 bytes and the
    archive it describes can be opened (ZIP with leading data, SFX, polyglot)."""
    pos = data.rfind(_EOCD, max(0, len(data) - 65557))
    if pos < 0 or pos + 22 > len(data):
        return False
    comment_len = struct.unpack_from("<H", data, pos + 20)[0]
    if pos + 22 + comment_len > len(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return bool(zf.infolist())
    except Exception:  # noqa: BLE001 - hostile input must never break identification
        return False


def _declares_vba(zf_bytes: bytes) -> bool:
    """[Content_Types].xml declares a VBA project (renamed vbaProject parts)."""
    try:
        with zipfile.ZipFile(io.BytesIO(zf_bytes)) as zf:
            info = next((i for i in zf.infolist() if i.filename.lower() == "[content_types].xml"), None)
            if info is None or info.file_size > 4 * 1024 * 1024:
                return False
            return b"application/vnd.ms-office.vbaproject" in zf.read(info).lower()
    except Exception:  # noqa: BLE001 - hostile input must never break identification
        return False


def _looks_like_text(data: bytes) -> bool:
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # the sample may end mid-character; tolerate a trailing partial sequence
        try:
            sample[:-3].decode("utf-8")
            return len(sample) > 3
        except UnicodeDecodeError:
            printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
            return printable / len(sample) > 0.95
