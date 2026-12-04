"""Deterministic recovery strategies: pure ``bytes -> bytes`` functions.

Every strategy validates its own preconditions on the actual bytes (it never trusts analysis details
blindly) and raises :class:`RecoveryError` when it cannot produce a safe result. None of these functions
interpret or execute file content, and none of them patch machine code.
"""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from cleancore.inspection import ooxml_parse, pdf_parse
from cleancore.recovery.models import RecoveryError

__all__ = [
    "PDF_ACTIVE_NAMES",
    "PELayout",
    "RecoveryError",
    "archive_remove_members",
    "extract_embedded_host",
    "ooxml_inspect",
    "ooxml_removable_parts",
    "ooxml_remove_macros",
    "pdf_active_names",
    "pdf_disarm",
    "pe_layout",
    "strip_appended_data",
    "strip_overlay",
    "zip_entries",
]

# --------------------------------------------------------------------------------------------------
# PE layout (minimal, independent of pefile so strategies do not depend on analysis details)
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PELayout:
    pe_offset: int
    is_64: bool
    headers_end: int
    """End of the SizeOfHeaders region."""
    sections_end: int
    """End of the last section's raw data (i.e. where the overlay starts)."""
    security_offset: int | None
    security_size: int

    @property
    def signed_end(self) -> int | None:
        if self.security_offset is None or not self.security_size:
            return None
        return self.security_offset + self.security_size

    @property
    def image_extent(self) -> int:
        """Bytes that belong to the image proper (headers, sections and the certificate table)."""
        return max(self.headers_end, self.sections_end, self.signed_end or 0)


def pe_layout(data: bytes) -> PELayout:
    """Parse just enough of a PE to know where its sections and certificate table end."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise RecoveryError("not a PE file (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 0x40 or pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise RecoveryError("not a PE file (invalid PE header offset)")
    num_sections, = struct.unpack_from("<H", data, pe_off + 6)
    opt_size, = struct.unpack_from("<H", data, pe_off + 20)
    opt = pe_off + 24
    if opt + opt_size > len(data) or opt_size < 2:
        raise RecoveryError("truncated optional header")
    magic, = struct.unpack_from("<H", data, opt)
    if magic == 0x10B:
        is_64, dir_base, n_rva_off = False, opt + 96, opt + 92
    elif magic == 0x20B:
        is_64, dir_base, n_rva_off = True, opt + 112, opt + 108
    else:
        raise RecoveryError("unknown optional header magic")
    if n_rva_off + 4 > opt + opt_size:
        raise RecoveryError("truncated optional header")
    size_of_headers, = struct.unpack_from("<I", data, opt + 60)
    n_rva, = struct.unpack_from("<I", data, n_rva_off)
    sec_off, sec_size = None, 0
    if n_rva > 4 and dir_base + 5 * 8 <= opt + opt_size:
        off, size = struct.unpack_from("<II", data, dir_base + 4 * 8)
        if off and size:
            sec_off, sec_size = off, size
    if num_sections == 0 or num_sections > 96:
        raise RecoveryError("implausible number of sections")
    table = opt + opt_size
    if table + num_sections * 40 > len(data):
        raise RecoveryError("truncated section table")
    sections_end = 0
    for i in range(num_sections):
        raw_size, raw_off = struct.unpack_from("<II", data, table + i * 40 + 16)
        if raw_size:
            sections_end = max(sections_end, raw_off + raw_size)
    headers_end = max(size_of_headers, table + num_sections * 40)
    return PELayout(pe_off, is_64, headers_end, max(sections_end, headers_end), sec_off, sec_size)


def _require_valid_pe(data: bytes, what: str) -> PELayout:
    layout = pe_layout(data)
    if layout.sections_end > len(data):
        raise RecoveryError(f"{what}: section data extends past the end of the file (truncated image)")
    if layout.signed_end is not None and layout.signed_end > len(data):
        raise RecoveryError(f"{what}: certificate table extends past the end of the file")
    return layout


# --------------------------------------------------------------------------------------------------
# PE strategies
# --------------------------------------------------------------------------------------------------


def strip_appended_data(data: bytes, pe_details: dict[str, Any] | None = None) -> bytes:
    """Remove bytes appended after the Authenticode certificate table (truncate to the signed end)."""
    layout = _require_valid_pe(data, "strip_appended_data")
    signed_end = layout.signed_end
    if signed_end is None:
        raise RecoveryError("file has no Authenticode certificate table")
    if layout.security_offset is not None and layout.security_offset < layout.sections_end:
        raise RecoveryError("certificate table overlaps section data; layout is not trustworthy")
    if pe_details:
        claimed = pe_details.get("signed_end")
        if claimed is not None and int(claimed) != signed_end:
            raise RecoveryError(
                f"analysis reported signed_end={claimed} but the headers say {signed_end}; refusing")
    if signed_end >= len(data):
        raise RecoveryError("there is no data after the certificate table")
    problem = certificate_table_problem(data, layout)
    if problem:
        raise RecoveryError(f"certificate table is not clean: {problem}")
    return bytes(data[:signed_end])


def _der_total_length(blob: bytes) -> int | None:
    """Total length (header + content) of the DER SEQUENCE at blob[0], or None if malformed."""
    if len(blob) < 2 or blob[0] != 0x30:
        return None
    first = blob[1]
    if first < 0x80:
        return 2 + first
    n = first & 0x7F
    if n == 0 or n > 4 or len(blob) < 2 + n:
        return None
    return 2 + n + int.from_bytes(blob[2:2 + n], "big")


def certificate_table_problem(data: bytes, layout: PELayout | None = None) -> str | None:
    """Check that the Authenticode certificate table contains only well-formed WIN_CERTIFICATE entries.

    Every entry's dwLength must cover exactly its DER-encoded PKCS#7 blob (plus at most 7 zero bytes), entries
    are 8-byte aligned with zero padding, and together they must fill the security directory exactly.
    Anything else could hide data inside the table, which the signature does not cover (CVE-2013-3900 class).
    Returns None if clean, else a description of the problem.
    """
    layout = layout or pe_layout(data)
    if layout.security_offset is None or not layout.security_size:
        return "no certificate table"
    start, end = layout.security_offset, layout.security_offset + layout.security_size
    if end > len(data):
        return "certificate table extends past the end of the file"
    pos = start
    entries = 0
    while pos < end:
        if end - pos < 8:
            tail = data[pos:end]
            if entries and len(tail) <= 7 and not tail.strip(b"\x00"):
                break
            return "truncated WIN_CERTIFICATE header"
        length, _rev, _ctype = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            return f"WIN_CERTIFICATE length {length} at {pos} is out of range"
        blob = data[pos + 8:pos + length]
        der = _der_total_length(blob)
        if der is None or der > len(blob):
            return f"WIN_CERTIFICATE at {pos} does not hold a well-formed PKCS#7 structure"
        slack = blob[der:]
        if len(slack) > 7 or slack.strip(b"\x00"):
            return f"{len(slack)} unexplained byte(s) inside WIN_CERTIFICATE at {pos}"
        aligned = (length + 7) // 8 * 8
        pad = data[pos + length:min(pos + aligned, end)]
        if pad.strip(b"\x00"):
            return f"non-zero alignment padding after WIN_CERTIFICATE at {pos}"
        pos += aligned
        entries += 1
        if entries > 64:
            return "implausible number of certificate entries"
    if pos > end + 7:
        return "certificate entries extend past the security directory"
    return None


def extract_embedded_host(data: bytes, offset: int, size: int | None = None) -> bytes:
    """Carve an embedded original program (prepender infectors keep the victim inside their overlay)."""
    if offset <= 0 or offset >= len(data):
        raise RecoveryError("embedded PE offset is outside the file")
    outer = pe_layout(data)
    if offset < outer.sections_end:
        raise RecoveryError("embedded PE does not lie in the outer file's overlay")
    blob = data[offset:]
    layout = _require_valid_pe(blob, "extract_embedded_host")
    extent = layout.image_extent
    if size is not None and (size <= 0 or offset + size > len(data)):
        raise RecoveryError("reported embedded PE size is outside the file")
    host = bytes(blob[:extent])
    if host == data:
        raise RecoveryError("embedded PE is the whole file")
    return host


def strip_overlay(data: bytes, overlay_offset: int) -> bytes:
    """Remove the overlay of an UNSIGNED PE (anything after the last section's raw data)."""
    layout = _require_valid_pe(data, "strip_overlay")
    if layout.signed_end is not None:
        raise RecoveryError("PE is signed; use strip_appended_data instead of strip_overlay")
    if overlay_offset != layout.sections_end:
        raise RecoveryError(
            f"overlay offset {overlay_offset} does not match the end of section data ({layout.sections_end})")
    if overlay_offset >= len(data):
        raise RecoveryError("file has no overlay")
    return bytes(data[:overlay_offset])


# --------------------------------------------------------------------------------------------------
# ZIP surgery (shared by OOXML and archive strategies)
# --------------------------------------------------------------------------------------------------

_EOCD = b"PK\x05\x06"
_CEN = b"PK\x01\x02"
_LOC = b"PK\x03\x04"
_DESC = b"PK\x07\x08"


@dataclass
class ZipEntry:
    name: str
    raw_name: bytes
    flags: int
    method: int
    crc: int
    compressed_size: int
    file_size: int
    local_offset: int
    central: bytes
    """Raw central directory record."""
    local_end: int
    """End of the local record (header + data + optional data descriptor)."""


def zip_entries(data: bytes) -> tuple[list[ZipEntry], bytes]:
    """Parse a ZIP's central directory strictly. Returns (entries, archive comment).

    Refuses ZIP64, encrypted members, multi-disk archives, prefixed data, gaps and overlapping records,
    so that every byte of the archive is accounted for.
    """
    pos = data.rfind(_EOCD, max(0, len(data) - 65557))
    if pos < 0 or pos + 22 > len(data):
        raise RecoveryError("not a ZIP archive (end of central directory not found)")
    (_, disk, cd_disk, n_disk, n_total, cd_size, cd_off, comment_len) = struct.unpack_from("<IHHHHIIH", data, pos)
    if disk or cd_disk or n_disk != n_total:
        raise RecoveryError("multi-disk ZIP archives are not supported")
    if n_total == 0xFFFF or cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        raise RecoveryError("ZIP64 archives are not supported for in-place repair")
    if cd_off + cd_size != pos:
        raise RecoveryError("central directory is not contiguous with its end record")
    if pos + 22 + comment_len != len(data):
        raise RecoveryError("unexpected data after the ZIP end record")
    comment = data[pos + 22:pos + 22 + comment_len]
    entries: list[ZipEntry] = []
    p = cd_off
    for _ in range(n_total):
        if data[p:p + 4] != _CEN:
            raise RecoveryError("corrupt central directory record")
        (_, _vm, _vn, flags, method, _t, _d, crc, csize, usize, nlen, xlen, clen, _dn, _ia, _ea,
         loff) = struct.unpack_from("<IHHHHHHIIIHHHHHII", data, p)
        rec_len = 46 + nlen + xlen + clen
        raw_name = data[p + 46:p + 46 + nlen]
        if flags & 0x1:
            raise RecoveryError("encrypted ZIP members cannot be verified")
        if 0xFFFFFFFF in (csize, usize, loff):
            raise RecoveryError("ZIP64 members are not supported for in-place repair")
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
        if data[loff:loff + 4] != _LOC or loff + 30 > len(data):
            raise RecoveryError(f"member {name!r}: local header missing")
        (_, _lv, lflags, lmethod, _lt, _ld, lcrc, lcsize, lusize, lnlen, lxlen) = struct.unpack_from(
            "<IHHHHHIIIHH", data, loff)
        if lmethod != method or (lflags & ~0x8) != (flags & ~0x8) or bool(lflags & 0x8) != bool(flags & 0x8):
            raise RecoveryError(f"member {name!r}: local header method/flags disagree with the central directory")
        if not flags & 0x8 and (lcrc, lcsize, lusize) != (crc, csize, usize):
            raise RecoveryError(f"member {name!r}: local header CRC/sizes disagree with the central directory")
        if data[loff + 30:loff + 30 + lnlen] != raw_name:
            raise RecoveryError(f"member {name!r}: local and central names disagree")
        end = loff + 30 + lnlen + lxlen + csize
        if flags & 0x8:
            dpos = end + 4 if data[end:end + 4] == _DESC else end
            if dpos + 12 > len(data) or struct.unpack_from("<III", data, dpos) != (crc, csize, usize):
                raise RecoveryError(f"member {name!r}: data descriptor disagrees with the central directory")
            end = dpos + 12
        if end > cd_off:
            raise RecoveryError(f"member {name!r} extends into the central directory")
        entries.append(ZipEntry(name, raw_name, flags, method, crc, csize, usize, loff,
                                bytes(data[p:p + rec_len]), end))
        p += rec_len
    if p != pos:
        raise RecoveryError("central directory size mismatch")
    # Every byte between 0 and the central directory must belong to exactly one member.
    cursor = 0
    for e in sorted(entries, key=lambda x: x.local_offset):
        if e.local_offset != cursor:
            raise RecoveryError("archive contains unaccounted, prefixed or overlapping data")
        cursor = e.local_end
    if cursor != cd_off:
        raise RecoveryError("archive contains unaccounted data before the central directory")
    if len({e.name for e in entries}) != len(entries):
        raise RecoveryError("archive contains duplicate member names")
    return entries, comment


def _member_data(data: bytes, e: ZipEntry) -> bytes:
    lnlen, lxlen = struct.unpack_from("<HH", data, e.local_offset + 26)
    start = e.local_offset + 30 + lnlen + lxlen
    raw = data[start:start + e.compressed_size]
    if e.method == 0:
        out = bytes(raw)
    elif e.method == 8:
        d = zlib.decompressobj(-15)
        out = d.decompress(raw, e.file_size + 1)
        if not d.eof or d.unconsumed_tail:
            raise RecoveryError(f"member {e.name!r}: corrupt deflate stream")
    else:
        raise RecoveryError(f"member {e.name!r}: unsupported compression method {e.method}")
    if len(out) != e.file_size or (zlib.crc32(out) & 0xFFFFFFFF) != e.crc:
        raise RecoveryError(f"member {e.name!r}: CRC or size mismatch")
    return out


def _rebuild_zip(data: bytes, keep: list[ZipEntry], replace: dict[str, bytes], comment: bytes) -> bytes:
    """Write a new archive: untouched members are copied byte-for-byte (local record included);
    replaced members are recompressed with their original method."""
    out = bytearray()
    central = bytearray()
    for e in sorted(keep, key=lambda x: x.local_offset):
        new_off = len(out)
        cen = bytearray(e.central)
        if e.name in replace:
            payload = replace[e.name]
            if e.method == 8:
                c = zlib.compressobj(9, zlib.DEFLATED, -15)
                comp = c.compress(payload) + c.flush()
            elif e.method == 0:
                comp = payload
            else:
                raise RecoveryError(f"member {e.name!r}: unsupported compression method {e.method}")
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            flags = e.flags & ~0x8
            old_loc = data[e.local_offset:e.local_offset + 30]
            _sig, ver, _fl, _m, mtime, mdate = struct.unpack_from("<IHHHHH", old_loc, 0)
            out += struct.pack("<IHHHHHIIIHH", 0x04034B50, ver, flags, e.method, mtime, mdate, crc,
                               len(comp), len(payload), len(e.raw_name), 0)
            out += e.raw_name + comp
            struct.pack_into("<H", cen, 8, flags)
            struct.pack_into("<III", cen, 16, crc, len(comp), len(payload))
        else:
            out += data[e.local_offset:e.local_end]
        struct.pack_into("<I", cen, 42, new_off)
        central += cen
    cd_off = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(keep), len(keep), len(central), cd_off, len(comment))
    out += comment
    return bytes(out)


def archive_remove_members(data: bytes, names: list[str] | set[str]) -> bytes:
    """Drop the named members of a ZIP archive; all other members are copied byte-for-byte."""
    entries, comment = zip_entries(data)
    wanted = set(names)
    if not wanted:
        raise RecoveryError("no members to remove")
    present = {e.name for e in entries}
    missing = wanted - present
    if missing:
        raise RecoveryError(f"members not found in archive: {sorted(missing)[:5]}")
    keep = [e for e in entries if e.name not in wanted]
    for e in keep:
        _member_data(data, e)  # CRC verified before copying
    out = _rebuild_zip(data, keep, {}, comment)
    _verify_zip_integrity(out)
    return out


def _verify_zip_integrity(blob: bytes) -> None:
    entries, _ = zip_entries(blob)
    for e in entries:
        _member_data(blob, e)


# --------------------------------------------------------------------------------------------------
# OOXML macro removal
# --------------------------------------------------------------------------------------------------

_MACRO_CT_TO_PLAIN = {
    "application/vnd.ms-word.document.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "application/vnd.ms-word.template.macroEnabledTemplate.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    "application/vnd.ms-excel.sheet.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "application/vnd.ms-excel.template.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
    "application/vnd.ms-powerpoint.template.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
}
MACRO_ENABLED_EXTENSIONS = {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppsm", ".ppam"}
_VBA_CONTENT_TYPES = {
    "application/vnd.ms-office.vbaproject",
    "application/vnd.ms-word.vbadata+xml",
    "application/vnd.ms-office.vbaprojectsignature",
    "application/vnd.ms-office.activex",
    "application/vnd.ms-office.activex+xml",
}
_REMOVED_EXTERNAL_REL_TYPES = ("/attachedTemplate", "/oleObject", "/frame", "/subDocument")
_REMOVED_REL_TYPES = ("/vbaProject", "/vbaProjectSignature", "/vbaProjectSignatureAgile",
                      "/vbaProjectSignatureV3", "/wordVbaData", "/activeXControlBinary", "/control")


def ooxml_removable_parts(names: list[str]) -> list[str]:
    """Parts that ooxml_remove_macros deletes: VBA project, its data/signatures/rels and ActiveX parts."""
    out = []
    for n in names:
        p = PurePosixPath(n)
        base = p.name.lower()
        parts_lower = [x.lower() for x in p.parts]
        if (base.startswith("vbaproject") and (base.endswith((".bin", ".bin.rels")))) \
                or base in ("vbadata.xml", "vbadata.xml.rels") \
                or "activex" in parts_lower:
            out.append(n)
    return out


def _check_xml(text: str, part: str) -> None:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise RecoveryError(f"{part}: DOCTYPE/ENTITY declarations are not allowed in OOXML parts")
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        raise RecoveryError(f"{part}: not well-formed XML ({exc})") from exc


def _decode_xml(blob: bytes, part: str) -> tuple[str, str]:
    for enc, bom in (("utf-8-sig", b"\xef\xbb\xbf"), ("utf-16", b"\xff\xfe"), ("utf-16", b"\xfe\xff")):
        if blob.startswith(bom):
            return blob.decode(enc), enc
    try:
        return blob.decode("utf-8"), "utf-8"
    except UnicodeDecodeError as exc:
        raise RecoveryError(f"{part}: unsupported XML encoding") from exc


def _encode_xml(text: str, enc: str) -> bytes:
    if enc == "utf-8-sig":
        return b"\xef\xbb\xbf" + text.encode("utf-8")
    return text.encode(enc)


def _rels_source_dir(rels_name: str) -> PurePosixPath:
    return ooxml_parse.rels_source_dir(rels_name)


def _resolve_target(rels_name: str, target: str) -> str:
    return ooxml_parse.resolve_target(rels_name, target)


def _rels_part_of(part: str) -> str:
    p = PurePosixPath(part)
    parent = "" if str(p.parent) in ("", ".") else f"{p.parent}/"
    return f"{parent}_rels/{p.name}.rels"


def _type_is(rtype: str, suffixes: tuple[str, ...]) -> bool:
    t = rtype.strip().rstrip("/").lower()
    return any(t.endswith(sfx.lower()) for sfx in suffixes)


def _member_head(data: bytes, e: ZipEntry, n: int = 8) -> bytes | None:
    lnlen, lxlen = struct.unpack_from("<HH", data, e.local_offset + 26)
    start = e.local_offset + 30 + lnlen + lxlen
    raw = data[start:start + e.compressed_size]
    if e.method == 0:
        return bytes(raw[:n])
    if e.method == 8:
        try:
            return zlib.decompressobj(-15).decompress(raw, n)
        except zlib.error:
            return None
    return None


def _inspect_entries(data: bytes, entries: list[ZipEntry]) -> ooxml_parse.PackageInfo:
    by_name = {e.name: e for e in entries}

    def read(name: str, limit: int) -> bytes | None:
        e = by_name.get(name)
        if e is None or e.file_size > limit:
            return None
        try:
            return _member_data(data, e)
        except RecoveryError:
            return None

    def peek(name: str) -> bytes | None:
        e = by_name.get(name)
        return None if e is None else _member_head(data, e)

    return ooxml_parse.inspect_package([e.name for e in entries], read, peek)


def ooxml_inspect(data: bytes) -> ooxml_parse.PackageInfo:
    """Shared package inspection (relationships, content types, VBA parts found by relationship type,
    content type or OLE storage) on a strictly parsed ZIP. Raises RecoveryError if the ZIP is not sound."""
    entries, _ = zip_entries(data)
    return _inspect_entries(data, entries)


def ooxml_remove_macros(data: bytes, filename: str | None = None) -> bytes:
    """Remove the VBA project, VBA data/signatures, ActiveX parts and dangerous external relationships.

    VBA projects are found by name, by ``vbaProject`` relationship type, by content type and by OLE
    storage, using the same parser as the analyzer and verifier. ``.rels`` and ``[Content_Types].xml`` are
    parsed (DOCTYPE/ENTITY refused) and the exact parsed elements are removed before the part is
    re-serialized. Unparseable relationship/content-type/OLE parts make the strategy refuse.

    All other members stay byte-identical (raw compressed data copied, member order preserved). Only
    ``[Content_Types].xml``, affected ``.rels`` parts and (for removed attachedTemplate relationships)
    ``settings.xml`` are rewritten.

    Content type of the main part: if ``filename`` has a macro-enabled extension (.docm/.xlsm/.pptm...)
    the macro-enabled main content type is kept (Office rejects a .docm whose main part is declared as
    .docx, but opens a macro-enabled package that contains no VBA project). Otherwise the main part is
    converted to its macro-free equivalent.
    """
    entries, comment = zip_entries(data)
    names = [e.name for e in entries]
    by_name = {e.name: e for e in entries}
    if "[Content_Types].xml" not in by_name:
        raise RecoveryError("not an OOXML package ([Content_Types].xml missing)")
    lower = [n.lower() for n in names]
    if any("/macrosheets/" in n for n in lower):
        raise RecoveryError("Excel 4.0 macro sheets cannot be removed without restructuring the workbook")
    package = _inspect_entries(data, entries)
    if package.content_types is None:
        raise RecoveryError("[Content_Types].xml cannot be parsed: "
                            + package.unparseable.get("[Content_Types].xml", "unknown error"))
    removed = set(ooxml_removable_parts(names)) | set(package.vba_parts)
    removed |= {n for n in names if package.content_types.type_of(n).lower() in _VBA_CONTENT_TYPES}
    for _ in range(8):  # VBA-specific relationship targets and the .rels of removed parts, to a fixed point
        before = len(removed)
        for rels_name, rels in package.rels.items():
            for r in rels:
                if not r.external and _type_is(r.type, _REMOVED_REL_TYPES):
                    target = _resolve_target(rels_name, r.target)
                    if target in by_name and not target.endswith(".rels") and target != "[Content_Types].xml":
                        removed.add(target)
        removed |= {_rels_part_of(n) for n in removed if _rels_part_of(n) in by_name}
        if len(removed) == before:
            break
    bad = {n: why for n, why in package.unparseable.items() if n not in removed}
    if bad:
        raise RecoveryError("package parts cannot be parsed safely, so hidden macros or external references "
                            "cannot be ruled out: " + "; ".join(f"{n}: {w}" for n, w in list(bad.items())[:3]))
    for rels_name, rels in package.rels.items():
        if rels_name in removed:
            continue
        for r in rels:
            if r.external or _type_is(r.type, _REMOVED_REL_TYPES):
                continue
            target = _resolve_target(rels_name, r.target)
            if target in package.vba_parts:
                raise RecoveryError(f"{target} (referenced as {r.type_name} from {rels_name}) contains a VBA "
                                    "project; removing it would break the document body")
    keep_macro_type = bool(filename) and PurePosixPath(str(filename).lower()).suffix in MACRO_ENABLED_EXTENSIONS

    replace: dict[str, bytes] = {}
    removed_rel_ids: dict[str, set[str]] = {}  # source part -> relationship ids removed
    for e in entries:
        if not e.name.endswith(".rels") or e.name in removed:
            continue
        try:
            root, rels = ooxml_parse.parse_rels(_member_data(data, e), e.name)
        except ooxml_parse.OOXMLParseError as exc:
            raise RecoveryError(str(exc)) from exc
        drop = [r for r in rels
                if r.injection or _type_is(r.type, _REMOVED_REL_TYPES)
                or (not r.external and _resolve_target(e.name, r.target) in removed)]
        if not drop:
            continue
        parents = {child: parent for parent in root.iter() for child in parent}
        for r in drop:
            parents[r.element].remove(r.element)
        try:
            new = ooxml_parse.serialize(root, ooxml_parse.REL_NS)
            _r, kept = ooxml_parse.parse_rels(new, e.name)
        except ooxml_parse.OOXMLParseError as exc:
            raise RecoveryError(f"{e.name}: cannot rewrite relationships safely ({exc})") from exc
        if len(kept) != len(rels) - len(drop) or any(r.injection for r in kept):
            raise RecoveryError(f"{e.name}: rewritten relationships failed the consistency check")
        replace[e.name] = new
        source_part = str(_rels_source_dir(e.name) / PurePosixPath(e.name).name[:-5])
        removed_rel_ids[source_part] = {r.id for r in drop}

    # Remove <w:attachedTemplate r:id="..."/> whose relationship was dropped, to avoid dangling ids.
    for part, ids in removed_rel_ids.items():
        if part not in by_name or part in removed or not part.lower().endswith("settings.xml"):
            continue
        text, enc = _decode_xml(_member_data(data, by_name[part]), part)
        new_text = text
        for rid in ids:
            if not rid:
                continue
            new_text = re.sub(
                r"<\w+:attachedTemplate\b[^>]*\b\w+:id\s*=\s*[\"']" + re.escape(rid) + r"[\"'][^>]*/>", "", new_text)
        if new_text != text:
            _check_xml(new_text, part)
            replace[part] = _encode_xml(new_text, enc)

    # [Content_Types].xml (parsed; exact elements removed / changed, then re-serialized)
    ct = package.content_types
    removed_lower = {n.lower() for n in removed}
    ct_changed = False
    for el in list(ct.root):
        kind = ooxml_parse.local(el.tag)
        ctype = el.attrib.get("ContentType", "").strip()
        drop_override = kind == "Override" and el.attrib.get("PartName", "").lower().lstrip("/") in removed_lower
        if drop_override or (kind in ("Override", "Default") and ctype.lower() in _VBA_CONTENT_TYPES):
            ct.root.remove(el)
            ct_changed = True
        elif kind in ("Override", "Default") and not keep_macro_type and ctype in _MACRO_CT_TO_PLAIN:
            el.set("ContentType", _MACRO_CT_TO_PLAIN[ctype])
            ct_changed = True
    if ct_changed:
        try:
            replace["[Content_Types].xml"] = ooxml_parse.serialize(ct.root, ooxml_parse.CT_NS)
            ooxml_parse.parse_content_types(replace["[Content_Types].xml"])
        except ooxml_parse.OOXMLParseError as exc:
            raise RecoveryError(f"[Content_Types].xml: cannot rewrite safely ({exc})") from exc

    if not removed and not replace:
        raise RecoveryError("no macros, ActiveX parts or dangerous external relationships found")
    keep = [e for e in entries if e.name not in removed]
    for e in keep:
        if e.name not in replace:
            _member_data(data, e)
    out = _rebuild_zip(data, keep, replace, comment)
    _verify_zip_integrity(out)
    post = ooxml_inspect(out)
    leftovers = ooxml_removable_parts([e.name for e in zip_entries(out)[0]])
    if post.vba_parts or post.injections or post.unparseable or leftovers:
        raise RecoveryError("macros or dangerous relationships remain after removal: "
                            f"{sorted(post.vba_parts)[:3]} {[r.target for _p, r in post.injections][:3]} "
                            f"{sorted(post.unparseable)[:3]} {leftovers[:3]}")
    return out


# --------------------------------------------------------------------------------------------------
# PDF disarm
# --------------------------------------------------------------------------------------------------

PDF_ACTIVE_NAMES = ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles",
                    "RichMedia")
_PDF_ACTIVE_SET = set(PDF_ACTIVE_NAMES)
_PDF_NAME = pdf_parse.NAME_RE


def _decode_pdf_name(raw: bytes) -> str | None:
    return pdf_parse.decode_name(raw)


def _disarm_name(raw: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == 0x23 and re.fullmatch(rb"[0-9A-Fa-f]{2}", raw[i + 1:i + 3]):
            ch = chr(int(raw[i + 1:i + 3], 16)).swapcase()
            out += b"#%02X" % ord(ch)
            i += 3
        else:
            out += bytes([c]).swapcase()
            i += 1
    return bytes(out)


def pdf_active_names(data: bytes) -> dict[str, int]:
    """Count active-content names wherever a viewer would see them: in the file's own syntax (hex escapes
    decoded) and inside the decoded content of every encoded stream (shared ``pdf_parse`` parser)."""
    counts, _ = pdf_parse.scan_pdf(data).all_names(data, PDF_ACTIVE_NAMES)
    return {k: v for k, v in counts.items() if v}


def pdf_scan_problems(data: bytes) -> list[str]:
    """Reasons the PDF cannot be fully inspected (undecodable streams, encryption, truncation)."""
    return pdf_parse.scan_pdf(data).problems()


def _compressed_active_names(data: bytes, budget: int = pdf_parse.DECODE_BUDGET) -> dict[str, int]:
    """Active names hidden inside encoded streams (any standard filter chain, e.g. object streams)."""
    counts, _ = pdf_parse.scan_pdf(data, budget=budget).decoded_names(PDF_ACTIVE_NAMES)
    return {k: v for k, v in counts.items() if v}


_PDF_WS = bytes((0x20, 0x09, 0x0D, 0x0A, 0x0C, 0x00))


def _blank_string_after(buf: bytearray, pos: int) -> int:
    """Blank the PDF string object (literal or hex) starting at/after ``pos`` with spaces, in place.

    Returns the number of bytes blanked (0 if the value is not a string, e.g. an indirect reference)."""
    n = len(buf)
    while pos < n and buf[pos] in _PDF_WS:
        pos += 1
    if pos >= n:
        return 0
    if buf[pos] == 0x28:  # '(' literal string with nesting and escapes
        depth, i = 1, pos + 1
        while i < n and depth:
            c = buf[i]
            if c == 0x5C:
                i += 2
                continue
            if c == 0x28:
                depth += 1
            elif c == 0x29:
                depth -= 1
            i += 1
        if depth:
            return 0
        end = i - 1  # index of the closing ')'
        buf[pos + 1:end] = b" " * (end - pos - 1)
        return end - pos - 1
    if buf[pos] == 0x3C and buf[pos + 1:pos + 2] != b"<":  # '<' hex string (not a dictionary)
        end = buf.find(b">", pos + 1)
        if end < 0:
            return 0
        buf[pos + 1:end] = b" " * (end - pos - 1)
        return end - pos - 1
    return 0


def pdf_disarm(data: bytes) -> bytes:
    """Neutralize active-content names by changing their case, preserving every byte offset.

    Like PDFiD's ``--disarm``: ``/JavaScript`` becomes ``/jAVAsCRIPT`` etc. (hex-escaped names such as
    ``/J#61vaScript`` are matched after decoding). In addition, JavaScript source stored directly in a
    ``/JS`` string is overwritten with spaces. The file length and therefore every xref offset is unchanged.
    """
    if b"%PDF-" not in data[:1024]:
        raise RecoveryError("not a PDF file")
    scan = pdf_parse.scan_pdf(data)
    hidden = {k: v for k, v in scan.decoded_names(PDF_ACTIVE_NAMES)[0].items() if v}
    if hidden:
        raise RecoveryError(
            "active content is stored inside compressed/encoded streams and cannot be neutralised in place: "
            + ", ".join(f"/{k} x{v}" for k, v in sorted(hidden.items())))
    if not scan.provable:
        raise RecoveryError("the PDF cannot be fully inspected, so a clean result cannot be proven: "
                            + "; ".join(scan.problems()))
    out = bytearray(data)
    changed = 0
    for start, end, raw, name in scan.syntax_names(data):
        if name not in _PDF_ACTIVE_SET:
            continue
        out[start:end] = _disarm_name(raw)
        changed += 1
        if name == "JS":
            _blank_string_after(out, end)
    if changed == 0:
        raise RecoveryError("no active-content names found")
    if len(out) != len(data):
        raise RecoveryError("internal error: disarm changed the file length")
    result = bytes(out)
    post = pdf_parse.scan_pdf(result)
    left = {k: v for k, v in post.all_names(result, PDF_ACTIVE_NAMES)[0].items() if v}
    if left or not post.provable:
        raise RecoveryError("active content remains or cannot be ruled out after disarm: "
                            + (str(left) if left else "; ".join(post.problems())))
    return result
