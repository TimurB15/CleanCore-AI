"""ZIP/JAR inspection entirely in memory: never extracts to disk, enforces bomb and size limits."""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from pathlib import PurePosixPath
from typing import Any

from cleancore.core import policy
from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory
from cleancore.inspection.identification import identify

_READ_CHUNK = 1024 * 1024
BOMB_MIN_SIZE = 1024 * 1024
"""Ratio checks only apply to members that expand to at least this much (tiny files compress oddly)."""

EXECUTABLE_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".ps1", ".msi", ".dll", ".cpl", ".lnk", ".jar", ".reg", ".iso", ".img",
}
DECOY_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png",
    ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".zip", ".rar", ".csv", ".htm", ".html",
}
_LOCAL_HEADER = struct.Struct("<4s22xHH")  # signature, ..., file name length @26, extra length @28
_DRIVE = re.compile(r"^[a-zA-Z]:")
_BIDI = {"\u202e", "\u202d", "\u200f", "\u200e", "\u2066", "\u2067", "\u2068"}


def is_unsafe_path(name: str) -> bool:
    """True for absolute paths, drive letters, UNC paths or '..' traversal components."""
    n = name.replace("\\", "/")
    if n.startswith("/") or _DRIVE.match(n):
        return True
    return any(part == ".." for part in n.split("/"))


def deceptive_name(name: str) -> str | None:
    """Return a reason if the file name tries to disguise an executable."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if any(ch in base for ch in _BIDI):
        return "contains a Unicode direction-override character"
    suffixes = [s.lower() for s in PurePosixPath(base).suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTS and suffixes[-2] in DECOY_EXTS:
        return f"double extension '{suffixes[-2]}{suffixes[-1]}'"
    stem = base.rsplit(".", 1)[0] if "." in base else base
    # rstrip instead of re.search(r"\s{5,}$"): that regex is quadratic on long runs of inner whitespace
    if suffixes and suffixes[-1] in EXECUTABLE_EXTS and len(stem) - len(stem.rstrip()) >= 5:
        return "long run of spaces hiding an executable extension"
    return None


def overlapping_entries(data: bytes, infos: list[zipfile.ZipInfo]) -> list[str]:
    """Names of entries whose local header + compressed data overlap an earlier entry's.

    Legitimate archives never overlap. Overlapping entries let a tiny file decompress the same compressed
    kernel many times (the "non-recursive" zip bomb), so such archives are not decompressed at all.
    """
    spans: list[tuple[int, int, str]] = []
    for info in infos:
        off = info.header_offset
        if off < 0 or off + _LOCAL_HEADER.size > len(data):
            continue
        sig, name_len, extra_len = _LOCAL_HEADER.unpack_from(data, off)
        if sig != b"PK\x03\x04":
            continue
        spans.append((off, off + _LOCAL_HEADER.size + name_len + extra_len + info.compress_size, info.filename))
    spans.sort()
    out: list[str] = []
    prev_end = -1
    for off, end, name in spans:
        if off < prev_end:
            out.append(name[:1024])
        prev_end = max(prev_end, end)
    return out


class ArchiveEngine(Engine):
    name = "archive"
    optional = False
    content_engine = True

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.identity.file_type == FileType.ZIP

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        try:
            zf = zipfile.ZipFile(io.BytesIO(ctx.data))
        except Exception as exc:  # noqa: BLE001 - hostile input must never break the scan
            ctx.details["archive"] = {"members": [], "bomb": False, "truncated": True}
            return [self._info(ctx, ThreatCategory.MALFORMED, "Archive could not be opened", str(exc), "file")]

        with zf:
            infos = zf.infolist()
            truncated = len(infos) > policy.MAX_ARCHIVE_MEMBERS
            if truncated:
                findings.append(self._indicator(
                    ctx, Severity.MEDIUM, "Archive has an excessive number of members",
                    f"{len(infos)} entries exceed the {policy.MAX_ARCHIVE_MEMBERS} member limit; only the first "
                    "ones were inspected.", "file", {"members": len(infos)}))
                infos = infos[: policy.MAX_ARCHIVE_MEMBERS]

            declared_total = sum(i.file_size for i in infos)
            bomb = declared_total > policy.MAX_ARCHIVE_TOTAL_UNCOMPRESSED
            overlaps = overlapping_entries(ctx.data, infos)
            if overlaps:
                bomb = truncated = True
                findings.append(ctx.finding(
                    source=self.name, category=ThreatCategory.ARCHIVE_ABUSE, kind="indicator",
                    severity=Severity.HIGH, confidence=0.9, title="Overlapping archive entries (zip bomb)",
                    description=f"{len(overlaps)} entries share compressed data with other entries, a technique "
                                "used to build decompression bombs. No member was decompressed.",
                    evidence={"overlapping_members": overlaps[:50]}, location="file"))
            members: list[dict[str, Any]] = []
            read_total = 0
            for info in infos:
                member, member_findings, nread, member_bomb = self._member(
                    ctx, zf, info, read_total, decompress=not overlaps)
                read_total += nread
                bomb = bomb or member_bomb
                members.append(member)
                findings.extend(member_findings)
                if read_total > policy.MAX_ARCHIVE_TOTAL_UNCOMPRESSED:
                    truncated = True
                    bomb = True
                    break
                if ctx.budget is not None and ctx.budget.exhausted:
                    truncated = True  # shared top-level budget used up: stop decompressing
                    break

        if bomb:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.ARCHIVE_ABUSE, kind="indicator", severity=Severity.HIGH,
                confidence=0.8, title="Decompression bomb characteristics",
                description=f"Declared uncompressed size {declared_total} bytes or a compression ratio above "
                            f"{policy.MAX_COMPRESSION_RATIO}:1 exceeds safe limits. Oversized members were not "
                            "decompressed.",
                evidence={"declared_total": declared_total}, location="file"))
        ctx.details["archive"] = {"members": members, "bomb": bomb, "truncated": truncated}
        return findings

    # ------------------------------------------------------------------
    def _member(self, ctx: ScanContext, zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                read_total: int, decompress: bool = True) -> tuple[dict[str, Any], list[Finding], int, bool]:
        name = info.filename[:1024]
        loc = f"zip:{name}"
        findings: list[Finding] = []
        unsafe = is_unsafe_path(name)
        encrypted = bool(info.flag_bits & 0x1)
        member: dict[str, Any] = {
            "name": name, "size": info.file_size, "compressed_size": info.compress_size,
            "is_dir": info.is_dir(), "file_type": None, "sha256": None, "unsafe_path": unsafe,
            "encrypted": encrypted,
        }
        if unsafe:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.ARCHIVE_ABUSE, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.8, title="Path traversal in archive member name",
                description=f"Member '{name}' would be written outside the extraction folder (absolute path, "
                            "drive letter or '..').", evidence={"member": name}, location=loc))
        reason = deceptive_name(name)
        if reason:
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.ARCHIVE_ABUSE, kind="indicator", severity=Severity.MEDIUM,
                confidence=0.7, title="Deceptive member file name",
                description=f"Member '{name}' {reason}, a common trick to make an executable look like a document.",
                evidence={"member": name, "reason": reason}, location=loc))
        if member["is_dir"] or not decompress:
            return member, findings, 0, False

        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size >= BOMB_MIN_SIZE and ratio > policy.MAX_COMPRESSION_RATIO:
            member["compression_ratio"] = round(ratio, 1)
            return member, findings, 0, True
        if encrypted:
            findings.append(self._info(ctx, ThreatCategory.ARCHIVE_ABUSE, "Encrypted archive member",
                                       f"Member '{name}' is password protected and could not be inspected.", loc))
            return member, findings, 0, False
        if info.file_size > policy.MAX_ARCHIVE_MEMBER_SCAN:
            findings.append(self._info(ctx, ThreatCategory.INFORMATION, "Archive member too large to inspect",
                                       f"Member '{name}' ({info.file_size} bytes) exceeds the scan limit.", loc))
            return member, findings, 0, False

        local_limit = min(policy.MAX_ARCHIVE_MEMBER_SCAN, policy.MAX_ARCHIVE_TOTAL_UNCOMPRESSED - read_total)
        shared = ctx.budget
        if shared is not None and (shared.expired() or shared.bytes_left() <= 0):
            shared.mark("decompression budget of the top-level scan used up")
            findings.append(self._info(ctx, ThreatCategory.INFORMATION, "Archive member not inspected",
                                       f"Member '{name}' was not decompressed: the scan budget is exhausted.", loc))
            return member, findings, 0, False
        limit = min(local_limit, shared.bytes_left()) if shared is not None else local_limit
        budget = limit + 1
        try:
            blob = self._read_bounded(zf, info, budget)
        except Exception as exc:  # noqa: BLE001 - CRC error, unsupported compression, truncated data...
            findings.append(self._info(ctx, ThreatCategory.MALFORMED, "Archive member could not be read",
                                       f"Member '{name}': {exc}", loc))
            return member, findings, 0, False
        if shared is not None:
            shared.consume_bytes(len(blob))  # marks the shared budget exhausted when over the limit
        if len(blob) >= budget:
            findings.append(self._info(ctx, ThreatCategory.INFORMATION, "Archive member truncated",
                                       f"Member '{name}' exceeded the decompression budget.", loc))
            return member, findings, len(blob), limit == local_limit

        ftype, _desc = identify(blob, name)
        member["file_type"] = ftype.value
        member["sha256"] = hashlib.sha256(blob).hexdigest()
        if ctx.scan_embedded is not None:
            findings.extend(ctx.scan_embedded(loc, blob))
        return member, findings, len(blob), False

    @staticmethod
    def _read_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int) -> bytes:
        buf = bytearray()
        with zf.open(info) as fh:
            while len(buf) < budget:
                chunk = fh.read(min(_READ_CHUNK, budget - len(buf)))
                if not chunk:
                    break
                buf += chunk
        return bytes(buf)

    def _indicator(self, ctx: ScanContext, sev: Severity, title: str, desc: str, loc: str,
                   evidence: dict[str, Any]) -> Finding:
        return ctx.finding(source=self.name, category=ThreatCategory.ARCHIVE_ABUSE, kind="indicator",
                           severity=sev, confidence=0.6, title=title, description=desc, evidence=evidence,
                           location=loc)

    def _info(self, ctx: ScanContext, cat: ThreatCategory, title: str, desc: str, loc: str) -> Finding:
        return ctx.finding(source=self.name, category=cat, kind="info", severity=Severity.INFO,
                           confidence=0.5, title=title, description=desc[:500], location=loc)
