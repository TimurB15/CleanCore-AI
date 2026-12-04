"""String extraction, IOC extraction and light de-obfuscation (base64, single-byte XOR keywords).

Obfuscated strings are indicators only; they never make a file malicious by themselves.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Any

from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory

MAX_SCAN_BYTES = 32 * 1024 * 1024
MAX_STRINGS = 20_000
MAX_IOCS = 200
MAX_DECODED = 50
MAX_BASE64_BLOBS = 500
MAX_BASE64_LEN = 4 * 1024 * 1024
XOR_SCAN_BYTES = 2 * 1024 * 1024
SAMPLE_SIZE = 50

_ASCII_RE = {}
_UTF16_RE = {}
_B64_RE = re.compile(rb"(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

_TLDS = (
    "com|net|org|info|biz|io|co|ru|cn|su|xyz|top|tk|ml|ga|cf|gq|pw|cc|ws|me|tv|online|site|club|live|"
    "shop|store|app|dev|cloud|link|click|onion|de|uk|fr|nl|br|in|ir|kp|ua|pl|it|es|jp|kr|us|eu|gov|edu"
)
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>`{}|\\^]{3,2048}", re.IGNORECASE)
_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_TLD_SET = frozenset(_TLDS.split("|"))
# Domains are found in linear time: a single character-class run finds candidate tokens, then labels are
# validated in Python. (The former nested-quantifier regex backtracked catastrophically on 'a.a.a.a...'.)
_DOMAIN_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_DOMAIN_LEN = 253


def _domain_in_token(token: str) -> str | None:
    """Return the domain name that ends ``token`` (lower case), or None.

    Equivalent to the old regex: labels of letters/digits/hyphens (no leading/trailing hyphen, at most 63
    characters), a known TLD at the end of the token, and at least one label before it. Labels are taken
    from the right until an invalid label is met; the result is at most 253 characters.
    """
    token = token.rstrip(".")  # a sentence-ending full stop is not part of the name
    if len(token) < 4 or "." not in token:
        return None
    if len(token) > 4 * MAX_DOMAIN_LEN:
        token = token[-4 * MAX_DOMAIN_LEN :]
    labels = token.lower().split(".")
    if labels[-1] not in _TLD_SET:
        return None
    out = [labels[-1]]
    size = len(labels[-1])
    for label in reversed(labels[:-1]):
        if not label or len(label) > 63 or not _LABEL_RE.fullmatch(label):
            # '-bad.com': the name starts after the leading hyphens (word boundary in the old regex)
            stripped = label.lstrip("-")
            if (
                stripped
                and stripped != label
                and len(stripped) <= 63
                and _LABEL_RE.fullmatch(stripped)
                and size + 1 + len(stripped) <= MAX_DOMAIN_LEN
            ):
                out.append(stripped)
            break
        if size + 1 + len(label) > MAX_DOMAIN_LEN:
            break
        out.append(label)
        size += 1 + len(label)
    if len(out) < 2:
        return None
    return ".".join(reversed(out))


def find_domains(s: str) -> list[str]:
    out = []
    for m in _DOMAIN_TOKEN_RE.finditer(s):
        d = _domain_in_token(m.group())
        if d:
            out.append(d)
    return out
_REG_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU|HKCR|HKU)"
    r"(?::)?\\[^\s\"'<>]{2,512}"
    r"|\bSoftware\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|Policies|Explorer)[^\s\"'<>]{0,256}",
    re.IGNORECASE,
)
_PATH_RE = re.compile(r"\b[a-zA-Z]:\\[^\s\"'<>|*?]{2,260}|%[A-Za-z_]{2,32}%\\[^\s\"'<>|*?]{2,260}")

XOR_KEYWORDS = (b"http://", b"https://", b"This program")
_SUSPICIOUS_DECODED = re.compile(
    rb"(?i)https?://|powershell|cmd(?:\.exe)? /c|invoke-|iex\b|downloadstring|frombase64string|wscript|"
    rb"createobject|\.exe\b|regsvr32|rundll32|mshta"
)


def _ascii_re(min_len: int) -> re.Pattern[bytes]:
    if min_len not in _ASCII_RE:
        _ASCII_RE[min_len] = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
        _UTF16_RE[min_len] = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len)
    return _ASCII_RE[min_len]


def extract_strings(data: bytes, min_len: int = 5, limit: int = MAX_STRINGS) -> list[str]:
    """Extract printable ASCII and UTF-16LE strings (ASCII first), at most ``limit`` in total."""
    min_len = max(1, int(min_len))
    view = data[:MAX_SCAN_BYTES]
    out: list[str] = []
    for m in _ascii_re(min_len).finditer(view):
        if len(out) >= limit:
            return out
        out.append(m.group().decode("ascii")[:4096])
    for m in _UTF16_RE[min_len].finditer(view):
        if len(out) >= limit:
            break
        out.append(m.group().decode("utf-16-le", "replace")[:4096])
    return out


def _add(bucket: list[str], seen: set[str], value: str) -> None:
    if len(bucket) < MAX_IOCS and value not in seen:
        seen.add(value)
        bucket.append(value)


def extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    iocs: dict[str, list[str]] = {"urls": [], "ips": [], "domains": [], "registry": [], "paths": []}
    seen: dict[str, set[str]] = {k: set() for k in iocs}
    for s in strings:
        for m in _URL_RE.finditer(s):
            _add(iocs["urls"], seen["urls"], m.group().rstrip(".,;)"))
        for m in _IP_RE.finditer(s):
            try:
                ip = ipaddress.IPv4Address(m.group())
            except ValueError:
                continue
            if not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or str(ip).endswith(".0.0")):
                _add(iocs["ips"], seen["ips"], str(ip))
        for d in find_domains(s):
            _add(iocs["domains"], seen["domains"], d)
        for m in _REG_RE.finditer(s):
            _add(iocs["registry"], seen["registry"], m.group())
        for m in _PATH_RE.finditer(s):
            _add(iocs["paths"], seen["paths"], m.group())
    return iocs


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13)) / len(b)


def decode_base64_blobs(data: bytes) -> list[dict[str, Any]]:
    """Decode long base64 runs; keep results that are executables or readable text."""
    results: list[dict[str, Any]] = []
    for count, m in enumerate(_B64_RE.finditer(data[:MAX_SCAN_BYTES])):
        if count >= MAX_BASE64_BLOBS or len(results) >= MAX_DECODED:
            break
        blob = m.group()[:MAX_BASE64_LEN]
        blob = blob[: len(blob) - len(blob) % 4]
        try:
            raw = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        entry: dict[str, Any] = {"method": "base64", "offset": m.start(), "size": len(raw)}
        if raw[:2] == b"MZ":
            entry.update(kind="pe", preview="MZ executable", _raw=raw)
        elif _printable_ratio(raw[:4096]) >= 0.9:
            entry.update(kind="text", preview=raw[:300].decode("latin-1"))
        elif len(raw) >= 8 and raw[1::2][:2048].count(0) >= 0.9 * len(raw[1::2][:2048]):
            text = raw[:8192].decode("utf-16-le", "replace")
            if _printable_ratio(text.encode("latin-1", "replace")) < 0.9:
                continue
            entry.update(kind="text-utf16", preview=text[:300])
            raw = text.encode("utf-8", "replace")
        else:
            continue
        entry["suspicious"] = bool(_SUSPICIOUS_DECODED.search(raw[:65536]))
        results.append(entry)
    return results


def find_xor_keywords(data: bytes) -> list[dict[str, Any]]:
    """Find well-known keywords encoded with a single-byte XOR key (keys 0x01..0xff except 0x20)."""
    view = data[:XOR_SCAN_BYTES]
    hits: list[dict[str, Any]] = []
    for kw in XOR_KEYWORDS:
        for key in range(1, 256):
            if key == 0x20:  # XOR 0x20 only flips letter case: plain upper-case text, not obfuscation
                continue
            enc = bytes(b ^ key for b in kw)
            pos = view.find(enc)
            if pos >= 0:
                plain = bytes(b ^ key for b in view[pos : pos + 120])
                end = next((i for i, c in enumerate(plain) if not 32 <= c < 127), len(plain))
                hits.append({"method": "xor", "key": key, "offset": pos, "kind": "text",
                             "preview": plain[:end].decode("latin-1"), "keyword": kw.decode()})
                if len(hits) >= 20:
                    return hits
    return hits


class StringsEngine(Engine):
    name = "strings"
    optional = False
    content_engine = True

    def applies(self, ctx: ScanContext) -> bool:
        # compressed containers are inspected member by member instead
        return ctx.identity.file_type not in (FileType.ZIP, FileType.OOXML) and bool(ctx.data)

    def run(self, ctx: ScanContext) -> list[Finding]:
        strings = extract_strings(ctx.data)
        iocs = extract_iocs(strings)
        decoded = decode_base64_blobs(ctx.data)
        xor_hits = find_xor_keywords(ctx.data)
        findings: list[Finding] = []

        for d in decoded:
            raw = d.pop("_raw", None)
            if d["kind"] == "pe":
                findings.append(self._obf(ctx, Severity.MEDIUM, 0.6, "Base64-encoded executable",
                                          f"A base64 string at offset {d['offset']} decodes to a {d['size']}-byte "
                                          "Windows executable.", d))
                if raw is not None and ctx.scan_embedded is not None:
                    findings.extend(ctx.scan_embedded(f"base64@{d['offset']}", raw))
            elif d.get("suspicious"):
                findings.append(self._obf(ctx, Severity.LOW, 0.5, "Base64-encoded command or URL",
                                          f"Decoded base64 at offset {d['offset']}: {d['preview'][:120]!r}", d))
        if xor_hits:
            findings.append(self._obf(
                ctx, Severity.MEDIUM, 0.6, "XOR-obfuscated strings",
                f"{len(xor_hits)} well-known strings are hidden with single-byte XOR "
                f"(keys: {sorted({h['key'] for h in xor_hits})}).", {"hits": xor_hits[:10]}))

        ctx.details["strings"] = {
            "count": len(strings),
            "iocs": iocs,
            "decoded": (decoded + xor_hits)[:MAX_DECODED],
            "sample": [s[:200] for s in strings[:SAMPLE_SIZE]],
        }
        if any(iocs.values()):
            findings.append(ctx.finding(
                source=self.name, category=ThreatCategory.INFORMATION, kind="info", severity=Severity.INFO,
                confidence=0.5, title="Network and system indicators found in strings",
                description=", ".join(f"{len(v)} {k}" for k, v in iocs.items() if v),
                evidence={k: v[:20] for k, v in iocs.items() if v}, location="file"))
        return findings

    def _obf(self, ctx: ScanContext, sev: Severity, conf: float, title: str, desc: str,
             evidence: dict[str, Any]) -> Finding:
        return ctx.finding(source=self.name, category=ThreatCategory.OBFUSCATION, kind="indicator", severity=sev,
                           confidence=conf, title=title, description=desc[:500], evidence=evidence, location="file")
