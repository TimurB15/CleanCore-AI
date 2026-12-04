"""Shared, bounded PDF stream parser used by the document analyzer, the ``pdf_disarm`` strategy and the
recovery verifier, so all three see exactly the same streams and decoded bytes.

Every ``stream`` keyword (followed by CRLF, LF or CR) is located, the stream dictionary that precedes it is
parsed with a small tokenizer, and the body is decoded through its complete filter chain (FlateDecode with
PNG/TIFF predictors, LZWDecode, ASCIIHexDecode, ASCII85Decode, RunLengthDecode). Decoding shares one global
output budget. A stream that cannot be decoded completely (unknown/Crypt filter, decode error, truncated
data, indirect filter, budget exhausted, encrypted document, ambiguous length) is *reported*, never
silently skipped: callers must treat such a document as unprovable.

Image and font program streams (no ``/N``/``/First``, not ``/ObjStm``) are pixel/glyph data that a viewer
never parses as PDF syntax; they are classified ``opaque`` and not decoded. Nothing here executes content.
"""

from __future__ import annotations

import base64
import re
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from cleancore.core import policy

MAX_SCAN = policy.MAX_FILE_SIZE
DECODE_BUDGET = 256 * 1024 * 1024
MAX_STREAMS = 100_000
MAX_FILTERS = 8
_DICT_SEARCH_WINDOW = 4 * 1024 * 1024
_MAX_DEPTH = 32
_MAX_ITEMS = 8192

# ----------------------------------------------------------------------------------------------- names
NAME_RE = re.compile(rb"/([^\x00\t\n\x0c\r ()<>\[\]{}/%]+)")
_HEX2 = re.compile(rb"[0-9A-Fa-f]{2}")


def decode_name(raw: bytes) -> str:
    """Resolve ``#xx`` escapes of a PDF name (without the leading slash)."""
    if b"#" not in raw:
        return raw.decode("latin-1")
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == 0x23 and _HEX2.fullmatch(raw[i + 1:i + 3]):
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(c)
            i += 1
    return out.decode("latin-1")


def iter_names(data: bytes) -> Iterator[tuple[int, int, bytes, str]]:
    """Yield (start, end, raw, decoded) for every name token; start/end delimit the raw name (no slash)."""
    for m in NAME_RE.finditer(data):
        raw = m.group(1)
        yield m.start(1), m.end(1), raw, decode_name(raw)


def count_names(data: bytes, wanted: Iterable[str]) -> tuple[dict[str, int], int]:
    """Count occurrences of ``wanted`` names (escapes resolved). Returns (counts, escaped occurrences)."""
    counts = dict.fromkeys(wanted, 0)
    escaped = 0
    for _s, _e, raw, name in iter_names(data):
        if name in counts:
            counts[name] += 1
            if b"#" in raw:
                escaped += 1
    return counts, escaped


# ----------------------------------------------------------------------------------------------- tokenizer
class Ref(NamedTuple):
    num: int
    gen: int


class Name(str):
    pass


class Keyword(str):
    pass


class PdfSyntaxError(ValueError):
    pass


_WS = b" \t\r\n\x0c\x00"
_DELIMS = b"()<>[]{}/%"
_REGULAR_RE = re.compile(rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]+")
_NUMBER_RE = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
_REF_RE = re.compile(rb"[\x00\t\n\x0c\r ]+(\d{1,10})[\x00\t\n\x0c\r ]+R(?![^\x00\t\n\x0c\r ()<>\[\]{}/%])")


def _skip_ws(data: bytes, pos: int, end: int) -> int:
    while pos < end:
        c = data[pos]
        if c in _WS:
            pos += 1
        elif c == 0x25:  # % comment to end of line
            while pos < end and data[pos] not in b"\r\n":
                pos += 1
        else:
            break
    return pos


def parse_value(data: bytes, pos: int, end: int, depth: int = 0) -> tuple[Any, int]:
    """Parse one PDF object starting at ``pos``. Returns (value, position after it)."""
    if depth > _MAX_DEPTH:
        raise PdfSyntaxError("nesting too deep")
    pos = _skip_ws(data, pos, end)
    if pos >= end:
        raise PdfSyntaxError("unexpected end of data")
    c = data[pos]
    if c == 0x2F:  # name
        m = _REGULAR_RE.match(data, pos + 1, end)
        raw = m.group(0) if m else b""
        return Name(decode_name(raw)), pos + 1 + len(raw)
    if c == 0x3C:
        if data[pos + 1:pos + 2] == b"<":
            return _parse_dict(data, pos + 2, end, depth)
        close = data.find(b">", pos + 1, end)
        if close < 0:
            raise PdfSyntaxError("unterminated hex string")
        return data[pos + 1:close], close + 1
    if c == 0x28:
        return _parse_literal(data, pos, end)
    if c == 0x5B:
        items: list[Any] = []
        pos += 1
        while True:
            pos = _skip_ws(data, pos, end)
            if pos >= end:
                raise PdfSyntaxError("unterminated array")
            if data[pos] == 0x5D:
                return items, pos + 1
            if len(items) >= _MAX_ITEMS:
                raise PdfSyntaxError("array too large")
            v, pos = parse_value(data, pos, end, depth + 1)
            items.append(v)
    m = _NUMBER_RE.match(data, pos, end)
    if m and (m.end() >= end or data[m.end()] in _WS or data[m.end()] in _DELIMS):
        text = m.group(0)
        if b"." not in text:
            r = _REF_RE.match(data, m.end(), end)
            if r and text.isdigit():
                return Ref(int(text), int(r.group(1))), r.end()
            return int(text), m.end()
        return float(text), m.end()
    m = _REGULAR_RE.match(data, pos, end)
    if m:
        return Keyword(m.group(0).decode("latin-1")), m.end()
    raise PdfSyntaxError(f"unexpected byte 0x{c:02x}")


def _parse_dict(data: bytes, pos: int, end: int, depth: int) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    while True:
        pos = _skip_ws(data, pos, end)
        if pos >= end:
            raise PdfSyntaxError("unterminated dictionary")
        if data[pos:pos + 2] == b">>":
            return out, pos + 2
        key, pos = parse_value(data, pos, end, depth + 1)
        if not isinstance(key, Name):
            raise PdfSyntaxError("dictionary key is not a name")
        val, pos = parse_value(data, pos, end, depth + 1)
        if len(out) >= _MAX_ITEMS:
            raise PdfSyntaxError("dictionary too large")
        out[str(key)] = val


def _parse_literal(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    depth, i = 1, pos + 1
    while i < end and depth:
        c = data[i]
        if c == 0x5C:
            i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
        i += 1
    if depth:
        raise PdfSyntaxError("unterminated literal string")
    return data[pos + 1:i - 1], i


# ----------------------------------------------------------------------------------------------- filters
class DecodeError(ValueError):
    pass


class BudgetExceeded(DecodeError):
    pass


_FILTER_ALIASES = {"AHx": "ASCIIHexDecode", "A85": "ASCII85Decode", "LZW": "LZWDecode", "Fl": "FlateDecode",
                   "RL": "RunLengthDecode", "CCF": "CCITTFaxDecode", "DCT": "DCTDecode"}
IMAGE_FILTERS = {"DCTDecode", "JPXDecode", "JBIG2Decode", "CCITTFaxDecode"}
_FONT_SUBTYPES = {"Type1C", "CIDFontType0C", "OpenType"}


def _int_param(params: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    v = params.get(key, default)
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise DecodeError(f"unsupported /{key} {v!r}")
    return v


def _check(out_len: int, limit: int) -> None:
    if out_len > limit:
        raise BudgetExceeded("decoded data exceeds the decompression budget")


def _flate(data: bytes, limit: int) -> bytes:
    errors = []
    for wbits in (15, -15):
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(data, limit + 1)
        except zlib.error as exc:
            errors.append(str(exc))
            continue
        _check(len(out), limit)
        if d.unconsumed_tail:
            raise BudgetExceeded("decoded data exceeds the decompression budget")
        if not d.eof:
            errors.append("truncated deflate data (partial inflate)")
            continue
        return out
    raise DecodeError("FlateDecode failed: " + "; ".join(errors))


def _lzw(data: bytes, limit: int, early: int) -> bytes:
    out = bytearray()
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    width = 9
    bitbuf = bitcnt = 0
    prev: bytes | None = None
    for byte in data:
        bitbuf = (bitbuf << 8) | byte
        bitcnt += 8
        while bitcnt >= width:
            bitcnt -= width
            code = (bitbuf >> bitcnt) & ((1 << width) - 1)
            bitbuf &= (1 << bitcnt) - 1
            if code == 256:
                table = table[:258]
                width = 9
                prev = None
                continue
            if code == 257:
                return bytes(out)
            if code < len(table) and code not in (256, 257):
                entry = table[code]
            elif code == len(table) and prev is not None:
                entry = prev + prev[:1]
            else:
                raise DecodeError("LZWDecode: invalid code")
            out += entry
            _check(len(out), limit)
            if prev is not None and len(table) < 4096:
                table.append(prev + entry[:1])
            prev = entry
            if len(table) + early >= (1 << width) and width < 12:
                width += 1
    return bytes(out)  # missing EOD is tolerated by viewers; all data was consumed


def _ahx(data: bytes, limit: int) -> bytes:
    end = data.find(b">")
    body = data if end < 0 else data[:end]
    body = re.sub(rb"[\x00\t\n\x0c\r ]+", b"", body)
    if not re.fullmatch(rb"[0-9A-Fa-f]*", body):
        raise DecodeError("ASCIIHexDecode: invalid character")
    if len(body) % 2:
        body += b"0"
    _check(len(body) // 2, limit)
    return bytes.fromhex(body.decode("ascii"))


def _a85(data: bytes, limit: int) -> bytes:
    body = re.sub(rb"[\x00\t\n\x0c\r ]+", b"", data)
    if body.startswith(b"<~"):
        body = body[2:]
    end = body.find(b"~>")
    if end >= 0:
        body = body[:end]
    elif body.endswith(b"~"):
        body = body[:-1]
    _check(len(body) // 5 * 4 + body.count(b"z") * 4, limit)
    try:
        out = base64.a85decode(body, adobe=False)
    except ValueError as exc:
        raise DecodeError(f"ASCII85Decode: {exc}") from exc
    _check(len(out), limit)
    return out


def _rl(data: bytes, limit: int) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        i += 1
        if b == 128:
            return bytes(out)
        if b < 128:
            if i + b + 1 > n:
                raise DecodeError("RunLengthDecode: truncated literal run")
            out += data[i:i + b + 1]
            i += b + 1
        else:
            if i >= n:
                raise DecodeError("RunLengthDecode: truncated repeat run")
            out += data[i:i + 1] * (257 - b)
            i += 1
        _check(len(out), limit)
    return bytes(out)


def _predict(data: bytes, params: dict[str, Any]) -> bytes:
    predictor = _int_param(params, "Predictor", 1, 1, 15)
    if predictor == 1:
        return data
    colors = _int_param(params, "Colors", 1, 1, 32)
    bpc = _int_param(params, "BitsPerComponent", 8, 1, 16)
    if bpc not in (1, 2, 4, 8, 16):
        raise DecodeError(f"unsupported /BitsPerComponent {bpc}")
    columns = _int_param(params, "Columns", 1, 1, 1 << 20)
    row = (colors * bpc * columns + 7) // 8
    bpp = max(1, (colors * bpc + 7) // 8)
    if predictor == 2:
        if bpc != 8:
            raise DecodeError("TIFF predictor only supported for 8 bits per component")
        out = bytearray(data)
        for start in range(0, len(out), row):
            for i in range(start + bpp, min(start + row, len(out))):
                out[i] = (out[i] + out[i - bpp]) & 0xFF
        return bytes(out)
    if predictor < 10:
        raise DecodeError(f"unsupported /Predictor {predictor}")
    out = bytearray()
    prev = bytearray(row)
    stride = row + 1
    for start in range(0, len(data), stride):
        ftype = data[start]
        cur = bytearray(data[start + 1:start + stride])
        if len(cur) < row:
            cur += bytes(row - len(cur))
        if ftype == 1:
            for i in range(bpp, row):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(row):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(row):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(row):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                cur[i] = (cur[i] + pred) & 0xFF
        elif ftype != 0:
            raise DecodeError(f"invalid PNG predictor row type {ftype}")
        out += cur
        prev = cur
    return bytes(out)


def _as_list(v: Any) -> list[Any]:
    if v is None or (isinstance(v, Keyword) and v == "null"):
        return []
    return v if isinstance(v, list) else [v]


def filter_chain(sdict: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]]]:
    """Return (filter names, decode params) of a stream dictionary. Raises DecodeError if unusable."""
    raw_filters = sdict.get("Filter")
    if isinstance(raw_filters, Ref):
        raise DecodeError("indirect /Filter")
    filters = _as_list(raw_filters)
    if len(filters) > MAX_FILTERS:
        raise DecodeError("too many filters")
    names: list[str] = []
    for f in filters:
        if not isinstance(f, Name):
            raise DecodeError(f"invalid filter entry {f!r}")
        names.append(_FILTER_ALIASES.get(str(f), str(f)))
    raw_parms = sdict.get("DecodeParms", sdict.get("DP"))
    if isinstance(raw_parms, Ref):
        raise DecodeError("indirect /DecodeParms")
    parms_list = _as_list(raw_parms)
    parms: list[dict[str, Any]] = []
    for i in range(len(names)):
        p = parms_list[i] if i < len(parms_list) else None
        if isinstance(p, Ref):
            raise DecodeError("indirect /DecodeParms entry")
        parms.append(p if isinstance(p, dict) else {})
    if any(isinstance(v, Ref) for p in parms for v in p.values()):
        raise DecodeError("indirect decode parameter")
    return names, parms


def decode_chain(body: bytes, names: list[str], parms: list[dict[str, Any]], limit: int) -> bytes:
    data = body
    for name, p in zip(names, parms, strict=True):
        if name == "FlateDecode":
            data = _predict(_flate(data, limit), p)
        elif name == "LZWDecode":
            data = _predict(_lzw(data, limit, _int_param(p, "EarlyChange", 1, 0, 1)), p)
        elif name == "ASCIIHexDecode":
            data = _ahx(data, limit)
        elif name == "ASCII85Decode":
            data = _a85(data, limit)
        elif name == "RunLengthDecode":
            data = _rl(data, limit)
        elif name == "Crypt":
            raise DecodeError("Crypt filter (encrypted stream)")
        else:
            raise DecodeError(f"unsupported filter /{name}")
        _check(len(data), limit)
    return data


# ----------------------------------------------------------------------------------------------- scanning
@dataclass
class StreamInfo:
    offset: int
    """Offset of the ``stream`` keyword."""
    body_start: int
    body_end: int
    filters: list[str] = field(default_factory=list)
    status: str = "raw"
    """``raw`` (no filter), ``decoded``, ``opaque`` (image/font data) or ``undecodable``."""
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "length": max(0, self.body_end - self.body_start),
                "filters": self.filters, "reason": self.reason}


@dataclass
class PdfScan:
    streams: list[StreamInfo] = field(default_factory=list)
    decoded: list[bytes] = field(default_factory=list)
    encrypted: bool = False
    truncated: bool = False
    truncation_reason: str = ""
    budget_exhausted: bool = False

    @property
    def undecodable(self) -> list[StreamInfo]:
        return [s for s in self.streams if s.status == "undecodable"]

    @property
    def provable(self) -> bool:
        """True only when every stream was fully decoded or is image/font data, nothing was truncated
        and the document is not encrypted."""
        return not (self.undecodable or self.encrypted or self.truncated)

    def problems(self) -> list[str]:
        out = []
        if self.encrypted:
            out.append("the document is encrypted")
        if self.truncated:
            out.append(self.truncation_reason or "the scan was truncated")
        bad = self.undecodable
        if bad:
            out.append(f"{len(bad)} stream(s) could not be fully decoded (first: offset {bad[0].offset}, "
                       f"{bad[0].reason})")
        return out

    def syntax_names(self, data: bytes) -> Iterator[tuple[int, int, bytes, str]]:
        """Names in the file's own syntax: every name token except those inside the bodies of streams
        that were decoded (their content is examined decoded instead) or hold image/font data. Bodies of
        raw and undecodable streams are included (conservative)."""
        skip = sorted((s.body_start, s.body_end) for s in self.streams
                      if s.status in ("decoded", "opaque") and s.body_end > s.body_start)
        i = 0
        for item in iter_names(data):
            start = item[0] - 1  # include the slash
            while i < len(skip) and skip[i][1] <= start:
                i += 1
            if i < len(skip) and skip[i][0] <= start < skip[i][1]:
                continue
            yield item

    def all_names(self, data: bytes, wanted: Iterable[str]) -> tuple[dict[str, int], int]:
        """(counts, escaped) of ``wanted`` names in the file syntax plus inside every decoded stream."""
        wanted = list(wanted)
        counts, escaped = self.decoded_names(wanted)
        for _s, _e, raw, name in self.syntax_names(data):
            if name in counts:
                counts[name] += 1
                if b"#" in raw:
                    escaped += 1
        return counts, escaped

    def decoded_names(self, wanted: Iterable[str]) -> tuple[dict[str, int], int]:
        wanted = list(wanted)
        total = dict.fromkeys(wanted, 0)
        escaped = 0
        for blob in self.decoded:
            c, e = count_names(blob, wanted)
            escaped += e
            for k, v in c.items():
                total[k] += v
        return total, escaped


_STREAM_KW = re.compile(rb"(?<![A-Za-z0-9])stream(?![A-Za-z0-9])")
_EOL_AFTER_KW = re.compile(rb"[ \t]*(\r\n|\n|\r)")
_ENDSTREAM = re.compile(rb"[\x00\t\n\x0c\r ]*endstream")
_OBJ_HEAD = re.compile(rb"(?:^|[^0-9A-Za-z.])\d{1,10}[\x00\t\n\x0c\r ]+\d{1,5}[\x00\t\n\x0c\r ]+$")


def _find_stream_dict(data: bytes, kw: int) -> dict[str, Any] | None:
    lo = max(0, kw - _DICT_SEARCH_WINDOW)
    hi = kw
    for _ in range(16):
        p = data.rfind(b"obj", lo, hi)
        if p < 0:
            return None
        hi = p
        if p + 3 < len(data) and data[p + 3:p + 4].isalnum():
            continue
        if not _OBJ_HEAD.search(data[max(0, p - 40):p]):
            continue
        try:
            val, end = parse_value(data, p + 3, kw)
        except PdfSyntaxError:
            continue
        if isinstance(val, dict) and _skip_ws(data, end, kw) == kw:
            return val
    return None


def _is_opaque(sdict: dict[str, Any], filters: list[str]) -> bool:
    if "N" in sdict or "First" in sdict or str(sdict.get("Type", "")) in ("ObjStm", "XRef"):
        return False
    if any(f in IMAGE_FILTERS for f in filters):
        return True
    if str(sdict.get("Subtype", "")) == "Image":
        return True
    return any(k in sdict for k in ("Length1", "Length2", "Length3")) or \
        str(sdict.get("Subtype", "")) in _FONT_SUBTYPES


def scan_pdf(data: bytes, budget: int = DECODE_BUDGET, limit: int = MAX_SCAN,
             max_streams: int = MAX_STREAMS, should_stop: Callable[[], bool] | None = None) -> PdfScan:
    """Locate and decode every stream. Never raises on hostile input. ``should_stop`` (e.g. a scan deadline)
    is polled per stream; when it returns True the scan ends and is marked truncated."""
    scan = PdfScan()
    if len(data) > limit:
        scan.truncated = True
        scan.truncation_reason = f"file is larger than the {limit} byte scan limit"
        data = data[:limit]
    scan.encrypted = any(name == "Encrypt" for _s, _e, _r, name in iter_names(data))
    remaining = budget
    pos = 0
    n = len(data)
    while True:
        m = _STREAM_KW.search(data, pos)
        if not m:
            break
        kw = m.start()
        eol = _EOL_AFTER_KW.match(data, m.end())
        preceded_by_dict = data[max(0, kw - 256):kw].rstrip(_WS).endswith(b">>")
        if eol is None:
            if preceded_by_dict:
                scan.streams.append(StreamInfo(kw, m.end(), m.end(), status="undecodable",
                                               reason="stream keyword not followed by an end-of-line"))
            pos = m.end()
            continue
        if should_stop is not None and should_stop():
            scan.truncated = True
            scan.truncation_reason = "scan time or resource budget exhausted"
            break
        if len(scan.streams) >= max_streams:
            scan.truncated = True
            scan.truncation_reason = f"more than {max_streams} streams"
            break
        body_start = eol.end()
        info = StreamInfo(kw, body_start, body_start)
        scan.streams.append(info)
        sdict = _find_stream_dict(data, kw)
        # body end: a valid direct /Length wins; otherwise the next 'endstream'
        end = -1
        length = sdict.get("Length") if sdict is not None else None
        if isinstance(length, int) and not isinstance(length, bool) and 0 <= length <= n - body_start \
                and _ENDSTREAM.match(data, body_start + length):
            end = body_start + length
            if data.find(b"endstream", body_start, end) >= 0:
                info.status, info.reason = "undecodable", "ambiguous stream length (endstream inside the body)"
        else:
            idx = data.find(b"endstream", body_start)
            if idx >= 0:
                end = idx
                if data[end - 2:end] == b"\r\n":
                    end -= 2
                elif data[end - 1:end] in (b"\n", b"\r"):
                    end -= 1
                end = max(end, body_start)
        if end < 0:
            info.body_end = n
            info.status, info.reason = "undecodable", "unterminated stream"
            break
        info.body_end = end
        stop = data.find(b"endstream", end)
        pos = stop + 9 if stop >= 0 else end
        if info.status == "undecodable":
            continue
        if sdict is None:
            info.status, info.reason = "undecodable", "stream dictionary could not be parsed"
            continue
        if "F" in sdict:
            info.status, info.reason = "undecodable", "stream data in an external file (/F)"
            continue
        try:
            names, parms = filter_chain(sdict)
        except DecodeError as exc:
            info.status, info.reason = "undecodable", str(exc)
            continue
        info.filters = names
        if _is_opaque(sdict, names):
            info.status = "opaque"
            continue
        if scan.encrypted:
            info.status, info.reason = "undecodable", "document is encrypted"
            continue
        if not names:
            info.status = "raw"
            continue
        if remaining <= 0:
            scan.budget_exhausted = True
            info.status, info.reason = "undecodable", "decompression budget exhausted"
            continue
        try:
            plain = decode_chain(data[body_start:end], names, parms, remaining)
        except BudgetExceeded as exc:
            scan.budget_exhausted = True
            remaining = 0
            info.status, info.reason = "undecodable", str(exc)
            continue
        except (DecodeError, ValueError, IndexError, MemoryError) as exc:
            info.status, info.reason = "undecodable", f"{type(exc).__name__}: {exc}"[:200]
            continue
        remaining -= len(plain)
        info.status = "decoded"
        scan.decoded.append(plain)
    return scan
