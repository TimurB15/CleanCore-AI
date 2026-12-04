"""Builders for HARMLESS synthetic test files. No real malware is ever used.

SYNTHETIC_MARKER is CleanCore's own EICAR-like test string: the built-in YARA rule
`CleanCore_Synthetic_Test_Marker` treats it as a high-severity detection so the whole
detection -> recovery pipeline can be tested with inert data.
"""

from __future__ import annotations

import io
import struct
import zipfile

SYNTHETIC_MARKER = b"CLEANCORE-SYNTHETIC-MALWARE-TEST-MARKER-7F3A"

IMAGE_SCN_CODE = 0x00000020
IMAGE_SCN_INIT_DATA = 0x00000040
IMAGE_SCN_EXEC = 0x20000000
IMAGE_SCN_READ = 0x40000000
IMAGE_SCN_WRITE = 0x80000000
TEXT = IMAGE_SCN_CODE | IMAGE_SCN_EXEC | IMAGE_SCN_READ
DATA = IMAGE_SCN_INIT_DATA | IMAGE_SCN_READ | IMAGE_SCN_WRITE


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def make_pe(
    sections: list[tuple[str, bytes, int]] | None = None,
    overlay: bytes = b"",
    certificate: bytes | None = None,
    after_certificate: bytes = b"",
    dll: bool = False,
) -> bytes:
    """Build a minimal, structurally valid PE32 image (it is never executed).

    certificate: raw PKCS#7 blob placed in a WIN_CERTIFICATE after the overlay (structure only, it will
    not verify). after_certificate: bytes appended after the certificate table.
    """
    sections = sections or [(".text", b"\xc3" + b"\x90" * 15, TEXT), (".data", b"hello world\x00", DATA)]
    file_align, sect_align = 0x200, 0x1000
    headers_size = 0x200
    raw = []
    va = sect_align
    offset = headers_size
    for name, body, ch in sections:
        raw_size = _align(len(body), file_align)
        raw.append((name, body, ch, va, offset, raw_size))
        va += _align(max(len(body), 1), sect_align)
        offset += raw_size
    size_of_image = va

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, len(sections), 0x65000000, 0, 0, 0xE0, 0x0102 | (0x2000 if dll else 0))
    opt = bytearray(struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0, 0x200, 0x200, 0, 0x1000, 0x1000, 0x2000, 0x400000, sect_align, file_align,
        6, 0, 0, 0, 6, 0, 0, size_of_image, headers_size, 0, 3, 0x8140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ))
    dirs = bytearray(16 * 8)
    body = bytearray()
    for name, data, ch, sva, soff, rsize in raw:
        body += data.ljust(rsize, b"\x00")
    image_end = headers_size + len(body)
    tail = bytearray(overlay)
    if certificate is not None:
        pad = (-(image_end + len(tail))) % 8
        tail += b"\x00" * pad
        cert_off = image_end + len(tail)
        win_cert = struct.pack("<IHH", 8 + len(certificate), 0x0200, 0x0002) + certificate
        win_cert += b"\x00" * ((-len(win_cert)) % 8)
        struct.pack_into("<II", dirs, 4 * 8, cert_off, len(win_cert))
        tail += win_cert
    tail += after_certificate
    sect_headers = b""
    for name, data, ch, sva, soff, rsize in raw:
        sect_headers += struct.pack("<8sIIIIIIHHI", name.encode()[:8], len(data), sva, rsize, soff, 0, 0, 0, 0, ch)
    header = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + bytes(dirs) + sect_headers
    header = header.ljust(headers_size, b"\x00")
    return header + bytes(body) + bytes(tail)


def make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def make_pdf(javascript: str | None = None) -> bytes:
    """Minimal PDF with a correct xref table; optional /OpenAction JavaScript."""
    objs = []
    if javascript:
        objs.append(b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>")
    else:
        objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>")
    if javascript:
        objs.append(b"<< /S /JavaScript /JS (" + javascript.encode() + b") >>")
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)
