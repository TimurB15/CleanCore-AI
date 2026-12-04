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
    imports: dict[str, list[str]] | None = None,
    exports: list[str] | None = None,
    version_info: dict[str, str] | None = None,
    export_dll_name: str = "synthetic.dll",
) -> bytes:
    """Build a minimal, structurally valid PE32 image (it is never executed).

    certificate: raw PKCS#7 blob placed in a WIN_CERTIFICATE after the overlay (structure only, it will
    not verify). after_certificate: bytes appended after the certificate table.
    imports: {dll name: [function names]} -> an '.idata' section + import directory.
    exports: function names (all pointing at the first section) -> an '.edata' section + export directory.
    version_info: StringFileInfo entries (e.g. OriginalFilename) -> a '.rsrc' section with RT_VERSION.
    """
    sections = list(sections or [(".text", b"\xc3" + b"\x90" * 15, TEXT), (".data", b"hello world\x00", DATA)])
    file_align, sect_align = 0x200, 0x1000
    n_sections = len(sections) + (imports is not None) + (exports is not None) + (version_info is not None)
    headers_size = max(0x200, _align(0x40 + 4 + 20 + 0xE0 + 40 * n_sections, file_align))
    dirs = bytearray(16 * 8)

    def next_va() -> int:
        va = sect_align
        for _, body, _ in sections:
            va += _align(max(len(body), 1), sect_align)
        return va

    if imports is not None:
        rva = next_va()
        blob = _build_imports(imports, rva)
        struct.pack_into("<II", dirs, 1 * 8, rva, 20 * (len(imports) + 1))
        sections.append((".idata", blob, IMAGE_SCN_INIT_DATA | IMAGE_SCN_READ | IMAGE_SCN_WRITE))
    if exports is not None:
        rva = next_va()
        blob = _build_exports(exports, rva, export_dll_name, func_rva=sect_align)
        struct.pack_into("<II", dirs, 0 * 8, rva, len(blob))
        sections.append((".edata", blob, IMAGE_SCN_INIT_DATA | IMAGE_SCN_READ))
    if version_info is not None:
        rva = next_va()
        blob = _build_version_resource(version_info, rva)
        struct.pack_into("<II", dirs, 2 * 8, rva, len(blob))
        sections.append((".rsrc", blob, IMAGE_SCN_INIT_DATA | IMAGE_SCN_READ))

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


def _build_imports(imports: dict[str, list[str]], base: int) -> bytes:
    """Import descriptors + INT/IAT + hint/name entries, laid out from RVA ``base``."""
    n = len(imports)
    desc_size = 20 * (n + 1)
    thunks_off = desc_size
    thunk_sizes = [4 * (len(f) + 1) for f in imports.values()]
    strings_off = thunks_off + 2 * sum(thunk_sizes)
    strings = bytearray()
    desc = bytearray()
    thunks = bytearray()
    t_off = thunks_off
    for dll, funcs in imports.items():
        name_rva = base + strings_off + len(strings)
        strings += dll.encode() + b"\x00"
        if len(strings) % 2:
            strings += b"\x00"
        hint_rvas = []
        for f in funcs:
            hint_rvas.append(base + strings_off + len(strings))
            strings += b"\x00\x00" + f.encode() + b"\x00"
            if len(strings) % 2:
                strings += b"\x00"
        table = b"".join(struct.pack("<I", r) for r in hint_rvas) + b"\x00" * 4
        int_rva = base + t_off
        iat_rva = base + t_off + len(table)
        thunks += table + table
        t_off += 2 * len(table)
        desc += struct.pack("<IIIII", int_rva, 0, 0, name_rva, iat_rva)
    desc += b"\x00" * 20
    return bytes(desc + thunks + strings)


def _build_exports(names: list[str], base: int, dll_name: str, func_rva: int) -> bytes:
    names = sorted(names)
    n = len(names)
    funcs_off = 40
    names_off = funcs_off + 4 * n
    ords_off = names_off + 4 * n
    str_off = ords_off + 2 * n
    strings = bytearray(dll_name.encode() + b"\x00")
    name_rvas = []
    for nm in names:
        name_rvas.append(base + str_off + len(strings))
        strings += nm.encode() + b"\x00"
    head = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, base + str_off, 1, n, n, base + funcs_off, base + names_off,
                       base + ords_off)
    funcs = b"".join(struct.pack("<I", func_rva) for _ in range(n))
    name_ptrs = b"".join(struct.pack("<I", r) for r in name_rvas)
    ords = b"".join(struct.pack("<H", i) for i in range(n))
    return head + funcs + name_ptrs + ords + bytes(strings)


def _vs_node(key: str, value: bytes = b"", children: tuple[bytes, ...] | list[bytes] = (), value_len: int | None = None,
             wtype: int = 1) -> bytes:
    """One VS_VERSIONINFO-style node: wLength, wValueLength, wType, szKey, padding, Value, padding, Children."""
    out = bytearray(6) + key.encode("utf-16-le") + b"\x00\x00"
    out += b"\x00" * ((-len(out)) % 4)
    out += value
    for child in children:
        out += b"\x00" * ((-len(out)) % 4)
        out += child
    vlen = len(value) if value_len is None else value_len
    struct.pack_into("<HHH", out, 0, len(out), vlen, wtype)
    return bytes(out)


def _build_version_resource(strings: dict[str, str], base: int) -> bytes:
    entries = []
    for k, v in strings.items():
        val = v.encode("utf-16-le") + b"\x00\x00"
        entries.append(_vs_node(k, val, value_len=len(v) + 1))
    table = _vs_node("040904b0", children=entries)
    sfi = _vs_node("StringFileInfo", children=[table])
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, 0x00010000, 0, 0x00010000, 0, 0x3F, 0, 0x40004, 2, 0, 0, 0)
    vsinfo = _vs_node("VS_VERSION_INFO", fixed, [sfi], wtype=0)
    # resource directory: type(16) -> name(1) -> language(0x409) -> data entry -> data
    def directory(entry_id: int, target: int) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", entry_id, target)

    _d1, d2, d3 = 0, 24, 48
    data_entry = 72
    data_off = 88
    out = bytearray()
    out += directory(16, 0x80000000 | d2)
    out += directory(1, 0x80000000 | d3)
    out += directory(0x409, data_entry)
    out += struct.pack("<IIII", base + data_off, len(vsinfo), 0, 0)
    out += vsinfo
    return bytes(out)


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
