"""Builders for HARMLESS synthetic Office documents (OLE compound files, vbaProject.bin, .docm).

Includes a tiny CFB (MS-CFB v3) writer, since olefile can only read, and a literal-only MS-OVBA
compressor. Macro source used in tests is inert text: it is never executed.
"""

from __future__ import annotations

import io
import struct
import zipfile

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SECTOR = 512
MINI = 64


def compress_vba(data: bytes) -> bytes:
    """MS-OVBA CompressedContainer using only literal tokens (valid, just not smaller)."""
    out = bytearray(b"\x01")
    for start in range(0, max(len(data), 1), 3600):
        chunk = data[start : start + 3600]
        body = bytearray()
        for i in range(0, len(chunk), 8):
            body.append(0)  # flag byte: 8 literal tokens
            body += chunk[i : i + 8]
        header = ((len(body) + 2 - 3) & 0x0FFF) | 0x3000 | 0x8000
        out += struct.pack("<H", header) + body
    return bytes(out)


def _dir_entry(name: str, kind: int, child: int = NOSTREAM, right: int = NOSTREAM,
               start: int = ENDOFCHAIN, size: int = 0) -> bytes:
    if not name:
        return struct.pack("<64sHBBIII16sIQQIQ", b"", 0, 0, 0, NOSTREAM, NOSTREAM, NOSTREAM, b"", 0, 0, 0,
                           FREESECT, 0)
    enc = (name + "\x00").encode("utf-16-le")
    return struct.pack("<64sHBBIII16sIQQIQ", enc, len(enc), kind, 1, NOSTREAM, right, child, b"", 0, 0, 0,
                       start, size)


def build_cfb(storage: str, streams: dict[str, bytes], root_streams: dict[str, bytes] | None = None) -> bytes:
    """Write a CFB file: Root -> [root_streams..., <storage> -> streams...]. All streams must be < 4096 bytes."""
    root_streams = root_streams or {}
    all_streams = list(root_streams.items()) + list(streams.items())
    ministream = bytearray()
    minifat: list[int] = []
    placements: list[tuple[int, int]] = []
    for _name, data in all_streams:
        assert len(data) < 4096, "test CFB writer keeps every stream in the mini stream"
        if not data:
            placements.append((ENDOFCHAIN, 0))
            continue
        first = len(minifat)
        count = (len(data) + MINI - 1) // MINI
        minifat += [first + i + 1 for i in range(count - 1)] + [ENDOFCHAIN]
        ministream += data.ljust(count * MINI, b"\x00")
        placements.append((first, len(data)))

    # directory: 0 root, then root streams, then the storage, then its streams
    entries: list[bytes] = []
    n_root = len(root_streams)
    storage_id = 1 + n_root
    stream_ids = list(range(storage_id + 1, storage_id + 1 + len(streams)))
    root_children = list(range(1, 1 + n_root)) + [storage_id]

    mini_sectors = (len(ministream) + SECTOR - 1) // SECTOR
    n_dir_entries = 1 + n_root + 1 + len(streams)
    dir_sectors = (n_dir_entries + 3) // 4
    minifat_sectors = max(1, (len(minifat) + 127) // 128)
    fat_start = 0
    dir_start = 1
    minifat_start = dir_start + dir_sectors
    ministream_start = minifat_start + minifat_sectors
    total_sectors = ministream_start + mini_sectors
    assert total_sectors <= 128

    entries.append(_dir_entry("Root Entry", 5, child=root_children[0],
                              start=ministream_start if ministream else ENDOFCHAIN, size=len(ministream)))
    # siblings are chained through the right pointer (a degenerate but readable tree)
    for i, name in enumerate(root_streams):
        start, size = placements[i]
        entries.append(_dir_entry(name, 2, right=root_children[i + 1], start=start, size=size))
    entries.append(_dir_entry(storage, 1, child=stream_ids[0] if stream_ids else NOSTREAM))
    for j, name in enumerate(streams):
        right = stream_ids[j + 1] if j + 1 < len(stream_ids) else NOSTREAM
        start, size = placements[n_root + j]
        entries.append(_dir_entry(name, 2, right=right, start=start, size=size))
    while len(entries) % 4:
        entries.append(_dir_entry("", 0))

    fat = [FREESECT] * 128
    fat[fat_start] = FATSECT
    for chain_start, length in ((dir_start, dir_sectors), (minifat_start, minifat_sectors),
                                (ministream_start, mini_sectors)):
        for k in range(length):
            fat[chain_start + k] = chain_start + k + 1 if k + 1 < length else ENDOFCHAIN

    header = bytearray(SECTOR)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 40, 0, 1, dir_start, 0, 0x1000, minifat_start, minifat_sectors,
                     ENDOFCHAIN, 0)
    difat = [fat_start] + [FREESECT] * 108
    struct.pack_into("<109I", header, 76, *difat)

    body = bytearray()
    body += struct.pack("<128I", *fat)
    body += b"".join(entries)
    mf = (minifat + [FREESECT] * (minifat_sectors * 128 - len(minifat)))
    body += struct.pack(f"<{len(mf)}I", *mf)
    body += bytes(ministream).ljust(mini_sectors * SECTOR, b"\x00")
    return bytes(header) + bytes(body)


def _rec(rec_id: int, data: bytes) -> bytes:
    return struct.pack("<HI", rec_id, len(data)) + data


def build_vba_project(modules: dict[str, str], codepage: int = 1252) -> bytes:
    """vbaProject.bin with the given module sources (each stored after 16 bytes of fake p-code)."""
    d = bytearray()
    d += _rec(0x0001, struct.pack("<I", 1))
    d += _rec(0x0003, struct.pack("<H", codepage))
    d += _rec(0x0004, b"VBAProject")
    d += struct.pack("<HIIH", 0x0009, 4, 0x61, 2)  # PROJECTVERSION: Reserved=4 but 6 data bytes follow
    d += _rec(0x000F, struct.pack("<H", len(modules)))
    d += _rec(0x0013, struct.pack("<H", 0xFFFF))
    streams: dict[str, bytes] = {}
    for name, src in modules.items():
        enc = name.encode("cp1252")
        d += _rec(0x0019, enc) + _rec(0x0047, name.encode("utf-16-le"))
        d += _rec(0x001A, enc) + _rec(0x0032, name.encode("utf-16-le"))
        d += _rec(0x001C, b"") + _rec(0x0048, b"")
        d += _rec(0x0031, struct.pack("<I", 16))
        d += _rec(0x001E, struct.pack("<I", 0)) + _rec(0x002C, struct.pack("<H", 0xFFFF))
        d += _rec(0x0021, b"")
        d += _rec(0x002B, b"")
        streams[name] = b"\xaa" * 16 + compress_vba(src.encode("cp1252"))
    d += _rec(0x0010, b"")
    vba_streams = {"_VBA_PROJECT": b"\xcc\x61\xff\xff\x00\x00\x00", "dir": compress_vba(bytes(d)), **streams}
    return build_cfb("VBA", vba_streams, root_streams={"PROJECT": b"ID=\"{00000000}\"\r\n"})


_CT = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
       b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
       b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
       b'<Default Extension="xml" ContentType="application/xml"/>'
       b'<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
       b'<Override PartName="/word/document.xml" '
       b'ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>')
_ROOT_RELS = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
              b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
              b'relationships/officeDocument" Target="word/document.xml"/></Relationships>')
_DOC = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>')


def make_docx(vba_modules: dict[str, str] | None = None, external_template: str | None = None,
              activex: bool = False) -> bytes:
    """OOXML Word document, optionally with a VBA project, a remote attachedTemplate, or ActiveX parts."""
    doc_rels = [(b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">')]
    members: dict[str, bytes] = {"[Content_Types].xml": _CT, "_rels/.rels": _ROOT_RELS, "word/document.xml": _DOC}
    if vba_modules is not None:
        members["word/vbaProject.bin"] = build_vba_project(vba_modules)
        doc_rels.append(b'<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/'
                        b'vbaProject" Target="vbaProject.bin"/>')
    if activex:
        members["word/activeX/activeX1.xml"] = b'<ax:ocx xmlns:ax="http://schemas.microsoft.com/office/2006/activeX"/>'
    doc_rels.append(b"</Relationships>")
    members["word/_rels/document.xml.rels"] = b"".join(doc_rels)
    if external_template:
        members["word/_rels/settings.xml.rels"] = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1337" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            b'relationships/attachedTemplate" Target="' + external_template.encode() + b'" '
            b'TargetMode="External"/></Relationships>')
        members["word/settings.xml"] = b'<w:settings xmlns:w="x"/>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()
