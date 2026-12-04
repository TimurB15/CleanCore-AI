"""Shared OOXML package parser used by the document analyzer, ``ooxml_remove_macros`` and the verifier.

Relationship parts (``.rels``) and ``[Content_Types].xml`` are parsed with ``xml.etree.ElementTree``
after a defusedxml-style guard rejects any DOCTYPE/ENTITY declaration, so decisions are made on the parsed
attribute values (``>`` inside attribute values and character references such as ``&#69;xternal`` are
handled exactly as Office handles them).

VBA projects are located by relationship type (``.../vbaProject``), by content type
(``application/vnd.ms-office.vbaProject``) and by OLE-parsing every part that starts with the OLE magic
and looking for VBA storages, so renaming ``vbaProject.bin`` does not hide it.
"""

from __future__ import annotations

import contextlib
import io
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
VBA_CONTENT_TYPE = "application/vnd.ms-office.vbaproject"
OLE_MAGIC = b"\xd0\xcf\x11\xe0"
MAX_XML_SIZE = 4 * 1024 * 1024
MAX_OLE_PART = 64 * 1024 * 1024
INJECTION_REL_TYPES = {"attachedtemplate", "oleobject", "frame", "subdocument"}
VBA_REL_TYPES = {"vbaproject"}
_URI_SCHEME = re.compile(r"^\s*(?:[A-Za-z][A-Za-z0-9+.\-]*:|\\\\|//)")


class OOXMLParseError(ValueError):
    pass


# ----------------------------------------------------------------------------------------------- safe XML
def _decode(blob: bytes) -> str:
    if blob.startswith(b"\xef\xbb\xbf"):
        return blob[3:].decode("utf-8")
    if blob.startswith((b"\xff\xfe", b"\xfe\xff")):
        return blob.decode("utf-16")
    if blob.startswith(b"<\x00"):
        return blob.decode("utf-16-le")
    if blob.startswith(b"\x00<"):
        return blob.decode("utf-16-be")
    head = blob[:200]
    m = re.match(rb"<\?xml[^>]*encoding\s*=\s*[\"']([A-Za-z0-9._\-]+)[\"']", head)
    enc = m.group(1).decode("ascii") if m else "utf-8"
    return blob.decode(enc)


def safe_fromstring(blob: bytes, part: str = "xml") -> ET.Element:
    """Parse XML, refusing DOCTYPE/ENTITY declarations (no entity expansion is ever performed)."""
    if len(blob) > MAX_XML_SIZE:
        raise OOXMLParseError(f"{part}: XML part too large")
    try:
        text = _decode(blob)
    except (UnicodeDecodeError, LookupError) as exc:
        raise OOXMLParseError(f"{part}: unsupported XML encoding ({exc})") from exc
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise OOXMLParseError(f"{part}: DOCTYPE/ENTITY declarations are not allowed")
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise OOXMLParseError(f"{part}: not well-formed XML ({exc})") from exc


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _ns(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if isinstance(tag, str) and tag.startswith("{") else ""


def _attr_escape(value: str) -> str:
    return (value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            .replace("\t", "&#9;").replace("\n", "&#10;").replace("\r", "&#13;"))


def serialize(root: ET.Element, default_ns: str) -> bytes:
    """Serialize a flat package part (``<Relationships>``/``<Types>`` with empty child elements) with
    ``default_ns`` as the default namespace, an XML declaration and standalone=yes. Anything richer
    (foreign namespaces, nested content, qualified attributes) is refused rather than approximated."""

    def element(el: ET.Element) -> str:
        if _ns(el.tag) != default_ns:
            raise OOXMLParseError(f"cannot rewrite element {el.tag!r} outside the package namespace")
        attrs = []
        for k, v in el.attrib.items():
            if k.startswith("{"):
                raise OOXMLParseError(f"cannot rewrite qualified attribute {k!r}")
            attrs.append(f' {k}="{_attr_escape(v)}"')
        return "<" + local(el.tag) + "".join(attrs)

    parts = [element(root) + f' xmlns="{_attr_escape(default_ns)}">']
    if (root.text or "").strip():
        raise OOXMLParseError("unexpected text content in package part")
    for child in root:
        if len(child) or (child.text or "").strip() or (child.tail or "").strip():
            raise OOXMLParseError("unexpected nested content in package part")
        parts.append(element(child) + "/>")
    parts.append(f"</{local(root.tag)}>")
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n' + "".join(parts)).encode("utf-8")


# ----------------------------------------------------------------------------------------------- rels
@dataclass
class Relationship:
    id: str
    type: str
    target: str
    target_mode: str
    element: ET.Element = field(repr=False)

    @property
    def type_name(self) -> str:
        return self.type.strip().rstrip("/").rsplit("/", 1)[-1]

    @property
    def external(self) -> bool:
        """External by TargetMode, or a target that is an absolute URI / UNC path (Office would fetch it)."""
        return self.target_mode.strip().lower() == "external" or bool(_URI_SCHEME.match(self.target))

    @property
    def injection(self) -> bool:
        return self.external and self.type_name.lower() in INJECTION_REL_TYPES

    @property
    def vba(self) -> bool:
        return self.type_name.lower() in VBA_REL_TYPES


def parse_rels(blob: bytes, part: str = ".rels") -> tuple[ET.Element, list[Relationship]]:
    root = safe_fromstring(blob, part)
    if local(root.tag) != "Relationships":
        raise OOXMLParseError(f"{part}: root element is not <Relationships>")
    rels = []
    for el in root.iter():
        if el is root:
            continue
        if local(el.tag) != "Relationship":
            continue
        a = el.attrib
        rels.append(Relationship(a.get("Id", ""), a.get("Type", ""), a.get("Target", ""),
                                 a.get("TargetMode", ""), el))
    return root, rels


def rels_source_dir(rels_name: str) -> PurePosixPath:
    # word/_rels/document.xml.rels -> source part word/document.xml -> base dir word/
    return PurePosixPath(rels_name).parent.parent


def resolve_target(rels_name: str, target: str) -> str:
    target = target.split("#", 1)[0]
    if target.startswith("/"):
        path = PurePosixPath(target.lstrip("/"))
    else:
        path = rels_source_dir(rels_name) / target
    parts: list[str] = []
    for seg in path.parts:
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


# ----------------------------------------------------------------------------------------------- content types
@dataclass
class ContentTypes:
    root: ET.Element
    defaults: dict[str, str]
    """lower-case extension -> content type"""
    overrides: dict[str, str]
    """lower-case part name without leading slash -> content type"""

    def type_of(self, part: str) -> str:
        p = part.lower().lstrip("/")
        if p in self.overrides:
            return self.overrides[p]
        ext = PurePosixPath(p).suffix.lstrip(".")
        return self.defaults.get(ext, "")


def parse_content_types(blob: bytes) -> ContentTypes:
    root = safe_fromstring(blob, "[Content_Types].xml")
    if local(root.tag) != "Types":
        raise OOXMLParseError("[Content_Types].xml: root element is not <Types>")
    defaults: dict[str, str] = {}
    overrides: dict[str, str] = {}
    for el in root.iter():
        name = local(el.tag)
        ct = el.attrib.get("ContentType", "").strip()
        if name == "Default":
            defaults[el.attrib.get("Extension", "").lower().lstrip(".")] = ct
        elif name == "Override":
            overrides[el.attrib.get("PartName", "").lower().lstrip("/")] = ct
    return ContentTypes(root, defaults, overrides)


# ----------------------------------------------------------------------------------------------- OLE / VBA
def ole_has_vba(blob: bytes) -> bool | None:
    """True if the OLE compound file holds a VBA project, False if it parses and holds none, None if it is
    not a readable OLE file."""
    try:
        import olefile
    except ImportError:  # pragma: no cover - olefile is a hard dependency
        return None
    try:
        ole = olefile.OleFileIO(io.BytesIO(blob))
    except Exception:  # noqa: BLE001 - hostile input must never break the scan
        return None
    try:
        entries = ole.listdir(streams=True, storages=True)
    except Exception:  # noqa: BLE001
        return None
    finally:
        with contextlib.suppress(Exception):
            ole.close()
    for entry in entries:
        lower = [x.lower() for x in entry]
        if "vba" in lower or "_vba_project_cur" in lower or "macros" in lower or "_vba_project" in lower:
            return True
    return False


@dataclass
class PackageInfo:
    vba_parts: dict[str, str] = field(default_factory=dict)
    """part name -> reason it is a VBA project (relationship / content type / OLE storage)"""
    unparseable: dict[str, str] = field(default_factory=dict)
    """part name -> why it could not be parsed (.rels, content types, OLE parts)"""
    rels: dict[str, list[Relationship]] = field(default_factory=dict)
    content_types: ContentTypes | None = None
    external: list[tuple[str, Relationship]] = field(default_factory=list)

    @property
    def injections(self) -> list[tuple[str, Relationship]]:
        return [(p, r) for p, r in self.external if r.injection]


def inspect_package(names: list[str], read: Callable[[str, int], bytes | None],
                    peek: Callable[[str], bytes | None]) -> PackageInfo:
    """Inspect an OOXML package. ``read(name, limit)`` returns the member bytes or None if unreadable or
    larger than ``limit``; ``peek(name)`` returns at least the first 8 bytes (None if unreadable)."""
    info = PackageInfo()
    by_lower = {n.lower(): n for n in names}
    ct_name = by_lower.get("[content_types].xml")
    if ct_name is not None:
        blob = read(ct_name, MAX_XML_SIZE)
        if blob is None:
            info.unparseable[ct_name] = "unreadable or too large"
        else:
            try:
                info.content_types = parse_content_types(blob)
            except OOXMLParseError as exc:
                info.unparseable[ct_name] = str(exc)
    for n in names:
        if not n.lower().endswith(".rels"):
            continue
        blob = read(n, MAX_XML_SIZE)
        if blob is None:
            info.unparseable[n] = "unreadable or too large"
            continue
        try:
            _root, rels = parse_rels(blob, n)
        except OOXMLParseError as exc:
            info.unparseable[n] = str(exc)
            continue
        info.rels[n] = rels
        for r in rels:
            if r.external:
                info.external.append((n, r))
            elif r.vba:
                target = by_lower.get(resolve_target(n, r.target).lower())
                if target is not None:
                    info.vba_parts.setdefault(target, "vbaProject relationship")
    if info.content_types is not None:
        for n in names:
            if info.content_types.type_of(n).lower() == VBA_CONTENT_TYPE:
                info.vba_parts.setdefault(n, "vbaProject content type")
    for n in names:
        if n.endswith("/"):
            continue
        head = peek(n)
        if head is None:
            info.unparseable.setdefault(n, "part could not be read")
            continue
        if not head.startswith(OLE_MAGIC):
            continue
        blob = read(n, MAX_OLE_PART)
        if blob is None:
            info.unparseable.setdefault(n, "OLE part unreadable or too large")
            continue
        has = ole_has_vba(blob)
        if has is None:
            info.unparseable.setdefault(n, "OLE part could not be parsed")
        elif has:
            info.vba_parts.setdefault(n, "OLE part contains VBA storages")
    return info


def zipfile_readers(zf: object) -> tuple[Callable[[str, int], bytes | None], Callable[[str], bytes | None]]:
    """``read``/``peek`` callables for a ``zipfile.ZipFile`` (encrypted members count as unreadable)."""

    def read(name: str, limit: int) -> bytes | None:
        try:
            zi = zf.getinfo(name)  # type: ignore[attr-defined]
            if zi.file_size > limit or zi.flag_bits & 0x1:
                return None
            with zf.open(zi) as fh:  # type: ignore[attr-defined]
                data = fh.read(limit + 1)
            return None if len(data) > limit else data
        except Exception:  # noqa: BLE001 - hostile input must never break the scan
            return None

    def peek(name: str) -> bytes | None:
        try:
            zi = zf.getinfo(name)  # type: ignore[attr-defined]
            if zi.flag_bits & 0x1:
                return None
            with zf.open(zi) as fh:  # type: ignore[attr-defined]
                return fh.read(8)
        except Exception:  # noqa: BLE001 - hostile input must never break the scan
            return None

    return read, peek
