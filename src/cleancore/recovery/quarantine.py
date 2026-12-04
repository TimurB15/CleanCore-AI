"""Quarantine: protected, non-executable copies of original files.

Stored format (``<root>/<id>.ccq``)::

    b"CCQ1" | uint32-LE metadata length | UTF-8 JSON metadata | payload XOR key (32 random bytes, repeating)

The per-item key lives in the metadata. XOR is not encryption: its purpose is that the stored file is not
a runnable program, is not recognized by Windows or other tools by its content, and is never named after
the original file.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import struct
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from cleancore.core import policy

MAGIC = b"CCQ1"
_MAX_META = 1024 * 1024


class QuarantineError(RuntimeError):
    pass


class QuarantineItem(BaseModel):
    id: str
    sha256: str
    original_name: str
    original_path: str
    size: int
    reason: str = ""
    stored_at: datetime
    blob_path: str


def _xor(data: bytes, key: bytes) -> bytes:
    if not data:
        return b""
    reps = len(data) // len(key) + 1
    stream = (key * reps)[: len(data)]
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(n, "little")


def _atomic_write_new(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically; fail with FileExistsError if ``path`` already exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cleancore-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        link_no_overwrite(Path(tmp), path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def link_no_overwrite(src: Path, dst: Path) -> None:
    """Give ``src`` the name ``dst`` atomically without ever replacing an existing ``dst``."""
    try:
        os.link(src, dst)  # atomic, fails if dst exists
    except FileExistsError:
        raise
    except OSError:
        if os.name != "nt":
            raise
        os.rename(src, dst)  # on Windows rename never overwrites an existing file


class Quarantine:
    def __init__(self, root: str | Path, db: Any = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = db

    # ---------------------------------------------------------------- encode / decode
    @staticmethod
    def encode(payload: bytes, meta: dict[str, Any]) -> bytes:
        key = secrets.token_bytes(32)
        meta = {**meta, "key": key.hex(), "format": 1}
        mbytes = json.dumps(meta, sort_keys=True).encode("utf-8")
        return MAGIC + struct.pack("<I", len(mbytes)) + mbytes + _xor(payload, key)

    @staticmethod
    def decode(blob: bytes) -> tuple[dict[str, Any], bytes]:
        if blob[:4] != MAGIC or len(blob) < 8:
            raise QuarantineError("not a CleanCore quarantine file")
        mlen = struct.unpack_from("<I", blob, 4)[0]
        if mlen > _MAX_META or 8 + mlen > len(blob):
            raise QuarantineError("corrupt quarantine metadata")
        try:
            meta = json.loads(blob[8:8 + mlen].decode("utf-8"))
            key = bytes.fromhex(meta["key"])
        except (ValueError, KeyError, UnicodeDecodeError) as exc:
            raise QuarantineError("corrupt quarantine metadata") from exc
        if len(key) != 32:
            raise QuarantineError("corrupt quarantine key")
        payload = _xor(blob[8 + mlen:], key)
        if hashlib.sha256(payload).hexdigest() != meta.get("sha256"):
            raise QuarantineError("quarantined payload failed its integrity check")
        return meta, payload

    def _path(self, item_id: str) -> Path:
        if not item_id or not all(c in "0123456789abcdef" for c in item_id) or len(item_id) != 32:
            raise QuarantineError("invalid quarantine id")
        return self.root / f"{item_id}.ccq"

    # ---------------------------------------------------------------- API
    def store(self, path: str | Path, sha256: str | None = None, reason: str = "") -> QuarantineItem:
        """Copy the original into quarantine. The original itself is left untouched."""
        path = Path(path)
        size = path.stat().st_size
        policy.require_size_limit(size)
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if sha256 and actual != sha256.lower():
            raise QuarantineError("file changed since it was analyzed (SHA-256 mismatch); not quarantined")
        item_id = uuid.uuid4().hex
        stored_at = datetime.now(UTC)
        meta = {"id": item_id, "sha256": actual, "original_name": path.name, "original_path": str(path),
                "size": len(data), "reason": reason, "stored_at": stored_at.isoformat()}
        target = self._path(item_id)
        _atomic_write_new(target, self.encode(data, meta))
        item = QuarantineItem(id=item_id, sha256=actual, original_name=path.name, original_path=str(path),
                              size=len(data), reason=reason, stored_at=stored_at, blob_path=str(target))
        if self.db is not None:
            self.db.add_quarantine_item(id=item_id, sha256=actual, original_name=path.name,
                                        original_path=str(path), size=len(data), reason=reason,
                                        blob_path=str(target), stored_at=stored_at)
        return item

    def _read_meta(self, p: Path) -> dict[str, Any]:
        with p.open("rb") as fh:
            head = fh.read(8)
            if head[:4] != MAGIC or len(head) < 8:
                raise QuarantineError("not a CleanCore quarantine file")
            mlen = struct.unpack_from("<I", head, 4)[0]
            if mlen > _MAX_META:
                raise QuarantineError("corrupt quarantine metadata")
            meta = json.loads(fh.read(mlen).decode("utf-8"))
        meta.pop("key", None)
        return dict(meta)

    def _item_from_meta(self, meta: dict[str, Any], p: Path) -> QuarantineItem:
        return QuarantineItem(id=meta["id"], sha256=meta["sha256"], original_name=meta.get("original_name", ""),
                              original_path=meta.get("original_path", ""), size=int(meta.get("size", 0)),
                              reason=meta.get("reason", ""), stored_at=datetime.fromisoformat(meta["stored_at"]),
                              blob_path=str(p))

    def list(self) -> list[QuarantineItem]:
        items: list[QuarantineItem] = []
        for p in self.root.glob("*.ccq"):
            try:
                items.append(self._item_from_meta(self._read_meta(p), p))
            except (OSError, ValueError, KeyError, QuarantineError):
                continue
        return sorted(items, key=lambda i: i.stored_at, reverse=True)

    def get(self, item_id: str) -> QuarantineItem | None:
        p = self._path(item_id)
        if not p.is_file():
            return None
        return self._item_from_meta(self._read_meta(p), p)

    def read(self, item_id: str) -> bytes:
        """Decoded original bytes (integrity-checked)."""
        _meta, payload = self.decode(self._path(item_id).read_bytes())
        return payload

    def restore(self, item_id: str, dest_path: str | Path) -> Path:
        """Write the original bytes to ``dest_path``. Never overwrites an existing file."""
        dest = Path(dest_path)
        if dest.exists():
            raise FileExistsError(f"refusing to overwrite existing file: {dest}")
        meta, payload = self.decode(self._path(item_id).read_bytes())
        if hashlib.sha256(payload).hexdigest() != meta["sha256"]:  # decode checks too; keep explicit
            raise QuarantineError("restored content does not match the recorded SHA-256")
        _atomic_write_new(dest, payload)
        return dest

    def delete(self, item_id: str) -> bool:
        p = self._path(item_id)
        existed = p.is_file()
        p.unlink(missing_ok=True)
        if self.db is not None:
            self.db.remove_quarantine_item(item_id)
        return existed
