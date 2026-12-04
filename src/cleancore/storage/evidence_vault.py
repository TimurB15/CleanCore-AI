"""Known-good baseline store.

The user registers files they know to be good (e.g. right after installing software). CleanCore keeps a
content-addressed copy (by SHA-256) plus a baseline row, so a later infected copy with the same name can
be restored exactly (strategy ``trusted_restore``).
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Any

from cleancore.core import policy
from cleancore.core.config import data_home
from cleancore.storage.database import BaselineRecord, Database

_HEX = set("0123456789abcdef")


def read_version_info(data: bytes) -> dict[str, str]:
    """Version resource strings of a PE (CompanyName, ProductName, OriginalFilename, ...). Empty if none."""
    if data[:2] != b"MZ":
        return {}
    try:
        import pefile
    except ImportError:  # pragma: no cover - pefile is a hard dependency
        return {}
    out: dict[str, str] = {}
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:  # noqa: BLE001
        return {}
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fileinfo in getattr(pe, "FileInfo", []) or []:
            for info in fileinfo:
                if getattr(info, "Key", b"") != b"StringFileInfo":
                    continue
                for table in info.StringTable:
                    for k, v in table.entries.items():
                        key = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                        val = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                        out.setdefault(key[:64], val[:256])
                        if len(out) >= 64:
                            return out
    except Exception:  # noqa: BLE001
        return out
    finally:
        pe.close()
    return out


def _valid_sha(sha256: str) -> bool:
    return len(sha256) == 64 and set(sha256) <= _HEX


class EvidenceVault:
    def __init__(self, root: str | Path, db: Database) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = db

    @classmethod
    def default(cls, home: Path | None = None) -> EvidenceVault:
        home = Path(home) if home else data_home()
        return cls(home / "vault", Database(home / "cleancore.sqlite3"))

    def _blob(self, sha256: str) -> Path:
        if not _valid_sha(sha256):
            raise ValueError("invalid sha256")
        return self.root / sha256[:2] / f"{sha256}.blob"

    def register(self, path: str | Path, note: str = "", analyzer: Any = None) -> BaselineRecord:
        """Store a known-good copy of ``path``. If an analyzer is given, files with any detection are refused."""
        path = Path(path)
        size = path.stat().st_size
        policy.require_size_limit(size)
        data = path.read_bytes()
        if analyzer is not None:
            result = analyzer.analyze_bytes(data, path.name)
            if result.detections:
                raise policy.PolicyViolation("Refusing to register a file with detections as a known-good baseline.")
        sha256 = hashlib.sha256(data).hexdigest()
        blob = self._blob(sha256)
        if not blob.exists():
            blob.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=blob.parent, prefix=".vault-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, blob)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        return self.db.add_baseline(name=path.name, sha256=sha256, size=len(data), source_path=str(path),
                                    version_info=read_version_info(data), note=note)

    def find_candidates(self, name: str) -> list[BaselineRecord]:
        """Baselines registered under the same file name (case-insensitive), newest first, blob present."""
        return [b for b in self.db.find_baselines(name) if self.has(b.sha256)]

    def has(self, sha256: str) -> bool:
        try:
            return self._blob(sha256).is_file()
        except ValueError:
            return False

    def read(self, sha256: str) -> bytes:
        """Return the stored bytes, verifying their hash (raises ValueError on corruption)."""
        data = self._blob(sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ValueError(f"vault object {sha256} is corrupted (hash mismatch)")
        return data
