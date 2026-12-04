"""Cryptographic hashing of analyzed content."""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK = 1024 * 1024


def hash_bytes(data: bytes) -> dict[str, str]:
    """Return SHA-256, SHA-512 and SHA-1 hex digests of ``data``."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


def hash_file(path: str | Path) -> dict[str, str]:
    """Hash a file on disk in streamed chunks (constant memory)."""
    h256, h512, h1 = hashlib.sha256(), hashlib.sha512(), hashlib.sha1()
    with Path(path).open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            h256.update(chunk)
            h512.update(chunk)
            h1.update(chunk)
    return {"sha256": h256.hexdigest(), "sha512": h512.hexdigest(), "sha1": h1.hexdigest()}
