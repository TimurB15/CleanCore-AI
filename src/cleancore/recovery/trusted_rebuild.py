"""Strategy ``trusted_rebuild``: find the vendor-original of an infected PE in user-configured trusted folders.

A candidate must have the same file name, the same version-resource identity (CompanyName, ProductName,
OriginalFilename — every one of these that the infected file declares must match) and a valid Authenticode
signature. The walk is bounded and never follows symlinks, junctions or other reparse points.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cleancore.core import policy
from cleancore.recovery.models import RecoveryError
from cleancore.storage.evidence_vault import read_version_info

IDENTITY_KEYS = ("CompanyName", "ProductName", "OriginalFilename")
MAX_FILES_VISITED = 200_000
MAX_DEPTH = 10
MAX_CANDIDATES = 16
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


@dataclass
class RebuildCandidate:
    path: str
    sha256: str
    size: int
    version_info: dict[str, str] = field(default_factory=dict)
    signature_status: str = ""


def _is_reparse(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & _REPARSE)
    except OSError:
        return True


def iter_named_files(roots: list[str], name: str, max_files: int = MAX_FILES_VISITED,
                     max_depth: int = MAX_DEPTH) -> Iterator[Path]:
    """Yield regular files called ``name`` (case-insensitive) under ``roots``; bounded, no reparse points."""
    wanted = name.lower()
    visited = 0
    stack: list[tuple[Path, int]] = []
    for r in roots:
        try:
            p = Path(r)
            if p.is_dir() and not p.is_symlink():
                stack.append((p, 0))
        except OSError:
            continue
    while stack:
        directory, depth = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            visited += 1
            if visited > max_files:
                return
            if _is_reparse(entry):
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    if depth + 1 <= max_depth:
                        stack.append((Path(entry.path), depth + 1))
                elif entry.is_file(follow_symlinks=False) and entry.name.lower() == wanted:
                    yield Path(entry.path)
            except OSError:
                continue


def identity_matches(original: dict[str, str], candidate: dict[str, str]) -> bool:
    declared = {k: (original.get(k) or "").strip() for k in IDENTITY_KEYS}
    declared = {k: v for k, v in declared.items() if v}
    if not declared:
        return False  # nothing to compare: identity cannot be established
    return all((candidate.get(k) or "").strip().lower() == v.lower() for k, v in declared.items())


BINDING_KEYS = ("OriginalFilename", "InternalName", "ProductName", "FileDescription")
_EXEC_EXTS = (".exe", ".dll", ".scr", ".com", ".sys", ".ocx", ".cpl", ".mui", ".efi", ".drv")


def normalize_program_name(value: str) -> str:
    """Lower-case, trimmed name without executable extensions ('Setup.EXE.mui' -> 'setup')."""
    v = (value or "").strip().strip('"').lower()
    v = v.replace("\\", "/").rsplit("/", 1)[-1]
    changed = True
    while changed and v:
        changed = False
        for ext in _EXEC_EXTS:
            if v.endswith(ext) and len(v) > len(ext):
                v = v[: -len(ext)].rstrip()
                changed = True
    return v


def embedded_identity_binding(host: bytes, outer_name: str, outer_version_info: dict[str, str] | None,
                              vault_sha256s: set[str] | None = None) -> str | None:
    """Evidence that an embedded program really is the original of the file it was found in.

    A valid signature alone only proves *some* vendor signed the embedded program (a dropper may carry a
    signed remote-admin tool or sideloading host). Accepted bindings: its SHA-256 is a known-good baseline,
    its version resource names the outer file, or its version identity equals the outer file's own.
    Returns a description of the binding, or None.
    """
    sha = hashlib.sha256(host).hexdigest()
    if vault_sha256s and sha in vault_sha256s:
        return f"its SHA-256 {sha} is a registered known-good baseline for this file name"
    vi = read_version_info(host)
    stem = normalize_program_name(outer_name)
    if stem:
        for key in BINDING_KEYS:
            value = vi.get(key) or ""
            if value and normalize_program_name(value) == stem:
                return f"its version resource {key} '{value}' names this file"
    if outer_version_info and identity_matches(outer_version_info, vi):
        return "its version identity (company, product, original file name) equals the outer file's"
    return None


def find_rebuild_candidate(result: Any, settings: Any, verify: Any = None) -> RebuildCandidate | None:
    """Return the first candidate satisfying name + version identity + valid Authenticode, or None."""
    roots = [r for r in (getattr(settings, "trusted_sources", None) or []) if r]
    if not roots:
        return None
    pe = result.details.get("pe") if isinstance(result.details.get("pe"), dict) else {}
    original_vi = pe.get("version_info") or {}
    if not identity_matches(original_vi, original_vi):
        return None
    if verify is None:
        try:
            from cleancore.inspection.signatures import verify_file as verify
        except ImportError:
            return None
    original_path = Path(result.identity.path)
    checked = 0
    for path in iter_named_files(roots, result.identity.name):
        try:
            if original_path.exists() and path.resolve() == original_path.resolve():
                continue
            size = path.stat().st_size
            if size > policy.MAX_FILE_SIZE:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        checked += 1
        if checked > MAX_CANDIDATES:
            break
        sha256 = hashlib.sha256(data).hexdigest()
        if sha256 == result.identity.sha256:
            continue
        vi = read_version_info(data)
        if not identity_matches(original_vi, vi):
            continue
        try:
            sig = verify(path)
        except Exception:  # noqa: BLE001, S112
            continue
        if getattr(sig, "status", None) != "valid":
            continue
        return RebuildCandidate(path=str(path), sha256=sha256, size=len(data), version_info=vi,
                                signature_status="valid")
    return None


def build_rebuild(path: str, expected_sha256: str) -> bytes:
    """Read the planned trusted candidate, ensuring it has not changed since planning."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise RecoveryError(f"trusted source file cannot be read: {exc}") from exc
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise RecoveryError("trusted source file changed since the plan was made")
    return data
