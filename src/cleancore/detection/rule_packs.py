"""Third-party YARA rule packs that the USER installs (CleanCore never redistributes them).

A pack lives in ``<data home>/rules/packs/<name>/`` and holds ``.yar``/``.yara`` files plus a
``pack.json`` manifest (source URL, version, archive SHA-256, license note, file hashes). Packs are
compiled by ``detection/yara_engine.py`` (one pack at a time, broken rules skipped).

Installing:
- ``install_from_zip`` extracts ONLY rule files, rejects path traversal / absolute paths / symlinks,
  and enforces archive, per-file, total-size, member-count and compression-ratio caps (zip bombs).
  Extraction goes to a temporary folder that replaces the pack atomically.
- ``download_yara_forge`` fetches the latest YARA Forge release asset over HTTPS from GitHub. It is only
  ever called from an explicit user action (CLI ``cleancore rules update-yara-forge`` or the Settings
  button), never automatically. Nothing is uploaded; only the GitHub release metadata and the zip are
  downloaded.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import re
import shutil
import stat
import urllib.parse
import urllib.request
import uuid
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from cleancore.core.config import data_home
from cleancore.detection import yara_engine

log = logging.getLogger(__name__)

MANIFEST = "pack.json"
MAX_ARCHIVE_SIZE = 64 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_RULE_FILES = yara_engine.MAX_PACK_FILES
MAX_FILE_SIZE = yara_engine.MAX_PACK_RULE_FILE_SIZE
MAX_TOTAL_SIZE = 256 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
"""Rule text compresses ~5-10x; anything above this ratio (on a member larger than 1 MB) is a bomb."""
_RATIO_MIN_SIZE = 1024 * 1024
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}

YARA_FORGE_REPO = "YARAHQ/yara-forge"
YARA_FORGE_API = f"https://api.github.com/repos/{YARA_FORGE_REPO}/releases/latest"
YARA_FORGE_DOWNLOAD_PREFIX = f"https://github.com/{YARA_FORGE_REPO}/releases/download/"
YARA_FORGE_TIERS = ("core", "extended", "full")
MAX_METADATA_SIZE = 2 * 1024 * 1024
DOWNLOAD_TIMEOUT = 60
YARA_FORGE_LICENSE_NOTE = (
    "YARA Forge (https://github.com/YARAHQ/yara-forge, tool licensed GPL-3.0) repackages rules from 45+ "
    "public repositories. Each rule keeps its original author's license in its 'license' meta field; "
    "you are responsible for complying with those terms (several sources restrict commercial use). "
    "CleanCore does not redistribute these rules."
)

COVERAGE_WARNING = (
    "Only built-in heuristics are active — known malware may not be recognized. "
    "Install a rule pack or ClamAV."
)


class RulePackError(ValueError):
    """A pack could not be installed, removed or downloaded."""


@dataclass
class PackInfo:
    name: str
    path: str
    rule_files: int = 0
    rule_count: int = 0
    """Rules declared in the pack's files (counted from source; incompatible rules are reported at compile)."""
    source_url: str = ""
    version: str = ""
    installed_at: str = ""
    archive_sha256: str = ""
    archive_size: int = 0
    license_note: str = ""
    skipped_members: int = 0
    manifest: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Extracted:
    files: list[tuple[str, bytes]] = field(default_factory=list)
    skipped: int = 0


def validate_pack_name(name: str) -> str:
    name = (name or "").strip()
    if not _NAME_RE.match(name) or name.lower().split(".")[0] in _WINDOWS_RESERVED or name.endswith("."):
        raise RulePackError(
            f"invalid pack name {name!r}: use 1-64 letters, digits, '.', '_' or '-' (start with a letter/digit)"
        )
    return name


def _count_rules(text: str) -> int:
    return len(yara_engine._RULE_DECL.findall(text))


def _safe_member_parts(name: str) -> tuple[str, ...]:
    """Validated relative path parts of a zip member; raises RulePackError on traversal/absolute paths."""
    raw = name.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw) or "\x00" in raw:
        raise RulePackError(f"unsafe path in archive: {name!r}")
    parts = tuple(p for p in PurePosixPath(raw).parts if p not in ("", "."))
    if any(p == ".." for p in parts):
        raise RulePackError(f"path traversal in archive: {name!r}")
    if any(":" in p for p in parts):  # alternate data streams / drive-relative paths
        raise RulePackError(f"unsafe path in archive: {name!r}")
    return parts


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def _flat_name(parts: Iterable[str], used: set[str]) -> str:
    base = "__".join(re.sub(r"[^A-Za-z0-9._-]", "_", p) for p in parts).lstrip(".") or "rules.yar"
    stem, dot, ext = base.rpartition(".")
    if not dot:
        stem, ext = base, "yar"
    stem = stem[:120]
    candidate = f"{stem}.{ext}"
    n = 1
    while candidate.lower() in used:
        n += 1
        candidate = f"{stem}_{n}.{ext}"
    used.add(candidate.lower())
    return candidate


def extract_rule_files(data: bytes) -> _Extracted:
    """Read rule files from zip bytes with all safety caps; nothing is written here."""
    if len(data) > MAX_ARCHIVE_SIZE:
        raise RulePackError(f"archive larger than {MAX_ARCHIVE_SIZE >> 20} MB")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise RulePackError(f"not a valid zip archive: {exc}") from exc
    out = _Extracted()
    used: set[str] = set()
    total = 0
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise RulePackError(f"archive has more than {MAX_MEMBERS} members")
        for info in infos:
            parts = _safe_member_parts(info.filename)  # every member is checked, rule file or not
            if info.is_dir() or not parts:
                continue
            if _is_symlink(info) or PurePosixPath(*parts).suffix.lower() not in yara_engine.RULE_EXTENSIONS:
                out.skipped += 1
                continue
            if info.flag_bits & 0x1:
                raise RulePackError(f"encrypted archive member not supported: {info.filename!r}")
            if info.file_size > MAX_FILE_SIZE:
                raise RulePackError(f"rule file too large: {info.filename!r}")
            if (
                info.file_size > _RATIO_MIN_SIZE
                and info.file_size > MAX_COMPRESSION_RATIO * max(info.compress_size, 1)
            ):
                raise RulePackError(f"suspicious compression ratio (zip bomb?): {info.filename!r}")
            if total + info.file_size > MAX_TOTAL_SIZE:
                raise RulePackError(f"archive expands to more than {MAX_TOTAL_SIZE >> 20} MB")
            if len(out.files) >= MAX_RULE_FILES:
                raise RulePackError(f"archive has more than {MAX_RULE_FILES} rule files")
            # Never trust header sizes: read with a hard limit.
            limit = min(MAX_FILE_SIZE, MAX_TOTAL_SIZE - total)
            try:
                with zf.open(info) as fh:
                    blob = fh.read(limit + 1)
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, EOFError) as exc:
                raise RulePackError(f"cannot read {info.filename!r}: {exc}") from exc
            if len(blob) > limit:
                raise RulePackError(f"member expands beyond the declared size limit (zip bomb?): {info.filename!r}")
            if len(blob) > _RATIO_MIN_SIZE and len(blob) > MAX_COMPRESSION_RATIO * max(info.compress_size, 1):
                raise RulePackError(f"suspicious compression ratio (zip bomb?): {info.filename!r}")
            total += len(blob)
            out.files.append((_flat_name(parts, used), blob))
    if not out.files:
        raise RulePackError("archive contains no .yar/.yara rule files")
    return out


class RulePackManager:
    """List, install and remove rule packs under ``<home>/rules/packs``."""

    def __init__(self, home: str | Path | None = None) -> None:
        self.home = Path(home) if home else data_home()
        self.root = yara_engine.packs_dir(self.home)

    # ---- listing ----------------------------------------------------------------------------------------
    def pack_dir(self, name: str) -> Path:
        return self.root / validate_pack_name(name)

    def info(self, pack_dir: Path) -> PackInfo:
        files = yara_engine.pack_rule_files(pack_dir)
        info = PackInfo(name=pack_dir.name, path=str(pack_dir), rule_files=len(files))
        doc: Any = {}
        manifest = pack_dir / MANIFEST
        if manifest.is_file():
            try:
                doc = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                doc = {}
        if isinstance(doc, dict) and doc:
            info.manifest = True
            for key in ("source_url", "version", "installed_at", "archive_sha256", "license_note"):
                if isinstance(doc.get(key), str):
                    setattr(info, key, doc[key][:2000])
            for key in ("archive_size", "skipped_members"):
                if isinstance(doc.get(key), int):
                    setattr(info, key, doc[key])
        # The manifest's rule count is only trusted while the file set is unchanged since install.
        recorded = {r.get("name") for r in doc.get("files", []) if isinstance(r, dict)} if isinstance(doc, dict) else set()
        if isinstance(doc, dict) and isinstance(doc.get("rule_count"), int) and recorded == {f.name for f in files}:
            info.rule_count = doc["rule_count"]
        else:
            for f in files:
                src = yara_engine._read_rule_source(f, yara_engine.MAX_PACK_RULE_FILE_SIZE)
                if src:
                    info.rule_count += _count_rules(src)
        return info

    def list_packs(self) -> list[PackInfo]:
        return [self.info(d) for d in yara_engine.list_pack_dirs(self.root)]

    def total_rules(self) -> int:
        return sum(p.rule_count for p in self.list_packs())

    # ---- install / remove -------------------------------------------------------------------------------
    def install_from_zip(
        self,
        source: str | Path | bytes,
        name: str,
        source_url: str = "",
        version: str = "",
        license_note: str = "",
        expected_sha256: str | None = None,
    ) -> PackInfo:
        """Install (or replace) pack ``name`` from a zip file path or zip bytes."""
        name = validate_pack_name(name)
        if isinstance(source, bytes | bytearray):
            data = bytes(source)
        else:
            p = Path(source)
            try:
                if p.stat().st_size > MAX_ARCHIVE_SIZE:
                    raise RulePackError(f"archive larger than {MAX_ARCHIVE_SIZE >> 20} MB")
                data = p.read_bytes()
            except OSError as exc:
                raise RulePackError(f"cannot read {p}: {exc}") from exc
        digest = hashlib.sha256(data).hexdigest()
        if expected_sha256 and expected_sha256.lower() != digest:
            raise RulePackError(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
        extracted = extract_rule_files(data)

        self.root.mkdir(parents=True, exist_ok=True)
        staging = self.root / f".staging-{uuid.uuid4().hex}"
        staging.mkdir()
        try:
            file_records = []
            rule_count = 0
            for fname, blob in extracted.files:
                (staging / fname).write_bytes(blob)
                rule_count += _count_rules(blob.decode("utf-8", errors="replace"))
                file_records.append({"name": fname, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()})
            manifest = {
                "format": 1,
                "name": name,
                "source_url": source_url,
                "version": version,
                "installed_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "archive_sha256": digest,
                "archive_size": len(data),
                "license_note": license_note,
                "skipped_members": extracted.skipped,
                "rule_count": rule_count,
                "files": file_records,
            }
            (staging / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            target = self.root / name
            backup = None
            if target.exists():
                backup = self.root / f".old-{uuid.uuid4().hex}"
                target.rename(backup)
            try:
                staging.rename(target)
            except OSError:
                if backup is not None:
                    backup.rename(target)
                raise
            if backup is not None:
                shutil.rmtree(backup, ignore_errors=True)
        finally:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
        log.info("installed rule pack %s (%d files, sha256 %s)", name, len(extracted.files), digest)
        return self.info(self.root / name)

    def remove(self, name: str) -> bool:
        target = self.pack_dir(name)
        if not target.is_dir() or target.is_symlink():
            return False
        shutil.rmtree(target)
        return True

    def compile_report(self, name: str) -> yara_engine.PackCompileResult:
        """Compile (and cache) one pack, e.g. right after install, to report usable/skipped rules."""
        return yara_engine.load_pack(self.pack_dir(name))

    # ---- YARA Forge -------------------------------------------------------------------------------------
    def download_yara_forge(
        self,
        tier: str = "core",
        fetch: Callable[[str, int], bytes] | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> PackInfo:
        """Download and install the latest YARA Forge rule package (explicit user action only).

        ``fetch(url, max_bytes) -> bytes`` defaults to an HTTPS-only downloader; tests inject a fake.
        """
        tier = (tier or "core").strip().lower()
        if tier not in YARA_FORGE_TIERS:
            raise RulePackError(f"unknown YARA Forge tier {tier!r}; choose one of {', '.join(YARA_FORGE_TIERS)}")
        fetch = fetch or https_fetch
        say = progress or (lambda _m: None)
        say("Reading the latest YARA Forge release information from GitHub…")
        try:
            release = json.loads(fetch(YARA_FORGE_API, MAX_METADATA_SIZE).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise RulePackError(f"unexpected GitHub API response: {exc}") from exc
        asset = select_yara_forge_asset(release, tier)
        url = asset["browser_download_url"]
        size = int(asset.get("size") or 0)
        if size > MAX_ARCHIVE_SIZE:
            raise RulePackError(f"release asset is {size} bytes, above the {MAX_ARCHIVE_SIZE >> 20} MB cap")
        expected = None
        digest = str(asset.get("digest") or "")
        if digest.startswith("sha256:"):
            expected = digest.split(":", 1)[1].strip().lower()
        say(f"Downloading {asset['name']} ({size} bytes)…")
        data = fetch(url, MAX_ARCHIVE_SIZE)
        if size and len(data) != size:
            raise RulePackError(f"download size {len(data)} does not match the release asset size {size}")
        say("Verifying and installing…")
        return self.install_from_zip(
            data,
            name=f"yara-forge-{tier}",
            source_url=url,
            version=str(release.get("tag_name") or "")[:100],
            license_note=YARA_FORGE_LICENSE_NOTE,
            expected_sha256=expected,
        )


def select_yara_forge_asset(release: Any, tier: str) -> dict[str, Any]:
    """Pick ``yara-forge-rules-<tier>.zip`` from a GitHub release JSON and validate its URL."""
    if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
        raise RulePackError("GitHub release information has no assets")
    wanted = f"yara-forge-rules-{tier}.zip"
    for asset in release["assets"]:
        if isinstance(asset, dict) and asset.get("name") == wanted:
            url = str(asset.get("browser_download_url") or "")
            if not url.startswith(YARA_FORGE_DOWNLOAD_PREFIX) or not url.endswith("/" + wanted):
                raise RulePackError(f"unexpected download URL for {wanted}: {url!r}")
            return asset
    names = [a.get("name") for a in release["assets"] if isinstance(a, dict)]
    raise RulePackError(f"{wanted} not found in the latest YARA Forge release (assets: {names})")


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise RulePackError(f"refusing non-HTTPS redirect to {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_fetch(url: str, max_bytes: int) -> bytes:
    """GET ``url`` over HTTPS (redirects must stay HTTPS) with a timeout and a hard size cap."""
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise RulePackError(f"refusing non-HTTPS URL {url!r}")
    opener = urllib.request.build_opener(_HttpsOnlyRedirects())
    req = urllib.request.Request(
        url, headers={"User-Agent": "CleanCore-AI rule-pack updater", "Accept": "*/*"}, method="GET"
    )
    try:
        with opener.open(req, timeout=DOWNLOAD_TIMEOUT) as resp:
            final = resp.geturl()
            if urllib.parse.urlsplit(final).scheme.lower() != "https":
                raise RulePackError(f"refusing non-HTTPS response from {final!r}")
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > max_bytes:
                raise RulePackError(f"response larger than {max_bytes} bytes")
            data = resp.read(max_bytes + 1)
    except RulePackError:
        raise
    except OSError as exc:  # URLError, HTTPError, timeouts, TLS failures
        raise RulePackError(f"download failed: {exc}") from exc
    if len(data) > max_bytes:
        raise RulePackError(f"response larger than {max_bytes} bytes")
    return data


# ---- coverage ------------------------------------------------------------------------------------------


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def coverage_warning(engine_statuses: Iterable[Any] | None, packs: Iterable[Any] | int | None) -> str | None:
    """Warning text when no third-party signature source is available (no rule pack with rules AND no
    available ClamAV); None otherwise. ``packs`` may be PackInfo/PackCompileResult objects, dicts or a count
    of usable packs.
    """
    if isinstance(packs, int):
        usable_packs = packs
    else:
        usable_packs = sum(1 for p in (packs or []) if int(_get(p, "rule_count", 0) or 0) > 0)
    clamav = any(
        _get(s, "name") == "clamav" and bool(_get(s, "available", False)) for s in (engine_statuses or [])
    )
    if usable_packs > 0 or clamav:
        return None
    return COVERAGE_WARNING


def list_installed_packs(home: str | Path | None = None) -> list[PackInfo]:
    """Convenience for UI/report code; never raises."""
    with contextlib.suppress(Exception):
        return RulePackManager(home).list_packs()
    return []
