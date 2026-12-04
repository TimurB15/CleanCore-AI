"""Engine protocol and scan context shared by every analysis module."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cleancore.core import policy
from cleancore.core.config import Settings
from cleancore.core.evidence import FileIdentity
from cleancore.detection.findings import EngineStatus, Finding


class EngineError(RuntimeError):
    """An engine could not complete its analysis (tool missing at run time, failure, timeout, unparsable output).

    Engines RAISE this instead of returning an informational finding, so the orchestrator records the engine
    as not having run (``EngineStatus.ran = False``, ``detail = "error: ..."``). A clean result from an engine
    that errored must never count as a re-check.
    """


@dataclass
class ScanBudget:
    """Resource budget shared by one top-level scan and ALL of its recursive embedded sub-scans.

    Limits total decompressed bytes, number of embedded sub-scans and wall-clock time, and caches sub-scan
    findings by SHA-256 so identical embedded content is analyzed once per top-level scan. When any limit is
    hit, ``exhausted`` becomes True and the top-level result gets ``details["budget_exhausted"] = True``.
    """

    max_bytes: int = policy.MAX_SCAN_DECOMPRESSED_TOTAL
    max_scans: int = policy.MAX_EMBEDDED_SCANS
    seconds: float = policy.MAX_SCAN_SECONDS
    bytes_used: int = 0
    scans: int = 0
    reasons: list[str] = field(default_factory=list)
    cache: dict[str, list[Finding]] = field(default_factory=dict)
    """sha256 of embedded content -> its (unlabelled, non-info) findings."""
    deadline: float = field(init=False)

    def __post_init__(self) -> None:
        self.deadline = time.monotonic() + self.seconds

    @property
    def exhausted(self) -> bool:
        return bool(self.reasons)

    def mark(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def bytes_left(self) -> int:
        return max(0, self.max_bytes - self.bytes_used)

    def consume_bytes(self, n: int) -> bool:
        """Account ``n`` decompressed bytes. Returns False (and marks exhaustion) once over the limit."""
        self.bytes_used += max(0, n)
        if self.bytes_used > self.max_bytes:
            self.mark(f"more than {self.max_bytes} bytes decompressed")
            return False
        return True

    def expired(self) -> bool:
        if time.monotonic() > self.deadline:
            self.mark(f"scan exceeded {self.seconds:g} s")
            return True
        return False

    def take_scan(self) -> bool:
        """Reserve one embedded sub-scan. Returns False (and marks exhaustion) if none are left."""
        if self.expired():
            return False
        if self.scans >= self.max_scans:
            self.mark(f"more than {self.max_scans} embedded sub-scans")
            return False
        self.scans += 1
        return True


@dataclass
class ScanContext:
    """Everything an engine may look at. File content is UNTRUSTED data, never instructions."""

    data: bytes
    identity: FileIdentity
    settings: Settings
    path: Path | None = None
    """Real on-disk path when analyzing a file (None for in-memory sub-scans). External CLI tools need it."""
    depth: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    """Engines publish structured results under their own key: 'pe', 'signature', 'archive', 'document',
    'strings', 'yara', 'capa', 'floss', 'die', 'lief', 'clamav', 'ghidra'. See docs/ARCHITECTURE.md."""
    scan_embedded: Callable[[str, bytes], list[Finding]] | None = None
    """Recursively analyze embedded content (archive member, macro source, overlay). The label becomes the
    finding location prefix, e.g. 'zip:payload.exe'. Returns re-labelled findings. None at max depth."""
    budget: ScanBudget | None = None
    """Shared top-level scan budget (decompressed bytes, sub-scan count, deadline). Engines that decompress
    must charge it (``consume_bytes``) and stop when ``bytes_left()`` is 0 or ``expired()``."""

    def finding(self, **kwargs: Any) -> Finding:
        kwargs.setdefault("file_sha256", self.identity.sha256)
        return Finding(**kwargs)


class Engine:
    """Base class. Subclasses set name/optional and implement available/applies/run."""

    name: str = "engine"
    optional: bool = True
    content_engine: bool = False
    """True if the engine works on raw bytes without a disk path (used for embedded/sub-scans)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def available(self) -> tuple[bool, str | None, str | None]:
        """Return (available, version, detail)."""
        return True, None, None

    def status(self) -> EngineStatus:
        ok, version, detail = self.available()
        return EngineStatus(name=self.name, available=ok, version=version, detail=detail, optional=self.optional)

    def applies(self, ctx: ScanContext) -> bool:
        return True

    def run(self, ctx: ScanContext) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError
