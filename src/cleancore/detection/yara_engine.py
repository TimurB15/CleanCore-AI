"""YARA-X rule engine.

Security notes (see docs/REPOSITORY_RESEARCH.md, YARA-X advisories):
- Rules are compiled from SOURCE TEXT only. Precompiled/serialized rules are never loaded
  (``Rules.deserialize_from`` is unsafe on untrusted input, GHSA-2jx3-ff3v-j7jj).
- A new ``Scanner`` is created for every scan and never shared between threads.
- Every scan has a timeout.
- ``include`` directives are disabled so a rule file cannot pull in arbitrary files.
"""

from __future__ import annotations

import contextlib
import logging
import math
import threading
from collections.abc import Iterable, Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any

from cleancore.core.config import Settings, data_home
from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.detection.findings import Finding, Severity, ThreatCategory

log = logging.getLogger(__name__)

BUILTIN_RULES_DIR = Path(__file__).resolve().parent / "rules"
RULE_EXTENSIONS = (".yar", ".yara")
MAX_RULE_FILE_SIZE = 4 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 60
MAX_MATCHES_PER_PATTERN = 64
MAX_REPORTED_OFFSETS = 32

_SEVERITY_NAMES = {
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
_KINDS = ("detection", "indicator", "info")

try:  # optional at runtime
    import yara_x as _yara_x
except ImportError:  # pragma: no cover - depends on environment
    _yara_x = None


def user_rules_dir() -> Path:
    return data_home() / "rules"


def _rule_files(directory: Path) -> list[Path]:
    try:
        if not directory.is_dir():
            return []
        return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in RULE_EXTENSIONS)
    except OSError:
        return []


def _new_compiler() -> Any:
    assert _yara_x is not None
    compiler = _yara_x.Compiler()
    with contextlib.suppress(AttributeError):  # older bindings
        compiler.enable_includes(False)
    return compiler


def _read_rule_source(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_RULE_FILE_SIZE:
            log.warning("rule file too large, skipped: %s", path)
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("cannot read rule file %s: %s", path, exc)
        return None


def compile_rules(
    extra_dirs: Iterable[str | Path] | None = None, include_user_rules: bool = True
) -> tuple[Any, list[str]]:
    """Compile built-in rules plus optional user rule folders from source text.

    Returns ``(rules, warnings)``. Built-in rules must compile; a broken user rule file is skipped
    (reported in ``warnings``) so one bad file cannot disable scanning.
    """
    if _yara_x is None:
        raise RuntimeError("yara-x Python module is not installed")
    compiler = _new_compiler()
    warnings: list[str] = []
    for path in _rule_files(BUILTIN_RULES_DIR):
        src = _read_rule_source(path)
        if src is None:
            raise RuntimeError(f"cannot read built-in rule file {path.name}")
        compiler.new_namespace(f"builtin_{path.stem}")
        compiler.add_source(src, origin=path.name)  # raises CompileError on broken built-in rules
    dirs: list[Path] = []
    if include_user_rules:
        dirs.append(user_rules_dir())
    dirs.extend(Path(d) for d in (extra_dirs or ()))
    for d in dirs:
        for path in _rule_files(d):
            src = _read_rule_source(path)
            if src is None:
                warnings.append(f"{path.name}: unreadable or too large")
                continue
            probe = _new_compiler()  # validate in isolation first so the shared compiler stays clean
            try:
                probe.new_namespace("probe")
                probe.add_source(src, origin=path.name)
            except Exception as exc:  # noqa: BLE001 - a broken user rule must never disable scanning
                warnings.append(f"{path.name}: {str(exc).strip()[:300]}")
                continue
            compiler.new_namespace(f"user_{path.stem}")
            compiler.add_source(src, origin=path.name)
    return compiler.build(), warnings


def _meta_dict(metadata: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        for key, value in metadata:
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            out[str(key)] = value
    except (TypeError, ValueError):
        pass
    return out


def scan_with_rules(rules: Any, data: bytes, timeout: int = SCAN_TIMEOUT_SECONDS) -> list[dict[str, Any]]:
    """Scan ``data`` with a fresh scanner and return plain match dictionaries."""
    assert _yara_x is not None
    scanner = _yara_x.Scanner(rules)  # one scanner per scan; never shared across threads
    scanner.set_timeout(int(timeout))
    with contextlib.suppress(AttributeError):  # older bindings
        scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN)
    results = scanner.scan(data)
    matches: list[dict[str, Any]] = []
    for rule in results.matching_rules:
        offsets: list[dict[str, Any]] = []
        for pattern in rule.patterns:
            for m in pattern.matches:
                offsets.append(
                    {"pattern": pattern.identifier, "offset": int(m.offset), "length": int(m.length)}
                )
        offsets.sort(key=lambda o: o["offset"])
        matches.append(
            {
                "rule": rule.identifier,
                "namespace": rule.namespace,
                "tags": list(rule.tags),
                "meta": _meta_dict(rule.metadata),
                "first_offset": offsets[0]["offset"] if offsets else None,
                "match_count": len(offsets),
                "matches": offsets[:MAX_REPORTED_OFFSETS],
            }
        )
    return matches


def location_for_offset(offset: int | None, pe: dict[str, Any] | None) -> str:
    """Map a file offset to the CleanCore location vocabulary using ``details['pe']``."""
    if offset is None or not pe:
        return "file"
    appended = pe.get("appended_after_signature")
    if isinstance(appended, dict):
        a_off, a_size = appended.get("offset"), appended.get("size")
        if isinstance(a_off, int) and isinstance(a_size, int) and a_off <= offset < a_off + a_size:
            return "appended_after_signature"
    sections = pe.get("sections") or []
    first_raw: int | None = None
    for s in sections:
        if not isinstance(s, dict):
            continue
        raw_off, raw_size = s.get("raw_offset"), s.get("raw_size")
        if not isinstance(raw_off, int) or not isinstance(raw_size, int) or raw_size <= 0:
            continue
        if first_raw is None or raw_off < first_raw:
            first_raw = raw_off
        if raw_off <= offset < raw_off + raw_size:
            return f"section:{s.get('name', '?')}"
    overlay = pe.get("overlay_offset")
    if isinstance(overlay, int) and offset >= overlay:
        return "overlay"
    if first_raw is not None and offset < first_raw:
        return "header"
    return "file"


def _severity(value: Any, default: Severity) -> Severity:
    if isinstance(value, bool):
        return default
    if isinstance(value, int | float):
        return Severity(max(0, min(4, int(value))))
    if isinstance(value, str):
        return _SEVERITY_NAMES.get(value.strip().lower(), default)
    return default


def _category(value: Any) -> ThreatCategory:
    if isinstance(value, str):
        try:
            return ThreatCategory(value.strip().lower())
        except ValueError:
            pass
    return ThreatCategory.SIGNATURE


def _confidence(value: Any, default: float) -> float:
    try:
        if isinstance(value, bool):
            return default
        c = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(c):
        return default
    return max(0.0, min(1.0, c))


class YaraEngine(Engine):
    name = "yara"
    optional = True
    content_engine = True

    def __init__(self, settings: Settings, extra_rule_dirs: Sequence[str | Path] = ()) -> None:
        super().__init__(settings)
        self.extra_rule_dirs = list(extra_rule_dirs)
        self._rules: Any = None
        self._warnings: list[str] = []
        self._error: str | None = None
        self._lock = threading.Lock()

    def _ensure_rules(self) -> Any:
        with self._lock:
            if self._rules is None and self._error is None:
                try:
                    self._rules, self._warnings = compile_rules(self.extra_rule_dirs)
                except Exception as exc:  # noqa: BLE001 - reported via available()
                    self._error = f"rule compilation failed: {str(exc).strip()[:500]}"
            return self._rules

    def available(self) -> tuple[bool, str | None, str | None]:
        if _yara_x is None:
            return False, None, "yara-x Python module not installed (pip install yara-x)"
        version: str | None = None
        with contextlib.suppress(PackageNotFoundError):
            version = package_version("yara-x")
        if self._ensure_rules() is None:
            return False, version, self._error
        detail = None
        if self._warnings:
            detail = "skipped user rule files: " + "; ".join(self._warnings)[:500]
        return True, version, detail

    def scan_bytes(self, data: bytes) -> list[dict[str, Any]]:
        rules = self._ensure_rules()
        if rules is None:
            raise RuntimeError(self._error or "YARA rules unavailable")
        return scan_with_rules(rules, data)

    def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            matches = self.scan_bytes(ctx.data)
        except Exception as exc:
            if _yara_x is not None and isinstance(exc, getattr(_yara_x, "TimeoutError", ())):
                ctx.details["yara"] = []  # no (complete) results; the error is in the engine status
                raise EngineError(
                    f"YARA scan exceeded {SCAN_TIMEOUT_SECONDS} s and was stopped; results are incomplete"
                ) from exc
            ctx.details["yara"] = []
            raise EngineError(f"YARA scan failed: {exc}") from exc
        pe = ctx.details.get("pe") if isinstance(ctx.details.get("pe"), dict) else None
        findings: list[Finding] = []
        for m in matches:
            m["location"] = location_for_offset(m["first_offset"], pe)
            m["locations"] = sorted({location_for_offset(o["offset"], pe) for o in m["matches"]}) or [
                m["location"]
            ]
            meta = m["meta"]
            kind = str(meta.get("kind", "")).strip().lower()
            if kind not in _KINDS:
                kind = "indicator"  # unvetted rules never count as proof unless they say so
            severity = _severity(meta.get("severity"), Severity.MEDIUM)
            findings.append(
                ctx.finding(
                    source=self.name,
                    category=_category(meta.get("category")),
                    kind=kind,
                    severity=severity,
                    confidence=_confidence(meta.get("confidence"), 0.6),
                    title=f"YARA: {m['rule']}",
                    description=str(meta.get("description") or f"Matched YARA rule {m['rule']}")[:1000],
                    evidence={
                        "rule": m["rule"],
                        "namespace": m["namespace"],
                        "tags": m["tags"],
                        "first_offset": m["first_offset"],
                        "match_count": m["match_count"],
                        "locations": m["locations"],
                        "offsets": [o["offset"] for o in m["matches"][:8]],
                    },
                    location=m["location"],
                    recommended_action=str(meta.get("action") or "")[:500],
                )
            )
        ctx.details["yara"] = matches
        return findings
