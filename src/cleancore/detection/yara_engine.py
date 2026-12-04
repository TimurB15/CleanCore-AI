"""YARA-X rule engine.

Security notes (see docs/REPOSITORY_RESEARCH.md, YARA-X advisories):
- Rules are compiled from SOURCE TEXT only. Precompiled/serialized rules are never loaded
  (``Rules.deserialize_from`` is unsafe on untrusted input, GHSA-2jx3-ff3v-j7jj).
- A new ``Scanner`` is created for every scan and never shared between threads.
- Every scan has a timeout.
- ``include`` directives are disabled so a rule file cannot pull in arbitrary files.

Rule sources:
- built-in CleanCore rules (``detection/rules``; must compile),
- loose user rule files in ``<data home>/rules`` (each validated in isolation; broken files skipped),
- third-party rule packs in ``<data home>/rules/packs/<pack>/`` (e.g. YARA Forge, signature-base),
  installed by the user (see ``detection/rule_packs.py``). Every pack is compiled separately with
  relaxed yara-x options and ``ignore_invalid_rules`` so one broken rule, file or pack never disables the
  others. Compiled packs are cached in memory per process, keyed by the rule files' mtimes and sizes.
"""

from __future__ import annotations

import contextlib
import logging
import math
import re
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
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

PACKS_SUBDIR = "packs"
PACK_NAMESPACE_PREFIX = "pack:"
MAX_PACK_RULE_FILE_SIZE = 64 * 1024 * 1024
"""Large community packs ship as one big file (YARA Forge 'full' is tens of MB uncompressed)."""
MAX_PACK_FILES = 5000
MAX_PACK_ERRORS_REPORTED = 3
UNSUPPORTED_MODULES = ("magic", "cuckoo")
"""Modules with no data in CleanCore (or unsupported by yara-x): rules using them are ignored, not fatal."""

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
_RULE_DECL = re.compile(r"(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+[A-Za-z_][A-Za-z0-9_]*")

_UNLOADED: Any = object()
_yara_x: Any = _UNLOADED
"""yara_x is loaded lazily: its native library is large and antivirus scanning on first load can be slow."""


def _yx() -> Any:
    """Return the yara_x module (importing it on first use) or None if it is not installed."""
    global _yara_x
    if _yara_x is _UNLOADED:
        try:  # optional at runtime
            import yara_x

            _yara_x = yara_x
        except ImportError:  # pragma: no cover - depends on environment
            _yara_x = None
    return _yara_x


_get_yara_x = _yx


def _yara_x_installed() -> tuple[bool, str | None]:
    """Availability and version WITHOUT importing the native module (find_spec + package metadata)."""
    if _yara_x is not _UNLOADED:
        if _yara_x is None:  # already tried (or tests simulate a missing module)
            return False, None
    else:
        import importlib.util

        try:
            if importlib.util.find_spec("yara_x") is None:
                return False, None
        except (ImportError, ValueError):
            return False, None
    try:
        return True, package_version("yara-x")
    except PackageNotFoundError:
        return True, None


def user_rules_dir() -> Path:
    return data_home() / "rules"


def packs_dir(home: Path | None = None) -> Path:
    """Folder holding third-party rule packs: ``<home>/rules/packs/<pack-name>/``."""
    return Path(home or data_home()) / "rules" / PACKS_SUBDIR


def _rule_files(directory: Path) -> list[Path]:
    try:
        if not directory.is_dir():
            return []
        return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in RULE_EXTENSIONS)
    except OSError:
        return []


def _new_compiler() -> Any:
    assert _yx() is not None
    compiler = _yx().Compiler()
    with contextlib.suppress(AttributeError):  # older bindings
        compiler.enable_includes(False)
    return compiler


def _new_pack_compiler() -> Any:
    """Compiler for third-party packs: relaxed regex syntax (legacy YARA rules), slow patterns allowed,
    includes disabled, invalid rules skipped individually instead of failing the whole pack."""
    assert _yx() is not None
    try:
        compiler = _yx().Compiler(
            relaxed_re_syntax=True,
            error_on_slow_pattern=False,
            includes_enabled=False,
            ignore_invalid_rules=True,
        )
    except TypeError:  # older bindings without these keyword options
        compiler = _yx().Compiler()
        with contextlib.suppress(AttributeError):
            compiler.enable_includes(False)
        with contextlib.suppress(AttributeError, TypeError):
            compiler.ignore_invalid_rules(True)
    for module in UNSUPPORTED_MODULES:
        with contextlib.suppress(Exception):
            compiler.ignore_module(module)
    with contextlib.suppress(AttributeError, TypeError):
        compiler.max_warnings(50)
    return compiler


def _read_rule_source(path: Path, max_size: int = MAX_RULE_FILE_SIZE) -> str | None:
    try:
        if path.stat().st_size > max_size:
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
    (reported in ``warnings``) so one bad file cannot disable scanning. Rule packs are compiled
    separately (``load_packs``).
    """
    if _yx() is None:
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


# ------------------------------------------------------------------------------------------ rule packs


@dataclass
class PackCompileResult:
    """Outcome of compiling one rule pack. ``rules`` is None when nothing usable compiled."""

    name: str
    path: str
    rules: Any = None
    files_total: int = 0
    files_compiled: int = 0
    failed_files: list[str] = field(default_factory=list)
    rule_count: int = 0
    ignored_rules: int = 0
    error_count: int = 0
    error_samples: list[str] = field(default_factory=list)
    compile_seconds: float = 0.0
    error: str | None = None

    @property
    def namespace(self) -> str:
        return PACK_NAMESPACE_PREFIX + self.name

    def summary(self) -> str:
        if self.error:
            return f"{self.name}: FAILED ({self.error})"
        parts = [f"{self.name}: {self.rule_count} rules"]
        if self.ignored_rules:
            parts.append(f"{self.ignored_rules} incompatible rules skipped")
        if self.failed_files:
            parts.append(
                f"{len(self.failed_files)} of {self.files_total} files skipped ("
                + "; ".join(self.failed_files[:MAX_PACK_ERRORS_REPORTED])
                + ")"
            )
        return ", ".join(parts)


_PACK_CACHE: dict[str, tuple[tuple[Any, ...], PackCompileResult]] = {}
_PACK_LOCK = threading.Lock()


def pack_rule_files(pack_dir: Path) -> list[Path]:
    """Rule files of one pack (recursive, symlinks ignored, capped at ``MAX_PACK_FILES``)."""
    out: list[Path] = []
    try:
        for p in sorted(pack_dir.rglob("*")):
            if len(out) >= MAX_PACK_FILES:
                log.warning("rule pack %s has more than %d rule files; rest ignored", pack_dir, MAX_PACK_FILES)
                break
            if p.suffix.lower() in RULE_EXTENSIONS and not p.is_symlink() and p.is_file():
                out.append(p)
    except OSError as exc:
        log.warning("cannot list rule pack %s: %s", pack_dir, exc)
    return out


def _fingerprint(pack_dir: Path, files: list[Path]) -> tuple[Any, ...]:
    fp: list[Any] = []
    for p in files:
        try:
            st = p.stat()
        except OSError:
            continue
        fp.append((str(p.relative_to(pack_dir)), st.st_mtime_ns, st.st_size))
    return tuple(fp)


def _error_text(err: Any) -> str:
    if isinstance(err, dict):
        return str(err.get("title") or err.get("text") or err)[:200]
    return str(err)[:200]


def compile_pack(pack_dir: str | Path, files: list[Path] | None = None) -> PackCompileResult:
    """Compile one pack from source (uncached). Never raises; problems are reported in the result."""
    pack_dir = Path(pack_dir)
    res = PackCompileResult(name=pack_dir.name, path=str(pack_dir))
    if _yx() is None:
        res.error = "yara-x Python module is not installed"
        return res
    files = pack_rule_files(pack_dir) if files is None else files
    res.files_total = len(files)
    if not files:
        return res
    started = time.perf_counter()
    compiler = _new_pack_compiler()
    compiler.new_namespace(res.namespace)  # one namespace per pack: cross-file private rules keep working
    declared = 0
    for path in files:
        rel = str(path.relative_to(pack_dir))
        src = _read_rule_source(path, MAX_PACK_RULE_FILE_SIZE)
        if src is None:
            res.failed_files.append(f"{rel}: unreadable or larger than {MAX_PACK_RULE_FILE_SIZE >> 20} MB")
            continue
        try:
            compiler.add_source(src, origin=rel)
        except Exception as exc:  # noqa: BLE001 - one broken file must never disable the pack
            first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            res.failed_files.append(f"{rel}: {first[:200]}")
            continue
        res.files_compiled += 1
        declared += len(_RULE_DECL.findall(src))
    with contextlib.suppress(Exception):
        res.ignored_rules = len(compiler.ignored_rules())
    with contextlib.suppress(Exception):
        errors = list(compiler.errors())
        res.error_count = len(errors)
        res.error_samples = [_error_text(e) for e in errors[:MAX_PACK_ERRORS_REPORTED]]
    try:
        rules = compiler.build()
    except Exception as exc:  # noqa: BLE001 - reported per pack
        res.error = f"build failed: {str(exc).strip()[:300]}"
        res.compile_seconds = time.perf_counter() - started
        return res
    res.rule_count = max(0, declared - res.ignored_rules)
    res.rules = rules if res.files_compiled and res.rule_count else None
    res.compile_seconds = time.perf_counter() - started
    log.info(
        "rule pack %s compiled: %d rules, %d ignored, %d/%d files in %.2f s",
        res.name, res.rule_count, res.ignored_rules, res.files_compiled, res.files_total, res.compile_seconds,
    )
    return res


def load_pack(pack_dir: str | Path) -> PackCompileResult:
    """Compile a pack once per process; recompiled only when a rule file's mtime/size/set changes."""
    pack_dir = Path(pack_dir)
    files = pack_rule_files(pack_dir)
    fp = _fingerprint(pack_dir, files)
    key = str(pack_dir.resolve()) if pack_dir.exists() else str(pack_dir)
    with _PACK_LOCK:
        cached = _PACK_CACHE.get(key)
        if cached is not None and cached[0] == fp:
            return cached[1]
        result = compile_pack(pack_dir, files)
        _PACK_CACHE[key] = (fp, result)
        return result


def list_pack_dirs(root: Path | None = None) -> list[Path]:
    root = packs_dir() if root is None else Path(root)
    try:
        if not root.is_dir():
            return []
        return sorted(
            p for p in root.iterdir() if p.is_dir() and not p.is_symlink() and not p.name.startswith((".", "_"))
        )
    except OSError:
        return []


def load_packs(root: Path | None = None) -> list[PackCompileResult]:
    return [load_pack(d) for d in list_pack_dirs(root)]


def clear_pack_cache() -> None:
    with _PACK_LOCK:
        _PACK_CACHE.clear()


# ---------------------------------------------------------------------------------------------- scanning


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
    assert _yx() is not None
    scanner = _yx().Scanner(rules)  # one scanner per scan; never shared across threads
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


def rule_score(meta: dict[str, Any]) -> int | None:
    """The 0-100 ``score`` meta used by YARA Forge / signature-base / THOR rules, if present."""
    value = meta.get("score")
    if isinstance(value, bool) or value is None:
        return None
    try:
        score = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
    return max(0, min(100, score))


def classify_rule(meta: dict[str, Any], third_party: bool) -> tuple[str, Severity, float]:
    """Map rule metadata to ``(kind, severity, confidence)``.

    Third-party rules (rule packs, and user rules carrying a ``score``) use the 0-100 score:
    >= 75 detection/HIGH/0.85, 60-74 detection/MEDIUM/0.7, 40-59 indicator/MEDIUM, < 40 or missing
    indicator/LOW. Explicit CleanCore metas (``kind``, ``severity``, ``confidence``) always win.
    Other user rules without ``kind`` are indicators: unvetted rules never count as proof.
    """
    score = rule_score(meta)
    if third_party or score is not None:
        if score is None or score < 40:
            kind, severity, confidence = "indicator", Severity.LOW, 0.5
        elif score >= 75:
            kind, severity, confidence = "detection", Severity.HIGH, 0.85
        elif score >= 60:
            kind, severity, confidence = "detection", Severity.MEDIUM, 0.7
        else:
            kind, severity, confidence = "indicator", Severity.MEDIUM, 0.6
    else:
        kind, severity, confidence = "indicator", Severity.MEDIUM, 0.6
    explicit_kind = str(meta.get("kind", "")).strip().lower()
    if explicit_kind in _KINDS:
        kind = explicit_kind
    sev_meta = meta.get("severity")
    if third_party and isinstance(sev_meta, int | float) and not isinstance(sev_meta, bool) and not (
        0 <= sev_meta <= 4
    ):
        sev_meta = None  # foreign numeric scales (e.g. 0-100) are not CleanCore severities
    severity = _severity(sev_meta, severity)
    conf_meta = meta.get("confidence")
    if third_party and isinstance(conf_meta, int | float) and not isinstance(conf_meta, bool) and 1 < conf_meta <= 100:
        conf_meta = conf_meta / 100.0  # percentage
    confidence = _confidence(conf_meta, confidence)
    return kind, severity, confidence


def _short(value: Any, limit: int = 300) -> str:
    return str(value)[:limit] if value not in (None, "") else ""


class YaraEngine(Engine):
    name = "yara"
    optional = True
    content_engine = True

    def __init__(
        self,
        settings: Settings,
        extra_rule_dirs: Sequence[str | Path] = (),
        packs_root: str | Path | None = None,
    ) -> None:
        super().__init__(settings)
        self.extra_rule_dirs = list(extra_rule_dirs)
        self.packs_root = Path(packs_root) if packs_root else None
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

    def packs(self) -> list[PackCompileResult]:
        """Compiled third-party packs (cached per process; picks up installs/removals on the next call)."""
        if _yx() is None or not getattr(self.settings, "enable_rule_packs", True):
            return []
        return load_packs(self.packs_root or packs_dir())

    def available(self) -> tuple[bool, str | None, str | None]:
        installed, version = _yara_x_installed()
        if not installed:
            return False, None, "yara-x Python module not installed (pip install yara-x)"
        # Rule compilation (which loads the native module) happens here; callers run this off the GUI thread.
        if self._ensure_rules() is None:
            return False, version, self._error
        parts: list[str] = []
        packs = self.packs()
        if not getattr(self.settings, "enable_rule_packs", True):
            parts.append("rule packs disabled in settings")
        elif packs:
            total = sum(p.rule_count for p in packs if p.rules is not None)
            parts.append(f"{len(packs)} rule pack(s), {total} rules: " + "; ".join(p.summary() for p in packs))
        else:
            parts.append("built-in rules only (no third-party rule packs installed)")
        if self._warnings:
            parts.append("skipped user rule files: " + "; ".join(self._warnings))
        return True, version, " | ".join(parts)[:1500]

    def scan_bytes(self, data: bytes) -> list[dict[str, Any]]:
        rules = self._ensure_rules()
        if rules is None:
            raise RuntimeError(self._error or "YARA rules unavailable")
        matches = scan_with_rules(rules, data)
        for m in matches:
            m["pack"] = None
        for pack in self.packs():
            if pack.rules is None:
                continue
            for m in scan_with_rules(pack.rules, data):
                m["pack"] = pack.name
                matches.append(m)
        return matches

    def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            matches = self.scan_bytes(ctx.data)
        except Exception as exc:
            if _yx() is not None and isinstance(exc, getattr(_yx(), "TimeoutError", ())):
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
            pack = m.get("pack")
            kind, severity, confidence = classify_rule(meta, third_party=pack is not None)
            evidence: dict[str, Any] = {
                "rule": m["rule"],
                "namespace": m["namespace"],
                "tags": m["tags"],
                "first_offset": m["first_offset"],
                "match_count": m["match_count"],
                "locations": m["locations"],
                "offsets": [o["offset"] for o in m["matches"][:8]],
            }
            if pack is not None:
                evidence["pack"] = pack
                score = rule_score(meta)
                if score is not None:
                    evidence["score"] = score
                for key in ("author", "reference", "license", "date", "modified"):
                    if meta.get(key) not in (None, ""):
                        evidence[key] = _short(meta[key])
            action = str(meta.get("action") or "")[:500]
            if not action and pack is not None and kind == "detection":
                action = "Matched a community malware signature. Keep the original in quarantine."
            findings.append(
                ctx.finding(
                    source=self.name,
                    category=_category(meta.get("category")),
                    kind=kind,
                    severity=severity,
                    confidence=confidence,
                    title=f"YARA [{pack}]: {m['rule']}" if pack else f"YARA: {m['rule']}",
                    description=str(meta.get("description") or f"Matched YARA rule {m['rule']}")[:1000],
                    evidence=evidence,
                    location=m["location"],
                    recommended_action=action,
                )
            )
        ctx.details["yara"] = matches
        return findings
