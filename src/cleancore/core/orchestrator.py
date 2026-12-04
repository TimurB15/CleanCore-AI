"""Analysis orchestrator and the top-level CleanCore service (analyze -> quarantine -> plan -> recover)."""

from __future__ import annotations

import hashlib
import importlib
import json
import logging
import os
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from cleancore.core import policy
from cleancore.core.audit import AuditLog
from cleancore.core.config import Settings, data_home
from cleancore.core.correlation import correlate
from cleancore.core.engine import Engine, ScanBudget, ScanContext
from cleancore.core.evidence import AnalysisResult, FileIdentity
from cleancore.detection.findings import EngineStatus, Finding, Severity, ThreatCategory
from cleancore.inspection.hashing import hash_bytes
from cleancore.inspection.identification import identify

log = logging.getLogger(__name__)
Progress = Callable[[str, int], None]

# Order matters: structural parsers first, then content scanners that use their details.
ENGINE_CLASSES: list[str] = [
    "cleancore.inspection.signatures:SignatureEngine",
    "cleancore.inspection.pe_analyzer:PEAnalyzerEngine",
    "cleancore.inspection.sideload:SideloadEngine",
    "cleancore.reverse_engineering.lief_adapter:LiefEngine",
    "cleancore.inspection.archive_analyzer:ArchiveEngine",
    "cleancore.inspection.document_analyzer:DocumentEngine",
    "cleancore.inspection.strings:StringsEngine",
    "cleancore.detection.yara_engine:YaraEngine",
    "cleancore.reverse_engineering.detect_it_easy_adapter:DIEEngine",
    "cleancore.detection.capa_engine:CapaEngine",
    "cleancore.detection.floss_engine:FlossEngine",
    "cleancore.detection.clamav_engine:ClamAVEngine",
    "cleancore.reverse_engineering.ghidra_adapter:GhidraEngine",
]


SLOW_STEP_SECONDS = 1.0
"""Engine loads / availability probes slower than this are logged as warnings (startup diagnostics)."""


def load_engines(settings: Settings) -> list[Engine]:
    """Import and construct the engines. Engine modules and constructors must stay cheap: native modules
    (lief, yara_x, ...) and external tools are loaded on first use (``available()``/``run()``), never here."""
    engines: list[Engine] = []
    for spec in ENGINE_CLASSES:
        module_name, cls_name = spec.split(":")
        t0 = time.perf_counter()
        try:
            cls = getattr(importlib.import_module(module_name), cls_name)
            engines.append(cls(settings))
        except Exception as exc:  # noqa: BLE001 - a broken optional module must never break the app
            log.warning("engine %s failed to load: %s", spec, exc)
        elapsed = time.perf_counter() - t0
        if elapsed > SLOW_STEP_SECONDS:
            log.warning("loading engine %s took %.1fs", spec, elapsed)
    return engines


class Analyzer:
    def __init__(self, settings: Settings | None = None, engines: list[Engine] | None = None) -> None:
        self.settings = settings or Settings.load()
        self.engines = engines if engines is not None else load_engines(self.settings)
        self._status_cache: dict[str, EngineStatus] = {}
        self._status_lock = threading.Lock()

    def engine_statuses(self, refresh: bool = False) -> list[EngineStatus]:
        """Availability of every engine, probed once per Analyzer (i.e. per service/session) and cached.

        Probing may load native modules or compile YARA rules, so GUI callers run this off the GUI thread.
        Thread-safe: concurrent callers (startup warm-up, dashboard refresh, a scan) probe each engine once.
        """
        out = []
        with self._status_lock:
            for e in self.engines:
                if refresh or e.name not in self._status_cache:
                    t0 = time.perf_counter()
                    try:
                        self._status_cache[e.name] = e.status()
                    except Exception as exc:  # noqa: BLE001 - availability probes must never crash the app
                        self._status_cache[e.name] = EngineStatus(
                            name=e.name, available=False, detail=str(exc)
                        )
                    elapsed = time.perf_counter() - t0
                    if elapsed > SLOW_STEP_SECONDS:
                        log.warning("availability check of engine %s took %.1fs", e.name, elapsed)
                out.append(self._status_cache[e.name].model_copy())
        return out

    def analyze_path(self, path: str | Path, progress: Progress | None = None) -> AnalysisResult:
        """Analyze a file on disk.

        The file is read ONCE. Engines that need a path (Authenticode, ClamAV, capa, FLOSS, DIE, Ghidra) get a
        private temporary copy of exactly those bytes, so the user's path is never re-read after hashing
        (no TOCTOU swap between the hashed content and what the external tools see). ``identity.path`` keeps
        the original path; the temporary copy is deleted afterwards.
        """
        path = Path(path)
        policy.require_size_limit(path.stat().st_size)
        with path.open("rb") as fh:
            data = fh.read(policy.MAX_FILE_SIZE + 1)
        policy.require_size_limit(len(data))  # the file may have grown after stat()
        work_dir, work_path = _private_copy(data, path.suffix)
        try:
            return self._analyze(data, path.name, work_path, 0, progress, display_path=str(path))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    def analyze_bytes(
        self, data: bytes, name: str, depth: int = 0, budget: ScanBudget | None = None
    ) -> AnalysisResult:
        """Analyze in-memory content. ``budget`` is shared by recursive sub-scans; None starts a new one."""
        policy.require_size_limit(len(data))
        return self._analyze(data, name, None, depth, None, budget=budget)

    def _analyze(
        self,
        data: bytes,
        name: str,
        path: Path | None,
        depth: int,
        progress: Progress | None,
        budget: ScanBudget | None = None,
        display_path: str | None = None,
    ):
        owns_budget = budget is None
        if budget is None:
            budget = ScanBudget()
        hashes = hash_bytes(data)
        ftype, desc = identify(data, name)
        identity = FileIdentity(
            path=display_path or (str(path) if path else f"<memory>/{name}"),
            name=name,
            size=len(data),
            sha256=hashes["sha256"],
            sha512=hashes["sha512"],
            sha1=hashes["sha1"],
            file_type=ftype,
            description=desc,
            extension=Path(name).suffix.lower(),
        )
        result = AnalysisResult(identity=identity)
        ctx = ScanContext(
            data=data, identity=identity, settings=self.settings, path=path, depth=depth, budget=budget
        )
        if depth < policy.MAX_ARCHIVE_DEPTH:
            shared = budget
            ctx.scan_embedded = lambda label, blob: self._scan_embedded(label, blob, depth + 1, shared)

        statuses = {s.name: s for s in self.engine_statuses()}
        total = max(1, len(self.engines))
        for i, engine in enumerate(self.engines):
            st = statuses.get(engine.name) or EngineStatus(name=engine.name, available=False)
            if progress:
                progress(f"Running {engine.name}", int(100 * i / total))
            if not st.available:
                result.engines.append(st)
                continue
            if path is None and not engine.content_engine:
                continue  # external tools need a file on disk; skip for in-memory sub-scans
            try:
                if not engine.applies(ctx):
                    st.detail = st.detail or "not applicable to this file type"
                    result.engines.append(st)
                    continue
                findings = engine.run(ctx)
                st.ran = True
                result.findings.extend(findings)
            except Exception as exc:  # EngineError or any unexpected failure: the engine did NOT run
                log.exception("engine %s failed", engine.name)
                st.ran = False
                st.detail = f"error: {str(exc)[:500]}"
                result.findings.append(
                    ctx.finding(
                        source=engine.name,
                        category=ThreatCategory.MALFORMED,
                        kind="info",
                        severity=Severity.INFO,
                        confidence=0.5,
                        title=f"{engine.name} could not process the file",
                        description=str(exc)[:500],
                    )
                )
            result.engines.append(st)
        if owns_budget and budget.exhausted:
            result.findings.append(
                ctx.finding(
                    source="orchestrator",
                    category=ThreatCategory.ARCHIVE_ABUSE,
                    kind="indicator",
                    severity=Severity.MEDIUM,
                    confidence=0.7,
                    title="Analysis budget exhausted; analysis is incomplete",
                    description=(
                        "Embedded content was not fully analyzed: " + "; ".join(budget.reasons) + ". "
                        "Nested or repeated compressed content can be used to hide a payload."
                    )[:500],
                    evidence={
                        "reasons": list(budget.reasons),
                        "decompressed_bytes": budget.bytes_used,
                        "embedded_scans": budget.scans,
                    },
                    location="file",
                )
            )
        ctx.details["budget_exhausted"] = budget.exhausted
        ctx.details["budget"] = {
            "exhausted": budget.exhausted,
            "reasons": list(budget.reasons),
            "decompressed_bytes": budget.bytes_used,
            "embedded_scans": budget.scans,
        }
        result.findings.extend(correlate(result.findings, ctx.details))
        result.findings = _dedupe_embedded(result.findings)
        result.details = ctx.details
        result.finished = datetime.now(UTC)
        if progress:
            progress("Analysis complete", 100)
        return result

    def _scan_embedded(self, label: str, blob: bytes, depth: int, budget: ScanBudget) -> list[Finding]:
        """Analyze embedded content with the SAME budget as the top-level scan.

        Identical content (same SHA-256) is analyzed once per top-level scan; later occurrences reuse the
        cached findings, re-labelled for their own location.
        """
        if len(blob) > policy.MAX_ARCHIVE_MEMBER_SCAN:
            return []
        sha = hashlib.sha256(blob).hexdigest()
        cached = budget.cache.get(sha)
        if cached is None:
            if not budget.take_scan():
                return []
            name = label.rsplit("/", 1)[-1].rsplit(":", 1)[-1] or "embedded"
            sub = self.analyze_bytes(blob, name, depth, budget=budget)
            cached = [f for f in sub.findings if f.kind != "info"]
            budget.cache[sha] = cached
        out = []
        for f in cached:
            loc = f"{label}" + (f"|{f.location}" if f.location and f.location != "file" else "")
            out.append(
                f.model_copy(
                    update={
                        "id": uuid.uuid4().hex[:12],
                        "location": loc,
                        "evidence": {**f.evidence, "embedded_sha256": sha},
                    }
                )
            )
        return out


_TOOL_SUFFIXES = frozenset(
    {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".efi", ".drv", ".mui", ".msi", ".cab", ".cat",
     ".ps1", ".psm1", ".psd1", ".vbs", ".js", ".wsf"}
)
"""Extensions kept on the private copy because Windows signature providers (SIPs) choose by extension.
Everything else is analyzed as ``sample.bin`` (tools identify the format from content)."""


def _private_copy(data: bytes, suffix: str) -> tuple[Path, Path]:
    """Write the analyzed bytes once to a new private temp directory; returns (directory, file path)."""
    suffix = suffix.lower()
    if suffix not in _TOOL_SUFFIXES:
        suffix = ".bin"
    work_dir = Path(tempfile.mkdtemp(prefix="cleancore-scan-"))
    work_path = work_dir / f"sample{suffix}"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(work_path, flags, 0o600), "wb") as fh:
            fh.write(data)
    except BaseException:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise
    return work_dir, work_path


def _dedupe_embedded(findings: list[Finding]) -> list[Finding]:
    """Drop findings from an embedded re-scan that duplicate a top-level finding for the same region.

    Example: a YARA rule matches the raw file inside 'appended_after_signature' and again when that region
    is re-scanned as embedded content. The top-level finding is kept.
    """
    top = {(f.source, f.title, f.location) for f in findings if f.location and "|" not in f.location}
    out = []
    for f in findings:
        if f.location and "|" in f.location and "embedded_sha256" in f.evidence:
            region = f.location.split("|", 1)[0]
            if (f.source, f.title, region) in top:
                continue
        out.append(f)
    return out


class CleanReport(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    result: AnalysisResult
    plan: object  # RecoveryPlan
    recovery: object | None = None  # RecoveryResult
    quarantine_id: str | None = None
    report_html: str | None = None
    report_json: str | None = None


class CleanCoreService:
    """High level API used by the UI and CLI: give it a file, get back a cleaned copy or a refusal."""

    def __init__(self, settings: Settings | None = None, home: Path | None = None) -> None:
        from cleancore.recovery.quarantine import Quarantine
        from cleancore.storage.database import Database
        from cleancore.storage.evidence_vault import EvidenceVault

        self.settings = settings or Settings.load()
        self.home = Path(home) if home else data_home()
        self.home.mkdir(parents=True, exist_ok=True)
        self.analyzer = Analyzer(self.settings)
        self.audit = AuditLog(self.home / "audit.log")
        self.db = Database(self.home / "cleancore.sqlite3")
        self.quarantine = Quarantine(self.home / "quarantine", self.db)
        self.vault = EvidenceVault(self.home / "vault", self.db)

    def analyze(self, path: str | Path, progress: Progress | None = None) -> AnalysisResult:
        result = self.analyzer.analyze_path(path, progress)
        result.details["coverage_warning"] = self.coverage_warning(result.engines)
        self.audit.record("analyze", path=str(path), sha256=result.identity.sha256, verdict=result.verdict)
        return result

    def coverage_warning(self, engines=None) -> str | None:
        """Text warning that only built-in heuristics ran (no rule pack and no ClamAV), else None."""
        from cleancore.detection.rule_packs import coverage_warning, list_installed_packs

        packs = list_installed_packs(self.home) if getattr(self.settings, "enable_rule_packs", True) else []
        try:
            return coverage_warning(engines if engines is not None else self.analyzer.engine_statuses(), packs)
        except Exception:  # a warning helper must never break analysis
            log.debug("coverage warning failed", exc_info=True)
            return None

    def plan(self, result: AnalysisResult):
        from cleancore.recovery.planner import plan_recovery

        plan = plan_recovery(result, self.settings, vault=self.vault)
        # Bind the plan id to the exact file content and the exact proposed operation, so a user approval
        # survives re-analysis of the same file but can never be replayed for different content or a
        # different strategy.
        binding = json.dumps(
            {
                "sha256": result.identity.sha256,
                "outcome": str(plan.outcome),
                "strategy": plan.strategy,
                "params": plan.params,
            },
            sort_keys=True,
            default=str,
        )
        return plan.model_copy(update={"id": hashlib.sha256(binding.encode()).hexdigest()[:16]})

    def clean(
        self,
        path: str | Path,
        approval: policy.Approval | None = None,
        progress: Progress | None = None,
        output_dir: str | Path | None = None,
    ) -> CleanReport:
        """Analyze, preserve the original in quarantine, plan and (if allowed) produce a verified clean copy.

        The original file is never modified. The cleaned copy is written to the output folder under the
        same file name.
        """
        from cleancore.recovery.executor import execute_plan
        from cleancore.recovery.models import RecoveryOutcome

        path = Path(path)
        result = self.analyze(path, progress)
        plan = self.plan(result)
        report = CleanReport(result=result, plan=plan)
        if plan.outcome != RecoveryOutcome.NOT_NEEDED:
            item = self.quarantine.store(path, result.identity.sha256, reason=result.verdict.value)
            report.quarantine_id = item.id
            self.audit.record("quarantine_copy", sha256=result.identity.sha256, item=item.id)
        out_dir = Path(output_dir or self.settings.output_dir)
        recoverable = (RecoveryOutcome.REPAIRABLE, RecoveryOutcome.REBUILDABLE, RecoveryOutcome.UNCERTAIN)
        if plan.outcome in recoverable and (not plan.requires_approval or approval is not None):
            if progress:
                progress("Building and verifying clean copy", 90)
            report.recovery = execute_plan(
                plan, result, self.settings, self.analyzer, out_dir, approval, vault=self.vault
            )
            self.audit.record(
                "recovery",
                plan=plan.id,
                strategy=plan.strategy,
                success=report.recovery.success,
                output=str(report.recovery.output_path or ""),
                approved=approval is not None,
            )
        self.write_reports(report, out_dir)
        self.db.record_scan(
            result,
            plan,
            report.recovery,
            report.quarantine_id,
            report_json=report.report_json,
            report_html=report.report_html,
        )
        return report

    def write_reports(self, report: CleanReport, out_dir: Path) -> None:
        from cleancore.reports import html_report, json_report

        reports_dir = out_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        stem = f"{Path(report.result.identity.name).name}.{report.result.identity.sha256[:12]}"
        jp = reports_dir / f"{stem}.json"
        hp = reports_dir / f"{stem}.html"
        jp.write_text(json_report.dumps(report.result, report.plan, report.recovery), encoding="utf-8")
        hp.write_text(html_report.render(report.result, report.plan, report.recovery), encoding="utf-8")
        report.report_json, report.report_html = str(jp), str(hp)
