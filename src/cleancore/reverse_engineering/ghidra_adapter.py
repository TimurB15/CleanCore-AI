"""Optional Ghidra headless adapter.

Runs only if ``settings.enable_ghidra`` is true and ``analyzeHeadless`` is found. Invocation::

    analyzeHeadless <tmp_project_dir> CleanCoreProj -import <tmp>/sample.bin
        -scriptPath <ghidra_scripts> -postScript CleanCoreExport.java <tmp>/out.json
        -analysisTimeoutPerFile <s> -readOnly -deleteProject

``-readOnly`` means the imported program is not saved; ``-deleteProject`` removes the temporary
project. The sample is first copied into the temporary directory under a fixed safe name so
the (possibly hostile) original file name never reaches the ``analyzeHeadless.bat`` command line.
Only CleanCore's own export script is used.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from cleancore.core import policy
from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.external import ToolError, find_tool, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("analyzeHeadless.bat", "analyzeHeadless")
SCRIPTS_DIR = Path(__file__).resolve().parent / "ghidra_scripts"
SCRIPT_NAME = "CleanCoreExport.java"
PROJECT_NAME = "CleanCoreProj"
MAX_JSON = 32 * 1024 * 1024

# Calls that, when combined, are typical of process injection (still only indicators).
_INJECTION_APIS = {
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "NtQueueApcThread",
    "SetThreadContext",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "RtlCreateUserThread",
}


def build_command(
    headless: str, project_dir: Path, sample: Path, output_json: Path, analysis_timeout: int
) -> list[str]:
    return [
        headless,
        str(project_dir),
        PROJECT_NAME,
        "-import",
        str(sample),
        "-scriptPath",
        str(SCRIPTS_DIR),
        "-postScript",
        SCRIPT_NAME,
        str(output_json),
        "-analysisTimeoutPerFile",
        str(int(analysis_timeout)),
        "-readOnly",
        "-deleteProject",
    ]


def parse_ghidra_json(text: str) -> dict[str, Any]:
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise TypeError("Ghidra export is not a JSON object")

    def str_list(v: Any, limit: int = 2000) -> list[str]:
        return [str(x)[:256] for x in v[:limit]] if isinstance(v, list) else []

    suspicious: list[dict[str, Any]] = []
    for item in (
        doc.get("suspicious_functions", [])[:500] if isinstance(doc.get("suspicious_functions"), list) else []
    ):
        if isinstance(item, dict):
            suspicious.append(
                {
                    "name": str(item.get("name", "?"))[:256],
                    "address": str(item.get("address", ""))[:64],
                    "apis": str_list(item.get("apis"), 64),
                }
            )
    fc = doc.get("function_count")
    return {
        "program": str(doc.get("program", ""))[:256],
        "language": str(doc.get("language", ""))[:128],
        "compiler": str(doc.get("compiler", ""))[:128],
        "function_count": fc if isinstance(fc, int) and not isinstance(fc, bool) else None,
        "entry_points": str_list(doc.get("entry_points"), 500),
        "external_functions": str_list(doc.get("external_functions")),
        "suspicious_functions": suspicious,
    }


def ghidra_findings(ctx: ScanContext, parsed: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    sus = parsed["suspicious_functions"]
    if sus:
        apis = sorted({a for f in sus for a in f["apis"]})
        injection = sorted(set(apis) & _INJECTION_APIS)
        findings.append(
            ctx.finding(
                source="ghidra",
                category=ThreatCategory.SUSPICIOUS_API,
                kind="indicator",
                severity=Severity.MEDIUM if len(injection) >= 2 else Severity.LOW,
                confidence=0.5 if len(injection) >= 2 else 0.35,
                title=f"{len(sus)} functions call sensitive Windows APIs",
                description=(
                    "Ghidra found code paths calling: "
                    + ", ".join(apis)[:600]
                    + ". Such calls are used by malware but also by legitimate programs; not proof."
                ),
                evidence={"functions": sus[:25], "apis": apis, "injection_apis": injection},
                location="file",
            )
        )
    findings.append(
        ctx.finding(
            source="ghidra",
            category=ThreatCategory.INFORMATION,
            kind="info",
            severity=Severity.INFO,
            confidence=1.0,
            title=f"Ghidra: {parsed.get('function_count') or 0} functions analyzed",
            description=(
                f"Language {parsed.get('language') or '?'}, compiler {parsed.get('compiler') or '?'}, "
                f"{len(parsed['entry_points'])} entry points, "
                f"{len(parsed['external_functions'])} imported functions."
            ),
        )
    )
    return findings


class GhidraEngine(Engine):
    name = "ghidra"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        configured = self.settings.tools.ghidra_headless
        tool = find_tool(configured, TOOL_NAMES)
        if tool is None and configured:  # allow pointing at the Ghidra install root
            tool = find_tool(str(Path(configured) / "support"), TOOL_NAMES)
        return tool

    def available(self) -> tuple[bool, str | None, str | None]:
        if not self.settings.enable_ghidra:
            return False, None, "Ghidra disabled in settings (optional, slow)"
        tool = self._tool()
        if not tool:
            return False, None, "Ghidra analyzeHeadless not found; set its path in settings"
        if not (SCRIPTS_DIR / SCRIPT_NAME).is_file():
            return False, None, "CleanCore Ghidra export script missing"
        return True, None, tool

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None and ctx.identity.file_type in (FileType.PE, FileType.ELF, FileType.MACHO)

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not self.settings.enable_ghidra:
            raise EngineError("Ghidra disabled in settings")
        if not tool:
            raise EngineError("Ghidra analyzeHeadless not found")
        tmp = Path(tempfile.mkdtemp(prefix="cleancore_ghidra_"))
        try:
            project_dir = tmp / "project"
            project_dir.mkdir()
            sample = tmp / "sample.bin"
            # write the already-hashed bytes; never re-read a path (no TOCTOU)
            sample.write_bytes(ctx.data)
            out_json = tmp / "out.json"
            timeout = policy.EXTERNAL_TOOL_TIMEOUT
            cmd = build_command(tool, project_dir, sample, out_json, max(30, timeout - 60))
            try:
                run_tool(cmd, timeout=timeout, cwd=str(tmp))
                if not out_json.is_file():
                    raise ToolError("Ghidra finished without producing the export (import or script failed)")
                if out_json.stat().st_size > MAX_JSON:
                    raise ToolError("Ghidra export too large")
                parsed = parse_ghidra_json(out_json.read_text(encoding="utf-8", errors="replace"))
            except (ToolError, ValueError, TypeError, OSError) as exc:
                ctx.details["ghidra"] = {"error": str(exc)[:500]}
                raise EngineError(f"Ghidra could not analyze the file: {exc}") from exc
            ctx.details["ghidra"] = parsed
            return ghidra_findings(ctx, parsed)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
