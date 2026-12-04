"""Optional ClamAV adapter. Runs a user-installed ``clamscan`` (or ``clamdscan``) as an external process.

ClamAV is GPL-2.0; it is never linked, bundled, or required, and its signatures are not redistributed.
Output format parsed: ``<path>: <SignatureName> FOUND`` (with ``--no-summary --stdout``).
Exit codes: 0 = clean, 1 = virus found, 2 = error.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.detection.external import ToolError, find_tool, path_arg, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("clamscan", "clamscan.exe", "clamdscan", "clamdscan.exe")


def parse_clamav_output(text: str) -> list[str]:
    """Return signature names from ``... FOUND`` lines."""
    sigs: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.endswith(" FOUND"):
            continue
        head = line[: -len(" FOUND")]
        if ": " not in head:
            continue
        sig = head.rsplit(": ", 1)[1].strip()
        if sig and sig not in sigs:
            sigs.append(sig[:200])
    return sigs


def classify_signature(sig: str) -> dict[str, Any]:
    """Map a ClamAV signature name to (kind, category, severity, confidence)."""
    low = sig.lower()
    if low.startswith("heuristics.") or ".heuristic" in low:
        return {
            "kind": "indicator",
            "category": ThreatCategory.OBFUSCATION if "encrypted" in low else ThreatCategory.MALFORMED,
            "severity": Severity.MEDIUM,
            "confidence": 0.5,
        }
    if low.startswith("pua.") or ".pua." in low:
        return {
            "kind": "indicator",
            "category": ThreatCategory.SIGNATURE,
            "severity": Severity.MEDIUM,
            "confidence": 0.6,
        }
    if "eicar" in low or ".test." in low:
        return {
            "kind": "detection",
            "category": ThreatCategory.TEST_SIGNATURE,
            "severity": Severity.HIGH,
            "confidence": 0.85,
        }
    category = ThreatCategory.SIGNATURE
    for token, cat in (
        ("downloader", ThreatCategory.DOWNLOADER),
        ("dropper", ThreatCategory.DROPPER),
        ("doc.", ThreatCategory.MACRO),
        ("xls.", ThreatCategory.MACRO),
        ("macro", ThreatCategory.MACRO),
        ("pdf.", ThreatCategory.EXPLOIT_DOCUMENT),
        ("virus", ThreatCategory.FILE_INFECTOR),
        ("trojan", ThreatCategory.TROJAN),
        ("script", ThreatCategory.SCRIPT),
    ):
        if token in low:
            category = cat
            break
    return {"kind": "detection", "category": category, "severity": Severity.HIGH, "confidence": 0.85}


class ClamAVEngine(Engine):
    name = "clamav"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        return find_tool(self.settings.tools.clamscan, TOOL_NAMES)

    def available(self) -> tuple[bool, str | None, str | None]:
        if not self.settings.enable_clamav:
            return False, None, "ClamAV disabled in settings"
        tool = self._tool()
        if not tool:
            return False, None, "ClamAV (clamscan) not found; optional, install from clamav.net"
        return True, None, tool

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not self.settings.enable_clamav:
            raise EngineError("ClamAV disabled in settings")
        if not tool:
            raise EngineError("ClamAV (clamscan) executable not found")
        try:
            proc = run_tool([tool, "--no-summary", "--stdout", path_arg(ctx.path)], ok_returncodes=(0, 1))
        except ToolError as exc:
            ctx.details["clamav"] = {"error": str(exc)[:500], "tool": Path(tool).name}
            raise EngineError(f"ClamAV could not analyze the file: {exc}") from exc
        sigs = parse_clamav_output(proc.stdout)
        ctx.details["clamav"] = {"tool": Path(tool).name, "returncode": proc.returncode, "signatures": sigs}
        return clamav_findings(ctx, sigs)


def clamav_findings(ctx: ScanContext, sigs: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for sig in sigs:
        c = classify_signature(sig)
        findings.append(
            ctx.finding(
                source="clamav",
                category=c["category"],
                kind=c["kind"],
                severity=c["severity"],
                confidence=c["confidence"],
                title=f"ClamAV: {sig}",
                description=(
                    f"ClamAV reported signature {sig}. ClamAV does not say where in the file the match is."
                ),
                evidence={"signature": sig},
                location="file",
                recommended_action="Quarantine the file and review the other findings."
                if c["kind"] == "detection"
                else "",
            )
        )
    return findings
