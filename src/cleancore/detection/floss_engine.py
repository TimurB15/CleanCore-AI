"""Optional Mandiant FLOSS adapter (external ``floss`` CLI, JSON output).

FLOSS v3 command line: ``floss [-j] [-q] [--only ...|--no ...] sample``. We call ``floss -j -q <path>``
(JSON result document on stdout, logging suppressed) and parse it defensively. FLOSS emulates code
with vivisect; it never runs the sample natively. Its decoded/stack/tight strings are fed back into
CleanCore's content engines (YARA etc.) via ``ctx.scan_embedded("floss:decoded", ...)``.
"""

from __future__ import annotations

import json
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.external import ToolError, extract_json_text, find_tool, path_arg, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("floss", "floss.exe")
MAX_STRINGS_PER_TYPE = 5000
MAX_STRING_LEN = 4096
MAX_EMBEDDED_BLOB = 4 * 1024 * 1024
SAMPLE_SIZE = 25

_TYPES = {
    "decoded": ("decoded_strings",),
    "stack": ("stack_strings",),
    "tight": ("tight_strings",),
    "static": ("static_strings",),
}


def _strings_of(section: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(section, list):
        return out
    for item in section[:MAX_STRINGS_PER_TYPE]:
        s = item.get("string") if isinstance(item, dict) else item if isinstance(item, str) else None
        if isinstance(s, str) and s:
            out.append(s[:MAX_STRING_LEN])
    return out


def parse_floss_json(text: str) -> dict[str, Any]:
    """Normalize FLOSS JSON into ``{"version", "decoded", "stack", "tight", "static_count", "counts"}``."""
    doc = json.loads(extract_json_text(text))
    if not isinstance(doc, dict):
        raise TypeError("FLOSS JSON root is not an object")
    strings = doc.get("strings") if isinstance(doc.get("strings"), dict) else {}
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    result: dict[str, Any] = {"version": meta.get("version")}
    counts: dict[str, int] = {}
    for key, names in _TYPES.items():
        values: list[str] = []
        for n in names:
            values.extend(_strings_of(strings.get(n)))
        counts[key] = len(values)
        if key != "static":
            result[key] = values
    result["counts"] = counts
    return result


class FlossEngine(Engine):
    name = "floss"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        return find_tool(self.settings.tools.floss, TOOL_NAMES)

    def available(self) -> tuple[bool, str | None, str | None]:
        tool = self._tool()
        if not tool:
            return (
                False,
                None,
                "FLOSS not found (install from github.com/mandiant/flare-floss or set its path)",
            )
        return True, None, tool

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None and ctx.identity.file_type == FileType.PE

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not tool:
            raise EngineError("FLOSS executable not found")
        try:
            proc = run_tool([tool, "-j", "-q", path_arg(ctx.path)])
            parsed = parse_floss_json(proc.stdout)
        except (ToolError, ValueError, TypeError) as exc:
            ctx.details["floss"] = {"error": str(exc)[:500]}
            raise EngineError(f"FLOSS could not analyze the file: {exc}") from exc
        return floss_findings(ctx, parsed)


def floss_findings(ctx: ScanContext, parsed: dict[str, Any]) -> list[Finding]:
    hidden = [*parsed.get("decoded", []), *parsed.get("stack", []), *parsed.get("tight", [])]
    counts = parsed.get("counts", {})
    ctx.details["floss"] = {
        "version": parsed.get("version"),
        "counts": counts,
        "decoded_sample": parsed.get("decoded", [])[:SAMPLE_SIZE],
        "stack_sample": parsed.get("stack", [])[:SAMPLE_SIZE],
        "tight_sample": parsed.get("tight", [])[:SAMPLE_SIZE],
    }
    findings: list[Finding] = []
    if hidden and ctx.scan_embedded is not None:
        blob = "\n".join(hidden).encode("utf-8", errors="replace")[:MAX_EMBEDDED_BLOB]
        findings.extend(ctx.scan_embedded("floss:decoded", blob))
    n_hidden = len(hidden)
    findings.append(
        ctx.finding(
            source="floss",
            category=ThreatCategory.INFORMATION,
            kind="info",
            severity=Severity.INFO,
            confidence=1.0,
            title=f"FLOSS recovered {n_hidden} obfuscated strings",
            description=(
                f"decoded={counts.get('decoded', 0)}, stack={counts.get('stack', 0)}, "
                f"tight={counts.get('tight', 0)}, static={counts.get('static', 0)}. "
                "Strings built at runtime are common in packed or obfuscated programs but also in "
                "ordinary optimized code."
            ),
            evidence={"counts": counts},
        )
    )
    return findings
