"""Optional Detect It Easy adapter (external ``diec --json`` console tool).

Packer/protector/cryptor identification is an ``indicator`` only: plenty of legitimate software is
packed. Compiler/linker/library/installer identification is ``info``.
"""

from __future__ import annotations

import json
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.detection.external import ToolError, extract_json_text, find_tool, path_arg, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("diec", "diec.exe")
MAX_DETECTS = 200

_PACKER_TYPES = {
    "packer": Severity.LOW,
    "protector": Severity.MEDIUM,
    "cryptor": Severity.MEDIUM,
    "joiner": Severity.MEDIUM,
    "virus": Severity.MEDIUM,
    "dongle protection": Severity.LOW,
}


def _walk_detects(node: Any, filetype: str | None, out: list[dict[str, Any]], depth: int = 0) -> None:
    if depth > 12 or len(out) >= MAX_DETECTS:
        return
    if isinstance(node, dict):
        ft = node.get("filetype") if isinstance(node.get("filetype"), str) else filetype
        if isinstance(node.get("type"), str) and isinstance(node.get("name"), str):
            out.append(
                {
                    "type": node["type"][:80],
                    "name": node["name"][:200],
                    "version": str(node.get("version") or "")[:80],
                    "info": str(node.get("info") or "")[:200],
                    "string": str(node.get("string") or "")[:300],
                    "filetype": ft,
                }
            )
        for key in ("detects", "values", "children"):
            if key in node:
                _walk_detects(node[key], ft, out, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _walk_detects(item, filetype, out, depth + 1)


def parse_die_json(text: str) -> dict[str, Any]:
    """Normalize DIE JSON (3.x ``detects[].values[]`` and older flat ``detects[]`` layouts)."""
    doc = json.loads(extract_json_text(text))
    detects: list[dict[str, Any]] = []
    _walk_detects(doc, None, detects)
    filetypes = sorted({d["filetype"] for d in detects if d.get("filetype")})
    if isinstance(doc, dict) and isinstance(doc.get("filetype"), str) and doc["filetype"] not in filetypes:
        filetypes.append(doc["filetype"])
    return {"filetypes": filetypes, "detects": detects}


def _packer_type(t: str) -> tuple[str, bool] | None:
    low = t.strip().lower()
    heuristic = low.startswith("(heur)") or "heur" in low
    base = low.replace("(heur)", "").strip()
    if base in _PACKER_TYPES:
        return base, heuristic
    return None


class DIEEngine(Engine):
    name = "die"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        return find_tool(self.settings.tools.diec, TOOL_NAMES)

    def available(self) -> tuple[bool, str | None, str | None]:
        tool = self._tool()
        if not tool:
            return False, None, "Detect It Easy console (diec) not found; optional"
        return True, None, tool

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not tool:
            raise EngineError("Detect It Easy (diec) executable not found")
        try:
            proc = run_tool([tool, "--json", path_arg(ctx.path)])
            parsed = parse_die_json(proc.stdout)
        except (ToolError, ValueError) as exc:
            ctx.details["die"] = {"error": str(exc)[:500]}
            raise EngineError(f"Detect It Easy could not analyze the file: {exc}") from exc
        ctx.details["die"] = parsed
        return die_findings(ctx, parsed)


def die_findings(ctx: ScanContext, parsed: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    other: list[str] = []
    for d in parsed.get("detects", []):
        label = f"{d['type']}: {d['name']}" + (f" ({d['version']})" if d.get("version") else "")
        pt = _packer_type(d["type"])
        if pt is None:
            other.append(label)
            continue
        base, heuristic = pt
        findings.append(
            ctx.finding(
                source="die",
                category=ThreatCategory.PACKER,
                kind="indicator",
                severity=Severity.LOW if heuristic else _PACKER_TYPES[base],
                confidence=0.4 if heuristic else 0.7,
                title=f"{base.capitalize()} identified: {d['name']}",
                description=(
                    f"Detect It Easy identified {label}. Packing/protection hides code from static "
                    "analysis and is common in malware, but also in legitimate software: it is not proof."
                ),
                evidence=d,
                location="file",
            )
        )
    if other:
        findings.append(
            ctx.finding(
                source="die",
                category=ThreatCategory.INFORMATION,
                kind="info",
                severity=Severity.INFO,
                confidence=0.9,
                title="Detect It Easy: toolchain identification",
                description="; ".join(other)[:1000],
                evidence={"items": other[:50]},
            )
        )
    return findings
