"""Optional Mandiant capa adapter (external ``capa`` CLI, JSON output).

capa describes what a program CAN do (capabilities mapped to ATT&CK/MBC). Capabilities are not
evidence of malicious intent, so every result is an ``indicator`` or ``info`` finding.
"""

from __future__ import annotations

import json
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.external import ToolError, extract_json_text, find_tool, path_arg, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("capa", "capa.exe")
MAX_CAPABILITY_FINDINGS = 60

# Namespace prefixes whose capabilities deserve more attention (still only indicators).
_MEDIUM_PREFIXES = (
    "anti-analysis",
    "host-interaction/process/inject",
    "persistence",
    "collection/keylog",
    "collection/screenshot",
    "impact",
    "load-code/shellcode",
    "load-code/pe",
    "host-interaction/process/terminate/av",
    "defense-evasion",
)
_INFO_PREFIXES = ("linking", "executable", "internal", "lib", "compiler", "runtime")


def severity_for_namespace(namespace: str) -> Severity:
    ns = (namespace or "").strip().lower()
    if ns.startswith(_MEDIUM_PREFIXES):
        return Severity.MEDIUM
    if not ns or ns.startswith(_INFO_PREFIXES):
        return Severity.INFO
    return Severity.LOW


def _attack_ids(items: Any) -> list[str]:
    out: list[str] = []
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                ident = it.get("id") or it.get("technique")
                if ident:
                    label = str(ident)
                    if it.get("technique") and it.get("id"):
                        label = f"{it['id']} {it['technique']}"
                    out.append(label[:120])
            elif isinstance(it, str):
                out.append(it[:120])
    return out


def parse_capa_json(text: str) -> dict[str, Any]:
    """Normalize capa ``-j`` output into ``{"capabilities": [...], "format", "arch", "os", "version"}``."""
    doc = json.loads(extract_json_text(text))
    if not isinstance(doc, dict):
        raise TypeError("capa JSON root is not an object")
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    analysis = meta.get("analysis") if isinstance(meta.get("analysis"), dict) else {}
    caps: list[dict[str, Any]] = []
    rules = doc.get("rules") if isinstance(doc.get("rules"), dict) else {}
    for rule_name, body in rules.items():
        if not isinstance(body, dict):
            continue
        rmeta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
        if rmeta.get("lib") is True:
            continue  # library rules are building blocks, not capabilities
        namespace = str(rmeta.get("namespace") or "")
        if namespace.startswith("internal/"):
            continue
        matches = body.get("matches")
        count = len(matches) if isinstance(matches, list | dict) else 0
        caps.append(
            {
                "name": str(rmeta.get("name") or rule_name)[:200],
                "namespace": namespace[:200],
                "attack": _attack_ids(rmeta.get("attack")),
                "mbc": _attack_ids(rmeta.get("mbc")),
                "match_count": count,
            }
        )
    caps.sort(key=lambda c: (-int(severity_for_namespace(c["namespace"])), c["namespace"], c["name"]))
    return {
        "version": meta.get("version"),
        "format": analysis.get("format"),
        "arch": analysis.get("arch"),
        "os": analysis.get("os"),
        "capabilities": caps,
    }


class CapaEngine(Engine):
    name = "capa"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        return find_tool(self.settings.tools.capa, TOOL_NAMES)

    def available(self) -> tuple[bool, str | None, str | None]:
        tool = self._tool()
        if not tool:
            return (
                False,
                None,
                "capa not found (install from github.com/mandiant/capa or set its path in settings)",
            )
        return True, None, tool

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None and ctx.identity.file_type in (FileType.PE, FileType.ELF)

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not tool:
            raise EngineError("capa executable not found")
        try:
            proc = run_tool([tool, "-j", path_arg(ctx.path)])
            parsed = parse_capa_json(proc.stdout)
        except (ToolError, ValueError, TypeError) as exc:
            ctx.details["capa"] = {"error": str(exc)[:500]}
            raise EngineError(f"capa could not analyze the file: {exc}") from exc
        ctx.details["capa"] = parsed
        return capa_findings(ctx, parsed)


def capa_findings(ctx: ScanContext, parsed: dict[str, Any]) -> list[Finding]:
    caps = parsed.get("capabilities") or []
    findings: list[Finding] = []
    for cap in caps[:MAX_CAPABILITY_FINDINGS]:
        sev = severity_for_namespace(cap["namespace"])
        if sev == Severity.INFO:
            continue
        findings.append(
            ctx.finding(
                source="capa",
                category=ThreatCategory.CAPABILITY,
                kind="indicator",
                severity=sev,
                confidence=0.6,
                title=f"Capability: {cap['name']}",
                description=(
                    f"capa found code implementing '{cap['name']}' ({cap['namespace']}). "
                    "A capability is not proof of malicious intent."
                ),
                evidence={k: cap[k] for k in ("namespace", "attack", "mbc", "match_count")},
                location="file",
            )
        )
    findings.append(
        ctx.finding(
            source="capa",
            category=ThreatCategory.INFORMATION,
            kind="info",
            severity=Severity.INFO,
            confidence=1.0,
            title=f"capa identified {len(caps)} capabilities",
            description=", ".join(c["name"] for c in caps[:40])[:1000] or "No capabilities identified.",
            evidence={"count": len(caps), "format": parsed.get("format"), "arch": parsed.get("arch")},
        )
    )
    return findings
