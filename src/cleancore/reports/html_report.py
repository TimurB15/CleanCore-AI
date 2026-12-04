"""Self-contained HTML report (dark theme, no scripts, no external resources).

Every value that reaches the page goes through ``html.escape``: file names, strings, rule names and engine
messages all originate from hostile files.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any

from cleancore import __version__ as _version
from cleancore.reports.json_report import VERDICT_CAVEAT

_CSS = """
:root{color-scheme:dark}
body{margin:0;background:#0f1216;color:#d7dde4;font:14px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #2a313a;padding-bottom:4px}
.muted{color:#8b96a3}.mono{font-family:Consolas,"Cascadia Mono",monospace;word-break:break-all}
table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid #2a313a;padding:5px 8px;
text-align:left;vertical-align:top}th{background:#171c22;font-weight:600}
.badge{display:inline-block;padding:2px 10px;border-radius:10px;font-weight:600}
.malicious{background:#5c1a1f;color:#ffb3b8}.suspicious{background:#5a4512;color:#ffe08a}
.no_threat_detected{background:#163d2a;color:#9be6bd}.ok{color:#7fd6a4}.fail{color:#ff9aa2}
.caveat{background:#171c22;border-left:3px solid #4b6a8a;padding:8px 12px;margin:10px 0}
.outcome{font-weight:600}ul{margin:4px 0 4px 20px;padding:0}
"""


def _e(value: Any) -> str:
    """Escape any value for HTML text and attribute context."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, default=str, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return html.escape(value, quote=True)


def _row(label: str, value: Any, mono: bool = False) -> str:
    cls = ' class="mono"' if mono else ""
    return f"<tr><th>{_e(label)}</th><td{cls}>{_e(value)}</td></tr>"


def _list(items: list[Any]) -> str:
    if not items:
        return '<p class="muted">None.</p>'
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>"


def render(result: Any, plan: Any = None, recovery: Any = None) -> str:
    ident = result.identity
    verdict = str(result.verdict)
    parts: list[str] = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>CleanCore report - {_e(ident.name)}</title><style>{_CSS}</style></head><body><main>",
        (f"<h1>CleanCore AI report</h1><p class=\"muted\">Generated {_e(datetime.now(UTC).isoformat())} "
        f"by CleanCore AI {_e(_version)}</p>"),
    ]

    # identity
    parts.append("<h2>File identity</h2><table>")
    parts += [
        _row("Name", ident.name), _row("Analyzed path", ident.path, True), _row("Size", f"{ident.size} bytes"),
        _row("Type", f"{ident.file_type} - {ident.description}"), _row("SHA-256", ident.sha256, True),
        _row("SHA-1", ident.sha1, True), _row("SHA-512", ident.sha512, True),
    ]
    parts.append("</table>")

    # verdict
    parts.append("<h2>Verdict</h2>")
    parts.append(f'<p><span class="badge {_e(verdict)}">{_e(verdict.replace("_", " ").upper())}</span> '
                 f"&nbsp; risk score <b>{_e(result.score)}</b>/100</p>")
    parts.append(f'<div class="caveat">{_e(VERDICT_CAVEAT)}</div>')
    coverage = (result.details or {}).get("coverage_warning")
    if coverage:
        parts.append(f'<div class="caveat" style="border-left-color:#d29922"><b>Limited coverage:</b> '
                     f"{_e(coverage)}</div>")

    # engines
    parts.append("<h2>Engines</h2><table><tr><th>Engine</th><th>Status</th><th>Version</th><th>Detail</th></tr>")
    for eng in result.engines:
        status = "ran" if eng.ran else ("unavailable" if not eng.available else "skipped")
        cls = "ok" if eng.ran else "muted"
        parts.append(f"<tr><td>{_e(eng.name)}</td><td class=\"{cls}\">{_e(status)}</td>"
                     f"<td>{_e(eng.version)}</td><td>{_e(eng.detail)}</td></tr>")
    parts.append("</table>")

    # findings
    parts.append("<h2>Findings</h2>")
    if result.findings:
        parts.append("<table><tr><th>Kind</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Title</th>"
                     "<th>Location</th><th>Description</th></tr>")
        for f in sorted(result.findings, key=lambda x: (x.kind != "detection", -int(x.severity))):
            parts.append(
                f"<tr><td>{_e(f.kind)}</td><td>{_e(f.severity.name)}</td><td>{_e(f'{f.confidence:.2f}')}</td>"
                f"<td>{_e(f.source)}</td><td>{_e(f.title)}</td><td class=\"mono\">{_e(f.location)}</td>"
                f"<td>{_e(f.description)}</td></tr>")
        parts.append("</table>")
    else:
        parts.append('<p class="muted">No findings.</p>')

    # plan
    parts.append("<h2>Recovery plan</h2>")
    if plan is None:
        parts.append('<p class="muted">No recovery plan.</p>')
    else:
        parts.append("<table>")
        parts += [_row("Outcome", str(plan.outcome).upper()), _row("Title", plan.title),
                  _row("Strategy", plan.strategy or "none"),
                  _row("Requires your approval", "yes" if plan.requires_approval else "no"),
                  _row("Plan id", plan.id, True)]
        if plan.candidate_source:
            parts.append(_row("Candidate source", plan.candidate_source, True))
        parts.append("</table><h3>Rationale</h3>" + _list(list(plan.rationale)))
        if plan.steps:
            parts.append("<h3>Steps</h3>" + _list(list(plan.steps)))
        if plan.warnings:
            parts.append("<h3>Warnings</h3>" + _list(list(plan.warnings)))

    # recovery + verification
    parts.append("<h2>Recovery result</h2>")
    if recovery is None:
        parts.append('<p class="muted">No recovery was performed. The original file was not modified.</p>')
    else:
        ok = bool(recovery.success)
        state = ("VERIFIED clean copy" if ok and recovery.verified else
                 "UNVERIFIED copy (written with your approval)" if ok else "No output written")
        parts.append(f'<p class="outcome {"ok" if ok and recovery.verified else "fail"}">{_e(state)}</p>')
        parts.append(f"<p>{_e(recovery.message)}</p><table>")
        parts += [_row("Output file", recovery.output_path, True), _row("Manifest", recovery.manifest_path, True)]
        parts.append("</table>")
        ver = recovery.verification
        if ver is not None and ver.checks:
            parts.append("<h3>Verification checks</h3><table><tr><th>Check</th><th>Result</th><th>Detail</th></tr>")
            for c in ver.checks:
                parts.append(f"<tr><td>{_e(c.name)}</td><td class=\"{'ok' if c.passed else 'fail'}\">"
                             f"{'passed' if c.passed else 'FAILED'}</td><td>{_e(c.detail)}</td></tr>")
            parts.append("</table>")
            parts.append(f"<p>Remaining detections: {_e(ver.remaining_detections)}; signature status: "
                         f"{_e(ver.signature_status or 'n/a')}</p>")
        if recovery.removed:
            parts.append("<h3>Removed content</h3>" + _list(list(recovery.removed)))

    # hashes
    parts.append("<h2>Hashes before / after</h2><table><tr><th></th><th>SHA-256</th><th>Size</th></tr>")
    parts.append(f"<tr><th>Original (unchanged)</th><td class=\"mono\">{_e(ident.sha256)}</td>"
                 f"<td>{_e(ident.size)}</td></tr>")
    if recovery is not None and recovery.success:
        parts.append(f"<tr><th>Recovered output</th><td class=\"mono\">{_e(recovery.output_sha256)}</td>"
                     f"<td>{_e(recovery.output_size)}</td></tr>")
    parts.append("</table></main></body></html>")
    return "\n".join(parts)
