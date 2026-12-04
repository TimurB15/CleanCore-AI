"""Correlation of independent indicators into a stronger conclusion.

CleanCore's rule is that packing, obfuscation, missing/invalid signatures, renamed files and API imports are
INDICATORS: each of them occurs in legitimate software. This module is the single, documented place where
indicators may be combined:

* The STRONG masquerade signals below are each rare in legitimate software, and they are independent of each
  other (signature structure, import table, export table vs. version identity, file name vs. version identity,
  section layout). A genuine vendor build does not carry a stub certificate table, does not export another
  library's API under a different product name, and is not renamed AND inflated with an odd section.
* >= 3 distinct strong signals in ONE PE  -> ``detection`` HIGH, confidence 0.75 (verdict MALICIOUS).
  Observed in real DLL side-loading kits (e.g. a 14 MB "libcurl.dll" with curl_* exports, zero imports, a
  248-byte certificate table and version info claiming to be "tschlp.dll / Thumbnail Provider").
* exactly 2 strong signals                -> ``indicator`` HIGH with ``evidence["correlated"] = True``;
  ``compute_verdict`` turns such an indicator into SUSPICIOUS (never MALICIOUS).
* 0-1 strong signals                      -> nothing; the individual indicators stand on their own.

``correlate`` is a pure function and idempotent: it never emits a second correlation finding for a group that
already has one, so it may be called by the PE analyzer (per PE, works for embedded sub-scans) and again by the
orchestrator after all engines.
"""

from __future__ import annotations

from typing import Any

from cleancore.detection.findings import Finding, Severity, ThreatCategory

SOURCE = "correlation"
DETECTION_TITLE = "Masquerading library with forged signature"
SUSPICIOUS_TITLE = "Correlated masquerade indicators"

STRONG_SIGNALS = ("forged_signature", "zero_import_dll", "library_mimicry", "identity_masquerade")
COMPOSITE_SECTION_SIGNAL = "section_anomaly_and_inflation"
"""Non-standard section AND file inflation together count as one strong signal (each alone is weak)."""

_SIGNAL_LABELS = {
    "forged_signature": "forged/stub Authenticode signature",
    "zero_import_dll": "DLL with exports but zero imports",
    "library_mimicry": "exports mimic a well-known library under a different identity",
    "identity_masquerade": "file name does not match its version identity",
    COMPOSITE_SECTION_SIGNAL: "non-standard section plus file inflation",
}
DETECTION_THRESHOLD = 3
SUSPICIOUS_THRESHOLD = 2


def _group(f: Finding) -> str:
    """Findings re-labelled from an embedded sub-scan carry ``evidence["embedded_sha256"]`` and a location of
    '<label>' or '<label>|<inner location>'; each embedded object is its own group. Top-level group is ''."""
    if isinstance(f.evidence, dict) and "embedded_sha256" in f.evidence:
        return (f.location or "embedded").split("|", 1)[0]
    return ""


def strong_signals(findings: list[Finding]) -> dict[str, dict[str, Finding]]:
    """group -> {strong signal name -> one representative finding}."""
    raw: dict[str, dict[str, Finding]] = {}
    for f in findings:
        sig = f.evidence.get("signal") if isinstance(f.evidence, dict) else None
        if f.kind == "indicator" and isinstance(sig, str):
            raw.setdefault(_group(f), {}).setdefault(sig, f)
    out: dict[str, dict[str, Finding]] = {}
    for group, sigs in raw.items():
        strong = {s: sigs[s] for s in STRONG_SIGNALS if s in sigs}
        if "nonstandard_section" in sigs and "file_inflation" in sigs:
            strong[COMPOSITE_SECTION_SIGNAL] = sigs["file_inflation"]
        if strong:
            out[group] = strong
    return out


def correlate(findings: list[Finding], details: dict[str, Any] | None = None) -> list[Finding]:
    """Return NEW correlation findings for ``findings`` (does not modify the input).

    ``details`` (ctx.details) is optional; when given, ``details["correlation"]`` records the strong signals
    per group so reports can show why a verdict was reached.
    """
    done = {_group(f) for f in findings if f.source == SOURCE}
    out: list[Finding] = []
    summary: dict[str, list[str]] = {}
    for group, sigs in strong_signals(findings).items():
        names = sorted(sigs)
        summary[group or "file"] = names
        if group in done or len(sigs) < SUSPICIOUS_THRESHOLD:
            continue
        reasons = [_SIGNAL_LABELS.get(n, n) for n in names]
        rep = next(iter(sigs.values()))
        evidence: dict[str, Any] = {"correlated": True, "signals": names, "reasons": reasons,
                                    "finding_ids": [sigs[n].id for n in names]}
        location = "file"
        if group:  # keep the embedded object's grouping so a later call stays idempotent
            location = group
            evidence["embedded_sha256"] = rep.evidence["embedded_sha256"]
        sha = rep.file_sha256
        if len(sigs) >= DETECTION_THRESHOLD:
            out.append(Finding(
                file_sha256=sha, source=SOURCE, category=ThreatCategory.TROJAN, kind="detection",
                severity=Severity.HIGH, confidence=0.75, title=DETECTION_TITLE,
                description=("Several independent masquerade techniques occur together in this PE: "
                             + "; ".join(reasons) + ". Legitimate software does not combine these; this is "
                             "the pattern of a DLL side-loading / masquerading payload.")[:800],
                evidence=evidence, location=location,
                recommended_action="Treat the file as malicious. If it sits next to a signed program, that "
                                   "program is likely a legitimate host abused to load this payload."))
        else:
            out.append(Finding(
                file_sha256=sha, source=SOURCE, category=ThreatCategory.OBFUSCATION, kind="indicator",
                severity=Severity.HIGH, confidence=0.6, title=SUSPICIOUS_TITLE,
                description=("Two independent masquerade techniques occur together: " + "; ".join(reasons)
                             + ". Not proof of malware, but the file deserves a closer look.")[:800],
                evidence=evidence, location=location,
                recommended_action="Compare with a vendor-original copy before trusting this file."))
    if details is not None and summary:
        details.setdefault("correlation", {}).update(summary)
    return out
