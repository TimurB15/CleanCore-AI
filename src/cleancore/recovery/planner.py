"""Deterministic recovery planner.

Input: the normalized ``AnalysisResult`` (findings + structural details) and user settings. AI output is
never an input: findings produced by AI components are ignored here, and nothing in a plan can be changed
by AI. The rules follow the strategy table in docs/ARCHITECTURE.md:

1. verdict NO_THREAT_DETECTED -> NOT_NEEDED
2. ``trusted_restore`` (known-good baseline with the same name)
3. ``trusted_rebuild`` (PE only; vendor original in a trusted source folder)
4. type-specific strategies chosen by *where* the detections are located
5. otherwise UNRECOVERABLE with an explanation

A SUSPICIOUS verdict (no confirmed malicious content) only ever yields an UNCERTAIN plan that requires
explicit user approval, and only with a strategy from ``SAFE_FOR_SUSPICIOUS``.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cleancore.core.config import data_home
from cleancore.core.evidence import AnalysisResult, FileType, Verdict
from cleancore.detection.findings import Finding
from cleancore.recovery import strategies
from cleancore.recovery.models import RecoveryError, RecoveryOutcome, RecoveryPlan
from cleancore.recovery.restoration import find_restore_candidate
from cleancore.recovery.trusted_rebuild import embedded_identity_binding, find_rebuild_candidate

log = logging.getLogger(__name__)

NOT_PROOF = ("No engine reported malicious content. The absence of detections is not proof that the file "
             "is safe: unknown or well-hidden malware may not be detected by any available engine.")
SAFE_FOR_SUSPICIOUS = {"trusted_restore", "trusted_rebuild", "strip_appended_data", "ooxml_remove_macros",
                       "pdf_disarm", "archive_remove_members"}
_AI_SOURCES = ("ai", "llm", "ollama", "cloud_ai")
_OOXML_EXTS = {".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam", ".pptx",
               ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam"}


@dataclass
class _Ctx:
    result: AnalysisResult
    settings: Any
    findings: list[Finding]
    suspicious_only: bool
    _data: bytes | None = None
    _data_loaded: bool = False
    notes: list[str] = field(default_factory=list)
    vault: Any = None

    def original_bytes(self) -> bytes | None:
        """The analyzed file's bytes, only if they still match the analyzed hash."""
        if not self._data_loaded:
            self._data_loaded = True
            try:
                p = Path(self.result.identity.path)
                if p.is_file():
                    data = p.read_bytes()
                    if hashlib.sha256(data).hexdigest() == self.result.identity.sha256:
                        self._data = data
            except OSError:
                self._data = None
        return self._data


def _default_vault() -> Any:
    try:
        from cleancore.storage.evidence_vault import EvidenceVault

        home = data_home()
        if not (home / "cleancore.sqlite3").exists():
            return None
        return EvidenceVault.default(home)
    except Exception:  # the vault is optional for planning
        log.debug("evidence vault unavailable", exc_info=True)
        return None


def _is_ai(f: Finding) -> bool:
    return f.source.lower().startswith(_AI_SOURCES)


def _is_embedded(f: Finding) -> bool:
    return "embedded_sha256" in (f.evidence or {})


def _locations(f: Finding) -> list[str]:
    locs = [f.location or "file"]
    if not _is_embedded(f):
        extra = (f.evidence or {}).get("locations")
        if isinstance(extra, list):
            locs += [str(x) for x in extra if x]
    return list(dict.fromkeys(locs))


def _offsets(f: Finding) -> list[int]:
    if _is_embedded(f):
        return []
    ev = f.evidence or {}
    raw = list(ev.get("offsets") or [])
    if isinstance(ev.get("first_offset"), int):
        raw.append(ev["first_offset"])
    return sorted({int(o) for o in raw if isinstance(o, int) and o >= 0})


def _head(loc: str) -> str:
    return loc.split("|", 1)[0]


def _plan(outcome: RecoveryOutcome, title: str, rationale: list[str], strategy: str | None = None,
          steps: list[str] | None = None, params: dict[str, Any] | None = None,
          warnings: list[str] | None = None, candidate_source: str | None = None,
          requires_approval: bool = False) -> RecoveryPlan:
    return RecoveryPlan(outcome=outcome, strategy=strategy, title=title, rationale=rationale, steps=steps or [],
                        params=params or {}, warnings=warnings or [], candidate_source=candidate_source,
                        requires_approval=requires_approval)


_VERIFY_STEPS = [
    "Re-analyze the candidate with every available content engine; refuse if any detection remains.",
    "Write the verified file to the output folder under the original file name (original untouched).",
    "Write a recovery manifest with before/after hashes and all verification checks.",
]


# ------------------------------------------------------------------------------------------------ entry
def plan_recovery(result: AnalysisResult, settings: Any, vault: Any = None) -> RecoveryPlan:
    """Return a deterministic recovery plan for ``result``. Never raises for hostile input."""
    try:
        plan = _plan_recovery(result, settings, vault)
    except Exception as exc:  # defensive: planning must never crash the app
        log.exception("planning failed")
        plan = _plan(RecoveryOutcome.UNRECOVERABLE, "No recovery plan could be made",
                     [(f"The recovery planner could not evaluate this file safely ({type(exc).__name__}). "
                      "The original is preserved in quarantine.")])
    plan.original_sha256 = result.identity.sha256
    plan.id = plan_fingerprint(plan)
    return plan


def plan_fingerprint(plan: RecoveryPlan) -> str:
    """Deterministic plan id: the same file analyzed the same way yields the same id, so a user approval
    is bound to exactly this file content, outcome, strategy and parameters."""
    material = json.dumps({"sha256": plan.original_sha256, "outcome": str(plan.outcome),
                           "strategy": plan.strategy, "params": plan.params,
                           "candidate": plan.candidate_source}, sort_keys=True, default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _plan_recovery(result: AnalysisResult, settings: Any, vault: Any) -> RecoveryPlan:
    verdict = result.verdict
    if verdict == Verdict.NO_THREAT_DETECTED:
        return _plan(RecoveryOutcome.NOT_NEEDED, "No recovery needed",
                     [NOT_PROOF, "Nothing was removed and no output file was produced."])

    usable = [f for f in result.findings if not _is_ai(f)]
    detections = [f for f in usable if f.kind == "detection"]
    suspicious_only = verdict == Verdict.SUSPICIOUS
    relevant = detections or [f for f in usable if f.kind == "indicator"]
    ctx = _Ctx(result=result, settings=settings, findings=relevant, suspicious_only=suspicious_only)

    plan = _choose(ctx, vault)
    if plan.strategy and ctx.notes:
        plan.warnings.extend(ctx.notes)
    if suspicious_only:
        plan = _as_suspicious(plan, bool(detections))
    return plan


def _as_suspicious(plan: RecoveryPlan, has_detection: bool) -> RecoveryPlan:
    why = ("Only medium-severity evidence was found" if has_detection else
           "Only suspicious indicators (not proof of malware) were found")
    if plan.strategy in SAFE_FOR_SUSPICIOUS and plan.outcome in (RecoveryOutcome.REPAIRABLE,
                                                                  RecoveryOutcome.REBUILDABLE):
        plan.outcome = RecoveryOutcome.UNCERTAIN
        plan.requires_approval = True
        plan.title = f"Optional precautionary clean-up ({plan.strategy})"
        plan.rationale.insert(0, f"{why}; removal is precautionary and needs your explicit approval.")
        plan.warnings.append("The verdict is SUSPICIOUS, not MALICIOUS. The output is marked unverified.")
        return plan
    if plan.outcome == RecoveryOutcome.UNCERTAIN:
        plan.requires_approval = True
        plan.rationale.insert(0, f"{why}.")
        return plan
    if plan.outcome == RecoveryOutcome.UNRECOVERABLE and has_detection:
        # there is concrete (if medium-confidence) malicious evidence and no way to separate it
        plan.rationale.insert(0, f"{why}, and it cannot be separated from the file.")
        return plan
    return _plan(RecoveryOutcome.UNCERTAIN, "No safe automatic clean-up for a suspicious file",
                 [f"{why}. There is no deterministic, verifiable way to remove them from this file.",
                  *plan.rationale,
                  "The original stays in quarantine; consider submitting it for deeper analysis."],
                 requires_approval=True)


def _choose(ctx: _Ctx, vault: Any) -> RecoveryPlan:
    result = ctx.result
    # 2. trusted_restore
    if vault is None:
        vault = _default_vault()
    ctx.vault = vault
    cand = find_restore_candidate(result, vault)
    if cand is not None:
        return _plan(
            RecoveryOutcome.REPAIRABLE, "Restore the known-good copy from the baseline store",
            [(f"A copy of '{cand.name}' was registered as known-good on {cand.registered_at or 'an earlier date'} "
             f"(SHA-256 {cand.sha256})."),
             "Restoring it replaces the infected content entirely; the infected original stays in quarantine.",
             {"version": "The baseline has the same version identity as this file.",
              "path": "The baseline was registered from this file's location.",
              "name": "The baseline is tied to this file by its name only."}[cand.binding]],
            strategy="trusted_restore",
            steps=["Read the baseline from the evidence vault and verify its SHA-256.", *_VERIFY_STEPS],
            params={"baseline_sha256": cand.sha256, "baseline_size": cand.size, "binding": cand.binding},
            warnings=[("Changes made to the file after the baseline was registered are not part of the restored "
                      "copy."),
                      *([] if cand.strongly_bound else [
                          ("This baseline matches only by file name (no version identity or original location), so "
                          "it may be a different file that happens to share the name. Confirm before restoring.")])],
            candidate_source=f"vault:{cand.sha256}",
            requires_approval=not cand.strongly_bound)

    ftype = result.identity.file_type
    ext = (result.identity.extension or Path(result.identity.name).suffix).lower()
    # 3. trusted_rebuild
    if ftype == FileType.PE:
        try:
            rb = find_rebuild_candidate(result, ctx.settings)
        except Exception:
            log.debug("trusted rebuild search failed", exc_info=True)
            rb = None
        if rb is not None:
            vi = ", ".join(f"{k}={v}" for k, v in rb.version_info.items()
                           if k in ("CompanyName", "ProductName", "OriginalFilename", "FileVersion"))
            return _plan(
                RecoveryOutcome.REBUILDABLE, "Replace with the vendor original from a trusted source",
                [(f"A file with the same name and the same version identity ({vi}) was found in a trusted "
                 f"source folder: {rb.path}."),
                 "Its Authenticode signature is valid, so its content is exactly what the vendor signed."],
                strategy="trusted_rebuild",
                steps=["Read the trusted file and check it has not changed since planning.",
                       "Verify its Authenticode signature again.", *_VERIFY_STEPS],
                params={"source_path": rb.path, "source_sha256": rb.sha256, "version_info": rb.version_info},
                warnings=[("The vendor original may be a different build than the infected file had been; "
                          "compare the file version if that matters.")],
                candidate_source=rb.path)

    # 4. type-specific
    if ftype == FileType.PE:
        return _plan_pe(ctx)
    if ftype == FileType.OOXML or (ftype == FileType.ZIP and ext in _OOXML_EXTS):
        return _plan_ooxml(ctx)
    if ftype == FileType.PDF:
        return _plan_pdf(ctx)
    if ftype == FileType.ZIP:
        return _plan_zip(ctx)
    if ftype == FileType.OLE:
        return _unrecoverable(
            "Legacy Office document",
            [("Macros in legacy binary Office files (.doc/.xls/.ppt) cannot be removed with a verifiable "
             "byte-level procedure. Restore a trusted copy, or open the document in Office with macros disabled "
             "and save it as a macro-free .docx/.xlsx/.pptx (which drops the VBA project).")])
    if ftype == FileType.SCRIPT:
        return _unrecoverable(
            "The file itself is the threat",
            [("This is a script: its whole content is code. There is no legitimate part that could be kept "
             "separately from the malicious part.")])
    return _unrecoverable(
        "The file itself is the threat",
        [("The detections cover the file as a whole and no deterministic strategy exists for this file type. "
         "There is no legitimate part that could be separated safely.")])


def _unrecoverable(title: str, rationale: list[str]) -> RecoveryPlan:
    return _plan(RecoveryOutcome.UNRECOVERABLE, title,
                 [*rationale, ("The original is preserved unchanged in quarantine. If you have a clean backup or "
                  "the vendor's installer, restore from there (adding it as a trusted source enables an "
                  "automatic, verified rebuild).")])


# ------------------------------------------------------------------------------------------------ PE
def _plan_pe(ctx: _Ctx) -> RecoveryPlan:
    pe = ctx.result.details.get("pe")
    if not isinstance(pe, dict):
        return _unrecoverable("PE structure unavailable",
                              [("The PE structure could not be parsed, so malicious and legitimate parts cannot "
                               "be told apart.")])
    overlay_off = pe.get("overlay_offset") if isinstance(pe.get("overlay_offset"), int) else None
    appended = pe.get("appended_after_signature") if isinstance(pe.get("appended_after_signature"), dict) else None
    app_off = appended.get("offset") if appended and isinstance(appended.get("offset"), int) else None
    signed_end = pe.get("signed_end") if isinstance(pe.get("signed_end"), int) else None
    signed = bool(pe.get("security_dir")) or signed_end is not None

    hosts: list[dict[str, Any]] = []
    for e in pe.get("embedded_pe") or []:
        if not isinstance(e, dict) or not isinstance(e.get("offset"), int):
            continue
        off = int(e["offset"])
        if overlay_off is None or off < overlay_off or (app_off is not None and off >= app_off):
            continue
        if e.get("valid"):
            hosts.append(e)

    def host_at(offset: int) -> int | None:
        for h in hosts:
            if h["offset"] <= offset < h["offset"] + int(h.get("size") or 0):
                return int(h["offset"])
        return None

    regions: set[str] = set()
    unlocated: set[str] = set()
    infected_hosts: set[int] = set()
    for f in ctx.findings:
        offsets = _offsets(f)
        for loc in _locations(f):
            head = _head(loc)
            if head.startswith("appended_after_signature"):
                regions.add("appended")
            elif head.startswith("embedded_pe@"):
                try:
                    off = int(head.split("@", 1)[1])
                except ValueError:
                    regions.add("core")
                    continue
                if app_off is not None and off >= app_off:
                    regions.add("appended")
                else:
                    regions.add("embedded")
                    infected_hosts.add(off)
            elif head == "overlay":
                inside = {h for o in offsets if (h := host_at(o)) is not None}
                if inside:
                    regions.add("embedded")
                    infected_hosts |= inside
                    if any(host_at(o) is None and overlay_off is not None and o >= overlay_off for o in offsets):
                        regions.add("overlay")
                else:
                    regions.add("overlay")
            elif head in ("file", "") and not offsets:
                unlocated.add(f.source)
            else:
                regions.add("core")

    if not regions and unlocated:
        regions.add("core")  # only whole-file detections: nothing can be confined to a removable region
    elif unlocated:
        ctx.notes.append(
            "Some engines (" + ", ".join(sorted(unlocated)) + ") reported the whole file without a location. "
            "The output is only written if those engines also re-check the cleaned file and find nothing.")
    if not regions:
        return _unrecoverable("Nothing to remove", ["No locatable malicious content was reported."])

    # strip_appended_data: everything malicious lies after the Authenticode certificate table
    if regions == {"appended"}:
        if signed_end is None or app_off is None:
            return _unrecoverable("Appended data without a signature table",
                                  [("Data after the signature was reported, but the certificate table could not be "
                                   "located reliably.")])
        size = int(appended.get("size") or 0) if appended else 0
        return _plan(
            RecoveryOutcome.REPAIRABLE, "Remove data appended after the digital signature",
            [(f"All detections are located in {size} bytes appended after the Authenticode certificate table "
             f"(offset {app_off})."),
             ("This data is outside the signed content; removing it restores the file exactly as the vendor "
             "signed it, which Windows can verify independently.")],
            strategy="strip_appended_data",
            steps=[f"Truncate the file at the end of the certificate table (offset {signed_end}).",
                   "Verify the Authenticode signature of the result (must be valid).", *_VERIFY_STEPS],
            params={"signed_end": signed_end, "removed_offset": app_off, "removed_size": size})

    clean_hosts = [h for h in hosts if int(h["offset"]) not in infected_hosts]
    if regions & {"core", "overlay"} and clean_hosts and not (regions & {"appended"}):
        if len(clean_hosts) > 1:
            return _unrecoverable(
                "Several embedded programs",
                [(f"The file contains {len(clean_hosts)} embedded programs; which one is the original cannot "
                 "be decided deterministically.")])
        if infected_hosts:
            return _unrecoverable("Embedded programs are infected too",
                                  ["Detections were found in the outer program and in embedded programs."])
        host = clean_hosts[0]
        off = int(host["offset"])
        sig_status, host_bytes = _embedded_signature(ctx, off)
        binding = _host_binding(ctx, host_bytes) if host_bytes is not None else None
        repairable = sig_status == "valid" and binding is not None
        rationale = [
            ("The detections are in the outer program, and a complete, separate program is embedded in its "
            f"overlay at offset {off}. This is the layout of a 'prepending' file infector, which places itself "
            "in front of the original program."),
            "The embedded program showed no detections.",
        ]
        params: dict[str, Any] = {"offset": off, "size": host.get("size")}
        if repairable:
            rationale.append("The embedded program carries a valid Authenticode signature, which proves it is "
                             "unmodified vendor content.")
            rationale.append(f"It is bound to this file: {binding}.")
            if host_bytes is not None and binding and binding.startswith("its SHA-256"):
                params["bound_vault_sha256"] = hashlib.sha256(host_bytes).hexdigest()
            return _plan(RecoveryOutcome.REPAIRABLE, "Recover the original program embedded by an infector",
                         rationale, strategy="extract_embedded_host",
                         steps=[f"Carve the embedded program at offset {off}.",
                                "Verify its Authenticode signature (must be valid) and its identity binding.",
                                *_VERIFY_STEPS],
                         params=params)
        if sig_status == "valid":
            rationale.append(
                "The embedded program is validly signed, but nothing ties it to this file: its version information "
                "does not name this file or match the outer file's identity, and it is not a known-good baseline. "
                "A signature only proves who made it, not that it is the program this file used to be.")
        else:
            rationale.append(
                f"The embedded program's Authenticode status is '{sig_status}', so it cannot be proven to be the "
                "untouched original.")
        return _plan(RecoveryOutcome.UNCERTAIN, "Possible recovery of an embedded original (needs approval)",
                     rationale, strategy="extract_embedded_host",
                     steps=[f"Carve the embedded program at offset {off}.", *_VERIFY_STEPS],
                     params=params,
                     warnings=[("The embedded program may be a second-stage payload carried by the malware (for "
                                "example a remote-access tool or a DLL side-loading host), not the original program. "
                                "The result is marked UNVERIFIED. Do not run it unless you can confirm it by other "
                                "means.")],
                     requires_approval=True)

    if regions <= {"overlay", "embedded"}:
        if signed:
            return _unrecoverable(
                "Detections inside signed overlay data",
                [("The detections are in the overlay of a signed file, before the certificate table. That data "
                 "is covered by the signature, so removing it cannot yield a verifiable result.")])
        if overlay_off is None:
            return _unrecoverable("Overlay could not be located", ["The overlay offset is unknown."])
        return _plan(
            RecoveryOutcome.UNCERTAIN, "Remove the overlay (needs approval)",
            ["All detections are located in the overlay (data after the last section) of an unsigned program.",
             ("Some legitimate programs (installers, self-extractors) need their overlay, and without a "
             "signature the result cannot be proven to be the original program.")],
            strategy="strip_overlay",
            steps=[f"Truncate the file at the end of the last section (offset {overlay_off}).", *_VERIFY_STEPS],
            params={"overlay_offset": overlay_off, "removed_size": int(pe.get("overlay_size") or 0)},
            warnings=["The result is marked UNVERIFIED. It may not work if the program needs its overlay."],
            requires_approval=True)

    return _unrecoverable(
        "Malicious code is part of the program",
        [("At least one detection lies inside the program's headers or code/data sections (or covers the whole "
         "file). Malicious and legitimate code cannot be reliably separated there, and CleanCore never patches "
         "machine code.")])


def _embedded_signature(ctx: _Ctx, offset: int) -> tuple[str, bytes | None]:
    data = ctx.original_bytes()
    if data is None:
        return "unavailable", None
    try:
        host = strategies.extract_embedded_host(data, offset)
    except RecoveryError:
        return "invalid", None
    if strategies.certificate_table_problem(host) not in (None, "no certificate table"):
        return "invalid", host
    try:
        from cleancore.inspection.signatures import verify_bytes
    except ImportError:
        return "unavailable", host
    try:
        return str(verify_bytes(host, suffix=Path(ctx.result.identity.name).suffix or ".exe").status), host
    except Exception:  # noqa: BLE001
        return "unavailable", host


def _host_binding(ctx: _Ctx, host: bytes) -> str | None:
    pe = ctx.result.details.get("pe") if isinstance(ctx.result.details.get("pe"), dict) else {}
    vault_shas: set[str] = set()
    if ctx.vault is not None:
        try:
            vault_shas = {b.sha256 for b in ctx.vault.find_candidates(ctx.result.identity.name)}
        except Exception:  # noqa: BLE001 - the vault is optional evidence
            vault_shas = set()
    return embedded_identity_binding(host, ctx.result.identity.name, pe.get("version_info") or {}, vault_shas)


# ------------------------------------------------------------------------------------------------ OOXML
def _zip_member_at(data: bytes | None, offset: int) -> str | None:
    if data is None:
        return None
    try:
        entries, _ = strategies.zip_entries(data)
    except RecoveryError:
        return None
    for e in entries:
        if e.local_offset <= offset < e.local_end:
            return e.name
    return None


def _plan_ooxml(ctx: _Ctx) -> RecoveryPlan:
    doc = ctx.result.details.get("document") if isinstance(ctx.result.details.get("document"), dict) else {}
    has_active = bool(doc.get("has_macros") or doc.get("vba_parts") or doc.get("activex_parts")
                      or doc.get("external_relationships"))
    if doc.get("unparseable_parts") or doc.get("truncated"):
        why = "; ".join(f"{u.get('part')}: {u.get('reason')}" for u in (doc.get("unparseable_parts") or [])[:3]
                        if isinstance(u, dict)) or "the analysis budget was exhausted"
        return _unrecoverable(
            "The document package could not be fully inspected",
            [("Some relationship, content-type or OLE parts could not be parsed safely (" + why + "), so hidden "
              "macros or external references cannot be ruled out and a clean result cannot be proven.")])
    vba_parts = {str(x) for x in (doc.get("vba_parts") or [])}
    data = None
    ok = True
    for f in ctx.findings:
        for loc in _locations(f):
            head = _head(loc)
            if head.startswith("ooxml:"):
                continue
            if head.startswith("zip:"):
                member = head[4:]
                if strategies.ooxml_removable_parts([member]) or member in vba_parts:
                    continue
                ok = False
            elif head in ("file", "") and has_active:
                offsets = _offsets(f)
                if offsets:
                    data = data if data is not None else ctx.original_bytes()
                    members = {_zip_member_at(data, o) for o in offsets}
                    if None not in members and all(strategies.ooxml_removable_parts([m]) or m in vba_parts
                                                   for m in members if m):
                        continue
                    ok = False
                # whole-file detection without offsets: verification will decide
            else:
                ok = False
    if not ok:
        return _unrecoverable(
            "Malicious content is in the document body",
            [("At least one detection is outside the macro project, ActiveX controls and external references "
             "(for example in the document text, an embedded object or an exploit structure). That content "
             "cannot be removed with a verifiable procedure.")])
    ext = Path(ctx.result.identity.name).suffix.lower()
    warnings = [("The file keeps its original name. A macro-enabled document (.docm/.xlsm/.pptm) without a "
                "macro project opens normally in Office; only the macros are gone.")]
    if doc.get("activex_parts"):
        warnings.append("ActiveX controls were removed; Office may show placeholders where they were.")
    return _plan(
        RecoveryOutcome.REPAIRABLE, "Remove macros and active content from the document",
        [("The detections are located in the VBA macro project, ActiveX controls or external template/object "
         "references. These parts are separate files inside the document package and can be removed without "
         "touching the document content.")],
        strategy="ooxml_remove_macros",
        steps=["Drop vbaProject.bin, vbaData.xml, VBA signatures, ActiveX parts and their relationships.",
               "Remove external attachedTemplate/oleObject/frame relationships.",
               "Update [Content_Types].xml; copy every other part byte-for-byte.",
               "Check ZIP integrity and that every remaining relationship target exists.", *_VERIFY_STEPS],
        params={"filename": ctx.result.identity.name, "keep_macro_enabled_type": ext in
                strategies.MACRO_ENABLED_EXTENSIONS},
        warnings=warnings)


# ------------------------------------------------------------------------------------------------ PDF
def _plan_pdf(ctx: _Ctx) -> RecoveryPlan:
    doc = ctx.result.details.get("document") if isinstance(ctx.result.details.get("document"), dict) else {}
    keywords = doc.get("keywords") if isinstance(doc.get("keywords"), dict) else {}
    active = {k.lstrip("/"): v for k, v in keywords.items() if k.lstrip("/") in strategies.PDF_ACTIVE_NAMES and v}
    if not active:
        data = ctx.original_bytes()
        if data is not None:
            active = strategies.pdf_active_names(data)
    for f in ctx.findings:
        for loc in _locations(f):
            head = _head(loc)
            if not (head.startswith("pdf") or head in ("file", "")):
                return _unrecoverable(
                    "Malicious content outside active PDF elements",
                    [(f"A detection is located in '{loc}', which is not an active-content element that can be "
                     "neutralized in place.")])
    hidden = doc.get("names_in_streams") if isinstance(doc.get("names_in_streams"), dict) else {}
    hidden = {k: v for k, v in hidden.items() if k in strategies.PDF_ACTIVE_NAMES and v}
    if doc.get("kind") == "pdf" and (hidden or doc.get("undecodable_count") or doc.get("encrypted")
                                     or doc.get("truncated") or doc.get("provable") is False):
        reasons = []
        if hidden:
            reasons.append("active content is stored inside compressed/encoded streams ("
                           + ", ".join(f"/{k}" for k in sorted(hidden)) + "), which a length-preserving disarm "
                           "cannot reach")
        if doc.get("undecodable_count"):
            reasons.append(f"{doc.get('undecodable_count')} stream(s) could not be fully decoded")
        if doc.get("encrypted"):
            reasons.append("the document is encrypted")
        if doc.get("truncated"):
            reasons.append(str(doc.get("truncation_reason") or "the analysis was truncated"))
        return _unrecoverable(
            "Active PDF content cannot be removed verifiably",
            [("A clean result cannot be proven: " + "; ".join(reasons or ["the PDF could not be fully inspected"])
              + ".")])
    if not active:
        return _unrecoverable(
            "No active PDF content to neutralize",
            [("The PDF contains no JavaScript, automatic actions, launch actions or embedded files, so the "
             "detections concern the document content itself, which cannot be separated safely.")])
    names = ", ".join(f"/{k}" for k in sorted(active))
    return _plan(
        RecoveryOutcome.REPAIRABLE, "Disarm active PDF content",
        [(f"The PDF contains active elements ({names}). They are neutralized in place by renaming their keys "
         "(e.g. /JavaScript -> /jAVAsCRIPT), so viewers ignore them; inline JavaScript text is blanked."),
         "The file length and every cross-reference offset stay unchanged, so the document remains valid."],
        strategy="pdf_disarm",
        steps=["Rename active-content names in place (length-preserving).",
               "Check size, startxref and cross-reference offsets are unchanged.", *_VERIFY_STEPS],
        params={"active_names": active},
        warnings=["Forms or features that depend on JavaScript will no longer work."])


# ------------------------------------------------------------------------------------------------ ZIP
def _plan_zip(ctx: _Ctx) -> RecoveryPlan:
    members: set[str] = set()
    data = None
    for f in ctx.findings:
        for loc in _locations(f):
            head = _head(loc)
            if head.startswith("zip:") and len(head) > 4:
                members.add(head[4:])
                continue
            offsets = _offsets(f) if head in ("file", "") else []
            if offsets:
                data = data if data is not None else ctx.original_bytes()
                found = {_zip_member_at(data, o) for o in offsets}
                if None not in found:
                    members |= {m for m in found if m}
                    continue
            return _unrecoverable(
                "Detection could not be attributed to an archive member",
                [(f"A detection at '{loc}' does not belong to a specific member, so removing members cannot be "
                 "shown to remove the threat.")])
    archive = ctx.result.details.get("archive") if isinstance(ctx.result.details.get("archive"), dict) else {}
    listed = [m.get("name") for m in archive.get("members") or [] if isinstance(m, dict)]
    data = data if data is not None else ctx.original_bytes()
    if data is not None:
        try:
            listed = [e.name for e in strategies.zip_entries(data)[0]]
        except RecoveryError as exc:
            return _unrecoverable("Archive structure is not safe to rewrite", [str(exc)])
    unknown = members - set(listed) if listed else set()
    if unknown:
        return _unrecoverable("Archive members not found",
                              [f"Detected members are not in the archive directory: {sorted(unknown)[:5]}."])
    remaining = [n for n in listed if n not in members]
    if listed and not any(not n.endswith("/") for n in remaining):
        return _unrecoverable("Every member is malicious",
                              ["After removing the detected members nothing would remain."])
    return _plan(
        RecoveryOutcome.REPAIRABLE, "Remove the malicious members from the archive",
        [f"The detections are located in {len(members)} archive member(s): " + ", ".join(sorted(members)[:10]),
         "The remaining members are copied byte-for-byte (no recompression) after their CRC is checked."],
        strategy="archive_remove_members",
        steps=["Verify CRCs of all remaining members.", "Rebuild the archive without the detected members.",
               *_VERIFY_STEPS],
        params={"members": sorted(members)},
        warnings=["The cleaned archive no longer contains: " + ", ".join(sorted(members)[:10])])
