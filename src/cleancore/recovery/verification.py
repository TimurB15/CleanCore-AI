"""Independent verification of a recovery candidate before anything is written.

A candidate only passes when (a) a fresh re-analysis finds no detection of MEDIUM severity or higher,
(b) every engine that detected the original could re-check the candidate, (c) the candidate is
structurally sound for its type and (d) strategy-specific proof holds (e.g. Authenticode valid).
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from cleancore.detection.findings import Severity
from cleancore.inspection import ooxml_parse, pdf_parse
from cleancore.recovery import strategies
from cleancore.recovery.models import RecoveryError, RecoveryOutcome, RecoveryPlan, VerificationReport

SIGNATURE_REQUIRED = {"strip_appended_data", "trusted_rebuild"}


def _signature_status(candidate: bytes, name: str) -> tuple[str, str]:
    try:
        from cleancore.inspection.signatures import verify_bytes
    except ImportError:
        return "unavailable", "signature verification module is not available"
    try:
        info = verify_bytes(candidate, suffix=Path(name).suffix or ".exe")
    except Exception as exc:  # noqa: BLE001
        return "unavailable", f"signature verification failed: {exc}"
    return str(info.status), str(getattr(info, "message", ""))


def _rescan(candidate: bytes, name: str, analyzer: Any, original_sources: set[str]) -> tuple[Any, str]:
    """Analyze the candidate in memory; if an engine that detected the original could not re-check it
    in memory (external tools need a file), re-run on a private temporary copy."""
    result = analyzer.analyze_bytes(candidate, name)
    missing = original_sources - healthy_engines(result)
    if missing and hasattr(analyzer, "analyze_path"):
        tmpdir = Path(tempfile.mkdtemp(prefix="cleancore-verify-"))
        try:
            tmp = tmpdir / (Path(name).name or "candidate.bin")
            tmp.write_bytes(candidate)
            result = analyzer.analyze_path(tmp)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return result, "path" if missing and hasattr(analyzer, "analyze_path") else "memory"


def verify_candidate(candidate: bytes, plan: RecoveryPlan, original_result: Any, analyzer: Any,
                     settings: Any = None, original: bytes | None = None) -> VerificationReport:
    rep = VerificationReport()
    name = original_result.identity.name
    orig_sha = original_result.identity.sha256
    cand_sha = hashlib.sha256(candidate).hexdigest()

    rep.add("non_empty", len(candidate) > 0, f"{len(candidate)} bytes")
    rep.add("differs_from_original", cand_sha != orig_sha,
            "candidate hash differs from the infected original" if cand_sha != orig_sha
            else "candidate is identical to the infected original")

    # ---- re-analysis
    original_sources = {f.source for f in original_result.findings
                        if f.kind == "detection" and f.severity >= Severity.MEDIUM}
    if analyzer is None or not hasattr(analyzer, "analyze_bytes"):
        rep.add("rescan", False, "no analyzer available to re-check the candidate")
    else:
        try:
            rescan, mode = _rescan(candidate, name, analyzer, original_sources)
        except Exception as exc:  # noqa: BLE001
            rep.add("rescan", False, f"re-analysis failed: {exc}")
        else:
            remaining = [f for f in rescan.findings if f.kind == "detection" and f.severity >= Severity.MEDIUM]
            rep.remaining_detections = len(remaining)
            rep.add("rescan_no_detections", not remaining,
                    "no detection of medium or higher severity" if not remaining else
                    f"{len(remaining)} detection(s) remain: " + "; ".join(f.title for f in remaining[:5]))
            missing = sorted(original_sources - healthy_engines(rescan))
            rep.add("detecting_engines_rechecked", not missing,
                    f"re-checked in {mode} by: {', '.join(sorted(original_sources)) or 'n/a'}" if not missing else
                    "engines that detected the original did not complete a re-check of the candidate "
                    "(unavailable, skipped or failed): " + ", ".join(missing))
            details = getattr(rescan, "details", None) or {}
            exhausted = details.get("budget_exhausted") if isinstance(details, dict) else None
            rep.add("rescan_complete", not exhausted,
                    "the re-analysis covered the whole candidate" if not exhausted else
                    f"the re-analysis stopped early (scan budget exhausted: {exhausted})")

    # ---- strategy specific
    strategy = plan.strategy or ""
    try:
        _STRUCTURAL.get(strategy, _no_structural)(rep, candidate, plan, original_result, original)
    except Exception as exc:  # structural checks must never crash verification  # noqa: BLE001
        rep.add("structure", False, f"structural check failed: {exc}")

    needs_sig = strategy in SIGNATURE_REQUIRED or (
        strategy == "extract_embedded_host" and plan.outcome == RecoveryOutcome.REPAIRABLE)
    informational = strategy in ("extract_embedded_host", "strip_overlay", "trusted_restore") \
        and candidate[:2] == b"MZ"
    if needs_sig or informational:
        status, msg = _signature_status(candidate, name)
        rep.signature_status = status
        if needs_sig:
            rep.add("authenticode_valid", status == "valid", f"{status}: {msg}")
            try:
                problem = strategies.certificate_table_problem(candidate)
            except RecoveryError as exc:
                problem = str(exc)
            rep.add("certificate_table_clean", problem is None,
                    "certificate table holds only well-formed signature entries" if problem is None else problem)
        else:
            rep.add("authenticode_info", True, f"(informational) {status}: {msg}")
    return rep.finalize()


def healthy_engines(result: Any) -> set[str]:
    """Engines that are available, actually ran and did not fail on this result."""
    out: set[str] = set()
    for e in getattr(result, "engines", []) or []:
        detail = str(getattr(e, "detail", "") or "")
        if getattr(e, "available", False) and getattr(e, "ran", False) and not detail.lower().startswith("error"):
            out.add(e.name)
    return out


def _no_structural(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
                   original: bytes | None) -> None:
    rep.add("strategy_known", False, f"no verification procedure for strategy {plan.strategy!r}")


def _check_pe(rep: VerificationReport, candidate: bytes) -> None:
    try:
        strategies.pe_layout(candidate)
        rep.add("pe_structure", True, "candidate parses as a PE image")
    except RecoveryError as exc:
        rep.add("pe_structure", False, str(exc))


def _v_strip(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
             original: bytes | None) -> None:
    _check_pe(rep, candidate)
    if original is not None:
        rep.add("is_prefix_of_original", original.startswith(candidate) and len(candidate) < len(original),
                f"kept the first {len(candidate)} of {len(original)} bytes")
    if plan.strategy == "strip_appended_data":
        layout = strategies.pe_layout(candidate)
        rep.add("ends_at_signature", layout.signed_end == len(candidate),
                f"certificate table ends at {layout.signed_end}, file size {len(candidate)}")


def _v_extract(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
               original: bytes | None) -> None:
    _check_pe(rep, candidate)
    off = int(plan.params.get("offset", -1))
    if original is not None:
        rep.add("carved_from_original", off > 0 and original[off:off + len(candidate)] == candidate,
                f"identical to bytes {off}..{off + len(candidate)} of the original")
    if plan.outcome == RecoveryOutcome.REPAIRABLE:
        from cleancore.recovery.trusted_rebuild import embedded_identity_binding

        pe = res.details.get("pe") if isinstance(res.details.get("pe"), dict) else {}
        bound = plan.params.get("bound_vault_sha256")
        binding = embedded_identity_binding(candidate, res.identity.name, pe.get("version_info") or {},
                                            {bound} if bound else set())
        rep.add("host_identity_bound", binding is not None,
                binding or "nothing ties the embedded program to this file (possible second-stage payload)")


def _v_restore(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
               original: bytes | None) -> None:
    want = plan.params.get("baseline_sha256") if plan.strategy == "trusted_restore" else plan.params.get(
        "source_sha256")
    got = hashlib.sha256(candidate).hexdigest()
    rep.add("matches_recorded_hash", bool(want) and got == want, f"expected {want}, got {got}")


def _v_pdf(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
           original: bytes | None) -> None:
    if original is not None:
        rep.add("same_size", len(candidate) == len(original), f"{len(candidate)} vs {len(original)} bytes")
        sx_o, sx_c = _startxref(original), _startxref(candidate)
        rep.add("startxref_unchanged", sx_o == sx_c and sx_c is not None, f"startxref {sx_c}")
    rep.add("pdf_header", b"%PDF-" in candidate[:1024], "")
    bad = _xref_problems(candidate)
    rep.add("xref_offsets_valid", not bad, "all cross-reference entries point at their objects" if not bad
            else "; ".join(bad[:5]))
    # shared parser: every stream located and decoded through its full filter chain
    scan = pdf_parse.scan_pdf(candidate)
    counts, _ = scan.all_names(candidate, strategies.PDF_ACTIVE_NAMES)
    left = {k: v for k, v in counts.items() if v}
    rep.add("no_active_names", not left, "no active-content names remain (raw or in decoded streams)"
            if not left else str(left))
    problems = scan.problems()
    rep.add("fully_inspected", not problems, f"all {len(scan.streams)} stream(s) decoded or image/font data"
            if not problems else "; ".join(problems))


_STARTXREF = re.compile(rb"startxref\s+(\d+)\s+%%EOF\s*$")


def _startxref(data: bytes) -> int | None:
    m = _STARTXREF.search(data[-1024:])
    return int(m.group(1)) if m else None


def _xref_problems(data: bytes) -> list[str]:
    sx = _startxref(data)
    if sx is None:
        return ["startxref not found"]
    if data[sx:sx + 4] != b"xref":
        # cross-reference stream: offsets are inside a compressed stream we did not touch (length preserved)
        if re.match(rb"\d+\s+\d+\s+obj", data[sx:sx + 32]):
            return []
        return [f"startxref {sx} does not point at a cross-reference section"]
    problems: list[str] = []
    pos = sx + 4
    sub = re.compile(rb"\s*(\d+)\s+(\d+)\s*\r?\n")
    entry = re.compile(rb"(\d{10}) (\d{5}) ([nf])")
    for _ in range(1000):
        m = sub.match(data, pos)
        if not m:
            break
        first, count = int(m.group(1)), int(m.group(2))
        pos = m.end()
        for i in range(count):
            e = entry.match(data, pos)
            if not e:
                return problems + ["malformed cross-reference entry"]
            pos = e.end()
            while pos < len(data) and data[pos:pos + 1] in (b" ", b"\r", b"\n"):
                pos += 1
            if e.group(3) == b"n":
                off = int(e.group(1))
                if not re.match(rb"%d\s+%d\s+obj" % (first + i, int(e.group(2))), data[off:off + 40]):
                    problems.append(f"object {first + i} not found at offset {off}")
    return problems


def _zip_ok(rep: VerificationReport, candidate: bytes) -> zipfile.ZipFile | None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(candidate))
        bad = zf.testzip()
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        rep.add("zip_integrity", False, f"not a readable ZIP: {exc}")
        return None
    rep.add("zip_integrity", bad is None, "all members pass their CRC check" if bad is None else f"bad member {bad}")
    return zf


def _v_ooxml(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
             original: bytes | None) -> None:
    zf = _zip_ok(rep, candidate)
    if zf is None:
        return
    names = zf.namelist()
    # shared parser: VBA by name, relationship type, content type and OLE storage; parsed .rels/content types
    read, peek = ooxml_parse.zipfile_readers(zf)
    package = ooxml_parse.inspect_package(names, read, peek)
    leftovers = sorted(set(strategies.ooxml_removable_parts(names)) | set(package.vba_parts))
    rep.add("no_macro_parts", not leftovers, "no VBA/ActiveX parts remain" if not leftovers else str(leftovers[:5]))
    problems: list[str] = [f"{n} cannot be parsed: {why}" for n, why in package.unparseable.items()]
    name_set = set(names)
    lower_names = {n.lower() for n in names}
    ct = package.content_types
    if ct is None:
        if not any(n.lower() == "[content_types].xml" for n in names):
            problems.append("[Content_Types].xml missing")
    else:
        for partname in ct.overrides:
            if partname not in lower_names:
                problems.append(f"content type override for missing part /{partname}")
        if any(v.lower() == ooxml_parse.VBA_CONTENT_TYPE for v in [*ct.defaults.values(), *ct.overrides.values()]):
            problems.append("content types still declare a VBA project")
    for part, rel in package.injections:
        problems.append(f"{part}: dangerous external relationship remains ({rel.type_name} -> {rel.target[:100]})")
    for n, rels in package.rels.items():
        for rel in rels:
            if rel.external or not rel.target:
                continue
            target = ooxml_parse.resolve_target(n, rel.target)
            if target and target not in name_set and not target.endswith("/"):
                problems.append(f"{n}: relationship target {target} is missing")
    rep.add("package_consistent", not problems, "content types and relationships consistent" if not problems
            else "; ".join(problems[:5]))
    if original is not None:
        try:
            orig_entries = {e.name: e for e in strategies.zip_entries(original)[0]}
            changed = {"[Content_Types].xml"} | {n for n in names if n.endswith(".rels")} | {
                n for n in names if PurePosixPath(n).name.lower() == "settings.xml"}
            mism = [n for n in names if n not in changed and n in orig_entries
                    and zf.getinfo(n).CRC != orig_entries[n].crc]
            rep.add("other_parts_unchanged", not mism, "all other parts identical to the original" if not mism
                    else f"unexpected changes: {mism[:5]}")
        except RecoveryError as exc:
            rep.add("other_parts_unchanged", False, str(exc))


def _v_archive(rep: VerificationReport, candidate: bytes, plan: RecoveryPlan, res: Any,
               original: bytes | None) -> None:
    zf = _zip_ok(rep, candidate)
    if zf is None:
        return
    removed = set(plan.params.get("members") or [])
    names = zf.namelist()
    rep.add("members_removed", not (removed & set(names)), f"removed: {sorted(removed)[:10]}")
    if original is not None:
        try:
            orig = {e.name: e for e in strategies.zip_entries(original)[0]}
        except RecoveryError as exc:
            rep.add("remaining_members_identical", False, str(exc))
            return
        expected = [n for n in orig if n not in removed]
        same = sorted(expected) == sorted(names) and all(
            zf.getinfo(n).CRC == orig[n].crc and zf.getinfo(n).file_size == orig[n].file_size for n in names)
        rep.add("remaining_members_identical", same,
                f"{len(names)} remaining member(s) identical (CRC and size)" if same else
                "remaining members differ from the original")


_STRUCTURAL = {
    "strip_appended_data": _v_strip,
    "strip_overlay": _v_strip,
    "extract_embedded_host": _v_extract,
    "trusted_restore": _v_restore,
    "trusted_rebuild": _v_restore,
    "pdf_disarm": _v_pdf,
    "ooxml_remove_macros": _v_ooxml,
    "archive_remove_members": _v_archive,
}
