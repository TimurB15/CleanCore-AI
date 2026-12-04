"""Recovery executor: build a candidate with a deterministic strategy, verify it, write it safely.

Policy (code, not configuration):
- REPAIRABLE / REBUILDABLE plans run automatically.
- UNCERTAIN plans (and any plan flagged ``requires_approval``) need a user ``Approval`` for that plan id.
- UNRECOVERABLE and NOT_NEEDED plans never run.
- The original is read, re-hashed and never modified; outputs are new files that never overwrite anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unicodedata
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from cleancore.core import policy
from cleancore.recovery import strategies
from cleancore.recovery.models import (
    RecoveryError,
    RecoveryOutcome,
    RecoveryPlan,
    RecoveryResult,
    VerificationReport,
)
from cleancore.recovery.quarantine import link_no_overwrite
from cleancore.recovery.restoration import build_restore
from cleancore.recovery.trusted_rebuild import build_rebuild
from cleancore.recovery.verification import verify_candidate

_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_BAD_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')


def sanitize_filename(name: str, fallback: str = "recovered.bin") -> str:
    """Reduce an untrusted name to a single safe Windows file name component."""
    name = unicodedata.normalize("NFC", str(name or ""))
    name = PureWindowsPath(PurePosixPath(name.replace("\\", "/")).name).name
    name = _BAD_CHARS.sub("_", name)
    name = "".join(ch for ch in name if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co"))
    name = name.strip().rstrip(". ")
    if name in ("", ".", ".."):
        return fallback
    stem = name.split(".", 1)[0].upper()
    if stem in _RESERVED:
        name = "_" + name
    if len(name) > 200:
        p = Path(name)
        suffix = p.suffix[:20]
        name = p.stem[: 200 - len(suffix)] + suffix
    return name


def unique_output_path(out_dir: Path, name: str) -> Path:
    candidate = out_dir / name
    if not candidate.exists():
        return candidate
    p = Path(name)
    for n in range(1, 10_000):
        c = out_dir / f"{p.stem} (cleaned {n}){p.suffix}"
        if not c.exists():
            return c
    raise RecoveryError("could not find a free output file name")


def _write_new_file(out_dir: Path, name: str, data: bytes, avoid: Path | None) -> Path:
    """Atomically create a new file (temp + link/rename); never overwrite an existing file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=out_dir, prefix=".cleancore-", suffix=".partial")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        for _ in range(100):
            target = unique_output_path(out_dir, name)
            if avoid is not None and _same_path(target, avoid):
                name = f"{Path(name).stem} (cleaned){Path(name).suffix}"
                continue
            try:
                link_no_overwrite(tmp, target)
            except FileExistsError:
                continue
            return target
        raise RecoveryError("could not create the output file without overwriting")
    finally:
        tmp.unlink(missing_ok=True)


def _same_path(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))
    except OSError:
        return False


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------------ build
def build_candidate(plan: RecoveryPlan, original: bytes, result: Any, vault: Any = None) -> bytes:
    s = plan.strategy
    p = plan.params
    if s == "strip_appended_data":
        pe = result.details.get("pe") if isinstance(result.details.get("pe"), dict) else None
        return strategies.strip_appended_data(original, pe)
    if s == "extract_embedded_host":
        return strategies.extract_embedded_host(original, int(p["offset"]))
    if s == "strip_overlay":
        return strategies.strip_overlay(original, int(p["overlay_offset"]))
    if s == "ooxml_remove_macros":
        return strategies.ooxml_remove_macros(original, filename=str(p.get("filename") or result.identity.name))
    if s == "pdf_disarm":
        return strategies.pdf_disarm(original)
    if s == "archive_remove_members":
        return strategies.archive_remove_members(original, list(p.get("members") or []))
    if s == "trusted_restore":
        if vault is None:
            from cleancore.storage.evidence_vault import EvidenceVault

            vault = EvidenceVault.default()
        return build_restore(vault, str(p["baseline_sha256"]))
    if s == "trusted_rebuild":
        return build_rebuild(str(p["source_path"]), str(p["source_sha256"]))
    raise RecoveryError(f"unknown recovery strategy {s!r}")


def describe_removed(plan: RecoveryPlan, original: bytes, candidate: bytes) -> list[dict[str, Any]]:
    s = plan.strategy
    if s in ("strip_appended_data", "strip_overlay"):
        tail = original[len(candidate):]
        return [{"type": "byte_range", "offset": len(candidate), "size": len(tail), "sha256": _sha256(tail)}]
    if s == "extract_embedded_host":
        off = int(plan.params["offset"])
        return [{"type": "byte_range", "offset": 0, "size": off, "sha256": _sha256(original[:off]),
                 "note": "outer (infector) program"},
                {"type": "byte_range", "offset": off + len(candidate), "size": len(original) - off - len(candidate),
                 "note": "data after the embedded program"}]
    if s in ("ooxml_remove_macros", "archive_remove_members"):
        try:
            before = {e.name: e for e in strategies.zip_entries(original)[0]}
            after = {e.name: e for e in strategies.zip_entries(candidate)[0]}
        except RecoveryError:
            return []
        out: list[dict[str, Any]] = [{"type": "member_removed", "name": n, "size": before[n].file_size,
                                      "crc32": f"{before[n].crc:08x}"} for n in before if n not in after]
        out += [{"type": "member_modified", "name": n} for n in after
                if n in before and after[n].crc != before[n].crc]
        return out
    if s == "pdf_disarm":
        names = strategies.pdf_active_names(original)
        changed = sum(1 for a, b in zip(original, candidate, strict=True) if a != b) \
            if len(original) <= 16 * 1024 * 1024 else None
        return [{"type": "pdf_names_neutralized", "names": names, "bytes_changed": changed}]
    if s in ("trusted_restore", "trusted_rebuild"):
        return [{"type": "replaced_entire_content", "source": plan.candidate_source}]
    return []


# ------------------------------------------------------------------------------------------------ policy
def check_policy(plan: RecoveryPlan, approval: policy.Approval | None) -> None:
    if plan.outcome in (RecoveryOutcome.UNRECOVERABLE, RecoveryOutcome.NOT_NEEDED):
        raise policy.PolicyViolation(f"A plan with outcome '{plan.outcome}' is never executed.")
    needs = plan.outcome == RecoveryOutcome.UNCERTAIN or plan.requires_approval
    if approval is not None and not isinstance(approval, policy.Approval):
        raise policy.PolicyViolation("Approval must be a policy.Approval created from an explicit user action.")
    if approval is not None and approval.approved_by != "user":  # defence in depth (Approval checks too)
        raise policy.PolicyViolation("Only an explicit user action can approve a recovery plan.")
    if needs:
        if approval is None:
            raise policy.PolicyViolation("This recovery plan cannot be proven safe and needs your explicit approval.")
        if approval.plan_id != plan.id:
            raise policy.PolicyViolation("The approval was given for a different recovery plan.")


# ------------------------------------------------------------------------------------------------ execute
def execute_plan(plan: RecoveryPlan, result: Any, settings: Any, analyzer: Any, out_dir: str | Path,
                 approval: policy.Approval | None = None, vault: Any = None) -> RecoveryResult:
    """Run ``plan``. Raises PolicyViolation if policy forbids it; otherwise returns a RecoveryResult
    (``success=False`` with an explanation when the candidate cannot be built or verified)."""
    check_policy(plan, approval)
    ident = result.identity
    rr = RecoveryResult(plan_id=plan.id, original_sha256=ident.sha256, original_size=ident.size,
                        strategy=plan.strategy)
    if plan.original_sha256 and plan.original_sha256 != ident.sha256:
        raise policy.PolicyViolation("The plan was made for a different file.")
    if not plan.strategy:
        rr.message = "No deterministic recovery strategy exists for this file; nothing was written."
        return rr

    src = Path(ident.path)
    try:
        if not src.is_file():
            raise RecoveryError("the original file is no longer available")
        policy.require_size_limit(src.stat().st_size)
        original = src.read_bytes()
    except (OSError, RecoveryError) as exc:
        rr.message = f"Aborted: {exc}"
        return rr
    if _sha256(original) != ident.sha256:
        rr.message = "Aborted: the original file changed after it was analyzed. Analyze it again."
        return rr

    try:
        candidate = build_candidate(plan, original, result, vault)
    except (RecoveryError, KeyError, ValueError) as exc:
        rr.message = f"The recovery strategy could not be applied: {exc}"
        rr.verification = VerificationReport(passed=False).finalize()
        return rr

    report = verify_candidate(candidate, plan, result, analyzer, settings, original=original)
    rr.verification = report
    uncertain = plan.outcome == RecoveryOutcome.UNCERTAIN
    hard_failures = [c for c in report.checks if not c.passed and not (uncertain and c.name == "authenticode_valid")]
    if hard_failures:
        rr.message = ("Verification failed, so no file was written: "
                      + "; ".join(f"{c.name} ({c.detail})" for c in hard_failures[:5]))
        return rr

    out_dir = Path(out_dir)
    name = sanitize_filename(ident.name)
    try:
        target = _write_new_file(out_dir, name, candidate, avoid=src)
    except OSError as exc:
        rr.message = f"Could not write the output file: {exc}"
        return rr
    written = target.read_bytes()
    out_sha = _sha256(written)
    if out_sha != _sha256(candidate):
        target.unlink(missing_ok=True)
        rr.message = "The written output did not match the verified candidate and was removed."
        return rr

    rr.success = True
    rr.verified = report.passed and not uncertain
    rr.output_path = str(target)
    rr.output_sha256 = out_sha
    rr.output_size = len(candidate)
    rr.removed = describe_removed(plan, original, candidate)
    if rr.verified:
        rr.message = (f"Verified clean copy written to {target}. Removal was confirmed by re-analysis"
                      + (" and a valid Authenticode signature." if report.signature_status == "valid" else "."))
    else:
        rr.message = (f"UNVERIFIED copy written to {target} with your approval. Re-analysis found no "
                      "detections, but the result cannot be proven to be the original content.")
    try:
        rr.manifest_path = str(write_manifest(out_dir, plan, result, rr, original, candidate))
    except OSError as exc:
        rr.message += f" (The recovery manifest could not be written: {exc})"
    return rr


def write_manifest(out_dir: Path, plan: RecoveryPlan, result: Any, rr: RecoveryResult, original: bytes,
                   candidate: bytes) -> Path:
    ident = result.identity
    reports = out_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    stem = f"{sanitize_filename(ident.name)}.{ident.sha256[:12]}"
    manifest = {
        "format": "cleancore-recovery-manifest/1",
        "created": datetime.now(UTC).isoformat(),
        "plan": json.loads(plan.model_dump_json()),
        "original": {"name": ident.name, "path": ident.path, "size": len(original), "sha256": ident.sha256,
                     "sha512": getattr(ident, "sha512", None)},
        "output": {"path": rr.output_path, "size": len(candidate), "sha256": rr.output_sha256,
                   "sha512": hashlib.sha512(candidate).hexdigest()},
        "strategy": plan.strategy,
        "outcome": str(plan.outcome),
        "verified": rr.verified,
        "approved_by_user": plan.outcome == RecoveryOutcome.UNCERTAIN or plan.requires_approval,
        "removed": rr.removed,
        "verification": json.loads(rr.verification.model_dump_json()) if rr.verification else None,
    }
    path = reports / f"{stem}.manifest.json"
    if path.exists():
        for n in range(1, 10_000):
            alt = reports / f"{stem}.{n}.manifest.json"
            if not alt.exists():
                path = alt
                break
    tmp = path.with_name(path.name + ".partial")
    tmp.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)
    return path
