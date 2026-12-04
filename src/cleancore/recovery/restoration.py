"""Strategy ``trusted_restore``: restore a known-good copy from CleanCore's evidence vault."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from cleancore.recovery.models import RecoveryError
from cleancore.recovery.trusted_rebuild import identity_matches
from cleancore.storage.evidence_vault import EvidenceVault


@dataclass(frozen=True)
class RestoreCandidate:
    sha256: str
    size: int
    name: str
    registered_at: str
    source_path: str
    binding: str = "name"
    """How the baseline is tied to the analyzed file: "version" (same version identity), "path" (registered
    from the same location) or "name" (file name only - weak, requires user confirmation)."""

    @property
    def strongly_bound(self) -> bool:
        return self.binding in ("version", "path")


def _same_location(a: str, b: str) -> bool:
    if not a or not b:
        return False
    try:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))
    except (OSError, ValueError):
        return False


def _binding(result: Any, baseline: Any) -> str:
    pe = result.details.get("pe") if isinstance(getattr(result, "details", None), dict) else None
    vi = (pe or {}).get("version_info") if isinstance(pe, dict) else None
    baseline_vi = getattr(baseline, "version_info", {}) or {}
    if vi and baseline_vi and identity_matches(baseline_vi, vi):
        return "version"
    if _same_location(str(result.identity.path), getattr(baseline, "source_path", "") or ""):
        return "path"
    return "name"


def find_restore_candidate(result: Any, vault: EvidenceVault | None) -> RestoreCandidate | None:
    """Best baseline registered under the same file name whose content differs from the analyzed file.

    Baselines bound by version identity or original location are preferred over name-only matches; within
    the same binding strength the newest wins."""
    if vault is None:
        return None
    try:
        baselines = vault.find_candidates(result.identity.name)
    except Exception:  # noqa: BLE001
        return None
    best: RestoreCandidate | None = None
    for b in baselines:
        if b.sha256 == result.identity.sha256:
            continue  # the analyzed file *is* that baseline; restoring would change nothing
        cand = RestoreCandidate(sha256=b.sha256, size=int(b.size), name=b.name,
                                registered_at=b.registered_at.isoformat() if b.registered_at else "",
                                source_path=b.source_path or "", binding=_binding(result, b))
        if best is None or (cand.strongly_bound and not best.strongly_bound):
            best = cand
        if best.strongly_bound:
            break
    return best


def build_restore(vault: EvidenceVault | None, sha256: str) -> bytes:
    if vault is None:
        raise RecoveryError("the known-good baseline store is not available")
    try:
        return vault.read(sha256)
    except (OSError, ValueError) as exc:
        raise RecoveryError(f"baseline {sha256[:12]} cannot be read: {exc}") from exc
