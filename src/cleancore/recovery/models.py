"""Data models for recovery planning, verification and results."""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RecoveryOutcome(StrEnum):
    NOT_NEEDED = "not_needed"
    """No detection: nothing to remove (which is NOT proof that the file is clean)."""
    REPAIRABLE = "repairable"
    """A deterministic strategy removes the malicious part and the result can be independently verified."""
    REBUILDABLE = "rebuildable"
    """The file can be replaced by a verified vendor original from a trusted source."""
    UNCERTAIN = "uncertain"
    """A strategy exists but its result cannot be fully proven; requires explicit user approval."""
    UNRECOVERABLE = "unrecoverable"
    """No safe way to separate malicious from legitimate content."""


class RecoveryError(RuntimeError):
    """A recovery strategy's preconditions failed or its output would be unsafe."""


class RecoveryPlan(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    outcome: RecoveryOutcome
    strategy: str | None = None
    title: str
    rationale: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    requires_approval: bool = False
    candidate_source: str | None = None
    """Path or vault sha256 of a replacement candidate (trusted_restore / trusted_rebuild)."""
    params: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    original_sha256: str | None = None


class VerificationCheck(BaseModel):
    name: str
    passed: bool
    detail: str = ""


class VerificationReport(BaseModel):
    passed: bool = False
    checks: list[VerificationCheck] = Field(default_factory=list)
    remaining_detections: int = 0
    signature_status: str | None = None

    def add(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append(VerificationCheck(name=name, passed=passed, detail=detail))
        return passed

    def finalize(self) -> VerificationReport:
        self.passed = bool(self.checks) and all(c.passed for c in self.checks)
        return self


class RecoveryResult(BaseModel):
    plan_id: str
    success: bool = False
    output_path: str | None = None
    output_sha256: str | None = None
    original_sha256: str | None = None
    original_size: int | None = None
    output_size: int | None = None
    strategy: str | None = None
    verification: VerificationReport | None = None
    manifest_path: str | None = None
    message: str = ""
    verified: bool = False
    """False for approved-but-unprovable outputs (UNCERTAIN plans approved by the user)."""
    removed: list[dict[str, Any]] = Field(default_factory=list)
