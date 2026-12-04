"""Evidence containers produced by analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from cleancore.detection.findings import EngineStatus, Finding, Severity


class FileType(StrEnum):
    PE = "pe"
    ELF = "elf"
    MACHO = "macho"
    ZIP = "zip"
    OOXML = "ooxml"
    OLE = "ole"
    PDF = "pdf"
    SCRIPT = "script"
    TEXT = "text"
    UNKNOWN = "unknown"


class Verdict(StrEnum):
    NO_THREAT_DETECTED = "no_threat_detected"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class FileIdentity(BaseModel):
    path: str
    name: str
    size: int
    sha256: str
    sha512: str
    sha1: str
    file_type: FileType
    description: str = ""
    extension: str = ""


class AnalysisResult(BaseModel):
    identity: FileIdentity
    findings: list[Finding] = Field(default_factory=list)
    engines: list[EngineStatus] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    started: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished: datetime | None = None

    @property
    def detections(self) -> list[Finding]:
        return [f for f in self.findings if f.is_detection]

    @property
    def verdict(self) -> Verdict:
        return compute_verdict(self.findings)

    @property
    def score(self) -> int:
        return risk_score(self.findings)


def compute_verdict(findings: list[Finding]) -> Verdict:
    """Only 'detection' findings can make a file MALICIOUS.

    Packing, obfuscation, missing signatures and suspicious imports are indicators only and can at
    most produce SUSPICIOUS.

    Indicator weighting: LOW=1, MEDIUM=2, HIGH=3 (CRITICAL=4); a total of 6 is needed, so a single LOW or
    MEDIUM indicator (e.g. "not signed", "renamed file") can never make a normal program SUSPICIOUS.
    A HIGH indicator produced by the correlation step (``evidence["correlated"] is True``, see
    core/correlation.py) stands for two independent strong signals in the same file and is SUSPICIOUS by
    itself, but it is still an indicator and can never make a file MALICIOUS.
    """
    if any(f.kind == "detection" and f.severity >= Severity.HIGH and f.confidence >= 0.7 for f in findings):
        return Verdict.MALICIOUS
    if any(f.kind == "detection" and f.severity >= Severity.MEDIUM for f in findings):
        return Verdict.SUSPICIOUS
    if any(f.kind == "indicator" and f.severity >= Severity.HIGH and f.evidence.get("correlated") is True
           for f in findings):
        return Verdict.SUSPICIOUS
    indicator_weight = sum(int(f.severity) for f in findings if f.kind == "indicator")
    if indicator_weight >= 6:
        return Verdict.SUSPICIOUS
    return Verdict.NO_THREAT_DETECTED


def risk_score(findings: list[Finding]) -> int:
    score = 0.0
    for f in findings:
        weight = {"detection": 12, "indicator": 4, "info": 0}[f.kind]
        score += weight * int(f.severity) * f.confidence
    return min(100, round(score))
