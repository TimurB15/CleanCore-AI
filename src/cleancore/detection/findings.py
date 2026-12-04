"""Normalized finding model shared by every engine."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class ThreatCategory(StrEnum):
    TEST_SIGNATURE = "test_signature"
    TROJAN = "trojan"
    DOWNLOADER = "downloader"
    DROPPER = "dropper"
    FILE_INFECTOR = "file_infector"
    MACRO = "macro"
    SCRIPT = "script"
    EXPLOIT_DOCUMENT = "exploit_document"
    ARCHIVE_ABUSE = "archive_abuse"
    APPENDED_PAYLOAD = "appended_payload"
    PACKER = "packer"
    OBFUSCATION = "obfuscation"
    SUSPICIOUS_API = "suspicious_api"
    SIGNATURE = "signature"
    MALFORMED = "malformed"
    CAPABILITY = "capability"
    INFORMATION = "information"
    SIDELOADING = "sideloading"


FindingKind = Literal["detection", "indicator", "info"]
"""detection = evidence of malicious content; indicator = suspicious but NOT proof; info = context."""


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    file_sha256: str
    source: str
    category: ThreatCategory
    kind: FindingKind
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    location: str | None = None
    """Where the evidence lives: e.g. 'overlay', 'section:.text', 'zip:a/b.exe', 'ooxml:vba', 'pdf'."""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    recommended_action: str = ""

    @property
    def is_detection(self) -> bool:
        return self.kind == "detection"


class EngineStatus(BaseModel):
    name: str
    available: bool
    ran: bool = False
    version: str | None = None
    detail: str | None = None
    optional: bool = True
