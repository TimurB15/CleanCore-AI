"""Security policy: hard limits and authorization rules.

The policy is deliberately code, not configuration: AI output can never alter it.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_FILE_SIZE = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBER_SCAN = 64 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
MAX_ARCHIVE_DEPTH = 3
EXTERNAL_TOOL_TIMEOUT = 300
# Budget shared by ONE top-level scan and every recursive embedded sub-scan below it (archive members,
# nested archives, overlays, decoded payloads). Stops amplification across recursion levels.
MAX_SCAN_DECOMPRESSED_TOTAL = 1024 * 1024 * 1024
MAX_EMBEDDED_SCANS = 1_000
MAX_SCAN_SECONDS = 600
AI_MAX_EVIDENCE_CHARS = 24_000


class PolicyViolation(RuntimeError):
    pass


@dataclass(frozen=True)
class Approval:
    """A human decision recorded from the UI or CLI. AI components cannot construct approvals."""

    plan_id: str
    approved_by: str  # "user" only
    note: str = ""

    def __post_init__(self) -> None:
        if self.approved_by != "user":
            raise PolicyViolation("Only an explicit user action can approve a recovery plan.")


def require_size_limit(size: int) -> None:
    if size > MAX_FILE_SIZE:
        raise PolicyViolation(f"File is larger than the {MAX_FILE_SIZE // (1024 * 1024)} MiB analysis limit.")
