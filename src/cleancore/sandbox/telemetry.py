"""Telemetry collected from a sandbox run.

WHAT IS IMPLEMENTED: a process-list diff (guest ``tasklist`` before vs. after running the sample),
obtained through VirtualBox guest control.

WHAT IS NOT IMPLEMENTED: registry, file-system and network telemetry. Collecting those reliably
requires an in-guest monitoring agent (or a hypervisor-level packet capture with an analysis
pipeline), which CleanCore does not ship. Those fields are modelled explicitly as
"not collected" so no report can imply that the absence of data means the absence of activity.
"""

from __future__ import annotations

import csv
import io
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

NOT_COLLECTED_REASON = (
    "Not collected: requires an in-guest monitoring agent, which CleanCore does not implement. "
    "Absence of data here does NOT mean the sample made no changes."
)


@dataclass(frozen=True)
class ProcessInfo:
    name: str
    pid: int
    session: str = ""
    memory: str = ""


@dataclass
class ProcessDiff:
    collected: bool
    new: list[ProcessInfo] = field(default_factory=list)
    exited: list[ProcessInfo] = field(default_factory=list)
    before_count: int = 0
    after_count: int = 0
    note: str = ""


@dataclass
class NotCollected:
    status: Literal["not_collected"] = "not_collected"
    reason: str = NOT_COLLECTED_REASON


@dataclass
class SandboxTelemetry:
    processes: ProcessDiff
    registry: NotCollected = field(default_factory=NotCollected)
    filesystem: NotCollected = field(default_factory=NotCollected)
    network: NotCollected = field(default_factory=NotCollected)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_tasklist_csv(text: str) -> list[ProcessInfo]:
    """Parse ``tasklist /FO CSV /NH`` output ("Image Name","PID","Session Name","Session#","Mem Usage")."""
    out: list[ProcessInfo] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        name = row[0].strip()
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue  # header line or garbage
        out.append(
            ProcessInfo(
                name=name[:260],
                pid=pid,
                session=row[2].strip()[:64] if len(row) > 2 else "",
                memory=row[4].strip()[:32] if len(row) > 4 else "",
            )
        )
    return out


def diff_processes(before: list[ProcessInfo], after: list[ProcessInfo]) -> ProcessDiff:
    """Processes are matched by (name, pid). PID reuse within one run is possible but rare."""
    b = {(p.name.lower(), p.pid) for p in before}
    a = {(p.name.lower(), p.pid) for p in after}
    return ProcessDiff(
        collected=True,
        new=[p for p in after if (p.name.lower(), p.pid) not in b],
        exited=[p for p in before if (p.name.lower(), p.pid) not in a],
        before_count=len(before),
        after_count=len(after),
        note=(
            "Snapshot diff only: short-lived processes that started and exited between the two "
            "snapshots are not visible."
        ),
    )


def empty_telemetry(note: str) -> SandboxTelemetry:
    return SandboxTelemetry(processes=ProcessDiff(collected=False, note=note))
