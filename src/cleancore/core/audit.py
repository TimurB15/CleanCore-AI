"""Tamper-evident append-only audit log (hash-chained JSON lines)."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_LOCK = threading.Lock()


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        last = ""
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        return json.loads(last)["hash"] if last else "0" * 64

    def record(self, action: str, **data: Any) -> dict[str, Any]:
        with _LOCK:
            entry = {
                "time": datetime.now(UTC).isoformat(),
                "action": action,
                "data": data,
                "prev": self._last_hash(),
            }
            payload = json.dumps(entry, sort_keys=True, default=str)
            entry["hash"] = hashlib.sha256(payload.encode()).hexdigest()
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            return entry

    def verify(self) -> bool:
        if not self.path.exists():
            return True
        prev = "0" * 64
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                entry = json.loads(line)
                claimed = entry.pop("hash")
                if entry["prev"] != prev:
                    return False
                if hashlib.sha256(json.dumps(entry, sort_keys=True, default=str).encode()).hexdigest() != claimed:
                    return False
                prev = claimed
        return True
