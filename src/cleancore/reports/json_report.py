"""Machine-readable analysis + recovery report."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from cleancore import __version__ as _version

VERDICT_CAVEAT = (
    "A verdict is a summary of the evidence found by the engines that were available. 'No threat detected' "
    "means no engine found evidence of malicious content; it is not proof that the file is safe. 'Suspicious' "
    "means indicators were found that are not proof of malware."
)
_DETAIL_KEYS = ("signature", "pe", "document", "archive")


def _model(obj: Any) -> Any:
    if obj is None:
        return None
    if hasattr(obj, "model_dump_json"):
        return json.loads(obj.model_dump_json())
    return obj


def _details(details: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in _DETAIL_KEYS:
        if key in details:
            value = details[key]
            if key == "pe" and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k != "imports"}
            out[key] = value
    return json.loads(json.dumps(out, default=str))


def build(result: Any, plan: Any = None, recovery: Any = None) -> dict[str, Any]:
    ident = result.identity
    return {
        "format": "cleancore-report/1",
        "generator": f"CleanCore AI {_version}",
        "generated": datetime.now(UTC).isoformat(),
        "file": _model(ident),
        "verdict": str(result.verdict),
        "score": int(result.score),
        "caveat": VERDICT_CAVEAT,
        "coverage_warning": (result.details or {}).get("coverage_warning"),
        "engines": [_model(e) for e in result.engines],
        "findings": [_model(f) for f in result.findings],
        "details": _details(result.details or {}),
        "plan": _model(plan),
        "recovery": _model(recovery),
        "hashes": {
            "before": {"sha256": ident.sha256, "size": ident.size},
            "after": ({"sha256": getattr(recovery, "output_sha256", None),
                       "size": getattr(recovery, "output_size", None),
                       "path": getattr(recovery, "output_path", None)}
                      if recovery is not None and getattr(recovery, "success", False) else None),
        },
    }


def dumps(result: Any, plan: Any = None, recovery: Any = None) -> str:
    return json.dumps(build(result, plan, recovery), indent=2, default=str, ensure_ascii=False)
