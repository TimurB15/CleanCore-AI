"""Strict schema for AI analyst output.

AI output is untrusted text. It is parsed into a closed pydantic model; anything that does not fit is
rejected. The model has no field that could express an approval, a plan change or a file operation.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

DEFAULT_DISCLAIMER = (
    "AI output is advisory only. It cannot approve, change or execute any recovery action; "
    "only deterministic, verified strategies and explicit user approval can do that."
)

_MAX_TEXT = 4000
_MAX_ITEMS = 50


class AIError(RuntimeError):
    """Base class for AI analyst errors."""


class AIOutputError(AIError):
    """The model returned output that is not a valid assessment."""


class AIUnavailable(AIError):
    """AI is switched off or the configured provider cannot be reached."""


class ConsentRequired(AIError):
    """Cloud AI was selected but the user has not given explicit consent."""


class RedirectRefused(AIUnavailable):
    """An AI endpoint answered with an HTTP redirect; following it could leak evidence or credentials."""


def _clip(value: str, limit: int = _MAX_TEXT) -> str:
    value = value.strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


class FalsePositive(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1)

    @field_validator("reason")
    @classmethod
    def _clip_reason(cls, v: str) -> str:
        return _clip(v, 1000)


class AIAssessment(BaseModel):
    """Advisory assessment. Deliberately contains no approval / action / plan fields."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    summary: str = Field(min_length=1)
    likely_false_positives: list[FalsePositive] = Field(default_factory=list, max_length=_MAX_ITEMS)
    correlations: list[str] = Field(default_factory=list, max_length=_MAX_ITEMS)
    component_explanations: list[str] = Field(default_factory=list, max_length=_MAX_ITEMS)
    legit_vs_malicious: str = ""
    recovery_recommendation: str = ""
    recovery_impossible_reason: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    disclaimer: str = DEFAULT_DISCLAIMER

    @field_validator("summary", "legit_vs_malicious", "recovery_recommendation")
    @classmethod
    def _clip_text(cls, v: str) -> str:
        return _clip(v)

    @field_validator("recovery_impossible_reason")
    @classmethod
    def _clip_optional(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = _clip(v)
        return v or None

    @field_validator("correlations", "component_explanations")
    @classmethod
    def _clip_list(cls, v: list[str]) -> list[str]:
        return [_clip(s, 1000) for s in v if s and s.strip()]

    @field_validator("disclaimer")
    @classmethod
    def _force_disclaimer(cls, v: str) -> str:
        # The disclaimer is ours, not the model's: always the fixed text.
        return DEFAULT_DISCLAIMER


def assessment_json_schema() -> dict[str, Any]:
    """JSON schema handed to providers that support structured output."""
    schema = AIAssessment.model_json_schema()
    schema.get("properties", {}).pop("disclaimer", None)
    return schema


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def _candidate_objects(text: str) -> Iterable[str]:
    """Yield plausible JSON object substrings: whole text, fenced blocks, then balanced {...} spans."""
    stripped = text.strip()
    yield stripped
    for m in _FENCE.finditer(text):
        yield m.group(1).strip()
    decoder = json.JSONDecoder()
    idx = text.find("{")
    while idx != -1:
        try:
            _, end = decoder.raw_decode(text, idx)
            yield text[idx:end]
        except json.JSONDecodeError:
            pass
        idx = text.find("{", idx + 1)


def parse_ai_output(text: str, known_finding_ids: Iterable[str] | None = None) -> AIAssessment:
    """Extract and validate an AIAssessment from raw model text.

    Raises AIOutputError if no valid assessment can be found. If ``known_finding_ids`` is given, any
    false-positive entry that refers to a finding id not present in the evidence is dropped.
    """
    if not isinstance(text, str) or not text.strip():
        raise AIOutputError("AI returned an empty response.")
    if len(text) > 200_000:
        raise AIOutputError("AI response is unreasonably large.")
    last_error: Exception | None = None
    for candidate in _candidate_objects(text):
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        if not isinstance(obj, dict):
            continue
        obj.pop("disclaimer", None)
        if known_finding_ids is not None:
            known = set(known_finding_ids)
            fps = obj.get("likely_false_positives")
            if isinstance(fps, list):
                obj["likely_false_positives"] = [
                    fp for fp in fps if isinstance(fp, dict) and fp.get("finding_id") in known
                ]
        try:
            return AIAssessment.model_validate(obj)
        except ValidationError as exc:
            last_error = exc
            continue
    raise AIOutputError(f"AI output did not match the assessment schema: {last_error}")
