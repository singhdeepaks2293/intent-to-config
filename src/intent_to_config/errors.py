"""Structured validation issues: stable code + JSON Pointer path + fix hint."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


class ValidationIssue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str = Field(description="Stable machine-readable code, e.g. duplicate_id")
    path: str = Field(description="JSON Pointer to the offending field, e.g. /interfaces/0/id")
    message: str
    fix_hint: str = ""
    severity: Severity = Severity.ERROR


class IntentValidationError(Exception):
    """Raised when intent cannot be accepted. Carries every issue found."""

    def __init__(self, issues: list[ValidationIssue]) -> None:
        self.issues = issues
        summary = "; ".join(f"{i.code} at {i.path}: {i.message}" for i in issues)
        super().__init__(summary or "intent validation failed")


class UnsupportedFeatureError(Exception):
    """Capability check failed loudly: a requested feature/mode is unsupported.

    Never downgrade silently (e.g. replaced -> merged); the caller must
    change the intent or choose a target that supports it.
    """

    def __init__(self, feature: str, detail: str = "") -> None:
        self.feature = feature
        super().__init__(f"unsupported feature: {feature}" + (f" ({detail})" if detail else ""))
