"""Capability contract (Plan v2 section 5).

Support is evidence-backed and per feature. A successful render is
``generated`` at best; ``device_verified`` requires device test evidence.
The matrix is meant to be generated from test evidence, not hand-maintained;
M0 defines the contract only.
"""

from __future__ import annotations

from enum import Enum

from pydantic import Field, model_validator

from .errors import UnsupportedFeatureError, ValidationIssue
from .intent import ReconciliationMode, StrictModel, TargetProfile


class SupportState(str, Enum):
    UNSUPPORTED = "unsupported"
    PARTIAL = "partial"
    GENERATED = "generated"
    DEVICE_VERIFIED = "device_verified"


class FeatureCapability(StrictModel):
    feature: str = Field(min_length=1, description="domain path, e.g. interfaces.trunk")
    state: SupportState = SupportState.UNSUPPORTED
    notes: str | None = None
    # Write-only / secret-bearing fields that must be excluded from diff.
    non_diffable_fields: list[str] = Field(default_factory=list)
    # Feature-enablement preconditions, e.g. NX-OS "feature bgp", licensing.
    preconditions: list[str] = Field(default_factory=list)


class CapabilityDeclaration(StrictModel):
    target: TargetProfile
    features: list[FeatureCapability] = Field(default_factory=list)
    # domain -> reconciliation modes this renderer can implement safely
    safe_modes: dict[str, list[ReconciliationMode]] = Field(default_factory=dict)

    def state_for(self, feature: str) -> SupportState:
        for f in self.features:
            if f.feature == feature:
                return f.state
        return SupportState.UNSUPPORTED

    def require(self, feature: str) -> SupportState:
        """Loud failure on unsupported; returns state otherwise (partial ok)."""
        state = self.state_for(feature)
        if state is SupportState.UNSUPPORTED:
            raise UnsupportedFeatureError(
                feature, f"not supported on {self.target.vendor}/{self.target.os_family}")
        return state

    def require_mode(self, domain: str, mode: ReconciliationMode) -> None:
        """Unsupported reconciliation mode is rejected, never downgraded."""
        allowed = self.safe_modes.get(domain, [])
        if mode not in allowed:
            raise UnsupportedFeatureError(
                f"{domain}:{mode.value}",
                f"safe modes for {domain}: {[m.value for m in allowed] or 'none declared'}")


# --- field-coverage invariant --------------------------------------------------
# Every intent field must end up rendered, errored, or explicitly ignored
# with a recorded reason. Anything else is silent semantic loss.

class Disposition(str, Enum):
    RENDERED = "rendered"
    ERRORED = "errored"
    IGNORED = "ignored"


class FieldCoverageEntry(StrictModel):
    field_path: str = Field(min_length=1)
    disposition: Disposition
    reason: str | None = None
    # True only for an ignored field whose omission changes device
    # behavior (e.g. Junos has no per-VLAN STP priority for a subset of
    # VLANs). Such an ignore is never a silent default: compile_intent
    # requires explicit per-field caller consent via
    # ``allow_ignored_fields`` and flags the result
    # ``intent_not_fully_realized``. Metadata/envelope ignores
    # (role, management, scope, linkage) stay False.
    behavior_affecting: bool = False

    @model_validator(mode="after")
    def _reason_required(self) -> "FieldCoverageEntry":
        if self.disposition is not Disposition.RENDERED and not self.reason:
            raise ValueError(
                f"{self.disposition.value} field {self.field_path} needs a reason")
        return self


def check_field_coverage(
    expected_fields: list[str], entries: list[FieldCoverageEntry]
) -> list[ValidationIssue]:
    covered = {e.field_path for e in entries}
    return [
        ValidationIssue(
            code="field_not_covered", path=f"/{field.replace('.', '/')}",
            message=f"intent field {field} was neither rendered, errored, "
                    "nor explicitly ignored",
            fix_hint="render it, error on it, or record an ignore reason")
        for field in expected_fields if field not in covered
    ]
