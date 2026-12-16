"""Typed artifact + apply-plan contracts (Plan v2 section 3).

Not every platform has CLI running-config text, so output is a typed
artifact with a commit/verification contract. The artifact schema is
versioned standalone: an executor consumes it independently of this service.
Negation is never called rollback; rollback_plan requires a baseline.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from .intent import StrictModel, TargetProfile

ARTIFACT_SCHEMA_VERSION = "1.0"
APPLY_PLAN_SCHEMA_VERSION = "1.0"


class ArtifactType(str, Enum):
    CLI_TEXT = "cli_text"
    CLI_SET_LINES = "cli_set_lines"
    NETCONF_XML = "netconf_xml"
    GNMI_JSON = "gnmi_json"
    REST_PAYLOAD = "rest_payload"


class Operation(str, Enum):
    RENDER = "render"
    REMOVE = "remove"                # inverse-render owned scope only
    DIFF = "diff"
    ROLLBACK_PLAN = "rollback_plan"  # only with baseline/snapshot


class CommitModel(str, Enum):
    CANDIDATE = "candidate"    # Junos / IOS-XR style candidate + commit
    SESSION = "session"        # NX-OS / EOS config session
    IMMEDIATE = "immediate"    # IOS-XE style line-by-line apply


class Atomicity(str, Enum):
    NONE = "none"
    SESSION = "session"
    ATOMIC = "atomic"


class ConfirmOwner(str, Enum):
    EXECUTOR = "executor"
    OPERATOR = "operator"
    NONE = "none"


class GuidanceStatus(str, Enum):
    """Apply/transport/verification commands are guidance, not proof,
    until a device has accepted them (M5)."""

    UNVERIFIED_UNTIL_M5 = "unverified_until_m5"
    DEVICE_VERIFIED = "device_verified"


class CommitContract(StrictModel):
    model: CommitModel
    atomicity: Atomicity = Atomicity.NONE
    confirm_timeout_seconds: int | None = Field(default=None, gt=0)
    confirm_owner: ConfirmOwner = ConfirmOwner.NONE
    abort_on_failure: bool = True
    # e.g. IOS-XE: "configure terminal lock" (prerequisite
    # "configuration mode exclusive"); "configure exclusive" is IOS-XR.
    lock_guidance: str | None = None
    guidance_status: GuidanceStatus = GuidanceStatus.UNVERIFIED_UNTIL_M5


class PreconditionKind(str, Enum):
    BASE_CONFIG_HASH = "base_config_hash"
    SNAPSHOT_REQUIRED = "snapshot_required"
    PLATFORM_VERSION = "platform_version"
    FEATURE_ENABLED = "feature_enabled"
    CUSTOM = "custom"


class Precondition(StrictModel):
    kind: PreconditionKind
    value: str
    description: str | None = None


class PostCondition(StrictModel):
    """Machine-checkable assertion, e.g. bgp.session[peer].state == Established."""

    assertion: str = Field(min_length=1)
    expected: str = Field(min_length=1)


class VerificationContract(StrictModel):
    show_commands: list[str] = Field(default_factory=list)
    post_conditions: list[PostCondition] = Field(default_factory=list)
    guidance_status: GuidanceStatus = GuidanceStatus.UNVERIFIED_UNTIL_M5


class SafetyState(str, Enum):
    KNOWN = "known"
    UNKNOWN = "unknown"  # safety cannot be established; never report as safe


class SafetySeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    DANGER = "danger"


class SafetyFinding(StrictModel):
    code: str
    severity: SafetySeverity
    state: SafetyState = SafetyState.KNOWN
    message: str
    resource_id: str | None = None
    requires_acknowledgement: bool = False


class Provenance(StrictModel):
    intent_hash: str
    intent_version: str
    renderer_name: str | None = None
    renderer_version: str | None = None
    plugin_spi_version: str | None = None
    capability_snapshot_hash: str | None = None


class ConfigurationArtifact(StrictModel):
    artifact_schema_version: str = ARTIFACT_SCHEMA_VERSION
    artifact_type: ArtifactType
    operation: Operation = Operation.RENDER
    target: TargetProfile
    payload: Any = Field(description="CLI text, XML string, or structured payload")
    encoding: str = "utf-8"
    target_scope: list[str] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)
    commit_contract: CommitContract
    verification: VerificationContract = Field(default_factory=VerificationContract)
    # True when the caller explicitly consented (allow_ignored_fields)
    # to a behavior-affecting field being ignored on this platform:
    # the artifact deliberately does not realize the full intent.
    # Executors must surface this, never treat it as a clean render.
    intent_not_fully_realized: bool = False
    warnings: list[str] = Field(default_factory=list)
    safety_findings: list[SafetyFinding] = Field(default_factory=list)
    provenance: Provenance


class ApplyPlan(StrictModel):
    """What an executor receives. This project never executes it."""

    plan_schema_version: str = APPLY_PLAN_SCHEMA_VERSION
    operation: Operation
    target: TargetProfile
    artifacts: list[ConfigurationArtifact] = Field(default_factory=list)
    intent_not_fully_realized: bool = False
    preconditions: list[Precondition] = Field(default_factory=list)
    safety_findings: list[SafetyFinding] = Field(default_factory=list)
    verification: VerificationContract = Field(default_factory=VerificationContract)
    provenance: Provenance
