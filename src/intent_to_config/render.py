"""Compiler stages 05-08: IR lowering, serialization, artifact + apply plan.

Ownership is enforced here, before any plugin runs: render requires every
present resource to be in managed scope with a mode the plugin declares
safe; overridden/deleted are refused in plain render (deleted belongs to
the remove operation; overridden is authoritative only inside diff,
which passes allow_overridden with a baseline). Remove touches owned
scope only; unscoped resources are recorded ignored-with-reason.
External references are honored as references, never created.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field

from .artifact import (
    ApplyPlan,
    ArtifactType,
    ConfigurationArtifact,
    Operation,
    Precondition,
    PreconditionKind,
    Provenance,
    SafetyFinding,
    SafetySeverity,
)
from .canonical import intent_hash
from .capability import Disposition, FieldCoverageEntry
from .compiler import validate_intent
from .errors import IntentValidationError, UnsupportedFeatureError, ValidationIssue
from .intent import IntentDocument, ReconciliationMode
from .ir import CoverageTracker, expected_field_paths
from .plugins.eos import EosPlugin
from .plugins.iosxe import IosXePlugin
from .plugins.junos import JunosPlugin
from .spi import PLUGIN_SPI_VERSION, PluginRegistry

ALLOWLIST = {"cisco-iosxe", "arista-eos", "juniper-junos"}


def default_registry() -> PluginRegistry:
    registry = PluginRegistry(allowlist=set(ALLOWLIST))
    registry.register(IosXePlugin())  # type: ignore[arg-type]
    registry.register(EosPlugin())  # type: ignore[arg-type]
    registry.register(JunosPlugin())  # type: ignore[arg-type]
    return registry


class RenderResult(BaseModel):
    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    plan: ApplyPlan
    coverage: list[FieldCoverageEntry] = Field(default_factory=list)
    # Mirrors plan/artifacts: caller consented to a behavior-affecting
    # ignored field, so this result does not realize the full intent.
    intent_not_fully_realized: bool = False

    @property
    def payload(self) -> str:
        return self.plan.artifacts[0].payload if self.plan.artifacts else ""


def _present_resources(doc: IntentDocument) -> dict[str, str]:
    """resource_id -> domain for every resource present in the document."""
    present: dict[str, str] = {}
    if doc.system:
        present["system"] = "system"
    for domain, items in (("interfaces", doc.interfaces),
                          ("vlans", doc.vlans), ("lags", doc.lags),
                          ("vrfs", doc.vrfs),
                          ("static_routes", doc.static_routes),
                          ("policies", doc.policies)):
        for item in items:
            present[f"{domain}.{item.id}"] = domain
    for domain in ("stp", "dhcp_snooping", "arp_inspection", "copp"):
        if getattr(doc, domain):
            present[domain] = domain
    return present


def _issue(code: str, path: str, message: str, fix: str = "") -> ValidationIssue:
    return ValidationIssue(code=code, path=path, message=message, fix_hint=fix)


def compile_intent(
    data: dict | str,
    operation: Operation | str = Operation.RENDER,
    registry: PluginRegistry | None = None,
    plugin_name: str = "cisco-iosxe",
    renderer_version_pin: str | None = None,
    base_config_hash: str | None = None,
    allow_ignored_fields: Iterable[str] = (),
    baseline: str | None = None,
    baseline_format: str = "auto",
    expected_base_config_hash: str | None = None,
    allow_overridden: bool = False,
) -> RenderResult:
    """Compile intent to a typed artifact + apply plan. Never executes.

    ``allow_ignored_fields`` is explicit per-field caller consent for
    behavior-affecting fields this platform cannot realize (coverage
    paths, e.g. ``"stp.priority_vlans"``). Default is no consent: such
    a field fails the compile loudly instead of being ignored-with-
    reason by default. Consented fields still produce a danger safety
    finding requiring acknowledgement and set
    ``intent_not_fully_realized=True`` on result, plan and artifact.
    Non-behavior-affecting ignores (envelope, role/management safety
    metadata, linkage) never need consent. Naming a field that is not
    behavior-affecting-ignored is itself an error (typo guard).
    """
    allowed_ignored = set(allow_ignored_fields)
    operation = Operation(operation)
    if operation is Operation.DIFF:
        from .diff import diff_intent
        return diff_intent(
            data, baseline, plugin_name=plugin_name, registry=registry,
            baseline_format=baseline_format,
            expected_base_config_hash=expected_base_config_hash,
            allow_ignored_fields=allow_ignored_fields,
            renderer_version_pin=renderer_version_pin)
    if operation is Operation.ROLLBACK_PLAN:
        from .diff import rollback_plan
        return rollback_plan(
            data, baseline, plugin_name=plugin_name, registry=registry,
            baseline_format=baseline_format,
            allow_ignored_fields=allow_ignored_fields,
            renderer_version_pin=renderer_version_pin)
    registry = registry or default_registry()
    plugin = registry.get(plugin_name)
    if renderer_version_pin and renderer_version_pin != plugin.version:
        raise UnsupportedFeatureError(
            f"renderer_version:{renderer_version_pin}",
            f"pinned renderer version not available; registered "
            f"{plugin.name} is {plugin.version}. Refusing to render with "
            "a different version silently")
    declaration = plugin.capability_declaration()  # type: ignore[attr-defined]

    result = validate_intent(
        data, capability=declaration,
        allow_deleted_modes=operation is Operation.REMOVE,
        allow_overridden_modes=allow_overridden)
    doc = result.document
    issues = list(result.errors)
    if not plugin.matches_target(doc.target):  # type: ignore[attr-defined]
        issues.append(_issue(
            "target_mismatch", "/target",
            f"plugin {plugin.name} renders {declaration.target.vendor}/"
            f"{declaration.target.os_family}, intent targets "
            f"{doc.target.vendor}/{doc.target.os_family}"))
    if doc.extensions:
        for key in sorted(doc.extensions):
            issues.append(_issue(
                "unsupported_feature", f"/extensions/{key}",
                f"vendor extension {key!r} is not implemented by "
                f"{plugin.name}; extensions are never silently ignored"))

    present = _present_resources(doc)
    owned = {r.resource_id: r for r in doc.scope.resources}
    if operation is Operation.RENDER:
        for resource_id, domain in sorted(present.items()):
            resource = owned.get(resource_id)
            if resource is None:
                issues.append(_issue(
                    "scope_missing", "/scope",
                    f"resource {resource_id} is present but not in managed "
                    "scope; rendering it would claim ownership implicitly",
                    "add it to scope.resources or remove it from intent"))
                continue
            if resource.mode is ReconciliationMode.DELETED or (
                    resource.mode is ReconciliationMode.OVERRIDDEN
                    and not allow_overridden):
                issues.append(_issue(
                    "unsupported_mode", "/scope",
                    f"mode {resource.mode.value} for {resource_id} is not "
                    "safe in plain render: overridden is authoritative "
                    "only inside diff with a baseline, deleted belongs "
                    "to the remove/diff operation. "
                    "It will not be silently downgraded"))
            elif resource.mode is not ReconciliationMode.OVERRIDDEN and \
                    resource.mode not in plugin.safe_modes(domain):  # type: ignore[attr-defined]
                issues.append(_issue(
                    "unsupported_mode", "/scope",
                    f"mode {resource.mode.value} for {resource_id} is not "
                    f"declared safe for {domain} on {plugin.name}"))
    else:  # REMOVE: owned scope only
        for resource_id, resource in sorted(owned.items()):
            if resource.mode is ReconciliationMode.OVERRIDDEN:
                issues.append(_issue(
                    "unsupported_mode", "/scope",
                    f"mode overridden for {resource_id} cannot be removed "
                    "without a baseline; use diff with a baseline"))
    if issues:
        raise IntentValidationError(issues)

    coverage = CoverageTracker(expected_field_paths(doc))
    for envelope in ("intent_version", "metadata", "target", "scope"):
        coverage.ignored(envelope, "envelope/ownership declaration; "
                                   "consumed by the compiler, no config line")
    for ref in doc.external_references:
        for path in expected_field_paths(doc):
            if path.startswith(f"external_references.{ref.kind}.{ref.id}."):
                coverage.ignored(
                    path, "external reference honored as reference only; "
                          "never created or owned by this intent")
    if operation is Operation.REMOVE:
        for resource_id in sorted(present):
            if resource_id not in owned:
                for path in expected_field_paths(doc):
                    if path == resource_id or path.startswith(resource_id + "."):
                        coverage.ignored(
                            path, "not in managed scope; remove touches "
                                  "owned scope only")

    program = plugin.build_ir(doc, operation, coverage)  # type: ignore[attr-defined]
    coverage_entries = coverage.finalize()
    behavior_ignored = [e for e in coverage_entries
                        if e.disposition is Disposition.IGNORED
                        and e.behavior_affecting]
    consent_issues = [
        _issue("ignored_field_not_consented",
               f"/{e.field_path.replace('.', '/')}",
               f"intent field {e.field_path} cannot be realized on "
               f"{plugin.name} and ignoring it changes device behavior: "
               f"{e.reason}. Refusing to ignore it by default",
               "change the intent/target, or consent explicitly with "
               f"allow_ignored_fields=[{e.field_path!r}]")
        for e in behavior_ignored if e.field_path not in allowed_ignored]
    consent_issues += [
        _issue("allow_ignored_fields_unknown", "/allow_ignored_fields",
               f"allow_ignored_fields names {path!r}, which is not a "
               "behavior-affecting ignored field in this compile; "
               "consent must name exact coverage field paths",
               "remove it, or fix the field path")
        for path in sorted(allowed_ignored
                           - {e.field_path for e in behavior_ignored})]
    if consent_issues:
        raise IntentValidationError(consent_issues)
    intent_not_fully_realized = bool(behavior_ignored)
    ignored_findings = [SafetyFinding(
        code="intent_field_ignored", severity=SafetySeverity.DANGER,
        resource_id=e.field_path,
        message=f"caller consented to ignoring behavior-affecting "
                f"intent field {e.field_path} on {plugin.name}: "
                f"{e.reason}. The artifact does not fully realize "
                "the intent",
        requires_acknowledgement=True) for e in behavior_ignored]
    safety_findings = list(result.safety_findings) + ignored_findings
    payload = plugin.serialize(program, operation)  # type: ignore[attr-defined]
    warnings = [w for op in program.ordered(
        reverse=operation is Operation.REMOVE) for w in op.warnings]
    warnings += [f"intent not fully realized: {e.field_path} ignored "
                 f"with caller consent ({e.reason})"
                 for e in behavior_ignored]

    provenance = Provenance(
        intent_hash=result.provenance.intent_hash,
        intent_version=result.provenance.intent_version,
        renderer_name=plugin.name, renderer_version=plugin.version,
        plugin_spi_version=PLUGIN_SPI_VERSION,
        capability_snapshot_hash=intent_hash(
            declaration.model_dump(mode="json", exclude_none=True)))
    verification = plugin.verification(doc, operation)  # type: ignore[attr-defined]
    preconditions: list[Precondition] = []
    if doc.target.version_range:
        preconditions.append(Precondition(
            kind=PreconditionKind.PLATFORM_VERSION,
            value=doc.target.version_range,
            description="executor must confirm device version matches"))
    if operation is Operation.REMOVE:
        preconditions.append(Precondition(
            kind=PreconditionKind.SNAPSHOT_REQUIRED,
            value="pre-change running-config snapshot",
            description="remove is not rollback; restoring previous state "
                        "needs this snapshot"))
    preconditions.append(Precondition(
        kind=PreconditionKind.BASE_CONFIG_HASH,
        value=base_config_hash or expected_base_config_hash or "unsupplied",
        description="executor must capture current config hash and refuse "
                    "to apply if it changed since render"
                    if not base_config_hash else
                    "executor must recheck device config hash before apply"))
    artifact = ConfigurationArtifact(
        artifact_type=ArtifactType(getattr(plugin, 'artifact_type_value', 'cli_text')), operation=operation,
        target=doc.target, payload=payload,
        target_scope=sorted(owned),
        prerequisites=[p.description or p.value for p in preconditions],
        commit_contract=plugin.commit_contract(),  # type: ignore[attr-defined]
        verification=verification, warnings=warnings,
        intent_not_fully_realized=intent_not_fully_realized,
        safety_findings=safety_findings, provenance=provenance)
    plan = ApplyPlan(
        operation=operation, target=doc.target, artifacts=[artifact],
        intent_not_fully_realized=intent_not_fully_realized,
        preconditions=preconditions, safety_findings=safety_findings,
        verification=verification, provenance=provenance)
    return RenderResult(plan=plan, coverage=coverage_entries,
                        intent_not_fully_realized=intent_not_fully_realized)
