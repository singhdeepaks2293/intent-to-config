"""Compiler pipeline skeleton, stages 01-04 (Plan v2 section 1).

M0 stops at capability resolution: no IR, no serializer, no vendor renderer
yet (M1, gated on M0 exit review). Input is size-bounded and YAML is
safe-loaded only.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .artifact import Provenance, SafetyFinding
from .canonical import intent_hash
from .capability import CapabilityDeclaration, SupportState
from .errors import IntentValidationError, Severity, ValidationIssue
from .intent import (
    INTENT_SCHEMA_VERSION,
    Interface,
    IntentDocument,
    Lag,
    ReconciliationMode,
    StaticRoute,
    Vlan,
    Vrf,
)
from .safety import analyze_safety
from .secrets import scan_for_plaintext_secrets

DEFAULT_MAX_INPUT_BYTES = 1_000_000


class ValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    document: IntentDocument
    issues: list[ValidationIssue] = Field(default_factory=list)
    safety_findings: list[SafetyFinding] = Field(default_factory=list)
    provenance: Provenance

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity is Severity.ERROR]

    @property
    def ok(self) -> bool:
        return not self.errors


def parse_raw(data: dict | str, max_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> dict:
    """Stage 01-02 input handling: bounded size, safe YAML / JSON only."""
    if isinstance(data, dict):
        return data
    if len(data.encode("utf-8")) > max_bytes:
        raise IntentValidationError([ValidationIssue(
            code="input_too_large", path="/",
            message=f"intent input exceeds {max_bytes} bytes",
            fix_hint="split the intent or raise the configured limit")])
    try:
        parsed = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise IntentValidationError([ValidationIssue(
            code="parse_error", path="/", message=str(exc))]) from exc
    if not isinstance(parsed, dict):
        raise IntentValidationError([ValidationIssue(
            code="parse_error", path="/",
            message="intent document must be a mapping")])
    return parsed


def _issue(code: str, path: str, message: str, fix: str = "",
           severity: Severity = Severity.ERROR) -> ValidationIssue:
    return ValidationIssue(code=code, path=path, message=message,
                           fix_hint=fix, severity=severity)


def validate_semantics(doc: IntentDocument) -> list[ValidationIssue]:
    """Stage 03: duplicates, undefined references, overlaps, scope sanity."""
    issues: list[ValidationIssue] = []

    def duplicates(name: str, ids: list[Any]) -> None:
        seen: set[Any] = set()
        for idx, value in enumerate(ids):
            if value in seen:
                issues.append(_issue(
                    "duplicate_id", f"/{name}/{idx}",
                    f"duplicate {name} id {value!r}",
                    "ids must be unique within a domain"))
            seen.add(value)

    duplicates("interfaces", [i.id for i in doc.interfaces])
    duplicates("vlans", [v.id for v in doc.vlans])
    duplicates("lags", [lag.id for lag in doc.lags])
    duplicates("vrfs", [v.id for v in doc.vrfs])
    duplicates("static_routes", [r.id for r in doc.static_routes])
    duplicates("policies", [p.id for p in doc.policies])

    iface_ids = {i.id for i in doc.interfaces}
    vlan_ids = {v.id for v in doc.vlans}
    lag_ids = {lag.id for lag in doc.lags}
    vrf_ids = {v.id for v in doc.vrfs}
    external = {(r.kind, r.id) for r in doc.external_references}

    def defined(kind: str, value: str, known: set) -> bool:
        return value in known or (kind, value) in external

    for idx, iface in enumerate(doc.interfaces):
        base = f"/interfaces/{idx}"
        if iface.parent_id and iface.parent_id not in iface_ids:
            issues.append(_issue("undefined_reference", f"{base}/parent_id",
                                 f"parent interface {iface.parent_id!r} not defined"))
        if iface.vrf_id and not defined("vrf", iface.vrf_id, vrf_ids):
            issues.append(_issue("undefined_reference", f"{base}/vrf_id",
                                 f"VRF {iface.vrf_id!r} not defined or declared external"))
        if iface.lag_id and iface.lag_id not in lag_ids:
            issues.append(_issue("undefined_reference", f"{base}/lag_id",
                                 f"LAG {iface.lag_id!r} not defined"))
        for vlan in ([iface.access_vlan] if iface.access_vlan else []) + iface.allowed_vlans:
            if vlan not in vlan_ids and ("vlan", str(vlan)) not in external:
                issues.append(_issue(
                    "undefined_reference", base,
                    f"VLAN {vlan} used by interface {iface.id} is not defined "
                    "or declared external"))

    for idx, lag in enumerate(doc.lags):
        for member in lag.member_interface_ids:
            if member not in iface_ids:
                issues.append(_issue(
                    "undefined_reference", f"/lags/{idx}/member_interface_ids",
                    f"LAG member interface {member!r} not defined"))

    for idx, vlan in enumerate(doc.vlans):
        if vlan.svi_interface_id and vlan.svi_interface_id not in iface_ids:
            issues.append(_issue(
                "undefined_reference", f"/vlans/{idx}/svi_interface_id",
                f"SVI interface {vlan.svi_interface_id!r} not defined"))

    for idx, route in enumerate(doc.static_routes):
        if route.interface_id and route.interface_id not in iface_ids:
            issues.append(_issue(
                "undefined_reference", f"/static_routes/{idx}/interface_id",
                f"route egress interface {route.interface_id!r} not defined"))
        if route.vrf_id and not defined("vrf", route.vrf_id, vrf_ids):
            issues.append(_issue(
                "undefined_reference", f"/static_routes/{idx}/vrf_id",
                f"VRF {route.vrf_id!r} not defined or declared external"))

    # Overlapping interface prefixes within the same VRF.
    networks: list[tuple[str, str | None, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for iface in doc.interfaces:
        for addr in iface.ipv4_addresses + iface.ipv6_addresses:
            networks.append((iface.id, iface.vrf_id,
                             ipaddress.ip_interface(addr).network))
    for a in range(len(networks)):
        for b in range(a + 1, len(networks)):
            id_a, vrf_a, net_a = networks[a]
            id_b, vrf_b, net_b = networks[b]
            if vrf_a == vrf_b and net_a.version == net_b.version and net_a.overlaps(net_b):
                issues.append(_issue(
                    "overlapping_prefix", "/interfaces",
                    f"prefixes {net_a} ({id_a}) and {net_b} ({id_b}) overlap "
                    f"in VRF {vrf_a or 'default'}"))

    # L2 security bundle references must resolve (defined or external).
    def check_vlan_refs(path: str, vlans: list[int], owner: str) -> None:
        for vlan in vlans:
            if vlan not in vlan_ids and ("vlan", str(vlan)) not in external:
                issues.append(_issue(
                    "undefined_reference", path,
                    f"VLAN {vlan} used by {owner} is not defined "
                    "or declared external"))

    def check_trusted(path: str, ids: list[str], owner: str) -> None:
        for iface_id in ids:
            if iface_id not in iface_ids:
                issues.append(_issue(
                    "undefined_reference", path,
                    f"trusted interface {iface_id!r} used by {owner} "
                    "is not defined"))

    if doc.stp:
        check_vlan_refs("/stp/priority_vlans", doc.stp.priority_vlans, "stp")
        if doc.stp.priority is not None and not doc.stp.priority_vlans:
            issues.append(_issue(
                "missing_field", "/stp/priority_vlans",
                "stp priority needs priority_vlans naming where it applies",
                "list the VLANs this bridge priority applies to"))
    if doc.dhcp_snooping:
        check_vlan_refs("/dhcp_snooping/vlans", doc.dhcp_snooping.vlans,
                        "dhcp_snooping")
        check_trusted("/dhcp_snooping/trusted_interface_ids",
                      doc.dhcp_snooping.trusted_interface_ids, "dhcp_snooping")
    if doc.arp_inspection:
        check_vlan_refs("/arp_inspection/vlans", doc.arp_inspection.vlans,
                        "arp_inspection")
        check_trusted("/arp_inspection/trusted_interface_ids",
                      doc.arp_inspection.trusted_interface_ids, "arp_inspection")

    # LAG membership must agree both ways.
    for lag in doc.lags:
        for iface in doc.interfaces:
            if iface.id in lag.member_interface_ids and iface.lag_id != lag.id:
                issues.append(_issue(
                    "lag_membership_mismatch", "/lags",
                    f"interface {iface.id} is listed in LAG {lag.id} but "
                    f"its lag_id is {iface.lag_id!r}"))
            if iface.lag_id == lag.id and iface.id not in lag.member_interface_ids:
                issues.append(_issue(
                    "lag_membership_mismatch", "/interfaces",
                    f"interface {iface.id} claims LAG {lag.id} but is not "
                    "in its member_interface_ids"))

    # Scope must name known resources; external refs must not also be owned.
    known_resources = (
        {f"interfaces.{i.id}" for i in doc.interfaces}
        | {f"vlans.{v.id}" for v in doc.vlans}
        | {f"lags.{lag.id}" for lag in doc.lags}
        | {f"vrfs.{v.id}" for v in doc.vrfs}
        | {f"static_routes.{r.id}" for r in doc.static_routes}
        | {f"policies.{p.id}" for p in doc.policies}
        | ({"system"} if doc.system else set())
        | ({"stp"} if doc.stp else set())
        | ({"dhcp_snooping"} if doc.dhcp_snooping else set())
        | ({"arp_inspection"} if doc.arp_inspection else set())
        | ({"copp"} if doc.copp else set()))
    owned = set()
    domain_models = {"interfaces": Interface, "vlans": Vlan, "lags": Lag,
                     "vrfs": Vrf, "static_routes": StaticRoute}
    for idx, resource in enumerate(doc.scope.resources):
        owned.add(resource.resource_id)
        if resource.resource_id not in known_resources:
            issues.append(_issue(
                "scope_unknown_resource", f"/scope/resources/{idx}/resource_id",
                f"managed scope names unknown resource {resource.resource_id!r}",
                "scope ids look like interfaces.<id>, vlans.<id>, system"))
            continue
        domain = resource.resource_id.split(".")[0]
        model = domain_models.get(domain)
        if model is not None:
            known_fields = set(model.model_fields)
            for field in sorted(resource.declared_fields() - known_fields):
                issues.append(_issue(
                    "scope_unknown_field", f"/scope/resources/{idx}",
                    f"managed scope for {resource.resource_id} names "
                    f"unknown field {field!r}",
                    f"known {domain} fields: {sorted(known_fields)}"))
        # Destructive whole-interface reset (ADR 0002): replaced/deleted on
        # an interface resets the WHOLE interface on IOS-XE. When scope is
        # field-partial that destroys configuration outside the declared
        # scope, so refuse loudly; never downgrade the mode quietly.
        if domain == "interfaces" and resource.mode in (
                ReconciliationMode.REPLACED, ReconciliationMode.DELETED):
            whole = set(Interface.model_fields) - {"id"}
            if resource.is_field_partial(whole):
                issues.append(_issue(
                    f"{resource.mode.value}_field_partial_scope",
                    f"/scope/resources/{idx}",
                    f"mode {resource.mode.value} for "
                    f"{resource.resource_id} resets the whole interface, "
                    f"but managed scope is field-partial "
                    f"(declared fields: {sorted(resource.declared_fields())}); "
                    "that would destroy configuration outside the "
                    "declared scope",
                    "use merged for field-partial ownership, or declare "
                    "whole-resource ownership (omit fields/field_semantics, "
                    "or list every configurable field in fields)"))
    for idx, ref in enumerate(doc.external_references):
        candidates = {f"{ref.kind}s.{ref.id}", f"{ref.kind}.{ref.id}"}
        if candidates & owned:
            issues.append(_issue(
                "external_reference_owned", f"/external_references/{idx}/id",
                f"{ref.kind} {ref.id!r} is both external and in managed scope",
                "a resource is either owned or external, never both"))
    return issues


def _domains_present(doc: IntentDocument) -> list[str]:
    domains = []
    if doc.system:
        domains.append("system")
    if doc.interfaces:
        domains.append("interfaces")
    if doc.vlans:
        domains.append("vlans")
    if doc.lags:
        domains.append("lags")
    if doc.vrfs:
        domains.append("vrfs")
    if doc.static_routes:
        domains.append("static_routes")
    if doc.stp:
        domains.append("stp")
    if doc.dhcp_snooping:
        domains.append("dhcp_snooping")
    if doc.arp_inspection:
        domains.append("arp_inspection")
    if doc.copp:
        domains.append("copp")
    domains.extend(f"policies.{p.kind}" for p in doc.policies)
    return domains


def resolve_capabilities(
    doc: IntentDocument, declaration: CapabilityDeclaration | None,
    allow_deleted_modes: bool = False,
    allow_overridden_modes: bool = False,
) -> list[ValidationIssue]:
    """Stage 04 stub: loud error on unsupported domain/mode, warn on partial."""
    if declaration is None:
        return [_issue(
            "capability_unknown", "/target",
            "no capability declaration supplied; support cannot be established",
            "pass the target renderer's capability declaration",
            severity=Severity.WARNING)]
    issues: list[ValidationIssue] = []
    for domain in _domains_present(doc):
        state = declaration.state_for(domain)
        if state is SupportState.UNSUPPORTED:
            issues.append(_issue(
                "unsupported_feature", "/target",
                f"domain {domain} is unsupported on "
                f"{declaration.target.vendor}/{declaration.target.os_family}",
                "remove the domain or choose a supporting target; "
                "it will not be silently dropped"))
        elif state is SupportState.PARTIAL:
            issues.append(_issue(
                "partial_support", "/target",
                f"domain {domain} has partial support on this target",
                severity=Severity.WARNING))
    for resource in doc.scope.resources:
        domain = resource.resource_id.split(".")[0]
        allowed = declaration.safe_modes.get(domain)
        if allow_deleted_modes and resource.mode.value == "deleted":
            continue  # deleted is the remove operation's mode, checked there
        if allow_overridden_modes and resource.mode.value == "overridden":
            continue  # authoritative only inside diff with a baseline
        if allowed is not None and resource.mode not in allowed:
            issues.append(_issue(
                "unsupported_mode", "/scope",
                f"mode {resource.mode.value} for {resource.resource_id} is "
                f"not safe on this target (safe: {[m.value for m in allowed]})",
                "change the mode; it will not be silently downgraded"))
    return issues


def validate_intent(
    data: dict | str,
    capability: CapabilityDeclaration | None = None,
    max_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    allow_deleted_modes: bool = False,
    allow_overridden_modes: bool = False,
) -> ValidationResult:
    """Stages 01-04 + safety analysis. Raises IntentValidationError on
    parse/schema/plaintext-secret failures; semantic and capability errors
    are returned in the result for the caller to inspect."""
    raw = parse_raw(data, max_bytes=max_bytes)
    secret_issues = scan_for_plaintext_secrets(raw)
    if secret_issues:
        raise IntentValidationError(secret_issues)
    try:
        doc = IntentDocument.model_validate(raw)
    except ValidationError as exc:
        raise IntentValidationError([
            _issue("schema_error",
                   "/" + "/".join(str(p) for p in err["loc"]),
                   err["msg"])
            for err in exc.errors()
        ]) from exc
    issues = validate_semantics(doc) + resolve_capabilities(
        doc, capability, allow_deleted_modes=allow_deleted_modes,
        allow_overridden_modes=allow_overridden_modes)
    dumped = doc.model_dump(mode="json", exclude_none=True)
    return ValidationResult(
        document=doc,
        issues=issues,
        safety_findings=analyze_safety(doc),
        provenance=Provenance(
            intent_hash=intent_hash(dumped),
            intent_version=INTENT_SCHEMA_VERSION),
    )


def export_intent_schema(path: str) -> dict:
    """Golden JSON Schema snapshot (draft 2020-12) for the intent contract."""
    schema = IntentDocument.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "IntentDocument"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(schema, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return schema
