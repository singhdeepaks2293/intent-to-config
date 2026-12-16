"""Cisco IOS-XE renderer plugin (M1, P1 domains only).

Support state is ``generated`` at best: output is golden-tested, never
device-verified (that is M5). Serializer uses pure structured builders,
not Jinja2: the IR already carries typed, defaults-resolved operations,
so a builder function per operation kind is exactly as dumb as a template
while staying typed, unit-testable, and free of template-injection
surface and an extra dependency. Templates may return for vendors whose
serializers are mostly text shaping; the IR contract does not change.

Secrets are emitted as ``{{secret-ref:<ref>}}`` placeholders. The compiler
never resolves them; the executor substitutes at apply time.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable

from ..artifact import (
    Atomicity,
    CommitContract,
    CommitModel,
    ConfirmOwner,
    Operation as ArtifactOperation,
    PostCondition,
    VerificationContract,
)
from ..capability import CapabilityDeclaration, FeatureCapability, SupportState
from ..errors import IntentValidationError, UnsupportedFeatureError, ValidationIssue
from ..intent import (
    FieldSemantics,
    IntentDocument,
    Interface,
    InterfaceMode,
    InterfaceType,
    ReconciliationMode,
    SecretFormat,
    SecretReference,
    TargetProfile,
)
from ..ir import CoverageTracker, IrProgram, Operation, OrderGroup
from ..spi import PLUGIN_SPI_VERSION

PLUGIN_NAME = "cisco-iosxe"
PLUGIN_VERSION = "0.1.0"

_SAFE_MODES = [ReconciliationMode.MERGED, ReconciliationMode.REPLACED]
_DOMAINS = ["system", "interfaces", "vlans", "lags", "vrfs", "static_routes",
            "stp", "dhcp_snooping", "arp_inspection", "copp"]


def _feature(name: str, state: SupportState = SupportState.GENERATED,
             **kw: Any) -> FeatureCapability:
    return FeatureCapability(feature=name, state=state, **kw)


class IosXePlugin:
    name = PLUGIN_NAME
    version = PLUGIN_VERSION
    spi_version = PLUGIN_SPI_VERSION
    target = TargetProfile(vendor="cisco", os_family="ios-xe")

    # -- SPI surface ---------------------------------------------------------
    def capability_declaration(self) -> CapabilityDeclaration:
        return CapabilityDeclaration(
            target=self.target,
            features=[
                _feature("system"),
                _feature("system.aaa", SupportState.PARTIAL,
                         notes="skeleton: new-model + login/exec methods only"),
                _feature("system.snmp",
                         non_diffable_fields=["system.snmp_community_ref"]),
                _feature("interfaces", notes="persona=router: ip routing "
                         "and no switchport are platform defaults not "
                         "shown in running-config, so not emitted; "
                         "switch/unset persona emits both"),
                _feature("interfaces.trunk"),
                _feature("interfaces.storm_control"),
                _feature("vlans"),
                _feature("lags"),
                _feature("vrfs"),
                _feature("static_routes"),
                _feature("stp"),
                _feature("dhcp_snooping"),
                _feature("arp_inspection"),
                _feature("copp", SupportState.PARTIAL,
                         notes="attach externally-defined policy-map only"),
                _feature("operation.remove", SupportState.PARTIAL,
                         notes="owned vlans/interfaces/lags/vrfs/"
                               "static_routes plus system/stp/"
                               "dhcp_snooping/arp_inspection/copp globals; "
                               "physical ports defaulted+shutdown, not "
                               "deleted; policies unsupported"),
                _feature("operation.diff", SupportState.PARTIAL,
                         notes="baseline diff over generated subset; "
                               "unparseable/incomplete/unsupported "
                               "baseline is UNKNOWN, never empty; secret "
                               "lines non-diffable"),
                _feature("operation.rollback_plan", SupportState.PARTIAL,
                         notes="generated inverse (not rollback) + "
                               "baseline restoration only with baseline "
                               "+ platform-native guidance "
                               "unverified_until_m5"),
                *[_feature(f"policies.{kind}", SupportState.UNSUPPORTED,
                           notes="policy depth is P2/P3")
                  for kind in ("l3l4_filter", "security_policy",
                               "nat_policy", "routing_policy")],
            ],
            safe_modes={d: list(_SAFE_MODES) for d in _DOMAINS},
        )

    def safe_modes(self, domain: str) -> list[ReconciliationMode]:
        return list(_SAFE_MODES) if domain in _DOMAINS else []

    def matches_target(self, target: TargetProfile) -> bool:
        return (target.vendor.lower() == "cisco"
                and target.os_family.lower().replace("_", "-")
                in ("ios-xe", "iosxe"))

    def commit_contract(self) -> CommitContract:
        return CommitContract(
            model=CommitModel.IMMEDIATE, atomicity=Atomicity.NONE,
            confirm_owner=ConfirmOwner.NONE, abort_on_failure=True,
            lock_guidance="configure terminal lock (requires "
                          "'configuration mode exclusive' configured "
                          "first); unverified guidance until M5 device "
                          "verification")

    # -- helpers -------------------------------------------------------------
    @staticmethod
    def _issue(code: str, path: str, message: str, fix: str = "") -> ValidationIssue:
        return ValidationIssue(code=code, path=path, message=message,
                               fix_hint=fix)

    def _native_name(self, iface: Interface, issues: list[ValidationIssue]) -> str:
        if iface.native_name:
            return iface.native_name
        digits = re.search(r"(\d+)$", iface.id)
        if iface.type is InterfaceType.SVI and digits:
            return f"Vlan{digits.group(1)}"
        if iface.type is InterfaceType.LOOPBACK and digits:
            return f"Loopback{digits.group(1)}"
        if iface.type is InterfaceType.LAG and digits:
            return f"Port-channel{digits.group(1)}"
        issues.append(self._issue(
            "missing_native_name", f"/interfaces/{iface.id}/native_name",
            f"interface {iface.id} needs native_name on IOS-XE "
            "(canonical id cannot be mapped safely)",
            "set native_name, e.g. GigabitEthernet1/0/1"))
        return iface.id

    @staticmethod
    def _secret_placeholder(ref: SecretReference, path: str,
                            issues: list[ValidationIssue]) -> str:
        if ref.required_format is SecretFormat.JUNOS_DOLLAR_9:
            issues.append(ValidationIssue(
                code="unsupported_secret_format", path=path,
                message="junos_dollar_9 secret format cannot be used on IOS-XE",
                fix_hint="use plaintext_at_apply or ios_type_9"))
        return "{{secret-ref:" + ref.ref + "}}"

    @staticmethod
    def _vrf_name(doc: IntentDocument, vrf_id: str) -> str:
        for vrf in doc.vrfs:
            if vrf.id == vrf_id:
                return vrf.name
        for ref in doc.external_references:
            if ref.kind == "vrf" and ref.id == vrf_id:
                return ref.native_name or ref.id  # reference, never create
        return vrf_id

    # -- IR lowering: render --------------------------------------------------
    def build_ir(self, doc: IntentDocument, operation: ArtifactOperation,
                 coverage: CoverageTracker) -> IrProgram:
        if operation is ArtifactOperation.REMOVE:
            return self._build_remove_ir(doc, coverage)
        if operation is not ArtifactOperation.RENDER:
            raise UnsupportedFeatureError(
                f"operation.{operation.value}",
                "diff/rollback_plan land in M3; not approximated here")
        return self._build_render_ir(doc, coverage)

    def _build_render_ir(self, doc: IntentDocument,
                         cov: CoverageTracker) -> IrProgram:
        issues: list[ValidationIssue] = []
        program = IrProgram()
        modes = {r.resource_id: r.mode for r in doc.scope.resources}
        semantics = {r.resource_id: r.field_semantics
                     for r in doc.scope.resources}
        trusted_dhcp = set(doc.dhcp_snooping.trusted_interface_ids
                           if doc.dhcp_snooping and doc.dhcp_snooping.enabled
                           else [])
        trusted_dai = set(doc.arp_inspection.trusted_interface_ids
                          if doc.arp_inspection and doc.arp_inspection.enabled
                          else [])

        # VRF definitions first: interfaces bind to them later.
        for vrf in sorted(doc.vrfs, key=lambda v: v.id):
            base = f"vrfs.{vrf.id}"
            cov.rendered(f"{base}.id", f"{base}.name")
            if vrf.route_distinguisher:
                cov.rendered(f"{base}.route_distinguisher")
            if vrf.description:
                cov.rendered(f"{base}.description")
            warnings = ()
            if vrf.route_distinguisher:
                warnings = ("changing a route-distinguisher can delete "
                            "existing routes in the VRF",)
            program.add(Operation(
                kind="vrf.definition", resource_id=base, domain="vrfs",
                order_group=OrderGroup.VRF,
                params={"name": vrf.name, "rd": vrf.route_distinguisher,
                        "description": vrf.description},
                warnings=warnings))

        for vlan in sorted(doc.vlans, key=lambda v: v.id):
            base = f"vlans.{vlan.id}"
            cov.rendered(f"{base}.id")
            if vlan.name:
                cov.rendered(f"{base}.name")
            if vlan.svi_interface_id:
                cov.ignored(f"{base}.svi_interface_id",
                            "linkage metadata; the SVI interface renders "
                            "itself in the SVI order group")
            program.add(Operation(
                kind="vlan.create", resource_id=base, domain="vlans",
                order_group=OrderGroup.VLAN,
                params={"id": vlan.id, "name": vlan.name}))

        # L2 security bundle globals, before interfaces that trust them.
        if doc.stp:
            self._stp_ir(doc, cov, issues, program)
        if doc.dhcp_snooping:
            d = doc.dhcp_snooping
            cov.rendered("dhcp_snooping.enabled")
            if d.vlans:
                cov.rendered("dhcp_snooping.vlans")
            if d.trusted_interface_ids:
                cov.rendered("dhcp_snooping.trusted_interface_ids")
            program.add(Operation(
                kind="dhcp_snooping.global", resource_id="dhcp_snooping",
                domain="dhcp_snooping",
                order_group=OrderGroup.L2_SECURITY_GLOBAL,
                params={"enabled": d.enabled, "vlans": d.vlans}))
        if doc.arp_inspection:
            a = doc.arp_inspection
            cov.rendered("arp_inspection.enabled")
            if a.vlans:
                cov.rendered("arp_inspection.vlans")
            if a.trusted_interface_ids:
                cov.rendered("arp_inspection.trusted_interface_ids")
            if a.validate_checks:
                cov.rendered("arp_inspection.validate_checks")
            program.add(Operation(
                kind="arp_inspection.global", resource_id="arp_inspection",
                domain="arp_inspection",
                order_group=OrderGroup.L2_SECURITY_GLOBAL,
                params={"enabled": a.enabled, "vlans": a.vlans,
                        "validate": [v.value for v in a.validate_checks]}))

        lag_native: dict[str, str] = {}
        for lag in sorted(doc.lags, key=lambda x: x.id):
            base = f"lags.{lag.id}"
            native = lag.native_name
            if not native:
                digits = re.search(r"(\d+)$", lag.id)
                native = f"Port-channel{digits.group(1)}" if digits else None
            if not native:
                issues.append(self._issue(
                    "missing_native_name", f"/lags/{lag.id}/native_name",
                    f"LAG {lag.id} needs native_name (Port-channel<N>)"))
                native = lag.id
            lag_native[lag.id] = native
            cov.rendered(f"{base}.id", f"{base}.member_interface_ids",
                         f"{base}.lacp_mode")
            if lag.native_name:
                cov.rendered(f"{base}.native_name")
            # Port-channel interface itself is configured by an interfaces.*
            # resource of type lag if present; otherwise create it bare so
            # members can join. Member channel-group lines render with the
            # member interfaces.
            if not any(i.type is InterfaceType.LAG and i.native_name == native
                       for i in doc.interfaces):
                program.add(Operation(
                    kind="lag.port_channel", resource_id=base, domain="lags",
                    order_group=OrderGroup.LAG, params={"native_name": native}))

        needs_ip_routing = False
        needs_ipv6_routing = False
        for iface in sorted(doc.interfaces, key=lambda i: i.id):
            op = self._interface_ir(doc, iface, modes, semantics,
                                    trusted_dhcp, trusted_dai, lag_native,
                                    cov, issues)
            program.add(op)
            if iface.ipv6_addresses:
                needs_ipv6_routing = True
            if iface.type in (InterfaceType.SVI, InterfaceType.LOOPBACK) or \
                    iface.mode is InterfaceMode.ROUTED:
                needs_ip_routing = True
        if doc.static_routes:
            needs_ip_routing = True
        # Persona default-line equivalence (M5a finding): on a router
        # persona, IPv4 routing is the platform default and
        # `ip routing` is accepted but NOT shown in running-config;
        # emitting it makes managed diff perpetually non-empty
        # against a converged read-back. On switch persona (default,
        # persona unset) absence means routing disabled, so the line
        # is required and still emitted. This is renderer-side
        # persona semantics, not diff ignoring lines: diff compares
        # exactly what the persona render declares. IPv6
        # unicast-routing is not a router default; still emitted.
        if (doc.target.persona or "").lower() == "router":
            needs_ip_routing = False
        if needs_ip_routing or needs_ipv6_routing:
            program.add(Operation(
                kind="routing.global", resource_id="routing",
                domain="static_routes", order_group=OrderGroup.ROUTING_GLOBAL,
                params={"ip_routing": needs_ip_routing,
                        "ipv6_routing": needs_ipv6_routing}))

        iface_native = {i.id: self._native_name(i, []) for i in doc.interfaces}
        for route in sorted(doc.static_routes, key=lambda r: r.id):
            base = f"static_routes.{route.id}"
            cov.rendered(f"{base}.id", f"{base}.prefix")
            if route.next_hop:
                cov.rendered(f"{base}.next_hop")
            if route.interface_id:
                cov.rendered(f"{base}.interface_id")
            if route.vrf_id:
                cov.rendered(f"{base}.vrf_id")
            if route.distance is not None:
                cov.rendered(f"{base}.distance")
            program.add(Operation(
                kind="static_route.create", resource_id=base,
                domain="static_routes", order_group=OrderGroup.STATIC_ROUTE,
                params={
                    "prefix": route.prefix, "next_hop": route.next_hop,
                    "egress": iface_native.get(route.interface_id or ""),
                    "vrf": self._vrf_name(doc, route.vrf_id)
                    if route.vrf_id else None,
                    "distance": route.distance}))

        if doc.system:
            self._system_ir(doc, cov, issues, program)
        if doc.copp:
            cov.rendered("copp.enabled")
            if doc.copp.policy_name:
                cov.rendered("copp.policy_name")
            if doc.copp.enabled and not doc.copp.policy_name:
                issues.append(self._issue(
                    "unsupported_feature", "/copp/policy_name",
                    "CoPP skeleton needs policy_name naming an externally "
                    "defined policy-map; class/policy authoring is not "
                    "modeled yet"))
            program.add(Operation(
                kind="copp.attach", resource_id="copp", domain="copp",
                order_group=OrderGroup.SYSTEM,
                params={"enabled": doc.copp.enabled,
                        "policy_name": doc.copp.policy_name}))

        if issues:
            raise IntentValidationError(issues)
        return program

    def _stp_ir(self, doc: IntentDocument, cov: CoverageTracker,
                issues: list[ValidationIssue], program: IrProgram) -> None:
        stp = doc.stp
        assert stp is not None
        cov.rendered("stp.enabled")
        for name in ("mode", "priority", "priority_vlans", "portfast_default",
                     "bpdu_guard_default", "bpdu_filter_default"):
            if getattr(stp, name) not in (None, []):
                cov.rendered(f"stp.{name}")
        if not stp.enabled:
            issues.append(self._issue(
                "unsupported_feature", "/stp/enabled",
                "disabling spanning-tree is not rendered by this plugin; "
                "it is a danger finding, not a config line"))
            return
        program.add(Operation(
            kind="stp.global", resource_id="stp", domain="stp",
            order_group=OrderGroup.L2_SECURITY_GLOBAL,
            params={"mode": stp.mode.value if stp.mode else None,
                    "priority": stp.priority,
                    "priority_vlans": stp.priority_vlans,
                    "portfast_default": stp.portfast_default,
                    "bpdu_guard_default": stp.bpdu_guard_default,
                    "bpdu_filter_default": stp.bpdu_filter_default}))

    def _system_ir(self, doc: IntentDocument, cov: CoverageTracker,
                   issues: list[ValidationIssue], program: IrProgram) -> None:
        system = doc.system
        assert system is not None
        params: dict[str, Any] = {
            "hostname": system.hostname, "domain_name": system.domain_name,
            "dns_servers": sorted(system.dns_servers),
            "ntp_servers": sorted(system.ntp_servers),
            "syslog_servers": sorted(system.syslog_servers),
            "snmp_community": None, "users": [], "aaa": None}
        for name in ("hostname", "domain_name", "dns_servers", "ntp_servers",
                     "syslog_servers"):
            if getattr(system, name):
                cov.rendered(f"system.{name}")
        if system.snmp_community_ref:
            cov.rendered("system.snmp_community_ref.ref",
                         "system.snmp_community_ref.required_format")
            params["snmp_community"] = self._secret_placeholder(
                system.snmp_community_ref,
                "/system/snmp_community_ref", issues)
        for user in sorted(system.users, key=lambda u: u.name):
            base = f"system.users.{user.name}"
            cov.rendered(f"{base}.name")
            if user.privilege is not None:
                cov.rendered(f"{base}.privilege")
            placeholder = None
            if user.secret_ref:
                cov.rendered(f"{base}.secret_ref.ref",
                             f"{base}.secret_ref.required_format")
                placeholder = self._secret_placeholder(
                    user.secret_ref, f"/system/users/{user.name}/secret_ref",
                    issues)
            else:
                issues.append(self._issue(
                    "missing_secret_ref", f"/system/users/{user.name}",
                    f"local user {user.name} has no secret_ref; IOS-XE "
                    "username without a secret is not rendered",
                    "add secret_ref pointing at the vault entry"))
            params["users"].append({"name": user.name,
                                    "privilege": user.privilege,
                                    "secret": placeholder})
        if system.aaa:
            cov.rendered("system.aaa.enabled",
                         "system.aaa.authentication_login",
                         "system.aaa.authorization_exec")
            params["aaa"] = {
                "enabled": system.aaa.enabled,
                "method": system.aaa.authentication_login.value,
                "authorization_exec": system.aaa.authorization_exec}
        program.add(Operation(
            kind="system.configure", resource_id="system", domain="system",
            order_group=OrderGroup.SYSTEM, params=params))

    def _interface_ir(self, doc: IntentDocument, iface: Interface,
                      modes: dict[str, ReconciliationMode],
                      semantics: dict[str, dict[str, FieldSemantics]],
                      trusted_dhcp: set[str], trusted_dai: set[str],
                      lag_native: dict[str, str], cov: CoverageTracker,
                      issues: list[ValidationIssue]) -> Operation:
        base = f"interfaces.{iface.id}"
        native = self._native_name(iface, issues)
        warnings: list[str] = []
        cov.rendered(f"{base}.id", f"{base}.type")
        if iface.native_name:
            cov.rendered(f"{base}.native_name")
        if iface.parent_id:
            cov.rendered(f"{base}.parent_id")
        if iface.management:
            cov.ignored(f"{base}.management",
                        "safety metadata for self-lockout analysis; "
                        "no IOS-XE config line")
        if iface.role is not None:
            cov.ignored(f"{base}.role",
                        "safety metadata for self-lockout analysis; "
                        "no IOS-XE config line")
        for name in ("description", "mode", "access_vlan", "allowed_vlans",
                     "native_vlan", "ipv4_addresses", "ipv6_addresses",
                     "vrf_id", "lag_id", "stp_portfast", "stp_root_guard",
                     "stp_bpdu_guard", "stp_bpdu_filter"):
            if getattr(iface, name) not in (None, []):
                cov.rendered(f"{base}.{name}")
        cov.rendered(f"{base}.enabled") if "enabled" in iface.model_fields_set \
            else None
        if iface.mtu:
            cov.rendered(f"{base}.mtu.value", f"{base}.mtu.kind")
        if iface.encapsulation:
            cov.rendered(f"{base}.encapsulation.vlan_id",
                         f"{base}.encapsulation.action")
            if iface.encapsulation.action.value != "none":
                issues.append(self._issue(
                    "unsupported_feature", f"/interfaces/{iface.id}/encapsulation",
                    f"encapsulation action {iface.encapsulation.action.value} "
                    "is not supported on IOS-XE P1 (only dot1q tagging)"))
        if iface.storm_control:
            for name in ("broadcast_level_percent", "multicast_level_percent",
                         "unicast_level_percent", "action"):
                if getattr(iface.storm_control, name) is not None and \
                        name in iface.storm_control.model_fields_set:
                    cov.rendered(f"{base}.storm_control.{name}")
            if iface.mode is InterfaceMode.ROUTED:
                issues.append(self._issue(
                    "unsupported_feature", f"/interfaces/{iface.id}/storm_control",
                    "storm-control is an L2 feature; interface is routed"))

        # Contradictory mode/field combinations fail loudly.
        if iface.mode is InterfaceMode.ACCESS and iface.allowed_vlans:
            issues.append(self._issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "access interface cannot declare allowed_vlans (trunk field)"))
        if iface.mode is InterfaceMode.TRUNK and iface.access_vlan:
            issues.append(self._issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "trunk interface cannot declare access_vlan"))
        if iface.mode is InterfaceMode.ROUTED and (
                iface.access_vlan or iface.allowed_vlans):
            issues.append(self._issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "routed interface cannot declare access/allowed VLANs"))
        if iface.type is InterfaceType.SVI and iface.mode in (
                InterfaceMode.ACCESS, InterfaceMode.TRUNK):
            issues.append(self._issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "SVI is routed; access/trunk mode does not apply"))

        # Trunk allowed-VLAN semantics: replace is the platform truth;
        # additive/merge-list render the explicit `add` form; delete-absent
        # needs a baseline (M3) and is refused, never approximated.
        allowed_semantics = semantics.get(base, {}).get("allowed_vlans")
        allowed_mode = "replace"
        if allowed_semantics in (FieldSemantics.ADDITIVE,
                                 FieldSemantics.MERGE_LIST):
            allowed_mode = "add"
        elif allowed_semantics is FieldSemantics.DELETE_ABSENT:
            issues.append(self._issue(
                "unsupported_feature", f"/interfaces/{iface.id}/allowed_vlans",
                "delete-absent reconciliation needs a baseline config "
                "(diff, M3); refusing to approximate"))
        if iface.mode is InterfaceMode.TRUNK and iface.allowed_vlans \
                and allowed_mode == "replace":
            warnings.append(
                f"{native}: switchport trunk allowed vlan replaces the "
                "whole list (not additive)")
        if iface.vrf_id and (iface.ipv4_addresses or iface.ipv6_addresses):
            warnings.append(
                f"{native}: vrf forwarding is emitted before addressing "
                "because binding flushes interface IPs on IOS-XE")
        if iface.stp_portfast and iface.mode is InterfaceMode.TRUNK:
            warnings.append(f"{native}: portfast on a trunk interface")
        replaced = modes.get(base) is ReconciliationMode.REPLACED
        if replaced:
            warnings.append(
                f"{native}: replaced mode emits 'default interface' first, "
                "wiping unmanaged configuration on this interface")

        channel_group = None
        if iface.lag_id:
            lag = next((x for x in doc.lags if x.id == iface.lag_id), None)
            native_lag = lag_native.get(iface.lag_id, "")
            number = re.search(r"(\d+)$", native_lag)
            channel_group = {
                "number": number.group(1) if number else iface.lag_id,
                "mode": lag.lacp_mode.value if lag else "active"}

        group = OrderGroup.SVI if iface.type is InterfaceType.SVI \
            else OrderGroup.LAG if iface.type is InterfaceType.LAG \
            else OrderGroup.INTERFACE
        return Operation(
            kind="interface.configure", resource_id=base, domain="interfaces",
            order_group=group,
            params={
                "native_name": native, "type": iface.type.value,
                "replaced": replaced, "description": iface.description,
                "mode": iface.mode.value if iface.mode else None,
                # Router persona: routed physical port is the default;
                # `no switchport` is not shown in running-config (see
                # routing.global persona note). Switch/unset persona
                # still emits it, where absence means switchport.
                "router_persona":
                    (doc.target.persona or "").lower() == "router",
                "access_vlan": iface.access_vlan,
                "allowed_vlans": iface.allowed_vlans,
                "allowed_mode": allowed_mode,
                "native_vlan": iface.native_vlan,
                "encapsulation_vlan": iface.encapsulation.vlan_id
                if iface.encapsulation else None,
                "mtu_value": iface.mtu.value if iface.mtu else None,
                "mtu_kind": iface.mtu.kind.value if iface.mtu else None,
                "vrf": self._vrf_name(doc, iface.vrf_id) if iface.vrf_id else None,
                "ipv4": sorted(iface.ipv4_addresses),
                "ipv6": sorted(iface.ipv6_addresses),
                "channel_group": channel_group,
                "storm_control": iface.storm_control.model_dump(mode="json")
                if iface.storm_control else None,
                "stp_portfast": iface.stp_portfast,
                "stp_root_guard": iface.stp_root_guard,
                "stp_bpdu_guard": iface.stp_bpdu_guard,
                "stp_bpdu_filter": iface.stp_bpdu_filter,
                "dhcp_snooping_trust": iface.id in trusted_dhcp,
                "arp_inspection_trust": iface.id in trusted_dai,
                "enabled": iface.enabled,
            },
            warnings=tuple(warnings))

    # -- IR lowering: remove (owned scope only) -------------------------------
    def _build_remove_ir(self, doc: IntentDocument,
                         cov: CoverageTracker) -> IrProgram:
        issues: list[ValidationIssue] = []
        program = IrProgram()
        owned = {r.resource_id for r in doc.scope.resources}
        iface_native = {i.id: self._native_name(i, issues)
                        for i in doc.interfaces}

        def mark_resource(base: str, model: Any) -> None:
            paths: list[str] = []
            from ..ir import _set_fields
            _set_fields(model, base, paths,
                        keyed={"users": "name"})
            cov.rendered(*paths)

        for route in doc.static_routes:
            base = f"static_routes.{route.id}"
            if base not in owned:
                continue
            mark_resource(base, route)
            program.add(Operation(
                kind="static_route.remove", resource_id=base,
                domain="static_routes", order_group=OrderGroup.STATIC_ROUTE,
                params={"prefix": route.prefix, "next_hop": route.next_hop,
                        "egress": iface_native.get(route.interface_id or ""),
                        "vrf": self._vrf_name(doc, route.vrf_id)
                        if route.vrf_id else None,
                        "distance": route.distance}))
        for iface in doc.interfaces:
            base = f"interfaces.{iface.id}"
            if base not in owned:
                continue
            mark_resource(base, iface)
            warnings = []
            if iface.type is InterfaceType.SVI:
                warnings.append(
                    f"removing {iface_native[iface.id]} deletes the SVI and "
                    "all configuration under it; it does not restore any "
                    "previous addressing (remove is not rollback)")
            if iface.lag_id:
                warnings.append(
                    f"{iface_native[iface.id]} is a member of LAG "
                    f"{iface.lag_id}; removal defaults the member interface")
            if iface.type in (InterfaceType.PHYSICAL,
                              InterfaceType.MANAGEMENT):
                warnings.append(
                    f"{iface_native[iface.id]} is physical: it cannot "
                    "be deleted, only defaulted and shut down; the "
                    "port itself remains")
            if iface.type is InterfaceType.LAG:
                warnings.append(
                    f"{iface_native[iface.id]} is a logical aggregate; "
                    "removing it is distinct from removing its member "
                    "interfaces, which remain physical ports")
            group = OrderGroup.SVI if iface.type is InterfaceType.SVI \
                else OrderGroup.INTERFACE
            program.add(Operation(
                kind="interface.remove", resource_id=base, domain="interfaces",
                order_group=group,
                params={"native_name": iface_native[iface.id],
                        "type": iface.type.value},
                warnings=tuple(warnings)))
        for lag in doc.lags:
            base = f"lags.{lag.id}"
            if base not in owned:
                continue
            mark_resource(base, lag)
            native = lag.native_name or (
                f"Port-channel{re.search(r'(\\d+)$', lag.id).group(1)}"
                if re.search(r"(\d+)$", lag.id) else lag.id)
            program.add(Operation(
                kind="lag.remove", resource_id=base, domain="lags",
                order_group=OrderGroup.LAG,
                params={"native_name": native,
                        "member_native": sorted(
                            iface_native[m] for m in lag.member_interface_ids
                            if m in iface_native)},
                warnings=(f"removing {native} orphans member interfaces "
                          f"{sorted(lag.member_interface_ids)} until they "
                          "are reconfigured",) if lag.member_interface_ids
                else ()))
        for vlan in doc.vlans:
            base = f"vlans.{vlan.id}"
            if base not in owned:
                continue
            mark_resource(base, vlan)
            users = sorted(i.id for i in doc.interfaces
                           if i.access_vlan == vlan.id
                           or vlan.id in i.allowed_vlans)
            warnings = (f"deleting VLAN {vlan.id} orphans interfaces: "
                        + ", ".join(users),) if users else ()
            program.add(Operation(
                kind="vlan.remove", resource_id=base, domain="vlans",
                order_group=OrderGroup.VLAN, params={"id": vlan.id},
                warnings=warnings))
        for vrf in doc.vrfs:
            base = f"vrfs.{vrf.id}"
            if base not in owned:
                continue
            mark_resource(base, vrf)
            users = sorted(i.id for i in doc.interfaces if i.vrf_id == vrf.id)
            warnings = (f"deleting VRF {vrf.name} affects interfaces: "
                        + ", ".join(users),) if users else ()
            program.add(Operation(
                kind="vrf.remove", resource_id=base, domain="vrfs",
                order_group=OrderGroup.VRF, params={"name": vrf.name},
                warnings=warnings))

        # Globals remove (M3 extension), owned scope only.
        if "system" in owned and doc.system:
            temp = IrProgram()
            self._system_ir(doc, cov, issues, temp)
            for op in temp.operations:
                program.add(Operation(
                    kind="system.remove", resource_id="system",
                    domain="system", order_group=OrderGroup.SYSTEM,
                    params=op.params,
                    warnings=("removing system services/AAA can cut "
                              "management access; snapshot first, "
                              "remove is not rollback",)))
        if "stp" in owned and doc.stp:
            temp = IrProgram()
            self._stp_ir(doc, cov, issues, temp)
            for op in temp.operations:
                program.add(Operation(
                    kind="stp.remove", resource_id="stp", domain="stp",
                    order_group=OrderGroup.L2_SECURITY_GLOBAL,
                    params=op.params,
                    warnings=("removing STP globals returns the device "
                              "to platform defaults, which this compiler "
                              "does not model; verify loop protection",)))
        if "dhcp_snooping" in owned and doc.dhcp_snooping:
            d = doc.dhcp_snooping
            cov.rendered("dhcp_snooping.enabled")
            if d.vlans:
                cov.rendered("dhcp_snooping.vlans")
            if d.trusted_interface_ids:
                cov.rendered("dhcp_snooping.trusted_interface_ids")
            program.add(Operation(
                kind="dhcp_snooping.remove", resource_id="dhcp_snooping",
                domain="dhcp_snooping",
                order_group=OrderGroup.L2_SECURITY_GLOBAL,
                params={"enabled": d.enabled, "vlans": d.vlans},
                warnings=("removing DHCP snooping drops rogue-DHCP "
                          "protection on owned VLANs",)))
        if "arp_inspection" in owned and doc.arp_inspection:
            a = doc.arp_inspection
            cov.rendered("arp_inspection.enabled")
            if a.vlans:
                cov.rendered("arp_inspection.vlans")
            if a.trusted_interface_ids:
                cov.rendered("arp_inspection.trusted_interface_ids")
            if a.validate_checks:
                cov.rendered("arp_inspection.validate_checks")
            program.add(Operation(
                kind="arp_inspection.remove", resource_id="arp_inspection",
                domain="arp_inspection",
                order_group=OrderGroup.L2_SECURITY_GLOBAL,
                params={"enabled": a.enabled, "vlans": a.vlans,
                        "validate": [v.value for v in a.validate_checks]},
                warnings=("removing Dynamic ARP Inspection drops ARP "
                          "spoofing protection on owned VLANs",)))
        if "copp" in owned and doc.copp:
            cov.rendered("copp.enabled")
            if doc.copp.policy_name:
                cov.rendered("copp.policy_name")
            program.add(Operation(
                kind="copp.remove", resource_id="copp", domain="copp",
                order_group=OrderGroup.SYSTEM,
                params={"enabled": doc.copp.enabled,
                        "policy_name": doc.copp.policy_name},
                warnings=("removing CoPP service-policy drops control-"
                          "plane protection; policy-map itself is "
                          "externally owned and not deleted",)))
        if issues:
            raise IntentValidationError(issues)
        return program

    # -- verification contract -------------------------------------------------
    def verification(self, doc: IntentDocument,
                     operation: ArtifactOperation) -> VerificationContract:
        shows: list[str] = []
        posts: list[PostCondition] = []
        if doc.vlans:
            shows.append("show vlan brief")
            for vlan in sorted(doc.vlans, key=lambda v: v.id):
                posts.append(PostCondition(
                    assertion=f"vlan[{vlan.id}].exists",
                    expected="false" if operation is ArtifactOperation.REMOVE
                    else "true"))
        if doc.interfaces:
            shows.append("show interfaces status")
            shows.append("show ip interface brief")
        if doc.lags:
            shows.append("show etherchannel summary")
        if doc.vrfs:
            shows.append("show vrf")
        if doc.static_routes:
            shows.append("show ip route static")
        if doc.stp:
            shows.append("show spanning-tree summary")
        if doc.dhcp_snooping:
            shows.append("show ip dhcp snooping")
        if doc.arp_inspection:
            shows.append("show ip arp inspection")
        if doc.system and doc.system.hostname:
            posts.append(PostCondition(
                assertion="system.hostname", expected=doc.system.hostname))
        return VerificationContract(show_commands=shows, post_conditions=posts)

    # -- serializer: dumb builders, one per operation kind ---------------------
    def serialize(self, program: IrProgram,
                  operation: ArtifactOperation) -> str:
        lines: list[str] = []
        for op in program.ordered(reverse=operation is ArtifactOperation.REMOVE):
            builder = _BUILDERS.get(op.kind)
            if builder is None:
                raise UnsupportedFeatureError(
                    f"ir.{op.kind}", "no IOS-XE serializer for this operation")
            lines.extend(builder(op.params))
            lines.append("!")
        return "\n".join(lines) + ("\n" if lines else "")


def _vlan_list(vlans: list[int]) -> str:
    """Compress consecutive VLAN ids into ranges: [10,11,12,20] -> 10-12,20."""
    parts: list[str] = []
    start = prev = None
    for vlan in sorted(set(vlans)):
        if start is None:
            start = prev = vlan
        elif vlan == prev + 1:  # type: ignore[operator]
            prev = vlan
        else:
            parts.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = vlan
    if start is not None:
        parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def _block(header: str, children: list[str]) -> list[str]:
    return [header] + [f" {line}" for line in children]


def _b_vrf(p: dict) -> list[str]:
    children = []
    if p["description"]:
        children.append(f"description {p['description']}")
    if p["rd"]:
        children.append(f"rd {p['rd']}")
    children += ["address-family ipv4", "exit-address-family"]
    return _block(f"vrf definition {p['name']}", children)


def _b_vlan(p: dict) -> list[str]:
    return _block(f"vlan {p['id']}",
                  [f"name {p['name']}"] if p["name"] else [])


def _b_stp(p: dict) -> list[str]:
    lines = []
    if p["mode"]:
        lines.append(f"spanning-tree mode {p['mode'].replace('_', '-')}")
    if p["priority"] is not None:
        lines.append(f"spanning-tree vlan {_vlan_list(p['priority_vlans'])} "
                     f"priority {p['priority']}")
    if p["portfast_default"] is not None:
        lines.append("spanning-tree portfast default"
                     if p["portfast_default"]
                     else "no spanning-tree portfast default")
    if p["bpdu_guard_default"] is not None:
        lines.append("spanning-tree portfast bpduguard default"
                     if p["bpdu_guard_default"]
                     else "no spanning-tree portfast bpduguard default")
    if p["bpdu_filter_default"] is not None:
        lines.append("spanning-tree portfast bpdufilter default"
                     if p["bpdu_filter_default"]
                     else "no spanning-tree portfast bpdufilter default")
    return lines


def _b_dhcp_snooping(p: dict) -> list[str]:
    if not p["enabled"]:
        return ["no ip dhcp snooping"]
    lines = ["ip dhcp snooping"]
    if p["vlans"]:
        lines.append(f"ip dhcp snooping vlan {_vlan_list(p['vlans'])}")
    return lines


def _b_arp_inspection(p: dict) -> list[str]:
    if not p["enabled"]:
        return [f"no ip arp inspection vlan {_vlan_list(p['vlans'])}"] \
            if p["vlans"] else []
    lines = []
    if p["vlans"]:
        lines.append(f"ip arp inspection vlan {_vlan_list(p['vlans'])}")
    if p["validate"]:
        checks = " ".join(v.replace("_", "-") for v in sorted(p["validate"]))
        lines.append(f"ip arp inspection validate {checks}")
    return lines


def _b_port_channel(p: dict) -> list[str]:
    return [f"interface {p['native_name']}"]


def _b_interface(p: dict) -> list[str]:
    lines: list[str] = []
    if p["replaced"]:
        lines.append(f"default interface {p['native_name']}")
    children: list[str] = []
    if p["description"]:
        children.append(f"description {p['description']}")
    if p["mode"] == "access":
        children.append("switchport mode access")
        if p["access_vlan"]:
            children.append(f"switchport access vlan {p['access_vlan']}")
    elif p["mode"] == "trunk":
        children.append("switchport trunk encapsulation dot1q")
        children.append("switchport mode trunk")
        if p["allowed_vlans"]:
            add = "add " if p["allowed_mode"] == "add" else ""
            children.append("switchport trunk allowed vlan "
                            f"{add}{_vlan_list(p['allowed_vlans'])}")
        if p["native_vlan"]:
            children.append(f"switchport trunk native vlan {p['native_vlan']}")
    elif p["mode"] == "routed" and p["type"] in ("physical", "management") \
            and not p.get("router_persona"):
        children.append("no switchport")
    if p["encapsulation_vlan"]:
        children.append(f"encapsulation dot1Q {p['encapsulation_vlan']}")
    if p["mtu_value"]:
        children.append(f"mtu {p['mtu_value']}" if p["mtu_kind"] == "l2_frame"
                        else f"ip mtu {p['mtu_value']}")
    # VRF binding BEFORE addressing: binding flushes interface IPs.
    if p["vrf"]:
        children.append(f"vrf forwarding {p['vrf']}")
    for cidr in p["ipv4"]:
        iface = ipaddress.ip_interface(cidr)
        children.append(f"ip address {iface.ip} {iface.netmask}")
    for cidr in p["ipv6"]:
        children.append(f"ipv6 address {cidr}")
    if p["channel_group"]:
        children.append(f"channel-group {p['channel_group']['number']} "
                        f"mode {p['channel_group']['mode']}")
    if p["storm_control"]:
        sc = p["storm_control"]
        for kind in ("broadcast", "multicast", "unicast"):
            level = sc.get(f"{kind}_level_percent")
            if level is not None:
                children.append(f"storm-control {kind} level {level:.2f}")
        if sc.get("action") not in (None, "none"):
            children.append(f"storm-control action {sc['action']}")
    if p["stp_portfast"] is not None:
        children.append("spanning-tree portfast" if p["stp_portfast"]
                        else "spanning-tree portfast disable")
    if p["stp_root_guard"] is not None:
        children.append("spanning-tree guard root" if p["stp_root_guard"]
                        else "spanning-tree guard none")
    if p["stp_bpdu_guard"] is not None:
        children.append("spanning-tree bpduguard enable" if p["stp_bpdu_guard"]
                        else "spanning-tree bpduguard disable")
    if p["stp_bpdu_filter"] is not None:
        children.append("spanning-tree bpdufilter enable"
                        if p["stp_bpdu_filter"]
                        else "spanning-tree bpdufilter disable")
    if p["dhcp_snooping_trust"]:
        children.append("ip dhcp snooping trust")
    if p["arp_inspection_trust"]:
        children.append("ip arp inspection trust")
    children.append("no shutdown" if p["enabled"] else "shutdown")
    lines.extend(_block(f"interface {p['native_name']}", children))
    return lines


def _b_routing_global(p: dict) -> list[str]:
    lines = []
    if p["ip_routing"]:
        lines.append("ip routing")
    if p["ipv6_routing"]:
        lines.append("ipv6 unicast-routing")
    return lines


def _route_line(p: dict, negate: bool = False) -> list[str]:
    network = ipaddress.ip_network(p["prefix"], strict=False)
    egress = p["egress"] or ""
    next_hop = p["next_hop"] or ""
    tail = " ".join(x for x in (egress, next_hop) if x)
    if p["distance"] is not None:
        tail += f" {p['distance']}"
    vrf = f"vrf {p['vrf']} " if p["vrf"] else ""
    if network.version == 4:
        line = f"ip route {vrf}{network.network_address} {network.netmask} {tail}"
    else:
        line = f"ipv6 route {vrf}{network} {tail}"
    return [("no " + line) if negate else line]


def _b_system(p: dict) -> list[str]:
    lines = []
    if p["hostname"]:
        lines.append(f"hostname {p['hostname']}")
    if p["domain_name"]:
        lines.append(f"ip domain name {p['domain_name']}")
    for server in p["dns_servers"]:
        lines.append(f"ip name-server {server}")
    for server in p["ntp_servers"]:
        lines.append(f"ntp server {server}")
    for server in p["syslog_servers"]:
        lines.append(f"logging host {server}")
    if p["snmp_community"]:
        lines.append(f"snmp-server community {p['snmp_community']} RO")
    for user in p["users"]:
        line = f"username {user['name']}"
        if user["privilege"] is not None:
            line += f" privilege {user['privilege']}"
        if user["secret"]:
            line += f" secret {user['secret']}"
        lines.append(line)
    aaa = p["aaa"]
    if aaa:
        if aaa["enabled"]:
            lines.append("aaa new-model")
            method = {"local": "local", "tacacs": "group tacacs+ local",
                      "radius": "group radius local"}[aaa["method"]]
            lines.append(f"aaa authentication login default {method}")
            if aaa["authorization_exec"]:
                authz = {"local": "local", "tacacs": "group tacacs+ local",
                         "radius": "group radius local"}[aaa["method"]]
                lines.append(f"aaa authorization exec default {authz}")
        else:
            lines.append("no aaa new-model")
    return lines


def _b_copp(p: dict) -> list[str]:
    if not p["enabled"]:
        return _block("control-plane", ["no service-policy input"])
    return _block("control-plane",
                  [f"service-policy input {p['policy_name']}"])



def _negate_lines(lines: list[str]) -> list[str]:
    """Negate positive lines; already-negated lines are skipped (remove
    must never enable something intent had disabled)."""
    return ["no " + ln for ln in lines if not ln.startswith("no ")]


def _b_system_remove(p: dict) -> list[str]:
    lines = []
    aaa = p["aaa"]
    if aaa and aaa["enabled"]:
        if aaa["authorization_exec"]:
            lines.append("no aaa authorization exec default")
        lines.append("no aaa authentication login default")
        lines.append("no aaa new-model")
    for user in p["users"]:
        lines.append(f"no username {user['name']}")
    if p["snmp_community"]:
        lines.append(f"no snmp-server community {p['snmp_community']} RO")
    for server in p["syslog_servers"]:
        lines.append(f"no logging host {server}")
    for server in p["ntp_servers"]:
        lines.append(f"no ntp server {server}")
    for server in p["dns_servers"]:
        lines.append(f"no ip name-server {server}")
    if p["domain_name"]:
        lines.append(f"no ip domain name {p['domain_name']}")
    if p["hostname"]:
        lines.append(f"no hostname {p['hostname']}")
    return lines


def _b_lag_remove(p: dict) -> list[str]:
    lines: list[str] = []
    for member in p.get("member_native", []):
        lines.extend(_block(f"interface {member}", ["no channel-group"]))
    lines.append(f"no interface {p['native_name']}")
    return lines

_BUILDERS: dict[str, Callable[[dict], list[str]]] = {
    "vrf.definition": _b_vrf,
    "vlan.create": _b_vlan,
    "stp.global": _b_stp,
    "dhcp_snooping.global": _b_dhcp_snooping,
    "arp_inspection.global": _b_arp_inspection,
    "lag.port_channel": _b_port_channel,
    "interface.configure": _b_interface,
    "routing.global": _b_routing_global,
    "static_route.create": lambda p: _route_line(p),
    "system.configure": _b_system,
    "copp.attach": _b_copp,
    "static_route.remove": lambda p: _route_line(p, negate=True),
    "interface.remove": lambda p: (
        [f"no interface {p['native_name']}"]
        if p["type"] in ("svi", "lag", "loopback", "tunnel")
        else [f"default interface {p['native_name']}", 
              f"interface {p['native_name']}", " shutdown"]),
    "lag.remove": _b_lag_remove,
    "system.remove": _b_system_remove,
    "stp.remove": lambda p: _negate_lines(_b_stp(p)),
    "dhcp_snooping.remove": lambda p: (
        [f"no ip dhcp snooping vlan {_vlan_list(p['vlans'])}"]
        if p["vlans"] else []) + ["no ip dhcp snooping"],
    "arp_inspection.remove": lambda p: (
        [f"no ip arp inspection vlan {_vlan_list(p['vlans'])}"]
        if p["vlans"] else [])
    + (["no ip arp inspection validate"] if p.get("validate") else []),
    "copp.remove": lambda p: _block(
        "control-plane", ["no service-policy input"]),
    "vlan.remove": lambda p: [f"no vlan {p['id']}"],
    "vrf.remove": lambda p: [f"no vrf definition {p['name']}"],
}
