"""Shared P1 IR lowering for EOS + Junos (M2).

IR neutrality proof: EOS and Junos lower canonical intent to the *same*
typed IR operation kinds the IOS-XE plugin emits (``vrf.definition``,
``vlan.create``, ``interface.configure``, ``static_route.create``, ...)
with vendor-neutral params; only the serializers differ. No IR change
was needed for M2, so PLUGIN_SPI_VERSION stays 1.0 and IOS-XE goldens
are untouched (see docs/M2-EOS-JUNOS.md).

Vendor differences that are semantic (unsupported combinations, secret
formats, STP mode mapping) are declared through hooks that add loud
validation issues — never silent drops. Secrets are emitted as
``{{secret-ref:<ref>}}`` placeholders, never resolved.
"""

from __future__ import annotations

import re
from typing import Any

from ..artifact import (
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
    SecretReference,
    TargetProfile,
)
from ..ir import CoverageTracker, IrProgram, Operation, OrderGroup, _set_fields
from ..spi import PLUGIN_SPI_VERSION

_SAFE_MODES = [ReconciliationMode.MERGED, ReconciliationMode.REPLACED]
DOMAINS = ["system", "interfaces", "vlans", "lags", "vrfs", "static_routes",
           "stp", "dhcp_snooping", "arp_inspection", "copp"]


def feature(name: str, state: SupportState = SupportState.GENERATED,
            **kw: Any) -> FeatureCapability:
    return FeatureCapability(feature=name, state=state, **kw)


def vlan_list(vlans: list[int]) -> str:
    """Compress consecutive VLAN ids: [10,11,12,20] -> '10-12,20'."""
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


class P1PluginBase:
    """Stages 05 (lowering) shared; subclasses provide 06-07 + contracts."""

    name = "p1-base"
    version = "0.1.0"
    spi_version = PLUGIN_SPI_VERSION
    target = TargetProfile(vendor="?", os_family="?")
    artifact_type_value = "cli_text"
    # Feature states that differ per vendor; subclass overrides.
    feature_overrides: dict[str, tuple[SupportState, str]] = {}

    # -- hooks subclasses implement -----------------------------------------
    def matches_target(self, target: TargetProfile) -> bool:
        raise NotImplementedError

    def commit_contract(self):  # noqa: ANN201
        raise NotImplementedError

    def serialize(self, program: IrProgram,
                  operation: ArtifactOperation) -> str:
        raise NotImplementedError

    def native_name(self, iface: Interface,
                    issues: list[ValidationIssue]) -> str:
        raise NotImplementedError

    def lag_native_name(self, lag_id: str, native: str | None,
                        issues: list[ValidationIssue]) -> str:
        raise NotImplementedError

    def check_secret_format(self, ref: SecretReference, path: str,
                            issues: list[ValidationIssue]) -> None:
        raise NotImplementedError

    def vendor_checks(self, doc: IntentDocument,
                      issues: list[ValidationIssue],
                      cov: CoverageTracker) -> None:
        """Vendor-specific loud refusals / coverage adjustments."""

    def show_commands(self, doc: IntentDocument) -> list[str]:
        return []

    # -- SPI surface ---------------------------------------------------------
    def capability_declaration(self) -> CapabilityDeclaration:
        base = [
            feature("system"),
            feature("system.aaa", SupportState.PARTIAL,
                    notes="skeleton only; server definitions not modeled"),
            feature("system.snmp",
                    non_diffable_fields=["system.snmp_community_ref"]),
            feature("interfaces"),
            feature("interfaces.trunk"),
            feature("interfaces.storm_control", SupportState.PARTIAL),
            feature("vlans"),
            feature("lags"),
            feature("vrfs"),
            feature("static_routes"),
            feature("stp", SupportState.PARTIAL,
                    notes="mode mapping is not per-VLAN identical; see docs"),
            feature("dhcp_snooping"),
            feature("arp_inspection", SupportState.PARTIAL,
                    notes="validate checks have no equivalent; refused"),
            feature("copp", SupportState.UNSUPPORTED,
                    notes="CoPP authoring not modeled for this vendor in M2"),
            feature("operation.remove", SupportState.PARTIAL,
                    notes="owned vlans/interfaces/lags/vrfs/static_routes "
                          "plus system/stp/dhcp_snooping/arp_inspection "
                          "globals; physical ports defaulted+shutdown, "
                          "not deleted; policies unsupported"),
            feature("operation.diff", SupportState.PARTIAL,
                    notes="baseline diff over generated subset; "
                          "unparseable/incomplete/unsupported baseline "
                          "is UNKNOWN, never empty; secret lines "
                          "non-diffable"),
            feature("operation.rollback_plan", SupportState.PARTIAL,
                    notes="generated inverse (not rollback) + baseline "
                          "restoration only with baseline + platform-"
                          "native guidance unverified_until_m5"),
            *[feature(f"policies.{kind}", SupportState.UNSUPPORTED,
                      notes="policy depth is P2/P3")
              for kind in ("l3l4_filter", "security_policy",
                           "nat_policy", "routing_policy")],
        ]
        features = []
        for f in base:
            if f.feature in self.feature_overrides:
                state, notes = self.feature_overrides[f.feature]
                f = feature(f.feature, state, notes=notes,
                            non_diffable_fields=f.non_diffable_fields)
            features.append(f)
        return CapabilityDeclaration(
            target=self.target, features=features,
            safe_modes={d: list(_SAFE_MODES) for d in DOMAINS})

    def safe_modes(self, domain: str) -> list[ReconciliationMode]:
        return list(_SAFE_MODES) if domain in DOMAINS else []

    # -- helpers -------------------------------------------------------------
    @staticmethod
    def issue(code: str, path: str, message: str, fix: str = "") -> ValidationIssue:
        return ValidationIssue(code=code, path=path, message=message,
                               fix_hint=fix)

    def secret_placeholder(self, ref: SecretReference, path: str,
                           issues: list[ValidationIssue]) -> str:
        self.check_secret_format(ref, path, issues)
        return "{{secret-ref:" + ref.ref + "}}"

    @staticmethod
    def vrf_name(doc: IntentDocument, vrf_id: str) -> str:
        for vrf in doc.vrfs:
            if vrf.id == vrf_id:
                return vrf.name
        for ref in doc.external_references:
            if ref.kind == "vrf" and ref.id == vrf_id:
                return ref.native_name or ref.id  # reference, never create
        return vrf_id

    @staticmethod
    def vlan_name(doc: IntentDocument, vlan_id: int) -> str:
        for vlan in doc.vlans:
            if vlan.id == vlan_id:
                return vlan.name or f"vlan{vlan_id}"
        return f"vlan{vlan_id}"

    # -- IR lowering ---------------------------------------------------------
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
        iface_native = {i.id: self.native_name(i, []) for i in doc.interfaces}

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

        svi_native = {}
        for iface in doc.interfaces:
            if iface.type is InterfaceType.SVI:
                svi_native[iface.id] = iface_native[iface.id]
        for vlan in sorted(doc.vlans, key=lambda v: v.id):
            base = f"vlans.{vlan.id}"
            cov.rendered(f"{base}.id")
            if vlan.name:
                cov.rendered(f"{base}.name")
            if vlan.svi_interface_id:
                cov.rendered(f"{base}.svi_interface_id")
            program.add(Operation(
                kind="vlan.create", resource_id=base, domain="vlans",
                order_group=OrderGroup.VLAN,
                params={"id": vlan.id, "name": vlan.name,
                        "vlan_name": self.vlan_name(doc, vlan.id),
                        "svi_native": svi_native.get(vlan.svi_interface_id or "")}))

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
                params={"enabled": d.enabled, "vlans": d.vlans,
                        "vlan_names": [self.vlan_name(doc, v) for v in d.vlans],
                        "trusted_native": sorted(
                            iface_native[i] for i in d.trusted_interface_ids
                            if i in iface_native)}))
        if doc.arp_inspection:
            a = doc.arp_inspection
            cov.rendered("arp_inspection.enabled")
            if a.vlans:
                cov.rendered("arp_inspection.vlans")
            if a.trusted_interface_ids:
                cov.rendered("arp_inspection.trusted_interface_ids")
            if a.validate_checks:
                cov.rendered("arp_inspection.validate_checks")
                issues.append(self.issue(
                    "unsupported_feature", "/arp_inspection/validate_checks",
                    f"DAI validate checks {[v.value for v in a.validate_checks]} "
                    f"have no {self.name} equivalent in M2; refusing to "
                    "render weaker ARP inspection silently",
                    "drop validate_checks for this target or use IOS-XE"))
            program.add(Operation(
                kind="arp_inspection.global", resource_id="arp_inspection",
                domain="arp_inspection",
                order_group=OrderGroup.L2_SECURITY_GLOBAL,
                params={"enabled": a.enabled, "vlans": a.vlans,
                        "vlan_names": [self.vlan_name(doc, v) for v in a.vlans],
                        "validate": [v.value for v in a.validate_checks],
                        "trusted_native": sorted(
                            iface_native[i] for i in a.trusted_interface_ids
                            if i in iface_native)}))

        lag_native: dict[str, str] = {}
        for lag in sorted(doc.lags, key=lambda x: x.id):
            base = f"lags.{lag.id}"
            native = self.lag_native_name(lag.id, lag.native_name, issues)
            lag_native[lag.id] = native
            cov.rendered(f"{base}.id", f"{base}.member_interface_ids",
                         f"{base}.lacp_mode")
            if lag.native_name:
                cov.rendered(f"{base}.native_name")
            if not any(i.type is InterfaceType.LAG and i.native_name == native
                       for i in doc.interfaces):
                program.add(Operation(
                    kind="lag.port_channel", resource_id=base, domain="lags",
                    order_group=OrderGroup.LAG,
                    params={"native_name": native,
                            "lacp_mode": lag.lacp_mode.value,
                            "member_native": sorted(
                                iface_native[m]
                                for m in lag.member_interface_ids
                                if m in iface_native)}))

        needs_ip = needs_ipv6 = False
        for iface in sorted(doc.interfaces, key=lambda i: i.id):
            program.add(self._interface_ir(
                doc, iface, modes, semantics, trusted_dhcp, trusted_dai,
                lag_native, iface_native, cov, issues))
            if iface.ipv6_addresses:
                needs_ipv6 = True
            if iface.type in (InterfaceType.SVI, InterfaceType.LOOPBACK) or \
                    iface.mode is InterfaceMode.ROUTED:
                needs_ip = True
        if doc.static_routes:
            needs_ip = True
        if needs_ip or needs_ipv6:
            program.add(Operation(
                kind="routing.global", resource_id="routing",
                domain="static_routes", order_group=OrderGroup.ROUTING_GLOBAL,
                params={"ip_routing": needs_ip, "ipv6_routing": needs_ipv6,
                        "vrfs": sorted(v.name for v in doc.vrfs)}))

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
                params={"prefix": route.prefix, "next_hop": route.next_hop,
                        "egress": iface_native.get(route.interface_id or ""),
                        "vrf": self.vrf_name(doc, route.vrf_id)
                        if route.vrf_id else None,
                        "distance": route.distance}))

        if doc.system:
            self._system_ir(doc, cov, issues, program)
        # copp: capability declaration says unsupported, so the compiler
        # already refused the domain before lowering; nothing to do here.

        self.vendor_checks(doc, issues, cov)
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
            issues.append(self.issue(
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
            "snmp_community": None, "snmp_format": None,
            "users": [], "aaa": None}
        for name in ("hostname", "domain_name", "dns_servers", "ntp_servers",
                     "syslog_servers"):
            if getattr(system, name):
                cov.rendered(f"system.{name}")
        if system.snmp_community_ref:
            cov.rendered("system.snmp_community_ref.ref",
                         "system.snmp_community_ref.required_format")
            params["snmp_community"] = self.secret_placeholder(
                system.snmp_community_ref, "/system/snmp_community_ref", issues)
            params["snmp_format"] = \
                system.snmp_community_ref.required_format.value
        for user in sorted(system.users, key=lambda u: u.name):
            base = f"system.users.{user.name}"
            cov.rendered(f"{base}.name")
            if user.privilege is not None:
                cov.rendered(f"{base}.privilege")
            placeholder = fmt = None
            if user.secret_ref:
                cov.rendered(f"{base}.secret_ref.ref",
                             f"{base}.secret_ref.required_format")
                placeholder = self.secret_placeholder(
                    user.secret_ref, f"/system/users/{user.name}/secret_ref",
                    issues)
                fmt = user.secret_ref.required_format.value
            else:
                issues.append(self.issue(
                    "missing_secret_ref", f"/system/users/{user.name}",
                    f"local user {user.name} has no secret_ref; a user "
                    "without a secret is not rendered",
                    "add secret_ref pointing at the vault entry"))
            params["users"].append({"name": user.name,
                                    "privilege": user.privilege,
                                    "secret": placeholder, "format": fmt})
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
                      lag_native: dict[str, str],
                      iface_native: dict[str, str],
                      cov: CoverageTracker,
                      issues: list[ValidationIssue]) -> Operation:
        base = f"interfaces.{iface.id}"
        native = self.native_name(iface, issues)
        warnings: list[str] = []
        cov.rendered(f"{base}.id", f"{base}.type")
        if iface.native_name:
            cov.rendered(f"{base}.native_name")
        if iface.parent_id:
            cov.rendered(f"{base}.parent_id")
        if iface.management:
            cov.ignored(f"{base}.management",
                        "safety metadata for self-lockout analysis; "
                        "no config line")
        if iface.role is not None:
            cov.ignored(f"{base}.role",
                        "safety metadata for self-lockout analysis; "
                        "no config line")
        for name in ("description", "mode", "access_vlan", "allowed_vlans",
                     "native_vlan", "ipv4_addresses", "ipv6_addresses",
                     "vrf_id", "lag_id", "stp_portfast", "stp_root_guard",
                     "stp_bpdu_guard", "stp_bpdu_filter"):
            if getattr(iface, name) not in (None, []):
                cov.rendered(f"{base}.{name}")
        if "enabled" in iface.model_fields_set:
            cov.rendered(f"{base}.enabled")
        if iface.mtu:
            cov.rendered(f"{base}.mtu.value", f"{base}.mtu.kind")
        if iface.encapsulation:
            cov.rendered(f"{base}.encapsulation.vlan_id",
                         f"{base}.encapsulation.action")
            if iface.encapsulation.action.value != "none":
                issues.append(self.issue(
                    "unsupported_feature",
                    f"/interfaces/{iface.id}/encapsulation",
                    f"encapsulation action {iface.encapsulation.action.value} "
                    f"is not supported on {self.name} P1 (only dot1q tagging)"))
        if iface.storm_control:
            for name in ("broadcast_level_percent", "multicast_level_percent",
                         "unicast_level_percent", "action"):
                if getattr(iface.storm_control, name) is not None and \
                        name in iface.storm_control.model_fields_set:
                    cov.rendered(f"{base}.storm_control.{name}")
            if iface.mode is InterfaceMode.ROUTED:
                issues.append(self.issue(
                    "unsupported_feature", f"/interfaces/{iface.id}/storm_control",
                    "storm-control is an L2 feature; interface is routed"))

        if iface.mode is InterfaceMode.ACCESS and iface.allowed_vlans:
            issues.append(self.issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "access interface cannot declare allowed_vlans (trunk field)"))
        if iface.mode is InterfaceMode.TRUNK and iface.access_vlan:
            issues.append(self.issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "trunk interface cannot declare access_vlan"))
        if iface.mode is InterfaceMode.ROUTED and (
                iface.access_vlan or iface.allowed_vlans):
            issues.append(self.issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "routed interface cannot declare access/allowed VLANs"))
        if iface.type is InterfaceType.SVI and iface.mode in (
                InterfaceMode.ACCESS, InterfaceMode.TRUNK):
            issues.append(self.issue(
                "conflicting_fields", f"/interfaces/{iface.id}",
                "SVI is routed; access/trunk mode does not apply"))

        allowed_semantics = semantics.get(base, {}).get("allowed_vlans")
        allowed_mode = "replace"
        if allowed_semantics in (FieldSemantics.ADDITIVE,
                                 FieldSemantics.MERGE_LIST):
            allowed_mode = "add"
        elif allowed_semantics is FieldSemantics.DELETE_ABSENT:
            issues.append(self.issue(
                "unsupported_feature", f"/interfaces/{iface.id}/allowed_vlans",
                "delete-absent reconciliation needs a baseline config "
                "(diff, M3); refusing to approximate"))
        if iface.mode is InterfaceMode.TRUNK and iface.allowed_vlans \
                and allowed_mode == "replace":
            warnings.append(
                f"{native}: trunk allowed VLAN list replaces the whole "
                "list (not additive)"
                + ("; Junos set is additive, so this is enforced with "
                   "an explicit delete of vlan members first"
                   if self.name == "juniper-junos" else ""))
        if iface.vrf_id and (iface.ipv4_addresses or iface.ipv6_addresses):
            warnings.append(
                f"{native}: VRF binding is emitted before addressing "
                "because moving an interface between VRFs removes its "
                f"IP addresses on {self.name}-class platforms")
        if iface.stp_portfast and iface.mode is InterfaceMode.TRUNK:
            warnings.append(f"{native}: portfast/edge on a trunk interface")
        replaced = modes.get(base) is ReconciliationMode.REPLACED
        if replaced:
            warnings.append(
                f"{native}: replaced mode resets the whole interface "
                "first, wiping unmanaged configuration on it")

        channel_group = None
        if iface.lag_id:
            lag = next((x for x in doc.lags if x.id == iface.lag_id), None)
            native_lag = lag_native.get(iface.lag_id, "")
            number = re.search(r"(\d+)$", native_lag)
            channel_group = {
                "number": number.group(1) if number else iface.lag_id,
                "lag_native": native_lag,
                "mode": lag.lacp_mode.value if lag else "active"}

        group = OrderGroup.SVI if iface.type is InterfaceType.SVI \
            else OrderGroup.LAG if iface.type is InterfaceType.LAG \
            else OrderGroup.INTERFACE
        return Operation(
            kind="interface.configure", resource_id=base, domain="interfaces",
            order_group=group,
            params={
                "id": iface.id, "native_name": native,
                "type": iface.type.value,
                "parent_native": iface_native.get(iface.parent_id or ""),
                "replaced": replaced, "description": iface.description,
                "mode": iface.mode.value if iface.mode else None,
                "access_vlan": iface.access_vlan,
                "access_vlan_name": self.vlan_name(doc, iface.access_vlan)
                if iface.access_vlan else None,
                "allowed_vlans": iface.allowed_vlans,
                "allowed_vlan_names": [self.vlan_name(doc, v)
                                       for v in iface.allowed_vlans],
                "allowed_mode": allowed_mode,
                "native_vlan": iface.native_vlan,
                "encapsulation_vlan": iface.encapsulation.vlan_id
                if iface.encapsulation else None,
                "mtu_value": iface.mtu.value if iface.mtu else None,
                "mtu_kind": iface.mtu.kind.value if iface.mtu else None,
                "vrf": self.vrf_name(doc, iface.vrf_id) if iface.vrf_id else None,
                "ipv4": sorted(iface.ipv4_addresses),
                "ipv6": sorted(iface.ipv6_addresses),
                "channel_group": channel_group,
                "storm_control": iface.storm_control.model_dump(mode="json")
                if iface.storm_control else None,
                "stp_mode": doc.stp.mode.value if doc.stp and doc.stp.mode
                else None,
                "stp_portfast": iface.stp_portfast,
                "stp_root_guard": iface.stp_root_guard,
                "stp_bpdu_guard": iface.stp_bpdu_guard,
                "stp_bpdu_filter": iface.stp_bpdu_filter,
                "dhcp_snooping_trust": iface.id in trusted_dhcp,
                "arp_inspection_trust": iface.id in trusted_dai,
                "enabled": iface.enabled,
            },
            warnings=tuple(warnings))

    # -- remove (owned scope only, reverse order) -----------------------------
    def _build_remove_ir(self, doc: IntentDocument,
                         cov: CoverageTracker) -> IrProgram:
        issues: list[ValidationIssue] = []
        program = IrProgram()
        owned = {r.resource_id for r in doc.scope.resources}
        iface_native = {i.id: self.native_name(i, issues)
                        for i in doc.interfaces}

        def mark(base: str, model: Any) -> None:
            paths: list[str] = []
            _set_fields(model, base, paths, keyed={"users": "name"})
            cov.rendered(*paths)

        for route in doc.static_routes:
            base = f"static_routes.{route.id}"
            if base not in owned:
                continue
            mark(base, route)
            program.add(Operation(
                kind="static_route.remove", resource_id=base,
                domain="static_routes", order_group=OrderGroup.STATIC_ROUTE,
                params={"prefix": route.prefix, "next_hop": route.next_hop,
                        "egress": iface_native.get(route.interface_id or ""),
                        "vrf": self.vrf_name(doc, route.vrf_id)
                        if route.vrf_id else None,
                        "distance": route.distance}))
        for iface in doc.interfaces:
            base = f"interfaces.{iface.id}"
            if base not in owned:
                continue
            mark(base, iface)
            warnings = [f"removing {iface_native[iface.id]} is a "
                        "whole-resource delete of owned scope; it does "
                        "not restore any previous configuration "
                        "(remove is not rollback)"]
            if iface.type is InterfaceType.SVI:
                warnings.append(
                    f"removing {iface_native[iface.id]} deletes the SVI "
                    "and all configuration under it")
            elif iface.type in (InterfaceType.PHYSICAL,
                                InterfaceType.MANAGEMENT):
                warnings.append(
                    f"{iface_native[iface.id]} is physical: it cannot "
                    "be deleted, only defaulted/disabled and shut down; "
                    "the port itself remains")
            if iface.type is InterfaceType.LAG:
                warnings.append(
                    f"{iface_native[iface.id]} is a logical aggregate; "
                    "removing it is distinct from removing its member "
                    "interfaces, which remain physical ports")
            if iface.lag_id:
                warnings.append(
                    f"{iface_native[iface.id]} is a member of LAG "
                    f"{iface.lag_id}; removal strips its bundle membership")
            group = OrderGroup.SVI if iface.type is InterfaceType.SVI \
                else OrderGroup.INTERFACE
            vlan_name = None
            for vlan in doc.vlans:
                if vlan.svi_interface_id == iface.id:
                    vlan_name = self.vlan_name(doc, vlan.id)
            program.add(Operation(
                kind="interface.remove", resource_id=base, domain="interfaces",
                order_group=group,
                params={"native_name": iface_native[iface.id],
                        "type": iface.type.value, "vlan_name": vlan_name,
                        "lag_native": None},
                warnings=tuple(warnings)))
        for lag in doc.lags:
            base = f"lags.{lag.id}"
            if base not in owned:
                continue
            mark(base, lag)
            native = self.lag_native_name(lag.id, lag.native_name, issues)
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
            mark(base, vlan)
            users = sorted(i.id for i in doc.interfaces
                           if i.access_vlan == vlan.id
                           or vlan.id in i.allowed_vlans)
            warnings = (f"deleting VLAN {vlan.id} orphans interfaces: "
                        + ", ".join(users),) if users else ()
            program.add(Operation(
                kind="vlan.remove", resource_id=base, domain="vlans",
                order_group=OrderGroup.VLAN,
                params={"id": vlan.id,
                        "vlan_name": self.vlan_name(doc, vlan.id)},
                warnings=warnings))
        for vrf in doc.vrfs:
            base = f"vrfs.{vrf.id}"
            if base not in owned:
                continue
            mark(base, vrf)
            users = sorted(i.id for i in doc.interfaces if i.vrf_id == vrf.id)
            warnings = (f"deleting VRF {vrf.name} affects interfaces: "
                        + ", ".join(users),) if users else ()
            program.add(Operation(
                kind="vrf.remove", resource_id=base, domain="vrfs",
                order_group=OrderGroup.VRF, params={"name": vrf.name},
                warnings=warnings))

        # Globals remove (M3 extension): system/STP/DHCP-snooping/DAI
        # owned scope is removable; CoPP stays loud-unsupported here
        # (render is unsupported on EOS/Junos, so remove cannot be
        # safer than render).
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
                params={"enabled": d.enabled, "vlans": d.vlans,
                        "vlan_names": [self.vlan_name(doc, v)
                                       for v in d.vlans],
                        "trusted_native": sorted(
                            iface_native[i] for i in d.trusted_interface_ids
                            if i in iface_native)},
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
                        "vlan_names": [self.vlan_name(doc, v)
                                       for v in a.vlans],
                        "validate": [v.value for v in a.validate_checks],
                        "trusted_native": sorted(
                            iface_native[i] for i in a.trusted_interface_ids
                            if i in iface_native)},
                warnings=("removing Dynamic ARP Inspection drops ARP "
                          "spoofing protection on owned VLANs",)))
        if "copp" in owned:
            issues.append(self.issue(
                "unsupported_feature", "/copp",
                f"remove for copp is not implemented on {self.name} "
                "(CoPP render is unsupported here); refusing to "
                "approximate"))
        if issues:
            raise IntentValidationError(issues)
        return program

    def verification(self, doc: IntentDocument,
                     operation: ArtifactOperation) -> VerificationContract:
        posts: list[PostCondition] = []
        for vlan in sorted(doc.vlans, key=lambda v: v.id):
            posts.append(PostCondition(
                assertion=f"vlan[{vlan.id}].exists",
                expected="false" if operation is ArtifactOperation.REMOVE
                else "true"))
        if doc.system and doc.system.hostname:
            posts.append(PostCondition(
                assertion="system.hostname", expected=doc.system.hostname))
        return VerificationContract(show_commands=self.show_commands(doc),
                                    post_conditions=posts)
