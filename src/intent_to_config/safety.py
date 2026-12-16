"""Danger / self-lockout analysis (Plan v2 section 7).

Emits structured findings. When safety cannot be established the finding
state is UNKNOWN -- never "safe" by default. Block-or-acknowledge is the
executor/owner policy; the compiler only reports and flags.
"""

from __future__ import annotations

from .artifact import SafetyFinding, SafetySeverity, SafetyState
from .intent import (
    IntentDocument,
    Interface,
    InterfaceRole,
    ReconciliationMode,
)


def _is_management(iface: Interface) -> bool:
    # management=true or role=management declares the operator path;
    # type=management alone is just the interface kind, not a claim
    # that this is the path the operator is connected through.
    return iface.management or iface.role is InterfaceRole.MANAGEMENT


def analyze_safety(doc: IntentDocument) -> list[SafetyFinding]:
    findings: list[SafetyFinding] = []
    modes = {r.resource_id: r.mode for r in doc.scope.resources}
    semantics = {r.resource_id: r.field_semantics for r in doc.scope.resources}

    for iface in doc.interfaces:
        rid = f"interfaces.{iface.id}"
        # VRF binding flushes interface IPs on IOS-XE/XR: order + warn.
        if iface.vrf_id and (iface.ipv4_addresses or iface.ipv6_addresses):
            findings.append(SafetyFinding(
                code="vrf_bind_address_flush", severity=SafetySeverity.WARNING,
                resource_id=rid,
                message="binding this interface to a VRF can delete its IP "
                        "addresses on some platforms; renderer must order "
                        "VRF assignment before addressing"))
        # Trunk allowed-VLAN lists replace, they do not add.
        if iface.mode and iface.mode.value == "trunk" and iface.allowed_vlans:
            declared = semantics.get(rid, {}).get("allowed_vlans")
            findings.append(SafetyFinding(
                code="trunk_allowed_vlans_replace",
                severity=SafetySeverity.WARNING, resource_id=rid,
                message="trunk allowed_vlans replaces the whole list on "
                        "several platforms, it is not additive"
                        + ("" if declared else
                           "; declare field_semantics allowed_vlans=replace "
                           "in managed scope to make this explicit")))
        # Management path changes can lock the operator out.
        if _is_management(iface) and not iface.enabled:
            findings.append(SafetyFinding(
                code="management_interface_disabled",
                severity=SafetySeverity.DANGER, resource_id=rid,
                message="intent disables the management interface",
                requires_acknowledgement=True))
        if _is_management(iface) and modes.get(rid) is ReconciliationMode.DELETED:
            findings.append(SafetyFinding(
                code="management_interface_deleted",
                severity=SafetySeverity.DANGER, resource_id=rid,
                message="intent deletes the management interface",
                requires_acknowledgement=True))
        # Whole-interface reset (replaced render / deleted remove) of a
        # management or uplink interface can cut the operator's own path
        # mid-apply (ADR 0002). Role is declared, never inferred.
        if modes.get(rid) in (ReconciliationMode.REPLACED,
                              ReconciliationMode.DELETED):
            verb = modes[rid].value
            if _is_management(iface) and verb == "replaced":
                findings.append(SafetyFinding(
                    code="management_interface_replaced",
                    severity=SafetySeverity.DANGER, resource_id=rid,
                    message="intent replaces (whole-interface reset) the "
                            "management interface; the management path "
                            "can drop mid-apply",
                    requires_acknowledgement=True))
            if iface.role is InterfaceRole.UPLINK:
                findings.append(SafetyFinding(
                    code=f"uplink_interface_{verb}",
                    severity=SafetySeverity.DANGER, resource_id=rid,
                    message=f"intent {verb}s (whole-interface reset) an "
                            "uplink interface; upstream connectivity "
                            "can drop mid-apply",
                    requires_acknowledgement=True))
            # Resetting a LAG member strips its channel-group: the bundle
            # flaps / loses a member until the member rejoins.
            lag_ids = {lag.id for lag in doc.lags
                       if iface.id in lag.member_interface_ids}
            if iface.lag_id:
                lag_ids.add(iface.lag_id)
            if lag_ids:
                findings.append(SafetyFinding(
                    code="lag_member_interface_reset",
                    severity=SafetySeverity.DANGER, resource_id=rid,
                    message=f"intent {verb}s a member of LAG "
                            f"{', '.join(sorted(lag_ids))}; resetting the "
                            "member strips its channel-group and flaps "
                            "the bundle until it rejoins",
                    requires_acknowledgement=True))
            # Resetting a physical interface does not remove its
            # subinterfaces: units declared here re-render, but stale
            # units on the device that are not in intent remain.
            children = sorted(i.id for i in doc.interfaces
                              if i.parent_id == iface.id)
            if children:
                findings.append(SafetyFinding(
                    code="interface_reset_has_subinterfaces",
                    severity=SafetySeverity.DANGER, resource_id=rid,
                    message=f"intent {verb}s an interface with "
                            f"subinterfaces ({', '.join(children)}); "
                            "resetting the parent does not remove "
                            "subinterfaces, so stale units not in intent "
                            "would remain on the device — verify and "
                            "remove them explicitly",
                    requires_acknowledgement=True))

    # Removing the default route can cut the management path.
    for route in doc.static_routes:
        if route.prefix in ("0.0.0.0/0", "::/0"):
            if modes.get(f"static_routes.{route.id}") is ReconciliationMode.DELETED:
                findings.append(SafetyFinding(
                    code="default_route_deleted", severity=SafetySeverity.DANGER,
                    resource_id=f"static_routes.{route.id}",
                    message="intent deletes the default route",
                    requires_acknowledgement=True))

    # Cascade: deleting a VLAN/VRF that interfaces still reference.
    for vlan in doc.vlans:
        if modes.get(f"vlans.{vlan.id}") is ReconciliationMode.DELETED:
            users = [i.id for i in doc.interfaces
                     if i.access_vlan == vlan.id or vlan.id in i.allowed_vlans]
            if users:
                findings.append(SafetyFinding(
                    code="vlan_delete_cascade", severity=SafetySeverity.WARNING,
                    resource_id=f"vlans.{vlan.id}",
                    message=f"deleting VLAN {vlan.id} orphans interfaces: "
                            + ", ".join(sorted(users))))
    for vrf in doc.vrfs:
        if modes.get(f"vrfs.{vrf.id}") is ReconciliationMode.DELETED:
            users = [i.id for i in doc.interfaces if i.vrf_id == vrf.id]
            if users:
                findings.append(SafetyFinding(
                    code="vrf_delete_cascade", severity=SafetySeverity.WARNING,
                    resource_id=f"vrfs.{vrf.id}",
                    message=f"deleting VRF {vrf.id} affects interfaces: "
                            + ", ".join(sorted(users))))

    # AAA with no local user to fall back to can lock everyone out.
    if doc.system and doc.system.aaa and doc.system.aaa.enabled:
        if not doc.system.users:
            findings.append(SafetyFinding(
                code="aaa_no_local_fallback", severity=SafetySeverity.DANGER,
                resource_id="system",
                message="AAA is enabled but no local user is defined as "
                        "fallback if the AAA server is unreachable",
                requires_acknowledgement=True))

    # Disabling STP on a switching intent risks loops.
    if doc.stp and not doc.stp.enabled:
        findings.append(SafetyFinding(
            code="stp_disabled", severity=SafetySeverity.DANGER,
            resource_id="stp",
            message="intent disables spanning-tree; L2 loops will not be "
                    "detected or blocked",
            requires_acknowledgement=True))

    # Self-lockout cannot be established without knowing the mgmt path.
    if doc.interfaces and not any(_is_management(i) for i in doc.interfaces):
        findings.append(SafetyFinding(
            code="management_path_unknown", severity=SafetySeverity.WARNING,
            state=SafetyState.UNKNOWN,
            message="no interface is marked management (management=true "
                    "or role=management), so self-lockout "
                    "safety cannot be established from intent alone"))
    return findings
