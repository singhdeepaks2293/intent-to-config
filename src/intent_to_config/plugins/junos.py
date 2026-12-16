"""Juniper Junos renderer plugin (M2, P1 domains, ELS persona).

Artifact is ``cli_set_lines`` (candidate-config set/delete lines), not
curly-brace display format. Commit contract: candidate + commit
confirmed with timeout, rollback guidance unverified until M5.
Persona declared in target: ELS (``interface-mode``, ``irb``,
``forwarding-options dhcp-security``). Non-ELS persona is refused
loudly rather than rendered with the wrong syntax family.

Honest partials: CoPP unsupported; DAI validate checks unsupported;
STP rapid-pvst maps to single-instance RSTP (priority is bridge-wide:
uniform priority over exactly the intent VLANs is realized, a
divergent per-VLAN subset is a behavior-affecting ignore requiring
explicit caller consent); storm-control is one combined profile
(distinct per-type levels refused, trap refused); AAA
authorization_exec and STP portfast/bpdu-filter defaults have no
equivalent (behavior-affecting ignores, same consent rule); user
privilege only 15 -> class super-user. External VRF references are
refused (binding would create an empty routing-instance stanza) and
an owned VRF without a route-distinguisher is refused (no invented RD).
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Callable

from ..artifact import (
    Atomicity,
    CommitContract,
    CommitModel,
    ConfirmOwner,
    Operation as ArtifactOperation,
)
from ..capability import SupportState
from ..errors import UnsupportedFeatureError, ValidationIssue
from ..intent import (
    IntentDocument,
    Interface,
    InterfaceType,
    SecretFormat,
    SecretReference,
    TargetProfile,
)
from ..ir import CoverageTracker, IrProgram
from ._p1 import P1PluginBase

PLUGIN_NAME = "juniper-junos"
PLUGIN_VERSION = "0.1.0"
_STP_PROTOCOL = {"rapid_pvst": "rstp", "pvst": "stp", "mst": "mstp"}
CONFIRM_TIMEOUT_SECONDS = 300


def commit_confirmed_minutes(confirm_timeout_seconds: int) -> int:
    """Junos ``commit confirmed <n>`` takes MINUTES, not seconds.

    Convert the contract's seconds with ceil and a floor of 1, so the
    device window is never shorter than the contract promises:
    300s -> ``commit confirmed 5`` (never ``commit confirmed 300``).
    """
    if confirm_timeout_seconds <= 0:
        raise ValueError("confirm timeout must be positive seconds")
    return max(1, math.ceil(confirm_timeout_seconds / 60))


class JunosPlugin(P1PluginBase):
    name = PLUGIN_NAME
    version = PLUGIN_VERSION
    target = TargetProfile(vendor="juniper", os_family="junos",
                           persona="els")
    artifact_type_value = "cli_set_lines"
    feature_overrides = {
        "interfaces.storm_control": (
            SupportState.PARTIAL,
            "one combined storm-control profile per interface; distinct "
            "per-type levels and trap action refused"),
        "stp": (SupportState.PARTIAL,
                "rapid-pvst->rstp single instance; priority bridge-wide, "
                "not per-VLAN"),
        "system.aaa": (SupportState.PARTIAL,
                       "authentication-order only; authorization_exec "
                       "has no Junos equivalent"),
    }

    def matches_target(self, target: TargetProfile) -> bool:
        return (target.vendor.lower() == "juniper"
                and target.os_family.lower() == "junos"
                and (target.persona is None
                     or target.persona.lower() == "els"))

    def commit_contract(self) -> CommitContract:
        return CommitContract(
            model=CommitModel.CANDIDATE, atomicity=Atomicity.ATOMIC,
            confirm_timeout_seconds=CONFIRM_TIMEOUT_SECONDS,
            confirm_owner=ConfirmOwner.EXECUTOR, abort_on_failure=True,
            lock_guidance="configure exclusive; load set lines into "
                          "candidate; commit confirmed "
                          f"{commit_confirmed_minutes(CONFIRM_TIMEOUT_SECONDS)}"
                          " (Junos timeout unit is minutes; contract "
                          f"confirm_timeout_seconds="
                          f"{CONFIRM_TIMEOUT_SECONDS}) then confirm, or "
                          "rollback 0 to discard candidate; unverified "
                          "guidance until M5 device verification")

    def native_name(self, iface: Interface,
                    issues: list[ValidationIssue]) -> str:
        if iface.native_name:
            return iface.native_name
        digits = re.search(r"(\d+)$", iface.id)
        if iface.type is InterfaceType.SVI and digits:
            return f"irb.{digits.group(1)}"
        if iface.type is InterfaceType.LOOPBACK:
            return "lo0"
        if iface.type is InterfaceType.LAG and digits:
            return f"ae{digits.group(1)}"
        issues.append(self.issue(
            "missing_native_name", f"/interfaces/{iface.id}/native_name",
            f"interface {iface.id} needs native_name on Junos "
            "(canonical id cannot be mapped safely)",
            "set native_name, e.g. ge-0/0/1 or fxp0"))
        return iface.id

    def lag_native_name(self, lag_id: str, native: str | None,
                        issues: list[ValidationIssue]) -> str:
        if native:
            return native
        digits = re.search(r"(\d+)$", lag_id)
        if digits:
            return f"ae{digits.group(1)}"
        issues.append(self.issue(
            "missing_native_name", f"/lags/{lag_id}/native_name",
            f"LAG {lag_id} needs native_name (ae<N>)"))
        return lag_id

    def check_secret_format(self, ref: SecretReference, path: str,
                            issues: list[ValidationIssue]) -> None:
        if ref.required_format is SecretFormat.IOS_TYPE_9:
            issues.append(ValidationIssue(
                code="unsupported_secret_format", path=path,
                message="ios_type_9 secret format cannot be used on Junos",
                fix_hint="use plaintext_at_apply or junos_dollar_9"))

    def vendor_checks(self, doc: IntentDocument,
                      issues: list[ValidationIssue],
                      cov: CoverageTracker) -> None:
        if doc.target.persona and doc.target.persona.lower() != "els":
            issues.append(self.issue(
                "unsupported_feature", "/target/persona",
                f"Junos persona {doc.target.persona!r} is not rendered "
                "in M2; only ELS syntax is generated (non-ELS uses "
                "port-mode/vlan interfaces and would be wrong here)"))
        # External VRF: the Junos binding line lives inside the
        # routing instance, so referencing an external VRF would
        # create an empty routing-instances stanza for an instance
        # this intent does not own (and may not exist / may lack
        # instance-type + RD). Refuse with a precondition error;
        # define the VRF in intent instead. (IOS-XE/EOS reference
        # external VRFs by name only and never create them.)
        external_vrfs = {r.id for r in doc.external_references
                         if r.kind == "vrf"}
        for iface in doc.interfaces:
            if iface.vrf_id in external_vrfs:
                issues.append(self.issue(
                    "external_vrf_precondition",
                    f"/interfaces/{iface.id}/vrf_id",
                    f"interface {iface.id} references external VRF "
                    f"{iface.vrf_id!r}; Junos interface binding is "
                    "inside the routing instance, so rendering it "
                    "would create an empty routing-instances stanza "
                    "for an instance this intent does not own",
                    "define the VRF in intent (vrfs + managed scope, "
                    "with route_distinguisher) or drop the reference"))
        for route in doc.static_routes:
            if route.vrf_id in external_vrfs:
                issues.append(self.issue(
                    "external_vrf_precondition",
                    f"/static_routes/{route.id}/vrf_id",
                    f"static route {route.id} references external VRF "
                    f"{route.vrf_id!r}; Junos route rendering is "
                    "inside the routing instance and would create an "
                    "empty routing-instances stanza",
                    "define the VRF in intent (vrfs + managed scope, "
                    "with route_distinguisher) or drop the reference"))
        # Owned VRF: instance-type vrf without a route-distinguisher
        # is incomplete on Junos; never invent an RD.
        for vrf in doc.vrfs:
            if not vrf.route_distinguisher:
                issues.append(self.issue(
                    "missing_route_distinguisher",
                    f"/vrfs/{vrf.id}/route_distinguisher",
                    f"owned Junos VRF {vrf.name!r} has no "
                    "route_distinguisher; instance-type vrf requires "
                    "an explicit RD and none will be invented",
                    "set route_distinguisher, e.g. \"65000:100\""))
        if doc.stp:
            if doc.stp.priority_vlans:
                intent_vlans = {v.id for v in doc.vlans}
                external_vlans = {r.id for r in doc.external_references
                                  if r.kind == "vlan"}
                uniform = (
                    doc.stp.priority is not None
                    and set(doc.stp.priority_vlans) == intent_vlans
                    and not external_vlans)
                if uniform:
                    # Bridge-wide priority over exactly the intent
                    # VLANs realizes the declared scope: clean.
                    cov.rendered("stp.priority_vlans")
                else:
                    cov.ignored(
                        "stp.priority_vlans",
                        "Junos RSTP/STP bridge-priority is bridge-wide, "
                        "not per-VLAN; declared priority_vlans "
                        f"{sorted(doc.stp.priority_vlans)} diverge from "
                        f"intent VLANs {sorted(intent_vlans)}, so the "
                        "bridge-wide priority would also apply outside "
                        "the declared VLAN scope",
                        behavior_affecting=True)
            if doc.stp.mode is not None and doc.stp.mode.value == "mst" \
                    and doc.stp.priority is not None:
                issues.append(self.issue(
                    "unsupported_feature", "/stp/priority",
                    "MSTP per-instance priority mapping is not modeled "
                    "in M2; refusing to invent an MST instance"))
            for name in ("portfast_default", "bpdu_filter_default"):
                if getattr(doc.stp, name) is not None:
                    cov.ignored(
                        f"stp.{name}",
                        "no Junos global equivalent rendered in M2; "
                        "use per-interface stp_portfast/stp_bpdu_guard",
                        behavior_affecting=True)
        if doc.system and doc.system.aaa \
                and doc.system.aaa.authorization_exec:
            cov.ignored(
                "system.aaa.authorization_exec",
                "Junos has no exec-authorization equivalent; "
                "authentication-order rendered only",
                behavior_affecting=True)
        for iface in doc.interfaces:
            if iface.stp_bpdu_filter is not None:
                issues.append(self.issue(
                    "unsupported_feature",
                    f"/interfaces/{iface.id}/stp_bpdu_filter",
                    "BPDU filter has no Junos equivalent in M2; "
                    "refusing to drop it silently"))
            sc = iface.storm_control
            if sc:
                levels = {v for v in (sc.broadcast_level_percent,
                                      sc.multicast_level_percent,
                                      sc.unicast_level_percent)
                          if v is not None}
                if len(levels) > 1:
                    issues.append(self.issue(
                        "unsupported_feature",
                        f"/interfaces/{iface.id}/storm_control",
                        "Junos storm-control profile is one combined "
                        f"level; distinct per-type levels {sorted(levels)} "
                        "cannot be represented"))
                if sc.action.value == "trap":
                    issues.append(self.issue(
                        "unsupported_feature",
                        f"/interfaces/{iface.id}/storm_control/action",
                        "storm-control action trap has no Junos "
                        "equivalent in M2"))
        for user in (doc.system.users if doc.system else []):
            if user.privilege is not None and user.privilege != 15:
                issues.append(self.issue(
                    "unsupported_feature",
                    f"/system/users/{user.name}/privilege",
                    f"privilege {user.privilege} has no Junos class "
                    "mapping in M2 (only 15 -> super-user)"))

    def show_commands(self, doc: IntentDocument) -> list[str]:
        shows = []
        if doc.vlans:
            shows.append("show vlans")
        if doc.interfaces:
            shows += ["show interfaces terse",
                      "show ethernet-switching interfaces"]
        if doc.lags:
            shows.append("show lacp interfaces")
        if doc.vrfs:
            shows.append("show route instance")
        if doc.static_routes:
            shows.append("show route protocol static")
        if doc.stp:
            shows.append("show spanning-tree bridge")
        if doc.dhcp_snooping or doc.arp_inspection:
            shows.append("show dhcp-security binding")
        return shows

    def serialize(self, program: IrProgram,
                  operation: ArtifactOperation) -> str:
        lines: list[str] = []
        for op in program.ordered(reverse=operation is ArtifactOperation.REMOVE):
            builder = _BUILDERS.get(op.kind)
            if builder is None:
                raise UnsupportedFeatureError(
                    f"ir.{op.kind}", "no Junos serializer for this operation")
            lines.extend(builder(op.params))
        seen: set[str] = set()
        unique = [line for line in lines
                  if not (line in seen or seen.add(line))]
        return "\n".join(unique) + ("\n" if unique else "")


def _quote(text: str) -> str:
    return f'"{text}"' if re.search(r"\s", text) else text


def _logical(native: str, iface_type: str) -> tuple[str, str]:
    """(physical, logical-with-unit) for a native name.

    SVI irb.100 is already logical; ae1/lo0/ge-0/0/1 take unit 0;
    subinterface ge-0/0/1.100 keeps its unit.
    """
    if re.search(r"\.\d+$", native):
        return native.rsplit(".", 1)[0], native
    return native, f"{native}.0"


def _b_vrf(p: dict) -> list[str]:
    lines = [f"set routing-instances {p['name']} instance-type vrf"]
    if p["description"]:
        lines.append(f"set routing-instances {p['name']} description "
                     f"{_quote(p['description'])}")
    if p["rd"]:
        lines.append(f"set routing-instances {p['name']} "
                     f"route-distinguisher {p['rd']}")
    return lines


def _b_vlan(p: dict) -> list[str]:
    lines = [f"set vlans {p['vlan_name']} vlan-id {p['id']}"]
    if p["svi_native"]:
        lines.append(f"set vlans {p['vlan_name']} l3-interface "
                     f"{p['svi_native']}")
    return lines


def _priority(value: int) -> str:
    return "0" if value == 0 else f"{value // 1024}k"


def _b_stp(p: dict) -> list[str]:
    proto = _STP_PROTOCOL.get(p["mode"] or "", "rstp")
    lines = []
    if p["priority"] is not None and p["mode"] != "mst":
        lines.append(f"set protocols {proto} bridge-priority "
                     f"{_priority(p['priority'])}")
    if p["bpdu_guard_default"]:
        lines.append(f"set protocols {proto} bpdu-block-on-edge")
    return lines


def _b_dhcp_snooping(p: dict) -> list[str]:
    lines = []
    for name in p["vlan_names"]:
        if p["enabled"]:
            lines.append(f"set vlans {name} forwarding-options dhcp-security")
            for trusted in p["trusted_native"]:
                logical = _logical(trusted, "physical")[1]
                lines.append(
                    f"set vlans {name} forwarding-options dhcp-security "
                    "group trusted overrides trusted")
                lines.append(
                    f"set vlans {name} forwarding-options dhcp-security "
                    f"group trusted interface {logical}")
        else:
            lines.append(f"delete vlans {name} forwarding-options "
                         "dhcp-security")
    return lines


def _b_arp_inspection(p: dict) -> list[str]:
    lines = []
    for name in p["vlan_names"]:
        if p["enabled"]:
            lines.append(f"set vlans {name} forwarding-options "
                         "dhcp-security arp-inspection")
            for trusted in p["trusted_native"]:
                logical = _logical(trusted, "physical")[1]
                lines.append(
                    f"set vlans {name} forwarding-options dhcp-security "
                    "group trusted overrides trusted")
                lines.append(
                    f"set vlans {name} forwarding-options dhcp-security "
                    f"group trusted interface {logical}")
        else:
            lines.append(f"delete vlans {name} forwarding-options "
                         "dhcp-security arp-inspection")
    return lines


def _b_port_channel(p: dict) -> list[str]:
    number = re.search(r"(\d+)$", p["native_name"])
    count = number.group(1) if number else "1"
    lines = [f"set chassis aggregated-devices ethernet device-count {count}"]
    if p["lacp_mode"] in ("active", "passive"):
        lines.append(f"set interfaces {p['native_name']} "
                     f"aggregated-ether-options lacp {p['lacp_mode']}")
    return lines


def _b_interface(p: dict) -> list[str]:
    native = p["native_name"]
    physical, logical = _logical(native, p["type"])
    unit = logical.rsplit(".", 1)[1]
    lines: list[str] = []
    if p["replaced"]:
        # Whole-resource reset: delete the whole physical/logical
        # interface first (field-partial replaced already refused by
        # the compiler, ADR 0002 applies to every vendor).
        lines.append(f"delete interfaces {physical}"
                     if p["type"] != "svi"
                     else f"delete interfaces irb unit {unit}")
    if p["description"]:
        lines.append(f"set interfaces {physical} description "
                     f"{_quote(p['description'])}")
    if p["native_vlan"]:
        lines.append(f"set interfaces {physical} native-vlan-id "
                     f"{p['native_vlan']}")
    if p["mtu_value"] and p["mtu_kind"] == "l2_frame":
        lines.append(f"set interfaces {physical} mtu {p['mtu_value']}")
    if p["channel_group"]:
        lines.append(f"set interfaces {physical} ether-options 802.3ad "
                     f"{p['channel_group']['lag_native']}")
    base = f"set interfaces {physical} unit {unit}"
    if p["encapsulation_vlan"]:
        lines.append(f"{base} vlan-id {p['encapsulation_vlan']}")
    if p["mode"] == "access":
        lines.append(f"{base} family ethernet-switching "
                     "interface-mode access")
        if p["access_vlan_name"]:
            lines.append(f"{base} family ethernet-switching vlan members "
                         f"{p['access_vlan_name']}")
    elif p["mode"] == "trunk":
        lines.append(f"{base} family ethernet-switching "
                     "interface-mode trunk")
        if p["allowed_vlan_names"]:
            if p["allowed_mode"] == "replace" and not p["replaced"]:
                # Junos set is additive for list members; replace
                # semantics need the explicit delete first.
                lines.append(
                    f"delete interfaces {physical} unit {unit} family "
                    "ethernet-switching vlan members")
            for name in p["allowed_vlan_names"]:
                lines.append(f"{base} family ethernet-switching vlan "
                             f"members {name}")
    if p["storm_control"]:
        sc = p["storm_control"]
        levels = [v for v in (sc.get("broadcast_level_percent"),
                              sc.get("multicast_level_percent"),
                              sc.get("unicast_level_percent")) if v is not None]
        profile = "storm-" + re.sub(r"[^A-Za-z0-9_-]", "-", p["id"])
        level = levels[0]
        lines.append(
            f"set forwarding-options storm-control-profiles {profile} "
            f"all bandwidth-percentage {level:g}")
        if sc.get("broadcast_level_percent") is None:
            lines.append(
                f"set forwarding-options storm-control-profiles {profile} "
                "all no-broadcast")
        if sc.get("multicast_level_percent") is None:
            lines.append(
                f"set forwarding-options storm-control-profiles {profile} "
                "all no-multicast")
        if sc.get("unicast_level_percent") is None:
            lines.append(
                f"set forwarding-options storm-control-profiles {profile} "
                "all no-unknown-unicast")
        if sc.get("action") == "shutdown":
            lines.append(
                f"set forwarding-options storm-control-profiles {profile} "
                "action-shutdown")
        lines.append(f"{base} family ethernet-switching storm-control "
                     f"{profile}")
    if p["mtu_value"] and p["mtu_kind"] == "ip_mtu":
        lines.append(f"{base} family inet mtu {p['mtu_value']}")
    for cidr in p["ipv4"]:
        lines.append(f"{base} family inet address {cidr}")
    for cidr in p["ipv6"]:
        lines.append(f"{base} family inet6 address {cidr}")
    if p["vrf"]:
        # Binding lives inside the routing instance on Junos. Only
        # owned VRFs reach here: external VRF references are refused
        # in vendor_checks (they would create an empty stanza).
        lines.append(f"set routing-instances {p['vrf']} interface {logical}")
    proto = _STP_PROTOCOL.get(p["stp_mode"] or "", "rstp")
    if p["stp_portfast"] or p["stp_bpdu_guard"]:
        lines.append(f"set protocols {proto} interface {logical} edge")
    if p["stp_bpdu_guard"]:
        lines.append(f"set protocols {proto} bpdu-block-on-edge")
    if p["stp_root_guard"]:
        lines.append(f"set protocols {proto} interface {logical} "
                     "no-root-port")
    if not p["enabled"]:
        lines.append(f"set interfaces {physical} disable"
                     if p["type"] != "svi"
                     else f"set interfaces irb unit {unit} disable")
    return lines


def _b_routing_global(p: dict) -> list[str]:
    return []  # Junos routing is always on; no global enable lines.


def _route_lines(p: dict, negate: bool = False) -> list[str]:
    network = ipaddress.ip_network(p["prefix"], strict=False)
    verb = "delete" if negate else "set"
    prefix = (f"{verb} routing-instances {p['vrf']} routing-options "
              f"static route {network}" if p["vrf"]
              else f"{verb} routing-options static route {network}")
    lines = []
    if p["next_hop"] and p["egress"]:
        logical = _logical(p["egress"], "physical")[1]
        lines.append(f"{prefix} qualified-next-hop {p['next_hop']} "
                     f"interface {logical}")
    elif p["next_hop"]:
        lines.append(f"{prefix} next-hop {p['next_hop']}")
    elif p["egress"]:
        logical = _logical(p["egress"], "physical")[1]
        lines.append(f"{prefix} next-hop {logical}")
    if p["distance"] is not None and not negate:
        lines.append(f"{prefix} preference {p['distance']}")
    return lines


def _b_system(p: dict) -> list[str]:
    lines = []
    if p["hostname"]:
        lines.append(f"set system host-name {p['hostname']}")
    if p["domain_name"]:
        lines.append(f"set system domain-name {p['domain_name']}")
    for server in p["dns_servers"]:
        lines.append(f"set system name-server {server}")
    for server in p["ntp_servers"]:
        lines.append(f"set system ntp server {server}")
    for server in p["syslog_servers"]:
        lines.append(f"set system syslog host {server} any any")
    if p["snmp_community"]:
        lines.append(f"set snmp community {p['snmp_community']} "
                     "authorization read-only")
    for user in p["users"]:
        if user["privilege"] == 15:
            lines.append(f"set system login user {user['name']} "
                         "class super-user")
        if user["secret"]:
            kind = "encrypted-password" \
                if user["format"] == "junos_dollar_9" \
                else "plain-text-password"
            lines.append(f"set system login user {user['name']} "
                         f"authentication {kind} {user['secret']}")
    aaa = p["aaa"]
    if aaa and aaa["enabled"]:
        order = {"local": ["password"],
                 "tacacs": ["tacplus", "password"],
                 "radius": ["radius", "password"]}[aaa["method"]]
        for method in order:
            lines.append(f"set system authentication-order {method}")
    elif aaa:
        lines.append("delete system authentication-order")
    return lines


def _b_interface_remove(p: dict) -> list[str]:
    native = p["native_name"]
    physical, logical = _logical(native, p["type"])
    unit = logical.rsplit(".", 1)[1]
    if p["type"] == "svi":
        lines = []
        if p["vlan_name"]:
            lines.append(f"delete vlans {p['vlan_name']} l3-interface")
        lines.append(f"delete interfaces irb unit {unit}")
        return lines
    if p["type"] in ("lag", "loopback", "tunnel"):
        return [f"delete interfaces {physical}"]
    # Physical port cannot be deleted: remove its logical unit and
    # disable the physical interface. Physical vs logical explicit.
    return [f"delete interfaces {physical} unit {unit}",
            f"set interfaces {physical} disable"]



def _b_system_remove(p: dict) -> list[str]:
    lines = []
    aaa = p["aaa"]
    if aaa and aaa["enabled"]:
        lines.append("delete system authentication-order")
    for user in p["users"]:
        lines.append(f"delete system login user {user['name']}")
    if p["snmp_community"]:
        lines.append(f"delete snmp community {p['snmp_community']}")
    for server in p["syslog_servers"]:
        lines.append(f"delete system syslog host {server}")
    for server in p["ntp_servers"]:
        lines.append(f"delete system ntp server {server}")
    for server in p["dns_servers"]:
        lines.append(f"delete system name-server {server}")
    if p["domain_name"]:
        lines.append("delete system domain-name")
    if p["hostname"]:
        lines.append("delete system host-name")
    return lines


def _b_stp_remove(p: dict) -> list[str]:
    root = "mstp" if p["mode"] == "mst" else "rstp"
    lines = [f"delete protocols {root}"]
    if p["bpdu_guard_default"]:
        lines.append("delete protocols rstp bpdu-block-on-edge")
    return lines


def _b_dhcp_snooping_remove(p: dict) -> list[str]:
    return [f"delete vlans {name} forwarding-options dhcp-security"
            for name in p.get("vlan_names", [])]


def _b_arp_inspection_remove(p: dict) -> list[str]:
    return [f"delete vlans {name} forwarding-options dhcp-security "
            "arp-inspection" for name in p.get("vlan_names", [])]

_BUILDERS: dict[str, Callable[[dict], list[str]]] = {
    "vrf.definition": _b_vrf,
    "vlan.create": _b_vlan,
    "stp.global": _b_stp,
    "dhcp_snooping.global": _b_dhcp_snooping,
    "arp_inspection.global": _b_arp_inspection,
    "lag.port_channel": _b_port_channel,
    "interface.configure": _b_interface,
    "routing.global": _b_routing_global,
    "static_route.create": lambda p: _route_lines(p),
    "system.configure": _b_system,
    "static_route.remove": lambda p: _route_lines(p, negate=True),
    "interface.remove": _b_interface_remove,
    "lag.remove": lambda p: (
        [f"delete interfaces {m} ether-options 802.3ad"
         for m in p["member_native"]]
        + [f"delete interfaces {p['native_name']}"]),
    "vlan.remove": lambda p: [f"delete vlans {p['vlan_name']}"],
    "vrf.remove": lambda p: [f"delete routing-instances {p['name']}"],
    "system.remove": _b_system_remove,
    "stp.remove": _b_stp_remove,
    "dhcp_snooping.remove": _b_dhcp_snooping_remove,
    "arp_inspection.remove": _b_arp_inspection_remove,
}
