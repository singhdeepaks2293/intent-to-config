"""Arista EOS renderer plugin (M2, P1 domains only).

Support state is ``generated`` at best: golden-tested, never
device-verified (M5). CLI text artifact; apply guidance is an EOS
configuration session (``configure session`` + ``commit``), atomicity
``session``, unverified until M5.

Honest partials (loud, never invented): CoPP unsupported; DAI validate
checks unsupported; STP ``pvst`` unsupported (EOS modes are
mstp/rapid-pvst/rstp); storm-control ``trap`` action unsupported
(EOS shutdown path is errdisable cause storm-control); secret formats
other than plaintext_at_apply unsupported.
"""

from __future__ import annotations

import ipaddress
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
from ._p1 import P1PluginBase, vlan_list

PLUGIN_NAME = "arista-eos"
PLUGIN_VERSION = "0.1.0"


class EosPlugin(P1PluginBase):
    name = PLUGIN_NAME
    version = PLUGIN_VERSION
    target = TargetProfile(vendor="arista", os_family="eos")
    artifact_type_value = "cli_text"
    feature_overrides = {
        "interfaces.storm_control": (
            SupportState.PARTIAL,
            "per-type percent levels; shutdown via errdisable cause "
            "storm-control; trap action unsupported"),
        "stp": (SupportState.PARTIAL,
                "rapid-pvst/mst rendered; pvst unsupported on EOS"),
    }

    def matches_target(self, target: TargetProfile) -> bool:
        return (target.vendor.lower() == "arista"
                and target.os_family.lower() == "eos")

    def commit_contract(self) -> CommitContract:
        return CommitContract(
            model=CommitModel.SESSION, atomicity=Atomicity.SESSION,
            confirm_owner=ConfirmOwner.EXECUTOR, abort_on_failure=True,
            lock_guidance="configure session <name> ... commit applies "
                          "the session atomically; commit timer can "
                          "auto-rollback if unconfirmed; unverified "
                          "guidance until M5 device verification")

    def native_name(self, iface: Interface,
                    issues: list[ValidationIssue]) -> str:
        if iface.native_name:
            return iface.native_name
        digits = re.search(r"(\d+)$", iface.id)
        if iface.type is InterfaceType.SVI and digits:
            return f"Vlan{digits.group(1)}"
        if iface.type is InterfaceType.LOOPBACK and digits:
            return f"Loopback{digits.group(1)}"
        if iface.type is InterfaceType.LAG and digits:
            return f"Port-Channel{digits.group(1)}"
        issues.append(self.issue(
            "missing_native_name", f"/interfaces/{iface.id}/native_name",
            f"interface {iface.id} needs native_name on EOS "
            "(canonical id cannot be mapped safely)",
            "set native_name, e.g. Ethernet1 or Management1"))
        return iface.id

    def lag_native_name(self, lag_id: str, native: str | None,
                        issues: list[ValidationIssue]) -> str:
        if native:
            return native
        digits = re.search(r"(\d+)$", lag_id)
        if digits:
            return f"Port-Channel{digits.group(1)}"
        issues.append(self.issue(
            "missing_native_name", f"/lags/{lag_id}/native_name",
            f"LAG {lag_id} needs native_name (Port-Channel<N>)"))
        return lag_id

    def check_secret_format(self, ref: SecretReference, path: str,
                            issues: list[ValidationIssue]) -> None:
        if ref.required_format is not SecretFormat.PLAINTEXT_AT_APPLY:
            issues.append(ValidationIssue(
                code="unsupported_secret_format", path=path,
                message=f"{ref.required_format.value} secret format cannot "
                        "be used on EOS; only plaintext_at_apply is "
                        "rendered (executor substitutes at apply time)",
                fix_hint="use plaintext_at_apply"))

    def vendor_checks(self, doc: IntentDocument,
                      issues: list[ValidationIssue],
                      cov: CoverageTracker) -> None:
        if doc.stp and doc.stp.mode is not None \
                and doc.stp.mode.value == "pvst":
            issues.append(self.issue(
                "unsupported_feature", "/stp/mode",
                "STP mode pvst is not an EOS mode (mstp/rapid-pvst/rstp); "
                "refusing to approximate"))
        for iface in doc.interfaces:
            sc = iface.storm_control
            if sc and sc.action.value == "trap":
                issues.append(self.issue(
                    "unsupported_feature",
                    f"/interfaces/{iface.id}/storm_control/action",
                    "storm-control action trap has no EOS equivalent in "
                    "M2 (shutdown maps to errdisable cause storm-control)"))

    def show_commands(self, doc: IntentDocument) -> list[str]:
        shows = []
        if doc.vlans:
            shows.append("show vlan")
        if doc.interfaces:
            shows += ["show interfaces status", "show ip interface brief"]
        if doc.lags:
            shows.append("show port-channel summary")
        if doc.vrfs:
            shows.append("show vrf")
        if doc.static_routes:
            shows.append("show ip route static")
        if doc.stp:
            shows.append("show spanning-tree")
        if doc.dhcp_snooping:
            shows.append("show ip dhcp snooping")
        if doc.arp_inspection:
            shows.append("show ip arp inspection")
        return shows

    def serialize(self, program: IrProgram,
                  operation: ArtifactOperation) -> str:
        lines: list[str] = []
        for op in program.ordered(reverse=operation is ArtifactOperation.REMOVE):
            builder = _BUILDERS.get(op.kind)
            if builder is None:
                raise UnsupportedFeatureError(
                    f"ir.{op.kind}", "no EOS serializer for this operation")
            built = builder(op.params)
            if built:
                lines.extend(built)
                lines.append("!")
        return "\n".join(lines) + ("\n" if lines else "")


def _block(header: str, children: list[str]) -> list[str]:
    return [header] + [f"   {line}" for line in children]


def _b_vrf(p: dict) -> list[str]:
    children = []
    if p["description"]:
        children.append(f"description {p['description']}")
    if p["rd"]:
        children.append(f"rd {p['rd']}")
    return _block(f"vrf instance {p['name']}", children)


def _b_vlan(p: dict) -> list[str]:
    return _block(f"vlan {p['id']}",
                  [f"name {p['name']}"] if p["name"] else [])


def _b_stp(p: dict) -> list[str]:
    lines = []
    if p["mode"]:
        lines.append(f"spanning-tree mode {p['mode'].replace('_', '-')}")
    if p["priority"] is not None:
        lines.append(f"spanning-tree vlan {vlan_list(p['priority_vlans'])} "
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
        lines.append(f"ip dhcp snooping vlan {vlan_list(p['vlans'])}")
    return lines


def _b_arp_inspection(p: dict) -> list[str]:
    if not p["enabled"]:
        return [f"no ip arp inspection vlan {vlan_list(p['vlans'])}"] \
            if p["vlans"] else []
    return [f"ip arp inspection vlan {vlan_list(p['vlans'])}"] \
        if p["vlans"] else []


def _b_port_channel(p: dict) -> list[str]:
    return [f"interface {p['native_name']}"]


def _level(value: float) -> str:
    return f"{value:g}"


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
        children.append("switchport mode trunk")
        if p["allowed_vlans"]:
            add = "add " if p["allowed_mode"] == "add" else ""
            children.append("switchport trunk allowed vlan "
                            f"{add}{vlan_list(p['allowed_vlans'])}")
        if p["native_vlan"]:
            children.append(f"switchport trunk native vlan {p['native_vlan']}")
    elif p["mode"] == "routed" and p["type"] == "physical":
        children.append("no switchport")
    if p["encapsulation_vlan"]:
        children.append(f"encapsulation dot1q vlan {p['encapsulation_vlan']}")
    if p["mtu_value"]:
        children.append(f"mtu {p['mtu_value']}" if p["mtu_kind"] == "l2_frame"
                        else f"ip mtu {p['mtu_value']}")
    # VRF binding BEFORE addressing: moving VRF removes interface IPs.
    if p["vrf"]:
        children.append(f"vrf forwarding {p['vrf']}")
    for cidr in p["ipv4"]:
        children.append(f"ip address {cidr}")
    for cidr in p["ipv6"]:
        children.append(f"ipv6 address {cidr}")
    if p["channel_group"]:
        children.append(f"channel-group {p['channel_group']['number']} "
                        f"mode {p['channel_group']['mode']}")
    if p["storm_control"]:
        sc = p["storm_control"]
        for kind, eos_kind in (("broadcast", "broadcast"),
                               ("multicast", "multicast"),
                               ("unicast", "unknown-unicast")):
            level = sc.get(f"{kind}_level_percent")
            if level is not None:
                children.append(
                    f"storm-control {eos_kind} level {_level(level)}")
        # action shutdown is the global errdisable cause, emitted by the
        # routing.global builder's companion op below via params flag.
    if p["stp_portfast"] is not None:
        children.append("spanning-tree portfast" if p["stp_portfast"]
                        else "no spanning-tree portfast")
    if p["stp_root_guard"] is not None:
        children.append("spanning-tree guard root" if p["stp_root_guard"]
                        else "no spanning-tree guard root")
    if p["stp_bpdu_guard"] is not None:
        children.append("spanning-tree bpduguard enable"
                        if p["stp_bpdu_guard"]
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
    if p["storm_control"] and p["storm_control"].get("action") == "shutdown":
        # Global EOS mechanism for storm shutdown; emitted before the
        # interface block so it is not read as an interface subcommand.
        lines.append("errdisable detect cause storm-control")
    lines.extend(_block(f"interface {p['native_name']}", children))
    return lines


def _b_routing_global(p: dict) -> list[str]:
    lines = []
    if p["ip_routing"]:
        lines.append("ip routing")
        for vrf in p["vrfs"]:
            lines.append(f"ip routing vrf {vrf}")
    if p["ipv6_routing"]:
        lines.append("ipv6 unicast-routing")
        for vrf in p["vrfs"]:
            lines.append(f"ipv6 unicast-routing vrf {vrf}")
    return lines


def _route_line(p: dict, negate: bool = False) -> list[str]:
    network = ipaddress.ip_network(p["prefix"], strict=False)
    tail = " ".join(x for x in (p["egress"] or "", p["next_hop"] or "") if x)
    if p["distance"] is not None:
        tail += f" {p['distance']}"
    vrf = f"vrf {p['vrf']} " if p["vrf"] else ""
    proto = "ip" if network.version == 4 else "ipv6"
    line = f"{proto} route {vrf}{network} {tail}"
    return [("no " + line) if negate else line]


def _b_system(p: dict) -> list[str]:
    lines = []
    if p["hostname"]:
        lines.append(f"hostname {p['hostname']}")
    if p["domain_name"]:
        lines.append(f"dns domain {p['domain_name']}")
    for server in p["dns_servers"]:
        lines.append(f"ip name-server {server}")
    for server in p["ntp_servers"]:
        lines.append(f"ntp server {server}")
    for server in p["syslog_servers"]:
        lines.append(f"logging host {server}")
    if p["snmp_community"]:
        lines.append(f"snmp-server community {p['snmp_community']} ro")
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
            method = {"local": "local", "tacacs": "group tacacs+ local",
                      "radius": "group radius local"}[aaa["method"]]
            lines.append(f"aaa authentication login default {method}")
            if aaa["authorization_exec"]:
                lines.append(f"aaa authorization exec default {method}")
        else:
            lines.append("no aaa authentication login default")
    return lines



def _negate_lines(lines: list[str]) -> list[str]:
    return ["no " + ln for ln in lines if not ln.startswith("no ")]


def _b_system_remove(p: dict) -> list[str]:
    lines = []
    aaa = p["aaa"]
    if aaa and aaa["enabled"]:
        if aaa["authorization_exec"]:
            lines.append("no aaa authorization exec default")
        lines.append("no aaa authentication login default")
    for user in p["users"]:
        lines.append(f"no username {user['name']}")
    if p["snmp_community"]:
        lines.append(f"no snmp-server community {p['snmp_community']} ro")
    for server in p["syslog_servers"]:
        lines.append(f"no logging host {server}")
    for server in p["ntp_servers"]:
        lines.append(f"no ntp server {server}")
    for server in p["dns_servers"]:
        lines.append(f"no ip name-server {server}")
    if p["domain_name"]:
        lines.append(f"no dns domain {p['domain_name']}")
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
    "static_route.remove": lambda p: _route_line(p, negate=True),
    # Physical/logical distinction explicit: logical interfaces (SVI,
    # Port-Channel, Loopback, Tunnel) are deleted; physical/management
    # ports cannot be deleted, they are defaulted and shut down.
    "interface.remove": lambda p: (
        [f"no interface {p['native_name']}"]
        if p["type"] in ("svi", "lag", "loopback", "tunnel")
        else [f"default interface {p['native_name']}",
              f"interface {p['native_name']}", "   shutdown"]),
    "lag.remove": _b_lag_remove,
    "system.remove": _b_system_remove,
    "stp.remove": lambda p: _negate_lines(_b_stp(p)),
    "dhcp_snooping.remove": lambda p: (
        [f"no ip dhcp snooping vlan {vlan_list(p['vlans'])}"]
        if p["vlans"] else []) + ["no ip dhcp snooping"],
    "arp_inspection.remove": lambda p: (
        [f"no ip arp inspection vlan {vlan_list(p['vlans'])}"]
        if p["vlans"] else []),
    "vlan.remove": lambda p: [f"no vlan {p['id']}"],
    "vrf.remove": lambda p: [f"no vrf instance {p['name']}"],
}
