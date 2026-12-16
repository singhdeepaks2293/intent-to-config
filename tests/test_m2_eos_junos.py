"""M2: EOS + Junos plugins, semantic equivalence, destructive regression.

Semantic equivalence: the same canonical intent fixture is rendered to
IOS-XE, EOS and Junos (only target + native names change, via the
retarget table in scripts/regenerate_goldens.py) and *semantic facts*
extracted from each payload — VLAN ids, trunk allowed set, SVI address,
static next-hop/VRF, VRF membership, LAG members, STP priority — must
be equal across vendors. Golden text alone would not prove that.
"""

from __future__ import annotations

import copy
import json
import pathlib
import re
import sys

import pytest
import yaml

from intent_to_config import compile_intent
from intent_to_config.artifact import Operation
from intent_to_config.capability import Disposition
from intent_to_config.errors import IntentValidationError

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden"
sys.path.insert(0, str(ROOT / "scripts"))
from generate_capability_matrix import build_matrix  # noqa: E402
from regenerate_goldens import render_case, retarget, vendor_golden_cases  # noqa: E402

PLUGINS = ["cisco-iosxe", "arista-eos", "juniper-junos"]
NEW_PLUGINS = ["arista-eos", "juniper-junos"]

# native name -> canonical interface id, per vendor (test oracle).
NATIVE_TO_ID = {
    "cisco-iosxe": {"GigabitEthernet0/0": "mgmt0",
                    "GigabitEthernet1/0/1": "uplink1",
                    "GigabitEthernet1/0/2": "access1",
                    "GigabitEthernet1/0/3": "member1",
                    "GigabitEthernet1/0/4": "member2",
                    "TenGigabitEthernet1/1/1": "uplink1",
                    "Vlan100": "svi100"},
    "arista-eos": {"Management1": "mgmt0", "Ethernet1": "uplink1",
                   "Ethernet2": "access1", "Ethernet3": "member1",
                   "Ethernet4": "member2", "Vlan100": "svi100"},
    "juniper-junos": {"fxp0": "mgmt0", "fxp0.0": "mgmt0",
                      "ge-0/0/1": "uplink1", "ge-0/0/1.0": "uplink1",
                      "ge-0/0/2": "access1", "ge-0/0/2.0": "access1",
                      "ge-0/0/3": "member1", "ge-0/0/4": "member2",
                      "irb.100": "svi100"},
}


def load(stem: str) -> dict:
    return yaml.safe_load((GOLDEN / f"{stem}.intent.yaml").read_text())


def render(stem: str, plugin: str, operation: Operation = Operation.RENDER,
           allow_ignored_fields=()):
    return compile_intent(retarget(load(stem), plugin),
                          operation=operation, plugin_name=plugin,
                          allow_ignored_fields=allow_ignored_fields)


def expand_vlans(text: str) -> set[int]:
    out: set[int] = set()
    for part in text.split(","):
        if "-" in part:
            lo, hi = part.split("-")
            out.update(range(int(lo), int(hi) + 1))
        elif part:
            out.add(int(part))
    return out


def facts(plugin: str, payload: str) -> dict:
    """Extract vendor-neutral semantic facts from a payload."""
    f: dict = {}
    native_to_id = NATIVE_TO_ID[plugin]
    if plugin in ("cisco-iosxe", "arista-eos"):
        f["vlans"] = {int(v) for v in re.findall(r"(?m)^vlan (\d+)$", payload)}
        blocks = re.split(r"(?m)^interface ", payload)[1:]
        for block in blocks:
            native = block.splitlines()[0].strip()
            cid = native_to_id.get(native, native)
            m = re.search(r"switchport trunk allowed vlan (?:add )?([\d,-]+)",
                          block)
            if m:
                f["trunk_allowed"] = expand_vlans(m.group(1))
            m = re.search(r"switchport access vlan (\d+)", block)
            if m:
                f["access_vlan"] = int(m.group(1))
            if native == "Vlan100":
                m = re.search(r"ip address (\d+\.\d+\.\d+\.\d+)", block)
                if m:
                    f["svi_ipv4"] = m.group(1)
            m = re.search(r"vrf forwarding (\S+)", block)
            if m:
                f.setdefault("vrf_members", {})[cid] = m.group(1)
            if "channel-group" in block:
                f.setdefault("lag_members", set()).add(cid)
        m = re.search(r"(?m)^ip route (?:vrf (\S+) )?"
                      r"0\.0\.0\.0(?: 0\.0\.0\.0|/0) (\d+\.\d+\.\d+\.\d+)",
                      payload)
        if m:
            f["static_default"] = (m.group(1), m.group(2))
        m = re.search(r"spanning-tree vlan [\d,-]+ priority (\d+)", payload)
        if m:
            f["stp_priority"] = int(m.group(1))
    else:  # juniper-junos set lines
        name_to_id = {name: int(vid) for name, vid in
                      re.findall(r"(?m)^set vlans (\S+) vlan-id (\d+)$",
                                 payload)}
        f["vlans"] = set(name_to_id.values())
        trunk = [name_to_id[n] for n in re.findall(
            r"interface-mode trunk\n(?:delete .*\n)?"
            r"(?:set interfaces \S+ unit 0 family ethernet-switching "
            r"vlan members (\S+)\n?)+", payload)]
        # Simpler: all members lines after a trunk-mode line's interface.
        trunk_ifaces = set(re.findall(
            r"(?m)^set interfaces (\S+) unit 0 family ethernet-switching "
            r"interface-mode trunk$", payload))
        members = set()
        for iface, name in re.findall(
                r"(?m)^set interfaces (\S+) unit 0 family "
                r"ethernet-switching vlan members (\S+)$", payload):
            if iface in trunk_ifaces:
                members.add(name_to_id[name])
            else:
                f["access_vlan"] = name_to_id[name]
        if members:
            f["trunk_allowed"] = members
        m = re.search(r"set interfaces irb unit 100 family inet address "
                      r"(\d+\.\d+\.\d+\.\d+)", payload)
        if m:
            f["svi_ipv4"] = m.group(1)
        for vrf, native in re.findall(
                r"(?m)^set routing-instances (\S+) interface (\S+)$", payload):
            f.setdefault("vrf_members", {})[
                native_to_id.get(native, native)] = vrf
        f["lag_members"] = {native_to_id.get(n, n) for n in re.findall(
            r"(?m)^set interfaces (\S+) ether-options 802\.3ad ae\d+$",
            payload)} or f.get("lag_members", set())
        m = re.search(r"(?:set routing-instances (\S+) )?routing-options "
                      r"static route 0\.0\.0\.0/0 next-hop "
                      r"(\d+\.\d+\.\d+\.\d+)", payload)
        if m:
            f["static_default"] = (m.group(1), m.group(2))
        m = re.search(r"bridge-priority (\d+)k", payload)
        if m:
            f["stp_priority"] = int(m.group(1)) * 1024
    return {k: v for k, v in f.items() if v not in (set(), {}, None)}


# --- goldens -------------------------------------------------------------------

@pytest.mark.parametrize(
    "intent_path,golden_path,operation,plugin", vendor_golden_cases(),
    ids=lambda p: p.name if hasattr(p, "name") else str(p))
def test_vendor_golden_byte_exact(intent_path, golden_path, operation, plugin):
    assert render_case(intent_path, operation, plugin) == \
        golden_path.read_text(encoding="utf-8")


def test_iosxe_goldens_unchanged_by_m2():
    # Pre-M2 IOS-XE fixtures still render byte-identical to their
    # committed goldens (M2 added plugins; it did not re-baseline IOS-XE).
    for stem in ("basic-l2-l3", "lag", "remove-basic", "stp-security",
                 "system-services", "trunk-svi-vrf"):
        assert render_case(GOLDEN / f"{stem}.intent.yaml",
                           Operation.REMOVE if stem.startswith("remove-")
                           else Operation.RENDER) == \
            (GOLDEN / f"{stem}.iosxe.txt").read_text(encoding="utf-8")


# --- semantic equivalence --------------------------------------------------------

@pytest.mark.parametrize("stem,expected", [
    ("basic-l2-l3", {
        "vlans": {100, 200}, "trunk_allowed": {100, 200},
        "access_vlan": 100, "svi_ipv4": "10.0.100.1",
        "static_default": (None, "192.168.10.1")}),
    ("trunk-svi-vrf", {
        "vlans": {100}, "trunk_allowed": {100},
        "svi_ipv4": "10.0.100.1",
        "vrf_members": {"mgmt0": "mgmt-vrf", "svi100": "TENANT-A"},
        "static_default": ("TENANT-A", "10.0.100.254")}),
    ("shared-lag-stp-security", {
        "vlans": {100}, "trunk_allowed": {100}, "access_vlan": 100,
        "svi_ipv4": "10.0.100.1",
        "lag_members": {"member1", "member2"},
        "stp_priority": 4096,
        "static_default": (None, "192.168.10.1")}),
])
def test_semantic_equivalence_across_vendors(stem, expected):
    per_vendor = {plugin: facts(plugin, render(stem, plugin).payload)
                  for plugin in PLUGINS}
    for plugin, vendor_facts in per_vendor.items():
        for key, value in expected.items():
            assert vendor_facts.get(key) == value, \
                f"{stem} {plugin} {key}: {vendor_facts.get(key)} != {value}"
    # And the shared fact subset is identical across all three vendors.
    for key in expected:
        values = [per_vendor[p][key] for p in PLUGINS]
        assert values[0] == values[1] == values[2], (stem, key, values)


# --- artifact contracts ----------------------------------------------------------

def test_eos_artifact_contract():
    result = render("basic-l2-l3", "arista-eos")
    artifact = result.plan.artifacts[0]
    assert artifact.artifact_type.value == "cli_text"
    assert artifact.commit_contract.model.value == "session"
    assert artifact.commit_contract.atomicity.value == "session"
    assert "configure session" in artifact.commit_contract.lock_guidance
    assert artifact.commit_contract.guidance_status.value == \
        "unverified_until_m5"
    assert artifact.provenance.renderer_name == "arista-eos"


def test_junos_artifact_contract():
    result = render("basic-l2-l3", "juniper-junos")
    artifact = result.plan.artifacts[0]
    assert artifact.artifact_type.value == "cli_set_lines"
    assert artifact.commit_contract.model.value == "candidate"
    assert artifact.commit_contract.confirm_timeout_seconds == 300
    # Junos commit confirmed takes minutes: 300s -> exact command form.
    assert "commit confirmed 5" in artifact.commit_contract.lock_guidance
    assert "commit confirmed 300" not in artifact.commit_contract.lock_guidance
    assert "rollback" in artifact.commit_contract.lock_guidance
    assert artifact.commit_contract.guidance_status.value == \
        "unverified_until_m5"
    assert artifact.provenance.renderer_name == "juniper-junos"
    assert all(line.startswith(("set ", "delete "))
               for line in result.payload.splitlines())


def test_capability_matrix_three_vendors_capped():
    committed = json.loads(
        (ROOT / "docs" / "capability-matrix.json").read_text())
    assert committed == build_matrix()
    assert set(committed["plugins"]) == set(PLUGINS)
    for plugin, entry in committed["plugins"].items():
        states = {f["feature"]: f["state"] for f in entry["features"]}
        assert "device_verified" not in states.values(), plugin
        assert states["interfaces.trunk"] == "generated", plugin
        assert states["operation.diff"] == "partial"  # M3 generated subset, plugin
        for feature in entry["features"]:
            if feature["state"] in ("generated", "partial"):
                assert feature["evidence_fixtures"], (plugin, feature)
    for plugin in NEW_PLUGINS:
        states = {f["feature"]: f["state"]
                  for f in committed["plugins"][plugin]["features"]}
        assert states["copp"] == "unsupported", plugin
        assert states["arp_inspection"] == "partial", plugin


# --- destructive regression, per vendor ------------------------------------------

def basic(plugin: str) -> dict:
    intent = {
        "intent_version": "1.0",
        "metadata": {"name": "m2-test"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [
            {"resource_id": "interfaces.mgmt0", "mode": "merged"},
            {"resource_id": "interfaces.uplink1", "mode": "merged",
             "field_semantics": {"allowed_vlans": "replace"}},
            {"resource_id": "vlans.100", "mode": "merged"},
        ]},
        "interfaces": [
            {"id": "mgmt0", "native_name": "GigabitEthernet0/0",
             "type": "management", "management": True, "mode": "routed",
             "ipv4_addresses": ["192.168.10.2/24"]},
            {"id": "uplink1", "native_name": "GigabitEthernet1/0/1",
             "type": "physical", "mode": "trunk", "allowed_vlans": [100]},
        ],
        "vlans": [{"id": 100, "name": "users"}],
    }
    return retarget(intent, plugin)


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_field_partial_replaced_refused(plugin):
    intent = basic(plugin)
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.uplink1", "mode": "replaced",
        "fields": ["allowed_vlans"]}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name=plugin)
    assert "replaced_field_partial_scope" in \
        [i.code for i in exc.value.issues]


@pytest.mark.parametrize("plugin,reset", [
    ("arista-eos", "default interface Ethernet1"),
    ("juniper-junos", "delete interfaces ge-0/0/1"),
])
def test_whole_replaced_resets_first(plugin, reset):
    intent = basic(plugin)
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.uplink1", "mode": "replaced"}
    result = compile_intent(intent, plugin_name=plugin)
    assert reset in result.payload
    assert any("wiping unmanaged" in w or "resets the whole" in w
               for w in result.plan.artifacts[0].warnings)


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_trunk_replace_warned_and_enforced(plugin):
    result = compile_intent(basic(plugin), plugin_name=plugin)
    assert any("replaces the whole" in w
               for w in result.plan.artifacts[0].warnings)
    if plugin == "arista-eos":
        assert "switchport trunk allowed vlan 100\n" in result.payload
        assert "allowed vlan add" not in result.payload
    else:
        # Junos set is additive: replace needs explicit delete first.
        payload = result.payload
        assert payload.index("delete interfaces ge-0/0/1 unit 0 family "
                             "ethernet-switching vlan members") < \
            payload.index("vlan members users")


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_trunk_additive_no_replace(plugin):
    intent = basic(plugin)
    intent["scope"]["resources"][1]["field_semantics"] = {
        "allowed_vlans": "additive"}
    result = compile_intent(intent, plugin_name=plugin)
    if plugin == "arista-eos":
        assert "switchport trunk allowed vlan add 100" in result.payload
    else:
        assert "delete interfaces ge-0/0/1" not in result.payload


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_vrf_ordering_before_addressing(plugin):
    payload = render("trunk-svi-vrf", plugin).payload
    if plugin == "arista-eos":
        svi = payload.split("interface Vlan100")[1]
        assert svi.index("vrf forwarding TENANT-A") < \
            svi.index("ip address 10.0.100.1")
        assert "vrf instance mgmt-vrf" in payload  # owned in fixture
    else:
        assert payload.index("set routing-instances TENANT-A "
                             "instance-type vrf") < \
            payload.index("set routing-instances TENANT-A interface irb.100")
        assert "set routing-instances TENANT-A route-distinguisher " \
               "65000:100" in payload
        assert "set routing-instances mgmt-vrf instance-type vrf" in payload
        assert "set routing-instances mgmt-vrf route-distinguisher " \
               "65000:1" in payload


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_lag_member_and_mgmt_uplink_danger(plugin):
    intent = retarget(load("shared-lag-stp-security"), plugin)
    for resource in intent["scope"]["resources"]:
        if resource["resource_id"] == "interfaces.member1":
            resource["mode"] = "replaced"
        if resource["resource_id"] == "interfaces.uplink1":
            resource["mode"] = "replaced"
            resource.pop("field_semantics", None)
    for iface in intent["interfaces"]:
        if iface["id"] == "uplink1":
            iface["role"] = "uplink"
    result = compile_intent(intent, plugin_name=plugin)
    codes = {f.code: f for f in result.plan.safety_findings}
    assert codes["lag_member_interface_reset"].requires_acknowledgement
    assert codes["uplink_interface_replaced"].requires_acknowledgement

    intent = basic(plugin)
    intent["scope"]["resources"][0]["mode"] = "replaced"
    result = compile_intent(intent, plugin_name=plugin)
    codes = {f.code: f for f in result.plan.safety_findings}
    assert codes["management_interface_replaced"].requires_acknowledgement


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_remove_reverse_order_physical_vs_logical(plugin):
    result = render("remove-basic", plugin, Operation.REMOVE)
    payload = result.payload
    assert any(p.kind.value == "snapshot_required"
               for p in result.plan.preconditions)
    assert any("whole-resource delete" in w
               for w in result.plan.artifacts[0].warnings)
    if plugin == "arista-eos":
        assert payload.index("no ip route") < \
            payload.index("no interface Vlan100") < \
            payload.index("no vlan 100")
        assert "default interface Ethernet2" in payload  # physical: default
        assert "no interface Ethernet2" not in payload
    else:
        assert payload.index("delete routing-options static route") < \
            payload.index("delete interfaces irb unit 100") < \
            payload.index("\ndelete vlans users\n")
        assert "delete interfaces ge-0/0/2 unit 0" in payload
        assert "set interfaces ge-0/0/2 disable" in payload
        assert "delete interfaces ge-0/0/2\n" not in payload


# --- unsupported = loud ------------------------------------------------------------

@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_copp_and_dai_validate_and_policy_loud(plugin):
    intent = retarget(load("stp-security"), plugin)
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name=plugin)
    assert "unsupported" in str(exc.value)

    intent = basic(plugin)
    intent["policies"] = [{"id": "f1", "kind": "l3l4_filter",
                           "default_action": "deny"}]
    intent["scope"]["resources"].append(
        {"resource_id": "policies.f1", "mode": "merged"})
    with pytest.raises(IntentValidationError):
        compile_intent(intent, plugin_name=plugin)


def test_eos_pvst_and_storm_trap_loud():
    intent = basic("arista-eos")
    intent["stp"] = {"enabled": True, "mode": "pvst"}
    intent["scope"]["resources"].append({"resource_id": "stp",
                                         "mode": "merged"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="arista-eos")
    assert "pvst" in str(exc.value)


def test_junos_non_els_persona_loud():
    intent = basic("juniper-junos")
    intent["target"]["persona"] = "non-els"
    with pytest.raises(IntentValidationError):
        compile_intent(intent, plugin_name="juniper-junos")


def test_junos_distinct_storm_levels_loud():
    intent = retarget(load("shared-lag-stp-security"), "juniper-junos")
    for iface in intent["interfaces"]:
        if iface["id"] == "access1":
            iface["storm_control"] = {"broadcast_level_percent": 10.0,
                                      "multicast_level_percent": 20.0}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    assert "combined" in str(exc.value)


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_target_mismatch_loud(plugin):
    intent = basic(plugin)
    other = "juniper-junos" if plugin == "arista-eos" else "arista-eos"
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name=other)
    assert "target_mismatch" in str(exc.value)


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_secret_placeholder_and_format_loud(plugin):
    allow = ["system.aaa.authorization_exec"] \
        if plugin == "juniper-junos" else []
    payload = render("system-services", plugin,
                     allow_ignored_fields=allow).payload
    assert "{{secret-ref:vault://network/snmp/community}}" in payload
    intent = retarget(load("system-services"), plugin)
    intent["system"]["users"][0]["secret_ref"]["required_format"] = \
        "ios_type_9" if plugin == "juniper-junos" else "junos_dollar_9"
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name=plugin)
    assert "unsupported_secret_format" in str(exc.value)


def test_junos_coverage_ignored_with_reason():
    # Uniform STP priority (priority_vlans == all intent VLANs) is
    # realized bridge-wide: rendered, clean, no consent needed.
    result = render("shared-lag-stp-security", "juniper-junos")
    by_path = {e.field_path: e for e in result.coverage}
    assert by_path["stp.priority_vlans"].disposition is Disposition.RENDERED
    assert not result.intent_not_fully_realized
    # AAA authorization_exec is behavior-affecting on Junos: ignored
    # only with explicit consent, flagged not-fully-realized.
    result = render("system-services", "juniper-junos",
                    allow_ignored_fields=["system.aaa.authorization_exec"])
    by_path = {e.field_path: e for e in result.coverage}
    entry = by_path["system.aaa.authorization_exec"]
    assert entry.disposition is Disposition.IGNORED
    assert entry.behavior_affecting
    assert entry.reason
    assert result.intent_not_fully_realized
    assert result.plan.intent_not_fully_realized
    assert result.plan.artifacts[0].intent_not_fully_realized


@pytest.mark.parametrize("plugin", NEW_PLUGINS)
def test_determinism(plugin):
    first = render("shared-lag-stp-security", plugin).payload
    assert render("shared-lag-stp-security", plugin).payload == first
    intent = retarget(load("shared-lag-stp-security"), plugin)
    shuffled = copy.deepcopy(intent)
    shuffled["interfaces"] = list(reversed(shuffled["interfaces"]))
    shuffled["scope"]["resources"] = list(
        reversed(shuffled["scope"]["resources"]))
    assert compile_intent(shuffled, plugin_name=plugin).payload == first


# --- Qwen M2-exit P0s ----------------------------------------------------------

def _junos_stp_intent(priority_vlans, extra_vlan=False):
    intent = basic("juniper-junos")
    if extra_vlan:
        intent["vlans"].append({"id": 200, "name": "voice"})
        intent["scope"]["resources"].append(
            {"resource_id": "vlans.200", "mode": "merged"})
    intent["stp"] = {"enabled": True, "mode": "rapid_pvst",
                     "priority": 4096, "priority_vlans": priority_vlans}
    intent["scope"]["resources"].append({"resource_id": "stp",
                                         "mode": "merged"})
    return intent


def test_junos_divergent_priority_vlans_no_consent_error():
    # Priority declared for VLAN 100 only, intent also has VLAN 200:
    # bridge-wide priority would diverge from declared scope.
    intent = _junos_stp_intent([100], extra_vlan=True)
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    codes = [i.code for i in exc.value.issues]
    assert "ignored_field_not_consented" in codes
    assert "stp.priority_vlans" in str(exc.value)
    assert any("allow_ignored_fields" in i.fix_hint
               for i in exc.value.issues)


def test_junos_divergent_priority_vlans_consented_danger_flagged():
    intent = _junos_stp_intent([100], extra_vlan=True)
    result = compile_intent(
        intent, plugin_name="juniper-junos",
        allow_ignored_fields=["stp.priority_vlans"])
    assert result.intent_not_fully_realized
    assert result.plan.intent_not_fully_realized
    assert result.plan.artifacts[0].intent_not_fully_realized
    findings = [f for f in result.plan.safety_findings
                if f.code == "intent_field_ignored"]
    assert len(findings) == 1
    assert findings[0].severity.value == "danger"
    assert findings[0].requires_acknowledgement
    assert findings[0].resource_id == "stp.priority_vlans"
    entry = {e.field_path: e for e in result.coverage}["stp.priority_vlans"]
    assert entry.disposition is Disposition.IGNORED
    assert entry.behavior_affecting


def test_junos_uniform_priority_clean_no_consent():
    result = compile_intent(_junos_stp_intent([100]),
                            plugin_name="juniper-junos")
    assert not result.intent_not_fully_realized
    assert not result.plan.artifacts[0].intent_not_fully_realized
    assert "bridge-priority 4k" in result.payload
    assert not [f for f in result.plan.safety_findings
                if f.code == "intent_field_ignored"]


def test_junos_authorization_exec_default_error_and_consent():
    intent = retarget(load("system-services"), "juniper-junos")
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    assert "ignored_field_not_consented" in \
        [i.code for i in exc.value.issues]
    result = compile_intent(
        intent, plugin_name="juniper-junos",
        allow_ignored_fields=["system.aaa.authorization_exec"])
    assert result.intent_not_fully_realized
    assert any(f.code == "intent_field_ignored"
               and f.severity.value == "danger"
               and f.requires_acknowledgement
               for f in result.plan.safety_findings)


def test_junos_stp_defaults_behavior_affecting_consent():
    intent = _junos_stp_intent([100])
    intent["stp"]["portfast_default"] = True
    intent["stp"]["bpdu_filter_default"] = True
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    assert str(exc.value).count("ignored_field_not_consented") == 2
    result = compile_intent(
        intent, plugin_name="juniper-junos",
        allow_ignored_fields=["stp.portfast_default",
                              "stp.bpdu_filter_default"])
    assert result.intent_not_fully_realized


def test_allow_ignored_fields_unknown_path_loud():
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(basic("juniper-junos"), plugin_name="juniper-junos",
                       allow_ignored_fields=["stp.priority_vlan"])
    assert "allow_ignored_fields_unknown" in \
        [i.code for i in exc.value.issues]


def _external_vrf_intent(plugin):
    intent = basic(plugin)
    intent["external_references"] = [
        {"id": "ext-vrf", "kind": "vrf", "action": "reference"}]
    intent["interfaces"][0]["vrf_id"] = "ext-vrf"
    return intent


def test_junos_external_vrf_refused_precondition():
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(_external_vrf_intent("juniper-junos"),
                       plugin_name="juniper-junos")
    assert "external_vrf_precondition" in [i.code for i in exc.value.issues]
    assert "empty routing-instances stanza" in str(exc.value)


def test_junos_external_vrf_static_route_refused():
    intent = basic("juniper-junos")
    intent["external_references"] = [
        {"id": "ext-vrf", "kind": "vrf", "action": "reference"}]
    intent["static_routes"] = [{"id": "r1", "prefix": "10.9.0.0/24",
                                "next_hop": "192.168.10.1",
                                "vrf_id": "ext-vrf"}]
    intent["scope"]["resources"].append(
        {"resource_id": "static_routes.r1", "mode": "merged"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    assert "external_vrf_precondition" in [i.code for i in exc.value.issues]


@pytest.mark.parametrize("plugin,create_line", [
    ("cisco-iosxe", "vrf definition ext-vrf"),
    ("arista-eos", "vrf instance ext-vrf"),
])
def test_iosxe_eos_external_vrf_reference_only(plugin, create_line):
    result = compile_intent(_external_vrf_intent(plugin), plugin_name=plugin)
    assert "vrf forwarding ext-vrf" in result.payload
    assert create_line not in result.payload
    assert not result.intent_not_fully_realized


def test_junos_owned_vrf_without_rd_loud_error():
    intent = basic("juniper-junos")
    intent["vrfs"] = [{"id": "tenant-a", "name": "TENANT-A"}]
    intent["scope"]["resources"].append(
        {"resource_id": "vrfs.tenant-a", "mode": "merged"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, plugin_name="juniper-junos")
    assert "missing_route_distinguisher" in \
        [i.code for i in exc.value.issues]


def test_junos_owned_vrf_with_rd_explicit():
    intent = basic("juniper-junos")
    intent["vrfs"] = [{"id": "tenant-a", "name": "TENANT-A",
                       "route_distinguisher": "65000:100"}]
    intent["scope"]["resources"].append(
        {"resource_id": "vrfs.tenant-a", "mode": "merged"})
    payload = compile_intent(intent, plugin_name="juniper-junos").payload
    assert "set routing-instances TENANT-A instance-type vrf" in payload
    assert "set routing-instances TENANT-A route-distinguisher " \
           "65000:100" in payload


@pytest.mark.parametrize("seconds,minutes", [
    (1, 1), (59, 1), (60, 1), (61, 2), (300, 5), (301, 6), (3600, 60),
])
def test_junos_commit_confirmed_minutes_conversion(seconds, minutes):
    from intent_to_config.plugins.junos import commit_confirmed_minutes
    assert commit_confirmed_minutes(seconds) == minutes
