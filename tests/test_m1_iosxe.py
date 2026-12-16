"""M1: IOS-XE compiler core — goldens, destructive semantics, coverage."""

from __future__ import annotations

import copy
import json
import os
import pathlib
import subprocess
import sys

import pytest

from intent_to_config import compile_intent
from intent_to_config.artifact import Operation
from intent_to_config.capability import Disposition
from intent_to_config.errors import IntentValidationError, UnsupportedFeatureError

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden"
sys.path.insert(0, str(ROOT / "scripts"))
from generate_capability_matrix import build_matrix  # noqa: E402
from regenerate_goldens import golden_cases, render_case  # noqa: E402


def basic() -> dict:
    return {
        "intent_version": "1.0",
        "metadata": {"name": "m1-test"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [
            {"resource_id": "interfaces.mgmt0", "mode": "merged"},
            {"resource_id": "interfaces.eth1", "mode": "merged",
             "field_semantics": {"allowed_vlans": "replace"}},
            {"resource_id": "vlans.100", "mode": "merged"},
        ]},
        "interfaces": [
            {"id": "mgmt0", "native_name": "GigabitEthernet0/0",
             "type": "management", "management": True, "mode": "routed",
             "ipv4_addresses": ["192.168.10.2/24"]},
            {"id": "eth1", "native_name": "GigabitEthernet1/0/1",
             "type": "physical", "mode": "trunk", "allowed_vlans": [100]},
        ],
        "vlans": [{"id": 100, "name": "users"}],
    }


# --- golden fixtures ----------------------------------------------------------

@pytest.mark.parametrize("intent_path,golden_path,operation", golden_cases(),
                         ids=lambda p: p.name if hasattr(p, "name") else str(p))
def test_golden_byte_exact(intent_path, golden_path, operation):
    assert render_case(intent_path, operation) == \
        golden_path.read_text(encoding="utf-8")


def test_capability_matrix_matches_generated_evidence():
    committed = json.loads(
        (ROOT / "docs" / "capability-matrix.json").read_text())
    assert committed == build_matrix()
    iosxe = committed["plugins"]["cisco-iosxe"]
    states = {f["feature"]: f["state"] for f in iosxe["features"]}
    assert "device_verified" not in states.values()  # M5, not claimed
    assert states["interfaces.trunk"] == "generated"
    assert states["copp"] == "partial"
    assert states["operation.diff"] == "partial"  # M3 generated subset
    for feature in iosxe["features"]:
        if feature["state"] in ("generated", "partial"):
            assert feature["evidence_fixtures"], feature


# --- destructive semantics ------------------------------------------------------

def test_trunk_replace_is_explicit_and_warned():
    result = compile_intent(basic())
    assert "switchport trunk allowed vlan 100\n" in result.payload
    assert "allowed vlan add" not in result.payload
    assert any("replaces the whole list" in w
               for w in result.plan.artifacts[0].warnings)


def test_trunk_additive_renders_add_form():
    intent = basic()
    intent["scope"]["resources"][1]["field_semantics"] = {
        "allowed_vlans": "additive"}
    result = compile_intent(intent)
    assert "switchport trunk allowed vlan add 100" in result.payload


def test_trunk_delete_absent_refused_not_approximated():
    intent = basic()
    intent["scope"]["resources"][1]["field_semantics"] = {
        "allowed_vlans": "delete-absent"}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "delete-absent" in str(exc.value)


def test_vrf_forwarding_ordered_before_addressing():
    payload = compile_intent(
        (GOLDEN / "trunk-svi-vrf.intent.yaml").read_text()).payload
    svi = payload.split("interface Vlan100")[1]
    assert svi.index("vrf forwarding TENANT-A") < \
        svi.index("ip address 10.0.100.1")
    # mgmt-vrf is owned in the shared fixture (Junos refuses external
    # VRF references; external-reference behavior is unit-tested in
    # test_m2_eos_junos.py for IOS-XE/EOS).
    assert "vrf forwarding mgmt-vrf" in payload
    assert "vrf definition mgmt-vrf" in payload


def test_replaced_interface_defaults_first_with_warning():
    intent = basic()
    # Full-resource ownership: no field-partial declaration (ADR 0002).
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "replaced"}
    result = compile_intent(intent)
    assert "default interface GigabitEthernet1/0/1" in result.payload
    assert any("wiping unmanaged" in w
               for w in result.plan.artifacts[0].warnings)


# --- ADR 0002: default-interface scope safety (Qwen M1-exit P0-1) -------------

def test_replaced_field_partial_scope_refused_no_default():
    # Case 1a: explicit field-partial ownership + replaced -> refusal.
    intent = basic()
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "replaced",
        "fields": ["allowed_vlans"]}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    codes = [i.code for i in exc.value.issues]
    assert "replaced_field_partial_scope" in codes
    assert "default interface" not in str(exc.value)


def test_replaced_field_semantics_scope_refused_no_default():
    # Case 1b: naming specific fields via field_semantics is also
    # field-partial for destructive modes (fail closed, ADR 0002).
    intent = basic()
    intent["scope"]["resources"][1]["mode"] = "replaced"
    # basic() declares field_semantics allowed_vlans=replace for eth1.
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "replaced_field_partial_scope" in \
        [i.code for i in exc.value.issues]
    assert "default interface" not in str(exc.value)


def test_deleted_field_partial_scope_refused():
    intent = basic()
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "deleted",
        "fields": ["description"]}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent, operation=Operation.REMOVE)
    assert "deleted_field_partial_scope" in \
        [i.code for i in exc.value.issues]
    assert "default interface" not in str(exc.value)


def test_replaced_explicit_whole_resource_fields_allowed():
    from intent_to_config.intent import Interface
    intent = basic()
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "replaced",
        "fields": sorted(set(Interface.model_fields) - {"id"}),
        "field_semantics": {"allowed_vlans": "replace"}}
    result = compile_intent(intent)
    assert "default interface GigabitEthernet1/0/1" in result.payload


def test_scope_unknown_field_refused():
    intent = basic()
    intent["scope"]["resources"][1]["fields"] = ["no_such_field"]
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "scope_unknown_field" in [i.code for i in exc.value.issues]


def test_lag_member_replaced_danger_finding():
    # Case 2: resetting a LAG member strips channel-group, flaps bundle.
    intent = {
        "intent_version": "1.0",
        "metadata": {"name": "lag-replaced"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [
            {"resource_id": "interfaces.mgmt0", "mode": "merged"},
            {"resource_id": "lags.po1", "mode": "merged"},
            {"resource_id": "interfaces.member1", "mode": "replaced"},
            {"resource_id": "interfaces.member2", "mode": "merged"},
            {"resource_id": "vlans.100", "mode": "merged"},
        ]},
        "interfaces": [
            {"id": "mgmt0", "native_name": "GigabitEthernet0/0",
             "type": "management", "management": True, "mode": "routed",
             "ipv4_addresses": ["192.168.10.2/24"]},
            {"id": "member1", "native_name": "GigabitEthernet1/0/1",
             "type": "physical", "lag_id": "po1"},
            {"id": "member2", "native_name": "GigabitEthernet1/0/2",
             "type": "physical", "lag_id": "po1"},
        ],
        "vlans": [{"id": 100, "name": "users"}],
        "lags": [{"id": "po1", "native_name": "Port-channel1",
                  "member_interface_ids": ["member1", "member2"],
                  "lacp_mode": "active"}],
    }
    result = compile_intent(intent)
    assert "default interface GigabitEthernet1/0/1" in result.payload
    finding = next(f for f in result.plan.safety_findings
                   if f.code == "lag_member_interface_reset")
    assert finding.severity.value == "danger"
    assert finding.requires_acknowledgement
    assert "channel-group" in finding.message
    assert "flap" in finding.message


def test_replaced_physical_with_subinterfaces_danger_finding():
    # Case 3: parent reset does not remove subinterfaces; stale units
    # not in intent would remain — declared as danger + acknowledgement.
    intent = basic()
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "replaced"}
    intent["scope"]["resources"].append(
        {"resource_id": "interfaces.eth1_100", "mode": "merged"})
    intent["interfaces"].append({
        "id": "eth1_100", "native_name": "GigabitEthernet1/0/1.100",
        "type": "subinterface", "parent_id": "eth1", "mode": "routed",
        "encapsulation": {"vlan_id": 100, "action": "none"}})
    result = compile_intent(intent)
    assert "default interface GigabitEthernet1/0/1\n" in result.payload
    finding = next(f for f in result.plan.safety_findings
                   if f.code == "interface_reset_has_subinterfaces")
    assert finding.severity.value == "danger"
    assert finding.requires_acknowledgement
    assert "does not remove subinterfaces" in finding.message
    assert "stale units" in finding.message


def test_management_interface_replaced_danger_finding():
    # Case 4a: management interface replaced -> danger + ack.
    intent = basic()
    intent["scope"]["resources"][0]["mode"] = "replaced"
    result = compile_intent(intent)
    assert "default interface GigabitEthernet0/0" in result.payload
    finding = next(f for f in result.plan.safety_findings
                   if f.code == "management_interface_replaced")
    assert finding.severity.value == "danger"
    assert finding.requires_acknowledgement


def test_uplink_role_interface_replaced_danger_finding():
    # Case 4b: role=uplink (declared, never inferred) replaced -> danger.
    intent = basic()
    intent["interfaces"][1]["role"] = "uplink"
    intent["scope"]["resources"][1] = {
        "resource_id": "interfaces.eth1", "mode": "replaced"}
    result = compile_intent(intent)
    finding = next(f for f in result.plan.safety_findings
                   if f.code == "uplink_interface_replaced")
    assert finding.severity.value == "danger"
    assert finding.requires_acknowledgement
    # Role is safety metadata: coverage accounts it ignored-with-reason.
    by_path = {e.field_path: e for e in result.coverage}
    assert by_path["interfaces.eth1.role"].disposition \
        is Disposition.IGNORED
    assert by_path["interfaces.eth1.role"].reason


@pytest.mark.parametrize("mode", ["overridden", "deleted"])
def test_unsafe_modes_rejected_in_render(mode):
    intent = basic()
    intent["scope"]["resources"][1]["mode"] = mode
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "unsupported_mode" in str(exc.value)


def test_unscoped_resource_refused():
    intent = basic()
    intent["vlans"].append({"id": 200, "name": "voice"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "scope_missing" in str(exc.value)


def test_remove_reverse_order_and_cascade_warnings():
    result = compile_intent(
        (GOLDEN / "remove-basic.intent.yaml").read_text(),
        operation=Operation.REMOVE)
    payload = result.payload
    assert payload.index("no ip route") < payload.index("no interface Vlan100")
    assert payload.index("no interface Vlan100") < payload.index("no vlan 100")
    warnings = " ".join(result.plan.artifacts[0].warnings)
    assert "orphans interfaces" in warnings
    assert "remove is not rollback" in warnings
    kinds = [p.kind.value for p in result.plan.preconditions]
    assert "snapshot_required" in kinds


def test_remove_touches_owned_scope_only():
    intent = basic()
    intent["scope"]["resources"] = [
        {"resource_id": "vlans.100", "mode": "deleted"}]
    result = compile_intent(intent, operation=Operation.REMOVE)
    assert result.payload == "no vlan 100\n!\n"
    ignored = {e.field_path for e in result.coverage
               if e.disposition is Disposition.IGNORED}
    assert "interfaces.eth1.mode" in ignored


def test_remove_system_owned_scope_m3():
    # M3 extension: owned system scope is removable (was loud-unsupported).
    intent = basic()
    intent["system"] = {"hostname": "sw1"}
    intent["scope"]["resources"].append(
        {"resource_id": "system", "mode": "deleted"})
    result = compile_intent(intent, operation=Operation.REMOVE)
    assert "no hostname sw1" in result.payload
    assert any(p.kind.value == "snapshot_required"
               for p in result.plan.preconditions)


def test_diff_without_baseline_is_unknown_not_empty():
    # M3: diff exists, but no baseline => UNKNOWN, never empty-device.
    result = compile_intent(basic(), operation=Operation.DIFF)
    assert result.status.value == "unknown"
    assert result.merge_lines == [] and result.removal_lines == []
    assert result.issues[0].code == "baseline_required"


def test_rollback_plan_without_baseline_primitives():
    result = compile_intent(basic(), operation=Operation.ROLLBACK_PLAN)
    kinds = {p.kind.value: p.status.value for p in result.primitives}
    assert kinds["baseline_restoration"] == "unavailable"
    assert kinds["generated_inverse"] == "available"


# --- unsupported = loud, never dropped -----------------------------------------

def test_policy_domain_unsupported_loud():
    intent = basic()
    intent["policies"] = [{"id": "f1", "kind": "l3l4_filter",
                           "default_action": "deny"}]
    intent["scope"]["resources"].append(
        {"resource_id": "policies.f1", "mode": "merged"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "unsupported_feature" in str(exc.value)


def test_extension_unsupported_loud():
    intent = basic()
    intent["extensions"] = {"cisco.iosxe": {"foo": "bar"}}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "never silently ignored" in str(exc.value)


def test_target_mismatch_loud():
    intent = basic()
    intent["target"] = {"vendor": "arista", "os_family": "eos"}
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "target_mismatch" in str(exc.value)


def test_copp_without_policy_name_loud():
    intent = basic()
    intent["copp"] = {"enabled": True}
    intent["scope"]["resources"].append(
        {"resource_id": "copp", "mode": "merged"})
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "CoPP skeleton needs policy_name" in str(exc.value)


def test_conflicting_interface_fields_loud():
    intent = basic()
    intent["interfaces"][1]["access_vlan"] = 100  # trunk + access_vlan
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "conflicting_fields" in str(exc.value)


def test_missing_native_name_loud():
    intent = basic()
    del intent["interfaces"][1]["native_name"]
    with pytest.raises(IntentValidationError) as exc:
        compile_intent(intent)
    assert "missing_native_name" in str(exc.value)


def test_renderer_version_pin_mismatch_refused():
    with pytest.raises(UnsupportedFeatureError):
        compile_intent(basic(), renderer_version_pin="9.9.9")
    ok = compile_intent(basic(), renderer_version_pin="0.1.0")
    assert ok.plan.provenance.renderer_version == "0.1.0"


# --- coverage invariant + artifact contract ------------------------------------

def test_coverage_covers_every_explicit_field():
    result = compile_intent(
        (GOLDEN / "stp-security.intent.yaml").read_text())
    by_path = {e.field_path: e for e in result.coverage}
    assert by_path["stp.mode"].disposition is Disposition.RENDERED
    assert by_path["interfaces.access1.storm_control.action"].disposition \
        is Disposition.RENDERED
    assert by_path["interfaces.mgmt0.management"].disposition \
        is Disposition.IGNORED
    assert by_path["interfaces.mgmt0.management"].reason
    for entry in result.coverage:
        if entry.disposition is not Disposition.RENDERED:
            assert entry.reason


def test_artifact_contract_fields():
    result = compile_intent(basic(), base_config_hash="abc123")
    artifact = result.plan.artifacts[0]
    assert artifact.artifact_type.value == "cli_text"
    assert artifact.commit_contract.model.value == "immediate"
    assert artifact.commit_contract.atomicity.value == "none"
    # IOS-XE lock is "configure terminal lock" (prerequisite
    # "configuration mode exclusive"); "configure exclusive" is IOS-XR.
    assert artifact.commit_contract.lock_guidance.startswith(
        "configure terminal lock")
    assert "configuration mode exclusive" in \
        artifact.commit_contract.lock_guidance
    assert "configure exclusive" not in \
        artifact.commit_contract.lock_guidance.replace(
            "configuration mode exclusive", "")
    # Transport/apply + verification commands are unverified until M5.
    assert artifact.commit_contract.guidance_status.value == \
        "unverified_until_m5"
    assert artifact.verification.guidance_status.value == \
        "unverified_until_m5"
    assert artifact.provenance.renderer_name == "cisco-iosxe"
    assert artifact.provenance.capability_snapshot_hash
    assert "show vlan brief" in artifact.verification.show_commands
    assert any(p.kind.value == "base_config_hash" and p.value == "abc123"
               for p in result.plan.preconditions)


def test_secret_placeholder_never_resolved():
    payload = compile_intent(
        (GOLDEN / "system-services.intent.yaml").read_text()).payload
    assert "{{secret-ref:vault://network/snmp/community}}" in payload
    assert "{{secret-ref:vault://network/users/netops}}" in payload


# --- safety findings -------------------------------------------------------------

def test_management_shutdown_danger_finding():
    intent = basic()
    intent["interfaces"][0]["enabled"] = False
    result = compile_intent(intent)
    assert "shutdown" in result.payload
    finding = next(f for f in result.plan.safety_findings
                   if f.code == "management_interface_disabled")
    assert finding.severity.value == "danger"
    assert finding.requires_acknowledgement


def test_aaa_without_local_user_danger_finding():
    intent = basic()
    intent["system"] = {"aaa": {"enabled": True,
                                "authentication_login": "tacacs"}}
    intent["scope"]["resources"].append(
        {"resource_id": "system", "mode": "merged"})
    result = compile_intent(intent)
    assert any(f.code == "aaa_no_local_fallback"
               for f in result.plan.safety_findings)


def test_stp_priority_must_be_multiple_of_4096():
    intent = basic()
    intent["stp"] = {"enabled": True, "priority": 1000,
                     "priority_vlans": [100]}
    intent["scope"]["resources"].append(
        {"resource_id": "stp", "mode": "merged"})
    with pytest.raises(IntentValidationError):
        compile_intent(intent)


# --- determinism -----------------------------------------------------------------

def test_render_twice_byte_identical_and_order_insensitive():
    first = compile_intent(basic()).payload
    assert compile_intent(basic()).payload == first
    shuffled = basic()
    shuffled["interfaces"] = list(reversed(shuffled["interfaces"]))
    shuffled["scope"]["resources"] = list(
        reversed(shuffled["scope"]["resources"]))
    assert compile_intent(shuffled).payload == first


def test_render_identical_across_hashseed_subprocess():
    code = (
        "import pathlib;"
        "from intent_to_config import compile_intent;"
        "print(compile_intent(pathlib.Path("
        "'tests/golden/stp-security.intent.yaml').read_text()).payload,"
        "end='')")
    outputs = []
    for seed in ("0", "42"):
        env = dict(os.environ, PYTHONHASHSEED=seed, TZ="Asia/Kolkata")
        proc = subprocess.run([sys.executable, "-c", code], cwd=ROOT,
                              env=env, capture_output=True, text=True,
                              timeout=60)
        assert proc.returncode == 0, proc.stderr
        outputs.append(proc.stdout)
    assert outputs[0] == outputs[1]
    assert outputs[0] == (GOLDEN / "stp-security.iosxe.txt").read_text()
