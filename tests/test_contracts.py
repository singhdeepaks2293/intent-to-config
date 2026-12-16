"""M0 contract tests: schema, ownership, destructive examples, safety, SPI."""

import json
from pathlib import Path

import pytest

from intent_to_config import (
    ApplyPlan,
    CapabilityDeclaration,
    IntentValidationError,
    PluginRegistry,
    SupportState,
    UnsupportedFeatureError,
    export_intent_schema,
    intent_hash,
    validate_intent,
)
from intent_to_config.artifact import (
    ArtifactType,
    CommitContract,
    CommitModel,
    ConfigurationArtifact,
    Operation,
    PostCondition,
    Precondition,
    PreconditionKind,
    Provenance,
    SafetyState,
    VerificationContract,
)
from intent_to_config.capability import (
    Disposition,
    FeatureCapability,
    FieldCoverageEntry,
    check_field_coverage,
)
from intent_to_config.intent import ReconciliationMode, TargetProfile
from intent_to_config.spi import SpiCompatibilityError

EXAMPLE = Path(__file__).parent.parent / "examples" / "example-intent.yaml"


def codes(result) -> set[str]:
    return {i.code for i in result.issues}


# --- schema strictness --------------------------------------------------------

def test_example_intent_validates():
    result = validate_intent(EXAMPLE.read_text())
    assert result.errors == []
    assert result.provenance.intent_hash


def test_unknown_field_rejected(intent):
    intent["interfaces"][0]["bogus_field"] = 1
    with pytest.raises(IntentValidationError) as exc:
        validate_intent(intent)
    assert any(i.code == "schema_error" for i in exc.value.issues)


def test_bad_intent_version_rejected(intent):
    intent["intent_version"] = "9.9"
    with pytest.raises(IntentValidationError):
        validate_intent(intent)


def test_routing_policy_requires_explicit_default(intent):
    intent["policies"] = [{"id": "p1", "kind": "routing_policy"}]
    with pytest.raises(IntentValidationError):
        validate_intent(intent)


def test_unnamespaced_extension_rejected(intent):
    intent["extensions"] = {"iosxe": {"foo": 1}}
    with pytest.raises(IntentValidationError):
        validate_intent(intent)


# --- secrets ------------------------------------------------------------------

def test_plaintext_password_rejected(intent):
    intent["system"] = {"users": [{"name": "admin", "password": "hunter2"}]}
    with pytest.raises(IntentValidationError) as exc:
        validate_intent(intent)
    assert any(i.code == "plaintext_secret" for i in exc.value.issues)


def test_materialized_hash_rejected(intent):
    intent["system"] = {"hostname": "$9$abc123"}
    with pytest.raises(IntentValidationError) as exc:
        validate_intent(intent)
    assert any(i.code == "plaintext_secret" for i in exc.value.issues)


def test_secret_reference_accepted(intent):
    intent["system"] = {"users": [{"name": "netops", "secret_ref": {
        "ref": "vault://network/users/netops",
        "required_format": "plaintext_at_apply"}}]}
    assert validate_intent(intent).errors == []


# --- semantics ----------------------------------------------------------------

def test_duplicate_ids_rejected(intent):
    intent["interfaces"].append(dict(intent["interfaces"][0]))
    assert "duplicate_id" in codes(validate_intent(intent))


def test_undefined_vlan_reference(intent):
    intent["interfaces"][1]["allowed_vlans"] = [999]
    assert "undefined_reference" in codes(validate_intent(intent))


def test_overlapping_prefixes(intent):
    intent["interfaces"].append(
        {"id": "eth2", "mode": "routed", "ipv4_addresses": ["192.168.10.9/24"]})
    assert "overlapping_prefix" in codes(validate_intent(intent))


def test_scope_unknown_resource(intent):
    intent["scope"]["resources"].append(
        {"resource_id": "interfaces.ghost", "mode": "merged"})
    assert "scope_unknown_resource" in codes(validate_intent(intent))


def test_external_reference_cannot_be_owned(intent):
    intent["external_references"] = [{"id": "100", "kind": "vlan"}]
    assert "external_reference_owned" in codes(validate_intent(intent))


# --- destructive-example contracts ---------------------------------------------

def test_trunk_replace_semantics_declared_and_warned(intent):
    result = validate_intent(intent)
    finding = next(f for f in result.safety_findings
                   if f.code == "trunk_allowed_vlans_replace")
    assert "not additive" in finding.message
    declared = result.document.scope.resources[0].field_semantics
    assert declared["allowed_vlans"].value == "replace"


def test_vrf_bind_flush_warning(intent):
    intent["vrfs"] = [{"id": "prod", "name": "PROD"}]
    intent["interfaces"][0]["vrf_id"] = "prod"
    result = validate_intent(intent)
    assert any(f.code == "vrf_bind_address_flush" for f in result.safety_findings)


def test_vlan_delete_cascade_warning(intent):
    intent["scope"]["resources"][2]["mode"] = "deleted"
    result = validate_intent(intent)
    assert any(f.code == "vlan_delete_cascade" for f in result.safety_findings)


def test_management_lockout_danger(intent):
    intent["interfaces"][0]["enabled"] = False
    result = validate_intent(intent)
    finding = next(f for f in result.safety_findings
                   if f.code == "management_interface_disabled")
    assert finding.requires_acknowledgement is True


def test_safety_unknown_without_management_interface(intent):
    intent["interfaces"][0]["management"] = False
    result = validate_intent(intent)
    finding = next(f for f in result.safety_findings
                   if f.code == "management_path_unknown")
    assert finding.state is SafetyState.UNKNOWN


# --- canonical hash -------------------------------------------------------------

def test_hash_stable_under_key_reordering(intent):
    reordered = json.loads(json.dumps(intent, sort_keys=True))
    assert intent_hash(intent) == intent_hash(reordered)


def test_hash_stable_under_set_reordering():
    a = {"allowed_vlans": [200, 100, 100]}
    b = {"allowed_vlans": [100, 200]}
    assert intent_hash(a) == intent_hash(b)


# --- capability -----------------------------------------------------------------

def declaration(**kwargs) -> CapabilityDeclaration:
    return CapabilityDeclaration(
        target=TargetProfile(vendor="cisco", os_family="ios-xe"), **kwargs)


def test_unsupported_domain_is_loud_error(intent):
    decl = declaration(features=[
        FeatureCapability(feature="interfaces", state=SupportState.GENERATED)])
    result = validate_intent(intent, capability=decl)
    assert "unsupported_feature" in codes(result)  # vlans not declared


def test_unsupported_mode_never_downgraded(intent):
    decl = declaration(
        features=[FeatureCapability(feature=f, state=SupportState.GENERATED)
                  for f in ("interfaces", "vlans")],
        safe_modes={"interfaces": [ReconciliationMode.REPLACED]})
    result = validate_intent(intent, capability=decl)
    assert "unsupported_mode" in codes(result)
    with pytest.raises(UnsupportedFeatureError):
        decl.require_mode("interfaces", ReconciliationMode.MERGED)


def test_field_coverage_invariant():
    entries = [FieldCoverageEntry(field_path="interfaces.eth1.mode",
                                  disposition=Disposition.RENDERED)]
    issues = check_field_coverage(
        ["interfaces.eth1.mode", "interfaces.eth1.mtu"], entries)
    assert [i.code for i in issues] == ["field_not_covered"]
    with pytest.raises(Exception):
        FieldCoverageEntry(field_path="x", disposition=Disposition.IGNORED)


# --- artifact / apply plan --------------------------------------------------------

def test_artifact_and_plan_round_trip():
    target = TargetProfile(vendor="juniper", os_family="junos")
    provenance = Provenance(intent_hash="abc", intent_version="1.0")
    artifact = ConfigurationArtifact(
        artifact_type=ArtifactType.CLI_SET_LINES, operation=Operation.RENDER,
        target=target, payload="set interfaces ge-0/0/0 description uplink",
        target_scope=["interfaces.uplink1"],
        commit_contract=CommitContract(
            model=CommitModel.CANDIDATE, confirm_timeout_seconds=300),
        verification=VerificationContract(
            show_commands=["show interfaces ge-0/0/0"],
            post_conditions=[PostCondition(
                assertion="interfaces.ge-0/0/0.oper_state", expected="up")]),
        provenance=provenance)
    plan = ApplyPlan(
        operation=Operation.RENDER, target=target, artifacts=[artifact],
        preconditions=[Precondition(kind=PreconditionKind.BASE_CONFIG_HASH,
                                    value="deadbeef")],
        provenance=provenance)
    restored = ApplyPlan.model_validate_json(plan.model_dump_json())
    assert restored == plan
    assert restored.preconditions[0].kind is PreconditionKind.BASE_CONFIG_HASH


# --- SPI --------------------------------------------------------------------------

class FakePlugin:
    def __init__(self, name="fake-iosxe", spi_version="1.0"):
        self.name = name
        self.version = "0.1.0"
        self.spi_version = spi_version
        self.target = TargetProfile(vendor="cisco", os_family="ios-xe")

    def capability_declaration(self):
        return declaration()

    def safe_modes(self, domain):
        return [ReconciliationMode.MERGED]


def test_spi_version_mismatch_rejected():
    registry = PluginRegistry(allowlist={"fake-iosxe"})
    with pytest.raises(SpiCompatibilityError):
        registry.register(FakePlugin(spi_version="2.0"))


def test_plugin_allowlist_enforced():
    registry = PluginRegistry(allowlist={"other"})
    with pytest.raises(UnsupportedFeatureError):
        registry.register(FakePlugin())
    registry2 = PluginRegistry(allowlist={"fake-iosxe"})
    registry2.register(FakePlugin())
    assert registry2.names() == ["fake-iosxe"]


# --- schema snapshot ----------------------------------------------------------------

def test_schema_export(tmp_path):
    out = tmp_path / "intent-1.0.schema.json"
    schema = export_intent_schema(str(out))
    assert schema["$schema"].endswith("2020-12/schema")
    assert json.loads(out.read_text())["title"] == "IntentDocument"
