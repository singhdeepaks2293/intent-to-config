"""M3: diff + baseline + remove/rollback contracts.

Invariants under test: unknown != empty, normalization is conservative,
secrets are redacted and non-diffable, diff is idempotent and minimal,
managed scope is isolated, base_config_hash is a precondition, and
intent_not_fully_realized propagates through diff/remove/rollback.
Generated only — nothing here is device-verified (M5).
"""

import copy
import pathlib
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from regenerate_goldens import consented_ignores, retarget  # noqa: E402

from intent_to_config import (  # noqa: E402
    BASELINE_HASH_ALGORITHM_VERSION,
    DiffStatus,
    RollbackPrimitiveKind,
    RollbackPrimitiveStatus,
    base_config_hash,
    compile_intent,
    diff_intent,
    rollback_plan,
)
from intent_to_config.artifact import Operation  # noqa: E402

PLUGINS = ["cisco-iosxe", "arista-eos", "juniper-junos"]
GOLDEN = ROOT / "tests" / "golden"


def load(stem: str, plugin: str) -> dict:
    intent = yaml.safe_load((GOLDEN / f"{stem}.intent.yaml").read_text())
    return retarget(intent, plugin)


def render(stem: str, plugin: str) -> tuple[dict, str]:
    intent = load(stem, plugin)
    result = compile_intent(
        intent, plugin_name=plugin,
        allow_ignored_fields=consented_ignores(stem, plugin))
    return intent, result.payload


# --- idempotency + greenfield ------------------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
@pytest.mark.parametrize("stem", ["basic-l2-l3", "trunk-svi-vrf", "lag",
                                  "system-services",
                                  "shared-lag-stp-security"])
def test_idempotent_empty_diff_all_vendors(plugin, stem):
    intent, payload = render(stem, plugin)
    result = diff_intent(
        intent, payload, plugin_name=plugin,
        allow_ignored_fields=consented_ignores(stem, plugin))
    assert result.status is DiffStatus.OK, result.unknown_lines
    assert result.is_empty, (result.merge_lines, result.removal_lines)
    assert result.unchanged_count > 0


@pytest.mark.parametrize("plugin", PLUGINS)
def test_diff_vs_noise_only_baseline_is_full_merge(plugin):
    intent, payload = render("basic-l2-l3", plugin)
    noise = "# capture\n" if plugin == "juniper-junos" else \
        "Building configuration...\n\nCurrent configuration : 123 bytes\n!\nend\n"
    result = diff_intent(intent, noise, plugin_name=plugin)
    assert result.status is DiffStatus.OK
    assert result.merge_lines, "greenfield must merge everything"
    assert result.removal_lines == []
    assert result.unchanged_count == 0


# --- unknown != empty ---------------------------------------------------------

@pytest.mark.parametrize("baseline,code", [
    (None, "baseline_required"),
    ("", "baseline_empty"),
    ("   \n\n", "baseline_empty"),
    ("hello world\nthis is not a config at all\n", "baseline_unparseable"),
    ("hostname sw1\ninterface GigabitEthernet1/0/1", "baseline_incomplete"),
    ("hostname sw1\n...\n", "baseline_incomplete"),
    ('interface GigabitEthernet1/0/1\n description "unterminated\n!\n',
     "baseline_incomplete"),
    ("banner motd ^C\nhello\n", "baseline_incomplete"),
])
def test_unknown_baseline_never_empty(baseline, code):
    intent, _ = render("basic-l2-l3", "cisco-iosxe")
    result = diff_intent(intent, baseline)
    assert result.status is DiffStatus.UNKNOWN
    assert result.merge_lines == [] and result.removal_lines == []
    assert result.issues[0].code == code
    assert result.base_config_hash is None


def test_junos_curly_baseline_unknown_not_empty():
    intent, _ = render("basic-l2-l3", "juniper-junos")
    curly = "system {\n    host-name branch-sw-01;\n}\n"
    result = diff_intent(intent, curly, plugin_name="juniper-junos")
    assert result.status is DiffStatus.UNKNOWN
    assert result.issues[0].code == "baseline_format_unsupported"
    assert "set-lines" in result.issues[0].message
    assert result.merge_lines == []


def test_junos_garbage_and_wrong_format_unknown():
    intent, payload = render("basic-l2-l3", "juniper-junos")
    result = diff_intent(intent, "random junk\nmore junk\n",
                         plugin_name="juniper-junos")
    assert result.status is DiffStatus.UNKNOWN
    cli_intent, cli_payload = render("basic-l2-l3", "cisco-iosxe")
    result = diff_intent(intent, cli_payload, plugin_name="juniper-junos",
                         baseline_format="cli_text")
    assert result.status is DiffStatus.UNKNOWN
    result = diff_intent(cli_intent, payload, baseline_format="junos_set")
    assert result.status is DiffStatus.UNKNOWN


def test_baseline_too_large_unknown_no_echo():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    result = diff_intent(intent, payload + "x" * 5000,
                         max_baseline_bytes=1000)
    assert result.status is DiffStatus.UNKNOWN
    assert result.issues[0].code == "baseline_too_large"


# --- normalization (conservative) --------------------------------------------

def test_normalization_noise_whitespace_separators_timestamps():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    noisy = ("Building configuration...\n\n"
             "Current configuration : 2048 bytes\n"
             "! Last configuration change at 10:00:00 UTC Wed Dec 16 2026\n"
             "!\n" + payload.replace(" description user port",
                                     "    description    user port")
             + "!\nend\n")
    result = diff_intent(intent, noisy)
    assert result.status is DiffStatus.OK
    assert result.is_empty, result.merge_lines


def test_normalization_does_not_hide_meaningful_change():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    changed = payload.replace("switchport access vlan 100",
                              "switchport access vlan 200")
    result = diff_intent(intent, changed)
    assert not result.is_empty
    assert any("access vlan 100" in ln for ln in result.merge_lines)


def test_ordering_within_section_is_semantics_free():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    lines = payload.splitlines()
    # Swap two independent attribute lines inside one interface block.
    idx = [i for i, ln in enumerate(lines)
           if ln.strip() in ("description user port",
                             "switchport mode access")]
    lines[idx[0]], lines[idx[1]] = lines[idx[1]], lines[idx[0]]
    result = diff_intent(intent, "\n".join(lines) + "\n")
    assert result.is_empty


# --- minimal change ------------------------------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_minimal_change_diff(plugin):
    intent, payload = render("basic-l2-l3", plugin)
    changed = copy.deepcopy(intent)
    for iface in changed["interfaces"]:
        if iface["id"] == "access1":
            iface["description"] = "renamed user port"
    result = diff_intent(changed, payload, plugin_name=plugin)
    assert result.status is DiffStatus.OK
    assert any("renamed user port" in ln for ln in result.merge_lines)
    assert len(result.merge_lines) <= 2  # header + line, or one set line
    assert result.removal_lines == []
    assert result.unchanged_count > 5


def test_ip_address_change_removes_old_additive_singleton():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    changed = copy.deepcopy(intent)
    for iface in changed["interfaces"]:
        if iface["id"] == "svi100":
            iface["ipv4_addresses"] = ["10.0.100.2/24"]
    result = diff_intent(changed, payload)
    assert any("ip address 10.0.100.2" in ln for ln in result.merge_lines)
    assert any("no ip address 10.0.100.1" in ln
               for ln in result.removal_lines)


# --- scope isolation -----------------------------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_scope_isolation_unmanaged_untouched(plugin):
    intent, payload = render("basic-l2-l3", plugin)
    if plugin == "juniper-junos":
        extra = ("set interfaces ge-0/0/9 description unmanaged\n"
                 "set interfaces ge-0/0/9 unit 0 family ethernet-switching "
                 "interface-mode access\n")
    elif plugin == "arista-eos":
        extra = ("interface Ethernet9\n   description unmanaged\n"
                 "   switchport mode access\n!\n")
    else:
        extra = ("interface GigabitEthernet1/0/9\n description unmanaged\n"
                 " switchport mode access\n!\n")
    result = diff_intent(intent, payload + extra, plugin_name=plugin)
    assert result.is_empty, (result.merge_lines, result.removal_lines)
    assert any("unmanaged" in ln for ln in result.preserved_unmanaged)


def test_unknown_section_listed_not_touched():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    baseline = payload + ("router bgp 65000\n"
                          " neighbor 10.0.0.1 remote-as 65001\n!\n")
    result = diff_intent(intent, baseline)
    assert result.status is DiffStatus.PARTIAL_UNKNOWN_SECTIONS
    assert result.unknown_sections == ["router bgp 65000"]
    assert result.is_empty  # known part still diffs clean


def test_merged_preserves_extra_line_replaced_removes_it():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    baseline = payload.replace(
        " description user port\n",
        " description user port\n spanning-tree portfast\n")
    merged = diff_intent(intent, baseline)
    assert merged.removal_lines == []
    assert any("portfast" in ln for ln in merged.preserved_unmanaged)

    replaced_intent = copy.deepcopy(intent)
    for resource in replaced_intent["scope"]["resources"]:
        if resource["resource_id"] == "interfaces.access1":
            resource["mode"] = "replaced"
            resource.pop("field_semantics", None)
    # Replaced render emits default-interface reset; diff against the
    # same baseline must remove the unmanaged extra line.
    result = diff_intent(replaced_intent, baseline)
    assert any("no spanning-tree portfast" in ln
               for ln in result.removal_lines), result.removal_lines


def test_overridden_authoritative_only_in_diff():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    overridden = copy.deepcopy(intent)
    for resource in overridden["scope"]["resources"]:
        if resource["resource_id"] == "interfaces.access1":
            resource["mode"] = "overridden"
    with pytest.raises(Exception):  # plain render refuses overridden
        compile_intent(overridden)
    baseline = payload.replace(
        " description user port\n",
        " description user port\n spanning-tree portfast\n")
    result = diff_intent(overridden, baseline)
    assert any("no spanning-tree portfast" in ln
               for ln in result.removal_lines)


def test_deleted_resource_in_diff_removes_section():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    deleted = copy.deepcopy(intent)
    for resource in deleted["scope"]["resources"]:
        if resource["resource_id"] == "vlans.200":
            resource["mode"] = "deleted"
    result = diff_intent(deleted, payload)
    assert "no vlan 200" in result.removal_lines
    assert result.merge_lines == []


# --- secrets: redaction + non-diffable ----------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_secret_baseline_redacted_and_non_diffable(plugin):
    intent, payload = render("system-services", plugin)
    baseline = payload.replace(
        "{{secret-ref:vault://network/snmp/community}}", "S3cretCommunity")
    baseline = baseline.replace(
        "{{secret-ref:vault://network/users/netops}}",
        "9 $9$hashedvalue" if plugin != "juniper-junos" else "$9$hashedvalue")
    result = diff_intent(
        intent, baseline, plugin_name=plugin,
        allow_ignored_fields=consented_ignores("system-services", plugin))
    assert result.is_empty, (result.merge_lines, result.removal_lines)
    keys = {entry.key for entry in result.non_diffable}
    assert "snmp-community" in keys
    dumped = str(result.model_dump())
    assert "S3cretCommunity" not in dumped
    assert "hashedvalue" not in dumped
    for entry in result.non_diffable:
        assert "<redacted>" in entry.line
        assert entry.present_in_baseline and entry.present_in_desired


def test_unmanaged_secret_never_echoed_or_removed():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    baseline = payload + ("snmp-server community TopSecretValue RO\n"
                          "enable secret 5 $1$abcd$hashvalue\n")
    result = diff_intent(intent, baseline)
    assert result.removal_lines == []
    dumped = str(result.model_dump())
    assert "TopSecretValue" not in dumped
    assert "hashvalue" not in dumped


# --- base_config_hash precondition ---------------------------------------------

def test_base_config_hash_precondition_and_mismatch():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    result = diff_intent(intent, payload)
    assert result.base_config_hash
    assert result.base_config_hash == base_config_hash(payload)
    precondition = next(p for p in result.plan.preconditions
                        if p.kind.value == "base_config_hash")
    assert precondition.value == result.base_config_hash
    assert "refuse" in (precondition.description or "")

    ok = diff_intent(intent, payload,
                     expected_base_config_hash=result.base_config_hash)
    assert ok.hash_matches is True

    bad = diff_intent(intent, payload,
                      expected_base_config_hash="0" * 64)
    assert bad.hash_matches is False
    assert bad.issues[0].code == "base_config_hash_mismatch"
    assert any(f.code == "base_config_hash_mismatch"
               and f.requires_acknowledgement
               for f in bad.plan.safety_findings)


def test_base_hash_stable_under_noise_changes_with_config():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    noisy = "Building configuration...\n!\n" + payload + "end\n"
    assert base_config_hash(noisy) == base_config_hash(payload)
    changed = payload.replace("hostname branch-sw-01", "hostname other")
    assert base_config_hash(changed) != base_config_hash(payload)
    assert base_config_hash("garbage junk") is None
    assert base_config_hash("") is None


# --- intent_not_fully_realized propagation -------------------------------------

def test_not_fully_realized_propagates_diff_and_rollback():
    intent, payload = render("system-services", "juniper-junos")
    consent = consented_ignores("system-services", "juniper-junos")
    assert consent  # Junos AAA authorization_exec consented ignore
    diff = diff_intent(intent, payload, plugin_name="juniper-junos",
                       allow_ignored_fields=consent)
    assert diff.intent_not_fully_realized is True
    assert diff.plan.intent_not_fully_realized is True
    assert diff.plan.artifacts[0].intent_not_fully_realized is True

    rollback = rollback_plan(intent, payload, plugin_name="juniper-junos",
                             allow_ignored_fields=consent)
    assert rollback.intent_not_fully_realized is True
    assert rollback.plan.intent_not_fully_realized is True

    remove_intent = copy.deepcopy(intent)
    for resource in remove_intent["scope"]["resources"]:
        resource["mode"] = "deleted"
    removed = compile_intent(remove_intent, operation=Operation.REMOVE,
                             plugin_name="juniper-junos")
    # Remove realizes the full owned scope on Junos (auth-order delete);
    # the flag must be present and honest either way.
    assert removed.plan.intent_not_fully_realized is \
        removed.intent_not_fully_realized


# --- remove extension -----------------------------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_remove_globals_owned_scope(plugin):
    intent, _ = render("system-services", plugin)
    for resource in intent["scope"]["resources"]:
        resource["mode"] = "deleted"
    result = compile_intent(intent, operation=Operation.REMOVE,
                            plugin_name=plugin)
    payload = result.payload
    assert "hostname" in payload or "host-name" in payload
    assert "netops" in payload
    assert any(p.kind.value == "snapshot_required"
               for p in result.plan.preconditions)
    warnings = " ".join(result.plan.artifacts[0].warnings)
    assert "not rollback" in warnings


@pytest.mark.parametrize("plugin", PLUGINS)
def test_remove_lag_members_distinct_from_aggregate(plugin):
    intent, _ = render("lag", plugin)
    for resource in intent["scope"]["resources"]:
        resource["mode"] = "deleted"
    result = compile_intent(intent, operation=Operation.REMOVE,
                            plugin_name=plugin)
    payload = result.payload
    if plugin == "juniper-junos":
        assert "delete interfaces ae1" in payload
        assert "ether-options 802.3ad" in payload  # members distinct
    else:
        assert "no channel-group" in payload       # members first
        assert "no interface" in payload           # then aggregate


@pytest.mark.parametrize("plugin", PLUGINS)
def test_remove_physical_vs_logical_warnings(plugin):
    intent, _ = render("basic-l2-l3", plugin)
    for resource in intent["scope"]["resources"]:
        resource["mode"] = "deleted"
        resource.pop("field_semantics", None)
    result = compile_intent(intent, operation=Operation.REMOVE,
                            plugin_name=plugin)
    warnings = " ".join(result.plan.artifacts[0].warnings)
    assert "physical" in warnings
    assert "snapshot" in " ".join(
        p.description or "" for p in result.plan.preconditions)


# --- rollback primitives ---------------------------------------------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_rollback_three_primitives_distinct(plugin):
    intent, payload = render("basic-l2-l3", plugin)
    result = rollback_plan(intent, payload, plugin_name=plugin)
    kinds = [p.kind for p in result.primitives]
    assert kinds == [RollbackPrimitiveKind.GENERATED_INVERSE,
                     RollbackPrimitiveKind.BASELINE_RESTORATION,
                     RollbackPrimitiveKind.PLATFORM_NATIVE]
    inverse = result.primitive(RollbackPrimitiveKind.GENERATED_INVERSE)
    assert inverse.status is RollbackPrimitiveStatus.AVAILABLE
    assert "not" in inverse.guidance[0] and "rollback" in inverse.guidance[0]
    restoration = result.primitive(
        RollbackPrimitiveKind.BASELINE_RESTORATION)
    assert restoration.status is RollbackPrimitiveStatus.AVAILABLE
    assert restoration.payload == ""  # baseline == desired: nothing to restore
    native = result.primitive(RollbackPrimitiveKind.PLATFORM_NATIVE)
    assert native.guidance_status.value == "unverified_until_m5"
    assert result.plan.operation is Operation.ROLLBACK_PLAN


def test_rollback_without_baseline_restoration_unavailable():
    intent, _ = render("basic-l2-l3", "cisco-iosxe")
    result = rollback_plan(intent)
    restoration = result.primitive(
        RollbackPrimitiveKind.BASELINE_RESTORATION)
    assert restoration.status is RollbackPrimitiveStatus.UNAVAILABLE
    assert "No snapshot is invented" in (restoration.reason or "")
    assert restoration.payload == ""


def test_rollback_unknown_baseline_restoration_unavailable():
    intent, _ = render("basic-l2-l3", "juniper-junos")
    result = rollback_plan(intent, "system {\n host-name x;\n}\n",
                           plugin_name="juniper-junos")
    restoration = result.primitive(
        RollbackPrimitiveKind.BASELINE_RESTORATION)
    assert restoration.status is RollbackPrimitiveStatus.UNAVAILABLE
    assert result.issues


def test_rollback_restoration_restores_old_values():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    changed = copy.deepcopy(intent)
    for iface in changed["interfaces"]:
        if iface["id"] == "access1":
            iface["description"] = "new port"
    result = rollback_plan(changed, payload)
    restoration = result.primitive(
        RollbackPrimitiveKind.BASELINE_RESTORATION)
    assert "description user port" in restoration.payload
    assert "no description" not in restoration.payload


@pytest.mark.parametrize("plugin,needle", [
    ("juniper-junos", "commit confirmed 5"),
    ("arista-eos", "config session"),
    ("cisco-iosxe", "configure replace"),
])
def test_platform_native_guidance_per_vendor(plugin, needle):
    intent, payload = render("basic-l2-l3", plugin)
    result = rollback_plan(intent, payload, plugin_name=plugin)
    native = result.primitive(RollbackPrimitiveKind.PLATFORM_NATIVE)
    assert native.status is RollbackPrimitiveStatus.CONDITIONAL
    assert needle in " ".join(native.guidance)
    assert native.prerequisites
    if plugin == "cisco-iosxe":
        assert "archive" in " ".join(native.prerequisites)


def test_compile_intent_diff_and_rollback_entry_points():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    diff = compile_intent(intent, operation=Operation.DIFF, baseline=payload)
    assert diff.is_empty
    assert diff.plan.operation is Operation.DIFF
    rollback = compile_intent(intent, operation=Operation.ROLLBACK_PLAN,
                              baseline=payload)
    assert rollback.primitives


def test_rollback_restoration_never_echoes_baseline_secret():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    baseline = payload + "snmp-server community TopSecretValue RO\n"
    result = rollback_plan(intent, baseline)
    assert "TopSecretValue" not in str(result.model_dump())
    restoration = result.primitive(
        RollbackPrimitiveKind.BASELINE_RESTORATION)
    assert restoration.status is RollbackPrimitiveStatus.CONDITIONAL


# --- M3-exit P0-1: secret-sensitive baseline hash ---------------------------
# Hash is over the UNREDACTED normalized baseline (docs/BASELINE-HASH.md):
# secret-only change => different hash; outputs stay redacted; the digest
# itself contains no secret. hash_algorithm_version is published.

def test_hash_algorithm_version_published_on_results():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    assert BASELINE_HASH_ALGORITHM_VERSION == "baseline-hash/1"
    diff = diff_intent(intent, payload)
    assert diff.hash_algorithm_version == "baseline-hash/1"
    assert diff.baseline_state_hash == diff.base_config_hash
    assert diff.model_dump()["hash_algorithm_version"] == "baseline-hash/1"
    rollback = rollback_plan(intent, payload)
    assert rollback.hash_algorithm_version == "baseline-hash/1"
    assert rollback.baseline_state_hash == rollback.base_config_hash
    unknown = diff_intent(intent, "garbage junk\n")
    assert unknown.hash_algorithm_version == "baseline-hash/1"
    assert unknown.base_config_hash is None


# docs/BASELINE-HASH.md test vectors: baseline -> canonical bytes ->
# digest. Changing any of these means the algorithm changed and the
# version string must bump. Doc text is asserted too (no spec drift).
_HASH_VECTORS = [
    ("cisco-iosxe",
     "hostname sw1\n!\ninterface GigabitEthernet1/0/1\n"
     " description user port\n switchport mode access\n!\n",
     b"baseline-hash/1\nglobal\nhostname sw1\n--\n"
     b"interface:GigabitEthernet1/0/1\ndescription user port\n"
     b"switchport mode access",
     "385e09dcff60bdfc1ccbd351f4ada9d9eb54315f2a535be6e627776570c2bd89"),
    ("juniper-junos",
     "# comment noise\nset system host-name sw1\n"
     'set interfaces ge-0/0/1 description "user  port"\n'
     "set interfaces ge-0/0/1 unit 0 family ethernet-switching "
     "interface-mode access\nset vlans users vlan-id 100\n",
     b"baseline-hash/1\nset\n"
     b'set interfaces ge-0/0/1 description "user  port"\n'
     b"set interfaces ge-0/0/1 unit 0 family ethernet-switching "
     b"interface-mode access\nset system host-name sw1\n"
     b"set vlans users vlan-id 100",
     "10c04860acc0c612233b99103f71dfd2cc621529ca6fc704279980297efe9835"),
]


@pytest.mark.parametrize("plugin,baseline,canonical,digest", _HASH_VECTORS)
def test_baseline_hash_vectors_locked(plugin, baseline, canonical, digest):
    import hashlib

    from intent_to_config.diff import _canonical_baseline_text, _parse_baseline

    parsed = _parse_baseline(baseline, plugin, "auto")
    assert _canonical_baseline_text(parsed).encode("utf-8") == canonical
    assert hashlib.sha256(canonical).hexdigest() == digest
    assert base_config_hash(baseline, plugin_name=plugin) == digest
    spec = (ROOT / "docs" / "BASELINE-HASH.md").read_text()
    assert digest in spec and repr(canonical) in spec


@pytest.mark.parametrize("plugin,secret_a,secret_b", [
    ("cisco-iosxe", "snmp-server community SecretAlpha RO\n",
     "snmp-server community SecretBravo RO\n"),
    ("arista-eos", "snmp-server community SecretAlpha ro\n",
     "snmp-server community SecretBravo ro\n"),
    ("juniper-junos",
     "set snmp community SecretAlpha authorization read-only\n",
     "set snmp community SecretBravo authorization read-only\n"),
])
def test_secret_only_change_changes_hash(plugin, secret_a, secret_b):
    intent, payload = render("basic-l2-l3", plugin)
    hash_a = base_config_hash(payload + secret_a, plugin_name=plugin)
    hash_b = base_config_hash(payload + secret_b, plugin_name=plugin)
    assert hash_a and hash_b and hash_a != hash_b
    # Same baseline => same hash; digest carries no secret material.
    assert base_config_hash(payload + secret_a, plugin_name=plugin) == hash_a
    assert len(hash_a) == 64 and "SecretAlpha" not in hash_a
    # Redacted diff outputs are identical; only the hash differs.
    result_a = diff_intent(intent, payload + secret_a, plugin_name=plugin)
    result_b = diff_intent(intent, payload + secret_b, plugin_name=plugin)
    assert result_a.base_config_hash != result_b.base_config_hash
    for field in ("merge_lines", "removal_lines", "unknown_sections",
                  "unknown_lines", "preserved_unmanaged", "status"):
        assert getattr(result_a, field) == getattr(result_b, field)
    assert [e.model_dump() for e in result_a.non_diffable] == \
        [e.model_dump() for e in result_b.non_diffable]
    for secret in ("SecretAlpha", "SecretBravo"):
        assert secret not in str(result_a.model_dump())
        assert secret not in str(result_b.model_dump())


def test_unknown_section_and_banner_changes_change_hash():
    # Children of unknown sections and banner bodies are device state:
    # changing them (secret or not) must change the precondition hash.
    base = ("hostname sw1\nrouter bgp 65000\n"
            " neighbor 10.0.0.1 password SecretAlpha\n!\n")
    rotated = base.replace("SecretAlpha", "SecretBravo")
    assert base_config_hash(base) != base_config_hash(rotated)
    banner_a = "hostname sw1\nbanner motd ^C\nAuthorized only A\n^C\n"
    banner_b = "hostname sw1\nbanner motd ^C\nAuthorized only B\n^C\n"
    assert base_config_hash(banner_a) != base_config_hash(banner_b)


def test_hash_noise_and_reorder_only_same_hash():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    noisy = ("Building configuration...\n\n"
             "Current configuration : 4096 bytes\n"
             "! Last configuration change at 10:00:00 UTC Wed Dec 16 2026\n"
             "!\n" + payload.replace(" description user port",
                                     "    description    user port")
             + "!\nend\n")
    assert base_config_hash(noisy) == base_config_hash(payload)
    # CRLF capture hashes like LF.
    assert base_config_hash(payload.replace("\n", "\r\n")) == \
        base_config_hash(payload)
    # Within-section attribute reorder is semantics-free.
    lines = payload.splitlines()
    idx = [i for i, ln in enumerate(lines)
           if ln.strip() in ("description user port",
                             "switchport mode access")]
    lines[idx[0]], lines[idx[1]] = lines[idx[1]], lines[idx[0]]
    assert base_config_hash("\n".join(lines) + "\n") == \
        base_config_hash(payload)
    # Junos set-line reorder likewise.
    j_intent, j_payload = render("basic-l2-l3", "juniper-junos")
    j_lines = [ln for ln in j_payload.splitlines() if ln.strip()]
    assert base_config_hash("\n".join(reversed(j_lines)) + "\n",
                            plugin_name="juniper-junos") == \
        base_config_hash(j_payload, plugin_name="juniper-junos")


# --- M3-exit P0-2: valid-but-unrecognized is never greenfield --------------
# Syntactically valid config entirely outside the P1 subset (QoS/MPLS/
# BGP/policy) => unknown, zero merge, zero removal. A stray line such
# as "mpls ..." must not count as known and unlock a full merge.

_OUTSIDE_P1 = {
    "cisco-iosxe": (
        "class-map match-any VOICE\n match dscp ef\n!\n"
        "policy-map QOS-OUT\n class VOICE\n  priority percent 30\n!\n"
        "mpls label protocol ldp\n"
        "router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n"
        " network 10.1.0.0 mask 255.255.255.0\n!\n"),
    "arista-eos": (
        "class-map type qos match-any VOICE\n match dscp ef\n!\n"
        "policy-map type quality-of-service QOS-OUT\n class VOICE\n"
        "  priority\n!\n"
        "mpls ip\n"
        "router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n"
        " network 10.1.0.0/24\n!\n"),
    "juniper-junos": (
        "set protocols bgp group PEERS neighbor 10.0.0.1 peer-as 65001\n"
        "set protocols mpls interface ge-0/0/1.0\n"
        "set policy-options policy-statement EXPORT term 1 then accept\n"),
}


@pytest.mark.parametrize("plugin", PLUGINS)
def test_valid_outside_p1_baseline_unknown_zero_lines(plugin):
    intent, _ = render("basic-l2-l3", plugin)
    result = diff_intent(intent, _OUTSIDE_P1[plugin], plugin_name=plugin)
    assert result.status is DiffStatus.UNKNOWN
    assert result.merge_lines == [] and result.removal_lines == []
    assert result.issues[0].code == "baseline_unparseable"
    assert result.base_config_hash is None
    assert base_config_hash(_OUTSIDE_P1[plugin], plugin_name=plugin) is None


@pytest.mark.parametrize("plugin,baseline", [
    ("cisco-iosxe", "mpls ip\n"),
    ("cisco-iosxe", "router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n!\n"),
    ("arista-eos", "mpls ip\n"),
    ("juniper-junos", "set system services ssh\n"),
    ("juniper-junos", "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0\n"),
    # Recognized-unmanaged only: real config, still no known P1 line.
    ("cisco-iosxe", "version 17.9\nservice timestamps debug datetime msec\n"),
    ("arista-eos", "daemon TerminAttr\n   exec /usr/bin/TerminAttr\n!\n"),
])
def test_single_outside_subset_fragment_never_greenfield(plugin, baseline):
    intent, _ = render("basic-l2-l3", plugin)
    result = diff_intent(intent, baseline, plugin_name=plugin)
    assert result.status is DiffStatus.UNKNOWN
    assert result.merge_lines == [] and result.removal_lines == []


@pytest.mark.parametrize("plugin", PLUGINS)
def test_mixed_known_unknown_partial_unknown_untouched(plugin):
    intent, payload = render("basic-l2-l3", plugin)
    result = diff_intent(intent, payload + _OUTSIDE_P1[plugin],
                         plugin_name=plugin)
    assert result.status is DiffStatus.PARTIAL_UNKNOWN_SECTIONS
    # Known part already matches desired: merge only managed known
    # (nothing), unknown sections/lines listed and untouched.
    assert result.merge_lines == [] and result.removal_lines == []
    assert result.unknown_sections or result.unknown_lines
    joined = "\n".join(result.merge_lines + result.removal_lines)
    for needle in ("bgp", "mpls", "policy-map", "policy-statement",
                   "class-map"):
        assert needle not in joined


def test_mixed_partial_merges_only_managed_known():
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    changed = copy.deepcopy(intent)
    for iface in changed["interfaces"]:
        if iface["id"] == "access1":
            iface["description"] = "renamed user port"
    result = diff_intent(
        changed, payload + _OUTSIDE_P1["cisco-iosxe"])
    assert result.status is DiffStatus.PARTIAL_UNKNOWN_SECTIONS
    assert any("renamed user port" in ln for ln in result.merge_lines)
    assert result.removal_lines == []
    assert not any("bgp" in ln or "mpls" in ln
                   for ln in result.merge_lines + result.removal_lines)


def test_greenfield_only_when_every_line_accounted():
    # Property: noise-only is the only greenfield (full merge). Any
    # non-noise line that is not known P1 config blocks the full merge:
    # alone => unknown/zero; with known config => partial, untouched.
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    noise = "Building configuration...\n!\nend\n"
    greenfield = diff_intent(intent, noise)
    assert greenfield.status is DiffStatus.OK and greenfield.merge_lines
    fragments = [
        "mpls label protocol ldp\n",
        "router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n!\n",
        "policy-map QOS\n class class-default\n  fair-queue\n!\n",
        "version 17.9\n",
        "ip access-list extended ACL1\n permit ip any any\n!\n",
    ]
    for fragment in fragments:
        alone = diff_intent(intent, fragment)
        assert alone.status is DiffStatus.UNKNOWN, fragment
        assert alone.merge_lines == [] and alone.removal_lines == []
        mixed = diff_intent(intent, payload + fragment)
        assert mixed.status in (DiffStatus.OK,
                                DiffStatus.PARTIAL_UNKNOWN_SECTIONS)
        assert mixed.merge_lines == [] and mixed.removal_lines == [], \
            fragment


def test_recognized_unmanaged_preserved_never_removed():
    # Real-capture neighbours (version/service/speed/duplex) are
    # preserved and listed, do not make the diff partial, and survive
    # even replaced scope (they are outside the comparable subset).
    intent, payload = render("basic-l2-l3", "cisco-iosxe")
    baseline = ("version 17.9\nservice timestamps debug datetime msec\n"
                + payload.replace(
                    " description user port\n",
                    " description user port\n speed 1000\n duplex full\n"))
    result = diff_intent(intent, baseline)
    assert result.status is DiffStatus.OK
    assert result.is_empty, (result.merge_lines, result.removal_lines)
    assert any("speed 1000" in ln for ln in result.preserved_unmanaged)
    assert any("version 17.9" in ln for ln in result.preserved_unmanaged)

    replaced = copy.deepcopy(intent)
    for resource in replaced["scope"]["resources"]:
        if resource["resource_id"] == "interfaces.access1":
            resource["mode"] = "replaced"
            resource.pop("field_semantics", None)
    result = diff_intent(replaced, baseline)
    assert not any("speed" in ln or "duplex" in ln
                   for ln in result.removal_lines)
