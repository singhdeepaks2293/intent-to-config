"""Per-vendor example intents validate+render; mode-field confusion loud."""
import pathlib

import pytest

from intent_to_config import compile_intent, validate_intent
from intent_to_config.errors import IntentValidationError

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"

CASES = [
    ("intent-iosxe.yaml", "cisco-iosxe", "interface Vlan100"),
    ("intent-eos.yaml", "arista-eos", "interface Vlan100"),
    ("intent-junos.yaml", "juniper-junos", "irb unit 100"),
]


@pytest.mark.parametrize("fname,plugin,marker", CASES)
def test_vendor_example_validates_and_renders(fname, plugin, marker):
    text = (EXAMPLES / fname).read_text()
    result = validate_intent(text)
    assert not [i for i in result.issues if i.severity.value == "error"]
    compiled = compile_intent(text, plugin_name=plugin)
    assert compiled.payload.strip()
    assert marker in compiled.payload
    assert "branch-sw-01" in compiled.payload


def _intent(iface):
    return {
        "intent_version": "1.0", "metadata": {"name": "t"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [
            {"resource_id": f"interfaces.{iface['id']}", "mode": "merged"}]},
        "interfaces": [iface],
    }


@pytest.mark.parametrize("iface", [
    # SVI carrying trunk field (the reported confusion)
    {"id": "svi100", "type": "svi", "mode": "routed",
     "allowed_vlans": [100], "ipv4_addresses": ["10.0.100.1/24"]},
    {"id": "svi100", "type": "svi", "mode": "trunk"},
    {"id": "eth1", "type": "physical", "mode": "trunk",
     "access_vlan": 100},
    {"id": "eth1", "type": "physical", "mode": "access",
     "allowed_vlans": [100]},
    {"id": "eth1", "type": "physical", "mode": "trunk",
     "allowed_vlans": [100], "ipv4_addresses": ["10.0.0.1/24"]},
    {"id": "eth1", "type": "physical", "mode": "access",
     "access_vlan": 100, "ipv6_addresses": ["2001:db8::1/64"]},
    {"id": "mgmt0", "type": "management", "mode": "trunk",
     "allowed_vlans": [100]},
    {"id": "eth1", "type": "physical", "allowed_vlans": [100]},
])
def test_conflicting_mode_fields_loud(iface):
    with pytest.raises(IntentValidationError) as exc:
        validate_intent(_intent(iface))
    assert "conflicting_fields" in str(exc.value)
