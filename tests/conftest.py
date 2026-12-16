import copy

import pytest


def base_intent() -> dict:
    return {
        "intent_version": "1.0",
        "metadata": {"name": "test-intent"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [
            {"resource_id": "interfaces.eth1", "mode": "merged",
             "field_semantics": {"allowed_vlans": "replace"}},
            {"resource_id": "interfaces.mgmt0", "mode": "merged"},
            {"resource_id": "vlans.100", "mode": "merged"},
        ]},
        "interfaces": [
            {"id": "mgmt0", "type": "management", "management": True,
             "mode": "routed", "ipv4_addresses": ["192.168.10.2/24"]},
            {"id": "eth1", "type": "physical", "mode": "trunk",
             "allowed_vlans": [100]},
        ],
        "vlans": [{"id": 100, "name": "users"}],
    }


@pytest.fixture
def intent() -> dict:
    return copy.deepcopy(base_intent())
