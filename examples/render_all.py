#!/usr/bin/env python3
"""Same canonical intent -> IOS-XE, EOS and Junos artifacts (M2 demo).

Only the target profile and vendor-native interface names change per
vendor; the intent (VLANs, trunk, SVI, VRF, static route) is identical.
Generated output only — nothing here is device-verified (M5), and
nothing is pushed anywhere.

Run: .venv/bin/python examples/render_all.py
"""

from __future__ import annotations

import copy
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from intent_to_config import compile_intent  # noqa: E402

BASE_INTENT = {
    "intent_version": "1.0",
    "metadata": {"name": "render-all-demo"},
    "target": {"vendor": "cisco", "os_family": "ios-xe"},
    "scope": {"resources": [
        {"resource_id": "system", "mode": "merged"},
        {"resource_id": "interfaces.mgmt0", "mode": "merged"},
        {"resource_id": "interfaces.uplink1", "mode": "merged",
         "field_semantics": {"allowed_vlans": "replace"}},
        {"resource_id": "vlans.100", "mode": "merged"},
        {"resource_id": "interfaces.svi100", "mode": "merged"},
        {"resource_id": "vrfs.tenant-a", "mode": "merged"},
        {"resource_id": "static_routes.tenant-default", "mode": "merged"},
    ]},
    "system": {"hostname": "branch-sw-01"},
    "interfaces": [
        {"id": "mgmt0", "native_name": "GigabitEthernet0/0",
         "type": "management", "management": True, "mode": "routed",
         "ipv4_addresses": ["192.168.10.2/24"]},
        {"id": "uplink1", "native_name": "GigabitEthernet1/0/1",
         "type": "physical", "mode": "trunk", "allowed_vlans": [100]},
        {"id": "svi100", "native_name": "Vlan100", "type": "svi",
         "mode": "routed", "vrf_id": "tenant-a",
         "ipv4_addresses": ["10.0.100.1/24"]},
    ],
    "vlans": [{"id": 100, "name": "users", "svi_interface_id": "svi100"}],
    "vrfs": [{"id": "tenant-a", "name": "TENANT-A",
              "route_distinguisher": "65000:100"}],
    "static_routes": [{"id": "tenant-default", "prefix": "0.0.0.0/0",
                       "next_hop": "10.0.100.254", "vrf_id": "tenant-a"}],
}

VENDORS = {
    "cisco-iosxe": (None, {}),
    "arista-eos": ({"vendor": "arista", "os_family": "eos"},
                   {"mgmt0": "Management1", "uplink1": "Ethernet1",
                    "svi100": "Vlan100"}),
    "juniper-junos": ({"vendor": "juniper", "os_family": "junos",
                       "persona": "els"},
                      {"mgmt0": "fxp0", "uplink1": "ge-0/0/1",
                       "svi100": "irb.100"}),
}


def main() -> None:
    for plugin, (target, native) in VENDORS.items():
        intent = copy.deepcopy(BASE_INTENT)
        if target:
            intent["target"] = target
        for iface in intent["interfaces"]:
            if iface["id"] in native:
                iface["native_name"] = native[iface["id"]]
        result = compile_intent(intent, plugin_name=plugin)
        artifact = result.plan.artifacts[0]
        print(f"===== {plugin} ({artifact.artifact_type.value}, "
              f"commit={artifact.commit_contract.model.value}, "
              f"generated, not device-verified) =====")
        print(result.payload, end="")
        for warning in artifact.warnings:
            print(f"  warning: {warning}")
        print()


if __name__ == "__main__":
    main()
