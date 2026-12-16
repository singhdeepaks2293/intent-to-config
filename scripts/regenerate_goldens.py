#!/usr/bin/env python3
"""Regenerate golden outputs from intent fixtures (IOS-XE/EOS/Junos).

Usage:
    .venv/bin/python scripts/regenerate_goldens.py           # rewrite goldens
    .venv/bin/python scripts/regenerate_goldens.py --check   # fail on drift

Golden changes are config-affecting releases: review the diff like code.
Fixtures named ``remove-*.intent.yaml`` compile with operation=remove,
everything else with operation=render.

The same canonical intent fixture is rendered per vendor: only the
target profile and vendor-native interface/LAG names change (the
retarget table below) — that is the semantic-equivalence claim. The
one fixture not rendered for EOS/Junos is ``stp-security``: it uses
DAI validate checks + CoPP, which those plugins refuse loudly
(declared partial/unsupported), so no golden is faked for them.
"""

from __future__ import annotations

import copy
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from intent_to_config import compile_intent  # noqa: E402
from intent_to_config.artifact import Operation  # noqa: E402

GOLDEN_DIR = ROOT / "tests" / "golden"

# plugin name -> (golden suffix, target profile, native names by id)
VENDORS = {
    "cisco-iosxe": ("iosxe", None, {}),
    "arista-eos": (
        "eos",
        {"vendor": "arista", "os_family": "eos"},
        {"mgmt0": "Management1", "access1": "Ethernet2",
         "uplink1": "Ethernet1", "member1": "Ethernet3",
         "member2": "Ethernet4", "svi100": "Vlan100",
         "po1": "Port-Channel1"},
    ),
    "juniper-junos": (
        "junos",
        {"vendor": "juniper", "os_family": "junos", "persona": "els"},
        {"mgmt0": "fxp0", "access1": "ge-0/0/2",
         "uplink1": "ge-0/0/1", "member1": "ge-0/0/3",
         "member2": "ge-0/0/4", "svi100": "irb.100",
         "po1": "ae1"},
    ),
}
# Fixtures whose intent uses features EOS/Junos refuse loudly.
IOSXE_ONLY = {"stp-security"}

# Explicit caller consent for behavior-affecting ignored fields in a
# fixture (compile_intent allow_ignored_fields). Junos has no
# exec-authorization equivalent; the system-services golden is the
# consented, intent_not_fully_realized render — never a silent default.
CONSENTED_IGNORES = {
    ("system-services", "juniper-junos"): ["system.aaa.authorization_exec"],
}


def consented_ignores(stem: str, plugin_name: str) -> list[str]:
    return list(CONSENTED_IGNORES.get((stem, plugin_name), []))


def retarget(intent: dict, plugin_name: str) -> dict:
    """Same canonical intent, vendor target + native names only."""
    _suffix, target, native = VENDORS[plugin_name]
    doc = copy.deepcopy(intent)
    if target is not None:
        doc["target"] = dict(target)
    for iface in doc.get("interfaces", []):
        if iface["id"] in native:
            iface["native_name"] = native[iface["id"]]
    for lag in doc.get("lags", []):
        if lag["id"] in native:
            lag["native_name"] = native[lag["id"]]
    return doc


def golden_cases() -> list[tuple[pathlib.Path, pathlib.Path, Operation]]:
    """IOS-XE cases (original M1 signature)."""
    return [(intent, golden, operation)
            for intent, golden, operation, plugin in vendor_golden_cases()
            if plugin == "cisco-iosxe"]


def vendor_golden_cases(
) -> list[tuple[pathlib.Path, pathlib.Path, Operation, str]]:
    cases = []
    for intent_path in sorted(GOLDEN_DIR.glob("*.intent.yaml")):
        stem = intent_path.name.removesuffix(".intent.yaml")
        operation = Operation.REMOVE if stem.startswith("remove-") \
            else Operation.RENDER
        for plugin, (suffix, _t, _n) in VENDORS.items():
            if plugin != "cisco-iosxe" and stem in IOSXE_ONLY:
                continue
            cases.append((intent_path, GOLDEN_DIR / f"{stem}.{suffix}.txt",
                          operation, plugin))
    return cases


def render_case(intent_path: pathlib.Path, operation: Operation,
                plugin_name: str = "cisco-iosxe") -> str:
    intent = yaml.safe_load(intent_path.read_text(encoding="utf-8"))
    stem = intent_path.name.removesuffix(".intent.yaml")
    result = compile_intent(
        retarget(intent, plugin_name), operation=operation,
        plugin_name=plugin_name,
        allow_ignored_fields=consented_ignores(stem, plugin_name))
    return result.payload


def main() -> int:
    check = "--check" in sys.argv
    drift = []
    for intent_path, golden_path, operation, plugin in vendor_golden_cases():
        payload = render_case(intent_path, operation, plugin)
        if check:
            current = golden_path.read_text(encoding="utf-8") \
                if golden_path.exists() else ""
            if current != payload:
                drift.append(golden_path.name)
        else:
            golden_path.write_text(payload, encoding="utf-8")
            print(f"wrote {golden_path.relative_to(ROOT)}")
    if drift:
        print("golden drift (regenerate and review the diff):", *drift,
              sep="\n  ")
        return 1
    if check:
        print("goldens up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
