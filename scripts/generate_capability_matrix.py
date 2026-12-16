#!/usr/bin/env python3
"""Generate docs/capability-matrix.json from test evidence (all vendors).

The matrix is derived, never hand-asserted: each golden fixture is
compiled, the rendered field paths in its coverage record are mapped to
features, and a feature's support state is the plugin's declared state
capped by evidence — a feature with no golden evidence is reported
``unsupported`` here even if the plugin declares more, and nothing can
exceed ``generated`` without device-verification evidence (M5).

Usage:
    .venv/bin/python scripts/generate_capability_matrix.py [--check]
"""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from intent_to_config import (  # noqa: E402
    DiffStatus, EosPlugin, IosXePlugin, JunosPlugin, compile_intent,
    diff_intent, rollback_plan)
from intent_to_config.capability import Disposition, SupportState  # noqa: E402
from regenerate_goldens import (  # noqa: E402
    consented_ignores, retarget, vendor_golden_cases)
import yaml  # noqa: E402

MATRIX_PATH = ROOT / "docs" / "capability-matrix.json"

# Rendered field-path prefix -> feature it evidences.
_FIELD_FEATURES = [
    ("system.aaa.", "system.aaa"),
    ("system.snmp_community_ref", "system.snmp"),
    ("system.", "system"),
    ("interfaces.", "interfaces"),
    ("vlans.", "vlans"),
    ("lags.", "lags"),
    ("vrfs.", "vrfs"),
    ("static_routes.", "static_routes"),
    ("stp.", "stp"),
    ("dhcp_snooping.", "dhcp_snooping"),
    ("arp_inspection.", "arp_inspection"),
    ("copp.", "copp"),
]


def _features_evidenced(field_paths: list[str]) -> set[str]:
    features: set[str] = set()
    for path in field_paths:
        for prefix, feature in _FIELD_FEATURES:
            if path.startswith(prefix):
                features.add(feature)
                break
        if ".allowed_vlans" in path:
            features.add("interfaces.trunk")
        if ".storm_control." in path:
            features.add("interfaces.storm_control")
    return features


def _plugin_matrix(plugin) -> dict:
    declaration = plugin.capability_declaration()
    evidence: dict[str, list[str]] = {}
    for intent_path, _golden, operation, plugin_name in vendor_golden_cases():
        if plugin_name != plugin.name:
            continue
        intent = yaml.safe_load(intent_path.read_text(encoding="utf-8"))
        stem = intent_path.name.removesuffix(".intent.yaml")
        result = compile_intent(
            retarget(intent, plugin_name), operation=operation,
            plugin_name=plugin_name,
            allow_ignored_fields=consented_ignores(stem, plugin_name))
        rendered = [e.field_path for e in result.coverage
                    if e.disposition is Disposition.RENDERED]
        features = _features_evidenced(rendered)
        if operation.value == "remove":
            features.add("operation.remove")
        for feature in features:
            evidence.setdefault(feature, []).append(intent_path.name)
    # M3 evidence: diff + rollback_plan actually run against the basic
    # fixture render as its own baseline (idempotent empty diff).
    basic_path = ROOT / "tests" / "golden" / "basic-l2-l3.intent.yaml"
    basic = yaml.safe_load(basic_path.read_text(encoding="utf-8"))
    retargeted = retarget(basic, plugin.name)
    rendered = compile_intent(retargeted, plugin_name=plugin.name)
    diff = diff_intent(retargeted, rendered.payload, plugin_name=plugin.name)
    if diff.status is DiffStatus.OK and diff.is_empty:
        evidence.setdefault("operation.diff", []).append(basic_path.name)
    rollback = rollback_plan(retargeted, rendered.payload,
                             plugin_name=plugin.name)
    if all(p.status.value in ("available", "conditional")
           for p in rollback.primitives):
        evidence.setdefault("operation.rollback_plan", []).append(
            basic_path.name)
    features = []
    for declared in declaration.features:
        fixtures = sorted(evidence.get(declared.feature, []))
        # Evidence caps the claim: no golden fixture -> unsupported here;
        # device_verified is impossible without M5 device evidence.
        if declared.state is SupportState.UNSUPPORTED or not fixtures:
            state = SupportState.UNSUPPORTED
        elif declared.state is SupportState.DEVICE_VERIFIED:
            state = SupportState.GENERATED
        else:
            state = declared.state
        features.append({
            "feature": declared.feature,
            "state": state.value,
            "declared_state": declared.state.value,
            "evidence_fixtures": fixtures,
            "notes": declared.notes,
            "non_diffable_fields": declared.non_diffable_fields,
        })
    return {
        "plugin": plugin.name,
        "plugin_version": plugin.version,
        "target": declaration.target.model_dump(mode="json", exclude_none=True),
        "safe_modes": {domain: [m.value for m in modes]
                       for domain, modes in sorted(
                           declaration.safe_modes.items())},
        "features": features,
    }


def build_matrix() -> dict:
    return {
        "generated_by": "scripts/generate_capability_matrix.py",
        "plugins": {plugin.name: _plugin_matrix(plugin)
                    for plugin in (IosXePlugin(), EosPlugin(), JunosPlugin())},
    }


def main() -> int:
    matrix = build_matrix()
    text = json.dumps(matrix, indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        current = MATRIX_PATH.read_text(encoding="utf-8") \
            if MATRIX_PATH.exists() else ""
        if current != text:
            print("capability matrix drift: regenerate with "
                  "scripts/generate_capability_matrix.py and review")
            return 1
        print("capability matrix up to date")
        return 0
    MATRIX_PATH.write_text(text, encoding="utf-8")
    print(f"wrote {MATRIX_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
