#!/usr/bin/env python3
"""M3 example: diff intent vs a baseline capture, then rollback plan.

No device is contacted. The baseline below simulates a running-config
capture; in real use the caller captures it and supplies the text.
The baseline is processed in memory and never persisted; secret values
in it are redacted from all output.
"""

import copy
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from intent_to_config import compile_intent, diff_intent, rollback_plan  # noqa: E402

intent = yaml.safe_load(
    (ROOT / "tests" / "golden" / "basic-l2-l3.intent.yaml").read_text())

# Simulate yesterday's capture: same intent, older description, plus an
# unmanaged interface and an SNMP community we must never echo.
baseline = compile_intent(intent).payload.replace(
    "description user port", "description old user port")
baseline += ("interface GigabitEthernet1/0/9\n"
             " description unmanaged port\n!\n"
             "snmp-server community DoNotEchoThis RO\n")

result = diff_intent(intent, baseline)
print(f"status: {result.status.value}")
# base_config_hash is sensitive (docs/BASELINE-HASH.md): never log it.
print(f"base_config_hash present: {bool(result.base_config_hash)} "
      f"({result.hash_algorithm_version})")
print(f"unchanged lines: {result.unchanged_count}")
print("merge lines:")
print("\n".join(result.merge_lines) or "  (none)")
print("removal lines:")
print("\n".join(result.removal_lines) or "  (none)")
print("preserved unmanaged:", result.preserved_unmanaged)
print("non-diffable:", [(e.key, e.line) for e in result.non_diffable])
assert "DoNotEchoThis" not in str(result.model_dump())

# Idempotency: diffing against our own render is empty.
own = diff_intent(intent, compile_intent(intent).payload)
print(f"idempotent empty diff: {own.is_empty}")

# Unknown baseline is never treated as an empty device.
unknown = diff_intent(intent, "this is not a config\n")
print(f"garbage baseline: {unknown.status.value} "
      f"({unknown.issues[0].code}), merge={unknown.merge_lines}")

# Rollback: three distinct primitives.
changed = copy.deepcopy(intent)
changed["interfaces"][1]["description"] = "new user port"
plan = rollback_plan(changed, baseline)
for primitive in plan.primitives:
    print(f"rollback {primitive.kind.value}: {primitive.status.value}")
    if primitive.payload:
        print(primitive.payload)
