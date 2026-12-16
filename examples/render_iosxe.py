#!/usr/bin/env python3
"""Render the basic golden intent to IOS-XE CLI text and print the plan.

Run: .venv/bin/python examples/render_iosxe.py
This only renders. Nothing is pushed to any device.
"""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from intent_to_config import compile_intent  # noqa: E402


def main() -> int:
    intent = (ROOT / "tests" / "golden" / "basic-l2-l3.intent.yaml") \
        .read_text(encoding="utf-8")
    result = compile_intent(intent)
    print(result.payload)
    print("--- apply plan (executor's job, not done here) ---")
    print("commit:", result.plan.artifacts[0].commit_contract.model.value,
          "| atomicity:", result.plan.artifacts[0].commit_contract.atomicity.value,
          "| lock:", result.plan.artifacts[0].commit_contract.lock_guidance)
    print("renderer:", result.plan.provenance.renderer_name,
          result.plan.provenance.renderer_version)
    print("intent hash:", result.plan.provenance.intent_hash)
    for warning in result.plan.artifacts[0].warnings:
        print("warning:", warning)
    for finding in result.plan.safety_findings:
        print("safety:", finding.severity.value, finding.code,
              "-", finding.message)
    print("verify:", ", ".join(result.plan.verification.show_commands))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
