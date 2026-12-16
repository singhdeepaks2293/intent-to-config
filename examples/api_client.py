#!/usr/bin/env python3
"""Example API client (stdlib only). Start the service first:

    INTENT_API_KEYS=dev-key .venv/bin/intent-to-config-api
    INTENT_API_KEYS=dev-key .venv/bin/python examples/api_client.py

No device is contacted; the baseline is simulated text.
"""

import json
import os
import pathlib
import urllib.request

BASE = os.environ.get("INTENT_API_URL", "http://127.0.0.1:8000")
KEY = os.environ.get("INTENT_API_KEYS", "").split(",")[0].strip()
ROOT = pathlib.Path(__file__).resolve().parent.parent


def call(path: str, payload: dict | None = None) -> dict:
    request = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json",
                 **({"X-API-Key": KEY} if KEY else {})},
        method="POST" if payload is not None else "GET")
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


# Intent as YAML text (JSON object also accepted).
intent_yaml = (ROOT / "tests" / "golden" /
               "basic-l2-l3.intent.yaml").read_text()

print("health:", call("/healthz")["status"])
rendered = call("/v1/render", {"intent": intent_yaml})
payload = rendered["result"]["plan"]["artifacts"][0]["payload"]
print("rendered IOS-XE payload, first lines:")
print("\n".join(payload.splitlines()[:5]))
print("versions:", rendered["versions"])

diff = call("/v1/diff", {"intent": intent_yaml, "baseline": payload})
print("diff vs own render: status", diff["result"]["status"],
      "merge", diff["result"]["merge_lines"],
      "removal", diff["result"]["removal_lines"])
# base_config_hash is sensitive: present for the caller, never log it.
print("base_config_hash present:", bool(diff["result"]["base_config_hash"]))
