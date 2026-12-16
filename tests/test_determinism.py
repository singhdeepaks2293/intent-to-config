"""M0-exit P0-1: determinism evidence bundle.

Canonical serialization + SHA-256 intent hash must be identical across
processes regardless of PYTHONHASHSEED, timezone, or locale; set fields
ignore order, ordered sequences do not; nothing clock/random/UUID-derived
ever enters the canonical form.
"""

import copy
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from intent_to_config import canonical_serialize, intent_hash, validate_intent
from intent_to_config.canonical import ORDERED_FIELDS, SET_FIELDS

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "examples" / "example-intent.yaml"

# Child hashes (a) the validated example intent and (b) a synthetic dict
# exercising set fields, ordered fields, dict ordering, and non-ASCII text.
CHILD_SCRIPT = """
import hashlib, json, sys
from intent_to_config import canonical_serialize, intent_hash, validate_intent

result = validate_intent(open(sys.argv[1], encoding="utf-8").read())
synthetic = {
    "description": "uplink \\u2014 caf\\u00e9 \\u20ac",
    "allowed_vlans": [200, 100, 100],
    "vlans": [{"id": 200, "name": "voice"}, {"id": 100, "name": "users"}],
    "policies": [{"id": "first"}, {"id": "second"}],
    "labels": {"zeta": "1", "alpha": "2"},
}
print(json.dumps({
    "example_hash": result.provenance.intent_hash,
    "synthetic_hash": intent_hash(synthetic),
    "synthetic_canonical_sha256":
        hashlib.sha256(canonical_serialize(synthetic)).hexdigest(),
}))
"""


def _run_child(env_overrides: dict) -> dict:
    env = dict(os.environ)
    env.update(env_overrides)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-c", CHILD_SCRIPT, str(EXAMPLE)],
        capture_output=True, text=True, env=env, timeout=60, check=False)
    assert proc.returncode == 0, f"child failed: {proc.stderr}"
    return json.loads(proc.stdout.strip())


@pytest.mark.parametrize(
    "hashseed,tz,locale",
    list(itertools.product(
        ["0", "1", "42"],
        ["UTC", "Asia/Kolkata", "America/New_York"],
        ["C", "en_US.UTF-8"],
    )),
)
def test_hash_identical_across_environments(hashseed, tz, locale):
    # Locale is set regardless of whether it is installed on this host;
    # canonicalization must not depend on it either way.
    child = _run_child({
        "PYTHONHASHSEED": hashseed,
        "TZ": tz,
        "LANG": locale,
        "LC_ALL": locale,
    })
    expected_example = validate_intent(
        EXAMPLE.read_text(encoding="utf-8")).provenance.intent_hash
    assert child["example_hash"] == expected_example
    # Synthetic hash must also match this (parent) process exactly.
    synthetic = {
        "description": "uplink \u2014 caf\u00e9 \u20ac",
        "allowed_vlans": [200, 100, 100],
        "vlans": [{"id": 200, "name": "voice"}, {"id": 100, "name": "users"}],
        "policies": [{"id": "first"}, {"id": "second"}],
        "labels": {"zeta": "1", "alpha": "2"},
    }
    assert child["synthetic_hash"] == intent_hash(synthetic)
    assert child["synthetic_canonical_sha256"] == hashlib.sha256(
        canonical_serialize(synthetic)).hexdigest()


# --- ordered vs set, both directions ------------------------------------------

def test_set_membership_reorder_same_hash(intent):
    reordered = copy.deepcopy(intent)
    # VLAN collection order + trunk allowed-VLAN order/dupes: set semantics.
    reordered["vlans"] = [{"id": 200, "name": "voice"},
                          {"id": 100, "name": "users"}]
    reordered["interfaces"][1]["allowed_vlans"] = [200, 100, 100]
    intent["vlans"] = [{"id": 100, "name": "users"},
                       {"id": 200, "name": "voice"}]
    intent["interfaces"][1]["allowed_vlans"] = [100, 200]
    assert validate_intent(intent).provenance.intent_hash == \
        validate_intent(reordered).provenance.intent_hash
    # Resource collections and scalar set fields, raw canonicalizer level.
    assert intent_hash({"interfaces": [{"id": "a"}, {"id": "b"}],
                        "dns_servers": ["10.0.0.2", "10.0.0.1"]}) == \
        intent_hash({"interfaces": [{"id": "b"}, {"id": "a"}],
                     "dns_servers": ["10.0.0.1", "10.0.0.2", "10.0.0.1"]})


def test_ordered_sequence_reorder_different_hash(intent):
    intent["policies"] = [
        {"id": "first", "kind": "l3l4_filter", "default_action": "deny"},
        {"id": "second", "kind": "routing_policy", "default_action": "permit"},
    ]
    swapped = copy.deepcopy(intent)
    swapped["policies"] = list(reversed(swapped["policies"]))
    assert validate_intent(intent).provenance.intent_hash != \
        validate_intent(swapped).provenance.intent_hash

    # Reserved ordered fields (policy terms / ACL rules, later phases).
    for field_name in ("terms", "rules", "entries"):
        assert field_name in ORDERED_FIELDS
        assert intent_hash({field_name: [{"id": "a"}, {"id": "b"}]}) != \
            intent_hash({field_name: [{"id": "b"}, {"id": "a"}]})

    # Unregistered list fields default to ordered (safe default).
    assert intent_hash({"something_new": [1, 2]}) != \
        intent_hash({"something_new": [2, 1]})


def test_set_and_ordered_registries_disjoint():
    assert not (SET_FIELDS & ORDERED_FIELDS)
    assert "allowed_vlans" in SET_FIELDS and "vlans" in SET_FIELDS
    assert "policies" in ORDERED_FIELDS


# --- no clock / random / UUID ---------------------------------------------------

_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")


def test_canonical_form_has_no_generated_values(intent):
    result = validate_intent(intent)
    canonical = canonical_serialize(
        result.document.model_dump(mode="json", exclude_none=True)).decode()
    assert not _UUID_RE.search(canonical)
    assert not _TIMESTAMP_RE.search(canonical)
    for forbidden_key in ('"timestamp"', '"created_at"', '"uuid"', '"random"'):
        assert forbidden_key not in canonical

    # Hash is stable across time: nothing time-derived is mixed in.
    first = intent_hash(intent)
    time.sleep(0.05)
    assert intent_hash(intent) == first


def test_core_source_uses_no_clock_random_or_uuid():
    """Grep guard: compiler core must not import nondeterminism sources.

    If a future feature genuinely needs one (e.g. an apply-plan id), it
    must live outside the canonical/hash path and this test must be
    narrowed deliberately, with the reason recorded.

    Narrowed for M4: api.py (service layer, not compiler core) uses
    time.monotonic() only for rate limiting and access-log duration.
    It never feeds intent/artifact/hash output, so it is excluded by
    name; every compiler-core module remains guarded.
    """
    pattern = re.compile(
        r"^\s*(import|from)\s+(random|uuid|time|datetime)\b"
        r"|\b(datetime\.now|datetime\.utcnow|time\.time|uuid\.uuid|random\.)")
    offenders = []
    for path in sorted((ROOT / "src" / "intent_to_config").glob("*.py")):
        if path.name == "api.py":
            continue  # M4 service layer; see docstring
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1):
            if pattern.search(line):
                offenders.append(f"{path.name}:{lineno}: {line.strip()}")
    assert offenders == []
