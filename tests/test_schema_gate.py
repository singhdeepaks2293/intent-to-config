"""M0-exit P0-2: JSON Schema CI diff gate.

1. The committed golden schema must exactly match regeneration from the
   Pydantic model — any model change without regenerating fails here.
2. Breaking-vs-additive classification: within intent major version 1,
   only additive changes may land; breaking changes require a new major
   version (and a new schemas/intent-<major>.0.schema.json).
"""

import copy
import json
from pathlib import Path

from intent_to_config import classify_schema_change, export_intent_schema

ROOT = Path(__file__).parent.parent
COMMITTED_SCHEMA = ROOT / "schemas" / "intent-1.0.schema.json"
REGENERATE_HINT = (
    "committed schema drifted from the Pydantic model; regenerate with:\n"
    "  .venv/bin/python -c \"from intent_to_config import "
    "export_intent_schema; "
    "export_intent_schema('schemas/intent-1.0.schema.json')\"\n"
    "then classify the diff with classify_schema_change(): a breaking "
    "change needs a new intent major version, not a silent snapshot update."
)


def test_committed_schema_matches_regeneration_exactly(tmp_path):
    regenerated = tmp_path / "intent-1.0.schema.json"
    export_intent_schema(str(regenerated))
    assert regenerated.read_bytes() == COMMITTED_SCHEMA.read_bytes(), \
        REGENERATE_HINT


def _schema(properties, required=(), defs=None):
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "IntentDocument",
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "required": list(required),
    }
    if defs is not None:
        schema["$defs"] = defs
    return schema


BASE = _schema(
    {
        "intent_version": {"const": "1.0", "type": "string"},
        "hostname": {"type": "string"},
        "vlan_id": {"type": "integer", "minimum": 1, "maximum": 4094},
        "mode": {"enum": ["access", "trunk"], "type": "string"},
    },
    required=["intent_version"],
)


def test_identical_schema_is_additive_noop():
    report = classify_schema_change(BASE, copy.deepcopy(BASE))
    assert not report.is_breaking
    assert report.breaking == [] and report.additive == []
    assert report.verdict == "additive"


def test_additive_optional_field_passes():
    new = copy.deepcopy(BASE)
    new["properties"]["description"] = {"type": "string"}
    report = classify_schema_change(BASE, new)
    assert not report.is_breaking
    assert any("description" in m for m in report.additive)


def test_removed_field_is_breaking():
    new = copy.deepcopy(BASE)
    del new["properties"]["hostname"]
    report = classify_schema_change(BASE, new)
    assert report.is_breaking
    assert any("hostname" in m and "removed" in m for m in report.breaking)


def test_retyped_field_is_breaking():
    new = copy.deepcopy(BASE)
    new["properties"]["vlan_id"] = {"type": "string"}
    report = classify_schema_change(BASE, new)
    assert report.is_breaking
    assert any("vlan_id" in m and "type changed" in m
               for m in report.breaking)


def test_newly_required_existing_field_is_breaking():
    new = copy.deepcopy(BASE)
    new["required"] = ["intent_version", "hostname"]
    report = classify_schema_change(BASE, new)
    assert report.is_breaking
    assert any("hostname" in m and "became required" in m
               for m in report.breaking)


def test_new_required_field_is_breaking():
    new = copy.deepcopy(BASE)
    new["properties"]["tenant"] = {"type": "string"}
    new["required"] = ["intent_version", "tenant"]
    report = classify_schema_change(BASE, new)
    assert report.is_breaking
    assert any("tenant" in m for m in report.breaking)


def test_no_longer_required_is_additive():
    old = copy.deepcopy(BASE)
    old["required"] = ["intent_version", "hostname"]
    report = classify_schema_change(old, BASE)
    assert not report.is_breaking


def test_enum_value_removed_breaking_added_additive():
    removed = copy.deepcopy(BASE)
    removed["properties"]["mode"]["enum"] = ["access"]
    assert classify_schema_change(BASE, removed).is_breaking

    added = copy.deepcopy(BASE)
    added["properties"]["mode"]["enum"] = ["access", "trunk", "routed"]
    assert not classify_schema_change(BASE, added).is_breaking


def test_nested_def_changes_classified():
    old = _schema(
        {"interface": {"$ref": "#/$defs/Interface"}},
        defs={"Interface": _schema({"id": {"type": "string"}},
                                   required=["id"])})
    additive = copy.deepcopy(old)
    additive["$defs"]["Interface"]["properties"]["description"] = \
        {"type": "string"}
    assert not classify_schema_change(old, additive).is_breaking

    breaking = copy.deepcopy(old)
    del breaking["$defs"]["Interface"]["properties"]["id"]
    report = classify_schema_change(old, breaking)
    assert report.is_breaking
    assert any("$defs/Interface" in m for m in report.breaking)

    removed_def = copy.deepcopy(old)
    del removed_def["$defs"]["Interface"]
    assert classify_schema_change(old, removed_def).is_breaking


def test_unclassified_constraint_change_fails_closed():
    new = copy.deepcopy(BASE)
    new["properties"]["vlan_id"]["maximum"] = 100  # tightened range
    report = classify_schema_change(BASE, new)
    assert report.is_breaking
    assert any("maximum" in m for m in report.breaking)


def test_real_committed_schema_against_itself_and_mutations():
    committed = json.loads(COMMITTED_SCHEMA.read_text(encoding="utf-8"))
    assert not classify_schema_change(committed, copy.deepcopy(committed)) \
        .is_breaking

    # Simulate a model change: drop a real top-level field.
    mutated = copy.deepcopy(committed)
    removed = sorted(mutated["properties"])[0]
    del mutated["properties"][removed]
    report = classify_schema_change(committed, mutated)
    assert report.is_breaking
    assert any(removed in m for m in report.breaking)

    # Simulate an additive model change: new optional top-level field.
    mutated = copy.deepcopy(committed)
    mutated["properties"]["future_optional_field"] = {"type": "string"}
    assert not classify_schema_change(committed, mutated).is_breaking
