"""JSON Schema breaking-vs-additive change classifier (Plan v2 section 9).

The intent schema is versioned: within a major version, changes must be
additive (every previously valid document stays valid, and no field
changes meaning). This module classifies a diff between two schema dicts
so CI can fail on a breaking change that was not accompanied by a major
version bump.

Breaking: removed property / $def, retyped property, property becoming
required (new or existing), removed enum value, changed ``const`` or
``$ref``, ``additionalProperties`` tightened to false.
Additive: new optional property / $def, property no longer required,
new enum value, ``additionalProperties`` loosened.
Anything not understood is reported as breaking when the subschema
changed at all — the gate fails closed, a human classifies it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SchemaChangeReport:
    breaking: list[str] = field(default_factory=list)
    additive: list[str] = field(default_factory=list)

    @property
    def is_breaking(self) -> bool:
        return bool(self.breaking)

    @property
    def verdict(self) -> str:
        return "breaking" if self.is_breaking else "additive"


# Keys whose change is classified explicitly below; a change in any other
# key (pattern, minimum, format, anyOf, ...) fails closed as breaking.
_HANDLED = {
    "properties", "required", "$defs", "definitions", "items", "enum",
    "const", "$ref", "type", "additionalProperties",
    # Cosmetic / non-semantic for document validity:
    "title", "description", "default", "examples", "$schema", "$id",
}


def _compare(old: Any, new: Any, path: str, report: SchemaChangeReport) -> None:
    if old == new:
        return
    if not isinstance(old, dict) or not isinstance(new, dict):
        report.breaking.append(f"{path}: subschema changed ({old!r} -> {new!r})")
        return

    if old.get("type") != new.get("type"):
        report.breaking.append(
            f"{path}: type changed {old.get('type')!r} -> {new.get('type')!r}")
    if old.get("const") != new.get("const") and ("const" in old or "const" in new):
        report.breaking.append(
            f"{path}: const changed {old.get('const')!r} -> {new.get('const')!r}")
    if old.get("$ref") != new.get("$ref") and ("$ref" in old or "$ref" in new):
        report.breaking.append(
            f"{path}: $ref changed {old.get('$ref')!r} -> {new.get('$ref')!r}")

    old_enum, new_enum = old.get("enum"), new.get("enum")
    if isinstance(old_enum, list) and isinstance(new_enum, list):
        for value in old_enum:
            if value not in new_enum:
                report.breaking.append(f"{path}: enum value removed {value!r}")
        for value in new_enum:
            if value not in old_enum:
                report.additive.append(f"{path}: enum value added {value!r}")
    elif old_enum != new_enum and (old_enum is not None or new_enum is not None):
        report.breaking.append(f"{path}: enum constraint changed")

    old_ap, new_ap = old.get("additionalProperties"), new.get("additionalProperties")
    if old_ap != new_ap:
        if new_ap is False:
            report.breaking.append(
                f"{path}: additionalProperties tightened to false")
        elif old_ap is False:
            report.additive.append(
                f"{path}: additionalProperties loosened from false")
        elif isinstance(old_ap, dict) and isinstance(new_ap, dict):
            _compare(old_ap, new_ap, f"{path}/additionalProperties", report)
        else:
            report.breaking.append(f"{path}: additionalProperties changed")

    old_props = old.get("properties") or {}
    new_props = new.get("properties") or {}
    old_required = set(old.get("required") or [])
    new_required = set(new.get("required") or [])
    for name in sorted(old_props):
        if name not in new_props:
            report.breaking.append(f"{path}/properties/{name}: property removed")
    for name in sorted(new_props):
        if name not in old_props:
            if name in new_required:
                report.breaking.append(
                    f"{path}/properties/{name}: new property is required")
            else:
                report.additive.append(
                    f"{path}/properties/{name}: optional property added")
    for name in sorted(old_props.keys() & new_props.keys()):
        _compare(old_props[name], new_props[name],
                 f"{path}/properties/{name}", report)
        if name in new_required and name not in old_required:
            report.breaking.append(
                f"{path}/properties/{name}: property became required")
        elif name in old_required and name not in new_required:
            report.additive.append(
                f"{path}/properties/{name}: property no longer required")

    for defs_key in ("$defs", "definitions"):
        old_defs = old.get(defs_key) or {}
        new_defs = new.get(defs_key) or {}
        for name in sorted(old_defs):
            if name not in new_defs:
                report.breaking.append(f"{path}/{defs_key}/{name}: definition removed")
        for name in sorted(new_defs):
            if name not in old_defs:
                report.additive.append(f"{path}/{defs_key}/{name}: definition added")
        for name in sorted(old_defs.keys() & new_defs.keys()):
            _compare(old_defs[name], new_defs[name],
                     f"{path}/{defs_key}/{name}", report)

    if "items" in old or "items" in new:
        _compare(old.get("items"), new.get("items"), f"{path}/items", report)

    for key in sorted((old.keys() | new.keys()) - _HANDLED):
        if old.get(key) != new.get(key):
            report.breaking.append(
                f"{path}: unclassified schema change in {key!r} "
                f"({old.get(key)!r} -> {new.get(key)!r}); "
                "classify manually before merging")


def classify_schema_change(old: dict, new: dict) -> SchemaChangeReport:
    """Classify old -> new. Empty breaking list means additive-only."""
    report = SchemaChangeReport()
    _compare(old, new, "", report)
    # Normalize root path prefix for readability.
    report.breaking = [m.lstrip("/") for m in report.breaking]
    report.additive = [m.lstrip("/") for m in report.additive]
    return report
