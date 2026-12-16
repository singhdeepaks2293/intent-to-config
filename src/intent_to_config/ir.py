"""Typed platform IR + field-coverage accounting (Plan v2 section 1, stage 05).

Canonical intent is lowered to typed operations: each operation names a
platform-level action (``interface.configure``, ``vlan.create`` ...), the
resource it owns, its dependency-order group, and the intent field paths it
consumes. Defaults are resolved during lowering, so the serializer is a
dumb, deterministic mapping from operations to artifact payload — it makes
no semantic decisions of its own.

Coverage invariant: every explicitly-set intent field must be recorded as
rendered, errored, or ignored-with-reason before a result is returned.
Anything else is silent semantic loss and fails the compile loudly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from .capability import Disposition, FieldCoverageEntry
from .errors import IntentValidationError, ValidationIssue
from .intent import IntentDocument


class OrderGroup(IntEnum):
    """Dependency order for rendering (lower applies first).

    VRF definitions must exist before interfaces bind to them; VLANs before
    trunks/SVIs reference them; the L2 security bundle globals before the
    interfaces that trust them; port-channels before members join; SVIs
    after their VLANs; routes after the interfaces/VRFs they egress;
    system/services last so AAA/SNMP changes cannot cut the session that
    is applying the rest. Remove runs the same groups in reverse.
    """

    VRF = 10
    VLAN = 20
    L2_SECURITY_GLOBAL = 30
    LAG = 40
    INTERFACE = 50
    SVI = 60
    ROUTING_GLOBAL = 65
    STATIC_ROUTE = 70
    SYSTEM = 80


@dataclass(frozen=True)
class Operation:
    kind: str                      # e.g. "interface.configure"
    resource_id: str               # owned resource, e.g. "interfaces.eth1"
    domain: str                    # e.g. "interfaces"
    order_group: OrderGroup
    params: dict[str, Any] = field(default_factory=dict)
    field_paths: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass
class IrProgram:
    operations: list[Operation] = field(default_factory=list)

    def add(self, op: Operation) -> None:
        self.operations.append(op)

    def ordered(self, reverse: bool = False) -> list[Operation]:
        """Deterministic order: group, then resource id, then kind.

        Remove reverses the whole sequence so dependents are torn down
        before the things they depend on.
        """
        ops = sorted(self.operations,
                     key=lambda o: (o.order_group, o.resource_id, o.kind))
        return list(reversed(ops)) if reverse else ops


class CoverageTracker:
    """Records the disposition of every explicitly-set intent field."""

    def __init__(self, expected: list[str]) -> None:
        self._expected = list(expected)
        self._entries: dict[str, FieldCoverageEntry] = {}

    def rendered(self, *paths: str) -> None:
        for path in paths:
            self._entries[path] = FieldCoverageEntry(
                field_path=path, disposition=Disposition.RENDERED)

    def ignored(self, path: str, reason: str,
                behavior_affecting: bool = False) -> None:
        # Overrides a prior rendered mark: a vendor hook may discover
        # during lowering that a field has no equivalent on its
        # platform (M2 Junos STP priority_vlans); the honest final
        # disposition is ignored-with-reason, not rendered.
        # behavior_affecting=True means omitting the field changes
        # device behavior; render.py then requires explicit caller
        # consent (allow_ignored_fields) or fails the compile.
        self._entries[path] = FieldCoverageEntry(
            field_path=path, disposition=Disposition.IGNORED,
            reason=reason, behavior_affecting=behavior_affecting)

    def errored(self, path: str, reason: str) -> None:
        self._entries[path] = FieldCoverageEntry(
            field_path=path, disposition=Disposition.ERRORED, reason=reason)

    def entries(self) -> list[FieldCoverageEntry]:
        return [self._entries[p] for p in sorted(self._entries)]

    def finalize(self) -> list[FieldCoverageEntry]:
        missing = [p for p in self._expected if p not in self._entries]
        if missing:
            raise IntentValidationError([
                ValidationIssue(
                    code="field_not_covered", path=f"/{p.replace('.', '/')}",
                    message=f"intent field {p} was neither rendered, "
                            "errored, nor explicitly ignored",
                    fix_hint="render it, error on it, or record an "
                             "ignore reason")
                for p in missing])
        return self.entries()


def _set_fields(model: Any, prefix: str, paths: list[str],
                keyed: dict[str, str] | None = None) -> None:
    """Append explicitly-set leaf field paths under ``prefix``.

    Nested models recurse; lists of models keyed by ``keyed[field]``
    (e.g. users by name) recurse per element; scalar lists are one field.
    """
    keyed = keyed or {}
    for name in sorted(model.model_fields_set):
        value = getattr(model, name)
        path = f"{prefix}.{name}" if prefix else name
        if hasattr(value, "model_fields_set"):
            _set_fields(value, path, paths)
        elif isinstance(value, list) and value and hasattr(
                value[0], "model_fields_set"):
            key_attr = keyed.get(name, "id")
            for item in value:
                _set_fields(item, f"{path}.{getattr(item, key_attr)}", paths)
        else:
            paths.append(path)


def expected_field_paths(doc: IntentDocument) -> list[str]:
    """Every explicitly-set intent field, resource-keyed and stable.

    Resource collections are keyed by resource identity
    (``interfaces.eth1.mode``, ``vlans.100.name``), not list index, so
    paths survive reordering and match managed-scope resource ids.
    """
    paths: list[str] = []
    for name in sorted(doc.model_fields_set):
        value = getattr(doc, name)
        if name in ("intent_version", "metadata", "target", "scope"):
            paths.append(name)  # envelope fields, dispositioned as a whole
        elif name in ("interfaces", "vlans", "lags", "vrfs", "static_routes",
                    "policies"):
            for item in value:
                _set_fields(item, f"{name}.{item.id}", paths)
        elif name == "system" and value is not None:
            _set_fields(value, "system", paths, keyed={"users": "name"})
        elif hasattr(value, "model_fields_set"):
            _set_fields(value, name, paths)
        elif name == "external_references":
            for ref in value:
                _set_fields(ref, f"external_references.{ref.kind}.{ref.id}",
                            paths)
        elif name == "extensions":
            for key in sorted(value):
                paths.append(f"extensions.{key}")
        else:
            paths.append(name)
    return sorted(set(paths))
