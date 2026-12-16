# ADR 0002 — Whole-interface reset requires whole-resource ownership

Status: accepted (M1 exit, 2026-12-16). Fixes Qwen M1-exit P0-1.

## Context

On IOS-XE, `replaced` mode on an interface renders
`default interface <name>` first, then the intent's configuration.
`default interface` resets the **whole** interface: description,
storm-control, channel-group, addressing, everything — including
configuration the intent never declared. Remove (`deleted`) of a
physical interface does the same reset.

Managed scope can declare ownership of specific fields only
(`scope.resources[].fields`, or specific fields named in
`field_semantics`). Emitting a whole-interface reset for a
field-partial scope destroys configuration outside the declared
scope — exactly the silent-destruction failure Plan v2 §2 exists to
prevent. A warning is not enough: the artifact would still do it.

## Decision

1. **Field-partial scope + destructive mode on an interface is
   refused** with a structured error
   (`replaced_field_partial_scope` / `deleted_field_partial_scope`),
   before any artifact exists. The mode is never silently downgraded
   to `merged`.
2. Field-partial means: `fields` names a subset of the interface's
   configurable fields, **or** `field_semantics` names specific
   fields without an explicit whole-resource declaration. Naming
   specific fields is treated as declaring specific-field scope —
   fail closed, because the alternative reading (whole resource,
   semantics as a footnote) is the unsafe one.
3. Whole-resource ownership is declared by omitting
   `fields`/`field_semantics`, or by listing every configurable
   field in `fields`. Only then may `replaced` emit
   `default interface …`, with the existing wipe warning.
4. Scope field names are validated against the resource model
   (`scope_unknown_field`); a typo cannot silently widen or narrow
   ownership.
5. Even with whole-resource ownership, resets with known blast
   radius emit **danger findings requiring acknowledgement**:
   - LAG member reset — strips `channel-group`, bundle flaps
     (`lag_member_interface_reset`);
   - parent with subinterfaces — reset does **not** remove
     subinterfaces; stale units not in intent remain
     (`interface_reset_has_subinterfaces`). We declare, not refuse:
     declared subinterfaces re-render, and only a baseline (M3 diff)
     can prove what stale units exist;
   - management interface replaced (`management_interface_replaced`)
     and declared `role: uplink` interface replaced/deleted
     (`uplink_interface_replaced` / `uplink_interface_deleted`) —
     the operator's own path can drop mid-apply. Role is declared
     via the additive `interfaces[].role` field
     (`management`/`uplink`/`access`), never inferred from
     descriptions or names; undeclared means unknown, and the
     existing `management_path_unknown` UNKNOWN finding stands.

## Consequences

- `replaced` + `field_semantics: {allowed_vlans: replace}` on a
  trunk — previously rendered — is now refused. Fix: drop the
  semantics (replace is the platform default), use `merged`, or
  declare whole-resource `fields`. Loud, with a fix hint.
- Schema change is additive only (`fields`, `role` optional),
  verified with the schema gate; intent version stays 1.0.
- Other vendors' plugins must apply the same rule to any
  whole-resource reset they emit; the check lives in compiler
  semantic validation, not in the IOS-XE plugin, so it cannot be
  forgotten per-vendor.
