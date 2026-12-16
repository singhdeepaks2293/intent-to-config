# ADR 0001 — Structured builders, not Jinja2, for serializers

Status: accepted (M1, 2026-12-16). Recorded at Qwen M1-exit review (P1).

## Context

Plan v2 §1/§4 left the serializer technology open per plugin: Jinja2
templates (sandboxed, StrictUndefined, developer templates only) or
structured builder code, behind the typed platform IR. The IOS-XE
plugin (M1) had to choose. The IR already carries typed,
defaults-resolved, dependency-ordered operations; serialization is the
last, dumbest stage.

## Decision

Serializers are **pure structured builder functions**, one per IR
operation kind (`_BUILDERS` in `plugins/iosxe.py`), not Jinja2
templates.

## Rationale

- A builder is exactly as dumb as a template here — the IR did the
  thinking — while staying typed: params are checked by the type
  system and unit-testable without rendering a whole document.
- No template-injection surface at all. Jinja2 would need
  SandboxedEnvironment + StrictUndefined + a ban on request-supplied
  templates, and would still be a stringly-typed layer to audit.
- No extra dependency in an Apache-2.0 clean-room core.
- Golden tests byte-compare builder output; a builder change that
  alters output fails the same way a template change would.

## Consequences

- Text-heavy vendors may need more builder code than a template would
  take. That is accepted for CLI families with structured blocks.
- The IR contract does not change if a future vendor's serializer is
  mostly text shaping: Jinja2 (sandboxed, StrictUndefined, developer
  templates only, never request-supplied) may slot in behind the same
  SPI for that plugin, with its own ADR superseding this one for that
  plugin. Model-driven serializers (NETCONF-XML, gNMI-JSON, REST) are
  native builders by nature and unaffected.
- Business logic must never move into builders: ordering, defaults,
  semantics, and safety live in IR lowering. A builder that needs to
  make a decision is a sign the IR is missing a field.
