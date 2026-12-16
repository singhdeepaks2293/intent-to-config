# M0 Contracts — plain language

Think of this project as a translator with a safety inspector.

- **Intent** is what you want, written once, with no vendor words in it.
  "Interface uplink1 is a trunk carrying VLANs 100 and 200."
- A **renderer** (built later, one per vendor) translates intent into that
  vendor's config language.
- The **artifact + apply plan** is the translated config plus instructions:
  how to commit it, what to check first, how to verify it worked, and what
  looks dangerous.

M0 builds only the shared language and the safety rules. No translator yet.

## The contracts

### 1. Intent document (`intent.py`)
One JSON/YAML document: `intent_version`, `metadata`, `target` (vendor, OS,
version range, platform, persona), `scope`, and the P1 domains — system,
interfaces, VLANs, LAGs, IP addressing, static routes, VRFs — plus a
skeleton for the four policy kinds (L3/L4 filter, security policy, NAT
policy, routing policy; they are deliberately separate, a firewall policy
is not an ACL).

Rules that bite on purpose:
- **Unknown fields are rejected.** A typo must fail loudly, not be ignored.
- **Secrets are references only** (`vault://...` plus the format the device
  needs). Writing an actual password anywhere is rejected by a detector.
- **Interface identity** is a stable id plus optional vendor-native name;
  MTU must say whether it means whole-frame or IP MTU — they differ.

### 2. Ownership + reconciliation (`intent.py`, Plan v2 §2)
Config lines are not always "additive": setting a trunk's allowed VLANs
*replaces* the list; binding an interface to a VRF can *delete its IP*.
So every intent declares what it **owns** (managed scope), **how** each
owned thing reconciles (`merged` / `replaced` / `overridden` / `deleted`,
plus per-field semantics like `allowed_vlans: replace`), and what is
**external** (exists on the device, referenced but not owned). A renderer
that cannot do a mode safely must refuse — never quietly do a weaker mode.

### 3. Capability (`capability.py`)
Per target profile and feature: `unsupported` / `partial` / `generated` /
`device_verified`. Rendering successfully is only "generated"; claiming
"device-verified" needs device test evidence. Unsupported = loud error.
Field-coverage invariant: every intent field ends up rendered, errored, or
explicitly ignored with a reason — nothing silently dropped.

### 4. Artifact + apply plan (`artifact.py`)
Output is a typed artifact (`cli_text`, `cli_set_lines`, `netconf_xml`,
`gnmi_json`, `rest_payload`) — not every vendor speaks CLI text. It carries
a commit contract (candidate/session/immediate, atomicity, confirm timeout
and who confirms, abort behaviour), preconditions (including
`base_config_hash`: "only apply if the device still looks like this"),
provenance (intent hash + versions), and verification (show commands plus
machine-checkable post-conditions). Operations are distinct: `render`,
`remove`, `diff`, `rollback_plan` — deleting config is **not** rollback;
rollback needs a snapshot and platform support.

### 5. Safety findings (`safety.py`)
The inspector flags: VRF-bind IP flush, trunk list replacement, VLAN/VRF
delete cascades, disabling/deleting the management interface, deleting the
default route. If no management interface is marked, self-lockout safety
is reported **UNKNOWN** — never assumed safe. Dangerous findings carry
`requires_acknowledgement`; blocking is the executor's/owner's call.

### 6. Plugin SPI (`spi.py`)
Renderers implement a versioned protocol and are registered from a trusted
allowlist in code — no uploads, no dynamic install, and in-process plugins
are not claimed to be sandboxed. SPI major-version mismatch is rejected
at registration.

### 7. Compiler skeleton (`compiler.py`, `canonical.py`)
Stages 01–04: bounded safe-YAML/JSON parse → plaintext-secret scan →
schema validation → semantic validation (duplicate ids, undefined
references, overlapping prefixes, scope sanity) → capability resolution.
Errors are structured: stable code + JSON Pointer path + message + fix
hint. Canonical serialization (sorted keys, set-fields sorted) gives a
deterministic SHA-256 intent hash, stable under key reordering.

### 8. Determinism evidence + schema CI gate (M0-exit P0)

**Determinism** (`canonical.py`, `tests/test_determinism.py`): the intent
hash depends only on the intent — proven by re-hashing in subprocesses
under `PYTHONHASHSEED` 0/1/42 × `TZ` UTC/Asia-Kolkata/America-New_York ×
locale C/en_US.UTF-8 (18 combinations, identical hash every time).
Set-vs-ordered is an explicit registry: set fields (`allowed_vlans`,
`vlans`, `interfaces`, `dns_servers`, …) ignore order and duplicates;
ordered sequences (`policies`, and reserved `terms`/`rules`/`entries`
for policy terms / ACL rules) keep order, so reordering them changes
the hash. Unregistered list fields default to ordered. No
clock/random/UUID values enter the canonical form — a grep guard test
fails if the core imports `random`/`uuid`/`time`/`datetime`.

**Schema gate** (`schema_gate.py`, `tests/test_schema_gate.py`): the
committed `schemas/intent-1.0.schema.json` must byte-match regeneration
from the Pydantic model, or CI fails with the regenerate command.
`classify_schema_change(old, new)` labels a schema diff additive or
breaking (removed/retyped/newly-required field, removed enum value,
tightened constraints = breaking; new optional field = additive;
unclassified changes fail closed as breaking). Within intent major
version 1 only additive changes may land; breaking needs a new major
version and a new golden schema file.

## Replicate it yourself

```bash
cd intent-to-config
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -q
.venv/bin/python - <<'PY'
from intent_to_config import validate_intent
r = validate_intent(open("examples/example-intent.yaml").read())
print("ok:", r.ok)
print("hash:", r.provenance.intent_hash)
for f in r.safety_findings:
    print(f.severity.value, f.code, "-", f.message)
PY
```

## M0 exit checklist

- [x] Intent schema strict, versioned, JSON Schema snapshot exported
- [x] Ownership/reconciliation/external-reference contract + destructive tests
- [x] Typed artifact/apply-plan/commit/precondition/provenance contracts
- [x] Capability contract + support states + field-coverage invariant
- [x] Plugin SPI versioned + allowlist registry
- [x] Safety analysis incl. UNKNOWN state
- [x] Plaintext-secret rejection
- [x] Deterministic canonical hash
- [x] Determinism evidence: hash identical across PYTHONHASHSEED/TZ/locale
      subprocesses; set-vs-ordered both directions; no clock/random/UUID
- [x] JSON Schema CI gate: committed schema byte-matches regeneration;
      breaking-vs-additive classifier tested
- [x] Tests pass (62); example intent validates
- [ ] **M0 exit review by reviewers — M1 (IOS-XE renderer) is gated on this**

## NOT built yet

Vendor renderers (M1 IOS-XE, M2 EOS+Junos), diff/remove/rollback
implementation (M3), FastAPI service (M4), device verification (M5),
routing/firewall policy depth (P2/P3), OpenConfig alignment (P1 roadmap).
Nothing in M0 is device-verified.
