# M1 — IOS-XE renderer, plain language

Think of it like a translator who now speaks one language: Cisco IOS-XE.
You write intent once (what you want, no vendor words). The compiler checks
it, translates it into IOS-XE config lines, and hands you the lines plus
instructions: how to apply them, what to check first, what looks dangerous,
and how to verify. **It never touches a device.** Applying is the caller's
job (AWX/Relay/orchestrator).

Honest label: IOS-XE output is **generated** (golden-tested), **not
device-verified**. No device has accepted this config yet; that proof is M5.

## Try it yourself (2 minutes)

```bash
cd intent-to-config
.venv/bin/python examples/render_iosxe.py
```

You will see IOS-XE config for `tests/golden/basic-l2-l3.intent.yaml`, then
the apply-plan summary: commit model `immediate` (IOS-XE applies line by
line), atomicity `none` (a failure mid-way leaves a partial config — that
is the truth about IOS-XE, stated, not hidden), lock guidance
`configure terminal lock` (needs `configuration mode exclusive`
configured first — `configure exclusive` is IOS-XR, not IOS-XE),
warnings, safety findings, verify commands. Transport/apply and
verification commands in the apply plan are marked
`guidance_status: unverified_until_m5`: guidance, not proof, until a
device has accepted them.

Render your own intent in Python:

```python
from intent_to_config import compile_intent

result = compile_intent(open("my-intent.yaml").read())
print(result.payload)                       # IOS-XE CLI text
print(result.plan.artifacts[0].warnings)    # destructive-semantics warnings
print(result.coverage)                      # every field: rendered/ignored+why
```

Remove owned config (inverse render, **not rollback** — it deletes, it does
not restore previous values):

```python
from intent_to_config.artifact import Operation
result = compile_intent(open("my-intent.yaml").read(),
                        operation=Operation.REMOVE)
```

## Rules that bite on purpose

- **Every resource must be in managed scope.** Present-but-unscoped config
  is refused: rendering it would claim ownership you never declared.
- **Modes:** `merged` and `replaced` are safe on IOS-XE P1.
  `overridden`/`deleted` in render are refused loudly (overridden needs a
  baseline diff — M3; deleted belongs to remove). Nothing is downgraded
  quietly. `replaced` on an interface emits `default interface …` first —
  that wipes unmanaged config on that interface, and the warning says so.
- **Whole-interface reset needs whole-resource ownership**
  (`docs/adr/0002-default-interface-scope-rule.md`). If scope declares
  specific fields for an interface (`fields: [...]`, or specific fields
  in `field_semantics`), `replaced`/`deleted` on it is refused with a
  structured error — resetting the whole interface would destroy config
  outside the declared scope. Declare whole-resource ownership (omit
  both, or list every configurable field) to allow the reset. Even then,
  resetting a LAG member (channel-group strip, bundle flap), a parent
  with subinterfaces (reset does not remove subinterfaces; stale units
  remain), or a management / `role: uplink` interface emits a danger
  finding requiring acknowledgement. `role`
  (`management`/`uplink`/`access`) is declared, never inferred.
- **Trunk allowed-VLANs replace the whole list** on IOS-XE. Declare
  `field_semantics: {allowed_vlans: replace}` to make it explicit, or
  `additive` to get the `allowed vlan add …` form. `delete-absent` is
  refused until diff exists (M3).
- **VRF binding flushes interface IPs**, so `vrf forwarding …` is always
  emitted before IP addresses, with a warning.
- **External references are referenced, never created.** A VRF declared
  external gets `vrf forwarding <name>` and no `vrf definition`.
- **Secrets are placeholders**: `{{secret-ref:vault://…}}`. The compiler
  never sees or resolves a real secret; the executor substitutes at apply.
- **Unsupported = loud error.** Policies (P2/P3), vendor extensions, CoPP
  without a policy-map name, contradictory fields (trunk + access_vlan),
  missing native interface names — all fail with a structured error naming
  the field. Nothing is silently dropped: the coverage record accounts for
  every explicitly-set intent field as rendered, errored, or
  ignored-with-reason, and compilation fails if any field is unaccounted.

## What renders (P1)

System (hostname, domain, DNS, NTP, syslog, SNMP community by secret-ref,
local users, AAA skeleton with local fallback), interfaces (access/trunk/
routed, description, MTU with explicit l2-frame vs ip-mtu kind, shutdown,
IPv4/IPv6, subinterface dot1Q), VLANs + SVIs, LAG/LACP channel-groups,
VRF definitions + forwarding, static routes (v4/v6, VRF, distance), and
the L2 security bundle that must exist before trunk rendering is declared
generated: STP (mode, priority per VLAN, portfast/root-guard/BPDU
guard/filter, globals + per-interface), DHCP snooping (global + VLANs +
trusted interfaces), Dynamic ARP Inspection (VLANs + trust + validate
checks), storm-control (per-interface levels + action), CoPP skeleton
(attach an externally-defined policy-map; authoring one is not modeled —
declared `partial`).

Ordering is dependency order, deterministic, byte-identical for the same
intent: VRF → VLAN → L2-security globals → port-channel → interfaces →
SVIs → routing globals → static routes → system/services. Remove runs in
exact reverse. Remove is implemented for VLANs, SVIs/interfaces, LAGs,
VRFs, static routes; remove for system/STP/security globals is a loud
unsupported error (declared `partial`), not an approximation.
Diff and rollback_plan are M3 and fail loudly today.

## Golden fixtures + capability matrix

`tests/golden/*.intent.yaml` → exact expected IOS-XE text in
`*.iosxe.txt`, byte-compared in tests. After an intentional renderer
change:

```bash
.venv/bin/python scripts/regenerate_goldens.py          # rewrite goldens
.venv/bin/python scripts/regenerate_goldens.py --check  # drift check (CI)
git diff tests/golden/                                  # review like code
```

`docs/capability-matrix.json` is **generated from that evidence**, never
hand-written: a feature with no golden fixture reports `unsupported`
there even if the plugin declares more, and nothing exceeds `generated`
without device evidence.

```bash
.venv/bin/python scripts/generate_capability_matrix.py [--check]
```

## Why pure builders, not Jinja2

The IR already carries typed, defaults-resolved operations; a small
builder function per operation kind is exactly as dumb as a template
while staying typed and unit-testable, with no template-injection surface
and no extra dependency. If a future vendor's serializer is mostly text
shaping, Jinja2 (sandboxed, StrictUndefined, developer templates only)
can slot in behind the same IR contract. Full reasoning:
`docs/adr/0001-structured-builders-no-jinja.md`.

## Not built yet

EOS + Junos (M2), diff/rollback_plan with baselines (M3), FastAPI service
(M4), device verification (M5), routing/firewall policy depth (P2/P3),
OpenConfig alignment (roadmap). Nothing is device-verified.
