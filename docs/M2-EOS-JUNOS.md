# M2 — Arista EOS + Juniper Junos renderers (replication guide)

Status: built, golden-tested, **generated only — nothing device-verified**
(that is M5). No API yet (M4), no other vendors, no device push.

## What M2 adds, in plain words

Same intent in, three vendors out. You write the intent once (VLANs,
trunk, SVI, VRF, routes, LAG, STP/security). Only the target and the
vendor-native interface names change (`GigabitEthernet1/0/1` →
`Ethernet1` → `ge-0/0/1`). Each plugin produces its own artifact:

| | IOS-XE (M1) | EOS (M2) | Junos (M2) |
|---|---|---|---|
| Plugin | `cisco-iosxe` | `arista-eos` | `juniper-junos` |
| Artifact | `cli_text` | `cli_text` | `cli_set_lines` |
| Commit model | immediate | session (`configure session` + `commit`) | candidate (`commit confirmed`, rollback) |
| Atomicity | none | session | atomic |
| SVI | `interface Vlan100` | `interface Vlan100` | `irb.100` + `vlans users l3-interface irb.100` |
| LAG | `Port-channel1` + `channel-group` | `Port-Channel1` + `channel-group` | `ae1` + `ether-options 802.3ad ae1` |
| VRF | `vrf definition` + `vrf forwarding` | `vrf instance` + `vrf forwarding` | `routing-instances … instance-type vrf`, binding inside instance |

All apply/verification guidance is `unverified_until_m5`.

## Replicate it yourself

```bash
cd intent-to-config
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python examples/render_all.py   # same intent, 3 vendors
.venv/bin/python -m pytest -q             # full suite
.venv/bin/python scripts/regenerate_goldens.py --check
.venv/bin/python scripts/generate_capability_matrix.py --check
```

In code: `compile_intent(intent, plugin_name="arista-eos")` or
`"juniper-junos"`. The intent `target` must match the plugin
(`{vendor: arista, os_family: eos}` /
`{vendor: juniper, os_family: junos, persona: els}`); mismatch is a
loud error, never a silent re-render for the wrong vendor.

## Semantic equivalence (the M2 exit claim)

Golden text per vendor is not enough: three different texts could mean
three different things. `tests/test_m2_eos_junos.py` renders the same
canonical fixture to all three vendors and extracts **semantic facts**
from each payload — VLAN ids, trunk allowed set, access VLAN, SVI IPv4,
static default next-hop + VRF, VRF membership per interface, LAG
members, STP priority — and asserts they are equal across vendors and
equal to the intent. Three shared intents:
`basic-l2-l3`, `trunk-svi-vrf`, `shared-lag-stp-security`
(new in M2: LAG + STP + DHCP snooping + DAI + storm-control in the
subset all three vendors genuinely support).

## IR neutrality / SPI decision

No IR change was needed. EOS and Junos share one P1 lowering
(`plugins/_p1.py`) emitting the **same typed IR operation kinds** as
IOS-XE (`vrf.definition`, `vlan.create`, `interface.configure`, …)
with vendor-neutral params; only serializers differ. Consequences:

- `PLUGIN_SPI_VERSION` stays **1.0**. One additive, backward-compatible
  extension: a plugin may declare `artifact_type_value`
  (`cli_text` default, Junos `cli_set_lines`); `render.py` reads it via
  `getattr` with the old default, so IOS-XE behavior is unchanged.
- One coverage-accounting fix: `CoverageTracker.ignored()` now
  overrides a prior `rendered` mark, because a vendor hook can discover
  during lowering that a field has no equivalent on its platform
  (Junos `stp.priority_vlans`). No payload changes anywhere.
- **IOS-XE goldens were not re-baselined.** The six pre-M2 fixtures
  render byte-identical to their committed goldens
  (`test_iosxe_goldens_unchanged_by_m2` + `regenerate_goldens.py
  --check`). The only new IOS-XE golden is the new shared fixture.

## Honest partials (loud, never invented)

Declared in each plugin's capability declaration and enforced with
structured errors; the capability matrix
(`docs/capability-matrix.json`, now per-plugin) is generated from
golden evidence and capped at `generated` — a feature with no fixture
reports `unsupported` there.

- **Both:** CoPP unsupported (the IOS-XE `stp-security` fixture, which
  uses CoPP + DAI validate checks, has no EOS/Junos golden — those
  plugins refuse it); DAI `validate_checks` unsupported; policies
  unsupported (P2/P3); diff/rollback_plan unsupported (M3); remove is
  partial (VLAN/interface/LAG/VRF/static; system/STP/security globals
  refuse loudly).
- **EOS:** STP `pvst` unsupported (EOS modes mstp/rapid-pvst/rstp);
  storm-control per-type percent levels, shutdown via global
  `errdisable detect cause storm-control`, `trap` action unsupported;
  secret formats other than `plaintext_at_apply` unsupported.
- **Junos (ELS persona only; non-ELS refused):** rapid-pvst maps to
  single-instance RSTP — priority is bridge-wide (uniform priority
  over exactly the intent VLANs is realized clean; a divergent
  per-VLAN subset needs caller consent, see below); MSTP priority
  mapping not modeled (refused); storm-control is one combined
  profile (distinct per-type levels and `trap` refused); AAA
  `authorization_exec` and STP `portfast_default` /
  `bpdu_filter_default` have no equivalent (consent-gated, below);
  user privilege only 15 → `class super-user`; BPDU filter
  unsupported; DHCP snooping/DAI via
  ELS `forwarding-options dhcp-security` (+ `arp-inspection`, trusted
  group). Trunk allowed-VLAN **replace** semantics: Junos `set` is
  additive for list members, so replace emits an explicit
  `delete … vlan members` before the set lines (additive semantics
  emit no delete).

## Destructive semantics (same rules, every vendor)

- Field-partial scope + `replaced`/`deleted` on an interface is refused
  by the compiler before any plugin runs (ADR 0002) — tested per vendor.
- Whole-resource `replaced`: EOS `default interface …` first; Junos
  `delete interfaces …` first. Both warn that unmanaged config is wiped.
- Remove is owned-scope only, reverse dependency order, with
  whole-resource-delete + cascade warnings and a snapshot precondition.
  Physical vs logical is explicit: EOS logical interfaces are deleted
  (`no interface Vlan100`), physical ports are defaulted + shut down;
  Junos SVI is `delete interfaces irb unit 100`, a physical port is
  `delete interfaces ge-0/0/2 unit 0` + `set … disable` (the physical
  interface itself cannot be deleted). Remove is not rollback.
- LAG-member / management / declared-uplink resets emit danger
  findings requiring acknowledgement (vendor-neutral safety analysis).
- VRF binding is ordered before addressing (moving VRF removes IPs).
  IOS-XE/EOS reference external VRFs by name only, never create them.
  Junos **refuses** external VRF references
  (`external_vrf_precondition`): its binding/route lines live inside
  the routing instance and would create an empty
  `routing-instances` stanza for an instance the intent does not
  own. Define the VRF in intent instead — and an owned Junos VRF
  without `route_distinguisher` is refused
  (`missing_route_distinguisher`); no RD is invented. The shared
  `trunk-svi-vrf` fixture therefore owns `mgmt-vrf` (RD `65000:1`)
  on all three vendors.

## Ignored fields need consent when behavior changes (Qwen M2-exit P0-1)

Coverage still accounts every field as rendered / errored / ignored,
but an ignored field is now classified. **Behavior-affecting** ignores
(omitting the field changes device behavior) fail the compile by
default (`ignored_field_not_consented`). The caller may consent per
field: `compile_intent(..., allow_ignored_fields=["stp.priority_vlans"])`.
A consented ignore still emits a **danger** safety finding
(`intent_field_ignored`, `requires_acknowledgement=True`) and sets
machine-readable `intent_not_fully_realized=true` on the result, plan
and artifact. Naming a field that is not behavior-affecting-ignored
is an error (`allow_ignored_fields_unknown`, typo guard).

Classification audit of every ignore site:

| Field | Class | Why |
|---|---|---|
| Junos `stp.priority_vlans` (divergent subset) | behavior-affecting | bridge-wide priority would apply outside declared VLANs |
| Junos `stp.portfast_default`, `stp.bpdu_filter_default` | behavior-affecting | no Junos global equivalent rendered |
| Junos `system.aaa.authorization_exec` | behavior-affecting | no exec-authorization equivalent |
| `interfaces.*.role`, `interfaces.*.management` | metadata | safety-analysis input, no config line |
| IOS-XE `vlans.*.svi_interface_id` | linkage | the SVI interface renders itself |
| envelope (`intent_version`/`metadata`/`target`/`scope`), external references, unscoped resources in remove | declaration | consumed by compiler / honored as reference / owned-scope-only remove contract |

Uniform Junos STP priority (`priority_vlans` == exactly the intent
VLANs, no external VLANs) is realized bridge-wide and renders clean
with no consent. The `system-services` Junos golden is a consented
render (`scripts/regenerate_goldens.py: CONSENTED_IGNORES`).

Junos commit guidance is exact: contract
`confirm_timeout_seconds=300`, Junos `commit confirmed` takes
**minutes**, so guidance serializes `commit confirmed 5`
(seconds→minutes, ceil, min 1; `commit_confirmed_minutes`, pinned by
tests — never `commit confirmed 300`).

## Files

- `src/intent_to_config/plugins/_p1.py` — shared P1 IR lowering
- `src/intent_to_config/plugins/eos.py` / `junos.py` — serializers,
  capability declarations, commit/verification contracts
- `tests/test_m2_eos_junos.py` — equivalence + destructive regression
- `tests/golden/*.eos.txt` / `*.junos.txt` — 6 goldens per new vendor
- `examples/render_all.py` — same intent, three vendors
- `scripts/regenerate_goldens.py` — retarget table + `--check` for all
  vendors; `scripts/generate_capability_matrix.py` — per-plugin matrix

Next: M3 diff/baseline + remove/rollback contracts. M5 device
verification is what turns `generated` into `device_verified` — until
then, do not apply this output to a production device on trust.
