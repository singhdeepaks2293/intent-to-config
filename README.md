# intent-to-config

Vendor-neutral **intent → running-config compiler** for network devices:
a Python library plus a stateless FastAPI service over the same
core. You describe what you want once; per-vendor renderer plugins produce
typed configuration artifacts (CLI text, set-lines, NETCONF-XML, gNMI-JSON,
REST payloads) with an apply plan, safety findings, and verification
contract. The caller executes; this project never pushes to devices, holds
credentials, or orchestrates.

Plan: Plan v2, agreed 3/3 (Muse + Qwen4-Max + ChatGPT), 2026-12-16.

## Status: M4 — library + stateless API service (generated, not device-verified)

M0 contracts (schema, ownership/reconciliation, typed artifact, capability,
SPI, safety, determinism + schema CI gates), the M1 compiler core, M2
EOS + Junos plugins with cross-vendor semantic-equivalence tests, M3
baseline diff + extended remove + rollback-plan contracts, and the M4
FastAPI service (`intent_to_config.api`, extra `[api]`) over the same core:

- Typed platform IR with dependency ordering (VRF → VLAN → L2-security
  globals → LAG → interfaces → SVIs → routes → system) and a field-coverage
  invariant: every intent field is rendered, errored, or ignored-with-reason.
  A behavior-affecting ignore (e.g. divergent Junos per-VLAN STP priority,
  AAA `authorization_exec`) fails by default; explicit per-field caller
  consent (`allow_ignored_fields=[...]`) renders it with a danger finding
  and `intent_not_fully_realized=true` on result/plan/artifact.
- Cisco IOS-XE, Arista EOS and Juniper Junos (ELS) plugins (allowlisted,
  SPI-registered; same typed IR, per-vendor serializers — EOS CLI text
  with config-session commit, Junos set-lines with candidate commit):
  P1 domains — system
  (incl. AAA skeleton, SNMP/users by secret-reference placeholder),
  interfaces L2/L3, VLAN+SVI, LAG/LACP, IPv4/IPv6, static routes, VRF —
  plus the L2 security bundle: STP, DHCP snooping, Dynamic ARP Inspection,
  storm-control (CoPP skeleton IOS-XE only, partial; EOS/Junos refuse it
  loudly). Pure structured builders, no Jinja2 (justified in
  `docs/M1-IOSXE.md`). Semantic equivalence is tested, not assumed: the
  same intent rendered to all three vendors must extract to identical
  semantic facts (VLANs, trunk set, SVI address, routes, VRF/LAG
  membership, STP priority).
- Ownership enforced: unscoped resources refused; `merged`/`replaced`
  safe, `overridden`/`deleted` refused in render; whole-interface reset
  (`default interface`) refused under field-partial scope (ADR 0002),
  danger findings for LAG-member/subinterface/management/uplink resets;
  external VRFs referenced, never created on IOS-XE/EOS and refused on
  Junos (binding would create an empty routing-instance; owned Junos VRF
  requires an explicit route-distinguisher). Junos commit guidance
  serializes the 300s confirm timeout as `commit confirmed 5` (minutes).
  Remove (owned scope, reverse order, cascade
  warnings) for VLAN/interface/LAG/VRF/static plus system/STP/DHCP-
  snooping/ARP-inspection globals (CoPP IOS-XE); physical ports are
  defaulted+shutdown, never "deleted"; LAG aggregate distinct from
  members. M3 diff: caller-supplied baseline (IOS-XE/EOS CLI, Junos
  set-lines; curly hierarchy = UNKNOWN), unknown/incomplete baseline
  is never treated as empty, conservative normalization, secret lines
  redacted + non-diffable, managed-scope-only merge/removal,
  base_config_hash precondition for the executor to recheck (SHA-256
  over the unredacted normalized baseline, `baseline-hash/1`, sensitive
  — secret rotation changes it; valid-but-unrecognized baselines such
  as QoS/MPLS/BGP-only captures are UNKNOWN with zero merge, never
  greenfield), idempotent
  empty diff on every golden fixture. Rollback plan keeps generated
  inverse (not rollback), baseline restoration (only with baseline)
  and platform-native guidance (unverified_until_m5) distinct.
- Golden fixtures byte-compared in tests; capability matrix generated
  from that evidence (`docs/capability-matrix.json`), capped at
  `generated`. **300 tests** (`.venv/bin/python -m pytest -q`).
- API service: `/v1` validate/render/diff/remove/rollback_plan, vendors/
  capabilities/schemas/version, healthz/readyz, OpenAPI; parity-tested
  against the library for all three vendors. Stateless, no persistence;
  API-key auth (auth-disabled only on loopback default, loud warning;
  non-loopback without keys refuses to start), 413 body/baseline limits,
  per-process rate limit (429), RFC 9457 errors, access log carries only
  endpoint/status/duration/intent_hash — never baseline, secrets or
  baseline hash. Docker + compose single-line up (key required, host
  loopback publish, TLS at your proxy). See `docs/M4-API.md`.

**Not built yet:** device verification (M5).
Diff/remove/rollback support is `partial` (generated subset, three
vendors; outside-subset baseline sections are listed UNKNOWN/partial,
never guessed). **Nothing is device-verified** — a successful
render means golden-tested output, not that a device accepts it.

## Example: which vendor, trunk vs SVI

`target` says which vendor renders the intent; only `target` and each
interface's `native_name` spelling change per vendor (logical ids stay):

```yaml
target: {vendor: cisco, os_family: ios-xe, persona: switch}  # arista/eos, juniper/junos+els
interfaces:
  - id: uplink1            # trunk: physical port, carries VLANs, no IP
    native_name: GigabitEthernet1/0/1   # EOS Ethernet1, Junos ge-0/0/1
    type: physical
    mode: trunk
    allowed_vlans: [100]
  - id: svi100             # SVI: routed gateway inside vlan 100
    native_name: Vlan100   # EOS Vlan100, Junos irb.100
    type: svi
    mode: routed
    ipv4_addresses: ["10.0.100.1/24"]
vlans:
  - {id: 100, name: users, svi_interface_id: svi100}  # SVI binding
```

Trunk *allows* VLANs through; SVI *routes* one VLAN. Mixing fields
(`allowed_vlans` on an SVI, IP on a trunk, `access_vlan` on a trunk)
is a loud validation error, never silently dropped. Runnable copies:
`examples/intent-iosxe.yaml`, `examples/intent-eos.yaml`,
`examples/intent-junos.yaml`.

## Quick start (local dev)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[api,dev]"
INTENT_API_KEYS=dev-key .venv/bin/intent-to-config-api  # 127.0.0.1:8000
.venv/bin/python -m pytest -q
.venv/bin/python examples/render_all.py   # same intent, 3 vendors (no device push)
.venv/bin/python examples/diff_example.py # M3 diff + rollback vs a baseline
```

```python
from intent_to_config import compile_intent

result = compile_intent(open("tests/golden/basic-l2-l3.intent.yaml").read())
print(result.payload)                            # IOS-XE CLI text
print(result.plan.artifacts[0].warnings)         # destructive-semantics warnings
print(result.plan.provenance.renderer_version)   # pin this in production
```

## Docs

- `docs/M4-API.md` — API service guide: run, curl, auth, limits, TLS,
  `base_config_hash` return semantics
- `docs/M4-DOCKER-VERIFY.md` — build/run/parity smoke on a Docker host
  (image built+run verified 2026-12-16 on Docker host: healthy, parity smoke, non-root, read-only root; host port override used where 8000 was busy)
- `docs/M3-DIFF.md` — diff/baseline/remove/rollback guide, unknown≠empty rules
- `docs/BASELINE-HASH.md` — `baseline-hash/1` contract: exact normalization,
  sensitivity classification (never log the hash), executor check
- `docs/M2-EOS-JUNOS.md` — EOS + Junos guide, equivalence, honest partials
- `docs/M1-IOSXE.md` — IOS-XE renderer guide: replicate it yourself
- `docs/M0-CONTRACTS.md` — the contracts in plain language + M0 exit checklist
- `docs/adr/0001-structured-builders-no-jinja.md` — serializer decision
- `docs/adr/0002-default-interface-scope-rule.md` — reset scope-safety rule
- `docs/capability-matrix.json` — generated from golden-fixture evidence
- `schemas/intent-1.0.schema.json` — golden JSON Schema snapshot
- `examples/example-intent.yaml` — a P1 intent that validates

## License

Apache-2.0, clean-room. No GPL code or dependencies in core.
