# AGENTS.md — intent-to-config

Guidance for any AI agent or contributor. Keep this file under 200 lines.
Detail lives in `README.md` and `docs/` (M0 contracts, per-milestone
notes, ADRs) — read the relevant doc before changing schema, IR, plugins,
diff, or safety behaviour.

## What intent-to-config is

Vendor-neutral intent → running-config compiler: Python library plus a
stateless FastAPI service over the same core. Describe intent once;
per-vendor renderer plugins (Cisco IOS-XE, Arista EOS, Juniper Junos ELS)
produce typed configuration artifacts (CLI text, set-lines, NETCONF-XML,
gNMI-JSON, REST payloads) with an apply plan, safety findings, and a
verification contract. The caller executes. This project never pushes to
devices, holds credentials, or orchestrates.

## Repo map

- `src/intent_to_config/intent.py`, `canonical.py`, `schema_gate.py` —
  intent schema, canonicalization, schema CI gates.
- `src/intent_to_config/ir.py`, `compiler.py`, `render.py` — typed
  platform IR with dependency ordering, compiler core, rendering.
- `src/intent_to_config/plugins/` — allowlisted SPI renderer plugins
  (`iosxe.py`, `eos.py`, `junos.py`, shared `_p1.py`).
- `src/intent_to_config/capability.py`, `spi.py` — capability contract
  and plugin SPI/allowlist.
- `src/intent_to_config/artifact.py`, `safety.py`, `secrets.py` — typed
  artifact + apply plan, safety analyzer, secret-reference placeholders.
- `src/intent_to_config/api.py` — stateless FastAPI service (`[api]`).
- `schemas/`, `examples/` — intent schemas and per-vendor examples.
- `tests/`, `tests/golden/` — contract/determinism/vendor/API tests and
  byte-compared golden fixtures.
- `docs/capability-matrix.json` — generated from test evidence.
- `scripts/` — capability-matrix generation, golden regeneration.
- `lab/`, `Dockerfile`, `compose.yaml` — lab harness and service image.

## Build and test

```bash
python -m venv .venv
.venv/bin/pip install -e ".[api,dev]"
.venv/bin/python -m pytest -q
```

Python >= 3.11. Golden fixtures are byte-compared: regenerate only via
`scripts/regenerate_goldens.py`, only for an intentional output change,
and review the diff line by line.

## Non-negotiable rules

1. **Compiler only.** No device push, no credential storage, no
   orchestration, no persistence in the API service. Secrets appear only
   as by-reference placeholders; never accept, log, or echo secret values.
2. **Capability matrix, loud failure.** Unsupported vendor/field/domain
   combinations refuse loudly. A behaviour-affecting ignored field fails
   by default; rendering it needs explicit per-field caller consent and
   must set `intent_not_fully_realized=true` with a danger finding.
3. **Field-coverage invariant.** Every intent field is rendered, errored,
   or ignored-with-reason. No silent drops, no hardcoded values — intent
   data and capability declarations drive output. Pure structured
   builders; no Jinja2 templating of config.
4. **Ownership is enforced.** Unscoped resources refused; `merged`/
   `replaced` safe, `overridden`/`deleted` refused in render; whole-
   interface reset refused under field-partial scope; physical ports are
   defaulted+shutdown on remove, never "deleted".
5. **Unknown baseline is never empty.** Unrecognized/incomplete baseline
   config yields UNKNOWN with zero merge — never greenfield assumptions.
   Secret lines are redacted and non-diffable. `base_config_hash` is a
   precondition for the executor to recheck, and is sensitive (secret
   rotation changes it).
6. **Real or honestly labelled.** Capability evidence is capped at
   `generated` until device-verified. Emulator-verified is not
   device-verified; rollback guidance stays labelled
   `unverified_until_m5` until proven. Never present generated config as
   tested on hardware.
7. **Semantic equivalence is tested, not assumed.** The same intent
   rendered to all vendors must extract to identical semantic facts;
   add equivalence tests with every new domain/field.
8. **Determinism.** Same intent in, byte-identical artifact out. No
   timestamps, randomness, dict-order, or environment leakage in output.

## Workflow

- Plan first; separate "verified" from "to verify" in every plan/report.
  Milestones are gated: do not start the next milestone's scope early.
- Design changes the owner routes to reviewers need unanimous
  three-reviewer agreement before code.
- Parent verifies (full test suite, goldens, capability matrix) before
  push. Small logical commits; one change per commit.
- API and library stay in parity: every core change is parity-tested
  through `/v1` for all vendors.
- Document finished work step-by-step in simple language so the owner
  can replicate it. Update README status and docs in the same change.

## Deterministic hooks

Rules that must never break are enforced by `scripts/hooks/check.py`
(stdlib only, no network), not left to prose:

- `--staged` — blocks staged credential material (private keys, tokens,
  hardcoded password/secret assignments) and forbidden files
  (`.env`, `*.pass`, `*.pem`, `*.key`).
- `--docker-copy` — every Dockerfile COPY source must exist; embedded
  `include_str!` files (if any) must be in the COPY set.
- `--agents` — this file stays ≤200 lines; `CLAUDE.md` imports it.
- `--pretooluse` — Claude Code hook (`.claude/settings.json`): blocks
  commands that echo credentials or write `credential.helper` into
  `.git/config`; after edits it re-runs the COPY/AGENTS checks.

Install the git hook once per clone:
`git config core.hooksPath scripts/hooks`. Run manually any time:
`python3 scripts/hooks/check.py --all`.

## Gotchas

- Junos external VRFs are refused (binding would create an empty
  routing-instance); owned Junos VRF requires explicit route-distinguisher.
  Junos commit guidance serializes the confirm timeout in minutes.
- CoPP is an IOS-XE-only partial skeleton; EOS/Junos must refuse it
  loudly, not approximate it.
- Curly-brace Junos hierarchy baselines are UNKNOWN; only set-lines diff.
- M5b device verification is gated on licensed vendor images — do not
  claim device verification without them.
