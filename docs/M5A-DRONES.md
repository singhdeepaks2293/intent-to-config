# M5a — drone convergence (emulator-verified, NOT device-verified)

M4 exit PASS authorized M5 lab-only. The lab has no real vendor images
(no cEOS / Cat9Kv / cRPD); it has NetworkSandbox drones — our own Rust
EOS / IOS-XE / Junos emulations. User chose M5a first.

**Honest label:** a passing M5a run is `emulator-verified` only. It
proves the harness loop (baseline → hash → render → apply → read-back →
managed-scope diff → remove → teardown) and compiler/drone agreement.
It does **not** prove vendor device behaviour: drone CLI semantics,
defaults, prompts and error strings are ours, the IOS-XE drone is a
router persona (SVI is `interface BDI<n>`, `interface Vlan100` is
rejected; trunk is not implemented, access only), and self-agreement
can hide shared wrong assumptions. Vendor `device-verified` remains
M5b on real images/hardware. Never cite M5a evidence as device proof.

## What runs

`lab/m5a_drones.py` (stdlib + library) per vendor (`eos`, `iosxe`,
`junos`):

1. Starts an **isolated** drone container: unique `m5a-<vendor>-<ts>`
   name, free loopback host port, tmp data dir volume. Running lab
   containers are never touched.
2. Connects to the plaintext TCP CLI (`@@PROMPT@@` framing, no login).
   EOS/IOS-XE: `enable`, `terminal length 0`, `configure terminal`,
   artifact lines (section `exit`s inserted), `end`; baseline/read-back
   via `show running-config`. Junos: `configure`, `set`/`delete` lines,
   `commit`, `exit`; capture via `show configuration | display set`.
3. Shared intent: hostname + VLAN 100 `users` + SVI `10.0.100.1/24` +
   access interface in VLAN 100 (native names per vendor:
   `GigabitEthernet0/1`+`Vlan100`, `Ethernet1`+`Vlan100`,
   `ge-0/0/1`+`irb.100`).
4. Baseline hash + read-back hash via library `base_config_hash`
   (`baseline-hash/1`); managed-scope `diff_intent` on the read-back.
5. State: `applied-verified` (no CLI errors, empty diff) /
   `divergent` / `partial` / `rejected` / `unknown` (incl. unknown
   baseline — never treated as greenfield).
6. Remove attempt (generated inverse — **not** baseline restoration),
   post-remove capture + hash, `remove_restored_baseline` boolean.
7. Teardown (`docker rm -f`) always, even on failure.
8. Evidence: `lab/evidence/m5a-<vendor>.json` — label, image + image
   id, versions (library/renderer/schema/hash), intent + intent hash,
   artifact payload/warnings, baseline/read-back/post-remove text and
   hashes, per-line apply results/errors, diff lines, state.

Expected known divergence: IOS-XE drone rejects `interface Vlan100`
(router persona, BDI instead) — if so the run must report
`partial`/`divergent` honestly, not be massaged into a pass. That is a
finding about profile/persona mismatch, to be resolved by a Catalyst
profile decision, not by editing evidence.

## Run on the server (Docker host with drone images)

```bash
cd ~/intent-to-config && git pull
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python lab/m5a_drones.py --vendor all
# single vendor:  .venv/bin/python lab/m5a_drones.py --vendor eos
# optional capture (tcpdump on loopback, no sudo; failure recorded):
.venv/bin/python lab/m5a_drones.py --vendor all --capture
cat lab/evidence/m5a-eos.json
```

Exit code 0 only if every requested vendor is `applied-verified`.
Images expected: `networksandbox-router-eos:latest`,
`networksandbox-router-iosxe:latest`,
`networksandbox-drones-junos:latest`. No credentials are used or
needed (unauthenticated lab consoles on loopback only); do not expose
these ports beyond loopback.

Packet capture: `--capture` starts `tcpdump -i lo` for the CLI port and
records the pcap path in evidence; if tcpdump lacks permission the
harness records that and continues (sudo is never invoked). Capture
log discipline (symptom/evidence/root-cause/fix/verification) applies
to any protocol finding from a run.

## Unit tests (no Docker needed)

```bash
.venv/bin/python -m pytest tests/test_m5a_harness.py -q
```

Fake socket (framing/timeout) + fake docker/CLI (state machine,
divergence honesty, teardown-on-failure, evidence shape).
