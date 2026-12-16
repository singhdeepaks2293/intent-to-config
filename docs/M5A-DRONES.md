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
   artifact lines, `end`; baseline/read-back via `show running-config`.
   Section `exit` is **prompt-driven only**: sent solely when the
   prompt proves a config submode (`(config-if)#` etc.), never from
   `(config)#`/priv/user EXEC, and payload `exit`/`end`/`logout`
   lines are dropped. Junos: `configure`, `set`/`delete` lines,
   `commit`, `exit` (only from config `#` prompt); capture via
   `show configuration | display set`. Junos host port maps the
   **console** container port 2200 (`--console-port`), never the SSH
   `--port 2227` (SSH banner has no `@@PROMPT@@` framing).
3. Shared intent (realizable domains only, source-verified against
   drone CLI tables): hostname `m5a-sw-01` + physical routed
   interface (description `m5a-uplink`, IPv4 `10.0.100.1/24`,
   enabled/no shutdown) + static route `198.51.100.0/24` via
   `10.0.100.254`. Native names: `GigabitEthernet0/0` (IOS-XE
   drone's actual interface; scope id `uplink1` unchanged),
   `Ethernet1`, `ge-0/0/0` (first `--ports` entry,
   positional). EOS renders `ip address 10.0.100.1/24`, IOS-XE
   `ip address 10.0.100.1 255.255.255.0`, Junos
   `set interfaces ge-0/0/0 unit 0 family inet address 10.0.100.1/24`;
   all three drones accept hostname/description/no shutdown/static
   route per their command tables. Scope: `system`,
   `interfaces.uplink1`, `static_routes.lab-net`, all merged.
4. Baseline hash + read-back hash via library `base_config_hash`
   (`baseline-hash/1`); managed-scope `diff_intent` on the read-back.
5. State: `applied-verified` (no CLI errors, managed merge+removal
   empty) / `applied-verified-with-unknown-preserved` (same, but
   drone-default unknown sections/lines were preserved untouched and
   reported separately — library `is_empty` already means managed
   merge+removal empty under `partial_unknown_sections`; the distinct
   name avoids implying the whole read-back was understood) /
   `divergent` / `partial` / `rejected` / `unknown` (incl. unknown
   baseline — never treated as greenfield). Payload apply errors
   and a connection lost mid-apply never verify; harness mode-line
   errors (`enable`/`terminal length 0`/`exit`/`end`, Junos
   `configure`/`commit`/`exit`) are recorded as
   `harness_error_lines`, separate from payload `error_lines`.
   Evidence diff carries `managed_empty` + `unknown_preserved`
   alongside unknown lists.
6. Remove attempt (generated inverse — **not** baseline restoration),
   post-remove capture + hash, `remove_restored_baseline` boolean,
   and a separate `remove_state`
   (`remove-verified-baseline-restored` /
   `remove-applied-baseline-not-restored` / `remove-failed` /
   `remove-unknown` / `not-attempted`). Remove/post-remove failure
   never overwrites the apply convergence `state`.
7. Teardown (`docker rm -f`) always, even on failure.
8. Evidence: `lab/evidence/m5a-<vendor>.json` — label, image + image
   id, versions (library/renderer/schema/hash), intent + intent hash,
   artifact payload/warnings, baseline/read-back/post-remove text and
   hashes, per-line apply results/errors, diff lines, state, plus
   `stage` (docker-start/connect/baseline/render/apply/readback/diff/
   remove/post-remove/done; `failed_stage` on error). Apply/remove
   lines are recorded **incrementally** into evidence, so a mid-apply
   connection close keeps every line up to the failure; the harness
   then **reconnects** for read-back/diff (recorded in `reconnects`)
   so state is honest `partial`/`divergent`, not blanket `unknown`.

## First server run failure (2026-12-16) — root cause + fix

All three vendors `state=unknown`, `CliError: drone CLI closed
connection`; EOS/IOS-XE baseline+artifact captured, no apply/readback
fields; Junos no banner/baseline; tcpdump permission failure was
recorded non-fatally (by design).

Root cause (NetworkSandbox `router-core/src/cli.rs`): the harness
blindly inserted `exit` between payload sections. The router drone
has **no `vlan` global-config command and no config-vlan mode**
(`vlan` exists only under vxlan/evpn contexts), so `vlan 100` /
`name users` errored while staying in `(config)#`. The inserted
`exit` then walked config → priv EXEC (`config_common` parent
PrivExec), the next section `exit` priv → user EXEC, and the next
`exit` at user EXEC set `ended=true` and closed the session — before
read-back, and apply lines were lost because evidence was only
assigned after `apply_payload` returned. Junos: console is
`--console-port 2200`; mapping/using SSH `--port 2227` yields no
`@@PROMPT@@` banner.

Fix: prompt-driven submode exit only, `end` only from config mode,
payload exit/end/logout dropped, incremental evidence, `stage`/
`failed_stage`, reconnect-on-close for read-back/remove capture,
Junos console-port mapping pinned by test. Regression tests use a
fake CLI with drone mode semantics that closes on user-EXEC `exit`.
Note the underlying finding stands: VLAN/SVI intent is not fully
realizable on the router-persona drone (`vlan` unsupported) — expect
honest `partial`/`divergent` with per-line errors, not a pass.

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

Exit code 0 only if every requested vendor is `applied-verified` or
`applied-verified-with-unknown-preserved`.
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

## Rerun 96bd829 (2026-12-16) — findings + iteration

EOS `partial`, IOS-XE `partial`: apply completed and read-back/diff
ran (prompt-driven exit fix held), but VLAN/SVI/switchport-access
intent was not realized on the router-persona drones and managed
diff stayed non-empty; drone-default feature/interface lines also
surfaced as unknown sections. Junos `unknown` at stage `connect`:
`CliError: drone CLI closed connection`, no banner/baseline.

Root causes + fixes:

1. **Intent not realizable** — replaced VLAN/SVI/access with the
   hostname + routed-interface + static-route intent above. This is
   a harness/profile choice, not a library change; VLAN/SVI compiler
   output remains golden-tested and M5b (real images) is where it
   gets device-verified.
2. **Junos connect** — `DroneCli.connect` retried only `OSError`;
   Docker's published port accepts then closes while the container
   starts, surfacing as `CliError: closed connection` with no retry.
   Connect now retries both, fresh socket + cleared buffer per
   attempt, backoff capped at 3s, `connect_attempts` in evidence.
   Also: the Junos entrypoint prepends `--host 0.0.0.0 --data-dir
   /data --registry-dir /lab-state` and the binary parser is
   first-occurrence-wins, so the harness's old `--host`/`--data-dir
   /data/junos` were silently ignored; harness now passes only
   `--port 2227 --console-port 2200 --ports eth1,eth2
   --no-dataplane` (data dir = `/data` volume). Connect/other
   failures now record `container_logs` **and** `container_state`
   (`docker inspect .State`) in evidence.
3. **Unknown-preserved criterion** — convergence is managed
   merge+removal empty with no apply errors; unknown drone defaults
   alone yield the distinct
   `applied-verified-with-unknown-preserved` state (library
   semantics unchanged, not weakened).

Expected next rerun (simulated drone-default read-backs diffed
locally): EOS/IOS-XE `applied-verified-with-unknown-preserved`
(default interface/feature lines unknown, managed diff empty),
Junos `applied-verified` if connect succeeds after retry. Any
apply error or non-empty managed diff still reports
partial/divergent honestly.

## Rerun f9c5acf (2026-12-16) — findings + iteration

Junos `applied-verified-with-unknown-preserved` (connect attempts=2,
managed diff empty) — connect-retry + unknown-preserved fixes held.
EOS `divergent` at stage `done` despite diff `managed_empty=True`,
`is_empty=True`, payload apply errors `[]`, unknown preserved.
IOS-XE `partial`.

Root causes + fixes:

1. **EOS state derivation** — convergence evidence said verified but
   state said divergent: non-payload (harness mode-line) errors were
   counted in `error_lines`, and remove/post-remove outcomes had no
   state of their own, so they could only corrupt the apply state.
   Lines now carry `origin` (`payload`/`harness`); only payload
   errors are apply errors, harness errors are
   `harness_error_lines`, a connection lost mid-apply still never
   verifies, `classify` keys explicitly on managed merge+removal
   empty, and remove outcome is recorded as separate `remove_state`
   (incl. `remove-unknown` on post-remove failure) without
   overwriting apply `state`. Regression: converged EOS fake with
   unknown section + harness-line error + failed remove yields
   `applied-verified-with-unknown-preserved` +
   `remove_state=remove-failed`.
2. **IOS-XE native name** — intent said `GigabitEthernet0/0/0` but
   the drone's interfaces are `GigabitEthernet0/0` and `0/1`
   (read-back preserved them), so the rendered section never
   matched. Native name is now `GigabitEthernet0/0`, scope id
   `interfaces.uplink1` unchanged; renderer accepts it and its own
   render diffs empty (pinned by test).

Expected next rerun: EOS/Junos
`applied-verified-with-unknown-preserved`, IOS-XE verified or
verified-with-unknown-preserved, each with its own `remove_state`.
Label remains emulator-verified only, never vendor device-verified.

## Rerun 7b3f3df (2026-12-16) — findings + iteration

EOS `applied-verified-with-unknown-preserved`, remove `remove-failed`.
Junos same apply state, remove `remove-applied-baseline-not-restored`.
IOS-XE `divergent`, managed merge exactly
`['ip routing', 'interface GigabitEthernet0/0', ' no switchport']`.

1. **IOS-XE default lines** — the drone is a router persona: source
   (`router-core/src/config.rs`) emits `ip routing` only for the EOS
   flavour and `no switchport` only for EOS interfaces; IOS flavour
   shows `switchport mode access` when switchport, nothing when
   routed. That matches real IOS router defaults (routing on,
   routed port; both lines accepted, neither shown), while on a
   Catalyst switch persona absence means routing off / switchport.
   Fix is persona semantics in the renderer, not diff leniency:
   `target.persona="router"` (now set by the harness for IOS-XE)
   suppresses both default lines in the render, so managed diff
   compares exactly what the persona declares; switch/unset persona
   still emits and requires both (pinned by test, goldens
   unchanged). IPv6 `ipv6 unicast-routing` is not a router default
   and is still emitted. Merged-scope caveat unchanged: a read-back
   still carrying `switchport mode access` on the managed interface
   is preserved, not removed — contradiction removal is
   replaced/deleted scope, not merged.
2. **Remove EOS/IOS-XE** — payload is `no hostname ...`,
   `no ip route ...`, `default interface <native>`, then
   `interface <native>` + `shutdown`. `default interface` is valid
   real EOS/IOS-XE CLI and the whole-resource remove semantic
   (ADR 0002); the drone global command table has no `default`
   command, so that line errors and description/IP/switchport state
   survive (only shutdown lands). Downgrading library remove to
   explicit field negations to please the drone would weaken
   real-device whole-resource semantics, so it stays; state remains
   honest `remove-failed`, and evidence now carries top-level
   `remove_error_lines` (`{command, errors, output}`) naming the
   failing lines. Expected next rerun: EOS/IOS-XE remove still
   `remove-failed` with `default interface ...` named, unless the
   drone implements it.
3. **Junos remove** — `delete system host-name`, `delete
   routing-options static route ...`, `delete interfaces ge-0/0/0
   unit 0`, `set interfaces ge-0/0/0 disable` all apply, but the
   interface-level `description` is not deleted and `disable`
   differs from the baseline enabled state, so baseline hash is
   not restored: `remove-applied-baseline-not-restored` is the
   correct honest state (generated inverse != baseline restore).

Expected next rerun: all three
`applied-verified-with-unknown-preserved` (IOS-XE managed diff empty
under persona=router), EOS/IOS-XE `remove-failed` with named lines,
Junos `remove-applied-baseline-not-restored`. Label remains
emulator-verified only, never vendor device-verified.

## Final rerun 94ecfb5 (2026-12-16)
All three: applied-verified-with-unknown-preserved, managed diff empty,
harness exit 0. EOS/IOS-XE remove-failed only on `default interface`
(drone lacks command; valid real-device), Junos
remove-applied-baseline-not-restored. Label emulator-verified only.
