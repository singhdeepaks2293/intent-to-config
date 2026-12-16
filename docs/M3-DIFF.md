# M3 — Diff, baseline, remove & rollback (replication guide)

Plain words: M1/M2 turn intent into config. M3 answers "what will
change on *this* device?" You give the compiler a capture of the
device's current running-config (the **baseline**). It compares, inside
the scope your intent owns, and returns merge lines, removal lines,
what is unchanged, and what it could not understand. It never contacts
a device, never stores the baseline, and never echoes secrets from it.

Support state: **partial / generated** for IOS-XE, EOS, Junos.
Nothing is device-verified until M5.

## Try it yourself

```bash
.venv/bin/python examples/diff_example.py
.venv/bin/python -m pytest tests/test_m3_diff.py -q
```

```python
from intent_to_config import diff_intent, rollback_plan, base_config_hash

result = diff_intent(intent, baseline_text, plugin_name="cisco-iosxe")
result.status          # ok | partial_unknown_sections | unknown
result.merge_lines     # lines to apply (with section headers)
result.removal_lines   # lines that remove owned config
result.unchanged_count
result.unknown_sections / result.unknown_lines   # listed, not touched
result.preserved_unmanaged                       # outside owned scope
result.non_diffable    # secret lines: presence only, values redacted
result.base_config_hash        # = baseline_state_hash, SENSITIVE
result.hash_algorithm_version  # "baseline-hash/1" (docs/BASELINE-HASH.md)
```

`compile_intent(intent, operation="diff", baseline=text)` and
`operation="rollback_plan"` are the same entry points.

## Rule 1: unknown is never empty

These baselines return `status="unknown"` with a structured issue and
**no merge/removal lines** — the compiler refuses to guess that the
device is empty:

| Baseline | Issue code |
|---|---|
| missing (`None`) | `baseline_required` |
| empty / whitespace only | `baseline_empty` |
| garbage, no recognizable config | `baseline_unparseable` |
| truncated (banner unclosed, unterminated quote, ends at a section header, `...` marker) | `baseline_incomplete` |
| Junos curly-brace hierarchy | `baseline_format_unsupported` (supply `show configuration \| display set`) |
| wrong format for the plugin | `baseline_format_unsupported` |
| over size limit (default 2 MB) | `baseline_too_large` |

A **noise-only** capture (headers, `!` separators, `end`, comments) is
different: that is a recognized empty state, so diff returns the full
merge (greenfield). Empty *string* is not accepted as that proof.

Sections the parser recognizes as real but does not parse (`router
bgp`, `policy-map`, `banner`, …) do not fail the diff: status becomes
`partial_unknown_sections`, they are listed in `unknown_sections`
(redacted), and they are never touched.

Classification is three-way, and only the first kind counts as
"known": **known** (the P1 subset this compiler generates and can
compare), **recognized-unmanaged** (real config outside the subset —
`version`, `service …`, interface `speed`/`duplex`, … — preserved and
listed in `preserved_unmanaged`, never compared or removed, even
under `replaced`/`overridden`), and **unknown** (listed, untouched).
A baseline whose non-noise lines contain **no known line at all** is
`unknown` with zero merge/removal, even if it is syntactically valid
config: a capture made only of QoS (`class-map`/`policy-map`), MPLS,
BGP (`router bgp`, `set protocols bgp …`), Junos `policy-options`, or
recognized-unmanaged lines is valid-but-unrecognized, never
greenfield. One stray `mpls …` line must not unlock a full merge.
Mixed known + unknown is `partial_unknown_sections`: merge touches
managed known scope only, unknown stays untouched.

## Rule 2: normalization is conservative

Normalized away (documented, per rule): leading/trailing and repeated
whitespace, `!` separators and comments, `Building configuration...`,
`Current configuration : N bytes`, last-change timestamps, `end`,
Junos `#` comments. Attribute-line ordering *inside* a section is
compared as a set (semantics-free for the generated subset), except
ordered sequences such as Junos `authentication-order`, which compare
in order.

Never normalized: meaningful defaults (`shutdown` vs absent), values,
dependencies, or ordering that carries meaning. If we are not sure a
line is noise, it is listed as unknown, not dropped.

## Rule 3: secrets are redacted and non-diffable

Baseline captures contain hashes and communities. Every output —
merge, removal, unknown listings, errors, the whole result model —
redacts them (`snmp-server community <redacted> RO`, `username netops
secret <redacted>`, `$9$`/type-5/7/8/9, keys, communities).

Secret-bearing lines are **non-diffable**: presence is compared, value
equality is not claimed (hashes are salted/write-only). They are
listed in `non_diffable` with a reason, so a diff cannot stay
permanently dirty because a hash changed shape. A desired
`{{secret-ref:...}}` placeholder merges only when the baseline has no
line of that kind; a real secret value is never emitted (including in
baseline-restoration rollback payloads).

The baseline is processed in memory only — no persistence, no logging
of its content. That is a design property of the library; the M4 API
must keep it (no-persist diff inputs). One deliberate exception to
"redact before use": the baseline hash (Rule 5) is computed over the
unredacted normalized baseline so secret rotation is detected; the
canonical text never leaves the process, only its digest does, and
that digest is classified sensitive.

## Rule 4: diff touches managed scope only

- Baseline sections outside owned scope: preserved, listed in
  `preserved_unmanaged`, never in removal lines.
- Extra lines inside an owned section: `merged` preserves them;
  `replaced`/`overridden` (authoritative, diff-only) removes them.
  Field-partial scope preserves extras (ADR 0002 rules still apply).
- `deleted` scope in diff removes the whole owned section.
- Changed singleton values merge the new line (device replaces);
  additive singletons (`ip address`, static-route prefix, Junos
  addresses) also emit removal of the old value, because applying the
  new line alone would leave both.
- Junos trunk-member replace (`delete ... vlan members` + sets) is
  emitted only when the member set actually differs.

Idempotency is tested for every golden fixture on all three vendors:
`diff(intent, render(intent))` is empty. Minimal-change is tested: a
description change merges exactly that line.

## Rule 5: base_config_hash is a precondition, not race protection

Every diff plan carries a `base_config_hash` precondition — contract
name `baseline_state_hash`, algorithm `hash_algorithm_version =
"baseline-hash/1"`, full byte-for-byte spec in
[BASELINE-HASH.md](BASELINE-HASH.md). It is SHA-256 over the canonical
normalized **unredacted** baseline (every non-noise line, unknown
sections and banner bodies included), so a secret-only change —
community or password rotation — changes the hash, while noise-only
and within-section reordering changes do not. The digest contains no
secret, but it is an equality oracle over device state and is
classified **sensitive**: return only to the authorized caller, never
log it, never put it in a URL (`intent_hash` is the safe-to-log one).
This library emits no logs; consumers must not log the hash either.

The executor must check `hash_algorithm_version` is one it implements,
recompute on a fresh capture (`base_config_hash(text, plugin)`), and
refuse to apply on mismatch. Pass `expected_base_config_hash=` to
check a plan against a capture; mismatch sets `hash_matches=False`,
an issue, and a danger safety finding. This compiler cannot prevent
races — it can only make the executor's check explicit.

## Remove (extended in M3)

Owned-scope remove now covers vlans/interfaces/lags/vrfs/static_routes
**plus** system, STP, DHCP-snooping, ARP-inspection globals (and CoPP
attach on IOS-XE), reverse dependency order, cascade warnings,
snapshot precondition. Physical ports cannot be deleted — they are
defaulted/disabled and shut down, and the warning says so. A LAG
aggregate is distinct from its members: member channel-group /
802.3ad lines are removed first, then the aggregate. Policies remain
unsupported and fail loudly. Remove is not rollback.

## Rollback plan: three primitives, never conflated

`rollback_plan(intent, baseline=None)` returns distinct primitives:

1. **generated_inverse** — the remove payload. Labelled not-rollback;
   it deletes owned scope, it does not restore previous values.
2. **baseline_restoration** — only with a parseable baseline: lines
   that restore managed-scope baseline state. Without a baseline, or
   with an UNKNOWN baseline, it is `unavailable` with a reason. No
   snapshot is ever invented. Secret lines make it `conditional`
   (restore those from vault/snapshot).
3. **platform_native** — guidance, `unverified_until_m5`: Junos
   `commit confirmed <minutes>` / `rollback 1`; EOS config-session
   abort / commit timer; IOS-XE archive + `configure replace`
   conditional + revert timer, conditional on archive being
   preconfigured and a snapshot captured by the executor.

`intent_not_fully_realized` (consented ignored field) propagates
through diff, remove and rollback results, plans and artifacts.

## Parser scope and the hier_config/netutils evaluation

The parser is hand-rolled for the subset this compiler generates
(IOS-XE/EOS CLI sections, Junos set-lines) plus close neighbours.
Outside that subset the answer is UNKNOWN/partial, never a guess.
hier_config and netutils (both Apache-2.0) were evaluated and **not
adopted**: they would help parse broader real-world configs, but for
our generated subset they add a dependency whose normalization
assumptions we would have to audit line-by-line, and coverage outside
the subset must stay UNKNOWN regardless. Re-evaluate when a real
capture corpus (M5 lab) shows which outside-subset sections matter.

## Honest limits

- Diff support is `partial`: generated subset only, three vendors.
- Baseline restoration covers managed scope only; unmanaged sections
  and secret values are not restored.
- No device has accepted any of this yet (M5). Golden/idempotency
  evidence is not device verification.
