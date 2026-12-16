# Baseline hash contract — `baseline-hash/1`

Published, versioned contract for the baseline precondition hash.
Executors and the M4 API implement or call exactly this. This spec
is standalone: `GET /v1/version` and the OpenAPI description reference
it, and a caller may compute the hash itself from this document
instead of taking the server's returned value;
anything else is a different algorithm and must use a different
version string.

## Names

| Name | Meaning |
|---|---|
| `base_config_hash` | Field name in `DiffResult` / `RollbackResult` and in the `base_config_hash` apply-plan precondition. Kept for compatibility. |
| `baseline_state_hash` | Contract name for the same value; exposed as a read-only alias property on both results. |
| `hash_algorithm_version` | Field on both results; currently always `"baseline-hash/1"`. |
| `BASELINE_HASH_ALGORITHM_VERSION` | Library constant with the same value. |
| `base_config_hash(text, plugin_name, baseline_format)` | Library function computing the value, or `None` when the baseline is UNKNOWN (see Gates). |

## Sensitivity classification

| Value | Classification | Handling |
|---|---|---|
| `intent_hash` (provenance) | Safe to log | Hash of the caller's own intent, which contains secret *references* only. |
| `baseline_state_hash` / `base_config_hash` | **Sensitive** | See rules below. |
| Baseline text / canonical text | **Secret-bearing** | Never returned, persisted or logged by this library. Redacted forms only in outputs. |

Why sensitive if it is "just a SHA-256 digest"? The digest does not
contain or disclose any secret value, and it is computed over the
*unredacted* baseline precisely so a secret-only change (community
rotation, password hash change) changes the hash. But it is an
equality oracle over device state: anyone holding the digest plus a
candidate baseline (or the rest of the config plus a guessable
community) can confirm guesses offline. Treat it like device-state
metadata, not like a public checksum.

Rules for every consumer (executor, API service, UI, logs):

1. Return it **only to the authorized caller** who supplied (or is
   authorized for) the baseline, over the same authenticated channel.
2. **Never log it** — not in application logs, audit logs, metrics
   labels, error messages, traces or crash reports. Log
   `hash_algorithm_version` and match/mismatch booleans instead.
   This library emits no logs at all; the M4 API must keep it that way
   for this value.
3. **Never put it in a URL** (path or query), referrer, analytics or
   third-party telemetry.
4. Do not persist it beyond the change window that needs the
   precondition check; if persisted, store it with the same access
   control as the baseline itself.
5. Redaction is unchanged everywhere else: merge/removal lines,
   unknown listings, preserved listings, non-diffable entries, issues
   and errors never contain secret values. Only the digest is derived
   from unredacted text, and the canonical text itself never leaves
   the process.

API return semantics (explicit): `POST /v1/diff` and
`POST /v1/rollback_plan` **do return `base_config_hash` in the
response body, to the authorized caller only** — sensitive, but
necessary so the caller can pass it back as
`expected_base_config_hash`. It never appears in logs, URLs, or an
`ETag`/any response header. A caller that prefers not to receive it
can compute it locally from this spec (test vectors below) and send
only `expected_base_config_hash`. Unauthenticated requests get `401`
and no hash.

## Algorithm `baseline-hash/1` (byte-for-byte)

Input: baseline text (str), target plugin (`cisco-iosxe`,
`arista-eos`, `juniper-junos`), baseline format (`auto` default).
Output: 64 lowercase hex chars, or `None` per Gates.

### 1. Split and normalize each line

- Split the text on `"\n"` only. (A trailing `"\r"` is removed by
  normalization; CRLF and LF captures hash identically.)
- Normalize each raw line: strip leading/trailing whitespace, then
  collapse every run of whitespace **outside double quotes** to a
  single space. Text inside double quotes is preserved verbatim,
  including repeated spaces. Case is preserved. Nothing else is
  normalized: values, defaults (`shutdown` vs absent), and ordering
  that carries meaning are never rewritten.
- Drop blank lines and noise lines. A normalized line is noise if it
  matches any of these regexes (full match semantics as written;
  `re.I` = case-insensitive):

  ```
  ^Building configuration\.\.\.$
  ^Current configuration\s*:\s*\d+\s*bytes$
  ^!.*(Last configuration change|NVRAM config last updated|configuration last updated).*$   (re.I)
  ^!.*\d{4}-\d{2}-\d{2}.*$
  ^\*\w{3}\s+\w{3}\s+\d+.*$
  ^end$
  ^!$
  ^#.*$
  ^!.*$
  ```

  (The last two make every `!`/`#` comment or separator noise; they
  are listed explicitly because they are part of the version.)

### 2. Assign each remaining line to a context

CLI baselines (IOS-XE/EOS). Indentation is judged on the **raw** line:
indented = first character is space or tab.

- Non-indented line matching a section header
  `^interface\s+(\S+)$`, `^vlan\s+(\d+)$`,
  `^vrf\s+(?:definition|instance)\s+(\S+)$`, or `^control-plane$`:
  opens context `interface:<name>`, `vlan:<id>`, `vrf:<name>`, or
  `control-plane:control-plane` respectively. The header line itself
  is **not** recorded (the context name encodes it); the context
  exists even if it has no child lines. Following indented lines are
  recorded in this context.
- Non-indented `banner <type> <delim>...` line: opens context
  `unknown-section:<the whole normalized banner line>`. Banner body
  lines (normalized, blank lines dropped) are recorded in that
  context until a line containing the delimiter; on that line, the
  normalized text before the delimiter is recorded if non-blank and
  the rest is ignored. If the delimiter already appears in the rest
  of the opening line, the normalized text before it is recorded if
  non-blank and no body follows.
- Other non-indented line matching the unknown-section header regex
  below: opens context `unknown-section:<the whole normalized line>`
  (exists even if empty); following indented lines are recorded in
  that context.

  ```
  ^(router\s+\S+|line\s+\S+|banner\s+\S+|class-map\b|policy-map\b|(ip\s+)?access-list\b|crypto\b|key\s+chain\b|route-map\b|prefix-list\b|ip\s+prefix-list\b|aaa\s+group\b|ip\s+dhcp\s+pool\b|object-group\b|zone-pair\b|parameter-map\b)
  ```

- Any other non-indented line: recorded in context `global`, and
  closes any open section.
- Indented line with no open section: recorded in context `orphan`.
- A `!` separator line closes any open section (it is noise and is
  not recorded).

Junos set-line baselines: every remaining normalized line (including
`delete ...` directives and unrecognized lines) is recorded in the
single context `set`. Set-lines are fully qualified paths, so no
section context is needed.

Classification (known / recognized-unmanaged / unknown) does **not**
affect the hash input: every non-noise line is recorded exactly once,
unredacted, whatever its class — including children of unknown
sections and banner bodies. A change anywhere in device state,
secret or not, managed or not, changes the digest; noise-only and
within-context reordering changes do not.

### 3. Canonical serialization and digest

```
chunks = []
for context in sorted(contexts):            # Unicode code-point order
    lines = sorted(recorded[context])       # code-point order,
                                            # duplicates retained
    chunks.append(context + "\n" + "\n".join(lines))
canonical = "baseline-hash/1\n" + "\n--\n".join(chunks)
digest = sha256(canonical.encode("utf-8")).hexdigest()   # lowercase
```

An empty context contributes `context + "\n"` (trailing newline, no
lines). A noise-only baseline has no contexts, so its canonical text
is exactly `"baseline-hash/1\n"`.

### Test vectors (locked by tests)

Each vector is baseline text -> canonical bytes (UTF-8, no trailing
newline) -> `sha256(canonical_bytes).hexdigest()`. An independent
implementation must reproduce both the canonical bytes and the digest
exactly; the tests assert all three, and that this document contains
them, so spec and code cannot drift silently.

**Vector 1 — Cisco IOS-XE** (`plugin_name="cisco-iosxe"`). The `!`
separators are noise; the interface header becomes the context name
and is not itself a recorded line.

Baseline text:

```
hostname sw1
!
interface GigabitEthernet1/0/1
 description user port
 switchport mode access
!
```

Canonical bytes:

```
b'baseline-hash/1\nglobal\nhostname sw1\n--\ninterface:GigabitEthernet1/0/1\ndescription user port\nswitchport mode access'
```

`base_config_hash` =
`385e09dcff60bdfc1ccbd351f4ada9d9eb54315f2a535be6e627776570c2bd89`

**Vector 2 — Juniper Junos set-lines** (`plugin_name="juniper-junos"`).
The `#` comment is noise; all lines land in the single `set` context,
sorted by code point (so output order differs from input order); the
double space inside the quoted description is preserved verbatim.

Baseline text:

```
# comment noise
set system host-name sw1
set interfaces ge-0/0/1 description "user  port"
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access
set vlans users vlan-id 100
```

Canonical bytes:

```
b'baseline-hash/1\nset\nset interfaces ge-0/0/1 description "user  port"\nset interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access\nset system host-name sw1\nset vlans users vlan-id 100'
```

`base_config_hash` =
`10c04860acc0c612233b99103f71dfd2cc621529ca6fc704279980297efe9835`

### Gates: when there is no hash

`base_config_hash(...)` returns `None`, and diff returns
`status="unknown"` with zero merge/removal lines, when the baseline
is empty/whitespace, truncated/incomplete, in an unsupported format
(e.g. Junos curly hierarchy), or contains non-noise lines but **no
known P1 line** (valid-but-unrecognized config — QoS/MPLS/BGP-only
captures included). There is no precondition to check against an
unestablished baseline; the executor must not apply. A noise-only
capture is the one recognized empty state and does hash (above).

### Executor check

1. Read `hash_algorithm_version` from the plan/result. If it is not a
   version you implement, refuse to apply — do not guess.
2. Capture the device config fresh, compute the hash with the same
   plugin/format, compare for exact string equality with
   `base_config_hash`. Mismatch (including `None`) = refuse, re-diff.
3. This is a precondition, not race protection: state can still
   change between capture and apply. Pair it with the commit
   contract (session/candidate/confirm) in the plan.

## Versioning rules

- Any change to splitting, normalization, noise patterns, context
  assignment or serialization that can change a digest for some input
  **requires a new version string** (`baseline-hash/2`, ...). Hashes
  from different versions are incomparable; never compare across
  versions.
- Classification-only changes (known/recognized/unknown lists) do not
  change hash input, but they can change the Gates; if they do, that
  is still a contract change and must be called out in release notes.
- The test vectors above are locked by tests; changing a digest means
  the algorithm changed.
