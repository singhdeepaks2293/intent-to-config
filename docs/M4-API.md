# M4 — API service guide (replicate it yourself)

The API is the same compiler as the library, over HTTP. It is
**stateless**: nothing is stored, no device is contacted, baselines
exist only in request memory. Support state is still **generated,
not device-verified** (that is M5) — a 200 means golden-tested
output, not that a device accepts it.

## Install and run (single line each)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[api]"
INTENT_API_KEYS=dev-key-change-me .venv/bin/intent-to-config-api
# -> http://127.0.0.1:8000  (loopback default; OpenAPI at /openapi.json)
```

Docker (key required, port published on host loopback only):

```bash
INTENT_API_KEYS=change-me-long-random docker compose up --build
```

## Try it

```bash
export KEY=dev-key-change-me
curl -s localhost:8000/healthz
curl -s localhost:8000/readyz
curl -s -H "X-API-Key: $KEY" localhost:8000/v1/version

# validate / render: intent as JSON object, or YAML text in "intent"
curl -s -X POST localhost:8000/v1/render -H "X-API-Key: $KEY" \
  -H 'Content-Type: application/json' \
  -d '{"intent": {"intent_version": "1.0",
        "metadata": {"name": "demo"},
        "target": {"vendor": "cisco", "os_family": "ios-xe"},
        "scope": {"resources": [{"resource_id": "vlans.100", "mode": "merged"}]},
        "vlans": [{"id": 100, "name": "users"}]},
       "plugin_name": "cisco-iosxe"}'

# diff against a baseline you captured (never persisted, never logged)
curl -s -X POST localhost:8000/v1/diff -H "X-API-Key: $KEY" \
  -H 'Content-Type: application/json' \
  -d '{"intent": {...}, "baseline": "<running-config text>",
       "options": {"expected_base_config_hash": "<from earlier diff>"}}'
```

Or run the stdlib example client: `examples/api_client.py`.

## Endpoints

| Endpoint | What |
|---|---|
| `POST /v1/validate` | schema/semantic/capability + safety findings |
| `POST /v1/render` | typed artifact + apply plan |
| `POST /v1/remove` | inverse-render of owned scope (not rollback) |
| `POST /v1/diff` | merge/removal vs baseline; unknown baseline = `status:"unknown"`, never empty-device |
| `POST /v1/rollback_plan` | generated inverse / baseline restoration / platform-native, kept distinct |
| `GET /v1/vendors` `/v1/capabilities` `/v1/schemas/{version}` `/v1/version` | metadata |
| `GET /healthz` `/readyz` | public, no key; readyz checks all allowlisted plugins + capability declarations + intent schema generation (`503` if any fail) |

Options on compile calls: `allow_ignored_fields` (explicit consent),
`renderer_version_pin` (refused loudly if unavailable),
`expected_base_config_hash` (diff precondition). `plugin_name` is
allowlist-only (`cisco-iosxe`, `arista-eos`, `juniper-junos`) — a
request can never load code. Every response carries a `versions`
block (api/service/intent-schema/SPI/artifact/plan/hash-algorithm +
renderer). API `result` is byte-for-byte the library result
(parity-tested for render/remove/diff/rollback, all three vendors).

## `base_config_hash` return semantics (explicit)

`POST /v1/diff` and `POST /v1/rollback_plan` **return
`base_config_hash` in the response body, to the authorized caller
only**. It is sensitive — an equality oracle over device state,
computed over the unredacted baseline so a secret-only change changes
it — but returning it is necessary so the caller can pass it back as
`options.expected_base_config_hash` on a later diff. It is **never**
logged, never in a URL, and never sent as an `ETag` or any other
header. Unauthenticated requests get `401` and no hash. A caller may
instead compute it locally per the standalone spec
[`BASELINE-HASH.md`](BASELINE-HASH.md) (`baseline-hash/1`, with locked
IOS-XE + Junos test vectors) and send only
`expected_base_config_hash`; `GET /v1/version` and the OpenAPI
description reference that spec and restate these semantics. Treat a
received hash like device-state metadata: do not log or persist it
beyond the change window.

## Security, honestly

- **Auth:** `X-API-Key` vs `INTENT_API_KEYS` (comma-separated,
  constant-time compare). No keys = auth disabled **only** on the
  loopback default bind, with a loud startup warning; non-loopback
  bind without keys **refuses to start**.
- **TLS:** terminate at your reverse proxy/ingress. Plain HTTP is
  fine on loopback, **not claimed safe** beyond it. Baselines contain
  secrets — treat the transport accordingly.
- **Limits:** request body `INTENT_API_MAX_REQUEST_BYTES` (default
  4 MiB, enforced by streaming byte count in the edge middleware —
  chunked bodies without `Content-Length` are capped too) and
  baseline `INTENT_API_MAX_BASELINE_BYTES` (default
  2,000,000) → `413`. Rate limit `INTENT_API_RATE_LIMIT_PER_MINUTE`
  (default 120) per key/IP → `429` + `Retry-After`; it is a
  **per-process** token bucket — behind replicas use a gateway or
  shared store, this does not pretend to be distributed.
- **Errors:** RFC 9457 `application/problem+json`, stable `code`,
  issues with JSON-Pointer paths. Submitted values never echo back.
- **Logs:** endpoint, status, duration, `intent_hash` only. Never
  body, headers, query, baseline, secrets, API keys, or
  `base_config_hash` (that hash is sensitive — see
  `docs/BASELINE-HASH.md`; it is returned only to the authorized
  caller in the diff response).
- **Concurrency:** endpoints are sync `def`, run in FastAPI's
  threadpool; CPU-bound rendering never blocks the event loop.
- **Input hardening:** strict request models (unknown fields
  rejected), intent size/depth/node budgets, YAML safe-load with an
  alias budget, plaintext-secret detector from the library.

## Configuration (environment)

`INTENT_API_HOST` (default `127.0.0.1` — not `0.0.0.0`),
`INTENT_API_PORT` (8000), `INTENT_API_KEYS`,
`INTENT_API_MAX_REQUEST_BYTES`, `INTENT_API_MAX_BASELINE_BYTES`,
`INTENT_API_RATE_LIMIT_PER_MINUTE`.
