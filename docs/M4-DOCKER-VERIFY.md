# M4 Docker verification (run on a Docker host)

Verified 2026-12-16 on a Docker host (Docker 29.9.2, Compose v5.8.0):
image built, compose up healthy on loopback host port 18765
(8000/18000 were busy, override used), health/ready/render/diff
smoke passed, uid=10001 non-root, read-only root, /tmp writable,
logs clean, teardown clean. The dev environment itself had no
Docker/Podman. `Dockerfile`/`compose.yaml` are covered by static
tests (`tests/test_m4_docker_static.py`: python-urllib healthcheck —
slim has no curl/wget — `[api]` extra, `PYTHONDONTWRITEBYTECODE=1`,
non-root user, `0.0.0.0` container bind, loopback-only host publish,
read-only root + tmpfs `/tmp`, cap-drop). Run the steps below on any
Docker host to close the remaining gap; expected output is given for
each step. Support state stays **generated, not device-verified**.

## 1. Build

```bash
cd intent-to-config
docker build -t intent-to-config:m4 .
```

Expected: build succeeds; final lines similar to
`Successfully built <id>` / `Successfully tagged intent-to-config:m4`
(BuildKit: `naming to docker.io/library/intent-to-config:m4 done`).
No `curl`/`wget` is used anywhere; the healthcheck is stdlib urllib.

## 2. Single-line up (compose)

```bash
INTENT_API_KEYS=change-me-long-random docker compose up --build -d
docker compose ps
```

Expected: one `api` service, state `running`/`Up`, health
`(healthy)` after ~30 s (first healthcheck interval), ports showing
`127.0.0.1:8000->8000/tcp` — loopback only on the host. The app binds
`0.0.0.0:8000` **inside** the container, which is why the key is
required: without `INTENT_API_KEYS` compose refuses to start
(`set INTENT_API_KEYS`), and the app itself refuses an
auth-disabled non-loopback bind.

## 3. Health / readiness / version

```bash
curl -s localhost:8000/healthz
curl -s localhost:8000/readyz
curl -s -H "X-API-Key: change-me-long-random" localhost:8000/v1/version
curl -s localhost:8000/v1/version        # no key
```

Expected:
- `/healthz` → `{"status":"ok","versions":{...}}`
- `/readyz` → `{"status":"ready","checks":{"plugins":true,"schemas":true},"plugins":["arista-eos","cisco-iosxe","juniper-junos"],...}`
- `/v1/version` with key → `versions` block including
  `"hash_algorithm_version":"baseline-hash/1"`, a `baseline_hash`
  block (`spec: docs/BASELINE-HASH.md` + return semantics), and the
  three renderers.
- `/v1/version` without key → `401` RFC 9457 problem JSON
  (`"code":"unauthorized"`).

## 4. Render + diff smoke (parity spot-check)

```bash
INTENT_API_KEYS=change-me-long-random .venv/bin/python examples/api_client.py
```

(Or any Python 3 with the repo checked out; the client is stdlib-only
and talks to `http://127.0.0.1:8000`.)

Expected:

```
health: ok
rendered IOS-XE payload, first lines:
vlan 100
 name users
...
versions: {... 'hash_algorithm_version': 'baseline-hash/1', ...}
diff vs own render: status ok merge [] removal []
base_config_hash present: True
```

`merge [] removal []` is the idempotency spot-check: diffing a render
against itself is empty. Full API-vs-library parity for
render/remove/diff/rollback × 3 vendors is in `tests/test_m4_api.py`
(run `.venv/bin/python -m pytest -q` on the host checkout).

`base_config_hash present: True` is correct and intended: the hash is
returned in the diff response body to the authorized caller only
(sensitive-but-necessary for `expected_base_config_hash`; see
`docs/BASELINE-HASH.md`). It must **not** appear in logs (step 6).

## 5. Container hardening checks

```bash
docker compose exec api id
docker compose exec api python -c "import os; print(os.environ.get('PYTHONDONTWRITEBYTECODE'), os.environ.get('HOME'))"
docker compose exec api sh -c 'touch /app/should-fail' ; echo "exit=$?"
docker compose exec api sh -c 'touch /tmp/ok && ls /tmp/ok'
docker inspect --format '{{.State.Health.Status}} {{.Config.User}}' "$(docker compose ps -q api)"
```

Expected:
- `uid=10001(appuser) gid=10001(appuser) ...` (non-root)
- `1 /tmp`
- `touch: /app/should-fail: Read-only file system`, `exit=1`
- `/tmp/ok` listed (tmpfs is the only writable path)
- `healthy appuser`

## 6. Logs carry no secrets or hash

```bash
docker compose logs api | tail -20
```

Expected: access lines like
`POST /v1/diff status=200 duration_ms=... intent_hash=...` only.
No API key, no baseline text, no `base_config_hash` value. (Uvicorn
access log is disabled; the middleware log is the only one.)

## 7. Teardown

```bash
docker compose down
```

Expected: container and network removed; nothing persisted (the
service is stateless, root fs was read-only, `/tmp` was tmpfs).
