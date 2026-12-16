"""M4 API service: parity with library + security gates (Plan v2 section 8)."""

import copy
import inspect
import logging
import pathlib
import sys

import pytest
import yaml
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from regenerate_goldens import retarget  # noqa: E402

from intent_to_config import (  # noqa: E402
    compile_intent, default_registry, diff_intent, rollback_plan,
    validate_intent)
from intent_to_config.api import ApiConfig, create_app  # noqa: E402
from intent_to_config.artifact import Operation  # noqa: E402

GOLDEN = ROOT / "tests" / "golden"
PLUGINS = ["cisco-iosxe", "arista-eos", "juniper-junos"]
SECRET = "DoNotEchoThisCommunity"


def load(name: str) -> dict:
    return yaml.safe_load((GOLDEN / name).read_text())


def client(**kwargs) -> TestClient:
    return TestClient(create_app(ApiConfig(**kwargs)))


@pytest.fixture
def api() -> TestClient:
    return client()


# --- parity: API result == library result, all vendors --------------------

@pytest.mark.parametrize("plugin", PLUGINS)
def test_render_parity(api, plugin):
    intent = retarget(load("basic-l2-l3.intent.yaml"), plugin)
    resp = api.post("/v1/render",
                    json={"intent": intent, "plugin_name": plugin})
    assert resp.status_code == 200
    library = compile_intent(intent, plugin_name=plugin)
    assert resp.json()["result"] == library.model_dump(mode="json")
    assert resp.json()["versions"]["renderer_name"] == plugin


@pytest.mark.parametrize("plugin", PLUGINS)
def test_remove_parity(api, plugin):
    intent = retarget(load("remove-basic.intent.yaml"), plugin)
    resp = api.post("/v1/remove",
                    json={"intent": intent, "plugin_name": plugin})
    assert resp.status_code == 200
    library = compile_intent(intent, operation=Operation.REMOVE,
                             plugin_name=plugin)
    assert resp.json()["result"] == library.model_dump(mode="json")


@pytest.mark.parametrize("plugin", PLUGINS)
def test_diff_and_rollback_parity(api, plugin):
    intent = retarget(load("basic-l2-l3.intent.yaml"), plugin)
    baseline = compile_intent(intent, plugin_name=plugin).payload
    resp = api.post("/v1/diff", json={"intent": intent,
                                      "plugin_name": plugin,
                                      "baseline": baseline})
    assert resp.status_code == 200
    library = diff_intent(intent, baseline, plugin_name=plugin)
    assert resp.json()["result"] == library.model_dump(mode="json")
    assert resp.json()["result"]["merge_lines"] == []  # idempotent

    resp = api.post("/v1/rollback_plan",
                    json={"intent": intent, "plugin_name": plugin,
                          "baseline": baseline})
    assert resp.status_code == 200
    library = rollback_plan(intent, baseline, plugin_name=plugin)
    assert resp.json()["result"] == library.model_dump(mode="json")


def test_validate_parity(api):
    intent = load("basic-l2-l3.intent.yaml")
    resp = api.post("/v1/validate", json={"intent": intent})
    assert resp.status_code == 200
    plugin = default_registry().get("cisco-iosxe")
    library = validate_intent(
        intent, capability=plugin.capability_declaration())
    result = resp.json()["result"]
    assert result["ok"] is True
    assert result["issues"] == [i.model_dump(mode="json")
                                 for i in library.issues]
    assert result["provenance"] == library.provenance.model_dump(mode="json")


def test_yaml_string_intent(api):
    text = (GOLDEN / "basic-l2-l3.intent.yaml").read_text()
    resp = api.post("/v1/render", json={"intent": text})
    assert resp.status_code == 200
    assert resp.json()["result"] == \
        compile_intent(text).model_dump(mode="json")


def test_unknown_baseline_via_api(api):
    intent = load("basic-l2-l3.intent.yaml")
    resp = api.post("/v1/diff", json={"intent": intent,
                                      "baseline": "this is not a config\n"})
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["status"] == "unknown"
    assert result["merge_lines"] == [] and result["removal_lines"] == []


def test_expected_base_config_hash_option(api):
    intent = load("basic-l2-l3.intent.yaml")
    baseline = compile_intent(intent).payload
    good = diff_intent(intent, baseline).base_config_hash
    resp = api.post("/v1/diff", json={
        "intent": intent, "baseline": baseline,
        "options": {"expected_base_config_hash": good}})
    assert resp.json()["result"]["hash_matches"] is True
    resp = api.post("/v1/diff", json={
        "intent": intent, "baseline": baseline,
        "options": {"expected_base_config_hash": "0" * 64}})
    result = resp.json()["result"]
    assert result["hash_matches"] is False
    assert "base_config_hash_mismatch" in [i["code"] for i in result["issues"]]


# --- metadata endpoints -----------------------------------------------------

def test_versions_vendors_capabilities_schemas(api):
    versions = api.get("/v1/version").json()
    v = versions["versions"]
    for key in ("api_version", "service_version", "intent_schema_version",
                "plugin_spi_version", "artifact_schema_version",
                "apply_plan_schema_version", "hash_algorithm_version"):
        assert v[key], key
    assert {r["plugin_name"] for r in versions["renderers"]} == set(PLUGINS)

    vendors = api.get("/v1/vendors").json()["vendors"]
    assert {x["plugin_name"] for x in vendors} == set(PLUGINS)

    caps = api.get("/v1/capabilities").json()["capabilities"]
    assert set(caps) == set(PLUGINS)
    one = api.get("/v1/capabilities",
                  params={"plugin_name": "arista-eos"}).json()
    assert set(one["capabilities"]) == {"arista-eos"}

    schema = api.get("/v1/schemas/1.0")
    assert schema.status_code == 200
    assert schema.json()["schema"]["title"] == "IntentDocument"
    missing = api.get("/v1/schemas/9.9")
    assert missing.status_code == 404
    assert missing.json()["code"] == "schema_not_found"


def test_openapi_contains_endpoints(api):
    paths = api.get("/openapi.json").json()["paths"]
    for path in ("/v1/validate", "/v1/render", "/v1/diff", "/v1/remove",
                 "/v1/rollback_plan", "/v1/vendors", "/v1/capabilities",
                 "/v1/schemas/{schema_version}", "/v1/version",
                 "/healthz", "/readyz"):
        assert path in paths, path


def test_health_ready_public(api):
    assert api.get("/healthz").json()["status"] == "ok"
    ready = api.get("/readyz").json()
    assert ready["status"] == "ready"
    assert set(ready["plugins"]) == set(PLUGINS)


def test_endpoints_are_sync_threadpool():
    # CPU-bound rendering must not run on the event loop: plain def only.
    app = create_app(ApiConfig())
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is not None and route.path.startswith("/v1/"):
            assert not inspect.iscoroutinefunction(endpoint), route.path


# --- auth -------------------------------------------------------------------

def test_auth_on_and_off():
    secured = client(api_keys=("s3cret-key", "second-key"))
    intent = load("basic-l2-l3.intent.yaml")
    assert secured.post("/v1/render", json={"intent": intent}
                        ).status_code == 401
    assert secured.post("/v1/render", json={"intent": intent},
                        headers={"X-API-Key": "wrong"}).status_code == 401
    assert secured.post("/v1/render", json={"intent": intent},
                        headers={"X-API-Key": "s3cret-key"}
                        ).status_code == 200
    # health stays public even with auth on
    assert secured.get("/healthz").status_code == 200
    assert secured.get("/readyz").status_code == 200
    # auth off (loopback default) works without a key
    assert client().post("/v1/render",
                         json={"intent": intent}).status_code == 200


def test_no_auth_nonloopback_refuses_to_start():
    with pytest.raises(ValueError, match="INTENT_API_KEYS"):
        create_app(ApiConfig(host="0.0.0.0"))


def test_no_auth_loopback_warns_loudly(caplog):
    with caplog.at_level(logging.WARNING, logger="intent_to_config.api"):
        create_app(ApiConfig())
    assert "auth DISABLED" in caplog.text


# --- limits: 413 / 429 ------------------------------------------------------

def test_request_too_large_413():
    small = client(max_request_bytes=200)
    resp = small.post("/v1/render",
                      json={"intent": load("basic-l2-l3.intent.yaml")})
    assert resp.status_code == 413
    assert resp.json()["code"] == "request_too_large"


def test_baseline_too_large_413():
    small = client(max_baseline_bytes=100)
    resp = small.post("/v1/diff", json={
        "intent": load("basic-l2-l3.intent.yaml"), "baseline": "x" * 500})
    assert resp.status_code == 413
    assert resp.json()["code"] == "baseline_too_large"


def test_rate_limit_429():
    limited = client(rate_limit_per_minute=2)
    assert limited.get("/v1/version").status_code == 200
    assert limited.get("/v1/version").status_code == 200
    resp = limited.get("/v1/version")
    assert resp.status_code == 429
    assert resp.json()["code"] == "rate_limited"
    assert int(resp.headers["Retry-After"]) >= 1
    # health is exempt
    assert limited.get("/healthz").status_code == 200


# --- RFC 9457 + safe errors -------------------------------------------------

def test_rfc9457_shape_and_no_value_echo(api):
    intent = load("basic-l2-l3.intent.yaml")
    resp = api.post("/v1/render", json={"intent": intent,
                                        "bogus_field": SECRET})
    assert resp.status_code == 422
    assert resp.headers["content-type"].startswith("application/problem+json")
    body = resp.json()
    assert body["type"].startswith("urn:intent-to-config:problem:")
    assert body["status"] == 422 and body["code"] and body["title"]
    assert SECRET not in resp.text  # submitted values never echo back


def test_intent_validation_problem(api):
    bad = load("basic-l2-l3.intent.yaml")
    bad["interfaces"][0]["ipv4_addresses"] = ["not-an-ip"]
    resp = api.post("/v1/render", json={"intent": bad})
    assert resp.status_code == 422
    body = resp.json()
    assert body["code"] == "intent_validation_failed"
    assert body["issues"] and body["issues"][0]["path"].startswith("/")


def test_plugin_allowlist_rejection(api):
    intent = load("basic-l2-l3.intent.yaml")
    for evil in ("evil-plugin", "../../etc/passwd", "os.system"):
        resp = api.post("/v1/render",
                        json={"intent": intent, "plugin_name": evil})
        assert resp.status_code == 422
        assert resp.json()["code"] == "plugin_not_allowlisted"


def test_renderer_pin_mismatch_refused(api):
    resp = api.post("/v1/render", json={
        "intent": load("basic-l2-l3.intent.yaml"),
        "options": {"renderer_version_pin": "9.9.9"}})
    assert resp.status_code == 422
    assert resp.json()["code"] == "unsupported_feature"


# --- secret / hash leakage --------------------------------------------------

def test_secret_and_hash_never_in_logs_or_response(caplog):
    secured = client(api_keys=("log-test-key",))
    intent = load("basic-l2-l3.intent.yaml")
    baseline = compile_intent(intent).payload + \
        f"snmp-server community {SECRET} RO\n"
    with caplog.at_level(logging.INFO, logger="intent_to_config.api"):
        resp = secured.post(
            "/v1/diff", json={"intent": intent, "baseline": baseline},
            headers={"X-API-Key": "log-test-key"})
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert SECRET not in resp.text
    assert SECRET not in caplog.text
    assert "log-test-key" not in caplog.text
    # baseline_state_hash goes to the authorized caller only, never logs
    assert result["base_config_hash"]
    assert result["base_config_hash"] not in caplog.text
    # access log carries intent_hash + endpoint + status, nothing else
    assert "POST /v1/diff status=200" in caplog.text
    assert "intent_hash=" in caplog.text


def test_plaintext_secret_intent_rejected_without_echo(api):
    intent = copy.deepcopy(load("basic-l2-l3.intent.yaml"))
    intent["system"] = {"hostname": "sw1", "password": SECRET}
    resp = api.post("/v1/render", json={"intent": intent})
    assert resp.status_code == 422
    assert SECRET not in resp.text


# --- M4-exit P0-2: base_config_hash return semantics ------------------------
# Returned in diff/rollback response BODY to the authorized caller only
# (sensitive-but-necessary for expected_base_config_hash); never logs,
# URLs, ETag/headers. Spec standalone in docs/BASELINE-HASH.md and
# referenced from /v1/version + OpenAPI.

def test_base_hash_return_semantics(caplog):
    secured = client(api_keys=("hash-key",))
    intent = load("basic-l2-l3.intent.yaml")
    baseline = compile_intent(intent).payload + \
        f"snmp-server community {SECRET} RO\n"
    with caplog.at_level(logging.INFO, logger="intent_to_config.api"):
        for path in ("/v1/diff", "/v1/rollback_plan"):
            resp = secured.post(path, json={"intent": intent,
                                            "baseline": baseline},
                                headers={"X-API-Key": "hash-key"})
            assert resp.status_code == 200, path
            digest = resp.json()["result"]["base_config_hash"]
            assert digest and len(digest) == 64  # in body, for caller
            assert digest not in caplog.text  # never logged
            assert SECRET not in resp.text and SECRET not in caplog.text
            assert "etag" not in resp.headers  # never an ETag
            assert all(digest not in v for v in resp.headers.values())
    # Unauthenticated: 401 and no hash anywhere.
    resp = secured.post("/v1/diff", json={"intent": intent,
                                          "baseline": baseline})
    assert resp.status_code == 401
    assert "base_config_hash" not in resp.text
    # Spec referenced from /v1/version and OpenAPI descriptions.
    version = secured.get("/v1/version",
                          headers={"X-API-Key": "hash-key"}).json()
    assert version["baseline_hash"]["algorithm_version"] == \
        "baseline-hash/1"
    assert version["baseline_hash"]["spec"] == "docs/BASELINE-HASH.md"
    assert "authorized caller only" in \
        version["baseline_hash"]["return_semantics"]
    openapi = secured.get("/openapi.json").json()
    assert "base_config_hash" in openapi["info"]["description"]
    assert "docs/BASELINE-HASH.md" in openapi["info"]["description"]
    for path in ("/v1/diff", "/v1/rollback_plan"):
        desc = openapi["paths"][path]["post"]["description"]
        assert "authorized caller only" in desc, path
        assert "BASELINE-HASH" in desc, path


# --- M4-exit P1: streaming body cap, bucket lock, readyz depth --------------

def test_chunked_body_without_content_length_capped():
    # Edge middleware counts bytes as chunks arrive (no reliance on
    # Content-Length): a chunked oversize body is 413, chunked valid
    # body still works.
    import json as _json

    small = client(max_request_bytes=200)
    chunks = iter([b"x" * 150, b"y" * 150])
    resp = small.post("/v1/render", content=chunks,
                      headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    assert resp.json()["code"] == "request_too_large"

    body = _json.dumps({"intent": load("basic-l2-l3.intent.yaml")}).encode()
    ok = client().post(
        "/v1/render",
        content=iter([body[:100], body[100:]]),
        headers={"Content-Type": "application/json"})
    assert ok.status_code == 200


def test_token_bucket_concurrent_allow_exact_capacity():
    # Bucket mutation is lock-guarded: N threads racing one key get
    # exactly capacity allows, no over-admission.
    import threading

    from intent_to_config.api import _TokenBucket

    bucket = _TokenBucket(per_minute=50)
    barrier = threading.Barrier(200)
    results: list[bool] = []

    def hammer():
        barrier.wait()
        results.append(bucket.allow("key:same")[0])

    threads = [threading.Thread(target=hammer) for _ in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 50
    assert results.count(False) == 150


def test_readyz_checks_plugins_and_schemas(api, monkeypatch):
    ready = api.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"plugins": True, "schemas": True}

    import intent_to_config.api as api_module

    def boom(*args, **kwargs):
        raise RuntimeError("schema exploded")

    monkeypatch.setattr(api_module.IntentDocument,
                        "model_json_schema", classmethod(boom))
    degraded = api.get("/readyz")
    assert degraded.status_code == 503
    assert degraded.json()["status"] == "not_ready"
    assert degraded.json()["checks"]["schemas"] is False
    assert "exploded" not in degraded.text  # detail stays server-side
