"""M4 stateless FastAPI service over the library core (Plan v2 section 8).

Same compiler, same results as the library (parity-tested). The service
never pushes to devices, holds no credentials, and persists nothing:
intents and baselines live only in request memory. Baselines, secrets
and baseline_state_hash are never logged, never put in URLs, and never
echoed in error details; the access log carries only endpoint, status,
duration and intent_hash.

All endpoints are plain ``def`` (sync) so FastAPI runs them in its
threadpool: CPU-bound rendering never blocks the event loop.

Auth: ``X-API-Key`` header against ``INTENT_API_KEYS`` (comma-separated,
constant-time compare). With no keys configured, auth is disabled ONLY
for a loopback bind (the default) with a loud startup warning; a
non-loopback bind without keys refuses to start. ``/healthz`` and
``/readyz`` are public. Rate limiting is a simple in-process token
bucket per API key / client IP -- honest limit: per-process only, so
behind replicas use a gateway or shared store. TLS is terminated by
your reverse proxy / ingress; plain HTTP here is NOT claimed safe
beyond loopback.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .artifact import APPLY_PLAN_SCHEMA_VERSION, ARTIFACT_SCHEMA_VERSION, Operation
from .compiler import validate_intent
from .diff import BASELINE_HASH_ALGORITHM_VERSION, diff_intent, rollback_plan
from .errors import IntentValidationError, UnsupportedFeatureError
from .intent import INTENT_SCHEMA_VERSION, IntentDocument
from .render import ALLOWLIST, compile_intent, default_registry
from .secrets import redact_config_line
from .spi import PLUGIN_SPI_VERSION

logger = logging.getLogger("intent_to_config.api")

API_VERSION = "1.0"
PUBLIC_PATHS = {"/healthz", "/readyz", "/openapi.json", "/docs", "/redoc"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_INTENT_BYTES = 1_000_000
MAX_YAML_ALIASES = 100
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000


@dataclass
class ApiConfig:
    api_keys: tuple[str, ...] = ()
    host: str = "127.0.0.1"
    port: int = 8000
    # Edge request-body limit; baseline has its own (smaller) limit.
    max_request_bytes: int = 4_194_304
    max_baseline_bytes: int = 2_000_000
    rate_limit_per_minute: int = 120

    @classmethod
    def from_env(cls) -> "ApiConfig":
        keys = tuple(k.strip() for k in
                     os.environ.get("INTENT_API_KEYS", "").split(",")
                     if k.strip())
        return cls(
            api_keys=keys,
            host=os.environ.get("INTENT_API_HOST", "127.0.0.1"),
            port=int(os.environ.get("INTENT_API_PORT", "8000")),
            max_request_bytes=int(os.environ.get(
                "INTENT_API_MAX_REQUEST_BYTES", "4194304")),
            max_baseline_bytes=int(os.environ.get(
                "INTENT_API_MAX_BASELINE_BYTES", "2000000")),
            rate_limit_per_minute=int(os.environ.get(
                "INTENT_API_RATE_LIMIT_PER_MINUTE", "120")),
        )


# --------------------------------------------------------------------------
# RFC 9457 problem+json
# --------------------------------------------------------------------------

class ApiProblem(Exception):
    def __init__(self, status: int, code: str, title: str,
                 detail: str = "", issues: list[dict] | None = None):
        super().__init__(title)
        self.status, self.code, self.title = status, code, title
        self.detail, self.issues = detail, issues or []


def _problem_response(problem: ApiProblem) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"urn:intent-to-config:problem:{problem.code}",
        "title": problem.title,
        "status": problem.status,
        "code": problem.code,
    }
    if problem.detail:
        body["detail"] = redact_config_line(problem.detail)
    if problem.issues:
        body["issues"] = problem.issues
    return JSONResponse(body, status_code=problem.status,
                        media_type="application/problem+json")


def _issue_dicts(exc: IntentValidationError) -> list[dict]:
    # Library messages are secret-safe by design; redact anyway.
    return [{"code": i.code, "path": i.path,
             "message": redact_config_line(i.message),
             "fix_hint": redact_config_line(i.fix_hint),
             "severity": i.severity.value} for i in exc.issues]


# --------------------------------------------------------------------------
# Request models (strict; unknown fields rejected)
# --------------------------------------------------------------------------

class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CompileOptions(_Strict):
    allow_ignored_fields: list[str] = Field(default_factory=list)
    renderer_version_pin: str | None = None


class DiffOptions(CompileOptions):
    expected_base_config_hash: str | None = None


class ValidateRequest(_Strict):
    intent: dict[str, Any] | str
    plugin_name: str = "cisco-iosxe"


class RenderRequest(ValidateRequest):
    options: CompileOptions = Field(default_factory=CompileOptions)


class DiffRequest(ValidateRequest):
    baseline: str | None = None
    baseline_format: str = "auto"
    options: DiffOptions = Field(default_factory=DiffOptions)


class RollbackRequest(ValidateRequest):
    baseline: str | None = None
    baseline_format: str = "auto"
    confirm_timeout_seconds: int = Field(default=300, ge=60, le=3600)
    options: CompileOptions = Field(default_factory=CompileOptions)


# --------------------------------------------------------------------------
# Input hardening beyond the library (depth/nodes/YAML alias budget)
# --------------------------------------------------------------------------

def _check_intent_input(intent: dict | str) -> None:
    if isinstance(intent, str):
        if len(intent.encode("utf-8")) > MAX_INTENT_BYTES:
            raise ApiProblem(413, "intent_too_large", "Intent too large",
                             f"intent exceeds {MAX_INTENT_BYTES} bytes")
        # YAML alias-expansion budget (billion-laughs guard); the library
        # safe-loads, this bounds anchor/alias fan-out before it parses.
        aliases = intent.count("*") + intent.count("&")
        if aliases > MAX_YAML_ALIASES:
            raise ApiProblem(422, "yaml_alias_budget", "Too many YAML aliases",
                             f"anchor/alias markers exceed {MAX_YAML_ALIASES}")
        return
    depth = nodes = 0
    stack: list[tuple[Any, int]] = [(intent, 1)]
    while stack:
        value, level = stack.pop()
        nodes += 1
        depth = max(depth, level)
        if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
            raise ApiProblem(422, "intent_too_deep", "Intent too deeply nested",
                             "intent exceeds depth/node budget")
        if isinstance(value, dict):
            stack.extend((v, level + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, level + 1) for v in value)


def _check_plugin(plugin_name: str) -> None:
    # Allowlist only: a request can never select/load arbitrary code.
    if plugin_name not in ALLOWLIST:
        raise ApiProblem(
            422, "plugin_not_allowlisted", "Plugin not allowlisted",
            f"plugin_name must be one of {sorted(ALLOWLIST)}; "
            "runtime plugin selection/loading is not supported")


def _check_baseline(baseline: str | None, config: ApiConfig) -> None:
    if baseline is not None and \
            len(baseline.encode("utf-8")) > config.max_baseline_bytes:
        raise ApiProblem(413, "baseline_too_large", "Baseline too large",
                         f"baseline exceeds {config.max_baseline_bytes} bytes; "
                         "raise INTENT_API_MAX_BASELINE_BYTES if intended")


def _versions(renderer_name: str | None = None,
              renderer_version: str | None = None) -> dict[str, Any]:
    versions: dict[str, Any] = {
        "api_version": API_VERSION,
        "service_version": __version__,
        "intent_schema_version": INTENT_SCHEMA_VERSION,
        "plugin_spi_version": PLUGIN_SPI_VERSION,
        "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
        "apply_plan_schema_version": APPLY_PLAN_SCHEMA_VERSION,
        "hash_algorithm_version": BASELINE_HASH_ALGORITHM_VERSION,
    }
    if renderer_name:
        versions["renderer_name"] = renderer_name
        versions["renderer_version"] = renderer_version
    return versions


# --------------------------------------------------------------------------
# Edge middleware: body-size limit, auth, rate limit, safe access log
# --------------------------------------------------------------------------

class _TokenBucket:
    """Per-process token bucket. NOT shared across replicas (documented)."""

    def __init__(self, per_minute: int):
        self.capacity = float(max(per_minute, 1))
        self.rate = self.capacity / 60.0
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0
            self._buckets[key] = (tokens, now)
            return False, max(1, int((1.0 - tokens) / self.rate) + 1)


class _EdgeMiddleware:
    """Pure ASGI: enforces size/auth/rate before routing, logs safely."""

    def __init__(self, app: Any, config: ApiConfig):
        self.app = app
        self.config = config
        self.bucket = _TokenBucket(config.rate_limit_per_minute)

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.monotonic()
        path = scope.get("path", "")
        method = scope.get("method", "")
        status = 500

        async def send_with_status(message: dict) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() != b"cache-control"]
                headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        try:
            body = b""
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body += message.get("body", b"")
                if len(body) > self.config.max_request_bytes:
                    await _problem_response(ApiProblem(
                        413, "request_too_large", "Request too large",
                        f"body exceeds {self.config.max_request_bytes} bytes; "
                        "raise INTENT_API_MAX_REQUEST_BYTES if intended")
                    )(scope, receive, send_with_status)
                    return
                if not message.get("more_body"):
                    break

            headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                       for k, v in scope.get("headers", [])}
            client_ip = (scope.get("client") or ("unknown",))[0]
            api_key = headers.get("x-api-key", "")
            if path not in PUBLIC_PATHS:
                if self.config.api_keys and not any(
                        hmac.compare_digest(api_key, key)
                        for key in self.config.api_keys):
                    await _problem_response(ApiProblem(
                        401, "unauthorized", "Unauthorized",
                        "valid X-API-Key header required")
                    )(scope, receive, send_with_status)
                    return
                bucket_key = ("key:" + hashlib.sha256(
                    api_key.encode()).hexdigest()[:16]) if api_key \
                    else f"ip:{client_ip}"
                allowed, retry = self.bucket.allow(bucket_key)
                if not allowed:
                    response = _problem_response(ApiProblem(
                        429, "rate_limited", "Too many requests",
                        "per-process rate limit exceeded; retry later"))
                    response.headers["Retry-After"] = str(retry)
                    await response(scope, receive, send_with_status)
                    return

            replayed = False

            async def replay() -> dict:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body,
                            "more_body": False}
                return await receive()

            await self.app(scope, replay, send_with_status)
        finally:
            # Safe access log: endpoint/status/duration/intent_hash only.
            # Never body, headers, query string, baseline, secrets, hashes.
            intent_hash = scope.get("state", {}).get("intent_hash", "-")
            logger.info("%s %s status=%d duration_ms=%d intent_hash=%s",
                        method, path, status,
                        int((time.monotonic() - started) * 1000), intent_hash)


# --------------------------------------------------------------------------
# App factory
# --------------------------------------------------------------------------

def create_app(config: ApiConfig | None = None) -> FastAPI:
    config = config or ApiConfig.from_env()
    if not config.api_keys:
        if config.host not in LOOPBACK_HOSTS:
            raise ValueError(
                "refusing to start: INTENT_API_KEYS is required for a "
                f"non-loopback bind ({config.host}); auth-disabled mode "
                "is loopback-only")
        logger.warning(
            "INTENT_API_KEYS not set: API auth DISABLED on loopback bind "
            "%s. Set INTENT_API_KEYS before exposing this service.",
            config.host)
    registry = default_registry()
    app = FastAPI(
        title="intent-to-config",
        version=__version__,
        description="Vendor-neutral intent -> typed config artifacts. "
                    "Stateless compiler; never pushes to devices. "
                    "Support state: generated, NOT device-verified (M5). "
                    "base_config_hash semantics: POST /v1/diff and "
                    "/v1/rollback_plan return base_config_hash in the "
                    "response body to the authorized caller only -- it is "
                    "sensitive (an equality oracle over device state) but "
                    "necessary so the caller can pass it back as "
                    "expected_base_config_hash. It is never logged, never "
                    "put in a URL, and never sent as an ETag or other "
                    "header. Callers may instead compute it themselves "
                    "per the standalone baseline-hash/1 spec "
                    "(docs/BASELINE-HASH.md; see GET /v1/version).")
    app.state.config = config
    app.state.registry = registry

    @app.exception_handler(ApiProblem)
    def _api_problem(_request: Request, exc: ApiProblem) -> JSONResponse:
        return _problem_response(exc)

    @app.exception_handler(IntentValidationError)
    def _intent_error(_request: Request,
                      exc: IntentValidationError) -> JSONResponse:
        return _problem_response(ApiProblem(
            422, "intent_validation_failed", "Intent validation failed",
            "see issues", issues=_issue_dicts(exc)))

    @app.exception_handler(UnsupportedFeatureError)
    def _unsupported(_request: Request,
                     exc: UnsupportedFeatureError) -> JSONResponse:
        return _problem_response(ApiProblem(
            422, "unsupported_feature", "Unsupported feature",
            redact_config_line(str(exc))))

    @app.exception_handler(RequestValidationError)
    def _request_error(_request: Request,
                       exc: RequestValidationError) -> JSONResponse:
        # Strip pydantic 'input'/'ctx': submitted values never echo back.
        issues = [{"code": str(e["type"]),
                   "path": "/" + "/".join(str(p) for p in e["loc"]),
                   "message": "invalid request field",
                   "fix_hint": "", "severity": "error"}
                  for e in exc.errors()]
        return _problem_response(ApiProblem(
            422, "request_validation_failed", "Request validation failed",
            "see issues", issues=issues))

    @app.exception_handler(StarletteHTTPException)
    def _http_error(_request: Request,
                    exc: StarletteHTTPException) -> JSONResponse:
        codes = {404: "not_found", 405: "method_not_allowed"}
        return _problem_response(ApiProblem(
            exc.status_code, codes.get(exc.status_code, "http_error"),
            "HTTP error"))

    @app.exception_handler(Exception)
    def _internal(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("internal error type=%s", type(exc).__name__)
        return _problem_response(ApiProblem(
            500, "internal_error", "Internal error"))

    def _result(request: Request, result: Any, plugin_name: str) -> dict:
        plugin = registry.get(plugin_name)
        request.state.intent_hash = result.plan.provenance.intent_hash
        return {"result": result.model_dump(mode="json"),
                "versions": _versions(plugin.name, plugin.version)}

    # -- health / metadata -------------------------------------------------
    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "versions": _versions()}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        # Readiness = can actually serve: every allowlisted plugin is
        # registered and its capability declaration builds, and the
        # intent JSON Schema generates. Failure detail stays server-side.
        checks = {"plugins": False, "schemas": False}
        try:
            names = registry.names()
            checks["plugins"] = set(names) == set(ALLOWLIST) and all(
                registry.get(name).capability_declaration() is not None
                for name in names)
        except Exception:
            logger.error("readyz plugin check failed")
        try:
            checks["schemas"] = bool(
                IntentDocument.model_json_schema().get("properties"))
        except Exception:
            logger.error("readyz schema check failed")
        ready = all(checks.values())
        return JSONResponse(
            {"status": "ready" if ready else "not_ready",
             "checks": checks, "plugins": registry.names(),
             "versions": _versions()},
            status_code=200 if ready else 503)

    @app.get("/v1/version")
    def version() -> dict:
        return {"versions": _versions(),
                "baseline_hash": {
                    "algorithm_version": BASELINE_HASH_ALGORITHM_VERSION,
                    "spec": "docs/BASELINE-HASH.md",
                    "return_semantics":
                        "base_config_hash is returned in the /v1/diff and "
                        "/v1/rollback_plan response body to the authorized "
                        "caller only (sensitive-but-necessary for "
                        "expected_base_config_hash); never logged, never "
                        "in a URL or ETag/header. Callers may compute it "
                        "themselves per the spec."},
                "renderers": [{"plugin_name": name,
                               "renderer_version": registry.get(name).version}
                              for name in registry.names()]}

    @app.get("/v1/vendors")
    def vendors() -> dict:
        return {"vendors": [
            {"plugin_name": name,
             "renderer_version": registry.get(name).version,
             "target": registry.get(name).target.model_dump(mode="json")}
            for name in registry.names()],
            "versions": _versions()}

    @app.get("/v1/capabilities")
    def capabilities(plugin_name: str | None = None) -> dict:
        names = registry.names()
        if plugin_name is not None:
            _check_plugin(plugin_name)
            names = [plugin_name]
        return {"capabilities": {
            name: registry.get(name).capability_declaration()
            .model_dump(mode="json") for name in names},
            "versions": _versions()}

    @app.get("/v1/schemas/{schema_version}")
    def schema(schema_version: str) -> dict:
        if schema_version != INTENT_SCHEMA_VERSION:
            raise ApiProblem(404, "schema_not_found", "Schema not found",
                             f"available: {INTENT_SCHEMA_VERSION}")
        doc = IntentDocument.model_json_schema()
        doc["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        doc["title"] = "IntentDocument"
        return {"schema": doc, "versions": _versions()}

    # -- compile operations (sync def -> threadpool, never blocks loop) ---
    @app.post("/v1/validate")
    def validate(request: Request, body: ValidateRequest) -> dict:
        _check_plugin(body.plugin_name)
        _check_intent_input(body.intent)
        plugin = registry.get(body.plugin_name)
        result = validate_intent(
            body.intent, capability=plugin.capability_declaration())
        request.state.intent_hash = result.provenance.intent_hash
        return {"result": {
                    "ok": result.ok,
                    "document": result.document.model_dump(
                        mode="json", exclude_none=True),
                    "issues": [i.model_dump(mode="json")
                               for i in result.issues],
                    "safety_findings": [f.model_dump(mode="json")
                                        for f in result.safety_findings],
                    "provenance": result.provenance.model_dump(mode="json")},
                "versions": _versions(plugin.name, plugin.version)}

    @app.post("/v1/render")
    def render(request: Request, body: RenderRequest) -> dict:
        _check_plugin(body.plugin_name)
        _check_intent_input(body.intent)
        result = compile_intent(
            body.intent, operation=Operation.RENDER, registry=registry,
            plugin_name=body.plugin_name,
            allow_ignored_fields=body.options.allow_ignored_fields,
            renderer_version_pin=body.options.renderer_version_pin)
        return _result(request, result, body.plugin_name)

    @app.post("/v1/remove")
    def remove(request: Request, body: RenderRequest) -> dict:
        _check_plugin(body.plugin_name)
        _check_intent_input(body.intent)
        result = compile_intent(
            body.intent, operation=Operation.REMOVE, registry=registry,
            plugin_name=body.plugin_name,
            allow_ignored_fields=body.options.allow_ignored_fields,
            renderer_version_pin=body.options.renderer_version_pin)
        return _result(request, result, body.plugin_name)

    @app.post("/v1/diff", description=(
        "Diff intent vs caller-supplied baseline. The response body "
        "returns base_config_hash to the authorized caller only "
        "(sensitive; needed for expected_base_config_hash); it is never "
        "logged, in a URL, or in an ETag/header. Spec: "
        "docs/BASELINE-HASH.md (baseline-hash/1)."))
    def diff(request: Request, body: DiffRequest) -> dict:
        _check_plugin(body.plugin_name)
        _check_intent_input(body.intent)
        _check_baseline(body.baseline, config)
        result = diff_intent(
            body.intent, body.baseline, plugin_name=body.plugin_name,
            registry=registry, baseline_format=body.baseline_format,
            max_baseline_bytes=config.max_baseline_bytes,
            expected_base_config_hash=body.options.expected_base_config_hash,
            allow_ignored_fields=body.options.allow_ignored_fields,
            renderer_version_pin=body.options.renderer_version_pin)
        return _result(request, result, body.plugin_name)

    @app.post("/v1/rollback_plan", description=(
        "Rollback plan (distinct from remove). Same base_config_hash "
        "return semantics as /v1/diff: response body to the authorized "
        "caller only, never logged/URL/ETag. Spec: "
        "docs/BASELINE-HASH.md (baseline-hash/1)."))
    def rollback(request: Request, body: RollbackRequest) -> dict:
        _check_plugin(body.plugin_name)
        _check_intent_input(body.intent)
        _check_baseline(body.baseline, config)
        result = rollback_plan(
            body.intent, body.baseline, plugin_name=body.plugin_name,
            registry=registry, baseline_format=body.baseline_format,
            max_baseline_bytes=config.max_baseline_bytes,
            allow_ignored_fields=body.options.allow_ignored_fields,
            renderer_version_pin=body.options.renderer_version_pin,
            confirm_timeout_seconds=body.confirm_timeout_seconds)
        return _result(request, result, body.plugin_name)

    app.add_middleware(_EdgeMiddleware, config=config)
    return app


app = create_app()


def main() -> None:
    """Console entry: intent-to-config-api (env host/port, loopback default)."""
    import uvicorn

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = ApiConfig.from_env()
    if not config.api_keys and config.host not in LOOPBACK_HOSTS:
        raise SystemExit(
            "refusing to start: set INTENT_API_KEYS for a non-loopback "
            f"bind ({config.host}); auth-disabled mode is loopback-only")
    # access_log off: uvicorn would log URLs; our middleware logs safely.
    uvicorn.run(create_app(config), host=config.host, port=config.port,
                access_log=False)


if __name__ == "__main__":
    main()
