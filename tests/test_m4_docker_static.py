"""M4-exit P0-1: Docker static hardening audit.

No Docker/Podman in the dev env, so the image is not built here;
these tests parse Dockerfile/compose.yaml and lock the traps Qwen
named. Live build/run/parity steps: docs/M4-DOCKER-VERIFY.md.
"""

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text()
COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text())
API = COMPOSE["services"]["api"]


def test_healthcheck_uses_python_urllib_not_curl_wget():
    # python:*-slim ships neither curl nor wget (comments may name them).
    instructions = "\n".join(
        ln for ln in DOCKERFILE.splitlines()
        if not ln.lstrip().startswith("#"))
    assert "curl" not in instructions and "wget" not in instructions
    health = re.search(r"HEALTHCHECK.*?(?=\nCMD )", DOCKERFILE, re.S)
    assert health, "HEALTHCHECK missing"
    assert "python -c" in health.group(0)
    assert "urllib.request" in health.group(0)
    assert "/healthz" in health.group(0)
    assert "INTENT_API_PORT" in health.group(0)  # honours port override


def test_api_extra_and_no_bytecode_or_cache_writes():
    assert 'pip install ".[api]"' in DOCKERFILE  # fastapi/uvicorn extra
    assert "PYTHONDONTWRITEBYTECODE=1" in DOCKERFILE
    assert "PIP_NO_CACHE_DIR=1" in DOCKERFILE
    # Read-only root: home/cache must point at the tmpfs, not /root.
    assert "HOME=/tmp" in DOCKERFILE
    assert "XDG_CACHE_HOME=/tmp/.cache" in DOCKERFILE


def test_non_root_user_and_container_bind():
    users = re.findall(r"^USER (\S+)$", DOCKERFILE, re.M)
    assert users and users[-1] not in ("root", "0")
    assert "useradd" in DOCKERFILE and "--uid 10001" in DOCKERFILE
    # App binds all interfaces inside the container; key then required.
    assert "INTENT_API_HOST=0.0.0.0" in DOCKERFILE
    assert "INTENT_API_KEYS" in DOCKERFILE  # requirement documented


def test_compose_loopback_publish_and_hardening():
    ports = [str(p) for p in API["ports"]]
    assert ports == ["127.0.0.1:8000:8000"]  # host loopback only
    assert API["read_only"] is True
    assert API["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in API["security_opt"]
    assert any(str(t).startswith("/tmp") for t in API["tmpfs"])
    # Key is mandatory interpolation, never a baked-in default.
    keys = API["environment"]["INTENT_API_KEYS"]
    assert keys.startswith("${INTENT_API_KEYS:?")
    assert "INTENT_API_HOST" not in API["environment"]  # image sets it


def test_single_line_up_and_verify_doc():
    compose_text = (ROOT / "compose.yaml").read_text()
    assert "docker compose up --build" in compose_text
    verify = (ROOT / "docs" / "M4-DOCKER-VERIFY.md").read_text()
    for needle in ("docker build -t intent-to-config:m4 .",
                   "docker compose up --build -d",
                   "/readyz", "examples/api_client.py",
                   "127.0.0.1:8000->8000", "uid=10001",
                   "docker compose down"):
        assert needle in verify, needle
