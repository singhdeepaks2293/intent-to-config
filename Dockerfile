FROM python:3.12-slim

# PYTHONDONTWRITEBYTECODE + PIP_NO_CACHE_DIR: nothing needs a writable
# filesystem at runtime (compose runs read_only with a tmpfs /tmp).
# HOME/XDG_CACHE_HOME point at /tmp so any library probing for a home
# or cache dir works for the no-home system user under read-only root.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HOME=/tmp XDG_CACHE_HOME=/tmp/.cache

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# [api] extra is required: fastapi/uvicorn are not core dependencies.
RUN pip install ".[api]" \
    && useradd --system --no-create-home --uid 10001 appuser
USER appuser

# Container bind is 0.0.0.0, so INTENT_API_KEYS is REQUIRED (the service
# refuses auth-disabled non-loopback). Publish the port on loopback only
# (see compose.yaml) and terminate TLS at your reverse proxy.
ENV INTENT_API_HOST=0.0.0.0 INTENT_API_PORT=8000
EXPOSE 8000
# python:*-slim has no curl/wget; healthcheck uses stdlib urllib and
# honours INTENT_API_PORT if overridden.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('INTENT_API_PORT', '8000'), timeout=2)"
CMD ["intent-to-config-api"]
