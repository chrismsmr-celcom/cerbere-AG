# syntax=docker/dockerfile:1.7

# Build the dashboard in the image. Operators never need Node.js or npm.
FROM node:22-bookworm-slim AS dashboard
WORKDIR /build/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Python dependency builder
# -----------------------------------------------------------------------------
FROM python:3.13-slim AS builder

WORKDIR /build
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"

RUN python -m venv "${VIRTUAL_ENV}" && mkdir -p /app/models
COPY requirements.txt requirements-ml.txt ./

RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --upgrade pip setuptools wheel && \
    pip install --prefer-binary -r requirements.txt

ARG INSTALL_ML=false
RUN --mount=type=cache,target=/root/.cache/pip \
    if [ "${INSTALL_ML}" = "true" ]; then \
        pip install --prefer-binary -r requirements-ml.txt; \
    fi

ARG PRELOAD_MODEL=false
ARG MODEL_NAME=protectai/deberta-v3-base-prompt-injection-v2
RUN --mount=type=cache,target=/root/.cache/pip \
    --mount=type=cache,target=/root/.cache/huggingface \
    if [ "${PRELOAD_MODEL}" = "true" ]; then \
        if [ "${INSTALL_ML}" != "true" ]; then \
            echo "PRELOAD_MODEL=true requires INSTALL_ML=true" >&2; exit 1; \
        fi; \
        pip install --prefer-binary huggingface-hub && \
        python -c "from huggingface_hub import snapshot_download; snapshot_download('${MODEL_NAME}', local_dir='/app/models/prompt-injection')"; \
    fi

# -----------------------------------------------------------------------------
# Runtime
# -----------------------------------------------------------------------------
FROM python:3.13-slim AS runtime

LABEL maintainer="Christopher Dikesa <chris@agentguard.dev>" \
      org.opencontainers.image.title="Cerbere AG" \
      org.opencontainers.image.description="Self-hosted runtime security for AI agents"

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 curl tini ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r agentguard -g 1001 \
    && useradd -r -u 1001 -g agentguard -d /app -s /sbin/nologin agentguard \
    && mkdir -p /data /app/models /tmp/agentguard \
    && chown -R agentguard:agentguard /data /app /tmp/agentguard

WORKDIR /app

COPY --from=builder --chown=agentguard:agentguard /opt/venv /opt/venv
COPY --from=builder --chown=agentguard:agentguard /app/models /app/models

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    PORT=8080 \
    AGENTGUARD_DB_TYPE=sqlite \
    AGENTGUARD_DB_PATH=/data/agentguard.db \
    AGENTGUARD_LOG_LEVEL=INFO \
    WEB_CONCURRENCY=2 \
    GUNICORN_THREADS=4

COPY --chown=agentguard:agentguard collector/ ./collector/
COPY --from=dashboard --chown=agentguard:agentguard /build/collector/static/app/ ./collector/static/app/
COPY --chown=agentguard:agentguard agentguard/ ./agentguard/
COPY --chown=agentguard:agentguard policy/ ./policy/
COPY --chown=agentguard:agentguard policies/ ./policies/
COPY --chown=agentguard:agentguard ee/ ./ee/
COPY --chown=agentguard:agentguard wsgi.py taint.py judges.py agentguard_ml.py agentguard_sdk.py ./

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8080}/healthz" || exit 1

EXPOSE 8080
USER agentguard
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-8080} --workers ${WEB_CONCURRENCY:-2} --threads ${GUNICORN_THREADS:-4} --timeout 120 --keep-alive 5 --max-requests 1000 --max-requests-jitter 100 --worker-class gthread --access-logfile - --error-logfile - --capture-output wsgi:app"]
