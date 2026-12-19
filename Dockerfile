# ── Build stage ──────────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Copy everything needed for the package build
COPY pyproject.toml README.md ./
COPY midnight_monkey/ ./midnight_monkey/

# Non-editable install — correct for production containers
RUN uv pip install --system .

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

WORKDIR /app

# Cloud SQL Auth Proxy needs ca-certificates; curl for health checks
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.12 /usr/local/lib/python3.12
COPY --from=builder /usr/local/bin /usr/local/bin

# App source
COPY midnight_monkey/ ./midnight_monkey/
COPY site/ ./site/
COPY config/ ./config/
COPY migrations/ ./migrations/
COPY alembic.ini .

# Non-root user
RUN useradd -r -s /bin/false mmapp
USER mmapp

# config/ is at /app/config — override default which resolves via __file__ to site-packages
ENV CONFIG_DIR=/app/config

EXPOSE 8080

# Cloud Run uses PORT env var; default to 8080
CMD ["sh", "-c", "uvicorn midnight_monkey.api.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 2"]
