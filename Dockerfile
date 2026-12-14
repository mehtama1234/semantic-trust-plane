# Stage 1: Build @trustplane/sdk TypeScript package
FROM node:20-slim AS ts-sdk-builder
WORKDIR /build/sdk/typescript
COPY sdk/typescript/package.json ./
RUN npm install --no-audit --no-fund
COPY sdk/typescript/ ./
RUN npm run build

# Stage 2: Build semantic-trust-plane Python wheel
FROM python:3.12-slim AS py-builder
WORKDIR /build
RUN pip install --no-cache-dir build wheel
COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN python -m build --wheel --outdir /dist

# Stage 3: Minimal hardened production runtime (UID 10001)
FROM python:3.12-slim AS runtime
WORKDIR /app

RUN groupadd --gid 10001 trustplane \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home trustplane

COPY --from=py-builder /dist/*.whl /tmp/wheels/
RUN for w in /tmp/wheels/*.whl; do pip install --no-cache-dir "${w}[postgres,redis]"; done \
    && rm -rf /tmp/wheels

COPY okf/ ./okf/
COPY ossie/ ./ossie/
COPY fixtures/ ./fixtures/
COPY docs/ ./docs/
COPY src/semantic_trust_plane/storage/migrations/ ./src/semantic_trust_plane/storage/migrations/
COPY --from=ts-sdk-builder /build/sdk/typescript/dist/ ./sdk/typescript/dist/
COPY web/dist/ ./web/dist/

RUN chown -R 10001:10001 /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SEMANTIC_REPO_ROOT=/app \
    SEMANTIC_AUTH_ENFORCED=1 \
    SEMANTIC_TENANCY_ENFORCED=1

USER 10001
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).read()" || exit 1

CMD ["uvicorn", "semantic_trust_plane.api:app", "--host", "0.0.0.0", "--port", "8000"]
