from __future__ import annotations

import asyncio
import io
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.coordination import InMemoryCoordinator
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.runtime_ops import (
    RuntimeOpsManager,
    RuntimeOpsMiddleware,
    StructuredJsonLogger,
)
from semantic_trust_plane.sdk import AsyncTrustPlaneClient, TrustPlaneClient, TrustPlaneError
from semantic_trust_plane.storage import SQLiteStorageBackend
from semantic_trust_plane.streaming_guard import (
    StreamGuardConfig,
    StreamingSemanticGuard,
    verify_streaming_receipt,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# R4: /healthz, /readyz, /metrics Histograms, Structured JSON Logs
# ---------------------------------------------------------------------------


def test_healthz_readyz_degraded_checks_prometheus_histograms_and_json_logs(
    tmp_path: Path,
) -> None:
    log_sink: list[dict[str, Any]] = []
    ops = RuntimeOpsManager(logger=StructuredJsonLogger(sink=log_sink))
    storage = SQLiteStorageBackend(tmp_path / "ops.sqlite")
    coord = InMemoryCoordinator()

    app = create_app(
        repo_root=REPO_ROOT,
        storage_backend=storage,
        coordinator=coord,
        runtime_ops=ops,
    )
    client = TestClient(app)

    try:
        # 1. /healthz and /readyz healthy (200)
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "alive"
        assert hz.json()["version"] == "8.0.0"

        tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        rz = client.get("/readyz", headers={"traceparent": tp, "X-Tenant-ID": "org-us"})
        assert rz.status_code == 200
        rz_body = rz.json()
        assert rz_body["status"] == "ready"
        assert rz_body["checks"]["storage"]["ok"] is True
        assert rz_body["checks"]["coordinator"]["ok"] is True
        assert rz_body["checks"]["kms"]["ok"] is True
        assert rz_body["checks"]["okf_attestation"]["ok"] is True

        # 2. Histogram & Structured JSON log with W3C traceparent + tenant_id
        snap = ops.histogram.snapshot()
        assert snap["count"] >= 2
        assert snap["tenant_requests"].get("org-us", 0) >= 1

        stream_buf = io.StringIO()
        direct_sink: list[dict[str, Any]] = []
        json_logger = StructuredJsonLogger(sink=direct_sink, stream=stream_buf)
        wrapped_app = RuntimeOpsMiddleware(app, runtime_ops=ops, logger=json_logger)
        wrapped_client = TestClient(wrapped_app)
        r_wrapped = wrapped_client.get("/healthz", headers={"traceparent": tp, "X-Tenant-ID": "org-us"})
        assert r_wrapped.status_code == 200
        assert len(direct_sink) == 1
        logged = json.loads(stream_buf.getvalue().strip().splitlines()[-1])
        assert logged["path"] == "/healthz"
        assert logged["traceparent"] == tp
        assert logged["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
        assert logged["tenant_id"] == "org-us"
        assert logged["status_code"] == 200

        # 3. /metrics exposes Prometheus histograms (p50/p95/p99), active streams, tenant metrics
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        m_text = metrics_resp.text
        assert "semantic_trust_request_duration_ms_bucket" in m_text
        assert 'semantic_trust_request_latency_quantile{quantile="0.5"}' in m_text
        assert 'semantic_trust_request_latency_quantile{quantile="0.95"}' in m_text
        assert 'semantic_trust_request_latency_quantile{quantile="0.99"}' in m_text
        assert "semantic_trust_active_streams" in m_text
        assert 'semantic_trust_tenant_requests_total{tenant_id="org-us"}' in m_text

        # 4. /readyz returns 503 when coordinator fails
        orig_ping = coord.ping
        coord.ping = lambda: (False, "redis:down")  # type: ignore[method-assign]
        rz_bad_coord = client.get("/readyz")
        assert rz_bad_coord.status_code == 503
        assert rz_bad_coord.json()["checks"]["coordinator"]["ok"] is False
        coord.ping = orig_ping  # type: ignore[method-assign]

        # 5. /readyz returns 503 when storage fails
        orig_sping = storage.ping
        storage.ping = lambda: (False, "sqlite:closed")  # type: ignore[method-assign]
        rz_bad_stor = client.get("/readyz")
        assert rz_bad_stor.status_code == 503
        assert rz_bad_stor.json()["checks"]["storage"]["ok"] is False
        storage.ping = orig_sping  # type: ignore[method-assign]

        # 6. /readyz returns 503 when draining
        ops.drain_active_streams()
        rz_draining = client.get("/readyz")
        assert rz_draining.status_code == 503
        assert rz_draining.json()["draining"] is True
        assert rz_draining.json()["checks"]["not_draining"]["ok"] is False
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# R4 + R6: 50+ Concurrent SSE Streams & SIGTERM Partial Receipt Drain
# ---------------------------------------------------------------------------


def test_fifty_plus_concurrent_sse_streams_and_sigterm_partial_receipt_drain(
    tmp_path: Path,
) -> None:
    ops = RuntimeOpsManager()
    storage = SQLiteStorageBackend(tmp_path / "sse_50.sqlite")
    app = create_app(
        repo_root=REPO_ROOT,
        storage_backend=storage,
        runtime_ops=ops,
    )

    async def _run_concurrent_streams() -> list[dict[str, Any]]:
        transport = httpx.ASGITransport(app=app)
        async with AsyncTrustPlaneClient(
            base_url="http://testserver",
            transport=transport,
            timeout=30.0,
        ) as sdk:
            async def _one(i: int) -> dict[str, Any]:
                events = []
                async for ev in sdk.astream_govern(
                    chunks=[f"Revenue summary #{i}", f"Contact bob{i}@acme.com"],
                    stream_id=f"STRM-CONC-{i:03d}",
                    concept_id="concept.net_revenue",
                    tenant_id="org-us",
                ):
                    events.append(ev)
                return {
                    "stream_id": f"STRM-CONC-{i:03d}",
                    "events": [e.event for e in events],
                    "receipt": next((e.data for e in events if e.event == "receipt_checkpoint"), None),
                }

            return await asyncio.gather(*[_one(i) for i in range(52)])

    try:
        results = asyncio.run(_run_concurrent_streams())
        assert len(results) == 52
        for res in results:
            assert "stream_started" in res["events"]
            assert "chunk" in res["events"]
            assert "receipt_checkpoint" in res["events"]
            rcpt = res["receipt"]
            assert rcpt is not None
            assert rcpt["zero_raw_pii"] is True
            ok_sig, reason = verify_streaming_receipt(rcpt)
            assert ok_sig is True, reason
        assert ops.active_stream_count == 0

        # SIGTERM drain: register 3 active guards mid-stream and flush signed partial receipts
        signer = Ed25519KeyPair.generate(key_id="drain-test-key")
        ledger = ReceiptLedger(storage_backend=storage, isolate_tenants=True)
        for idx in range(3):
            cfg = StreamGuardConfig(
                stream_id=f"STRM-ACTIVE-{idx}",
                stream_type="token",
                principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
                concept_id="concept.net_revenue",
                tenant_id="org-us",
            )
            guard = StreamingSemanticGuard(cfg, repo_root=REPO_ROOT, ledger=ledger, signer=signer)
            asyncio.run(
                guard.process_chunk(
                    {"seq": 0, "kind": "token", "content": f"Partial chunk {idx} for alice@example.com"}
                )
            )
            ops.register_stream(cfg.stream_id, guard)

        assert ops.active_stream_count == 3
        flushed = ops.drain_active_streams(timeout_seconds=5.0)
        assert len(flushed) == 3
        assert ops.draining is True
        assert ops.active_stream_count == 0
        for rcpt_dict in flushed:
            assert rcpt_dict["chunk_count"] == 1
            assert rcpt_dict["zero_raw_pii"] is True
            ok_sig, reason = verify_streaming_receipt(rcpt_dict)
            assert ok_sig is True, reason
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# R4: CLI doctor --production, Dockerfile, docker-compose.ha.yml, Helm Chart
# ---------------------------------------------------------------------------


def test_cli_doctor_production_and_ha_packaging_manifests(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    # 1. Dev defaults -> doctor --production exits 1
    for var in (
        "SEMANTIC_AUTH_ENFORCED",
        "SEMANTIC_JWT_SECRET",
        "SEMANTIC_STORAGE_DSN",
        "SEMANTIC_POSTGRES_DSN",
        "SEMANTIC_RECEIPT_DB",
        "SEMANTIC_REDIS_URL",
        "REDIS_URL",
        "SEMANTIC_COORDINATOR",
        "SEMANTIC_KMS_MASTER_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    rc_dev = cli_main(["--repo-root", str(REPO_ROOT), "doctor", "--production"])
    assert rc_dev == 1
    out_dev = json.loads(capsys.readouterr().out)
    assert out_dev["passed"] is False

    # 2. Production-configured env -> doctor --production exits 0
    monkeypatch.setenv("SEMANTIC_AUTH_ENFORCED", "1")
    monkeypatch.setenv("SEMANTIC_JWT_SECRET", "prod-jwt-secret-at-least-32-bytes-long")
    monkeypatch.setenv("SEMANTIC_RECEIPT_DB", str(tmp_path / "prod_ledger.sqlite"))
    monkeypatch.setenv("SEMANTIC_REDIS_URL", "redis://redis.internal:6379/0")
    monkeypatch.setenv("SEMANTIC_KMS_MASTER_KEY", "prod-kms-master-key-32-bytes-secure")

    rc_prod = cli_main(["--repo-root", str(REPO_ROOT), "doctor", "--production"])
    assert rc_prod == 0
    out_prod = json.loads(capsys.readouterr().out)
    assert out_prod["passed"] is True
    assert out_prod["checks_passed"] == out_prod["checks_total"]

    # 3. Dockerfile + docker-compose.ha.yml + Helm chart structural checks
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "AS ts-sdk-builder" in dockerfile
    assert "AS py-builder" in dockerfile
    assert "USER 10001" in dockerfile
    assert "/healthz" in dockerfile

    compose = yaml.safe_load((REPO_ROOT / "deploy" / "docker-compose.ha.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    for svc in ("postgres", "redis", "trustplane-1", "trustplane-2", "prometheus"):
        assert svc in services
    assert "/readyz" in json.dumps(services["trustplane-1"]["healthcheck"])

    helm_dir = REPO_ROOT / "deploy" / "helm" / "semantic-trust-plane"
    chart = yaml.safe_load((helm_dir / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["version"] == "8.0.0"
    assert chart["appVersion"] == "8.0.0"
    values = yaml.safe_load((helm_dir / "values.yaml").read_text(encoding="utf-8"))
    assert values["image"]["tag"] == "8.0.0"
    assert values["networkPolicy"]["enabled"] is True

    dep_tmpl = (helm_dir / "templates" / "deployment.yaml").read_text(encoding="utf-8")
    assert "/healthz" in dep_tmpl
    assert "/readyz" in dep_tmpl
    netpol_tmpl = (helm_dir / "templates" / "networkpolicy.yaml").read_text(encoding="utf-8")
    assert "kind: NetworkPolicy" in netpol_tmpl
    extsec_tmpl = (helm_dir / "templates" / "externalsecret.yaml").read_text(encoding="utf-8")
    assert "kind: ExternalSecret" in extsec_tmpl


# ---------------------------------------------------------------------------
# R5 + R7: OpenAPI 3.1 Parity, Python/TS SDKs, /app SPA & docs/index.html
# ---------------------------------------------------------------------------


def test_frozen_openapi_parity_python_sdk_ts_sdk_and_web_spa_serving() -> None:
    app = create_app(repo_root=REPO_ROOT)

    # 1. Frozen docs/openapi.json parity with create_app().openapi()
    frozen_path = REPO_ROOT / "docs" / "openapi.json"
    assert frozen_path.is_file()
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    assert frozen["openapi"] == "3.1.0"
    assert frozen["info"]["version"] == "8.0.0"

    live = app.openapi()
    assert set(frozen["paths"].keys()) == set(live["paths"].keys())

    # 2. Python TrustPlaneClient: retries on 503, W3C traceparent, X-Tenant-ID, TrustPlaneError, external client non-closure
    attempts = 0

    def _retry_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        assert request.headers.get("X-Tenant-ID") == "org-us"
        tp = request.headers.get("traceparent", "")
        assert tp.startswith("00-") and len(tp.split("-")) == 4
        if attempts == 1:
            return httpx.Response(503, json={"detail": "transient_503"})
        if request.url.path == "/v1/forbidden-test":
            return httpx.Response(403, json={"detail": "CROSS_TENANT_FORBIDDEN"})
        return httpx.Response(200, json={"status": "alive", "version": "8.0.0", "draining": False, "active_streams": 0})

    ext_client = httpx.Client(transport=httpx.MockTransport(_retry_handler))
    sdk = TrustPlaneClient(
        base_url="http://mock.local",
        api_key="stp-key-alice-analyst",
        tenant_id="org-us",
        max_retries=2,
        retry_backoff_seconds=0.001,
        client=ext_client,
    )
    hz = sdk.healthz()
    assert hz.status == "alive" and attempts == 2

    with pytest.raises(TrustPlaneError) as exc_info:
        sdk._request("GET", "/v1/forbidden-test")
    assert exc_info.value.status_code == 403
    assert "CROSS_TENANT_FORBIDDEN" in exc_info.value.detail

    sdk.close()
    assert ext_client.is_closed is False
    ext_client.close()

    # 3. TypeScript @trustplane/sdk npm test
    npm_exe = shutil.which("npm")
    assert npm_exe is not None
    ts_res = subprocess.run(
        [npm_exe, "test"],
        cwd=str(REPO_ROOT / "sdk" / "typescript"),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert ts_res.returncode == 0, ts_res.stdout + "\n" + ts_res.stderr

    # 4. GET /app + /assets/... serve web/dist cleanly with docs/index.html intact
    web_dist = REPO_ROOT / "web" / "dist"
    assert (web_dist / "index.html").is_file()
    asset_files = list((web_dist / "assets").glob("*.js"))
    assert len(asset_files) >= 1
    first_js = asset_files[0].name

    client = TestClient(app)
    r_app = client.get("/app")
    assert r_app.status_code == 200
    assert "text/html" in r_app.headers.get("content-type", "")

    r_asset = client.get(f"/assets/{first_js}")
    assert r_asset.status_code == 200
    assert len(r_asset.content) > 100

    # Path traversal blocked
    r_trav = client.get("/assets/..%2F..%2Fpyproject.toml")
    assert r_trav.status_code in {403, 404}

    # docs/index.html preserved cleanly
    docs_index = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "SEMANTIC TRUST PLANE" in docs_index
