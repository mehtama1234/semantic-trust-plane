from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from semantic_trust_plane.api import create_app
from semantic_trust_plane.coordination import InMemoryCoordinator, RedisCoordinator
from semantic_trust_plane.models import Principal
from semantic_trust_plane.runtime_ops import RuntimeOpsManager
from semantic_trust_plane.storage import SQLiteStorageBackend
from semantic_trust_plane.streaming_guard import (
    StreamGuardConfig,
    StreamingSemanticGuard,
    verify_streaming_receipt,
)
from semantic_trust_plane.tenancy import (
    TenantContext,
    reset_current_tenant,
    set_current_tenant,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FailingRedisStub:
    """Minimal Redis stub supporting ping/subscribe fallback failure testing."""

    def __init__(self, fail_exc: Exception | None = None) -> None:
        self.fail_exc = fail_exc

    def _maybe_fail(self) -> None:
        if self.fail_exc is not None:
            raise self.fail_exc

    def ping(self) -> bool:
        self._maybe_fail()
        return True

    def incr(self, key: str) -> int:
        self._maybe_fail()
        return 1

    def get(self, key: str) -> str | None:
        self._maybe_fail()
        return None

    def publish(self, channel: str, payload_json: str) -> int:
        self._maybe_fail()
        return 1


def test_sigterm_drain_persists_partial_receipt_in_guard_tenant_partition_not_default(
    tmp_path: Path,
) -> None:
    """Regression: drain_active_streams() outside request TenantContext must persist to guard's tenant_id."""
    storage = SQLiteStorageBackend(tmp_path / "drain_tenant_isolation.sqlite")
    ops = RuntimeOpsManager()
    app = create_app(
        repo_root=REPO_ROOT,
        storage_backend=storage,
        runtime_ops=ops,
        tenancy_enforced=True,
    )
    try:
        app.state.tenant_registry.register_tenant("tenant-alpha", org_id="tenant-alpha")

        tok = set_current_tenant(
            TenantContext(
                tenant_id="tenant-alpha",
                org_id="tenant-alpha",
                user_id="alice",
                role="finance_analyst",
                enforced=True,
            )
        )
        try:
            cfg = StreamGuardConfig(
                stream_id="STRM-DRAIN-TENANT-ALPHA",
                stream_type="token",
                principal=Principal(user_id="alice", role="finance_analyst", org_id="tenant-alpha"),
                enforce_attestation=False,
                redact_pii=True,
                tenant_id="tenant-alpha",
            )
            guard = StreamingSemanticGuard(
                cfg,
                repo_root=REPO_ROOT,
                ledger=app.state.engine.ledger,
                signer=app.state.container.bundle_signer,
                telemetry=app.state.container.telemetry,
                tenant_id="tenant-alpha",
            )
            asyncio.run(guard.process_chunk("Quarterly revenue chunk for tenant-alpha"))
        finally:
            reset_current_tenant(tok)

        ops.register_stream(guard.stream_id, guard)

        # Simulate SIGTERM / lifespan drain outside any active request TenantContext
        flushed = ops.drain_active_streams(timeout_seconds=5.0)
        assert len(flushed) == 1
        rcpt = flushed[0]
        ok, msg = verify_streaming_receipt(rcpt)
        assert ok is True, msg
        assert rcpt["tenant_id"] == "tenant-alpha"

        alpha_rows = storage.list_receipts("tenant-alpha")
        default_rows = storage.list_receipts("default")
        assert any(
            r["payload"].get("stream_id") == guard.stream_id for r in alpha_rows
        ), "Drained receipt missing from tenant-alpha ledger partition"
        assert not any(
            r["payload"].get("stream_id") == guard.stream_id for r in default_rows
        ), "Drained receipt leaked into default tenant ledger partition"
    finally:
        storage.close()


def test_redis_coordinator_unsubscribe_also_unsubscribes_fallback_during_failover() -> None:
    """Regression: unsubscribed callbacks must not continue firing on fallback during Redis outage."""
    redis_stub = _FailingRedisStub(fail_exc=ConnectionError("simulated redis outage"))
    fallback = InMemoryCoordinator()
    coord = RedisCoordinator(client=redis_stub, fallback=fallback)

    events: list[dict[str, Any]] = []
    sub_id = coord.subscribe("crl:invalidate", lambda msg: events.append(msg))

    v1 = coord.invalidate_crl(tenant_id="tenant-alpha", reason="during_outage_1")
    assert v1 == 1
    assert len(events) == 1

    coord.unsubscribe(sub_id)
    v2 = coord.invalidate_crl(tenant_id="tenant-alpha", reason="after_unsubscribe")
    assert v2 == 2
    assert len(events) == 1, f"Unsubscribed callback still fired on fallback: {events}"
