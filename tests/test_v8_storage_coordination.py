from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

import pytest

import semantic_trust_plane
from semantic_trust_plane.coordination import (
    CoordinatorUnavailableError,
    InMemoryCoordinator,
    RedisCoordinator,
)
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.plugins import PLUGIN_GROUPS, PluginRegistry
from semantic_trust_plane.storage import PostgresStorageBackend, SQLiteStorageBackend
from semantic_trust_plane.storage.migrations.runner import apply_migrations

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# In-process Postgres pool & Redis doubles (zero external services required)
# ---------------------------------------------------------------------------


class _FakePostgresCursor:
    def __init__(self, rows: list[tuple[Any, ...]] | None = None, rowcount: int = 0) -> None:
        self._rows = list(rows or [])
        self._idx = 0
        self.rowcount = rowcount

    def fetchone(self) -> tuple[Any, ...] | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[tuple[Any, ...]]:
        rem = self._rows[self._idx :]
        self._idx = len(self._rows)
        return rem


class _FakePostgresConnection:
    def __init__(self, pool: _InProcessPostgresPool) -> None:
        self._pool = pool
        self._conn = sqlite3.connect(
            pool.db_uri,
            uri=pool.db_uri.startswith("file:"),
            check_same_thread=False,
            isolation_level=None,
            timeout=30.0,
        )
        self._held_locks: list[threading.Lock] = []
        self._in_tx = False

    def _acquire_advisory_lock(self, key_str: str) -> None:
        h = int(hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:8], 16)
        lock = self._pool.get_advisory_lock(h)
        if lock not in self._held_locks:
            lock.acquire()
            self._held_locks.append(lock)

    def _release_advisory_locks(self) -> None:
        while self._held_locks:
            lk = self._held_locks.pop()
            lk.release()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakePostgresCursor:
        stripped = sql.strip()
        if "pg_advisory_xact_lock" in stripped:
            lock_key = str(params[0]) if params else "default"
            self._acquire_advisory_lock(lock_key)
            if not self._in_tx:
                self._conn.execute("BEGIN IMMEDIATE")
                self._in_tx = True
            return _FakePostgresCursor([(1,)], rowcount=1)

        # Convert Postgres %s placeholders to SQLite ? placeholders
        adapted = stripped.replace("%s", "?")
        with self._pool.sqlite_exec_lock:
            is_write = bool(re.match(r"^(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\b", adapted, re.I))
            if is_write and not self._in_tx:
                self._conn.execute("BEGIN IMMEDIATE")
                self._in_tx = True
            cur = self._conn.execute(adapted, params)
            rows = cur.fetchall() if cur.description is not None else []
            return _FakePostgresCursor(rows, rowcount=cur.rowcount)

    def commit(self) -> None:
        try:
            if self._in_tx:
                with self._pool.sqlite_exec_lock:
                    self._conn.execute("COMMIT")
                self._in_tx = False
        finally:
            self._release_advisory_locks()

    def rollback(self) -> None:
        try:
            if self._in_tx:
                with self._pool.sqlite_exec_lock:
                    self._conn.execute("ROLLBACK")
                self._in_tx = False
        finally:
            self._release_advisory_locks()

    def close(self) -> None:
        self._release_advisory_locks()
        self._conn.close()


class _InProcessPostgresPool:
    """Thread-safe SQLite-backed pool double supporting pg_advisory_xact_lock(hashtext(...))."""

    def __init__(self, db_path: Path) -> None:
        self.db_uri = str(db_path)
        self.sqlite_exec_lock = threading.Lock()
        self._advisory_guard = threading.Lock()
        self._advisory_locks: dict[int, threading.Lock] = {}
        self.advisory_lock_calls = 0

    def get_advisory_lock(self, key_hash: int) -> threading.Lock:
        with self._advisory_guard:
            self.advisory_lock_calls += 1
            if key_hash not in self._advisory_locks:
                self._advisory_locks[key_hash] = threading.Lock()
            return self._advisory_locks[key_hash]

    @contextmanager
    def connection(self):
        conn = _FakePostgresConnection(self)
        try:
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        return None


class _FakeRedisPipeline:
    def __init__(self, redis: _InProcessRedisDouble) -> None:
        self._redis = redis
        self._ops: list[tuple[str, tuple[Any, ...]]] = []

    def zremrangebyscore(self, key: str, min_score: float, max_score: float) -> _FakeRedisPipeline:
        self._ops.append(("zremrangebyscore", (key, min_score, max_score)))
        return self

    def zadd(self, key: str, mapping: dict[str, float]) -> _FakeRedisPipeline:
        self._ops.append(("zadd", (key, mapping)))
        return self

    def zcard(self, key: str) -> _FakeRedisPipeline:
        self._ops.append(("zcard", (key,)))
        return self

    def pexpire(self, key: str, ttl_ms: int) -> _FakeRedisPipeline:
        self._ops.append(("pexpire", (key, ttl_ms)))
        return self

    def execute(self) -> list[Any]:
        return self._redis._exec_pipeline(self._ops)


class _InProcessRedisDouble:
    """Thread-safe in-process Redis double with fault-injection switch."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._zsets: dict[str, dict[str, float]] = {}
        self._kv: dict[str, str] = {}
        self.published: list[tuple[str, str]] = []
        self.fail_next_error: Exception | None = None
        self.always_fail: Exception | None = None

    def _maybe_fail(self) -> None:
        if self.always_fail is not None:
            raise self.always_fail
        if self.fail_next_error is not None:
            err = self.fail_next_error
            self.fail_next_error = None
            raise err

    def pipeline(self) -> _FakeRedisPipeline:
        return _FakeRedisPipeline(self)

    def _exec_pipeline(self, ops: list[tuple[str, tuple[Any, ...]]]) -> list[Any]:
        with self._lock:
            self._maybe_fail()
            results: list[Any] = []
            for op, args in ops:
                if op == "zremrangebyscore":
                    key, min_s, max_s = args
                    zs = self._zsets.setdefault(key, {})
                    to_del = [m for m, s in zs.items() if min_s <= s <= max_s]
                    for m in to_del:
                        del zs[m]
                    results.append(len(to_del))
                elif op == "zadd":
                    key, mapping = args
                    zs = self._zsets.setdefault(key, {})
                    added = 0
                    for m, s in mapping.items():
                        if m not in zs:
                            added += 1
                        zs[m] = float(s)
                    results.append(added)
                elif op == "zcard":
                    key = args[0]
                    results.append(len(self._zsets.get(key, {})))
                elif op == "pexpire":
                    results.append(1)
            return results

    def zrem(self, key: str, member: str) -> int:
        with self._lock:
            self._maybe_fail()
            zs = self._zsets.get(key, {})
            return 1 if zs.pop(member, None) is not None else 0

    def incr(self, key: str) -> int:
        with self._lock:
            self._maybe_fail()
            val = int(self._kv.get(key, "0")) + 1
            self._kv[key] = str(val)
            return val

    def get(self, key: str) -> str | None:
        with self._lock:
            self._maybe_fail()
            return self._kv.get(key)

    def publish(self, channel: str, payload_json: str) -> int:
        with self._lock:
            self._maybe_fail()
            self.published.append((channel, payload_json))
            return 1

    def ping(self) -> bool:
        with self._lock:
            self._maybe_fail()
            return True


# ---------------------------------------------------------------------------
# R1: PluginRegistry, pyproject extras, and 8.0.0 version metadata
# ---------------------------------------------------------------------------


def test_plugin_registry_builtins_register_unregister_and_entry_points(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert semantic_trust_plane.__version__ == "8.0.0"

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "8.0.0"
    extras = pyproject["project"]["optional-dependencies"]
    for required_extra in ("postgres", "redis", "kms", "otel", "full", "warehouses", "provenance", "dev"):
        assert required_extra in extras

    reg = PluginRegistry(load_entry_points=False)
    assert set(PLUGIN_GROUPS) == {
        "trustplane.storage",
        "trustplane.kms",
        "trustplane.adapters",
        "trustplane.compliance_packs",
    }

    assert reg.get("trustplane.storage", "sqlite") is SQLiteStorageBackend
    assert reg.get("trustplane.storage", "postgres") is PostgresStorageBackend
    for kms_name in ("local", "aws", "gcp", "vault"):
        assert reg.get("trustplane.kms", kms_name) is not None
    for adapter_name in ("dbt_metricflow", "lookml", "cube", "snowflake_sv"):
        assert reg.get("trustplane.adapters", adapter_name) is not None
    for pack_name in ("eu_ai_act", "soc2_type2", "hipaa_safe_harbor", "cfr_part_11", "iso_42001"):
        assert reg.get("trustplane.compliance_packs", pack_name) is not None

    # Manual register & unregister
    sentinel_factory = lambda: "custom-storage"  # noqa: E731
    reg.register("trustplane.storage", "custom_mem", sentinel_factory, source="manual", version="8.0.0")
    assert reg.get("trustplane.storage", "custom_mem") is sentinel_factory
    assert any(p.name == "custom_mem" for p in reg.list_plugins("trustplane.storage"))
    assert reg.unregister("trustplane.storage", "custom_mem") is True
    assert reg.unregister("trustplane.storage", "custom_mem") is False
    with pytest.raises(KeyError):
        reg.get("trustplane.storage", "custom_mem")
    with pytest.raises(ValueError):
        reg.get("trustplane.unknown", "sqlite")

    # Entry points discovery via importlib.metadata.entry_points
    class _FakeDist:
        version = "8.1.0"

    class _FakeEP:
        name = "custom_ep_adapter"
        dist = _FakeDist()

        def load(self) -> Any:
            return {"loaded": True}

    def _fake_entry_points(*, group: str | None = None) -> list[Any]:
        if group == "trustplane.adapters":
            return [_FakeEP()]
        return []

    monkeypatch.setattr(importlib_metadata, "entry_points", _fake_entry_points)
    loaded = reg.discover_entry_points()
    assert loaded == 1
    assert reg.get("trustplane.adapters", "custom_ep_adapter") == {"loaded": True}


# ---------------------------------------------------------------------------
# R2: SQLiteStorageBackend, Migrations, PostgresStorageBackend + 20+ Concurrent Writers
# ---------------------------------------------------------------------------


def test_sqlite_storage_wal_migrations_idempotency_and_tenant_scoping(tmp_path: Path) -> None:
    db_path = tmp_path / "stp_v8.sqlite"
    backend = SQLiteStorageBackend(db_path)
    try:
        ok, msg = backend.ping()
        assert ok is True
        assert "sqlite:ok" in msg

        # WAL mode enabled
        journal_mode = backend._conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

        # Migrations runner is idempotent
        re_applied = backend.apply_migrations()
        assert re_applied == []

        # Tampered migration checksum fails closed
        bad_mig_dir = tmp_path / "migs"
        bad_mig_dir.mkdir()
        mig_file = bad_mig_dir / "001_test.sql"
        mig_file.write_text("CREATE TABLE IF NOT EXISTS x_tmp (id TEXT PRIMARY KEY);", encoding="utf-8")
        raw_conn = sqlite3.connect(":memory:")
        try:
            assert apply_migrations(raw_conn, dialect="sqlite", migrations_dir=bad_mig_dir) == ["001_test.sql"]
            assert apply_migrations(raw_conn, dialect="sqlite", migrations_dir=bad_mig_dir) == []
            mig_file.write_text("CREATE TABLE IF NOT EXISTS x_tmp (id TEXT PRIMARY KEY, extra INT);", encoding="utf-8")
            with pytest.raises(ValueError, match="checksum mismatch"):
                apply_migrations(raw_conn, dialect="sqlite", migrations_dir=bad_mig_dir)
        finally:
            raw_conn.close()

        # Strict tenant_id scoping on kv_records & receipt_ledger
        backend.put_record("policies", "tenant-alpha", "rec-1", {"secret": "alpha-only"})
        backend.put_record("policies", "tenant-beta", "rec-1", {"secret": "beta-only"})

        assert backend.get_record("policies", "tenant-alpha", "rec-1") == {"secret": "alpha-only"}
        assert backend.get_record("policies", "tenant-beta", "rec-1") == {"secret": "beta-only"}
        assert backend.get_record("policies", "tenant-gamma", "rec-1") is None
        assert len(backend.list_records("policies", "tenant-alpha")) == 1
        assert backend.delete_record("policies", "tenant-alpha", "rec-1") is True
        assert backend.get_record("policies", "tenant-beta", "rec-1") == {"secret": "beta-only"}
    finally:
        backend.close()


def _assert_valid_tenant_merkle_chain(
    storage: SQLiteStorageBackend | PostgresStorageBackend,
    tenant_id: str,
    expected_count: int,
) -> None:
    entries = storage.list_receipts(tenant_id)
    assert len(entries) == expected_count
    assert [e["index"] for e in entries] == list(range(expected_count))
    assert entries[0]["prev_hash"] == "GENESIS"
    for i in range(1, len(entries)):
        assert entries[i]["prev_hash"] == entries[i - 1]["entry_hash"]
        assert entries[i]["tenant_id"] == tenant_id

    ledger = ReceiptLedger(storage_backend=storage, tenant_id=tenant_id)
    ok, detail = ledger.verify_chain(tenant_id=tenant_id)
    assert ok is True, detail
    root = ledger.compute_merkle_root(tenant_id=tenant_id)
    assert len(root) == 64 and all(c in "0123456789abcdef" for c in root)


def test_concurrent_merkle_receipt_appends_24_writers_sqlite_wal(tmp_path: Path) -> None:
    storage = SQLiteStorageBackend(tmp_path / "concurrent_wal.sqlite")
    try:
        workers = 24
        writes_per_worker = 3
        tenants = ("tenant-alpha", "tenant-beta")
        barrier = threading.Barrier(workers)

        def _worker(worker_idx: int) -> list[int]:
            tid = tenants[worker_idx % len(tenants)]
            barrier.wait(timeout=10.0)
            indices: list[int] = []
            for j in range(writes_per_worker):
                entry = storage.append_receipt(
                    tid,
                    {"worker": worker_idx, "seq": j, "concept_id": "concept.net_revenue"},
                )
                indices.append(int(entry["index"]))
            return indices

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_worker, i) for i in range(workers)]
            results = [f.result(timeout=30.0) for f in futures]

        assert len(results) == workers
        expected_per_tenant = (workers // len(tenants)) * writes_per_worker
        for tid in tenants:
            _assert_valid_tenant_merkle_chain(storage, tid, expected_per_tenant)
    finally:
        storage.close()


def test_postgres_storage_backend_advisory_lock_24_concurrent_writers_and_ledger(tmp_path: Path) -> None:
    pool_double = _InProcessPostgresPool(tmp_path / "pg_double.sqlite")
    pg = PostgresStorageBackend(pool=pool_double)
    try:
        ok, msg = pg.ping()
        assert ok is True and "postgres:ok" in msg
        assert pg.apply_migrations() == []

        # KV scoping check on PostgresStorageBackend
        pg.put_record("contracts", "tenant-pg-1", "c-1", {"amount": 100})
        pg.put_record("contracts", "tenant-pg-2", "c-1", {"amount": 200})
        assert pg.get_record("contracts", "tenant-pg-1", "c-1") == {"amount": 100}
        assert pg.get_record("contracts", "tenant-pg-2", "c-1") == {"amount": 200}
        assert pg.delete_record("contracts", "tenant-pg-1", "c-1") is True
        assert pg.get_record("contracts", "tenant-pg-1", "c-1") is None
        assert pg.get_record("contracts", "tenant-pg-2", "c-1") == {"amount": 200}

        workers = 24
        writes_per_worker = 2
        tenants = ("tenant-pg-a", "tenant-pg-b")
        barrier = threading.Barrier(workers)

        def _pg_worker(worker_idx: int) -> None:
            tid = tenants[worker_idx % len(tenants)]
            barrier.wait(timeout=10.0)
            for j in range(writes_per_worker):
                pg.append_receipt(
                    tid,
                    {"worker": worker_idx, "seq": j, "backend": "postgres"},
                )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futs = [executor.submit(_pg_worker, i) for i in range(workers)]
            for f in futs:
                f.result(timeout=30.0)

        assert pool_double.advisory_lock_calls >= workers * writes_per_worker
        expected_per_tenant = (workers // len(tenants)) * writes_per_worker
        for tid in tenants:
            _assert_valid_tenant_merkle_chain(pg, tid, expected_per_tenant)

        # ReceiptLedger bundle export integration
        ledger = ReceiptLedger(storage_backend=pg, tenant_id="tenant-pg-a")
        bundle = ledger.export_audit_bundle(tenant_id="tenant-pg-a")
        assert bundle["entry_count"] == expected_per_tenant
        assert bundle["chain_verified"] is True
        assert bundle["tenant_id"] == "tenant-pg-a"
    finally:
        pg.close()


# ---------------------------------------------------------------------------
# R2: InMemoryCoordinator & RedisCoordinator (Multi-Replica RPM, CRL, Failover)
# ---------------------------------------------------------------------------


def test_in_memory_and_redis_coordinator_multi_replica_crl_and_failover() -> None:
    # 1. InMemoryCoordinator
    mem = InMemoryCoordinator()
    received_mem: list[dict[str, Any]] = []
    sub_id = mem.subscribe("crl:invalidate", lambda msg: received_mem.append(msg))
    assert mem.check_rate_limit("alice", 2) == 1
    assert mem.check_rate_limit("alice", 2) == 0
    with pytest.raises(OverflowError):
        mem.check_rate_limit("alice", 2)
    v1 = mem.invalidate_crl(tenant_id="org-us", reason="revoked_token")
    assert v1 == 1
    assert mem.get_crl_version(tenant_id="org-us") == 1
    assert len(received_mem) == 1 and received_mem[0]["reason"] == "revoked_token"
    mem.unsubscribe(sub_id)
    assert mem.ping() == (True, "in_memory:ok")

    # 2. RedisCoordinator across 2 simulated replicas sharing state
    redis_double = _InProcessRedisDouble()
    replica_1 = RedisCoordinator(client=redis_double, key_prefix="stp-ha")
    replica_2 = RedisCoordinator(client=redis_double, key_prefix="stp-ha")

    assert replica_1.ping() == (True, "redis:ok")
    assert replica_1.check_rate_limit("org-eu:bob", 3) == 2
    assert replica_2.check_rate_limit("org-eu:bob", 3) == 1
    assert replica_1.check_rate_limit("org-eu:bob", 3) == 0
    with pytest.raises(OverflowError):
        replica_2.check_rate_limit("org-eu:bob", 3)

    # CRL invalidation + pub-sub fanout
    fanout_events: list[dict[str, Any]] = []
    replica_1.subscribe("crl:invalidate", lambda ev: fanout_events.append(ev))
    ver = replica_1.invalidate_crl(
        tenant_id="org-eu",
        reason="gossip_revocation",
        revocations=[{"kind": "claim", "target_id": "CLM-123"}],
    )
    assert ver == 1
    assert replica_2.get_crl_version(tenant_id="org-eu") == 1
    assert len(fanout_events) == 1
    assert fanout_events[0]["tenant_id"] == "org-eu"
    assert any(ch == "stp-ha:crl:invalidate" for ch, _ in redis_double.published)

    # 3. Transient Redis ConnectionError WITHOUT fallback -> CoordinatorUnavailableError + degraded ping
    redis_double.always_fail = ConnectionError("redis socket reset")
    with pytest.raises(CoordinatorUnavailableError):
        replica_1.check_rate_limit("org-eu:carol", 10)
    ok_ping, ping_detail = replica_1.ping()
    assert ok_ping is False and "degraded" in ping_detail

    # 4. Graceful failover WITH fallback InMemoryCoordinator
    fallback_mem = InMemoryCoordinator()
    resilient = RedisCoordinator(client=redis_double, key_prefix="stp-ha", fallback=fallback_mem)
    assert resilient.check_rate_limit("org-eu:carol", 2) == 1
    assert resilient.invalidate_crl(tenant_id="org-eu", reason="fallback_crl") == 1
    assert resilient.get_crl_version(tenant_id="org-eu") == 1

    # Recovery when Redis comes back online
    redis_double.always_fail = None
    assert resilient.ping() == (True, "redis:ok")
