from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from .migrations.runner import apply_migrations as _apply_sql_migrations


def _exec(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> Any:
    if hasattr(conn, "execute") and callable(conn.execute):
        cur = conn.execute(sql, params)
        return cur if cur is not None and hasattr(cur, "fetchone") else conn
    cur = conn.cursor()
    cur.execute(sql, params)
    return cur


def _commit(conn: Any) -> None:
    if hasattr(conn, "commit") and callable(conn.commit):
        conn.commit()


def _rollback(conn: Any) -> None:
    if hasattr(conn, "rollback") and callable(conn.rollback):
        try:
            conn.rollback()
        except Exception:
            pass


class PostgresStorageBackend:
    """Pooled PostgreSQL StorageBackend with per-tenant pg_advisory_xact_lock atomic Merkle receipt appends."""

    backend_name: str = "postgres"

    def __init__(
        self,
        dsn: str | None = None,
        *,
        pool: Any | None = None,
        min_size: int = 2,
        max_size: int = 10,
        auto_migrate: bool = True,
    ) -> None:
        if pool is not None:
            self._pool = pool
            self._owns_pool = False
        else:
            resolved_dsn = (
                dsn
                or os.getenv("SEMANTIC_STORAGE_DSN", "").strip()
                or os.getenv("SEMANTIC_POSTGRES_DSN", "").strip()
                or os.getenv("DATABASE_URL", "").strip()
            )
            if not resolved_dsn:
                raise ValueError("PostgresStorageBackend requires 'dsn' or an injected 'pool'.")
            try:
                from psycopg_pool import ConnectionPool
            except ImportError as exc:
                raise ImportError(
                    "PostgresStorageBackend requires 'psycopg[binary]' and 'psycopg_pool'. "
                    "Install with: pip install 'semantic-trust-plane[postgres]'"
                ) from exc
            self._pool = ConnectionPool(
                conninfo=resolved_dsn,
                min_size=min_size,
                max_size=max_size,
                open=True,
            )
            self._owns_pool = True

        if auto_migrate:
            self.apply_migrations()

    def apply_migrations(self) -> list[str]:
        with self._pool.connection() as conn:
            try:
                applied = _apply_sql_migrations(conn, dialect="postgres")
                _commit(conn)
                return applied
            except Exception:
                _rollback(conn)
                raise

    def ping(self) -> tuple[bool, str]:
        try:
            with self._pool.connection() as conn:
                cur = _exec(conn, "SELECT 1")
                cur.fetchone()
            return True, "postgres:ok"
        except Exception as exc:
            return False, f"postgres:error:{exc}"

    def append_receipt(self, tenant_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        clean_tenant = str(tenant_id).strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be a non-empty string.")
        ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        parsed_payload = json.loads(payload_json)

        with self._pool.connection() as conn:
            try:
                _exec(
                    conn,
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"stp:ledger:{clean_tenant}",),
                )
                cur = _exec(
                    conn,
                    "SELECT idx, entry_hash FROM receipt_ledger WHERE tenant_id = %s ORDER BY idx DESC LIMIT 1",
                    (clean_tenant,),
                )
                row = cur.fetchone()
                next_idx = (int(row[0]) + 1) if row is not None else 0
                prev_hash = str(row[1]) if row is not None else "GENESIS"
                body = {
                    "index": next_idx,
                    "timestamp_utc": ts,
                    "prev_hash": prev_hash,
                    "payload": parsed_payload,
                }
                canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                entry_hash = hashlib.sha256(canonical).hexdigest()

                _exec(
                    conn,
                    "INSERT INTO receipt_ledger (tenant_id, idx, timestamp_utc, prev_hash, payload_json, entry_hash) "
                    "VALUES (%s, %s, %s, %s, %s, %s)",
                    (clean_tenant, next_idx, ts, prev_hash, payload_json, entry_hash),
                )
                _commit(conn)
            except Exception:
                _rollback(conn)
                raise

        return {
            "index": next_idx,
            "timestamp_utc": ts,
            "prev_hash": prev_hash,
            "payload": parsed_payload,
            "entry_hash": entry_hash,
            "tenant_id": clean_tenant,
        }

    def list_receipts(self, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = str(tenant_id).strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be a non-empty string.")
        with self._pool.connection() as conn:
            cur = _exec(
                conn,
                "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash, tenant_id "
                "FROM receipt_ledger WHERE tenant_id = %s ORDER BY idx ASC",
                (clean_tenant,),
            )
            rows = cur.fetchall()
        return [
            {
                "index": int(r[0]),
                "timestamp_utc": str(r[1]),
                "prev_hash": str(r[2]),
                "payload": json.loads(str(r[3])),
                "entry_hash": str(r[4]),
                "tenant_id": str(r[5]),
            }
            for r in rows
        ]

    def put_record(
        self,
        collection: str,
        tenant_id: str,
        record_id: str,
        data: dict[str, Any],
    ) -> None:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        clean_id = str(record_id).strip()
        if not clean_col or not clean_tenant or not clean_id:
            raise ValueError("collection, tenant_id, and record_id must be non-empty strings.")
        now_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        data_json = json.dumps(data, sort_keys=True, separators=(",", ":"))
        with self._pool.connection() as conn:
            try:
                _exec(
                    conn,
                    "INSERT INTO kv_records (collection, tenant_id, record_id, data_json, updated_utc) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (collection, tenant_id, record_id) "
                    "DO UPDATE SET data_json = EXCLUDED.data_json, updated_utc = EXCLUDED.updated_utc",
                    (clean_col, clean_tenant, clean_id, data_json, now_utc),
                )
                _commit(conn)
            except Exception:
                _rollback(conn)
                raise

    def get_record(
        self,
        collection: str,
        tenant_id: str,
        record_id: str,
    ) -> dict[str, Any] | None:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        clean_id = str(record_id).strip()
        if not clean_col or not clean_tenant or not clean_id:
            return None
        with self._pool.connection() as conn:
            cur = _exec(
                conn,
                "SELECT data_json FROM kv_records WHERE collection = %s AND tenant_id = %s AND record_id = %s",
                (clean_col, clean_tenant, clean_id),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return dict(json.loads(str(row[0])))

    def list_records(self, collection: str, tenant_id: str) -> list[dict[str, Any]]:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        if not clean_col or not clean_tenant:
            return []
        with self._pool.connection() as conn:
            cur = _exec(
                conn,
                "SELECT data_json FROM kv_records WHERE collection = %s AND tenant_id = %s ORDER BY record_id ASC",
                (clean_col, clean_tenant),
            )
            rows = cur.fetchall()
        return [dict(json.loads(str(r[0]))) for r in rows]

    def delete_record(self, collection: str, tenant_id: str, record_id: str) -> bool:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        clean_id = str(record_id).strip()
        if not clean_col or not clean_tenant or not clean_id:
            return False
        with self._pool.connection() as conn:
            try:
                cur = _exec(
                    conn,
                    "DELETE FROM kv_records WHERE collection = %s AND tenant_id = %s AND record_id = %s",
                    (clean_col, clean_tenant, clean_id),
                )
                _commit(conn)
                return bool(getattr(cur, "rowcount", 0) and cur.rowcount > 0)
            except Exception:
                _rollback(conn)
                raise

    def close(self) -> None:
        if self._owns_pool and hasattr(self._pool, "close"):
            self._pool.close()


__all__ = ["PostgresStorageBackend"]
