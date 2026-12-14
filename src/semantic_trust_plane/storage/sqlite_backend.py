from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .migrations.runner import apply_migrations as _apply_sql_migrations


class SQLiteStorageBackend:
    """Thread-safe SQLite StorageBackend with WAL mode, BEGIN IMMEDIATE receipt locking, and strict tenant_id scoping."""

    backend_name: str = "sqlite"

    def __init__(
        self,
        db_path: Path | str = ":memory:",
        *,
        auto_migrate: bool = True,
    ) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:" and not self._db_path.startswith("file:"):
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=30.0,
        )
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=10000")
        if auto_migrate:
            self.apply_migrations()

    def apply_migrations(self) -> list[str]:
        with self._lock:
            return _apply_sql_migrations(self._conn, dialect="sqlite")

    def ping(self) -> tuple[bool, str]:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True, "sqlite:ok"
        except Exception as exc:
            return False, f"sqlite:error:{exc}"

    def append_receipt(self, tenant_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        clean_tenant = str(tenant_id).strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be a non-empty string.")
        ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        parsed_payload = json.loads(payload_json)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT idx, entry_hash FROM receipt_ledger WHERE tenant_id = ? ORDER BY idx DESC LIMIT 1",
                    (clean_tenant,),
                ).fetchone()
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

                self._conn.execute(
                    "INSERT INTO receipt_ledger (tenant_id, idx, timestamp_utc, prev_hash, payload_json, entry_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (clean_tenant, next_idx, ts, prev_hash, payload_json, entry_hash),
                )
                self._conn.execute("COMMIT")
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass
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
        with self._lock:
            rows = self._conn.execute(
                "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash, tenant_id "
                "FROM receipt_ledger WHERE tenant_id = ? ORDER BY idx ASC",
                (clean_tenant,),
            ).fetchall()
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
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv_records (collection, tenant_id, record_id, data_json, updated_utc) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (collection, tenant_id, record_id) "
                "DO UPDATE SET data_json = EXCLUDED.data_json, updated_utc = EXCLUDED.updated_utc",
                (clean_col, clean_tenant, clean_id, data_json, now_utc),
            )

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
        with self._lock:
            row = self._conn.execute(
                "SELECT data_json FROM kv_records WHERE collection = ? AND tenant_id = ? AND record_id = ?",
                (clean_col, clean_tenant, clean_id),
            ).fetchone()
        if row is None:
            return None
        return dict(json.loads(str(row[0])))

    def list_records(self, collection: str, tenant_id: str) -> list[dict[str, Any]]:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        if not clean_col or not clean_tenant:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT data_json FROM kv_records WHERE collection = ? AND tenant_id = ? ORDER BY record_id ASC",
                (clean_col, clean_tenant),
            ).fetchall()
        return [dict(json.loads(str(r[0]))) for r in rows]

    def delete_record(self, collection: str, tenant_id: str, record_id: str) -> bool:
        clean_col = str(collection).strip()
        clean_tenant = str(tenant_id).strip()
        clean_id = str(record_id).strip()
        if not clean_col or not clean_tenant or not clean_id:
            return False
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM kv_records WHERE collection = ? AND tenant_id = ? AND record_id = ?",
                (clean_col, clean_tenant, clean_id),
            )
            return bool(cur.rowcount and cur.rowcount > 0)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


__all__ = ["SQLiteStorageBackend"]
