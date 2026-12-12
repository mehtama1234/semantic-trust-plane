from __future__ import annotations

import sqlite3
from typing import Any, Protocol, Sequence


class WarehouseBackend(Protocol):
    """Pluggable warehouse execution backend (SQLite or Postgres 17 RLS)."""

    dialect: str

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]: ...


class SQLiteWarehouseBackend:
    """Zero-dependency SQLite backend for local dev, unit tests, and CI."""

    dialect = "sqlite"

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.conn.row_factory = sqlite3.Row

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        cur = self.conn.execute(sql, list(params))
        return [dict(r) for r in cur.fetchall()]


class PostgresRLSWarehouseBackend:
    """Postgres 17 + PgBouncer transaction-mode RLS backend (`SET LOCAL app.org_id`).

    Compatible with `agentic-enterprise-platform/infra/pgbouncer/pgbouncer.ini`
    and `infra/postgres/init-rls.sql` (non-superuser `NOBYPASSRLS` roles).
    """

    dialect = "postgres"

    def __init__(self, conn: Any, rls_setting: str = "app.org_id") -> None:
        self.conn = conn
        self.rls_setting = rls_setting

    @staticmethod
    def _to_pg_placeholders(sql: str) -> str:
        return sql.replace("?", "%s")

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        pg_sql = self._to_pg_placeholders(sql)
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN")
            if allow_cross_org:
                cur.execute(f"SET LOCAL {self.rls_setting} = %s", ("*",))
            elif org_id:
                cur.execute(f"SET LOCAL {self.rls_setting} = %s", (org_id,))
            else:
                raise PermissionError("PostgresRLSWarehouseBackend requires org_id unless allow_cross_org=True.")

            cur.execute(pg_sql, list(params))
            rows = cur.fetchall()
            cols = [desc[0] for desc in (cur.description or [])]
            result = [dict(zip(cols, row)) if not isinstance(row, dict) else dict(row) for row in rows]
            cur.execute("COMMIT")
            return result
        except Exception:
            try:
                cur.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            cur.close()


class DuckDBWarehouseBackend:
    """DuckDB lakehouse backend supporting zero-copy Parquet/CSV views and `?` parameters."""

    dialect = "duckdb"

    def __init__(self, conn: Any) -> None:
        self.conn = conn

    def register_parquet_view(self, view_name: str, parquet_glob: str) -> None:
        self.conn.execute(
            f"CREATE OR REPLACE VIEW {view_name} AS SELECT * FROM read_parquet('{parquet_glob}')"
        )

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        cur = self.conn.execute(sql, list(params))
        cols = [desc[0] for desc in (cur.description or [])]
        return [dict(zip(cols, row)) if not isinstance(row, dict) else dict(row) for row in cur.fetchall()]
