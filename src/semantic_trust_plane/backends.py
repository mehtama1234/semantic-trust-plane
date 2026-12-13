from __future__ import annotations

import glob
import os
import re
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

try:
    import httpx
except ImportError:  # pragma: no cover - optional in minimal venvs
    httpx = None  # type: ignore[assignment]

from .warehouse import init_warehouse

_RLS_SETTING_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*$")
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_SUPPORTED_DIALECTS = {"sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"}


def _validate_rls_setting(setting: str) -> str:
    if not _RLS_SETTING_RE.match(setting):
        raise ValueError(f"Invalid Postgres RLS setting identifier: '{setting}'")
    return setting


def _validate_identifier(name: str, kind: str = "identifier") -> str:
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"Invalid {kind} '{name}': must match ^[a-zA-Z_][a-zA-Z0-9_]*$")
    return name


def _validate_parquet_glob(parquet_glob: str) -> str:
    norm = parquet_glob.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        raise ValueError(f"Path traversal ('..') is forbidden in parquet_glob: '{parquet_glob}'")
    return parquet_glob


def _infer_param_type(value: Any) -> str:
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, int):
        return "INT64"
    if isinstance(value, float):
        return "FLOAT64"
    return "STRING"


def _infer_snowflake_type(value: Any) -> str:
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, int):
        return "FIXED"
    if isinstance(value, float):
        return "REAL"
    return "TEXT"


@dataclass(frozen=True)
class WarehouseEndpointConfig:
    """Configuration for live or simulator warehouse backends."""

    dialect: Literal["sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"]
    mode: Literal["auto", "live", "simulator"] = "auto"
    dsn: str | None = None
    rls_setting: str = "app.org_id"
    parquet_paths: dict[str, str] = field(default_factory=dict)
    endpoint_url: str | None = None
    project_or_account: str | None = None
    database: str | None = None
    schema: str | None = None
    warehouse_id: str | None = None
    credentials_token: str | None = None
    timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls, dialect: str) -> WarehouseEndpointConfig:
        d = dialect.strip().lower()
        if d not in _SUPPORTED_DIALECTS:
            raise ValueError(f"Unsupported warehouse dialect '{dialect}'")

        raw_mode = os.environ.get("SEMANTIC_WAREHOUSE_MODE", "auto").strip().lower()
        mode: Literal["auto", "live", "simulator"] = (
            raw_mode if raw_mode in {"auto", "live", "simulator"} else "auto"  # type: ignore[assignment]
        )

        if d == "postgres":
            return cls(
                dialect="postgres",
                mode=mode,
                dsn=os.environ.get("SEMANTIC_POSTGRES_DSN") or None,
                rls_setting=os.environ.get("SEMANTIC_RLS_SETTING") or "app.org_id",
            )
        if d == "duckdb":
            parquet_paths: dict[str, str] = {}
            pdir = os.environ.get("SEMANTIC_DUCKDB_PARQUET_DIR") or ""
            if pdir:
                pdir_path = Path(pdir)
                if pdir_path.is_dir():
                    for pq_file in sorted(pdir_path.glob("*.parquet")):
                        if _IDENTIFIER_RE.match(pq_file.stem):
                            parquet_paths[pq_file.stem] = str(pq_file)
            return cls(
                dialect="duckdb",
                mode=mode,
                dsn=os.environ.get("SEMANTIC_DUCKDB_PATH") or None,
                parquet_paths=parquet_paths,
            )
        if d == "bigquery":
            return cls(
                dialect="bigquery",
                mode=mode,
                project_or_account=os.environ.get("BIGQUERY_PROJECT_ID") or None,
                credentials_token=os.environ.get("BIGQUERY_ACCESS_TOKEN") or None,
                endpoint_url=os.environ.get("BIGQUERY_ENDPOINT") or "https://bigquery.googleapis.com",
            )
        if d == "snowflake":
            return cls(
                dialect="snowflake",
                mode=mode,
                endpoint_url=os.environ.get("SNOWFLAKE_ACCOUNT_URL") or None,
                credentials_token=os.environ.get("SNOWFLAKE_TOKEN") or None,
                warehouse_id=os.environ.get("SNOWFLAKE_WAREHOUSE") or None,
                database=os.environ.get("SNOWFLAKE_DATABASE") or None,
                schema=os.environ.get("SNOWFLAKE_SCHEMA") or None,
            )
        if d == "databricks":
            return cls(
                dialect="databricks",
                mode=mode,
                endpoint_url=os.environ.get("DATABRICKS_HOST") or None,
                credentials_token=os.environ.get("DATABRICKS_TOKEN") or None,
                warehouse_id=os.environ.get("DATABRICKS_WAREHOUSE_ID") or None,
            )
        return cls(
            dialect="sqlite",
            mode=mode,
            dsn=os.environ.get("SEMANTIC_SQLITE_PATH") or ":memory:",
        )


class WarehouseBackend(Protocol):
    """Pluggable warehouse execution backend."""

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
    execution_mode: Literal["live", "simulator"] = "simulator"

    def __init__(self, conn: sqlite3.Connection | None = None) -> None:
        self.conn = conn if conn is not None else init_warehouse(":memory:")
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


class SimulatedPostgresRLSBackend:
    """Offline Postgres 17 RLS simulator enforcing transaction-scoped SQLite TEMP VIEWs.

    Even raw SQL queries without a `WHERE` clause are isolated to `org_id` via
    shadow `TEMP VIEW`s that filter every `main.<table_name>` containing `org_id`.
    """

    dialect = "postgres"
    execution_mode: Literal["live", "simulator"] = "simulator"

    def __init__(
        self,
        conn: sqlite3.Connection | None = None,
        *,
        rls_setting: str = "app.org_id",
    ) -> None:
        self.rls_setting = _validate_rls_setting(rls_setting)
        self.conn = conn if conn is not None else init_warehouse(":memory:")
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()

    def _org_scoped_tables(self) -> list[str]:
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        scoped: list[str] = []
        for row in rows:
            tbl = str(row[0])
            cols = self.conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()
            if any(str(c[1]) == "org_id" for c in cols):
                scoped.append(tbl)
        return scoped

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        if not allow_cross_org and not org_id:
            raise PermissionError("SimulatedPostgresRLSBackend requires org_id unless allow_cross_org=True.")

        sqlite_sql = sql.replace("%s", "?")
        if not allow_cross_org:
            # Strip single-quoted string literals before lexical inspection so data values like 'main.foo' pass.
            sql_no_str = re.sub(r"'(?:''|[^'])*'", "''", sqlite_sql)
            if re.search(
                r'(?:["`\[]\s*(?:main|temp)\s*["`\]]|\b(?:main|temp)\b)\s*(?:/\*.*?\*/\s*)?\.',
                sql_no_str,
                flags=re.IGNORECASE | re.DOTALL,
            ):
                raise PermissionError(
                    "Direct 'main.' or 'temp.' schema qualification is forbidden under RLS isolation."
                )
            if re.search(
                r"\b(?:PRAGMA|ATTACH|DETACH|_stp_rls_ctx|sqlite_(?:temp_)?(?:master|schema))\b",
                sql_no_str,
                flags=re.IGNORECASE,
            ):
                raise PermissionError("Unauthorized metadata/system statement forbidden under RLS isolation.")

        with self._lock:
            created_views: list[str] = []
            scoped_set: set[str] = set()
            authorizer_installed = False
            try:
                self.conn.execute("BEGIN")
                if not allow_cross_org:
                    self.conn.execute(
                        "CREATE TEMP TABLE IF NOT EXISTS _stp_rls_ctx (org_id TEXT NOT NULL)"
                    )
                    self.conn.execute("DELETE FROM temp._stp_rls_ctx")
                    self.conn.execute("INSERT INTO temp._stp_rls_ctx (org_id) VALUES (?)", (org_id,))
                    scoped_tables = self._org_scoped_tables()
                    scoped_set = set(scoped_tables)
                    for tbl in scoped_tables:
                        self.conn.execute(f'DROP VIEW IF EXISTS temp."{tbl}"')
                        self.conn.execute(
                            f'CREATE TEMP VIEW "{tbl}" AS '
                            f'SELECT * FROM main."{tbl}" '
                            f"WHERE org_id = (SELECT org_id FROM temp._stp_rls_ctx LIMIT 1)"
                        )
                        created_views.append(tbl)

                    def _rls_authorizer(
                        action: int,
                        arg1: str | None,
                        arg2: str | None,
                        dbname: str | None,
                        caller: str | None,
                    ) -> int:
                        # Allow only read/select/function operations inside caller SQL under RLS.
                        if action in (19, 24, 25):  # PRAGMA, ATTACH, DETACH
                            return sqlite3.SQLITE_DENY
                        if action not in (20, 21, 31, 33):  # READ, SELECT, FUNCTION, RECURSIVE
                            return sqlite3.SQLITE_DENY
                        if action == 20:  # SQLITE_READ
                            tbl_name = arg1 or ""
                            if tbl_name.lower().startswith("sqlite_"):
                                return sqlite3.SQLITE_DENY
                            if tbl_name == "_stp_rls_ctx" and caller not in scoped_set:
                                return sqlite3.SQLITE_DENY
                            if dbname == "main" and tbl_name in scoped_set and caller != tbl_name:
                                return sqlite3.SQLITE_DENY
                        return sqlite3.SQLITE_OK

                    self.conn.set_authorizer(_rls_authorizer)
                    authorizer_installed = True

                try:
                    cur = self.conn.execute(sqlite_sql, list(params))
                    rows = [dict(r) for r in cur.fetchall()]
                except sqlite3.DatabaseError as exc:
                    err_lower = str(exc).lower()
                    if not allow_cross_org and (
                        "not authorized" in err_lower or "cannot modify" in err_lower
                    ):
                        raise PermissionError(
                            f"RLS authorizer blocked unauthorized table/schema access: {exc}"
                        ) from exc
                    raise
                finally:
                    if authorizer_installed:
                        self.conn.set_authorizer(None)
                        authorizer_installed = False

                for tbl in created_views:
                    self.conn.execute(f'DROP VIEW IF EXISTS temp."{tbl}"')
                if not allow_cross_org:
                    self.conn.execute("DELETE FROM temp._stp_rls_ctx")
                self.conn.execute("COMMIT")
                return rows
            except Exception:
                if authorizer_installed:
                    try:
                        self.conn.set_authorizer(None)
                    except Exception:
                        pass
                try:
                    self.conn.execute("ROLLBACK")
                except Exception:
                    pass
                for tbl in created_views:
                    try:
                        self.conn.execute(f'DROP VIEW IF EXISTS temp."{tbl}"')
                    except Exception:
                        pass
                raise


class PostgresRLSWarehouseBackend:
    """Postgres 17 + PgBouncer transaction-mode RLS backend (`SELECT set_config(..., true)`).

    Preserves backwards-compatible constructor signature while supporting `WarehouseEndpointConfig`
    and `SimulatedPostgresRLSBackend` fallback when `mode` is `"auto"` or `"simulator"`.
    """

    dialect = "postgres"

    def __init__(
        self,
        conn: Any | None = None,
        *,
        config: WarehouseEndpointConfig | None = None,
        rls_setting: str = "app.org_id",
    ) -> None:
        effective_rls = config.rls_setting if (config is not None and rls_setting == "app.org_id") else rls_setting
        self.rls_setting = _validate_rls_setting(effective_rls)
        self.config = config
        self._owns_conn = False
        self._simulator: SimulatedPostgresRLSBackend | None = None

        mode = config.mode if config is not None else "auto"

        if conn is not None:
            if isinstance(conn, sqlite3.Connection):
                if mode == "live":
                    raise RuntimeError("PostgresRLSWarehouseBackend mode='live' cannot use a SQLite connection.")
                self.conn = None
                self._simulator = SimulatedPostgresRLSBackend(conn, rls_setting=self.rls_setting)
                self.execution_mode: Literal["live", "simulator"] = "simulator"
            else:
                self.conn = conn
                self.execution_mode = "live"
            return

        if mode == "simulator":
            self.conn = None
            self._simulator = SimulatedPostgresRLSBackend(rls_setting=self.rls_setting)
            self.execution_mode = "simulator"
            return

        if mode == "live":
            if config is None or not config.dsn:
                raise RuntimeError("PostgresRLSWarehouseBackend mode='live' requires config.dsn / SEMANTIC_POSTGRES_DSN.")
            self.conn = self._connect_psycopg(config.dsn, config.timeout_seconds)
            self._owns_conn = True
            self.execution_mode = "live"
            return

        # mode == "auto"
        if config is not None and config.dsn:
            try:
                self.conn = self._connect_psycopg(config.dsn, config.timeout_seconds)
                self._owns_conn = True
                self.execution_mode = "live"
                return
            except Exception:
                pass
        self.conn = None
        self._simulator = SimulatedPostgresRLSBackend(rls_setting=self.rls_setting)
        self.execution_mode = "simulator"

    @staticmethod
    def _connect_psycopg(dsn: str, timeout_seconds: float) -> Any:
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("psycopg is not installed for live Postgres connections.") from exc
        return psycopg.connect(dsn, connect_timeout=max(1, int(timeout_seconds)))

    @classmethod
    def from_config(cls, config: WarehouseEndpointConfig) -> PostgresRLSWarehouseBackend:
        return cls(config=config, rls_setting=config.rls_setting)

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
        if self._simulator is not None:
            return self._simulator.execute_query(
                sql, params, org_id=org_id, allow_cross_org=allow_cross_org
            )

        if self.conn is None:
            raise RuntimeError("PostgresRLSWarehouseBackend has no live database connection.")
        pg_sql = self._to_pg_placeholders(sql)
        use_set_config = (
            self._owns_conn
            or self.config is not None
            or "psycopg" in type(self.conn).__module__
        )
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN")
            if allow_cross_org:
                val = "*"
            elif org_id:
                val = org_id
            else:
                raise PermissionError("PostgresRLSWarehouseBackend requires org_id unless allow_cross_org=True.")

            if use_set_config:
                cur.execute("SELECT set_config(%s, %s, true)", (self.rls_setting, val))
            else:
                cur.execute(f"SET LOCAL {self.rls_setting} = %s", (val,))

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


class DuckDBParquetSimulatorBackend:
    """Offline DuckDB simulator loading `.parquet` files via `pyarrow.parquet` into SQLite."""

    dialect = "duckdb"
    execution_mode: Literal["live", "simulator"] = "simulator"

    def __init__(
        self,
        conn: sqlite3.Connection | None = None,
        *,
        seed_default: bool = True,
    ) -> None:
        if conn is not None:
            self.conn = conn
        elif seed_default:
            self.conn = init_warehouse(":memory:")
        else:
            self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._registered_views: dict[str, str] = {}

    def register_parquet_view(self, view_name: str, parquet_glob: str) -> None:
        _validate_identifier(view_name, kind="view_name")
        _validate_parquet_glob(parquet_glob)

        path_obj = Path(parquet_glob)
        if path_obj.is_dir():
            files = sorted(str(p) for p in path_obj.glob("*.parquet"))
        elif any(ch in parquet_glob for ch in "*?[]"):
            files = sorted(glob.glob(parquet_glob))
        elif path_obj.is_file():
            files = [str(path_obj)]
        else:
            files = []

        if not files:
            raise FileNotFoundError(f"No parquet files matched pattern: '{parquet_glob}'")

        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError as exc:
            raise RuntimeError(
                "pyarrow is required to register and read Parquet files in DuckDBParquetSimulatorBackend."
            ) from exc

        tables = [pq.read_table(f) for f in files]
        first = tables[0]
        col_names = [_validate_identifier(str(name), kind="column") for name in first.schema.names]

        col_types: list[str] = []
        for field_obj in first.schema:
            t = field_obj.type
            if pa.types.is_integer(t) or pa.types.is_boolean(t):
                col_types.append("INTEGER")
            elif pa.types.is_floating(t) or pa.types.is_decimal(t):
                col_types.append("REAL")
            else:
                col_types.append("TEXT")

        col_defs = ", ".join(f'"{name}" {ctype}' for name, ctype in zip(col_names, col_types))
        col_list = ", ".join(f'"{c}"' for c in col_names)
        placeholders = ", ".join("?" for _ in col_names)
        insert_sql = f'INSERT INTO "{view_name}" ({col_list}) VALUES ({placeholders})'

        with self._lock:
            self.conn.execute(f'DROP TABLE IF EXISTS "{view_name}"')
            self.conn.execute(f'CREATE TABLE "{view_name}" ({col_defs})')
            for tbl in tables:
                pydict = tbl.to_pydict()
                n_rows = tbl.num_rows
                rows = [
                    tuple(
                        int(pydict[c][i]) if isinstance(pydict[c][i], bool) else pydict[c][i]
                        for c in first.schema.names
                    )
                    for i in range(n_rows)
                ]
                if rows:
                    self.conn.executemany(insert_sql, rows)
            self.conn.commit()
            self._registered_views[view_name] = parquet_glob

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock:
            cur = self.conn.execute(sql, list(params))
            return [dict(r) for r in cur.fetchall()]


class DuckDBWarehouseBackend:
    """DuckDB lakehouse backend supporting zero-copy Parquet/CSV views and `?` parameters."""

    dialect = "duckdb"

    def __init__(
        self,
        conn: Any | None = None,
        *,
        config: WarehouseEndpointConfig | None = None,
    ) -> None:
        self.config = config
        self._simulator: DuckDBParquetSimulatorBackend | None = None

        mode = config.mode if config is not None else "auto"

        if conn is not None:
            if isinstance(conn, DuckDBParquetSimulatorBackend):
                self._simulator = conn
                self.conn = conn.conn
                self.execution_mode: Literal["live", "simulator"] = "simulator"
            elif isinstance(conn, sqlite3.Connection):
                if mode == "live":
                    raise RuntimeError("DuckDBWarehouseBackend mode='live' cannot use a SQLite connection.")
                self._simulator = DuckDBParquetSimulatorBackend(conn)
                self.conn = conn
                self.execution_mode = "simulator"
            else:
                self.conn = conn
                self.execution_mode = "live"
            self._register_configured_parquet()
            return

        if mode == "simulator":
            self._simulator = DuckDBParquetSimulatorBackend()
            self.conn = self._simulator.conn
            self.execution_mode = "simulator"
            self._register_configured_parquet()
            return

        if mode == "live":
            try:
                import duckdb  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "DuckDBWarehouseBackend mode='live' requested, but 'duckdb' is not installed."
                ) from exc
            db_path = (config.dsn if config and config.dsn else ":memory:")
            self.conn = duckdb.connect(db_path)
            self.execution_mode = "live"
            self._register_configured_parquet()
            return

        # mode == "auto"
        try:
            import duckdb  # type: ignore[import-not-found]

            db_path = (config.dsn if config and config.dsn else ":memory:")
            self.conn = duckdb.connect(db_path)
            self.execution_mode = "live"
            self._register_configured_parquet()
            return
        except Exception:
            self._simulator = DuckDBParquetSimulatorBackend()
            self.conn = self._simulator.conn
            self.execution_mode = "simulator"
            self._register_configured_parquet()

    def _register_configured_parquet(self) -> None:
        if self.config and self.config.parquet_paths:
            for view_name, pq_glob in self.config.parquet_paths.items():
                self.register_parquet_view(view_name, pq_glob)

    @classmethod
    def from_config(cls, config: WarehouseEndpointConfig) -> DuckDBWarehouseBackend:
        return cls(config=config)

    def register_parquet_view(self, view_name: str, parquet_glob: str) -> None:
        _validate_identifier(view_name, kind="view_name")
        _validate_parquet_glob(parquet_glob)
        if self._simulator is not None:
            self._simulator.register_parquet_view(view_name, parquet_glob)
            return
        escaped_glob = parquet_glob.replace("'", "''")
        self.conn.execute(
            f"CREATE OR REPLACE VIEW {view_name} AS SELECT * FROM read_parquet('{escaped_glob}')"
        )

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        if self._simulator is not None:
            return self._simulator.execute_query(
                sql, params, org_id=org_id, allow_cross_org=allow_cross_org
            )
        cur = self.conn.execute(sql, list(params))
        cols = [desc[0] for desc in (cur.description or [])]
        return [dict(zip(cols, row)) if not isinstance(row, dict) else dict(row) for row in cur.fetchall()]


def _coerce_value(val: Any, typ: str) -> Any:
    if val is None:
        return None
    t = typ.upper()
    if t in {"INTEGER", "INT64", "INT", "BIGINT", "FIXED", "LONG"}:
        try:
            return int(val)
        except Exception:
            return val
    if t in {"FLOAT", "FLOAT64", "NUMERIC", "BIGNUMERIC", "REAL", "DOUBLE"}:
        try:
            return float(val)
        except Exception:
            return val
    if t in {"BOOL", "BOOLEAN"}:
        if isinstance(val, bool):
            return val
        return str(val).lower() in {"true", "1"}
    return val


class BigQueryWarehouseBackend:
    """Google BigQuery REST API backend (`httpx`) with deterministic RLS offline simulator."""

    dialect = "bigquery"

    def __init__(
        self,
        config: WarehouseEndpointConfig | None = None,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config or WarehouseEndpointConfig(dialect="bigquery", mode="auto")
        self._client = client
        self._simulator = SimulatedPostgresRLSBackend()

        mode = self.config.mode
        has_live = bool(self.config.project_or_account and self.config.credentials_token)

        if mode == "live":
            if not has_live:
                raise RuntimeError(
                    "BigQueryWarehouseBackend mode='live' requires project_or_account (BIGQUERY_PROJECT_ID) "
                    "and credentials_token (BIGQUERY_ACCESS_TOKEN)."
                )
            self.execution_mode: Literal["live", "simulator"] = "live"
        elif mode == "auto" and has_live:
            self.execution_mode = "live"
        else:
            self.execution_mode = "simulator"

    @classmethod
    def from_config(cls, config: WarehouseEndpointConfig) -> BigQueryWarehouseBackend:
        return cls(config=config)

    def _translate_to_sqlite(self, sql: str, params: Sequence[Any]) -> tuple[str, list[Any]]:
        ordered_params: list[Any] = []

        def _repl(match: re.Match[str]) -> str:
            idx = int(match.group(1)) - 1
            if idx < 0 or idx >= len(params):
                raise ValueError(f"Missing BigQuery parameter @p{idx + 1}")
            ordered_params.append(params[idx])
            return "?"

        translated = re.sub(r"`([a-zA-Z0-9_.]+)`", r"\1", sql)
        translated = re.sub(r"@p(\d+)\b", _repl, translated)
        if not ordered_params and params and "?" in translated:
            ordered_params = list(params)
        return translated, ordered_params

    def _execute_live(self, sql: str, params: Sequence[Any]) -> list[dict[str, Any]]:
        endpoint = (self.config.endpoint_url or "https://bigquery.googleapis.com").rstrip("/")
        project = self.config.project_or_account
        token = self.config.credentials_token
        if not project or not token:
            raise RuntimeError("BigQuery live credentials missing.")

        url = f"{endpoint}/bigquery/v2/projects/{project}/queries"
        query_params = [
            {
                "name": f"p{i}",
                "parameterType": {"type": _infer_param_type(val)},
                "parameterValue": {"value": None if val is None else str(val)},
            }
            for i, val in enumerate(params, start=1)
        ]
        body: dict[str, Any] = {
            "query": sql,
            "useLegacySql": False,
        }
        if query_params:
            body["parameterMode"] = "NAMED"
            body["queryParameters"] = query_params

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        if self._client is not None:
            resp = self._client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        else:
            if httpx is None:
                raise RuntimeError("httpx is required for live warehouse HTTP execution.")
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=body, headers=headers)
                resp.raise_for_status()
                data = resp.json()

        fields = data.get("schema", {}).get("fields", [])
        raw_rows = data.get("rows", [])
        if raw_rows and isinstance(raw_rows[0], dict) and "f" in raw_rows[0] and fields:
            out: list[dict[str, Any]] = []
            for row in raw_rows:
                cells = row.get("f", [])
                rec: dict[str, Any] = {}
                for field_meta, cell in zip(fields, cells):
                    fname = str(field_meta["name"])
                    ftype = str(field_meta.get("type", "STRING"))
                    rec[fname] = _coerce_value(cell.get("v"), ftype)
                out.append(rec)
            return out
        return [dict(r) for r in raw_rows]

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        if self.execution_mode == "live":
            try:
                return self._execute_live(sql, params)
            except Exception as exc:
                if self.config.mode == "live":
                    raise ConnectionError(f"BigQuery live execution failed: {exc}") from exc
                self.execution_mode = "simulator"

        sqlite_sql, ordered_params = self._translate_to_sqlite(sql, params)
        return self._simulator.execute_query(
            sqlite_sql, ordered_params, org_id=org_id, allow_cross_org=allow_cross_org
        )


class SnowflakeWarehouseBackend:
    """Snowflake SQL REST API v2 backend (`httpx`) with deterministic RLS offline simulator."""

    dialect = "snowflake"

    def __init__(
        self,
        config: WarehouseEndpointConfig | None = None,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config or WarehouseEndpointConfig(dialect="snowflake", mode="auto")
        self._client = client
        self._simulator = SimulatedPostgresRLSBackend()

        mode = self.config.mode
        has_live = bool(self.config.endpoint_url and self.config.credentials_token)

        if mode == "live":
            if not has_live:
                raise RuntimeError(
                    "SnowflakeWarehouseBackend mode='live' requires endpoint_url (SNOWFLAKE_ACCOUNT_URL) "
                    "and credentials_token (SNOWFLAKE_TOKEN)."
                )
            self.execution_mode: Literal["live", "simulator"] = "live"
        elif mode == "auto" and has_live:
            self.execution_mode = "live"
        else:
            self.execution_mode = "simulator"

    @classmethod
    def from_config(cls, config: WarehouseEndpointConfig) -> SnowflakeWarehouseBackend:
        return cls(config=config)

    def _translate_to_sqlite(self, sql: str, params: Sequence[Any]) -> tuple[str, list[Any]]:
        if "%s" in sql:
            return sql.replace("%s", "?"), list(params)
        ordered: list[Any] = []

        def _repl(match: re.Match[str]) -> str:
            idx = int(match.group(1)) - 1
            if idx < 0 or idx >= len(params):
                raise ValueError(f"Missing Snowflake parameter :{idx + 1}")
            ordered.append(params[idx])
            return "?"

        translated = re.sub(r":(\d+)\b", _repl, sql)
        if not ordered and params and "?" in translated:
            ordered = list(params)
        return translated, ordered

    def _execute_live(self, sql: str, params: Sequence[Any]) -> list[dict[str, Any]]:
        endpoint = (self.config.endpoint_url or "").rstrip("/")
        token = self.config.credentials_token
        if not endpoint or not token:
            raise RuntimeError("Snowflake live credentials missing.")

        # Convert %s placeholders to Snowflake :1, :2... bindings when sending to SQL API v2
        sf_sql = sql
        if "%s" in sf_sql:
            counter = 0

            def _next_bind(_: re.Match[str]) -> str:
                nonlocal counter
                counter += 1
                return f":{counter}"

            sf_sql = re.sub(r"%s", _next_bind, sf_sql)

        url = f"{endpoint}/api/v2/statements"
        bindings = {
            str(i): {"type": _infer_snowflake_type(val), "value": None if val is None else str(val)}
            for i, val in enumerate(params, start=1)
        }
        body: dict[str, Any] = {"statement": sf_sql}
        if self.config.warehouse_id:
            body["warehouse"] = self.config.warehouse_id
        if self.config.database:
            body["database"] = self.config.database
        if self.config.schema:
            body["schema"] = self.config.schema
        if bindings:
            body["bindings"] = bindings

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        if self._client is not None:
            resp = self._client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        else:
            if httpx is None:
                raise RuntimeError("httpx is required for live warehouse HTTP execution.")
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=body, headers=headers)
                resp.raise_for_status()
                data = resp.json()

        row_type = data.get("resultSetMetaData", {}).get("rowType", [])
        raw_data = data.get("data", [])
        if raw_data and row_type:
            out: list[dict[str, Any]] = []
            for row in raw_data:
                rec: dict[str, Any] = {}
                for meta, val in zip(row_type, row):
                    rec[str(meta["name"])] = _coerce_value(val, str(meta.get("type", "TEXT")))
                out.append(rec)
            return out
        return [dict(r) for r in data.get("rows", [])]

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        if self.execution_mode == "live":
            try:
                return self._execute_live(sql, params)
            except Exception as exc:
                if self.config.mode == "live":
                    raise ConnectionError(f"Snowflake live execution failed: {exc}") from exc
                self.execution_mode = "simulator"

        sqlite_sql, ordered_params = self._translate_to_sqlite(sql, params)
        return self._simulator.execute_query(
            sqlite_sql, ordered_params, org_id=org_id, allow_cross_org=allow_cross_org
        )


class DatabricksWarehouseBackend:
    """Databricks SQL Statements REST API 2.0 backend (`httpx`) with RLS offline simulator."""

    dialect = "databricks"

    def __init__(
        self,
        config: WarehouseEndpointConfig | None = None,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config or WarehouseEndpointConfig(dialect="databricks", mode="auto")
        self._client = client
        self._simulator = SimulatedPostgresRLSBackend()

        mode = self.config.mode
        has_live = bool(
            self.config.endpoint_url and self.config.credentials_token and self.config.warehouse_id
        )

        if mode == "live":
            if not has_live:
                raise RuntimeError(
                    "DatabricksWarehouseBackend mode='live' requires endpoint_url (DATABRICKS_HOST), "
                    "credentials_token (DATABRICKS_TOKEN), and warehouse_id (DATABRICKS_WAREHOUSE_ID)."
                )
            self.execution_mode: Literal["live", "simulator"] = "live"
        elif mode == "auto" and has_live:
            self.execution_mode = "live"
        else:
            self.execution_mode = "simulator"

    @classmethod
    def from_config(cls, config: WarehouseEndpointConfig) -> DatabricksWarehouseBackend:
        return cls(config=config)

    def _translate_to_sqlite(self, sql: str, params: Sequence[Any]) -> tuple[str, list[Any]]:
        if ":p" in sql:
            ordered: list[Any] = []

            def _repl(match: re.Match[str]) -> str:
                idx = int(match.group(1)) - 1
                if idx < 0 or idx >= len(params):
                    raise ValueError(f"Missing Databricks parameter :p{idx + 1}")
                ordered.append(params[idx])
                return "?"

            return re.sub(r":p(\d+)\b", _repl, sql), ordered
        return sql, list(params)

    def _execute_live(self, sql: str, params: Sequence[Any]) -> list[dict[str, Any]]:
        host = (self.config.endpoint_url or "").rstrip("/")
        token = self.config.credentials_token
        wh_id = self.config.warehouse_id
        if not host or not token or not wh_id:
            raise RuntimeError("Databricks live credentials missing.")

        counter = 0

        def _rewrite_q(_: re.Match[str]) -> str:
            nonlocal counter
            counter += 1
            return f":p{counter}"

        db_sql = re.sub(r"\?", _rewrite_q, sql)
        url = f"{host}/api/2.0/sql/statements"
        parameters = [
            {
                "name": f"p{i}",
                "value": None if val is None else str(val),
                "type": _infer_param_type(val) if _infer_param_type(val) != "INT64" else "BIGINT",
            }
            for i, val in enumerate(params, start=1)
        ]
        body: dict[str, Any] = {
            "warehouse_id": wh_id,
            "statement": db_sql,
            "wait_timeout": f"{max(5, int(self.config.timeout_seconds))}s",
        }
        if parameters:
            body["parameters"] = parameters

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        if self._client is not None:
            resp = self._client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        else:
            if httpx is None:
                raise RuntimeError("httpx is required for live warehouse HTTP execution.")
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=body, headers=headers)
                resp.raise_for_status()
                data = resp.json()

        columns = data.get("manifest", {}).get("schema", {}).get("columns", [])
        data_array = data.get("result", {}).get("data_array", [])
        if data_array and columns:
            out: list[dict[str, Any]] = []
            for row in data_array:
                rec: dict[str, Any] = {}
                for col_meta, val in zip(columns, row):
                    rec[str(col_meta["name"])] = _coerce_value(
                        val, str(col_meta.get("type_name", col_meta.get("type_text", "STRING")))
                    )
                out.append(rec)
            return out
        return [dict(r) for r in data.get("rows", [])]

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        org_id: str | None = None,
        allow_cross_org: bool = False,
    ) -> list[dict[str, Any]]:
        if self.execution_mode == "live":
            try:
                return self._execute_live(sql, params)
            except Exception as exc:
                if self.config.mode == "live":
                    raise ConnectionError(f"Databricks live execution failed: {exc}") from exc
                self.execution_mode = "simulator"

        sqlite_sql, ordered_params = self._translate_to_sqlite(sql, params)
        return self._simulator.execute_query(
            sqlite_sql, ordered_params, org_id=org_id, allow_cross_org=allow_cross_org
        )


def build_backend_from_config(config: WarehouseEndpointConfig) -> WarehouseBackend:
    """Instantiate the appropriate warehouse backend from a WarehouseEndpointConfig."""
    d = config.dialect.strip().lower()
    if d == "postgres":
        return PostgresRLSWarehouseBackend.from_config(config)
    if d == "duckdb":
        return DuckDBWarehouseBackend.from_config(config)
    if d == "bigquery":
        return BigQueryWarehouseBackend.from_config(config)
    if d == "snowflake":
        return SnowflakeWarehouseBackend.from_config(config)
    if d == "databricks":
        return DatabricksWarehouseBackend.from_config(config)
    if d == "sqlite":
        conn = init_warehouse(config.dsn or ":memory:")
        return SQLiteWarehouseBackend(conn)
    raise ValueError(f"Unsupported dialect '{config.dialect}'")


class WarehouseBackendRegistry:
    """Registry mapping SQL dialects to configured live or simulator WarehouseBackends."""

    def __init__(self, backends: dict[str, WarehouseBackend] | None = None) -> None:
        self._backends: dict[str, WarehouseBackend] = {}
        if backends:
            for k, v in backends.items():
                self._backends[k.strip().lower()] = v

    @classmethod
    def from_env(cls, *, mode_override: Literal["auto", "live", "simulator"] | None = None) -> WarehouseBackendRegistry:
        reg = cls()
        for dialect in ("sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"):
            cfg = WarehouseEndpointConfig.from_env(dialect)
            if mode_override is not None:
                cfg = WarehouseEndpointConfig(
                    dialect=cfg.dialect,
                    mode=mode_override,
                    dsn=cfg.dsn,
                    rls_setting=cfg.rls_setting,
                    parquet_paths=cfg.parquet_paths,
                    endpoint_url=cfg.endpoint_url,
                    project_or_account=cfg.project_or_account,
                    database=cfg.database,
                    schema=cfg.schema,
                    warehouse_id=cfg.warehouse_id,
                    credentials_token=cfg.credentials_token,
                    timeout_seconds=cfg.timeout_seconds,
                )
            reg.register(build_backend_from_config(cfg), dialect=dialect)
        return reg

    def register(self, backend: WarehouseBackend, *, dialect: str | None = None) -> None:
        raw_dialect = dialect if dialect is not None else getattr(backend, "dialect", "")
        key = str(raw_dialect).strip().lower()
        if not key:
            raise ValueError("Backend dialect key must be non-empty")
        self._backends[key] = backend

    def get(self, dialect: str) -> WarehouseBackend:
        key = dialect.strip().lower()
        if key not in self._backends:
            raise KeyError(f"No warehouse backend registered for dialect '{dialect}'")
        return self._backends[key]

    def has(self, dialect: str) -> bool:
        return dialect.strip().lower() in self._backends

    def as_dict(self) -> dict[str, WarehouseBackend]:
        return dict(self._backends)

    def status_report(self) -> list[dict[str, Any]]:
        report: list[dict[str, Any]] = []
        for dialect in sorted(self._backends):
            b = self._backends[dialect]
            report.append(
                {
                    "dialect": dialect,
                    "backend_class": type(b).__name__,
                    "execution_mode": getattr(b, "execution_mode", "simulator"),
                }
            )
        return report
