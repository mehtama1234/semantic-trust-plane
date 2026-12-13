from __future__ import annotations

import json
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from semantic_trust_plane.backends import (
    BigQueryWarehouseBackend,
    DatabricksWarehouseBackend,
    DuckDBParquetSimulatorBackend,
    DuckDBWarehouseBackend,
    PostgresRLSWarehouseBackend,
    SimulatedPostgresRLSBackend,
    SnowflakeWarehouseBackend,
    WarehouseBackendRegistry,
    WarehouseEndpointConfig,
)
from semantic_trust_plane.federated import FederatedTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import (
    FederatedQueryRequest,
    FederatedSubQuery,
    Principal,
)
from semantic_trust_plane.ossie_compiler import compile_ossie_sql, load_ossie_model
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. WarehouseEndpointConfig.from_env & Mode Semantics (live / auto / simulator)
# ---------------------------------------------------------------------------


def test_warehouse_endpoint_config_from_env_all_dialects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    parquet_dir = tmp_path / "parquets"
    parquet_dir.mkdir()
    tbl = pa.table({"org_id": ["org-us"], "val": [10]})
    pq.write_table(tbl, parquet_dir / "fact_custom.parquet")
    # Invalid identifier filename must be ignored safely
    pq.write_table(tbl, parquet_dir / "bad-name.parquet")

    monkeypatch.setenv("SEMANTIC_WAREHOUSE_MODE", "simulator")
    monkeypatch.setenv("SEMANTIC_SQLITE_PATH", str(tmp_path / "local.db"))
    monkeypatch.setenv("SEMANTIC_POSTGRES_DSN", "postgresql://u:p@localhost:5432/db")
    monkeypatch.setenv("SEMANTIC_RLS_SETTING", "tenant.org_id")
    monkeypatch.setenv("SEMANTIC_DUCKDB_PATH", str(tmp_path / "lake.duckdb"))
    monkeypatch.setenv("SEMANTIC_DUCKDB_PARQUET_DIR", str(parquet_dir))
    monkeypatch.setenv("BIGQUERY_PROJECT_ID", "proj-123")
    monkeypatch.setenv("BIGQUERY_ACCESS_TOKEN", "bq-tok")
    monkeypatch.setenv("BIGQUERY_ENDPOINT", "https://bq.example.local")
    monkeypatch.setenv("SNOWFLAKE_ACCOUNT_URL", "https://acct.snowflakecomputing.com")
    monkeypatch.setenv("SNOWFLAKE_TOKEN", "sf-tok")
    monkeypatch.setenv("SNOWFLAKE_WAREHOUSE", "WH_ANALYTICS")
    monkeypatch.setenv("SNOWFLAKE_DATABASE", "PROD_DB")
    monkeypatch.setenv("SNOWFLAKE_SCHEMA", "SEMANTIC")
    monkeypatch.setenv("DATABRICKS_HOST", "https://dbc.example.local")
    monkeypatch.setenv("DATABRICKS_TOKEN", "dbx-tok")
    monkeypatch.setenv("DATABRICKS_WAREHOUSE_ID", "wh-999")

    sq = WarehouseEndpointConfig.from_env("sqlite")
    assert sq.dialect == "sqlite" and sq.mode == "simulator"
    assert sq.dsn == str(tmp_path / "local.db")

    pg = WarehouseEndpointConfig.from_env("postgres")
    assert pg.dialect == "postgres" and pg.mode == "simulator"
    assert pg.dsn == "postgresql://u:p@localhost:5432/db"
    assert pg.rls_setting == "tenant.org_id"

    dk = WarehouseEndpointConfig.from_env("duckdb")
    assert dk.dialect == "duckdb" and dk.dsn == str(tmp_path / "lake.duckdb")
    assert dk.parquet_paths == {"fact_custom": str(parquet_dir / "fact_custom.parquet")}

    bq = WarehouseEndpointConfig.from_env("bigquery")
    assert bq.dialect == "bigquery"
    assert bq.project_or_account == "proj-123"
    assert bq.credentials_token == "bq-tok"
    assert bq.endpoint_url == "https://bq.example.local"

    sf = WarehouseEndpointConfig.from_env("snowflake")
    assert sf.dialect == "snowflake"
    assert sf.endpoint_url == "https://acct.snowflakecomputing.com"
    assert sf.credentials_token == "sf-tok"
    assert sf.warehouse_id == "WH_ANALYTICS"
    assert sf.database == "PROD_DB"
    assert sf.schema == "SEMANTIC"

    dbx = WarehouseEndpointConfig.from_env("databricks")
    assert dbx.dialect == "databricks"
    assert dbx.endpoint_url == "https://dbc.example.local"
    assert dbx.credentials_token == "dbx-tok"
    assert dbx.warehouse_id == "wh-999"

    with pytest.raises(ValueError, match="Unsupported warehouse dialect"):
        WarehouseEndpointConfig.from_env("oracle")


def test_warehouse_live_mode_fails_closed_when_missing_or_unreachable() -> None:
    # 1. Missing credentials/DSN in mode="live" must raise immediately
    with pytest.raises(RuntimeError):
        PostgresRLSWarehouseBackend.from_config(
            WarehouseEndpointConfig(dialect="postgres", mode="live", dsn=None)
        )

    with pytest.raises(RuntimeError):
        PostgresRLSWarehouseBackend(sqlite3.connect(":memory:"), config=WarehouseEndpointConfig(dialect="postgres", mode="live"))

    with pytest.raises(RuntimeError):
        DuckDBWarehouseBackend.from_config(
            WarehouseEndpointConfig(dialect="duckdb", mode="live")
        )

    with pytest.raises(RuntimeError):
        BigQueryWarehouseBackend.from_config(
            WarehouseEndpointConfig(dialect="bigquery", mode="live")
        )

    with pytest.raises(RuntimeError):
        SnowflakeWarehouseBackend.from_config(
            WarehouseEndpointConfig(dialect="snowflake", mode="live")
        )

    with pytest.raises(RuntimeError):
        DatabricksWarehouseBackend.from_config(
            WarehouseEndpointConfig(dialect="databricks", mode="live")
        )

    # 2. Unreachable live endpoints in mode="live" must fail closed (never fall back to simulator)
    def _fail_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "service unavailable"}, request=request)

    failing_client = httpx.Client(transport=httpx.MockTransport(_fail_transport))

    bq_live = BigQueryWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="bigquery",
            mode="live",
            project_or_account="proj-1",
            credentials_token="tok",
            endpoint_url="https://bq.test",
        ),
        client=failing_client,
    )
    with pytest.raises(ConnectionError, match="BigQuery live execution failed"):
        bq_live.execute_query("SELECT 1", [], org_id="org-us")

    sf_live = SnowflakeWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="snowflake",
            mode="live",
            endpoint_url="https://sf.test",
            credentials_token="tok",
        ),
        client=failing_client,
    )
    with pytest.raises(ConnectionError, match="Snowflake live execution failed"):
        sf_live.execute_query("SELECT 1", [], org_id="org-us")

    dbx_live = DatabricksWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="databricks",
            mode="live",
            endpoint_url="https://dbx.test",
            credentials_token="tok",
            warehouse_id="wh-1",
        ),
        client=failing_client,
    )
    with pytest.raises(ConnectionError, match="Databricks live execution failed"):
        dbx_live.execute_query("SELECT 1", [], org_id="org-us")


def test_warehouse_auto_and_simulator_modes_deterministic(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SEMANTIC_POSTGRES_DSN",
        "BIGQUERY_PROJECT_ID",
        "BIGQUERY_ACCESS_TOKEN",
        "SNOWFLAKE_ACCOUNT_URL",
        "SNOWFLAKE_TOKEN",
        "DATABRICKS_HOST",
        "DATABRICKS_TOKEN",
        "DATABRICKS_WAREHOUSE_ID",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SEMANTIC_WAREHOUSE_MODE", "auto")

    reg = WarehouseBackendRegistry.from_env()
    status = {item["dialect"]: item["execution_mode"] for item in reg.status_report()}
    assert set(status) == {"sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"}
    assert all(mode == "simulator" for mode in status.values())

    # mode="auto" with unreachable HTTP endpoint falls back to simulator cleanly
    def _down_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    bq_auto = BigQueryWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="bigquery",
            mode="auto",
            project_or_account="proj-1",
            credentials_token="tok",
            endpoint_url="https://bq.unreachable",
        ),
        client=httpx.Client(transport=httpx.MockTransport(_down_transport)),
    )
    rows = bq_auto.execute_query(
        "SELECT COUNT(*) AS cnt FROM `fact_ledger` WHERE org_id = @p1",
        ["org-us"],
        org_id="org-us",
    )
    assert rows[0]["cnt"] > 0
    assert bq_auto.execution_mode == "simulator"

    # mode="simulator" stays in simulator even if credentials are provided
    dbx_sim = DatabricksWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="databricks",
            mode="simulator",
            endpoint_url="https://dbc.example.local",
            credentials_token="tok",
            warehouse_id="wh-1",
        )
    )
    assert dbx_sim.execution_mode == "simulator"


# ---------------------------------------------------------------------------
# 2. PostgresRLSWarehouseBackend & SimulatedPostgresRLSBackend
# ---------------------------------------------------------------------------


def test_postgres_rls_backwards_compatible_and_guc_validation() -> None:
    # Backwards-compatible PostgresRLSWarehouseBackend(conn, rls_setting=...) with fake psycopg-like conn
    executed: list[tuple[str, tuple[Any, ...]]] = []

    class _FakeCursor:
        description: ClassVar[list[tuple[str]]] = [("org_id",), ("net_revenue",)]

        def execute(self, sql: str, params: Any = ()) -> None:
            executed.append((sql, tuple(params)))

        def fetchall(self) -> list[tuple[Any, ...]]:
            return [("org-us", 4200000.0)]

        def close(self) -> None:
            pass

    class _FakeConn:
        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

    backend = PostgresRLSWarehouseBackend(_FakeConn(), rls_setting="custom.org_id")
    assert backend.execution_mode == "live"
    rows = backend.execute_query("SELECT org_id, net_revenue FROM fact_ledger WHERE org_id = ?", ["org-us"], org_id="org-us")
    assert rows == [{"org_id": "org-us", "net_revenue": 4200000.0}]
    assert executed[0][0] == "BEGIN"
    assert "custom.org_id" in executed[1][0] and executed[1][1] == ("org-us",)
    assert "%s" in executed[2][0] and "?" not in executed[2][0]
    assert executed[3][0] == "COMMIT"

    # SimulatedPostgresRLSBackend via SQLite connection preserves rls_setting and isolates
    pg_sqlite = PostgresRLSWarehouseBackend(init_warehouse(":memory:"), rls_setting="app.tenant_id")
    assert pg_sqlite.execution_mode == "simulator"
    assert pg_sqlite.rls_setting == "app.tenant_id"

    # GUC SQL injection attempts MUST be rejected in __init__
    for bad_setting in (
        "app.org_id; DROP TABLE fact_ledger",
        "123.bad",
        "app.org-id",
        "",
        "app..org_id",
    ):
        with pytest.raises(ValueError, match="Invalid Postgres RLS setting"):
            PostgresRLSWarehouseBackend(rls_setting=bad_setting)
        with pytest.raises(ValueError, match="Invalid Postgres RLS setting"):
            SimulatedPostgresRLSBackend(rls_setting=bad_setting)


def test_simulated_postgres_rls_nobybassrls_blocks_raw_sql_leaks() -> None:
    sim = SimulatedPostgresRLSBackend()

    # Even a raw SQL query with NO WHERE clause cannot see org-eu rows when scoped to org-us
    us_rows = sim.execute_query("SELECT ledger_id, org_id FROM fact_ledger ORDER BY ledger_id", [], org_id="org-us")
    assert len(us_rows) > 0
    assert {r["org_id"] for r in us_rows} == {"org-us"}

    eu_rows = sim.execute_query("SELECT ledger_id, org_id FROM fact_ledger ORDER BY ledger_id", [], org_id="org-eu")
    assert len(eu_rows) > 0
    assert {r["org_id"] for r in eu_rows} == {"org-eu"}

    # Attempting to bypass TEMP VIEW via explicit main. qualification is rejected
    with pytest.raises(PermissionError, match="main."):
        sim.execute_query("SELECT * FROM main.fact_ledger", [], org_id="org-us")

    # Missing org_id without allow_cross_org=True is rejected
    with pytest.raises(PermissionError):
        sim.execute_query("SELECT * FROM fact_ledger", [])

    # allow_cross_org=True permits reading across orgs
    all_rows = sim.execute_query(
        "SELECT DISTINCT org_id FROM fact_ledger ORDER BY org_id",
        [],
        allow_cross_org=True,
    )
    assert [r["org_id"] for r in all_rows] == ["org-eu", "org-us"]

    # After an error (ROLLBACK path), TEMP VIEWs are cleaned up and subsequent queries remain isolated
    with pytest.raises(sqlite3.OperationalError):
        sim.execute_query("SELECT * FROM nonexistent_table_xyz", [], org_id="org-eu")

    us_after_err = sim.execute_query("SELECT DISTINCT org_id FROM fact_ledger", [], org_id="org-us")
    assert [r["org_id"] for r in us_after_err] == ["org-us"]


# ---------------------------------------------------------------------------
# 3. DuckDBWarehouseBackend & DuckDBParquetSimulatorBackend
# ---------------------------------------------------------------------------


def test_duckdb_parquet_simulator_and_security_validations(tmp_path: Path) -> None:
    # Backwards-compatible DuckDBWarehouseBackend(conn) signature
    compat = DuckDBWarehouseBackend(init_warehouse(":memory:"))
    assert compat.execution_mode == "simulator"
    assert compat.execute_query("SELECT COUNT(*) AS c FROM fact_ledger WHERE org_id = ?", ["org-us"])[0]["c"] >= 1

    # Write real .parquet files using pyarrow and load them via DuckDBParquetSimulatorBackend
    now = datetime.now(UTC).replace(microsecond=0).isoformat()
    pq_dir = tmp_path / "lake"
    pq_dir.mkdir()
    t1 = pa.table(
        {
            "org_id": ["org-us", "org-us"],
            "segment": ["Enterprise", "SMB"],
            "amount": [1250.5, 450.25],
            "active": [True, False],
            "updated_at": [now, now],
        }
    )
    t2 = pa.table(
        {
            "org_id": ["org-eu"],
            "segment": ["Enterprise"],
            "amount": [800.0],
            "active": [True],
            "updated_at": [now],
        }
    )
    pq.write_table(t1, pq_dir / "part_01.parquet")
    pq.write_table(t2, pq_dir / "part_02.parquet")

    sim = DuckDBParquetSimulatorBackend(seed_default=False)
    sim.register_parquet_view("ext_revenue", str(pq_dir / "*.parquet"))
    rows = sim.execute_query(
        "SELECT segment, SUM(amount) AS total_amt FROM ext_revenue WHERE org_id = ? AND active = ? GROUP BY segment ORDER BY segment",
        ["org-us", 1],
    )
    assert rows == [{"segment": "Enterprise", "total_amt": 1250.5}]

    # Also test DuckDBWarehouseBackend.from_config with parquet_paths
    cfg = WarehouseEndpointConfig(
        dialect="duckdb",
        mode="simulator",
        parquet_paths={"ext_single": str(pq_dir / "part_01.parquet")},
    )
    duck_cfg = DuckDBWarehouseBackend.from_config(cfg)
    single_rows = duck_cfg.execute_query("SELECT COUNT(*) AS cnt FROM ext_single WHERE org_id = ?", ["org-us"])
    assert single_rows == [{"cnt": 2}]

    # view_name identifier injection & .. path-traversal rejection
    for bad_view in ("bad-view", "1starts_digit", "tbl; DROP TABLE x", ""):
        with pytest.raises(ValueError, match="Invalid view_name"):
            duck_cfg.register_parquet_view(bad_view, str(pq_dir / "part_01.parquet"))

    for bad_glob in ("../secret/*.parquet", "sub/../../evil.parquet", r"..\evil.parquet"):
        with pytest.raises(ValueError, match="Path traversal"):
            duck_cfg.register_parquet_view("valid_view", bad_glob)


# ---------------------------------------------------------------------------
# 4. BigQuery, Snowflake, Databricks: Simulator + Live httpx MockTransport
# ---------------------------------------------------------------------------


def test_cloud_warehouses_simulator_and_live_httpx_mock_transport() -> None:
    # A. BigQuery live httpx mock transport
    bq_captured: dict[str, Any] = {}

    def _bq_handler(request: httpx.Request) -> httpx.Response:
        bq_captured["url"] = str(request.url)
        bq_captured["auth"] = request.headers.get("Authorization")
        bq_captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "schema": {
                    "fields": [
                        {"name": "customer_segment", "type": "STRING"},
                        {"name": "net_revenue", "type": "FLOAT64"},
                        {"name": "row_cnt", "type": "INT64"},
                    ]
                },
                "rows": [
                    {"f": [{"v": "Enterprise"}, {"v": "2500000.0"}, {"v": "2"}]},
                ],
            },
            request=request,
        )

    bq = BigQueryWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="bigquery",
            mode="live",
            endpoint_url="https://bq.mock.local",
            project_or_account="acme-prod",
            credentials_token="bq-secret-token",
        ),
        client=httpx.Client(transport=httpx.MockTransport(_bq_handler)),
    )
    bq_rows = bq.execute_query(
        "SELECT customer_segment, net_revenue, row_cnt FROM `fact_ledger` WHERE org_id = @p1 AND fiscal_quarter = @p2",
        ["org-us", "Q3-2026"],
        org_id="org-us",
    )
    assert bq_rows == [{"customer_segment": "Enterprise", "net_revenue": 2500000.0, "row_cnt": 2}]
    assert bq_captured["url"] == "https://bq.mock.local/bigquery/v2/projects/acme-prod/queries"
    assert bq_captured["auth"] == "Bearer bq-secret-token"
    assert bq_captured["body"]["useLegacySql"] is False
    assert bq_captured["body"]["parameterMode"] == "NAMED"
    assert bq_captured["body"]["queryParameters"] == [
        {"name": "p1", "parameterType": {"type": "STRING"}, "parameterValue": {"value": "org-us"}},
        {"name": "p2", "parameterType": {"type": "STRING"}, "parameterValue": {"value": "Q3-2026"}},
    ]

    # BigQuery simulator execution with backticks and @p1
    bq_sim = BigQueryWarehouseBackend(WarehouseEndpointConfig(dialect="bigquery", mode="simulator"))
    bq_sim_rows = bq_sim.execute_query(
        "SELECT COUNT(*) AS cnt FROM `fact_ledger` WHERE org_id = @p1",
        ["org-us"],
        org_id="org-us",
    )
    assert bq_sim_rows[0]["cnt"] >= 4

    # B. Snowflake live httpx mock transport
    sf_captured: dict[str, Any] = {}

    def _sf_handler(request: httpx.Request) -> httpx.Response:
        sf_captured["url"] = str(request.url)
        sf_captured["auth"] = request.headers.get("Authorization")
        sf_captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "resultSetMetaData": {
                    "rowType": [
                        {"name": "org_id", "type": "TEXT"},
                        {"name": "inventory_at_risk_usd", "type": "REAL"},
                    ]
                },
                "data": [["org-us", "84000.0"]],
            },
            request=request,
        )

    sf = SnowflakeWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="snowflake",
            mode="live",
            endpoint_url="https://acme.snowflakecomputing.com",
            credentials_token="sf-secret-token",
            warehouse_id="WH_COMPUTE",
            database="ENTERPRISE",
            schema="TRUST",
        ),
        client=httpx.Client(transport=httpx.MockTransport(_sf_handler)),
    )
    sf_rows = sf.execute_query(
        "SELECT org_id, inventory_at_risk_usd FROM fact_inventory WHERE org_id = %s AND days_of_supply < %s",
        ["org-us", 14],
        org_id="org-us",
    )
    assert sf_rows == [{"org_id": "org-us", "inventory_at_risk_usd": 84000.0}]
    assert sf_captured["url"] == "https://acme.snowflakecomputing.com/api/v2/statements"
    assert sf_captured["auth"] == "Bearer sf-secret-token"
    assert sf_captured["body"]["statement"] == (
        "SELECT org_id, inventory_at_risk_usd FROM fact_inventory WHERE org_id = :1 AND days_of_supply < :2"
    )
    assert sf_captured["body"]["warehouse"] == "WH_COMPUTE"
    assert sf_captured["body"]["database"] == "ENTERPRISE"
    assert sf_captured["body"]["schema"] == "TRUST"
    assert sf_captured["body"]["bindings"] == {
        "1": {"type": "TEXT", "value": "org-us"},
        "2": {"type": "FIXED", "value": "14"},
    }

    # Snowflake simulator execution with :1 binding
    sf_sim = SnowflakeWarehouseBackend(WarehouseEndpointConfig(dialect="snowflake", mode="simulator"))
    sf_sim_rows = sf_sim.execute_query(
        "SELECT COUNT(*) AS cnt FROM fact_inventory WHERE org_id = :1",
        ["org-us"],
        org_id="org-us",
    )
    assert sf_sim_rows[0]["cnt"] >= 3

    # C. Databricks live httpx mock transport
    dbx_captured: dict[str, Any] = {}

    def _dbx_handler(request: httpx.Request) -> httpx.Response:
        dbx_captured["url"] = str(request.url)
        dbx_captured["auth"] = request.headers.get("Authorization")
        dbx_captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "manifest": {
                    "schema": {
                        "columns": [
                            {"name": "org_id", "type_name": "STRING"},
                            {"name": "simulated_tops_per_watt", "type_name": "DOUBLE"},
                        ]
                    }
                },
                "result": {"data_array": [["org-us", "35.25"]]},
            },
            request=request,
        )

    dbx = DatabricksWarehouseBackend(
        WarehouseEndpointConfig(
            dialect="databricks",
            mode="live",
            endpoint_url="https://dbc.mock.local",
            credentials_token="dbx-secret-token",
            warehouse_id="sql-wh-42",
        ),
        client=httpx.Client(transport=httpx.MockTransport(_dbx_handler)),
    )
    dbx_rows = dbx.execute_query(
        "SELECT org_id, simulated_tops_per_watt FROM fact_silicon_benchmarks WHERE org_id = ? AND tops_per_watt > ?",
        ["org-us", 20.0],
        org_id="org-us",
    )
    assert dbx_rows == [{"org_id": "org-us", "simulated_tops_per_watt": 35.25}]
    assert dbx_captured["url"] == "https://dbc.mock.local/api/2.0/sql/statements"
    assert dbx_captured["auth"] == "Bearer dbx-secret-token"
    assert dbx_captured["body"]["warehouse_id"] == "sql-wh-42"
    assert dbx_captured["body"]["statement"] == (
        "SELECT org_id, simulated_tops_per_watt FROM fact_silicon_benchmarks WHERE org_id = :p1 AND tops_per_watt > :p2"
    )
    assert dbx_captured["body"]["parameters"] == [
        {"name": "p1", "value": "org-us", "type": "STRING"},
        {"name": "p2", "value": "20.0", "type": "FLOAT64"},
    ]

    # Databricks simulator execution with :p1 parameter
    dbx_sim = DatabricksWarehouseBackend(WarehouseEndpointConfig(dialect="databricks", mode="simulator"))
    dbx_sim_rows = dbx_sim.execute_query(
        "SELECT COUNT(*) AS cnt FROM fact_silicon_benchmarks WHERE org_id = :p1",
        ["org-us"],
        org_id="org-us",
    )
    assert dbx_sim_rows[0]["cnt"] == 2


# ---------------------------------------------------------------------------
# 5. compile_ossie_sql across all 6 dialects (including databricks)
# ---------------------------------------------------------------------------


def test_compile_ossie_sql_all_six_dialects_including_databricks() -> None:
    model = load_ossie_model(REPO_ROOT / "ossie" / "finance_revenue.yaml", REPO_ROOT)
    principal = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    expected_placeholders = {
        "sqlite": ("?", "?"),
        "duckdb": ("?", "?"),
        "databricks": ("?", "?"),
        "postgres": ("%s", "%s"),
        "snowflake": ("%s", "%s"),
        "bigquery": ("@p1", "@p2"),
    }

    for dialect, (ph1, ph2) in expected_placeholders.items():
        sql, params = compile_ossie_sql(
            model=model,
            metric_name="net_revenue",
            principal=principal,
            group_by=("customer_segment",),
            filters={"fiscal_quarter": "Q3-2026"},
            dialect=dialect,
        )
        assert params == ["org-us", "Q3-2026"]
        assert ph1 in sql and ph2 in sql
        if dialect == "bigquery":
            assert "`fact_ledger`" in sql and "`dim_accounts`" in sql
        else:
            assert "`fact_ledger`" not in sql
            assert "FROM fact_ledger" in sql

    with pytest.raises(ValueError, match="Unsupported SQL dialect"):
        compile_ossie_sql(model=model, metric_name="net_revenue", principal=principal, dialect="clickhouse")


# ---------------------------------------------------------------------------
# 6. FederatedTrustEngine Cross-Domain Execution, Join, Merkle & Fail-Closed
# ---------------------------------------------------------------------------


def test_federated_trust_engine_cross_dialect_execution_and_unified_merkle_receipt() -> None:
    ledger = ReceiptLedger()
    reg = WarehouseBackendRegistry.from_env(mode_override="simulator")
    engine = FederatedTrustEngine(REPO_ROOT, reg, ledger=ledger)

    # Executive scoped to org-us (allow_cross_org=False) querying across 5 distinct dialects
    # Note: group_by deliberately omits join key "org_id" to verify auto-injection!
    exec_us = Principal(user_id="eve", role="executive", org_id="org-us", allow_cross_org=False)
    decision = engine.execute(
        FederatedQueryRequest(
            principal=exec_us,
            sub_queries=(
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="postgres",
                    filters={"fiscal_quarter": "Q3-2026"},
                    alias="fin",
                ),
                FederatedSubQuery(
                    concept_id="concept.inventory_at_risk",
                    dialect="snowflake",
                    alias="sc",
                ),
                FederatedSubQuery(
                    concept_id="concept.revenue_o2c_disputes",
                    dialect="duckdb",
                    alias="o2c",
                ),
                FederatedSubQuery(
                    concept_id="concept.procurement_duplicate_review",
                    dialect="bigquery",
                    alias="proc",
                ),
                FederatedSubQuery(
                    concept_id="concept.silicon_simulated_efficiency",
                    dialect="databricks",
                    alias="sil",
                ),
            ),
            join_keys=("org_id",),
            join_type="INNER",
            traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
    )

    assert decision.status == "VERIFIED"
    assert len(decision.sub_receipts) == 5
    assert [sr.dialect for sr in decision.sub_receipts] == [
        "postgres",
        "snowflake",
        "duckdb",
        "bigquery",
        "databricks",
    ]
    assert all(sr.execution_mode == "simulator" for sr in decision.sub_receipts)
    # Missing join key 'org_id' was auto-injected into compiled SQL SELECT & GROUP BY
    for sr in decision.sub_receipts:
        assert sr.compiled_sql is not None
        assert "AS org_id" in sr.compiled_sql
        assert "GROUP BY" in sr.compiled_sql

    assert len(decision.rows) == 1
    row = decision.rows[0]
    assert row["org_id"] == "org-us"
    assert row["fin__net_revenue"] == 4_200_000.0
    assert row["sc__inventory_at_risk_usd"] == 84_000.0
    assert row["o2c__open_dispute_exposure_usd"] == 160_000.0
    assert row["proc__duplicate_invoice_exposure_usd"] == 60_000.0
    assert row["sil__simulated_tops_per_watt"] == 35.25

    # Single unified ledger entry with federated_merkle_root & autonomous_action_executed == False
    assert len(ledger.entries) == 1
    entry = ledger.entries[0]
    assert entry["entry_hash"] == decision.receipt_hash
    assert entry["payload"]["event"] == "federated_query"
    assert entry["payload"]["federated_merkle_root"] == decision.federated_merkle_root
    assert entry["payload"]["autonomous_action_executed"] is False
    assert len(decision.federated_merkle_root) == 64
    ok, _ = ledger.verify_chain()
    assert ok is True


def test_federated_inner_vs_left_join_and_column_disambiguation() -> None:
    reg = WarehouseBackendRegistry.from_env(mode_override="simulator")
    engine = FederatedTrustEngine(REPO_ROOT, reg)
    exec_cross = Principal(user_id="ceo", role="executive", org_id="org-us", allow_cross_org=True)

    # concept.net_revenue has org-us (Enterprise, SMB) and org-eu (Enterprise, SMB)
    # concept.revenue_o2c_disputes OPEN rows: org-us (Enterprise, SMB), org-eu (Enterprise ONLY - no SMB!)
    # Joining on ("org_id", "customer_segment"):
    # - INNER join returns 3 rows (org-eu/SMB dropped)
    # - LEFT join returns 4 rows with org-eu/SMB open_dispute_exposure_usd == None
    inner_dec = engine.execute(
        FederatedQueryRequest(
            principal=exec_cross,
            sub_queries=(
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="postgres",
                    filters={"fiscal_quarter": "Q3-2026"},
                ),
                FederatedSubQuery(
                    concept_id="concept.revenue_o2c_disputes",
                    dialect="duckdb",
                ),
            ),
            join_keys=("org_id", "customer_segment"),
            join_type="INNER",
        )
    )
    assert inner_dec.status == "VERIFIED"
    assert len(inner_dec.rows) == 3
    assert {(r["org_id"], r["customer_segment"]) for r in inner_dec.rows} == {
        ("org-us", "Enterprise"),
        ("org-us", "SMB"),
        ("org-eu", "Enterprise"),
    }

    left_dec = engine.execute(
        FederatedQueryRequest(
            principal=exec_cross,
            sub_queries=(
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="postgres",
                    filters={"fiscal_quarter": "Q3-2026"},
                ),
                FederatedSubQuery(
                    concept_id="concept.revenue_o2c_disputes",
                    dialect="duckdb",
                ),
            ),
            join_keys=("org_id", "customer_segment"),
            join_type="LEFT",
        )
    )
    assert left_dec.status == "VERIFIED"
    assert len(left_dec.rows) == 4
    eu_smb = next(r for r in left_dec.rows if r["org_id"] == "org-eu" and r["customer_segment"] == "SMB")
    assert eu_smb["net_revenue"] == 600_000.0
    assert eu_smb["open_dispute_exposure_usd"] is None

    # Colliding metric / non-join dimension names without aliases are auto-disambiguated with concept_id__col
    self_join = engine.execute(
        FederatedQueryRequest(
            principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            sub_queries=(
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="postgres",
                    group_by=("customer_segment",),
                    filters={"fiscal_quarter": "Q3-2026"},
                ),
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="bigquery",
                    group_by=("customer_segment",),
                    filters={"fiscal_quarter": "Q3-2026"},
                ),
            ),
            join_keys=("org_id",),
        )
    )
    assert self_join.status == "VERIFIED"
    assert "concept.net_revenue__net_revenue" in self_join.rows[0]
    assert "concept.net_revenue__customer_segment" in self_join.rows[0]


def test_federated_fail_closed_precedence_and_edge_rejections(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")

    reg = WarehouseBackendRegistry.from_env(mode_override="simulator")
    engine = FederatedTrustEngine(tmp_path, reg)
    analyst = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    # 1. Empty sub_queries -> ABSTAINED
    empty_dec = engine.execute(FederatedQueryRequest(principal=analyst, sub_queries=()))
    assert empty_dec.status == "ABSTAINED"
    assert empty_dec.rows == []
    assert "At least one sub_query" in (empty_dec.abstention_or_denial_reason or "")

    # 2. Empty join_keys with multiple sub_queries -> ABSTAINED
    no_keys_dec = engine.execute(
        FederatedQueryRequest(
            principal=analyst,
            sub_queries=(
                FederatedSubQuery(concept_id="concept.net_revenue", dialect="postgres"),
                FederatedSubQuery(concept_id="concept.revenue_o2c_disputes", dialect="duckdb"),
            ),
            join_keys=(),
        )
    )
    assert no_keys_dec.status == "ABSTAINED"
    assert "join_keys" in (no_keys_dec.abstention_or_denial_reason or "")

    # 3. Missing join key in Ossie dimensions -> ABSTAINED
    missing_dim = engine.execute(
        FederatedQueryRequest(
            principal=analyst,
            sub_queries=(
                FederatedSubQuery(concept_id="concept.net_revenue", dialect="postgres"),
            ),
            join_keys=("nonexistent_dim",),
        )
    )
    assert missing_dim.status == "ABSTAINED"
    assert "nonexistent_dim" in (missing_dim.abstention_or_denial_reason or "")

    # 4. Introduce Ossie YAML drift on supply_chain_inventory.yaml to test precedence:
    #    DRIFT_BLOCKED > ABSTAINED, and DENIED > DRIFT_BLOCKED > ABSTAINED
    sc_yaml = tmp_path / "ossie" / "supply_chain_inventory.yaml"
    sc_yaml.write_text(sc_yaml.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")

    exec_p = Principal(user_id="eve", role="executive", org_id="org-us")
    drift_over_abstain = engine.execute(
        FederatedQueryRequest(
            principal=exec_p,
            sub_queries=(
                FederatedSubQuery(concept_id="concept.unknown_metric", dialect="postgres"),
                FederatedSubQuery(concept_id="concept.inventory_at_risk", dialect="snowflake"),
            ),
            join_keys=("org_id",),
        )
    )
    assert drift_over_abstain.status == "DRIFT_BLOCKED"
    assert drift_over_abstain.rows == []

    # Now add a DENIED sub-query (analyst cannot access concept.gross_margin)
    deny_over_drift = engine.execute(
        FederatedQueryRequest(
            principal=analyst,
            sub_queries=(
                FederatedSubQuery(concept_id="concept.unknown_metric", dialect="postgres"),
                FederatedSubQuery(concept_id="concept.inventory_at_risk", dialect="snowflake"),
                FederatedSubQuery(concept_id="concept.gross_margin", dialect="postgres"),
            ),
            join_keys=("org_id",),
        )
    )
    assert deny_over_drift.status == "DENIED"
    # Note: analyst is unauthorized for both inventory_at_risk and gross_margin, so RBAC check triggers DENIED
    # Let's also verify DENIED beats DRIFT_BLOCKED when drifted concept IS authorized for analyst:
    fin_yaml = tmp_path / "ossie" / "finance_revenue.yaml"
    fin_yaml.write_text(fin_yaml.read_text(encoding="utf-8") + "\n# fin drift\n", encoding="utf-8")
    deny_over_fin_drift = engine.execute(
        FederatedQueryRequest(
            principal=analyst,
            sub_queries=(
                FederatedSubQuery(concept_id="concept.unknown_metric", dialect="postgres"),
                FederatedSubQuery(concept_id="concept.net_revenue", dialect="postgres"),
                FederatedSubQuery(concept_id="concept.gross_margin", dialect="bigquery"),
            ),
            join_keys=("org_id",),
        )
    )
    assert deny_over_fin_drift.status == "DENIED"
    assert deny_over_fin_drift.rows == []
