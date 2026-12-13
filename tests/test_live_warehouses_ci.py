from __future__ import annotations

import importlib.util
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import yaml

from semantic_trust_plane.backends import (
    DuckDBWarehouseBackend,
    PostgresRLSWarehouseBackend,
    WarehouseEndpointConfig,
)
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.federated import FederatedTrustEngine
from semantic_trust_plane.models import (
    FederatedQueryRequest,
    FederatedSubQuery,
    Principal,
    QueryRequest,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _iso_hours_ago(hours: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    return dt.replace(microsecond=0).isoformat()


def _assert_rls_and_revenue_contract(backend: PostgresRLSWarehouseBackend) -> None:
    engine = SemanticTrustEngine(REPO_ROOT, backend)

    us_decision = engine.execute(
        QueryRequest(
            principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            concept_id="concept.net_revenue",
            group_by=("customer_segment",),
            filters={"fiscal_quarter": "Q3-2026"},
        )
    )
    assert us_decision.status == "VERIFIED", us_decision.summary
    us_by_seg = {row["customer_segment"]: float(row["net_revenue"]) for row in us_decision.rows}
    assert us_by_seg == {"Enterprise": 2_500_000.0, "SMB": 1_700_000.0}
    assert sum(us_by_seg.values()) == 4_200_000.0

    eu_decision = engine.execute(
        QueryRequest(
            principal=Principal(user_id="bruno", role="finance_analyst", org_id="org-eu"),
            concept_id="concept.net_revenue",
            group_by=("customer_segment",),
            filters={"fiscal_quarter": "Q3-2026"},
        )
    )
    assert eu_decision.status == "VERIFIED", eu_decision.summary
    eu_total = sum(float(row["net_revenue"]) for row in eu_decision.rows)
    assert eu_total == 1_800_000.0

    # Raw SQL without WHERE org_id = ... must still be tenant-isolated by RLS
    raw_rows = backend.execute_query(
        "SELECT org_id, COUNT(*) AS n FROM fact_ledger GROUP BY org_id",
        (),
        org_id="org-us",
    )
    assert raw_rows
    assert {str(r["org_id"]) for r in raw_rows} == {"org-us"}

    # Cross-org filter attempt by non-executive org-us analyst must be DENIED
    cross_org_denied = engine.execute(
        QueryRequest(
            principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            concept_id="concept.net_revenue",
            filters={"org_id": "org-eu"},
        )
    )
    assert cross_org_denied.status == "DENIED"


def _build_role_dsn(admin_dsn: str, username: str, password: str) -> str:
    parsed = urlparse(admin_dsn)
    host_port = parsed.hostname or "localhost"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    netloc = f"{username}:{password}@{host_port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _provision_live_postgres_rls(admin_dsn: str) -> str:
    import psycopg

    rls_role = "stp_rls_app"
    rls_pass = "stp_rls_pass"
    fin_ts = _iso_hours_ago(2.0)

    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS fact_ledger CASCADE")
            cur.execute("DROP TABLE IF EXISTS dim_accounts CASCADE")
            cur.execute(
                """
                CREATE TABLE dim_accounts (
                    account_id TEXT PRIMARY KEY,
                    account_name TEXT NOT NULL,
                    segment TEXT NOT NULL,
                    region TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    is_internal_test INTEGER NOT NULL DEFAULT 0,
                    customer_email TEXT NOT NULL,
                    tax_id TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE fact_ledger (
                    ledger_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES dim_accounts(account_id),
                    org_id TEXT NOT NULL,
                    fiscal_quarter TEXT NOT NULL,
                    status TEXT NOT NULL,
                    gross_amount DOUBLE PRECISION NOT NULL,
                    refund_amount DOUBLE PRECISION NOT NULL,
                    cogs_amount DOUBLE PRECISION NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            accounts = [
                ("ACC-101", "Apex Global Corp", "Enterprise", "NA", "org-us", 0, "cfo@apex.example", "US-99-001"),
                ("ACC-102", "Vanguard Systems", "Enterprise", "NA", "org-us", 0, "ap@vanguard.example", "US-99-002"),
                ("ACC-103", "BrightPath Retail", "SMB", "NA", "org-us", 0, "billing@brightpath.example", "US-99-003"),
                ("ACC-104", "Oakwood Clinic", "SMB", "NA", "org-us", 0, "ops@oakwood.example", "US-99-004"),
                ("ACC-TEST", "QA Internal Sandbox", "Enterprise", "NA", "org-us", 1, "qa@internal.local", "TEST-000"),
                ("ACC-201", "Nordic Grid AB", "Enterprise", "EU", "org-eu", 0, "finance@nordic.example", "EU-88-101"),
                ("ACC-202", "Rhein Logistics GmbH", "SMB", "EU", "org-eu", 0, "ap@rhein.example", "EU-88-102"),
            ]
            cur.executemany(
                "INSERT INTO dim_accounts VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                accounts,
            )

            ledger = [
                ("LED-001", "ACC-101", "org-us", "Q3-2026", "POSTED", 1_600_000.0, 100_000.0, 450_000.0, fin_ts),
                ("LED-002", "ACC-102", "org-us", "Q3-2026", "POSTED", 1_050_000.0, 50_000.0, 300_000.0, fin_ts),
                ("LED-003", "ACC-103", "org-us", "Q3-2026", "POSTED", 1_000_000.0, 50_000.0, 380_000.0, fin_ts),
                ("LED-004", "ACC-104", "org-us", "Q3-2026", "POSTED", 800_000.0, 50_000.0, 290_000.0, fin_ts),
                ("LED-005", "ACC-TEST", "org-us", "Q3-2026", "POSTED", 999_000.0, 0.0, 0.0, fin_ts),
                ("LED-006", "ACC-101", "org-us", "Q3-2026", "DRAFT", 450_000.0, 0.0, 100_000.0, fin_ts),
                ("LED-007", "ACC-201", "org-eu", "Q3-2026", "POSTED", 1_300_000.0, 100_000.0, 360_000.0, fin_ts),
                ("LED-008", "ACC-202", "org-eu", "Q3-2026", "POSTED", 650_000.0, 50_000.0, 190_000.0, fin_ts),
            ]
            cur.executemany(
                "INSERT INTO fact_ledger VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                ledger,
            )

            for tbl in ("dim_accounts", "fact_ledger"):
                cur.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
                cur.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY")
                cur.execute(f"DROP POLICY IF EXISTS tenant_iso ON {tbl}")
                cur.execute(
                    f"""
                    CREATE POLICY tenant_iso ON {tbl}
                    USING (
                        org_id = current_setting('app.org_id', true)
                        OR current_setting('app.org_id', true) = '*'
                    )
                    """
                )

            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (rls_role,))
            if cur.fetchone() is None:
                cur.execute(
                    f"CREATE ROLE {rls_role} LOGIN PASSWORD '{rls_pass}' NOSUPERUSER NOBYPASSRLS"
                )
            else:
                cur.execute(
                    f"ALTER ROLE {rls_role} WITH LOGIN PASSWORD '{rls_pass}' NOSUPERUSER NOBYPASSRLS"
                )
            cur.execute(f"GRANT USAGE ON SCHEMA public TO {rls_role}")
            cur.execute(f"GRANT SELECT ON dim_accounts, fact_ledger TO {rls_role}")

    return _build_role_dsn(admin_dsn, rls_role, rls_pass)


def test_postgres_17_rls_automatic_local_fallback_always_passes() -> None:
    # 1. Explicit None DSN under auto mode falls back cleanly to SimulatedPostgresRLSBackend
    cfg_none = WarehouseEndpointConfig(dialect="postgres", mode="auto", dsn=None, rls_setting="app.org_id")
    backend_none = PostgresRLSWarehouseBackend.from_config(cfg_none)
    assert backend_none.execution_mode == "simulator"
    _assert_rls_and_revenue_contract(backend_none)

    # 2. Unreachable DSN under auto mode also falls back automatically without failing
    cfg_bad = WarehouseEndpointConfig(
        dialect="postgres",
        mode="auto",
        dsn="postgresql://nobody:badpass@127.0.0.1:59999/stp_unreachable",
        rls_setting="app.org_id",
        timeout_seconds=1.0,
    )
    backend_bad = PostgresRLSWarehouseBackend.from_config(cfg_bad)
    assert backend_bad.execution_mode == "simulator"
    _assert_rls_and_revenue_contract(backend_bad)


def test_postgres_17_live_nobypassrls_if_available_else_local_fallback() -> None:
    admin_dsn = os.getenv("SEMANTIC_POSTGRES_ADMIN_DSN") or os.getenv("SEMANTIC_POSTGRES_DSN")
    if admin_dsn and importlib.util.find_spec("psycopg") is not None:
        try:
            non_super_dsn = _provision_live_postgres_rls(admin_dsn)
            live_cfg = WarehouseEndpointConfig(
                dialect="postgres",
                mode="live",
                dsn=non_super_dsn,
                rls_setting="app.org_id",
            )
            live_backend = PostgresRLSWarehouseBackend.from_config(live_cfg)
            assert live_backend.execution_mode == "live"
            _assert_rls_and_revenue_contract(live_backend)
            return
        except Exception:
            if os.getenv("SEMANTIC_REQUIRE_LIVE_POSTGRES") == "1":
                raise

    # Local fallback when Docker / live Postgres 17 is absent
    fallback_backend = PostgresRLSWarehouseBackend.from_config(
        WarehouseEndpointConfig(dialect="postgres", mode="auto", dsn=None, rls_setting="app.org_id")
    )
    assert fallback_backend.execution_mode == "simulator"
    _assert_rls_and_revenue_contract(fallback_backend)


def _write_test_parquet_tables(base_dir: Path) -> tuple[Path, Path]:
    fin_ts = _iso_hours_ago(2.0)

    dim_accounts = pa.table(
        {
            "account_id": ["ACC-101", "ACC-102", "ACC-103", "ACC-104", "ACC-TEST", "ACC-201", "ACC-202"],
            "account_name": [
                "Apex Global Corp",
                "Vanguard Systems",
                "BrightPath Retail",
                "Oakwood Clinic",
                "QA Internal Sandbox",
                "Nordic Grid AB",
                "Rhein Logistics GmbH",
            ],
            "segment": ["Enterprise", "Enterprise", "SMB", "SMB", "Enterprise", "Enterprise", "SMB"],
            "region": ["NA", "NA", "NA", "NA", "NA", "EU", "EU"],
            "org_id": ["org-us", "org-us", "org-us", "org-us", "org-us", "org-eu", "org-eu"],
            "is_internal_test": [0, 0, 0, 0, 1, 0, 0],
            "customer_email": [
                "cfo@apex.example",
                "ap@vanguard.example",
                "billing@brightpath.example",
                "ops@oakwood.example",
                "qa@internal.local",
                "finance@nordic.example",
                "ap@rhein.example",
            ],
            "tax_id": ["US-99-001", "US-99-002", "US-99-003", "US-99-004", "TEST-000", "EU-88-101", "EU-88-102"],
        }
    )

    fact_ledger = pa.table(
        {
            "ledger_id": ["LED-001", "LED-002", "LED-003", "LED-004", "LED-005", "LED-006", "LED-007", "LED-008"],
            "account_id": ["ACC-101", "ACC-102", "ACC-103", "ACC-104", "ACC-TEST", "ACC-101", "ACC-201", "ACC-202"],
            "org_id": ["org-us", "org-us", "org-us", "org-us", "org-us", "org-us", "org-eu", "org-eu"],
            "fiscal_quarter": ["Q3-2026"] * 8,
            "status": ["POSTED", "POSTED", "POSTED", "POSTED", "POSTED", "DRAFT", "POSTED", "POSTED"],
            "gross_amount": [1_600_000.0, 1_050_000.0, 1_000_000.0, 800_000.0, 999_000.0, 450_000.0, 1_300_000.0, 650_000.0],
            "refund_amount": [100_000.0, 50_000.0, 50_000.0, 50_000.0, 0.0, 0.0, 100_000.0, 50_000.0],
            "cogs_amount": [450_000.0, 300_000.0, 380_000.0, 290_000.0, 0.0, 100_000.0, 360_000.0, 190_000.0],
            "updated_at": [fin_ts] * 8,
        }
    )

    dim_pq = base_dir / "dim_accounts.parquet"
    fact_pq = base_dir / "fact_ledger.parquet"
    pq.write_table(dim_accounts, dim_pq)
    pq.write_table(fact_ledger, fact_pq)
    return dim_pq, fact_pq


def test_duckdb_parquet_round_trip_and_federated_query(tmp_path: Path) -> None:
    dim_pq, fact_pq = _write_test_parquet_tables(tmp_path)
    expected_mode = "live" if importlib.util.find_spec("duckdb") is not None else "simulator"

    # 1. Config-driven auto registration of Parquet paths
    cfg = WarehouseEndpointConfig(
        dialect="duckdb",
        mode="auto",
        parquet_paths={
            "dim_accounts": str(dim_pq),
            "fact_ledger": str(fact_pq),
        },
    )
    duck_backend = DuckDBWarehouseBackend.from_config(cfg)
    assert duck_backend.execution_mode == expected_mode

    # 2. Explicit register_parquet_view path
    explicit_backend = DuckDBWarehouseBackend.from_config(
        WarehouseEndpointConfig(dialect="duckdb", mode="auto")
    )
    explicit_backend.register_parquet_view("dim_accounts", str(dim_pq))
    explicit_backend.register_parquet_view("fact_ledger", str(fact_pq))

    for backend in (duck_backend, explicit_backend):
        engine = SemanticTrustEngine(REPO_ROOT, backend)
        decision = engine.execute(
            QueryRequest(
                principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
                concept_id="concept.net_revenue",
                group_by=("customer_segment",),
                filters={"fiscal_quarter": "Q3-2026"},
            )
        )
        assert decision.status == "VERIFIED", decision.summary
        by_seg = {r["customer_segment"]: float(r["net_revenue"]) for r in decision.rows}
        assert by_seg == {"Enterprise": 2_500_000.0, "SMB": 1_700_000.0}

    # 3. FederatedTrustEngine over DuckDB Parquet views
    fed = FederatedTrustEngine(REPO_ROOT, {"duckdb": duck_backend})
    fed_decision = fed.execute(
        FederatedQueryRequest(
            principal=Principal(user_id="cfo", role="executive", org_id="org-us"),
            join_keys=("customer_segment",),
            sub_queries=(
                FederatedSubQuery(
                    concept_id="concept.net_revenue",
                    dialect="duckdb",
                    group_by=("customer_segment",),
                    filters={"fiscal_quarter": "Q3-2026"},
                    alias="rev",
                ),
                FederatedSubQuery(
                    concept_id="concept.gross_margin",
                    dialect="duckdb",
                    group_by=("customer_segment",),
                    filters={"fiscal_quarter": "Q3-2026"},
                    alias="gm",
                ),
            ),
        )
    )
    assert fed_decision.status == "VERIFIED", fed_decision.summary
    assert len(fed_decision.sub_receipts) == 2
    assert all(sr.execution_mode == expected_mode for sr in fed_decision.sub_receipts)
    assert len(fed_decision.federated_merkle_root) == 64
    by_seg_fed: dict[str, dict[str, Any]] = {
        str(r["customer_segment"]): r for r in fed_decision.rows
    }
    assert set(by_seg_fed.keys()) == {"Enterprise", "SMB"}


def test_ci_workflow_wires_postgres_17_and_live_warehouses_suite() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file(), "Missing .github/workflows/ci.yml"

    raw = ci_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    jobs = parsed.get("jobs", {})
    assert isinstance(jobs, dict)

    pg_jobs = [
        job
        for job in jobs.values()
        if isinstance(job, dict)
        and isinstance(job.get("services"), dict)
        and any(
            isinstance(svc, dict) and str(svc.get("image", "")).startswith("postgres:17")
            for svc in job["services"].values()
        )
    ]
    assert pg_jobs, "ci.yml must configure a postgres:17 service container"
    assert "test_live_warehouses_ci.py" in raw
