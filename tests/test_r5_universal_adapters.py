from __future__ import annotations

import base64
import json
import shutil
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.middleware import (
    SemanticMiddlewareConfig,
    TrustPlaneMiddleware,
    resolve_semantic_trust_plane,
)
from semantic_trust_plane.models import Principal
from semantic_trust_plane.okf_loader import load_okf_catalog
from semantic_trust_plane.ossie_compiler import load_ossie_model, verify_attestation
from semantic_trust_plane.universal_adapters import (
    export_adapter,
    import_adapter,
    verify_adapter_roundtrip,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Native Third-Party Fixture Sources (NO @ossie-meta / meta: / ossie_meta:)
# ---------------------------------------------------------------------------

NATIVE_DBT_METRICFLOW_YAML = """
semantic_models:
  - name: revenue_orders
    model: ref('fact_orders')
    defaults:
      agg_time_dimension: updated_at
    entities:
      - name: order_id
        type: primary
      - name: org_id
        type: foreign
    dimensions:
      - name: org_id
        type: categorical
        expr: org_id
      - name: customer_segment
        type: categorical
        expr: customer_segment
      - name: customer_email
        type: categorical
        expr: customer_email
      - name: updated_at
        type: time
        expr: updated_at
    measures:
      - name: gross_revenue
        description: Sum of order amounts
        agg: sum
        expr: order_amount
metrics:
  - name: total_order_revenue
    description: Total gross order revenue
    type: simple
    type_params:
      measure: gross_revenue
"""

NATIVE_LOOKML_SOURCE = """
view: warehouse_orders {
  sql_table_name: fact_orders ;;

  dimension: org_id {
    type: string
    sql: ${TABLE}.org_id ;;
  }

  dimension: region {
    type: string
    sql: ${TABLE}.region ;;
  }

  dimension: customer_email {
    type: string
    sql: ${TABLE}.customer_email ;;
  }

  dimension_group: updated_at {
    type: time
    sql: ${TABLE}.updated_at ;;
  }

  measure: net_order_value {
    type: sum
    description: "Net order value in USD"
    sql: ${TABLE}.net_amount ;;
    value_format_name: usd
  }
}

explore: warehouse_orders {
  sql_always_where: ${TABLE}.status = 'POSTED' AND ${TABLE}.is_test = 0 ;;
  join: dim_accounts {
    type: inner
    sql_on: ${warehouse_orders.account_id} = ${dim_accounts.account_id} ;;
  }
}
"""

NATIVE_CUBE_YAML = """
cubes:
  - name: subscription_billing
    sql_table: fact_subscriptions
    joins:
      - name: billing_to_accounts
        relationship: many_to_one
        sql: "{CUBE}.account_id = dim_accounts.account_id"
    dimensions:
      - name: org_id
        sql: org_id
        type: string
      - name: plan_tier
        sql: plan_tier
        type: string
      - name: tax_id
        sql: tax_id
        type: string
    segments:
      - name: active_only
        sql: "{CUBE}.status = 'ACTIVE'"
    measures:
      - name: mrr_usd
        type: sum
        sql: monthly_recurring_usd
        description: Monthly recurring revenue in USD
"""

NATIVE_SNOWFLAKE_SV_DDL = """
CREATE OR REPLACE SEMANTIC VIEW analytics.public.sales_sv
  TABLES (
    fact_sales AS analytics.public.fact_sales PRIMARY KEY (sale_id),
    dim_region AS analytics.public.dim_region PRIMARY KEY (region_id)
  )
  RELATIONSHIPS (
    sales_to_region AS fact_sales(region_id) REFERENCES dim_region(region_id)
  )
  DIMENSIONS (
    fact_sales.org_id AS fact_sales.org_id,
    dim_region.region_name AS dim_region.region_name,
    fact_sales.employee_ssn AS fact_sales.employee_ssn
  )
  METRICS (
    fact_sales.total_sales AS SUM(fact_sales.amount_usd) COMMENT = 'Total sales in USD'
  );
"""


@pytest.mark.parametrize(
    ("fmt", "source_text", "expected_base_table", "expected_metric"),
    [
        ("dbt_metricflow", NATIVE_DBT_METRICFLOW_YAML, "fact_orders", "total_order_revenue"),
        ("lookml", NATIVE_LOOKML_SOURCE, "fact_orders", "net_order_value"),
        ("cube", NATIVE_CUBE_YAML, "fact_subscriptions", "mrr_usd"),
        ("snowflake_sv", NATIVE_SNOWFLAKE_SV_DDL, "fact_sales", "total_sales"),
    ],
)
def test_native_third_party_parsing_and_roundtrip_parity(
    tmp_path: Path,
    fmt: str,
    source_text: str,
    expected_base_table: str,
    expected_metric: str,
) -> None:
    out_dir = tmp_path / fmt
    artifacts = import_adapter(fmt, source_text, out_root=out_dir)
    assert len(artifacts) == 1
    art = artifacts[0]

    assert art.format == fmt
    assert art.model.base_table == expected_base_table
    assert expected_metric in art.model.metrics
    assert art.model.dimensions["org_id"].rls_key is True

    # Safe defaults for native third-party models without @ossie-meta / meta:
    concept = art.concepts[0]
    assert concept.allowed_roles == ("analyst", "executive")
    assert concept.epistemic_class == "measured"
    assert concept.execution_boundary == "read_only"
    assert len(concept.forbidden_fields) >= 1

    # Generated OKF + Ossie artifacts verify cleanly with zero drift
    att_check, _ = verify_attestation(concept, out_dir)
    assert att_check.verified is True

    # Bidirectional round-trip: import -> export -> import structural parity
    rt = verify_adapter_roundtrip(fmt, source_text)
    assert rt["verified"] is True
    assert rt["diffs"] == []


def test_native_lookml_and_snowflake_specific_extractions() -> None:
    # LookML: sql_always_where & explore join & PII exclusion
    lookml_art = import_adapter("lookml", NATIVE_LOOKML_SOURCE)[0]
    assert len(lookml_art.model.default_filters) == 2
    assert "dim_accounts" in lookml_art.model.relationships
    rel = lookml_art.model.relationships["dim_accounts"]
    assert rel.from_table == "warehouse_orders"
    assert rel.to_table == "dim_accounts"
    assert "customer_email" in lookml_art.concepts[0].forbidden_fields
    assert "customer_email" not in lookml_art.model.dimensions
    assert lookml_art.model.freshness_column == "updated_at"

    # Snowflake SV: TABLES + RELATIONSHIPS + PII exclusion
    sf_art = import_adapter("snowflake_sv", NATIVE_SNOWFLAKE_SV_DDL)[0]
    assert "sales_to_region" in sf_art.model.relationships
    sf_rel = sf_art.model.relationships["sales_to_region"]
    assert (sf_rel.from_table, sf_rel.from_column, sf_rel.to_table, sf_rel.to_column) == (
        "fact_sales",
        "region_id",
        "dim_region",
        "region_id",
    )
    assert "employee_ssn" in sf_art.concepts[0].forbidden_fields
    assert "employee_ssn" not in sf_art.model.dimensions


@pytest.mark.parametrize("fmt", ["dbt_metricflow", "lookml", "cube", "snowflake_sv"])
def test_canonical_governance_roundtrip_from_repo_models(fmt: str) -> None:
    catalog = load_okf_catalog(REPO_ROOT)
    # Supply chain model has action_boundary/execution_boundary = read_and_propose_escalation,
    # relationships, default_filters, allowed_roles, forbidden_fields, rls_key, freshness_column.
    sc_concept = catalog["concept.inventory_at_risk"]
    sc_model = load_ossie_model(REPO_ROOT / sc_concept.ossie_model, REPO_ROOT)

    # Finance model additionally exercises allowed_values on customer_segment and multi-metric concepts
    fin_model = load_ossie_model(REPO_ROOT / "ossie" / "finance_revenue.yaml", REPO_ROOT)
    fin_concepts = [catalog["concept.net_revenue"], catalog["concept.gross_margin"]]

    for model, concepts in [(sc_model, [sc_concept]), (fin_model, fin_concepts)]:
        exported = export_adapter(fmt, model, concepts)
        reimported = import_adapter(fmt, exported, domain=model.domain, owner=model.owner)
        assert len(reimported) == 1
        art = reimported[0]

        assert art.model.base_table == model.base_table
        assert art.model.freshness_column == model.freshness_column
        assert art.model.dimensions == model.dimensions
        assert art.model.dimensions["org_id"].rls_key is True
        assert art.model.metrics == model.metrics
        assert art.model.default_filters == model.default_filters
        assert art.model.relationships == model.relationships

        orig_by_metric = {c.ossie_metric: c for c in concepts}
        re_by_metric = {c.ossie_metric: c for c in art.concepts}
        assert set(re_by_metric) == set(orig_by_metric)
        for mname, orig_c in orig_by_metric.items():
            re_c = re_by_metric[mname]
            assert re_c.allowed_roles == orig_c.allowed_roles
            assert re_c.forbidden_fields == orig_c.forbidden_fields
            assert re_c.epistemic_class == orig_c.epistemic_class
            assert re_c.execution_boundary == orig_c.execution_boundary

        res = verify_adapter_roundtrip(fmt, model, concepts)
        assert res["verified"] is True
        assert res["diffs"] == []


@pytest.mark.parametrize(
    ("fmt", "bad_source"),
    [
        ("unsupported_format", "semantic_models: []"),
        ("", "semantic_models: []"),
        ("dbt_metricflow", "not_a_metricflow_doc: true"),
        ("dbt_metricflow", ":::invalid_yaml::: ["),
        ("lookml", "explore: orphan_explore {}"),
        ("lookml", "view: unclosed { dimension: x { type: string"),
        ("cube", "cubes: []"),
        ("snowflake_sv", "SELECT * FROM fact_sales;"),
        ("snowflake_sv", "CREATE SEMANTIC VIEW broken TABLES (t1) METRICS (bad_metric_syntax);"),
    ],
)
def test_adapter_fail_closed_on_unsupported_or_malformed_inputs(fmt: str, bad_source: str) -> None:
    with pytest.raises(ValueError):
        import_adapter(fmt, bad_source)

    fin_model = load_ossie_model(REPO_ROOT / "ossie" / "finance_revenue.yaml", REPO_ROOT)
    if fmt in {"unsupported_format", ""}:
        with pytest.raises(ValueError):
            export_adapter(fmt, fin_model)


def test_trust_plane_middleware_verify_wrap_and_resolver(tmp_path: Path) -> None:
    # 1. Sibling resolution works locally
    resolved = resolve_semantic_trust_plane(REPO_ROOT)
    assert resolved["resolved"] is True
    assert resolved["mode"] == "local"

    # 2. verify_or_block passes on clean repo and raises PermissionError on drift
    mw = TrustPlaneMiddleware(SemanticMiddlewareConfig(repo_root=REPO_ROOT))
    checks = mw.verify_or_block()
    assert len(checks) >= 10
    assert all(c.verified for c in checks)

    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")
    fin_yaml = tmp_path / "ossie" / "finance_revenue.yaml"
    fin_yaml.write_text(fin_yaml.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
    drifted_mw = TrustPlaneMiddleware(SemanticMiddlewareConfig(repo_root=tmp_path))
    with pytest.raises(PermissionError, match="DRIFT_BLOCKED"):
        drifted_mw.verify_or_block("concept.net_revenue")

    # 3. wrap_tool_call blocks raw SQL when block_raw_sql=True
    analyst = Principal(user_id="alice", role="finance_analyst", org_id="org-us")
    with pytest.raises(PermissionError, match="RAW_SQL_BLOCKED"):
        mw.wrap_tool_call(
            "execute_raw_sql",
            {"sql": "SELECT * FROM fact_ledger"},
            analyst,
        )
    with pytest.raises(PermissionError, match="RAW_SQL_BLOCKED"):
        mw.wrap_tool_call(
            "run_analytics_helper",
            {"payload": {"query_text": "SELECT gross_amount FROM fact_ledger"}},
            analyst,
        )

    # 4. wrap_tool_call enforces RBAC/RLS/epistemic and attaches verifiable Ed25519 provenance
    with pytest.raises(PermissionError):
        mw.wrap_tool_call(
            "query_attested_metric",
            {"concept_id": "concept.gross_margin"},
            analyst,  # finance_analyst not allowed on gross_margin
        )

    kp = Ed25519KeyPair.generate(key_id="test-mw-key")
    signed_mw = TrustPlaneMiddleware(SemanticMiddlewareConfig(repo_root=REPO_ROOT), key_pair=kp)
    wrapped = signed_mw.wrap_tool_call(
        "query_attested_metric",
        {"concept_id": "concept.net_revenue", "filters": {"fiscal_quarter": "Q3-2026"}},
        analyst,
        handler=lambda name, args: {"ok": True, "tool": name},
    )
    assert wrapped["status"] == "VERIFIED"
    assert wrapped["attestation_verified"] is True
    assert wrapped["okf_sha256"]
    assert wrapped["ossie_sha256"]
    assert wrapped["receipt_hash"]
    assert wrapped["ed25519_signature"]
    assert wrapped["result"] == {"ok": True, "tool": "query_attested_metric"}

    # Cryptographically verify Ed25519 signature over canonical payload
    sign_input = json.dumps(
        {
            "tool_name": "query_attested_metric",
            "concept_id": "concept.net_revenue",
            "principal_user": analyst.user_id,
            "principal_role": analyst.role,
            "principal_org": analyst.org_id,
            "okf_sha256": wrapped["okf_sha256"],
            "ossie_sha256": wrapped["ossie_sha256"],
            "receipt_hash": wrapped["receipt_hash"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    sig_bytes = base64.b64decode(wrapped["ed25519_signature"])
    pub_bytes = base64.b64decode(wrapped["ed25519_public_key"])
    assert Ed25519KeyPair.verify(pub_bytes, sign_input, sig_bytes) is True


def test_pure_asgi_middleware_preserves_sse_streaming_and_blocks_drift_with_409(tmp_path: Path) -> None:
    def _build_test_app(repo_dir: Path) -> FastAPI:
        app = FastAPI()
        mw = TrustPlaneMiddleware(
            SemanticMiddlewareConfig(repo_root=repo_dir, guarded_prefixes=("/v1/",))
        )
        app.add_middleware(mw.create_fastapi_middleware())

        @app.get("/health")
        async def health() -> dict[str, str]:
            return {"status": "ok"}

        @app.get("/v1/mesh/execute/stream")
        async def sse_stream() -> StreamingResponse:
            async def _gen() -> AsyncIterator[bytes]:
                yield b"data: {\"step\": 1}\n\n"
                yield b"data: {\"step\": 2}\n\n"
                yield b"data: {\"done\": true}\n\n"

            return StreamingResponse(_gen(), media_type="text/event-stream")

        return app

    # 1. Clean repo: SSE streaming chunks preserved + trust headers injected
    clean_client = TestClient(_build_test_app(REPO_ROOT))
    with clean_client.stream("GET", "/v1/mesh/execute/stream") as resp:
        assert resp.status_code == 200
        assert resp.headers.get("x-semantic-trust-verified") == "true"
        assert resp.headers.get("x-okf-sha256")
        chunks = [c for c in resp.iter_text() if c]
        joined = "".join(chunks)
        assert '{"step": 1}' in joined
        assert '{"step": 2}' in joined
        assert '{"done": true}' in joined

    # 2. Drifted repo: guarded /v1/ returns 409 DRIFT_BLOCKED, unguarded /health stays 200
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")
    fin_yaml = tmp_path / "ossie" / "finance_revenue.yaml"
    fin_yaml.write_text(fin_yaml.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")

    drifted_client = TestClient(_build_test_app(tmp_path))
    health_resp = drifted_client.get("/health")
    assert health_resp.status_code == 200
    assert "x-semantic-trust-verified" not in health_resp.headers

    blocked_resp = drifted_client.get("/v1/mesh/execute/stream")
    assert blocked_resp.status_code == 409
    assert blocked_resp.headers.get("x-semantic-trust-verified") == "false"
    assert blocked_resp.json()["status"] == "DRIFT_BLOCKED"
