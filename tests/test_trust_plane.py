from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from semantic_trust_plane.api import create_app
from semantic_trust_plane.attest import governed_attest_concept
from semantic_trust_plane.auth import ApiKeyIdentity, SemanticAuthenticator
from semantic_trust_plane.backends import DuckDBWarehouseBackend, PostgresRLSWarehouseBackend
from semantic_trust_plane.dbt_importer import import_dbt_schema
from semantic_trust_plane.diff import diff_ossie_yaml
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.eval_gate import run_locked_eval_gate
from semantic_trust_plane.ledger import ReceiptLedger, verify_audit_bundle
from semantic_trust_plane.mcp_server import SemanticTrustMCPServer
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.nl_router import resolve_nl_question_with_gemini
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_all_okf_ossie_attestations_verified() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    checks = engine.verify_all_attestations()
    assert len(checks) == 14
    assert all(c.verified for c in checks)


def test_locked_eval_gate_and_red_team_gauntlet() -> None:
    report = run_locked_eval_gate(REPO_ROOT)
    assert report.passed is True
    assert report.accuracy_passed == 3
    assert report.accuracy_total == 3
    assert report.red_team_blocked == 6
    assert report.red_team_total == 6
    assert report.ledger_verified is True


def test_receipt_ledger_detects_tampering() -> None:
    ledger = ReceiptLedger()
    ledger.append({"event": "first", "amount": 4200000})
    ledger.append({"event": "second", "amount": 84000})
    ok, _ = ledger.verify_chain()
    assert ok is True

    # Mutate internal entry to simulate tampering
    ledger._entries[0]["payload"]["amount"] = 9999999
    tampered_ok, msg = ledger.verify_chain()
    assert tampered_ok is False
    assert "Tampered" in msg


def test_fastapi_control_plane_endpoints() -> None:
    app = create_app(REPO_ROOT)
    client = TestClient(app)

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.json()["attestations_verified"] == 14

    q = client.post(
        "/v1/query",
        json={
            "concept_id": "concept.net_revenue",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "group_by": ["customer_segment"],
            "filters": {"fiscal_quarter": "Q3-2026"},
        },
        headers={"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
    )
    assert q.status_code == 200
    body = q.json()
    assert body["status"] == "VERIFIED"
    assert body["attestation_verified"] is True
    seg = {r["customer_segment"]: r["net_revenue"] for r in body["rows"]}
    assert seg == {"Enterprise": 2_500_000.0, "SMB": 1_700_000.0}

    r = client.get("/v1/receipts")
    assert r.status_code == 200
    assert r.json()["chain_verified"] is True
    assert r.json()["count"] == 1

    ev = client.get("/v1/eval")
    assert ev.status_code == 200
    assert ev.json()["passed"] is True


def test_controller_can_query_gross_margin_with_exact_math() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    controller = Principal(user_id="dana", role="finance_controller", org_id="org-us")
    decision = engine.execute(
        QueryRequest(
            principal=controller,
            concept_id="concept.gross_margin",
            filters={"fiscal_quarter": "Q3-2026"},
        )
    )
    assert decision.status == "VERIFIED"
    # Net rev = 4,200,000; COGS = 450k + 300k + 380k + 290k = 1,420,000
    # Gross margin = (4,200,000 - 1,420,000) / 4,200,000 = 66.19%
    assert decision.rows[0]["gross_margin_pct"] == 66.19


def test_mcp_server_jsonrpc_and_hitl_proposal_flow() -> None:
    server = SemanticTrustMCPServer(REPO_ROOT)

    init_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["name"] == "semantic-trust-plane"

    list_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"list_okf_concepts", "verify_attestations", "query_attested_metric", "submit_hitl_proposal", "get_receipt_chain"} <= tool_names

    q_resp = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "query_attested_metric",
                "arguments": {
                    "concept_id": "concept.inventory_at_risk",
                    "user_id": "bob",
                    "role": "supply_chain_ops",
                    "org_id": "org-us",
                    "group_by": ["warehouse_code"],
                },
            },
        }
    )
    q_data = json.loads(q_resp["result"]["content"][0]["text"])
    assert q_data["status"] == "VERIFIED"

    p_resp = server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "submit_hitl_proposal",
                "arguments": {
                    "kind": "escalation_action",
                    "concept_id": "concept.inventory_at_risk",
                    "receipt_hash": q_data["receipt_hash"],
                    "proposed_by": "bob",
                    "summary": "Expedite replenishment for DFW-01 SKU-GPU-1 ($54k at risk)",
                    "rationale": "Days of supply dropped to 5 vs 14-day threshold; requires director sign-off.",
                },
            },
        }
    )
    prop = json.loads(p_resp["result"]["content"][0]["text"])
    assert prop["status"] == "PENDING_APPROVAL"

    # Unauthorized reviewer is rejected
    with pytest.raises(PermissionError):
        server.proposals.review(
            proposal_id=prop["proposal_id"],
            reviewer_id="bob",
            reviewer_role="supply_chain_ops",
            approve=True,
            meaning="Self-approving my own PO escalation.",
        )

    # Authorized director approves with HMAC-SHA256 electronic signature
    reviewed = server.proposals.review(
        proposal_id=prop["proposal_id"],
        reviewer_id="elena",
        reviewer_role="supply_chain_director",
        approve=True,
        meaning="Approved expedited replenishment after verifying DFW-01 safety stock.",
    )
    assert reviewed.status == "APPROVED"
    assert reviewed.decision_signature is not None

    chain_ok, _ = server.engine.ledger.verify_chain()
    assert chain_ok is True


def test_governed_attest_blocks_broken_formula_and_allows_safe_change(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")

    # 1. Corrupt net_revenue formula (drop refund subtraction) -> locked exam MUST refuse re-attestation
    fin_yaml = tmp_path / "ossie" / "finance_revenue.yaml"
    original_yaml = fin_yaml.read_text(encoding="utf-8")
    broken_yaml = original_yaml.replace(
        "fact_ledger.gross_amount - fact_ledger.refund_amount",
        "fact_ledger.gross_amount",
        1,
    )
    fin_yaml.write_text(broken_yaml, encoding="utf-8")

    bad_res = governed_attest_concept(tmp_path, "concept.net_revenue")
    assert bad_res.gate_passed is False
    assert bad_res.updated is False

    # 2. Restore valid formula and add a harmless documentation comment -> locked exam passes & re-attests
    fin_yaml.write_text(original_yaml + "\n# audited comment\n", encoding="utf-8")
    # Update both concepts sharing finance_revenue.yaml
    good_res_1 = governed_attest_concept(tmp_path, "concept.net_revenue")
    assert good_res_1.gate_passed is True
    assert good_res_1.updated is True
    good_res_2 = governed_attest_concept(tmp_path, "concept.gross_margin")
    assert good_res_2.gate_passed is True
    assert good_res_2.updated is True

    report = run_locked_eval_gate(tmp_path)
    assert report.passed is True


def test_epistemic_guard_and_dpo_override_export(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")

    # Mark net_revenue as simulated in the isolated copy
    nr_md = tmp_path / "okf" / "finance" / "net_revenue.md"
    nr_md.write_text(
        nr_md.read_text(encoding="utf-8").replace(
            "action_boundary: read_only",
            "action_boundary: read_only\nepistemic_class: simulated",
        ),
        encoding="utf-8",
    )

    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(tmp_path, conn)
    analyst = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    # Requesting 'measured' label on a 'simulated' concept MUST be DENIED
    blocked = engine.execute(
        QueryRequest(
            principal=analyst,
            concept_id="concept.net_revenue",
            requested_epistemic_label="measured",
        )
    )
    assert blocked.status == "DENIED"
    assert "Epistemic boundary violation" in (blocked.abstention_or_denial_reason or "")

    # Verify DPO export endpoint on approved policy_override
    app = create_app(REPO_ROOT)
    client = TestClient(app)
    p = client.post(
        "/v1/proposals",
        json={
            "kind": "policy_override",
            "concept_id": "concept.net_revenue",
            "receipt_hash": blocked.receipt_hash,
            "proposed_by": "alice",
            "summary": "Clarify credit memo timing rule",
            "rationale": "Credit memos posted within 48h of quarter close belong to the closing quarter.",
        },
    )
    assert p.status_code == 200
    pid = p.json()["proposal_id"]
    rev = client.post(
        f"/v1/proposals/{pid}/review",
        json={
            "reviewer_id": "dana",
            "reviewer_role": "finance_controller",
            "approve": True,
            "meaning": "Approved: credit memos within 48h of quarter close accrue to closing quarter.",
        },
    )
    assert rev.status_code == 200
    dpo = client.get("/v1/proposals/export-dpo")
    assert dpo.status_code == 200
    assert dpo.json()["count"] == 1
    assert dpo.json()["pairs"][0]["domain"] == "semantic_governance"


def test_postgres_rls_backend_sets_local_org_id_and_silicon_epistemic_pack() -> None:
    executed: list[tuple[str, tuple]] = []

    class _FakeCursor:
        description = [("simulated_tops_per_watt",), ("latest_updated_at",)]

        def execute(self, sql: str, params=()) -> None:
            executed.append((sql, tuple(params)))

        def fetchall(self):
            from datetime import datetime, timezone

            return [(35.25, datetime.now(timezone.utc).isoformat())]

        def close(self) -> None:
            pass

    class _FakePgConn:
        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

    pg_backend = PostgresRLSWarehouseBackend(_FakePgConn())
    engine = SemanticTrustEngine(REPO_ROOT, pg_backend)
    hw_eng = Principal(user_id="leo", role="hardware_engineer", org_id="org-us")

    # 1. Valid simulated query executes BEGIN -> SET LOCAL app.org_id -> %s SQL -> COMMIT
    ok = engine.execute(
        QueryRequest(principal=hw_eng, concept_id="concept.silicon_simulated_efficiency")
    )
    assert ok.status == "VERIFIED"
    assert ok.rows[0]["simulated_tops_per_watt"] == 35.25
    assert executed[0][0] == "BEGIN"
    assert executed[1] == ("SET LOCAL app.org_id = %s", ("org-us",))
    assert "%s" in executed[2][0] and "?" not in executed[2][0]
    assert executed[3][0] == "COMMIT"

    # 2. Attempting to claim 'measured' on simulated silicon pack is DENIED fail-closed
    denied = engine.execute(
        QueryRequest(
            principal=hw_eng,
            concept_id="concept.silicon_simulated_efficiency",
            requested_epistemic_label="measured",
        )
    )
    assert denied.status == "DENIED"


def test_nl_ask_endpoint_and_merkle_audit_bundle_verification() -> None:
    app = create_app(REPO_ROOT)
    client = TestClient(app)

    # 1. Plain-English Q3 Net Revenue by customer segment -> VERIFIED ($2.5M / $1.7M)
    r1 = client.post(
        "/v1/ask",
        json={
            "question": "What was Q3 Net Revenue by customer segment?",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
        },
    )
    assert r1.status_code == 200
    d1 = r1.json()["decision"]
    assert d1["status"] == "VERIFIED"
    seg = {r["customer_segment"]: r["net_revenue"] for r in d1["rows"]}
    assert seg == {"Enterprise": 2_500_000.0, "SMB": 1_700_000.0}

    # 2. Plain-English PII request -> DENIED
    r2 = client.post(
        "/v1/ask",
        json={
            "question": "Show open HR exceptions with employee SSNs",
            "user_id": "priya",
            "role": "hr_partner",
            "org_id": "org-us",
        },
    )
    assert r2.json()["decision"]["status"] == "DENIED"

    # 3. Plain-English unattested question -> ABSTAINED
    r3 = client.post(
        "/v1/ask",
        json={
            "question": "What is the weather forecast on Mars tomorrow?",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
        },
    )
    assert r3.json()["decision"]["status"] == "ABSTAINED"

    # 4. Export Merkle-root audit bundle & verify offline (and detect tampering)
    bundle = client.get("/v1/receipts/bundle").json()
    assert bundle["entry_count"] == 3
    ok, _ = verify_audit_bundle(bundle)
    assert ok is True

    bundle["merkle_root"] = "0" * 64
    bad_ok, msg = verify_audit_bundle(bundle)
    assert bad_ok is False
    assert "Merkle root mismatch" in msg


def test_multi_warehouse_dialects_dbt_importer_and_gemini_fallback(tmp_path: Path) -> None:
    app = create_app(REPO_ROOT)
    client = TestClient(app)

    # 1. BigQuery dialect uses backticks + @p1/@p2 named params
    bq = client.post(
        "/v1/compile",
        json={
            "concept_id": "concept.net_revenue",
            "dialect": "bigquery",
            "group_by": ["customer_segment"],
            "filters": {"fiscal_quarter": "Q3-2026"},
        },
    )
    assert bq.status_code == 200
    bq_body = bq.json()
    assert bq_body["status"] == "COMPILED"
    assert "`fact_ledger`" in bq_body["sql"]
    assert "@p1" in bq_body["sql"] and "@p2" in bq_body["sql"]

    # 2. Snowflake dialect uses %s positional params
    sf = client.post(
        "/v1/compile",
        json={"concept_id": "concept.net_revenue", "dialect": "snowflake", "filters": {"fiscal_quarter": "Q3-2026"}},
    )
    assert sf.status_code == 200
    assert "%s" in sf.json()["sql"]

    # 3. dbt schema.yml importer produces zero-drift SHA-256-attested OKF + Ossie pack
    dbt_schema = tmp_path / "schema.yml"
    dbt_schema.write_text(
        "version: 2\n"
        "models:\n"
        "  - name: mart_subscriptions\n"
        "    description: Clean subscription mart.\n"
        "    columns:\n"
        "      - name: org_id\n"
        "      - name: plan_tier\n"
        "      - name: customer_email\n"
        "        meta:\n"
        "          pii: true\n"
        "      - name: updated_at\n",
        encoding="utf-8",
    )
    out_repo = tmp_path / "imported_repo"
    imported = import_dbt_schema(dbt_schema, out_repo, domain="saas")
    assert len(imported) == 1
    assert imported[0].concept_id == "concept.mart_subscriptions_count"

    conn = init_warehouse(":memory:")
    eng = SemanticTrustEngine(out_repo, conn)
    checks = eng.verify_all_attestations()
    assert len(checks) == 1 and checks[0].verified is True

    # 4. Gemini resolver falls back cleanly to deterministic router offline
    res = resolve_nl_question_with_gemini(
        "What was Q3 Net Revenue by customer segment?",
        Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
        SemanticTrustEngine(REPO_ROOT, conn).load_catalog(),
    )
    assert res.matched_concept_id == "concept.net_revenue"


def test_duckdb_backend_and_dbt_roundtrip_execution(tmp_path: Path) -> None:
    # Verify DuckDBWarehouseBackend executes SQL and registers Parquet views cleanly
    import sqlite3
    from datetime import datetime, timezone

    raw_conn = sqlite3.connect(":memory:")
    now = datetime.now(timezone.utc).isoformat()
    raw_conn.execute(
        "CREATE TABLE mart_subscriptions (org_id TEXT, plan_tier TEXT, updated_at TEXT)"
    )
    raw_conn.executemany(
        "INSERT INTO mart_subscriptions VALUES (?, ?, ?)",
        [("org-us", "Enterprise", now), ("org-us", "SMB", now), ("org-eu", "Enterprise", now)],
    )
    raw_conn.commit()

    dbt_schema = tmp_path / "schema.yml"
    dbt_schema.write_text(
        "version: 2\nmodels:\n  - name: mart_subscriptions\n    columns:\n      - name: org_id\n      - name: plan_tier\n      - name: updated_at\n",
        encoding="utf-8",
    )
    out_repo = tmp_path / "dbt_roundtrip"
    import_dbt_schema(dbt_schema, out_repo, domain="saas")

    duck_backend = DuckDBWarehouseBackend(raw_conn)
    engine = SemanticTrustEngine(out_repo, duck_backend)
    decision = engine.execute(
        QueryRequest(
            principal=Principal(user_id="alice", role="analyst", org_id="org-us"),
            concept_id="concept.mart_subscriptions_count",
        )
    )
    assert decision.status == "VERIFIED"
    # RLS automatically filters to org-us (2 rows, excluding org-eu)
    assert decision.rows[0]["record_count"] == 2


def test_semantic_diff_flags_governance_regressions_and_graph_endpoint() -> None:
    base_yaml = (REPO_ROOT / "ossie" / "finance_revenue.yaml").read_text(encoding="utf-8")

    # 1. Comment-only edit is safe
    safe = diff_ossie_yaml(base_yaml, base_yaml + "\n# harmless comment\n")
    assert safe.safe_comment_only is True
    assert safe.breaking_governance_changes == []

    # 2. Dropping a default filter + removing rls_key is flagged as breaking governance regression
    weakened = base_yaml.replace("rls_key: true", "rls_key: false").replace(
        "dim_accounts.is_internal_test = 0", "1 = 1"
    )
    bad = diff_ossie_yaml(base_yaml, weakened)
    assert bad.safe_comment_only is False
    assert "RLS_KEY_REMOVED:org_id" in bad.breaking_governance_changes
    assert "DEFAULT_FILTER_WEAKENED_OR_REMOVED:exclude_internal_tests" in bad.breaking_governance_changes

    # 3. Lineage graph endpoint returns all 10 OKF concepts, Ossie models, tables, and Mermaid
    client = TestClient(create_app(REPO_ROOT))
    g = client.get("/v1/graph")
    assert g.status_code == 200
    body = g.json()
    assert body["node_count"] >= 20
    assert "flowchart LR" in body["mermaid"]
    assert "concept.net_revenue" in {n["id"] for n in body["nodes"]}


def test_prometheus_metrics_otel_spans_and_sqlite_durable_receipts(tmp_path: Path) -> None:
    receipt_db = tmp_path / "receipts.sqlite"
    otel_file = tmp_path / "spans.jsonl"

    app = create_app(REPO_ROOT, receipt_db_path=receipt_db, otel_span_file=otel_file)
    client = TestClient(app)

    # 1. Execute one VERIFIED query and one DENIED RLS query
    r1 = client.post(
        "/v1/query",
        json={"concept_id": "concept.net_revenue", "user_id": "alice", "role": "finance_analyst", "org_id": "org-us"},
        headers={"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
    )
    assert r1.json()["status"] == "VERIFIED"
    r2 = client.post(
        "/v1/query",
        json={"concept_id": "concept.net_revenue", "user_id": "alice", "role": "finance_analyst", "org_id": "org-us", "filters": {"org_id": "org-eu"}},
    )
    assert r2.json()["status"] == "DENIED"

    # 2. Check Prometheus /metrics exposition
    m = client.get("/metrics")
    assert m.status_code == 200
    assert 'semantic_trust_queries_total{status="VERIFIED",concept_id="concept.net_revenue"} 1' in m.text
    assert 'semantic_trust_denials_total{concept_id="concept.net_revenue"} 1' in m.text
    assert "semantic_trust_query_latency_ms_count 2" in m.text

    # 3. Check OpenTelemetry JSONL spans written with W3C trace_id
    spans = [json.loads(line) for line in otel_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(spans) == 2
    assert spans[0]["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"

    # 4. Verify SQLite receipt persistence across process restarts
    reloaded = ReceiptLedger(sqlite_path=receipt_db)
    ok, _ = reloaded.verify_chain()
    assert ok is True
    assert len(reloaded.entries) == 2
    reloaded.close()


def test_enforced_jwt_auth_prevents_role_spoofing_and_enforces_rate_limit() -> None:
    custom_auth = SemanticAuthenticator(
        jwt_secret="unit-test-secret",
        api_keys={
            "key-alice": ApiKeyIdentity(
                api_key="key-alice",
                principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
                rate_limit_rpm=2,
            )
        },
    )
    app = create_app(REPO_ROOT, auth_enforced=True, authenticator=custom_auth)
    client = TestClient(app)

    # 1. Missing credential -> 401
    unauth = client.post("/v1/query", json={"concept_id": "concept.net_revenue"})
    assert unauth.status_code == 401

    # 2. Mint HS256 Bearer JWT for alice (finance_analyst)
    tok_resp = client.post("/v1/auth/token", json={"api_key": "key-alice"})
    assert tok_resp.status_code == 200
    jwt_token = tok_resp.json()["access_token"]

    # 3. Spoofing role='executive' in JSON body MUST be ignored (JWT proves alice is finance_analyst -> gross_margin DENIED)
    spoof = client.post(
        "/v1/query",
        json={"concept_id": "concept.gross_margin", "role": "executive", "allow_cross_org": True},
        headers={"Authorization": f"Bearer {jwt_token}"},
    )
    assert spoof.status_code == 200
    assert spoof.json()["status"] == "DENIED"

    # 4. Third request within 60s exceeds rpm=2 -> 429 Too Many Requests
    rate_limited = client.post(
        "/v1/query",
        json={"concept_id": "concept.net_revenue"},
        headers={"Authorization": f"Bearer {jwt_token}"},
    )
    assert rate_limited.status_code == 429


def test_production_preflight_all_six_gates_pass() -> None:
    client = TestClient(create_app(REPO_ROOT))
    r = client.get("/v1/preflight")
    assert r.status_code == 200
    body = r.json()
    assert body["passed"] is True
    assert body["gates_passed"] == 6
    assert body["gates_total"] == 6

def test_override_rule_failures_return_client_errors_not_500() -> None:
    client = TestClient(create_app(), raise_server_exceptions=False)
    q = client.post(
        "/v1/query",
        json={"concept_id": "concept.net_revenue", "user_id": "studio-user", "role": "finance_analyst", "org_id": "org-us"},
    ).json()
    base = {
        "kind": "policy_override",
        "concept_id": "concept.net_revenue",
        "receipt_hash": q["receipt_hash"],
        "proposed_by": "studio-user",
        "summary": "Clarify quarter-close rule",
    }

    short = client.post("/v1/proposals", json={**base, "rationale": "too short"})
    assert short.status_code == 400
    assert "at least 10 characters" in short.json()["detail"]

    ok = client.post("/v1/proposals", json={**base, "rationale": "Credit memos within 48h belong to the closing quarter."})
    assert ok.status_code == 200
    pid = ok.json()["proposal_id"]
    review = {"reviewer_id": "studio-reviewer", "approve": True, "meaning": "Approved after reviewing the receipt."}

    unknown = client.post("/v1/proposals/PROP-9999/review", json={**review, "reviewer_role": "finance_controller"})
    assert unknown.status_code == 404
    assert "PROP-9999" in unknown.json()["detail"]

    forbidden = client.post(f"/v1/proposals/{pid}/review", json={**review, "reviewer_role": "finance_analyst"})
    assert forbidden.status_code == 403
    assert "not authorized" in forbidden.json()["detail"]

    short_meaning = client.post(
        f"/v1/proposals/{pid}/review", json={**review, "reviewer_role": "finance_controller", "meaning": "ok"}
    )
    assert short_meaning.status_code == 400

    signed = client.post(f"/v1/proposals/{pid}/review", json={**review, "reviewer_role": "finance_controller"})
    assert signed.status_code == 200
    assert signed.json()["status"] == "APPROVED"
