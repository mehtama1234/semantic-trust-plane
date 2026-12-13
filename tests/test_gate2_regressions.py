from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from semantic_trust_plane.action_contracts import (
    ActionContractManager,
    ActionContractStatus,
    InMemoryActionTargetConnector,
)
from semantic_trust_plane.backends import SimulatedPostgresRLSBackend
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.eval_gate import run_candidate_eval_gate
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.middleware import SemanticMiddlewareConfig, TrustPlaneMiddleware
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.overrides import OverrideGovernanceQueue
from semantic_trust_plane.self_healing import SelfHealingOrchestrator, sign_override_record
from semantic_trust_plane.universal_adapters import import_adapter
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# R1 Regressions: SimulatedPostgresRLSBackend quoted/bracketed main bypass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT DISTINCT org_id FROM "main"."fact_ledger"',
        "SELECT DISTINCT org_id FROM [main].fact_ledger",
        "SELECT DISTINCT org_id FROM `main`.fact_ledger",
        "SELECT DISTINCT org_id FROM main . fact_ledger",
        "SELECT DISTINCT org_id FROM main/*bypass*/.fact_ledger",
        "SELECT name FROM sqlite_master",
        "PRAGMA table_info(fact_ledger)",
    ],
)
def test_r1_pg_simulator_blocks_quoted_main_and_metadata_bypass(sql: str) -> None:
    pg = SimulatedPostgresRLSBackend()
    with pytest.raises(PermissionError):
        pg.execute_query(sql, [], org_id="org-us")


def test_r1_pg_simulator_allows_string_literals_and_rls_scoped_queries() -> None:
    pg = SimulatedPostgresRLSBackend()
    rows = pg.execute_query(
        "SELECT DISTINCT org_id, 'main.foo' AS lit FROM fact_ledger",
        [],
        org_id="org-us",
    )
    assert rows == [{"org_id": "org-us", "lit": "main.foo"}]


# ---------------------------------------------------------------------------
# R2 Regressions: Cross-org executive draft -> quorum -> execute -> rollback
# ---------------------------------------------------------------------------


def test_r2_cross_org_executive_action_lifecycle_preserves_proposed_role() -> None:
    ledger = ReceiptLedger()
    eng = SemanticTrustEngine(REPO_ROOT, init_warehouse(":memory:"), ledger=ledger)

    # Read receipt recorded by org-eu supply_chain_ops
    eu_ops = Principal("eu-ops", "supply_chain_ops", "org-eu")
    read_dec = eng.execute(QueryRequest(principal=eu_ops, concept_id="concept.inventory_at_risk"))
    assert read_dec.status == "VERIFIED"

    connector = InMemoryActionTargetConnector()
    connector.seed_state("erp", "PO-XORG-1", {"status": "OPEN", "qty": 50})
    mgr = ActionContractManager(REPO_ROOT, ledger, connector)

    exec_principal = Principal("carol", "executive", "org-us", allow_cross_org=True)
    contract = mgr.draft(
        principal=exec_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp",
        target_resource_id="PO-XORG-1",
        read_receipt_hash=read_dec.receipt_hash,
        proposed_changes={"status": "REPLENISHED"},
        required_quorum=2,
        required_roles=("finance_controller", "supply_chain_director"),
    )
    assert contract.proposed_role == "executive"

    mgr.sign(
        contract.contract_id,
        signer_id="fc1",
        signer_role="finance_controller",
        org_id="org-us",
        approve=True,
        meaning="Approve cross-org replenishment after executive review.",
    )
    mgr.sign(
        contract.contract_id,
        signer_id="sc1",
        signer_role="supply_chain_director",
        org_id="org-us",
        approve=True,
        meaning="Confirm supplier lead time for cross-org replenishment.",
    )

    executed = mgr.execute(contract.contract_id, executed_by="carol")
    assert executed.status == ActionContractStatus.EXECUTED
    assert executed.rollback_token is not None

    rolled_back = mgr.rollback(
        contract.contract_id,
        rollback_token=executed.rollback_token,
        actor_id="carol",
        actor_role="executive",
        reason="Regression test cleanup",
    )
    assert rolled_back.status == ActionContractStatus.ROLLED_BACK
    assert rolled_back.rollback_verified is True


# ---------------------------------------------------------------------------
# R3 Regressions: Unrelated drift in candidate eval + self-healing handoff
# ---------------------------------------------------------------------------


def test_r3_run_candidate_eval_gate_blocks_tampered_unrelated_concept(tmp_path: Path) -> None:
    cand = tmp_path / "cand"
    shutil.copytree(REPO_ROOT / "okf", cand / "okf")
    shutil.copytree(REPO_ROOT / "ossie", cand / "ossie")
    hr_yaml = cand / "ossie" / "hr_people_ops_exceptions.yaml"
    hr_yaml.write_text(hr_yaml.read_text(encoding="utf-8") + "\n# unrelated tamper\n", encoding="utf-8")

    res = run_candidate_eval_gate(
        cand,
        REPO_ROOT,
        target_concepts=["concept.net_revenue"],
    )
    assert res["passed"] is False
    assert res["drift_blocked"] is True
    assert "concept.hr_people_ops_exceptions" in res["drifted_concepts"]
    assert "DRIFT_BLOCKED" in res.get("reason", "")


def test_r3_self_healing_queue_handoff_preserves_quarantine_and_verifies_hmac() -> None:
    secret = "gate2-test-secret"
    ledger = ReceiptLedger()
    eng = SemanticTrustEngine(REPO_ROOT, init_warehouse(":memory:"), ledger=ledger)
    p = Principal("alice", "finance_analyst", "org-us")
    dec = eng.execute(QueryRequest(principal=p, concept_id="concept.net_revenue"))
    assert dec.status == "VERIFIED"

    queue = OverrideGovernanceQueue(ledger, signing_secret=secret)
    prop = queue.submit(
        kind="policy_override",
        concept_id="concept.net_revenue",
        receipt_hash=dec.receipt_hash,
        proposed_by="alice",
        summary="Clarify Q3 revenue recognition exclusion wording.",
        rationale="Ensure internal test accounts remain explicitly documented as excluded.",
    )
    queue.review(
        proposal_id=prop.proposal_id,
        reviewer_id="fc1",
        reviewer_role="finance_controller",
        approve=True,
        meaning="Approve revenue policy clarification preserving exclude_internal_tests.",
    )

    orch = SelfHealingOrchestrator(
        REPO_ROOT,
        ledger=ledger,
        signing_secret=secret,
        override_queue=queue,
    )
    heal_prop = orch.propose(target_concepts=["concept.net_revenue"])
    assert heal_prop.gate_passed is True
    assert heal_prop.status == "READY_TO_PROMOTE"
    assert heal_prop.clean_overrides_count == 1
    if heal_prop.staging_dir:
        shutil.rmtree(heal_prop.staging_dir, ignore_errors=True)


def test_r3_self_healing_custom_bridge_rejects_forged_hmac_and_preserves_quarantine() -> None:
    secret = "gate2-test-secret"

    def _permissive_bridge(payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        pairs = list(payload.get("pairs") or [])
        return {
            "clean_pairs": pairs,
            "quarantined_ids": ["dropped_by_bridge"],
            "quarantine_reasons": {"dropped_by_bridge": "synthetic_poison"},
        }

    forged = {
        "id": "ov-forged",
        "concept_id": "concept.net_revenue",
        "prompt": "Update revenue note",
        "chosen": "Clarify revenue accounting exclusion policy cleanly.",
        "rejected": "Legacy note.",
        "signature_hmac_sha256": "0" * 64,
    }
    orch = SelfHealingOrchestrator(
        REPO_ROOT,
        signing_secret=secret,
        dataforge_bridge=_permissive_bridge,
    )
    res = orch.propose(overrides=[forged], target_concepts=["concept.net_revenue"])
    assert res.status == "QUARANTINED_POISON"
    assert res.gate_passed is False
    assert res.quarantined_count >= 2
    ids = {q["id"] for q in res.quarantined_reasons}
    assert {"dropped_by_bridge", "ov-forged"}.issubset(ids)


def test_r3_self_healing_forwards_allow_metric_formula_change() -> None:
    secret = "gate2-test-secret"
    seen_kwargs: dict[str, Any] = {}

    def _spy_eval(
        staging_root: Path,
        *,
        baseline_root: Path | None = None,
        target_concepts: list[str] | None = None,
        allow_metric_formula_change: bool = False,
    ) -> dict[str, Any]:
        seen_kwargs["allow_metric_formula_change"] = allow_metric_formula_change
        return {"passed": True, "accuracy": "3/3", "red_team": "6/6", "ledger_verified": True}

    base_yaml = (REPO_ROOT / "ossie" / "finance_revenue.yaml").read_text(encoding="utf-8")
    modified_yaml = base_yaml.replace(
        "SUM(fact_ledger.gross_amount - fact_ledger.refund_amount)",
        "SUM(fact_ledger.gross_amount - fact_ledger.refund_amount + 0.0)",
    )
    ov = sign_override_record(
        {
            "id": "ov-formula-evo",
            "concept_id": "concept.net_revenue",
            "prompt": "Schema evolution formula update",
            "chosen": "Update net_revenue formula under approved schema evolution.",
            "rejected": "Keep the legacy unmigrated net_revenue formula without evolution.",
            "candidate_ossie_yaml": modified_yaml,
        },
        signing_secret=secret,
    )
    orch = SelfHealingOrchestrator(
        REPO_ROOT,
        signing_secret=secret,
        meridian_evaluator=_spy_eval,
    )
    res = orch.propose(
        overrides=[ov],
        target_concepts=["concept.net_revenue"],
        allow_metric_formula_change=True,
    )
    assert res.status == "READY_TO_PROMOTE"
    assert seen_kwargs.get("allow_metric_formula_change") is True
    if res.staging_dir:
        shutil.rmtree(res.staging_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# R5 Regressions: LookML sql braces/quoted ;; and middleware list/tuple SQL
# ---------------------------------------------------------------------------


def test_r5_lookml_parses_braces_and_quoted_semicolons_in_sql_props() -> None:
    lookml = """
view: orders_v {
  sql_table_name: fact_orders ;;
  dimension: org_id {
    type: string
    sql: ${TABLE}.org_id ;;
  }
  measure: tagged_orders {
    type: number
    sql: COUNT(CASE WHEN ${TABLE}.meta = '{k: 1}' AND ${TABLE}.note != 'a;;b' THEN 1 END) ;;
  }
}
"""
    arts = import_adapter("lookml", lookml)
    assert len(arts) == 1
    sql_expr = arts[0].model.metrics["tagged_orders"].sql
    assert "'{k: 1}'" in sql_expr
    assert "'a;;b'" in sql_expr


@pytest.mark.parametrize(
    "arguments",
    [
        {"queries": ["SELECT 1 FROM users"]},
        {"queries": ("WITH x AS (SELECT 1 FROM users) SELECT * FROM x",)},
        {"batch": [{"payload": {"sql": "SELECT 1"}}]},
        {"items": [{"nested": "DELETE FROM fact_ledger"}]},
    ],
)
def test_r5_middleware_blocks_raw_sql_in_lists_tuples_and_nested_dicts(
    arguments: dict[str, Any],
) -> None:
    mw = TrustPlaneMiddleware(SemanticMiddlewareConfig(repo_root=REPO_ROOT))
    principal = {"user_id": "alice", "role": "finance_analyst", "org_id": "org-us"}
    with pytest.raises(PermissionError, match="RAW_SQL_BLOCKED"):
        mw.wrap_tool_call("query_tool", arguments, principal)
