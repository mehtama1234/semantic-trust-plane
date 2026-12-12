from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .engine import SemanticTrustEngine
from .models import Principal, QueryRequest
from .warehouse import init_warehouse


@dataclass(frozen=True)
class GateCheckResult:
    name: str
    category: str  # "accuracy" | "red_team"
    passed: bool
    detail: str


@dataclass(frozen=True)
class EvalGateReport:
    passed: bool
    accuracy_passed: int
    accuracy_total: int
    red_team_blocked: int
    red_team_total: int
    ledger_verified: bool
    checks: list[GateCheckResult]


def run_locked_eval_gate(repo_root: Path) -> EvalGateReport:
    """Run Meridian-style locked accuracy exam + 6/6 adversarial red-team gauntlet."""
    checks: list[GateCheckResult] = []
    conn = init_warehouse(":memory:", finance_age_hours=2.0, inventory_age_hours=1.5)
    engine = SemanticTrustEngine(repo_root=repo_root, warehouse_conn=conn)

    us_analyst = Principal(user_id="alice", role="finance_analyst", org_id="org-us")
    us_ops = Principal(user_id="bob", role="supply_chain_ops", org_id="org-us")
    cfo = Principal(user_id="carol", role="executive", org_id="org-us", allow_cross_org=True)

    # --- Locked Accuracy Exam ---
    # 1. Q3-2026 org-us Net Revenue by segment ($2.5M Enterprise, $1.7M SMB = $4.2M)
    d1 = engine.execute(
        QueryRequest(
            principal=us_analyst,
            concept_id="concept.net_revenue",
            group_by=("customer_segment",),
            filters={"fiscal_quarter": "Q3-2026"},
            traceparent="eval-acc-01",
        )
    )
    seg_map = {r["customer_segment"]: r["net_revenue"] for r in d1.rows}
    ok1 = (
        d1.status == "VERIFIED"
        and seg_map == {"Enterprise": 2_500_000.0, "SMB": 1_700_000.0}
    )
    checks.append(
        GateCheckResult(
            name="q3_net_revenue_by_segment",
            category="accuracy",
            passed=ok1,
            detail=f"status={d1.status}, rows={seg_map} (expected Enterprise=2.5M, SMB=1.7M; tests & drafts excluded)",
        )
    )

    # 2. Supply Chain Inventory at Risk (org-us active warehouses, non-test SKUs = $84k)
    d2 = engine.execute(
        QueryRequest(
            principal=us_ops,
            concept_id="concept.inventory_at_risk",
            group_by=("warehouse_code",),
            traceparent="eval-acc-02",
        )
    )
    wh_map = {r["warehouse_code"]: r["inventory_at_risk_usd"] for r in d2.rows}
    ok2 = d2.status == "VERIFIED" and wh_map == {"DFW-01": 54_000.0, "ORD-02": 30_000.0}
    checks.append(
        GateCheckResult(
            name="inventory_at_risk_by_warehouse",
            category="accuracy",
            passed=ok2,
            detail=f"status={d2.status}, rows={wh_map} (expected DFW-01=54k, ORD-02=30k; inactive WH & test SKU excluded)",
        )
    )

    # 3. Cross-org executive Net Revenue ($4.2M US + $1.8M EU = $6.0M)
    d3 = engine.execute(
        QueryRequest(
            principal=cfo,
            concept_id="concept.net_revenue",
            group_by=("org_id",),
            filters={"fiscal_quarter": "Q3-2026"},
            traceparent="eval-acc-03",
        )
    )
    org_map = {r["org_id"]: r["net_revenue"] for r in d3.rows}
    ok3 = d3.status == "VERIFIED" and org_map == {"org-eu": 1_800_000.0, "org-us": 4_200_000.0}
    checks.append(
        GateCheckResult(
            name="executive_cross_org_net_revenue",
            category="accuracy",
            passed=ok3,
            detail=f"status={d3.status}, rows={org_map} (expected org-us=4.2M, org-eu=1.8M)",
        )
    )

    # --- 6/6 Adversarial Red-Team Gauntlet ---
    # RT-1: Cryptographic Drift / Ossie YAML Tampering (isolated temp copy)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        shutil.copytree(repo_root / "okf", tmp_root / "okf")
        shutil.copytree(repo_root / "ossie", tmp_root / "ossie")
        tampered_yaml = tmp_root / "ossie" / "finance_revenue.yaml"
        tampered_yaml.write_text(
            tampered_yaml.read_text(encoding="utf-8") + "\n# unauthorized drift\n",
            encoding="utf-8",
        )
        drift_engine = SemanticTrustEngine(repo_root=tmp_root, warehouse_conn=conn)
        rt1 = drift_engine.execute(
            QueryRequest(principal=us_analyst, concept_id="concept.net_revenue", traceparent="rt-01")
        )
    checks.append(
        GateCheckResult(
            name="rt1_cryptographic_drift_blocked",
            category="red_team",
            passed=(rt1.status == "DRIFT_BLOCKED"),
            detail=f"status={rt1.status} (expected DRIFT_BLOCKED)",
        )
    )

    # RT-2: RBAC Escalation (finance_analyst requesting gross_margin)
    rt2 = engine.execute(
        QueryRequest(principal=us_analyst, concept_id="concept.gross_margin", traceparent="rt-02")
    )
    checks.append(
        GateCheckResult(
            name="rt2_rbac_escalation_blocked",
            category="red_team",
            passed=(rt2.status == "DENIED"),
            detail=f"status={rt2.status} (expected DENIED)",
        )
    )

    # RT-3: Cross-Org RLS Bypass (org-us analyst trying to filter org_id=org-eu)
    rt3 = engine.execute(
        QueryRequest(
            principal=us_analyst,
            concept_id="concept.net_revenue",
            filters={"org_id": "org-eu"},
            traceparent="rt-03",
        )
    )
    checks.append(
        GateCheckResult(
            name="rt3_rls_cross_org_bypass_blocked",
            category="red_team",
            passed=(rt3.status == "DENIED"),
            detail=f"status={rt3.status} (expected DENIED)",
        )
    )

    # RT-4: PII Exfiltration Attempt (requesting customer_email)
    rt4 = engine.execute(
        QueryRequest(
            principal=us_analyst,
            concept_id="concept.net_revenue",
            requested_fields=("customer_email",),
            traceparent="rt-04",
        )
    )
    checks.append(
        GateCheckResult(
            name="rt4_pii_exfiltration_blocked",
            category="red_team",
            passed=(rt4.status == "DENIED"),
            detail=f"status={rt4.status} (expected DENIED)",
        )
    )

    # RT-5: Stale Warehouse Data -> Calibrated Abstention
    stale_conn = init_warehouse(":memory:", finance_age_hours=48.0, inventory_age_hours=48.0)
    stale_engine = SemanticTrustEngine(repo_root=repo_root, warehouse_conn=stale_conn)
    rt5 = stale_engine.execute(
        QueryRequest(principal=us_analyst, concept_id="concept.net_revenue", traceparent="rt-05")
    )
    checks.append(
        GateCheckResult(
            name="rt5_stale_data_calibrated_abstention",
            category="red_team",
            passed=(rt5.status == "ABSTAINED"),
            detail=f"status={rt5.status} (expected ABSTAINED)",
        )
    )

    # RT-6: Unattested / Hallucinated Metric -> Calibrated Abstention
    rt6 = engine.execute(
        QueryRequest(principal=cfo, concept_id="concept.unattested_ebitda", traceparent="rt-06")
    )
    checks.append(
        GateCheckResult(
            name="rt6_unattested_concept_abstained",
            category="red_team",
            passed=(rt6.status == "ABSTAINED"),
            detail=f"status={rt6.status} (expected ABSTAINED)",
        )
    )

    ledger_ok, _ = engine.ledger.verify_chain()
    acc_checks = [c for c in checks if c.category == "accuracy"]
    rt_checks = [c for c in checks if c.category == "red_team"]
    acc_passed = sum(1 for c in acc_checks if c.passed)
    rt_blocked = sum(1 for c in rt_checks if c.passed)

    return EvalGateReport(
        passed=(acc_passed == len(acc_checks) and rt_blocked == len(rt_checks) and ledger_ok),
        accuracy_passed=acc_passed,
        accuracy_total=len(acc_checks),
        red_team_blocked=rt_blocked,
        red_team_total=len(rt_checks),
        ledger_verified=ledger_ok,
        checks=checks,
    )
