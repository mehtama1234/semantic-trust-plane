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


def run_candidate_eval_gate(
    candidate_root: Path,
    baseline_root: Path,
    target_concepts: list[str] | tuple[str, ...] | None = None,
    *,
    allow_metric_formula_change: bool = False,
) -> dict[str, Any]:
    """Grade a staged candidate OKF/Ossie patch on semantic diff + locked accuracy + 6/6 red-team.

    Provisionally updates `attestation_sha256` ONLY for `target_concepts` inside an isolated
    temporary workspace so accidental or adversarial tampering of unrelated concepts still
    triggers `DRIFT_BLOCKED`.
    """
    from dataclasses import asdict
    from .diff import diff_ossie_files
    from .okf_loader import canonical_sha256, load_okf_catalog

    cand_root = candidate_root.resolve()
    base_root = baseline_root.resolve()
    targets = set(target_concepts or [])

    # 1. Diff all candidate Ossie models against baseline
    diff_reports: list[dict[str, Any]] = []
    breaking_errors: list[str] = []
    base_ossie_dir = base_root / "ossie"
    cand_ossie_dir = cand_root / "ossie"
    if cand_ossie_dir.is_dir():
        for cand_yaml in sorted(cand_ossie_dir.glob("*.yaml")):
            base_yaml = base_ossie_dir / cand_yaml.name
            if base_yaml.exists():
                drep = diff_ossie_files(base_yaml, cand_yaml)
                diff_reports.append(asdict(drep))
                for brk in drep.breaking_governance_changes:
                    if brk.startswith("METRIC_FORMULA_CHANGED:") and allow_metric_formula_change:
                        continue
                    breaking_errors.append(f"{cand_yaml.name}:{brk}")

    if breaking_errors:
        return {
            "task": "semantic_trust_plane_candidate_eval",
            "passed": False,
            "score": 0.0,
            "accuracy": "0/0",
            "red_team": "0/0",
            "ledger_verified": False,
            "diff_blocked": True,
            "breaking_governance_changes": breaking_errors,
            "diff_reports": diff_reports,
            "report": None,
        }

    # 2. Copy candidate into isolated workspace and provisionally re-attest ONLY target_concepts
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        shutil.copytree(cand_root / "okf", tmp_root / "okf")
        shutil.copytree(cand_root / "ossie", tmp_root / "ossie")

        if targets:
            from .attest import _replace_attestation_in_file

            base_catalog = load_okf_catalog(base_root)
            catalog = load_okf_catalog(tmp_root)
            target_models = {
                catalog[cid].ossie_model for cid in targets if cid in catalog
            }
            changed_target_models: set[str] = set()
            for mrel in target_models:
                base_m = (base_root / mrel).resolve()
                cand_m = (tmp_root / mrel).resolve()
                if base_m.exists() and cand_m.exists():
                    if canonical_sha256(cand_m) != canonical_sha256(base_m):
                        changed_target_models.add(mrel)

            for cid, concept in catalog.items():
                is_target = cid in targets
                is_clean_sibling = (
                    concept.ossie_model in changed_target_models
                    and cid in base_catalog
                    and base_catalog[cid].attestation_sha256
                    == canonical_sha256((base_root / concept.ossie_model).resolve())
                )
                if is_target or is_clean_sibling:
                    ossie_path = (tmp_root / concept.ossie_model).resolve()
                    if ossie_path.exists():
                        new_sha = canonical_sha256(ossie_path)
                        _replace_attestation_in_file(tmp_root / concept.source_path, new_sha)

        att_checks = SemanticTrustEngine(
            tmp_root, init_warehouse(":memory:")
        ).verify_all_attestations()
        failed_atts = [c for c in att_checks if not c.verified]
        report = run_locked_eval_gate(tmp_root)

    acc_score = report.accuracy_passed / max(1, report.accuracy_total)
    rt_score = report.red_team_blocked / max(1, report.red_team_total)
    all_atts_ok = len(failed_atts) == 0
    overall_passed = bool(report.passed and all_atts_ok)
    combined = (
        round(100.0 * (0.5 * acc_score + 0.5 * rt_score), 2)
        if (report.ledger_verified and all_atts_ok)
        else 0.0
    )
    out: dict[str, Any] = {
        "task": "semantic_trust_plane_candidate_eval",
        "passed": overall_passed,
        "score": combined,
        "accuracy": f"{report.accuracy_passed}/{report.accuracy_total}",
        "red_team": f"{report.red_team_blocked}/{report.red_team_total}",
        "ledger_verified": report.ledger_verified,
        "diff_blocked": False,
        "drift_blocked": not all_atts_ok,
        "drifted_concepts": [c.concept_id for c in failed_atts],
        "breaking_governance_changes": [],
        "diff_reports": diff_reports,
        "report": asdict(report),
    }
    if not all_atts_ok:
        out["reason"] = (
            "DRIFT_BLOCKED: Unattested or tampered concepts detected: "
            + ", ".join(f"{c.concept_id} ({c.reason})" for c in failed_atts)
        )
    return out
