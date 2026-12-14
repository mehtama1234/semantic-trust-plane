from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from semantic_trust_plane.agent_runtime import SessionRuntimeManager
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.delegation import DelegationManager
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.replay_simulator import (
    REPLAY_REPORT_SCHEMA,
    CounterfactualReplaySimulator,
    PolicyCandidateSpec,
    ReplayTraceEvent,
    extract_historical_traces,
    verify_replay_report,
)
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_workspace(tmp_path: Path, name: str = "ws_replay") -> Path:
    dest = tmp_path / name
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    if (REPO_ROOT / "fixtures").is_dir():
        shutil.copytree(REPO_ROOT / "fixtures", dest / "fixtures")
    return dest


def test_extract_historical_traces_fidelity_and_session_deduplication(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    ledger = ReceiptLedger()

    # 1. Ledger entries with policy_checks reconstruction (no explicit filters/fields/epistemic)
    ledger.append(
        {
            "event": "query_decision",
            "concept_id": "concept.net_revenue",
            "principal_user": "bob-exec",
            "principal_role": "executive",
            "principal_org": "org-us",
            "policy_checks": ["rls:CROSS_ORG_EXEC"],
            "status": "VERIFIED",
        }
    )
    ledger.append(
        {
            "event": "query_decision",
            "concept_id": "concept.net_revenue",
            "principal_user": "alice-fin",
            "principal_role": "finance_analyst",
            "principal_org": "org-us",
            "policy_checks": ["rls:DENY(principal_org=org-us, requested_org=org-eu)"],
            "status": "DENIED",
        }
    )
    ledger.append(
        {
            "event": "query_decision",
            "concept_id": "concept.net_revenue",
            "principal_user": "alice-fin",
            "principal_role": "finance_analyst",
            "principal_org": "org-us",
            "policy_checks": ["pii_boundary:DENY(fields=['customer_email', 'employee_ssn'])"],
            "status": "DENIED",
        }
    )
    ledger.append(
        {
            "event": "query_decision",
            "concept_id": "concept.silicon_simulated_efficiency",
            "principal_user": "hw-eng",
            "principal_role": "hardware_engineer",
            "principal_org": "org-us",
            "policy_checks": ["epistemic_guard:DENY(requested=measured, actual=simulated)"],
            "status": "DENIED",
        }
    )

    # 2. SessionRuntimeManager turn (logs to BOTH ReceiptLedger and tamper_evident_receipts)
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(ws, conn, ledger=ledger)
    sess_mgr = SessionRuntimeManager(engine=engine, ledger=ledger)
    sess = sess_mgr.create_session(user_id="alice-sess", role="finance_analyst", org_id="org-us")
    sess_mgr.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        filters={"fiscal_quarter": "Q3-2026"},
    )

    traces = extract_historical_traces(ledger, sess_mgr)
    # 4 ledger-only + 1 deduplicated session turn = 5 traces total (never 6)
    assert len(traces) == 5

    assert traces[0].allow_cross_org is True
    assert traces[1].filters.get("org_id") == "org-eu"
    assert traces[2].requested_fields == ("customer_email", "employee_ssn")
    assert traces[3].requested_epistemic_label == "measured"
    assert traces[4].user_id == "alice-sess"
    assert traces[4].source == "session"

    sess_mgr.close()
    conn.close()


def test_replay_non_mutating_sandbox_safe_tightening_and_verification(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    okf_file = ws / "okf" / "finance" / "net_revenue.md"
    if not okf_file.is_file():
        okf_file = next((ws / "okf").rglob("*net_revenue*.md"))
    okf_before = okf_file.read_text(encoding="utf-8")

    ledger = ReceiptLedger()
    ledger.append({"event": "seed_event", "note": "pre_existing_receipt"})
    initial_ledger_len = len(ledger.entries)

    signer = Ed25519KeyPair.generate(key_id="replay-test-signer")
    sim = CounterfactualReplaySimulator(ws, ledger=ledger, signer=signer)

    traces = [
        ReplayTraceEvent(
            trace_id="TR-ANALYST",
            concept_id="concept.net_revenue",
            user_id="alice",
            role="finance_analyst",
            org_id="org-us",
            filters={"fiscal_quarter": "Q3-2026"},
        ),
        ReplayTraceEvent(
            trace_id="TR-INV",
            concept_id="concept.inventory_at_risk",
            user_id="sam",
            role="supply_chain_ops",
            org_id="org-us",
        ),
    ]

    # Tighten RBAC on net_revenue (remove finance_analyst) and staleness on inventory_at_risk (1h < 1.5h)
    cand = PolicyCandidateSpec(
        rbac_overrides={"concept.net_revenue": ["executive"]},
        staleness_overrides={"concept.inventory_at_risk": 1},
    )
    report = sim.simulate(cand, traces=traces, finance_age_hours=2.0, inventory_age_hours=1.5)

    assert report.schema == REPLAY_REPORT_SCHEMA
    assert report.non_mutating is True
    assert report.sandbox_isolated is True
    assert report.total_replayed == 2
    assert report.flipped_count == 2
    assert report.flipped_decisions == {
        "VERIFIED -> DENIED": 1,
        "VERIFIED -> ABSTAINED": 1,
    }
    assert report.governance_safety_verdict == "SAFE_TIGHTENING"
    assert report.affected_principals == ["alice", "sam"]
    assert report.affected_orgs == ["org-us"]
    assert set(report.affected_concepts) == {"concept.net_revenue", "concept.inventory_at_risk"}
    assert report.total_numeric_delta < 0.0

    # Verify workspace files untouched
    assert okf_file.read_text(encoding="utf-8") == okf_before

    # Verify exactly ONE non-mutating simulation receipt was appended
    assert len(ledger.entries) == initial_ledger_len + 1
    sim_entry = ledger.entries[-1]
    assert sim_entry["payload"]["event"] == "policy_replay_simulation"
    assert sim_entry["payload"]["non_mutating"] is True
    assert sim_entry["payload"]["sandbox_isolated"] is True
    assert sim_entry["payload"]["autonomous_action_executed"] is False
    assert report.simulation_receipt_hash == sim_entry["entry_hash"]

    # Verify offline Ed25519 + SHA-256 report signature
    ok, msg = verify_replay_report(report)
    assert ok is True, msg

    tampered = report.to_dict()
    tampered["flipped_count"] = 0
    ok_bad, _ = verify_replay_report(tampered)
    assert ok_bad is False

    tampered_mut = report.to_dict()
    tampered_mut["non_mutating"] = False
    ok_mut, _ = verify_replay_report(tampered_mut)
    assert ok_mut is False


def test_replay_breaking_regressions_neutral_delegation_and_path_traversal(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    sim = CounterfactualReplaySimulator(ws)

    # 1. NEUTRAL with identical policies
    neutral_traces = [
        ReplayTraceEvent(
            trace_id="TR-OK",
            concept_id="concept.net_revenue",
            user_id="alice",
            role="finance_analyst",
            org_id="org-us",
            filters={"fiscal_quarter": "Q3-2026"},
        )
    ]
    neutral_rep = sim.simulate(PolicyCandidateSpec(), traces=neutral_traces)
    assert neutral_rep.governance_safety_verdict == "NEUTRAL"
    assert neutral_rep.flipped_count == 0
    assert neutral_rep.total_numeric_delta == 0.0

    # 2. BREAKING_REGRESSION via RBAC loosening (DENIED -> VERIFIED)
    guest_traces = [
        ReplayTraceEvent(
            trace_id="TR-GUEST",
            concept_id="concept.net_revenue",
            user_id="eve",
            role="unauthorized_guest",
            org_id="org-us",
        )
    ]
    loosen_rep = sim.simulate(
        PolicyCandidateSpec(
            rbac_overrides={"concept.net_revenue": ["finance_analyst", "executive", "unauthorized_guest"]}
        ),
        traces=guest_traces,
    )
    assert loosen_rep.governance_safety_verdict == "BREAKING_REGRESSION"
    assert loosen_rep.flipped_decisions.get("DENIED -> VERIFIED") == 1

    # 3. BREAKING_REGRESSION via unattested Ossie YAML change (DRIFT_BLOCKED)
    ossie_rel = "ossie/finance.yml"
    ossie_path = ws / ossie_rel
    if not ossie_path.is_file():
        ossie_path = next((ws / "ossie").rglob("*.y*ml"))
        ossie_rel = ossie_path.relative_to(ws).as_posix()
    orig_yaml = ossie_path.read_text(encoding="utf-8")

    drift_rep = sim.simulate(
        PolicyCandidateSpec(
            candidate_ossie_yamls={ossie_rel: orig_yaml + "\n# unattested comment\n"},
            auto_reattest_candidate=False,
        ),
        traces=neutral_traces,
    )
    assert drift_rep.governance_safety_verdict == "BREAKING_REGRESSION"
    assert any("DRIFT_BLOCKED" in k for k in drift_rep.flipped_decisions)

    # 4. BREAKING_REGRESSION via Ossie numeric metric drift on VERIFIED -> VERIFIED
    if "SUM(" in orig_yaml:
        metric_drift_yaml = orig_yaml.replace("SUM(", "2 * SUM(", 1)
        metric_rep = sim.simulate(
            PolicyCandidateSpec(
                candidate_ossie_yamls={ossie_rel: metric_drift_yaml},
                auto_reattest_candidate=True,
            ),
            traces=neutral_traces,
        )
        assert metric_rep.governance_safety_verdict == "BREAKING_REGRESSION"
        assert abs(metric_rep.total_numeric_delta) > 1e-6

    # 5. Delegation boundary replay
    del_mgr = DelegationManager()
    _, chain = del_mgr.issue_root_token(
        issuer_id="exec-1",
        subject_id="worker-1",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=5,
        max_depth=1,
    )
    chain_dicts = [t.to_dict() for t in chain]
    del_trace = [
        ReplayTraceEvent(
            trace_id="TR-DEL",
            concept_id="concept.net_revenue",
            user_id="worker-1",
            role="finance_analyst",
            org_id="org-us",
            delegation_chain=chain_dicts,
            required_boundary="hitl_signed_action",
        )
    ]
    del_rep = sim.simulate(PolicyCandidateSpec(), traces=del_trace)
    assert del_rep.events[0].baseline_status == "DENIED"
    assert "BOUNDARY_ESCALATION_BLOCKED" in (del_rep.events[0].baseline_reason or "")

    # 6. Path traversal rejection & empty trace guards
    with pytest.raises(ValueError, match="Path traversal|Absolute path"):
        sim.simulate(
            PolicyCandidateSpec(candidate_okf_policies={"../outside.md": "bad"}),
            traces=neutral_traces,
        )
    with pytest.raises(ValueError, match="Absolute path|Path traversal"):
        sim.simulate(
            PolicyCandidateSpec(candidate_ossie_yamls={"/etc/passwd": "bad"}),
            traces=neutral_traces,
        )
    with pytest.raises(ValueError, match="empty"):
        sim.simulate(PolicyCandidateSpec(), traces=[])
    with pytest.raises(ValueError, match="allow_synthetic_baseline=False"):
        sim.simulate(PolicyCandidateSpec(), traces=None, allow_synthetic_baseline=False)
