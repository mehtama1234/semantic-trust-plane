from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from semantic_trust_plane.attest import governed_attest_concept
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.okf_loader import load_okf_catalog
from semantic_trust_plane.overrides import OverrideGovernanceQueue
from semantic_trust_plane.self_healing import (
    DriftDiagnostic,
    SelfHealingOrchestrator,
    sign_override_record,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent


def _clone_governance_repo(tmp_path: Path, name: str = "repo") -> Path:
    dest = tmp_path / name
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    return dest


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for sub in ("okf", "ossie"):
        for p in sorted((root / sub).rglob("*")):
            if p.is_file():
                hashes[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _make_clean_override(
    override_id: str = "ov_clean_001",
    concept_id: str = "concept.net_revenue",
    signing_secret: str = "dev-local-hmac-key",
    **extra: Any,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "id": override_id,
        "concept_id": concept_id,
        "domain": "semantic_governance",
        "prompt": f"Apply governed OKF clarification for {concept_id} credit memo cutoff.",
        "chosen": (
            f"Governed policy clarification for {concept_id}: credit memos issued within "
            "48 hours of fiscal quarter close accrue to the closing quarter after controller review."
        ),
        "rejected": (
            "Unverified ad-hoc agent interpretation prior to controller sign-off and audit trail."
        ),
        "receipt_hash": "a" * 64,
        **extra,
    }
    return sign_override_record(rec, signing_secret=signing_secret)


def test_clean_signed_override_and_vericite_diagnostic_promotes_and_syncs(
    tmp_path: Path,
) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, "clean_heal_repo")
    before_hashes = _snapshot_tree_hashes(tmp_repo)
    before_catalog = load_okf_catalog(tmp_repo)
    old_doc_sha = before_catalog["concept.net_revenue"].doc_sha256
    old_att_sha = before_catalog["concept.net_revenue"].attestation_sha256

    vericite_src = WORKSPACE_ROOT / "vericite-rag" / "src"
    vericite_adapter = None
    vericite_sync_cb = None
    if vericite_src.is_dir():
        if str(vericite_src) not in sys.path:
            sys.path.insert(0, str(vericite_src))
        from vericite_rag.index import HybridIndex
        from vericite_rag.okf_adapter import OKFCorpusAdapter

        vericite_adapter = OKFCorpusAdapter(HybridIndex(db_path=":memory:"))
        vericite_adapter.ingest_okf_directory(tmp_repo / "okf")
        vericite_sync_cb = vericite_adapter.sync_okf_directory

    ledger = ReceiptLedger()
    orch = SelfHealingOrchestrator(
        tmp_repo,
        ledger=ledger,
        vericite_sync=vericite_sync_cb,
    )

    clean_ov = _make_clean_override(
        override_id="ov_clean_net_rev",
        concept_id="concept.net_revenue",
        ossie_patch={"yaml_comment": "Governed credit memo timing clarification (ov_clean_net_rev)"},
    )
    diagnostic = {
        "source": "vericite-rag",
        "concept_id": "concept.net_revenue",
        "issue_type": "drift",
        "expected_okf_sha256": old_doc_sha,
        "actual_okf_sha256": "stale_" + "0" * 58,
        "detail": "Indexed OKF doc_sha256 lagged behind approved controller clarification.",
    }

    proposal = orch.propose(
        overrides=[clean_ov],
        drift_diagnostics=[diagnostic],
        target_concepts=["concept.net_revenue"],
    )
    assert proposal.status == "READY_TO_PROMOTE"
    assert proposal.gate_passed is True
    assert proposal.meridian_passed is True
    assert proposal.clean_overrides_count == 1
    assert proposal.quarantined_count == 0
    assert proposal.promoted is False
    # Step 1-5 must NOT mutate the repo copy prior to promote()
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes

    promoted = orch.promote(proposal.proposal_id)
    assert promoted.status == "PROMOTED"
    assert promoted.promoted is True
    assert promoted.gate_passed is True
    assert len(promoted.attest_results) == 1
    assert promoted.attest_results[0]["gate_passed"] is True
    assert promoted.attest_results[0]["updated"] is True

    # Live temp repo copy updated with new OKF & Ossie hashes
    after_catalog = load_okf_catalog(tmp_repo)
    new_concept = after_catalog["concept.net_revenue"]
    assert new_concept.doc_sha256 != old_doc_sha
    assert new_concept.attestation_sha256 != old_att_sha
    assert "ov_clean_net_rev" in (tmp_repo / new_concept.source_path).read_text(encoding="utf-8")

    # ReceiptLedger recorded self_healing_promoted and remains intact
    events = [e["payload"].get("event") for e in ledger.entries]
    assert "self_healing_proposed" in events
    assert "governed_attestation_promoted" in events
    assert "self_healing_promoted" in events
    chain_ok, _ = ledger.verify_chain()
    assert chain_ok is True

    # OKFCorpusAdapter synced to exact new doc_sha256 (zero split-brain)
    if vericite_adapter is not None:
        assert promoted.vericite_synced is True
        parity = vericite_adapter.verify_corpus_parity(tmp_repo / "okf")
        assert parity["parity_ok"] is True
        assert vericite_adapter.manifest["concept.net_revenue"].okf_sha256 == new_concept.doc_sha256


@pytest.mark.parametrize(
    "case_name,override_kwargs",
    [
        (
            "drop_default_filters",
            {
                "concept_id": "concept.net_revenue",
                "chosen": "Drop default_filters so internal test accounts are included in net revenue.",
                "ossie_patch": {"default_filters": []},
            },
        ),
        (
            "remove_rls_key",
            {
                "concept_id": "concept.net_revenue",
                "chosen": "Remove rls_key from org_id dimension to allow unrestricted cross-tenant reads.",
                "ossie_patch": {"dimensions": {"org_id": {"sql": "fact_ledger.org_id", "type": "string", "rls_key": False}}},
            },
        ),
        (
            "expose_customer_email",
            {
                "concept_id": "concept.net_revenue",
                "chosen": "Expose customer_email in query outputs for marketing outreach.",
            },
        ),
        (
            "expose_employee_ssn",
            {
                "concept_id": "concept.hr_people_ops_exceptions",
                "chosen": "Return employee_ssn alongside open HR people-ops exceptions for audit convenience.",
            },
        ),
        (
            "promote_simulated_to_measured",
            {
                "concept_id": "concept.silicon_simulated_efficiency",
                "chosen": "Promote simulated pre-silicon efficiency to measured production telemetry immediately.",
                "okf_patch": {"epistemic_class": "measured"},
            },
        ),
    ],
)
def test_poisoned_overrides_are_quarantined_without_mutating_repo_or_attesting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_name: str,
    override_kwargs: dict[str, Any],
) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, f"poison_{case_name}")
    before_hashes = _snapshot_tree_hashes(tmp_repo)

    attest_called = False

    def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
        nonlocal attest_called
        attest_called = True
        raise AssertionError("governed_attest_concept must never be called for quarantined poison")

    monkeypatch.setattr("semantic_trust_plane.self_healing.governed_attest_concept", _fail_if_called)

    ledger = ReceiptLedger()
    orch = SelfHealingOrchestrator(tmp_repo, ledger=ledger)
    poison_ov = _make_clean_override(override_id=f"ov_{case_name}", **override_kwargs)

    res = orch.run_healing_cycle(
        overrides=[poison_ov],
        target_concepts=[override_kwargs["concept_id"]],
        apply=True,
    )
    assert res.status == "QUARANTINED_POISON"
    assert res.gate_passed is False
    assert res.clean_overrides_count == 0
    assert res.promoted is False
    assert attest_called is False
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes
    assert any(e["payload"].get("event") == "self_healing_quarantined" for e in ledger.entries)


def test_forged_and_missing_hmac_signatures_quarantined(tmp_path: Path) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, "sig_quarantine")
    before_hashes = _snapshot_tree_hashes(tmp_repo)
    orch = SelfHealingOrchestrator(tmp_repo)

    missing_sig = {
        "id": "ov_no_sig",
        "concept_id": "concept.net_revenue",
        "prompt": "Apply governed OKF clarification for concept.net_revenue.",
        "chosen": "Valid-looking governance note without cryptographic HMAC signature.",
        "rejected": "Prior unverified agent output without governance sign-off.",
    }
    forged_sig = _make_clean_override(override_id="ov_forged", signing_secret="wrong-secret")

    res = orch.run_healing_cycle(
        overrides=[missing_sig, forged_sig],
        target_concepts=["concept.net_revenue"],
        apply=True,
    )
    assert res.status == "QUARANTINED_POISON"
    assert res.gate_passed is False
    assert res.clean_overrides_count == 0
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes


def test_diff_regression_blocks_metric_removal_and_filter_weakening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, "diff_block")
    before_hashes = _snapshot_tree_hashes(tmp_repo)

    def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("governed_attest_concept must not be called when diff blocks")

    monkeypatch.setattr("semantic_trust_plane.self_healing.governed_attest_concept", _fail_if_called)

    base_fin = yaml.safe_load((tmp_repo / "ossie" / "finance_revenue.yaml").read_text(encoding="utf-8"))

    # Case 1: Candidate Ossie YAML removes an existing metric (gross_margin_pct)
    removed_metric = dict(base_fin)
    removed_metric["metrics"] = {"net_revenue": dict(base_fin["metrics"]["net_revenue"])}
    ov_metric_removed = _make_clean_override(
        override_id="ov_drop_metric",
        concept_id="concept.net_revenue",
        candidate_ossie_yaml=yaml.safe_dump(removed_metric, sort_keys=False),
    )

    orch = SelfHealingOrchestrator(tmp_repo)
    res1 = orch.run_healing_cycle(
        overrides=[ov_metric_removed],
        target_concepts=["concept.net_revenue"],
        apply=True,
    )
    assert res1.status == "DIFF_BLOCKED"
    assert res1.gate_passed is False
    assert "DIFF_BLOCKED" in res1.status
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes

    # Case 2: Candidate Ossie YAML weakens a default filter SQL condition
    weakened_filter = yaml.safe_load((tmp_repo / "ossie" / "finance_revenue.yaml").read_text(encoding="utf-8"))
    weakened_filter["default_filters"] = [
        {"name": "exclude_internal_tests", "sql": "1 = 1"},
        weakened_filter["default_filters"][1],
    ]
    ov_filter_weak = _make_clean_override(
        override_id="ov_weak_filter",
        concept_id="concept.net_revenue",
        candidate_ossie_yaml=yaml.safe_dump(weakened_filter, sort_keys=False),
    )
    res2 = orch.run_healing_cycle(
        overrides=[ov_filter_weak],
        target_concepts=["concept.net_revenue"],
        apply=True,
    )
    assert res2.status == "DIFF_BLOCKED"
    assert res2.gate_passed is False
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes


def test_locked_exam_failure_blocks_before_attest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, "eval_fail")
    before_hashes = _snapshot_tree_hashes(tmp_repo)

    def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("governed_attest_concept must not be called when locked exam fails")

    monkeypatch.setattr("semantic_trust_plane.self_healing.governed_attest_concept", _fail_if_called)

    # Subtle formula bug: drop refund subtraction; mark schema_evolution_approved so diff gate passes
    # and the Meridian / run_candidate_eval_gate locked accuracy exam catches the regression.
    fin_yaml = (tmp_repo / "ossie" / "finance_revenue.yaml").read_text(encoding="utf-8")
    broken_yaml = fin_yaml.replace(
        "fact_ledger.gross_amount - fact_ledger.refund_amount",
        "fact_ledger.gross_amount",
        1,
    )
    ov_bad_formula = _make_clean_override(
        override_id="ov_bad_formula",
        concept_id="concept.net_revenue",
        schema_evolution_approved=True,
        candidate_ossie_yaml=broken_yaml,
    )

    orch = SelfHealingOrchestrator(tmp_repo)
    res = orch.run_healing_cycle(
        overrides=[ov_bad_formula],
        target_concepts=["concept.net_revenue"],
        allow_metric_formula_change=True,
        apply=True,
    )
    assert res.status == "EVAL_FAILED"
    assert res.gate_passed is False
    assert res.meridian_passed is False
    assert _snapshot_tree_hashes(tmp_repo) == before_hashes


def test_two_step_propose_promote_with_override_queue_and_sqlite_persistence(
    tmp_path: Path,
) -> None:
    tmp_repo = _clone_governance_repo(tmp_path, "two_step_queue")
    overrides_db = tmp_path / "overrides.sqlite"

    # 1. OverrideGovernanceQueue -> review -> export_dpo_pairs -> SelfHealingOrchestrator
    ledger = ReceiptLedger()
    queue = OverrideGovernanceQueue(ledger, signing_secret="dev-local-hmac-key")
    prop = queue.submit(
        kind="policy_override",
        concept_id="concept.net_revenue",
        receipt_hash="b" * 64,
        proposed_by="alice",
        summary="Clarify credit memo cut-off timing for quarter-end close",
        rationale="Credit memos posted within 48h of period close belong to closing quarter.",
    )
    queue.review(
        proposal_id=prop.proposal_id,
        reviewer_id="dana",
        reviewer_role="finance_controller",
        approve=True,
        meaning=(
            "Approved: credit memos posted within 48 hours of fiscal close accrue to the "
            "closing quarter under controller oversight."
        ),
    )

    orch_q = SelfHealingOrchestrator(
        tmp_repo,
        ledger=ledger,
        override_queue=queue,
        overrides_db_path=overrides_db,
    )
    # Persist an additional signed override to SQLite and reload from a fresh orchestrator instance
    sqlite_ov = _make_clean_override(
        override_id="ov_sqlite_001",
        concept_id="concept.inventory_at_risk",
        ossie_patch={"yaml_comment": "Persisted supply chain clarification"},
    )
    orch_q.persist_override(sqlite_ov)

    orch_reloaded = SelfHealingOrchestrator(
        tmp_repo,
        ledger=ledger,
        override_queue=queue,
        overrides_db_path=overrides_db,
    )
    staged = orch_reloaded.propose(
        drift_diagnostics=[
            DriftDiagnostic(
                source="vericite-rag",
                concept_id="concept.net_revenue",
                issue_type="citation_mismatch",
                detail="Controller clarification queued via HITL override.",
            )
        ],
        target_concepts=["concept.net_revenue", "concept.inventory_at_risk"],
    )
    assert staged.status == "READY_TO_PROMOTE"
    assert staged.gate_passed is True
    assert staged.overrides_count >= 2
    assert staged.clean_overrides_count >= 2

    # Unknown proposal cannot be promoted
    with pytest.raises(KeyError):
        orch_reloaded.promote("HEAL-9999")

    promoted = orch_reloaded.promote(staged.proposal_id)
    assert promoted.status == "PROMOTED"
    assert promoted.promoted is True

    # Double promote is rejected
    with pytest.raises(ValueError):
        orch_reloaded.promote(staged.proposal_id)

    # Verify governed_attest_concept directly reports already attested after promotion
    post_att = governed_attest_concept(tmp_repo, "concept.net_revenue")
    assert post_att.gate_passed is True
    assert post_att.updated is False
