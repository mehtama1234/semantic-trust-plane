from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from semantic_trust_plane.action_contracts import (
    ActionContractManager,
    ActionContractStatus,
    ActionPrecondition,
    InMemoryActionTargetConnector,
)
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger, verify_audit_bundle
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_verified_read_receipt(
    repo_root: Path,
    ledger: ReceiptLedger,
    *,
    concept_id: str = "concept.inventory_at_risk",
    principal: Principal | None = None,
) -> tuple[str, Principal]:
    caller = principal or Principal(
        user_id="bob",
        role="supply_chain_ops",
        org_id="org-us",
    )
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(repo_root, conn, ledger=ledger)
    decision = engine.execute(QueryRequest(principal=caller, concept_id=concept_id))
    assert decision.status == "VERIFIED"
    assert decision.attestation_verified is True
    return decision.receipt_hash, caller


def _seed_connector() -> InMemoryActionTargetConnector:
    return InMemoryActionTargetConnector(
        {
            ("erp_po", "DFW-01:SKU-GPU-1"): {
                "warehouse_code": "DFW-01",
                "sku_id": "SKU-GPU-1",
                "inventory_at_risk_usd": 54000.0,
                "replenishment_status": "NONE",
                "expedite_qty": 0,
            }
        }
    )


def test_draft_validation_rejects_forged_unattested_mismatched_readonly_and_failing_preconditions(
    tmp_path: Path,
) -> None:
    ledger = ReceiptLedger()
    connector = _seed_connector()
    mgr = ActionContractManager(REPO_ROOT, ledger, connector)

    valid_hash, ops_principal = _make_verified_read_receipt(REPO_ROOT, ledger)

    # 1. Forged / missing read_receipt_hash
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash="forged-" + "0" * 57,
            proposed_changes={"replenishment_status": "EXPEDITED", "expedite_qty": 100},
        )

    # 2. Non-VERIFIED read receipt (DENIED)
    _, denied_hash = ledger.append(
        {
            "event": "query",
            "status": "DENIED",
            "attestation_verified": True,
            "concept_id": "concept.inventory_at_risk",
            "principal_org": "org-us",
        }
    )
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=denied_hash,
            proposed_changes={"replenishment_status": "EXPEDITED"},
        )

    # 3. Unattested read receipt (attestation_verified=False)
    _, unattested_hash = ledger.append(
        {
            "event": "query",
            "status": "VERIFIED",
            "attestation_verified": False,
            "concept_id": "concept.inventory_at_risk",
            "principal_org": "org-us",
        }
    )
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=unattested_hash,
            proposed_changes={"replenishment_status": "EXPEDITED"},
        )

    # 4. concept_id mismatch (read receipt is for inventory_at_risk, draft asks for another concept)
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=Principal(user_id="alice", role="executive", org_id="org-us"),
            concept_id="concept.procurement_duplicate_review",
            action_type="freeze_duplicate_invoice",
            target_system="erp_ap",
            target_resource_id="INV-1001",
            read_receipt_hash=valid_hash,
            proposed_changes={"invoice_status": "FROZEN"},
        )

    # 5. org_id mismatch (non-executive cross-org rejected)
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=Principal(user_id="eu_ops", role="supply_chain_ops", org_id="org-eu"),
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=valid_hash,
            proposed_changes={"replenishment_status": "EXPEDITED"},
        )

    # 6. execution_boundary == "read_only" rejected (concept.net_revenue)
    fin_exec = Principal(user_id="ceo", role="executive", org_id="org-us")
    fin_hash, _ = _make_verified_read_receipt(
        REPO_ROOT, ledger, concept_id="concept.net_revenue", principal=fin_exec
    )
    with pytest.raises(PermissionError, match="read_only"):
        mgr.draft(
            principal=fin_exec,
            concept_id="concept.net_revenue",
            action_type="adjust_ledger",
            target_system="erp_gl",
            target_resource_id="GL-2026-Q3",
            read_receipt_hash=fin_hash,
            proposed_changes={"adjusted": True},
        )

    # 7. Failing precondition rejected
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=valid_hash,
            proposed_changes={"replenishment_status": "EXPEDITED"},
            preconditions=[
                ActionPrecondition(field="inventory_at_risk_usd", op=">", value=100_000.0)
            ],
        )

    # 8. DRIFT_BLOCKED if OKF/Ossie drifted prior to draft()
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")
    sc_yaml = tmp_path / "ossie" / "supply_chain_inventory.yaml"
    sc_yaml.write_text(sc_yaml.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
    drifted_mgr = ActionContractManager(tmp_path, ledger, connector)
    with pytest.raises(PermissionError, match="DRIFT_BLOCKED"):
        drifted_mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=valid_hash,
            proposed_changes={"replenishment_status": "EXPEDITED"},
        )


def test_draft_generates_deterministic_shadow_diff_without_mutating_live_state() -> None:
    ledger = ReceiptLedger()
    connector = _seed_connector()
    initial_snapshot = connector.get_state("erp_po", "DFW-01:SKU-GPU-1")
    mgr = ActionContractManager(REPO_ROOT, ledger, connector)

    read_hash, ops_principal = _make_verified_read_receipt(REPO_ROOT, ledger)

    kwargs = dict(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"replenishment_status": "EXPEDITED", "expedite_qty": 250},
        preconditions=[
            {"field": "inventory_at_risk_usd", "op": ">", "value": 10_000.0},
            {"field": "status", "op": "==", "value": "VERIFIED"},
        ],
        required_quorum=2,
        required_roles=("finance_controller", "supply_chain_director"),
    )

    c1 = mgr.draft(**kwargs)
    c2 = mgr.draft(**kwargs)

    assert c1.contract_id == "ACT-0001"
    assert c2.contract_id == "ACT-0002"
    assert c1.status == ActionContractStatus.DRAFTED

    # Live target state MUST NOT be mutated by draft()
    assert connector.get_state("erp_po", "DFW-01:SKU-GPU-1") == initial_snapshot

    sd = c1.shadow_diff
    assert sd.pre_state_sha256 == c2.shadow_diff.pre_state_sha256
    assert sd.diff_sha256 == c2.shadow_diff.diff_sha256
    assert sd.before_state == initial_snapshot
    assert sd.after_state["replenishment_status"] == "EXPEDITED"
    assert sd.after_state["expedite_qty"] == 250

    diff_fields = {d["field"]: d for d in sd.field_diffs}
    assert set(diff_fields) == {"expedite_qty", "replenishment_status"}
    assert diff_fields["expedite_qty"] == {"field": "expedite_qty", "before": 0, "after": 250}
    assert diff_fields["replenishment_status"] == {
        "field": "replenishment_status",
        "before": "NONE",
        "after": "EXPEDITED",
    }
    assert sd.blast_radius["field_count"] == 2
    assert set(sd.blast_radius["changed_fields"]) == {"expedite_qty", "replenishment_status"}


def test_sign_enforces_meaning_duplicate_cross_org_rejection_and_quorum_roles() -> None:
    ledger = ReceiptLedger()
    connector = _seed_connector()
    mgr = ActionContractManager(REPO_ROOT, ledger, connector)
    read_hash, ops_principal = _make_verified_read_receipt(REPO_ROOT, ledger)

    contract = mgr.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"replenishment_status": "EXPEDITED", "expedite_qty": 200},
        required_quorum=2,
        required_roles=("finance_controller", "supply_chain_director"),
    )

    # 1. Reject len(meaning) < 10
    with pytest.raises(ValueError, match="10 characters"):
        mgr.sign(
            contract.contract_id,
            signer_id="dana",
            signer_role="finance_controller",
            org_id="org-us",
            approve=True,
            meaning="too short",
        )

    # 2. Reject cross-org signer unless allow_cross_org=True
    with pytest.raises(PermissionError, match="Cross-org"):
        mgr.sign(
            contract.contract_id,
            signer_id="eu_exec",
            signer_role="executive",
            org_id="org-eu",
            approve=True,
            meaning="Cross-org signer attempt without explicit override.",
        )

    # 3. Signer 1 (finance_controller) -> QUORUM_PENDING, attaches HMAC & Ed25519
    kp_dana = Ed25519KeyPair.generate(key_id="dana-key")
    c_s1 = mgr.sign(
        contract.contract_id,
        signer_id="dana",
        signer_role="finance_controller",
        org_id="org-us",
        approve=True,
        meaning="Approved financial exposure for expedited DFW-01 PO.",
        key_pair=kp_dana,
    )
    assert c_s1.status == ActionContractStatus.QUORUM_PENDING
    assert len(c_s1.signatures) == 1
    sig1 = c_s1.signatures[0]
    assert len(sig1.hmac_sha256) == 64
    assert len(sig1.ed25519_signature) > 0
    assert len(sig1.ed25519_public_key) > 0

    # 4. Reject duplicate signer_id
    with pytest.raises(ValueError, match="Duplicate signer_id"):
        mgr.sign(
            contract.contract_id,
            signer_id="dana",
            signer_role="finance_controller",
            org_id="org-us",
            approve=True,
            meaning="Trying to double sign the same action contract.",
        )

    # 5. Another finance_controller brings approvals == 2, but required_roles still missing supply_chain_director
    c_s2 = mgr.sign(
        contract.contract_id,
        signer_id="frank",
        signer_role="finance_controller",
        org_id="org-us",
        approve=True,
        meaning="Second controller approval; director still required.",
    )
    assert c_s2.status == ActionContractStatus.QUORUM_PENDING

    # 6. Cannot execute while QUORUM_PENDING
    with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
        mgr.execute(contract.contract_id)

    # 7. Required supply_chain_director approves (cross-org executive override allowed) -> QUORUM_MET
    c_s3 = mgr.sign(
        contract.contract_id,
        signer_id="elena",
        signer_role="supply_chain_director",
        org_id="org-eu",
        approve=True,
        meaning="Director approved DFW-01 replenishment with cross-org grant.",
        allow_cross_org=True,
    )
    assert c_s3.status == ActionContractStatus.QUORUM_MET

    # 8. Rejection flow transitions to REJECTED and blocks subsequent sign() & execute()
    c_rej = mgr.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"expedite_qty": 999},
        required_quorum=2,
    )
    c_rej = mgr.sign(
        c_rej.contract_id,
        signer_id="dana",
        signer_role="finance_controller",
        org_id="org-us",
        approve=False,
        meaning="Rejected excessive expedite quantity of 999 units.",
    )
    assert c_rej.status == ActionContractStatus.REJECTED

    with pytest.raises(ValueError, match="terminal status"):
        mgr.sign(
            c_rej.contract_id,
            signer_id="elena",
            signer_role="supply_chain_director",
            org_id="org-us",
            approve=True,
            meaning="Attempting to sign after rejection must fail.",
        )
    with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
        mgr.execute(c_rej.contract_id)


def test_execute_blocks_tampered_signatures_drift_toctou_and_double_execute(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")

    def _draft_and_meet_quorum(repo_dir: Path, connector: InMemoryActionTargetConnector):
        ledger = ReceiptLedger()
        mgr = ActionContractManager(repo_dir, ledger, connector)
        read_hash, ops_principal = _make_verified_read_receipt(repo_dir, ledger)
        c = mgr.draft(
            principal=ops_principal,
            concept_id="concept.inventory_at_risk",
            action_type="issue_replenishment_po",
            target_system="erp_po",
            target_resource_id="DFW-01:SKU-GPU-1",
            read_receipt_hash=read_hash,
            proposed_changes={"replenishment_status": "EXPEDITED", "expedite_qty": 150},
            preconditions=[{"field": "inventory_at_risk_usd", "op": ">", "value": 10000}],
            required_quorum=2,
            required_roles=("finance_controller", "supply_chain_director"),
        )
        mgr.sign(
            c.contract_id,
            signer_id="dana",
            signer_role="finance_controller",
            org_id="org-us",
            approve=True,
            meaning="Controller approved replenishment PO draft.",
        )
        mgr.sign(
            c.contract_id,
            signer_id="elena",
            signer_role="supply_chain_director",
            org_id="org-us",
            approve=True,
            meaning="Director approved replenishment PO draft.",
        )
        return mgr, ledger, c

    # 1. Tampered hmac_sha256 -> BLOCKED_QUORUM
    mgr1, _, c1 = _draft_and_meet_quorum(tmp_path, _seed_connector())
    tampered_sig = copy.copy(c1.signatures[0])
    object.__setattr__(tampered_sig, "hmac_sha256", "f" * 64)
    c1.signatures[0] = tampered_sig
    with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
        mgr1.execute(c1.contract_id)
    assert c1.status == ActionContractStatus.BLOCKED_QUORUM

    # 2. Tampered ed25519_signature -> BLOCKED_QUORUM
    mgr2, _, c2 = _draft_and_meet_quorum(tmp_path, _seed_connector())
    tampered_ed = copy.copy(c2.signatures[1])
    bad_sig_chars = ("A" if tampered_ed.ed25519_signature[0] != "A" else "B") + tampered_ed.ed25519_signature[1:]
    object.__setattr__(tampered_ed, "ed25519_signature", bad_sig_chars)
    c2.signatures[1] = tampered_ed
    with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
        mgr2.execute(c2.contract_id)
    assert c2.status == ActionContractStatus.BLOCKED_QUORUM

    # 3. TOCTOU target-state mutation -> BLOCKED_PRECONDITION
    conn3 = _seed_connector()
    mgr3, _, c3 = _draft_and_meet_quorum(tmp_path, conn3)
    conn3.seed_state(
        "erp_po",
        "DFW-01:SKU-GPU-1",
        {
            "warehouse_code": "DFW-01",
            "sku_id": "SKU-GPU-1",
            "inventory_at_risk_usd": 54000.0,
            "replenishment_status": "CANCELLED_EXTERNALLY",
            "expedite_qty": 0,
        },
    )
    with pytest.raises(PermissionError, match="BLOCKED_PRECONDITION"):
        mgr3.execute(c3.contract_id)
    assert c3.status == ActionContractStatus.BLOCKED_PRECONDITION

    # 4. OKF <-> Ossie drift between draft & execute -> DRIFT_BLOCKED
    mgr4, _, c4 = _draft_and_meet_quorum(tmp_path, _seed_connector())
    sc_yaml = tmp_path / "ossie" / "supply_chain_inventory.yaml"
    original_sc = sc_yaml.read_text(encoding="utf-8")
    sc_yaml.write_text(original_sc + "\n# drifted after quorum\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="DRIFT_BLOCKED"):
        mgr4.execute(c4.contract_id)
    sc_yaml.write_text(original_sc, encoding="utf-8")

    # 5. Valid execute followed by double execute() rejection
    mgr5, _, c5 = _draft_and_meet_quorum(tmp_path, _seed_connector())
    executed = mgr5.execute(c5.contract_id, executed_by="elena")
    assert executed.status == ActionContractStatus.EXECUTED
    with pytest.raises(PermissionError, match="BLOCKED_QUORUM"):
        mgr5.execute(c5.contract_id, executed_by="elena")


def test_execute_and_verifiable_rollback_with_ledger_receipts() -> None:
    ledger = ReceiptLedger()
    connector = _seed_connector()
    mgr = ActionContractManager(REPO_ROOT, ledger, connector)
    read_hash, ops_principal = _make_verified_read_receipt(REPO_ROOT, ledger)

    contract = mgr.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"replenishment_status": "EXPEDITED", "expedite_qty": 300},
        required_quorum=2,
        required_roles=("finance_controller", "supply_chain_director"),
    )

    # Pre-execution rollback must fail
    with pytest.raises(ValueError, match="EXECUTED"):
        mgr.rollback(
            contract.contract_id,
            rollback_token="rb-nonexistent",
            actor_id="elena",
            actor_role="supply_chain_director",
        )

    mgr.sign(
        contract.contract_id,
        signer_id="dana",
        signer_role="finance_controller",
        org_id="org-us",
        approve=True,
        meaning="Approved PO execution by finance controller.",
    )
    mgr.sign(
        contract.contract_id,
        signer_id="elena",
        signer_role="supply_chain_director",
        org_id="org-us",
        approve=True,
        meaning="Approved PO execution by supply chain director.",
    )

    executed = mgr.execute(contract.contract_id, executed_by="elena")
    assert executed.status == ActionContractStatus.EXECUTED
    assert executed.rollback_token is not None
    assert executed.execution_receipt_hash is not None
    assert executed.post_state_sha256 != executed.pre_state_sha256
    assert connector.get_state("erp_po", "DFW-01:SKU-GPU-1")["expedite_qty"] == 300

    # Invalid rollback_token rejected
    with pytest.raises(ValueError, match="Invalid rollback_token"):
        mgr.rollback(
            contract.contract_id,
            rollback_token="rb-wrong-token",
            actor_id="elena",
            actor_role="supply_chain_director",
        )

    # Unauthorized actor rejected
    with pytest.raises(PermissionError, match="not authorized"):
        mgr.rollback(
            contract.contract_id,
            rollback_token=executed.rollback_token,
            actor_id="intruder",
            actor_role="intern",
        )

    # Valid rollback restores exact pre_state_sha256
    rolled_back = mgr.rollback(
        contract.contract_id,
        rollback_token=executed.rollback_token,
        actor_id="elena",
        actor_role="supply_chain_director",
        reason="Supplier lead time slipped; cancelling expedited PO.",
    )
    assert rolled_back.status == ActionContractStatus.ROLLED_BACK
    assert rolled_back.rollback_verified is True
    assert rolled_back.post_rollback_state_sha256 == rolled_back.shadow_diff.pre_state_sha256
    assert rolled_back.rollback_receipt_hash is not None
    assert connector.get_state("erp_po", "DFW-01:SKU-GPU-1")["expedite_qty"] == 0

    # Double rollback rejected
    with pytest.raises(ValueError, match="EXECUTED"):
        mgr.rollback(
            contract.contract_id,
            rollback_token=executed.rollback_token,
            actor_id="elena",
            actor_role="supply_chain_director",
        )

    # Verify ExecutionReceipt and RollbackReceipt in ReceiptLedger + bundle integrity
    events = {e["entry_hash"]: e["payload"] for e in ledger.entries}
    exec_payload = events[executed.execution_receipt_hash]
    rb_payload = events[rolled_back.rollback_receipt_hash]
    assert exec_payload["event"] == "ExecutionReceipt"
    assert exec_payload["governed_action_executed"] is True
    assert exec_payload["pre_state_sha256"] == executed.shadow_diff.pre_state_sha256
    assert exec_payload["post_state_sha256"] == executed.post_state_sha256
    assert rb_payload["event"] == "RollbackReceipt"
    assert rb_payload["rollback_verified"] is True
    assert rb_payload["post_rollback_state_sha256"] == rolled_back.shadow_diff.pre_state_sha256

    chain_ok, _ = ledger.verify_chain()
    assert chain_ok is True
    bundle = ledger.export_audit_bundle()
    bundle_ok, _ = verify_audit_bundle(bundle)
    assert bundle_ok is True


def test_sqlite_persistence_preserves_contracts_and_sequence_across_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "action_contracts.sqlite"
    ledger_db = tmp_path / "ledger.sqlite"

    ledger1 = ReceiptLedger(sqlite_path=ledger_db)
    conn1 = _seed_connector()
    mgr1 = ActionContractManager(REPO_ROOT, ledger1, conn1, sqlite_path=db_path)
    read_hash, ops_principal = _make_verified_read_receipt(REPO_ROOT, ledger1)

    c1 = mgr1.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"expedite_qty": 50},
        required_quorum=1,
        required_roles=("finance_controller",),
    )
    mgr1.sign(
        c1.contract_id,
        signer_id="dana",
        signer_role="finance_controller",
        org_id="org-us",
        approve=True,
        meaning="Approved first persisted action contract.",
    )
    c2 = mgr1.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"expedite_qty": 75},
    )
    assert c1.contract_id == "ACT-0001"
    assert c2.contract_id == "ACT-0002"
    mgr1.close()
    ledger1.close()

    # Re-instantiate after simulated process restart
    ledger2 = ReceiptLedger(sqlite_path=ledger_db)
    conn2 = _seed_connector()
    mgr2 = ActionContractManager(REPO_ROOT, ledger2, conn2, sqlite_path=db_path)

    restored_1 = mgr2.get("ACT-0001")
    assert restored_1.status == ActionContractStatus.QUORUM_MET
    assert len(restored_1.signatures) == 1

    # Next drafted contract MUST continue sequence at ACT-0003
    c3 = mgr2.draft(
        principal=ops_principal,
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp_po",
        target_resource_id="DFW-01:SKU-GPU-1",
        read_receipt_hash=read_hash,
        proposed_changes={"expedite_qty": 100},
    )
    assert c3.contract_id == "ACT-0003"
    assert len(mgr2.list_all()) == 3

    # Restored ACT-0001 can be executed cleanly after restart
    executed_1 = mgr2.execute("ACT-0001", executed_by="dana")
    assert executed_1.status == ActionContractStatus.EXECUTED

    mgr2.close()
    ledger2.close()
