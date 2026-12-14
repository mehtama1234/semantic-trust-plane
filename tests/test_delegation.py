from __future__ import annotations

import base64
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from semantic_trust_plane.agent_runtime import SessionRuntimeManager
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.delegation import (
    DelegationManager,
    decode_delegation_chain,
    encode_delegation_chain,
    verify_delegation_chain,
)
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.telemetry import SemanticTelemetry
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def _pub_b64(kp: Ed25519KeyPair) -> str:
    return base64.b64encode(kp.public_key).decode("ascii")


def test_monotone_attenuation_multi_hop_encode_decode_and_verify(tmp_path: Path) -> None:
    otel_path = tmp_path / "otel.jsonl"
    telemetry = SemanticTelemetry(otel_span_file=otel_path)
    ledger = ReceiptLedger()
    root_signer = Ed25519KeyPair.generate(key_id="root-exec")
    hop1_signer = Ed25519KeyPair.generate(key_id="hop1-planner")

    mgr = DelegationManager(
        ledger=ledger,
        telemetry=telemetry,
        signer=root_signer,
        trusted_root_public_keys={_pub_b64(root_signer)},
    )

    root_tok, chain0 = mgr.issue_root_token(
        issuer_id="exec-orchestrator",
        subject_id="planner-agent",
        role="executive",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue", "concept.gross_margin"],
        execution_boundary="hitl_signed_action",
        max_calls=5,
        max_depth=2,
        ttl_seconds=3600,
    )
    assert root_tok.depth == 0
    assert root_tok.parent_token_id is None
    assert root_tok.parent_token_hash is None

    hop1_tok, chain1 = mgr.attenuate_token(
        chain0,
        subject_id="analyst-agent",
        role="finance_analyst",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_and_propose_escalation",
        max_calls=3,
        max_depth=2,
        ttl_seconds=1800,
        signer=hop1_signer,
    )
    assert hop1_tok.depth == 1
    assert hop1_tok.parent_token_id == root_tok.token_id
    assert hop1_tok.parent_token_hash == root_tok.token_hash
    assert hop1_tok.root_token_id == root_tok.token_id

    hop2_tok, chain2 = mgr.attenuate_token(
        chain1,
        subject_id="reader-worker",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=2,
        max_depth=2,
        ttl_seconds=900,
    )
    assert hop2_tok.depth == 2
    assert hop2_tok.execution_boundary == "read_only"
    assert hop2_tok.role == "finance_analyst"

    encoded = encode_delegation_chain(chain2)
    decoded = decode_delegation_chain(encoded)
    assert [t.token_id for t in decoded] == [root_tok.token_id, hop1_tok.token_id, hop2_tok.token_id]

    res = mgr.verify_chain(
        decoded,
        concept_id="concept.net_revenue",
        org_id="org-us",
        required_boundary="read_only",
        consume_call=False,
    )
    assert res.valid is True
    assert res.status == "VERIFIED"
    assert res.depth == 2
    assert res.remaining_calls == 2
    assert ledger.verify_chain()[0] is True


def test_escalation_and_tampering_attempts_blocked_with_ledger_and_otel(tmp_path: Path) -> None:
    otel_path = tmp_path / "otel.jsonl"
    telemetry = SemanticTelemetry(otel_span_file=otel_path)
    ledger = ReceiptLedger()
    root_signer = Ed25519KeyPair.generate(key_id="root-key")
    mgr = DelegationManager(
        ledger=ledger,
        telemetry=telemetry,
        signer=root_signer,
        trusted_root_public_keys={_pub_b64(root_signer)},
    )

    root_tok, chain0 = mgr.issue_root_token(
        issuer_id="exec",
        subject_id="analyst",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=4,
        max_depth=2,
        ttl_seconds=1200,
    )

    # 1. Widening allowed_concepts
    with pytest.raises(PermissionError, match="CONCEPT_WIDENING_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", allowed_concepts=["concept.net_revenue", "concept.gross_margin"])

    # 2. Switching org_id
    with pytest.raises(PermissionError, match="ORG_SWITCH_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", org_id="org-eu")

    # 3. Elevating read_only -> hitl_signed_action and read_only -> read_and_propose_escalation
    with pytest.raises(PermissionError, match="BOUNDARY_ESCALATION_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", execution_boundary="hitl_signed_action")
    with pytest.raises(PermissionError, match="BOUNDARY_ESCALATION_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", execution_boundary="read_and_propose_escalation")

    # 4. Escalating role
    with pytest.raises(PermissionError, match="ROLE_ESCALATION_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", role="executive")

    # 5. Exceeding max_calls
    with pytest.raises(PermissionError, match="MAX_CALLS_EXCEEDED"):
        mgr.attenuate_token(chain0, subject_id="sub", max_calls=5)

    # 6. Exceeding max_depth (child max_depth > parent.max_depth and depth > max_depth)
    with pytest.raises(PermissionError, match="MAX_DEPTH_EXCEEDED"):
        mgr.attenuate_token(chain0, subject_id="sub", max_depth=3)
    _, chain1 = mgr.attenuate_token(chain0, subject_id="sub1", max_depth=1)
    with pytest.raises(PermissionError, match="MAX_DEPTH_EXCEEDED"):
        mgr.attenuate_token(chain1, subject_id="sub2")

    # 7. Extending expires_at beyond parent
    too_late = (datetime.now(UTC) + timedelta(hours=5)).replace(microsecond=0).isoformat()
    with pytest.raises(PermissionError, match="EXPIRY_ESCALATION_BLOCKED"):
        mgr.attenuate_token(chain0, subject_id="sub", expires_at=too_late)

    # Verify ledger recorded delegation_escalation_blocked entries & OTel recorded error spans & Prometheus blocks
    blocked_entries = [
        e for e in ledger.entries if e["payload"].get("event") == "delegation_escalation_blocked"
    ]
    recorded_codes = {e["payload"]["violation_code"] for e in blocked_entries}
    assert {
        "CONCEPT_WIDENING_BLOCKED",
        "ORG_SWITCH_BLOCKED",
        "BOUNDARY_ESCALATION_BLOCKED",
        "ROLE_ESCALATION_BLOCKED",
        "MAX_CALLS_EXCEEDED",
        "MAX_DEPTH_EXCEEDED",
        "EXPIRY_ESCALATION_BLOCKED",
    }.issubset(recorded_codes)

    spans = [json.loads(line) for line in otel_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    error_spans = [s for s in spans if s["status"]["code"] == "STATUS_CODE_ERROR"]
    assert len(error_spans) >= 7
    assert any(s["attributes"].get("delegation.violation_code") == "BOUNDARY_ESCALATION_BLOCKED" for s in error_spans)

    prom = telemetry.render_prometheus()
    assert 'semantic_trust_delegation_blocks_total{violation_code="BOUNDARY_ESCALATION_BLOCKED"}' in prom
    assert 'semantic_trust_delegation_blocks_total{violation_code="CONCEPT_WIDENING_BLOCKED"}' in prom

    # 8. Expired token check
    expired_res = mgr.verify_chain(
        chain1,
        now_utc=datetime.now(UTC) + timedelta(hours=2),
    )
    assert expired_res.valid is False
    assert expired_res.violation_code == "TOKEN_EXPIRED"

    # 9. Tampered signature / broken hash chain
    tampered_leaf = replace(chain1[-1], max_calls=999)
    tampered_res = mgr.verify_chain([chain1[0], tampered_leaf])
    assert tampered_res.valid is False
    assert tampered_res.violation_code == "INVALID_SIGNATURE"

    # 10. Untrusted root key
    rogue_kp = Ed25519KeyPair.generate(key_id="rogue")
    _, rogue_chain = mgr.issue_root_token(
        issuer_id="rogue",
        subject_id="sub",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        signer=rogue_kp,
    )
    untrusted_res = mgr.verify_chain(rogue_chain)
    assert untrusted_res.valid is False
    assert untrusted_res.violation_code == "UNTRUSTED_ROOT_KEY"


def test_sibling_call_budget_exhaustion_and_parent_revocation_cascade() -> None:
    mgr = DelegationManager()
    root_tok, chain0 = mgr.issue_root_token(
        issuer_id="exec",
        subject_id="planner",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=3,
        max_depth=2,
    )
    child_a, chain_a = mgr.attenuate_token(chain0, subject_id="worker-a", max_calls=2)
    child_b, chain_b = mgr.attenuate_token(chain0, subject_id="worker-b", max_calls=2)

    # Consume 2 calls via worker-a, 1 call via worker-b => 3 total on root
    assert mgr.enforce_chain(chain_a, concept_id="concept.net_revenue", org_id="org-us").remaining_calls == 1
    assert mgr.enforce_chain(chain_a, concept_id="concept.net_revenue", org_id="org-us").remaining_calls == 0
    assert mgr.enforce_chain(chain_b, concept_id="concept.net_revenue", org_id="org-us").remaining_calls == 0

    # Next call via worker-b fails because root's max_calls=3 is exhausted
    with pytest.raises(PermissionError, match="CALL_BUDGET_EXHAUSTED"):
        mgr.enforce_chain(chain_b, concept_id="concept.net_revenue", org_id="org-us")

    # Revocation of parent/root cascades to child chain & blocks attenuation
    _, fresh_chain0 = mgr.issue_root_token(
        issuer_id="exec",
        subject_id="planner2",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        max_calls=5,
        max_depth=2,
    )
    child_c, chain_c = mgr.attenuate_token(fresh_chain0, subject_id="worker-c", max_calls=3)
    mgr.revoke_token(child_c.token_id, reason="leaf_compromised")
    leaf_rev = mgr.verify_chain(chain_c)
    assert leaf_rev.valid is False
    assert leaf_rev.violation_code == "TOKEN_REVOKED"

    child_d, chain_d = mgr.attenuate_token(fresh_chain0, subject_id="worker-d", max_calls=3)
    mgr.revoke_token(fresh_chain0[0].token_id, reason="root_compromised")
    parent_rev = mgr.verify_chain(chain_d)
    assert parent_rev.valid is False
    assert parent_rev.violation_code == "PARENT_TOKEN_REVOKED"
    with pytest.raises(PermissionError, match="PARENT_TOKEN_REVOKED"):
        mgr.attenuate_token(chain_d, subject_id="worker-e")

    # Offline stateless verifier also respects revoked_token_ids
    offline_rev = verify_delegation_chain(chain_d, revoked_token_ids={fresh_chain0[0].token_id})
    assert offline_rev.valid is False
    assert offline_rev.violation_code == "PARENT_TOKEN_REVOKED"
    assert root_tok.token_id != child_d.token_id


def test_governed_agent_session_delegation_enforcement_and_sqlite_reload(tmp_path: Path) -> None:
    session_db = tmp_path / "sessions.db"
    del_db = tmp_path / "delegation.db"
    ledger_db = tmp_path / "ledger.db"

    ledger = ReceiptLedger(sqlite_path=ledger_db)
    del_mgr = DelegationManager(ledger=ledger, sqlite_path=del_db)
    engine = SemanticTrustEngine(
        repo_root=REPO_ROOT,
        warehouse_conn=init_warehouse(":memory:"),
        ledger=ledger,
    )
    runtime = SessionRuntimeManager(
        engine=engine,
        ledger=ledger,
        sqlite_path=session_db,
        delegation_manager=del_mgr,
    )

    _, root_chain = del_mgr.issue_root_token(
        issuer_id="exec-orch",
        subject_id="planner",
        role="executive",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue", "concept.gross_margin"],
        execution_boundary="hitl_signed_action",
        max_calls=5,
        max_depth=2,
    )
    leaf_tok, leaf_chain = del_mgr.attenuate_token(
        root_chain,
        subject_id="alice-agent",
        role="finance_analyst",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=2,
        max_depth=2,
    )

    # Creating session with wrong org_id fails closed
    with pytest.raises(PermissionError, match="DELEGATION_DENIED"):
        runtime.create_session(
            user_id="alice",
            role="finance_analyst",
            org_id="org-eu",
            delegation_chain=leaf_chain,
        )

    # Valid delegated session creation
    sess = runtime.create_session(
        user_id="alice",
        role="finance_analyst",
        org_id="org-us",
        delegation_chain=leaf_chain,
    )
    assert sess.delegation_token_id == leaf_tok.token_id
    assert len(sess.delegation_chain) == 2
    assert sess.to_dict()["delegation_token_id"] == leaf_tok.token_id

    # Turn 1: valid scoped query consumes 1 call
    turn1 = runtime.execute_turn(sess.session_id, concept_id="concept.net_revenue")
    assert turn1["authority_recheck"] == "VERIFIED"
    assert turn1["decision"]["status"] == "VERIFIED"
    assert turn1["delegation_verification"]["valid"] is True
    assert turn1["delegation_verification"]["remaining_calls"] == 1

    # Out-of-scope concept blocked + receipt logged
    turn_bad_concept = runtime.execute_turn(sess.session_id, concept_id="concept.gross_margin")
    assert turn_bad_concept["authority_recheck"] == "DENIED_DELEGATION"
    assert turn_bad_concept["decision"]["status"] == "DENIED"
    assert turn_bad_concept["delegation_verification"]["violation_code"] == "CONCEPT_WIDENING_BLOCKED"

    # Role escalation on turn blocked
    turn_bad_role = runtime.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        role="executive",
    )
    assert turn_bad_role["authority_recheck"] == "DENIED_DELEGATION"
    assert turn_bad_role["delegation_verification"]["violation_code"] == "ROLE_ESCALATION_BLOCKED"

    # Org filter bypass on turn blocked
    turn_bad_org = runtime.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        role="finance_analyst",
        filters={"org_id": "org-eu"},
    )
    assert turn_bad_org["authority_recheck"] == "DENIED_DELEGATION"
    assert turn_bad_org["delegation_verification"]["violation_code"] == "ORG_SWITCH_BLOCKED"

    # Boundary escalation on turn blocked
    turn_bad_bnd = runtime.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        role="finance_analyst",
        required_boundary="hitl_signed_action",
    )
    assert turn_bad_bnd["authority_recheck"] == "DENIED_DELEGATION"
    assert turn_bad_bnd["delegation_verification"]["violation_code"] == "BOUNDARY_ESCALATION_BLOCKED"

    # Reset principal role on turn2 after reload check
    receipts = sess.planes["tamper_evident_receipts"].entries
    assert any(r["event"] == "session_turn_denied_delegation" for r in receipts)

    # Close and reload from SQLite: persisted delegation_token_id & remaining call budget (1) survive
    runtime.close()
    del_mgr.close()
    ledger.close()

    ledger2 = ReceiptLedger(sqlite_path=ledger_db)
    del_mgr2 = DelegationManager(ledger=ledger2, sqlite_path=del_db)
    engine2 = SemanticTrustEngine(
        repo_root=REPO_ROOT,
        warehouse_conn=init_warehouse(":memory:"),
        ledger=ledger2,
    )
    runtime2 = SessionRuntimeManager(
        engine=engine2,
        ledger=ledger2,
        sqlite_path=session_db,
        delegation_manager=del_mgr2,
    )

    reloaded_sess = runtime2.get_session_object(sess.session_id)
    assert reloaded_sess.delegation_token_id == leaf_tok.token_id
    assert len(reloaded_sess.delegation_chain) == 2

    # Turn 2 consumes the 2nd (final) call
    turn2 = runtime2.execute_turn(sess.session_id, concept_id="concept.net_revenue", role="finance_analyst")
    assert turn2["authority_recheck"] == "VERIFIED"
    assert turn2["delegation_verification"]["remaining_calls"] == 0

    # Turn 3 fails due to exhausted budget
    turn3 = runtime2.execute_turn(sess.session_id, concept_id="concept.net_revenue", role="finance_analyst")
    assert turn3["authority_recheck"] == "DENIED_DELEGATION"
    assert turn3["delegation_verification"]["violation_code"] == "CALL_BUDGET_EXHAUSTED"

    runtime2.close()
    del_mgr2.close()
    ledger2.close()
