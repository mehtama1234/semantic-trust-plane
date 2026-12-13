"""Black-box acceptance tests for Phase 4 M1 (`semantic_trust_plane.agent_runtime`)."""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import pytest

from semantic_trust_plane.agent_runtime import (
    AttentionBudget,
    GovernedAgentSession,
    SessionRuntimeManager,
    redact_sensitive_payload,
    verify_session_receipt_bundle,
)
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.models import Principal
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]
W3C_TRACEPARENT_RE = re.compile(
    r"^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$"
)


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _build_manager(
    tmp_path: Path,
    *,
    sqlite_path: Path | None = None,
    authority_resolver: Any = None,
) -> tuple[SemanticTrustEngine, SessionRuntimeManager]:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    signer = Ed25519KeyPair.generate(key_id="session-test-key")
    kwargs: dict[str, Any] = {
        "engine": engine,
        "ledger": engine.ledger,
        "signer": signer,
    }
    if sqlite_path is not None:
        kwargs["sqlite_path"] = sqlite_path
    if authority_resolver is not None:
        kwargs["authority_resolver"] = authority_resolver
    mgr = SessionRuntimeManager(**kwargs)
    return engine, mgr


def _open_session(
    mgr: SessionRuntimeManager,
    *,
    principal: Principal | None = None,
    attention_budget_max: int = 5,
    max_proposals_per_turn: int = 2,
    traceparent: str | None = None,
    preferences: dict[str, Any] | None = None,
) -> Any:
    p = principal or Principal(
        user_id="alice",
        role="finance_analyst",
        org_id="org-us",
        purpose="analytics",
        allow_cross_org=False,
    )
    fn = getattr(mgr, "create_session", None) or getattr(mgr, "start_session", None)
    assert fn is not None, "SessionRuntimeManager must expose create_session or start_session"
    kwargs: dict[str, Any] = {
        "principal": p,
        "attention_budget_max": attention_budget_max,
        "max_proposals_per_turn": max_proposals_per_turn,
    }
    if traceparent is not None:
        kwargs["traceparent"] = traceparent
    if preferences is not None:
        kwargs["preferences"] = preferences
    try:
        return fn(**kwargs)
    except TypeError:
        return fn(
            user_id=p.user_id,
            role=p.role,
            org_id=p.org_id,
            allow_cross_org=p.allow_cross_org,
            purpose=p.purpose,
            attention_budget_max=attention_budget_max,
            max_proposals_per_turn=max_proposals_per_turn,
            **({"traceparent": traceparent} if traceparent is not None else {}),
            **({"preferences": preferences} if preferences is not None else {}),
        )


def test_per_turn_authority_recheck_and_mid_session_revocation(tmp_path: Path) -> None:
    _, mgr = _build_manager(tmp_path)
    session = _open_session(
        mgr,
        principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
    )
    assert isinstance(session, GovernedAgentSession) or _field(session, "session_id")
    sid = _field(session, "session_id")

    # Turn 1 succeeds with valid authority and populates authoritative_business_records
    turn1 = mgr.execute_turn(
        session_id=sid,
        concept_id="concept.net_revenue",
        group_by=["customer_segment"],
        filters={"fiscal_quarter": "Q3-2026"},
    )
    d1 = _field(turn1, "decision")
    assert _field(d1, "status") == "VERIFIED"
    assert len(_field(d1, "rows") or []) >= 1

    # Snapshot before revocation is readable
    auth_plane_before = mgr.read_plane(sid, "authoritative_business_records")
    assert _field(auth_plane_before, "rows_redacted", False) is False

    # Turn 2 with downgraded role on same session -> immediately DENIED (no inheritance)
    turn2 = mgr.execute_turn(
        session_id=sid,
        concept_id="concept.net_revenue",
        role="support_agent",
    )
    d2 = _field(turn2, "decision")
    assert _field(d2, "status") == "DENIED"

    # Revoke session mid-session -> subsequent turn immediately DENIED_REVOKED and rows redacted
    mgr.revoke(sid, reason="role_suspended_mid_session")
    turn3 = mgr.execute_turn(
        session_id=sid,
        concept_id="concept.net_revenue",
        group_by=["customer_segment"],
    )
    assert "DENIED" in str(_field(turn3, "authority_recheck"))
    d3 = _field(turn3, "decision")
    assert _field(d3, "status") == "DENIED"
    assert (_field(d3, "rows") or []) == []

    auth_plane_after = mgr.read_plane(sid, "authoritative_business_records")
    assert _field(auth_plane_after, "rows_redacted") is True
    entries = _field(auth_plane_after, "entries")
    if entries is not None:
        assert entries == []


def test_global_role_org_revocation_and_authority_resolver(tmp_path: Path) -> None:
    live_state = {"revoked": False}

    def _resolver(session_id: str, principal: Principal) -> Principal | None:
        if live_state["revoked"]:
            return None
        return principal

    _, mgr = _build_manager(tmp_path, authority_resolver=_resolver)
    s1 = _open_session(mgr, principal=Principal(user_id="bob", role="finance_analyst", org_id="org-us"))
    s2 = _open_session(mgr, principal=Principal(user_id="carol", role="executive", org_id="org-eu"))
    sid1 = _field(s1, "session_id")
    sid2 = _field(s2, "session_id")

    assert _field(_field(mgr.execute_turn(session_id=sid1, concept_id="concept.net_revenue"), "decision"), "status") == "VERIFIED"
    live_state["revoked"] = True
    assert _field(_field(mgr.execute_turn(session_id=sid1, concept_id="concept.net_revenue"), "decision"), "status") == "DENIED"

    live_state["revoked"] = False
    mgr.revoke_global(org_id="org-eu", reason="org_locked")
    t_carol = mgr.execute_turn(session_id=sid2, concept_id="concept.net_revenue")
    assert _field(_field(t_carol, "decision"), "status") == "DENIED"


def test_four_plane_isolation_and_zero_raw_pii_audio(tmp_path: Path) -> None:
    _, mgr = _build_manager(tmp_path)
    session = _open_session(mgr)
    sid = _field(session, "session_id")

    # 1. personal_preferences is writable & deletable, authority_effect == NONE
    pref = mgr.write_plane(sid, "personal_preferences", {"theme": "dark", "locale": "en-US"})
    assert _field(pref, "authority_effect", "NONE") == "NONE"
    cleared_pref = mgr.clear_plane(sid, "personal_preferences")
    assert _field(cleared_pref, "item_count", 0) == 0

    # 2. team_work_state is writable & deletable, but scrubs raw PII & audio
    mgr.write_plane(
        sid,
        "team_work_state",
        {
            "open_questions": ["Contact alice@example.com or 415-555-0199 SSN 123-45-6789"],
            "raw_audio": b"SECRET_PCM_BYTES",
            "audio_transcript": "raw spoken transcript",
            "customer_email": "alice@example.com",
            "employee_ssn": "123-45-6789",
        },
    )
    team_plane = mgr.read_plane(sid, "team_work_state")
    serialized_team = str(team_plane)
    assert "alice@example.com" not in serialized_team
    assert "123-45-6789" not in serialized_team
    assert "SECRET_PCM_BYTES" not in serialized_team
    assert "raw spoken transcript" not in serialized_team
    mgr.clear_plane(sid, "team_work_state")

    # 3. authoritative_business_records is read-only & non-deletable via plane controls
    with pytest.raises(PermissionError, match="READ_ONLY_PLANE"):
        mgr.write_plane(sid, "authoritative_business_records", {"rows": [{"net_revenue": 999}]})
    with pytest.raises(PermissionError, match="READ_ONLY_PLANE"):
        mgr.clear_plane(sid, "authoritative_business_records")

    # 4. tamper_evident_receipts is append-only & immutable
    with pytest.raises(PermissionError):
        mgr.write_plane(sid, "tamper_evident_receipts", {"fake": True})
    with pytest.raises(PermissionError, match="IMMUTABLE_PLANE"):
        mgr.clear_plane(sid, "tamper_evident_receipts")

    # Redaction helper scrubs PII/audio recursively
    redacted = redact_sensitive_payload(
        {
            "nested": {
                "customer_email": "ceo@corp.com",
                "tax_id": "99-9999999",
                "bank_account": "000111222333",
                "raw_audio": "pcm",
                "utterance": "Call me at 555-234-5678 or test@corp.com",
            }
        }
    )
    redacted_str = str(redacted)
    assert "ceo@corp.com" not in redacted_str
    assert "99-9999999" not in redacted_str
    assert "000111222333" not in redacted_str
    assert "test@corp.com" not in redacted_str
    assert "555-234-5678" not in redacted_str


def test_proactive_dedupe_attention_budget_defer_resurface_and_controls(tmp_path: Path) -> None:
    _, mgr = _build_manager(tmp_path)
    session = _open_session(mgr, attention_budget_max=5, max_proposals_per_turn=1)
    sid = _field(session, "session_id")

    # Turn 1 surfaces proposal P1
    p1_res = mgr.propose_proactive(
        sid,
        concept_id="concept.net_revenue",
        origin="ENABLED_SIGNAL",
        signal_key="rev_spike",
        what_changed="Enterprise Q3 net revenue variance detected",
        source_ref="ossie/finance_revenue.yaml",
        facts=["Enterprise Q3 net revenue = $2.5M"],
        inferences=["Pipeline expansion may explain variance"],
        next_safe_step="Review segment breakdown",
    )
    assert _field(p1_res, "surfaced") is True
    p1 = _field(p1_res, "proposal")
    pid1 = _field(p1, "proposal_id")
    assert _field(p1, "authority_effect") == "NONE"
    assert _field(p1, "external_writes") == 0
    assert _field(p1, "status") == "PROPOSED"

    # Identical signal deduplicates with zero budget consumed
    dup = mgr.propose_proactive(
        sid,
        concept_id="concept.net_revenue",
        origin="ENABLED_SIGNAL",
        signal_key="rev_spike",
        what_changed="Enterprise Q3 net revenue variance detected",
        source_ref="ossie/finance_revenue.yaml",
        facts=["Enterprise Q3 net revenue = $2.5M"],
        inferences=["Pipeline expansion may explain variance"],
        next_safe_step="Review segment breakdown",
    )
    assert _field(dup, "surfaced") is False
    assert _field(dup, "deduplicated") is True
    assert _field(dup, "existing_proposal_id") == pid1

    # Second distinct signal in same turn hits max_proposals_per_turn=1
    blocked_turn = mgr.propose_proactive(
        sid,
        concept_id="concept.gross_margin",
        origin="ENABLED_SIGNAL",
        signal_key="gm_drop",
        what_changed="Gross margin shifted",
        source_ref="ossie/finance_revenue.yaml",
        facts=["GM = 64%"],
        inferences=[],
        next_safe_step="Inspect COGS",
    )
    assert _field(blocked_turn, "surfaced") is False
    assert _field(blocked_turn, "reason") == "ATTENTION_BUDGET_EXHAUSTED"

    # Correct requires non-empty note
    with pytest.raises(ValueError):
        mgr.control_proposal(sid, pid1, "correct", actor_id="alice", note="   ")
    corrected = mgr.control_proposal(
        sid, pid1, "correct", actor_id="alice", note="Exclude one-time rebate"
    )
    assert _field(_field(corrected, "proposal"), "status") == "CORRECTED"
    assert _field(_field(corrected, "proposal"), "correction_note") == "Exclude one-time rebate"
    # Terminal status cannot transition again
    with pytest.raises(ValueError):
        mgr.control_proposal(sid, pid1, "dismiss", actor_id="alice")

    # Turn 2 resets used_in_current_turn -> propose P2 and defer for 2 turns
    mgr.execute_turn(session_id=sid, concept_id="concept.net_revenue")
    p2_res = mgr.propose_proactive(
        sid,
        concept_id="concept.gross_margin",
        origin="ENABLED_SIGNAL",
        signal_key="gm_drop",
        what_changed="Gross margin shifted",
        source_ref="ossie/finance_revenue.yaml",
        facts=["GM = 64%"],
        inferences=[],
        next_safe_step="Inspect COGS",
    )
    assert _field(p2_res, "surfaced") is True
    pid2 = _field(_field(p2_res, "proposal"), "proposal_id")
    deferred = mgr.control_proposal(sid, pid2, "defer", actor_id="alice", defer_turns=2)
    assert _field(_field(deferred, "proposal"), "status") == "DEFERRED"

    # Turn 3 (still deferred until turn 1+2=3? Check: turn was 1 when deferred or 1 turn later -> remains suppressed before target)
    mgr.execute_turn(session_id=sid, concept_id="concept.net_revenue")
    still_def = mgr.propose_proactive(
        sid,
        concept_id="concept.gross_margin",
        origin="ENABLED_SIGNAL",
        signal_key="gm_drop",
        what_changed="Gross margin shifted",
        source_ref="ossie/finance_revenue.yaml",
        facts=["GM = 64%"],
        inferences=[],
        next_safe_step="Inspect COGS",
    )
    assert _field(still_def, "surfaced") is False
    assert _field(still_def, "deduplicated") is True

    # Turn 4 -> deferred_until_turn elapsed -> resurfaces in-place on pid2
    mgr.execute_turn(session_id=sid, concept_id="concept.net_revenue")
    resurfaced = mgr.propose_proactive(
        sid,
        concept_id="concept.gross_margin",
        origin="ENABLED_SIGNAL",
        signal_key="gm_drop",
        what_changed="Gross margin shifted",
        source_ref="ossie/finance_revenue.yaml",
        facts=["GM = 64%"],
        inferences=[],
        next_safe_step="Inspect COGS",
    )
    assert _field(resurfaced, "surfaced") is True
    assert _field(_field(resurfaced, "proposal"), "proposal_id") == pid2

    # Dismiss prevents resurfacing
    mgr.control_proposal(sid, pid2, "dismiss", actor_id="alice")
    mgr.execute_turn(session_id=sid, concept_id="concept.net_revenue")
    after_dismiss = mgr.propose_proactive(
        sid,
        concept_id="concept.gross_margin",
        origin="ENABLED_SIGNAL",
        signal_key="gm_drop",
        what_changed="Gross margin shifted",
        source_ref="ossie/finance_revenue.yaml",
        facts=["GM = 64%"],
        inferences=[],
        next_safe_step="Inspect COGS",
    )
    assert _field(after_dismiss, "surfaced") is False

    # Stop at session scope sets proactive_paused=True
    p3_res = mgr.propose_proactive(
        sid,
        concept_id="concept.inventory_at_risk",
        origin="DISCUSSION_IDEA",
        signal_key="inv_alert",
        what_changed="Inventory risk",
        source_ref="ossie/supply_chain_inventory.yaml",
        facts=["DFW-01 = $54k"],
        inferences=[],
        next_safe_step="Check warehouse",
    )
    assert _field(p3_res, "surfaced") is True
    pid3 = _field(_field(p3_res, "proposal"), "proposal_id")
    stopped = mgr.control_proposal(sid, pid3, "stop", actor_id="alice", scope="session")
    budget_after = _field(stopped, "attention_budget")
    assert _field(budget_after, "proactive_paused") is True

    blocked_paused = mgr.propose_proactive(
        sid,
        concept_id="concept.net_revenue",
        origin="ENABLED_SIGNAL",
        signal_key="new_sig",
        what_changed="New signal",
        source_ref="ossie/finance_revenue.yaml",
        facts=[],
        inferences=[],
        next_safe_step="None",
    )
    assert _field(blocked_paused, "surfaced") is False
    assert _field(blocked_paused, "reason") == "STOPPED_BY_USER"

    assert isinstance(AttentionBudget(), AttentionBudget)


def test_w3c_traceparent_ed25519_merkle_bundle_and_sqlite_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "sessions.sqlite"
    _, mgr1 = _build_manager(tmp_path, sqlite_path=db_path)

    # All-zero trace_id must be rejected & normalized to valid non-zero W3C traceparent
    bad_tp = "00-00000000000000000000000000000000-0000000000000000-01"
    session = _open_session(mgr1, traceparent=bad_tp)
    sid = _field(session, "session_id")
    tp = _field(session, "traceparent")
    assert W3C_TRACEPARENT_RE.match(tp)
    assert tp != bad_tp

    mgr1.execute_turn(
        session_id=sid,
        question="What was Q3 Net Revenue by customer segment? customer_email alice@corp.com",
    )
    bundle = mgr1.export_session_receipts(sid)
    ok, msg = verify_session_receipt_bundle(bundle)
    assert ok is True, msg
    assert bundle["transcript_summary"]["zero_raw_pii"] is True
    assert bundle["transcript_summary"]["zero_raw_audio"] is True
    assert "alice@corp.com" not in str(bundle)

    # Tampering invalidates offline bundle verification
    tampered = copy.deepcopy(bundle)
    tampered["merkle_root"] = "0" * 64
    t_ok, _ = verify_session_receipt_bundle(tampered)
    assert t_ok is False

    # Re-instantiate SessionRuntimeManager against same SQLite DB -> durable resume
    _, mgr2 = _build_manager(tmp_path, sqlite_path=db_path)
    bundle2 = mgr2.export_session_receipts(sid)
    ok2, msg2 = verify_session_receipt_bundle(bundle2)
    assert ok2 is True, msg2
    assert bundle2["merkle_root"] == bundle["merkle_root"]
    assert bundle2["transcript_summary"]["turn_count"] >= 1
