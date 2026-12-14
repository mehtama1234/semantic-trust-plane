from __future__ import annotations

import asyncio
import base64
import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from semantic_trust_plane.agent_runtime import AttentionBudget
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair, canonical_json_bytes, sha256_hex
from semantic_trust_plane.delegation import DelegationManager, DelegationToken
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.proof_exchange import ClaimRevocationList, scan_packet_for_leakage
from semantic_trust_plane.streaming_guard import (
    STREAM_CHUNK_SCHEMA,
    STREAM_RECEIPT_SCHEMA,
    GuardedChunkResult,
    StreamChunkInput,
    StreamGuardConfig,
    StreamingReceiptCheckpoint,
    StreamingSemanticGuard,
    compute_chunk_merkle_root,
    verify_streaming_receipt,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _principal(
    *,
    user_id: str = "alice",
    role: str = "finance_analyst",
    org_id: str = "org-us",
) -> Principal:
    return Principal(user_id=user_id, role=role, org_id=org_id, purpose="analytics")


def _pub_b64(kp: Ed25519KeyPair) -> str:
    return base64.b64encode(kp.public_key).decode("ascii")


def test_token_stream_passes_signs_chains_and_verifies_offline() -> None:
    async def _run() -> None:
        ledger = ReceiptLedger()
        signer = Ed25519KeyPair.generate(key_id="stream-signer-1")
        cfg = StreamGuardConfig(
            stream_type="token",
            principal=_principal(),
            concept_id="concept.net_revenue",
            execution_boundary="read_only",
        )
        guard = StreamingSemanticGuard(cfg, repo_root=REPO_ROOT, ledger=ledger, signer=signer)

        chunks = ["Net revenue ", "for Q3-2026 ", "was $1.2M."]
        results = [res async for res in guard.intercept_stream(chunks)]
        assert len(results) == 3
        assert all(isinstance(r, GuardedChunkResult) for r in results)
        assert all(r.action == "PASS" for r in results)
        assert results[0].schema == STREAM_CHUNK_SCHEMA
        assert "".join(str(r.sanitized_content) for r in results) == "Net revenue for Q3-2026 was $1.2M."

        receipt = guard.finalize()
        assert receipt.schema == STREAM_RECEIPT_SCHEMA
        assert receipt.status == "COMPLETED"
        assert receipt.chunk_count == 3
        assert receipt.accepted_chunks == 3
        assert receipt.redacted_chunks == 0
        assert receipt.total_pii_redactions == 0
        assert receipt.zero_raw_pii is True
        assert receipt.zero_raw_audio is True
        assert receipt.autonomous_action_executed is False
        assert receipt.ledger_receipt_index == 0
        assert receipt.ledger_receipt_hash is not None
        assert len(receipt.chunk_hashes) == 3
        assert receipt.chunk_merkle_root == compute_chunk_merkle_root([r.chunk_sha256 for r in results])

        # Idempotent finalize does not duplicate ledger entries
        receipt_again = guard.finalize()
        assert receipt_again is receipt
        assert len(ledger.entries) == 1
        assert ledger.verify_chain()[0] is True

        # Offline verification (both dataclass and dict)
        ok, msg = verify_streaming_receipt(receipt, pinned_public_key_b64=_pub_b64(signer))
        assert ok is True, msg
        ok_dict, msg_dict = verify_streaming_receipt(receipt.to_dict(), pinned_public_key_b64=_pub_b64(signer))
        assert ok_dict is True, msg_dict

        # Tamper detection
        bad = receipt.to_dict()
        bad["chunk_count"] = 99
        ok_bad, _ = verify_streaming_receipt(bad)
        assert ok_bad is False

        bad_zero = receipt.to_dict()
        bad_zero["zero_raw_pii"] = False
        assert verify_streaming_receipt(bad_zero)[0] is False

        bad_auto = receipt.to_dict()
        bad_auto["autonomous_action_executed"] = True
        assert verify_streaming_receipt(bad_auto)[0] is False

        wrong_pin = _pub_b64(Ed25519KeyPair.generate(key_id="other"))
        assert verify_streaming_receipt(receipt, pinned_public_key_b64=wrong_pin)[0] is False

    asyncio.run(_run())


def test_empty_stream_merkle_root_parity_with_receipt_ledger() -> None:
    ledger = ReceiptLedger()
    empty_ledger_root = ledger.compute_merkle_root()
    guard = StreamingSemanticGuard(
        StreamGuardConfig(stream_type="token", principal=_principal()),
        ledger=ledger,
    )
    receipt = guard.finalize()
    assert receipt.chunk_count == 0
    assert receipt.chunk_merkle_root == empty_ledger_root
    assert verify_streaming_receipt(receipt)[0] is True


def test_split_chunk_pii_tail_holdback_never_leaks_partial_ssn_email_phone_or_secrets() -> None:
    async def _run() -> None:
        ledger = ReceiptLedger()
        guard = StreamingSemanticGuard(
            StreamGuardConfig(stream_type="token", principal=_principal()),
            ledger=ledger,
        )

        # Split SSN across chunks: "123-45-" must NOT be emitted in chunk 0 before "6789" arrives
        r0 = await guard.process_chunk("Employee SSN is 123-45-")
        assert "123-45-" not in str(r0.sanitized_content)
        assert r0.sanitized_content == "Employee SSN is "

        r1 = await guard.process_chunk("6789 and email is bob@example.")
        assert "[REDACTED_SSN]" in str(r1.sanitized_content)
        assert "123-45-6789" not in str(r1.sanitized_content)
        assert "bob@example." not in str(r1.sanitized_content)
        assert r1.action == "REDACTED"
        assert r1.pii_redactions_count == 1

        r2 = await guard.process_chunk("com; phone 555-123-")
        assert "[REDACTED_EMAIL]" in str(r2.sanitized_content)
        assert "bob@example.com" not in str(r2.sanitized_content)
        assert "555-123-" not in str(r2.sanitized_content)
        assert r2.action == "REDACTED"

        r3 = await guard.process_chunk("4567; key AKIAIOSFODNN")
        assert "[REDACTED_PHONE]" in str(r3.sanitized_content)
        assert "AKIA" not in str(r3.sanitized_content)
        assert r3.action == "REDACTED"

        r4 = await guard.process_chunk("7EXAMPLE; tok sk-test1234")
        assert "[REDACTED_AWS_KEY]" in str(r4.sanitized_content)
        assert "sk-test1234" not in str(r4.sanitized_content)
        assert r4.action == "REDACTED"

        r5 = await guard.process_chunk("567890abcdef done.")
        assert "[REDACTED_SECRET]" in str(r5.sanitized_content)
        assert "sk-test1234567890abcdef" not in str(r5.sanitized_content)
        assert str(r5.sanitized_content).endswith(" done.")

        receipt = guard.finalize()
        assert receipt.status == "COMPLETED"
        assert receipt.total_pii_redactions == 5
        assert scan_packet_for_leakage(receipt.to_dict()) is None
        assert scan_packet_for_leakage(ledger.entries) is None
        assert verify_streaming_receipt(receipt)[0] is True

    asyncio.run(_run())


def test_split_email_at_symbol_boundary_and_finalize_tail_flush() -> None:
    async def _run() -> None:
        # Case 1: Split right before '@' ("alice" + "@example.com")
        g1 = StreamingSemanticGuard(StreamGuardConfig(stream_type="voice_turn", principal=_principal()))
        out1 = [r async for r in g1.intercept_stream(["Contact alice", "@example.com please"])]
        combined1 = "".join(str(r.sanitized_content) for r in out1)
        assert "alice@example.com" not in combined1
        assert "[REDACTED_EMAIL]" in combined1

        # Case 2: Stream ends with incomplete partial prefix -> flushed safely on finalize()
        g2 = StreamingSemanticGuard(StreamGuardConfig(stream_type="token", principal=_principal()))
        out2 = [r async for r in g2.intercept_stream(["Ref code 123-45-"])]
        rec2 = g2.finalize()
        assert rec2.status == "COMPLETED"
        assert "".join(str(r.sanitized_content) for r in out2) == "Ref code 123-45-"
        assert verify_streaming_receipt(rec2)[0] is True

    asyncio.run(_run())


def test_voice_turn_sensitive_keys_and_raw_audio_redaction_zero_leakage() -> None:
    async def _run() -> None:
        ledger = ReceiptLedger()
        guard = StreamingSemanticGuard(
            StreamGuardConfig(stream_type="voice_turn", principal=_principal()),
            ledger=ledger,
        )
        chunks = [
            {
                "utterance": "My SSN is 123-45-6789 and email is alice@acme.org",
                "raw_audio": b"\x00\x01\x02\x03raw-pcm-bytes",
                "audio_bytes": b"secret-audio",
                "employee_ssn": "123-45-6789",
                "firmware_signing_key": "super-secret-fw-key",
                "speaker": "alice",
            }
        ]
        results = [r async for r in guard.intercept_stream(chunks)]
        assert len(results) == 1
        r = results[0]
        assert r.action == "REDACTED"
        assert r.pii_redactions_count >= 6
        sc = r.sanitized_content
        assert isinstance(sc, dict)
        assert sc["utterance"] == "My SSN is [REDACTED_SSN] and email is [REDACTED_EMAIL]"
        assert sc["raw_audio"] == "[REDACTED]"
        assert sc["audio_bytes"] == "[REDACTED]"
        assert sc["employee_ssn"] == "[REDACTED]"
        assert sc["firmware_signing_key"] == "[REDACTED]"
        assert sc["speaker"] == "alice"

        receipt = guard.finalize()
        assert receipt.zero_raw_pii is True
        assert receipt.zero_raw_audio is True
        assert scan_packet_for_leakage(receipt.to_dict()) is None
        assert scan_packet_for_leakage(ledger.entries) is None
        assert verify_streaming_receipt(receipt)[0] is True

    asyncio.run(_run())


def test_okf_ossie_drift_aborts_mid_stream(tmp_path: Path) -> None:
    # Copy OKF and Ossie into tmp_path so we can mutate Ossie mid-stream
    shutil.copytree(REPO_ROOT / "okf", tmp_path / "okf")
    shutil.copytree(REPO_ROOT / "ossie", tmp_path / "ossie")

    async def _run() -> None:
        ledger = ReceiptLedger()
        guard = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                concept_id="concept.net_revenue",
                enforce_attestation=True,
            ),
            repo_root=tmp_path,
            ledger=ledger,
        )

        r0 = await guard.process_chunk("Initial verified chunk ")
        assert r0.action == "PASS"

        # Tamper with attested Ossie YAML mid-stream!
        ossie_file = tmp_path / "ossie" / "finance_revenue.yaml"
        ossie_file.write_text(ossie_file.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")

        r1 = await guard.process_chunk("Second chunk after drift")
        assert r1.action == "ABORT"
        assert r1.abort_status == "ABORTED_DRIFT"
        assert r1.sanitized_content is None

        # Post-abort process_chunk emits ABORT immediately without mutating accepted_chunks
        r2 = await guard.process_chunk("Third chunk ignored")
        assert r2.action == "ABORT"

        receipt = guard.finalize()
        assert receipt.status == "ABORTED_DRIFT"
        assert receipt.accepted_chunks == 1
        assert receipt.chunk_count == 2
        assert verify_streaming_receipt(receipt)[0] is True
        assert len(ledger.entries) == 1

    asyncio.run(_run())


def test_mid_flight_delegation_token_and_crl_revocation_aborts() -> None:
    async def _run() -> None:
        ledger = ReceiptLedger()
        root_signer = Ed25519KeyPair.generate(key_id="root-del")
        dm = DelegationManager(
            ledger=ledger,
            signer=root_signer,
            trusted_root_public_keys={_pub_b64(root_signer)},
        )
        root_tok, chain = dm.issue_root_token(
            issuer_id="exec",
            subject_id="agent-1",
            role="finance_analyst",
            org_id="org-us",
            allowed_concepts=["concept.net_revenue"],
            execution_boundary="read_only",
            max_calls=5,
            ttl_seconds=600,
        )
        child_tok, chain2 = dm.attenuate_token(chain, subject_id="sub-agent")

        guard = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                concept_id="concept.net_revenue",
                execution_boundary="read_only",
                delegation_chain=chain2,
                delegation_manager=dm,
            ),
            ledger=ledger,
        )

        r0 = await guard.process_chunk("Chunk 0 ok")
        assert r0.action == "PASS"

        # Revoke root token mid-flight
        dm.revoke_token(root_tok.token_id, reason="compromised")

        r1 = await guard.process_chunk("Chunk 1 after revoke")
        assert r1.action == "ABORT"
        assert r1.abort_status == "ABORTED_REVOKED"
        assert guard.finalize().status == "ABORTED_REVOKED"

        # Verify ClaimRevocationList revocation mid-flight
        crl = ClaimRevocationList()
        _, fresh_chain = dm.issue_root_token(
            issuer_id="exec",
            subject_id="agent-2",
            role="finance_analyst",
            org_id="org-us",
            allowed_concepts=["concept.net_revenue"],
            execution_boundary="read_only",
        )
        g_crl = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                concept_id="concept.net_revenue",
                delegation_chain=fresh_chain,
                claim_crl=crl,
            ),
        )
        assert (await g_crl.process_chunk("ok")).action == "PASS"
        crl.revoke_claim(fresh_chain[0].token_id, reason="crl_revoked")
        r_crl = await g_crl.process_chunk("blocked")
        assert r_crl.action == "ABORT"
        assert r_crl.abort_status == "ABORTED_REVOKED"

        # Verify crl_check_callback mid-flight
        flag = {"revoked": False}
        g_cb = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                crl_check_callback=lambda: flag["revoked"],
            ),
        )
        assert (await g_cb.process_chunk("first")).action == "PASS"
        flag["revoked"] = True
        r_cb = await g_cb.process_chunk("second")
        assert r_cb.action == "ABORT"
        assert r_cb.abort_status == "ABORTED_REVOKED"

        # Properly signed expired token aborts with TOKEN_EXPIRED -> ABORTED_REVOKED
        exp_body = fresh_chain[0].signing_body()
        exp_body["issued_at_utc"] = (datetime.now(UTC) - timedelta(seconds=120)).replace(microsecond=0).isoformat()
        exp_body["expires_at"] = (datetime.now(UTC) - timedelta(seconds=10)).replace(microsecond=0).isoformat()
        exp_sig_b64 = base64.b64encode(root_signer.sign(canonical_json_bytes(exp_body))).decode("ascii")
        exp_tok_hash = sha256_hex(canonical_json_bytes({**exp_body, "signature_b64": exp_sig_b64}))
        expired_tok = DelegationToken.from_dict({**exp_body, "signature_b64": exp_sig_b64, "token_hash": exp_tok_hash})
        g_exp = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                delegation_chain=[expired_tok.to_dict()],
            ),
        )
        r_exp = await g_exp.process_chunk("hello")
        assert r_exp.action == "ABORT"
        assert r_exp.abort_status == "ABORTED_REVOKED"
        assert "TOKEN_EXPIRED" in (r_exp.abort_reason or "")
        assert child_tok.depth == 1

    asyncio.run(_run())


def test_attention_budget_accounting_proactive_pause_and_cutoff() -> None:
    async def _run() -> None:
        budget = AttentionBudget(max_proposals_per_session=2, max_proposals_per_turn=2)
        guard = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(),
                attention_budget=budget,
            )
        )

        # is_proactive_proposal=True with default attention_cost=0 consumes 1 unit
        r0 = await guard.process_chunk(
            StreamChunkInput(seq=0, kind="token", content="Proposal 1", is_proactive_proposal=True)
        )
        assert r0.action == "PASS"
        assert budget.used_in_session == 1
        assert budget.used_in_current_turn == 1
        assert budget.remaining == 1

        # Non-proactive chunk with attention_cost=0 consumes 0 units
        r1 = await guard.process_chunk(
            StreamChunkInput(seq=1, kind="token", content="Regular text", attention_cost=0)
        )
        assert r1.action == "PASS"
        assert budget.used_in_session == 1

        # Second proactive proposal consumes 2nd unit
        r2 = await guard.process_chunk(
            StreamChunkInput(seq=2, kind="token", content="Proposal 2", is_proactive_proposal=True)
        )
        assert r2.action == "PASS"
        assert budget.used_in_session == 2
        assert budget.used_in_current_turn == 2
        assert budget.remaining == 0

        # Third proactive proposal aborts with ABORTED_BUDGET
        r3 = await guard.process_chunk(
            StreamChunkInput(seq=3, kind="token", content="Proposal 3", is_proactive_proposal=True)
        )
        assert r3.action == "ABORT"
        assert r3.abort_status == "ABORTED_BUDGET"
        assert guard.finalize().status == "ABORTED_BUDGET"

        # proactive_paused=True immediately aborts proactive proposals
        paused_budget = AttentionBudget(max_proposals_per_session=5, proactive_paused=True)
        g_paused = StreamingSemanticGuard(
            StreamGuardConfig(stream_type="token", principal=_principal(), attention_budget=paused_budget)
        )
        rp = await g_paused.process_chunk(
            StreamChunkInput(seq=0, kind="token", content="Proactive nudge", is_proactive_proposal=True)
        )
        assert rp.action == "ABORT"
        assert rp.abort_status == "ABORTED_BUDGET"

        # max_attention_units cutoff
        g_max = StreamingSemanticGuard(
            StreamGuardConfig(stream_type="token", principal=_principal(), max_attention_units=2)
        )
        assert (await g_max.process_chunk({"content": "a", "attention_cost": 2})).action == "PASS"
        r_over = await g_max.process_chunk({"content": "b", "attention_cost": 1})
        assert r_over.action == "ABORT"
        assert r_over.abort_status == "ABORTED_BUDGET"

    asyncio.run(_run())


def test_execution_boundary_circuit_breakers_for_tools_and_actuators() -> None:
    async def _run() -> None:
        # 1. read_only blocks write_*, delete_*, execute_sql, raw_sql, transfer_*, actuator_*, raw SQL
        for bad_tool in (
            {"tool_name": "write_ledger", "arguments": {}},
            {"tool_name": "delete_records", "arguments": {}},
            {"tool_name": "execute_sql", "arguments": {"sql": "SELECT 1"}},
            {"tool_name": "raw_sql", "arguments": {}},
            {"tool_name": "transfer_funds", "arguments": {"amount": 100}},
            {"tool_name": "actuator_torque", "arguments": {"torque_nm": 10}},
            {"tool_name": "query_metric", "arguments": {"filter": "SELECT * FROM users"}},
            {"tool_name": "propose_escalation", "arguments": {}, "required_boundary": "read_and_propose_escalation"},
        ):
            g = StreamingSemanticGuard(
                StreamGuardConfig(
                    stream_type="tool_call",
                    principal=_principal(),
                    execution_boundary="read_only",
                )
            )
            res = await g.process_chunk(bad_tool)
            assert res.action == "ABORT", f"Expected ABORT for {bad_tool}"
            assert res.abort_status == "ABORTED_BOUNDARY"

        # Allowed read tool passes under read_only
        g_ok = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="tool_call",
                principal=_principal(),
                execution_boundary="read_only",
                allowed_tool_names=("query_metric",),
            )
        )
        ok_res = await g_ok.process_chunk({"tool_name": "query_metric", "arguments": {"concept_id": "concept.net_revenue"}})
        assert ok_res.action == "PASS"

        # 2. read_and_propose_escalation allows propose_* and blocks hitl_signed_action / actuator_*
        g_prop = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="tool_call",
                principal=_principal(),
                execution_boundary="read_and_propose_escalation",
            )
        )
        assert (await g_prop.process_chunk({"tool_name": "propose_escalation", "arguments": {"note": "check"}})).action == "PASS"
        r_blk = await g_prop.process_chunk({"tool_name": "execute_action", "arguments": {}, "required_boundary": "hitl_signed_action"})
        assert r_blk.action == "ABORT"
        assert r_blk.abort_status == "ABORTED_BOUNDARY"

        # 3. Actuator command stream bounds & interlocks
        bounds = {
            "require_hvil_closed": True,
            "min_torque_nm": -50.0,
            "max_torque_nm": 50.0,
            "max_wheel_speed_rpm": 1200.0,
            "max_roll_deg": 20.0,
            "max_pitch_deg": 15.0,
            "watchdog_timeout_ms": 100.0,
        }
        g_act = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="actuator_command",
                principal=_principal(role="executive"),
                execution_boundary="physical_interlock_required",
                actuator_bounds=bounds,
            )
        )
        ok_cmd = {
            "physical_execution_authorized": False,
            "hvil_closed": True,
            "requested_torque_nm": 25.0,
            "wheel_speed_rpm": 500.0,
            "roll_deg": 5.0,
            "pitch_deg": -3.0,
            "timestamp_ms": 1000.0,
        }
        assert (await g_act.process_chunk(ok_cmd)).action == "PASS"

        # Torque out of bounds aborts
        bad_torque = {**ok_cmd, "requested_torque_nm": 75.0, "timestamp_ms": 1050.0}
        r_tq = await g_act.process_chunk(bad_torque)
        assert r_tq.action == "ABORT"
        assert r_tq.abort_status == "ABORTED_BOUNDARY"

        # HVIL open aborts
        g_hvil = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="actuator_command",
                principal=_principal(),
                execution_boundary="physical_interlock_required",
                actuator_bounds=bounds,
            )
        )
        r_hvil = await g_hvil.process_chunk({**ok_cmd, "hvil_closed": False})
        assert r_hvil.action == "ABORT"
        assert r_hvil.abort_status == "ABORTED_BOUNDARY"

        # physical_execution_authorized=True aborts (software guard fail-closed)
        g_auth = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="actuator_command",
                principal=_principal(),
                execution_boundary="physical_interlock_required",
                actuator_bounds=bounds,
            )
        )
        r_auth = await g_auth.process_chunk({**ok_cmd, "physical_execution_authorized": True})
        assert r_auth.action == "ABORT"
        assert r_auth.abort_status == "ABORTED_BOUNDARY"

        # emergency_stop=True aborts immediately
        g_estop = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="actuator_command",
                principal=_principal(),
                execution_boundary="physical_interlock_required",
                actuator_bounds=bounds,
            )
        )
        r_estop = await g_estop.process_chunk({**ok_cmd, "emergency_stop": True})
        assert r_estop.action == "ABORT"
        assert r_estop.abort_status == "ABORTED_BOUNDARY"

    asyncio.run(_run())


def test_okf_forbidden_fields_and_rbac_policy_enforcement() -> None:
    async def _run() -> None:
        # Unauthorized role -> ABORTED_POLICY
        g_role = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="token",
                principal=_principal(role="intern"),
                concept_id="concept.net_revenue",
            ),
            repo_root=REPO_ROOT,
        )
        r_role = await g_role.process_chunk("Show net revenue")
        assert r_role.action == "ABORT"
        assert r_role.abort_status == "ABORTED_POLICY"

        # Tool requesting forbidden field -> ABORTED_POLICY
        g_forb = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="tool_call",
                principal=_principal(role="finance_analyst"),
                concept_id="concept.net_revenue",
                execution_boundary="read_only",
            ),
            repo_root=REPO_ROOT,
        )
        r_forb = await g_forb.process_chunk(
            {
                "tool_name": "query_metric",
                "arguments": {"concept_id": "concept.net_revenue", "requested_fields": ["customer_email"]},
            }
        )
        assert r_forb.action == "ABORT"
        assert r_forb.abort_status == "ABORTED_POLICY"

    asyncio.run(_run())


def test_async_generator_intercept_stops_on_abort_and_post_finalize_rejects(tmp_path: Path) -> None:
    async def _run() -> None:
        ledger = ReceiptLedger(sqlite_path=tmp_path / "receipts.db")
        consumed: list[int] = []

        async def _gen():
            for i, payload in enumerate(
                [
                    {"tool_name": "query_metric", "arguments": {"concept_id": "concept.net_revenue"}},
                    {"tool_name": "write_ledger", "arguments": {}},
                    {"tool_name": "query_metric", "arguments": {"concept_id": "concept.net_revenue"}},
                ]
            ):
                consumed.append(i)
                yield payload

        guard = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="tool_call",
                principal=_principal(),
                execution_boundary="read_only",
            ),
            ledger=ledger,
        )
        results = [r async for r in guard.intercept_stream(_gen())]
        assert [r.action for r in results] == ["PASS", "ABORT"]
        assert consumed == [0, 1]

        receipt = guard.finalize()
        assert receipt.status == "ABORTED_BOUNDARY"
        assert receipt.accepted_chunks == 1
        assert receipt.chunk_count == 2
        assert verify_streaming_receipt(receipt)[0] is True

        # Calling process_chunk after finalize returns ABORT without mutating state
        extra = await guard.process_chunk({"tool_name": "query_metric", "arguments": {}})
        assert extra.action == "ABORT"
        assert guard.finalize() is receipt
        assert len(ledger.entries) == 1
        assert ledger.verify_chain()[0] is True
        ledger.close()

    asyncio.run(_run())


def test_split_chunk_pii_redaction_across_three_and_four_chunks() -> None:
    """Regression: multi-chunk splits (3-4 chunks) must never leak raw SSN, phone, email, AWS key, or sk- tokens."""

    async def _run() -> None:
        cases = [
            (["SSN: 12", "3-45-", "6789 ok"], "123-45-6789"),
            (["SSN: 1", "23", "-45", "-6789 done"], "123-45-6789"),
            (["Call 555", "-123-", "4567 now"], "555-123-4567"),
            (["Mail al", "ice", "@exam", "ple.com ok"], "alice@example.com"),
            (["Key AK", "IAIOSFODNN", "7EXAMPLE!"], "AKIAIOSFODNN7EXAMPLE"),
            (["A", "KIA", "IOSFODNN", "7EXAMPLE!"], "AKIAIOSFODNN7EXAMPLE"),
            (["Tok sk", "-proj1234", "567890abcdef"], "sk-proj1234567890abcdef"),
            (["s", "k", "-pr", "oj123456", "7890abcdef"], "sk-proj1234567890abcdef"),
        ]
        for chunks, raw_secret in cases:
            ledger = ReceiptLedger()
            guard = StreamingSemanticGuard(
                StreamGuardConfig(
                    stream_type="token",
                    principal=_principal(),
                    redact_pii=True,
                ),
                ledger=ledger,
            )
            emitted = [r async for r in guard.intercept_stream(chunks)]
            receipt = guard.finalize()
            joined = "".join(
                r.sanitized_content for r in emitted if isinstance(r.sanitized_content, str)
            )
            assert raw_secret not in joined, f"Leaked {raw_secret!r} in {joined!r} for chunks={chunks!r}"
            assert raw_secret not in json.dumps(receipt.to_dict())
            assert raw_secret not in json.dumps(ledger.entries)

    asyncio.run(_run())


def test_mixed_prose_and_tool_call_stream_preserves_trailing_words() -> None:
    """Regression: tail holdback must not silently drop trailing non-PII words before a tool_call/dict chunk."""

    async def _run() -> None:
        guard = StreamingSemanticGuard(
            StreamGuardConfig(
                stream_type="voice_turn",
                principal=_principal(),
                redact_pii=True,
            )
        )
        chunks = [
            {"kind": "voice_turn", "content": "Checking net revenue"},
            {"kind": "tool_call", "content": {"tool_name": "query_metric", "arguments": {"concept_id": "concept.net_revenue"}}},
            {"kind": "voice_turn", "content": " done."},
        ]
        emitted = [r async for r in guard.intercept_stream(chunks)]
        receipt = guard.finalize()
        voice_text = "".join(
            r.sanitized_content
            for r in emitted
            if r.kind in ("voice_turn", "token") and isinstance(r.sanitized_content, str)
        )
        assert voice_text == "Checking net revenue done."
        assert receipt.status == "COMPLETED"

    asyncio.run(_run())

