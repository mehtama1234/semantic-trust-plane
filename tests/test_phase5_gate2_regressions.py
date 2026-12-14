from __future__ import annotations

import base64
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from semantic_trust_plane.agent_runtime import SessionRuntimeManager
from semantic_trust_plane.api import create_app
from semantic_trust_plane.crypto_provenance import (
    Ed25519KeyPair,
    _dsse_pae,
    canonical_json_bytes,
    sha256_hex,
)
from semantic_trust_plane.delegation import DELEGATION_TOKEN_SCHEMA, DelegationManager
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.proof_exchange import (
    EXCHANGE_PACKET_SCHEMA,
    EXCHANGE_PREDICATE_TYPE,
    ClaimIssuer,
    ClaimVerifier,
    MerkleInclusionProof,
    MerkleProofStep,
    _b64_encode,
    build_ledger_merkle_proof,
    verify_ledger_merkle_proof,
)


def _identity_forged_key_and_sig() -> tuple[bytes, bytes]:
    # Compressed Ed25519 identity point (0, 1): y=1, sign=0, with scalar s=0.
    id_point = b"\x01" + (b"\x00" * 31)
    id_sig = id_point + (b"\x00" * 32)
    return id_point, id_sig


def test_merkle_proof_rejects_leaf_index_position_parity_mismatch() -> None:
    ledger = ReceiptLedger()
    ledger.append({"event": "e0"})
    ledger.append({"event": "e1"})
    ledger.append({"event": "e2"})

    valid_proof = build_ledger_merkle_proof(ledger.entries, 0)
    assert verify_ledger_merkle_proof(valid_proof) is True

    # Leaf 1's hash placed at leaf_index=0 with a "left" step arithmetically reaches root,
    # but violates leaf_index bit-parity (even index 0 must have a "right" sibling at level 0).
    h0 = str(ledger.entries[0]["entry_hash"])
    h1 = str(ledger.entries[1]["entry_hash"])
    swapped_root = hashlib.sha256((h0 + h1).encode("utf-8")).hexdigest()
    forged_2leaf = MerkleInclusionProof(
        leaf_hash=h1,
        leaf_index=0,
        tree_size=2,
        merkle_root=swapped_root,
        siblings=(MerkleProofStep(position="left", hash=h0),),
    )
    assert verify_ledger_merkle_proof(forged_2leaf) is False

    # Similarly, odd index 1 must have a "left" sibling at level 0, never "right".
    forged_odd = MerkleInclusionProof(
        leaf_hash=h0,
        leaf_index=1,
        tree_size=2,
        merkle_root=swapped_root,
        siblings=(MerkleProofStep(position="right", hash=h1),),
    )
    assert verify_ledger_merkle_proof(forged_odd) is False


def test_ed25519_rejects_identity_point_forgery_across_delegation_and_exchange() -> None:
    id_pub, id_sig = _identity_forged_key_and_sig()
    id_pub_b64 = _b64_encode(id_pub)
    id_sig_b64 = _b64_encode(id_sig)

    assert Ed25519KeyPair.verify(id_pub, b"arbitrary-message", id_sig) is False

    # DelegationManager must reject a DelegationToken signed with (I, I, 0).
    dm = DelegationManager()
    _, chain = dm.issue_root_token(
        issuer_id="orch",
        subject_id="agent",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
    )
    body = chain[0].signing_body()
    body["delegator_public_key_b64"] = id_pub_b64
    forged_tok = {
        **body,
        "signature_b64": id_sig_b64,
        "token_hash": sha256_hex(canonical_json_bytes({**body, "signature_b64": id_sig_b64})),
    }
    res_del = dm.verify_chain([forged_tok])
    assert res_del.valid is False
    assert res_del.violation_code == "INVALID_SIGNATURE"

    # ClaimVerifier must reject a VerifiableClaimPacket DSSE signature using (I, I, 0).
    issuer = ClaimIssuer()
    verifier = ClaimVerifier(receiver_org_id="org-eu")
    pkt = issuer.issue_claim(
        principal=Principal(user_id="carol", role="executive", org_id="org-us"),
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
        assertions=[{"metric": "net_revenue", "op": ">=", "threshold": 1000}],
    ).to_dict()
    pkt["issuer_public_key_b64"] = id_pub_b64
    pkt_body = {
        k: pkt[k]
        for k in (
            "schema",
            "claim_id",
            "issuer_org_id",
            "audience_org_id",
            "concept_id",
            "okf_sha256",
            "ossie_sha256",
            "epistemic_class",
            "claimed_epistemic_class",
            "disclosure_mode",
            "disclosed_aggregates",
            "assertions",
            "merkle_proof",
            "issued_at_utc",
            "expires_at_utc",
            "ttl_seconds",
            "nonce",
            "traceparent",
            "issuer_key_id",
            "issuer_public_key_b64",
            "zero_raw_tenant_rows",
            "zero_pii",
        )
    }
    pkt["packet_sha256"] = sha256_hex(canonical_json_bytes(pkt_body))
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f"okf-exchange:{pkt['claim_id']}", "digest": {"sha256": pkt["packet_sha256"]}}],
        "predicateType": EXCHANGE_PREDICATE_TYPE,
        "predicate": pkt_body,
    }
    payload_bytes = canonical_json_bytes(stmt)
    dsse = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": _b64_encode(payload_bytes),
        "signatures": [{"keyid": pkt["issuer_key_id"], "sig": id_sig_b64, "public_key_b64": id_pub_b64}],
    }
    pkt["cosign"]["dsse_envelope"] = dsse
    pkt["cosign"]["rekor_entry"] = issuer.cosign_attestor.rekor_log.append_dsse(dsse)
    assert pkt["schema"] == EXCHANGE_PACKET_SCHEMA

    res_ex = verifier.verify_claim(pkt, pinned_issuer_public_key_b64=id_pub_b64)
    assert res_ex.valid is False
    assert res_ex.status == "TAMPERED"


def test_claim_issuer_rejects_non_finite_floats_and_base64_payload_pii() -> None:
    issuer = ClaimIssuer()
    p_exec = Principal(user_id="carol", role="executive", org_id="org-us")

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises((ValueError, PermissionError)):
            issuer.issue_claim(
                principal=p_exec,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                disclosed_aggregates={"custom_metric": bad_float},
                assertions=[{"metric": "custom_metric", "op": "!=", "threshold": 1}],
            )
        with pytest.raises((ValueError, PermissionError)):
            issuer.issue_claim(
                principal=p_exec,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                extra_metrics={"custom_metric": bad_float},
                assertions=[{"metric": "custom_metric", "op": "!=", "threshold": 1}],
            )

    b64_json_pii = base64.b64encode(json.dumps({"email": "alice@example.com"}).encode("utf-8")).decode("ascii")
    b64_raw_pii = base64.b64encode(b"alice@example.com ssn 123-45-6789").decode("ascii")

    for smuggled in (b64_json_pii, b64_raw_pii):
        with pytest.raises(PermissionError, match="LEAKAGE_BLOCKED"):
            issuer.issue_claim(
                principal=p_exec,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                disclosed_aggregates={"payload": smuggled},
            )
        with pytest.raises(PermissionError, match="LEAKAGE_BLOCKED"):
            issuer.issue_claim(
                principal=p_exec,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                extra_metrics={"payload": smuggled},
            )


def test_session_execute_turn_rejects_unrelated_per_turn_delegation_chain() -> None:
    dm = DelegationManager()
    mgr = SessionRuntimeManager(delegation_manager=dm)
    principal = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    _, bound_chain = dm.issue_root_token(
        issuer_id="orch",
        subject_id="session-agent",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="read_only",
        max_calls=5,
        max_depth=2,
    )
    _, unrelated_chain = dm.issue_root_token(
        issuer_id="orch",
        subject_id="other-agent",
        role="finance_analyst",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue", "concept.gross_margin"],
        execution_boundary="read_only",
        max_calls=5,
        max_depth=2,
    )

    sess = mgr.create_session(principal=principal, delegation_chain=bound_chain)

    # Replacing the session-bound delegation_chain with an unrelated chain must fail closed.
    bad_turn = mgr.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        delegation_chain=unrelated_chain,
    )
    assert bad_turn["authority_recheck"] == "DENIED_DELEGATION"
    assert bad_turn["decision"]["status"] == "DENIED"
    assert bad_turn["delegation_verification"]["violation_code"] == "BROKEN_CHAIN"

    # An attenuated child extending the session's bound chain remains valid.
    _, attenuated_child = dm.attenuate_token(bound_chain, subject_id="subagent-1")
    ok_turn = mgr.execute_turn(
        sess.session_id,
        concept_id="concept.net_revenue",
        delegation_chain=attenuated_child,
    )
    assert ok_turn["authority_recheck"] == "VERIFIED"
    assert ok_turn["decision"]["status"] == "VERIFIED"


def test_delegation_and_exchange_revoke_enforce_auth_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SEMANTIC_AUTH_ENFORCED", "1")
    client = TestClient(create_app())

    # Unauthenticated calls must be rejected with 401.
    assert (
        client.post(
            "/v1/delegation/issue",
            json={"subject_id": "agent-1", "allowed_concepts": ["concept.net_revenue"]},
        ).status_code
        == 401
    )
    assert (
        client.post("/v1/delegation/revoke", json={"token_id": "DEL-nonexistent"}).status_code
        == 401
    )
    assert (
        client.post("/v1/exchange/revoke", json={"claim_id": "clm-nonexistent"}).status_code
        == 401
    )

    # Invalid credentials must also return 401.
    bad_hdrs = {"X-API-Key": "invalid-key"}
    assert (
        client.post(
            "/v1/delegation/issue",
            headers=bad_hdrs,
            json={"subject_id": "agent-1", "allowed_concepts": ["concept.net_revenue"]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/v1/delegation/revoke",
            headers=bad_hdrs,
            json={"token_id": "DEL-nonexistent"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/v1/exchange/revoke",
            headers=bad_hdrs,
            json={"claim_id": "clm-nonexistent"},
        ).status_code
        == 401
    )

    # Authenticated non-exec analyst cannot mint an executive/cross-org token via body spoofing.
    alice_hdrs = {"X-API-Key": "stp-key-alice-analyst"}
    r_issue = client.post(
        "/v1/delegation/issue",
        headers=alice_hdrs,
        json={
            "subject_id": "agent-1",
            "role": "executive",
            "org_id": "org-eu",
            "allowed_concepts": ["concept.net_revenue"],
        },
    )
    assert r_issue.status_code in (200, 403)
    if r_issue.status_code == 200:
        tok = r_issue.json()["token"]
        assert tok["schema"] == DELEGATION_TOKEN_SCHEMA
        assert tok["role"] == "finance_analyst"
        assert tok["org_id"] == "org-us"

    # Authenticated executive can revoke delegation tokens and exchange claims.
    carol_hdrs = {"X-API-Key": "stp-key-carol-exec"}
    r_del_rev = client.post(
        "/v1/delegation/revoke",
        headers=carol_hdrs,
        json={"token_id": "DEL-1234567890ab", "reason": "auth_check"},
    )
    assert r_del_rev.status_code == 200
    assert r_del_rev.json()["revoked"] is True

    r_ex_rev = client.post(
        "/v1/exchange/revoke",
        headers=carol_hdrs,
        json={"claim_id": "clm-1234567890ab", "reason": "auth_check"},
    )
    assert r_ex_rev.status_code == 200
    assert r_ex_rev.json()["revoked"] is True
