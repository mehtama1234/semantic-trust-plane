from __future__ import annotations

import base64
from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane.api import create_app
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair, canonical_json_bytes
from semantic_trust_plane.federation_mesh import (
    _VALID_GOSSIP_KINDS,
    EquivocationError,
    FederationConflictError,
    FederationMeshManager,
    MerkleWitnessCheckpoint,
)
from semantic_trust_plane.storage.sqlite_backend import SQLiteStorageBackend

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_probe_and_policy_crl_persistence_across_restart(tmp_path: Path) -> None:
    assert "probe" in _VALID_GOSSIP_KINDS
    assert "policy" in _VALID_GOSSIP_KINDS

    sender_kp = Ed25519KeyPair.generate(
        seed=b"s" * 32,
        key_id="kid-sender",
    )
    recv_kp = Ed25519KeyPair.generate(
        seed=b"r" * 32,
        key_id="kid-recv",
    )
    sender = FederationMeshManager(
        node_id="node-sender",
        org_id="org-us",
        signer=sender_kp,
        sqlite_path=tmp_path / "sender.db",
    )
    storage = SQLiteStorageBackend(tmp_path / "storage.db")
    recv_db = tmp_path / "receiver.db"
    receiver = FederationMeshManager(
        node_id="node-receiver",
        org_id="org-eu",
        signer=recv_kp,
        sqlite_path=recv_db,
        storage_backend=storage,
    )
    try:
        receiver.enroll_peer(
            node_id=sender.node_id,
            endpoint_url=sender.endpoint_url,
            org_id=sender.org_id,
            key_id=sender.signer.key_id,
            public_key_b64=base64.b64encode(sender.signer.public_key).decode("ascii"),
        )
        env = sender.publish_crl_gossip(
            [
                {"kind": "probe", "target_id": "safety.prompt_injection_override", "reason": "drift"},
                {"kind": "policy", "target_id": "glassbox-enterprise-v1@1.0.0", "reason": "frozen"},
            ]
        )
        res = receiver.ingest_crl_gossip(env)
        assert res["accepted"] is True
        assert res["applied_count"] == 2
        assert receiver.is_probe_revoked("safety.prompt_injection_override") is True
        assert receiver.is_policy_revoked("glassbox-enterprise-v1@1.0.0") is True
        assert receiver.is_probe_revoked("grounding.verified_citation") is False
    finally:
        sender.close()
        receiver.close()

    # Reload from SQLite + StorageBackend and assert revocations survived restart
    reloaded = FederationMeshManager(
        node_id="node-receiver",
        org_id="org-eu",
        signer=recv_kp,
        sqlite_path=recv_db,
        storage_backend=storage,
    )
    try:
        assert reloaded.is_probe_revoked("safety.prompt_injection_override") is True
        assert reloaded.is_policy_revoked("glassbox-enterprise-v1@1.0.0") is True
    finally:
        reloaded.close()
        storage.close()


def test_quarantined_peer_409_across_gossip_witness_and_bridge_routes(tmp_path: Path) -> None:
    app = create_app(
        REPO_ROOT,
        session_db_path=tmp_path / "sessions.db",
        receipt_db_path=tmp_path / "receipts.db",
        federation_db_path=tmp_path / "federation.db",
        node_id="node-hub",
    )
    client = TestClient(app)

    peer_kp = Ed25519KeyPair.generate(seed=b"p" * 32, key_id="kid-peer")
    peer_pub = base64.b64encode(peer_kp.public_key).decode("ascii")
    peer_mgr = FederationMeshManager(
        node_id="node-mech",
        org_id="org-eu",
        signer=peer_kp,
    )
    try:
        hs = peer_mgr.create_signed_handshake(nonce="n" * 24)
        assert (
            client.post(
                "/v1/federation/peers",
                json={
                    "node_id": "node-mech",
                    "endpoint_url": "local://node-mech",
                    "org_id": "org-eu",
                    "key_id": peer_kp.key_id,
                    "public_key_b64": peer_pub,
                    "handshake": hs.to_dict(),
                },
            ).status_code
            == 200
        )

        # Clean control check -> 200 allowed
        r_chk_ok = client.post(
            "/v1/federation/controls/check",
            json={
                "probe_ids": ["safety.prompt_injection_override"],
                "policy_id": "glassbox-enterprise-v1",
                "policy_version": "1.0.0",
            },
        )
        assert r_chk_ok.status_code == 200
        assert r_chk_ok.json()["allowed"] is True

        # Gossip probe & policy revocation -> 200 accepted, replay -> 409
        gossip_env = peer_mgr.publish_crl_gossip(
            [
                {"kind": "probe", "target_id": "hallucination.unsupported_claim", "reason": "recalibrating"},
                {"kind": "policy", "target_id": "glassbox-enterprise-v1@1.0.0", "reason": "superseded"},
            ]
        )
        r_g = client.post("/v1/federation/gossip-crl", json=gossip_env.to_dict())
        assert r_g.status_code == 200
        assert r_g.json()["accepted"] is True

        assert client.post("/v1/federation/gossip-crl", json=gossip_env.to_dict()).status_code == 409

        r_rev = client.get("/v1/federation/controls/revoked")
        assert r_rev.status_code == 200
        assert r_rev.json()["count"] == 2

        # Control check now fails closed with 409
        r_chk_bad = client.post(
            "/v1/federation/controls/check",
            json={"probe_ids": ["hallucination.unsupported_claim"]},
        )
        assert r_chk_bad.status_code == 409
        assert r_chk_bad.json()["code"] == "REVOKED_PROBE_OR_POLICY"

        # Mech witness cosign with revoked policy -> 409
        peer_mgr.ledger.append({"event": "step_1"})
        chk1 = peer_mgr.create_checkpoint(quorum_required=1)
        r_cosign_rev = client.post(
            "/v1/federation/mech-witness/cosign",
            json={
                "checkpoint": chk1.to_dict(),
                "policy_id": "glassbox-enterprise-v1",
                "policy_version": "1.0.0",
            },
        )
        assert r_cosign_rev.status_code == 409
        assert r_cosign_rev.json()["code"] == "REVOKED_PROBE_OR_POLICY"

        # Valid mech witness cosign (different policy) -> 200
        r_cosign_ok = client.post(
            "/v1/federation/mech-witness/cosign",
            json={
                "checkpoint": chk1.to_dict(),
                "probe_ids": ["grounding.verified_citation"],
                "policy_id": "clean-policy",
                "policy_version": "1.0.0",
            },
        )
        assert r_cosign_ok.status_code == 200
        assert r_cosign_ok.json()["quorum_met"] is True

        # Split-view equivocation -> 409 + peer QUARANTINED
        fork_chk = MerkleWitnessCheckpoint(
            checkpoint_id="WCHK-fork",
            node_id="node-mech",
            org_id="org-eu",
            sequence=2,
            ledger_height=chk1.ledger_height,
            tip_index=chk1.tip_index,
            tip_entry_hash="a" * 64,
            merkle_root="b" * 64,
            issued_at_utc="2026-12-19T12:00:00+00:00",
            origin_key_id=peer_kp.key_id,
            origin_public_key_b64=peer_pub,
            origin_signature_b64="",
        )
        fork_chk.origin_signature_b64 = base64.b64encode(
            peer_kp.sign(canonical_json_bytes(fork_chk.checkpoint_body()))
        ).decode("ascii")

        r_eqv = client.post(
            "/v1/federation/mech-witness/cosign",
            json={"checkpoint": fork_chk.to_dict()},
        )
        assert r_eqv.status_code == 409
        assert r_eqv.json()["status"] == "EQUIVOCATION_DETECTED"

        r_eqvs = client.get("/v1/federation/equivocations")
        assert r_eqvs.status_code == 200
        assert r_eqvs.json()["equivocations_count"] == 1
        assert r_eqvs.json()["quarantined_count"] == 1

        # Subsequent CRL gossip from quarantined peer -> 409 PEER_BLOCKED
        gossip_after = peer_mgr.publish_crl_gossip([{"kind": "claim", "target_id": "CLM-99"}])
        r_g_blocked = client.post("/v1/federation/gossip-crl", json=gossip_after.to_dict())
        assert r_g_blocked.status_code == 409
        assert r_g_blocked.json()["code"] == "PEER_BLOCKED"

        # Subsequent witness checkpoint from quarantined peer -> 409 PEER_BLOCKED
        r_w_blocked = client.post("/v1/federation/mech-witness/cosign", json={"checkpoint": chk1.to_dict()})
        assert r_w_blocked.status_code == 409
        assert r_w_blocked.json()["code"] == "PEER_BLOCKED"
    finally:
        peer_mgr.close()
