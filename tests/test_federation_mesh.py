from __future__ import annotations

import copy
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from semantic_trust_plane.crypto_provenance import Ed25519KeyPair, _b64_encode
from semantic_trust_plane.delegation import DelegationManager
from semantic_trust_plane.federation_mesh import (
    EMPTY_LEDGER_MERKLE_ROOT,
    FEDERATION_CHECKPOINT_SCHEMA,
    FEDERATION_CRL_GOSSIP_SCHEMA,
    FEDERATION_EQUIVOCATION_SCHEMA,
    FEDERATION_HANDSHAKE_SCHEMA,
    FEDERATION_JWKS_SCHEMA,
    FEDERATION_PEER_SCHEMA,
    FEDERATION_WITNESS_SIG_SCHEMA,
    CRLGossipEnvelope,
    EquivocationAlert,
    EquivocationError,
    FederationAuthError,
    FederationConflictError,
    FederationMeshManager,
    FederationValidationError,
    MerkleWitnessCheckpoint,
    PeerNodeRecord,
    SignedPeerHandshake,
    WitnessCosignature,
    WitnessVerificationResult,
    verify_witness_checkpoint,
)
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.proof_exchange import ClaimRevocationList


def _make_node(
    name: str,
    *,
    org_id: str = "org-us",
    tmp_path: Path | None = None,
    with_delegation: bool = False,
) -> FederationMeshManager:
    seed = f"seed-{name}".encode("utf-8").ljust(32, b"\x01")[:32]
    signer = Ed25519KeyPair.generate(seed, key_id=f"kid-{name}")
    ledger = ReceiptLedger(sqlite_path=tmp_path / f"{name}_ledger.db") if tmp_path else ReceiptLedger()
    crl = ClaimRevocationList(sqlite_path=tmp_path / f"{name}_crl.db") if tmp_path else ClaimRevocationList()
    del_mgr = (
        DelegationManager(ledger=ledger, sqlite_path=tmp_path / f"{name}_del.db")
        if with_delegation
        else None
    )
    return FederationMeshManager(
        node_id=name,
        org_id=org_id,
        endpoint_url=f"local://{name}",
        ledger=ledger,
        signer=signer,
        sqlite_path=(tmp_path / f"{name}_fed.db") if tmp_path else None,
        claim_crl=crl,
        delegation_manager=del_mgr,
    )


def test_models_roundtrip_and_well_known_keys(tmp_path: Path) -> None:
    node_a = _make_node("node-a", org_id="org-us", tmp_path=tmp_path)
    node_b = _make_node("node-b", org_id="org-eu", tmp_path=tmp_path)
    try:
        hs = node_b.create_signed_handshake()
        assert hs.schema == FEDERATION_HANDSHAKE_SCHEMA
        hs_rt = SignedPeerHandshake.from_dict(hs.to_dict())
        assert hs_rt == hs

        peer_b = node_a.enroll_peer(
            node_id=node_b.node_id,
            endpoint_url=node_b.endpoint_url,
            org_id=node_b.org_id,
            key_id=node_b.signer.key_id,
            public_key_b64=_b64_encode(node_b.signer.public_key),
            handshake=hs,
        )
        assert peer_b.to_dict()["schema"] == FEDERATION_PEER_SCHEMA
        assert PeerNodeRecord.from_dict(peer_b.to_dict()) == peer_b

        jwks = node_a.export_well_known_keys()
        assert jwks["schema"] == FEDERATION_JWKS_SCHEMA
        assert jwks["node_id"] == "node-a"
        assert jwks["keys"][0]["kty"] == "OKP"
        assert jwks["keys"][0]["crv"] == "Ed25519"
        assert jwks["keys"][0]["status"] == "ACTIVE"
        assert len(jwks["peers"]) == 1
        assert jwks["peers"][0]["node_id"] == "node-b"

        node_b.ledger.append({"event": "test_entry", "seq": 1})
        chk = node_b.create_checkpoint(quorum_required=1)
        signed_chk = node_a.witness_checkpoint(chk)
        assert signed_chk.schema == FEDERATION_CHECKPOINT_SCHEMA
        assert signed_chk.quorum_met is True
        assert len(signed_chk.witnesses) == 1
        assert signed_chk.witnesses[0].schema == FEDERATION_WITNESS_SIG_SCHEMA
        assert WitnessCosignature.from_dict(signed_chk.witnesses[0].to_dict()) == signed_chk.witnesses[0]
        assert MerkleWitnessCheckpoint.from_dict(signed_chk.to_dict()) == signed_chk

        ver = node_a.verify_witness(signed_chk)
        assert ver.valid is True
        assert ver.status == "VERIFIED"
        assert WitnessVerificationResult.from_dict(ver.to_dict()) == ver

        gossip = node_b.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-1", "reason": "test"}],
        )
        assert gossip.schema == FEDERATION_CRL_GOSSIP_SCHEMA
        assert CRLGossipEnvelope.from_dict(gossip.to_dict()) == gossip

        alert = EquivocationAlert(
            alert_id="EQV-1234",
            node_id="node-b",
            violation_type="SPLIT_VIEW_SAME_HEIGHT",
            detected_at_utc="2026-12-14T00:00:00+00:00",
            previous_sequence=1,
            previous_height=1,
            previous_merkle_root="a" * 64,
            previous_tip_hash="b" * 64,
            conflicting_sequence=2,
            conflicting_height=1,
            conflicting_merkle_root="c" * 64,
            conflicting_tip_hash="d" * 64,
            evidence_checkpoints=[],
            reason="test",
        )
        assert alert.schema == FEDERATION_EQUIVOCATION_SCHEMA
        assert EquivocationAlert.from_dict(alert.to_dict()) == alert
    finally:
        node_a.close()
        node_b.close()


def test_peer_enrollment_handshake_security_and_anti_replay(tmp_path: Path) -> None:
    node_a = _make_node("node-a", tmp_path=tmp_path)
    node_b = _make_node("node-b", org_id="org-eu", tmp_path=tmp_path)
    try:
        pub_b = _b64_encode(node_b.signer.public_key)
        hs = node_b.create_signed_handshake(nonce="a" * 32)

        # Identity mismatch -> FederationValidationError
        with pytest.raises(FederationValidationError):
            node_a.enroll_peer(
                node_id="node-impostor",
                endpoint_url=node_b.endpoint_url,
                org_id=node_b.org_id,
                public_key_b64=pub_b,
                handshake=hs,
            )

        # Bad signature -> FederationAuthError
        tampered_hs = copy.deepcopy(hs.to_dict())
        tampered_hs["merkle_root"] = "f" * 64
        with pytest.raises(FederationAuthError):
            node_a.enroll_peer(
                node_id=node_b.node_id,
                endpoint_url=node_b.endpoint_url,
                org_id=node_b.org_id,
                public_key_b64=pub_b,
                handshake=tampered_hs,
            )

        # Stale timestamp -> FederationConflictError
        old_ts = (datetime.now(UTC) - timedelta(seconds=600)).replace(microsecond=0).isoformat()
        stale_hs = node_b.create_signed_handshake(nonce="b" * 32, timestamp_utc=old_ts)
        with pytest.raises(FederationConflictError):
            node_a.enroll_peer(
                node_id=node_b.node_id,
                endpoint_url=node_b.endpoint_url,
                org_id=node_b.org_id,
                public_key_b64=pub_b,
                handshake=stale_hs,
            )

        # Valid enrollment
        peer = node_a.enroll_peer(
            node_id=node_b.node_id,
            endpoint_url=node_b.endpoint_url,
            org_id=node_b.org_id,
            key_id=node_b.signer.key_id,
            public_key_b64=pub_b,
            handshake=hs,
        )
        assert peer.status == "ENROLLED"

        # Replay of same handshake nonce -> FederationConflictError
        with pytest.raises(FederationConflictError):
            node_a.enroll_peer(
                node_id=node_b.node_id,
                endpoint_url=node_b.endpoint_url,
                org_id=node_b.org_id,
                key_id=node_b.signer.key_id,
                public_key_b64=pub_b,
                handshake=hs,
            )

        # Revoked peer cannot be re-enrolled -> FederationConflictError
        node_a.revoke_peer(node_b.node_id, reason="key_retired")
        fresh_hs = node_b.create_signed_handshake(nonce="c" * 32)
        with pytest.raises(FederationConflictError):
            node_a.enroll_peer(
                node_id=node_b.node_id,
                endpoint_url=node_b.endpoint_url,
                org_id=node_b.org_id,
                key_id=node_b.signer.key_id,
                public_key_b64=pub_b,
                handshake=fresh_hs,
            )
    finally:
        node_a.close()
        node_b.close()


def test_multi_node_witness_quorum_and_offline_verification_invariants(tmp_path: Path) -> None:
    origin = _make_node("origin", tmp_path=tmp_path)
    w1 = _make_node("witness-1", org_id="org-eu", tmp_path=tmp_path)
    w2 = _make_node("witness-2", org_id="org-apac", tmp_path=tmp_path)
    try:
        for mgr in (w1, w2):
            mgr.enroll_peer(
                node_id=origin.node_id,
                endpoint_url=origin.endpoint_url,
                org_id=origin.org_id,
                key_id=origin.signer.key_id,
                public_key_b64=_b64_encode(origin.signer.public_key),
            )

        # Genesis checkpoint (empty ledger)
        genesis_chk = origin.create_checkpoint(quorum_required=1)
        assert genesis_chk.ledger_height == 0
        assert genesis_chk.tip_index == -1
        assert genesis_chk.tip_entry_hash == "GENESIS"
        assert genesis_chk.merkle_root == EMPTY_LEDGER_MERKLE_ROOT

        # Append entries and create 2-of-2 quorum checkpoint
        origin.ledger.append({"event": "query_1", "amount": 100})
        origin.ledger.append({"event": "query_2", "amount": 200})
        chk = origin.create_checkpoint(quorum_required=2)
        assert chk.sequence == 2
        assert chk.ledger_height == 2
        assert chk.tip_index == 1
        assert chk.merkle_root == origin.ledger.compute_merkle_root()

        # Witness 1 cosigns (1/2 -> quorum_met=False)
        chk = w1.witness_checkpoint(chk, quorum_required=2)
        assert len(chk.witnesses) == 1
        assert chk.quorum_met is False

        trusted_dict = {
            origin.node_id: _b64_encode(origin.signer.public_key),
            w1.node_id: _b64_encode(w1.signer.public_key),
            w2.node_id: _b64_encode(w2.signer.public_key),
        }
        res_partial = verify_witness_checkpoint(chk, trusted_peers=trusted_dict)
        assert res_partial.valid is False
        assert res_partial.status == "QUORUM_NOT_MET"
        assert res_partial.valid_witness_count == 1

        # Witness 2 cosigns (2/2 -> quorum_met=True)
        chk = w2.witness_checkpoint(chk, quorum_required=2)
        assert len(chk.witnesses) == 2
        assert chk.quorum_met is True

        res_full = verify_witness_checkpoint(chk, trusted_peers=trusted_dict)
        assert res_full.valid is True
        assert res_full.status == "VERIFIED"
        assert res_full.valid_witness_count == 2

        # Reject quorum_required == 0 (fail-closed)
        zero_q = copy.deepcopy(chk.to_dict())
        zero_q["witnesses"] = []
        zero_q["quorum_required"] = 0
        res_zero = verify_witness_checkpoint(zero_q, trusted_peers=trusted_dict)
        assert res_zero.valid is False
        assert res_zero.status == "QUORUM_NOT_MET"

        # Reject self-witnessing
        self_chk = copy.deepcopy(chk.to_dict())
        self_cosig = WitnessCosignature(
            checkpoint_id=chk.checkpoint_id,
            origin_node_id=origin.node_id,
            sequence=chk.sequence,
            ledger_height=chk.ledger_height,
            merkle_root=chk.merkle_root,
            tip_entry_hash=chk.tip_entry_hash,
            witness_node_id=origin.node_id,
            witness_key_id=origin.signer.key_id,
            witness_public_key_b64=_b64_encode(origin.signer.public_key),
            witnessed_at_utc="2026-12-14T00:00:00+00:00",
            signature_b64="",
        )
        self_cosig.signature_b64 = _b64_encode(
            origin.signer.sign(json.dumps(self_cosig.cosign_body(), sort_keys=True, separators=(",", ":")).encode("utf-8"))
        )
        self_chk["witnesses"] = [self_cosig.to_dict()]
        self_chk["quorum_required"] = 1
        res_self = verify_witness_checkpoint(self_chk, trusted_peers=trusted_dict)
        assert res_self.valid is False
        assert res_self.status == "QUORUM_NOT_MET"
        assert res_self.valid_witness_count == 0

        # Deduplicate duplicate witness signatures
        dup_chk = copy.deepcopy(chk.to_dict())
        dup_chk["witnesses"] = [chk.witnesses[0].to_dict(), chk.witnesses[0].to_dict()]
        res_dup = verify_witness_checkpoint(dup_chk, trusted_peers=trusted_dict, quorum_required=2)
        assert res_dup.valid is False
        assert res_dup.status == "QUORUM_NOT_MET"
        assert res_dup.valid_witness_count == 1

        # Reject REVOKED or QUARANTINED witness via PeerNodeRecord list
        peer_records = [
            PeerNodeRecord(
                node_id=origin.node_id,
                endpoint_url=origin.endpoint_url,
                org_id=origin.org_id,
                key_id=origin.signer.key_id,
                public_key_b64=_b64_encode(origin.signer.public_key),
                public_jwk=origin.signer.public_jwk(),
                status="ENROLLED",
                enrolled_at_utc="2026-12-14T00:00:00+00:00",
            ),
            PeerNodeRecord(
                node_id=w1.node_id,
                endpoint_url=w1.endpoint_url,
                org_id=w1.org_id,
                key_id=w1.signer.key_id,
                public_key_b64=_b64_encode(w1.signer.public_key),
                public_jwk=w1.signer.public_jwk(),
                status="REVOKED",
                enrolled_at_utc="2026-12-14T00:00:00+00:00",
            ),
            PeerNodeRecord(
                node_id=w2.node_id,
                endpoint_url=w2.endpoint_url,
                org_id=w2.org_id,
                key_id=w2.signer.key_id,
                public_key_b64=_b64_encode(w2.signer.public_key),
                public_jwk=w2.signer.public_jwk(),
                status="ENROLLED",
                enrolled_at_utc="2026-12-14T00:00:00+00:00",
            ),
        ]
        res_rev_w = verify_witness_checkpoint(chk, trusted_peers=peer_records, quorum_required=2)
        assert res_rev_w.valid is False
        assert res_rev_w.status == "UNTRUSTED_NODE"
        assert res_rev_w.valid_witness_count == 1

        # Reject key substitution (unpinned key)
        attacker = Ed25519KeyPair.generate(key_id="attacker")
        res_pin = verify_witness_checkpoint(
            chk,
            trusted_peers={**trusted_dict, w1.node_id: _b64_encode(attacker.public_key)},
            quorum_required=2,
        )
        assert res_pin.valid is False
        assert res_pin.status == "INVALID_SIGNATURE"

        # Reject structural tampering (tip_index mismatch & genesis mismatch)
        bad_tip = copy.deepcopy(chk.to_dict())
        bad_tip["tip_index"] = 99
        assert verify_witness_checkpoint(bad_tip).status == "TAMPERED"

        bad_gen = copy.deepcopy(genesis_chk.to_dict())
        bad_gen["merkle_root"] = "0" * 64
        assert verify_witness_checkpoint(bad_gen).status == "TAMPERED"
    finally:
        origin.close()
        w1.close()
        w2.close()


def test_peer_equivocation_detection_and_quarantine(tmp_path: Path) -> None:
    witness = _make_node("witness", tmp_path=tmp_path)
    peer_signer = Ed25519KeyPair.generate(key_id="peer-kid")
    try:
        witness.enroll_peer(
            node_id="peer-1",
            endpoint_url="local://peer-1",
            org_id="org-eu",
            key_id=peer_signer.key_id,
            public_key_b64=_b64_encode(peer_signer.public_key),
        )

        def _sign_chk(
            *,
            checkpoint_id: str,
            seq: int,
            height: int,
            tip_hash: str,
            root: str,
        ) -> MerkleWitnessCheckpoint:
            chk = MerkleWitnessCheckpoint(
                checkpoint_id=checkpoint_id,
                node_id="peer-1",
                org_id="org-eu",
                sequence=seq,
                ledger_height=height,
                tip_index=height - 1,
                tip_entry_hash=tip_hash,
                merkle_root=root,
                issued_at_utc="2026-12-14T00:00:00+00:00",
                origin_key_id=peer_signer.key_id,
                origin_public_key_b64=_b64_encode(peer_signer.public_key),
                origin_signature_b64="",
            )
            from semantic_trust_plane.crypto_provenance import canonical_json_bytes

            chk.origin_signature_b64 = _b64_encode(peer_signer.sign(canonical_json_bytes(chk.checkpoint_body())))
            return chk

        c1 = _sign_chk(checkpoint_id="WCHK-1", seq=1, height=3, tip_hash="1" * 64, root="a" * 64)
        w1 = witness.witness_checkpoint(c1)
        assert w1.quorum_met is True

        # Periodic checkpoint at same height with identical root/tip and higher sequence -> valid
        c1_heartbeat = _sign_chk(checkpoint_id="WCHK-2", seq=2, height=3, tip_hash="1" * 64, root="a" * 64)
        w2 = witness.witness_checkpoint(c1_heartbeat)
        assert w2.quorum_met is True

        # 1. SPLIT_VIEW_SAME_HEIGHT (same height, different merkle_root)
        c_split = _sign_chk(checkpoint_id="WCHK-3", seq=3, height=3, tip_hash="1" * 64, root="b" * 64)
        res_off = witness.verify_witness(c_split)
        assert res_off.valid is False
        assert res_off.status == "EQUIVOCATION_DETECTED"
        assert res_off.equivocation_detected is True
        assert res_off.alert is not None
        assert res_off.alert.violation_type == "SPLIT_VIEW_SAME_HEIGHT"

        # Peer was quarantined on equivocation; reset enrollment on a fresh witness to test remaining types
    finally:
        witness.close()

    # Test HISTORY_REWRITE_LOWER_HEIGHT and SEQUENCE_REGRESSION cleanly
    for violation, bad_args in [
        ("HISTORY_REWRITE_LOWER_HEIGHT", dict(checkpoint_id="WCHK-bad", seq=2, height=1, tip_hash="2" * 64, root="c" * 64)),
        ("SEQUENCE_REGRESSION", dict(checkpoint_id="WCHK-bad", seq=1, height=4, tip_hash="2" * 64, root="c" * 64)),
        ("SPLIT_VIEW_SAME_HEIGHT", dict(checkpoint_id="WCHK-bad", seq=2, height=4, tip_hash="2" * 64, root="c" * 64)),
    ]:
        w_mgr = _make_node(f"w-{violation}", tmp_path=tmp_path)
        try:
            w_mgr.enroll_peer(
                node_id="peer-1",
                endpoint_url="local://peer-1",
                org_id="org-eu",
                key_id=peer_signer.key_id,
                public_key_b64=_b64_encode(peer_signer.public_key),
            )
            base = _sign_chk(checkpoint_id="WCHK-base", seq=2, height=3, tip_hash="1" * 64, root="a" * 64)
            w_mgr.witness_checkpoint(base)
            bad = _sign_chk(**bad_args)
            with pytest.raises(EquivocationError) as exc_info:
                w_mgr.witness_checkpoint(bad)
            assert exc_info.value.alert.violation_type == violation
            peer_rec = w_mgr.get_peer("peer-1")
            assert peer_rec is not None
            assert peer_rec.status == "QUARANTINED"
            # Intact local ledger records federation_equivocation_detected with autonomous_action_executed=False
            last_entry = w_mgr.ledger.entries[-1]["payload"]
            assert last_entry["event"] == "federation_equivocation_detected"
            assert last_entry["autonomous_action_executed"] is False
            # Subsequent checkpoint from quarantined peer is blocked
            ok_next = _sign_chk(checkpoint_id="WCHK-next", seq=3, height=4, tip_hash="3" * 64, root="d" * 64)
            with pytest.raises(FederationConflictError):
                w_mgr.witness_checkpoint(ok_next)
        finally:
            w_mgr.close()


def test_sqlite_ledger_tamper_fork_and_restart_detection(tmp_path: Path) -> None:
    ledger_db = tmp_path / "local_ledger.db"
    fed_db = tmp_path / "local_fed.db"
    signer = Ed25519KeyPair.generate(key_id="local-kid")

    ledger = ReceiptLedger(sqlite_path=ledger_db)
    ledger.append({"event": "e0", "val": 10})
    ledger.append({"event": "e1", "val": 20})

    mgr = FederationMeshManager(
        node_id="node-local",
        ledger=ledger,
        signer=signer,
        sqlite_path=fed_db,
    )
    chk = mgr.create_checkpoint()
    assert chk.ledger_height == 2
    assert mgr.check_local_ledger_equivocation() is None

    # 1. Tamper on-disk SQLite payload without updating entry_hash -> SQLITE_LEDGER_TAMPER
    conn = sqlite3.connect(str(ledger_db))
    conn.execute("UPDATE receipt_ledger SET payload_json = ? WHERE idx = 1", (json.dumps({"event": "e1", "val": 999}),))
    conn.commit()
    conn.close()

    entries_before = sqlite3.connect(str(ledger_db)).execute("SELECT COUNT(*) FROM receipt_ledger").fetchone()[0]
    alert_tamper = mgr.check_local_ledger_equivocation()
    assert alert_tamper is not None
    assert alert_tamper.violation_type == "SQLITE_LEDGER_TAMPER"
    # Never append onto tampered self.ledger
    entries_after = sqlite3.connect(str(ledger_db)).execute("SELECT COUNT(*) FROM receipt_ledger").fetchone()[0]
    assert entries_after == entries_before
    with pytest.raises(EquivocationError):
        mgr.create_checkpoint()
    mgr.close()

    # 2. Recompute valid SHA-256 chain hashes on disk after rewriting entry 1 -> TIP_HASH_FORK
    ledger_db2 = tmp_path / "local_ledger_fork.db"
    fed_db2 = tmp_path / "local_fed_fork.db"
    l2 = ReceiptLedger(sqlite_path=ledger_db2)
    l2.append({"event": "e0", "val": 1})
    l2.append({"event": "e1", "val": 2})
    m2 = FederationMeshManager(node_id="node-local", ledger=l2, signer=signer, sqlite_path=fed_db2)
    m2.create_checkpoint()
    m2.close()
    l2.close()

    # External rewrite of entry 1 with recomputed valid chain hashes, then restart manager
    from semantic_trust_plane.crypto_provenance import canonical_json_bytes, sha256_hex

    conn2 = sqlite3.connect(str(ledger_db2))
    r0 = conn2.execute("SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger WHERE idx = 0").fetchone()
    r1 = conn2.execute("SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger WHERE idx = 1").fetchone()
    new_payload = {"event": "e1_rewritten", "val": 999}
    new_hash = sha256_hex(
        canonical_json_bytes(
            {
                "index": 1,
                "timestamp_utc": str(r1[1]),
                "prev_hash": str(r0[4]),
                "payload": new_payload,
            }
        )
    )
    conn2.execute(
        "UPDATE receipt_ledger SET payload_json = ?, entry_hash = ? WHERE idx = 1",
        (json.dumps(new_payload, sort_keys=True), new_hash),
    )
    conn2.commit()
    conn2.close()

    l2_restarted = ReceiptLedger(sqlite_path=ledger_db2)
    m2_restarted = FederationMeshManager(node_id="node-local", ledger=l2_restarted, signer=signer, sqlite_path=fed_db2)
    try:
        alert_fork = m2_restarted.check_local_ledger_equivocation()
        assert alert_fork is not None
        assert alert_fork.violation_type == "TIP_HASH_FORK"
        assert len(l2_restarted.entries) == 2
    finally:
        m2_restarted.close()
        l2_restarted.close()

    # 3. Truncate on-disk SQLite rows -> HISTORY_REWRITE_LOWER_HEIGHT
    conn3 = sqlite3.connect(str(ledger_db2))
    conn3.execute("DELETE FROM receipt_ledger WHERE idx = 1")
    conn3.commit()
    conn3.close()
    l3 = ReceiptLedger(sqlite_path=ledger_db2)
    m3 = FederationMeshManager(node_id="node-local", ledger=l3, signer=signer, sqlite_path=fed_db2)
    try:
        alert_low = m3.check_local_ledger_equivocation()
        assert alert_low is not None
        assert alert_low.violation_type == "HISTORY_REWRITE_LOWER_HEIGHT"
    finally:
        m3.close()
        l3.close()


def test_crl_and_delegation_gossip_anti_replay(tmp_path: Path) -> None:
    sender = _make_node("node-sender", org_id="org-us", tmp_path=tmp_path)
    receiver = _make_node("node-receiver", org_id="org-eu", tmp_path=tmp_path, with_delegation=True)
    try:
        receiver.enroll_peer(
            node_id=sender.node_id,
            endpoint_url=sender.endpoint_url,
            org_id=sender.org_id,
            key_id=sender.signer.key_id,
            public_key_b64=_b64_encode(sender.signer.public_key),
        )

        # Issue a delegation token on receiver so we verify live revocation propagation
        assert receiver.delegation_manager is not None
        tok, _ = receiver.delegation_manager.issue_root_token(
            issuer_id="exec-1",
            subject_id="agent-1",
            role="finance_analyst",
            org_id="org-eu",
            allowed_concepts=["concept.net_revenue"],
        )

        env1 = sender.publish_crl_gossip(
            [
                {"kind": "claim", "target_id": "CLM-9001", "reason": "restated"},
                {"kind": "key", "target_id": "kid-compromised", "reason": "leaked"},
                {"kind": "delegation_token", "target_id": tok.token_id, "reason": "compromised_agent"},
            ]
        )
        assert env1.lamport_seq == 1

        res = receiver.ingest_crl_gossip(env1)
        assert res["accepted"] is True
        assert res["applied_count"] == 3
        assert receiver.claim_crl.is_revoked("CLM-9001", "kid-compromised")[0] is True
        assert receiver.delegation_manager.is_revoked(tok.token_id)[0] is True
        assert receiver.is_token_revoked(tok.token_id) is True

        # Replay exact gossip_id -> FederationConflictError
        with pytest.raises(FederationConflictError, match="REPLAY_DETECTED"):
            receiver.ingest_crl_gossip(env1)

        # Replay same nonce under a NEW gossip_id and higher lamport_seq -> blocked by UNIQUE(sender_node_id, nonce)
        env_replay_nonce = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9002"}],
            lamport_seq=2,
            nonce=env1.nonce,
        )
        with pytest.raises(FederationConflictError, match="REPLAY_DETECTED"):
            receiver.ingest_crl_gossip(env_replay_nonce)

        # Stale lamport_seq (<= 1) with new nonce -> STALE_SEQUENCE_REPLAY
        env_stale_seq = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9003"}],
            lamport_seq=1,
        )
        with pytest.raises(FederationConflictError, match="STALE_SEQUENCE_REPLAY"):
            receiver.ingest_crl_gossip(env_stale_seq)

        # Stale / future-dated timestamp -> STALE_OR_FUTURE_TIMESTAMP
        now = datetime.now(UTC).replace(microsecond=0)
        env_old_ts = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9004"}],
            lamport_seq=3,
            issued_at_utc=(now - timedelta(seconds=600)).isoformat(),
        )
        with pytest.raises(FederationConflictError, match="STALE_OR_FUTURE_TIMESTAMP"):
            receiver.ingest_crl_gossip(env_old_ts, now_utc=now)

        env_future_ts = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9005"}],
            lamport_seq=4,
            issued_at_utc=(now + timedelta(seconds=120)).isoformat(),
        )
        with pytest.raises(FederationConflictError, match="STALE_OR_FUTURE_TIMESTAMP"):
            receiver.ingest_crl_gossip(env_future_ts, now_utc=now)

        # Invalid Ed25519 signature -> FederationAuthError
        env_bad_sig = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9006"}],
            lamport_seq=5,
        )
        bad_dict = env_bad_sig.to_dict()
        bad_dict["revocations"][0]["target_id"] = "CLM-TAMPERED"
        with pytest.raises(FederationAuthError, match="INVALID_SIGNATURE"):
            receiver.ingest_crl_gossip(bad_dict)

        # Revoked sender cannot gossip
        receiver.revoke_peer(sender.node_id, reason="sender_revoked")
        env_rev_sender = sender.publish_crl_gossip(
            [{"kind": "claim", "target_id": "CLM-9007"}],
            lamport_seq=6,
        )
        with pytest.raises(FederationAuthError, match="UNTRUSTED_NODE"):
            receiver.ingest_crl_gossip(env_rev_sender)
    finally:
        sender.close()
        receiver.close()


def test_witness_checkpoint_does_not_append_to_cleanly_forked_sqlite_ledger(tmp_path: Path) -> None:
    """Regression: witness_checkpoint() must detect an equal-height rewritten SQLite fork and never append to it."""
    from semantic_trust_plane.crypto_provenance import canonical_json_bytes, sha256_hex

    ledger_db = tmp_path / "fork_witness_ledger.db"
    fed_db = tmp_path / "fork_witness_fed.db"
    ledger = ReceiptLedger(sqlite_path=ledger_db)
    for i in range(3):
        ledger.append({"event": f"evt-{i}", "seq": i})

    mgr = FederationMeshManager(node_id="node-local", ledger=ledger, sqlite_path=fed_db)
    peer_mgr = _make_node("node-peer", org_id="org-eu", tmp_path=tmp_path)
    try:
        chk_local = mgr.create_checkpoint()
        assert chk_local.ledger_height == 3

        mgr.enroll_peer(
            node_id=peer_mgr.node_id,
            endpoint_url=peer_mgr.endpoint_url,
            org_id=peer_mgr.org_id,
            key_id=peer_mgr.signer.key_id,
            public_key_b64=_b64_encode(peer_mgr.signer.public_key),
        )
        peer_mgr.ledger.append({"event": "peer-evt-0"})
        peer_chk = peer_mgr.create_checkpoint()

        # Rewrite row 1 on disk via an external sqlite3 connection and recompute valid hashes forward
        # so on-disk height == in-memory height (4) and on-disk chain is self-consistent.
        ext_conn = sqlite3.connect(str(ledger_db))
        rows = ext_conn.execute(
            "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger ORDER BY idx ASC"
        ).fetchall()
        prev_h = str(rows[0][4])
        for idx_val, ts_val, _, payload_j, _ in rows[1:]:
            p_obj = json.loads(str(payload_j))
            if int(idx_val) == 1:
                p_obj["tampered"] = True
            new_h = sha256_hex(
                canonical_json_bytes(
                    {
                        "index": int(idx_val),
                        "timestamp_utc": str(ts_val),
                        "prev_hash": prev_h,
                        "payload": p_obj,
                    }
                )
            )
            ext_conn.execute(
                "UPDATE receipt_ledger SET prev_hash = ?, payload_json = ?, entry_hash = ? WHERE idx = ?",
                (prev_h, json.dumps(p_obj, sort_keys=True), new_h, int(idx_val)),
            )
            prev_h = new_h
        ext_conn.commit()
        pre_count = ext_conn.execute("SELECT COUNT(*) FROM receipt_ledger").fetchone()[0]
        ext_conn.close()

        # Calling witness_checkpoint() while manager is open must NOT append to the tampered SQLite ledger
        try:
            mgr.witness_checkpoint(peer_chk)
        except EquivocationError as exc:
            assert exc.alert.violation_type == "TIP_HASH_FORK"

        check_conn = sqlite3.connect(str(ledger_db))
        post_count = check_conn.execute("SELECT COUNT(*) FROM receipt_ledger").fetchone()[0]
        check_conn.close()
        assert post_count == pre_count

        alert = mgr.check_local_ledger_equivocation()
        assert alert is not None
        assert alert.violation_type == "TIP_HASH_FORK"
    finally:
        peer_mgr.close()
        mgr.close()
        ledger.close()
