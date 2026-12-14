from __future__ import annotations

import base64
import copy
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

import semantic_trust_plane
from semantic_trust_plane import (
    FEDERATION_CHECKPOINT_SCHEMA,
    FEDERATION_CRL_GOSSIP_SCHEMA,
    FEDERATION_JWKS_SCHEMA,
    STREAM_RECEIPT_SCHEMA,
    FederationMeshManager,
    MerkleWitnessCheckpoint,
    StreamingSemanticGuard,
    __version__,
    verify_streaming_receipt,
    verify_witness_checkpoint,
)
from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.observatory import MESH_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]

_ZERO_CDN_RES = (
    re.compile(r"<script[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<link[^>]*\bhref\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<img[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<iframe[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
)


def _make_client(tmp_path: Path, *, node_id: str = "node-hub") -> TestClient:
    app = create_app(
        REPO_ROOT,
        session_db_path=tmp_path / "sessions.db",
        receipt_db_path=tmp_path / "receipts.db",
        federation_db_path=tmp_path / "federation.db",
        node_id=node_id,
    )
    return TestClient(app)


def _parse_sse(raw_text: str) -> list[tuple[str, dict[str, object]]]:
    events: list[tuple[str, dict[str, object]]] = []
    for block in raw_text.strip().split("\n\n"):
        if not block.strip():
            continue
        ev_name = ""
        data_raw = ""
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line.partition(":")[2].strip()
            elif line.startswith("data:"):
                data_raw = line.partition(":")[2].strip()
        if ev_name and data_raw:
            events.append((ev_name, json.loads(data_raw)))
    return events


def test_http_well_known_keys_and_peer_enrollment_handshake_security(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. GET /.well-known/trustplane-keys.json
    r_wk = client.get("/.well-known/trustplane-keys.json")
    assert r_wk.status_code == 200
    wk = r_wk.json()
    assert wk["schema"] == FEDERATION_JWKS_SCHEMA
    assert wk["node_id"] == "node-hub"
    assert len(wk["keys"]) == 1
    assert wk["keys"][0]["kty"] == "OKP"
    assert wk["keys"][0]["crv"] == "Ed25519"
    assert wk["peers"] == []

    # Create remote peer manager & signed handshake
    peer_signer = Ed25519KeyPair.generate(key_id="fed-node-eu")
    peer_pub_b64 = base64.b64encode(peer_signer.public_key).decode("ascii")
    remote_fed = FederationMeshManager(node_id="node-eu", org_id="org-eu", signer=peer_signer)
    try:
        hs = remote_fed.create_signed_handshake(nonce="a" * 24)

        # Identity/key mismatch -> 400
        r_mismatch = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-wrong",
                "endpoint_url": "https://eu.trustplane.local",
                "org_id": "org-eu",
                "public_key_b64": peer_pub_b64,
                "handshake": hs.to_dict(),
            },
        )
        assert r_mismatch.status_code == 400

        # Bad Ed25519 signature -> 403
        bad_hs = hs.to_dict()
        bad_hs["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        r_badsig = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-eu",
                "endpoint_url": "https://eu.trustplane.local",
                "org_id": "org-eu",
                "public_key_b64": peer_pub_b64,
                "handshake": bad_hs,
            },
        )
        assert r_badsig.status_code == 403

        # Stale timestamp -> 409
        stale_ts = (datetime.now(UTC) - timedelta(hours=2)).replace(microsecond=0).isoformat()
        stale_hs = remote_fed.create_signed_handshake(nonce="b" * 24, timestamp_utc=stale_ts)
        r_stale = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-eu",
                "endpoint_url": "https://eu.trustplane.local",
                "org_id": "org-eu",
                "public_key_b64": peer_pub_b64,
                "handshake": stale_hs.to_dict(),
            },
        )
        assert r_stale.status_code == 409

        # Valid enrollment -> 200
        r_ok = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-eu",
                "endpoint_url": "https://eu.trustplane.local",
                "org_id": "org-eu",
                "public_key_b64": peer_pub_b64,
                "key_id": peer_signer.key_id,
                "handshake": hs.to_dict(),
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["enrolled"] is True
        assert r_ok.json()["peer"]["status"] == "ENROLLED"

        # Nonce anti-replay -> 409
        r_replay = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-eu",
                "endpoint_url": "https://eu.trustplane.local",
                "org_id": "org-eu",
                "public_key_b64": peer_pub_b64,
                "handshake": hs.to_dict(),
            },
        )
        assert r_replay.status_code == 409

        # Peers list & well-known now include node-eu
        r_peers = client.get("/v1/federation/peers")
        assert r_peers.status_code == 200
        assert r_peers.json()["count"] == 1
        assert r_peers.json()["peers"][0]["node_id"] == "node-eu"

        r_wk2 = client.get("/.well-known/trustplane-keys.json")
        assert len(r_wk2.json()["peers"]) == 1
        assert r_wk2.json()["peers"][0]["node_id"] == "node-eu"
    finally:
        remote_fed.close()


def test_http_witness_verify_equivocation_409_and_crl_gossip(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # Local checkpoint creation via {} and {"action": "checkpoint"}
    r_local = client.post("/v1/federation/witness", json={})
    assert r_local.status_code == 200
    local_chk = r_local.json()
    assert local_chk["schema"] == FEDERATION_CHECKPOINT_SCHEMA
    assert local_chk["node_id"] == "node-hub"
    assert local_chk["sequence"] == 1

    # Enroll remote peer node-west
    west_signer = Ed25519KeyPair.generate(key_id="fed-node-west")
    west_pub_b64 = base64.b64encode(west_signer.public_key).decode("ascii")
    west_fed = FederationMeshManager(node_id="node-west", org_id="org-us", signer=west_signer)
    try:
        r_enr = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-west",
                "endpoint_url": "https://west.trustplane.local",
                "org_id": "org-us",
                "public_key_b64": west_pub_b64,
                "key_id": west_signer.key_id,
            },
        )
        assert r_enr.status_code == 200

        # West appends 1 entry and creates checkpoint seq=1
        west_fed.ledger.append({"event": "query", "status": "VERIFIED"})
        chk1 = west_fed.create_checkpoint(quorum_required=1)

        r_wit = client.post("/v1/federation/witness", json=chk1.to_dict())
        assert r_wit.status_code == 200
        cosigned = r_wit.json()
        assert cosigned["quorum_met"] is True
        assert len(cosigned["witnesses"]) == 1
        assert cosigned["witnesses"][0]["witness_node_id"] == "node-hub"

        # Verify witness via HTTP
        r_ver = client.post("/v1/federation/verify-witness", json={"checkpoint": cosigned})
        assert r_ver.status_code == 200
        assert r_ver.json()["valid"] is True
        assert r_ver.json()["status"] == "VERIFIED"

        # Offline verify matches
        off_res = verify_witness_checkpoint(cosigned)
        assert off_res.valid is True

        # Split-view equivocation at same height (different ledger / merkle root) -> HTTP 409 + quarantine
        forked_fed = FederationMeshManager(node_id="node-west", org_id="org-us", signer=west_signer)
        try:
            forked_fed.ledger.append({"event": "query", "status": "FORKED_VIEW"})
            forked_chk = forked_fed.create_checkpoint(quorum_required=1)
        finally:
            forked_fed.close()

        # Witnessing a split-view checkpoint returns HTTP 409 + quarantines node-west
        r_eqv = client.post("/v1/federation/witness", json={"checkpoint": forked_chk.to_dict()})
        assert r_eqv.status_code == 409
        eqv_body = r_eqv.json()
        assert eqv_body["valid"] is False
        assert eqv_body["status"] == "EQUIVOCATION_DETECTED"
        assert eqv_body["equivocation_detected"] is True
        assert eqv_body["alert"]["violation_type"] == "SPLIT_VIEW_SAME_HEIGHT"

        # Verify-witness against pinned key detects equivocation against stored prior checkpoint
        r_ver_eqv = client.post(
            "/v1/federation/verify-witness",
            json={"checkpoint": forked_chk.to_dict(), "trusted_peers": {"node-west": west_pub_b64}},
        )
        assert r_ver_eqv.status_code == 200
        assert r_ver_eqv.json()["valid"] is False
        assert r_ver_eqv.json()["status"] == "EQUIVOCATION_DETECTED"
        assert r_ver_eqv.json()["equivocation_detected"] is True

        # Verify-witness against manager peer registry rejects QUARANTINED peer as UNTRUSTED_NODE
        r_ver_q = client.post("/v1/federation/verify-witness", json={"checkpoint": chk1.to_dict()})
        assert r_ver_q.status_code == 200
        assert r_ver_q.json()["valid"] is False
        assert r_ver_q.json()["status"] == "UNTRUSTED_NODE"

        # Re-enrolling QUARANTINED peer must be rejected with 409
        r_reenroll = client.post(
            "/v1/federation/peers",
            json={
                "node_id": "node-west",
                "endpoint_url": "https://west.trustplane.local",
                "org_id": "org-us",
                "public_key_b64": west_pub_b64,
            },
        )
        assert r_reenroll.status_code == 409

        # Enroll clean peer node-east for CRL gossip tests
        east_signer = Ed25519KeyPair.generate(key_id="fed-node-east")
        east_pub_b64 = base64.b64encode(east_signer.public_key).decode("ascii")
        east_fed = FederationMeshManager(node_id="node-east", org_id="org-eu", signer=east_signer)
        try:
            assert (
                client.post(
                    "/v1/federation/peers",
                    json={
                        "node_id": "node-east",
                        "endpoint_url": "https://east.trustplane.local",
                        "org_id": "org-eu",
                        "public_key_b64": east_pub_b64,
                    },
                ).status_code
                == 200
            )

            # Publish via HTTP action="publish"
            r_pub = client.post(
                "/v1/federation/gossip-crl",
                json={
                    "action": "publish",
                    "revocations": [{"kind": "claim", "target_id": "CLM-123", "reason": "test"}],
                },
            )
            assert r_pub.status_code == 200
            assert r_pub.json()["schema"] == FEDERATION_CRL_GOSSIP_SCHEMA

            # Issue a delegation token on hub, then revoke it via CRL gossip from east!
            r_del = client.post(
                "/v1/delegation/issue",
                json={
                    "issuer_id": "exec",
                    "subject_id": "stream-agent",
                    "role": "finance_analyst",
                    "org_id": "org-us",
                    "allowed_concepts": ["concept.net_revenue"],
                    "execution_boundary": "read_only",
                },
            )
            assert r_del.status_code == 200
            del_chain = r_del.json()["chain"]
            tok_id = r_del.json()["token"]["token_id"]

            gossip_env = east_fed.publish_crl_gossip(
                [{"kind": "delegation_token", "target_id": tok_id, "reason": "compromised_agent"}]
            )

            # Tampered sig -> 403
            bad_env = gossip_env.to_dict()
            bad_env["signature_b64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
            assert client.post("/v1/federation/gossip-crl", json=bad_env).status_code == 403

            # Stale timestamp -> 409
            stale_gossip_ts = (datetime.now(UTC) - timedelta(hours=1)).replace(microsecond=0).isoformat()
            stale_env = east_fed.publish_crl_gossip(
                [{"kind": "claim", "target_id": "CLM-stale"}],
                issued_at_utc=stale_gossip_ts,
            )
            assert client.post("/v1/federation/gossip-crl", json=stale_env.to_dict()).status_code == 409

            # Valid gossip -> 200
            r_gossip_ok = client.post("/v1/federation/gossip-crl", json=gossip_env.to_dict())
            assert r_gossip_ok.status_code == 200
            assert r_gossip_ok.json()["accepted"] is True
            assert r_gossip_ok.json()["applied_count"] == 1

            # Replay -> 409
            assert client.post("/v1/federation/gossip-crl", json=gossip_env.to_dict()).status_code == 409

            # Verify delegation token revoked mid-stream via /v1/stream/govern
            r_strm = client.post(
                "/v1/stream/govern",
                json={
                    "stream_type": "token",
                    "concept_id": "concept.net_revenue",
                    "delegation_chain": del_chain,
                    "chunks": ["Revenue is $4.2M"],
                    "stream": False,
                },
            )
            assert r_strm.status_code == 200
            assert r_strm.json()["receipt"]["status"] == "ABORTED_REVOKED"
        finally:
            east_fed.close()
    finally:
        west_fed.close()


def test_http_stream_govern_sse_and_json_modes(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. SSE mode (stream=True) with split-chunk PII redaction
    r_sse = client.post(
        "/v1/stream/govern",
        json={
            "stream_type": "token",
            "execution_boundary": "read_only",
            "chunks": ["SSN is 123-45-", "6789 and email alice@example.com."],
            "stream": True,
        },
    )
    assert r_sse.status_code == 200
    assert r_sse.headers["content-type"].startswith("text/event-stream")
    assert r_sse.headers.get("traceparent", "").startswith("00-")
    assert r_sse.headers.get("cache-control") == "no-cache"
    assert r_sse.headers.get("x-accel-buffering") == "no"

    events = _parse_sse(r_sse.text)
    ev_names = [e[0] for e in events]
    assert ev_names[0] == "stream_started"
    assert "chunk" in ev_names
    assert ev_names[-1] == "receipt_checkpoint"
    assert "123-45-6789" not in r_sse.text
    assert "alice@example.com" not in r_sse.text

    receipt = events[-1][1]
    assert receipt["schema"] == STREAM_RECEIPT_SCHEMA
    assert receipt["status"] == "COMPLETED"
    assert receipt["zero_raw_pii"] is True
    assert receipt["zero_raw_audio"] is True
    ok, msg = verify_streaming_receipt(receipt)
    assert ok is True, msg

    # 2. SSE mode with ExecutionBoundary circuit breaker -> emits circuit_breaker event
    r_brk = client.post(
        "/v1/stream/govern",
        json={
            "stream_type": "tool_call",
            "execution_boundary": "read_only",
            "chunks": [
                {"kind": "tool_call", "content": {"tool_name": "read_metrics", "arguments": {}}},
                {"kind": "tool_call", "content": {"tool_name": "execute_sql", "arguments": {"sql": "DROP TABLE x"}}},
            ],
            "stream": True,
        },
    )
    assert r_brk.status_code == 200
    brk_events = _parse_sse(r_brk.text)
    brk_names = [e[0] for e in brk_events]
    assert "circuit_breaker" in brk_names
    assert brk_events[-1][0] == "receipt_checkpoint"
    assert brk_events[-1][1]["status"] == "ABORTED_BOUNDARY"

    # 3. JSON mode (stream=False)
    r_json = client.post(
        "/v1/stream/govern",
        json={
            "stream_type": "token",
            "chunks": ["Clean chunk 1", "Clean chunk 2"],
            "stream": False,
        },
    )
    assert r_json.status_code == 200
    assert r_json.headers.get("traceparent", "").startswith("00-")
    body = r_json.json()
    assert len(body["chunks"]) == 2
    assert body["receipt"]["status"] == "COMPLETED"
    ok_j, _ = verify_streaming_receipt(body["receipt"])
    assert ok_j is True


def test_cli_federation_and_stream_guard_commands(tmp_path: Path, capsys: object) -> None:
    state_a = tmp_path / "fed_a.db"
    receipt_a = tmp_path / "rec_a.db"
    state_b = tmp_path / "fed_b.db"
    receipt_b = tmp_path / "rec_b.db"
    chk_file = tmp_path / "chk.json"
    cosigned_file = tmp_path / "chk_cosigned.json"
    gossip_file = tmp_path / "gossip.json"

    # 1. federation status on Node A and Node B
    assert cli_main(["federation", "status", "--state-db", str(state_a), "--receipt-db", str(receipt_a)]) == 0
    st_a = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert st_a["public_key_b64"]

    assert cli_main(["federation", "status", "--state-db", str(state_b), "--receipt-db", str(receipt_b)]) == 0
    st_b = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]

    # 2. Node A creates checkpoint (override node_id via fedkey or witness directly? Wait: both default to node-cli!)
    # Use a distinct peer identity for Node B witness test
    peer_signer = Ed25519KeyPair.generate(key_id="fed-peer-b")
    peer_pub = base64.b64encode(peer_signer.public_key).decode("ascii")
    peer_fed = FederationMeshManager(node_id="node-peer-b", org_id="org-eu", signer=peer_signer)
    try:
        peer_fed.ledger.append({"event": "cli_test", "status": "VERIFIED"})
        peer_chk = peer_fed.create_checkpoint(quorum_required=1)
        chk_file.write_text(json.dumps(peer_chk.to_dict()), encoding="utf-8")
    finally:
        peer_fed.close()

    # Enroll node-peer-b on Node A
    rc_enr = cli_main(
        [
            "federation",
            "enroll",
            "--node-id",
            "node-peer-b",
            "--endpoint",
            "local://node-peer-b",
            "--pubkey-b64",
            peer_pub,
            "--org",
            "org-eu",
            "--state-db",
            str(state_a),
        ]
    )
    assert rc_enr == 0
    capsys.readouterr()  # type: ignore[attr-defined]

    # List peers
    assert cli_main(["federation", "peers", "--state-db", str(state_a)]) == 0
    peers_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert peers_out["count"] == 1

    # Node A witnesses peer checkpoint -> cosigned_file
    rc_wit = cli_main(
        [
            "federation",
            "witness",
            "--checkpoint",
            str(chk_file),
            "--out",
            str(cosigned_file),
            "--state-db",
            str(state_a),
            "--receipt-db",
            str(receipt_a),
        ]
    )
    assert rc_wit == 0
    capsys.readouterr()  # type: ignore[attr-defined]

    # verify-witness valid -> exit 0
    rc_vw_ok = cli_main(
        [
            "federation",
            "verify-witness",
            "--checkpoint",
            str(cosigned_file),
            "--state-db",
            str(state_a),
        ]
    )
    assert rc_vw_ok == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True  # type: ignore[attr-defined]

    # verify-witness tampered -> exit 1
    tampered_chk = json.loads(cosigned_file.read_text(encoding="utf-8"))
    tampered_chk["merkle_root"] = "0" * 64
    tampered_path = tmp_path / "chk_tampered.json"
    tampered_path.write_text(json.dumps(tampered_chk), encoding="utf-8")
    rc_vw_bad = cli_main(
        [
            "federation",
            "verify-witness",
            "--checkpoint",
            str(tampered_path),
            "--state-db",
            str(state_a),
        ]
    )
    assert rc_vw_bad == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]

    # gossip-crl publish & ingest
    rc_gp = cli_main(
        [
            "federation",
            "gossip-crl",
            "--publish",
            "--revoke-token",
            "TOK-abc",
            "--out",
            str(gossip_file),
            "--state-db",
            str(state_a),
        ]
    )
    assert rc_gp == 0
    env_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert env_out["lamport_seq"] == 1

    # Enroll Node A key on Node B and ingest gossip
    assert (
        cli_main(
            [
                "federation",
                "enroll",
                "--node-id",
                st_a["node_id"],
                "--endpoint",
                "local://node-cli",
                "--pubkey-b64",
                st_a["public_key_b64"],
                "--state-db",
                str(state_b),
            ]
        )
        == 0
    )
    capsys.readouterr()  # type: ignore[attr-defined]

    assert (
        cli_main(
            [
                "federation",
                "gossip-crl",
                "--envelope",
                str(gossip_file),
                "--state-db",
                str(state_b),
            ]
        )
        == 0
    )
    ingest_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert ingest_out["accepted"] is True

    # 3. trustplane stream-guard: COMPLETED -> exit 0; ABORTED_BOUNDARY -> exit 2
    rc_sg_ok = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "stream-guard",
            "--stream-type",
            "token",
            "--chunk",
            "SSN 123-45-",
            "--chunk",
            "6789",
            "--receipt-db",
            str(tmp_path / "sg_receipts.db"),
        ]
    )
    assert rc_sg_ok == 0
    sg_ok_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert sg_ok_out["receipt"]["status"] == "COMPLETED"
    assert sg_ok_out["receipt"]["total_pii_redactions"] == 1

    rc_sg_abort = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "stream-guard",
            "--stream-type",
            "tool_call",
            "--boundary",
            "read_only",
            "--chunk",
            json.dumps({"kind": "tool_call", "content": {"tool_name": "delete_ledger", "arguments": {}}}),
        ]
    )
    assert rc_sg_abort == 2
    sg_ab_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert sg_ab_out["receipt"]["status"] == "ABORTED_BOUNDARY"


def test_studio_tab6_zero_cdn_exports_and_v7_version_bump(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r_home = client.get("/")
    assert r_home.status_code == 200
    studio_html = r_home.text

    # Tab 6 + preserved historical Tab 4 & Tab 5 labels
    assert 'id="tab-federation"' in studio_html
    assert "Federation &amp; Stream Guard (v7.0.0)" in studio_html
    assert "switchTab('federation')" in studio_html
    assert 'id="panel-federation"' in studio_html
    assert "OKF-Exchange &amp; Delegation (v5.0.0)" in studio_html
    assert "Compliance &amp; Policy Replay (v6.0.0)" in studio_html
    assert "/.well-known/trustplane-keys.json" in studio_html
    assert "/v1/federation/witness" in studio_html
    assert "/v1/stream/govern" in studio_html
    assert "v7.0.0" in studio_html
    for pat in _ZERO_CDN_RES:
        assert not pat.search(studio_html)

    assert __version__ == "8.0.0"
    assert MESH_VERSION == "8.0.0"
    assert client.app.version == "8.0.0"  # type: ignore[union-attr]
    assert "FederationMeshManager" in semantic_trust_plane.__all__
    assert "StreamingSemanticGuard" in semantic_trust_plane.__all__
    assert "verify_witness_checkpoint" in semantic_trust_plane.__all__
    assert "verify_streaming_receipt" in semantic_trust_plane.__all__

    pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "8.0.0"' in pyproject_txt

    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "v7.0.0" in readme_txt
    assert "/v1/federation/" in readme_txt
    assert "/v1/stream/govern" in readme_txt

    docs_html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "v7.0.0" in docs_html
    for pat in _ZERO_CDN_RES:
        assert not pat.search(docs_html)
