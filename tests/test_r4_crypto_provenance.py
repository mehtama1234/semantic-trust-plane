from __future__ import annotations

import base64
import concurrent.futures
import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from semantic_trust_plane.crypto_provenance import (
    _L,
    _P,
    CosignAttestor,
    Ed25519KeyPair,
    SoftwareRekorLog,
    SoftwareTEEAttestor,
    TEEAttestor,
    sha256_hex,
)
from semantic_trust_plane.ledger import ReceiptLedger, verify_audit_bundle

# ---------------------------------------------------------------------------
# 1. Pure-Python RFC 8032 §7.1 Official Test Vectors 1, 2, 3 & Malleability
# ---------------------------------------------------------------------------

RFC8032_VECTORS = [
    # TEST 1 (empty message)
    (
        bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"",
        bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    ),
    # TEST 2 (1-byte message 0x72)
    (
        bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
        bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        b"\x72",
        bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    ),
    # TEST 3 (2-byte message 0xaf82)
    (
        bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
        bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        b"\xaf\x82",
        bytes.fromhex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    ),
]


@pytest.mark.parametrize("seed,expected_pub,msg,expected_sig", RFC8032_VECTORS)
def test_ed25519_rfc8032_test_vectors(
    seed: bytes, expected_pub: bytes, msg: bytes, expected_sig: bytes
) -> None:
    kp = Ed25519KeyPair.generate(seed, key_id="rfc8032-test")
    assert kp.public_key == expected_pub
    sig = kp.sign(msg)
    assert len(sig) == 64
    assert sig == expected_sig
    assert Ed25519KeyPair.verify(expected_pub, msg, sig) is True

    # Tamper detection: message, signature, and public key
    assert Ed25519KeyPair.verify(expected_pub, msg + b"\x00", sig) is False
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    assert Ed25519KeyPair.verify(expected_pub, msg, bytes(bad_sig)) is False
    bad_pub = bytearray(expected_pub)
    bad_pub[10] ^= 0x80
    assert Ed25519KeyPair.verify(bytes(bad_pub), msg, sig) is False


def test_ed25519_malleability_non_canonical_checks_and_public_jwk() -> None:
    seed, pub, msg, sig = RFC8032_VECTORS[0]
    kp = Ed25519KeyPair.generate(seed, key_id="audit-key-1")

    # 1. Non-canonical scalar malleability: S' = S + L (still < 2^256, satisfies [S']B = R + [k]A)
    s_int = int.from_bytes(sig[32:], "little")
    s_malleated = s_int + _L
    assert s_malleated < (1 << 256)
    malleated_sig = sig[:32] + s_malleated.to_bytes(32, "little")
    assert Ed25519KeyPair.verify(pub, msg, malleated_sig) is False

    # Boundary S == L must also be rejected
    assert Ed25519KeyPair.verify(pub, msg, sig[:32] + _L.to_bytes(32, "little")) is False

    # 2. Non-canonical point encoding (y >= p) in public_key or R
    non_canonical_y = _P.to_bytes(32, "little")
    assert Ed25519KeyPair.verify(non_canonical_y, msg, sig) is False
    assert Ed25519KeyPair.verify(pub, msg, non_canonical_y + sig[32:]) is False

    # Wrong lengths rejected cleanly
    assert Ed25519KeyPair.verify(pub[:31], msg, sig) is False
    assert Ed25519KeyPair.verify(pub, msg, sig[:63]) is False

    # 3. public_jwk() matches RFC 8037 OKP Ed25519 format
    jwk = kp.public_jwk()
    assert jwk["kty"] == "OKP"
    assert jwk["crv"] == "Ed25519"
    assert jwk["kid"] == "audit-key-1"
    expected_x = base64.urlsafe_b64encode(pub).rstrip(b"=").decode("ascii")
    assert jwk["x"] == expected_x


# ---------------------------------------------------------------------------
# 2. CosignAttestor & SoftwareRekorLog (in-toto v1, DSSE, RFC 6962, Live Mock)
# ---------------------------------------------------------------------------


def test_cosign_and_software_rekor_rfc6962_inclusion_and_tamper_detection() -> None:
    signer = Ed25519KeyPair.generate(b"\x11" * 32, key_id="cosign-signer")
    rekor_log = SoftwareRekorLog()
    cosign = CosignAttestor(mode="simulator", rekor_log=rekor_log)

    okf_atts = [
        {"concept_id": "concept.net_revenue", "okf_sha256": "a" * 64, "ossie_sha256": "b" * 64}
    ]
    # Append 5 entries so tree_size=5 yields a multi-step RFC 6962 inclusion_proof
    payloads: list[tuple[str, dict[str, Any]]] = []
    for i in range(5):
        root = sha256_hex(f"root-{i}".encode())
        cos_payload = cosign.attest_bundle(root, entry_count=i + 1, okf_attestations=okf_atts, signer=signer)
        payloads.append((root, cos_payload))

    target_root, target_payload = payloads[2]
    assert target_payload["mode"] == "simulator"
    dsse = target_payload["dsse_envelope"]
    assert dsse["payloadType"] == "application/vnd.in-toto+json"
    statement = json.loads(base64.b64decode(dsse["payload"]).decode("utf-8"))
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["digest"]["sha256"] == target_root
    assert statement["predicate"]["merkle_root"] == target_root

    rekor_entry = target_payload["rekor_entry"]
    assert rekor_entry["log_index"] == 2
    assert rekor_entry["tree_size"] == 3
    assert len(rekor_entry["inclusion_proof"]) >= 1

    ok, msg = CosignAttestor.verify_attestation(target_payload, target_root)
    assert ok is True, msg

    # Tamper detection checks
    # (a) Wrong expected_merkle_root
    bad_root_ok, _ = CosignAttestor.verify_attestation(target_payload, "f" * 64)
    assert bad_root_ok is False

    # (b) Tampered DSSE signature
    tampered_sig = copy.deepcopy(target_payload)
    raw_sig = bytearray(base64.b64decode(tampered_sig["dsse_envelope"]["signatures"][0]["sig"]))
    raw_sig[0] ^= 0xFF
    tampered_sig["dsse_envelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    assert CosignAttestor.verify_attestation(tampered_sig, target_root)[0] is False

    # (c) Tampered Rekor inclusion proof hash
    tampered_proof = copy.deepcopy(target_payload)
    tampered_proof["rekor_entry"]["inclusion_proof"][0] = "00" * 32
    assert CosignAttestor.verify_attestation(tampered_proof, target_root)[0] is False

    # (d) Tampered Rekor Signed Entry Timestamp (SET)
    tampered_set = copy.deepcopy(target_payload)
    raw_set = bytearray(base64.b64decode(tampered_set["rekor_entry"]["signed_entry_timestamp_b64"]))
    raw_set[-1] ^= 0x01
    tampered_set["rekor_entry"]["signed_entry_timestamp_b64"] = base64.b64encode(bytes(raw_set)).decode("ascii")
    assert CosignAttestor.verify_attestation(tampered_set, target_root)[0] is False


def test_cosign_live_rekor_httpx_mock_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    signer = Ed25519KeyPair.generate(b"\x22" * 32, key_id="cosign-live")
    captured: dict[str, Any] = {}

    def _rekor_handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content.decode("utf-8"))
        # Simulate Rekor v1 entry response using SoftwareRekorLog cryptographic fields
        dsse_env = json.loads(captured["body"]["spec"]["proposedContent"]["envelope"])
        sim_entry = SoftwareRekorLog().append_dsse(dsse_env)
        return httpx.Response(
            201,
            json={
                sim_entry["entry_digest"]: {
                    "logID": "rekor-live-id-1",
                    "logIndex": sim_entry["log_index"],
                    "logPublicKey": sim_entry["log_public_key_b64"],
                    "verification": {
                        "signedEntryTimestamp": sim_entry["signed_entry_timestamp_b64"],
                        "inclusionProof": {
                            "logIndex": sim_entry["log_index"],
                            "treeSize": sim_entry["tree_size"],
                            "rootHash": sim_entry["root_hash"],
                            "hashes": sim_entry["inclusion_proof"],
                        },
                    },
                }
            },
            request=request,
        )

    mock_transport = httpx.MockTransport(_rekor_handler)
    real_client = httpx.Client

    def _client_factory(*args: Any, **kwargs: Any) -> httpx.Client:
        return real_client(transport=mock_transport)

    monkeypatch.setenv("SIGSTORE_REKOR_URL", "https://rekor.mock.local")
    monkeypatch.setattr("semantic_trust_plane.crypto_provenance.httpx.Client", _client_factory)

    cosign = CosignAttestor(mode="live")
    root = "c" * 64
    res = cosign.attest_bundle(root, entry_count=2, okf_attestations=[], signer=signer)
    assert res["mode"] == "live"
    assert captured["url"] == "https://rekor.mock.local/api/v1/log/entries"
    assert captured["body"]["kind"] == "dsse"
    ok, msg = CosignAttestor.verify_attestation(res, root)
    assert ok is True, msg

    # Fail-closed when mode="live" and SIGSTORE_REKOR_URL is missing
    monkeypatch.delenv("SIGSTORE_REKOR_URL", raising=False)
    cosign_missing = CosignAttestor(rekor_url=None, mode="live")
    with pytest.raises(RuntimeError, match="requires SIGSTORE_REKOR_URL"):
        cosign_missing.attest_bundle(root, entry_count=1, okf_attestations=[], signer=signer)

    # Fail-closed when mode="live" and Rekor endpoint is unreachable
    def _down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("rekor unreachable", request=request)

    monkeypatch.setattr(
        "semantic_trust_plane.crypto_provenance.httpx.Client",
        lambda *a, **kw: real_client(transport=httpx.MockTransport(_down_handler)),
    )
    cosign_down = CosignAttestor(rekor_url="https://rekor.down.local", mode="live")
    with pytest.raises(httpx.ConnectError):
        cosign_down.attest_bundle(root, entry_count=1, okf_attestations=[], signer=signer)


# ---------------------------------------------------------------------------
# 3. TEEAttestor & SoftwareTEEAttestor (report_data binding & Live Mock)
# ---------------------------------------------------------------------------


def test_tee_attestor_report_data_binding_and_tamper_detection() -> None:
    tee = TEEAttestor(mode="simulator", tee_type="tdx-sim")
    root = "d" * 64
    okf_shas = ["2" * 64, "1" * 64]
    ossie_shas = ["4" * 64, "3" * 64]

    quote = tee.bind_proof(root, okf_shas, ossie_shas, nonce="fixed-nonce-01")
    assert quote["mode"] == "simulator"
    assert quote["tee_type"] == "tdx-sim"

    # Order-independent verification (sorted okf/ossie sha lists)
    ok, msg = TEEAttestor.verify_proof(quote, root, list(reversed(okf_shas)), list(reversed(ossie_shas)))
    assert ok is True, msg

    # Tamper detection on root, OKF digest, Ossie digest, and enclave signature
    assert TEEAttestor.verify_proof(quote, "e" * 64, okf_shas, ossie_shas)[0] is False
    assert TEEAttestor.verify_proof(quote, root, ["9" * 64], ossie_shas)[0] is False
    assert TEEAttestor.verify_proof(quote, root, okf_shas, ["9" * 64])[0] is False

    bad_quote = copy.deepcopy(quote)
    bad_quote["measurement"] = "0" * 64
    assert TEEAttestor.verify_proof(bad_quote, root, okf_shas, ossie_shas)[0] is False


def test_tee_live_endpoint_httpx_mock_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    enclave_sim = SoftwareTEEAttestor(tee_type="snp-live")
    captured: dict[str, Any] = {}

    def _tee_handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        req_body = json.loads(request.content.decode("utf-8"))
        captured["body"] = req_body
        q = enclave_sim.quote(req_body["report_data"], req_body["nonce"])
        q["mode"] = "live"
        return httpx.Response(200, json=q, request=request)

    real_client = httpx.Client
    monkeypatch.setenv("TEE_ATTESTATION_ENDPOINT", "https://tee.mock.local/attest")
    monkeypatch.setattr(
        "semantic_trust_plane.crypto_provenance.httpx.Client",
        lambda *a, **kw: real_client(transport=httpx.MockTransport(_tee_handler)),
    )

    tee = TEEAttestor(mode="live", tee_type="snp-live")
    root = "a" * 64
    okf_shas = ["b" * 64]
    ossie_shas = ["c" * 64]
    proof = tee.bind_proof(root, okf_shas, ossie_shas, nonce="live-nonce")
    assert proof["mode"] == "live"
    assert captured["url"] == "https://tee.mock.local/attest"
    assert captured["body"]["tee_type"] == "snp-live"
    assert TEEAttestor.verify_proof(proof, root, okf_shas, ossie_shas)[0] is True

    # Fail-closed when mode="live" and endpoint missing
    monkeypatch.delenv("TEE_ATTESTATION_ENDPOINT", raising=False)
    tee_missing = TEEAttestor(endpoint_url=None, mode="live")
    with pytest.raises(RuntimeError, match="requires TEE_ATTESTATION_ENDPOINT"):
        tee_missing.bind_proof(root, okf_shas, ossie_shas)

    # Fail-closed when mode="live" and endpoint unreachable
    def _tee_fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, json={"error": "bad gateway"}, request=request)

    monkeypatch.setattr(
        "semantic_trust_plane.crypto_provenance.httpx.Client",
        lambda *a, **kw: real_client(transport=httpx.MockTransport(_tee_fail)),
    )
    tee_down = TEEAttestor(endpoint_url="https://tee.down.local/attest", mode="live")
    with pytest.raises(httpx.HTTPStatusError):
        tee_down.bind_proof(root, okf_shas, ossie_shas)


# ---------------------------------------------------------------------------
# 4. ReceiptLedger Thread Safety, Provenance Export & Legacy Compatibility
# ---------------------------------------------------------------------------


def test_receipt_ledger_thread_safety_concurrent_appends(tmp_path: Path) -> None:
    ledger = ReceiptLedger(sqlite_path=tmp_path / "concurrent_ledger.sqlite")

    def _worker(tid: int) -> None:
        for seq in range(25):
            ledger.append(
                {
                    "event": "concurrent_test",
                    "thread": tid,
                    "seq": seq,
                    "concept_id": "concept.net_revenue",
                    "okf_sha256": "a" * 64,
                    "ossie_sha256": "b" * 64,
                }
            )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, t) for t in range(8)]
        for fut in futures:
            fut.result()

    entries = ledger.entries
    assert len(entries) == 200
    assert [e["index"] for e in entries] == list(range(200))
    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    ledger.close()


def test_audit_bundle_provenance_v1_and_legacy_v1_compatibility(tmp_path: Path) -> None:
    ledger = ReceiptLedger()
    ledger.append(
        {
            "event": "query",
            "status": "VERIFIED",
            "concept_id": "concept.net_revenue",
            "okf_sha256": "1" * 64,
            "ossie_sha256": "2" * 64,
        }
    )
    ledger.append(
        {
            "event": "federated_query",
            "status": "VERIFIED",
            "sub_receipts": [
                {
                    "concept_id": "concept.inventory_at_risk",
                    "okf_sha256": "3" * 64,
                    "ossie_sha256": "4" * 64,
                }
            ],
        }
    )

    # 1. Legacy v1 bundle (no provenance) passes verify_audit_bundle(), fails require_provenance=True
    legacy_bundle = ledger.export_audit_bundle()
    assert "provenance" not in legacy_bundle
    ok_legacy, _ = verify_audit_bundle(legacy_bundle)
    assert ok_legacy is True
    req_legacy_ok, req_legacy_msg = verify_audit_bundle(legacy_bundle, require_provenance=True)
    assert req_legacy_ok is False
    assert "missing required" in req_legacy_msg.lower()

    # 2. Full provenance v1 bundle (Ed25519 + Cosign + TEE)
    signer = Ed25519KeyPair.generate(b"\x44" * 32, key_id="bundle-auditor-key")
    cosign = CosignAttestor(mode="simulator")
    tee = TEEAttestor(mode="simulator")
    dest = tmp_path / "audit_bundle_provenance.json"

    prov_bundle = ledger.export_audit_bundle(
        dest_path=dest,
        signer=signer,
        cosign_attestor=cosign,
        tee_attestor=tee,
    )
    assert dest.exists()
    assert prov_bundle["provenance"]["schema"] == "semantic-trust-plane.provenance.v1"
    assert {"ed25519", "cosign", "tee"} <= set(prov_bundle["provenance"])

    ok_prov, prov_msg = verify_audit_bundle(prov_bundle, require_provenance=True)
    assert ok_prov is True, prov_msg
    assert "ed25519" in prov_msg and "cosign" in prov_msg and "tee" in prov_msg

    # 3. Tamper detection across each provenance layer
    # (a) Tamper Ed25519 signature
    b_ed = copy.deepcopy(prov_bundle)
    b_ed["provenance"]["ed25519"]["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    assert verify_audit_bundle(b_ed, require_provenance=True)[0] is False

    # (b) Tamper Cosign DSSE payload
    b_cos = copy.deepcopy(prov_bundle)
    b_cos["provenance"]["cosign"]["dsse_envelope"]["payload"] = base64.b64encode(b"{}").decode("ascii")
    assert verify_audit_bundle(b_cos, require_provenance=True)[0] is False

    # (c) Tamper TEE report_data
    b_tee = copy.deepcopy(prov_bundle)
    b_tee["provenance"]["tee"]["report_data"] = "0" * 64
    assert verify_audit_bundle(b_tee, require_provenance=True)[0] is False

    # (d) Tamper provenance schema version
    b_schema = copy.deepcopy(prov_bundle)
    b_schema["provenance"]["schema"] = "semantic-trust-plane.provenance.v99"
    assert verify_audit_bundle(b_schema, require_provenance=True)[0] is False
