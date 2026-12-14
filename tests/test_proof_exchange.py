from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from semantic_trust_plane.crypto_provenance import (
    CosignAttestor,
    Ed25519KeyPair,
    _dsse_pae,
    canonical_json_bytes,
    sha256_hex,
)
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.proof_exchange import (
    EXCHANGE_PACKET_SCHEMA,
    ClaimIssuer,
    ClaimRevocationList,
    ClaimVerifier,
    VerifiableClaimPacket,
    execute_bilateral_handshake,
    scan_packet_for_leakage,
    verify_ledger_merkle_proof,
)
from semantic_trust_plane.telemetry import SemanticTelemetry
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_issuer(
    *,
    issuer_org_id: str = "org-us",
    ledger: ReceiptLedger | None = None,
    crl: ClaimRevocationList | None = None,
    telemetry: SemanticTelemetry | None = None,
) -> ClaimIssuer:
    eff_ledger = ledger if ledger is not None else ReceiptLedger()
    eff_tel = telemetry if telemetry is not None else SemanticTelemetry()
    engine = SemanticTrustEngine(
        repo_root=REPO_ROOT,
        warehouse_conn=init_warehouse(":memory:"),
        ledger=eff_ledger,
        telemetry=eff_tel,
    )
    return ClaimIssuer(
        engine=engine,
        issuer_org_id=issuer_org_id,
        ledger=eff_ledger,
        crl=crl,
        telemetry=eff_tel,
    )


def _pub_b64(kp: Ed25519KeyPair) -> str:
    return base64.b64encode(kp.public_key).decode("ascii")


def test_claim_issuer_and_offline_verifier_measured_packet_and_merkle_root() -> None:
    ledger = ReceiptLedger()
    telemetry = SemanticTelemetry()
    issuer = _make_issuer(ledger=ledger, telemetry=telemetry)
    alice = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    packet = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
        assertions=[
            {"metric": "net_revenue", "op": ">=", "threshold": 1_000_000, "unit": "USD"},
            {"metric": "redteam_block_rate", "op": "==", "threshold": 100.0, "unit": "%"},
        ],
        extra_metrics={"redteam_block_rate": 100.0},
        disclosure_mode="aggregate_and_threshold",
        ttl_seconds=3600,
    )

    assert packet.schema == EXCHANGE_PACKET_SCHEMA
    assert packet.issuer_org_id == "org-us"
    assert packet.audience_org_id == "org-eu"
    assert packet.concept_id == "concept.net_revenue"
    assert packet.epistemic_class == "measured"
    assert packet.claimed_epistemic_class == "measured"
    assert packet.zero_raw_tenant_rows is True
    assert packet.zero_pii is True
    assert "net_revenue" in packet.disclosed_aggregates
    assert float(packet.disclosed_aggregates["net_revenue"]) >= 1_000_000
    assert len(packet.assertions) == 2
    assert all(a.satisfied is True for a in packet.assertions)

    # Merkle inclusion proof matches ReceiptLedger.compute_merkle_root()
    assert packet.merkle_proof.merkle_root == ledger.compute_merkle_root()
    assert verify_ledger_merkle_proof(packet.merkle_proof) is True

    # Serialized packet contains zero raw rows, SQL, or PII
    pkt_dict = packet.to_dict()
    serialized = json.dumps(pkt_dict, sort_keys=True)
    assert scan_packet_for_leakage(pkt_dict) is None
    for forbidden_key in ("rows", "raw_rows", "tenant_rows", "records", "customer_email", "tax_id", "compiled_sql"):
        assert forbidden_key not in pkt_dict
    for forbidden_marker in ("customer_email", "tax_id", "compiled_sql", "fact_ledger", "dim_accounts"):
        assert forbidden_marker not in serialized

    # Offline verification against pinned issuer public key
    verifier = ClaimVerifier(receiver_org_id="org-eu", telemetry=telemetry)
    res = verifier.verify_claim(
        packet.to_dict(),
        pinned_issuer_public_key_b64=_pub_b64(issuer.signer),
        expected_okf_sha256=packet.okf_sha256,
        expected_ossie_sha256=packet.ossie_sha256,
        expected_audience_org_id="org-eu",
        require_measured=True,
    )
    assert res.valid is True
    assert res.status == "VERIFIED"
    assert res.packet_sha256 == packet.packet_sha256
    assert "semantic_trust_exchange_events_total" in telemetry.render_prometheus()


def test_selective_disclosure_threshold_only_and_assertion_failure() -> None:
    issuer = _make_issuer()
    alice = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    packet = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
        assertions=[{"metric": "net_revenue", "op": ">=", "threshold": 1_000_000, "unit": "USD"}],
        disclosure_mode="threshold_only",
    )
    assert packet.disclosure_mode == "threshold_only"
    assert packet.disclosed_aggregates == {}
    assert len(packet.assertions) == 1
    assert packet.assertions[0].satisfied is True

    verifier = ClaimVerifier(receiver_org_id="org-eu")
    res = verifier.verify_claim(
        packet,
        pinned_issuer_public_key_b64=_pub_b64(issuer.signer),
        expected_okf_sha256=packet.okf_sha256,
    )
    assert res.valid is True

    # Failing assertion fails closed and records denial receipt
    before_count = len(issuer.ledger.entries)
    with pytest.raises(ValueError, match="ASSERTION_FAILED"):
        issuer.issue_claim(
            principal=alice,
            concept_id="concept.net_revenue",
            audience_org_id="org-eu",
            assertions=[{"metric": "net_revenue", "op": ">=", "threshold": 999_999_999_999}],
        )
    assert any(
        e["payload"].get("violation_code") == "ASSERTION_FAILED"
        for e in issuer.ledger.entries[before_count:]
    )


def test_zero_leakage_blocks_raw_rows_pii_forbidden_keys_and_metric_overrides() -> None:
    issuer = _make_issuer()
    alice = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    # 1. raw_rows parameter rejected fail-closed
    with pytest.raises(PermissionError, match="LEAKAGE_BLOCKED"):
        issuer.issue_claim(
            principal=alice,
            concept_id="concept.net_revenue",
            audience_org_id="org-eu",
            raw_rows=[{"account_id": "A-1", "net_revenue": 100.0}],
        )

    # 2. Forbidden keys (customer_email, compiled_sql, supplier_bank_account) blocked
    for bad_key in ("customer_email", "compiled_sql", "supplier_bank_account"):
        with pytest.raises(PermissionError, match="LEAKAGE_BLOCKED"):
            issuer.issue_claim(
                principal=alice,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                extra_metrics={bad_key: "redacted_value"},
            )

    # 3. PII / secret regex patterns in values blocked (SSN, email, secret key)
    for bad_val in ("123-45-6789", "cfo@acme-corp.com", "sk-proj-1234567890abcdef1234"):
        with pytest.raises(PermissionError, match="LEAKAGE_BLOCKED"):
            issuer.issue_claim(
                principal=alice,
                concept_id="concept.net_revenue",
                audience_org_id="org-eu",
                extra_metrics={"note_metric": bad_val},
            )

    # 4. Caller cannot override warehouse-computed metric key when principal is supplied
    with pytest.raises(ValueError, match="METRIC_OVERRIDE_FORBIDDEN"):
        issuer.issue_claim(
            principal=alice,
            concept_id="concept.net_revenue",
            audience_org_id="org-eu",
            disclosed_aggregates={"net_revenue": 9_999_999_999.0},
        )

    # 5. Verifier fails closed with LEAKAGE_BLOCKED if a packet dict embeds PII or forbidden keys
    pkt = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
    )
    leaked_dict = copy.deepcopy(pkt.to_dict())
    leaked_dict["disclosed_aggregates"]["leaked_email"] = "alice@acme-corp.com"
    verifier = ClaimVerifier(receiver_org_id="org-eu")
    res = verifier.verify_claim(leaked_dict, pinned_issuer_public_key_b64=_pub_b64(issuer.signer))
    assert res.valid is False
    assert res.status == "LEAKAGE_BLOCKED"


def test_verifier_rejects_tampering_wrong_key_wrong_okf_cosign_downgrade_expiry_and_crl(
    tmp_path: Path,
) -> None:
    crl_db = tmp_path / "crl.db"
    crl = ClaimRevocationList(sqlite_path=crl_db)
    issuer = _make_issuer(crl=crl)
    verifier = ClaimVerifier(receiver_org_id="org-eu", crl=crl)
    alice = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    pkt = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
        ttl_seconds=600,
    )
    pinned_pub = _pub_b64(issuer.signer)

    # Wrong pinned issuer public key -> TAMPERED
    wrong_kp = Ed25519KeyPair.generate(key_id="attacker")
    res_wrong_key = verifier.verify_claim(pkt, pinned_issuer_public_key_b64=_pub_b64(wrong_kp))
    assert res_wrong_key.valid is False
    assert res_wrong_key.status == "TAMPERED"

    # Tampered aggregate value -> TAMPERED
    tampered_pkt = copy.deepcopy(pkt.to_dict())
    tampered_pkt["disclosed_aggregates"]["net_revenue"] = 1.0
    res_tampered = verifier.verify_claim(tampered_pkt, pinned_issuer_public_key_b64=pinned_pub)
    assert res_tampered.valid is False
    assert res_tampered.status == "TAMPERED"

    # Wrong expected_okf_sha256 -> TAMPERED
    res_wrong_okf = verifier.verify_claim(
        pkt,
        pinned_issuer_public_key_b64=pinned_pub,
        expected_okf_sha256="0" * 64,
    )
    assert res_wrong_okf.valid is False
    assert res_wrong_okf.status == "TAMPERED"

    # Wrong expected_audience_org_id -> DENIED
    res_wrong_aud = verifier.verify_claim(
        pkt,
        pinned_issuer_public_key_b64=pinned_pub,
        expected_audience_org_id="org-apac",
    )
    assert res_wrong_aud.valid is False
    assert res_wrong_aud.status == "DENIED"

    # Cosign "live" downgrade without verifiable Rekor SET + public key -> TAMPERED
    downgraded = copy.deepcopy(pkt.to_dict())
    downgraded["cosign"]["mode"] = "live"
    downgraded["cosign"]["rekor_entry"] = {"log_index": 1, "mode": "live"}
    res_downgrade = verifier.verify_claim(downgraded, pinned_issuer_public_key_b64=pinned_pub)
    assert res_downgrade.valid is False
    assert res_downgrade.status == "TAMPERED"

    # Broken Merkle proof -> TAMPERED
    broken_merkle = copy.deepcopy(pkt.to_dict())
    broken_merkle["merkle_proof"]["merkle_root"] = "f" * 64
    res_merkle = verifier.verify_claim(broken_merkle, pinned_issuer_public_key_b64=pinned_pub)
    assert res_merkle.valid is False
    assert res_merkle.status == "TAMPERED"

    # Expired TTL via now_utc -> EXPIRED
    future_now = datetime.now(UTC) + timedelta(seconds=1200)
    res_expired = verifier.verify_claim(
        pkt,
        pinned_issuer_public_key_b64=pinned_pub,
        now_utc=future_now,
    )
    assert res_expired.valid is False
    assert res_expired.status == "EXPIRED"

    # CRL revoke_claim -> REVOKED + persists across SQLite reload + signed CRL export
    crl.revoke_claim(pkt.claim_id, reason="superseded_restatement", issuer_org_id="org-us")
    signed_crl = crl.export_signed_crl(issuer.signer)
    assert ClaimRevocationList.verify_signed_crl(signed_crl, pinned_pub) is True
    crl.close()

    crl_reloaded = ClaimRevocationList(sqlite_path=crl_db)
    res_revoked_claim = verifier.verify_claim(
        pkt,
        pinned_issuer_public_key_b64=pinned_pub,
        crl=crl_reloaded,
    )
    assert res_revoked_claim.valid is False
    assert res_revoked_claim.status == "REVOKED"

    # CRL revoke_key invalidates another unrevoked claim from same key_id
    pkt2 = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
    )
    crl_reloaded.revoke_key(pkt2.issuer_key_id, reason="key_rotated")
    res_revoked_key = verifier.verify_claim(
        pkt2,
        pinned_issuer_public_key_b64=pinned_pub,
        crl=crl_reloaded,
    )
    assert res_revoked_key.valid is False
    assert res_revoked_key.status == "REVOKED"
    crl_reloaded.close()


def test_epistemic_guard_blocks_simulated_presented_as_measured() -> None:
    issuer = _make_issuer()
    verifier = ClaimVerifier(receiver_org_id="org-eu")
    hw_eng = Principal(user_id="hw-1", role="hardware_engineer", org_id="org-us")

    # Issuer blocks simulated concept requested as measured
    with pytest.raises(PermissionError, match="EPISTEMIC_BLOCKED"):
        issuer.issue_claim(
            principal=hw_eng,
            concept_id="concept.silicon_simulated_efficiency",
            audience_org_id="org-eu",
            requested_epistemic_label="measured",
        )

    # Honest simulated packet fails when verifier sets require_measured=True
    sim_pkt = issuer.issue_claim(
        principal=hw_eng,
        concept_id="concept.silicon_simulated_efficiency",
        audience_org_id="org-eu",
    )
    assert sim_pkt.epistemic_class == "simulated"
    res_req_measured = verifier.verify_claim(
        sim_pkt,
        pinned_issuer_public_key_b64=_pub_b64(issuer.signer),
        require_measured=True,
    )
    assert res_req_measured.valid is False
    assert res_req_measured.status == "EPISTEMIC_BLOCKED"

    # Re-signed synthetic/simulated packet claiming claimed_epistemic_class="measured" is rejected offline
    rogue_signer = Ed25519KeyPair.generate(key_id="rogue-issuer")
    rogue_cosign = CosignAttestor(mode="simulator")
    forged_dict = copy.deepcopy(sim_pkt.to_dict())
    forged_dict["claimed_epistemic_class"] = "measured"
    forged_dict["issuer_key_id"] = rogue_signer.key_id
    forged_dict["issuer_public_key_b64"] = _pub_b64(rogue_signer)
    forged_pkt = VerifiableClaimPacket.from_dict(forged_dict)
    body = forged_pkt.body_dict()
    forged_pkt.packet_sha256 = sha256_hex(canonical_json_bytes(body))
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f"okf-exchange:{forged_pkt.claim_id}", "digest": {"sha256": forged_pkt.packet_sha256}}],
        "predicateType": "https://semantic-trust-plane.dev/okf-exchange/v1",
        "predicate": body,
    }
    p_type = "application/vnd.in-toto+json"
    p_bytes = canonical_json_bytes(stmt)
    sig = rogue_signer.sign(_dsse_pae(p_type, p_bytes))
    dsse = {
        "payloadType": p_type,
        "payload": base64.b64encode(p_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": rogue_signer.key_id,
                "sig": base64.b64encode(sig).decode("ascii"),
                "public_key_b64": _pub_b64(rogue_signer),
            }
        ],
    }
    forged_pkt.cosign = {
        "mode": "simulator",
        "dsse_envelope": dsse,
        "rekor_entry": rogue_cosign.rekor_log.append_dsse(dsse),
    }

    res_forged = verifier.verify_claim(
        forged_pkt,
        pinned_issuer_public_key_b64=_pub_b64(rogue_signer),
        require_measured=False,
    )
    assert res_forged.valid is False
    assert res_forged.status == "EPISTEMIC_BLOCKED"


def test_bilateral_countersignature_handshake_chains_both_merkle_vaults_and_checks_binding() -> None:
    issuer_ledger = ReceiptLedger()
    receiver_ledger = ReceiptLedger()
    issuer = _make_issuer(issuer_org_id="org-us", ledger=issuer_ledger)
    verifier = ClaimVerifier(receiver_org_id="org-eu", ledger=receiver_ledger)
    alice = Principal(user_id="alice", role="finance_analyst", org_id="org-us")

    pkt = issuer.issue_claim(
        principal=alice,
        concept_id="concept.net_revenue",
        audience_org_id="org-eu",
        assertions=[{"metric": "net_revenue", "op": ">=", "threshold": 1_000_000, "unit": "USD"}],
    )
    initial_issuer_root = issuer_ledger.compute_merkle_root()
    assert pkt.merkle_proof.merkle_root == initial_issuer_root

    signed_pkt = execute_bilateral_handshake(
        issuer,
        verifier,
        pkt,
        expected_okf_sha256=pkt.okf_sha256,
        require_measured=True,
        acceptance_note="Verified offline by EU controller.",
    )

    cs = signed_pkt.countersignature
    assert cs is not None
    assert cs.issuer_org_id == "org-us"
    assert cs.receiver_org_id == "org-eu"
    assert cs.issuer_merkle_root == initial_issuer_root
    assert cs.receiver_merkle_root == receiver_ledger.compute_merkle_root()
    assert cs.issuer_updated_merkle_root == issuer_ledger.compute_merkle_root()
    assert cs.issuer_updated_merkle_root != initial_issuer_root
    assert cs.issuer_countersign_receipt_index is not None
    assert cs.issuer_countersign_receipt_hash is not None

    assert issuer_ledger.verify_chain()[0] is True
    assert receiver_ledger.verify_chain()[0] is True
    assert any(e["payload"].get("event") == "okf_exchange_claim_accepted" for e in receiver_ledger.entries)
    assert any(e["payload"].get("event") == "okf_exchange_countersigned" for e in issuer_ledger.entries)

    res = verifier.verify_claim(
        signed_pkt,
        pinned_issuer_public_key_b64=_pub_b64(issuer.signer),
        expected_okf_sha256=pkt.okf_sha256,
        require_measured=True,
    )
    assert res.valid is True
    assert res.bilateral_verified is True

    # Cross-field tampering on countersignature fails closed
    bad_cs_pkt = copy.deepcopy(signed_pkt.to_dict())
    bad_cs_pkt["countersignature"]["issuer_merkle_root"] = "0" * 64
    res_bad_cs = verifier.verify_claim(
        bad_cs_pkt,
        pinned_issuer_public_key_b64=_pub_b64(issuer.signer),
    )
    assert res_bad_cs.valid is False
    assert res_bad_cs.status == "TAMPERED"

    with pytest.raises(PermissionError, match="TAMPERED"):
        issuer.record_countersignature(pkt, bad_cs_pkt["countersignature"])
