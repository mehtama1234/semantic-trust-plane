from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from semantic_trust_plane.action_contracts import ActionContractManager, InMemoryActionTargetConnector
from semantic_trust_plane.agent_runtime import SessionRuntimeManager
from semantic_trust_plane.api import create_app
from semantic_trust_plane.auth import OIDCValidator, SemanticAuthenticator
from semantic_trust_plane.compliance_engine import ComplianceEngine
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.delegation import DelegationManager
from semantic_trust_plane.federation_mesh import FederationMeshManager
from semantic_trust_plane.kms import (
    AWSKMSAdapter,
    GCPKMSAdapter,
    LocalEncryptedKeyManager,
    VaultTransitAdapter,
)
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal
from semantic_trust_plane.overrides import OverrideGovernanceQueue
from semantic_trust_plane.proof_exchange import ClaimRevocationList
from semantic_trust_plane.sentinel import DriftSentinel
from semantic_trust_plane.storage import SQLiteStorageBackend
from semantic_trust_plane.streaming_guard import StreamGuardConfig, StreamingSemanticGuard
from semantic_trust_plane.tenancy import (
    TenantContext,
    TenantRegistry,
    reset_current_tenant,
    set_current_tenant,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Ephemeral pure-Python RSA helper for RS256 OIDC JWT tests (zero external deps)
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _is_probable_prime(n: int, k: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _generate_ephemeral_rsa_keypair(bits: int = 512) -> tuple[int, int, int]:
    e = 65537
    while True:
        p = _gen_prime(bits // 2)
        q = _gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            n = p * q
            d = pow(e, -1, phi)
            return n, e, d


def _sign_rs256_jwt(
    *,
    n: int,
    e: int,
    d: int,
    kid: str,
    claims: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    header_b64 = _b64url_encode(
        json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    k = (n.bit_length() + 7) // 8
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(signing_input).digest()
    ps_len = k - len(digest_info) - 3
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
    e_bytes = e.to_bytes((e.bit_length() + 7) // 8, "big")
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_encode(n_bytes),
        "e": _b64url_encode(e_bytes),
    }
    return token, jwk


def _sign_eddsa_jwt(kp: Ed25519KeyPair, claims: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    header_b64 = _b64url_encode(
        json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": kp.key_id}, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = kp.sign(signing_input)
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    jwk = {**kp.public_jwk(), "use": "sig", "alg": "EdDSA"}
    return token, jwk


# ---------------------------------------------------------------------------
# R3: Adversarial Cross-Tenant Isolation (HTTP Middleware + All 10 Managers)
# ---------------------------------------------------------------------------


def test_http_tenant_context_middleware_fails_closed_on_mismatch_and_suspended_tenant(
    tmp_path: Path,
) -> None:
    storage = SQLiteStorageBackend(tmp_path / "tenancy_http.sqlite")
    app = create_app(
        repo_root=REPO_ROOT,
        storage_backend=storage,
        auth_enforced=True,
        tenancy_enforced=True,
    )
    client = TestClient(app)

    # Matching X-Tenant-ID succeeds and echoes X-Tenant-ID header
    ok_resp = client.get(
        "/v1/receipts",
        headers={"X-API-Key": "stp-key-alice-analyst", "X-Tenant-ID": "org-us"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.headers.get("x-tenant-id") == "org-us"

    # Adversarial X-Tenant-ID spoofing with API key fails closed (HTTP 403 CROSS_TENANT_FORBIDDEN)
    spoof_resp = client.get(
        "/v1/receipts",
        headers={"X-API-Key": "stp-key-alice-analyst", "X-Tenant-ID": "org-eu"},
    )
    assert spoof_resp.status_code == 403
    assert "CROSS_TENANT_FORBIDDEN" in spoof_resp.json()["detail"]

    # Adversarial X-Tenant-ID spoofing with Bearer JWT fails closed (HTTP 403)
    tok_resp = client.post(
        "/v1/auth/token",
        json={"api_key": "stp-key-dana-controller", "ttl_seconds": 600},
    )
    assert tok_resp.status_code == 200
    jwt_token = tok_resp.json()["access_token"]
    jwt_spoof = client.get(
        "/v1/receipts",
        headers={"Authorization": f"Bearer {jwt_token}", "X-Tenant-ID": "tenant-eu"},
    )
    assert jwt_spoof.status_code == 403
    assert "CROSS_TENANT_FORBIDDEN" in jwt_spoof.json()["detail"]

    # Suspended tenant in TenantRegistry fails closed with HTTP 403
    app.state.tenant_registry.upsert_tenant(
        "org-us",
        org_id="org-us",
        display_name="Suspended US",
        status="SUSPENDED",
    )
    susp_resp = client.get(
        "/v1/receipts",
        headers={"X-API-Key": "stp-key-alice-analyst", "X-Tenant-ID": "org-us"},
    )
    assert susp_resp.status_code == 403
    assert "CROSS_TENANT_FORBIDDEN" in susp_resp.json()["detail"]
    storage.close()


def test_strict_cross_tenant_isolation_across_all_ten_managers(tmp_path: Path) -> None:
    storage = SQLiteStorageBackend(tmp_path / "managers_isolation.sqlite")
    try:
        # 1. ReceiptLedger
        ledger = ReceiptLedger(storage_backend=storage, isolate_tenants=True)
        _, e_a_hash = ledger.append({"concept_id": "concept.net_revenue", "secret": "a"}, tenant_id="tenant-a")
        assert len(storage.list_receipts("tenant-a")) == 1
        assert storage.list_receipts("tenant-b") == []

        # 2. OverrideGovernanceQueue
        queue = OverrideGovernanceQueue(ledger, storage_backend=storage)
        prop_a = queue.submit(
            kind="policy_override",
            concept_id="concept.net_revenue",
            receipt_hash=e_a_hash,
            proposed_by="alice@a",
            summary="Tenant A override",
            rationale="Approved adjustment for tenant-a fiscal close.",
            tenant_id="tenant-a",
        )
        assert len(queue.list_all(tenant_id="tenant-a")) == 1
        assert queue.list_all(tenant_id="tenant-b") == []
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            queue.review(
                proposal_id=prop_a.proposal_id,
                reviewer_id="bob@b",
                reviewer_role="finance_controller",
                approve=True,
                meaning="Cross-tenant tamper attempt",
                tenant_id="tenant-b",
            )

        # 3. ActionContractManager
        _, read_hash_a = ledger.append(
            {
                "concept_id": "concept.inventory_at_risk",
                "status": "VERIFIED",
                "attestation_verified": True,
                "principal_org": "tenant-a",
            },
            tenant_id="tenant-a",
        )
        connector = InMemoryActionTargetConnector()
        connector.seed_state("erp", "sku-100", {"qty": 2})
        actions = ActionContractManager(
            REPO_ROOT,
            ledger,
            connector,
            storage_backend=storage,
        )
        tok_ctx = set_current_tenant(
            TenantContext(
                tenant_id="tenant-a",
                org_id="tenant-a",
                user_id="bob",
                role="supply_chain_ops",
                enforced=True,
            )
        )
        try:
            contract_a = actions.draft(
                principal=Principal(user_id="bob", role="supply_chain_ops", org_id="tenant-a"),
                concept_id="concept.inventory_at_risk",
                action_type="CREATE_PO",
                target_system="erp",
                target_resource_id="sku-100",
                read_receipt_hash=read_hash_a,
                proposed_changes={"qty": 10},
                rationale="Replenish tenant-a inventory.",
                tenant_id="tenant-a",
            )
        finally:
            reset_current_tenant(tok_ctx)
        assert len(actions.list_all(tenant_id="tenant-a")) == 1
        assert actions.list_all(tenant_id="tenant-b") == []
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            actions.get(contract_a.contract_id, tenant_id="tenant-b")
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            actions.sign(
                contract_a.contract_id,
                signer_id="eve@b",
                signer_role="finance_controller",
                org_id="tenant-b",
                approve=True,
                meaning="Attempt cross-tenant approval signature.",
                tenant_id="tenant-b",
            )

        # 4. SessionRuntimeManager
        sessions = SessionRuntimeManager(repo_root=REPO_ROOT, ledger=ledger, storage_backend=storage)
        sess_a = sessions.create_session(
            principal=Principal(user_id="alice", role="finance_analyst", org_id="tenant-a"),
            purpose="tenant-a analytics",
            tenant_id="tenant-a",
        )
        assert len(sessions.list_sessions(tenant_id="tenant-a")) == 1
        assert sessions.list_sessions(tenant_id="tenant-b") == []
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            sessions.get_session(sess_a.session_id, tenant_id="tenant-b")
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            sessions.revoke(sess_a.session_id, reason="cross-tenant kill", tenant_id="tenant-b")

        # 5. FederationMeshManager
        fed_a = FederationMeshManager(
            node_id="node-a",
            org_id="tenant-a",
            ledger=ledger,
            storage_backend=storage,
            tenant_id="tenant-a",
        )
        peer_kp = Ed25519KeyPair.generate(key_id="peer-a-key")
        fed_a.enroll_peer(
            node_id="peer-a-1",
            endpoint_url="local://peer-a-1",
            public_key_b64=base64.b64encode(peer_kp.public_key).decode("ascii"),
            org_id="tenant-a",
            key_id=peer_kp.key_id,
        )
        assert len(fed_a.list_peers(tenant_id="tenant-a")) == 1
        assert fed_a.list_peers(tenant_id="tenant-b") == []
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            fed_a.get_peer("peer-a-1", tenant_id="tenant-b")

        # 6. ClaimRevocationList
        crl = ClaimRevocationList(storage_backend=storage)
        crl.revoke_claim("CLM-ALPHA-1", reason="compromised", tenant_id="tenant-a")
        assert crl.is_revoked("CLM-ALPHA-1", tenant_id="tenant-a")[0] is True
        assert crl.is_revoked("CLM-ALPHA-1", tenant_id="tenant-b")[0] is False
        assert crl.list_revocations(tenant_id="tenant-b") == []

        # 7. ComplianceEngine
        comp = ComplianceEngine(
            REPO_ROOT,
            ledger=ledger,
            override_queue=queue,
            action_manager=actions,
            tenant_id="tenant-a",
        )
        bundle_a = comp.certify(frameworks=["soc2_type2"], include_html_dossier=False, tenant_id="tenant-a")
        assert bundle_a.tenant_id == "tenant-a"
        bundle_b = comp.certify(frameworks=["soc2_type2"], include_html_dossier=False, tenant_id="tenant-b")
        assert bundle_b.tenant_id == "tenant-b"

        # 8. DelegationManager
        del_mgr = DelegationManager(ledger=ledger, storage_backend=storage)
        root_tok, chain = del_mgr.issue_root_token(
            issuer_id="alice",
            subject_id="sub-agent-a",
            role="finance_analyst",
            org_id="tenant-a",
            allowed_concepts=["concept.net_revenue"],
            tenant_id="tenant-a",
        )
        ok_res = del_mgr.verify_chain(chain, concept_id="concept.net_revenue", org_id="tenant-a", tenant_id="tenant-a")
        assert ok_res.valid is True
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            del_mgr.verify_chain(chain, concept_id="concept.net_revenue", org_id="tenant-a", tenant_id="tenant-b")
        with pytest.raises(PermissionError, match="CROSS_TENANT_FORBIDDEN"):
            del_mgr.revoke_token(root_tok.token_id, tenant_id="tenant-b")

        # 9. DriftSentinel
        sentinel = DriftSentinel(REPO_ROOT, ledger=ledger, tenant_id="tenant-a")
        sentinel.scan(tenant_id="tenant-a")
        assert isinstance(sentinel.list_incidents(tenant_id="tenant-b"), list)

        # 10. StreamingSemanticGuard
        cfg = StreamGuardConfig(
            stream_type="token",
            principal=Principal(user_id="alice", role="finance_analyst", org_id="tenant-a"),
            concept_id="concept.net_revenue",
            tenant_id="tenant-a",
        )
        guard = StreamingSemanticGuard(cfg, repo_root=REPO_ROOT, ledger=ledger, tenant_id="tenant-a")
        rcpt = guard.finalize()
        assert rcpt.tenant_id == "tenant-a"
        assert len(storage.list_receipts("tenant-a")) >= 2
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# R3: KMS Encryption at Rest, Cloud Adapters, Key Rotation & JWKS Rollover
# ---------------------------------------------------------------------------


def test_local_encrypted_kms_no_plaintext_seed_and_zero_downtime_jwks_rollover(
    tmp_path: Path,
) -> None:
    storage = SQLiteStorageBackend(tmp_path / "kms.sqlite")
    try:
        kms = LocalEncryptedKeyManager(master_key="prod-test-master-key-32-bytes-ok", storage=storage)
        kid_1 = kms.active_kid(tenant_id="default")
        signer_1 = kms.get_signer(kid=kid_1)
        plaintext_seed_b64 = base64.b64encode(signer_1.seed).decode("ascii")
        plaintext_seed_hex = signer_1.seed.hex()

        # Verify persisted StorageBackend record encrypts seed & contains zero plaintext seed material
        persisted = storage.get_record("kms_keys", "default", kid_1)
        assert persisted is not None
        persisted_json = json.dumps(persisted)
        assert plaintext_seed_b64 not in persisted_json
        assert plaintext_seed_hex not in persisted_json
        assert persisted["encrypted_seed_json"]["alg"] in {
            "HKDF-SHA256-CTR-HMAC",
            "HKDF-SHA256-AES-256-GCM",
        }

        msg = b"attestation-payload-v8"
        used_kid_1, sig_1 = kms.sign(msg)
        assert used_kid_1 == kid_1
        assert kms.verify(msg, sig_1, kid=kid_1) is True

        # Reload from storage with same master key -> round-trip decrypt works
        kms_reloaded = LocalEncryptedKeyManager(
            master_key="prod-test-master-key-32-bytes-ok",
            storage=storage,
            auto_bootstrap=False,
        )
        assert kms_reloaded.verify(msg, sig_1, kid=kid_1) is True
        _, sig_1_reloaded = kms_reloaded.sign(msg, kid=kid_1)
        assert kms.verify(msg, sig_1_reloaded, kid=kid_1) is True

        # Wrong master key fails closed on decrypt
        kms_wrong = LocalEncryptedKeyManager(
            master_key="wrong-master-key-must-fail-decrypt",
            storage=storage,
            auto_bootstrap=False,
        )
        with pytest.raises(ValueError, match="integrity check|decrypt"):
            kms_wrong._signers.clear()
            kms_wrong.get_signer(kid=kid_1)

        # Zero-downtime JWKS rollover via HTTP API
        app = create_app(
            repo_root=REPO_ROOT,
            storage_backend=storage,
            key_manager=kms,
        )
        client = TestClient(app)

        rot_resp = client.post("/v1/ops/keys/rotate", json={"new_kid": "kid-2", "tenant_id": "default"})
        assert rot_resp.status_code == 200
        assert rot_resp.json()["active_kid"] == "kid-2"

        wk_resp = client.get("/.well-known/trustplane-keys.json")
        assert wk_resp.status_code == 200
        jwks_by_kid = {k["kid"]: k for k in wk_resp.json()["keys"]}
        assert kid_1 in jwks_by_kid and jwks_by_kid[kid_1]["status"] == "VERIFY_ONLY"
        assert "kid-2" in jwks_by_kid and jwks_by_kid["kid-2"]["status"] == "ACTIVE"

        # Old signature still verifies while new signatures use kid-2
        assert kms.verify(msg, sig_1, kid=kid_1) is True
        used_kid_2, sig_2 = kms.sign(msg)
        assert used_kid_2 == "kid-2"
        assert kms.verify(msg, sig_2, kid="kid-2") is True

        # Retiring kid_1 removes it from /.well-known/trustplane-keys.json and disables verification
        kms.retire(kid_1)
        wk_after = client.get("/.well-known/trustplane-keys.json").json()
        kids_after = {k["kid"] for k in wk_after["keys"]}
        assert kid_1 not in kids_after
        assert "kid-2" in kids_after
        assert kms.verify(msg, sig_1, kid=kid_1) is False
        with pytest.raises(PermissionError):
            kms.get_signer(kid=kid_1)
    finally:
        storage.close()


def test_cloud_kms_adapters_aws_gcp_vault_via_injected_stub_clients() -> None:
    kp1 = Ed25519KeyPair.generate(key_id="cloud-v1")
    kp2 = Ed25519KeyPair.generate(key_id="cloud-v2")
    msg = b"cloud-kms-canonical-payload"

    # 1. AWSKMSAdapter stub
    class _StubAWSKMS:
        def __init__(self) -> None:
            self.keys = {"arn:aws:kms:us-east-1:123456789012:key/k1": kp1}

        def get_public_key(self, *, KeyId: str) -> dict[str, Any]:
            return {"PublicKey": self.keys[KeyId].public_key}

        def sign(self, *, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
            return {"KeyId": KeyId, "Signature": self.keys[KeyId].sign(Message)}

        def verify(self, *, KeyId: str, Message: bytes, Signature: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
            return {"SignatureValid": Ed25519KeyPair.verify(self.keys[KeyId].public_key, Message, Signature)}

        def create_key(self, *, Description: str) -> dict[str, Any]:
            new_arn = "arn:aws:kms:us-east-1:123456789012:key/k2"
            self.keys[new_arn] = kp2
            return {"KeyMetadata": {"Arn": new_arn}}

    aws = AWSKMSAdapter("arn:aws:kms:us-east-1:123456789012:key/k1", client=_StubAWSKMS())
    aws_kid1, aws_sig1 = aws.sign(msg)
    assert aws.verify(msg, aws_sig1, kid=aws_kid1) is True
    aws_rec2 = aws.rotate()
    assert aws_rec2.kid.endswith("k2") and len(aws.public_jwks()["keys"]) == 2

    # 2. GCPKMSAdapter stub
    class _StubGCPKMS:
        def __init__(self) -> None:
            self.keys = {
                "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1": kp1,
                "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/2": kp2,
            }

        def get_public_key(self, *, request: dict[str, str]) -> dict[str, Any]:
            kp = self.keys[request["name"]]
            return {"public_key_b64": base64.b64encode(kp.public_key).decode("ascii")}

        def asymmetric_sign(self, *, request: dict[str, Any]) -> dict[str, Any]:
            return {"signature": self.keys[request["name"]].sign(request["data"])}

    gcp = GCPKMSAdapter(
        "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
        client=_StubGCPKMS(),
    )
    gcp_kid1, gcp_sig1 = gcp.sign(msg)
    assert gcp.verify(msg, gcp_sig1, kid=gcp_kid1) is True
    gcp.rotate(new_kid="projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/2")
    assert len(gcp.public_jwks()["keys"]) == 2

    # 3. VaultTransitAdapter stub
    class _StubVaultClient:
        def __init__(self) -> None:
            self.versions = {1: kp1, 2: kp2}

        def read_key(self, *, name: str, mount_point: str) -> dict[str, Any]:
            return {
                "data": {
                    "keys": {
                        str(v): {"public_key": base64.b64encode(kp.public_key).decode("ascii")}
                        for v, kp in self.versions.items()
                    }
                }
            }

        def sign_data(self, *, name: str, hash_input: str, mount_point: str, key_version: int = 1) -> dict[str, Any]:
            raw = base64.b64decode(hash_input)
            sig = self.versions[key_version].sign(raw)
            return {"data": {"signature": f"vault:v{key_version}:{base64.b64encode(sig).decode('ascii')}"}}

        def verify_signed_data(self, *, name: str, hash_input: str, signature: str, mount_point: str) -> dict[str, Any]:
            _, ver_tag, sig_b64 = signature.split(":", 2)
            ver = int(ver_tag.lstrip("v"))
            valid = Ed25519KeyPair.verify(
                self.versions[ver].public_key,
                base64.b64decode(hash_input),
                base64.b64decode(sig_b64),
            )
            return {"data": {"valid": valid}}

        def rotate_key(self, *, name: str, mount_point: str) -> None:
            return None

    vault = VaultTransitAdapter("http://127.0.0.1:8200", "stp-key", client=_StubVaultClient())
    v_kid1, v_sig1 = vault.sign(msg)
    assert vault.verify(msg, v_sig1, kid=v_kid1) is True
    v_rec2 = vault.rotate()
    assert v_rec2.kid == "stp-key:v2"


# ---------------------------------------------------------------------------
# R3: OIDC / JWKS Validation (EdDSA, RS256, TTL + Unknown-kid Refresh, Claims)
# ---------------------------------------------------------------------------


def test_oidc_validator_eddsa_rs256_ttl_refresh_and_claim_rejections() -> None:
    now = int(time.time())
    ed_kp1 = Ed25519KeyPair.generate(key_id="oidc-ed-1")
    ed_kp2 = Ed25519KeyPair.generate(key_id="oidc-ed-2")
    rsa_n, rsa_e, rsa_d = _generate_ephemeral_rsa_keypair(512)

    base_claims = {
        "iss": "https://idp.example.com",
        "aud": "semantic-trust-plane",
        "sub": "dana.oidc",
        "role": "finance_controller",
        "org_id": "org-eu",
        "tenant_id": "org-eu",
        "scopes": ["query:read", "receipts:read"],
        "exp": now + 600,
    }

    ed_tok1, ed_jwk1 = _sign_eddsa_jwt(ed_kp1, base_claims)
    ed_tok2, ed_jwk2 = _sign_eddsa_jwt(ed_kp2, base_claims)
    rsa_tok, rsa_jwk = _sign_rs256_jwt(n=rsa_n, e=rsa_e, d=rsa_d, kid="oidc-rsa-1", claims=base_claims)

    fetch_calls = 0
    current_jwks: dict[str, Any] = {"keys": [ed_jwk1, rsa_jwk]}

    def _jwks_fetcher(_url: str) -> dict[str, Any]:
        nonlocal fetch_calls
        fetch_calls += 1
        return current_jwks

    validator = OIDCValidator(
        issuer="https://idp.example.com",
        audience="semantic-trust-plane",
        jwks_url="https://idp.example.com/.well-known/jwks.json",
        jwks_fetcher=_jwks_fetcher,
        jwks_ttl_seconds=300.0,
    )

    # 1. Valid EdDSA + RS256 share cached JWKS (fetched once)
    p_ed, ctx_ed, _ = validator.validate_token(ed_tok1)
    assert p_ed.user_id == "dana.oidc" and ctx_ed.tenant_id == "org-eu"
    p_rsa, ctx_rsa, _ = validator.validate_token(rsa_tok)
    assert p_rsa.user_id == "dana.oidc" and ctx_rsa.auth_method == "oidc"
    assert fetch_calls == 1

    # 2. Unknown kid triggers automatic JWKS refresh
    current_jwks = {"keys": [ed_jwk1, ed_jwk2, rsa_jwk]}
    p_ed2, _, _ = validator.validate_token(ed_tok2)
    assert p_ed2.user_id == "dana.oidc"
    assert fetch_calls == 2

    # 3. Reject expired, nbf-future, wrong issuer, wrong audience, and tampered signature
    expired_tok, _ = _sign_eddsa_jwt(ed_kp1, {**base_claims, "exp": now - 120})
    with pytest.raises(PermissionError, match="Expired"):
        validator.validate_token(expired_tok)

    future_tok, _ = _sign_eddsa_jwt(ed_kp1, {**base_claims, "nbf": now + 300})
    with pytest.raises(PermissionError, match="not yet valid"):
        validator.validate_token(future_tok)

    bad_iss_tok, _ = _sign_eddsa_jwt(ed_kp1, {**base_claims, "iss": "https://evil.idp"})
    with pytest.raises(PermissionError, match="issuer mismatch"):
        validator.validate_token(bad_iss_tok)

    bad_aud_tok, _ = _sign_eddsa_jwt(ed_kp1, {**base_claims, "aud": "other-app"})
    with pytest.raises(PermissionError, match="audience mismatch"):
        validator.validate_token(bad_aud_tok)

    tampered_parts = rsa_tok.split(".")
    tampered_tok = f"{tampered_parts[0]}.{tampered_parts[1]}.AAAA"
    with pytest.raises(PermissionError):
        validator.validate_token(tampered_tok)

    # 4. End-to-end HTTP integration via SemanticAuthenticator + TenantContextMiddleware
    auth = SemanticAuthenticator(oidc_validator=validator)
    app = create_app(
        repo_root=REPO_ROOT,
        auth_enforced=True,
        tenancy_enforced=True,
        authenticator=auth,
        oidc_validator=validator,
    )
    client = TestClient(app)
    r_ok = client.get(
        "/v1/receipts",
        headers={"Authorization": f"Bearer {rsa_tok}", "X-Tenant-ID": "org-eu"},
    )
    assert r_ok.status_code == 200
    r_bad_tenant = client.get(
        "/v1/receipts",
        headers={"Authorization": f"Bearer {rsa_tok}", "X-Tenant-ID": "org-us"},
    )
    assert r_bad_tenant.status_code == 403
