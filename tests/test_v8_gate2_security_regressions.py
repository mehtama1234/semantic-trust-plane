from __future__ import annotations

import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane.api import create_app
from semantic_trust_plane.auth import ApiKeyIdentity, SemanticAuthenticator
from semantic_trust_plane.coordination import InMemoryCoordinator
from semantic_trust_plane.kms import LocalEncryptedKeyManager
from semantic_trust_plane.ledger import verify_audit_bundle
from semantic_trust_plane.models import Principal
from semantic_trust_plane.storage.sqlite_backend import SQLiteStorageBackend


def _build_multi_tenant_app(tmp_path: Path):
    storage = SQLiteStorageBackend(tmp_path / "gate2_reg.db")
    kms = LocalEncryptedKeyManager(
        master_key="gate2-regression-master-key-32b!",
        storage=storage,
        auto_bootstrap=False,
    )
    kms.rotate(new_kid="kid-1", tenant_id="default")
    keys = {
        "key-tenant-a-exec": ApiKeyIdentity(
            api_key="key-tenant-a-exec",
            principal=Principal(user_id="alice-a", role="executive", org_id="org-us", allow_cross_org=False),
            tenant_id="tenant-a",
            rate_limit_rpm=500,
        ),
        "key-tenant-a-analyst": ApiKeyIdentity(
            api_key="key-tenant-a-analyst",
            principal=Principal(user_id="analyst-a", role="finance_analyst", org_id="org-us", allow_cross_org=False),
            tenant_id="tenant-a",
            rate_limit_rpm=500,
        ),
        "key-tenant-b-exec": ApiKeyIdentity(
            api_key="key-tenant-b-exec",
            principal=Principal(user_id="bob-b", role="executive", org_id="org-us", allow_cross_org=False),
            tenant_id="tenant-b",
            rate_limit_rpm=500,
        ),
    }
    auth = SemanticAuthenticator(jwt_secret="gate2-regression-jwt-secret-32b!", api_keys=keys)
    app = create_app(
        auth_enforced=True,
        tenancy_enforced=True,
        authenticator=auth,
        storage_backend=storage,
        key_manager=kms,
        coordinator=InMemoryCoordinator(),
    )
    app.state.tenant_registry.register_tenant("tenant-a", org_id="org-us", display_name="Tenant A")
    app.state.tenant_registry.register_tenant("tenant-b", org_id="org-us", display_name="Tenant B")
    return app, storage, kms


def test_unauthenticated_x_tenant_id_spoofing_fails_closed(tmp_path: Path) -> None:
    """With auth_enforced=True and tenancy_enforced=True, unauthenticated X-Tenant-ID must never read/mutate tenant data."""
    app, storage, _ = _build_multi_tenant_app(tmp_path)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        hdr_a = {"X-API-Key": "key-tenant-a-exec"}

        # Seed Tenant A receipt & proposal
        q = client.post(
            "/v1/query",
            headers=hdr_a,
            json={"concept_id": "concept.net_revenue", "group_by": [], "filters": {}},
        )
        assert q.status_code == 200
        q_hash = q.json()["receipt_hash"]

        prop = client.post(
            "/v1/proposals",
            headers=hdr_a,
            json={
                "kind": "policy_override",
                "concept_id": "concept.net_revenue",
                "receipt_hash": q_hash,
                "proposed_by": "alice-a",
                "summary": "Tenant A confidential override",
                "rationale": "Tenant A confidential override rationale",
            },
        )
        assert prop.status_code == 200
        pid = prop.json()["proposal_id"]

        spoof_hdr = {"X-Tenant-ID": "tenant-a"}
        for path in (
            "/v1/receipts",
            "/v1/receipts/bundle",
            "/v1/actions",
            "/v1/proposals",
            "/v1/proposals/export-dpo",
            "/v1/sentinel/incidents",
            "/v1/sentinel/bundle",
        ):
            resp = client.get(path, headers=spoof_hdr)
            assert resp.status_code in (401, 403), f"Unauthenticated GET {path} with X-Tenant-ID leaked status {resp.status_code}"

        mut_resp = client.post(
            f"/v1/proposals/{pid}/review",
            headers=spoof_hdr,
            json={"reviewer_id": "anon", "reviewer_role": "executive", "approve": True, "meaning": "Unauthenticated spoofed approval"},
        )
        assert mut_resp.status_code in (401, 403)

        rot_resp = client.post(
            "/v1/ops/keys/rotate",
            headers=spoof_hdr,
            json={"new_kid": "attacker-kid", "tenant_id": "tenant-a"},
        )
        assert rot_resp.status_code in (401, 403)
    finally:
        storage.close()


def test_cross_tenant_delegation_and_sentinel_return_403_not_500(tmp_path: Path) -> None:
    """Cross-tenant /v1/delegation/verify, /v1/delegation/revoke, and /v1/sentinel/incidents/{id} must return 403, never 500."""
    app, storage, _ = _build_multi_tenant_app(tmp_path)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        hdr_a = {"X-API-Key": "key-tenant-a-exec"}
        hdr_b = {"X-API-Key": "key-tenant-b-exec"}

        # Delegation cross-tenant verify/revoke
        del_resp = client.post(
            "/v1/delegation/issue",
            headers=hdr_a,
            json={
                "issuer_id": "alice-a",
                "subject_id": "agent-a",
                "role": "executive",
                "org_id": "org-us",
                "allowed_concepts": ["concept.net_revenue"],
                "execution_boundary": "read_only",
                "max_calls": 5,
                "max_depth": 2,
                "ttl_seconds": 300,
            },
        )
        assert del_resp.status_code == 200
        chain_a = del_resp.json()["chain"]
        tid_a = del_resp.json()["token"]["token_id"]

        ver_b = client.post(
            "/v1/delegation/verify",
            headers=hdr_b,
            json={"chain": chain_a, "concept_id": "concept.net_revenue", "org_id": "org-us"},
        )
        assert ver_b.status_code == 403, f"Expected 403, got {ver_b.status_code}: {ver_b.text}"

        rev_b = client.post(
            "/v1/delegation/revoke",
            headers=hdr_b,
            json={"token_id": tid_a, "reason": "Cross-tenant revocation attempt"},
        )
        assert rev_b.status_code == 403, f"Expected 403, got {rev_b.status_code}: {rev_b.text}"

        # Sentinel cross-tenant incident read
        repo_root = Path(__file__).resolve().parents[1]
        drift_repo = tmp_path / "drift_repo"
        for sub in ("okf", "ossie", "fixtures"):
            if (repo_root / sub).exists():
                shutil.copytree(repo_root / sub, drift_repo / sub)
        ossie_files = list((drift_repo / "ossie").rglob("*.yaml"))
        ossie_files[0].write_text(ossie_files[0].read_text(encoding="utf-8") + "\n# drifted\n", encoding="utf-8")

        scan_a = client.post("/v1/sentinel/scan", headers=hdr_a, json={"repo_path": str(drift_repo)})
        assert scan_a.status_code == 200
        inc_id = scan_a.json()["incidents"][0]["incident_id"]

        get_b = client.get(f"/v1/sentinel/incidents/{inc_id}", headers=hdr_b)
        assert get_b.status_code == 403, f"Expected 403, got {get_b.status_code}: {get_b.text}"
    finally:
        storage.close()


def test_body_role_spoofing_blocked_on_hitl_review_and_action_sign(tmp_path: Path) -> None:
    """When auth_enforced=True, finance_analyst must not escalate to executive by spoofing JSON body role."""
    app, storage, _ = _build_multi_tenant_app(tmp_path)
    try:
        client = TestClient(app, raise_server_exceptions=False)
        hdr_exec = {"X-API-Key": "key-tenant-a-exec"}
        hdr_analyst = {"X-API-Key": "key-tenant-a-analyst"}

        q_rev = client.post(
            "/v1/query",
            headers=hdr_analyst,
            json={"concept_id": "concept.net_revenue", "group_by": [], "filters": {}},
        ).json()
        prop = client.post(
            "/v1/proposals",
            headers=hdr_analyst,
            json={
                "kind": "policy_override",
                "concept_id": "concept.net_revenue",
                "receipt_hash": q_rev["receipt_hash"],
                "proposed_by": "analyst-a",
                "summary": "Override request",
                "rationale": "Override request rationale >= 10 chars",
            },
        ).json()

        spoof_review = client.post(
            f"/v1/proposals/{prop['proposal_id']}/review",
            headers=hdr_analyst,
            json={
                "reviewer_id": "alice-a",
                "reviewer_role": "executive",
                "approve": True,
                "meaning": "Analyst spoofing executive role in body",
            },
        )
        assert spoof_review.status_code == 403

        q_inv = client.post(
            "/v1/query",
            headers=hdr_exec,
            json={"concept_id": "concept.inventory_at_risk", "group_by": [], "filters": {}},
        ).json()
        draft = client.post(
            "/v1/actions/draft",
            headers=hdr_exec,
            json={
                "concept_id": "concept.inventory_at_risk",
                "action_type": "expedite_replenishment",
                "target_system": "erp",
                "target_resource_id": "SKU-1",
                "read_receipt_hash": q_inv["receipt_hash"],
                "proposed_changes": {"qty": 10},
                "required_quorum": 1,
                "required_roles": ["executive"],
                "rationale": "Executive action draft rationale",
            },
        ).json()

        spoof_sign = client.post(
            f"/v1/actions/{draft['contract_id']}/sign",
            headers=hdr_analyst,
            json={
                "signer_id": "alice-a",
                "signer_role": "executive",
                "org_id": "org-us",
                "approve": True,
                "meaning": "Analyst spoofing executive quorum signature",
            },
        )
        assert spoof_sign.status_code == 403
    finally:
        storage.close()


def test_bundle_signer_updates_after_kms_key_rotation(tmp_path: Path) -> None:
    """After rotating kid-1 -> kid-2 and retiring kid-1, exported audit bundles must sign with kid-2."""
    storage = SQLiteStorageBackend(tmp_path / "jwks_rot.db")
    try:
        kms = LocalEncryptedKeyManager(
            master_key="jwks-rotation-master-key-32bytes!",
            storage=storage,
            auto_bootstrap=False,
        )
        kms.rotate(new_kid="kid-1")
        app = create_app(storage_backend=storage, key_manager=kms)
        client = TestClient(app)

        client.post(
            "/v1/query",
            json={"concept_id": "concept.net_revenue", "user_id": "alice", "role": "finance_analyst", "org_id": "org-us", "group_by": [], "filters": {}},
        )
        b1 = client.get("/v1/receipts/bundle?include_provenance=true").json()
        assert b1["provenance"]["ed25519"]["key_id"] == "kid-1"
        assert verify_audit_bundle(b1, verify_provenance=True, require_provenance=True)[0]

        rot = client.post("/v1/ops/keys/rotate", json={"new_kid": "kid-2", "tenant_id": "default"})
        assert rot.status_code == 200
        kms.retire("kid-1")

        b2 = client.get("/v1/receipts/bundle?include_provenance=true").json()
        assert b2["provenance"]["ed25519"]["key_id"] == "kid-2"
        assert verify_audit_bundle(b2, verify_provenance=True, require_provenance=True)[0]
    finally:
        storage.close()
