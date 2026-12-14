from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane import __version__
from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.crypto_provenance import Ed25519KeyPair
from semantic_trust_plane.observatory import MESH_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_exchange_http_endpoints_issue_verify_countersign_and_revoke(tmp_path: Path) -> None:
    app = create_app(
        REPO_ROOT,
        session_db_path=tmp_path / "sessions.db",
        receipt_db_path=tmp_path / "receipts.db",
    )
    client = TestClient(app)

    # 1. POST /v1/exchange/issue
    r_issue = client.post(
        "/v1/exchange/issue",
        json={
            "concept_id": "concept.net_revenue",
            "audience_org_id": "org-eu",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "assertions": [{"metric": "net_revenue", "op": ">=", "threshold": 1_000_000, "unit": "USD"}],
            "disclosure_mode": "aggregate_and_threshold",
        },
    )
    assert r_issue.status_code == 200
    issue_body = r_issue.json()
    packet = issue_body["packet"]
    assert packet["epistemic_class"] == "measured"
    assert packet["zero_raw_tenant_rows"] is True
    assert packet["zero_pii"] is True
    assert issue_body["issuer_merkle_root"] == packet["merkle_proof"]["merkle_root"]

    # 2. POST /v1/exchange/verify (valid)
    r_ver = client.post(
        "/v1/exchange/verify",
        json={
            "packet": packet,
            "expected_okf_sha256": packet["okf_sha256"],
            "expected_audience_org_id": "org-eu",
            "require_measured": True,
        },
    )
    assert r_ver.status_code == 200
    assert r_ver.json()["verified"] is True
    assert r_ver.json()["status"] == "VERIFIED"

    # Tampered packet -> TAMPERED
    tampered = copy.deepcopy(packet)
    tampered["disclosed_aggregates"]["net_revenue"] = 1.0
    r_tamp = client.post("/v1/exchange/verify", json={"packet": tampered})
    assert r_tamp.status_code == 200
    assert r_tamp.json()["verified"] is False
    assert r_tamp.json()["status"] == "TAMPERED"

    # Wrong pinned key -> TAMPERED
    wrong_kp = Ed25519KeyPair.generate(key_id="wrong")
    wrong_pub = base64.b64encode(wrong_kp.public_key).decode("ascii")
    r_wkey = client.post(
        "/v1/exchange/verify",
        json={"packet": packet, "pinned_issuer_public_key_b64": wrong_pub},
    )
    assert r_wkey.json()["verified"] is False
    assert r_wkey.json()["status"] == "TAMPERED"

    # Wrong expected_okf_sha256 -> TAMPERED
    r_wokf = client.post(
        "/v1/exchange/verify",
        json={"packet": packet, "expected_okf_sha256": "0" * 64},
    )
    assert r_wokf.json()["verified"] is False
    assert r_wokf.json()["status"] == "TAMPERED"

    # Epistemic block: simulated concept verified with require_measured=True
    r_sim_issue = client.post(
        "/v1/exchange/issue",
        json={
            "concept_id": "concept.silicon_simulated_efficiency",
            "audience_org_id": "org-eu",
            "user_id": "hw-1",
            "role": "hardware_engineer",
            "org_id": "org-us",
        },
    )
    assert r_sim_issue.status_code == 200
    sim_pkt = r_sim_issue.json()["packet"]
    r_ep_blk = client.post(
        "/v1/exchange/verify",
        json={"packet": sim_pkt, "require_measured": True},
    )
    assert r_ep_blk.json()["verified"] is False
    assert r_ep_blk.json()["status"] == "EPISTEMIC_BLOCKED"

    # 3. POST /v1/exchange/countersign chains into both receiver & issuer Merkle vaults
    r_cs = client.post(
        "/v1/exchange/countersign",
        json={
            "packet": packet,
            "expected_okf_sha256": packet["okf_sha256"],
            "require_measured": True,
            "receiver_org_id": "org-eu",
            "acceptance_note": "Accepted via HTTP API.",
        },
    )
    assert r_cs.status_code == 200
    cs_body = r_cs.json()
    assert cs_body["countersignature"]["receiver_org_id"] == "org-eu"
    assert cs_body["countersignature"]["issuer_merkle_root"] == packet["merkle_proof"]["merkle_root"]
    assert cs_body["issuer_merkle_root"] == cs_body["countersignature"]["issuer_updated_merkle_root"]
    assert cs_body["receiver_merkle_root"] == cs_body["countersignature"]["receiver_merkle_root"]

    # 4. POST /v1/exchange/revoke invalidates subsequent verify & countersign via shared CRL
    r_rev = client.post(
        "/v1/exchange/revoke",
        json={"claim_id": packet["claim_id"], "reason": "superseded_restatement"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked"] is True
    assert r_rev.json()["crl_count"] >= 1

    r_ver_rev = client.post("/v1/exchange/verify", json={"packet": packet})
    assert r_ver_rev.json()["verified"] is False
    assert r_ver_rev.json()["status"] == "REVOKED"

    r_cs_rev = client.post(
        "/v1/exchange/countersign",
        json={"packet": packet, "receiver_org_id": "org-eu"},
    )
    assert r_cs_rev.status_code == 403


def test_delegation_http_endpoints_and_session_enforcement(tmp_path: Path) -> None:
    app = create_app(
        REPO_ROOT,
        session_db_path=tmp_path / "sessions.db",
        receipt_db_path=tmp_path / "receipts.db",
    )
    client = TestClient(app)

    # 1. POST /v1/delegation/issue
    r_issue = client.post(
        "/v1/delegation/issue",
        json={
            "issuer_id": "exec-orchestrator",
            "subject_id": "planner",
            "role": "executive",
            "org_id": "org-us",
            "allowed_concepts": ["concept.net_revenue", "concept.gross_margin"],
            "execution_boundary": "hitl_signed_action",
            "max_calls": 5,
            "max_depth": 2,
            "ttl_seconds": 1800,
        },
    )
    assert r_issue.status_code == 200
    root_chain = r_issue.json()["chain"]
    root_id = r_issue.json()["token"]["token_id"]

    # 2. POST /v1/delegation/attenuate (200 valid)
    r_att = client.post(
        "/v1/delegation/attenuate",
        json={
            "parent_chain": root_chain,
            "subject_id": "alice-agent",
            "role": "finance_analyst",
            "allowed_concepts": ["concept.net_revenue"],
            "execution_boundary": "read_only",
            "max_calls": 3,
            "max_depth": 2,
            "ttl_seconds": 900,
        },
    )
    assert r_att.status_code == 200
    leaf_chain = r_att.json()["chain"]
    assert len(leaf_chain) == 2

    # Escalation -> 403
    r_esc_bnd = client.post(
        "/v1/delegation/attenuate",
        json={
            "parent_chain": leaf_chain,
            "subject_id": "rogue",
            "execution_boundary": "hitl_signed_action",
        },
    )
    assert r_esc_bnd.status_code == 403

    too_late = (datetime.now(UTC) + timedelta(hours=5)).replace(microsecond=0).isoformat()
    r_esc_exp = client.post(
        "/v1/delegation/attenuate",
        json={
            "parent_chain": leaf_chain,
            "subject_id": "rogue",
            "expires_at": too_late,
        },
    )
    assert r_esc_exp.status_code == 403

    # 3. POST /v1/delegation/verify
    r_ver = client.post(
        "/v1/delegation/verify",
        json={
            "chain": leaf_chain,
            "concept_id": "concept.net_revenue",
            "org_id": "org-us",
            "required_boundary": "read_only",
            "consume_call": False,
        },
    )
    assert r_ver.status_code == 200
    assert r_ver.json()["valid"] is True

    # 4. Sessions + Turns with delegation_chain
    r_bad_sess = client.post(
        "/v1/sessions",
        json={
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-eu",
            "delegation_chain": leaf_chain,
        },
    )
    assert r_bad_sess.status_code == 403

    r_sess = client.post(
        "/v1/sessions",
        json={
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "delegation_chain": leaf_chain,
        },
    )
    assert r_sess.status_code == 200
    sid = r_sess.json()["session_id"]
    assert r_sess.json()["delegation_token_id"] == leaf_chain[-1]["token_id"]

    r_turn_ok = client.post(
        f"/v1/sessions/{sid}/turns",
        json={"concept_id": "concept.net_revenue", "required_boundary": "read_only"},
    )
    assert r_turn_ok.status_code == 200
    assert r_turn_ok.json()["authority_recheck"] == "VERIFIED"

    r_turn_bad = client.post(
        f"/v1/sessions/{sid}/turns",
        json={"concept_id": "concept.gross_margin"},
    )
    assert r_turn_bad.status_code == 200
    assert r_turn_bad.json()["authority_recheck"] == "DENIED_DELEGATION"
    assert r_turn_bad.json()["delegation_verification"]["violation_code"] == "CONCEPT_WIDENING_BLOCKED"

    # 5. POST /v1/delegation/revoke blocks subsequent attenuate and verify
    r_rev = client.post(
        "/v1/delegation/revoke",
        json={"token_id": root_id, "reason": "root_revoked"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked"] is True

    r_att_rev = client.post(
        "/v1/delegation/attenuate",
        json={"parent_chain": leaf_chain, "subject_id": "after-revoke"},
    )
    assert r_att_rev.status_code == 403

    r_ver_rev = client.post(
        "/v1/delegation/verify",
        json={"chain": leaf_chain, "concept_id": "concept.net_revenue", "org_id": "org-us"},
    )
    assert r_ver_rev.status_code == 200
    assert r_ver_rev.json()["valid"] is False
    assert r_ver_rev.json()["violation_code"] == "PARENT_TOKEN_REVOKED"


def test_exchange_cli_issue_verify_countersign_and_revoke(tmp_path: Path, capsys) -> None:
    pkt_path = tmp_path / "claim.json"
    cs_path = tmp_path / "claim_countersigned.json"
    crl_db = tmp_path / "crl.db"
    receipt_db = tmp_path / "receipts.db"
    pubkey_file = tmp_path / "issuer.pub"

    # 1. trustplane exchange issue
    rc_issue = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "exchange",
            "issue",
            "--concept",
            "concept.net_revenue",
            "--audience-org",
            "org-eu",
            "--role",
            "finance_analyst",
            "--org",
            "org-us",
            "--assert",
            "net_revenue:>=:1000000",
            "--receipt-db",
            str(receipt_db),
            "--state-db",
            str(crl_db),
            "--out",
            str(pkt_path),
        ]
    )
    assert rc_issue == 0
    capsys.readouterr()
    pkt_dict = json.loads(pkt_path.read_text(encoding="utf-8"))
    pubkey_file.write_text(pkt_dict["issuer_public_key_b64"], encoding="utf-8")

    # 2. Fail closed exit 2 without pinned key (unless --allow-unpinned)
    rc_unpinned = cli_main(["exchange", "verify", "--packet", str(pkt_path)])
    assert rc_unpinned == 2
    out_unpinned = json.loads(capsys.readouterr().out)
    assert out_unpinned["verified"] is False

    # With --allow-unpinned -> exit 0
    rc_allow = cli_main(["exchange", "verify", "--packet", str(pkt_path), "--allow-unpinned"])
    assert rc_allow == 0
    capsys.readouterr()

    # With pinned --issuer-pubkey-file -> exit 0
    rc_pinned = cli_main(
        [
            "exchange",
            "verify",
            "--packet",
            str(pkt_path),
            "--issuer-pubkey-file",
            str(pubkey_file),
            "--expected-okf-sha256",
            pkt_dict["okf_sha256"],
            "--audience-org",
            "org-eu",
            "--require-measured",
        ]
    )
    assert rc_pinned == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # Tampered packet -> exit 1
    tampered_path = tmp_path / "tampered.json"
    tampered_pkt = copy.deepcopy(pkt_dict)
    tampered_pkt["disclosed_aggregates"]["net_revenue"] = 123.0
    tampered_path.write_text(json.dumps(tampered_pkt), encoding="utf-8")
    rc_tampered = cli_main(
        [
            "exchange",
            "verify",
            "--packet",
            str(tampered_path),
            "--issuer-pubkey-b64",
            pkt_dict["issuer_public_key_b64"],
        ]
    )
    assert rc_tampered == 1
    assert json.loads(capsys.readouterr().out)["status"] == "TAMPERED"

    # 3. trustplane exchange countersign
    rc_cs = cli_main(
        [
            "exchange",
            "countersign",
            "--packet",
            str(pkt_path),
            "--issuer-pubkey-file",
            str(pubkey_file),
            "--receiver-org",
            "org-eu",
            "--receipt-db",
            str(tmp_path / "receiver_receipts.db"),
            "--out",
            str(cs_path),
        ]
    )
    assert rc_cs == 0
    cs_out = json.loads(capsys.readouterr().out)
    assert cs_out["countersignature"]["receiver_org_id"] == "org-eu"
    assert cs_path.is_file()

    # 4. trustplane exchange revoke + verify against CRL returns exit 1 (REVOKED)
    rc_rev = cli_main(
        [
            "exchange",
            "revoke",
            "--claim-id",
            pkt_dict["claim_id"],
            "--reason",
            "cli_revoked",
            "--state-db",
            str(crl_db),
        ]
    )
    assert rc_rev == 0
    capsys.readouterr()

    rc_after_rev = cli_main(
        [
            "exchange",
            "verify",
            "--packet",
            str(pkt_path),
            "--issuer-pubkey-file",
            str(pubkey_file),
            "--state-db",
            str(crl_db),
        ]
    )
    assert rc_after_rev == 1
    rev_out = json.loads(capsys.readouterr().out)
    assert rev_out["verified"] is False
    assert rev_out["status"] == "REVOKED"


def test_studio_dashboard_sentinel_and_v5_metadata_docs() -> None:
    app = create_app(REPO_ROOT)
    client = TestClient(app)

    r_dash = client.get("/")
    assert r_dash.status_code == 200
    html = r_dash.text
    assert "v5.0.0" in html
    assert 'id="tab-exchange"' in html
    assert 'id="panel-exchange"' in html

    r_sen = client.get("/v1/sentinel/status")
    assert r_sen.status_code == 200
    assert r_sen.json()["mesh_version"] == "6.0.0"

    assert __version__ == "6.0.0"
    assert MESH_VERSION == "6.0.0"

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "6.0.0"' in pyproject

    chart_yaml = (REPO_ROOT / "deploy" / "helm" / "semantic-trust-plane" / "Chart.yaml").read_text(
        encoding="utf-8"
    )
    assert "version: 5.0.0" in chart_yaml
    assert 'appVersion: "5.0.0"' in chart_yaml

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "6.0.0" in readme
    assert "OKF-Exchange" in readme

    docs_index = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "6.0.0" in docs_index

    docs_audit = (REPO_ROOT / "docs" / "workspace-audit.html").read_text(encoding="utf-8")
    assert "5.0.0" in docs_audit
