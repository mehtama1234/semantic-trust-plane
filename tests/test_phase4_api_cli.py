"""Black-box acceptance tests for Phase 4 M2b HTTP API, CLI, Studio UI, and v4.0.0 docs."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

import semantic_trust_plane
from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.observatory import MESH_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent
W3C_TRACEPARENT_RE = re.compile(
    r"^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$"
)


def test_api_sessions_lifecycle_revocation_planes_proposals_and_receipts(tmp_path: Path) -> None:
    client = TestClient(create_app(REPO_ROOT))

    # 1. Start session with invalid all-zero traceparent -> normalized to valid W3C traceparent
    created = client.post(
        "/v1/sessions",
        headers={"traceparent": "00-00000000000000000000000000000000-0000000000000000-01"},
        json={
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "attention_budget_max": 4,
            "max_proposals_per_turn": 2,
            "preferences": {"currency": "USD"},
        },
    )
    assert created.status_code == 200
    c_body = created.json()
    sid = c_body["session_id"]
    assert W3C_TRACEPARENT_RE.match(c_body["traceparent"])
    assert c_body["merkle_root"]

    # 2. Execute Turn 1
    t1 = client.post(
        f"/v1/sessions/{sid}/turns",
        json={
            "concept_id": "concept.net_revenue",
            "group_by": ["customer_segment"],
            "filters": {"fiscal_quarter": "Q3-2026"},
        },
    )
    assert t1.status_code == 200
    t1_body = t1.json()
    assert t1_body["decision"]["status"] == "VERIFIED"
    assert t1_body["turn_index"] >= 1

    # 3. Plane isolation checks via HTTP
    ro_write = client.post(
        f"/v1/sessions/{sid}/planes/authoritative_business_records",
        json={"data": {"rows": [{"net_revenue": 1}]}},
    )
    assert ro_write.status_code == 403
    ro_del = client.delete(f"/v1/sessions/{sid}/planes/authoritative_business_records")
    assert ro_del.status_code == 403
    imm_del = client.delete(f"/v1/sessions/{sid}/planes/tamper_evident_receipts")
    assert imm_del.status_code == 403

    pref_write = client.post(
        f"/v1/sessions/{sid}/planes/personal_preferences",
        json={"data": {"density": "compact"}},
    )
    assert pref_write.status_code == 200
    pref_del = client.delete(f"/v1/sessions/{sid}/planes/personal_preferences")
    assert pref_del.status_code == 200

    # 4. Proposals + control state machine
    prop = client.post(
        f"/v1/sessions/{sid}/proposals",
        json={
            "concept_id": "concept.net_revenue",
            "origin": "ENABLED_SIGNAL",
            "signal_key": "q3_delta",
            "what_changed": "Enterprise net revenue rose 8%",
            "source_ref": "ossie/finance_revenue.yaml",
            "facts": ["Enterprise = $2.5M"],
            "inferences": ["Seasonal renewals likely contributed"],
            "next_safe_step": "Confirm renewal cohort",
        },
    )
    assert prop.status_code == 200
    p_body = prop.json()
    assert p_body["surfaced"] is True
    pid = p_body["proposal"]["proposal_id"]

    # Missing correction note -> 400/409
    bad_ctrl = client.post(
        f"/v1/sessions/{sid}/proposals/{pid}/control",
        json={"action": "correct", "note": ""},
    )
    assert bad_ctrl.status_code in (400, 409)

    ok_ctrl = client.post(
        f"/v1/sessions/{sid}/proposals/{pid}/control",
        json={"action": "correct", "actor_id": "alice", "note": "Verified against Q3 ledger"},
    )
    assert ok_ctrl.status_code == 200
    assert ok_ctrl.json()["proposal"]["status"] == "CORRECTED"

    # Terminal transition -> 409 (or 400)
    term_ctrl = client.post(
        f"/v1/sessions/{sid}/proposals/{pid}/control",
        json={"action": "dismiss"},
    )
    assert term_ctrl.status_code in (400, 409)

    # 5. Revoke mid-session -> subsequent turn DENIED & GET /v1/sessions/{id} redacts rows
    rev = client.post(
        f"/v1/sessions/{sid}/revoke",
        json={"reason": "mid_session_access_revoked"},
    )
    assert rev.status_code == 200
    assert rev.json()["revoked"] is True

    t2 = client.post(
        f"/v1/sessions/{sid}/turns",
        json={"concept_id": "concept.net_revenue"},
    )
    assert t2.status_code == 200
    assert t2.json()["decision"]["status"] == "DENIED"

    insp = client.get(f"/v1/sessions/{sid}")
    assert insp.status_code == 200
    insp_body = insp.json()
    planes = insp_body["planes"]
    auth_plane = planes["authoritative_business_records"] if isinstance(planes, dict) else next(
        p for p in planes if p["plane"] == "authoritative_business_records"
    )
    assert auth_plane.get("rows_redacted") is True
    assert (auth_plane.get("entries") or []) == []

    # 6. Export receipts & verify Ed25519 + Merkle
    rcpt = client.get(f"/v1/sessions/{sid}/receipts")
    assert rcpt.status_code == 200
    rcpt_body = rcpt.json()
    assert rcpt_body["verified"] is True
    assert rcpt_body["merkle_root"]
    assert rcpt_body["ed25519"]["signature_b64"]

    # 7. Unknown session returns 404
    assert client.get("/v1/sessions/nonexistent-session-id").status_code == 404


def test_api_federated_query_and_studio_sentinel_tab() -> None:
    client = TestClient(create_app(REPO_ROOT))

    # Federated query endpoint
    fq = client.get(
        "/v1/knowledge/federated-query",
        params={
            "q": "unique documents deduplication knowledge-base",
            "concept_id": "concept.knowledge_base_unique_documents",
            "user_id": "alice",
            "role": "knowledge_analyst",
            "org_id": "org-us",
            "workspace_root": str(WORKSPACE_ROOT),
        },
    )
    assert fq.status_code == 200
    fq_body = fq.json()
    assert fq_body["status"] == "VERIFIED"
    assert fq_body["zero_split_brain"] is True
    assert len(fq_body["unstructured_hits"]) >= 1
    assert fq_body["structured_result"]["status"] == "VERIFIED"
    assert fq_body["provenance_graph"]["graph_sha256"]

    # Epistemic block on simulated NeuroFlow-FM when claiming measured (authorized role exercises epistemic_guard)
    fq_denied = client.get(
        "/v1/knowledge/federated-query",
        params={
            "q": "NeuroFlow-FM ICC benchmark",
            "concept_id": "concept.neuroflow_fnirs_eeg_icc",
            "user_id": "alice",
            "role": "neuro_researcher",
            "org_id": "org-us",
            "requested_epistemic_label": "measured",
        },
    )
    assert fq_denied.status_code == 200
    assert fq_denied.json()["status"] == "DENIED"

    # Governance Studio HTML has 3rd tab-sentinel & panel-sentinel wired to Phase 4 endpoints
    studio = client.get("/")
    assert studio.status_code == 200
    html = studio.text
    assert "tab-sentinel" in html
    assert "panel-sentinel" in html
    assert "/v1/sentinel/" in html
    assert "/v1/sessions" in html
    assert "/v1/knowledge/federated-query" in html
    assert "/v1/workspace/observatory" in html


def test_cli_session_subcommands_and_audit_workspace_21_repos(tmp_path: Path, capsys: object) -> None:
    state_db = tmp_path / "cli_state.sqlite"
    receipt_db = tmp_path / "cli_receipts.sqlite"
    common = ["--repo-root", str(REPO_ROOT), "session", "--state-db", str(state_db), "--receipt-db", str(receipt_db)]

    # Start session
    rc = cli_main([*common, "start", "--user", "alice", "--role", "finance_analyst", "--org", "org-us", "--budget", "4"])
    assert rc == 0
    started = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    sid = started["session_id"]

    # List & inspect
    assert cli_main([*common, "list"]) == 0
    listed = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert any(s["session_id"] == sid for s in listed.get("sessions", []))

    # Turn
    assert cli_main([*common, "turn", "--session-id", sid, "--concept", "concept.net_revenue", "--group-by", "customer_segment"]) == 0
    turn_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert turn_out["decision"]["status"] == "VERIFIED"

    # Revoke & turn -> DENIED (CLI returns exit code 2 when decision != VERIFIED)
    assert cli_main([*common, "revoke", "--session-id", sid, "--reason", "cli_revoke"]) == 0
    capsys.readouterr()  # type: ignore[attr-defined]
    assert cli_main([*common, "turn", "--session-id", sid, "--concept", "concept.net_revenue"]) == 2
    rev_turn = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert rev_turn["authority_recheck"].startswith("DENIED_REVOKED")
    assert rev_turn["decision"]["status"] == "DENIED"

    # Receipts --verify
    assert cli_main([*common, "receipts", "--session-id", sid, "--verify"]) == 0
    rcpt_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert rcpt_out["verified"] is True

    # audit-workspace across 21+ repos / 30+ concepts
    html_out = tmp_path / "audit.html"
    assert cli_main(["audit-workspace", "--root", str(WORKSPACE_ROOT), "--html-out", str(html_out)]) == 0
    audit_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert audit_out["repos_audited"] >= 21
    assert audit_out["total_concepts"] >= 30
    assert audit_out["total_verified"] == audit_out["total_concepts"]
    assert audit_out["all_verified"] is True
    assert html_out.exists()


def test_v4_version_and_docs_reflect_21_repos_30_concepts() -> None:
    assert semantic_trust_plane.__version__ == "8.0.0"
    assert MESH_VERSION == "8.0.0"

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "8.0.0"' in pyproject

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "7.0.0" in readme
    assert "21" in readme
    assert "30" in readme

    index_html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "7.0.0" in index_html
    assert "21" in index_html
    assert "30" in index_html

    audit_html = (REPO_ROOT / "docs" / "workspace-audit.html").read_text(encoding="utf-8")
    assert "21" in audit_html
    assert "30" in audit_html
