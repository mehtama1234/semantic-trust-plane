from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from semantic_trust_plane.action_contracts import InMemoryActionTargetConnector
from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
from semantic_trust_plane.mcp_server import SemanticTrustMCPServer
from semantic_trust_plane.self_healing import sign_override_record

REPO_ROOT = Path(__file__).resolve().parents[1]


def _clone_repo_with_manifests(tmp_path: Path, name: str = "cli_repo") -> Path:
    dest = tmp_path / name
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    return dest


# ---------------------------------------------------------------------------
# 1. FastAPI Control-Plane Leap Endpoints
# ---------------------------------------------------------------------------


def test_api_warehouses_compile_databricks_and_federated_query(tmp_path: Path) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "api_fed_repo")
    client = TestClient(create_app(tmp_repo))

    # GET /v1/warehouses/status
    ws = client.get("/v1/warehouses/status")
    assert ws.status_code == 200
    ws_body = ws.json()
    assert ws_body["count"] >= 6
    dialects = {w["dialect"] for w in ws_body["warehouses"]}
    assert {"sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"} <= dialects

    # POST /v1/compile with dialect="databricks"
    comp = client.post(
        "/v1/compile",
        json={
            "concept_id": "concept.net_revenue",
            "dialect": "databricks",
            "group_by": ["customer_segment"],
            "filters": {"fiscal_quarter": "Q3-2026"},
        },
    )
    assert comp.status_code == 200
    comp_body = comp.json()
    assert comp_body["status"] == "COMPILED"
    assert comp_body["dialect"] == "databricks"
    assert "?" in comp_body["sql"]
    assert comp_body["params"]

    # POST /v1/federated/query (cross-dialect postgres + snowflake under one Merkle receipt)
    fed = client.post(
        "/v1/federated/query",
        json={
            "user_id": "carol",
            "role": "executive",
            "org_id": "org-us",
            "allow_cross_org": True,
            "join_keys": ["org_id"],
            "join_type": "INNER",
            "sub_queries": [
                {
                    "concept_id": "concept.net_revenue",
                    "dialect": "postgres",
                    "filters": {"fiscal_quarter": "Q3-2026"},
                    "alias": "fin",
                },
                {
                    "concept_id": "concept.inventory_at_risk",
                    "dialect": "snowflake",
                    "alias": "sc",
                },
            ],
        },
    )
    assert fed.status_code == 200
    fed_body = fed.json()
    assert fed_body["status"] == "VERIFIED"
    assert len(fed_body["sub_receipts"]) == 2
    assert len(fed_body["federated_merkle_root"]) == 64
    assert len(fed_body["rows"]) >= 1

    # Fail-closed RBAC & PII rejection on /v1/federated/query
    rbac_deny = client.post(
        "/v1/federated/query",
        json={
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "join_keys": ["org_id"],
            "sub_queries": [
                {"concept_id": "concept.gross_margin", "dialect": "postgres"},
            ],
        },
    )
    assert rbac_deny.status_code in (200, 403)
    if rbac_deny.status_code == 200:
        deny_body = rbac_deny.json()
        assert deny_body["status"] == "DENIED"
        assert deny_body["rows"] == []

    pii_deny = client.post(
        "/v1/federated/query",
        json={
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
            "join_keys": ["org_id"],
            "sub_queries": [
                {
                    "concept_id": "concept.net_revenue",
                    "dialect": "databricks",
                    "requested_fields": ["customer_email"],
                },
            ],
        },
    )
    assert pii_deny.status_code in (200, 403)
    if pii_deny.status_code == 200:
        pii_body = pii_deny.json()
        assert pii_body["status"] == "DENIED"
        assert pii_body["rows"] == []


def test_api_governed_action_contract_full_lifecycle(tmp_path: Path) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "api_act_repo")
    connector = InMemoryActionTargetConnector(
        {
            ("erp_sap", "PO-DFW-100"): {
                "po_status": "NONE",
                "qty": 0,
                "warehouse_code": "DFW-01",
            }
        }
    )
    client = TestClient(create_app(tmp_repo, action_connector=connector))

    # 1. Execute verified read query to obtain read_receipt_hash
    q = client.post(
        "/v1/query",
        json={
            "concept_id": "concept.inventory_at_risk",
            "user_id": "bob",
            "role": "supply_chain_ops",
            "org_id": "org-us",
            "group_by": ["warehouse_code"],
            "filters": {},
        },
    )
    assert q.status_code == 200
    q_body = q.json()
    assert q_body["status"] == "VERIFIED"
    read_hash = q_body["receipt_hash"]

    # 2. Drafting on a read_only concept fails closed with 403
    q_fin = client.post(
        "/v1/query",
        json={
            "concept_id": "concept.net_revenue",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
        },
    )
    ro_draft = client.post(
        "/v1/actions/draft",
        json={
            "concept_id": "concept.net_revenue",
            "action_type": "adjust_ledger",
            "target_system": "erp_sap",
            "target_resource_id": "LEDGER-1",
            "read_receipt_hash": q_fin.json()["receipt_hash"],
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
        },
    )
    assert ro_draft.status_code == 403

    # 3. Draft action contract on read_and_propose_escalation concept
    draft = client.post(
        "/v1/actions/draft",
        json={
            "concept_id": "concept.inventory_at_risk",
            "action_type": "issue_replenishment_po",
            "target_system": "erp_sap",
            "target_resource_id": "PO-DFW-100",
            "read_receipt_hash": read_hash,
            "proposed_changes": {"po_status": "ISSUED", "qty": 500},
            "preconditions": [{"field": "inventory_at_risk_usd", "op": ">", "value": 10000}],
            "read_context": {"inventory_at_risk_usd": 84000},
            "required_quorum": 2,
            "required_roles": ["supply_chain_director", "finance_controller"],
            "rationale": "Replenish DFW-01 safety stock after verified risk exposure.",
            "user_id": "bob",
            "role": "supply_chain_ops",
            "org_id": "org-us",
        },
    )
    assert draft.status_code == 200
    c_draft = draft.json()
    cid = c_draft["contract_id"]
    assert c_draft["status"] == "DRAFTED"
    assert c_draft["shadow_diff"]["after_state"]["po_status"] == "ISSUED"

    # 4. GET /v1/actions and GET /v1/actions/{id}
    listed = client.get("/v1/actions")
    assert listed.status_code == 200
    assert any(item["contract_id"] == cid for item in listed.json())

    fetched = client.get(f"/v1/actions/{cid}")
    assert fetched.status_code == 200
    assert fetched.json()["contract_id"] == cid

    # 5. Execute BEFORE quorum -> 409 Conflict
    pre_exec = client.post(f"/v1/actions/{cid}/execute", json={"executed_by": "bob"})
    assert pre_exec.status_code == 409

    # 6. Multi-party sign (2 parties)
    s1 = client.post(
        f"/v1/actions/{cid}/sign",
        json={
            "signer_id": "elena",
            "signer_role": "supply_chain_director",
            "org_id": "org-us",
            "approve": True,
            "meaning": "Approved DFW-01 replenishment PO after reviewing shadow diff.",
        },
    )
    assert s1.status_code == 200
    assert s1.json()["status"] == "QUORUM_PENDING"

    s2 = client.post(
        f"/v1/actions/{cid}/sign",
        json={
            "signer_id": "dana",
            "signer_role": "finance_controller",
            "org_id": "org-us",
            "approve": True,
            "meaning": "Finance controller sign-off on working capital allocation.",
        },
    )
    assert s2.status_code == 200
    assert s2.json()["status"] == "QUORUM_MET"

    # 7. Execute after quorum -> EXECUTED
    executed = client.post(f"/v1/actions/{cid}/execute", json={"executed_by": "ops-runner"})
    assert executed.status_code == 200
    ex_body = executed.json()
    assert ex_body["status"] == "EXECUTED"
    rb_token = ex_body["rollback_token"]
    assert rb_token

    # 8. Rollback -> ROLLED_BACK with rollback_verified=True
    rolled = client.post(
        f"/v1/actions/{cid}/rollback",
        json={
            "rollback_token": rb_token,
            "actor_id": "dana",
            "actor_role": "finance_controller",
            "reason": "Vendor lead time recovered; revert emergency PO.",
        },
    )
    assert rolled.status_code == 200
    rb_body = rolled.json()
    assert rb_body["status"] == "ROLLED_BACK"
    assert rb_body["rollback_verified"] is True
    assert rb_body["post_rollback_state_sha256"] == rb_body["pre_state_sha256"]


def test_api_provenance_bundle_and_verification(tmp_path: Path) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "api_prov_repo")
    client = TestClient(create_app(tmp_repo))

    client.post(
        "/v1/query",
        json={
            "concept_id": "concept.net_revenue",
            "user_id": "alice",
            "role": "finance_analyst",
            "org_id": "org-us",
        },
    )

    bundle_resp = client.get("/v1/receipts/bundle?include_provenance=true")
    assert bundle_resp.status_code == 200
    bundle = bundle_resp.json()
    assert bundle["provenance"]["schema"] == "semantic-trust-plane.provenance.v1"
    assert {"ed25519", "cosign", "tee"} <= set(bundle["provenance"].keys())

    ok_resp = client.post(
        "/v1/provenance/verify",
        json={"bundle": bundle, "require_provenance": True},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["verified"] is True
    assert ok_resp.json()["has_provenance"] is True

    # Tampered bundle rejection
    tampered = json.loads(json.dumps(bundle))
    tampered["merkle_root"] = "f" * 64
    bad_resp = client.post(
        "/v1/provenance/verify",
        json={"bundle": tampered, "require_provenance": True},
    )
    assert bad_resp.status_code == 200
    assert bad_resp.json()["verified"] is False


@pytest.mark.parametrize("fmt", ["dbt_metricflow", "lookml", "cube", "snowflake_sv"])
def test_api_adapters_export_and_import_all_formats_plus_invalid(
    tmp_path: Path, fmt: str
) -> None:
    client = TestClient(create_app(REPO_ROOT))

    exp = client.post(
        "/v1/adapters/export",
        json={"format": fmt, "concept_id": "concept.net_revenue"},
    )
    assert exp.status_code == 200
    exp_body = exp.json()
    assert exp_body["format"] == fmt
    assert exp_body["model_name"] == "finance_revenue"
    assert exp_body["content"].strip()

    out_dir = tmp_path / f"imp_{fmt}"
    imp = client.post(
        "/v1/adapters/import",
        json={
            "format": fmt,
            "source": exp_body["content"],
            "out_root": str(out_dir),
        },
    )
    assert imp.status_code == 200
    imp_body = imp.json()
    assert imp_body["count"] >= 1
    assert (out_dir / imp_body["artifacts"][0]["ossie_path"]).exists()


def test_api_adapters_invalid_format_returns_400() -> None:
    client = TestClient(create_app(REPO_ROOT))
    bad_exp = client.post(
        "/v1/adapters/export",
        json={"format": "unknown_bi_format", "concept_id": "concept.net_revenue"},
    )
    assert bad_exp.status_code == 400

    bad_imp = client.post(
        "/v1/adapters/import",
        json={"format": "unknown_bi_format", "source": "name: foo"},
    )
    assert bad_imp.status_code == 400


def test_api_heal_propose_and_promote(tmp_path: Path) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "api_heal_repo")
    client = TestClient(create_app(tmp_repo))

    clean_ov = sign_override_record(
        {
            "id": "ov_api_001",
            "concept_id": "concept.net_revenue",
            "domain": "semantic_governance",
            "prompt": "Clarify credit memo cutoff for concept.net_revenue.",
            "chosen": "Credit memos posted within 48 hours of quarter close accrue to the closing quarter.",
            "rejected": "Unverified ad-hoc agent handling of quarter-end credit memos.",
            "receipt_hash": "c" * 64,
            "ossie_patch": {"yaml_comment": "API self-healing clarification"},
        }
    )

    prop = client.post(
        "/v1/heal/propose",
        json={
            "overrides": [clean_ov],
            "target_concepts": ["concept.net_revenue"],
        },
    )
    assert prop.status_code == 200
    prop_body = prop.json()
    assert prop_body["status"] == "READY_TO_PROMOTE"
    assert prop_body["gate_passed"] is True
    pid = prop_body["proposal_id"]

    prom = client.post(f"/v1/heal/{pid}/promote")
    assert prom.status_code == 200
    prom_body = prom.json()
    assert prom_body["status"] == "PROMOTED"
    assert prom_body["promoted"] is True


# ---------------------------------------------------------------------------
# 2. MCP Server Leap Tools
# ---------------------------------------------------------------------------


def test_mcp_server_all_11_tools_and_leap_calls(tmp_path: Path) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "mcp_repo")
    connector = InMemoryActionTargetConnector(
        {("erp_sap", "PO-MCP-01"): {"po_status": "OPEN", "qty": 10}}
    )
    server = SemanticTrustMCPServer(tmp_repo, action_connector=connector)

    list_resp = server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {t["name"] for t in list_resp["result"]["tools"]}
    expected_11 = {
        "list_okf_concepts",
        "verify_attestations",
        "query_attested_metric",
        "submit_hitl_proposal",
        "get_receipt_chain",
        "query_federated_metrics",
        "draft_governed_action",
        "sign_governed_action",
        "execute_governed_action",
        "rollback_governed_action",
        "verify_provenance_bundle",
    }
    assert len(list_resp["result"]["tools"]) == 11
    assert tools == expected_11

    # 1. query_federated_metrics
    fed = server.call_tool(
        "query_federated_metrics",
        {
            "user_id": "carol",
            "role": "executive",
            "org_id": "org-us",
            "allow_cross_org": True,
            "join_keys": ["org_id"],
            "sub_queries": [
                {"concept_id": "concept.net_revenue", "dialect": "bigquery", "filters": {"fiscal_quarter": "Q3-2026"}},
                {"concept_id": "concept.inventory_at_risk", "dialect": "databricks"},
            ],
        },
    )
    assert fed["status"] == "VERIFIED"
    assert len(fed["federated_merkle_root"]) == 64

    # 2. draft -> sign -> execute -> rollback governed action via MCP tools
    read_dec = server.call_tool(
        "query_attested_metric",
        {
            "concept_id": "concept.inventory_at_risk",
            "user_id": "bob",
            "role": "supply_chain_ops",
            "org_id": "org-us",
        },
    )
    assert read_dec["status"] == "VERIFIED"

    drafted = server.call_tool(
        "draft_governed_action",
        {
            "concept_id": "concept.inventory_at_risk",
            "action_type": "issue_replenishment_po",
            "target_system": "erp_sap",
            "target_resource_id": "PO-MCP-01",
            "read_receipt_hash": read_dec["receipt_hash"],
            "user_id": "bob",
            "role": "supply_chain_ops",
            "org_id": "org-us",
            "proposed_changes": {"po_status": "EXPEDITED", "qty": 250},
            "required_quorum": 2,
            "required_roles": ["supply_chain_director", "finance_controller"],
            "rationale": "Expedite PO via MCP governed action contract.",
        },
    )
    cid = drafted["contract_id"]
    assert drafted["status"] == "DRAFTED"

    s1 = server.call_tool(
        "sign_governed_action",
        {
            "contract_id": cid,
            "signer_id": "elena",
            "signer_role": "supply_chain_director",
            "org_id": "org-us",
            "approve": True,
            "meaning": "Director approves expedited replenishment quantity.",
        },
    )
    assert s1["status"] == "QUORUM_PENDING"

    s2 = server.call_tool(
        "sign_governed_action",
        {
            "contract_id": cid,
            "signer_id": "dana",
            "signer_role": "finance_controller",
            "org_id": "org-us",
            "approve": True,
            "meaning": "Controller approves budget allocation for PO-MCP-01.",
        },
    )
    assert s2["status"] == "QUORUM_MET"

    executed = server.call_tool(
        "execute_governed_action",
        {"contract_id": cid, "executed_by": "mcp-executor"},
    )
    assert executed["status"] == "EXECUTED"

    rolled = server.call_tool(
        "rollback_governed_action",
        {
            "contract_id": cid,
            "rollback_token": executed["rollback_token"],
            "actor_id": "dana",
            "actor_role": "finance_controller",
            "reason": "Rollback verification test.",
        },
    )
    assert rolled["status"] == "ROLLED_BACK"
    assert rolled["rollback_verified"] is True

    # 3. verify_provenance_bundle
    bundle = server.engine.export_signed_audit_bundle(
        signer=Ed25519KeyPair.generate(key_id="mcp-auditor"),
        cosign_attestor=CosignAttestor(),
        tee_attestor=TEEAttestor(),
    )
    ver_ok = server.call_tool(
        "verify_provenance_bundle",
        {"bundle": bundle, "require_provenance": True},
    )
    assert ver_ok["verified"] is True
    assert ver_ok["has_provenance"] is True


# ---------------------------------------------------------------------------
# 3. CLI Leap Subcommands (isolated in tmp_path)
# ---------------------------------------------------------------------------


def test_cli_federate_action_bundle_adapter_heal_and_preflight(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tmp_repo = _clone_repo_with_manifests(tmp_path, "cli_repo")

    # 1. federate
    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "federate",
            "--concepts",
            "concept.net_revenue",
            "concept.inventory_at_risk",
            "--dialects",
            "postgres",
            "databricks",
            "--role",
            "executive",
            "--cross-org",
        ]
    )
    assert rc == 0
    fed_out = json.loads(capsys.readouterr().out)
    assert fed_out["status"] == "VERIFIED"
    assert len(fed_out["federated_merkle_root"]) == 64

    # 2. action-draft -> action-sign (x2) -> action-execute -> action-rollback
    state_db = tmp_path / "cli_actions.db"
    receipt_db = tmp_path / "cli_receipts.db"

    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "action-draft",
            "--concept",
            "concept.inventory_at_risk",
            "--action-type",
            "issue_replenishment_po",
            "--target-system",
            "erp_sap",
            "--target-resource-id",
            "PO-CLI-01",
            "--proposed-changes",
            '{"po_status":"ISSUED","qty":120}',
            "--required-quorum",
            "2",
            "--required-roles",
            "supply_chain_director",
            "finance_controller",
            "--rationale",
            "CLI governed action draft test.",
            "--state-db",
            str(state_db),
            "--receipt-db",
            str(receipt_db),
        ]
    )
    assert rc == 0
    draft_out = json.loads(capsys.readouterr().out)
    cid = draft_out["contract_id"]
    assert draft_out["status"] == "DRAFTED"

    for sid, srole, meaning in [
        ("elena", "supply_chain_director", "Director CLI e-signature approval for PO-CLI-01."),
        ("dana", "finance_controller", "Controller CLI e-signature approval for PO-CLI-01."),
    ]:
        rc = cli_main(
            [
                "--repo-root",
                str(tmp_repo),
                "action-sign",
                "--contract-id",
                cid,
                "--signer-id",
                sid,
                "--signer-role",
                srole,
                "--meaning",
                meaning,
                "--state-db",
                str(state_db),
                "--receipt-db",
                str(receipt_db),
            ]
        )
        assert rc == 0
        capsys.readouterr()

    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "action-execute",
            "--contract-id",
            cid,
            "--state-db",
            str(state_db),
            "--receipt-db",
            str(receipt_db),
        ]
    )
    assert rc == 0
    exec_out = json.loads(capsys.readouterr().out)
    assert exec_out["status"] == "EXECUTED"

    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "action-rollback",
            "--contract-id",
            cid,
            "--rollback-token",
            exec_out["rollback_token"],
            "--actor-id",
            "dana",
            "--actor-role",
            "finance_controller",
            "--reason",
            "CLI rollback verification",
            "--state-db",
            str(state_db),
            "--receipt-db",
            str(receipt_db),
        ]
    )
    assert rc == 0
    rb_out = json.loads(capsys.readouterr().out)
    assert rb_out["status"] == "ROLLED_BACK"
    assert rb_out["rollback_verified"] is True

    # 3. verify-bundle --require-provenance (via signed bundle written to tmp_path)
    app = create_app(tmp_repo)
    client = TestClient(app)
    client.post(
        "/v1/query",
        json={"concept_id": "concept.net_revenue", "user_id": "alice", "role": "finance_analyst", "org_id": "org-us"},
    )
    signed_bundle = client.get("/v1/receipts/bundle?include_provenance=true").json()
    bundle_path = tmp_path / "audit_bundle.json"
    bundle_path.write_text(json.dumps(signed_bundle), encoding="utf-8")

    rc = cli_main(["verify-bundle", "--bundle", str(bundle_path), "--require-provenance"])
    assert rc == 0
    vb_out = json.loads(capsys.readouterr().out)
    assert vb_out["verified"] is True

    signed_bundle["merkle_root"] = "0" * 64
    tampered_path = tmp_path / "tampered_bundle.json"
    tampered_path.write_text(json.dumps(signed_bundle), encoding="utf-8")
    rc_bad = cli_main(["verify-bundle", "--bundle", str(tampered_path), "--require-provenance"])
    assert rc_bad == 1
    assert json.loads(capsys.readouterr().out)["verified"] is False

    # 4. export-adapter & import-adapter
    exported_lkml = tmp_path / "finance.view.lkml"
    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "export-adapter",
            "--format",
            "lookml",
            "--model",
            "ossie/finance_revenue.yaml",
            "--out",
            str(exported_lkml),
        ]
    )
    assert rc == 0
    capsys.readouterr()
    assert exported_lkml.exists()

    imp_root = tmp_path / "cli_adapter_import"
    rc = cli_main(
        [
            "import-adapter",
            "--format",
            "lookml",
            "--input",
            str(exported_lkml),
            "--out-root",
            str(imp_root),
        ]
    )
    assert rc == 0
    imp_out = json.loads(capsys.readouterr().out)
    assert len(imp_out) >= 1
    assert (imp_root / imp_out[0]["ossie_path"]).exists()

    # 5. heal --apply against isolated tmp_repo
    ov_file = tmp_path / "overrides.json"
    ov_file.write_text(
        json.dumps(
            [
                sign_override_record(
                    {
                        "id": "ov_cli_001",
                        "concept_id": "concept.net_revenue",
                        "domain": "semantic_governance",
                        "prompt": "Apply governed credit memo clarification for concept.net_revenue.",
                        "chosen": "Credit memos within 48h of fiscal close accrue to closing quarter.",
                        "rejected": "Ad-hoc unverified credit memo treatment.",
                        "receipt_hash": "d" * 64,
                        "ossie_patch": {"yaml_comment": "CLI heal applied"},
                    }
                )
            ]
        ),
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "--repo-root",
            str(tmp_repo),
            "heal",
            "--concept",
            "concept.net_revenue",
            "--override-file",
            str(ov_file),
            "--apply",
        ]
    )
    assert rc == 0
    heal_out = json.loads(capsys.readouterr().out)
    assert heal_out["status"] == "PROMOTED"
    assert heal_out["promoted"] is True

    # 6. Subprocess python -m semantic_trust_plane.cli preflight
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "semantic_trust_plane.cli", "preflight"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    pf = json.loads(proc.stdout)
    assert pf["passed"] is True
    assert pf["gates_passed"] == 6
    assert pf["gates_total"] == 6
