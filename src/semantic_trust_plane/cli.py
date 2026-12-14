from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import html
import json
import os
import secrets
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from .action_contracts import ActionContractManager
from .agent_runtime import SessionRuntimeManager, verify_session_receipt_bundle
from .attest import governed_attest_concept
from .compliance_engine import ComplianceEngine, RegulatoryFrameworkId, verify_compliance_bundle
from .crypto_provenance import Ed25519KeyPair
from .dbt_importer import import_dbt_schema
from .delegation import DelegationManager
from .diff import diff_ossie_files
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .federated import FederatedTrustEngine
from .federation_mesh import (
    EquivocationError,
    FederationAuthError,
    FederationConflictError,
    FederationMeshManager,
    FederationValidationError,
)
from .graph import build_lineage_graph
from .ledger import ReceiptLedger, verify_audit_bundle
from .mcp_server import SemanticTrustMCPServer
from .models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from .nl_router import resolve_nl_question
from .observatory import collect_workspace_observatory
from .okf_loader import load_okf_catalog
from .ossie_compiler import load_ossie_model
from .preflight import run_production_preflight
from .proof_exchange import (
    EXCHANGE_CRL_SCHEMA,
    ClaimIssuer,
    ClaimRevocationList,
    ClaimVerifier,
)
from .replay_simulator import CounterfactualReplaySimulator, PolicyCandidateSpec
from .self_healing import SelfHealingOrchestrator
from .sentinel import DriftSentinel
from .streaming_guard import StreamGuardConfig, StreamingSemanticGuard
from .universal_adapters import export_adapter, import_adapter
from .warehouse import init_warehouse


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _resolve_cli_dbs(repo_root: Path, state_db: Path | None, receipt_db: Path | None) -> tuple[Path, Path]:
    repo_tag = hashlib.sha256(str(repo_root.resolve()).encode("utf-8")).hexdigest()[:12]
    env_state = os.getenv("SEMANTIC_ACTION_DB")
    env_receipt = os.getenv("SEMANTIC_RECEIPT_DB")
    resolved_state = state_db or (Path(env_state) if env_state else Path(tempfile.gettempdir()) / f"stp_cli_actions_{repo_tag}.db")
    resolved_receipt = receipt_db or (Path(env_receipt) if env_receipt else resolved_state.with_suffix(".ledger.db"))
    return resolved_state, resolved_receipt


def _parse_exchange_scalar(raw: str) -> float | int | str | bool:
    s = raw.strip()
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        if "." not in s and "e" not in low:
            return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        return s


def _parse_exchange_assertion(raw: str) -> dict[str, object]:
    s = raw.strip()
    if s.startswith("{"):
        parsed = json.loads(s)
        if not isinstance(parsed, dict):
            raise ValueError("JSON assertion must be an object.")
        return parsed
    parts = s.split(":", 2)
    if len(parts) != 3:
        raise ValueError(f"Assertion '{raw}' must be JSON or 'metric:op:threshold'.")
    metric, op, threshold_raw = parts
    return {
        "metric": metric.strip(),
        "op": op.strip(),
        "threshold": _parse_exchange_scalar(threshold_raw),
    }


def _resolve_pinned_pubkey(
    *,
    pubkey_b64: str | None,
    pubkey_file: Path | None,
    allow_unpinned: bool,
    packet_dict: dict[str, object],
) -> str | None:
    if pubkey_b64 is not None and pubkey_b64.strip():
        return pubkey_b64.strip()
    if pubkey_file is not None:
        raw = pubkey_file.read_text(encoding="utf-8").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                val = parsed.get("issuer_public_key_b64") or parsed.get("public_key_b64") or ""
                if str(val).strip():
                    return str(val).strip()
        if raw:
            return raw
    if allow_unpinned:
        return str(packet_dict.get("issuer_public_key_b64", ""))
    return None


def _is_sqlite_file(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(15) == b"SQLite format 3"
    except OSError:
        return False


def _populate_crl_from_json(crl: ClaimRevocationList, data: object) -> None:
    if isinstance(data, dict):
        revs = data.get("revocations")
        if isinstance(revs, list):
            for item in revs:
                if isinstance(item, dict):
                    kind = str(item.get("kind", "claim"))
                    target_id = str(item.get("target_id") or item.get("claim_id") or item.get("key_id") or "").strip()
                    reason = str(item.get("reason", "revoked_by_issuer"))
                    revoked_by = str(item.get("revoked_by", "cli"))
                    issuer_org_id = str(item.get("issuer_org_id", ""))
                    if target_id:
                        if kind == "key" or item.get("key_id") and not item.get("claim_id"):
                            crl.revoke_key(target_id, reason=reason, revoked_by=revoked_by, issuer_org_id=issuer_org_id)
                        else:
                            crl.revoke_claim(target_id, reason=reason, revoked_by=revoked_by, issuer_org_id=issuer_org_id)
                elif isinstance(item, str) and item.strip():
                    crl.revoke_claim(item.strip())
        for cid in data.get("claim_ids", []) if isinstance(data.get("claim_ids"), list) else []:
            if str(cid).strip():
                crl.revoke_claim(str(cid).strip())
        for kid in data.get("key_ids", []) if isinstance(data.get("key_ids"), list) else []:
            if str(kid).strip():
                crl.revoke_key(str(kid).strip())
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                _populate_crl_from_json(crl, {"revocations": [item]})
            elif isinstance(item, str) and item.strip():
                crl.revoke_claim(item.strip())


def _load_cli_crl(crl_file: Path | None, state_db: Path | None = None) -> ClaimRevocationList:
    if crl_file is not None and crl_file.exists() and _is_sqlite_file(crl_file) and state_db is None:
        return ClaimRevocationList(sqlite_path=crl_file)
    crl = ClaimRevocationList(sqlite_path=state_db)
    if crl_file is not None and crl_file.exists():
        if _is_sqlite_file(crl_file):
            tmp = ClaimRevocationList(sqlite_path=crl_file)
            try:
                _populate_crl_from_json(crl, {"revocations": tmp.list_revocations()})
            finally:
                tmp.close()
        else:
            parsed = json.loads(crl_file.read_text(encoding="utf-8"))
            _populate_crl_from_json(crl, parsed)
    return crl


def _load_or_create_federation_identity(
    state_db: Path | None,
    *,
    default_node_id: str = "node-cli",
) -> tuple[str, Ed25519KeyPair, int]:
    if state_db is None:
        signer = Ed25519KeyPair.generate(key_id=f"fed-{default_node_id}")
        return default_node_id, signer, 0
    key_file = state_db.with_suffix(state_db.suffix + ".fedkey.json")
    if key_file.is_file():
        data = json.loads(key_file.read_text(encoding="utf-8"))
        seed = base64.b64decode(str(data["seed_b64"]).encode("ascii"))
        nid = str(data.get("node_id", default_node_id))
        kid = str(data.get("key_id", f"fed-{nid}"))
        last_seq = int(data.get("last_lamport_seq", 0))
        return nid, Ed25519KeyPair.generate(seed=seed, key_id=kid), last_seq
    seed = secrets.token_bytes(32)
    kid = f"fed-{default_node_id}"
    signer = Ed25519KeyPair.generate(seed=seed, key_id=kid)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(
        json.dumps(
            {
                "node_id": default_node_id,
                "key_id": kid,
                "seed_b64": base64.b64encode(seed).decode("ascii"),
                "last_lamport_seq": 0,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return default_node_id, signer, 0


def _bump_federation_lamport_seq(state_db: Path | None, seq: int) -> None:
    if state_db is None:
        return
    key_file = state_db.with_suffix(state_db.suffix + ".fedkey.json")
    if key_file.is_file():
        data = json.loads(key_file.read_text(encoding="utf-8"))
        data["last_lamport_seq"] = int(seq)
        key_file.write_text(json.dumps(data, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trustplane",
        description="Semantic Trust Plane CLI (OKF + Apache Ossie + SHA-256 + RLS + Locked-Exam CI)",
    )
    parser.add_argument("--repo-root", type=Path, default=_default_repo_root())
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("verify", help="Verify SHA-256 attestations between all OKF docs and Ossie models")

    q = sub.add_parser("query", help="Execute a governed semantic query")
    q.add_argument("--concept", required=True, help="OKF concept id (e.g. concept.net_revenue)")
    q.add_argument("--role", default="finance_analyst")
    q.add_argument("--org", default="org-us")
    q.add_argument("--user", default="cli-user")
    q.add_argument("--cross-org", action="store_true")
    q.add_argument("--group-by", nargs="*", default=[])
    q.add_argument("--filter", action="append", default=[], help="key=value filter")
    q.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger path")

    sub.add_parser("eval", help="Run Meridian-style locked accuracy exam + 6/6 red-team gauntlet")

    att = sub.add_parser("attest", help="Eval-gated re-attestation of an OKF policy to its Ossie YAML")
    att.add_argument("--concept", required=True, help="OKF concept id to re-attest")

    sub.add_parser("mcp", help="Run JSON-RPC 2.0 MCP server over stdio")

    ask_p = sub.add_parser("ask", help="Ask a plain-English business question through the governed NL router")
    ask_p.add_argument("question", help="Natural-language business question")
    ask_p.add_argument("--role", default="finance_analyst")
    ask_p.add_argument("--org", default="org-us")
    ask_p.add_argument("--user", default="cli-user")
    ask_p.add_argument("--cross-org", action="store_true")

    aw = sub.add_parser("audit-workspace", help="Verify OKF <-> Ossie SHA-256 attestations across all repos under a root directory")
    aw.add_argument("--root", type=Path, required=True, help="Workspace parent directory containing multiple repos")
    aw.add_argument("--html-out", type=Path, default=None, help="Optional path to write a zero-CDN HTML Executive Proof Report")

    dbt_p = sub.add_parser("import-dbt", help="Import a dbt schema.yml into SHA-256-attested Apache Ossie + OKF files")
    dbt_p.add_argument("--schema", type=Path, required=True, help="Path to dbt schema.yml")
    dbt_p.add_argument("--out-root", type=Path, default=_default_repo_root())
    dbt_p.add_argument("--domain", default="analytics")

    sub.add_parser("graph", help="Emit OKF -> SHA-256 -> Ossie -> Table lineage graph (JSON + Mermaid)")
    sub.add_parser("preflight", help="Run 6-gate deterministic production readiness preflight check")

    doc_p = sub.add_parser("doctor", help="Run production readiness and deployment diagnostics")
    doc_p.add_argument(
        "--production",
        action="store_true",
        help="Fail with exit code 1 if development defaults (auth disabled, dev secrets, memory DB) are active",
    )

    oa_p = sub.add_parser("openapi", help="Export frozen OpenAPI 3.1 contract JSON")
    oa_p.add_argument(
        "--out",
        type=Path,
        default=Path("docs/openapi.json"),
        help="Output path for OpenAPI 3.1 JSON (default: docs/openapi.json)",
    )

    diff_p = sub.add_parser("diff", help="Compute governance-aware semantic diff between two Apache Ossie YAML files")
    diff_p.add_argument("baseline", type=Path)
    diff_p.add_argument("candidate", type=Path)

    srv = sub.add_parser("serve", help="Run FastAPI control plane & Signal-Desk UI")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8090)

    fed = sub.add_parser("federate", help="Execute a cross-domain federated query across multiple warehouses under one Merkle receipt")
    fed.add_argument("--concepts", nargs="+", required=True, help="Two or more OKF concept IDs")
    fed.add_argument("--dialects", nargs="+", default=["sqlite"], help="Warehouse dialects matching concepts (or single dialect)")
    fed.add_argument("--join-keys", nargs="+", default=["org_id"])
    fed.add_argument("--join-type", default="INNER", choices=["INNER", "LEFT"])
    fed.add_argument("--role", default="finance_analyst")
    fed.add_argument("--org", default="org-us")
    fed.add_argument("--user", default="cli-user")
    fed.add_argument("--cross-org", action="store_true")
    fed.add_argument("--group-by", nargs="*", default=[])
    fed.add_argument("--filter", action="append", default=[], help="key=value filter")

    ad = sub.add_parser("action-draft", help="Draft a governed external action contract with shadow dry-run diff")
    ad.add_argument("--concept", required=True)
    ad.add_argument("--action-type", required=True)
    ad.add_argument("--target-system", required=True)
    ad.add_argument("--target-resource-id", required=True)
    ad.add_argument("--read-receipt-hash", default=None)
    ad.add_argument("--proposed-changes", default="{}", help="JSON object of proposed target state changes")
    ad.add_argument("--preconditions", default="[]", help="JSON list of precondition objects")
    ad.add_argument("--required-quorum", type=int, default=2)
    ad.add_argument("--required-roles", nargs="*", default=[])
    ad.add_argument("--rationale", default="")
    ad.add_argument("--role", default="supply_chain_ops")
    ad.add_argument("--org", default="org-us")
    ad.add_argument("--user", default="cli-user")
    ad.add_argument("--cross-org", action="store_true")
    ad.add_argument("--state-db", type=Path, default=None)
    ad.add_argument("--receipt-db", type=Path, default=None)

    asg = sub.add_parser("action-sign", help="Attach a dual HMAC + Ed25519 quorum signature to an action contract")
    asg.add_argument("--contract-id", required=True)
    asg.add_argument("--signer-id", required=True)
    asg.add_argument("--signer-role", required=True)
    asg.add_argument("--org", default="org-us")
    asg.add_argument("--reject", action="store_true", help="Reject instead of approve")
    asg.add_argument("--meaning", required=True)
    asg.add_argument("--cross-org", action="store_true")
    asg.add_argument("--state-db", type=Path, default=None)
    asg.add_argument("--receipt-db", type=Path, default=None)

    aex = sub.add_parser("action-execute", help="Execute a quorum-met governed action contract")
    aex.add_argument("--contract-id", required=True)
    aex.add_argument("--executed-by", default="cli-executor")
    aex.add_argument("--state-db", type=Path, default=None)
    aex.add_argument("--receipt-db", type=Path, default=None)

    arb = sub.add_parser("action-rollback", help="Compensate and verify rollback of an executed action contract")
    arb.add_argument("--contract-id", required=True)
    arb.add_argument("--rollback-token", required=True)
    arb.add_argument("--actor-id", required=True)
    arb.add_argument("--actor-role", default="executive")
    arb.add_argument("--reason", default="")
    arb.add_argument("--state-db", type=Path, default=None)
    arb.add_argument("--receipt-db", type=Path, default=None)

    hl = sub.add_parser("heal", help="Run R3 closed-loop self-healing (hygiene -> stage -> diff -> meridian exam -> attest)")
    hl.add_argument("--concept", action="append", default=[], help="Target OKF concept ID(s)")
    hl.add_argument("--apply", action="store_true", help="Promote passing candidate patch to live OKF/Ossie and attest")
    hl.add_argument("--override-file", type=Path, default=None, help="JSON file containing signed override records")
    hl.add_argument("--diagnostic-file", type=Path, default=None, help="JSON file containing drift/abstention diagnostics")
    hl.add_argument("--signing-secret", default="dev-local-hmac-key")
    hl.add_argument("--allow-formula-change", action="store_true")

    vb = sub.add_parser("verify-bundle", help="Verify an exported audit bundle (chain, Merkle root, Ed25519, Cosign, TEE)")
    vb.add_argument("--bundle", type=Path, required=True, help="Path to audit bundle JSON")
    vb.add_argument("--require-provenance", action="store_true")

    ia = sub.add_parser("import-adapter", help="Import dbt-metricflow, lookml, cube, or snowflake-sv into OKF + Ossie")
    ia.add_argument("--format", required=True, choices=["dbt-metricflow", "dbt_metricflow", "lookml", "cube", "snowflake-sv", "snowflake_sv"])
    ia.add_argument("--input", type=Path, required=True)
    ia.add_argument("--out-root", type=Path, default=_default_repo_root())
    ia.add_argument("--domain", default="analytics")
    ia.add_argument("--owner", default="data-platform@enterprise.local")

    ea = sub.add_parser("export-adapter", help="Export an Apache Ossie model + OKF policies to dbt-metricflow, lookml, cube, or snowflake-sv")
    ea.add_argument("--format", required=True, choices=["dbt-metricflow", "dbt_metricflow", "lookml", "cube", "snowflake-sv", "snowflake_sv"])
    ea.add_argument("--model", type=Path, required=True, help="Path to Apache Ossie YAML model")
    ea.add_argument("--concept", action="append", default=[], help="Optional concept_id(s) to include")
    ea.add_argument("--out", type=Path, default=None)

    sen = sub.add_parser("sentinel", help="Continuous Cross-Repo Drift Sentinel & Auto-Remediation Engine")
    sen_sub = sen.add_subparsers(dest="sentinel_command", required=True)

    sen_scan = sen_sub.add_parser("scan", help="Scan workspace or single repository for OKF <-> Ossie drift")
    sen_scan.add_argument("--root", type=Path, default=None, help="Workspace root directory (defaults to repo_root.parent)")
    sen_scan.add_argument("--repo", type=Path, default=None, help="Optional single repository root to scan")
    sen_scan.add_argument("--baseline-ref", default=None, help="Optional git baseline ref (e.g. HEAD or HEAD~1)")
    sen_scan.add_argument("--out", type=Path, default=None, help="Optional JSON output path")
    sen_scan.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger path")

    sen_status = sen_sub.add_parser("status", help="Show Drift Sentinel ledger and incident summary")
    sen_status.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger path")

    sen_report = sen_sub.add_parser("report", help="Show stored Sentinel incident report and verification metadata")
    sen_report.add_argument("--incident-id", required=True, help="Sentinel incident ID (e.g. SENT-0001)")
    sen_report.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger path")

    sess = sub.add_parser("session", help="Governed multi-turn agent session runtime (4-plane isolation & receipts)")
    sess.add_argument("--state-db", type=Path, default=None, help="Optional SQLite session state DB path")
    sess.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger DB path")
    sess_sub = sess.add_subparsers(dest="session_command", required=True)

    sess_start = sess_sub.add_parser("start", help="Start a new governed agent session")
    sess_start.add_argument("--user", required=True)
    sess_start.add_argument("--role", required=True)
    sess_start.add_argument("--org", required=True)
    sess_start.add_argument("--cross-org", action="store_true")
    sess_start.add_argument("--purpose", default="analytics")
    sess_start.add_argument("--budget", type=int, default=5)
    sess_start.add_argument("--per-turn-budget", type=int, default=2)
    sess_start.add_argument("--traceparent", default=None)
    sess_start.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_start.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_list = sess_sub.add_parser("list", help="List persisted governed sessions")
    sess_list.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_list.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_inspect = sess_sub.add_parser("inspect", help="Inspect a governed session and its 4 memory planes")
    sess_inspect.add_argument("--session-id", required=True)
    sess_inspect.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_inspect.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_turn = sess_sub.add_parser("turn", help="Execute a governed turn with per-turn authority re-check")
    sess_turn.add_argument("--session-id", required=True)
    sess_turn.add_argument("--question", default=None)
    sess_turn.add_argument("--concept", default=None)
    sess_turn.add_argument("--role", default=None)
    sess_turn.add_argument("--org", default=None)
    sess_turn.add_argument("--user", default=None)
    sess_turn.add_argument("--cross-org", action="store_true", default=None)
    sess_turn.add_argument("--group-by", nargs="*", default=[])
    sess_turn.add_argument("--filter", action="append", default=[], help="key=value filter")
    sess_turn.add_argument("--epistemic-label", default=None)
    sess_turn.add_argument("--traceparent", default=None)
    sess_turn.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_turn.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_revoke = sess_sub.add_parser("revoke", help="Revoke session or principal authority mid-session")
    sess_revoke.add_argument("--session-id", required=True)
    sess_revoke.add_argument("--user", default=None)
    sess_revoke.add_argument("--role", default=None)
    sess_revoke.add_argument("--org", default=None)
    sess_revoke.add_argument("--reason", default="revoked_mid_session")
    sess_revoke.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_revoke.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_ctrl = sess_sub.add_parser("control", help="Apply correct|dismiss|defer|stop control to a session proposal")
    sess_ctrl.add_argument("--session-id", required=True)
    sess_ctrl.add_argument("--proposal-id", required=True)
    sess_ctrl.add_argument("--action", required=True, choices=["correct", "dismiss", "defer", "stop"])
    sess_ctrl.add_argument("--actor-id", default=None)
    sess_ctrl.add_argument("--note", default="")
    sess_ctrl.add_argument("--defer-turns", type=int, default=1)
    sess_ctrl.add_argument("--scope", default="signal", choices=["signal", "session"])
    sess_ctrl.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_ctrl.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    sess_rcpt = sess_sub.add_parser("receipts", help="Export and optionally verify Ed25519 + Merkle session receipts")
    sess_rcpt.add_argument("--session-id", required=True)
    sess_rcpt.add_argument("--verify", action="store_true")
    sess_rcpt.add_argument("--state-db", type=Path, default=argparse.SUPPRESS)
    sess_rcpt.add_argument("--receipt-db", type=Path, default=argparse.SUPPRESS)

    exch = sub.add_parser("exchange", help="OKF-Exchange v1 inter-org zero-leakage verifiable claim exchange")
    exch_sub = exch.add_subparsers(dest="exchange_command", required=True)

    exch_issue = exch_sub.add_parser("issue", help="Issue a signed OKF-Exchange v1 VerifiableClaimPacket")
    exch_issue.add_argument("--concept", required=True, help="OKF concept id")
    exch_issue.add_argument("--audience-org", required=True, help="Target receiving organization id")
    exch_issue.add_argument("--role", default="finance_analyst")
    exch_issue.add_argument("--org", default="org-us")
    exch_issue.add_argument("--user", default="cli-user")
    exch_issue.add_argument("--cross-org", action="store_true")
    exch_issue.add_argument("--assert", dest="assertions", action="append", default=[], help="metric:op:threshold or JSON")
    exch_issue.add_argument("--disclosed", action="append", default=[], help="k=v scalar aggregate")
    exch_issue.add_argument("--threshold-only", action="store_true")
    exch_issue.add_argument("--epistemic-label", default=None)
    exch_issue.add_argument("--ttl-seconds", type=int, default=3600)
    exch_issue.add_argument("--out", type=Path, default=None)
    exch_issue.add_argument("--receipt-db", type=Path, default=None)
    exch_issue.add_argument("--state-db", type=Path, default=None)

    exch_verify = exch_sub.add_parser("verify", help="Verify an OKF-Exchange v1 packet offline against a pinned key")
    exch_verify.add_argument("--packet", type=Path, required=True, help="Path to VerifiableClaimPacket JSON")
    exch_verify.add_argument("--issuer-pubkey-b64", default=None)
    exch_verify.add_argument("--issuer-pubkey-file", type=Path, default=None)
    exch_verify.add_argument("--allow-unpinned", action="store_true", help="Explicitly allow unpinned embedded packet key")
    exch_verify.add_argument("--expected-okf-sha256", default=None)
    exch_verify.add_argument("--expected-ossie-sha256", default=None)
    exch_verify.add_argument("--audience-org", default=None)
    exch_verify.add_argument("--require-measured", action="store_true")
    exch_verify.add_argument("--crl-file", type=Path, default=None)
    exch_verify.add_argument("--state-db", type=Path, default=None)

    exch_cs = exch_sub.add_parser("countersign", help="Verify and bilaterally countersign an OKF-Exchange v1 packet")
    exch_cs.add_argument("--packet", type=Path, required=True, help="Path to VerifiableClaimPacket JSON")
    exch_cs.add_argument("--issuer-pubkey-b64", default=None)
    exch_cs.add_argument("--issuer-pubkey-file", type=Path, default=None)
    exch_cs.add_argument("--allow-unpinned", action="store_true")
    exch_cs.add_argument("--receiver-org", default="org-eu")
    exch_cs.add_argument("--acceptance-note", default="Verified offline and accepted.")
    exch_cs.add_argument("--out", type=Path, default=None)
    exch_cs.add_argument("--receipt-db", type=Path, default=None)
    exch_cs.add_argument("--crl-file", type=Path, default=None)
    exch_cs.add_argument("--state-db", type=Path, default=None)

    exch_rev = exch_sub.add_parser("revoke", help="Revoke a claim_id or issuer key_id in the OKF-Exchange CRL")
    exch_rev.add_argument("--claim-id", default=None)
    exch_rev.add_argument("--key-id", default=None)
    exch_rev.add_argument("--reason", default="revoked_by_issuer")
    exch_rev.add_argument("--revoked-by", default="admin")
    exch_rev.add_argument("--issuer-org", default="")
    exch_rev.add_argument("--state-db", type=Path, default=None)
    exch_rev.add_argument("--crl-file", type=Path, default=None)

    comp = sub.add_parser(
        "compliance",
        help="Continuous Regulatory Compliance Certification Engine (EU AI Act / SOC2 / HIPAA / 21 CFR Part 11 / ISO 42001)",
    )
    comp_sub = comp.add_subparsers(dest="compliance_command", required=True)

    comp_cert = comp_sub.add_parser(
        "certify",
        help="Evaluate 5 regulatory matrices and emit an Ed25519 + Cosign + Merkle + zero-CDN HTML Compliance Bundle",
    )
    comp_cert.add_argument(
        "--frameworks",
        nargs="+",
        default=None,
        help="Framework IDs (eu_ai_act, soc2_type2, hipaa_safe_harbor, cfr_part_11, iso_42001) space- or comma-separated",
    )
    comp_cert.add_argument("--run-eval", action="store_true", help="Include locked accuracy + 6/6 red-team eval gate")
    comp_cert.add_argument("--include-tee", action="store_true", help="Bind optional SoftwareTEEAttestor enclave proof")
    comp_cert.add_argument("--out", type=Path, default=None, help="Write ComplianceCertificationBundle JSON to path")
    comp_cert.add_argument("--html-out", type=Path, default=None, help="Write zero-CDN HTML Auditor Dossier to path")
    comp_cert.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger path")

    comp_vb = comp_sub.add_parser(
        "verify-bundle",
        help="Offline auditor verification of a ComplianceCertificationBundle JSON + zero-CDN HTML",
    )
    comp_vb.add_argument("--bundle", type=Path, required=True, help="Path to ComplianceCertificationBundle JSON")
    comp_vb.add_argument("--allow-unsigned", action="store_true", help="Allow bundles without Ed25519/Cosign provenance")

    rep = sub.add_parser(
        "replay",
        help="Deterministic counterfactual policy replay simulator in an isolated non-mutating sandbox",
    )
    rep.add_argument("--traces", type=Path, default=None, help="Optional JSON file of ReplayTraceEvent records")
    rep.add_argument("--receipt-db", type=Path, default=None, help="Optional SQLite receipt ledger DB to extract historical traces")
    rep.add_argument("--candidate-okf", action="append", default=[], help="Candidate OKF policy override as key=path")
    rep.add_argument("--candidate-ossie", action="append", default=[], help="Candidate Apache Ossie YAML override as key=path")
    rep.add_argument("--rbac-override", action="append", default=[], help="RBAC override as concept_id=r1,r2")
    rep.add_argument("--max-staleness", action="append", default=[], help="Max staleness override as concept_id=hours")
    rep.add_argument("--no-auto-reattest", action="store_true", help="Do not auto-reattest candidate OKF SHA-256 inside sandbox")
    rep.add_argument("--out", type=Path, default=None, help="Optional path to write ReplayImpactReport JSON")

    fed_mesh = sub.add_parser(
        "federation",
        help="Federated Multi-Node Merkle Witness Mesh, Equivocation Detection & CRL Gossip (v7.0.0)",
    )
    fed_mesh_sub = fed_mesh.add_subparsers(dest="federation_command", required=True)

    fed_status = fed_mesh_sub.add_parser("status", help="Show local node keys, peers, checkpoints, and equivocation alerts")
    fed_status.add_argument("--state-db", type=Path, default=None)
    fed_status.add_argument("--receipt-db", type=Path, default=None)

    fed_peers = fed_mesh_sub.add_parser("peers", help="List enrolled and quarantined federation peers")
    fed_peers.add_argument("--state-db", type=Path, default=None)

    fed_enroll = fed_mesh_sub.add_parser("enroll", help="Enroll a federation peer with its pinned Ed25519 public key")
    fed_enroll.add_argument("--node-id", required=True)
    fed_enroll.add_argument("--endpoint", required=True)
    fed_enroll.add_argument("--pubkey-b64", required=True)
    fed_enroll.add_argument("--org", default="org-us")
    fed_enroll.add_argument("--key-id", default=None)
    fed_enroll.add_argument("--state-db", type=Path, default=None)

    fed_wit = fed_mesh_sub.add_parser("witness", help="Create a local checkpoint or co-sign a peer checkpoint")
    fed_wit.add_argument("--checkpoint", type=Path, default=None)
    fed_wit.add_argument("--quorum", type=int, default=None)
    fed_wit.add_argument("--out", type=Path, default=None)
    fed_wit.add_argument("--state-db", type=Path, default=None)
    fed_wit.add_argument("--receipt-db", type=Path, default=None)

    fed_ver = fed_mesh_sub.add_parser("verify-witness", help="Verify a MerkleWitnessCheckpoint offline/against state")
    fed_ver.add_argument("--checkpoint", type=Path, required=True)
    fed_ver.add_argument("--trusted-peers", type=Path, default=None)
    fed_ver.add_argument("--quorum", type=int, default=None)
    fed_ver.add_argument("--state-db", type=Path, default=None)

    fed_crl = fed_mesh_sub.add_parser("gossip-crl", help="Publish or ingest signed CRL & DelegationToken gossip")
    fed_crl.add_argument("--publish", action="store_true")
    fed_crl.add_argument("--revoke-token", action="append", default=[])
    fed_crl.add_argument("--revoke-claim", action="append", default=[])
    fed_crl.add_argument("--envelope", type=Path, default=None)
    fed_crl.add_argument("--out", type=Path, default=None)
    fed_crl.add_argument("--state-db", type=Path, default=None)

    sg = sub.add_parser(
        "stream-guard",
        help="Real-Time Streaming Semantic Guard (PII redaction, ExecutionBoundary breaker, AttentionBudget, signed receipt)",
    )
    sg.add_argument("--stream-type", default="token", choices=["token", "tool_call", "voice_turn", "actuator_command"])
    sg.add_argument("--chunks-file", type=Path, default=None)
    sg.add_argument("--chunk", action="append", default=[])
    sg.add_argument("--concept", default=None)
    sg.add_argument(
        "--boundary",
        default="read_only",
        choices=["read_only", "read_and_propose_escalation", "hitl_signed_action", "physical_interlock_required"],
    )
    sg.add_argument("--budget", type=int, default=None)
    sg.add_argument("--user", default="cli-user")
    sg.add_argument("--role", default="finance_analyst")
    sg.add_argument("--org", default="org-us")
    sg.add_argument("--delegation-file", type=Path, default=None)
    sg.add_argument("--crl-file", type=Path, default=None)
    sg.add_argument("--receipt-db", type=Path, default=None)
    sg.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)

    if args.command == "verify":
        conn = init_warehouse(":memory:")
        engine = SemanticTrustEngine(args.repo_root, conn)
        checks = engine.verify_all_attestations()
        print(json.dumps([asdict(c) for c in checks], indent=2))
        return 0 if all(c.verified for c in checks) else 1

    if args.command == "attest":
        res = governed_attest_concept(args.repo_root, args.concept)
        print(json.dumps(asdict(res), indent=2))
        return 0 if res.gate_passed else 1

    if args.command == "mcp":
        SemanticTrustMCPServer(args.repo_root).serve_stdio()
        return 0

    if args.command == "ask":
        conn = init_warehouse(":memory:")
        engine = SemanticTrustEngine(args.repo_root, conn)
        principal = Principal(
            user_id=args.user,
            role=args.role,
            org_id=args.org,
            allow_cross_org=args.cross_org,
        )
        res = resolve_nl_question(args.question, principal, engine.load_catalog())
        decision = engine.execute(res.request)
        print(json.dumps({"question": args.question, "matched_concept": res.matched_concept_id, "decision": asdict(decision)}, indent=2))
        return 0 if decision.status == "VERIFIED" else 2

    if args.command == "audit-workspace":
        workspace_root = args.root.resolve()
        obs = collect_workspace_observatory(workspace_root, include_provenance=False)
        repo_reports = []
        for repo_entry in obs["repos"]:
            concepts_detail = list(repo_entry.get("concepts", []))
            checks = [
                {
                    "concept_id": c["concept_id"],
                    "ossie_model": c["ossie_model"],
                    "expected_sha256": c["expected_sha256"],
                    "actual_sha256": c["actual_sha256"],
                    "verified": c["verified"],
                    "reason": c["reason"],
                }
                for c in concepts_detail
            ]
            repo_reports.append(
                {
                    "repo": repo_entry["repo"],
                    "concepts": int(repo_entry["concepts_count"]),
                    "verified": int(repo_entry["verified_count"]),
                    "all_verified": bool(repo_entry["all_verified"]),
                    "checks": checks,
                    "pack_mode": repo_entry.get("pack_mode", "local"),
                    "host_repo": repo_entry.get("host_repo", repo_entry["repo"]),
                    "fixture_index": repo_entry.get("fixture_index"),
                    "epistemic_classes": list(repo_entry.get("epistemic_classes", [])),
                    "execution_boundaries": list(repo_entry.get("execution_boundaries", [])),
                    "concepts_detail": concepts_detail,
                }
            )
        summary = obs["summary"]
        total_concepts = int(summary["total_concepts"])
        total_verified = int(summary["total_verified"])
        all_ok = bool(summary["all_verified"])
        report_obj = {
            "schema": obs["schema"],
            "mesh_version": obs["mesh_version"],
            "workspace_root": str(workspace_root),
            "repos_audited": int(summary["repos_audited"]),
            "total_concepts": total_concepts,
            "total_verified": total_verified,
            "all_verified": all_ok,
            "epistemic_distribution": summary["epistemic_distribution"],
            "execution_boundary_distribution": summary["execution_boundary_distribution"],
            "repos": repo_reports,
        }
        if args.html_out is not None:
            rows_html = []
            for rr in repo_reports:
                pack_label = rr["pack_mode"]
                if pack_label == "centralized_fixture":
                    pack_label = f"centralized ({rr['host_repo']})"
                for c in rr["concepts_detail"]:
                    st_color = "#22c55e" if c["verified"] else "#ef4444"
                    st_txt = "VERIFIED" if c["verified"] else "DRIFT_BLOCKED"
                    sha_short = (c.get("actual_sha256") or c.get("expected_sha256") or "")[:16]
                    rows_html.append(
                        f"<tr><td><strong>{html.escape(str(rr['repo']))}</strong></td>"
                        f"<td><code>{html.escape(str(pack_label))}</code></td>"
                        f"<td><code>{html.escape(str(c['concept_id']))}</code></td>"
                        f"<td><code>{html.escape(str(c.get('epistemic_class', 'measured')))}</code></td>"
                        f"<td><code>{html.escape(str(c['ossie_model']))}</code></td>"
                        f"<td><code>{html.escape(sha_short)}…</code></td>"
                        f"<td style='color:{st_color};font-weight:700'>{st_txt}</td></tr>"
                    )
            html_doc = (
                "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                f"<title>Workspace OKF ↔ Apache Ossie Proof Report (v{html.escape(str(obs['mesh_version']))})</title>"
                "<style>body{font-family:system-ui,sans-serif;background:#0a0e14;color:#e6edf5;max-width:1180px;margin:2rem auto;padding:0 1rem;}"
                "table{width:100%;border-collapse:collapse;margin-top:1rem;font-size:13px;}"
                "th,td{padding:10px 12px;border-bottom:1px solid #243247;text-align:left;}"
                "th{color:#38bdf8;font-family:ui-monospace,monospace;text-transform:uppercase;font-size:11px;}"
                "code{font-family:ui-monospace,monospace;color:#c9d5e3;}</style></head><body>"
                f"<h1>Workspace Zero-Drift Proof Report (v{html.escape(str(obs['mesh_version']))})</h1>"
                f"<p><strong>{len(repo_reports)} Repositories Audited</strong> · "
                f"<strong style='color:#22c55e'>{total_verified}/{total_concepts} OKF ↔ Apache Ossie SHA-256 Attestations Verified</strong></p>"
                f"<table><thead><tr><th>Repository</th><th>Pack Mode</th><th>OKF Concept</th><th>Epistemic</th><th>Apache Ossie Model</th><th>SHA-256</th><th>Status</th></tr></thead>"
                f"<tbody>{''.join(rows_html)}</tbody></table></body></html>"
            )
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(html_doc, encoding="utf-8")
        print(json.dumps(report_obj, indent=2))
        return 0 if all_ok else 1

    if args.command == "import-dbt":
        imported = import_dbt_schema(args.schema, args.out_root, domain=args.domain)
        print(json.dumps([asdict(x) for x in imported], indent=2))
        return 0

    if args.command == "graph":
        print(json.dumps(build_lineage_graph(args.repo_root), indent=2))
        return 0

    if args.command == "preflight":
        rep = run_production_preflight(args.repo_root)
        print(json.dumps(asdict(rep), indent=2))
        return 0 if rep.passed else 1

    if args.command == "doctor":
        root = args.repo_root.resolve()
        prod = bool(args.production)
        checks: list[dict[str, object]] = []

        # 1. Python >= 3.11
        py_ok = sys.version_info >= (3, 11)
        checks.append(
            {
                "check": "python_version",
                "passed": py_ok,
                "required_in_production": True,
                "detail": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            }
        )

        # 2. OKF <-> Ossie zero-drift check
        conn = init_warehouse(":memory:")
        try:
            eng = SemanticTrustEngine(root, conn)
            att = eng.verify_all_attestations()
        finally:
            conn.close()
        att_ok = len(att) > 0 and all(a.verified for a in att)
        checks.append(
            {
                "check": "okf_ossie_zero_drift",
                "passed": att_ok,
                "required_in_production": True,
                "detail": f"{sum(1 for a in att if a.verified)}/{len(att)} OKF<->Ossie attestations verified",
            }
        )

        # 3. Auth enforced
        auth_env = os.getenv("SEMANTIC_AUTH_ENFORCED", "0").strip()
        auth_ok = auth_env == "1"
        checks.append(
            {
                "check": "auth_enforced",
                "passed": auth_ok if prod else True,
                "active": auth_ok,
                "required_in_production": True,
                "detail": f"SEMANTIC_AUTH_ENFORCED={auth_env!r}",
            }
        )

        # 4. Non-default JWT secret
        jwt_secret = os.getenv("SEMANTIC_JWT_SECRET", "").strip()
        jwt_ok = bool(jwt_secret) and jwt_secret != "semantic-trust-plane-dev-jwt-secret" and len(jwt_secret) >= 16
        checks.append(
            {
                "check": "jwt_secret_non_default",
                "passed": jwt_ok if prod else True,
                "active": jwt_ok,
                "required_in_production": True,
                "detail": "Custom JWT secret configured" if jwt_ok else "Default or missing SEMANTIC_JWT_SECRET",
            }
        )

        # 5. Storage backend (Postgres or file-backed SQLite WAL)
        pg_dsn = (os.getenv("SEMANTIC_STORAGE_DSN") or os.getenv("SEMANTIC_POSTGRES_DSN") or "").strip()
        receipt_db_env = os.getenv("SEMANTIC_RECEIPT_DB", "").strip()
        if pg_dsn:
            storage_mode = "postgres"
            storage_ok = True
        elif receipt_db_env and receipt_db_env != ":memory:":
            storage_mode = "sqlite_wal"
            storage_ok = True
        else:
            storage_mode = "memory_default"
            storage_ok = False
        checks.append(
            {
                "check": "storage_backend",
                "passed": storage_ok if prod else True,
                "mode": storage_mode,
                "required_in_production": True,
                "detail": f"Storage mode={storage_mode}",
            }
        )

        # 6. Distributed coordinator (Redis or InMemory)
        redis_url = (os.getenv("SEMANTIC_REDIS_URL") or os.getenv("REDIS_URL") or "").strip()
        coord_mode = "redis" if redis_url else "in_memory"
        coord_ok = bool(redis_url) or os.getenv("SEMANTIC_COORDINATOR", "").strip().lower() == "in_memory"
        checks.append(
            {
                "check": "coordinator",
                "passed": coord_ok if prod else True,
                "mode": coord_mode,
                "required_in_production": True,
                "detail": f"Coordinator mode={coord_mode}",
            }
        )

        # 7. KMS configuration
        kms_provider = os.getenv("SEMANTIC_KMS_PROVIDER", "local").strip().lower() or "local"
        kms_master = os.getenv("SEMANTIC_KMS_MASTER_KEY", "").strip()
        if kms_provider in {"aws", "gcp", "vault"}:
            kms_ok = True
        else:
            kms_ok = bool(kms_master) and kms_master != "semantic-trust-plane-dev-kms-master-key"
        checks.append(
            {
                "check": "kms_configuration",
                "passed": kms_ok if prod else True,
                "provider": kms_provider,
                "required_in_production": True,
                "detail": f"KMS provider={kms_provider}, configured={kms_ok}",
            }
        )

        # 8. OpenAPI contract sync
        openapi_path = root / "docs" / "openapi.json"
        openapi_ok = False
        openapi_detail = "docs/openapi.json missing"
        if openapi_path.is_file():
            try:
                oa_doc = json.loads(openapi_path.read_text(encoding="utf-8"))
                ver = str(oa_doc.get("openapi", ""))
                openapi_ok = ver.startswith("3.1") and isinstance(oa_doc.get("paths"), dict) and len(oa_doc["paths"]) > 0
                openapi_detail = f"OpenAPI {ver} ({len(oa_doc.get('paths', {}))} paths)"
            except Exception as exc:
                openapi_detail = f"Invalid docs/openapi.json: {exc}"
        checks.append(
            {
                "check": "openapi_contract",
                "passed": openapi_ok if prod else True,
                "present": openapi_path.is_file(),
                "required_in_production": True,
                "detail": openapi_detail,
            }
        )

        # 9. web/dist availability
        web_dist_index = root / "web" / "dist" / "index.html"
        web_ok = web_dist_index.is_file()
        checks.append(
            {
                "check": "web_dist_built",
                "passed": web_ok if prod else True,
                "present": web_ok,
                "required_in_production": True,
                "detail": "web/dist/index.html present" if web_ok else "web/dist/index.html missing",
            }
        )

        overall_passed = all(bool(c["passed"]) for c in checks)
        report = {
            "passed": overall_passed,
            "production_mode": prod,
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
            "checks": checks,
        }
        print(json.dumps(report, indent=2))
        return 0 if overall_passed else 1

    if args.command == "openapi":
        from .api import create_app

        app = create_app(args.repo_root)
        app.openapi_version = "3.1.0"
        spec = app.openapi()
        spec["openapi"] = "3.1.0"
        out_path = args.out if args.out.is_absolute() else (args.repo_root.resolve() / args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "exported": True,
                    "out": str(out_path),
                    "openapi": spec.get("openapi"),
                    "version": (spec.get("info") or {}).get("version"),
                    "paths_count": len(spec.get("paths") or {}),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "diff":
        rep = diff_ossie_files(args.baseline, args.candidate)
        print(json.dumps(asdict(rep), indent=2))
        return 0 if not rep.breaking_governance_changes else 2

    if args.command == "query":
        conn = init_warehouse(":memory:")
        ledger = ReceiptLedger(sqlite_path=args.receipt_db) if args.receipt_db else None
        engine = SemanticTrustEngine(args.repo_root, conn, ledger=ledger)
        filters = {}
        for item in args.filter:
            k, _, v = item.partition("=")
            filters[k.strip()] = v.strip()
        req = QueryRequest(
            principal=Principal(
                user_id=args.user,
                role=args.role,
                org_id=args.org,
                allow_cross_org=args.cross_org,
            ),
            concept_id=args.concept,
            group_by=tuple(args.group_by),
            filters=filters,
        )
        decision = engine.execute(req)
        print(json.dumps(asdict(decision), indent=2))
        if ledger is not None:
            ledger.close()
        return 0 if decision.status == "VERIFIED" else 2

    if args.command == "federate":
        fed_engine = FederatedTrustEngine(args.repo_root)
        filters = {}
        for item in args.filter:
            k, _, v = item.partition("=")
            filters[k.strip()] = v.strip()
        dialects = list(args.dialects)
        if len(dialects) == 1 and len(args.concepts) > 1:
            dialects = dialects * len(args.concepts)
        if len(dialects) != len(args.concepts):
            print(
                json.dumps(
                    {
                        "error": "Provide either 1 dialect or one dialect per concept.",
                        "concepts": args.concepts,
                        "dialects": dialects,
                    },
                    indent=2,
                )
            )
            return 2
        sub_queries = tuple(
            FederatedSubQuery(
                concept_id=cid,
                dialect=d,
                group_by=tuple(args.group_by),
                filters=filters,
            )
            for cid, d in zip(args.concepts, dialects)
        )
        fed_req = FederatedQueryRequest(
            principal=Principal(
                user_id=args.user,
                role=args.role,
                org_id=args.org,
                allow_cross_org=args.cross_org,
            ),
            sub_queries=sub_queries,
            join_keys=tuple(args.join_keys),
            join_type=args.join_type,
        )
        decision = fed_engine.execute(fed_req)
        print(json.dumps(asdict(decision), indent=2))
        return 0 if decision.status == "VERIFIED" else 2

    if args.command == "action-draft":
        state_db, receipt_db = _resolve_cli_dbs(args.repo_root, args.state_db, args.receipt_db)
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        mgr = ActionContractManager(args.repo_root, ledger, sqlite_path=state_db)
        try:
            principal = Principal(
                user_id=args.user,
                role=args.role,
                org_id=args.org,
                allow_cross_org=args.cross_org,
            )
            read_hash = args.read_receipt_hash
            if not read_hash:
                conn = init_warehouse(":memory:")
                eng = SemanticTrustEngine(args.repo_root, conn, ledger=ledger)
                q_dec = eng.execute(QueryRequest(principal=principal, concept_id=args.concept))
                if q_dec.status != "VERIFIED":
                    print(json.dumps(asdict(q_dec), indent=2))
                    return 2
                read_hash = q_dec.receipt_hash

            contract = mgr.draft(
                principal=principal,
                concept_id=args.concept,
                action_type=args.action_type,
                target_system=args.target_system,
                target_resource_id=args.target_resource_id,
                read_receipt_hash=read_hash,
                proposed_changes=json.loads(args.proposed_changes),
                preconditions=json.loads(args.preconditions),
                required_quorum=args.required_quorum,
                required_roles=tuple(args.required_roles),
                rationale=args.rationale,
            )
            print(json.dumps(contract.to_dict(), indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            mgr.close()
            ledger.close()

    if args.command == "action-sign":
        state_db, receipt_db = _resolve_cli_dbs(args.repo_root, args.state_db, args.receipt_db)
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        mgr = ActionContractManager(args.repo_root, ledger, sqlite_path=state_db)
        try:
            contract = mgr.sign(
                args.contract_id,
                signer_id=args.signer_id,
                signer_role=args.signer_role,
                org_id=args.org,
                approve=not args.reject,
                meaning=args.meaning,
                allow_cross_org=args.cross_org,
            )
            print(json.dumps(contract.to_dict(), indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            mgr.close()
            ledger.close()

    if args.command == "action-execute":
        state_db, receipt_db = _resolve_cli_dbs(args.repo_root, args.state_db, args.receipt_db)
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        mgr = ActionContractManager(args.repo_root, ledger, sqlite_path=state_db)
        try:
            contract = mgr.execute(args.contract_id, executed_by=args.executed_by)
            print(json.dumps(contract.to_dict(), indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            mgr.close()
            ledger.close()

    if args.command == "action-rollback":
        state_db, receipt_db = _resolve_cli_dbs(args.repo_root, args.state_db, args.receipt_db)
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        mgr = ActionContractManager(args.repo_root, ledger, sqlite_path=state_db)
        try:
            contract = mgr.rollback(
                args.contract_id,
                rollback_token=args.rollback_token,
                actor_id=args.actor_id,
                actor_role=args.actor_role,
                reason=args.reason,
            )
            print(json.dumps(contract.to_dict(), indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            mgr.close()
            ledger.close()

    if args.command == "heal":
        overrides = None
        if args.override_file is not None:
            raw_ov = json.loads(args.override_file.read_text(encoding="utf-8"))
            if isinstance(raw_ov, dict) and "pairs" in raw_ov:
                overrides = list(raw_ov["pairs"])
            elif isinstance(raw_ov, list):
                overrides = raw_ov
            else:
                overrides = [raw_ov]
        diagnostics = None
        if args.diagnostic_file is not None:
            raw_dg = json.loads(args.diagnostic_file.read_text(encoding="utf-8"))
            diagnostics = raw_dg if isinstance(raw_dg, list) else [raw_dg]
        orch = SelfHealingOrchestrator(args.repo_root, signing_secret=args.signing_secret)
        res = orch.run_healing_cycle(
            overrides=overrides,
            drift_diagnostics=diagnostics,
            target_concepts=args.concept or None,
            allow_metric_formula_change=args.allow_formula_change,
            apply=args.apply,
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.gate_passed else 2

    if args.command == "verify-bundle":
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        ok, msg = verify_audit_bundle(
            bundle,
            verify_provenance=True,
            require_provenance=args.require_provenance,
        )
        print(
            json.dumps(
                {
                    "verified": ok,
                    "message": msg,
                    "merkle_root": bundle.get("merkle_root"),
                    "entry_count": len(bundle.get("entries", [])),
                    "has_provenance": "provenance" in bundle and bundle["provenance"] is not None,
                },
                indent=2,
            )
        )
        return 0 if ok else 1

    if args.command == "import-adapter":
        artifacts = import_adapter(
            args.format,
            args.input,
            args.out_root,
            domain=args.domain,
            owner=args.owner,
        )
        print(
            json.dumps(
                [
                    {
                        "format": a.format,
                        "model_name": a.model_name,
                        "concept_ids": list(a.concept_ids),
                        "ossie_path": a.ossie_path,
                        "okf_paths": list(a.okf_paths),
                        "attestation_sha256": a.attestation_sha256,
                    }
                    for a in artifacts
                ],
                indent=2,
            )
        )
        return 0

    if args.command == "export-adapter":
        repo_root = args.repo_root.resolve()
        model_path = args.model if args.model.is_absolute() else (repo_root / args.model)
        model_path = model_path.resolve()
        model = load_ossie_model(model_path, repo_root)
        catalog = load_okf_catalog(repo_root)
        if args.concept:
            concepts = [catalog[cid] for cid in args.concept if cid in catalog]
        else:
            rel_norm = model_path.relative_to(repo_root).as_posix()
            concepts = [c for c in catalog.values() if c.ossie_model == rel_norm]
        exported = export_adapter(args.format, model, concepts)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(exported, encoding="utf-8")
            print(
                json.dumps(
                    {
                        "format": args.format,
                        "model_name": model.model_name,
                        "concept_ids": [c.concept_id for c in concepts],
                        "out": str(args.out),
                    },
                    indent=2,
                )
            )
        else:
            print(exported, end="")
        return 0

    if args.command == "sentinel":
        _, receipt_db = _resolve_cli_dbs(args.repo_root, None, getattr(args, "receipt_db", None))
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        try:
            sentinel = DriftSentinel(workspace_root=args.repo_root.parent, ledger=ledger)
            if args.sentinel_command == "scan":
                ws_root = args.root if args.root is not None else args.repo_root.parent
                try:
                    report = sentinel.scan(
                        workspace_root=None if args.repo is not None else ws_root,
                        repo_path=args.repo,
                        baseline_ref=args.baseline_ref,
                    )
                except ValueError as exc:
                    print(json.dumps({"error": str(exc)}, indent=2))
                    return 1
                report_dict = report.to_dict()
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(json.dumps(report_dict, indent=2), encoding="utf-8")
                print(json.dumps(report_dict, indent=2))
                if report.all_clean:
                    return 0
                if report.has_p1_blocks:
                    return 1
                return 2

            if args.sentinel_command == "status":
                st = sentinel.status()
                out = {
                    "chain_verified": st["chain_verified"],
                    "merkle_root": st["merkle_root"],
                    "total_incidents": st["total_incidents"],
                    "p1_blocks": st["p1_blocks"],
                    "reattestation_bundles": st["reattestation_bundles"],
                    "latest_incidents": st["latest_incidents"],
                }
                print(json.dumps(out, indent=2))
                return 0 if st["chain_verified"] else 1

            if args.sentinel_command == "report":
                chain_ok, chain_msg = ledger.verify_chain()
                merkle_root = ledger.compute_merkle_root()
                try:
                    inc = sentinel.get_incident(args.incident_id)
                except KeyError:
                    print(
                        json.dumps(
                            {
                                "found": False,
                                "incident_id": args.incident_id,
                                "chain_verified": chain_ok,
                                "merkle_root": merkle_root,
                                "error": f"Unknown sentinel incident_id: {args.incident_id}",
                            },
                            indent=2,
                        )
                    )
                    return 1
                inc_dict = inc.to_dict()
                out = {
                    **inc_dict,
                    "found": True,
                    "chain_verified": chain_ok,
                    "verification_message": chain_msg,
                    "merkle_root": merkle_root,
                    "incident": inc_dict,
                }
                print(json.dumps(out, indent=2))
                return 0
        finally:
            ledger.close()

    if args.command == "session":
        state_db, receipt_db = _resolve_cli_dbs(
            args.repo_root,
            getattr(args, "state_db", None),
            getattr(args, "receipt_db", None),
        )
        fixtures_dir = args.repo_root.resolve() / "fixtures" / "knowledge_packs"
        conn = init_warehouse(
            ":memory:",
            fixtures_dir=fixtures_dir if fixtures_dir.is_dir() else None,
        )
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        engine = SemanticTrustEngine(args.repo_root, conn, ledger=ledger)
        mgr = SessionRuntimeManager(engine=engine, ledger=ledger, sqlite_path=state_db)
        try:
            if args.session_command == "start":
                sess = mgr.create_session(
                    user_id=args.user,
                    role=args.role,
                    org_id=args.org,
                    allow_cross_org=args.cross_org,
                    purpose=args.purpose,
                    attention_budget_max=args.budget,
                    max_proposals_per_turn=args.per_turn_budget,
                    traceparent=args.traceparent,
                )
                print(json.dumps(sess.to_dict(), indent=2))
                return 0

            if args.session_command == "list":
                items = mgr.list_sessions()
                print(json.dumps({"count": len(items), "sessions": items}, indent=2))
                return 0

            if args.session_command == "inspect":
                print(json.dumps(mgr.get_session(args.session_id), indent=2))
                return 0

            if args.session_command == "turn":
                filters: dict[str, str] = {}
                for item in args.filter:
                    k, _, v = item.partition("=")
                    filters[k.strip()] = v.strip()
                res = mgr.execute_turn(
                    args.session_id,
                    question=args.question,
                    concept_id=args.concept,
                    user_id=args.user,
                    role=args.role,
                    org_id=args.org,
                    allow_cross_org=args.cross_org,
                    group_by=tuple(args.group_by),
                    filters=filters,
                    requested_epistemic_label=args.epistemic_label,
                    traceparent=args.traceparent,
                )
                print(json.dumps(res, indent=2))
                return 0 if res["decision"]["status"] == "VERIFIED" else 2

            if args.session_command == "revoke":
                res = mgr.revoke(
                    args.session_id,
                    user_id=args.user,
                    role=args.role,
                    org_id=args.org,
                    reason=args.reason,
                )
                print(json.dumps(res, indent=2))
                return 0

            if args.session_command == "control":
                res = mgr.control_proposal(
                    args.session_id,
                    args.proposal_id,
                    args.action,
                    actor_id=args.actor_id,
                    note=args.note,
                    defer_turns=args.defer_turns,
                    scope=args.scope,
                )
                print(json.dumps(res, indent=2))
                return 0

            if args.session_command == "receipts":
                bundle = mgr.export_session_receipts(args.session_id)
                if args.verify:
                    ok, msg = verify_session_receipt_bundle(bundle)
                    bundle["verified"] = ok
                    bundle["verification_message"] = msg
                print(json.dumps(bundle, indent=2))
                return 0 if (not args.verify or bundle.get("verified", False)) else 1
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            mgr.close()
            conn.close()
            ledger.close()

    if args.command == "exchange":
        if args.exchange_command == "issue":
            fixtures_dir = args.repo_root.resolve() / "fixtures" / "knowledge_packs"
            conn = init_warehouse(
                ":memory:",
                fixtures_dir=fixtures_dir if fixtures_dir.is_dir() else None,
            )
            receipt_db = args.receipt_db
            crl_db = args.state_db
            ledger = ReceiptLedger(sqlite_path=receipt_db)
            crl = ClaimRevocationList(sqlite_path=crl_db)
            try:
                engine = SemanticTrustEngine(args.repo_root, conn, ledger=ledger)
                issuer = ClaimIssuer(
                    engine=engine,
                    issuer_org_id=args.org,
                    ledger=ledger,
                    crl=crl,
                )
                parsed_assertions = [_parse_exchange_assertion(a) for a in args.assertions]
                disclosed_map: dict[str, float | int | str | bool] | None = None
                if args.disclosed:
                    disclosed_map = {}
                    for item in args.disclosed:
                        if "=" not in item:
                            raise ValueError(f"--disclosed '{item}' must be in key=value form.")
                        k, _, v = item.partition("=")
                        disclosed_map[k.strip()] = _parse_exchange_scalar(v)
                principal = Principal(
                    user_id=args.user,
                    role=args.role,
                    org_id=args.org,
                    allow_cross_org=args.cross_org,
                )
                packet = issuer.issue_claim(
                    principal=principal,
                    concept_id=args.concept,
                    audience_org_id=args.audience_org,
                    assertions=parsed_assertions,
                    disclosed_aggregates=disclosed_map,
                    disclosure_mode="threshold_only" if args.threshold_only else "aggregate_and_threshold",
                    requested_epistemic_label=args.epistemic_label,
                    ttl_seconds=args.ttl_seconds,
                )
                pkt_dict = packet.to_dict()
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(json.dumps(pkt_dict, indent=2), encoding="utf-8")
                print(json.dumps(pkt_dict, indent=2))
                return 0
            except Exception as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
            finally:
                crl.close()
                conn.close()
                ledger.close()

        if args.exchange_command == "verify":
            crl: ClaimRevocationList | None = None
            try:
                packet_dict = json.loads(args.packet.read_text(encoding="utf-8"))
                pinned_pub = _resolve_pinned_pubkey(
                    pubkey_b64=args.issuer_pubkey_b64,
                    pubkey_file=args.issuer_pubkey_file,
                    allow_unpinned=args.allow_unpinned,
                    packet_dict=packet_dict if isinstance(packet_dict, dict) else {},
                )
                if pinned_pub is None:
                    print(
                        json.dumps(
                            {
                                "verified": False,
                                "status": "DENIED",
                                "error": "PINNED_KEY_REQUIRED: provide --issuer-pubkey-b64 or --issuer-pubkey-file (or pass --allow-unpinned explicitly).",
                            },
                            indent=2,
                        )
                    )
                    return 2
                crl = _load_cli_crl(args.crl_file, args.state_db)
                verifier = ClaimVerifier(crl=crl)
                res = verifier.verify_claim(
                    packet_dict,
                    pinned_issuer_public_key_b64=pinned_pub,
                    expected_okf_sha256=args.expected_okf_sha256,
                    expected_ossie_sha256=args.expected_ossie_sha256,
                    expected_audience_org_id=args.audience_org,
                    require_measured=args.require_measured,
                    crl=crl,
                )
                print(json.dumps({"verified": res.valid, **res.to_dict()}, indent=2))
                return 0 if res.valid else 1
            except Exception as exc:
                print(json.dumps({"verified": False, "error": str(exc)}, indent=2))
                return 1
            finally:
                if crl is not None:
                    crl.close()

        if args.exchange_command == "countersign":
            crl = None
            ledger = ReceiptLedger(sqlite_path=args.receipt_db)
            try:
                packet_dict = json.loads(args.packet.read_text(encoding="utf-8"))
                pinned_pub = _resolve_pinned_pubkey(
                    pubkey_b64=args.issuer_pubkey_b64,
                    pubkey_file=args.issuer_pubkey_file,
                    allow_unpinned=args.allow_unpinned,
                    packet_dict=packet_dict if isinstance(packet_dict, dict) else {},
                )
                if pinned_pub is None:
                    print(
                        json.dumps(
                            {
                                "error": "PINNED_KEY_REQUIRED: provide --issuer-pubkey-b64 or --issuer-pubkey-file (or pass --allow-unpinned explicitly).",
                            },
                            indent=2,
                        )
                    )
                    return 2
                crl = _load_cli_crl(args.crl_file, args.state_db)
                verifier = ClaimVerifier(
                    receiver_org_id=args.receiver_org,
                    ledger=ledger,
                    crl=crl,
                )
                updated_pkt, cs = verifier.countersign(
                    packet_dict,
                    pinned_issuer_public_key_b64=pinned_pub,
                    crl=crl,
                    acceptance_note=args.acceptance_note,
                )
                out_obj = {
                    "packet": updated_pkt.to_dict(),
                    "countersignature": cs.to_dict(),
                    "receiver_merkle_root": ledger.compute_merkle_root(),
                }
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(json.dumps(updated_pkt.to_dict(), indent=2), encoding="utf-8")
                print(json.dumps(out_obj, indent=2))
                return 0
            except Exception as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
            finally:
                if crl is not None:
                    crl.close()
                ledger.close()

        if args.exchange_command == "revoke":
            claim_id = args.claim_id.strip() if args.claim_id else ""
            key_id = args.key_id.strip() if args.key_id else ""
            if not claim_id and not key_id:
                print(json.dumps({"error": "Provide --claim-id or --key-id to revoke."}, indent=2))
                return 2
            crl_is_json = args.crl_file is not None and not (args.crl_file.exists() and _is_sqlite_file(args.crl_file))
            sqlite_target = args.state_db
            if sqlite_target is None and not crl_is_json:
                if args.crl_file is not None:
                    sqlite_target = args.crl_file
                else:
                    sqlite_target = _resolve_cli_dbs(args.repo_root, None, None)[0].with_suffix(".crl.db")
            crl = _load_cli_crl(args.crl_file, sqlite_target)
            try:
                entries: list[dict[str, object]] = []
                if claim_id:
                    entries.append(
                        crl.revoke_claim(
                            claim_id,
                            reason=args.reason,
                            revoked_by=args.revoked_by,
                            issuer_org_id=args.issuer_org,
                        )
                    )
                if key_id:
                    entries.append(
                        crl.revoke_key(
                            key_id,
                            reason=args.reason,
                            revoked_by=args.revoked_by,
                            issuer_org_id=args.issuer_org,
                        )
                    )
                all_revs = crl.list_revocations()
                if crl_is_json and args.crl_file is not None:
                    args.crl_file.parent.mkdir(parents=True, exist_ok=True)
                    args.crl_file.write_text(
                        json.dumps({"schema": EXCHANGE_CRL_SCHEMA, "revocations": all_revs}, indent=2),
                        encoding="utf-8",
                    )
                print(
                    json.dumps(
                        {
                            "revoked": True,
                            "entries": entries,
                            "crl_count": len(all_revs),
                        },
                        indent=2,
                    )
                )
                return 0
            finally:
                crl.close()

    if args.command == "compliance":
        if args.compliance_command == "certify":
            fw_list: list[RegulatoryFrameworkId] | None = None
            if args.frameworks is not None:
                parsed_fws: list[RegulatoryFrameworkId] = []
                for item in args.frameworks:
                    for part in str(item).split(","):
                        cleaned = part.strip()
                        if cleaned:
                            parsed_fws.append(cleaned)  # type: ignore[arg-type]
                if not parsed_fws:
                    print(json.dumps({"error": "No valid framework IDs provided to --frameworks."}, indent=2))
                    return 2
                fw_list = parsed_fws

            ledger = ReceiptLedger(sqlite_path=args.receipt_db)
            try:
                comp_engine = ComplianceEngine(args.repo_root, ledger=ledger)
                bundle = comp_engine.certify(
                    frameworks=fw_list,
                    run_eval=args.run_eval,
                    include_tee=args.include_tee,
                    include_html_dossier=True,
                )
                b_dict = bundle.to_dict()
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(json.dumps(b_dict, indent=2), encoding="utf-8")
                if args.html_out is not None:
                    args.html_out.parent.mkdir(parents=True, exist_ok=True)
                    args.html_out.write_text(bundle.auditor_dossier_html, encoding="utf-8")
                print(json.dumps(b_dict, indent=2))
                return 0
            except Exception as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 2
            finally:
                ledger.close()

        if args.compliance_command == "verify-bundle":
            try:
                bundle_data = json.loads(args.bundle.read_text(encoding="utf-8"))
                res = verify_compliance_bundle(
                    bundle_data,
                    require_provenance=not args.allow_unsigned,
                )
                print(json.dumps({"verified": res.valid, **res.to_dict()}, indent=2))
                return 0 if res.valid else 1
            except Exception as exc:
                print(json.dumps({"verified": False, "error": str(exc)}, indent=2))
                return 1

    if args.command == "replay":
        ledger = ReceiptLedger(sqlite_path=args.receipt_db)
        try:
            traces_payload: list[dict[str, object]] | None = None
            if args.traces is not None:
                raw_traces = json.loads(args.traces.read_text(encoding="utf-8"))
                if isinstance(raw_traces, dict) and isinstance(raw_traces.get("traces"), list):
                    traces_payload = raw_traces["traces"]
                elif isinstance(raw_traces, list):
                    traces_payload = raw_traces
                else:
                    raise ValueError("--traces JSON must be a list of trace objects or {'traces': [...]}.")

            def _read_candidate_file(spec_val: str) -> tuple[str, str]:
                if "=" not in spec_val:
                    raise ValueError(f"Expected key=path, got {spec_val!r}")
                key, _, raw_path = spec_val.partition("=")
                p = Path(raw_path.strip())
                if not p.is_file() and not p.is_absolute():
                    alt = args.repo_root.resolve() / p
                    if alt.is_file():
                        p = alt
                return key.strip(), p.read_text(encoding="utf-8")

            cand_okf: dict[str, str] = {}
            for item in args.candidate_okf:
                k, content = _read_candidate_file(item)
                cand_okf[k] = content

            cand_ossie: dict[str, str] = {}
            for item in args.candidate_ossie:
                k, content = _read_candidate_file(item)
                cand_ossie[k] = content

            rbac_overrides: dict[str, list[str]] = {}
            for item in args.rbac_override:
                if "=" not in item:
                    raise ValueError(f"Expected concept_id=r1,r2, got {item!r}")
                cid, _, roles_raw = item.partition("=")
                rbac_overrides[cid.strip()] = [r.strip() for r in roles_raw.split(",") if r.strip()]

            staleness_overrides: dict[str, int] = {}
            for item in args.max_staleness:
                if "=" not in item:
                    raise ValueError(f"Expected concept_id=hours, got {item!r}")
                cid, _, hrs_raw = item.partition("=")
                staleness_overrides[cid.strip()] = int(hrs_raw.strip())

            spec = PolicyCandidateSpec(
                candidate_okf_policies=cand_okf,
                candidate_ossie_yamls=cand_ossie,
                rbac_overrides=rbac_overrides,
                staleness_overrides=staleness_overrides,
                auto_reattest_candidate=not args.no_auto_reattest,
            )
            simulator = CounterfactualReplaySimulator(args.repo_root, ledger=ledger)
            report = simulator.simulate(
                spec,
                traces=traces_payload,
                allow_synthetic_baseline=True,
            )
            r_dict = report.to_dict()
            if args.out is not None:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(json.dumps(r_dict, indent=2), encoding="utf-8")
            print(json.dumps(r_dict, indent=2))
            return 2 if report.governance_safety_verdict == "BREAKING_REGRESSION" else 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 1
        finally:
            ledger.close()

    if args.command == "federation":
        state_db = getattr(args, "state_db", None)
        receipt_db = getattr(args, "receipt_db", None)
        node_id, signer, last_lamport = _load_or_create_federation_identity(state_db)
        ledger = ReceiptLedger(sqlite_path=receipt_db)
        fed = FederationMeshManager(
            node_id=node_id,
            org_id="org-us",
            ledger=ledger,
            signer=signer,
            sqlite_path=state_db,
        )
        try:
            if args.federation_command == "status":
                peers = [p.to_dict() for p in fed.list_peers()]
                alerts = [a.to_dict() for a in fed.list_equivocations()]
                checkpoints = [c.to_dict() for c in fed.list_checkpoints()]
                out_obj = {
                    "node_id": fed.node_id,
                    "org_id": fed.org_id,
                    "key_id": fed.signer.key_id,
                    "public_key_b64": base64.b64encode(fed.signer.public_key).decode("ascii"),
                    "ledger_height": len(ledger.entries),
                    "merkle_root": ledger.compute_merkle_root(),
                    "peers_count": len(peers),
                    "peers": peers,
                    "equivocations_count": len(alerts),
                    "equivocation_alerts": alerts,
                    "checkpoints_count": len(checkpoints),
                    "well_known_keys": fed.export_well_known_keys(),
                }
                print(json.dumps(out_obj, indent=2))
                return 0

            if args.federation_command == "peers":
                peers = [p.to_dict() for p in fed.list_peers()]
                print(json.dumps({"node_id": fed.node_id, "count": len(peers), "peers": peers}, indent=2))
                return 0

            if args.federation_command == "enroll":
                peer = fed.enroll_peer(
                    node_id=args.node_id,
                    endpoint_url=args.endpoint,
                    public_key_b64=args.pubkey_b64,
                    org_id=args.org,
                    key_id=args.key_id,
                )
                print(json.dumps({"enrolled": True, "peer": peer.to_dict()}, indent=2))
                return 0

            if args.federation_command == "witness":
                if args.checkpoint is not None:
                    chk_data = json.loads(args.checkpoint.read_text(encoding="utf-8"))
                    if isinstance(chk_data, dict) and "checkpoint" in chk_data and isinstance(chk_data["checkpoint"], dict):
                        chk_data = chk_data["checkpoint"]
                    chk = fed.witness_checkpoint(chk_data, quorum_required=args.quorum)
                else:
                    chk = fed.create_checkpoint(quorum_required=args.quorum)
                chk_dict = chk.to_dict()
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(json.dumps(chk_dict, indent=2), encoding="utf-8")
                print(json.dumps(chk_dict, indent=2))
                return 0

            if args.federation_command == "verify-witness":
                chk_data = json.loads(args.checkpoint.read_text(encoding="utf-8"))
                if isinstance(chk_data, dict) and "checkpoint" in chk_data and isinstance(chk_data["checkpoint"], dict):
                    chk_data = chk_data["checkpoint"]
                trusted_peers = None
                if args.trusted_peers is not None:
                    raw_tp = json.loads(args.trusted_peers.read_text(encoding="utf-8"))
                    if isinstance(raw_tp, dict) and isinstance(raw_tp.get("peers"), list):
                        trusted_peers = raw_tp["peers"]
                        if isinstance(raw_tp.get("keys"), list):
                            for k in raw_tp["keys"]:
                                if isinstance(k, dict) and k.get("node_id") and k.get("public_key_b64"):
                                    trusted_peers.append(
                                        {
                                            "node_id": k["node_id"],
                                            "endpoint_url": f"local://{k['node_id']}",
                                            "org_id": raw_tp.get("org_id", "org-us"),
                                            "key_id": k.get("kid", "key"),
                                            "public_key_b64": k["public_key_b64"],
                                            "status": "ENROLLED",
                                            "enrolled_at_utc": raw_tp.get("issued_at_utc", "2026-01-01T00:00:00+00:00"),
                                        }
                                    )
                    else:
                        trusted_peers = raw_tp
                res = fed.verify_witness(chk_data, trusted_peers=trusted_peers, quorum_required=args.quorum)
                print(json.dumps(res.to_dict(), indent=2))
                return 0 if res.valid else 1

            if args.federation_command == "gossip-crl":
                if args.publish or ((args.revoke_token or args.revoke_claim) and args.envelope is None):
                    revs: list[dict[str, object]] = []
                    for tid in args.revoke_token:
                        revs.append({"kind": "delegation_token", "target_id": tid})
                    for cid in args.revoke_claim:
                        revs.append({"kind": "claim", "target_id": cid})
                    next_seq = last_lamport + 1
                    env = fed.publish_crl_gossip(revs, lamport_seq=next_seq)
                    _bump_federation_lamport_seq(state_db, env.lamport_seq)
                    env_dict = env.to_dict()
                    if args.out is not None:
                        args.out.parent.mkdir(parents=True, exist_ok=True)
                        args.out.write_text(json.dumps(env_dict, indent=2), encoding="utf-8")
                    print(json.dumps(env_dict, indent=2))
                    return 0

                if args.envelope is not None:
                    env_data = json.loads(args.envelope.read_text(encoding="utf-8"))
                    if isinstance(env_data, dict) and "envelope" in env_data and isinstance(env_data["envelope"], dict):
                        env_data = env_data["envelope"]
                    res = fed.ingest_crl_gossip(env_data)
                    print(json.dumps(res, indent=2))
                    return 0

                print(json.dumps({"error": "Provide --publish or --envelope PATH."}, indent=2))
                return 2
        except EquivocationError as exc:
            print(
                json.dumps(
                    {
                        "valid": False,
                        "status": "EQUIVOCATION_DETECTED",
                        "equivocation_detected": True,
                        "alert": exc.alert.to_dict(),
                        "error": str(exc),
                    },
                    indent=2,
                )
            )
            return 2
        except (FederationValidationError, FederationAuthError, FederationConflictError) as exc:
            print(json.dumps({"error": str(exc), "code": exc.code}, indent=2))
            return 2
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            fed.close()
            ledger.close()

    if args.command == "stream-guard":
        ledger = ReceiptLedger(sqlite_path=args.receipt_db)
        crl: ClaimRevocationList | None = None
        del_mgr = DelegationManager(ledger=ledger)
        try:
            chunks: list[object] = []
            if args.chunks_file is not None:
                raw_chunks = json.loads(args.chunks_file.read_text(encoding="utf-8"))
                if isinstance(raw_chunks, dict) and isinstance(raw_chunks.get("chunks"), list):
                    chunks.extend(raw_chunks["chunks"])
                elif isinstance(raw_chunks, list):
                    chunks.extend(raw_chunks)
                else:
                    raise ValueError("--chunks-file must be a JSON list or {'chunks': [...]}.")
            for raw_c in args.chunk:
                s = str(raw_c)
                if s.strip().startswith("{"):
                    try:
                        parsed_c = json.loads(s)
                        if isinstance(parsed_c, dict):
                            chunks.append(parsed_c)
                            continue
                    except json.JSONDecodeError:
                        pass
                chunks.append(s)

            del_chain = None
            if args.delegation_file is not None:
                raw_del = json.loads(args.delegation_file.read_text(encoding="utf-8"))
                if isinstance(raw_del, dict) and "chain" in raw_del:
                    del_chain = raw_del["chain"]
                else:
                    del_chain = raw_del

            if args.crl_file is not None:
                crl = _load_cli_crl(args.crl_file)
                if args.crl_file.exists() and not _is_sqlite_file(args.crl_file):
                    raw_crl = json.loads(args.crl_file.read_text(encoding="utf-8"))
                    if isinstance(raw_crl, dict):
                        for item in raw_crl.get("revocations", []) if isinstance(raw_crl.get("revocations"), list) else []:
                            if isinstance(item, dict) and item.get("kind") == "delegation_token" and item.get("target_id"):
                                del_mgr.revoke_token(str(item["target_id"]), reason=str(item.get("reason", "revoked_by_crl")))
                        for tid in raw_crl.get("revoked_token_ids", []) if isinstance(raw_crl.get("revoked_token_ids"), list) else []:
                            if str(tid).strip():
                                del_mgr.revoke_token(str(tid).strip(), reason="revoked_by_crl")

            cfg = StreamGuardConfig(
                stream_type=args.stream_type,
                principal=Principal(user_id=args.user, role=args.role, org_id=args.org),
                concept_id=args.concept,
                execution_boundary=args.boundary,
                max_attention_units=args.budget,
                delegation_chain=del_chain,
                delegation_manager=del_mgr,
                claim_crl=crl,
            )
            guard = StreamingSemanticGuard(cfg, repo_root=args.repo_root, ledger=ledger)

            async def _run_guard() -> tuple[list[dict[str, object]], dict[str, object]]:
                results: list[dict[str, object]] = []
                async for item in guard.intercept_stream(chunks):  # type: ignore[arg-type]
                    results.append(item.to_dict())
                rcpt = guard.finalize()
                return results, rcpt.to_dict()

            chunk_dicts, receipt_dict = asyncio.run(_run_guard())
            out_obj = {"chunks": chunk_dicts, "receipt": receipt_dict}
            if args.out is not None:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(json.dumps(out_obj, indent=2), encoding="utf-8")
            print(json.dumps(out_obj, indent=2))
            return 0 if receipt_dict.get("status") == "COMPLETED" else 2
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        finally:
            if crl is not None:
                crl.close()
            ledger.close()

    if args.command == "eval":
        report = run_locked_eval_gate(args.repo_root)
        print(json.dumps(asdict(report), indent=2))
        return 0 if report.passed else 1

    if args.command == "serve":
        import uvicorn
        from .api import create_app

        app = create_app(args.repo_root)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
