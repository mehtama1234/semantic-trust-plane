from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from .action_contracts import ActionContractManager
from .agent_runtime import SessionRuntimeManager, verify_session_receipt_bundle
from .attest import governed_attest_concept
from .dbt_importer import import_dbt_schema
from .diff import diff_ossie_files
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .federated import FederatedTrustEngine
from .graph import build_lineage_graph
from .ledger import ReceiptLedger, verify_audit_bundle
from .mcp_server import SemanticTrustMCPServer
from .models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from .nl_router import resolve_nl_question
from .observatory import collect_workspace_observatory
from .okf_loader import load_okf_catalog
from .ossie_compiler import load_ossie_model
from .preflight import run_production_preflight
from .self_healing import SelfHealingOrchestrator
from .sentinel import DriftSentinel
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
                "<title>Workspace OKF ↔ Apache Ossie Proof Report (v4.0.0)</title>"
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
