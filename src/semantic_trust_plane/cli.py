from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .attest import governed_attest_concept
from .dbt_importer import import_dbt_schema
from .diff import diff_ossie_files
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .graph import build_lineage_graph
from .mcp_server import SemanticTrustMCPServer
from .models import Principal, QueryRequest
from .nl_router import resolve_nl_question
from .preflight import run_production_preflight
from .warehouse import init_warehouse


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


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
        conn = init_warehouse(":memory:")
        repo_reports = []
        total_concepts = 0
        total_verified = 0
        for child in sorted(workspace_root.iterdir()):
            if not child.is_dir() or not (child / "okf").is_dir():
                continue
            eng = SemanticTrustEngine(child, conn)
            checks = eng.verify_all_attestations()
            if not checks:
                continue
            verified_count = sum(1 for c in checks if c.verified)
            total_concepts += len(checks)
            total_verified += verified_count
            repo_reports.append(
                {
                    "repo": child.name,
                    "concepts": len(checks),
                    "verified": verified_count,
                    "all_verified": verified_count == len(checks),
                    "checks": [asdict(c) for c in checks],
                }
            )
        all_ok = total_concepts > 0 and total_verified == total_concepts
        report_obj = {
            "workspace_root": str(workspace_root),
            "repos_audited": len(repo_reports),
            "total_concepts": total_concepts,
            "total_verified": total_verified,
            "all_verified": all_ok,
            "repos": repo_reports,
        }
        if args.html_out is not None:
            rows_html = []
            for rr in repo_reports:
                for chk in rr["checks"]:
                    st_color = "#22c55e" if chk["verified"] else "#ef4444"
                    st_txt = "VERIFIED" if chk["verified"] else "DRIFT_BLOCKED"
                    rows_html.append(
                        f"<tr><td><strong>{rr['repo']}</strong></td>"
                        f"<td><code>{chk['concept_id']}</code></td>"
                        f"<td><code>{chk['ossie_model']}</code></td>"
                        f"<td><code>{chk['actual_sha256'][:16]}…</code></td>"
                        f"<td style='color:{st_color};font-weight:700'>{st_txt}</td></tr>"
                    )
            html_doc = (
                "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                "<title>Workspace OKF ↔ Apache Ossie Proof Report</title>"
                "<style>body{font-family:system-ui,sans-serif;background:#0a0e14;color:#e6edf5;max-width:1100px;margin:2rem auto;padding:0 1rem;}"
                "table{width:100%;border-collapse:collapse;margin-top:1rem;font-size:13px;}"
                "th,td{padding:10px 12px;border-bottom:1px solid #243247;text-align:left;}"
                "th{color:#38bdf8;font-family:ui-monospace,monospace;text-transform:uppercase;font-size:11px;}"
                "code{font-family:ui-monospace,monospace;color:#c9d5e3;}</style></head><body>"
                f"<h1>Workspace Zero-Drift Proof Report</h1>"
                f"<p><strong>{len(repo_reports)} Repositories Audited</strong> · "
                f"<strong style='color:#22c55e'>{total_verified}/{total_concepts} OKF ↔ Apache Ossie SHA-256 Attestations Verified</strong></p>"
                f"<table><thead><tr><th>Repository</th><th>OKF Concept</th><th>Apache Ossie Model</th><th>SHA-256</th><th>Status</th></tr></thead>"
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
        engine = SemanticTrustEngine(args.repo_root, conn)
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
        return 0 if decision.status == "VERIFIED" else 2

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
