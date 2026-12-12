from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .attest import governed_attest_concept
from .dbt_importer import import_dbt_schema
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .mcp_server import SemanticTrustMCPServer
from .models import Principal, QueryRequest
from .nl_router import resolve_nl_question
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

    dbt_p = sub.add_parser("import-dbt", help="Import a dbt schema.yml into SHA-256-attested Apache Ossie + OKF files")
    dbt_p.add_argument("--schema", type=Path, required=True, help="Path to dbt schema.yml")
    dbt_p.add_argument("--out-root", type=Path, default=_default_repo_root())
    dbt_p.add_argument("--domain", default="analytics")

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
        print(
            json.dumps(
                {
                    "workspace_root": str(workspace_root),
                    "repos_audited": len(repo_reports),
                    "total_concepts": total_concepts,
                    "total_verified": total_verified,
                    "all_verified": all_ok,
                    "repos": repo_reports,
                },
                indent=2,
            )
        )
        return 0 if all_ok else 1

    if args.command == "import-dbt":
        imported = import_dbt_schema(args.schema, args.out_root, domain=args.domain)
        print(json.dumps([asdict(x) for x in imported], indent=2))
        return 0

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
