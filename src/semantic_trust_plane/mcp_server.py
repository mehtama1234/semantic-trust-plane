from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .engine import SemanticTrustEngine
from .models import Principal, QueryRequest
from .overrides import OverrideGovernanceQueue
from .warehouse import init_warehouse


class SemanticTrustMCPServer:
    """Zero-dependency JSON-RPC 2.0 MCP tool server exposing governed OKF + Ossie tools.

    Any MCP-compatible agent (Gemini Agent, Antigravity, Claude) can discover and call:
      - `list_okf_concepts`
      - `verify_attestations`
      - `query_attested_metric`
      - `submit_hitl_proposal`
      - `get_receipt_chain`
    """

    TOOLS: list[dict[str, Any]] = [
        {
            "name": "list_okf_concepts",
            "description": "List all Git-native OKF institutional policy concepts and their attested Ossie models.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "verify_attestations",
            "description": "Verify SHA-256 cryptographic pinning between every OKF Markdown policy and Apache Ossie YAML model.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "query_attested_metric",
            "description": "Execute a fail-closed, RLS-enforced semantic query against an attested OKF concept and receive a cryptographic receipt.",
            "inputSchema": {
                "type": "object",
                "required": ["concept_id", "user_id", "role", "org_id"],
                "properties": {
                    "concept_id": {"type": "string"},
                    "user_id": {"type": "string"},
                    "role": {"type": "string"},
                    "org_id": {"type": "string"},
                    "allow_cross_org": {"type": "boolean", "default": False},
                    "group_by": {"type": "array", "items": {"type": "string"}},
                    "filters": {"type": "object"},
                    "requested_fields": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        {
            "name": "submit_hitl_proposal",
            "description": "Submit a non-autonomous escalation or policy override proposal bound to a verified receipt hash.",
            "inputSchema": {
                "type": "object",
                "required": ["kind", "concept_id", "receipt_hash", "proposed_by", "summary", "rationale"],
                "properties": {
                    "kind": {"type": "string", "enum": ["escalation_action", "policy_override"]},
                    "concept_id": {"type": "string"},
                    "receipt_hash": {"type": "string"},
                    "proposed_by": {"type": "string"},
                    "summary": {"type": "string"},
                    "rationale": {"type": "string"},
                },
            },
        },
        {
            "name": "get_receipt_chain",
            "description": "Return the tamper-evident SHA-256 hash-chained receipt ledger and offline verification status.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()
        self.conn = init_warehouse(":memory:")
        self.engine = SemanticTrustEngine(self.repo_root, self.conn)
        self.proposals = OverrideGovernanceQueue(self.engine.ledger)

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        if name == "list_okf_concepts":
            return {"concepts": [asdict(c) for c in self.engine.load_catalog().values()]}
        if name == "verify_attestations":
            checks = self.engine.verify_all_attestations()
            return {"all_verified": all(c.verified for c in checks), "checks": [asdict(c) for c in checks]}
        if name == "query_attested_metric":
            req = QueryRequest(
                principal=Principal(
                    user_id=str(args["user_id"]),
                    role=str(args["role"]),
                    org_id=str(args["org_id"]),
                    allow_cross_org=bool(args.get("allow_cross_org", False)),
                ),
                concept_id=str(args["concept_id"]),
                group_by=tuple(args.get("group_by") or ()),
                filters={str(k): str(v) for k, v in (args.get("filters") or {}).items()},
                requested_fields=tuple(args.get("requested_fields") or ()),
                traceparent=str(args.get("traceparent", "mcp-call")),
            )
            return asdict(self.engine.execute(req))
        if name == "submit_hitl_proposal":
            prop = self.proposals.submit(
                kind=args["kind"],
                concept_id=str(args["concept_id"]),
                receipt_hash=str(args["receipt_hash"]),
                proposed_by=str(args["proposed_by"]),
                summary=str(args["summary"]),
                rationale=str(args["rationale"]),
            )
            return asdict(prop)
        if name == "get_receipt_chain":
            ok, msg = self.engine.ledger.verify_chain()
            return {"chain_verified": ok, "message": msg, "entries": self.engine.ledger.entries}
        raise ValueError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "semantic-trust-plane", "version": "0.1.0"},
                    "capabilities": {"tools": {}},
                }
            elif method == "tools/list":
                result = {"tools": self.TOOLS}
            elif method == "tools/call":
                payload = self.call_tool(str(params["name"]), params.get("arguments"))
                result = {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_jsonrpc(json.loads(line))
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
