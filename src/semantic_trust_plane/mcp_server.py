from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .action_contracts import ActionContractManager
from .engine import SemanticTrustEngine
from .federated import FederatedTrustEngine
from .ledger import verify_audit_bundle
from .models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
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
      - `query_federated_metrics`
      - `draft_governed_action`
      - `sign_governed_action`
      - `execute_governed_action`
      - `rollback_governed_action`
      - `verify_provenance_bundle`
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
        {
            "name": "query_federated_metrics",
            "description": "Execute a cross-domain federated query across heterogeneous warehouses under one Merkle receipt.",
            "inputSchema": {
                "type": "object",
                "required": ["sub_queries", "user_id", "role", "org_id"],
                "properties": {
                    "user_id": {"type": "string"},
                    "role": {"type": "string"},
                    "org_id": {"type": "string"},
                    "allow_cross_org": {"type": "boolean", "default": False},
                    "sub_queries": {"type": "array", "items": {"type": "object"}},
                    "join_keys": {"type": "array", "items": {"type": "string"}},
                    "join_type": {"type": "string", "enum": ["INNER", "LEFT"], "default": "INNER"},
                },
            },
        },
        {
            "name": "draft_governed_action",
            "description": "Draft a governed external action contract with preconditions and shadow dry-run diff bound to a verified read receipt.",
            "inputSchema": {
                "type": "object",
                "required": [
                    "concept_id",
                    "action_type",
                    "target_system",
                    "target_resource_id",
                    "read_receipt_hash",
                    "user_id",
                    "role",
                    "org_id",
                ],
                "properties": {
                    "concept_id": {"type": "string"},
                    "action_type": {"type": "string"},
                    "target_system": {"type": "string"},
                    "target_resource_id": {"type": "string"},
                    "read_receipt_hash": {"type": "string"},
                    "user_id": {"type": "string"},
                    "role": {"type": "string"},
                    "org_id": {"type": "string"},
                    "allow_cross_org": {"type": "boolean", "default": False},
                    "proposed_changes": {"type": "object"},
                    "action_params": {"type": "object"},
                    "preconditions": {"type": "array", "items": {"type": "object"}},
                    "required_quorum": {"type": "integer", "default": 2},
                    "required_roles": {"type": "array", "items": {"type": "string"}},
                    "rationale": {"type": "string"},
                },
            },
        },
        {
            "name": "sign_governed_action",
            "description": "Attach a dual HMAC + Ed25519 quorum e-signature to a drafted action contract.",
            "inputSchema": {
                "type": "object",
                "required": ["contract_id", "signer_id", "signer_role", "org_id", "approve", "meaning"],
                "properties": {
                    "contract_id": {"type": "string"},
                    "signer_id": {"type": "string"},
                    "signer_role": {"type": "string"},
                    "org_id": {"type": "string"},
                    "approve": {"type": "boolean"},
                    "meaning": {"type": "string"},
                    "allow_cross_org": {"type": "boolean", "default": False},
                },
            },
        },
        {
            "name": "execute_governed_action",
            "description": "Execute a quorum-met action contract after re-verifying signatures, attestations, preconditions, and target state.",
            "inputSchema": {
                "type": "object",
                "required": ["contract_id"],
                "properties": {
                    "contract_id": {"type": "string"},
                    "executed_by": {"type": "string", "default": "mcp-agent"},
                },
            },
        },
        {
            "name": "rollback_governed_action",
            "description": "Compensate and verify rollback of an executed action contract using its rollback_token.",
            "inputSchema": {
                "type": "object",
                "required": ["contract_id", "rollback_token", "actor_id"],
                "properties": {
                    "contract_id": {"type": "string"},
                    "rollback_token": {"type": "string"},
                    "actor_id": {"type": "string"},
                    "actor_role": {"type": "string", "default": "executive"},
                    "reason": {"type": "string"},
                },
            },
        },
        {
            "name": "verify_provenance_bundle",
            "description": "Verify an exported audit bundle's hash chain, Merkle root, Ed25519 signature, Cosign DSSE/Rekor proof, and TEE binding.",
            "inputSchema": {
                "type": "object",
                "required": ["bundle"],
                "properties": {
                    "bundle": {"type": "object"},
                    "require_provenance": {"type": "boolean", "default": False},
                },
            },
        },
    ]

    def __init__(
        self,
        repo_root: Path,
        *,
        backends: Any | None = None,
        action_connector: Any | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.conn = init_warehouse(":memory:")
        self.engine = SemanticTrustEngine(self.repo_root, self.conn)
        self.proposals = OverrideGovernanceQueue(self.engine.ledger)
        self.federated = FederatedTrustEngine(
            self.repo_root,
            backends=backends,
            ledger=self.engine.ledger,
            telemetry=self.engine.telemetry,
        )
        self.actions = ActionContractManager(
            self.repo_root,
            self.engine.ledger,
            connector=action_connector,
        )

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
        if name == "query_federated_metrics":
            sub_queries = tuple(
                FederatedSubQuery(
                    concept_id=str(sq["concept_id"]),
                    dialect=str(sq.get("dialect", "sqlite")),
                    group_by=tuple(sq.get("group_by") or ()),
                    filters={str(k): str(v) for k, v in (sq.get("filters") or {}).items()},
                    requested_fields=tuple(sq.get("requested_fields") or ()),
                    requested_epistemic_label=sq.get("requested_epistemic_label"),
                    alias=sq.get("alias"),
                )
                for sq in (args.get("sub_queries") or [])
            )
            fed_req = FederatedQueryRequest(
                principal=Principal(
                    user_id=str(args["user_id"]),
                    role=str(args["role"]),
                    org_id=str(args["org_id"]),
                    allow_cross_org=bool(args.get("allow_cross_org", False)),
                ),
                sub_queries=sub_queries,
                join_keys=tuple(args.get("join_keys") or ("org_id",)),
                join_type=str(args.get("join_type", "INNER")),  # type: ignore[arg-type]
                traceparent=str(args.get("traceparent", "mcp-federated")),
            )
            return asdict(self.federated.execute(fed_req))
        if name == "draft_governed_action":
            principal = Principal(
                user_id=str(args["user_id"]),
                role=str(args["role"]),
                org_id=str(args["org_id"]),
                allow_cross_org=bool(args.get("allow_cross_org", False)),
            )
            contract = self.actions.draft(
                principal=principal,
                concept_id=str(args["concept_id"]),
                action_type=str(args["action_type"]),
                target_system=str(args["target_system"]),
                target_resource_id=str(args["target_resource_id"]),
                read_receipt_hash=str(args["read_receipt_hash"]),
                proposed_changes=dict(args.get("proposed_changes") or {}),
                action_params=dict(args.get("action_params") or {}),
                preconditions=list(args.get("preconditions") or []),
                required_quorum=int(args.get("required_quorum", 2)),
                required_roles=tuple(args.get("required_roles") or ()),
                rationale=str(args.get("rationale", "")),
                read_context=args.get("read_context"),
            )
            return contract.to_dict()
        if name == "sign_governed_action":
            contract = self.actions.sign(
                str(args["contract_id"]),
                signer_id=str(args["signer_id"]),
                signer_role=str(args["signer_role"]),
                org_id=str(args["org_id"]),
                approve=bool(args["approve"]),
                meaning=str(args["meaning"]),
                allow_cross_org=bool(args.get("allow_cross_org", False)),
            )
            return contract.to_dict()
        if name == "execute_governed_action":
            contract = self.actions.execute(
                str(args["contract_id"]),
                executed_by=str(args.get("executed_by", "mcp-agent")),
            )
            return contract.to_dict()
        if name == "rollback_governed_action":
            contract = self.actions.rollback(
                str(args["contract_id"]),
                rollback_token=str(args["rollback_token"]),
                actor_id=str(args["actor_id"]),
                actor_role=str(args.get("actor_role", "executive")),
                reason=str(args.get("reason", "")),
            )
            return contract.to_dict()
        if name == "verify_provenance_bundle":
            bundle = args["bundle"]
            req_prov = bool(args.get("require_provenance", False))
            ok, msg = verify_audit_bundle(bundle, verify_provenance=True, require_provenance=req_prov)
            return {
                "verified": ok,
                "message": msg,
                "merkle_root": bundle.get("merkle_root"),
                "entry_count": len(bundle.get("entries", [])),
                "has_provenance": "provenance" in bundle and bundle["provenance"] is not None,
            }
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
