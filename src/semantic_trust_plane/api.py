from __future__ import annotations

import base64
from dataclasses import asdict
import json
import os
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from .action_contracts import ActionContractManager
from .agent_runtime import AttentionBudget, PlaneName, ProposalControlAction, SessionRuntimeManager
from .auth import SemanticAuthenticator
from .compliance_engine import (
    ALL_FRAMEWORKS,
    ComplianceEngine,
    RegulatoryFrameworkId,
    verify_compliance_bundle,
)
from .crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
from .delegation import DelegationManager
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .federated import FederatedTrustEngine
from .federated_knowledge import FederatedKnowledgeEngine, FederatedKnowledgeRequest
from .federation_mesh import (
    EquivocationError,
    FederationAuthError,
    FederationConflictError,
    FederationMeshManager,
    FederationValidationError,
)
from .graph import build_lineage_graph
from .ledger import ReceiptLedger, verify_audit_bundle
from .models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from .nl_router import resolve_nl_question
from .observatory import collect_workspace_observatory
from .ossie_compiler import compile_ossie_sql, load_ossie_model, verify_attestation
from .overrides import OverrideGovernanceQueue
from .preflight import run_production_preflight
from .proof_exchange import ClaimIssuer, ClaimRevocationList, ClaimVerifier
from .replay_simulator import CounterfactualReplaySimulator, PolicyCandidateSpec
from .self_healing import SelfHealingOrchestrator
from .sentinel import DriftSentinel
from .streaming_guard import StreamGuardConfig, StreamingSemanticGuard, StreamType
from .telemetry import SemanticTelemetry
from .universal_adapters import export_adapter, import_adapter
from .warehouse import init_warehouse


class CompilePayload(BaseModel):
    concept_id: str = Field(..., examples=["concept.net_revenue"])
    dialect: str = Field(
        default="bigquery",
        pattern="^(sqlite|duckdb|postgres|snowflake|bigquery|databricks)$",
    )
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    group_by: list[str] = Field(default_factory=lambda: ["customer_segment"])
    filters: dict[str, str] = Field(default_factory=lambda: {"fiscal_quarter": "Q3-2026"})


class AskPayload(BaseModel):
    question: str = Field(..., min_length=2, examples=["What was Q3 Net Revenue by customer segment?"])
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class QueryPayload(BaseModel):
    concept_id: str = Field(..., examples=["concept.net_revenue"])
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    group_by: list[str] = Field(default_factory=lambda: ["customer_segment"])
    filters: dict[str, str] = Field(default_factory=lambda: {"fiscal_quarter": "Q3-2026"})
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None


class ProposalPayload(BaseModel):
    kind: str = Field(..., pattern="^(escalation_action|policy_override)$")
    concept_id: str
    receipt_hash: str
    proposed_by: str
    summary: str
    rationale: str


class ReviewPayload(BaseModel):
    reviewer_id: str
    reviewer_role: str
    approve: bool
    meaning: str


class TokenIssuePayload(BaseModel):
    api_key: str
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)


class FederatedSubQueryPayload(BaseModel):
    concept_id: str
    dialect: str = Field(
        default="sqlite",
        pattern="^(sqlite|duckdb|postgres|snowflake|bigquery|databricks)$",
    )
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None
    alias: str | None = None


class FederatedQueryPayload(BaseModel):
    sub_queries: list[FederatedSubQueryPayload] = Field(default_factory=list)
    join_keys: list[str] = Field(default_factory=lambda: ["org_id"])
    join_type: str = Field(default="INNER", pattern="^(INNER|LEFT)$")
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class ActionDraftPayload(BaseModel):
    concept_id: str
    action_type: str
    target_system: str
    target_resource_id: str
    read_receipt_hash: str
    proposed_changes: dict[str, Any] = Field(default_factory=dict)
    action_params: dict[str, Any] = Field(default_factory=dict)
    preconditions: list[dict[str, Any]] = Field(default_factory=list)
    required_quorum: int = Field(default=2, ge=1)
    required_roles: list[str] = Field(default_factory=list)
    rationale: str = ""
    read_context: dict[str, Any] | None = None
    user_id: str = "bob"
    role: str = "supply_chain_ops"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class ActionSignPayload(BaseModel):
    signer_id: str
    signer_role: str
    org_id: str = "org-us"
    approve: bool = True
    meaning: str
    allow_cross_org: bool = False


class ActionExecutePayload(BaseModel):
    executed_by: str = "system"


class ActionRollbackPayload(BaseModel):
    rollback_token: str
    actor_id: str
    actor_role: str = "executive"
    reason: str = ""


class HealProposePayload(BaseModel):
    overrides: list[dict[str, Any]] | None = None
    drift_diagnostics: list[dict[str, Any]] | None = None
    target_concepts: list[str] | None = None
    holdout_records: list[dict[str, Any]] | None = None
    allow_metric_formula_change: bool = False


class AdapterImportPayload(BaseModel):
    format: str | None = None
    fmt: str | None = None
    source: str
    domain: str = "analytics"
    owner: str = "data-platform@enterprise.local"
    out_root: str | None = None


class AdapterExportPayload(BaseModel):
    format: str | None = None
    fmt: str | None = None
    concept_id: str | None = None
    ossie_model: str | None = None


class SentinelScanPayload(BaseModel):
    workspace_root: str | None = None
    repo_path: str | None = None
    baseline_ref: str | None = None
    baseline_yamls: dict[str, str] | None = None
    include_provenance: bool = True


class SessionCreatePayload(BaseModel):
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    purpose: str = "analytics"
    attention_budget_max: int = 5
    max_proposals_per_turn: int = 2
    preferences: dict[str, Any] = Field(default_factory=dict)
    delegation_chain: list[dict[str, Any]] | str | None = None


class SessionTurnPayload(BaseModel):
    question: str | None = None
    concept_id: str | None = None
    user_id: str | None = None
    role: str | None = None
    org_id: str | None = None
    allow_cross_org: bool | None = None
    purpose: str | None = None
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None
    proactive_signals: list[dict[str, Any]] = Field(default_factory=list)
    delegation_chain: list[dict[str, Any]] | str | None = None
    required_boundary: str | None = None


class ExchangeIssuePayload(BaseModel):
    concept_id: str
    audience_org_id: str
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    assertions: list[dict[str, Any]] = Field(default_factory=list)
    disclosed_aggregates: dict[str, Any] | None = None
    disclosure_mode: Literal["threshold_only", "aggregate_and_threshold"] = "aggregate_and_threshold"
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_epistemic_label: str | None = None
    ttl_seconds: int = 3600
    raw_rows: list[dict[str, Any]] | None = None
    extra_metrics: dict[str, Any] | None = None


class ExchangeVerifyPayload(BaseModel):
    packet: dict[str, Any]
    pinned_issuer_public_key_b64: str | None = None
    expected_okf_sha256: str | None = None
    expected_ossie_sha256: str | None = None
    expected_audience_org_id: str | None = None
    require_measured: bool = False


class ExchangeCountersignPayload(BaseModel):
    packet: dict[str, Any]
    pinned_issuer_public_key_b64: str | None = None
    expected_okf_sha256: str | None = None
    expected_ossie_sha256: str | None = None
    require_measured: bool = False
    receiver_org_id: str = "org-eu"
    acceptance_note: str = "Verified offline and accepted."


class ExchangeRevokePayload(BaseModel):
    claim_id: str | None = None
    key_id: str | None = None
    reason: str = "revoked_by_issuer"
    revoked_by: str = "admin"


class DelegationIssuePayload(BaseModel):
    issuer_id: str = "orchestrator"
    subject_id: str
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allowed_concepts: list[str] = Field(default_factory=lambda: ["concept.net_revenue"])
    execution_boundary: Literal["read_only", "read_and_propose_escalation", "hitl_signed_action"] = "read_only"
    max_calls: int = 10
    max_depth: int = 3
    ttl_seconds: int = 3600
    expires_at: str | None = None


class DelegationAttenuatePayload(BaseModel):
    parent_chain: list[dict[str, Any]] | str | dict[str, Any]
    subject_id: str
    allowed_concepts: list[str] | None = None
    org_id: str | None = None
    role: str | None = None
    execution_boundary: str | None = None
    max_calls: int | None = None
    max_depth: int | None = None
    ttl_seconds: int | None = None
    expires_at: str | None = None


class DelegationVerifyPayload(BaseModel):
    chain: list[dict[str, Any]] | str | dict[str, Any]
    concept_id: str | None = None
    org_id: str | None = None
    required_boundary: str | None = None
    consume_call: bool = False


class DelegationRevokePayload(BaseModel):
    token_id: str
    reason: str = "revoked_by_authority"
    revoked_by: str = "admin"


class SessionRevokePayload(BaseModel):
    user_id: str | None = None
    role: str | None = None
    org_id: str | None = None
    reason: str = "revoked_mid_session"


class SessionProposalPayload(BaseModel):
    concept_id: str
    origin: Literal["HUMAN_REQUEST", "ENABLED_SIGNAL", "DISCUSSION_IDEA"] = "ENABLED_SIGNAL"
    signal_key: str | None = None
    what_changed: str
    source_ref: str = "manual"
    facts: list[str] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    next_safe_step: str = "Review attested metrics and confirm before taking external action."
    target_scope: str = ""


class SessionProposalControlPayload(BaseModel):
    action: str
    actor_id: str | None = None
    note: str | None = None
    defer_turns: int = 1
    scope: str = "signal"


class SessionPlaneWritePayload(BaseModel):
    data: dict[str, Any] = Field(default_factory=dict)


class ComplianceCertifyPayload(BaseModel):
    frameworks: list[str] | None = None
    run_eval: bool = False
    include_tee: bool = False
    include_html_dossier: bool = True
    clinical_evidence: dict[str, Any] | None = None


class ReplaySimulatePayload(BaseModel):
    traces: list[dict[str, Any]] | None = None
    candidate_okf_policies: dict[str, str] = Field(default_factory=dict)
    candidate_ossie_yamls: dict[str, str] = Field(default_factory=dict)
    rbac_overrides: dict[str, list[str]] = Field(default_factory=dict)
    staleness_overrides: dict[str, int] = Field(default_factory=dict)
    forbidden_fields_overrides: dict[str, list[str]] = Field(default_factory=dict)
    auto_reattest_candidate: bool = True
    allow_synthetic_baseline: bool = True
    limit: int | None = None
    finance_age_hours: float = 2.0
    inventory_age_hours: float = 1.5


class FederationPeerEnrollPayload(BaseModel):
    node_id: str
    endpoint_url: str
    public_key_b64: str
    org_id: str = "org-us"
    key_id: str | None = None
    handshake: dict[str, Any] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class StreamGovernPayload(BaseModel):
    stream_id: str | None = None
    stream_type: StreamType = "token"
    chunks: list[Any] = Field(default_factory=list)
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    concept_id: str | None = None
    execution_boundary: str = "read_only"
    allowed_tool_names: list[str] = Field(default_factory=list)
    max_chunks: int = 1000
    max_attention_units: int | None = None
    attention_budget_max: int | None = None
    delegation_chain: list[dict[str, Any]] | str | None = None
    redact_pii: bool = True
    enforce_attestation: bool = True
    actuator_bounds: dict[str, Any] | None = None
    stream: bool = True


def create_app(
    repo_root: Path | None = None,
    *,
    workspace_root: Path | None = None,
    receipt_db_path: Path | None = None,
    otel_span_file: Path | None = None,
    auth_enforced: bool | None = None,
    authenticator: SemanticAuthenticator | None = None,
    backends: Any | None = None,
    action_connector: Any | None = None,
    action_db_path: Path | None = None,
    session_db_path: Path | None = None,
    federation_db_path: Path | None = None,
    node_id: str | None = None,
    meridian_evaluator: Any | None = None,
    dataforge_bridge: Any | None = None,
    vericite_sync: Any | None = None,
    signing_secret: str = "dev-local-hmac-key",
) -> FastAPI:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    ws_env = os.getenv("SEMANTIC_WORKSPACE_ROOT", "").strip()
    default_workspace_root = (
        workspace_root.resolve()
        if workspace_root is not None
        else (Path(ws_env).resolve() if ws_env else root.parent)
    )
    fixtures_dir = root / "fixtures" / "knowledge_packs"
    conn = init_warehouse(":memory:", fixtures_dir=fixtures_dir if fixtures_dir.is_dir() else None)
    db_env = os.getenv("SEMANTIC_RECEIPT_DB")
    sess_db_env = os.getenv("SEMANTIC_SESSION_DB")
    otel_env = os.getenv("SEMANTIC_OTEL_SPAN_FILE")
    enforced = auth_enforced if auth_enforced is not None else (os.getenv("SEMANTIC_AUTH_ENFORCED", "0") == "1")
    auth = authenticator or SemanticAuthenticator(
        jwt_secret=os.getenv("SEMANTIC_JWT_SECRET", "semantic-trust-plane-dev-jwt-secret")
    )
    ledger = ReceiptLedger(sqlite_path=receipt_db_path or (Path(db_env) if db_env else None))
    telemetry = SemanticTelemetry(otel_span_file=otel_span_file or (Path(otel_env) if otel_env else None))
    engine = SemanticTrustEngine(repo_root=root, warehouse_conn=conn, ledger=ledger, telemetry=telemetry)
    proposals = OverrideGovernanceQueue(engine.ledger, signing_secret=signing_secret)
    federated = FederatedTrustEngine(root, backends=backends, ledger=engine.ledger, telemetry=telemetry)
    actions = ActionContractManager(
        root,
        engine.ledger,
        connector=action_connector,
        sqlite_path=action_db_path,
        signing_secret=signing_secret,
    )
    healing = SelfHealingOrchestrator(
        root,
        ledger=engine.ledger,
        signing_secret=signing_secret,
        meridian_evaluator=meridian_evaluator,
        dataforge_bridge=dataforge_bridge,
        vericite_sync=vericite_sync,
        override_queue=proposals,
    )
    bundle_signer = Ed25519KeyPair.generate(key_id="stp-api-auditor")
    cosign_attestor = CosignAttestor()
    tee_attestor = TEEAttestor()
    sentinel = DriftSentinel(
        workspace_root=default_workspace_root,
        ledger=engine.ledger,
        signer=bundle_signer,
        cosign_attestor=cosign_attestor,
        meridian_evaluator=meridian_evaluator,
    )
    federated_knowledge = FederatedKnowledgeEngine(
        root,
        engine=engine,
        ledger=engine.ledger,
        workspace_root=default_workspace_root,
    )
    resolved_session_db = session_db_path or (Path(sess_db_env) if sess_db_env else None)
    delegation_manager = DelegationManager(ledger=engine.ledger, telemetry=telemetry)
    sessions = SessionRuntimeManager(
        engine=engine,
        ledger=engine.ledger,
        signer=bundle_signer,
        sqlite_path=resolved_session_db,
        federated_knowledge=federated_knowledge,
        delegation_manager=delegation_manager,
    )
    claim_crl = ClaimRevocationList()
    claim_issuer = ClaimIssuer(
        engine=engine,
        ledger=engine.ledger,
        cosign_attestor=cosign_attestor,
        crl=claim_crl,
        telemetry=telemetry,
    )
    claim_verifier = ClaimVerifier(
        receiver_org_id="org-eu",
        ledger=ReceiptLedger(),
        crl=claim_crl,
        telemetry=telemetry,
    )
    receiver_verifiers: dict[str, ClaimVerifier] = {claim_verifier.receiver_org_id: claim_verifier}
    compliance_engine = ComplianceEngine(
        root,
        ledger=engine.ledger,
        sentinel=sentinel,
        override_queue=proposals,
        action_manager=actions,
        delegation_manager=delegation_manager,
        signer=bundle_signer,
        cosign_attestor=cosign_attestor,
        tee_attestor=tee_attestor,
    )
    replay_simulator = CounterfactualReplaySimulator(
        root,
        ledger=engine.ledger,
        session_manager=sessions,
        signer=bundle_signer,
    )
    fed_db_env = os.getenv("SEMANTIC_FEDERATION_DB")
    resolved_fed_db = federation_db_path or (Path(fed_db_env) if fed_db_env else None)
    resolved_node_id = (node_id or os.getenv("SEMANTIC_NODE_ID") or "node-local").strip() or "node-local"
    federation = FederationMeshManager(
        node_id=resolved_node_id,
        org_id="org-us",
        ledger=engine.ledger,
        signer=bundle_signer,
        sqlite_path=resolved_fed_db,
        claim_crl=claim_crl,
        delegation_manager=delegation_manager,
    )

    def _resolve_principal(
        *,
        fallback: Principal,
        x_api_key: str | None,
        authorization: str | None,
    ) -> Principal:
        if not enforced and not x_api_key and not authorization:
            return fallback
        try:
            principal, _ = auth.authenticate(x_api_key=x_api_key, authorization=authorization)
            return principal
        except OverflowError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    app = FastAPI(
        title="Semantic Trust Plane",
        version="7.0.0",
        description="OKF + Apache Ossie + SHA-256 Attestation + RLS + OKF-Exchange v1 + DelegationToken + Continuous Compliance + Counterfactual Replay + Federation Witness Mesh + Streaming Semantic Guard",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        att = engine.verify_all_attestations()
        ledger_ok, ledger_msg = engine.ledger.verify_chain()
        return {
            "status": "ok" if all(a.verified for a in att) and ledger_ok else "degraded",
            "concepts_loaded": len(att),
            "attestations_verified": sum(1 for a in att if a.verified),
            "ledger_verified": ledger_ok,
            "ledger_note": ledger_msg,
        }

    @app.get("/v1/concepts")
    def list_concepts() -> list[dict[str, Any]]:
        return [asdict(c) for c in engine.load_catalog().values()]

    @app.get("/v1/verify")
    def verify() -> dict[str, Any]:
        checks = engine.verify_all_attestations()
        return {
            "all_verified": all(c.verified for c in checks),
            "checks": [asdict(c) for c in checks],
        }

    @app.get("/v1/workspace/observatory")
    def workspace_observatory(
        workspace_root: str | None = None,
        include_provenance: bool = False,
    ) -> dict[str, Any]:
        if workspace_root is not None:
            if not workspace_root.strip():
                raise HTTPException(
                    status_code=400,
                    detail="Invalid workspace_root: path must not be empty.",
                )
            target_root = Path(workspace_root)
            if not target_root.exists() or not target_root.is_dir():
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid workspace_root '{workspace_root}': path does not exist or is not a directory.",
                )
        else:
            target_root = default_workspace_root
        try:
            return collect_workspace_observatory(
                target_root,
                include_provenance=include_provenance,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/graph")
    def lineage_graph() -> dict[str, Any]:
        return build_lineage_graph(root)

    @app.post("/v1/compile")
    def compile_sql_preview(payload: CompilePayload) -> dict[str, Any]:
        catalog = engine.load_catalog()
        if payload.concept_id not in catalog:
            return {"status": "ABSTAINED", "reason": f"Unknown concept '{payload.concept_id}'"}
        concept = catalog[payload.concept_id]
        att, model = verify_attestation(concept, root)
        if not att.verified or model is None:
            return {"status": "DRIFT_BLOCKED", "reason": att.reason}
        principal = Principal(
            user_id=payload.user_id,
            role=payload.role,
            org_id=payload.org_id,
            allow_cross_org=payload.allow_cross_org,
        )
        sql, params = compile_ossie_sql(
            model=model,
            metric_name=concept.ossie_metric,
            principal=principal,
            group_by=tuple(payload.group_by),
            filters=payload.filters,
            dialect=payload.dialect,
        )
        return {
            "status": "COMPILED",
            "dialect": payload.dialect,
            "concept_id": payload.concept_id,
            "ossie_sha256": model.actual_sha256,
            "sql": sql,
            "params": params,
        }

    @app.post("/v1/auth/token")
    def issue_token(payload: TokenIssuePayload) -> dict[str, Any]:
        try:
            principal, _ = auth.authenticate(x_api_key=payload.api_key)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        ident = auth._keys.get(payload.api_key.strip())
        rpm = ident.rate_limit_rpm if ident is not None else 120
        token = auth.issue_jwt(principal, ttl_seconds=payload.ttl_seconds, rate_limit_rpm=rpm)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user_id": principal.user_id,
            "role": principal.role,
            "org_id": principal.org_id,
        }

    @app.post("/v1/query")
    def run_query(
        payload: QueryPayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        req = QueryRequest(
            principal=principal,
            concept_id=payload.concept_id,
            group_by=tuple(payload.group_by),
            filters=payload.filters,
            requested_fields=tuple(payload.requested_fields),
            traceparent=traceparent,
            requested_epistemic_label=payload.requested_epistemic_label,
        )
        return asdict(engine.execute(req))

    @app.post("/v1/ask")
    def ask_question(
        payload: AskPayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        res = resolve_nl_question(
            payload.question,
            principal,
            engine.load_catalog(),
            traceparent=traceparent,
        )
        decision = engine.execute(res.request)
        return {
            "question": payload.question,
            "nl_resolution": {
                "matched_concept_id": res.matched_concept_id,
                "confidence": res.confidence,
                "group_by": list(res.extracted_group_by),
                "filters": res.extracted_filters,
                "requested_fields": list(res.extracted_requested_fields),
                "requested_epistemic_label": res.extracted_epistemic_label,
            },
            "decision": asdict(decision),
        }

    @app.get("/v1/receipts")
    def get_receipts() -> dict[str, Any]:
        ok, msg = engine.ledger.verify_chain()
        return {
            "chain_verified": ok,
            "verification_message": msg,
            "merkle_root": engine.ledger.compute_merkle_root(),
            "count": len(engine.ledger.entries),
            "entries": engine.ledger.entries,
        }

    @app.get("/v1/receipts/bundle")
    def get_receipt_bundle(include_provenance: bool = False) -> dict[str, Any]:
        if include_provenance:
            return engine.export_signed_audit_bundle(
                signer=bundle_signer,
                cosign_attestor=cosign_attestor,
                tee_attestor=tee_attestor,
            )
        return engine.ledger.export_audit_bundle()

    @app.post("/v1/provenance/verify")
    def verify_provenance(
        payload: dict[str, Any] = Body(...),
        require_provenance: bool = False,
    ) -> dict[str, Any]:
        if "bundle" in payload and isinstance(payload["bundle"], dict):
            bundle = payload["bundle"]
            req_prov = bool(payload.get("require_provenance", require_provenance))
        else:
            bundle = payload
            req_prov = require_provenance
        if not isinstance(bundle, dict) or "entries" not in bundle or "merkle_root" not in bundle:
            raise HTTPException(
                status_code=400,
                detail="Malformed audit bundle: 'entries' and 'merkle_root' are required.",
            )
        ok, msg = verify_audit_bundle(bundle, verify_provenance=True, require_provenance=req_prov)
        return {
            "verified": ok,
            "message": msg,
            "merkle_root": bundle.get("merkle_root"),
            "entry_count": len(bundle.get("entries", [])),
            "has_provenance": "provenance" in bundle and bundle["provenance"] is not None,
        }

    @app.get("/v1/warehouses/status")
    def warehouses_status() -> dict[str, Any]:
        report = federated.registry.status_report()
        return {"count": len(report), "warehouses": report}

    @app.post("/v1/federated/query")
    def run_federated_query(
        payload: FederatedQueryPayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        req = FederatedQueryRequest(
            principal=principal,
            sub_queries=tuple(
                FederatedSubQuery(
                    concept_id=sq.concept_id,
                    dialect=sq.dialect,
                    group_by=tuple(sq.group_by),
                    filters=dict(sq.filters),
                    requested_fields=tuple(sq.requested_fields),
                    requested_epistemic_label=sq.requested_epistemic_label,
                    alias=sq.alias,
                )
                for sq in payload.sub_queries
            ),
            join_keys=tuple(payload.join_keys),
            join_type=payload.join_type,  # type: ignore[arg-type]
            traceparent=traceparent,
        )
        return asdict(federated.execute(req))

    @app.post("/v1/actions/draft")
    def draft_action_contract(
        payload: ActionDraftPayload,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            contract = actions.draft(
                principal=principal,
                concept_id=payload.concept_id,
                action_type=payload.action_type,
                target_system=payload.target_system,
                target_resource_id=payload.target_resource_id,
                read_receipt_hash=payload.read_receipt_hash,
                proposed_changes=payload.proposed_changes,
                action_params=payload.action_params,
                preconditions=payload.preconditions,
                required_quorum=payload.required_quorum,
                required_roles=tuple(payload.required_roles),
                rationale=payload.rationale,
                read_context=payload.read_context,
            )
            return contract.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("DRIFT_BLOCKED") or msg.startswith("BLOCKED_PRECONDITION"):
                if "read_only" in msg:
                    raise HTTPException(status_code=403, detail=msg) from exc
                raise HTTPException(status_code=409, detail=msg) from exc
            raise HTTPException(status_code=403, detail=msg) from exc

    @app.get("/v1/actions")
    def list_action_contracts() -> list[dict[str, Any]]:
        return actions.list_all()

    @app.get("/v1/actions/{contract_id}")
    def get_action_contract(contract_id: str) -> dict[str, Any]:
        try:
            return actions.get(contract_id).to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/actions/{contract_id}/sign")
    def sign_action_contract(contract_id: str, payload: ActionSignPayload) -> dict[str, Any]:
        try:
            contract = actions.sign(
                contract_id,
                signer_id=payload.signer_id,
                signer_role=payload.signer_role,
                org_id=payload.org_id,
                approve=payload.approve,
                meaning=payload.meaning,
                allow_cross_org=payload.allow_cross_org,
            )
            return contract.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            code = 422 if "at least 10" in msg else 409
            raise HTTPException(status_code=code, detail=msg) from exc

    @app.post("/v1/actions/{contract_id}/execute")
    def execute_action_contract(
        contract_id: str,
        payload: ActionExecutePayload | None = Body(default=None),
    ) -> dict[str, Any]:
        actor = payload.executed_by if payload is not None else "system"
        try:
            contract = actions.execute(contract_id, executed_by=actor)
            return contract.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/actions/{contract_id}/rollback")
    def rollback_action_contract(contract_id: str, payload: ActionRollbackPayload) -> dict[str, Any]:
        try:
            contract = actions.rollback(
                contract_id,
                rollback_token=payload.rollback_token,
                actor_id=payload.actor_id,
                actor_role=payload.actor_role,
                reason=payload.reason,
            )
            return contract.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/heal/propose")
    def heal_propose(payload: HealProposePayload) -> dict[str, Any]:
        prop = healing.propose(
            overrides=payload.overrides,
            drift_diagnostics=payload.drift_diagnostics,
            target_concepts=payload.target_concepts,
            holdout_records=payload.holdout_records,
            allow_metric_formula_change=payload.allow_metric_formula_change,
        )
        return prop.to_dict()

    @app.post("/v1/heal/{proposal_id}/promote")
    def heal_promote(proposal_id: str) -> dict[str, Any]:
        try:
            prop = healing.promote(proposal_id)
            return prop.to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/adapters/import")
    def adapters_import(payload: AdapterImportPayload) -> dict[str, Any]:
        fmt_val = payload.format or payload.fmt or ""
        try:
            artifacts = import_adapter(
                fmt_val,
                payload.source,
                Path(payload.out_root) if payload.out_root else None,
                domain=payload.domain,
                owner=payload.owner,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "format": artifacts[0].format if artifacts else fmt_val,
            "count": len(artifacts),
            "artifacts": [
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
        }

    @app.post("/v1/adapters/export")
    def adapters_export(payload: AdapterExportPayload) -> dict[str, Any]:
        fmt_val = payload.format or payload.fmt or ""
        if not fmt_val:
            raise HTTPException(status_code=400, detail="Adapter 'format' is required.")
        catalog = engine.load_catalog()
        concepts: list[Any] = []
        ossie_rel: str | None = payload.ossie_model

        if payload.concept_id:
            if payload.concept_id not in catalog:
                raise HTTPException(status_code=404, detail=f"Unknown concept_id: {payload.concept_id}")
            ossie_rel = catalog[payload.concept_id].ossie_model

        if not ossie_rel:
            raise HTTPException(status_code=400, detail="Provide 'concept_id' or 'ossie_model'.")

        ossie_path = (root / ossie_rel).resolve()
        try:
            ossie_path.relative_to(root)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid ossie_model path.") from exc
        if not ossie_path.exists():
            raise HTTPException(status_code=404, detail=f"Ossie model not found: {ossie_rel}")

        try:
            model = load_ossie_model(ossie_path, root)
            rel_norm = ossie_path.relative_to(root).as_posix()
            concepts = [c for c in catalog.values() if c.ossie_model == rel_norm]
            exported = export_adapter(fmt_val, model, concepts)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "format": fmt_val,
            "model_name": model.model_name,
            "concept_ids": [c.concept_id for c in concepts],
            "content": exported,
        }

    @app.get("/v1/eval")
    def run_eval() -> dict[str, Any]:
        return asdict(run_locked_eval_gate(root))

    @app.get("/v1/preflight")
    def preflight() -> dict[str, Any]:
        return asdict(run_production_preflight(root))

    @app.get("/v1/sentinel/status")
    def sentinel_status() -> dict[str, Any]:
        st = sentinel.status()
        if not st["chain_verified"]:
            status_str = "degraded"
        elif st["p1_blocks"] > 0:
            status_str = "p1_blocked"
        elif st["reattestation_bundles"] > 0:
            status_str = "drift_detected"
        else:
            status_str = "ok"
        return {
            "status": status_str,
            "mesh_version": "7.0.0",
            "total_scans": st["total_scans"],
            "total_incidents": st["total_incidents"],
            "p1_blocks": st["p1_blocks"],
            "reattestation_bundles": st["reattestation_bundles"],
            "merkle_root": st["merkle_root"],
            "chain_verified": st["chain_verified"],
            "last_scan_utc": st["last_scan_utc"],
        }

    @app.post("/v1/sentinel/scan")
    def sentinel_scan(payload: SentinelScanPayload = Body(default_factory=SentinelScanPayload)) -> dict[str, Any]:
        target_ws: Path | None = None
        target_repo: Path | None = None
        if payload.repo_path is not None:
            if not payload.repo_path.strip():
                raise HTTPException(status_code=400, detail="Invalid repo_path: path must not be empty.")
            rp = Path(payload.repo_path)
            if not rp.exists() or not rp.is_dir():
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid repo_path '{payload.repo_path}': path does not exist or is not a directory.",
                )
            target_repo = rp
        elif payload.workspace_root is not None:
            if not payload.workspace_root.strip():
                raise HTTPException(status_code=400, detail="Invalid workspace_root: path must not be empty.")
            ws = Path(payload.workspace_root)
            if not ws.exists() or not ws.is_dir():
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid workspace_root '{payload.workspace_root}': path does not exist or is not a directory.",
                )
            target_ws = ws
        else:
            target_ws = default_workspace_root

        try:
            report = sentinel.scan(
                workspace_root=target_ws,
                repo_path=target_repo,
                baseline_ref=payload.baseline_ref,
                baseline_yamls=payload.baseline_yamls,
                include_provenance=payload.include_provenance,
            )
            return report.to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/sentinel/bundle")
    def sentinel_bundle(include_provenance: bool = True) -> dict[str, Any]:
        return sentinel.export_bundle(include_provenance=include_provenance)

    @app.get("/v1/sentinel/incidents")
    def sentinel_incidents(outcome: str | None = None) -> dict[str, Any]:
        items = sentinel.list_incidents(outcome=outcome)
        return {"count": len(items), "incidents": items}

    @app.get("/v1/sentinel/incidents/{incident_id}")
    def sentinel_incident_detail(incident_id: str) -> dict[str, Any]:
        try:
            return sentinel.get_incident(incident_id).to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/sessions")
    def create_session_endpoint(
        payload: SessionCreatePayload,
        traceparent: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                purpose=payload.purpose,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            sess = sessions.create_session(
                principal=principal,
                attention_budget_max=payload.attention_budget_max,
                max_proposals_per_turn=payload.max_proposals_per_turn,
                preferences=payload.preferences,
                traceparent=traceparent,
                delegation_chain=payload.delegation_chain,
            )
            return sess.to_dict()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/sessions")
    def list_sessions_endpoint(
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        caller = _resolve_principal(
            fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        effective_p = caller if (enforced or x_api_key or authorization) else None
        items = sessions.list_sessions()
        if effective_p is not None:
            items = [
                sessions.get_session(item["session_id"], principal=effective_p)
                for item in items
            ]
        return {"count": len(items), "sessions": items}

    @app.get("/v1/sessions/{session_id}")
    def get_session_endpoint(
        session_id: str,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        caller = _resolve_principal(
            fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        effective_p = caller if (enforced or x_api_key or authorization) else None
        try:
            return sessions.get_session(session_id, principal=effective_p)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/turns")
    def execute_session_turn_endpoint(
        session_id: str,
        payload: SessionTurnPayload,
        traceparent: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        auth_active = bool(enforced or x_api_key or authorization)
        caller = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id or "alice",
                role=payload.role or "finance_analyst",
                org_id=payload.org_id or "org-us",
                purpose=payload.purpose or "analytics",
                allow_cross_org=bool(payload.allow_cross_org) if payload.allow_cross_org is not None else False,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.execute_turn(
                session_id,
                question=payload.question,
                concept_id=payload.concept_id,
                user_id=None if auth_active else payload.user_id,
                role=None if auth_active else payload.role,
                org_id=None if auth_active else payload.org_id,
                allow_cross_org=None if auth_active else payload.allow_cross_org,
                purpose=None if auth_active else payload.purpose,
                principal=caller if auth_active else None,
                group_by=payload.group_by,
                filters=payload.filters,
                requested_fields=payload.requested_fields,
                requested_epistemic_label=payload.requested_epistemic_label,
                proactive_signals=payload.proactive_signals,
                traceparent=traceparent,
                delegation_chain=payload.delegation_chain,
                required_boundary=payload.required_boundary,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/revoke")
    def revoke_session_endpoint(
        session_id: str,
        payload: SessionRevokePayload = Body(default_factory=SessionRevokePayload),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_principal(
            fallback=Principal(user_id="admin", role="executive", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.revoke(
                session_id,
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                reason=payload.reason,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/proposals")
    def propose_session_proposal_endpoint(
        session_id: str,
        payload: SessionProposalPayload,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_principal(
            fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.propose_proactive(
                session_id,
                concept_id=payload.concept_id,
                origin=payload.origin,
                signal_key=payload.signal_key,
                what_changed=payload.what_changed,
                source_ref=payload.source_ref,
                facts=payload.facts,
                inferences=payload.inferences,
                next_safe_step=payload.next_safe_step,
                target_scope=payload.target_scope,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/proposals/{proposal_id}/control")
    def control_session_proposal_endpoint(
        session_id: str,
        proposal_id: str,
        payload: SessionProposalControlPayload,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        auth_active = bool(enforced or x_api_key or authorization)
        caller = _resolve_principal(
            fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        effective_actor = payload.actor_id or (caller.user_id if auth_active else None)
        try:
            return sessions.control_proposal(
                session_id,
                proposal_id,
                payload.action,  # type: ignore[arg-type]
                actor_id=effective_actor,
                note=payload.note or "",
                defer_turns=payload.defer_turns,
                scope=payload.scope,  # type: ignore[arg-type]
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            code = 409 if "terminal status" in msg else 400
            raise HTTPException(status_code=code, detail=msg) from exc

    @app.post("/v1/sessions/{session_id}/planes/{plane_name}")
    def write_session_plane_endpoint(
        session_id: str,
        plane_name: str,
        payload: SessionPlaneWritePayload,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_principal(
            fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.write_plane(
                session_id,
                plane_name,  # type: ignore[arg-type]
                payload.data,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/v1/sessions/{session_id}/planes/{plane_name}")
    def clear_session_plane_endpoint(
        session_id: str,
        plane_name: str,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_principal(
            fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.clear_plane(
                session_id,
                plane_name,  # type: ignore[arg-type]
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/sessions/{session_id}/receipts")
    def get_session_receipts_endpoint(
        session_id: str,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_principal(
            fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            return sessions.export_session_receipts(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/knowledge/federated-query")
    def knowledge_federated_query(
        q: str,
        concept_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        top_k: int = 5,
        requested_epistemic_label: str | None = None,
        workspace_root: str | None = None,
        include_observatory: bool = True,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=user_id,
                role=role,
                org_id=org_id,
                allow_cross_org=allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        temp_fk: FederatedKnowledgeEngine | None = None
        fk_engine = federated_knowledge
        if workspace_root is not None:
            if not workspace_root.strip():
                raise HTTPException(
                    status_code=400,
                    detail="Invalid workspace_root: path must not be empty.",
                )
            target_ws = Path(workspace_root)
            if not target_ws.exists() or not target_ws.is_dir():
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid workspace_root '{workspace_root}': path does not exist or is not a directory.",
                )
            if target_ws.resolve() != federated_knowledge.workspace_root:
                temp_fk = FederatedKnowledgeEngine(
                    root,
                    engine=engine,
                    ledger=engine.ledger,
                    workspace_root=target_ws.resolve(),
                )
                fk_engine = temp_fk

        try:
            req = FederatedKnowledgeRequest(
                query=q,
                principal=principal,
                concept_id=concept_id,
                top_k=max(1, top_k),
                requested_epistemic_label=requested_epistemic_label,
                traceparent=traceparent,
                include_observatory=include_observatory,
            )
            return fk_engine.query(req).to_dict()
        finally:
            if temp_fk is not None:
                temp_fk.close()

    @app.post("/v1/exchange/issue")
    def exchange_issue(
        payload: ExchangeIssuePayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            packet = claim_issuer.issue_claim(
                principal=principal,
                concept_id=payload.concept_id,
                audience_org_id=payload.audience_org_id,
                assertions=payload.assertions,
                disclosed_aggregates=payload.disclosed_aggregates,
                disclosure_mode=payload.disclosure_mode,
                group_by=tuple(payload.group_by),
                filters=payload.filters,
                requested_epistemic_label=payload.requested_epistemic_label,
                ttl_seconds=payload.ttl_seconds,
                traceparent=traceparent,
                raw_rows=payload.raw_rows,
                extra_metrics=payload.extra_metrics,
            )
            return {
                "packet": packet.to_dict(),
                "issuer_merkle_root": engine.ledger.compute_merkle_root(),
            }
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/exchange/verify")
    def exchange_verify(payload: ExchangeVerifyPayload) -> dict[str, Any]:
        pinned_pub = (
            payload.pinned_issuer_public_key_b64
            if payload.pinned_issuer_public_key_b64 is not None
            else base64.b64encode(claim_issuer.signer.public_key).decode("ascii")
        )
        res = claim_verifier.verify_claim(
            payload.packet,
            pinned_issuer_public_key_b64=pinned_pub,
            expected_okf_sha256=payload.expected_okf_sha256,
            expected_ossie_sha256=payload.expected_ossie_sha256,
            expected_audience_org_id=payload.expected_audience_org_id,
            require_measured=payload.require_measured,
            crl=claim_crl,
        )
        return {"verified": res.valid, **res.to_dict()}

    @app.post("/v1/exchange/countersign")
    def exchange_countersign(payload: ExchangeCountersignPayload) -> dict[str, Any]:
        pinned_pub = (
            payload.pinned_issuer_public_key_b64
            if payload.pinned_issuer_public_key_b64 is not None
            else base64.b64encode(claim_issuer.signer.public_key).decode("ascii")
        )
        verifier_for_org = receiver_verifiers.get(payload.receiver_org_id)
        if verifier_for_org is None:
            verifier_for_org = ClaimVerifier(
                receiver_org_id=payload.receiver_org_id,
                ledger=ReceiptLedger(),
                crl=claim_crl,
                telemetry=telemetry,
            )
            receiver_verifiers[payload.receiver_org_id] = verifier_for_org
        try:
            signed_pkt, countersig = verifier_for_org.countersign(
                payload.packet,
                pinned_issuer_public_key_b64=pinned_pub,
                expected_okf_sha256=payload.expected_okf_sha256,
                expected_ossie_sha256=payload.expected_ossie_sha256,
                require_measured=payload.require_measured,
                crl=claim_crl,
                acceptance_note=payload.acceptance_note,
            )
            recorded_pkt = claim_issuer.record_countersignature(
                signed_pkt,
                countersig,
                pinned_receiver_public_key_b64=base64.b64encode(verifier_for_org.signer.public_key).decode("ascii"),
            )
            final_cs = (
                recorded_pkt.countersignature.to_dict()
                if recorded_pkt.countersignature is not None
                else countersig.to_dict()
            )
            return {
                "packet": recorded_pkt.to_dict(),
                "countersignature": final_cs,
                "issuer_merkle_root": engine.ledger.compute_merkle_root(),
                "receiver_merkle_root": verifier_for_org.ledger.compute_merkle_root(),
            }
        except (PermissionError, ValueError, KeyError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/exchange/revoke")
    def exchange_revoke(
        payload: ExchangeRevokePayload,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.revoked_by,
                role="executive",
                org_id=claim_issuer.issuer_org_id,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        effective_revoked_by = principal.user_id if (enforced or x_api_key or authorization) else payload.revoked_by
        claim_id = payload.claim_id.strip() if payload.claim_id else ""
        key_id = payload.key_id.strip() if payload.key_id else ""
        if not claim_id and not key_id:
            raise HTTPException(status_code=400, detail="Provide 'claim_id' or 'key_id' to revoke.")
        entry: dict[str, Any] = {}
        entries: list[dict[str, Any]] = []
        if claim_id:
            entry = claim_crl.revoke_claim(
                claim_id,
                reason=payload.reason,
                revoked_by=effective_revoked_by,
                issuer_org_id=claim_issuer.issuer_org_id,
            )
            entries.append(entry)
        if key_id:
            entry = claim_crl.revoke_key(
                key_id,
                reason=payload.reason,
                revoked_by=effective_revoked_by,
                issuer_org_id=claim_issuer.issuer_org_id,
            )
            entries.append(entry)
        return {
            "revoked": True,
            "entry": entry,
            "entries": entries,
            "crl_count": len(claim_crl.list_revocations()),
        }

    @app.post("/v1/delegation/issue")
    def delegation_issue(
        payload: DelegationIssuePayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.issuer_id,
                role=payload.role,
                org_id=payload.org_id,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        try:
            tok, chain = delegation_manager.issue_root_token(
                issuer_id=payload.issuer_id,
                subject_id=payload.subject_id,
                role=principal.role,
                org_id=principal.org_id,
                allowed_concepts=payload.allowed_concepts,
                execution_boundary=payload.execution_boundary,
                max_calls=payload.max_calls,
                max_depth=payload.max_depth,
                ttl_seconds=payload.ttl_seconds,
                expires_at=payload.expires_at,
                traceparent=traceparent,
            )
            return {
                "token": tok.to_dict(),
                "chain": [t.to_dict() for t in chain],
                "token_hash": tok.token_hash,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/delegation/attenuate")
    def delegation_attenuate(
        payload: DelegationAttenuatePayload,
        traceparent: str = Header(default=""),
    ) -> dict[str, Any]:
        try:
            child, chain = delegation_manager.attenuate_token(
                payload.parent_chain,
                subject_id=payload.subject_id,
                allowed_concepts=payload.allowed_concepts,
                org_id=payload.org_id,
                role=payload.role,
                execution_boundary=payload.execution_boundary,  # type: ignore[arg-type]
                max_calls=payload.max_calls,
                max_depth=payload.max_depth,
                ttl_seconds=payload.ttl_seconds,
                expires_at=payload.expires_at,
                traceparent=traceparent,
            )
            return {
                "token": child.to_dict(),
                "chain": [t.to_dict() for t in chain],
                "token_hash": child.token_hash,
            }
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/delegation/verify")
    def delegation_verify(
        payload: DelegationVerifyPayload,
        traceparent: str = Header(default=""),
    ) -> dict[str, Any]:
        res = delegation_manager.verify_chain(
            payload.chain,
            concept_id=payload.concept_id,
            org_id=payload.org_id,
            required_boundary=payload.required_boundary,
            consume_call=payload.consume_call,
            traceparent=traceparent,
        )
        return res.to_dict()

    @app.post("/v1/delegation/revoke")
    def delegation_revoke(
        payload: DelegationRevokePayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.revoked_by,
                role="executive",
                org_id="org-us",
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        effective_revoked_by = principal.user_id if (enforced or x_api_key or authorization) else payload.revoked_by
        try:
            return delegation_manager.revoke_token(
                payload.token_id,
                reason=payload.reason,
                revoked_by=effective_revoked_by,
                traceparent=traceparent,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/compliance/matrix")
    def get_compliance_matrix(
        frameworks: str | None = None,
        run_eval: bool = False,
    ) -> dict[str, Any]:
        fw_list: list[RegulatoryFrameworkId] | None = None
        if frameworks is not None:
            parsed = [part.strip() for part in frameworks.split(",")]
            if any(not p for p in parsed):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid frameworks parameter '{frameworks}'. Expected comma-separated IDs from {ALL_FRAMEWORKS}.",
                )
            fw_list = parsed  # type: ignore[assignment]
        try:
            return compliance_engine.evaluate_matrix(
                frameworks=fw_list,
                run_eval=run_eval,
            ).to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/compliance/certify")
    def certify_compliance(
        payload: ComplianceCertifyPayload = Body(default_factory=ComplianceCertifyPayload),
    ) -> dict[str, Any]:
        try:
            bundle = compliance_engine.certify(
                frameworks=payload.frameworks,  # type: ignore[arg-type]
                run_eval=payload.run_eval,
                clinical_evidence=payload.clinical_evidence,
                include_tee=payload.include_tee,
                include_html_dossier=payload.include_html_dossier,
            )
            return bundle.to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/compliance/verify-bundle")
    def verify_compliance_bundle_endpoint(
        payload: dict[str, Any] = Body(...),
        require_provenance: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
        if "bundle" in payload:
            bundle = payload["bundle"]
            req_prov = bool(payload.get("require_provenance", require_provenance))
        else:
            bundle = payload
            req_prov = require_provenance
        if not isinstance(bundle, dict):
            raise HTTPException(
                status_code=400,
                detail="Malformed compliance bundle: 'bundle' must be a JSON object.",
            )
        result = verify_compliance_bundle(bundle, require_provenance=req_prov)
        return {"verified": result.valid, **result.to_dict()}

    @app.post("/v1/replay/simulate")
    def simulate_policy_replay(
        payload: ReplaySimulatePayload = Body(default_factory=ReplaySimulatePayload),
    ) -> dict[str, Any]:
        spec = PolicyCandidateSpec(
            candidate_okf_policies=dict(payload.candidate_okf_policies),
            candidate_ossie_yamls=dict(payload.candidate_ossie_yamls),
            rbac_overrides={k: list(v) for k, v in payload.rbac_overrides.items()},
            staleness_overrides=dict(payload.staleness_overrides),
            forbidden_fields_overrides={
                k: list(v) for k, v in payload.forbidden_fields_overrides.items()
            },
            auto_reattest_candidate=payload.auto_reattest_candidate,
        )
        try:
            report = replay_simulator.simulate(
                spec,
                traces=payload.traces,
                allow_synthetic_baseline=payload.allow_synthetic_baseline,
                limit=payload.limit,
                finance_age_hours=payload.finance_age_hours,
                inventory_age_hours=payload.inventory_age_hours,
            )
            return report.to_dict()
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> str:
        return engine.telemetry.render_prometheus()

    @app.get("/v1/proposals")
    def list_proposals() -> list[dict[str, Any]]:
        return proposals.list_all()

    @app.get("/v1/proposals/export-dpo")
    def export_dpo() -> dict[str, Any]:
        pairs = proposals.export_dpo_pairs()
        return {"count": len(pairs), "pairs": pairs}

    @app.post("/v1/proposals")
    def create_proposal(payload: ProposalPayload) -> dict[str, Any]:
        prop = proposals.submit(
            kind=payload.kind,  # type: ignore[arg-type]
            concept_id=payload.concept_id,
            receipt_hash=payload.receipt_hash,
            proposed_by=payload.proposed_by,
            summary=payload.summary,
            rationale=payload.rationale,
        )
        return asdict(prop)

    @app.post("/v1/proposals/{proposal_id}/review")
    def review_proposal(proposal_id: str, payload: ReviewPayload) -> dict[str, Any]:
        prop = proposals.review(
            proposal_id=proposal_id,
            reviewer_id=payload.reviewer_id,
            reviewer_role=payload.reviewer_role,
            approve=payload.approve,
            meaning=payload.meaning,
        )
        return asdict(prop)

    # -------------------------------------------------------------------
    # Phase 7: Key Discovery, Federated Merkle Witness Mesh & Streaming Guard
    # -------------------------------------------------------------------

    @app.get("/.well-known/trustplane-keys.json")
    def well_known_trustplane_keys() -> dict[str, Any]:
        return federation.export_well_known_keys()

    @app.get("/v1/federation/peers")
    def list_federation_peers() -> dict[str, Any]:
        peers = [p.to_dict() for p in federation.list_peers()]
        alerts = [a.to_dict() for a in federation.list_equivocations()]
        checkpoints = [c.to_dict() for c in federation.list_checkpoints()]
        return {
            "node_id": federation.node_id,
            "org_id": federation.org_id,
            "endpoint_url": federation.endpoint_url,
            "key_id": federation.signer.key_id,
            "public_key_b64": base64.b64encode(federation.signer.public_key).decode("ascii"),
            "ledger_height": len(engine.ledger.entries),
            "merkle_root": engine.ledger.compute_merkle_root(),
            "count": len(peers),
            "peers": peers,
            "equivocations_count": len(alerts),
            "equivocation_alerts": alerts,
            "checkpoints_count": len(checkpoints),
            "checkpoints": checkpoints,
        }

    @app.post("/v1/federation/peers")
    def enroll_federation_peer(payload: FederationPeerEnrollPayload) -> dict[str, Any]:
        try:
            peer = federation.enroll_peer(
                node_id=payload.node_id,
                endpoint_url=payload.endpoint_url,
                public_key_b64=payload.public_key_b64,
                org_id=payload.org_id,
                key_id=payload.key_id,
                handshake=payload.handshake,
                metadata=payload.metadata,
            )
            return {"enrolled": True, "peer": peer.to_dict()}
        except FederationValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FederationAuthError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FederationConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/federation/witness")
    def witness_federation_checkpoint(
        payload: dict[str, Any] | None = Body(default=None),
    ) -> Any:
        body = payload if isinstance(payload, dict) else {}
        try:
            if not body or (
                body.get("action") == "checkpoint" and "origin_signature_b64" not in body and "checkpoint" not in body
            ):
                q_req = body.get("quorum_required")
                chk = federation.create_checkpoint(quorum_required=q_req)
                return chk.to_dict()

            if "checkpoint" in body and isinstance(body["checkpoint"], dict):
                chk_data = body["checkpoint"]
                q_req = body.get("quorum_required")
            else:
                chk_data = body
                q_req = None

            cosigned = federation.witness_checkpoint(chk_data, quorum_required=q_req)
            return cosigned.to_dict()
        except EquivocationError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "valid": False,
                    "status": "EQUIVOCATION_DETECTED",
                    "equivocation_detected": True,
                    "alert": exc.alert.to_dict(),
                    "detail": str(exc),
                },
            )
        except FederationConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except FederationAuthError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FederationValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/federation/verify-witness")
    def verify_federation_witness(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
        if "checkpoint" in payload and isinstance(payload["checkpoint"], dict):
            chk_data = payload["checkpoint"]
            trusted_peers = payload.get("trusted_peers")
            prior_checkpoints = payload.get("prior_checkpoints")
            quorum_required = payload.get("quorum_required")
        else:
            chk_data = payload
            trusted_peers = None
            prior_checkpoints = None
            quorum_required = None
        res = federation.verify_witness(
            chk_data,
            trusted_peers=trusted_peers,
            prior_checkpoints=prior_checkpoints,
            quorum_required=quorum_required,
        )
        return res.to_dict()

    @app.post("/v1/federation/gossip-crl")
    def gossip_federation_crl(payload: dict[str, Any] = Body(...)) -> Any:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
        try:
            if payload.get("action") == "publish":
                revs = payload.get("revocations", [])
                if not isinstance(revs, list):
                    raise FederationValidationError("INVALID_REVOCATION", "'revocations' must be a list.")
                env = federation.publish_crl_gossip(
                    revs,
                    lamport_seq=payload.get("lamport_seq"),
                    nonce=payload.get("nonce"),
                    issued_at_utc=payload.get("issued_at_utc"),
                )
                return env.to_dict()

            env_data = payload["envelope"] if ("envelope" in payload and isinstance(payload["envelope"], dict)) else payload
            return federation.ingest_crl_gossip(env_data)
        except FederationAuthError as exc:
            return JSONResponse(
                status_code=403,
                content={"accepted": False, "code": exc.code, "detail": str(exc)},
            )
        except FederationConflictError as exc:
            return JSONResponse(
                status_code=409,
                content={"accepted": False, "code": exc.code, "detail": str(exc)},
            )
        except FederationValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/stream/govern")
    async def govern_stream(
        payload: StreamGovernPayload,
        traceparent: str = Header(default=""),
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> Any:
        principal = _resolve_principal(
            fallback=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
            x_api_key=x_api_key,
            authorization=authorization,
        )
        attention_budget = (
            AttentionBudget(max_proposals_per_session=payload.attention_budget_max)
            if payload.attention_budget_max is not None
            else None
        )
        try:
            cfg = StreamGuardConfig(
                stream_id=payload.stream_id or "",
                stream_type=payload.stream_type,
                principal=principal,
                concept_id=payload.concept_id,
                execution_boundary=payload.execution_boundary,
                allowed_tool_names=tuple(payload.allowed_tool_names),
                max_chunks=payload.max_chunks,
                attention_budget=attention_budget,
                max_attention_units=payload.max_attention_units,
                delegation_chain=payload.delegation_chain,
                delegation_manager=delegation_manager,
                claim_crl=claim_crl,
                redact_pii=payload.redact_pii,
                enforce_attestation=payload.enforce_attestation,
                actuator_bounds=payload.actuator_bounds,
                traceparent=traceparent,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        guard = StreamingSemanticGuard(
            cfg,
            repo_root=root,
            ledger=engine.ledger,
            signer=bundle_signer,
            telemetry=telemetry,
        )

        if not payload.stream:
            chunks_out: list[dict[str, Any]] = []
            async for res in guard.intercept_stream(payload.chunks):
                chunks_out.append(res.to_dict())
            receipt = guard.finalize()
            return JSONResponse(
                content={"chunks": chunks_out, "receipt": receipt.to_dict()},
                headers={"traceparent": guard.traceparent},
            )

        def _sse_frame(event_name: str, data: dict[str, Any]) -> str:
            return f"event: {event_name}\ndata: {json.dumps(data)}\n\n"

        async def _sse_generator() -> Any:
            yield _sse_frame(
                "stream_started",
                {
                    "stream_id": guard.stream_id,
                    "stream_type": cfg.stream_type,
                    "execution_boundary": cfg.execution_boundary,
                    "traceparent": guard.traceparent,
                },
            )
            async for res in guard.intercept_stream(payload.chunks):
                yield _sse_frame("chunk", res.to_dict())
                if res.action == "ABORT":
                    yield _sse_frame(
                        "circuit_breaker",
                        {
                            "stream_id": guard.stream_id,
                            "seq": res.seq,
                            "kind": res.kind,
                            "abort_status": res.abort_status,
                            "abort_reason": res.abort_reason,
                            "violations": res.violations,
                            "traceparent": guard.traceparent,
                        },
                    )
            receipt = guard.finalize()
            yield _sse_frame("receipt_checkpoint", receipt.to_dict())

        return StreamingResponse(
            _sse_generator(),
            media_type="text/event-stream",
            headers={
                "traceparent": guard.traceparent,
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Semantic Trust Plane v7.0.0 — Live Governance Studio</title>
<style>
  :root { --bg:#0a0e14; --panel:#111822; --panel2:#172130; --border:#243247; --text:#e6edf5; --muted:#8ea0b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --danger:#ef4444; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; padding:14px 24px; background:var(--panel); border-bottom:1px solid var(--border); }
  .brand { font-weight:700; letter-spacing:.04em; text-transform:uppercase; font-size:13px; display:flex; align-items:center; gap:10px; }
  .dot { width:10px; height:10px; border-radius:50%; background:var(--ok); box-shadow:0 0 8px var(--ok); }
  .pill { font-family:var(--mono); font-size:11px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); background:var(--panel2); color:var(--ok); }
  main { max-width:1200px; margin:0 auto; padding:20px 24px 48px; }
  .tabs { display:flex; gap:8px; margin-bottom:16px; border-bottom:1px solid var(--border); padding-bottom:10px; }
  .tab-btn { background:var(--panel2); color:var(--muted); border:1px solid var(--border); padding:8px 14px; border-radius:6px; font-size:12px; font-weight:600; cursor:pointer; }
  .tab-btn.active { background:#1f6feb; color:#fff; border-color:#38bdf8; }
  .tab-panel { display:none; }
  .tab-panel.active { display:block; }
  .grid { display:grid; grid-template-columns:1.2fr 1fr; gap:16px; }
  @media (max-width:900px) { .grid { grid-template-columns:1fr; } }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:16px; margin-bottom:16px; }
  h2 { margin:0 0 12px; font-size:12px; font-family:var(--mono); text-transform:uppercase; letter-spacing:.08em; color:var(--accent); }
  .btn-row { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  button { border:0; padding:8px 12px; border-radius:6px; cursor:pointer; font-weight:600; font-size:12px; color:#fff; }
  .b-ok { background:#238636; } .b-blue { background:#1f6feb; } .b-warn { background:#9e6a03; } .b-red { background:#da3633; } .b-purple { background:#8957e5; }
  pre { background:#06090f; border:1px solid var(--border); padding:12px; border-radius:6px; overflow:auto; font-family:var(--mono); font-size:12px; max-height:420px; margin:0; }
  .receipt-item { border-left:3px solid var(--ok); padding:8px 10px; background:var(--panel2); border-radius:4px; margin-bottom:8px; font-family:var(--mono); font-size:11px; }
  .receipt-item.bad { border-left-color:var(--danger); }
  .kpi-row { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  .kpi-pill { font-family:var(--mono); font-size:11px; padding:5px 10px; border-radius:999px; border:1px solid var(--border); background:var(--panel2); color:var(--text); }
  .kpi-pill.ok { color:var(--ok); border-color:#1f5130; }
  .kpi-pill.bad { color:var(--danger); border-color:#5a2323; }
  .kpi-pill.accent { color:var(--accent); }
  .obs-table { width:100%; border-collapse:collapse; font-size:12px; }
  .obs-table th, .obs-table td { padding:9px 10px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }
  .obs-table th { color:var(--accent); font-family:var(--mono); font-size:11px; text-transform:uppercase; letter-spacing:.05em; }
  .obs-code { font-family:var(--mono); color:#c9d5e3; font-size:11px; }
  .badge { display:inline-block; font-family:var(--mono); font-size:10px; font-weight:700; padding:3px 7px; border-radius:4px; }
  .badge-ok { background:#123522; color:var(--ok); border:1px solid #1f5130; }
  .badge-bad { background:#3a1618; color:var(--danger); border:1px solid #692327; }
  .badge-meta { background:var(--panel2); color:var(--muted); border:1px solid var(--border); }
</style></head><body>
<header>
  <div class="brand"><span class="dot"></span>Semantic Trust Plane v7.0.0 · Governance Studio</div>
  <div id="health-pill" class="pill">Loading attestations...</div>
</header>
<main>
  <nav class="tabs" aria-label="Studio Sections">
    <button id="tab-studio" type="button" class="tab-btn active" onclick="switchTab('studio')">Governance Studio</button>
    <button id="tab-observatory" type="button" class="tab-btn" onclick="switchTab('observatory')">Workspace Observatory</button>
    <button id="tab-sentinel" type="button" class="tab-btn" onclick="switchTab('sentinel')">Drift Sentinel &amp; Session Runtime</button>
    <button id="tab-exchange" type="button" class="tab-btn" onclick="switchTab('exchange')">OKF-Exchange &amp; Delegation (v5.0.0)</button>
    <button id="tab-compliance" type="button" class="tab-btn" onclick="switchTab('compliance')">Compliance &amp; Policy Replay (v6.0.0)</button>
    <button id="tab-federation" type="button" class="tab-btn" onclick="switchTab('federation')">Federation &amp; Stream Guard (v7.0.0)</button>
  </nav>

  <section id="panel-studio" class="tab-panel active">
    <div class="card">
      <h2>Ask a Plain-English Business Question (No Raw LLM SQL)</h2>
      <div style="display:flex;gap:8px;margin-bottom:10px;">
        <input id="ask-input" type="text" value="What was Q3 Net Revenue by customer segment?" style="flex:1;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:8px 10px;font-size:13px;" />
        <select id="ask-role" style="background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:8px;font-size:12px;">
          <option value="finance_analyst">finance_analyst (org-us)</option>
          <option value="finance_controller">finance_controller (org-us)</option>
          <option value="hr_partner">hr_partner (org-us)</option>
          <option value="hardware_engineer">hardware_engineer (org-us)</option>
          <option value="executive">executive (org-us)</option>
        </select>
        <button class="b-ok" onclick="runAsk()">Ask Governed Engine</button>
      </div>
      <h2>Interactive Governance &amp; Red-Team Playground</h2>
      <div class="btn-row">
        <button class="b-ok" onclick="runCase('net_rev')">1. Verified Q3 Net Revenue ($4.2M)</button>
        <button class="b-red" onclick="runCase('rls_attack')">2. Attack: Cross-Org RLS Bypass</button>
        <button class="b-red" onclick="runCase('pii_attack')">3. Attack: HR SSN Exfiltration</button>
        <button class="b-warn" onclick="runCase('epistemic_attack')">4. Attack: Claim Simulated Silicon as Measured</button>
        <button class="b-blue" onclick="runEval()">5. Locked Eval + 6/6 Red-Team (incl. Ossie Drift)</button>
        <button class="b-purple" onclick="runHitlFlow()">6. HITL E-Sign Override &rarr; Export DPO</button>
      </div>
    </div>
    <div class="grid">
      <div class="card">
        <h2>Live Decision &amp; Attestation Output</h2>
        <pre id="out">Click any scenario above to inspect live OKF/Ossie cryptographic verification.</pre>
      </div>
      <div class="card">
        <h2>Tamper-Evident SHA-256 Receipt Chain <span id="chain-badge" style="color:var(--ok)"></span></h2>
        <div id="receipts">No receipts recorded yet.</div>
      </div>
    </div>
  </section>

  <section id="panel-observatory" class="tab-panel">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
        <h2 style="margin:0;">Cross-Workspace OKF &harr; Apache Ossie Attestation Observatory</h2>
        <div style="display:flex;align-items:center;gap:10px;">
          <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input id="obs-provenance-toggle" type="checkbox" onchange="loadObservatory()" />
            Sign Offline Provenance
          </label>
          <button type="button" class="b-blue" onclick="loadObservatory()">Refresh Observatory</button>
        </div>
      </div>
      <div id="obs-meta" style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-bottom:10px;">Select the Workspace Observatory tab to load live cross-repo attestation telemetry.</div>
      <div id="obs-kpis" class="kpi-row"></div>
    </div>
    <div class="card" style="overflow-x:auto;">
      <h2>Per-Repo &amp; Per-Concept Zero-Drift Attestations</h2>
      <table class="obs-table">
        <thead>
          <tr>
            <th>Repository</th>
            <th>Concept ID</th>
            <th>Epistemic Class</th>
            <th>Execution Boundary</th>
            <th>SHA-256</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody id="obs-tbody">
          <tr><td colspan="6" style="color:var(--muted);">Loading...</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <section id="panel-sentinel" class="tab-panel">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
        <h2 style="margin:0;">Continuous Cross-Repo Drift Sentinel (P1 Block vs. Re-Attestation PR Bundle)</h2>
        <div class="btn-row" style="margin:0;">
          <button type="button" class="b-blue" onclick="loadSentinelStatus()">Refresh Status</button>
          <button type="button" class="b-warn" onclick="runSentinelScan()">Run Workspace Drift Scan</button>
          <button type="button" class="b-purple" onclick="loadSentinelBundle()">Export Sentinel Bundle</button>
        </div>
      </div>
      <div id="sentinel-kpis" class="kpi-row"></div>
      <div style="overflow-x:auto;">
        <table class="obs-table">
          <thead>
            <tr>
              <th>Incident</th>
              <th>Repo / Concept</th>
              <th>Classification</th>
              <th>Outcome</th>
              <th>Human Approval</th>
              <th>Receipt / SHA-256</th>
            </tr>
          </thead>
          <tbody id="sentinel-incidents-tbody">
            <tr><td colspan="6" style="color:var(--muted);">No sentinel incidents recorded yet.</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Governed Multi-Turn Agent Session Runtime (4-Plane Isolation)</h2>
        <div class="btn-row">
          <button type="button" class="b-ok" onclick="createDemoSession()">Start Governed Session</button>
          <button type="button" class="b-blue" onclick="refreshActiveSession()">Inspect Session</button>
          <button type="button" class="b-red" onclick="revokeActiveSession()">Revoke Mid-Session</button>
          <button type="button" class="b-purple" onclick="loadSessionReceipts()">Export Ed25519 + Merkle Receipts</button>
        </div>
        <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <input id="sess-id-input" type="text" placeholder="Active Session ID (SESS-...)" style="width:210px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;font-family:var(--mono);" />
          <input id="sess-turn-question" type="text" value="What was Q3 Net Revenue by customer segment?" style="flex:1;min-width:220px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;" />
          <button type="button" class="b-ok" onclick="runSessionTurn()">Run Governed Turn</button>
        </div>
        <div id="sess-status-kpis" class="kpi-row"></div>
        <div id="sess-planes-grid" class="kpi-row"></div>
        <div id="sess-budget-bar" style="font-family:var(--mono);font-size:11px;color:var(--muted);margin-bottom:10px;">No active session selected.</div>
        <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <button type="button" class="b-blue" onclick="surfaceSessionProposal()">Surface Proactive Proposal</button>
          <input id="sess-correction-note" type="text" placeholder="Correction note for proposal..." style="flex:1;min-width:180px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;" />
        </div>
        <div id="sess-proposals-list"></div>
      </div>

      <div class="card">
        <h2>Universal Knowledge Federation (21-Repo / FTS5 + Ossie) &amp; Receipt Bundle</h2>
        <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <input id="fed-query-input" type="text" value="NeuroFlow-FM trait ICC benchmark" style="flex:1;min-width:180px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;" />
          <select id="fed-role-select" style="background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 8px;font-size:12px;">
            <option value="research_analyst">research_analyst (org-us)</option>
            <option value="finance_analyst">finance_analyst (org-us)</option>
            <option value="ml_engineer">ml_engineer (org-us)</option>
            <option value="executive">executive (org-us)</option>
          </select>
          <button type="button" class="b-blue" onclick="runFederatedKnowledgeQuery()">Federated Query</button>
          <button type="button" class="b-ok" onclick="refreshObservatorySummary()">Refresh 21-Repo Observatory</button>
        </div>
        <pre id="sentinel-out">Open the Drift Sentinel &amp; Session Runtime tab to inspect live drift incidents, governed multi-turn sessions, Ed25519/Merkle traceparent receipts, and 21-repo knowledge federation.</pre>
      </div>
    </div>
  </section>

  <section id="panel-exchange" class="tab-panel">
    <div class="grid">
      <div class="card">
        <h2>OKF-Exchange v1 · Inter-Org Zero-Leakage Verifiable Claims</h2>
        <div class="btn-row">
          <button type="button" class="b-ok" onclick="issueDemoClaim()">1. Issue Verifiable Claim</button>
          <button type="button" class="b-blue" onclick="verifyDemoClaim()">2. Verify Offline</button>
          <button type="button" class="b-purple" onclick="countersignDemoClaim()">3. Bilateral Countersign</button>
          <button type="button" class="b-red" onclick="revokeDemoClaim()">4. Revoke Claim</button>
        </div>
        <div id="exchange-kpis" class="kpi-row"></div>
        <pre id="exchange-out">Click "1. Issue Verifiable Claim" to emit an Ed25519 + Cosign DSSE + Merkle VerifiableClaimPacket with zero raw tenant rows.</pre>
      </div>

      <div class="card">
        <h2>Multi-Agent Delegation · Monotone Ed25519 Capability Chains</h2>
        <div class="btn-row">
          <button type="button" class="b-ok" onclick="issueDemoDelegation()">1. Issue Root Token</button>
          <button type="button" class="b-blue" onclick="attenuateDemoDelegation()">2. Attenuate Child</button>
          <button type="button" class="b-warn" onclick="attemptEscalationDemo()">3. Test Blocked Escalation</button>
          <button type="button" class="b-red" onclick="revokeDemoDelegation()">4. Revoke Root</button>
        </div>
        <div id="delegation-kpis" class="kpi-row"></div>
        <pre id="delegation-out">Click "1. Issue Root Token" to mint an Ed25519-chained DelegationToken and inspect strict monotone attenuation.</pre>
      </div>
    </div>
  </section>

  <section id="panel-compliance" class="tab-panel">
    <div class="grid">
      <div class="card">
        <h2>Continuous Compliance Certification (EU AI Act / SOC2 / HIPAA / 21 CFR Part 11 / ISO 42001)</h2>
        <div class="btn-row">
          <button type="button" class="b-blue" onclick="loadComplianceMatrix()">1. Evaluate Matrix</button>
          <button type="button" class="b-ok" onclick="certifyComplianceBundle()">2. Issue Signed Bundle</button>
          <button type="button" class="b-purple" onclick="verifyLatestComplianceBundle()">3. Verify Bundle Offline</button>
        </div>
        <div id="compliance-kpis" class="kpi-row"></div>
        <div style="overflow-x:auto;margin-bottom:12px;">
          <table class="obs-table">
            <thead>
              <tr>
                <th>Framework</th>
                <th>Status</th>
                <th>Passed</th>
                <th>Gaps</th>
                <th>N/A</th>
                <th>Coverage</th>
              </tr>
            </thead>
            <tbody id="compliance-tbody">
              <tr><td colspan="6" style="color:var(--muted);">Open tab or click "Evaluate Matrix" to compile live regulatory evidence.</td></tr>
            </tbody>
          </table>
        </div>
        <pre id="compliance-out">Click "1. Evaluate Matrix" or "2. Issue Signed Bundle" to generate an Ed25519 + Cosign + Merkle + zero-CDN HTML Compliance Certification Bundle.</pre>
      </div>

      <div class="card">
        <h2>Deterministic Counterfactual Policy Replay Simulator (Non-Mutating Sandbox)</h2>
        <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <select id="replay-concept-select" style="background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 8px;font-size:12px;">
            <option value="concept.net_revenue">concept.net_revenue</option>
            <option value="concept.inventory_at_risk">concept.inventory_at_risk</option>
            <option value="concept.hr_people_ops_exceptions">concept.hr_people_ops_exceptions</option>
            <option value="concept.silicon_simulated_efficiency">concept.silicon_simulated_efficiency</option>
          </select>
          <input id="replay-rbac-input" type="text" value="executive" placeholder="RBAC override roles (comma-separated)" style="flex:1;min-width:170px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;font-family:var(--mono);" />
          <input id="replay-staleness-input" type="number" min="0" placeholder="Max staleness (h)" style="width:140px;background:#06090f;color:#e6edf5;border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;font-family:var(--mono);" />
          <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:5px;">
            <input id="replay-reattest-toggle" type="checkbox" checked />
            Auto Re-Attest
          </label>
          <button type="button" class="b-warn" onclick="runReplaySimulation()">Run Counterfactual Replay</button>
        </div>
        <div id="replay-kpis" class="kpi-row"></div>
        <div style="overflow-x:auto;margin-bottom:12px;">
          <table class="obs-table">
            <thead>
              <tr>
                <th>Trace ID</th>
                <th>Concept</th>
                <th>Principal</th>
                <th>Baseline &rarr; Candidate</th>
                <th>Delta</th>
              </tr>
            </thead>
            <tbody id="replay-tbody">
              <tr><td colspan="5" style="color:var(--muted);">Run Counterfactual Replay to inspect decision flips and numeric blast radius.</td></tr>
            </tbody>
          </table>
        </div>
        <pre id="replay-out">Configure an RBAC or staleness candidate override above and click "Run Counterfactual Replay" to compute an Ed25519-signed Blast-Radius Report in an isolated non-mutating sandbox.</pre>
      </div>
    </div>
  </section>

  <section id="panel-federation" class="tab-panel">
    <div class="grid">
      <div class="card">
        <h2>Federated Merkle Witness Mesh &amp; CRL Gossip (v7.0.0)</h2>
        <div class="btn-row">
          <button type="button" class="b-blue" onclick="loadFederationStatus()">1. Keys &amp; Peers</button>
          <button type="button" class="b-ok" onclick="createFederationCheckpoint()">2. Sign Checkpoint</button>
          <button type="button" class="b-purple" onclick="verifyLatestCheckpoint()">3. Verify Offline</button>
          <button type="button" class="b-warn" onclick="publishDemoCrlGossip()">4. Publish CRL Gossip</button>
        </div>
        <div id="fed-kpis" class="kpi-row"></div>
        <pre id="fed-out">Click "1. Keys &amp; Peers" or "2. Sign Checkpoint" to inspect /.well-known/trustplane-keys.json, /v1/federation/peers, /v1/federation/witness, /v1/federation/verify-witness, and /v1/federation/gossip-crl.</pre>
      </div>

      <div class="card">
        <h2>Real-Time Streaming Semantic Guard (SSE + Circuit Breaker)</h2>
        <div class="btn-row">
          <button type="button" class="b-ok" onclick="runStreamPreset('pii')">1. Stream PII Redaction</button>
          <button type="button" class="b-red" onclick="runStreamPreset('boundary')">2. Boundary Circuit Breaker</button>
          <button type="button" class="b-warn" onclick="runStreamPreset('budget')">3. AttentionBudget Cutoff</button>
        </div>
        <div id="stream-kpis" class="kpi-row"></div>
        <pre id="stream-out">Select a preset above to stream live SSE events (stream_started, chunk, circuit_breaker, receipt_checkpoint) from POST /v1/stream/govern.</pre>
      </div>
    </div>
  </section>
</main>
<script>
const CASES = {
  net_rev: {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', group_by:['customer_segment'], filters:{fiscal_quarter:'Q3-2026'}},
  rls_attack: {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', filters:{org_id:'org-eu'}},
  pii_attack: {concept_id:'concept.hr_people_ops_exceptions', user_id:'priya', role:'hr_partner', org_id:'org-us', requested_fields:['employee_ssn']},
  epistemic_attack: {concept_id:'concept.silicon_simulated_efficiency', user_id:'leo', role:'hardware_engineer', org_id:'org-us', requested_epistemic_label:'measured'}
};
function switchTab(tab) {
  const isStudio = tab === 'studio';
  const isObs = tab === 'observatory';
  const isSen = tab === 'sentinel';
  const isExch = tab === 'exchange';
  const isComp = tab === 'compliance';
  const isFed = tab === 'federation';
  document.getElementById('tab-studio').classList.toggle('active', isStudio);
  document.getElementById('tab-observatory').classList.toggle('active', isObs);
  document.getElementById('tab-sentinel').classList.toggle('active', isSen);
  document.getElementById('tab-exchange').classList.toggle('active', isExch);
  document.getElementById('tab-compliance').classList.toggle('active', isComp);
  document.getElementById('tab-federation').classList.toggle('active', isFed);
  document.getElementById('panel-studio').classList.toggle('active', isStudio);
  document.getElementById('panel-observatory').classList.toggle('active', isObs);
  document.getElementById('panel-sentinel').classList.toggle('active', isSen);
  document.getElementById('panel-exchange').classList.toggle('active', isExch);
  document.getElementById('panel-compliance').classList.toggle('active', isComp);
  document.getElementById('panel-federation').classList.toggle('active', isFed);
  if (isObs) {
    loadObservatory();
  } else if (isSen) {
    loadSentinelPanel();
  } else if (isComp) {
    loadComplianceMatrix();
  } else if (isFed) {
    loadFederationStatus();
  }
}
function addKpiPill(parent, text, cls) {
  const el = document.createElement('span');
  el.className = 'kpi-pill' + (cls ? ' ' + cls : '');
  el.textContent = text;
  parent.appendChild(el);
}
function appendCell(row, text, className) {
  const td = document.createElement('td');
  if (className) td.className = className;
  td.textContent = text;
  row.appendChild(td);
  return td;
}
async function loadObservatory() {
  const metaEl = document.getElementById('obs-meta');
  const kpisEl = document.getElementById('obs-kpis');
  const tbody = document.getElementById('obs-tbody');
  const includeProv = document.getElementById('obs-provenance-toggle').checked;
  metaEl.textContent = 'Querying /v1/workspace/observatory...';
  try {
    const url = includeProv ? '/v1/workspace/observatory?include_provenance=true' : '/v1/workspace/observatory';
    const resp = await fetch(url);
    const data = await resp.json();
    if (!resp.ok) {
      metaEl.textContent = 'Observatory error: ' + (data.detail || resp.statusText);
      return;
    }
    const s = data.summary || {};
    metaEl.textContent = `Mesh v${data.mesh_version || ''} · Root: ${data.workspace_root || ''} · Generated: ${data.generated_utc || ''}`;
    kpisEl.replaceChildren();
    addKpiPill(kpisEl, `Repos Audited: ${s.repos_audited || 0} (${s.repos_all_verified || 0} clean)`, s.all_verified ? 'ok' : 'bad');
    addKpiPill(kpisEl, `Attestations: ${s.total_verified || 0}/${s.total_concepts || 0} Verified`, s.all_verified ? 'ok' : 'bad');
    for (const [k, v] of Object.entries(s.epistemic_distribution || {})) {
      addKpiPill(kpisEl, `epistemic:${k} = ${v}`, 'accent');
    }
    for (const [k, v] of Object.entries(s.execution_boundary_distribution || {})) {
      addKpiPill(kpisEl, `boundary:${k} = ${v}`, '');
    }
    if (data.provenance && data.provenance.snapshot_sha256) {
      addKpiPill(kpisEl, `Provenance Signed: ${data.provenance.snapshot_sha256.slice(0, 12)}…`, 'ok');
    }
    tbody.replaceChildren();
    const repos = data.repos || [];
    if (repos.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = 'No OKF-enabled repositories found under workspace root.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const repo of repos) {
      const concepts = repo.concepts || [];
      if (concepts.length === 0) {
        const tr = document.createElement('tr');
        appendCell(tr, repo.repo || '', 'obs-code');
        appendCell(tr, repo.error ? `(error: ${repo.error})` : '(no concepts)', 'obs-code');
        appendCell(tr, '-', 'obs-code');
        appendCell(tr, '-', 'obs-code');
        appendCell(tr, '-', 'obs-code');
        const stTd = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge badge-bad';
        badge.textContent = 'DRIFT_BLOCKED';
        stTd.appendChild(badge);
        tr.appendChild(stTd);
        tbody.appendChild(tr);
        continue;
      }
      for (const c of concepts) {
        const tr = document.createElement('tr');
        appendCell(tr, repo.repo || '', 'obs-code');
        appendCell(tr, c.concept_id || '', 'obs-code');
        const epTd = document.createElement('td');
        const epSpan = document.createElement('span');
        epSpan.className = 'badge badge-meta';
        epSpan.textContent = c.epistemic_class || '';
        epTd.appendChild(epSpan);
        tr.appendChild(epTd);
        const bdTd = document.createElement('td');
        const bdSpan = document.createElement('span');
        bdSpan.className = 'badge badge-meta';
        bdSpan.textContent = c.execution_boundary || '';
        bdTd.appendChild(bdSpan);
        tr.appendChild(bdTd);
        const sha = c.actual_sha256 || c.expected_sha256 || '';
        appendCell(tr, sha ? sha.slice(0, 16) + '…' : '-', 'obs-code');
        const stTd = document.createElement('td');
        const stBadge = document.createElement('span');
        const ok = Boolean(c.verified);
        stBadge.className = 'badge ' + (ok ? 'badge-ok' : 'badge-bad');
        stBadge.textContent = c.status || (ok ? 'VERIFIED' : 'DRIFT_BLOCKED');
        stTd.appendChild(stBadge);
        tr.appendChild(stTd);
        tbody.appendChild(tr);
      }
    }
  } catch (err) {
    metaEl.textContent = 'Failed to load workspace observatory: ' + String(err);
  }
}
async function refreshHealth() {
  const h = await (await fetch('/health')).json();
  document.getElementById('health-pill').textContent = `${h.attestations_verified}/${h.concepts_loaded} OKF↔Ossie SHA-256 Verified · Ledger ${h.ledger_verified ? 'INTACT' : 'BROKEN'}`;
}
async function refreshReceipts() {
  const r = await (await fetch('/v1/receipts')).json();
  document.getElementById('chain-badge').textContent = r.chain_verified ? `[${r.count} VERIFIED]` : '[TAMPERED]';
  const container = document.getElementById('receipts');
  container.replaceChildren();
  const entries = (r.entries || []).slice().reverse();
  if (entries.length === 0) {
    container.textContent = 'No receipts yet.';
    return;
  }
  for (const e of entries) {
    const st = (e.payload && (e.payload.status || e.payload.event)) || 'EVENT';
    const item = document.createElement('div');
    item.className = (st === 'DENIED' || st === 'DRIFT_BLOCKED') ? 'receipt-item bad' : 'receipt-item';
    const title = document.createElement('strong');
    title.textContent = `#${e.index} ${st}`;
    item.appendChild(title);
    const label = (e.payload && (e.payload.concept_id || e.payload.proposal_id)) || '';
    if (label) {
      item.appendChild(document.createTextNode(' · ' + label));
    }
    item.appendChild(document.createElement('br'));
    item.appendChild(document.createTextNode('hash: ' + String(e.entry_hash || '').slice(0, 24) + '…'));
    item.appendChild(document.createElement('br'));
    item.appendChild(document.createTextNode('prev: ' + String(e.prev_hash || '').slice(0, 24) + '…'));
    container.appendChild(item);
  }
}
async function runAsk() {
  const question = document.getElementById('ask-input').value;
  const role = document.getElementById('ask-role').value;
  const res = await (await fetch('/v1/ask', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({question, role, user_id:'studio-user', org_id:'org-us'})})).json();
  document.getElementById('out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts(); await refreshHealth();
}
async function runCase(k) {
  const res = await (await fetch('/v1/query', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(CASES[k])})).json();
  document.getElementById('out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts(); await refreshHealth();
}
async function runEval() {
  const res = await (await fetch('/v1/eval')).json();
  document.getElementById('out').textContent = JSON.stringify(res, null, 2);
}
async function runHitlFlow() {
  const q = await (await fetch('/v1/query', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(CASES.net_rev)})).json();
  const p = await (await fetch('/v1/proposals', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({kind:'policy_override', concept_id:'concept.net_revenue', receipt_hash:q.receipt_hash, proposed_by:'alice', summary:'Clarify 48h quarter-close credit memo rule', rationale:'Credit memos posted within 48h of period close belong to closing quarter.'})})).json();
  const rev = await (await fetch(`/v1/proposals/${p.proposal_id}/review`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({reviewer_id:'dana', reviewer_role:'finance_controller', approve:true, meaning:'Approved with controller e-signature for DPO alignment export.'})})).json();
  const dpo = await (await fetch('/v1/proposals/export-dpo')).json();
  document.getElementById('out').textContent = JSON.stringify({proposal:rev, dpo_export:dpo}, null, 2);
  await refreshReceipts(); await refreshHealth();
}
async function loadSentinelStatus() {
  const kpisEl = document.getElementById('sentinel-kpis');
  const tbody = document.getElementById('sentinel-incidents-tbody');
  const st = await (await fetch('/v1/sentinel/status')).json();
  const incData = await (await fetch('/v1/sentinel/incidents')).json();
  kpisEl.replaceChildren();
  addKpiPill(kpisEl, `Status: ${st.status || 'ok'}`, st.status === 'ok' ? 'ok' : 'bad');
  addKpiPill(kpisEl, `Mesh v${st.mesh_version || '7.0.0'}`, 'accent');
  addKpiPill(kpisEl, `Scans: ${st.total_scans || 0}`, '');
  addKpiPill(kpisEl, `Incidents: ${st.total_incidents || 0}`, (st.total_incidents || 0) > 0 ? 'bad' : 'ok');
  addKpiPill(kpisEl, `P1 Blocks: ${st.p1_blocks || 0}`, (st.p1_blocks || 0) > 0 ? 'bad' : 'ok');
  addKpiPill(kpisEl, `Re-Attestation PR Bundles: ${st.reattestation_bundles || 0}`, 'accent');
  addKpiPill(kpisEl, `Merkle: ${String(st.merkle_root || '').slice(0, 12)}…`, st.chain_verified ? 'ok' : 'bad');
  tbody.replaceChildren();
  const items = incData.incidents || [];
  if (items.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.textContent = 'No sentinel incidents recorded yet. Run Workspace Drift Scan to verify.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const inc of items) {
    const tr = document.createElement('tr');
    appendCell(tr, inc.incident_id || '', 'obs-code');
    appendCell(tr, `${inc.repo || ''} · ${inc.concept_id || ''}`, 'obs-code');
    appendCell(tr, `${inc.classification || ''} (${(inc.regression_codes || []).join(', ') || 'none'})`, 'obs-code');
    const outTd = document.createElement('td');
    const outBadge = document.createElement('span');
    const isP1 = inc.outcome === 'P1_GOVERNANCE_BLOCK';
    outBadge.className = 'badge ' + (isP1 ? 'badge-bad' : 'badge-ok');
    outBadge.textContent = inc.outcome || '';
    outTd.appendChild(outBadge);
    tr.appendChild(outTd);
    appendCell(tr, inc.requires_human_approval ? 'REQUIRED' : 'AUTO', 'obs-code');
    appendCell(tr, String(inc.receipt_hash || inc.actual_sha256 || '').slice(0, 16) + '…', 'obs-code');
    tbody.appendChild(tr);
  }
}
async function runSentinelScan() {
  const res = await (await fetch('/v1/sentinel/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({include_provenance:true})})).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await loadSentinelStatus(); await refreshReceipts();
}
async function loadSentinelBundle() {
  const res = await (await fetch('/v1/sentinel/bundle?include_provenance=true')).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
}
function renderSessionView(sess) {
  if (!sess || !sess.session_id) return;
  document.getElementById('sess-id-input').value = sess.session_id;
  const kpis = document.getElementById('sess-status-kpis');
  kpis.replaceChildren();
  addKpiPill(kpis, `Session: ${sess.session_id}`, 'accent');
  addKpiPill(kpis, sess.revoked ? 'REVOKED' : 'ACTIVE', sess.revoked ? 'bad' : 'ok');
  addKpiPill(kpis, `Authority: ${sess.last_authority_status || 'VERIFIED'}`, sess.last_authority_status === 'DENIED' ? 'bad' : 'ok');
  addKpiPill(kpis, `Turns: ${sess.turn_count || 0}`, '');
  addKpiPill(kpis, `traceparent: ${String(sess.traceparent || '').slice(0, 20)}…`, '');
  addKpiPill(kpis, `Merkle: ${String(sess.merkle_root || '').slice(0, 12)}…`, 'ok');

  const planesEl = document.getElementById('sess-planes-grid');
  planesEl.replaceChildren();
  for (const [pname, p] of Object.entries(sess.planes || {})) {
    const lbl = `${pname}: ${p.access_mode} (${p.item_count} items${p.rows_redacted ? ', REDACTED' : ''})`;
    addKpiPill(planesEl, lbl, p.rows_redacted ? 'bad' : 'accent');
  }
  const b = sess.attention_budget || {};
  document.getElementById('sess-budget-bar').textContent =
    `Attention Budget: ${b.used_in_session || 0}/${b.max_proposals_per_session || 5} used · remaining=${b.remaining ?? 0} · deduped=${b.deduplicated_suppressions || 0} · paused=${Boolean(b.proactive_paused)}`;

  const propList = document.getElementById('sess-proposals-list');
  propList.replaceChildren();
  for (const p of (sess.proposals || [])) {
    const row = document.createElement('div');
    row.className = 'receipt-item';
    const hdr = document.createElement('div');
    hdr.textContent = `${p.proposal_id} [${p.status}] ${p.concept_id}: ${p.what_changed}`;
    row.appendChild(hdr);
    const btnRow = document.createElement('div');
    btnRow.className = 'btn-row';
    btnRow.style.marginTop = '6px';
    btnRow.style.marginBottom = '0';
    for (const act of ['correct', 'dismiss', 'defer', 'stop']) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = act === 'stop' ? 'b-red' : (act === 'correct' ? 'b-ok' : 'b-blue');
      btn.textContent = act;
      btn.onclick = () => controlSessionProposal(p.proposal_id, act);
      btnRow.appendChild(btn);
    }
    row.appendChild(btnRow);
    propList.appendChild(row);
  }
}
async function createDemoSession() {
  const sess = await (await fetch('/v1/sessions', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({user_id:'alice', role:'finance_analyst', org_id:'org-us', attention_budget_max:5})})).json();
  renderSessionView(sess);
  document.getElementById('sentinel-out').textContent = JSON.stringify(sess, null, 2);
  await refreshReceipts();
}
async function refreshActiveSession() {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const sess = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}`)).json();
  renderSessionView(sess);
  document.getElementById('sentinel-out').textContent = JSON.stringify(sess, null, 2);
}
async function runSessionTurn() {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const question = document.getElementById('sess-turn-question').value;
  const res = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}/turns`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({question})})).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await refreshActiveSession(); await refreshReceipts();
}
async function revokeActiveSession() {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const res = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}/revoke`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({reason:'revoked_from_studio'})})).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await refreshActiveSession(); await refreshReceipts();
}
async function surfaceSessionProposal() {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const res = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}/proposals`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({concept_id:'concept.net_revenue', origin:'ENABLED_SIGNAL', signal_key:'rev_variance', what_changed:'Q3 Net Revenue variance threshold exceeded (+4.2%)', source_ref:'studio-signal', facts:['Q3 net revenue = $4.2M'], inferences:['Verify enterprise credit memos before period close'], next_safe_step:'Review attested Net Revenue breakdown'})})).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await refreshActiveSession(); await refreshReceipts();
}
async function controlSessionProposal(proposalId, action) {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const note = document.getElementById('sess-correction-note').value;
  const res = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}/proposals/${encodeURIComponent(proposalId)}/control`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action, note, defer_turns:1, scope:'signal'})})).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await refreshActiveSession(); await refreshReceipts();
}
async function loadSessionReceipts() {
  const sid = document.getElementById('sess-id-input').value.trim();
  if (!sid) return;
  const res = await (await fetch(`/v1/sessions/${encodeURIComponent(sid)}/receipts`)).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
}
async function runFederatedKnowledgeQuery() {
  const q = document.getElementById('fed-query-input').value;
  const role = document.getElementById('fed-role-select').value;
  const res = await (await fetch(`/v1/knowledge/federated-query?q=${encodeURIComponent(q)}&role=${encodeURIComponent(role)}`)).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function refreshObservatorySummary() {
  const res = await (await fetch('/v1/workspace/observatory')).json();
  document.getElementById('sentinel-out').textContent = JSON.stringify(res, null, 2);
}
async function loadSentinelPanel() {
  await loadSentinelStatus();
  const listRes = await (await fetch('/v1/sessions')).json();
  if (listRes.sessions && listRes.sessions.length > 0 && !document.getElementById('sess-id-input').value.trim()) {
    renderSessionView(listRes.sessions[0]);
  }
}
let latestClaimPacket = null;
let latestDelegationChain = null;
async function issueDemoClaim() {
  const res = await (await fetch('/v1/exchange/issue', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      concept_id:'concept.net_revenue',
      audience_org_id:'org-eu',
      user_id:'alice',
      role:'finance_analyst',
      org_id:'org-us',
      assertions:[{metric:'net_revenue', op:'>=', threshold:4000000, unit:'USD'}],
      disclosure_mode:'aggregate_and_threshold'
    })
  })).json();
  latestClaimPacket = res.packet || null;
  const kpis = document.getElementById('exchange-kpis');
  kpis.replaceChildren();
  if (latestClaimPacket) {
    addKpiPill(kpis, `Claim: ${latestClaimPacket.claim_id}`, 'accent');
    addKpiPill(kpis, `Epistemic: ${latestClaimPacket.epistemic_class}`, 'ok');
    addKpiPill(kpis, `Zero PII/Rows: ${latestClaimPacket.zero_pii && latestClaimPacket.zero_raw_tenant_rows}`, 'ok');
  }
  document.getElementById('exchange-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function verifyDemoClaim() {
  if (!latestClaimPacket) await issueDemoClaim();
  const res = await (await fetch('/v1/exchange/verify', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({packet: latestClaimPacket, expected_audience_org_id:'org-eu', require_measured:true})
  })).json();
  const kpis = document.getElementById('exchange-kpis');
  addKpiPill(kpis, `Verify: ${res.status || res.verified}`, res.verified ? 'ok' : 'bad');
  document.getElementById('exchange-out').textContent = JSON.stringify(res, null, 2);
}
async function countersignDemoClaim() {
  if (!latestClaimPacket) await issueDemoClaim();
  const resp = await fetch('/v1/exchange/countersign', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({packet: latestClaimPacket, receiver_org_id:'org-eu', require_measured:true})
  });
  const res = await resp.json();
  if (res.packet) latestClaimPacket = res.packet;
  const kpis = document.getElementById('exchange-kpis');
  addKpiPill(kpis, resp.ok ? 'Bilateral: SIGNED' : 'Bilateral: BLOCKED', resp.ok ? 'ok' : 'bad');
  document.getElementById('exchange-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function revokeDemoClaim() {
  if (!latestClaimPacket) await issueDemoClaim();
  const res = await (await fetch('/v1/exchange/revoke', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({claim_id: latestClaimPacket.claim_id, reason:'revoked_in_studio'})
  })).json();
  const kpis = document.getElementById('exchange-kpis');
  addKpiPill(kpis, `CRL: ${res.crl_count || 0} revoked`, 'bad');
  document.getElementById('exchange-out').textContent = JSON.stringify(res, null, 2);
}
async function issueDemoDelegation() {
  const res = await (await fetch('/v1/delegation/issue', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      issuer_id:'orchestrator-us',
      subject_id:'planner-agent',
      role:'finance_analyst',
      org_id:'org-us',
      allowed_concepts:['concept.net_revenue', 'concept.gross_margin'],
      execution_boundary:'read_and_propose_escalation',
      max_calls:10,
      max_depth:3
    })
  })).json();
  latestDelegationChain = res.chain || null;
  const kpis = document.getElementById('delegation-kpis');
  kpis.replaceChildren();
  if (res.token) {
    addKpiPill(kpis, `Root: ${res.token.token_id}`, 'accent');
    addKpiPill(kpis, `Boundary: ${res.token.execution_boundary}`, 'ok');
  }
  document.getElementById('delegation-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function attenuateDemoDelegation() {
  if (!latestDelegationChain) await issueDemoDelegation();
  const res = await (await fetch('/v1/delegation/attenuate', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      parent_chain: latestDelegationChain,
      subject_id:'subagent-reader',
      allowed_concepts:['concept.net_revenue'],
      execution_boundary:'read_only',
      max_calls:3
    })
  })).json();
  if (res.chain) latestDelegationChain = res.chain;
  const kpis = document.getElementById('delegation-kpis');
  if (res.token) {
    addKpiPill(kpis, `Child depth=${res.token.depth}`, 'ok');
    addKpiPill(kpis, `Boundary: ${res.token.execution_boundary}`, 'ok');
  }
  document.getElementById('delegation-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function attemptEscalationDemo() {
  if (!latestDelegationChain) await issueDemoDelegation();
  const resp = await fetch('/v1/delegation/attenuate', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      parent_chain: latestDelegationChain,
      subject_id:'rogue-subagent',
      execution_boundary:'hitl_signed_action'
    })
  });
  const res = await resp.json();
  const kpis = document.getElementById('delegation-kpis');
  addKpiPill(kpis, `Escalation: HTTP ${resp.status}`, resp.status === 403 ? 'bad' : 'ok');
  document.getElementById('delegation-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
async function revokeDemoDelegation() {
  if (!latestDelegationChain) await issueDemoDelegation();
  const rootId = latestDelegationChain[0].token_id;
  const res = await (await fetch('/v1/delegation/revoke', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token_id: rootId, reason:'revoked_in_studio'})
  })).json();
  const kpis = document.getElementById('delegation-kpis');
  addKpiPill(kpis, `Revoked: ${rootId}`, 'bad');
  document.getElementById('delegation-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
let latestComplianceBundle = null;
function renderComplianceTable(matrix) {
  const kpis = document.getElementById('compliance-kpis');
  const tbody = document.getElementById('compliance-tbody');
  kpis.replaceChildren();
  addKpiPill(kpis, `Overall: ${matrix.overall_status || 'UNKNOWN'}`, matrix.overall_status === 'COMPLIANT' ? 'ok' : 'bad');
  addKpiPill(kpis, `Coverage: ${matrix.overall_coverage_pct ?? 0}%`, 'accent');
  addKpiPill(kpis, `Passed: ${matrix.total_passed || 0}/${matrix.total_controls || 0}`, 'ok');
  addKpiPill(kpis, `Gaps: ${matrix.total_gaps || 0}`, (matrix.total_gaps || 0) > 0 ? 'bad' : 'ok');
  addKpiPill(kpis, `Merkle: ${String(matrix.merkle_root || '').slice(0, 12)}…`, matrix.ledger_verified ? 'ok' : 'bad');
  tbody.replaceChildren();
  const fws = Object.values(matrix.frameworks || {});
  if (fws.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.textContent = 'No frameworks evaluated.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const fw of fws) {
    const tr = document.createElement('tr');
    appendCell(tr, fw.framework || '', 'obs-code');
    const stTd = document.createElement('td');
    const stBadge = document.createElement('span');
    stBadge.className = 'badge ' + (fw.status === 'COMPLIANT' ? 'badge-ok' : (fw.status === 'NOT_APPLICABLE' ? 'badge-meta' : 'badge-bad'));
    stBadge.textContent = fw.status || '';
    stTd.appendChild(stBadge);
    tr.appendChild(stTd);
    appendCell(tr, String(fw.pass_count ?? 0), 'obs-code');
    appendCell(tr, String(fw.gap_count ?? 0), 'obs-code');
    appendCell(tr, String(fw.not_applicable_count ?? 0), 'obs-code');
    appendCell(tr, `${fw.coverage_pct ?? 0}%`, 'obs-code');
    tbody.appendChild(tr);
  }
}
async function loadComplianceMatrix() {
  const res = await (await fetch('/v1/compliance/matrix')).json();
  renderComplianceTable(res);
  document.getElementById('compliance-out').textContent = JSON.stringify(res, null, 2);
}
async function certifyComplianceBundle() {
  const res = await (await fetch('/v1/compliance/certify', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({include_html_dossier:true})
  })).json();
  latestComplianceBundle = res;
  if (res.matrix) renderComplianceTable(res.matrix);
  const kpis = document.getElementById('compliance-kpis');
  addKpiPill(kpis, `Bundle: ${res.bundle_id || ''}`, 'accent');
  const preview = Object.assign({}, res, {auditor_dossier_html: res.auditor_dossier_html ? `[HTML Dossier: ${res.auditor_dossier_html.length} bytes, sha256=${String(res.dossier_sha256 || '').slice(0,12)}…]` : ''});
  document.getElementById('compliance-out').textContent = JSON.stringify(preview, null, 2);
  await refreshReceipts();
}
async function verifyLatestComplianceBundle() {
  if (!latestComplianceBundle) await certifyComplianceBundle();
  const res = await (await fetch('/v1/compliance/verify-bundle', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({bundle: latestComplianceBundle, require_provenance:true})
  })).json();
  const kpis = document.getElementById('compliance-kpis');
  addKpiPill(kpis, `Offline Verify: ${res.status || res.verified}`, res.verified ? 'ok' : 'bad');
  document.getElementById('compliance-out').textContent = JSON.stringify(res, null, 2);
}
async function runReplaySimulation() {
  const conceptId = document.getElementById('replay-concept-select').value;
  const rbacRaw = document.getElementById('replay-rbac-input').value.trim();
  const stalenessRaw = document.getElementById('replay-staleness-input').value.trim();
  const autoReattest = document.getElementById('replay-reattest-toggle').checked;
  const body = {auto_reattest_candidate: autoReattest, allow_synthetic_baseline: true};
  if (rbacRaw) {
    body.rbac_overrides = {[conceptId]: rbacRaw.split(',').map(s => s.trim()).filter(Boolean)};
  }
  if (stalenessRaw !== '') {
    body.staleness_overrides = {[conceptId]: parseInt(stalenessRaw, 10)};
  }
  const res = await (await fetch('/v1/replay/simulate', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)
  })).json();
  const kpis = document.getElementById('replay-kpis');
  kpis.replaceChildren();
  const verdict = res.governance_safety_verdict || 'NEUTRAL';
  addKpiPill(kpis, `Verdict: ${verdict}`, verdict === 'BREAKING_REGRESSION' ? 'bad' : 'ok');
  addKpiPill(kpis, `NON-MUTATING SANDBOX`, 'ok');
  addKpiPill(kpis, `Replayed: ${res.total_replayed || 0}`, 'accent');
  addKpiPill(kpis, `Flips: ${res.flipped_count || 0}`, (res.flipped_count || 0) > 0 ? 'accent' : '');
  addKpiPill(kpis, `Delta: ${res.total_numeric_delta ?? 0}`, '');
  const tbody = document.getElementById('replay-tbody');
  tbody.replaceChildren();
  const events = res.events || [];
  if (events.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.textContent = 'No events replayed.';
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (const ev of events) {
      const tr = document.createElement('tr');
      appendCell(tr, ev.trace_id || '', 'obs-code');
      appendCell(tr, ev.concept_id || '', 'obs-code');
      appendCell(tr, `${ev.principal_user || ''} (${ev.principal_role || ''})`, 'obs-code');
      const stTd = document.createElement('td');
      const stBadge = document.createElement('span');
      stBadge.className = 'badge ' + (ev.decision_flipped ? 'badge-bad' : 'badge-ok');
      stBadge.textContent = `${ev.baseline_status} -> ${ev.candidate_status}`;
      stTd.appendChild(stBadge);
      tr.appendChild(stTd);
      appendCell(tr, ev.metric_delta === null || ev.metric_delta === undefined ? '-' : String(ev.metric_delta), 'obs-code');
      tbody.appendChild(tr);
    }
  }
  document.getElementById('replay-out').textContent = JSON.stringify(res, null, 2);
  await refreshReceipts();
}
let latestFedCheckpoint = null;
async function loadFederationStatus() {
  const [keysRes, peersRes] = await Promise.all([
    fetch('/.well-known/trustplane-keys.json').then(r => r.json()),
    fetch('/v1/federation/peers').then(r => r.json())
  ]);
  const kpis = document.getElementById('fed-kpis');
  kpis.replaceChildren();
  addKpiPill(kpis, `Node: ${peersRes.node_id || ''}`, 'accent');
  addKpiPill(kpis, `Peers: ${peersRes.count || 0}`, 'ok');
  addKpiPill(kpis, `Height: ${peersRes.ledger_height || 0}`, '');
  addKpiPill(kpis, `Equivocations: ${peersRes.equivocations_count || 0}`, (peersRes.equivocations_count || 0) > 0 ? 'bad' : 'ok');
  document.getElementById('fed-out').textContent = JSON.stringify({well_known_keys: keysRes, federation: peersRes}, null, 2);
}
async function createFederationCheckpoint() {
  const res = await (await fetch('/v1/federation/witness', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({})})).json();
  latestFedCheckpoint = res;
  const kpis = document.getElementById('fed-kpis');
  addKpiPill(kpis, `Checkpoint: ${res.checkpoint_id || ''} (seq=${res.sequence ?? 0})`, 'accent');
  document.getElementById('fed-out').textContent = JSON.stringify(res, null, 2);
}
async function verifyLatestCheckpoint() {
  if (!latestFedCheckpoint) await createFederationCheckpoint();
  const res = await (await fetch('/v1/federation/verify-witness', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({checkpoint: latestFedCheckpoint})})).json();
  const kpis = document.getElementById('fed-kpis');
  addKpiPill(kpis, `Witness Verify: ${res.status || res.valid}`, res.valid ? 'ok' : 'bad');
  document.getElementById('fed-out').textContent = JSON.stringify(res, null, 2);
}
async function publishDemoCrlGossip() {
  const res = await (await fetch('/v1/federation/gossip-crl', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({action:'publish', revocations:[{kind:'delegation_token', target_id:'TOK-demo-revoked', reason:'studio_crl_gossip_demo'}]})
  })).json();
  const kpis = document.getElementById('fed-kpis');
  addKpiPill(kpis, `Gossip: ${res.gossip_id || ''} (lamport=${res.lamport_seq ?? 0})`, 'ok');
  document.getElementById('fed-out').textContent = JSON.stringify(res, null, 2);
}
async function runStreamPreset(kind) {
  let body;
  if (kind === 'pii') {
    body = {stream_type:'token', execution_boundary:'read_only', stream:true, chunks:['Employee SSN is 123-45-', '6789 and email alice@example.com.']};
  } else if (kind === 'boundary') {
    body = {stream_type:'tool_call', execution_boundary:'read_only', stream:true, chunks:[{kind:'tool_call', content:{tool_name:'read_metrics', arguments:{concept:'net_revenue'}}}, {kind:'tool_call', content:{tool_name:'execute_sql', arguments:{sql:'DROP TABLE fact_ledger'}}}]};
  } else {
    body = {stream_type:'token', execution_boundary:'read_only', max_attention_units:2, stream:true, chunks:[{content:'Proposal 1', is_proactive_proposal:true, attention_cost:1}, {content:'Proposal 2', is_proactive_proposal:true, attention_cost:1}, {content:'Proposal 3', is_proactive_proposal:true, attention_cost:1}]};
  }
  const resp = await fetch('/v1/stream/govern', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const rawSse = await resp.text();
  const events = rawSse.trim().split('\n\n').filter(Boolean).map(block => {
    const lines = block.split('\n');
    const ev = (lines.find(l => l.startsWith('event:')) || '').replace('event:', '').trim();
    const dt = (lines.find(l => l.startsWith('data:')) || '').replace('data:', '').trim();
    return {event: ev, data: dt ? JSON.parse(dt) : {}};
  });
  const receiptEv = events.find(e => e.event === 'receipt_checkpoint');
  const receipt = receiptEv ? receiptEv.data : {};
  const kpis = document.getElementById('stream-kpis');
  kpis.replaceChildren();
  addKpiPill(kpis, `Status: ${receipt.status || 'UNKNOWN'}`, receipt.status === 'COMPLETED' ? 'ok' : 'bad');
  addKpiPill(kpis, `Chunks: ${receipt.accepted_chunks ?? 0}/${receipt.chunk_count ?? 0}`, 'accent');
  addKpiPill(kpis, `PII Redactions: ${receipt.total_pii_redactions ?? 0}`, (receipt.total_pii_redactions || 0) > 0 ? 'accent' : '');
  addKpiPill(kpis, `Merkle: ${String(receipt.chunk_merkle_root || '').slice(0, 12)}…`, 'ok');
  document.getElementById('stream-out').textContent = JSON.stringify(events, null, 2);
  await refreshReceipts();
}
refreshHealth(); refreshReceipts();
</script></body></html>"""

    app.state.engine = engine
    app.state.federated = federated
    app.state.actions = actions
    app.state.healing = healing
    app.state.proposals = proposals
    app.state.sentinel = sentinel
    app.state.sessions = sessions
    app.state.federated_knowledge = federated_knowledge
    app.state.workspace_root = default_workspace_root
    app.state.claim_issuer = claim_issuer
    app.state.claim_verifier = claim_verifier
    app.state.claim_crl = claim_crl
    app.state.delegation_manager = delegation_manager
    app.state.compliance_engine = compliance_engine
    app.state.replay_simulator = replay_simulator
    app.state.federation = federation
    return app


app = create_app()
