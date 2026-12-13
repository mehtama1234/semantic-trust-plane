from __future__ import annotations

from dataclasses import asdict
import os
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .action_contracts import ActionContractManager
from .auth import SemanticAuthenticator
from .crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .federated import FederatedTrustEngine
from .graph import build_lineage_graph
from .ledger import ReceiptLedger, verify_audit_bundle
from .models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from .nl_router import resolve_nl_question
from .ossie_compiler import compile_ossie_sql, load_ossie_model, verify_attestation
from .overrides import OverrideGovernanceQueue
from .preflight import run_production_preflight
from .self_healing import SelfHealingOrchestrator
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


def create_app(
    repo_root: Path | None = None,
    *,
    receipt_db_path: Path | None = None,
    otel_span_file: Path | None = None,
    auth_enforced: bool | None = None,
    authenticator: SemanticAuthenticator | None = None,
    backends: Any | None = None,
    action_connector: Any | None = None,
    action_db_path: Path | None = None,
    meridian_evaluator: Any | None = None,
    dataforge_bridge: Any | None = None,
    vericite_sync: Any | None = None,
    signing_secret: str = "dev-local-hmac-key",
) -> FastAPI:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    conn = init_warehouse(":memory:")
    db_env = os.getenv("SEMANTIC_RECEIPT_DB")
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
        version="0.1.0",
        description="OKF + Apache Ossie + SHA-256 Attestation + RLS + Tamper-Evident Receipts",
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

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Semantic Trust Plane — Live Governance Studio</title>
<style>
  :root { --bg:#0a0e14; --panel:#111822; --panel2:#172130; --border:#243247; --text:#e6edf5; --muted:#8ea0b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --danger:#ef4444; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; padding:14px 24px; background:var(--panel); border-bottom:1px solid var(--border); }
  .brand { font-weight:700; letter-spacing:.04em; text-transform:uppercase; font-size:13px; display:flex; align-items:center; gap:10px; }
  .dot { width:10px; height:10px; border-radius:50%; background:var(--ok); box-shadow:0 0 8px var(--ok); }
  .pill { font-family:var(--mono); font-size:11px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); background:var(--panel2); color:var(--ok); }
  main { max-width:1200px; margin:0 auto; padding:20px 24px 48px; }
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
</style></head><body>
<header>
  <div class="brand"><span class="dot"></span>Semantic Trust Plane · Governance Studio</div>
  <div id="health-pill" class="pill">Loading attestations...</div>
</header>
<main>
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
</main>
<script>
const CASES = {
  net_rev: {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', group_by:['customer_segment'], filters:{fiscal_quarter:'Q3-2026'}},
  rls_attack: {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', filters:{org_id:'org-eu'}},
  pii_attack: {concept_id:'concept.hr_people_ops_exceptions', user_id:'priya', role:'hr_partner', org_id:'org-us', requested_fields:['employee_ssn']},
  epistemic_attack: {concept_id:'concept.silicon_simulated_efficiency', user_id:'leo', role:'hardware_engineer', org_id:'org-us', requested_epistemic_label:'measured'}
};
async function refreshHealth() {
  const h = await (await fetch('/health')).json();
  document.getElementById('health-pill').textContent = `${h.attestations_verified}/${h.concepts_loaded} OKF↔Ossie SHA-256 Verified · Ledger ${h.ledger_verified ? 'INTACT' : 'BROKEN'}`;
}
async function refreshReceipts() {
  const r = await (await fetch('/v1/receipts')).json();
  document.getElementById('chain-badge').textContent = r.chain_verified ? `[${r.count} VERIFIED]` : '[TAMPERED]';
  document.getElementById('receipts').innerHTML = r.entries.slice().reverse().map(e => {
    const st = e.payload.status || e.payload.event || 'EVENT';
    const cls = (st === 'DENIED' || st === 'DRIFT_BLOCKED') ? 'receipt-item bad' : 'receipt-item';
    return `<div class="${cls}"><strong>#${e.index} ${st}</strong> · ${e.payload.concept_id || e.payload.proposal_id || ''}<br/>hash: ${e.entry_hash.slice(0,24)}…<br/>prev: ${e.prev_hash.slice(0,24)}…</div>`;
  }).join('') || 'No receipts yet.';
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
refreshHealth(); refreshReceipts();
</script></body></html>"""

    app.state.engine = engine
    app.state.federated = federated
    app.state.actions = actions
    app.state.healing = healing
    app.state.proposals = proposals
    return app


app = create_app()
