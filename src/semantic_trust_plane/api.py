from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .models import Principal, QueryRequest
from .nl_router import resolve_nl_question
from .ossie_compiler import compile_ossie_sql, verify_attestation
from .overrides import OverrideGovernanceQueue
from .peer_chain import record_anchor, verify_anchors
from .warehouse import init_warehouse

STATIC_DIR = Path(__file__).resolve().parent / "static"


class CompilePayload(BaseModel):
    concept_id: str = Field(..., examples=["concept.net_revenue"])
    dialect: str = Field(default="bigquery", pattern="^(sqlite|duckdb|postgres|snowflake|bigquery)$")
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


class PeerAuditExport(BaseModel):
    """A TrustPlane Firewall audit export, e.g. the body of its GET /v1/audit/export."""

    events: list[dict[str, Any]]


class ReviewPayload(BaseModel):
    reviewer_id: str
    reviewer_role: str
    approve: bool
    meaning: str


def create_app(repo_root: Path | None = None) -> FastAPI:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(repo_root=root, warehouse_conn=conn)
    proposals = OverrideGovernanceQueue(engine.ledger)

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

    @app.post("/v1/query")
    def run_query(
        payload: QueryPayload,
        traceparent: str = Header(default=""),
    ) -> dict[str, Any]:
        req = QueryRequest(
            principal=Principal(
                user_id=payload.user_id,
                role=payload.role,
                org_id=payload.org_id,
                allow_cross_org=payload.allow_cross_org,
            ),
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
    ) -> dict[str, Any]:
        principal = Principal(
            user_id=payload.user_id,
            role=payload.role,
            org_id=payload.org_id,
            allow_cross_org=payload.allow_cross_org,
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
    def get_receipt_bundle() -> dict[str, Any]:
        return engine.ledger.export_audit_bundle()

    @app.get("/v1/eval")
    def run_eval() -> dict[str, Any]:
        return asdict(run_locked_eval_gate(root))

    @app.get("/v1/proposals")
    def list_proposals() -> list[dict[str, Any]]:
        return proposals.list_all()

    @app.get("/v1/proposals/export-dpo")
    def export_dpo() -> dict[str, Any]:
        pairs = proposals.export_dpo_pairs()
        return {"count": len(pairs), "pairs": pairs}

    @app.post("/v1/proposals")
    def create_proposal(payload: ProposalPayload) -> dict[str, Any]:
        try:
            prop = proposals.submit(
                kind=payload.kind,  # type: ignore[arg-type]
                concept_id=payload.concept_id,
                receipt_hash=payload.receipt_hash,
                proposed_by=payload.proposed_by,
                summary=payload.summary,
                rationale=payload.rationale,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return asdict(prop)

    @app.post("/v1/proposals/{proposal_id}/review")
    def review_proposal(proposal_id: str, payload: ReviewPayload) -> dict[str, Any]:
        try:
            prop = proposals.review(
                proposal_id=proposal_id,
                reviewer_id=payload.reviewer_id,
                reviewer_role=payload.reviewer_role,
                approve=payload.approve,
                meaning=payload.meaning,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc.args[0])) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return asdict(prop)

    @app.post("/v1/anchors")
    def create_anchor(export: PeerAuditExport) -> dict[str, Any]:
        try:
            anchor = record_anchor(engine.ledger, export.events)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"anchored": anchor}

    @app.post("/v1/anchors/verify")
    def verify_anchor_links(export: PeerAuditExport) -> dict[str, Any]:
        return asdict(verify_anchors(engine.ledger, export.events))

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app


app = create_app()
