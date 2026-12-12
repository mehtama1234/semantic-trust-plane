from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .models import Principal, QueryRequest
from .overrides import OverrideGovernanceQueue
from .warehouse import init_warehouse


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

    @app.get("/v1/receipts")
    def get_receipts() -> dict[str, Any]:
        ok, msg = engine.ledger.verify_chain()
        return {
            "chain_verified": ok,
            "verification_message": msg,
            "count": len(engine.ledger.entries),
            "entries": engine.ledger.entries,
        }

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
<html lang="en"><head><meta charset="utf-8"><title>Semantic Trust Plane</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; max-width: 960px; margin: 2rem auto; padding: 0 1rem; }
  h1 { margin-bottom: 0.25rem; } .sub { color: #8b949e; margin-top: 0; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
  button { background: #238636; color: #fff; border: 0; padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer; font-weight: 600; }
  pre { background: #010409; padding: 0.75rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
</style></head><body>
<h1>Semantic Trust Plane</h1>
<p class="sub">OKF ("Why") + Apache Ossie ("How") + SHA-256 Attestation + Per-Request RLS + Locked-Exam CI</p>
<div class="card">
  <button onclick="runQuery()">Run Verified Q3 Net Revenue Query</button>
  <button onclick="runEval()" style="background:#1f6feb;margin-left:0.5rem;">Run Locked Eval + 6/6 Red-Team Gate</button>
  <pre id="out">Click a button to inspect live cryptographic verification and receipts.</pre>
</div>
<script>
async function runQuery() {
  const r = await fetch('/v1/query', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', group_by:['customer_segment'], filters:{fiscal_quarter:'Q3-2026'}})});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}
async function runEval() {
  const r = await fetch('/v1/eval');
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}
</script></body></html>"""

    return app


app = create_app()
