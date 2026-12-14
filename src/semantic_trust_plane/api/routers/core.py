from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException

from ...eval_gate import run_locked_eval_gate
from ...federated_knowledge import FederatedKnowledgeEngine, FederatedKnowledgeRequest
from ...graph import build_lineage_graph
from ...ledger import verify_audit_bundle
from ...models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from ...nl_router import resolve_nl_question
from ...observatory import collect_workspace_observatory
from ...ossie_compiler import compile_ossie_sql, verify_attestation
from ...preflight import run_production_preflight
from ...warehouse import init_warehouse  # noqa: F401 - preserved for module re-exports
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import (
    AskPayload,
    CompilePayload,
    FederatedQueryPayload,
    QueryPayload,
    TokenIssuePayload,
)

router = APIRouter(tags=["core"])


@router.get("/v1/concepts")
def list_concepts(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    return [asdict(c) for c in container.engine.load_catalog().values()]


@router.get("/v1/verify")
def verify(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    checks = container.engine.verify_all_attestations()
    return {
        "all_verified": all(c.verified for c in checks),
        "checks": [asdict(c) for c in checks],
    }


@router.get("/v1/workspace/observatory")
def workspace_observatory(
    workspace_root: str | None = None,
    include_provenance: bool = False,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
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
        target_root = container.workspace_root
    try:
        return collect_workspace_observatory(
            target_root,
            include_provenance=include_provenance,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/v1/graph")
def lineage_graph(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    return build_lineage_graph(container.root)


@router.post("/v1/compile")
def compile_sql_preview(
    payload: CompilePayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.user_id,
            role=payload.role,
            org_id=payload.org_id,
            allow_cross_org=payload.allow_cross_org,
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    catalog = container.engine.load_catalog()
    if payload.concept_id not in catalog:
        return {"status": "ABSTAINED", "reason": f"Unknown concept '{payload.concept_id}'"}
    concept = catalog[payload.concept_id]
    att, model = verify_attestation(concept, container.root)
    if not att.verified or model is None:
        return {"status": "DRIFT_BLOCKED", "reason": att.reason}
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


@router.post("/v1/auth/token")
def issue_token(
    payload: TokenIssuePayload,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    try:
        principal, _ = container.auth.authenticate(x_api_key=payload.api_key)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    ident = container.auth._keys.get(payload.api_key.strip())
    rpm = ident.rate_limit_rpm if ident is not None else 120
    token = container.auth.issue_jwt(principal, ttl_seconds=payload.ttl_seconds, rate_limit_rpm=rpm)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user_id": principal.user_id,
        "role": principal.role,
        "org_id": principal.org_id,
    }


@router.post("/v1/query")
def run_query(
    payload: QueryPayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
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
    return asdict(container.engine.execute(req))


@router.post("/v1/ask")
def ask_question(
    payload: AskPayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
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
        container.engine.load_catalog(),
        traceparent=traceparent,
    )
    decision = container.engine.execute(res.request)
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


@router.get("/v1/receipts")
def get_receipts(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        ok, msg = container.engine.ledger.verify_chain()
        entries = container.engine.ledger.entries
        return {
            "chain_verified": ok,
            "verification_message": msg,
            "merkle_root": container.engine.ledger.compute_merkle_root(),
            "count": len(entries),
            "entries": entries,
        }
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/receipts/bundle")
def get_receipt_bundle(
    include_provenance: bool = False,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        if include_provenance:
            return container.engine.export_signed_audit_bundle(
                signer=container.active_bundle_signer(),
                cosign_attestor=container.cosign_attestor,
                tee_attestor=container.tee_attestor,
            )
        return container.engine.ledger.export_audit_bundle()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/provenance/verify")
def verify_provenance(
    payload: dict[str, Any] = Body(...),
    require_provenance: bool = False,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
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


@router.get("/v1/warehouses/status")
def warehouses_status(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    report = container.federated.registry.status_report()
    return {"count": len(report), "warehouses": report}


@router.post("/v1/federated/query")
def run_federated_query(
    payload: FederatedQueryPayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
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
    return asdict(container.federated.execute(req))


@router.get("/v1/knowledge/federated-query")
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
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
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
    fk_engine = container.federated_knowledge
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
        if target_ws.resolve() != container.federated_knowledge.workspace_root:
            temp_fk = FederatedKnowledgeEngine(
                container.root,
                engine=container.engine,
                ledger=container.engine.ledger,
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


@router.get("/v1/eval")
def run_eval(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    return asdict(run_locked_eval_gate(container.root))


@router.get("/v1/preflight")
def preflight(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    return asdict(run_production_preflight(container.root))
