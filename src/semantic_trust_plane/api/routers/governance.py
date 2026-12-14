from __future__ import annotations

import base64
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException

from ...ledger import ReceiptLedger
from ...models import Principal
from ...observatory import MESH_VERSION
from ...ossie_compiler import load_ossie_model
from ...peer_chain import record_anchor, verify_anchors
from ...proof_exchange import ClaimVerifier
from ...universal_adapters import export_adapter, import_adapter
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import (
    ActionDraftPayload,
    ActionExecutePayload,
    ActionRollbackPayload,
    ActionSignPayload,
    AdapterExportPayload,
    AdapterImportPayload,
    DelegationAttenuatePayload,
    DelegationIssuePayload,
    DelegationRevokePayload,
    DelegationVerifyPayload,
    ExchangeCountersignPayload,
    ExchangeIssuePayload,
    ExchangeRevokePayload,
    ExchangeVerifyPayload,
    HealProposePayload,
    ProposalPayload,
    ReviewPayload,
    SentinelScanPayload,
    SessionCreatePayload,
    SessionPlaneWritePayload,
    SessionProposalControlPayload,
    SessionProposalPayload,
    SessionRevokePayload,
    SessionTurnPayload,
)

router = APIRouter(tags=["governance"])


# ---------------------------------------------------------------------------
# Action Contracts & HITL Quorum
# ---------------------------------------------------------------------------


@router.post("/v1/actions/draft")
def draft_action_contract(
    payload: ActionDraftPayload,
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
    try:
        contract = container.actions.draft(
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


@router.get("/v1/actions")
def list_action_contracts(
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
    try:
        return container.actions.list_all()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/actions/{contract_id}")
def get_action_contract(
    contract_id: str,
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
        return container.actions.get(contract_id).to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/actions/{contract_id}/sign")
def sign_action_contract(
    contract_id: str,
    payload: ActionSignPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.signer_id,
            role=payload.signer_role,
            org_id=payload.org_id,
            allow_cross_org=payload.allow_cross_org,
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if auth_active and payload.signer_role != principal.role and principal.role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"ROLE_ESCALATION_FORBIDDEN: signer_role '{payload.signer_role}' does not match verified role '{principal.role}'.",
        )
    effective_signer_id = principal.user_id if auth_active else payload.signer_id
    effective_signer_role = principal.role if auth_active else payload.signer_role
    effective_org_id = principal.org_id if auth_active else payload.org_id
    effective_allow_cross = principal.allow_cross_org if auth_active else payload.allow_cross_org
    try:
        contract = container.actions.sign(
            contract_id,
            signer_id=effective_signer_id,
            signer_role=effective_signer_role,
            org_id=effective_org_id,
            approve=payload.approve,
            meaning=payload.meaning,
            allow_cross_org=effective_allow_cross,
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


@router.post("/v1/actions/{contract_id}/execute")
def execute_action_contract(
    contract_id: str,
    payload: ActionExecutePayload | None = Body(default=None),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.executed_by if payload is not None else "system",
            role="executive",
            org_id="org-us",
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    actor = principal.user_id if auth_active else (payload.executed_by if payload is not None else "system")
    try:
        contract = container.actions.execute(contract_id, executed_by=actor)
        return contract.to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        msg = str(exc)
        if "CROSS_TENANT_FORBIDDEN" in msg:
            raise HTTPException(status_code=403, detail=msg) from exc
        raise HTTPException(status_code=409, detail=msg) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v1/actions/{contract_id}/rollback")
def rollback_action_contract(
    contract_id: str,
    payload: ActionRollbackPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.actor_id,
            role=payload.actor_role,
            org_id="org-us",
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if auth_active and payload.actor_role != principal.role and principal.role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"ROLE_ESCALATION_FORBIDDEN: actor_role '{payload.actor_role}' does not match verified role '{principal.role}'.",
        )
    effective_actor_id = principal.user_id if auth_active else payload.actor_id
    effective_actor_role = principal.role if auth_active else payload.actor_role
    try:
        contract = container.actions.rollback(
            contract_id,
            rollback_token=payload.rollback_token,
            actor_id=effective_actor_id,
            actor_role=effective_actor_role,
            reason=payload.reason,
        )
        return contract.to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Self-Healing, Universal Adapters & HITL Override Queue
# ---------------------------------------------------------------------------


@router.post("/v1/heal/propose")
def heal_propose(
    payload: HealProposePayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        prop = container.healing.propose(
            overrides=payload.overrides,
            drift_diagnostics=payload.drift_diagnostics,
            target_concepts=payload.target_concepts,
            holdout_records=payload.holdout_records,
            allow_metric_formula_change=payload.allow_metric_formula_change,
        )
        return prop.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/heal/{proposal_id}/promote")
def heal_promote(
    proposal_id: str,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        prop = container.healing.promote(proposal_id)
        return prop.to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v1/adapters/import")
def adapters_import(
    payload: AdapterImportPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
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


@router.post("/v1/adapters/export")
def adapters_export(
    payload: AdapterExportPayload,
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
    fmt_val = payload.format or payload.fmt or ""
    if not fmt_val:
        raise HTTPException(status_code=400, detail="Adapter 'format' is required.")
    catalog = container.engine.load_catalog()
    concepts: list[Any] = []
    ossie_rel: str | None = payload.ossie_model

    if payload.concept_id:
        if payload.concept_id not in catalog:
            raise HTTPException(status_code=404, detail=f"Unknown concept_id: {payload.concept_id}")
        ossie_rel = catalog[payload.concept_id].ossie_model

    if not ossie_rel:
        raise HTTPException(status_code=400, detail="Provide 'concept_id' or 'ossie_model'.")

    ossie_path = (container.root / ossie_rel).resolve()
    try:
        ossie_path.relative_to(container.root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid ossie_model path.") from exc
    if not ossie_path.exists():
        raise HTTPException(status_code=404, detail=f"Ossie model not found: {ossie_rel}")

    try:
        model = load_ossie_model(ossie_path, container.root)
        rel_norm = ossie_path.relative_to(container.root).as_posix()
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


@router.get("/v1/proposals")
def list_proposals(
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
    try:
        return container.proposals.list_all()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/proposals/export-dpo")
def export_dpo(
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
        pairs = container.proposals.export_dpo_pairs()
        return {"count": len(pairs), "pairs": pairs}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/proposals")
def create_proposal(
    payload: ProposalPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    principal = resolve_principal(
        container,
        fallback=Principal(user_id=payload.proposed_by, role="finance_analyst", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_proposed_by = principal.user_id if auth_active else payload.proposed_by
    try:
        prop = container.proposals.submit(
            kind=payload.kind,  # type: ignore[arg-type]
            concept_id=payload.concept_id,
            receipt_hash=payload.receipt_hash,
            proposed_by=effective_proposed_by,
            summary=payload.summary,
            rationale=payload.rationale,
        )
        return asdict(prop)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/proposals/{proposal_id}/review")
def review_proposal(
    proposal_id: str,
    payload: ReviewPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    principal = resolve_principal(
        container,
        fallback=Principal(user_id=payload.reviewer_id, role=payload.reviewer_role, org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if auth_active and payload.reviewer_role != principal.role and principal.role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"ROLE_ESCALATION_FORBIDDEN: reviewer_role '{payload.reviewer_role}' does not match verified role '{principal.role}'.",
        )
    effective_reviewer_id = principal.user_id if auth_active else payload.reviewer_id
    effective_reviewer_role = principal.role if auth_active else payload.reviewer_role
    try:
        prop = container.proposals.review(
            proposal_id=proposal_id,
            reviewer_id=effective_reviewer_id,
            reviewer_role=effective_reviewer_role,
            approve=payload.approve,
            meaning=payload.meaning,
        )
        return asdict(prop)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Drift Sentinel
# ---------------------------------------------------------------------------


@router.get("/v1/sentinel/status")
def sentinel_status(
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
        st = container.sentinel.status()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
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
        "mesh_version": MESH_VERSION,
        "total_scans": st["total_scans"],
        "total_incidents": st["total_incidents"],
        "p1_blocks": st["p1_blocks"],
        "reattestation_bundles": st["reattestation_bundles"],
        "merkle_root": st["merkle_root"],
        "chain_verified": st["chain_verified"],
        "last_scan_utc": st["last_scan_utc"],
    }


@router.post("/v1/sentinel/scan")
def sentinel_scan(
    payload: SentinelScanPayload = Body(default_factory=SentinelScanPayload),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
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
        target_ws = container.workspace_root

    try:
        report = container.sentinel.scan(
            workspace_root=target_ws,
            repo_path=target_repo,
            baseline_ref=payload.baseline_ref,
            baseline_yamls=payload.baseline_yamls,
            include_provenance=payload.include_provenance,
        )
        return report.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/v1/sentinel/bundle")
def sentinel_bundle(
    include_provenance: bool = True,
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
        return container.sentinel.export_bundle(include_provenance=include_provenance)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/sentinel/incidents")
def sentinel_incidents(
    outcome: str | None = None,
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
        items = container.sentinel.list_incidents(outcome=outcome)
        return {"count": len(items), "incidents": items}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/sentinel/incidents/{incident_id}")
def sentinel_incident_detail(
    incident_id: str,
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
        return container.sentinel.get_incident(incident_id).to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Multi-Turn Governed Agent Sessions
# ---------------------------------------------------------------------------


@router.post("/v1/sessions")
def create_session_endpoint(
    payload: SessionCreatePayload,
    traceparent: str | None = Header(default=None),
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
            purpose=payload.purpose,
            allow_cross_org=payload.allow_cross_org,
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        sess = container.sessions.create_session(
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


@router.get("/v1/sessions")
def list_sessions_endpoint(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    caller = resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_p = caller if (container.enforced or x_api_key or authorization) else None
    try:
        items = container.sessions.list_sessions()
        if effective_p is not None:
            items = [
                container.sessions.get_session(item["session_id"], principal=effective_p)
                for item in items
            ]
        return {"count": len(items), "sessions": items}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/v1/sessions/{session_id}")
def get_session_endpoint(
    session_id: str,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    caller = resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_p = caller if (container.enforced or x_api_key or authorization) else None
    try:
        return container.sessions.get_session(session_id, principal=effective_p)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/sessions/{session_id}/turns")
def execute_session_turn_endpoint(
    session_id: str,
    payload: SessionTurnPayload,
    traceparent: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    caller = resolve_principal(
        container,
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
        return container.sessions.execute_turn(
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


@router.post("/v1/sessions/{session_id}/revoke")
def revoke_session_endpoint(
    session_id: str,
    payload: SessionRevokePayload = Body(default_factory=SessionRevokePayload),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="admin", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        return container.sessions.revoke(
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


@router.post("/v1/sessions/{session_id}/proposals")
def propose_session_proposal_endpoint(
    session_id: str,
    payload: SessionProposalPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        return container.sessions.propose_proactive(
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


@router.post("/v1/sessions/{session_id}/proposals/{proposal_id}/control")
def control_session_proposal_endpoint(
    session_id: str,
    proposal_id: str,
    payload: SessionProposalControlPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    auth_active = bool(container.enforced or x_api_key or authorization)
    caller = resolve_principal(
        container,
        fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_actor = payload.actor_id or (caller.user_id if auth_active else None)
    try:
        return container.sessions.control_proposal(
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


@router.post("/v1/sessions/{session_id}/planes/{plane_name}")
def write_session_plane_endpoint(
    session_id: str,
    plane_name: str,
    payload: SessionPlaneWritePayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        return container.sessions.write_plane(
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


@router.delete("/v1/sessions/{session_id}/planes/{plane_name}")
def clear_session_plane_endpoint(
    session_id: str,
    plane_name: str,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        return container.sessions.clear_plane(
            session_id,
            plane_name,  # type: ignore[arg-type]
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/v1/sessions/{session_id}/receipts")
def get_session_receipts_endpoint(
    session_id: str,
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
        return container.sessions.export_session_receipts(session_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# OKF-Exchange v1 & Multi-Agent Delegation
# ---------------------------------------------------------------------------


@router.post("/v1/exchange/issue")
def exchange_issue(
    payload: ExchangeIssuePayload,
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
    try:
        packet = container.claim_issuer.issue_claim(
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
            "issuer_merkle_root": container.engine.ledger.compute_merkle_root(),
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/exchange/verify")
def exchange_verify(
    payload: ExchangeVerifyPayload,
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
    pinned_pub = (
        payload.pinned_issuer_public_key_b64
        if payload.pinned_issuer_public_key_b64 is not None
        else base64.b64encode(container.claim_issuer.signer.public_key).decode("ascii")
    )
    try:
        res = container.claim_verifier.verify_claim(
            payload.packet,
            pinned_issuer_public_key_b64=pinned_pub,
            expected_okf_sha256=payload.expected_okf_sha256,
            expected_ossie_sha256=payload.expected_ossie_sha256,
            expected_audience_org_id=payload.expected_audience_org_id,
            require_measured=payload.require_measured,
            crl=container.claim_crl,
        )
        return {"verified": res.valid, **res.to_dict()}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/exchange/countersign")
def exchange_countersign(
    payload: ExchangeCountersignPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id=payload.receiver_org_id),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    pinned_pub = (
        payload.pinned_issuer_public_key_b64
        if payload.pinned_issuer_public_key_b64 is not None
        else base64.b64encode(container.claim_issuer.signer.public_key).decode("ascii")
    )
    verifier_for_org = container.receiver_verifiers.get(payload.receiver_org_id)
    if verifier_for_org is None:
        verifier_for_org = ClaimVerifier(
            receiver_org_id=payload.receiver_org_id,
            ledger=ReceiptLedger(),
            crl=container.claim_crl,
            telemetry=container.telemetry,
        )
        container.receiver_verifiers[payload.receiver_org_id] = verifier_for_org
    try:
        signed_pkt, countersig = verifier_for_org.countersign(
            payload.packet,
            pinned_issuer_public_key_b64=pinned_pub,
            expected_okf_sha256=payload.expected_okf_sha256,
            expected_ossie_sha256=payload.expected_ossie_sha256,
            require_measured=payload.require_measured,
            crl=container.claim_crl,
            acceptance_note=payload.acceptance_note,
        )
        recorded_pkt = container.claim_issuer.record_countersignature(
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
            "issuer_merkle_root": container.engine.ledger.compute_merkle_root(),
            "receiver_merkle_root": verifier_for_org.ledger.compute_merkle_root(),
        }
    except (PermissionError, ValueError, KeyError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/exchange/revoke")
def exchange_revoke(
    payload: ExchangeRevokePayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.revoked_by,
            role="executive",
            org_id=container.claim_issuer.issuer_org_id,
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_revoked_by = (
        principal.user_id if (container.enforced or x_api_key or authorization) else payload.revoked_by
    )
    claim_id = payload.claim_id.strip() if payload.claim_id else ""
    key_id = payload.key_id.strip() if payload.key_id else ""
    if not claim_id and not key_id:
        raise HTTPException(status_code=400, detail="Provide 'claim_id' or 'key_id' to revoke.")
    entry: dict[str, Any] = {}
    entries: list[dict[str, Any]] = []
    if claim_id:
        entry = container.claim_crl.revoke_claim(
            claim_id,
            reason=payload.reason,
            revoked_by=effective_revoked_by,
            issuer_org_id=container.claim_issuer.issuer_org_id,
        )
        entries.append(entry)
    if key_id:
        entry = container.claim_crl.revoke_key(
            key_id,
            reason=payload.reason,
            revoked_by=effective_revoked_by,
            issuer_org_id=container.claim_issuer.issuer_org_id,
        )
        entries.append(entry)
    if container.coordinator is not None:
        try:
            container.coordinator.invalidate_crl(
                tenant_id=principal.org_id or "default",
                reason=payload.reason,
                revocations=entries,
            )
        except Exception:
            pass
    return {
        "revoked": True,
        "entry": entry,
        "entries": entries,
        "crl_count": len(container.claim_crl.list_revocations()),
    }


@router.post("/v1/delegation/issue")
def delegation_issue(
    payload: DelegationIssuePayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.issuer_id,
            role=payload.role,
            org_id=payload.org_id,
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        tok, chain = container.delegation_manager.issue_root_token(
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


@router.post("/v1/delegation/attenuate")
def delegation_attenuate(
    payload: DelegationAttenuatePayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id=payload.subject_id, role=payload.role or "finance_analyst", org_id=payload.org_id or "org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        child, chain = container.delegation_manager.attenuate_token(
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


@router.post("/v1/delegation/verify")
def delegation_verify(
    payload: DelegationVerifyPayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id=payload.org_id or "org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        res = container.delegation_manager.verify_chain(
            payload.chain,
            concept_id=payload.concept_id,
            org_id=payload.org_id,
            required_boundary=payload.required_boundary,
            consume_call=payload.consume_call,
            traceparent=traceparent,
        )
        return res.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/delegation/revoke")
def delegation_revoke(
    payload: DelegationRevokePayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    principal = resolve_principal(
        container,
        fallback=Principal(
            user_id=payload.revoked_by,
            role="executive",
            org_id="org-us",
        ),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    effective_revoked_by = (
        principal.user_id if (container.enforced or x_api_key or authorization) else payload.revoked_by
    )
    try:
        return container.delegation_manager.revoke_token(
            payload.token_id,
            reason=payload.reason,
            revoked_by=effective_revoked_by,
            traceparent=traceparent,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/v1/anchors")
def create_anchor(
    payload: dict[str, Any] = Body(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    events = payload.get("events", [])
    if not isinstance(events, list):
        raise HTTPException(status_code=400, detail="events must be a list")
    try:
        anchor = record_anchor(container.engine.ledger, events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"anchored": anchor}


@router.post("/v1/anchors/verify")
def verify_anchor_links(
    payload: dict[str, Any] = Body(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    events = payload.get("events", [])
    if not isinstance(events, list):
        raise HTTPException(status_code=400, detail="events must be a list")
    return asdict(verify_anchors(container.engine.ledger, events))
