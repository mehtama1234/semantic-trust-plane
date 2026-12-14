from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException

from ...compliance_engine import ALL_FRAMEWORKS, RegulatoryFrameworkId, verify_compliance_bundle
from ...models import Principal
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import ComplianceCertifyPayload

router = APIRouter(tags=["compliance"])


@router.get("/v1/compliance/matrix")
def get_compliance_matrix(
    frameworks: str | None = None,
    run_eval: bool = False,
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
        return container.compliance_engine.evaluate_matrix(
            frameworks=fw_list,
            run_eval=run_eval,
        ).to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/v1/compliance/certify")
def certify_compliance(
    payload: ComplianceCertifyPayload = Body(default_factory=ComplianceCertifyPayload),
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
        bundle = container.compliance_engine.certify(
            frameworks=payload.frameworks,  # type: ignore[arg-type]
            run_eval=payload.run_eval,
            clinical_evidence=payload.clinical_evidence,
            include_tee=payload.include_tee,
            include_html_dossier=payload.include_html_dossier,
        )
        return bundle.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/v1/compliance/verify-bundle")
def verify_compliance_bundle_endpoint(
    payload: dict[str, Any] = Body(...),
    require_provenance: bool = True,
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
