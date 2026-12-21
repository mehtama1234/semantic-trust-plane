from __future__ import annotations

import base64
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException
from fastapi.responses import JSONResponse

from ...federation_mesh import (
    EquivocationError,
    FederationAuthError,
    FederationConflictError,
    FederationValidationError,
)
from ...mech_witness_bridge import MechWitnessBridge
from ...models import Principal
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import FederationPeerEnrollPayload

router = APIRouter(tags=["federation"])


@router.get("/.well-known/trustplane-keys.json")
def well_known_trustplane_keys(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    data = container.federation.export_well_known_keys()
    if container.key_manager is not None:
        try:
            kms_jwks = container.key_manager.public_jwks()
            kms_keys = [k for k in kms_jwks.get("keys", []) if isinstance(k, dict)]
            retired_kids: set[str] = set()
            if hasattr(container.key_manager, "list_keys"):
                retired_kids = {
                    str(k.kid)
                    for k in container.key_manager.list_keys()
                    if getattr(k, "status", None) == "RETIRED"
                }
            existing_kids = {k.get("kid") for k in kms_keys}
            merged = list(kms_keys)
            for k in data.get("keys", []):
                if (
                    isinstance(k, dict)
                    and k.get("kid") not in existing_kids
                    and k.get("kid") not in retired_kids
                ):
                    merged.append(k)
            data["keys"] = merged
        except Exception:
            pass
    return data


@router.get("/v1/federation/peers")
def list_federation_peers(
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
        peers = [p.to_dict() for p in container.federation.list_peers()]
        alerts = [a.to_dict() for a in container.federation.list_equivocations()]
        checkpoints = [c.to_dict() for c in container.federation.list_checkpoints()]
        entries = container.engine.ledger.entries
        return {
            "node_id": container.federation.node_id,
            "org_id": container.federation.org_id,
            "endpoint_url": container.federation.endpoint_url,
            "key_id": container.federation.signer.key_id,
            "public_key_b64": base64.b64encode(container.federation.signer.public_key).decode("ascii"),
            "ledger_height": len(entries),
            "merkle_root": container.engine.ledger.compute_merkle_root(),
            "count": len(peers),
            "peers": peers,
            "equivocations_count": len(alerts),
            "equivocation_alerts": alerts,
            "checkpoints_count": len(checkpoints),
            "checkpoints": checkpoints,
        }
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/federation/peers")
def enroll_federation_peer(
    payload: FederationPeerEnrollPayload,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id=payload.org_id),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    try:
        peer = container.federation.enroll_peer(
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
    except (FederationAuthError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FederationConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v1/federation/witness")
def witness_federation_checkpoint(
    payload: dict[str, Any] | None = Body(default=None),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> Any:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    body = payload if isinstance(payload, dict) else {}
    try:
        if not body or (
            body.get("action") == "checkpoint"
            and "origin_signature_b64" not in body
            and "checkpoint" not in body
        ):
            q_req = body.get("quorum_required")
            chk = container.federation.create_checkpoint(quorum_required=q_req)
            return chk.to_dict()

        if "checkpoint" in body and isinstance(body["checkpoint"], dict):
            chk_data = body["checkpoint"]
            q_req = body.get("quorum_required")
        else:
            chk_data = body
            q_req = None

        cosigned = container.federation.witness_checkpoint(chk_data, quorum_required=q_req)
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
    except (FederationAuthError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FederationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/v1/federation/verify-witness")
def verify_federation_witness(
    payload: dict[str, Any] = Body(...),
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
    try:
        res = container.federation.verify_witness(
            chk_data,
            trusted_peers=trusted_peers,
            prior_checkpoints=prior_checkpoints,
            quorum_required=quorum_required,
        )
        return res.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/v1/federation/gossip-crl")
def gossip_federation_crl(
    payload: dict[str, Any] = Body(...),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> Any:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
    try:
        if payload.get("action") == "publish":
            revs = payload.get("revocations", [])
            if not isinstance(revs, list):
                raise FederationValidationError("INVALID_REVOCATION", "'revocations' must be a list.")
            if payload.get("apply_locally"):
                bridge = MechWitnessBridge(container.federation)
                env = bridge.publish_control_revocation(
                    revs,
                    apply_locally=True,
                    lamport_seq=payload.get("lamport_seq"),
                    nonce=payload.get("nonce"),
                    issued_at_utc=payload.get("issued_at_utc"),
                )
            else:
                env = container.federation.publish_crl_gossip(
                    revs,
                    lamport_seq=payload.get("lamport_seq"),
                    nonce=payload.get("nonce"),
                    issued_at_utc=payload.get("issued_at_utc"),
                )
            if container.coordinator is not None:
                try:
                    container.coordinator.invalidate_crl(
                        tenant_id=container.federation.org_id or "default",
                        reason="federation_crl_gossip",
                        revocations=revs,
                    )
                except Exception:
                    pass
            return env.to_dict()

        env_data = payload["envelope"] if ("envelope" in payload and isinstance(payload["envelope"], dict)) else payload
        res = container.federation.ingest_crl_gossip(env_data)
        if container.coordinator is not None and res.get("accepted"):
            try:
                container.coordinator.invalidate_crl(
                    tenant_id=container.federation.org_id or "default",
                    reason="federation_crl_ingest",
                )
            except Exception:
                pass
        return res
    except FederationAuthError as exc:
        return JSONResponse(
            status_code=403,
            content={"accepted": False, "code": exc.code, "detail": str(exc)},
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FederationConflictError as exc:
        return JSONResponse(
            status_code=409,
            content={"accepted": False, "code": exc.code, "detail": str(exc)},
        )
    except FederationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/v1/federation/controls/revoked")
def list_revoked_federation_controls(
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
    bridge = MechWitnessBridge(container.federation)
    return bridge.revoked_controls_summary()


@router.post("/v1/federation/controls/check")
def check_federation_controls(
    payload: dict[str, Any] = Body(...),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> Any:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
    bridge = MechWitnessBridge(container.federation)
    try:
        return bridge.check_control_allowed(
            probe_ids=list(payload.get("probe_ids", []) or []),
            registry_digest=payload.get("registry_digest"),
            policy_id=payload.get("policy_id"),
            policy_version=payload.get("policy_version"),
        )
    except FederationConflictError as exc:
        return JSONResponse(
            status_code=409,
            content={"allowed": False, "revoked": True, "code": exc.code, "detail": str(exc)},
        )


@router.post("/v1/federation/mech-witness/cosign")
def mech_witness_cosign(
    payload: dict[str, Any] = Body(...),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> Any:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="executive", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
    chk_data = payload["checkpoint"] if ("checkpoint" in payload and isinstance(payload["checkpoint"], dict)) else payload
    bridge = MechWitnessBridge(container.federation)
    try:
        cosigned = bridge.cosign_mech_checkpoint(
            chk_data,
            quorum_required=payload.get("quorum_required"),
            probe_ids=list(payload.get("probe_ids", []) or []),
            registry_digest=payload.get("registry_digest"),
            policy_id=payload.get("policy_id"),
            policy_version=payload.get("policy_version"),
        )
        return cosigned.to_dict()
    except EquivocationError as exc:
        return JSONResponse(
            status_code=409,
            content={
                "valid": False,
                "status": "EQUIVOCATION_DETECTED",
                "code": exc.alert.violation_type,
                "equivocation_detected": True,
                "alert": exc.alert.to_dict(),
                "detail": str(exc),
            },
        )
    except FederationConflictError as exc:
        return JSONResponse(
            status_code=409,
            content={
                "valid": False,
                "status": exc.code,
                "code": exc.code,
                "detail": str(exc),
            },
        )
    except (FederationAuthError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FederationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/v1/federation/equivocations")
def list_federation_equivocations(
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
    bridge = MechWitnessBridge(container.federation)
    return bridge.equivocation_summary()
