from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse

from ...models import Principal
from ...observatory import MESH_VERSION
from ...plugins import PLUGIN_GROUPS
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import KeyRotatePayload, TenantUpsertPayload

router = APIRouter(tags=["ops"])


def _serialize_record(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return dict(obj.to_dict())
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    return {"value": str(obj)}


@router.get("/health")
def health(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    att = container.engine.verify_all_attestations()
    ledger_ok, ledger_msg = container.engine.ledger.verify_chain()
    return {
        "status": "ok" if all(a.verified for a in att) and ledger_ok else "degraded",
        "concepts_loaded": len(att),
        "attestations_verified": sum(1 for a in att if a.verified),
        "ledger_verified": ledger_ok,
        "ledger_note": ledger_msg,
    }


@router.get("/healthz")
def healthz(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    if container.runtime_ops is not None and hasattr(container.runtime_ops, "liveness"):
        return dict(container.runtime_ops.liveness())
    return {
        "status": "alive",
        "version": MESH_VERSION,
        "draining": False,
        "active_streams": 0,
    }


@router.get("/readyz")
def readyz(container: AppContainer = Depends(get_container)) -> JSONResponse:
    if container.runtime_ops is not None and hasattr(container.runtime_ops, "readiness"):
        status_code, body = container.runtime_ops.readiness(container)
        return JSONResponse(status_code=int(status_code), content=body)

    storage_ok, storage_msg = container.storage.ping()
    coord_ok, coord_msg = container.coordinator.ping()
    att = container.engine.verify_all_attestations()
    okf_ok = bool(att) and all(a.verified for a in att)
    kms_ok = True
    if container.key_manager is not None:
        try:
            jwks = container.key_manager.public_jwks()
            kms_ok = bool(container.key_manager.active_kid()) and bool(jwks.get("keys"))
        except Exception:
            kms_ok = False
    ready = storage_ok and coord_ok and okf_ok and kms_ok
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ready" if ready else "not_ready",
            "version": MESH_VERSION,
            "checks": {
                "storage": {"ok": storage_ok, "detail": storage_msg},
                "coordinator": {"ok": coord_ok, "detail": coord_msg},
                "kms": {"ok": kms_ok},
                "okf_attestation": {"ok": okf_ok, "verified": sum(1 for a in att if a.verified), "total": len(att)},
            },
        },
    )


@router.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics(container: AppContainer = Depends(get_container)) -> str:
    return container.telemetry.render_prometheus()


@router.get("/v1/ops/status")
def ops_status(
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
    storage_ok, storage_detail = container.storage.ping()
    coord_ok, coord_detail = container.coordinator.ping()
    liveness = healthz(container)

    kms_info: dict[str, Any] = {"configured": container.key_manager is not None}
    if container.key_manager is not None:
        try:
            kms_info.update(
                {
                    "provider": getattr(container.key_manager, "provider_name", "unknown"),
                    "active_kid": container.key_manager.active_kid(),
                    "jwks_count": len(container.key_manager.public_jwks().get("keys", [])),
                }
            )
        except Exception as exc:
            kms_info["error"] = str(exc)

    tenants_count = 0
    if container.tenant_registry is not None and hasattr(container.tenant_registry, "list_tenants"):
        try:
            tenants_count = len(container.tenant_registry.list_tenants())
        except Exception:
            tenants_count = 0

    plugins_count = len(container.plugin_registry.list_plugins())
    return {
        "version": MESH_VERSION,
        "auth_enforced": container.enforced,
        "tenancy_enforced": container.tenancy_enforced,
        "liveness": liveness,
        "storage": {
            "backend": container.storage.backend_name,
            "ok": storage_ok,
            "detail": storage_detail,
        },
        "coordinator": {
            "backend": container.coordinator.coordinator_name,
            "ok": coord_ok,
            "detail": coord_detail,
        },
        "kms": kms_info,
        "tenants_count": tenants_count,
        "plugins_count": plugins_count,
    }


@router.get("/v1/ops/keys")
def ops_list_keys(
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
    if container.key_manager is None:
        return {
            "configured": False,
            "provider": "ephemeral",
            "active_kid": container.bundle_signer.key_id,
            "keys": [],
            "jwks": {"keys": []},
        }
    keys_raw: list[Any] = []
    if hasattr(container.key_manager, "list_keys"):
        keys_raw = list(container.key_manager.list_keys())
    return {
        "configured": True,
        "provider": getattr(container.key_manager, "provider_name", "local"),
        "active_kid": container.key_manager.active_kid(),
        "keys": [_serialize_record(k) for k in keys_raw],
        "jwks": container.key_manager.public_jwks(),
    }


@router.post("/v1/ops/keys/rotate")
def ops_rotate_key(
    payload: KeyRotatePayload | None = None,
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
    if container.key_manager is None:
        raise HTTPException(status_code=501, detail="KeyManager is not configured.")
    req = payload or KeyRotatePayload()
    try:
        rec = container.key_manager.rotate(new_kid=req.new_kid, tenant_id=req.tenant_id)
        if req.tenant_id == "default":
            container.bundle_signer = container.active_bundle_signer(tenant_id="default")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "rotated": True,
        "provider": getattr(container.key_manager, "provider_name", "local"),
        "active_kid": container.key_manager.active_kid(tenant_id=req.tenant_id),
        "key": _serialize_record(rec),
        "jwks": container.key_manager.public_jwks(),
    }


@router.get("/v1/ops/tenants")
def ops_list_tenants(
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
    if container.tenant_registry is None:
        return {"count": 1, "tenants": [{"tenant_id": "default", "org_id": "org-us", "status": "ACTIVE"}]}
    items = [_serialize_record(t) for t in container.tenant_registry.list_tenants()]
    return {"count": len(items), "tenants": items}


@router.post("/v1/ops/tenants")
def ops_upsert_tenant(
    payload: TenantUpsertPayload,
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
    if container.tenant_registry is None:
        raise HTTPException(status_code=501, detail="TenantRegistry is not configured.")
    try:
        if hasattr(container.tenant_registry, "upsert_tenant"):
            rec = container.tenant_registry.upsert_tenant(
                tenant_id=payload.tenant_id,
                org_id=payload.org_id,
                display_name=payload.display_name,
                status=payload.status,
                metadata=payload.config,
            )
        else:
            rec = container.tenant_registry.register_tenant(
                tenant_id=payload.tenant_id,
                org_id=payload.org_id,
                display_name=payload.display_name,
                status=payload.status,
                metadata=payload.config,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"upserted": True, "tenant": _serialize_record(rec)}


@router.get("/v1/ops/plugins")
def ops_list_plugins(
    group: str | None = None,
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
        items = container.plugin_registry.list_plugins(group=group)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "groups": list(PLUGIN_GROUPS),
        "count": len(items),
        "plugins": [p.to_dict() for p in items],
    }
