from __future__ import annotations

import copy
import json
import os
import secrets
import threading
from contextvars import ContextVar, Token
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from .models import Principal


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class TenantContext:
    """Verified per-request tenant and identity context bound via ContextVar."""

    tenant_id: str
    org_id: str
    user_id: str
    role: str
    scopes: tuple[str, ...] = ("*",)
    auth_method: str = "anonymous"
    allow_cross_org: bool = False
    traceparent: str = ""
    request_id: str = ""
    enforced: bool = True

    def to_principal(self) -> Principal:
        return Principal(
            user_id=self.user_id,
            role=self.role,
            org_id=self.org_id,
            allow_cross_org=self.allow_cross_org,
        )

    def has_scope(self, required_scope: str) -> bool:
        if "*" in self.scopes or "admin" in self.scopes:
            return True
        return required_scope in self.scopes


_CURRENT_TENANT: ContextVar[TenantContext | None] = ContextVar(
    "semantic_trust_plane_current_tenant",
    default=None,
)


def get_current_tenant() -> TenantContext | None:
    """Return the active TenantContext for the current async task or thread, if any."""
    return _CURRENT_TENANT.get()


def set_current_tenant(ctx: TenantContext) -> Token[TenantContext | None]:
    """Bind *ctx* into the current execution context and return its reset token."""
    return _CURRENT_TENANT.set(ctx)


def reset_current_tenant(token: Token[TenantContext | None]) -> None:
    """Restore the previous TenantContext using *token*."""
    _CURRENT_TENANT.reset(token)


def is_tenant_scoped(explicit_tenant_id: str | None = None) -> bool:
    """Return True if strict tenant scoping is active for the current call."""
    if explicit_tenant_id is not None and str(explicit_tenant_id).strip():
        return True
    ctx = get_current_tenant()
    return ctx is not None and bool(ctx.enforced)


def resolve_effective_tenant_id(
    explicit_tenant_id: str | None = None,
    *,
    default: str = "default",
) -> str:
    """Resolve the active tenant_id from explicit parameter, ContextVar, or default."""
    if explicit_tenant_id is not None:
        cleaned = str(explicit_tenant_id).strip()
        if cleaned:
            return cleaned
    ctx = get_current_tenant()
    if ctx is not None and str(ctx.tenant_id).strip():
        return str(ctx.tenant_id).strip()
    return default


def enforce_tenant_access(
    record_tenant_id: str,
    caller_tenant_id: str | None = None,
    *,
    resource: str = "record",
) -> None:
    """Fail-closed cross-tenant guard raising CROSS_TENANT_FORBIDDEN on mismatch."""
    if not is_tenant_scoped(caller_tenant_id):
        return
    effective = resolve_effective_tenant_id(caller_tenant_id)
    if str(record_tenant_id) != effective:
        raise PermissionError(
            f"CROSS_TENANT_FORBIDDEN: {resource} belongs to tenant '{record_tenant_id}', "
            f"caller tenant is '{effective}'."
        )


@dataclass(frozen=True)
class TenantRecord:
    """Durable tenant metadata entry managed by TenantRegistry."""

    tenant_id: str
    org_id: str
    display_name: str = ""
    status: str = "ACTIVE"
    allowed_oidc_issuers: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    created_utc: str = field(default_factory=_utc_now_iso)
    updated_utc: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "org_id": self.org_id,
            "display_name": self.display_name,
            "status": self.status,
            "allowed_oidc_issuers": list(self.allowed_oidc_issuers),
            "metadata": copy.deepcopy(self.metadata),
            "created_utc": self.created_utc,
            "updated_utc": self.updated_utc,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TenantRecord:
        return cls(
            tenant_id=str(data["tenant_id"]),
            org_id=str(data.get("org_id") or data["tenant_id"]),
            display_name=str(data.get("display_name", "")),
            status=str(data.get("status", "ACTIVE")),
            allowed_oidc_issuers=tuple(str(x) for x in data.get("allowed_oidc_issuers", ())),
            metadata=copy.deepcopy(dict(data.get("metadata") or {})),
            created_utc=str(data.get("created_utc") or _utc_now_iso()),
            updated_utc=str(data.get("updated_utc") or _utc_now_iso()),
        )


class TenantRegistry:
    """Registry for tenant records backed optionally by shared HA StorageBackend."""

    _COLLECTION = "tenants"
    _STORAGE_PARTITION = "__system__"

    def __init__(
        self,
        storage_backend: Any | None = None,
        *,
        seed_defaults: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self._storage = storage_backend
        self._tenants: dict[str, TenantRecord] = {}

        if self._storage is not None:
            for raw in self._storage.list_records(self._COLLECTION, self._STORAGE_PARTITION):
                rec = TenantRecord.from_dict(raw)
                self._tenants[rec.tenant_id] = rec

        if seed_defaults:
            if "default" not in self._tenants:
                self.register_tenant(
                    "default",
                    org_id="org-us",
                    display_name="Default Development Tenant",
                    metadata={"seeded": True},
                )
            if "org-us" not in self._tenants:
                self.register_tenant(
                    "org-us",
                    org_id="org-us",
                    display_name="US Enterprise Organization",
                    metadata={"seeded": True},
                )

    def register_tenant(
        self,
        tenant_id: str,
        *,
        org_id: str | None = None,
        display_name: str | None = None,
        status: str = "ACTIVE",
        allowed_oidc_issuers: tuple[str, ...] | list[str] = (),
        metadata: dict[str, Any] | None = None,
        config: dict[str, Any] | None = None,
    ) -> TenantRecord:
        tid = str(tenant_id).strip()
        if not tid:
            raise ValueError("tenant_id must be non-empty.")
        now = _utc_now_iso()
        eff_meta = metadata if metadata is not None else config
        with self._lock:
            existing = self.get_tenant(tid)
            created = existing.created_utc if existing is not None else now
            rec = TenantRecord(
                tenant_id=tid,
                org_id=(org_id or (existing.org_id if existing is not None else tid)).strip(),
                display_name=display_name if display_name is not None else (
                    existing.display_name if existing is not None else tid
                ),
                status=str(status or "ACTIVE").upper(),
                allowed_oidc_issuers=tuple(str(x) for x in allowed_oidc_issuers),
                metadata=copy.deepcopy(eff_meta if eff_meta is not None else (existing.metadata if existing else {})),
                created_utc=created,
                updated_utc=now,
            )
            self._tenants[tid] = rec
            if self._storage is not None:
                self._storage.put_record(self._COLLECTION, self._STORAGE_PARTITION, tid, rec.to_dict())
            return rec

    upsert_tenant = register_tenant

    def get_tenant(self, tenant_id: str) -> TenantRecord | None:
        tid = str(tenant_id).strip()
        if not tid:
            return None
        with self._lock:
            if self._storage is not None:
                raw = self._storage.get_record(self._COLLECTION, self._STORAGE_PARTITION, tid)
                if raw is None:
                    raw = self._storage.get_record(self._COLLECTION, tid, tid)
                if raw is not None:
                    rec = TenantRecord.from_dict(raw)
                    self._tenants[tid] = rec
                    return rec
            return self._tenants.get(tid)

    def list_tenants(self) -> list[TenantRecord]:
        with self._lock:
            if self._storage is not None:
                for raw in self._storage.list_records(self._COLLECTION, self._STORAGE_PARTITION):
                    rec = TenantRecord.from_dict(raw)
                    self._tenants[rec.tenant_id] = rec
            return [self._tenants[k] for k in sorted(self._tenants)]

    def require_active_tenant(self, tenant_id: str) -> TenantRecord:
        rec = self.get_tenant(tenant_id)
        if rec is None:
            raise PermissionError(f"CROSS_TENANT_FORBIDDEN: Unknown tenant '{tenant_id}'.")
        if rec.status != "ACTIVE":
            raise PermissionError(f"CROSS_TENANT_FORBIDDEN: Tenant '{tenant_id}' is '{rec.status}'.")
        return rec


async def _send_json_error(send: Any, status_code: int, detail: str, tenant_id: str | None = None) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if tenant_id:
        headers.append((b"x-tenant-id", tenant_id.encode("utf-8")))
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        }
    )


class TenantContextMiddleware:
    """Pure-ASGI non-buffering middleware binding verified TenantContext per request.

    Never inherits Starlette BaseHTTPMiddleware so SSE streaming on /v1/stream/govern
    remains completely unbuffered.
    """

    def __init__(
        self,
        app: Any,
        *,
        authenticator: Any | None = None,
        tenancy_enforced: bool | None = None,
        auth_enforced: bool | None = None,
        tenant_registry: TenantRegistry | None = None,
    ) -> None:
        self.app = app
        self._authenticator = authenticator
        self._tenancy_enforced = (
            bool(tenancy_enforced)
            if tenancy_enforced is not None
            else (os.getenv("SEMANTIC_TENANCY_ENFORCED", "0") == "1")
        )
        self._auth_enforced = (
            bool(auth_enforced)
            if auth_enforced is not None
            else (os.getenv("SEMANTIC_AUTH_ENFORCED", "0") == "1")
        )
        self._tenant_registry = tenant_registry

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers_map: dict[str, str] = {}
        for raw_k, raw_v in scope.get("headers") or ():
            k = raw_k.decode("latin-1").lower()
            v = raw_v.decode("latin-1")
            headers_map[k] = v

        x_api_key = headers_map.get("x-api-key")
        authorization = headers_map.get("authorization")
        x_tenant_id = headers_map.get("x-tenant-id")
        traceparent = headers_map.get("traceparent", "")
        request_id = headers_map.get("x-request-id") or secrets.token_hex(8)

        has_credentials = bool((x_api_key and x_api_key.strip()) or (authorization and authorization.strip()))
        ctx: TenantContext | None = None

        if has_credentials and self._authenticator is not None:
            resolver = getattr(self._authenticator, "resolve_context_no_ratelimit", None)
            try:
                if callable(resolver):
                    resolved_ctx, _ = resolver(x_api_key=x_api_key, authorization=authorization)
                else:
                    principal, _ = self._authenticator.authenticate(
                        x_api_key=x_api_key,
                        authorization=authorization,
                    )
                    resolved_ctx = TenantContext(
                        tenant_id=principal.org_id or "default",
                        org_id=principal.org_id or "org-us",
                        user_id=principal.user_id,
                        role=principal.role,
                        allow_cross_org=principal.allow_cross_org,
                        auth_method="credential",
                        enforced=True,
                    )
            except PermissionError as exc:
                if self._tenancy_enforced:
                    await _send_json_error(send, 401, str(exc))
                    return
                # Preserve downstream route 401 error semantics when tenancy_enforced is False.
                resolved_ctx = None
            except OverflowError:
                resolved_ctx = None

            if resolved_ctx is not None:
                if x_tenant_id is not None and x_tenant_id.strip():
                    hdr_tid = x_tenant_id.strip()
                    if hdr_tid != resolved_ctx.tenant_id:
                        await _send_json_error(
                            send,
                            403,
                            f"CROSS_TENANT_FORBIDDEN: X-Tenant-ID '{hdr_tid}' does not match "
                            f"verified credential tenant '{resolved_ctx.tenant_id}'.",
                            tenant_id=resolved_ctx.tenant_id,
                        )
                        return
                ctx = replace(
                    resolved_ctx,
                    traceparent=traceparent or resolved_ctx.traceparent,
                    request_id=request_id,
                    enforced=True,
                )

        if ctx is None:
            if x_tenant_id is not None and x_tenant_id.strip():
                if self._tenancy_enforced or self._auth_enforced:
                    await _send_json_error(
                        send,
                        401,
                        "Authentication required: unauthenticated X-Tenant-ID cannot bind tenant context.",
                    )
                    return
                tid = x_tenant_id.strip()
                ctx = TenantContext(
                    tenant_id=tid,
                    org_id=tid,
                    user_id="anonymous",
                    role="anonymous",
                    auth_method="header",
                    traceparent=traceparent,
                    request_id=request_id,
                    enforced=False,
                )
            else:
                ctx = TenantContext(
                    tenant_id="default",
                    org_id="org-us",
                    user_id="anonymous",
                    role="anonymous",
                    auth_method="anonymous",
                    traceparent=traceparent,
                    request_id=request_id,
                    enforced=self._tenancy_enforced,
                )

        if (
            self._tenancy_enforced
            and self._tenant_registry is not None
            and ctx.enforced
            and ctx.auth_method != "anonymous"
        ):
            rec = self._tenant_registry.get_tenant(ctx.tenant_id)
            if rec is not None and rec.status != "ACTIVE":
                await _send_json_error(
                    send,
                    403,
                    f"CROSS_TENANT_FORBIDDEN: Tenant '{ctx.tenant_id}' is '{rec.status}'.",
                    tenant_id=ctx.tenant_id,
                )
                return

        scope["state"] = dict(scope.get("state") or {})
        scope["state"]["tenant_context"] = ctx
        scope["state"]["tenant_id"] = ctx.tenant_id

        token = set_current_tenant(ctx)
        effective_tid = ctx.tenant_id

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or [])
                has_tid = any(k.lower() == b"x-tenant-id" for k, _ in raw_headers)
                if not has_tid:
                    raw_headers.append((b"x-tenant-id", effective_tid.encode("utf-8")))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            reset_current_tenant(token)
