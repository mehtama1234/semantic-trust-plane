"""Sync and async HTTP clients for the Semantic Trust Plane v8.0.0 API."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from collections.abc import AsyncIterator, Iterator, Sequence
from typing import Any

import httpx

from .models import (
    ActionContractResponse,
    AdapterExportResponse,
    AdapterImportResponse,
    AskResponse,
    CompileResponse,
    ComplianceCertifyResponse,
    ComplianceMatrixResponse,
    ComplianceVerifyBundleResponse,
    ConceptSummary,
    DelegationIssueResponse,
    DelegationRevokeResponse,
    DelegationVerifyResponse,
    EvalGateResponse,
    ExchangeCountersignResponse,
    ExchangeIssueResponse,
    ExchangeRevokeResponse,
    ExchangeVerifyResponse,
    FederatedKnowledgeResponse,
    FederatedQueryResponse,
    FederationGossipCRLResponse,
    FederationPeerEnrollResponse,
    FederationPeersResponse,
    FederationVerifyWitnessResponse,
    FederationWitnessResponse,
    HealProposalResponse,
    HealthResponse,
    HealthzResponse,
    JWKSetResponse,
    LineageGraphResponse,
    ObservatoryResponse,
    OpsKeyRotateResponse,
    OpsKeysResponse,
    OpsPluginsResponse,
    OpsStatusResponse,
    OpsTenantsResponse,
    OpsTenantUpsertResponse,
    OverrideProposalResponse,
    PreflightResponse,
    ProposalsExportDPOResponse,
    ProvenanceVerifyResponse,
    QueryResponse,
    ReadyzResponse,
    ReceiptBundleResponse,
    ReceiptListResponse,
    ReplaySimulateResponse,
    SentinelBundleResponse,
    SentinelIncidentResponse,
    SentinelIncidentsResponse,
    SentinelScanResponse,
    SentinelStatusResponse,
    SessionListResponse,
    SessionPlaneResponse,
    SessionProposalControlResponse,
    SessionProposalResponse,
    SessionReceiptsResponse,
    SessionResponse,
    SessionRevokeResponse,
    SessionTurnResponse,
    StreamEvent,
    StreamGovernResponse,
    TokenResponse,
    VerifyResponse,
    WarehousesStatusResponse,
)

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({502, 503, 504})


class TrustPlaneError(Exception):
    """Raised when the Semantic Trust Plane API returns a 4xx/5xx error response."""

    def __init__(
        self,
        status_code: int,
        detail: str = "",
        body: dict[str, Any] | None = None,
    ) -> None:
        self.status_code = int(status_code)
        self.body: dict[str, Any] = dict(body) if isinstance(body, dict) else {}
        resolved_detail = detail or str(
            self.body.get("detail")
            or self.body.get("reason")
            or self.body.get("message")
            or f"HTTP {self.status_code}"
        )
        self.detail = resolved_detail
        super().__init__(f"TrustPlaneError({self.status_code}): {self.detail}")


def _generate_traceparent() -> str:
    trace_id = secrets.token_hex(16)
    while trace_id == "0" * 32:
        trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    while span_id == "0" * 16:
        span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


def _parse_json_dict(raw_bytes: bytes, text_fallback: str = "") -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed
        return {"data": parsed}
    except Exception:
        return {"detail": text_fallback or raw_bytes.decode("utf-8", errors="replace")}


def _parse_response_error(resp: httpx.Response) -> TrustPlaneError:
    body = _parse_json_dict(resp.content, text_fallback=resp.text)
    detail = str(
        body.get("detail")
        or body.get("reason")
        or body.get("message")
        or f"HTTP {resp.status_code}"
    )
    return TrustPlaneError(resp.status_code, detail, body)


def _parse_sse_block(event_name: str, data_lines: list[str]) -> StreamEvent:
    raw = "\n".join(data_lines)
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            parsed = {"data": parsed}
    except Exception:
        parsed = {"raw_data": raw}
    return StreamEvent(event=event_name or "message", data=parsed)


def _build_stream_govern_payload(
    *,
    chunks: Sequence[Any] | None = None,
    stream_type: str = "token",
    stream_id: str | None = None,
    user_id: str = "alice",
    role: str = "finance_analyst",
    org_id: str = "org-us",
    allow_cross_org: bool = False,
    concept_id: str | None = None,
    execution_boundary: str = "read_only",
    allowed_tool_names: Sequence[str] | None = None,
    max_chunks: int = 1000,
    max_attention_units: int | None = None,
    attention_budget_max: int | None = None,
    delegation_chain: list[dict[str, Any]] | str | None = None,
    redact_pii: bool = True,
    enforce_attestation: bool = True,
    actuator_bounds: dict[str, Any] | None = None,
    stream: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "stream_type": stream_type,
        "chunks": list(chunks or ()),
        "user_id": user_id,
        "role": role,
        "org_id": org_id,
        "allow_cross_org": allow_cross_org,
        "execution_boundary": execution_boundary,
        "allowed_tool_names": list(allowed_tool_names or ()),
        "max_chunks": max_chunks,
        "redact_pii": redact_pii,
        "enforce_attestation": enforce_attestation,
        "stream": stream,
    }
    if stream_id is not None:
        payload["stream_id"] = stream_id
    if concept_id is not None:
        payload["concept_id"] = concept_id
    if max_attention_units is not None:
        payload["max_attention_units"] = max_attention_units
    if attention_budget_max is not None:
        payload["attention_budget_max"] = attention_budget_max
    if delegation_chain is not None:
        payload["delegation_chain"] = delegation_chain
    if actuator_bounds is not None:
        payload["actuator_bounds"] = actuator_bounds
    return payload


class _BaseTrustPlaneClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        tenant_id: str | None = None,
        timeout: float = 15.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.05,
        transport: Any | None = None,
        client: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.bearer_token = bearer_token
        self.tenant_id = tenant_id
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))
        self._transport = transport
        self._owns_client = client is None
        self._client = client

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not self.base_url:
            return path
        return f"{self.base_url}{path}"

    def _build_headers(
        self,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
        accept: str | None = None,
    ) -> dict[str, str]:
        merged: dict[str, str] = {}
        if self.api_key:
            merged["X-API-Key"] = self.api_key
        if self.bearer_token:
            merged["Authorization"] = f"Bearer {self.bearer_token}"
        eff_tenant = tenant_id if tenant_id is not None else self.tenant_id
        if eff_tenant:
            merged["X-Tenant-ID"] = eff_tenant
        if headers:
            merged.update(headers)
        if traceparent:
            merged["traceparent"] = traceparent
        elif "traceparent" not in {k.lower() for k in merged}:
            merged["traceparent"] = _generate_traceparent()
        if accept and "accept" not in {k.lower() for k in merged}:
            merged["Accept"] = accept
        return merged


class TrustPlaneClient(_BaseTrustPlaneClient):
    """Synchronous typed client for the Semantic Trust Plane API."""

    def _get_client(self) -> httpx.Client:
        if self._client is None:
            kwargs: dict[str, Any] = {"timeout": self.timeout, "trust_env": False}
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.Client(**kwargs)
        return self._client

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> TrustPlaneClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        client = self._get_client()
        url = self._url(path)
        req_headers = self._build_headers(
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        attempts = self.max_retries + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                resp = client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=req_headers,
                )
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < attempts - 1:
                    time.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                if resp.status_code >= 400:
                    raise _parse_response_error(resp)
                return resp
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    time.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    # --- Health & Ops ---

    def health(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealthResponse:
        return HealthResponse.model_validate(
            self._request("GET", "/health", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def healthz(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealthzResponse:
        return HealthzResponse.model_validate(
            self._request("GET", "/healthz", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def readyz(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ReadyzResponse:
        return ReadyzResponse.model_validate(
            self._request("GET", "/readyz", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def metrics(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> str:
        return self._request("GET", "/metrics", traceparent=traceparent, tenant_id=tenant_id, headers=headers).text

    def ops_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsStatusResponse:
        return OpsStatusResponse.model_validate(
            self._request("GET", "/v1/ops/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def ops_keys(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsKeysResponse:
        return OpsKeysResponse.model_validate(
            self._request("GET", "/v1/ops/keys", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def ops_keys_rotate(
        self,
        *,
        new_kid: str | None = None,
        key_tenant_id: str = "default",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsKeyRotateResponse:
        body: dict[str, Any] = {"tenant_id": key_tenant_id}
        if new_kid is not None:
            body["new_kid"] = new_kid
        return OpsKeyRotateResponse.model_validate(
            self._request("POST", "/v1/ops/keys/rotate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def ops_tenants(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsTenantsResponse:
        return OpsTenantsResponse.model_validate(
            self._request("GET", "/v1/ops/tenants", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def ops_tenants_upsert(
        self,
        target_tenant_id: str,
        org_id: str,
        *,
        display_name: str = "",
        status: str = "ACTIVE",
        config: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsTenantUpsertResponse:
        return OpsTenantUpsertResponse.model_validate(
            self._request(
                "POST",
                "/v1/ops/tenants",
                json_body={
                    "tenant_id": target_tenant_id,
                    "org_id": org_id,
                    "display_name": display_name,
                    "status": status,
                    "config": dict(config or {}),
                },
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def ops_plugins(
        self,
        *,
        group: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsPluginsResponse:
        params = {"group": group} if group is not None else None
        return OpsPluginsResponse.model_validate(
            self._request("GET", "/v1/ops/plugins", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Core Semantic & Query ---

    def concepts(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[ConceptSummary]:
        items = self._request("GET", "/v1/concepts", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        return [ConceptSummary.model_validate(item) for item in items]

    def verify(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> VerifyResponse:
        return VerifyResponse.model_validate(
            self._request("GET", "/v1/verify", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def observatory(
        self,
        *,
        workspace_root: str | None = None,
        include_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ObservatoryResponse:
        params: dict[str, Any] = {"include_provenance": include_provenance}
        if workspace_root is not None:
            params["workspace_root"] = workspace_root
        return ObservatoryResponse.model_validate(
            self._request("GET", "/v1/workspace/observatory", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def graph(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> LineageGraphResponse:
        return LineageGraphResponse.model_validate(
            self._request("GET", "/v1/graph", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def compile(
        self,
        concept_id: str,
        *,
        dialect: str = "bigquery",
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> CompileResponse:
        body = {
            "concept_id": concept_id,
            "dialect": dialect,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "group_by": list(group_by) if group_by is not None else ["customer_segment"],
            "filters": dict(filters) if filters is not None else {"fiscal_quarter": "Q3-2026"},
        }
        return CompileResponse.model_validate(
            self._request("POST", "/v1/compile", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def issue_token(
        self,
        api_key: str,
        *,
        ttl_seconds: int = 3600,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> TokenResponse:
        return TokenResponse.model_validate(
            self._request(
                "POST",
                "/v1/auth/token",
                json_body={"api_key": api_key, "ttl_seconds": ttl_seconds},
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def query(
        self,
        concept_id: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_fields: Sequence[str] | None = None,
        requested_epistemic_label: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> QueryResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "group_by": list(group_by) if group_by is not None else ["customer_segment"],
            "filters": dict(filters) if filters is not None else {"fiscal_quarter": "Q3-2026"},
            "requested_fields": list(requested_fields or ()),
            "requested_epistemic_label": requested_epistemic_label,
        }
        return QueryResponse.model_validate(
            self._request("POST", "/v1/query", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def ask(
        self,
        question: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AskResponse:
        body = {
            "question": question,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        return AskResponse.model_validate(
            self._request("POST", "/v1/ask", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def receipts(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ReceiptListResponse:
        return ReceiptListResponse.model_validate(
            self._request("GET", "/v1/receipts", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def receipts_bundle(
        self,
        *,
        include_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ReceiptBundleResponse:
        return ReceiptBundleResponse.model_validate(
            self._request(
                "GET",
                "/v1/receipts/bundle",
                params={"include_provenance": include_provenance},
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def provenance_verify(
        self,
        bundle: dict[str, Any],
        *,
        require_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ProvenanceVerifyResponse:
        return ProvenanceVerifyResponse.model_validate(
            self._request(
                "POST",
                "/v1/provenance/verify",
                params={"require_provenance": require_provenance},
                json_body=bundle,
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def warehouses_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> WarehousesStatusResponse:
        return WarehousesStatusResponse.model_validate(
            self._request("GET", "/v1/warehouses/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federated_query(
        self,
        sub_queries: Sequence[dict[str, Any]],
        *,
        join_keys: Sequence[str] | None = None,
        join_type: str = "INNER",
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederatedQueryResponse:
        body = {
            "sub_queries": list(sub_queries),
            "join_keys": list(join_keys) if join_keys is not None else ["org_id"],
            "join_type": join_type,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        return FederatedQueryResponse.model_validate(
            self._request("POST", "/v1/federated/query", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def knowledge_federated_query(
        self,
        q: str,
        *,
        concept_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        top_k: int = 5,
        requested_epistemic_label: str | None = None,
        workspace_root: str | None = None,
        include_observatory: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederatedKnowledgeResponse:
        params: dict[str, Any] = {
            "q": q,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "top_k": top_k,
            "include_observatory": include_observatory,
        }
        if concept_id is not None:
            params["concept_id"] = concept_id
        if requested_epistemic_label is not None:
            params["requested_epistemic_label"] = requested_epistemic_label
        if workspace_root is not None:
            params["workspace_root"] = workspace_root
        return FederatedKnowledgeResponse.model_validate(
            self._request("GET", "/v1/knowledge/federated-query", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def eval_gate(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> EvalGateResponse:
        return EvalGateResponse.model_validate(
            self._request("GET", "/v1/eval", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def preflight(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> PreflightResponse:
        return PreflightResponse.model_validate(
            self._request("GET", "/v1/preflight", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Actions, Healing, Adapters, Proposals, Sentinel ---

    def actions_draft(
        self,
        concept_id: str,
        action_type: str,
        target_system: str,
        target_resource_id: str,
        read_receipt_hash: str,
        *,
        proposed_changes: dict[str, Any] | None = None,
        action_params: dict[str, Any] | None = None,
        preconditions: Sequence[dict[str, Any]] | None = None,
        required_quorum: int = 2,
        required_roles: Sequence[str] | None = None,
        rationale: str = "",
        read_context: dict[str, Any] | None = None,
        user_id: str = "bob",
        role: str = "supply_chain_ops",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "concept_id": concept_id,
            "action_type": action_type,
            "target_system": target_system,
            "target_resource_id": target_resource_id,
            "read_receipt_hash": read_receipt_hash,
            "proposed_changes": dict(proposed_changes or {}),
            "action_params": dict(action_params or {}),
            "preconditions": list(preconditions or ()),
            "required_quorum": required_quorum,
            "required_roles": list(required_roles or ()),
            "rationale": rationale,
            "read_context": read_context,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        return ActionContractResponse.model_validate(
            self._request("POST", "/v1/actions/draft", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def actions_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[ActionContractResponse]:
        items = self._request("GET", "/v1/actions", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        return [ActionContractResponse.model_validate(item) for item in items]

    def actions_get(self, contract_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ActionContractResponse:
        return ActionContractResponse.model_validate(
            self._request("GET", f"/v1/actions/{contract_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def actions_sign(
        self,
        contract_id: str,
        *,
        signer_id: str,
        signer_role: str,
        meaning: str,
        org_id: str = "org-us",
        approve: bool = True,
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "signer_id": signer_id,
            "signer_role": signer_role,
            "org_id": org_id,
            "approve": approve,
            "meaning": meaning,
            "allow_cross_org": allow_cross_org,
        }
        return ActionContractResponse.model_validate(
            self._request("POST", f"/v1/actions/{contract_id}/sign", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def actions_execute(
        self,
        contract_id: str,
        *,
        executed_by: str = "system",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        return ActionContractResponse.model_validate(
            self._request(
                "POST",
                f"/v1/actions/{contract_id}/execute",
                json_body={"executed_by": executed_by},
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def actions_rollback(
        self,
        contract_id: str,
        *,
        rollback_token: str,
        actor_id: str,
        actor_role: str = "executive",
        reason: str = "",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "rollback_token": rollback_token,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "reason": reason,
        }
        return ActionContractResponse.model_validate(
            self._request("POST", f"/v1/actions/{contract_id}/rollback", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def heal_propose(
        self,
        *,
        overrides: list[dict[str, Any]] | None = None,
        drift_diagnostics: list[dict[str, Any]] | None = None,
        target_concepts: list[str] | None = None,
        holdout_records: list[dict[str, Any]] | None = None,
        allow_metric_formula_change: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> HealProposalResponse:
        body = {
            "overrides": overrides,
            "drift_diagnostics": drift_diagnostics,
            "target_concepts": target_concepts,
            "holdout_records": holdout_records,
            "allow_metric_formula_change": allow_metric_formula_change,
        }
        return HealProposalResponse.model_validate(
            self._request("POST", "/v1/heal/propose", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def heal_promote(self, proposal_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealProposalResponse:
        return HealProposalResponse.model_validate(
            self._request("POST", f"/v1/heal/{proposal_id}/promote", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def adapters_import(
        self,
        source: str,
        *,
        format: str | None = None,
        fmt: str | None = None,
        domain: str = "analytics",
        owner: str = "data-platform@enterprise.local",
        out_root: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AdapterImportResponse:
        body: dict[str, Any] = {
            "format": format,
            "fmt": fmt,
            "source": source,
            "domain": domain,
            "owner": owner,
            "out_root": out_root,
        }
        return AdapterImportResponse.model_validate(
            self._request("POST", "/v1/adapters/import", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def adapters_export(
        self,
        *,
        format: str | None = None,
        fmt: str | None = None,
        concept_id: str | None = None,
        ossie_model: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AdapterExportResponse:
        body = {
            "format": format,
            "fmt": fmt,
            "concept_id": concept_id,
            "ossie_model": ossie_model,
        }
        return AdapterExportResponse.model_validate(
            self._request("POST", "/v1/adapters/export", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def proposals_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[OverrideProposalResponse]:
        items = self._request("GET", "/v1/proposals", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        return [OverrideProposalResponse.model_validate(item) for item in items]

    def proposals_export_dpo(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ProposalsExportDPOResponse:
        return ProposalsExportDPOResponse.model_validate(
            self._request("GET", "/v1/proposals/export-dpo", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def proposals_create(
        self,
        kind: str,
        concept_id: str,
        receipt_hash: str,
        proposed_by: str,
        summary: str,
        rationale: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OverrideProposalResponse:
        body = {
            "kind": kind,
            "concept_id": concept_id,
            "receipt_hash": receipt_hash,
            "proposed_by": proposed_by,
            "summary": summary,
            "rationale": rationale,
        }
        return OverrideProposalResponse.model_validate(
            self._request("POST", "/v1/proposals", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def proposals_review(
        self,
        proposal_id: str,
        *,
        reviewer_id: str,
        reviewer_role: str,
        approve: bool,
        meaning: str,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OverrideProposalResponse:
        body = {
            "reviewer_id": reviewer_id,
            "reviewer_role": reviewer_role,
            "approve": approve,
            "meaning": meaning,
        }
        return OverrideProposalResponse.model_validate(
            self._request("POST", f"/v1/proposals/{proposal_id}/review", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sentinel_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SentinelStatusResponse:
        return SentinelStatusResponse.model_validate(
            self._request("GET", "/v1/sentinel/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sentinel_scan(
        self,
        *,
        workspace_root: str | None = None,
        repo_path: str | None = None,
        baseline_ref: str | None = None,
        baseline_yamls: dict[str, str] | None = None,
        include_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelScanResponse:
        body: dict[str, Any] = {"include_provenance": include_provenance}
        if workspace_root is not None:
            body["workspace_root"] = workspace_root
        if repo_path is not None:
            body["repo_path"] = repo_path
        if baseline_ref is not None:
            body["baseline_ref"] = baseline_ref
        if baseline_yamls is not None:
            body["baseline_yamls"] = baseline_yamls
        return SentinelScanResponse.model_validate(
            self._request("POST", "/v1/sentinel/scan", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sentinel_bundle(
        self,
        *,
        include_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelBundleResponse:
        return SentinelBundleResponse.model_validate(
            self._request(
                "GET",
                "/v1/sentinel/bundle",
                params={"include_provenance": include_provenance},
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def sentinel_incidents(
        self,
        *,
        outcome: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelIncidentsResponse:
        params = {"outcome": outcome} if outcome is not None else None
        return SentinelIncidentsResponse.model_validate(
            self._request("GET", "/v1/sentinel/incidents", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sentinel_incident_get(
        self,
        incident_id: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelIncidentResponse:
        return SentinelIncidentResponse.model_validate(
            self._request("GET", f"/v1/sentinel/incidents/{incident_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Sessions ---

    def sessions_create(
        self,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        purpose: str = "analytics",
        attention_budget_max: int = 5,
        max_proposals_per_turn: int = 2,
        preferences: dict[str, Any] | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionResponse:
        body: dict[str, Any] = {
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "purpose": purpose,
            "attention_budget_max": attention_budget_max,
            "max_proposals_per_turn": max_proposals_per_turn,
            "preferences": dict(preferences or {}),
        }
        if delegation_chain is not None:
            body["delegation_chain"] = delegation_chain
        return SessionResponse.model_validate(
            self._request("POST", "/v1/sessions", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SessionListResponse:
        return SessionListResponse.model_validate(
            self._request("GET", "/v1/sessions", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_get(self, session_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SessionResponse:
        return SessionResponse.model_validate(
            self._request("GET", f"/v1/sessions/{session_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_turn(
        self,
        session_id: str,
        *,
        question: str | None = None,
        concept_id: str | None = None,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        allow_cross_org: bool | None = None,
        purpose: str | None = None,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_fields: Sequence[str] | None = None,
        requested_epistemic_label: str | None = None,
        proactive_signals: list[dict[str, Any]] | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        required_boundary: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionTurnResponse:
        body: dict[str, Any] = {
            "group_by": list(group_by or ()),
            "filters": dict(filters or {}),
            "requested_fields": list(requested_fields or ()),
            "proactive_signals": list(proactive_signals or ()),
        }
        if question is not None:
            body["question"] = question
        if concept_id is not None:
            body["concept_id"] = concept_id
        if user_id is not None:
            body["user_id"] = user_id
        if role is not None:
            body["role"] = role
        if org_id is not None:
            body["org_id"] = org_id
        if allow_cross_org is not None:
            body["allow_cross_org"] = allow_cross_org
        if purpose is not None:
            body["purpose"] = purpose
        if requested_epistemic_label is not None:
            body["requested_epistemic_label"] = requested_epistemic_label
        if delegation_chain is not None:
            body["delegation_chain"] = delegation_chain
        if required_boundary is not None:
            body["required_boundary"] = required_boundary
        return SessionTurnResponse.model_validate(
            self._request("POST", f"/v1/sessions/{session_id}/turns", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_revoke(
        self,
        session_id: str,
        *,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        reason: str = "revoked_mid_session",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionRevokeResponse:
        body: dict[str, Any] = {"reason": reason}
        if user_id is not None:
            body["user_id"] = user_id
        if role is not None:
            body["role"] = role
        if org_id is not None:
            body["org_id"] = org_id
        return SessionRevokeResponse.model_validate(
            self._request("POST", f"/v1/sessions/{session_id}/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_proposal(
        self,
        session_id: str,
        *,
        concept_id: str,
        what_changed: str,
        origin: str = "ENABLED_SIGNAL",
        signal_key: str | None = None,
        source_ref: str = "manual",
        facts: Sequence[str] | None = None,
        inferences: Sequence[str] | None = None,
        next_safe_step: str = "Review attested metrics and confirm before taking external action.",
        target_scope: str = "",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionProposalResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "origin": origin,
            "what_changed": what_changed,
            "source_ref": source_ref,
            "facts": list(facts or ()),
            "inferences": list(inferences or ()),
            "next_safe_step": next_safe_step,
            "target_scope": target_scope,
        }
        if signal_key is not None:
            body["signal_key"] = signal_key
        return SessionProposalResponse.model_validate(
            self._request("POST", f"/v1/sessions/{session_id}/proposals", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_proposal_control(
        self,
        session_id: str,
        proposal_id: str,
        action: str,
        *,
        actor_id: str | None = None,
        note: str | None = None,
        defer_turns: int = 1,
        scope: str = "signal",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionProposalControlResponse:
        body: dict[str, Any] = {
            "action": action,
            "defer_turns": defer_turns,
            "scope": scope,
        }
        if actor_id is not None:
            body["actor_id"] = actor_id
        if note is not None:
            body["note"] = note
        return SessionProposalControlResponse.model_validate(
            self._request("POST", f"/v1/sessions/{session_id}/proposals/{proposal_id}/control", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def sessions_attach_plane(
        self,
        session_id: str,
        plane_name: str,
        data: dict[str, Any] | None = None,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionPlaneResponse:
        return SessionPlaneResponse.model_validate(
            self._request(
                "POST",
                f"/v1/sessions/{session_id}/planes/{plane_name}",
                json_body={"data": dict(data or {})},
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def sessions_detach_plane(
        self,
        session_id: str,
        plane_name: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionPlaneResponse:
        return SessionPlaneResponse.model_validate(
            self._request(
                "DELETE",
                f"/v1/sessions/{session_id}/planes/{plane_name}",
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def sessions_receipts(
        self,
        session_id: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionReceiptsResponse:
        return SessionReceiptsResponse.model_validate(
            self._request("GET", f"/v1/sessions/{session_id}/receipts", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Exchange & Delegation ---

    def exchange_issue(
        self,
        concept_id: str,
        audience_org_id: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        assertions: Sequence[dict[str, Any]] | None = None,
        disclosed_aggregates: dict[str, Any] | None = None,
        disclosure_mode: str = "aggregate_and_threshold",
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_epistemic_label: str | None = None,
        ttl_seconds: int = 3600,
        raw_rows: list[dict[str, Any]] | None = None,
        extra_metrics: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeIssueResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "audience_org_id": audience_org_id,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "assertions": list(assertions or ()),
            "disclosed_aggregates": disclosed_aggregates,
            "disclosure_mode": disclosure_mode,
            "group_by": list(group_by or ()),
            "filters": dict(filters or {}),
            "requested_epistemic_label": requested_epistemic_label,
            "ttl_seconds": ttl_seconds,
            "raw_rows": raw_rows,
            "extra_metrics": extra_metrics,
        }
        return ExchangeIssueResponse.model_validate(
            self._request("POST", "/v1/exchange/issue", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def exchange_verify(
        self,
        packet: dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str | None = None,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        expected_audience_org_id: str | None = None,
        require_measured: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeVerifyResponse:
        body = {
            "packet": packet,
            "pinned_issuer_public_key_b64": pinned_issuer_public_key_b64,
            "expected_okf_sha256": expected_okf_sha256,
            "expected_ossie_sha256": expected_ossie_sha256,
            "expected_audience_org_id": expected_audience_org_id,
            "require_measured": require_measured,
        }
        return ExchangeVerifyResponse.model_validate(
            self._request("POST", "/v1/exchange/verify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def exchange_countersign(
        self,
        packet: dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str | None = None,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        require_measured: bool = False,
        receiver_org_id: str = "org-eu",
        acceptance_note: str = "Verified offline and accepted.",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeCountersignResponse:
        body = {
            "packet": packet,
            "pinned_issuer_public_key_b64": pinned_issuer_public_key_b64,
            "expected_okf_sha256": expected_okf_sha256,
            "expected_ossie_sha256": expected_ossie_sha256,
            "require_measured": require_measured,
            "receiver_org_id": receiver_org_id,
            "acceptance_note": acceptance_note,
        }
        return ExchangeCountersignResponse.model_validate(
            self._request("POST", "/v1/exchange/countersign", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def exchange_revoke(
        self,
        *,
        claim_id: str | None = None,
        key_id: str | None = None,
        reason: str = "revoked_by_issuer",
        revoked_by: str = "admin",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeRevokeResponse:
        body = {
            "claim_id": claim_id,
            "key_id": key_id,
            "reason": reason,
            "revoked_by": revoked_by,
        }
        return ExchangeRevokeResponse.model_validate(
            self._request("POST", "/v1/exchange/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def delegation_issue(
        self,
        subject_id: str,
        *,
        issuer_id: str = "orchestrator",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allowed_concepts: Sequence[str] | None = None,
        execution_boundary: str = "read_only",
        max_calls: int = 10,
        max_depth: int = 3,
        ttl_seconds: int = 3600,
        expires_at: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationIssueResponse:
        body: dict[str, Any] = {
            "issuer_id": issuer_id,
            "subject_id": subject_id,
            "role": role,
            "org_id": org_id,
            "allowed_concepts": list(allowed_concepts) if allowed_concepts is not None else ["concept.net_revenue"],
            "execution_boundary": execution_boundary,
            "max_calls": max_calls,
            "max_depth": max_depth,
            "ttl_seconds": ttl_seconds,
        }
        if expires_at is not None:
            body["expires_at"] = expires_at
        return DelegationIssueResponse.model_validate(
            self._request("POST", "/v1/delegation/issue", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def delegation_attenuate(
        self,
        parent_chain: list[dict[str, Any]] | str | dict[str, Any],
        subject_id: str,
        *,
        allowed_concepts: Sequence[str] | None = None,
        org_id: str | None = None,
        role: str | None = None,
        execution_boundary: str | None = None,
        max_calls: int | None = None,
        max_depth: int | None = None,
        ttl_seconds: int | None = None,
        expires_at: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationIssueResponse:
        body: dict[str, Any] = {
            "parent_chain": parent_chain,
            "subject_id": subject_id,
        }
        if allowed_concepts is not None:
            body["allowed_concepts"] = list(allowed_concepts)
        if org_id is not None:
            body["org_id"] = org_id
        if role is not None:
            body["role"] = role
        if execution_boundary is not None:
            body["execution_boundary"] = execution_boundary
        if max_calls is not None:
            body["max_calls"] = max_calls
        if max_depth is not None:
            body["max_depth"] = max_depth
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        if expires_at is not None:
            body["expires_at"] = expires_at
        return DelegationIssueResponse.model_validate(
            self._request("POST", "/v1/delegation/attenuate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def delegation_verify(
        self,
        chain: list[dict[str, Any]] | str | dict[str, Any],
        *,
        concept_id: str | None = None,
        org_id: str | None = None,
        required_boundary: str | None = None,
        consume_call: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationVerifyResponse:
        body = {
            "chain": chain,
            "concept_id": concept_id,
            "org_id": org_id,
            "required_boundary": required_boundary,
            "consume_call": consume_call,
        }
        return DelegationVerifyResponse.model_validate(
            self._request("POST", "/v1/delegation/verify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def delegation_revoke(
        self,
        token_id: str,
        *,
        reason: str = "revoked_by_authority",
        revoked_by: str = "admin",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationRevokeResponse:
        body = {
            "token_id": token_id,
            "reason": reason,
            "revoked_by": revoked_by,
        }
        return DelegationRevokeResponse.model_validate(
            self._request("POST", "/v1/delegation/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Compliance & Replay ---

    def compliance_matrix(
        self,
        *,
        frameworks: Sequence[str] | str | None = None,
        run_eval: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceMatrixResponse:
        params: dict[str, Any] = {"run_eval": run_eval}
        if frameworks is not None:
            params["frameworks"] = frameworks if isinstance(frameworks, str) else ",".join(frameworks)
        return ComplianceMatrixResponse.model_validate(
            self._request("GET", "/v1/compliance/matrix", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def compliance_certify(
        self,
        *,
        frameworks: Sequence[str] | None = None,
        run_eval: bool = False,
        include_tee: bool = False,
        include_html_dossier: bool = True,
        clinical_evidence: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceCertifyResponse:
        body = {
            "frameworks": list(frameworks) if frameworks is not None else None,
            "run_eval": run_eval,
            "include_tee": include_tee,
            "include_html_dossier": include_html_dossier,
            "clinical_evidence": clinical_evidence,
        }
        return ComplianceCertifyResponse.model_validate(
            self._request("POST", "/v1/compliance/certify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def compliance_verify_bundle(
        self,
        bundle: dict[str, Any],
        *,
        require_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceVerifyBundleResponse:
        return ComplianceVerifyBundleResponse.model_validate(
            self._request(
                "POST",
                "/v1/compliance/verify-bundle",
                params={"require_provenance": require_provenance},
                json_body=bundle,
                traceparent=traceparent,
                tenant_id=tenant_id,
                headers=headers,
            ).json()
        )

    def replay_simulate(
        self,
        *,
        traces: list[dict[str, Any]] | None = None,
        candidate_okf_policies: dict[str, str] | None = None,
        candidate_ossie_yamls: dict[str, str] | None = None,
        rbac_overrides: dict[str, list[str]] | None = None,
        staleness_overrides: dict[str, int] | None = None,
        forbidden_fields_overrides: dict[str, list[str]] | None = None,
        auto_reattest_candidate: bool = True,
        allow_synthetic_baseline: bool = True,
        limit: int | None = None,
        finance_age_hours: float = 2.0,
        inventory_age_hours: float = 1.5,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ReplaySimulateResponse:
        body: dict[str, Any] = {
            "traces": traces,
            "candidate_okf_policies": dict(candidate_okf_policies or {}),
            "candidate_ossie_yamls": dict(candidate_ossie_yamls or {}),
            "rbac_overrides": dict(rbac_overrides or {}),
            "staleness_overrides": dict(staleness_overrides or {}),
            "forbidden_fields_overrides": dict(forbidden_fields_overrides or {}),
            "auto_reattest_candidate": auto_reattest_candidate,
            "allow_synthetic_baseline": allow_synthetic_baseline,
            "limit": limit,
            "finance_age_hours": finance_age_hours,
            "inventory_age_hours": inventory_age_hours,
        }
        return ReplaySimulateResponse.model_validate(
            self._request("POST", "/v1/replay/simulate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Federation Witness Mesh ---

    def jwks(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> JWKSetResponse:
        return JWKSetResponse.model_validate(
            self._request("GET", "/.well-known/trustplane-keys.json", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federation_peers(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> FederationPeersResponse:
        return FederationPeersResponse.model_validate(
            self._request("GET", "/v1/federation/peers", traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federation_register_peer(
        self,
        node_id: str,
        endpoint_url: str,
        public_key_b64: str,
        *,
        org_id: str = "org-us",
        key_id: str | None = None,
        handshake: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationPeerEnrollResponse:
        body = {
            "node_id": node_id,
            "endpoint_url": endpoint_url,
            "public_key_b64": public_key_b64,
            "org_id": org_id,
            "key_id": key_id,
            "handshake": handshake,
            "metadata": dict(metadata or {}),
        }
        return FederationPeerEnrollResponse.model_validate(
            self._request("POST", "/v1/federation/peers", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federation_witness(
        self,
        checkpoint: dict[str, Any] | None = None,
        *,
        quorum_required: int | None = None,
        action: str | None = None,
        payload: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationWitnessResponse:
        if payload is not None:
            body = dict(payload)
        else:
            body = {}
            if checkpoint is not None:
                body["checkpoint"] = checkpoint
            if quorum_required is not None:
                body["quorum_required"] = quorum_required
            if action is not None:
                body["action"] = action
        return FederationWitnessResponse.model_validate(
            self._request("POST", "/v1/federation/witness", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federation_verify_witness(
        self,
        checkpoint: dict[str, Any],
        *,
        trusted_peers: dict[str, str] | list[dict[str, Any]] | None = None,
        prior_checkpoints: list[dict[str, Any]] | None = None,
        quorum_required: int | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationVerifyWitnessResponse:
        body: dict[str, Any] = {"checkpoint": checkpoint}
        if trusted_peers is not None:
            body["trusted_peers"] = trusted_peers
        if prior_checkpoints is not None:
            body["prior_checkpoints"] = prior_checkpoints
        if quorum_required is not None:
            body["quorum_required"] = quorum_required
        return FederationVerifyWitnessResponse.model_validate(
            self._request("POST", "/v1/federation/verify-witness", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def federation_gossip_crl(
        self,
        *,
        action: str | None = None,
        revocations: list[dict[str, Any]] | None = None,
        envelope: dict[str, Any] | None = None,
        lamport_seq: int | None = None,
        nonce: str | None = None,
        issued_at_utc: str | None = None,
        payload: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationGossipCRLResponse:
        if payload is not None:
            body = dict(payload)
        elif envelope is not None:
            body = {"envelope": envelope}
        else:
            body = {}
            if action is not None:
                body["action"] = action
            if revocations is not None:
                body["revocations"] = revocations
            if lamport_seq is not None:
                body["lamport_seq"] = lamport_seq
            if nonce is not None:
                body["nonce"] = nonce
            if issued_at_utc is not None:
                body["issued_at_utc"] = issued_at_utc
        return FederationGossipCRLResponse.model_validate(
            self._request("POST", "/v1/federation/gossip-crl", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    # --- Streaming Semantic Guard ---

    def stream_govern_sync(
        self,
        *,
        chunks: Sequence[Any] | None = None,
        stream_type: str = "token",
        stream_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        concept_id: str | None = None,
        execution_boundary: str = "read_only",
        allowed_tool_names: Sequence[str] | None = None,
        max_chunks: int = 1000,
        max_attention_units: int | None = None,
        attention_budget_max: int | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        redact_pii: bool = True,
        enforce_attestation: bool = True,
        actuator_bounds: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> StreamGovernResponse:
        body = _build_stream_govern_payload(
            chunks=chunks,
            stream_type=stream_type,
            stream_id=stream_id,
            user_id=user_id,
            role=role,
            org_id=org_id,
            allow_cross_org=allow_cross_org,
            concept_id=concept_id,
            execution_boundary=execution_boundary,
            allowed_tool_names=allowed_tool_names,
            max_chunks=max_chunks,
            max_attention_units=max_attention_units,
            attention_budget_max=attention_budget_max,
            delegation_chain=delegation_chain,
            redact_pii=redact_pii,
            enforce_attestation=enforce_attestation,
            actuator_bounds=actuator_bounds,
            stream=False,
        )
        return StreamGovernResponse.model_validate(
            self._request("POST", "/v1/stream/govern", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers).json()
        )

    def stream_govern(
        self,
        *,
        chunks: Sequence[Any] | None = None,
        stream_type: str = "token",
        stream_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        concept_id: str | None = None,
        execution_boundary: str = "read_only",
        allowed_tool_names: Sequence[str] | None = None,
        max_chunks: int = 1000,
        max_attention_units: int | None = None,
        attention_budget_max: int | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        redact_pii: bool = True,
        enforce_attestation: bool = True,
        actuator_bounds: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> Iterator[StreamEvent]:
        body = _build_stream_govern_payload(
            chunks=chunks,
            stream_type=stream_type,
            stream_id=stream_id,
            user_id=user_id,
            role=role,
            org_id=org_id,
            allow_cross_org=allow_cross_org,
            concept_id=concept_id,
            execution_boundary=execution_boundary,
            allowed_tool_names=allowed_tool_names,
            max_chunks=max_chunks,
            max_attention_units=max_attention_units,
            attention_budget_max=attention_budget_max,
            delegation_chain=delegation_chain,
            redact_pii=redact_pii,
            enforce_attestation=enforce_attestation,
            actuator_bounds=actuator_bounds,
            stream=True,
        )
        client = self._get_client()
        url = self._url("/v1/stream/govern")
        req_headers = self._build_headers(
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
            accept="text/event-stream",
        )
        attempts = self.max_retries + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                with client.stream("POST", url, headers=req_headers, json=body) as resp:
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < attempts - 1:
                        time.sleep(self.retry_backoff_seconds * (attempt + 1))
                        continue
                    if resp.status_code >= 400:
                        raw = resp.read()
                        err_body = _parse_json_dict(raw)
                        raise TrustPlaneError(
                            resp.status_code,
                            str(err_body.get("detail") or err_body.get("reason") or f"HTTP {resp.status_code}"),
                            err_body,
                        )
                    ev_name = "message"
                    data_lines: list[str] = []
                    for line in resp.iter_lines():
                        if line == "":
                            if data_lines:
                                yield _parse_sse_block(ev_name, data_lines)
                            ev_name = "message"
                            data_lines = []
                            continue
                        if line.startswith(":"):
                            continue
                        if line.startswith("event:"):
                            ev_name = line[6:].strip() or "message"
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
                    if data_lines:
                        yield _parse_sse_block(ev_name, data_lines)
                    return
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    time.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc


class AsyncTrustPlaneClient(_BaseTrustPlaneClient):
    """Asynchronous typed client for the Semantic Trust Plane API."""

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            kwargs: dict[str, Any] = {"timeout": self.timeout, "trust_env": False}
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> AsyncTrustPlaneClient:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        client = self._get_client()
        url = self._url(path)
        req_headers = self._build_headers(
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        attempts = self.max_retries + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                resp = await client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=req_headers,
                )
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < attempts - 1:
                    await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                if resp.status_code >= 400:
                    raise _parse_response_error(resp)
                return resp
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    # --- Health & Ops ---

    async def health(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealthResponse:
        resp = await self._request("GET", "/health", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return HealthResponse.model_validate(resp.json())

    async def healthz(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealthzResponse:
        resp = await self._request("GET", "/healthz", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return HealthzResponse.model_validate(resp.json())

    async def readyz(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ReadyzResponse:
        resp = await self._request("GET", "/readyz", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ReadyzResponse.model_validate(resp.json())

    async def metrics(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> str:
        resp = await self._request("GET", "/metrics", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return resp.text

    async def ops_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsStatusResponse:
        resp = await self._request("GET", "/v1/ops/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OpsStatusResponse.model_validate(resp.json())

    async def ops_keys(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsKeysResponse:
        resp = await self._request("GET", "/v1/ops/keys", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OpsKeysResponse.model_validate(resp.json())

    async def ops_keys_rotate(
        self,
        *,
        new_kid: str | None = None,
        key_tenant_id: str = "default",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsKeyRotateResponse:
        body: dict[str, Any] = {"tenant_id": key_tenant_id}
        if new_kid is not None:
            body["new_kid"] = new_kid
        resp = await self._request("POST", "/v1/ops/keys/rotate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OpsKeyRotateResponse.model_validate(resp.json())

    async def ops_tenants(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> OpsTenantsResponse:
        resp = await self._request("GET", "/v1/ops/tenants", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OpsTenantsResponse.model_validate(resp.json())

    async def ops_tenants_upsert(
        self,
        target_tenant_id: str,
        org_id: str,
        *,
        display_name: str = "",
        status: str = "ACTIVE",
        config: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsTenantUpsertResponse:
        resp = await self._request(
            "POST",
            "/v1/ops/tenants",
            json_body={
                "tenant_id": target_tenant_id,
                "org_id": org_id,
                "display_name": display_name,
                "status": status,
                "config": dict(config or {}),
            },
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return OpsTenantUpsertResponse.model_validate(resp.json())

    async def ops_plugins(
        self,
        *,
        group: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OpsPluginsResponse:
        params = {"group": group} if group is not None else None
        resp = await self._request("GET", "/v1/ops/plugins", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OpsPluginsResponse.model_validate(resp.json())

    # --- Core Semantic & Query ---

    async def concepts(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[ConceptSummary]:
        resp = await self._request("GET", "/v1/concepts", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return [ConceptSummary.model_validate(item) for item in resp.json()]

    async def verify(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> VerifyResponse:
        resp = await self._request("GET", "/v1/verify", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return VerifyResponse.model_validate(resp.json())

    async def observatory(
        self,
        *,
        workspace_root: str | None = None,
        include_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ObservatoryResponse:
        params: dict[str, Any] = {"include_provenance": include_provenance}
        if workspace_root is not None:
            params["workspace_root"] = workspace_root
        resp = await self._request("GET", "/v1/workspace/observatory", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ObservatoryResponse.model_validate(resp.json())

    async def graph(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> LineageGraphResponse:
        resp = await self._request("GET", "/v1/graph", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return LineageGraphResponse.model_validate(resp.json())

    async def compile(
        self,
        concept_id: str,
        *,
        dialect: str = "bigquery",
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> CompileResponse:
        body = {
            "concept_id": concept_id,
            "dialect": dialect,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "group_by": list(group_by) if group_by is not None else ["customer_segment"],
            "filters": dict(filters) if filters is not None else {"fiscal_quarter": "Q3-2026"},
        }
        resp = await self._request("POST", "/v1/compile", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return CompileResponse.model_validate(resp.json())

    async def issue_token(
        self,
        api_key: str,
        *,
        ttl_seconds: int = 3600,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> TokenResponse:
        resp = await self._request(
            "POST",
            "/v1/auth/token",
            json_body={"api_key": api_key, "ttl_seconds": ttl_seconds},
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return TokenResponse.model_validate(resp.json())

    async def query(
        self,
        concept_id: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_fields: Sequence[str] | None = None,
        requested_epistemic_label: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> QueryResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "group_by": list(group_by) if group_by is not None else ["customer_segment"],
            "filters": dict(filters) if filters is not None else {"fiscal_quarter": "Q3-2026"},
            "requested_fields": list(requested_fields or ()),
            "requested_epistemic_label": requested_epistemic_label,
        }
        resp = await self._request("POST", "/v1/query", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return QueryResponse.model_validate(resp.json())

    async def ask(
        self,
        question: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AskResponse:
        body = {
            "question": question,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        resp = await self._request("POST", "/v1/ask", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return AskResponse.model_validate(resp.json())

    async def receipts(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ReceiptListResponse:
        resp = await self._request("GET", "/v1/receipts", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ReceiptListResponse.model_validate(resp.json())

    async def receipts_bundle(
        self,
        *,
        include_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ReceiptBundleResponse:
        resp = await self._request(
            "GET",
            "/v1/receipts/bundle",
            params={"include_provenance": include_provenance},
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return ReceiptBundleResponse.model_validate(resp.json())

    async def provenance_verify(
        self,
        bundle: dict[str, Any],
        *,
        require_provenance: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ProvenanceVerifyResponse:
        resp = await self._request(
            "POST",
            "/v1/provenance/verify",
            params={"require_provenance": require_provenance},
            json_body=bundle,
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return ProvenanceVerifyResponse.model_validate(resp.json())

    async def warehouses_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> WarehousesStatusResponse:
        resp = await self._request("GET", "/v1/warehouses/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return WarehousesStatusResponse.model_validate(resp.json())

    async def federated_query(
        self,
        sub_queries: Sequence[dict[str, Any]],
        *,
        join_keys: Sequence[str] | None = None,
        join_type: str = "INNER",
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederatedQueryResponse:
        body = {
            "sub_queries": list(sub_queries),
            "join_keys": list(join_keys) if join_keys is not None else ["org_id"],
            "join_type": join_type,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        resp = await self._request("POST", "/v1/federated/query", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederatedQueryResponse.model_validate(resp.json())

    async def knowledge_federated_query(
        self,
        q: str,
        *,
        concept_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        top_k: int = 5,
        requested_epistemic_label: str | None = None,
        workspace_root: str | None = None,
        include_observatory: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederatedKnowledgeResponse:
        params: dict[str, Any] = {
            "q": q,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "top_k": top_k,
            "include_observatory": include_observatory,
        }
        if concept_id is not None:
            params["concept_id"] = concept_id
        if requested_epistemic_label is not None:
            params["requested_epistemic_label"] = requested_epistemic_label
        if workspace_root is not None:
            params["workspace_root"] = workspace_root
        resp = await self._request("GET", "/v1/knowledge/federated-query", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederatedKnowledgeResponse.model_validate(resp.json())

    async def eval_gate(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> EvalGateResponse:
        resp = await self._request("GET", "/v1/eval", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return EvalGateResponse.model_validate(resp.json())

    async def preflight(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> PreflightResponse:
        resp = await self._request("GET", "/v1/preflight", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return PreflightResponse.model_validate(resp.json())

    # --- Actions, Healing, Adapters, Proposals, Sentinel ---

    async def actions_draft(
        self,
        concept_id: str,
        action_type: str,
        target_system: str,
        target_resource_id: str,
        read_receipt_hash: str,
        *,
        proposed_changes: dict[str, Any] | None = None,
        action_params: dict[str, Any] | None = None,
        preconditions: Sequence[dict[str, Any]] | None = None,
        required_quorum: int = 2,
        required_roles: Sequence[str] | None = None,
        rationale: str = "",
        read_context: dict[str, Any] | None = None,
        user_id: str = "bob",
        role: str = "supply_chain_ops",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "concept_id": concept_id,
            "action_type": action_type,
            "target_system": target_system,
            "target_resource_id": target_resource_id,
            "read_receipt_hash": read_receipt_hash,
            "proposed_changes": dict(proposed_changes or {}),
            "action_params": dict(action_params or {}),
            "preconditions": list(preconditions or ()),
            "required_quorum": required_quorum,
            "required_roles": list(required_roles or ()),
            "rationale": rationale,
            "read_context": read_context,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
        }
        resp = await self._request("POST", "/v1/actions/draft", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ActionContractResponse.model_validate(resp.json())

    async def actions_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[ActionContractResponse]:
        resp = await self._request("GET", "/v1/actions", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return [ActionContractResponse.model_validate(item) for item in resp.json()]

    async def actions_get(self, contract_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ActionContractResponse:
        resp = await self._request("GET", f"/v1/actions/{contract_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ActionContractResponse.model_validate(resp.json())

    async def actions_sign(
        self,
        contract_id: str,
        *,
        signer_id: str,
        signer_role: str,
        meaning: str,
        org_id: str = "org-us",
        approve: bool = True,
        allow_cross_org: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "signer_id": signer_id,
            "signer_role": signer_role,
            "org_id": org_id,
            "approve": approve,
            "meaning": meaning,
            "allow_cross_org": allow_cross_org,
        }
        resp = await self._request("POST", f"/v1/actions/{contract_id}/sign", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ActionContractResponse.model_validate(resp.json())

    async def actions_execute(
        self,
        contract_id: str,
        *,
        executed_by: str = "system",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        resp = await self._request(
            "POST",
            f"/v1/actions/{contract_id}/execute",
            json_body={"executed_by": executed_by},
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return ActionContractResponse.model_validate(resp.json())

    async def actions_rollback(
        self,
        contract_id: str,
        *,
        rollback_token: str,
        actor_id: str,
        actor_role: str = "executive",
        reason: str = "",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ActionContractResponse:
        body = {
            "rollback_token": rollback_token,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "reason": reason,
        }
        resp = await self._request("POST", f"/v1/actions/{contract_id}/rollback", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ActionContractResponse.model_validate(resp.json())

    async def heal_propose(
        self,
        *,
        overrides: list[dict[str, Any]] | None = None,
        drift_diagnostics: list[dict[str, Any]] | None = None,
        target_concepts: list[str] | None = None,
        holdout_records: list[dict[str, Any]] | None = None,
        allow_metric_formula_change: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> HealProposalResponse:
        body = {
            "overrides": overrides,
            "drift_diagnostics": drift_diagnostics,
            "target_concepts": target_concepts,
            "holdout_records": holdout_records,
            "allow_metric_formula_change": allow_metric_formula_change,
        }
        resp = await self._request("POST", "/v1/heal/propose", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return HealProposalResponse.model_validate(resp.json())

    async def heal_promote(self, proposal_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> HealProposalResponse:
        resp = await self._request("POST", f"/v1/heal/{proposal_id}/promote", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return HealProposalResponse.model_validate(resp.json())

    async def adapters_import(
        self,
        source: str,
        *,
        format: str | None = None,
        fmt: str | None = None,
        domain: str = "analytics",
        owner: str = "data-platform@enterprise.local",
        out_root: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AdapterImportResponse:
        body: dict[str, Any] = {
            "format": format,
            "fmt": fmt,
            "source": source,
            "domain": domain,
            "owner": owner,
            "out_root": out_root,
        }
        resp = await self._request("POST", "/v1/adapters/import", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return AdapterImportResponse.model_validate(resp.json())

    async def adapters_export(
        self,
        *,
        format: str | None = None,
        fmt: str | None = None,
        concept_id: str | None = None,
        ossie_model: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AdapterExportResponse:
        body = {
            "format": format,
            "fmt": fmt,
            "concept_id": concept_id,
            "ossie_model": ossie_model,
        }
        resp = await self._request("POST", "/v1/adapters/export", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return AdapterExportResponse.model_validate(resp.json())

    async def proposals_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> list[OverrideProposalResponse]:
        resp = await self._request("GET", "/v1/proposals", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return [OverrideProposalResponse.model_validate(item) for item in resp.json()]

    async def proposals_export_dpo(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> ProposalsExportDPOResponse:
        resp = await self._request("GET", "/v1/proposals/export-dpo", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ProposalsExportDPOResponse.model_validate(resp.json())

    async def proposals_create(
        self,
        kind: str,
        concept_id: str,
        receipt_hash: str,
        proposed_by: str,
        summary: str,
        rationale: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OverrideProposalResponse:
        body = {
            "kind": kind,
            "concept_id": concept_id,
            "receipt_hash": receipt_hash,
            "proposed_by": proposed_by,
            "summary": summary,
            "rationale": rationale,
        }
        resp = await self._request("POST", "/v1/proposals", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OverrideProposalResponse.model_validate(resp.json())

    async def proposals_review(
        self,
        proposal_id: str,
        *,
        reviewer_id: str,
        reviewer_role: str,
        approve: bool,
        meaning: str,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> OverrideProposalResponse:
        body = {
            "reviewer_id": reviewer_id,
            "reviewer_role": reviewer_role,
            "approve": approve,
            "meaning": meaning,
        }
        resp = await self._request("POST", f"/v1/proposals/{proposal_id}/review", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return OverrideProposalResponse.model_validate(resp.json())

    async def sentinel_status(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SentinelStatusResponse:
        resp = await self._request("GET", "/v1/sentinel/status", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SentinelStatusResponse.model_validate(resp.json())

    async def sentinel_scan(
        self,
        *,
        workspace_root: str | None = None,
        repo_path: str | None = None,
        baseline_ref: str | None = None,
        baseline_yamls: dict[str, str] | None = None,
        include_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelScanResponse:
        body: dict[str, Any] = {"include_provenance": include_provenance}
        if workspace_root is not None:
            body["workspace_root"] = workspace_root
        if repo_path is not None:
            body["repo_path"] = repo_path
        if baseline_ref is not None:
            body["baseline_ref"] = baseline_ref
        if baseline_yamls is not None:
            body["baseline_yamls"] = baseline_yamls
        resp = await self._request("POST", "/v1/sentinel/scan", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SentinelScanResponse.model_validate(resp.json())

    async def sentinel_bundle(
        self,
        *,
        include_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelBundleResponse:
        resp = await self._request(
            "GET",
            "/v1/sentinel/bundle",
            params={"include_provenance": include_provenance},
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return SentinelBundleResponse.model_validate(resp.json())

    async def sentinel_incidents(
        self,
        *,
        outcome: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelIncidentsResponse:
        params = {"outcome": outcome} if outcome is not None else None
        resp = await self._request("GET", "/v1/sentinel/incidents", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SentinelIncidentsResponse.model_validate(resp.json())

    async def sentinel_incident_get(
        self,
        incident_id: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SentinelIncidentResponse:
        resp = await self._request("GET", f"/v1/sentinel/incidents/{incident_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SentinelIncidentResponse.model_validate(resp.json())

    # --- Sessions ---

    async def sessions_create(
        self,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        purpose: str = "analytics",
        attention_budget_max: int = 5,
        max_proposals_per_turn: int = 2,
        preferences: dict[str, Any] | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionResponse:
        body: dict[str, Any] = {
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "purpose": purpose,
            "attention_budget_max": attention_budget_max,
            "max_proposals_per_turn": max_proposals_per_turn,
            "preferences": dict(preferences or {}),
        }
        if delegation_chain is not None:
            body["delegation_chain"] = delegation_chain
        resp = await self._request("POST", "/v1/sessions", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionResponse.model_validate(resp.json())

    async def sessions_list(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SessionListResponse:
        resp = await self._request("GET", "/v1/sessions", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionListResponse.model_validate(resp.json())

    async def sessions_get(self, session_id: str, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> SessionResponse:
        resp = await self._request("GET", f"/v1/sessions/{session_id}", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionResponse.model_validate(resp.json())

    async def sessions_turn(
        self,
        session_id: str,
        *,
        question: str | None = None,
        concept_id: str | None = None,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        allow_cross_org: bool | None = None,
        purpose: str | None = None,
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_fields: Sequence[str] | None = None,
        requested_epistemic_label: str | None = None,
        proactive_signals: list[dict[str, Any]] | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        required_boundary: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionTurnResponse:
        body: dict[str, Any] = {
            "group_by": list(group_by or ()),
            "filters": dict(filters or {}),
            "requested_fields": list(requested_fields or ()),
            "proactive_signals": list(proactive_signals or ()),
        }
        if question is not None:
            body["question"] = question
        if concept_id is not None:
            body["concept_id"] = concept_id
        if user_id is not None:
            body["user_id"] = user_id
        if role is not None:
            body["role"] = role
        if org_id is not None:
            body["org_id"] = org_id
        if allow_cross_org is not None:
            body["allow_cross_org"] = allow_cross_org
        if purpose is not None:
            body["purpose"] = purpose
        if requested_epistemic_label is not None:
            body["requested_epistemic_label"] = requested_epistemic_label
        if delegation_chain is not None:
            body["delegation_chain"] = delegation_chain
        if required_boundary is not None:
            body["required_boundary"] = required_boundary
        resp = await self._request("POST", f"/v1/sessions/{session_id}/turns", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionTurnResponse.model_validate(resp.json())

    async def sessions_revoke(
        self,
        session_id: str,
        *,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        reason: str = "revoked_mid_session",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionRevokeResponse:
        body: dict[str, Any] = {"reason": reason}
        if user_id is not None:
            body["user_id"] = user_id
        if role is not None:
            body["role"] = role
        if org_id is not None:
            body["org_id"] = org_id
        resp = await self._request("POST", f"/v1/sessions/{session_id}/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionRevokeResponse.model_validate(resp.json())

    async def sessions_proposal(
        self,
        session_id: str,
        *,
        concept_id: str,
        what_changed: str,
        origin: str = "ENABLED_SIGNAL",
        signal_key: str | None = None,
        source_ref: str = "manual",
        facts: Sequence[str] | None = None,
        inferences: Sequence[str] | None = None,
        next_safe_step: str = "Review attested metrics and confirm before taking external action.",
        target_scope: str = "",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionProposalResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "origin": origin,
            "what_changed": what_changed,
            "source_ref": source_ref,
            "facts": list(facts or ()),
            "inferences": list(inferences or ()),
            "next_safe_step": next_safe_step,
            "target_scope": target_scope,
        }
        if signal_key is not None:
            body["signal_key"] = signal_key
        resp = await self._request("POST", f"/v1/sessions/{session_id}/proposals", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionProposalResponse.model_validate(resp.json())

    async def sessions_proposal_control(
        self,
        session_id: str,
        proposal_id: str,
        action: str,
        *,
        actor_id: str | None = None,
        note: str | None = None,
        defer_turns: int = 1,
        scope: str = "signal",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionProposalControlResponse:
        body: dict[str, Any] = {
            "action": action,
            "defer_turns": defer_turns,
            "scope": scope,
        }
        if actor_id is not None:
            body["actor_id"] = actor_id
        if note is not None:
            body["note"] = note
        resp = await self._request("POST", f"/v1/sessions/{session_id}/proposals/{proposal_id}/control", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionProposalControlResponse.model_validate(resp.json())

    async def sessions_attach_plane(
        self,
        session_id: str,
        plane_name: str,
        data: dict[str, Any] | None = None,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionPlaneResponse:
        resp = await self._request(
            "POST",
            f"/v1/sessions/{session_id}/planes/{plane_name}",
            json_body={"data": dict(data or {})},
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return SessionPlaneResponse.model_validate(resp.json())

    async def sessions_detach_plane(
        self,
        session_id: str,
        plane_name: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionPlaneResponse:
        resp = await self._request(
            "DELETE",
            f"/v1/sessions/{session_id}/planes/{plane_name}",
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return SessionPlaneResponse.model_validate(resp.json())

    async def sessions_receipts(
        self,
        session_id: str,
        *,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> SessionReceiptsResponse:
        resp = await self._request("GET", f"/v1/sessions/{session_id}/receipts", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return SessionReceiptsResponse.model_validate(resp.json())

    # --- Exchange & Delegation ---

    async def exchange_issue(
        self,
        concept_id: str,
        audience_org_id: str,
        *,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        assertions: Sequence[dict[str, Any]] | None = None,
        disclosed_aggregates: dict[str, Any] | None = None,
        disclosure_mode: str = "aggregate_and_threshold",
        group_by: Sequence[str] | None = None,
        filters: dict[str, str] | None = None,
        requested_epistemic_label: str | None = None,
        ttl_seconds: int = 3600,
        raw_rows: list[dict[str, Any]] | None = None,
        extra_metrics: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeIssueResponse:
        body: dict[str, Any] = {
            "concept_id": concept_id,
            "audience_org_id": audience_org_id,
            "user_id": user_id,
            "role": role,
            "org_id": org_id,
            "allow_cross_org": allow_cross_org,
            "assertions": list(assertions or ()),
            "disclosed_aggregates": disclosed_aggregates,
            "disclosure_mode": disclosure_mode,
            "group_by": list(group_by or ()),
            "filters": dict(filters or {}),
            "requested_epistemic_label": requested_epistemic_label,
            "ttl_seconds": ttl_seconds,
            "raw_rows": raw_rows,
            "extra_metrics": extra_metrics,
        }
        resp = await self._request("POST", "/v1/exchange/issue", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ExchangeIssueResponse.model_validate(resp.json())

    async def exchange_verify(
        self,
        packet: dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str | None = None,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        expected_audience_org_id: str | None = None,
        require_measured: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeVerifyResponse:
        body = {
            "packet": packet,
            "pinned_issuer_public_key_b64": pinned_issuer_public_key_b64,
            "expected_okf_sha256": expected_okf_sha256,
            "expected_ossie_sha256": expected_ossie_sha256,
            "expected_audience_org_id": expected_audience_org_id,
            "require_measured": require_measured,
        }
        resp = await self._request("POST", "/v1/exchange/verify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ExchangeVerifyResponse.model_validate(resp.json())

    async def exchange_countersign(
        self,
        packet: dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str | None = None,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        require_measured: bool = False,
        receiver_org_id: str = "org-eu",
        acceptance_note: str = "Verified offline and accepted.",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeCountersignResponse:
        body = {
            "packet": packet,
            "pinned_issuer_public_key_b64": pinned_issuer_public_key_b64,
            "expected_okf_sha256": expected_okf_sha256,
            "expected_ossie_sha256": expected_ossie_sha256,
            "require_measured": require_measured,
            "receiver_org_id": receiver_org_id,
            "acceptance_note": acceptance_note,
        }
        resp = await self._request("POST", "/v1/exchange/countersign", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ExchangeCountersignResponse.model_validate(resp.json())

    async def exchange_revoke(
        self,
        *,
        claim_id: str | None = None,
        key_id: str | None = None,
        reason: str = "revoked_by_issuer",
        revoked_by: str = "admin",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ExchangeRevokeResponse:
        body = {
            "claim_id": claim_id,
            "key_id": key_id,
            "reason": reason,
            "revoked_by": revoked_by,
        }
        resp = await self._request("POST", "/v1/exchange/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ExchangeRevokeResponse.model_validate(resp.json())

    async def delegation_issue(
        self,
        subject_id: str,
        *,
        issuer_id: str = "orchestrator",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allowed_concepts: Sequence[str] | None = None,
        execution_boundary: str = "read_only",
        max_calls: int = 10,
        max_depth: int = 3,
        ttl_seconds: int = 3600,
        expires_at: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationIssueResponse:
        body: dict[str, Any] = {
            "issuer_id": issuer_id,
            "subject_id": subject_id,
            "role": role,
            "org_id": org_id,
            "allowed_concepts": list(allowed_concepts) if allowed_concepts is not None else ["concept.net_revenue"],
            "execution_boundary": execution_boundary,
            "max_calls": max_calls,
            "max_depth": max_depth,
            "ttl_seconds": ttl_seconds,
        }
        if expires_at is not None:
            body["expires_at"] = expires_at
        resp = await self._request("POST", "/v1/delegation/issue", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return DelegationIssueResponse.model_validate(resp.json())

    async def delegation_attenuate(
        self,
        parent_chain: list[dict[str, Any]] | str | dict[str, Any],
        subject_id: str,
        *,
        allowed_concepts: Sequence[str] | None = None,
        org_id: str | None = None,
        role: str | None = None,
        execution_boundary: str | None = None,
        max_calls: int | None = None,
        max_depth: int | None = None,
        ttl_seconds: int | None = None,
        expires_at: str | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationIssueResponse:
        body: dict[str, Any] = {
            "parent_chain": parent_chain,
            "subject_id": subject_id,
        }
        if allowed_concepts is not None:
            body["allowed_concepts"] = list(allowed_concepts)
        if org_id is not None:
            body["org_id"] = org_id
        if role is not None:
            body["role"] = role
        if execution_boundary is not None:
            body["execution_boundary"] = execution_boundary
        if max_calls is not None:
            body["max_calls"] = max_calls
        if max_depth is not None:
            body["max_depth"] = max_depth
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        if expires_at is not None:
            body["expires_at"] = expires_at
        resp = await self._request("POST", "/v1/delegation/attenuate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return DelegationIssueResponse.model_validate(resp.json())

    async def delegation_verify(
        self,
        chain: list[dict[str, Any]] | str | dict[str, Any],
        *,
        concept_id: str | None = None,
        org_id: str | None = None,
        required_boundary: str | None = None,
        consume_call: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationVerifyResponse:
        body = {
            "chain": chain,
            "concept_id": concept_id,
            "org_id": org_id,
            "required_boundary": required_boundary,
            "consume_call": consume_call,
        }
        resp = await self._request("POST", "/v1/delegation/verify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return DelegationVerifyResponse.model_validate(resp.json())

    async def delegation_revoke(
        self,
        token_id: str,
        *,
        reason: str = "revoked_by_authority",
        revoked_by: str = "admin",
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> DelegationRevokeResponse:
        body = {
            "token_id": token_id,
            "reason": reason,
            "revoked_by": revoked_by,
        }
        resp = await self._request("POST", "/v1/delegation/revoke", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return DelegationRevokeResponse.model_validate(resp.json())

    # --- Compliance & Replay ---

    async def compliance_matrix(
        self,
        *,
        frameworks: Sequence[str] | str | None = None,
        run_eval: bool = False,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceMatrixResponse:
        params: dict[str, Any] = {"run_eval": run_eval}
        if frameworks is not None:
            params["frameworks"] = frameworks if isinstance(frameworks, str) else ",".join(frameworks)
        resp = await self._request("GET", "/v1/compliance/matrix", params=params, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ComplianceMatrixResponse.model_validate(resp.json())

    async def compliance_certify(
        self,
        *,
        frameworks: Sequence[str] | None = None,
        run_eval: bool = False,
        include_tee: bool = False,
        include_html_dossier: bool = True,
        clinical_evidence: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceCertifyResponse:
        body = {
            "frameworks": list(frameworks) if frameworks is not None else None,
            "run_eval": run_eval,
            "include_tee": include_tee,
            "include_html_dossier": include_html_dossier,
            "clinical_evidence": clinical_evidence,
        }
        resp = await self._request("POST", "/v1/compliance/certify", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ComplianceCertifyResponse.model_validate(resp.json())

    async def compliance_verify_bundle(
        self,
        bundle: dict[str, Any],
        *,
        require_provenance: bool = True,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ComplianceVerifyBundleResponse:
        resp = await self._request(
            "POST",
            "/v1/compliance/verify-bundle",
            params={"require_provenance": require_provenance},
            json_body=bundle,
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
        )
        return ComplianceVerifyBundleResponse.model_validate(resp.json())

    async def replay_simulate(
        self,
        *,
        traces: list[dict[str, Any]] | None = None,
        candidate_okf_policies: dict[str, str] | None = None,
        candidate_ossie_yamls: dict[str, str] | None = None,
        rbac_overrides: dict[str, list[str]] | None = None,
        staleness_overrides: dict[str, int] | None = None,
        forbidden_fields_overrides: dict[str, list[str]] | None = None,
        auto_reattest_candidate: bool = True,
        allow_synthetic_baseline: bool = True,
        limit: int | None = None,
        finance_age_hours: float = 2.0,
        inventory_age_hours: float = 1.5,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> ReplaySimulateResponse:
        body: dict[str, Any] = {
            "traces": traces,
            "candidate_okf_policies": dict(candidate_okf_policies or {}),
            "candidate_ossie_yamls": dict(candidate_ossie_yamls or {}),
            "rbac_overrides": dict(rbac_overrides or {}),
            "staleness_overrides": dict(staleness_overrides or {}),
            "forbidden_fields_overrides": dict(forbidden_fields_overrides or {}),
            "auto_reattest_candidate": auto_reattest_candidate,
            "allow_synthetic_baseline": allow_synthetic_baseline,
            "limit": limit,
            "finance_age_hours": finance_age_hours,
            "inventory_age_hours": inventory_age_hours,
        }
        resp = await self._request("POST", "/v1/replay/simulate", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return ReplaySimulateResponse.model_validate(resp.json())

    # --- Federation Witness Mesh ---

    async def jwks(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> JWKSetResponse:
        resp = await self._request("GET", "/.well-known/trustplane-keys.json", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return JWKSetResponse.model_validate(resp.json())

    async def federation_peers(self, *, traceparent: str | None = None, tenant_id: str | None = None, headers: dict[str, str] | None = None) -> FederationPeersResponse:
        resp = await self._request("GET", "/v1/federation/peers", traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederationPeersResponse.model_validate(resp.json())

    async def federation_register_peer(
        self,
        node_id: str,
        endpoint_url: str,
        public_key_b64: str,
        *,
        org_id: str = "org-us",
        key_id: str | None = None,
        handshake: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationPeerEnrollResponse:
        body = {
            "node_id": node_id,
            "endpoint_url": endpoint_url,
            "public_key_b64": public_key_b64,
            "org_id": org_id,
            "key_id": key_id,
            "handshake": handshake,
            "metadata": dict(metadata or {}),
        }
        resp = await self._request("POST", "/v1/federation/peers", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederationPeerEnrollResponse.model_validate(resp.json())

    async def federation_witness(
        self,
        checkpoint: dict[str, Any] | None = None,
        *,
        quorum_required: int | None = None,
        action: str | None = None,
        payload: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationWitnessResponse:
        if payload is not None:
            body = dict(payload)
        else:
            body = {}
            if checkpoint is not None:
                body["checkpoint"] = checkpoint
            if quorum_required is not None:
                body["quorum_required"] = quorum_required
            if action is not None:
                body["action"] = action
        resp = await self._request("POST", "/v1/federation/witness", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederationWitnessResponse.model_validate(resp.json())

    async def federation_verify_witness(
        self,
        checkpoint: dict[str, Any],
        *,
        trusted_peers: dict[str, str] | list[dict[str, Any]] | None = None,
        prior_checkpoints: list[dict[str, Any]] | None = None,
        quorum_required: int | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationVerifyWitnessResponse:
        body: dict[str, Any] = {"checkpoint": checkpoint}
        if trusted_peers is not None:
            body["trusted_peers"] = trusted_peers
        if prior_checkpoints is not None:
            body["prior_checkpoints"] = prior_checkpoints
        if quorum_required is not None:
            body["quorum_required"] = quorum_required
        resp = await self._request("POST", "/v1/federation/verify-witness", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederationVerifyWitnessResponse.model_validate(resp.json())

    async def federation_gossip_crl(
        self,
        *,
        action: str | None = None,
        revocations: list[dict[str, Any]] | None = None,
        envelope: dict[str, Any] | None = None,
        lamport_seq: int | None = None,
        nonce: str | None = None,
        issued_at_utc: str | None = None,
        payload: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> FederationGossipCRLResponse:
        if payload is not None:
            body = dict(payload)
        elif envelope is not None:
            body = {"envelope": envelope}
        else:
            body = {}
            if action is not None:
                body["action"] = action
            if revocations is not None:
                body["revocations"] = revocations
            if lamport_seq is not None:
                body["lamport_seq"] = lamport_seq
            if nonce is not None:
                body["nonce"] = nonce
            if issued_at_utc is not None:
                body["issued_at_utc"] = issued_at_utc
        resp = await self._request("POST", "/v1/federation/gossip-crl", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return FederationGossipCRLResponse.model_validate(resp.json())

    # --- Streaming Semantic Guard ---

    async def astream_govern_sync(
        self,
        *,
        chunks: Sequence[Any] | None = None,
        stream_type: str = "token",
        stream_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        concept_id: str | None = None,
        execution_boundary: str = "read_only",
        allowed_tool_names: Sequence[str] | None = None,
        max_chunks: int = 1000,
        max_attention_units: int | None = None,
        attention_budget_max: int | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        redact_pii: bool = True,
        enforce_attestation: bool = True,
        actuator_bounds: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> StreamGovernResponse:
        body = _build_stream_govern_payload(
            chunks=chunks,
            stream_type=stream_type,
            stream_id=stream_id,
            user_id=user_id,
            role=role,
            org_id=org_id,
            allow_cross_org=allow_cross_org,
            concept_id=concept_id,
            execution_boundary=execution_boundary,
            allowed_tool_names=allowed_tool_names,
            max_chunks=max_chunks,
            max_attention_units=max_attention_units,
            attention_budget_max=attention_budget_max,
            delegation_chain=delegation_chain,
            redact_pii=redact_pii,
            enforce_attestation=enforce_attestation,
            actuator_bounds=actuator_bounds,
            stream=False,
        )
        resp = await self._request("POST", "/v1/stream/govern", json_body=body, traceparent=traceparent, tenant_id=tenant_id, headers=headers)
        return StreamGovernResponse.model_validate(resp.json())

    stream_govern_sync = astream_govern_sync

    async def astream_govern(
        self,
        *,
        chunks: Sequence[Any] | None = None,
        stream_type: str = "token",
        stream_id: str | None = None,
        user_id: str = "alice",
        role: str = "finance_analyst",
        org_id: str = "org-us",
        allow_cross_org: bool = False,
        concept_id: str | None = None,
        execution_boundary: str = "read_only",
        allowed_tool_names: Sequence[str] | None = None,
        max_chunks: int = 1000,
        max_attention_units: int | None = None,
        attention_budget_max: int | None = None,
        delegation_chain: list[dict[str, Any]] | str | None = None,
        redact_pii: bool = True,
        enforce_attestation: bool = True,
        actuator_bounds: dict[str, Any] | None = None,
        traceparent: str | None = None,
        tenant_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> AsyncIterator[StreamEvent]:
        body = _build_stream_govern_payload(
            chunks=chunks,
            stream_type=stream_type,
            stream_id=stream_id,
            user_id=user_id,
            role=role,
            org_id=org_id,
            allow_cross_org=allow_cross_org,
            concept_id=concept_id,
            execution_boundary=execution_boundary,
            allowed_tool_names=allowed_tool_names,
            max_chunks=max_chunks,
            max_attention_units=max_attention_units,
            attention_budget_max=attention_budget_max,
            delegation_chain=delegation_chain,
            redact_pii=redact_pii,
            enforce_attestation=enforce_attestation,
            actuator_bounds=actuator_bounds,
            stream=True,
        )
        client = self._get_client()
        url = self._url("/v1/stream/govern")
        req_headers = self._build_headers(
            traceparent=traceparent,
            tenant_id=tenant_id,
            headers=headers,
            accept="text/event-stream",
        )
        attempts = self.max_retries + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                async with client.stream("POST", url, headers=req_headers, json=body) as resp:
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < attempts - 1:
                        await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                        continue
                    if resp.status_code >= 400:
                        raw = await resp.aread()
                        err_body = _parse_json_dict(raw)
                        raise TrustPlaneError(
                            resp.status_code,
                            str(err_body.get("detail") or err_body.get("reason") or f"HTTP {resp.status_code}"),
                            err_body,
                        )
                    ev_name = "message"
                    data_lines: list[str] = []
                    async for line in resp.aiter_lines():
                        if line == "":
                            if data_lines:
                                yield _parse_sse_block(ev_name, data_lines)
                            ev_name = "message"
                            data_lines = []
                            continue
                        if line.startswith(":"):
                            continue
                        if line.startswith("event:"):
                            ev_name = line[6:].strip() or "message"
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
                    if data_lines:
                        yield _parse_sse_block(ev_name, data_lines)
                    return
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    stream_govern = astream_govern


__all__ = [
    "TrustPlaneError",
    "TrustPlaneClient",
    "AsyncTrustPlaneClient",
]
