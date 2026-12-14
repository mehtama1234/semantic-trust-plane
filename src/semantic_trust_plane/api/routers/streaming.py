from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse

from ...agent_runtime import AttentionBudget
from ...models import Principal
from ...streaming_guard import StreamGuardConfig, StreamingSemanticGuard
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import StreamGovernPayload

router = APIRouter(tags=["streaming"])


@router.post("/v1/stream/govern")
async def govern_stream(
    payload: StreamGovernPayload,
    traceparent: str = Header(default=""),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> Any:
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
    attention_budget = (
        AttentionBudget(max_proposals_per_session=payload.attention_budget_max)
        if payload.attention_budget_max is not None
        else None
    )
    try:
        cfg = StreamGuardConfig(
            stream_id=payload.stream_id or "",
            stream_type=payload.stream_type,
            principal=principal,
            concept_id=payload.concept_id,
            execution_boundary=payload.execution_boundary,
            allowed_tool_names=tuple(payload.allowed_tool_names),
            max_chunks=payload.max_chunks,
            attention_budget=attention_budget,
            max_attention_units=payload.max_attention_units,
            delegation_chain=payload.delegation_chain,
            delegation_manager=container.delegation_manager,
            claim_crl=container.claim_crl,
            redact_pii=payload.redact_pii,
            enforce_attestation=payload.enforce_attestation,
            actuator_bounds=payload.actuator_bounds,
            traceparent=traceparent,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    guard = StreamingSemanticGuard(
        cfg,
        repo_root=container.root,
        ledger=container.engine.ledger,
        signer=container.active_bundle_signer(),
        telemetry=container.telemetry,
    )

    if not payload.stream:
        if container.runtime_ops is not None:
            container.runtime_ops.register_stream(guard.stream_id, guard)
        try:
            chunks_out: list[dict[str, Any]] = []
            async for res in guard.intercept_stream(payload.chunks):
                chunks_out.append(res.to_dict())
            receipt = guard.finalize()
        finally:
            if container.runtime_ops is not None:
                container.runtime_ops.unregister_stream(guard.stream_id)
        return JSONResponse(
            content={"chunks": chunks_out, "receipt": receipt.to_dict()},
            headers={"traceparent": guard.traceparent},
        )

    def _sse_frame(event_name: str, data: dict[str, Any]) -> str:
        return f"event: {event_name}\ndata: {json.dumps(data)}\n\n"

    if container.runtime_ops is not None:
        container.runtime_ops.register_stream(guard.stream_id, guard)

    async def _sse_generator() -> Any:
        try:
            yield _sse_frame(
                "stream_started",
                {
                    "stream_id": guard.stream_id,
                    "stream_type": cfg.stream_type,
                    "execution_boundary": cfg.execution_boundary,
                    "traceparent": guard.traceparent,
                },
            )
            async for res in guard.intercept_stream(payload.chunks):
                yield _sse_frame("chunk", res.to_dict())
                if res.action == "ABORT":
                    yield _sse_frame(
                        "circuit_breaker",
                        {
                            "stream_id": guard.stream_id,
                            "seq": res.seq,
                            "kind": res.kind,
                            "abort_status": res.abort_status,
                            "abort_reason": res.abort_reason,
                            "violations": res.violations,
                            "traceparent": guard.traceparent,
                        },
                    )
            receipt = guard.finalize()
            yield _sse_frame("receipt_checkpoint", receipt.to_dict())
        finally:
            if container.runtime_ops is not None:
                container.runtime_ops.unregister_stream(guard.stream_id)

    return StreamingResponse(
        _sse_generator(),
        media_type="text/event-stream",
        headers={
            "traceparent": guard.traceparent,
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
