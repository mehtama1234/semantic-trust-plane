from __future__ import annotations

import json
import secrets
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .runtime_ops import RequestLatencyHistogram


class SemanticTelemetry:
    """Zero-dependency Prometheus /metrics registry + OpenTelemetry JSONL span emitter."""

    def __init__(
        self,
        otel_span_file: Path | None = None,
        *,
        histogram: RequestLatencyHistogram | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._otel_path = otel_span_file
        self._queries: dict[tuple[str, str], int] = defaultdict(int)
        self._drift_blocks: dict[str, int] = defaultdict(int)
        self._denials: dict[str, int] = defaultdict(int)
        self._hitl_events: dict[str, int] = defaultdict(int)
        self._delegation_events: dict[tuple[str, str], int] = defaultdict(int)
        self._delegation_blocks: dict[str, int] = defaultdict(int)
        self._exchange_events: dict[tuple[str, str], int] = defaultdict(int)
        self._latency_ms_sum: float = 0.0
        self._latency_count: int = 0
        self._histogram: RequestLatencyHistogram = (
            histogram if histogram is not None else RequestLatencyHistogram()
        )

    @property
    def histogram(self) -> RequestLatencyHistogram:
        return self._histogram

    def attach_histogram(self, histogram: RequestLatencyHistogram) -> None:
        with self._lock:
            self._histogram = histogram

    def record_http_request(
        self,
        *,
        latency_ms: float,
        tenant_id: str = "default",
        method: str = "GET",
        path: str = "/",
        status_code: int = 200,
    ) -> None:
        self._histogram.observe(
            latency_ms,
            tenant_id=tenant_id,
            method=method,
            path=path,
            status_code=status_code,
        )

    def set_active_streams(self, count: int) -> None:
        self._histogram.set_active_streams(count)

    def record_decision(
        self,
        *,
        status: str,
        concept_id: str,
        latency_ms: float,
        traceparent: str = "",
        policy_checks: list[str] | None = None,
    ) -> None:
        with self._lock:
            self._queries[(status, concept_id)] += 1
            self._latency_ms_sum += latency_ms
            self._latency_count += 1
            if status == "DRIFT_BLOCKED":
                self._drift_blocks[concept_id] += 1
            elif status == "DENIED":
                self._denials[concept_id] += 1

            if self._otel_path is not None:
                self._emit_otel_span(
                    name=f"semantic.execute.{concept_id}",
                    status=status,
                    latency_ms=latency_ms,
                    traceparent=traceparent,
                    attributes={
                        "semantic.concept_id": concept_id,
                        "semantic.status": status,
                        "semantic.policy_checks": ",".join(policy_checks or []),
                    },
                )

    def record_hitl_event(self, event_name: str) -> None:
        with self._lock:
            self._hitl_events[event_name] += 1

    def record_delegation_event(
        self,
        *,
        event: str,
        status: str,
        token_id: str,
        parent_token_id: str | None = None,
        org_id: str = "",
        depth: int = 0,
        violation_code: str | None = None,
        latency_ms: float = 0.0,
        traceparent: str = "",
    ) -> None:
        with self._lock:
            self._delegation_events[(event, status)] += 1
            if violation_code:
                self._delegation_blocks[violation_code] += 1

            if self._otel_path is not None:
                self._emit_otel_span(
                    name=f"semantic.delegation.{event}",
                    status=status,
                    latency_ms=latency_ms,
                    traceparent=traceparent,
                    attributes={
                        "delegation.token_id": token_id,
                        "delegation.parent_token_id": parent_token_id or "",
                        "delegation.org_id": org_id,
                        "delegation.depth": depth,
                        "delegation.violation_code": violation_code or "",
                    },
                )

    def record_exchange_event(
        self,
        *,
        event: str,
        status: str,
        claim_id: str,
        concept_id: str = "",
        issuer_org_id: str = "",
        audience_org_id: str = "",
        violation_code: str | None = None,
        latency_ms: float = 0.0,
        traceparent: str = "",
    ) -> None:
        with self._lock:
            self._exchange_events[(event, status)] += 1

            if self._otel_path is not None:
                self._emit_otel_span(
                    name=f"semantic.exchange.{event}",
                    status=status,
                    latency_ms=latency_ms,
                    traceparent=traceparent,
                    attributes={
                        "exchange.claim_id": claim_id,
                        "exchange.concept_id": concept_id,
                        "exchange.issuer_org_id": issuer_org_id,
                        "exchange.audience_org_id": audience_org_id,
                        "exchange.violation_code": violation_code or "",
                    },
                )

    def _emit_otel_span(
        self,
        *,
        name: str,
        status: str,
        latency_ms: float,
        traceparent: str,
        attributes: dict[str, Any],
    ) -> None:
        assert self._otel_path is not None
        end_ns = time.time_ns()
        start_ns = max(0, end_ns - int(latency_ms * 1_000_000))
        parts = traceparent.split("-") if traceparent else []
        trace_id = parts[1] if len(parts) >= 4 else secrets.token_hex(16)
        parent_span_id = parts[2] if len(parts) >= 4 else ""
        span = {
            "trace_id": trace_id,
            "span_id": secrets.token_hex(8),
            "parent_span_id": parent_span_id,
            "name": name,
            "kind": "SPAN_KIND_SERVER",
            "start_time_unix_nano": start_ns,
            "end_time_unix_nano": end_ns,
            "status": {
                "code": "STATUS_CODE_OK" if status in {"VERIFIED", "OK"} else "STATUS_CODE_ERROR"
            },
            "attributes": attributes,
        }
        self._otel_path.parent.mkdir(parents=True, exist_ok=True)
        with self._otel_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(span, sort_keys=True) + "\n")

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP semantic_trust_queries_total Total Semantic Trust Plane query decisions by status and concept.",
                "# TYPE semantic_trust_queries_total counter",
            ]
            for (status, cid), count in sorted(self._queries.items()):
                lines.append(f'semantic_trust_queries_total{{status="{status}",concept_id="{cid}"}} {count}')

            lines.extend(
                [
                    "# HELP semantic_trust_drift_blocks_total Total fail-closed SHA-256 drift blocks.",
                    "# TYPE semantic_trust_drift_blocks_total counter",
                ]
            )
            for cid, count in sorted(self._drift_blocks.items()):
                lines.append(f'semantic_trust_drift_blocks_total{{concept_id="{cid}"}} {count}')

            lines.extend(
                [
                    "# HELP semantic_trust_denials_total Total RBAC, RLS, PII, or epistemic boundary denials.",
                    "# TYPE semantic_trust_denials_total counter",
                ]
            )
            for cid, count in sorted(self._denials.items()):
                lines.append(f'semantic_trust_denials_total{{concept_id="{cid}"}} {count}')

            lines.extend(
                [
                    "# HELP semantic_trust_hitl_events_total Total HITL governance queue events.",
                    "# TYPE semantic_trust_hitl_events_total counter",
                ]
            )
            for ev, count in sorted(self._hitl_events.items()):
                lines.append(f'semantic_trust_hitl_events_total{{event="{ev}"}} {count}')

            lines.extend(
                [
                    "# HELP semantic_trust_delegation_events_total Total multi-agent delegation events by event and status.",
                    "# TYPE semantic_trust_delegation_events_total counter",
                ]
            )
            for (ev, status), count in sorted(self._delegation_events.items()):
                lines.append(
                    f'semantic_trust_delegation_events_total{{event="{ev}",status="{status}"}} {count}'
                )

            lines.extend(
                [
                    "# HELP semantic_trust_delegation_blocks_total Total fail-closed delegation blocks by violation code.",
                    "# TYPE semantic_trust_delegation_blocks_total counter",
                ]
            )
            for code, count in sorted(self._delegation_blocks.items()):
                lines.append(
                    f'semantic_trust_delegation_blocks_total{{violation_code="{code}"}} {count}'
                )

            lines.extend(
                [
                    "# HELP semantic_trust_exchange_events_total Total OKF-Exchange v1 events by event and status.",
                    "# TYPE semantic_trust_exchange_events_total counter",
                ]
            )
            for (ev, status), count in sorted(self._exchange_events.items()):
                lines.append(
                    f'semantic_trust_exchange_events_total{{event="{ev}",status="{status}"}} {count}'
                )

            lines.extend(
                [
                    "# HELP semantic_trust_query_latency_ms_sum Total query execution latency in milliseconds.",
                    "# TYPE semantic_trust_query_latency_ms_sum counter",
                    f"semantic_trust_query_latency_ms_sum {round(self._latency_ms_sum, 3)}",
                    "# HELP semantic_trust_query_latency_ms_count Total measured query executions.",
                    "# TYPE semantic_trust_query_latency_ms_count counter",
                    f"semantic_trust_query_latency_ms_count {self._latency_count}",
                ]
            )
            lines.extend(self._histogram.render_prometheus_lines())
            return "\n".join(lines) + "\n"
