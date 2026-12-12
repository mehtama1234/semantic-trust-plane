from __future__ import annotations

import json
import secrets
import time
from collections import defaultdict
from pathlib import Path
from typing import Any


class SemanticTelemetry:
    """Zero-dependency Prometheus /metrics registry + OpenTelemetry JSONL span emitter."""

    def __init__(self, otel_span_file: Path | None = None) -> None:
        self._otel_path = otel_span_file
        self._queries: dict[tuple[str, str], int] = defaultdict(int)
        self._drift_blocks: dict[str, int] = defaultdict(int)
        self._denials: dict[str, int] = defaultdict(int)
        self._hitl_events: dict[str, int] = defaultdict(int)
        self._latency_ms_sum: float = 0.0
        self._latency_count: int = 0

    def record_decision(
        self,
        *,
        status: str,
        concept_id: str,
        latency_ms: float,
        traceparent: str = "",
        policy_checks: list[str] | None = None,
    ) -> None:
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
        self._hitl_events[event_name] += 1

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
            "status": {"code": "STATUS_CODE_OK" if status == "VERIFIED" else "STATUS_CODE_ERROR"},
            "attributes": attributes,
        }
        self._otel_path.parent.mkdir(parents=True, exist_ok=True)
        with self._otel_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(span, sort_keys=True) + "\n")

    def render_prometheus(self) -> str:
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
                "# HELP semantic_trust_query_latency_ms_sum Total query execution latency in milliseconds.",
                "# TYPE semantic_trust_query_latency_ms_sum counter",
                f"semantic_trust_query_latency_ms_sum {round(self._latency_ms_sum, 3)}",
                "# HELP semantic_trust_query_latency_ms_count Total measured query executions.",
                "# TYPE semantic_trust_query_latency_ms_count counter",
                f"semantic_trust_query_latency_ms_count {self._latency_count}",
            ]
        )
        return "\n".join(lines) + "\n"
