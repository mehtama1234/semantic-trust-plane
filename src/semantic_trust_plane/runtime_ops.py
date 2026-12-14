from __future__ import annotations

import json
import logging
import math
import secrets
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from .tenancy import get_current_tenant

DEFAULT_LATENCY_BUCKETS_MS: tuple[int, ...] = (1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000)


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _extract_trace_id(traceparent: str) -> str:
    if traceparent:
        parts = traceparent.strip().split("-")
        if len(parts) >= 4 and len(parts[1]) == 32:
            return parts[1]
    return ""


def _escape_prom_label(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class RequestLatencyHistogram:
    """Thread-safe Prometheus request latency histogram with quantiles, active streams, and tenant counters."""

    def __init__(
        self,
        buckets_ms: tuple[int | float, ...] = DEFAULT_LATENCY_BUCKETS_MS,
        *,
        max_samples: int = 4096,
    ) -> None:
        self._lock = threading.RLock()
        self._buckets = tuple(sorted(float(b) for b in buckets_ms))
        self._bucket_counts: dict[float, int] = {b: 0 for b in self._buckets}
        self._inf_count: int = 0
        self._sum_ms: float = 0.0
        self._count: int = 0
        self._samples: deque[float] = deque(maxlen=max(64, int(max_samples)))
        self._active_streams: int = 0
        self._tenant_requests: dict[str, int] = defaultdict(int)
        self._status_counts: dict[tuple[str, str, int], int] = defaultdict(int)

    def observe(
        self,
        latency_ms: float,
        *,
        tenant_id: str = "default",
        method: str = "GET",
        path: str = "/",
        status_code: int = 200,
    ) -> None:
        val = max(0.0, float(latency_ms))
        tid = str(tenant_id or "default")
        with self._lock:
            self._sum_ms += val
            self._count += 1
            self._samples.append(val)
            for b in self._buckets:
                if val <= b:
                    self._bucket_counts[b] += 1
            self._inf_count += 1
            self._tenant_requests[tid] += 1
            self._status_counts[(method.upper(), path, int(status_code))] += 1

    def increment_streams(self) -> int:
        with self._lock:
            self._active_streams += 1
            return self._active_streams

    def decrement_streams(self) -> int:
        with self._lock:
            self._active_streams = max(0, self._active_streams - 1)
            return self._active_streams

    def set_active_streams(self, count: int) -> None:
        with self._lock:
            self._active_streams = max(0, int(count))

    @property
    def active_streams(self) -> int:
        with self._lock:
            return self._active_streams

    def _quantile_locked(self, q: float) -> float:
        if not self._samples:
            return 0.0
        ordered = sorted(self._samples)
        n = len(ordered)
        if n == 1:
            return round(ordered[0], 3)
        idx = q * (n - 1)
        lo = math.floor(idx)
        hi = math.ceil(idx)
        if lo == hi:
            return round(ordered[lo], 3)
        frac = idx - lo
        return round(ordered[lo] * (1.0 - frac) + ordered[hi] * frac, 3)

    def p50(self) -> float:
        with self._lock:
            return self._quantile_locked(0.50)

    def p95(self) -> float:
        with self._lock:
            return self._quantile_locked(0.95)

    def p99(self) -> float:
        with self._lock:
            return self._quantile_locked(0.99)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "count": self._count,
                "sum_ms": round(self._sum_ms, 3),
                "p50_ms": self._quantile_locked(0.50),
                "p95_ms": self._quantile_locked(0.95),
                "p99_ms": self._quantile_locked(0.99),
                "active_streams": self._active_streams,
                "buckets_ms": {
                    str(int(b) if b.is_integer() else b): self._bucket_counts[b]
                    for b in self._buckets
                },
                "tenant_requests": dict(sorted(self._tenant_requests.items())),
            }

    def render_prometheus_lines(self) -> list[str]:
        with self._lock:
            lines = [
                "# HELP semantic_trust_request_duration_ms HTTP request latency distribution in milliseconds.",
                "# TYPE semantic_trust_request_duration_ms histogram",
            ]
            for b in self._buckets:
                b_lbl = str(int(b)) if b.is_integer() else str(b)
                lines.append(
                    f'semantic_trust_request_duration_ms_bucket{{le="{b_lbl}"}} {self._bucket_counts[b]}'
                )
            lines.append(f'semantic_trust_request_duration_ms_bucket{{le="+Inf"}} {self._inf_count}')
            lines.append(f"semantic_trust_request_duration_ms_sum {round(self._sum_ms, 3)}")
            lines.append(f"semantic_trust_request_duration_ms_count {self._count}")

            lines.extend(
                [
                    "# HELP semantic_trust_request_latency_quantile Empirical request latency quantiles in milliseconds.",
                    "# TYPE semantic_trust_request_latency_quantile gauge",
                    f'semantic_trust_request_latency_quantile{{quantile="0.5"}} {self._quantile_locked(0.50)}',
                    f'semantic_trust_request_latency_quantile{{quantile="0.95"}} {self._quantile_locked(0.95)}',
                    f'semantic_trust_request_latency_quantile{{quantile="0.99"}} {self._quantile_locked(0.99)}',
                    "# HELP semantic_trust_active_streams Current number of active governed SSE streams.",
                    "# TYPE semantic_trust_active_streams gauge",
                    f"semantic_trust_active_streams {self._active_streams}",
                    "# HELP semantic_trust_tenant_requests_total Total HTTP requests observed per tenant.",
                    "# TYPE semantic_trust_tenant_requests_total counter",
                ]
            )
            for tid, count in sorted(self._tenant_requests.items()):
                lines.append(
                    f'semantic_trust_tenant_requests_total{{tenant_id="{_escape_prom_label(tid)}"}} {count}'
                )
            return lines


class StructuredJsonLogger:
    """Single-line JSON structured logger with W3C traceparent and tenant_id correlation."""

    def __init__(
        self,
        *,
        logger: logging.Logger | None = None,
        sink: list[dict[str, Any]] | None = None,
        stream: Any | None = None,
        emit_to_logger: bool = False,
    ) -> None:
        self._logger = logger or logging.getLogger("semantic_trust_plane.ops")
        self._sink = sink
        self._stream = stream
        self._emit_to_logger = emit_to_logger
        self._lock = threading.Lock()

    def log_event(
        self,
        event: str,
        *,
        level: str = "INFO",
        traceparent: str = "",
        tenant_id: str | None = None,
        request_id: str = "",
        method: str = "",
        path: str = "",
        status_code: int | None = None,
        latency_ms: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ctx = get_current_tenant()
        eff_tenant = tenant_id or (ctx.tenant_id if ctx is not None else "default")
        eff_tp = traceparent or (ctx.traceparent if ctx is not None else "")
        eff_req_id = request_id or (ctx.request_id if ctx is not None else "")
        record: dict[str, Any] = {
            "timestamp_utc": _utc_now_iso(),
            "level": level.upper(),
            "event": event,
            "traceparent": eff_tp,
            "trace_id": _extract_trace_id(eff_tp),
            "tenant_id": eff_tenant,
            "request_id": eff_req_id,
            "method": method,
            "path": path,
            "status_code": status_code,
            "latency_ms": round(float(latency_ms), 3) if latency_ms is not None else None,
        }
        if extra:
            record["extra"] = extra

        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self._lock:
            if self._sink is not None:
                self._sink.append(record)
            if self._stream is not None:
                self._stream.write(line + "\n")
                self._stream.flush()
            if self._emit_to_logger:
                lvl = getattr(logging, level.upper(), logging.INFO)
                self._logger.log(lvl, line)
        return record

    def log_request(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        traceparent: str = "",
        tenant_id: str = "default",
        request_id: str = "",
        level: str = "INFO",
    ) -> dict[str, Any]:
        return self.log_event(
            "http_request",
            level=level,
            traceparent=traceparent,
            tenant_id=tenant_id,
            request_id=request_id,
            method=method,
            path=path,
            status_code=status_code,
            latency_ms=latency_ms,
        )


class RuntimeOpsManager:
    """Kubernetes liveness/readiness probes, active stream registry, and graceful SIGTERM drain."""

    def __init__(
        self,
        *,
        version: str = "8.0.0",
        histogram: RequestLatencyHistogram | None = None,
        logger: StructuredJsonLogger | None = None,
    ) -> None:
        self.version = version
        self.histogram = histogram if histogram is not None else RequestLatencyHistogram()
        self.logger = logger if logger is not None else StructuredJsonLogger()
        self._lock = threading.RLock()
        self._draining: bool = False
        self._active_streams: dict[str, Any] = {}
        self._drained_receipts: list[dict[str, Any]] = []

    @property
    def draining(self) -> bool:
        with self._lock:
            return self._draining

    @property
    def active_stream_count(self) -> int:
        with self._lock:
            return len(self._active_streams)

    def register_stream(self, stream_id: str, guard: Any) -> None:
        with self._lock:
            self._active_streams[str(stream_id)] = guard
            self.histogram.set_active_streams(len(self._active_streams))

    def unregister_stream(self, stream_id: str) -> None:
        with self._lock:
            self._active_streams.pop(str(stream_id), None)
            self.histogram.set_active_streams(len(self._active_streams))

    def liveness(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": "alive",
                "version": self.version,
                "draining": self._draining,
                "active_streams": len(self._active_streams),
            }

    def readiness(self, container: Any) -> tuple[int, dict[str, Any]]:
        checks: dict[str, dict[str, Any]] = {}

        # 1. StorageBackend or ReceiptLedger check
        storage = getattr(container, "storage", None)
        if storage is not None:
            try:
                ok, detail = storage.ping()
                checks["storage"] = {"ok": bool(ok), "detail": str(detail)}
            except Exception as exc:
                checks["storage"] = {"ok": False, "detail": str(exc)}
        else:
            ledger = getattr(container, "ledger", None)
            if ledger is not None:
                try:
                    ok, detail = ledger.verify_chain()
                    checks["storage"] = {"ok": bool(ok), "detail": str(detail)}
                except Exception as exc:
                    checks["storage"] = {"ok": False, "detail": str(exc)}
            else:
                checks["storage"] = {"ok": False, "detail": "missing_ledger_and_storage"}

        # 2. DistributedCoordinator check
        coord = getattr(container, "coordinator", None)
        if coord is not None:
            try:
                ok, detail = coord.ping()
                checks["coordinator"] = {"ok": bool(ok), "detail": str(detail)}
            except Exception as exc:
                checks["coordinator"] = {"ok": False, "detail": str(exc)}
        else:
            checks["coordinator"] = {"ok": True, "detail": "in_memory_default"}

        # 3. KMS check
        kms = getattr(container, "key_manager", None)
        if kms is not None:
            try:
                kid = kms.active_kid()
                jwks = kms.public_jwks()
                has_keys = bool(kid) and len(jwks.get("keys") or []) > 0
                checks["kms"] = {
                    "ok": has_keys,
                    "detail": f"provider={getattr(kms, 'provider_name', 'kms')}, active_kid={kid}",
                }
            except Exception as exc:
                checks["kms"] = {"ok": False, "detail": str(exc)}
        else:
            signer = getattr(container, "bundle_signer", None)
            checks["kms"] = {
                "ok": signer is not None,
                "detail": f"signer={getattr(signer, 'key_id', 'none')}" if signer is not None else "missing_kms",
            }

        # 4. OKF <-> Ossie Attestation check
        engine = getattr(container, "engine", None)
        if engine is not None:
            try:
                atts = engine.verify_all_attestations()
                ok = len(atts) > 0 and all(a.verified for a in atts)
                checks["okf_attestation"] = {
                    "ok": ok,
                    "detail": f"{sum(1 for a in atts if a.verified)}/{len(atts)} verified",
                }
            except Exception as exc:
                checks["okf_attestation"] = {"ok": False, "detail": str(exc)}
        else:
            checks["okf_attestation"] = {"ok": False, "detail": "missing_engine"}

        # 5. Drain state
        not_draining = not self.draining
        checks["not_draining"] = {
            "ok": not_draining,
            "detail": "accepting_traffic" if not_draining else "draining_active_streams",
        }

        all_ready = all(c["ok"] for c in checks.values())
        http_status = 200 if all_ready else 503
        return http_status, {
            "status": "ready" if all_ready else "not_ready",
            "version": self.version,
            "draining": not not_draining,
            "active_streams": self.active_stream_count,
            "checks": checks,
        }

    def drain_active_streams(self, timeout_seconds: float = 10.0) -> list[dict[str, Any]]:
        """Mark instance draining and flush signed partial receipts for all active SSE guards."""
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        with self._lock:
            self._draining = True
            items = list(self._active_streams.items())

        flushed: list[dict[str, Any]] = []
        for stream_id, guard in items:
            if time.monotonic() > deadline:
                break
            try:
                rcpt = guard.finalize()
                rcpt_dict = rcpt.to_dict() if hasattr(rcpt, "to_dict") else dict(rcpt)
                flushed.append(rcpt_dict)
                self.logger.log_event(
                    "stream_drained",
                    extra={
                        "stream_id": stream_id,
                        "status": rcpt_dict.get("status"),
                        "chunk_count": rcpt_dict.get("chunk_count"),
                    },
                )
            except Exception as exc:
                self.logger.log_event(
                    "stream_drain_error",
                    level="ERROR",
                    extra={"stream_id": stream_id, "error": str(exc)},
                )
            finally:
                with self._lock:
                    self._active_streams.pop(stream_id, None)
                    self.histogram.set_active_streams(len(self._active_streams))

        with self._lock:
            self._drained_receipts.extend(flushed)
            if len(self._drained_receipts) > 1024:
                self._drained_receipts = self._drained_receipts[-1024:]
        return flushed

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": self.version,
                "draining": self._draining,
                "active_streams": len(self._active_streams),
                "histogram": self.histogram.snapshot(),
                "recent_drained_count": len(self._drained_receipts),
            }


class RuntimeOpsMiddleware:
    """Pure-ASGI middleware recording request latency, Prometheus histograms, and JSON logs."""

    def __init__(
        self,
        app: Any,
        *,
        runtime_ops: RuntimeOpsManager | None = None,
        telemetry: Any | None = None,
        logger: StructuredJsonLogger | None = None,
    ) -> None:
        self.app = app
        self._ops = runtime_ops or RuntimeOpsManager()
        self._telemetry = telemetry
        self._logger = logger or self._ops.logger

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET"))
        path = str(scope.get("path", "/"))
        headers_map: dict[str, str] = {}
        for raw_k, raw_v in scope.get("headers") or ():
            headers_map[raw_k.decode("latin-1").lower()] = raw_v.decode("latin-1")

        traceparent = headers_map.get("traceparent", "")
        request_id = headers_map.get("x-request-id") or secrets.token_hex(8)
        status_code = 500
        t0 = time.perf_counter()

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
                raw_headers = list(message.get("headers") or [])
                if not any(k.lower() == b"x-request-id" for k, _ in raw_headers):
                    raw_headers.append((b"x-request-id", request_id.encode("ascii")))
                if traceparent and not any(k.lower() == b"traceparent" for k, _ in raw_headers):
                    raw_headers.append((b"traceparent", traceparent.encode("ascii")))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            ctx = get_current_tenant()
            if ctx is None:
                state_ctx = (scope.get("state") or {}).get("tenant_context")
                tenant_id = getattr(state_ctx, "tenant_id", None) or (scope.get("state") or {}).get("tenant_id") or "default"
            else:
                tenant_id = ctx.tenant_id

            self._ops.histogram.observe(
                latency_ms,
                tenant_id=str(tenant_id),
                method=method,
                path=path,
                status_code=status_code,
            )
            if self._telemetry is not None:
                rec_http = getattr(self._telemetry, "record_http_request", None)
                if callable(rec_http):
                    rec_http(
                        latency_ms=latency_ms,
                        tenant_id=str(tenant_id),
                        method=method,
                        path=path,
                        status_code=status_code,
                    )
            self._logger.log_request(
                method=method,
                path=path,
                status_code=status_code,
                latency_ms=latency_ms,
                traceparent=traceparent,
                tenant_id=str(tenant_id),
                request_id=request_id,
            )
