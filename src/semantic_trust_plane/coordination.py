from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable


class CoordinatorUnavailableError(RuntimeError):
    """Raised when the distributed coordinator experiences a transient or fatal transport failure without fallback."""


@runtime_checkable
class DistributedCoordinator(Protocol):
    coordinator_name: str

    def check_rate_limit(self, key: str, rpm: int, *, window_seconds: int = 60) -> int: ...
    def publish(self, channel: str, message: dict[str, Any]) -> int: ...
    def subscribe(self, channel: str, callback: Callable[[dict[str, Any]], None]) -> str: ...
    def unsubscribe(self, subscription_id: str) -> None: ...
    def invalidate_crl(
        self,
        *,
        tenant_id: str = "default",
        reason: str = "",
        revocations: list[dict[str, Any]] | None = None,
    ) -> int: ...
    def get_crl_version(self, *, tenant_id: str = "default") -> int: ...
    def ping(self) -> tuple[bool, str]: ...
    def close(self) -> None: ...


class InMemoryCoordinator:
    """Thread-safe single-node coordinator using sliding-window deques and synchronous pub-sub."""

    coordinator_name: str = "in_memory"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._windows: dict[str, deque[float]] = defaultdict(deque)
        self._crl_versions: dict[str, int] = defaultdict(int)
        self._subscribers: dict[str, list[tuple[str, Callable[[dict[str, Any]], None]]]] = defaultdict(list)
        self._sub_channels: dict[str, str] = {}

    def check_rate_limit(self, key: str, rpm: int, *, window_seconds: int = 60) -> int:
        if rpm <= 0:
            raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
        now = time.monotonic()
        cutoff = float(window_seconds)
        with self._lock:
            dq = self._windows[key]
            while dq and (now - dq[0]) > cutoff:
                dq.popleft()
            if len(dq) >= rpm:
                raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
            dq.append(now)
            return max(0, rpm - len(dq))

    def publish(self, channel: str, message: dict[str, Any]) -> int:
        with self._lock:
            callbacks = [cb for _, cb in self._subscribers.get(channel, ())]
        delivered = 0
        payload = dict(message)
        for cb in callbacks:
            cb(payload)
            delivered += 1
        return delivered

    def subscribe(self, channel: str, callback: Callable[[dict[str, Any]], None]) -> str:
        sub_id = f"sub-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._subscribers[channel].append((sub_id, callback))
            self._sub_channels[sub_id] = channel
        return sub_id

    def unsubscribe(self, subscription_id: str) -> None:
        with self._lock:
            channel = self._sub_channels.pop(subscription_id, None)
            if channel is None:
                return
            self._subscribers[channel] = [
                (sid, cb) for sid, cb in self._subscribers.get(channel, []) if sid != subscription_id
            ]

    def invalidate_crl(
        self,
        *,
        tenant_id: str = "default",
        reason: str = "",
        revocations: list[dict[str, Any]] | None = None,
    ) -> int:
        eff_tenant = tenant_id or "default"
        with self._lock:
            self._crl_versions[eff_tenant] += 1
            version = self._crl_versions[eff_tenant]
        self.publish(
            "crl:invalidate",
            {
                "tenant_id": eff_tenant,
                "version": version,
                "reason": reason,
                "revocations": list(revocations or []),
            },
        )
        return version

    def get_crl_version(self, *, tenant_id: str = "default") -> int:
        eff_tenant = tenant_id or "default"
        with self._lock:
            return int(self._crl_versions.get(eff_tenant, 0))

    def ping(self) -> tuple[bool, str]:
        return True, "in_memory:ok"

    def close(self) -> None:
        with self._lock:
            self._windows.clear()
            self._subscribers.clear()
            self._sub_channels.clear()


def _transient_error_types() -> tuple[type[BaseException], ...]:
    types: list[type[BaseException]] = [ConnectionError, TimeoutError, OSError]
    try:
        import redis as redis_lib

        types.append(redis_lib.exceptions.RedisError)
    except Exception:
        pass
    return tuple(types)


class RedisCoordinator:
    """Multi-replica coordinator backed by Redis sorted-set rate limiting, CRL version counters, and pub-sub."""

    coordinator_name: str = "redis"

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        client: Any | None = None,
        key_prefix: str = "stp",
        fallback: DistributedCoordinator | None = None,
    ) -> None:
        self._prefix = key_prefix.strip(":") or "stp"
        self._fallback = fallback
        self._lock = threading.RLock()
        self._subscribers: dict[str, list[tuple[str, Callable[[dict[str, Any]], None]]]] = defaultdict(list)
        self._sub_channels: dict[str, str] = {}
        self._fallback_subs: dict[str, str] = {}
        self._degraded = False
        self._last_error = ""

        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            resolved_url = (
                redis_url
                or os.getenv("SEMANTIC_REDIS_URL", "").strip()
                or os.getenv("REDIS_URL", "").strip()
            )
            if not resolved_url:
                raise ValueError("RedisCoordinator requires 'redis_url' or an injected 'client'.")
            try:
                import redis as redis_lib
            except ImportError as exc:
                raise ImportError(
                    "RedisCoordinator requires 'redis'. Install with: pip install 'semantic-trust-plane[redis]'"
                ) from exc
            self._client = redis_lib.Redis.from_url(resolved_url, decode_responses=True)
            self._owns_client = True

    def _handle_transient(self, exc: BaseException, fn: Callable[[], Any]) -> Any:
        with self._lock:
            self._degraded = True
            self._last_error = str(exc)
        if self._fallback is not None:
            return fn()
        raise CoordinatorUnavailableError(f"Redis coordinator unavailable: {exc}") from exc

    def _mark_healthy(self) -> None:
        with self._lock:
            self._degraded = False
            self._last_error = ""

    def check_rate_limit(self, key: str, rpm: int, *, window_seconds: int = 60) -> int:
        if rpm <= 0:
            raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
        now_ms = int(time.time() * 1000)
        window_ms = max(1, int(window_seconds * 1000))
        cutoff_ms = now_ms - window_ms
        rkey = f"{self._prefix}:ratelimit:{key}"
        member = f"{now_ms}:{uuid.uuid4().hex[:12]}"

        try:
            pipe = self._client.pipeline()
            pipe.zremrangebyscore(rkey, 0, cutoff_ms)
            pipe.zadd(rkey, {member: now_ms})
            pipe.zcard(rkey)
            pipe.pexpire(rkey, window_ms + 1000)
            results = pipe.execute()
            count = int(results[2])
            if count > rpm:
                try:
                    self._client.zrem(rkey, member)
                except Exception:
                    pass
                self._mark_healthy()
                raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
            self._mark_healthy()
            return max(0, rpm - count)
        except OverflowError:
            raise
        except _transient_error_types() as exc:
            return int(
                self._handle_transient(
                    exc,
                    lambda: self._fallback.check_rate_limit(key, rpm, window_seconds=window_seconds),  # type: ignore[union-attr]
                )
            )

    def publish(self, channel: str, message: dict[str, Any]) -> int:
        rchan = f"{self._prefix}:{channel}"
        payload_dict = dict(message)
        payload_json = json.dumps(payload_dict, sort_keys=True)
        try:
            redis_delivered = int(self._client.publish(rchan, payload_json))
            self._mark_healthy()
        except _transient_error_types() as exc:
            return int(
                self._handle_transient(
                    exc,
                    lambda: self._fallback.publish(channel, payload_dict),  # type: ignore[union-attr]
                )
            )

        with self._lock:
            callbacks = [cb for _, cb in self._subscribers.get(channel, ())]
        local_delivered = 0
        for cb in callbacks:
            cb(dict(payload_dict))
            local_delivered += 1
        return max(redis_delivered, local_delivered)

    def subscribe(self, channel: str, callback: Callable[[dict[str, Any]], None]) -> str:
        sub_id = f"sub-{uuid.uuid4().hex[:12]}"
        fb_sub_id: str | None = None
        if self._fallback is not None:
            try:
                fb_sub_id = self._fallback.subscribe(channel, callback)
            except Exception:
                fb_sub_id = None
        with self._lock:
            self._subscribers[channel].append((sub_id, callback))
            self._sub_channels[sub_id] = channel
            if fb_sub_id is not None:
                self._fallback_subs[sub_id] = fb_sub_id
        return sub_id

    def unsubscribe(self, subscription_id: str) -> None:
        with self._lock:
            channel = self._sub_channels.pop(subscription_id, None)
            if channel is not None:
                self._subscribers[channel] = [
                    (sid, cb) for sid, cb in self._subscribers.get(channel, []) if sid != subscription_id
                ]
            fb_sub_id = self._fallback_subs.pop(subscription_id, None)
        if fb_sub_id is not None and self._fallback is not None:
            try:
                self._fallback.unsubscribe(fb_sub_id)
            except Exception:
                pass

    def invalidate_crl(
        self,
        *,
        tenant_id: str = "default",
        reason: str = "",
        revocations: list[dict[str, Any]] | None = None,
    ) -> int:
        eff_tenant = tenant_id or "default"
        vkey = f"{self._prefix}:crl_version:{eff_tenant}"
        try:
            version = int(self._client.incr(vkey))
            self._mark_healthy()
        except _transient_error_types() as exc:
            return int(
                self._handle_transient(
                    exc,
                    lambda: self._fallback.invalidate_crl(  # type: ignore[union-attr]
                        tenant_id=eff_tenant,
                        reason=reason,
                        revocations=revocations,
                    ),
                )
            )

        self.publish(
            "crl:invalidate",
            {
                "tenant_id": eff_tenant,
                "version": version,
                "reason": reason,
                "revocations": list(revocations or []),
            },
        )
        return version

    def get_crl_version(self, *, tenant_id: str = "default") -> int:
        eff_tenant = tenant_id or "default"
        vkey = f"{self._prefix}:crl_version:{eff_tenant}"
        try:
            val = self._client.get(vkey)
            self._mark_healthy()
            return int(val) if val is not None else 0
        except _transient_error_types() as exc:
            return int(
                self._handle_transient(
                    exc,
                    lambda: self._fallback.get_crl_version(tenant_id=eff_tenant),  # type: ignore[union-attr]
                )
            )

    def ping(self) -> tuple[bool, str]:
        try:
            ok = bool(self._client.ping())
            if ok:
                self._mark_healthy()
                return True, "redis:ok"
            return False, "redis:degraded:ping_false"
        except _transient_error_types() as exc:
            with self._lock:
                self._degraded = True
                self._last_error = str(exc)
            return False, f"redis:degraded:{exc}"

    def close(self) -> None:
        with self._lock:
            self._subscribers.clear()
            self._sub_channels.clear()
            self._fallback_subs.clear()
        if self._owns_client and hasattr(self._client, "close"):
            try:
                self._client.close()
            except Exception:
                pass


__all__ = [
    "CoordinatorUnavailableError",
    "DistributedCoordinator",
    "InMemoryCoordinator",
    "RedisCoordinator",
]
