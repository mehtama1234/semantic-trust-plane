from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from .models import Principal


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


@dataclass(frozen=True)
class ApiKeyIdentity:
    api_key: str
    principal: Principal
    rate_limit_rpm: int = 120


def default_api_keys() -> dict[str, ApiKeyIdentity]:
    """Deterministic dev/test API keys mapping strictly to server-owned Principal identities."""
    identities = [
        ApiKeyIdentity(
            api_key="stp-key-alice-analyst",
            principal=Principal(user_id="alice", role="finance_analyst", org_id="org-us"),
            rate_limit_rpm=120,
        ),
        ApiKeyIdentity(
            api_key="stp-key-dana-controller",
            principal=Principal(user_id="dana", role="finance_controller", org_id="org-us"),
            rate_limit_rpm=120,
        ),
        ApiKeyIdentity(
            api_key="stp-key-carol-exec",
            principal=Principal(user_id="carol", role="executive", org_id="org-us", allow_cross_org=True),
            rate_limit_rpm=240,
        ),
    ]
    return {item.api_key: item for item in identities}


class SemanticAuthenticator:
    """Zero-dependency HS256 JWT + API-Key authenticator with sliding-window rate limiter.

    When enabled, caller `user_id`, `role`, `org_id`, and `allow_cross_org` are derived
    strictly from the verified credential — never trusted from the request JSON body.
    """

    def __init__(
        self,
        *,
        jwt_secret: str = "semantic-trust-plane-dev-jwt-secret",
        api_keys: dict[str, ApiKeyIdentity] | None = None,
    ) -> None:
        self._secret = jwt_secret.encode("utf-8")
        self._keys = api_keys if api_keys is not None else default_api_keys()
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def issue_jwt(self, principal: Principal, *, ttl_seconds: int = 3600, rate_limit_rpm: int = 120) -> str:
        now = int(time.time())
        header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        payload = _b64url_encode(
            json.dumps(
                {
                    "sub": principal.user_id,
                    "role": principal.role,
                    "org_id": principal.org_id,
                    "allow_cross_org": principal.allow_cross_org,
                    "rpm": rate_limit_rpm,
                    "iat": now,
                    "exp": now + ttl_seconds,
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        )
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = _b64url_encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest())
        return f"{header}.{payload}.{sig}"

    def verify_jwt(self, token: str) -> tuple[Principal, int]:
        parts = token.split(".")
        if len(parts) != 3:
            raise PermissionError("Malformed Bearer JWT.")
        header_b64, payload_b64, sig_b64 = parts
        expected_sig = _b64url_encode(
            hmac.new(self._secret, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, sig_b64):
            raise PermissionError("Invalid JWT signature.")
        claims: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(time.time()):
            raise PermissionError("Expired JWT.")
        principal = Principal(
            user_id=str(claims["sub"]),
            role=str(claims["role"]),
            org_id=str(claims["org_id"]),
            allow_cross_org=bool(claims.get("allow_cross_org", False)),
        )
        return principal, int(claims.get("rpm", 120))

    def _check_rate_limit(self, key: str, rpm: int) -> int:
        now = time.monotonic()
        dq = self._windows[key]
        while dq and (now - dq[0]) > 60.0:
            dq.popleft()
        if len(dq) >= rpm:
            raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
        dq.append(now)
        return rpm - len(dq)

    def authenticate(
        self,
        *,
        x_api_key: str | None = None,
        authorization: str | None = None,
    ) -> tuple[Principal, int]:
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
            principal, rpm = self.verify_jwt(token)
            remaining = self._check_rate_limit(principal.user_id, rpm)
            return principal, remaining

        if x_api_key:
            ident = self._keys.get(x_api_key.strip())
            if ident is None:
                raise PermissionError("Invalid X-API-Key.")
            remaining = self._check_rate_limit(ident.principal.user_id, ident.rate_limit_rpm)
            return ident.principal, remaining

        raise PermissionError("Authentication required: provide X-API-Key or Authorization: Bearer <JWT>.")
