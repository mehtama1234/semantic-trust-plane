from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.request
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .crypto_provenance import Ed25519KeyPair
from .models import Principal
from .tenancy import TenantContext

_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _verify_rs256_pkcs1v15(n_b64u: str, e_b64u: str, signing_input: bytes, sig_bytes: bytes) -> bool:
    """Pure-Python RFC 8017 RSASSA-PKCS1-v1_5 SHA-256 signature verification."""
    try:
        n_bytes = _b64url_decode(n_b64u)
        e_bytes = _b64url_decode(e_b64u)
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        if n <= 0 or e < 3 or (e & 1) == 0:
            return False
        k = (n.bit_length() + 7) // 8
        if len(sig_bytes) != k or k < len(_SHA256_DIGEST_INFO_PREFIX) + 11:
            return False
        s = int.from_bytes(sig_bytes, "big")
        if s >= n:
            return False
        m = pow(s, e, n)
        em = m.to_bytes(k, "big")
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
        ps_len = k - len(digest_info) - 3
        if ps_len < 8:
            return False
        expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
        return hmac.compare_digest(em, expected_em)
    except Exception:
        return False


def _parse_scopes(claims: dict[str, Any]) -> tuple[str, ...]:
    raw_scopes = claims.get("scopes")
    if isinstance(raw_scopes, (list, tuple)):
        cleaned = tuple(str(s).strip() for s in raw_scopes if str(s).strip())
        if cleaned:
            return cleaned
    raw_scope = claims.get("scope")
    if isinstance(raw_scope, str) and raw_scope.strip():
        cleaned = tuple(part.strip() for part in raw_scope.split() if part.strip())
        if cleaned:
            return cleaned
    return ("*",)


@dataclass(frozen=True)
class ApiKeyIdentity:
    api_key: str
    principal: Principal
    rate_limit_rpm: int = 120
    tenant_id: str | None = None
    scopes: tuple[str, ...] = ("*",)

    @property
    def effective_tenant_id(self) -> str:
        return self.tenant_id or self.principal.org_id or "default"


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


def _parse_int_claim(claims: dict[str, Any], key: str, *, default: int | None = None) -> int:
    if key not in claims:
        if default is not None:
            return default
        raise PermissionError(f"OIDC JWT missing required '{key}' claim.")
    raw = claims[key]
    if isinstance(raw, bool):
        raise PermissionError(f"Invalid OIDC JWT '{key}' claim: boolean not allowed.")
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise PermissionError(f"Invalid OIDC JWT '{key}' claim.") from exc


class OIDCValidator:
    """Zero-dependency OIDC/JWKS JWT validator supporting EdDSA, RS256, and HS256."""

    def __init__(
        self,
        *,
        issuer: str | None = None,
        audience: str | None = None,
        jwks: dict[str, Any] | None = None,
        jwks_url: str | None = None,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
        jwks_ttl_seconds: float = 300.0,
        clock_skew_seconds: int = 30,
        hs256_secrets: dict[str, bytes | str] | None = None,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self._static_jwks = jwks
        self.jwks_url = jwks_url
        self._jwks_fetcher = jwks_fetcher
        self._jwks_ttl_seconds = float(jwks_ttl_seconds)
        self._clock_skew_seconds = int(clock_skew_seconds)
        self._hs256_secrets: dict[str, bytes] = {
            k: (v.encode("utf-8") if isinstance(v, str) else bytes(v))
            for k, v in (hs256_secrets or {}).items()
        }
        self._lock = threading.RLock()
        self._cached_jwks: dict[str, Any] | None = jwks
        self._cache_expires_monotonic: float = float("inf") if jwks is not None else 0.0

    def _fetch_remote_jwks(self, url: str) -> dict[str, Any]:
        if self._jwks_fetcher is not None:
            return dict(self._jwks_fetcher(url))
        try:
            import httpx  # type: ignore[import-not-found]

            with httpx.Client(timeout=5.0) as client:
                resp = client.get(url)
                resp.raise_for_status()
                return dict(resp.json())
        except ImportError:
            with urllib.request.urlopen(url, timeout=5.0) as resp:  # noqa: S310
                return dict(json.loads(resp.read().decode("utf-8")))

    def get_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._cached_jwks is not None
                and now < self._cache_expires_monotonic
            ):
                return self._cached_jwks
            if self._static_jwks is not None and self._jwks_fetcher is None and not self.jwks_url:
                self._cached_jwks = self._static_jwks
                self._cache_expires_monotonic = float("inf")
                return self._cached_jwks
            if self._jwks_fetcher is not None or self.jwks_url:
                fetched = self._fetch_remote_jwks(self.jwks_url or "")
                self._cached_jwks = fetched
                self._cache_expires_monotonic = now + max(1.0, self._jwks_ttl_seconds)
                return self._cached_jwks
            return {"keys": []}

    def _find_jwk(self, kid: str | None, *, alg: str) -> dict[str, Any] | None:
        def _search(jwks_doc: dict[str, Any]) -> dict[str, Any] | None:
            keys = jwks_doc.get("keys") or []
            if kid is not None:
                for k in keys:
                    if isinstance(k, dict) and k.get("kid") == kid:
                        return k
                return None
            # No kid specified: match first key compatible with alg
            for k in keys:
                if not isinstance(k, dict):
                    continue
                kty = str(k.get("kty", ""))
                if alg == "EdDSA" and kty == "OKP" and k.get("crv") == "Ed25519":
                    return k
                if alg == "RS256" and kty == "RSA":
                    return k
                if alg == "HS256" and kty == "oct":
                    return k
            return None

        doc = self.get_jwks(force_refresh=False)
        hit = _search(doc)
        if hit is not None:
            return hit
        if self._jwks_fetcher is not None or self.jwks_url:
            doc = self.get_jwks(force_refresh=True)
            return _search(doc)
        return None

    def validate_token(
        self,
        token: str,
        *,
        expected_issuer: str | None = None,
        expected_audience: str | None = None,
    ) -> tuple[Principal, TenantContext, int]:
        parts = token.split(".")
        if len(parts) != 3:
            raise PermissionError("Malformed OIDC Bearer JWT.")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            claims: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            sig_bytes = _b64url_decode(sig_b64)
        except Exception as exc:
            raise PermissionError(f"Malformed OIDC JWT encoding: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise PermissionError("Malformed OIDC JWT header/claims.")

        alg = str(header.get("alg", ""))
        kid = str(header["kid"]) if header.get("kid") is not None else None
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        verified = False
        if alg == "EdDSA":
            jwk = self._find_jwk(kid, alg="EdDSA")
            if jwk is None or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
                raise PermissionError(f"Unknown or incompatible EdDSA JWK kid={kid!r}.")
            if jwk.get("status") == "RETIRED":
                raise PermissionError(f"Signing key kid={kid!r} is RETIRED.")
            pub_bytes = _b64url_decode(str(jwk["x"]))
            verified = Ed25519KeyPair.verify(pub_bytes, signing_input, sig_bytes)
        elif alg == "RS256":
            jwk = self._find_jwk(kid, alg="RS256")
            if jwk is None or jwk.get("kty") != "RSA":
                raise PermissionError(f"Unknown or incompatible RS256 JWK kid={kid!r}.")
            if jwk.get("status") == "RETIRED":
                raise PermissionError(f"Signing key kid={kid!r} is RETIRED.")
            verified = _verify_rs256_pkcs1v15(str(jwk["n"]), str(jwk["e"]), signing_input, sig_bytes)
        elif alg == "HS256":
            secret: bytes | None = None
            if kid and kid in self._hs256_secrets:
                secret = self._hs256_secrets[kid]
            elif "default" in self._hs256_secrets:
                secret = self._hs256_secrets["default"]
            else:
                jwk = self._find_jwk(kid, alg="HS256")
                if jwk is not None and jwk.get("kty") == "oct" and jwk.get("k"):
                    secret = _b64url_decode(str(jwk["k"]))
            if secret is None:
                raise PermissionError(f"No HS256 secret or oct JWK found for kid={kid!r}.")
            expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
            verified = hmac.compare_digest(expected_sig, sig_bytes)
        else:
            raise PermissionError(f"Unsupported OIDC JWT alg={alg!r}.")

        if not verified:
            raise PermissionError("Invalid OIDC JWT signature.")

        now = int(time.time())
        if "exp" not in claims:
            raise PermissionError("OIDC JWT missing required 'exp' claim.")
        exp = _parse_int_claim(claims, "exp")
        if exp + self._clock_skew_seconds < now:
            raise PermissionError("Expired OIDC JWT.")
        if "nbf" in claims:
            nbf = _parse_int_claim(claims, "nbf")
            if nbf - self._clock_skew_seconds > now:
                raise PermissionError("OIDC JWT not yet valid (nbf).")

        eff_iss = expected_issuer if expected_issuer is not None else self.issuer
        if eff_iss is not None and str(claims.get("iss", "")) != eff_iss:
            raise PermissionError(
                f"OIDC JWT issuer mismatch: expected {eff_iss!r}, got {claims.get('iss')!r}."
            )

        eff_aud = expected_audience if expected_audience is not None else self.audience
        if eff_aud is not None:
            raw_aud = claims.get("aud")
            aud_list = raw_aud if isinstance(raw_aud, list) else ([raw_aud] if raw_aud is not None else [])
            if eff_aud not in [str(a) for a in aud_list]:
                raise PermissionError(f"OIDC JWT audience mismatch: expected {eff_aud!r}.")

        sub = str(claims.get("sub", "")).strip()
        if not sub:
            raise PermissionError("OIDC JWT missing required 'sub' claim.")

        role_val = claims.get("role")
        if not role_val and isinstance(claims.get("roles"), list) and claims["roles"]:
            role_val = claims["roles"][0]
        role = str(role_val or "viewer")

        tenant_id = str(claims.get("tenant_id") or claims.get("org_id") or "default").strip() or "default"
        org_id = str(claims.get("org_id") or tenant_id or "org-us").strip() or "org-us"
        allow_cross_org = bool(claims.get("allow_cross_org", False))
        scopes = _parse_scopes(claims)
        rpm = _parse_int_claim(claims, "rpm", default=120)

        principal = Principal(
            user_id=sub,
            role=role,
            org_id=org_id,
            allow_cross_org=allow_cross_org,
        )
        ctx = TenantContext(
            tenant_id=tenant_id,
            org_id=org_id,
            user_id=sub,
            role=role,
            scopes=scopes,
            auth_method="oidc",
            allow_cross_org=allow_cross_org,
            enforced=True,
        )
        return principal, ctx, rpm


class SemanticAuthenticator:
    """Zero-dependency HS256 JWT + OIDC/JWKS + API-Key authenticator with sliding-window rate limiter.

    When enabled, caller `user_id`, `role`, `org_id`, `tenant_id`, and `allow_cross_org` are
    derived strictly from the verified credential — never trusted from the request JSON body.
    """

    def __init__(
        self,
        *,
        jwt_secret: str = "semantic-trust-plane-dev-jwt-secret",
        api_keys: dict[str, ApiKeyIdentity] | None = None,
        coordinator: Any | None = None,
        oidc_validator: OIDCValidator | None = None,
        default_tenant_id: str = "default",
    ) -> None:
        self._secret = jwt_secret.encode("utf-8")
        self._keys = api_keys if api_keys is not None else default_api_keys()
        self._coordinator = coordinator
        self._oidc_validator = oidc_validator
        self._default_tenant_id = default_tenant_id
        self._windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def issue_jwt(
        self,
        principal: Principal,
        *,
        ttl_seconds: int = 3600,
        rate_limit_rpm: int = 120,
        tenant_id: str | None = None,
        scopes: tuple[str, ...] = ("*",),
    ) -> str:
        now = int(time.time())
        eff_tenant = tenant_id or principal.org_id or self._default_tenant_id
        header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        payload = _b64url_encode(
            json.dumps(
                {
                    "sub": principal.user_id,
                    "role": principal.role,
                    "org_id": principal.org_id,
                    "tenant_id": eff_tenant,
                    "scopes": list(scopes),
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

    def _verify_local_hs256_jwt(self, token: str) -> tuple[Principal, TenantContext, int]:
        parts = token.split(".")
        if len(parts) != 3:
            raise PermissionError("Malformed Bearer JWT.")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        except Exception as exc:
            raise PermissionError(f"Malformed JWT header: {exc}") from exc
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise PermissionError(f"Unsupported local JWT alg={header.get('alg') if isinstance(header, dict) else None!r}.")
        expected_sig = _b64url_encode(
            hmac.new(self._secret, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, sig_b64):
            raise PermissionError("Invalid JWT signature.")
        claims: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        now = int(time.time())
        if int(claims.get("exp", 0)) < now:
            raise PermissionError("Expired JWT.")
        if "nbf" in claims and int(claims["nbf"]) > now:
            raise PermissionError("JWT not yet valid.")

        org_id = str(claims["org_id"])
        tenant_id = str(claims.get("tenant_id") or org_id or self._default_tenant_id)
        allow_cross_org = bool(claims.get("allow_cross_org", False))
        scopes = _parse_scopes(claims)
        principal = Principal(
            user_id=str(claims["sub"]),
            role=str(claims["role"]),
            org_id=org_id,
            allow_cross_org=allow_cross_org,
        )
        ctx = TenantContext(
            tenant_id=tenant_id,
            org_id=org_id,
            user_id=principal.user_id,
            role=principal.role,
            scopes=scopes,
            auth_method="jwt",
            allow_cross_org=allow_cross_org,
            enforced=True,
        )
        return principal, ctx, int(claims.get("rpm", 120))

    def verify_jwt(self, token: str) -> tuple[Principal, int]:
        try:
            principal, _, rpm = self._verify_local_hs256_jwt(token)
            return principal, rpm
        except PermissionError:
            if self._oidc_validator is not None:
                principal, _, rpm = self._oidc_validator.validate_token(token)
                return principal, rpm
            raise

    def _check_rate_limit(self, key: str, rpm: int) -> int:
        if self._coordinator is not None:
            return int(self._coordinator.check_rate_limit(key, rpm))
        now = time.monotonic()
        with self._lock:
            dq = self._windows[key]
            while dq and (now - dq[0]) > 60.0:
                dq.popleft()
            if len(dq) >= rpm:
                raise OverflowError(f"Rate limit exceeded ({rpm} req/min) for principal '{key}'.")
            dq.append(now)
            return rpm - len(dq)

    def resolve_context_no_ratelimit(
        self,
        *,
        x_api_key: str | None = None,
        authorization: str | None = None,
    ) -> tuple[TenantContext, int]:
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
            try:
                _, ctx, rpm = self._verify_local_hs256_jwt(token)
                return ctx, rpm
            except PermissionError:
                if self._oidc_validator is not None:
                    _, ctx, rpm = self._oidc_validator.validate_token(token)
                    return ctx, rpm
                raise

        if x_api_key:
            ident = self._keys.get(x_api_key.strip())
            if ident is None:
                raise PermissionError("Invalid X-API-Key.")
            p = ident.principal
            ctx = TenantContext(
                tenant_id=ident.effective_tenant_id,
                org_id=p.org_id,
                user_id=p.user_id,
                role=p.role,
                scopes=ident.scopes,
                auth_method="api_key",
                allow_cross_org=p.allow_cross_org,
                enforced=True,
            )
            return ctx, ident.rate_limit_rpm

        raise PermissionError("Authentication required: provide X-API-Key or Authorization: Bearer <JWT>.")

    def authenticate_with_context(
        self,
        *,
        x_api_key: str | None = None,
        authorization: str | None = None,
    ) -> tuple[TenantContext, int]:
        ctx, rpm = self.resolve_context_no_ratelimit(x_api_key=x_api_key, authorization=authorization)
        rate_key = f"{ctx.tenant_id}:{ctx.user_id}" if ctx.tenant_id != "default" else ctx.user_id
        remaining = self._check_rate_limit(rate_key, rpm)
        return ctx, remaining

    def authenticate(
        self,
        *,
        x_api_key: str | None = None,
        authorization: str | None = None,
    ) -> tuple[Principal, int]:
        ctx, rpm = self.resolve_context_no_ratelimit(x_api_key=x_api_key, authorization=authorization)
        rate_key = f"{ctx.tenant_id}:{ctx.user_id}" if ctx.tenant_id != "default" else ctx.user_id
        remaining = self._check_rate_limit(rate_key, rpm)
        return ctx.to_principal(), remaining
