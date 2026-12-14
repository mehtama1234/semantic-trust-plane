from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .crypto_provenance import Ed25519KeyPair, canonical_json_bytes, sha256_hex
from .ledger import ReceiptLedger
from .telemetry import SemanticTelemetry
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id

ExecutionBoundary = Literal["read_only", "read_and_propose_escalation", "hitl_signed_action"]

EXECUTION_BOUNDARY_RANK: dict[str, int] = {
    "read_only": 0,
    "read_and_propose_escalation": 1,
    "hitl_signed_action": 2,
}

DELEGATION_TOKEN_SCHEMA = "semantic-trust-plane.delegation-token.v1"


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad_len = (-len(data)) % 4
    padded = data + ("=" * pad_len)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _parse_iso_utc(raw: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string.")
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _normalize_concepts(concepts: Iterable[str]) -> tuple[str, ...]:
    cleaned = sorted({str(c).strip() for c in concepts if str(c).strip()})
    return tuple(cleaned)


def _is_int_not_bool(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


@dataclass(frozen=True)
class DelegationToken:
    """Ed25519-chained monotone capability attenuation token."""

    schema: str
    token_id: str
    parent_token_id: str | None
    root_token_id: str
    issuer_id: str
    subject_id: str
    role: str
    org_id: str
    allowed_concepts: tuple[str, ...]
    execution_boundary: ExecutionBoundary
    max_calls: int
    depth: int
    max_depth: int
    issued_at_utc: str
    expires_at: str
    traceparent: str
    delegator_key_id: str
    delegator_public_key_b64: str
    parent_token_hash: str | None
    signature_b64: str
    token_hash: str

    def signing_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "token_id": self.token_id,
            "parent_token_id": self.parent_token_id,
            "root_token_id": self.root_token_id,
            "issuer_id": self.issuer_id,
            "subject_id": self.subject_id,
            "role": self.role,
            "org_id": self.org_id,
            "allowed_concepts": list(self.allowed_concepts),
            "execution_boundary": self.execution_boundary,
            "max_calls": self.max_calls,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "issued_at_utc": self.issued_at_utc,
            "expires_at": self.expires_at,
            "traceparent": self.traceparent,
            "delegator_key_id": self.delegator_key_id,
            "delegator_public_key_b64": self.delegator_public_key_b64,
            "parent_token_hash": self.parent_token_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_body(),
            "signature_b64": self.signature_b64,
            "token_hash": self.token_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DelegationToken:
        if not isinstance(data, dict):
            raise ValueError("DelegationToken payload must be a dict.")
        raw_concepts = data.get("allowed_concepts")
        if not isinstance(raw_concepts, (list, tuple)):
            raise ValueError("DelegationToken 'allowed_concepts' must be a list or tuple.")
        max_calls = data.get("max_calls")
        depth = data.get("depth")
        max_depth = data.get("max_depth")
        if not (_is_int_not_bool(max_calls) and _is_int_not_bool(depth) and _is_int_not_bool(max_depth)):
            raise ValueError("DelegationToken numeric bounds must be integers.")

        parent_token_id = data.get("parent_token_id")
        parent_token_hash = data.get("parent_token_hash")
        return cls(
            schema=str(data["schema"]),
            token_id=str(data["token_id"]),
            parent_token_id=str(parent_token_id) if parent_token_id is not None else None,
            root_token_id=str(data["root_token_id"]),
            issuer_id=str(data["issuer_id"]),
            subject_id=str(data["subject_id"]),
            role=str(data["role"]),
            org_id=str(data["org_id"]),
            allowed_concepts=tuple(str(c) for c in raw_concepts),
            execution_boundary=str(data["execution_boundary"]),  # type: ignore[arg-type]
            max_calls=int(max_calls),
            depth=int(depth),
            max_depth=int(max_depth),
            issued_at_utc=str(data["issued_at_utc"]),
            expires_at=str(data["expires_at"]),
            traceparent=str(data.get("traceparent", "")),
            delegator_key_id=str(data["delegator_key_id"]),
            delegator_public_key_b64=str(data["delegator_public_key_b64"]),
            parent_token_hash=str(parent_token_hash) if parent_token_hash is not None else None,
            signature_b64=str(data["signature_b64"]),
            token_hash=str(data["token_hash"]),
        )


@dataclass(frozen=True)
class DelegationVerificationResult:
    valid: bool
    status: Literal["VERIFIED", "DENIED"]
    violation_code: str | None
    reason: str
    token_id: str
    root_token_id: str
    depth: int
    remaining_calls: int
    checks: list[str]
    receipt_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "violation_code": self.violation_code,
            "reason": self.reason,
            "token_id": self.token_id,
            "root_token_id": self.root_token_id,
            "depth": self.depth,
            "remaining_calls": self.remaining_calls,
            "checks": list(self.checks),
            "receipt_hash": self.receipt_hash,
        }


def _compute_token_hash(signing_body: dict[str, Any], signature_b64: str) -> str:
    return sha256_hex(canonical_json_bytes({**signing_body, "signature_b64": signature_b64}))


def encode_delegation_chain(chain: Sequence[DelegationToken | dict[str, Any]]) -> str:
    """Encode a delegation chain as an unpadded base64url canonical JSON array."""
    serialized = [item.to_dict() if isinstance(item, DelegationToken) else dict(item) for item in chain]
    return _b64u_encode(canonical_json_bytes(serialized))


def decode_delegation_chain(
    encoded: str | dict[str, Any] | Sequence[DelegationToken | dict[str, Any]],
) -> list[DelegationToken]:
    """Decode a delegation chain from base64url string, JSON string, dict, or list."""
    raw_items: Any
    if isinstance(encoded, str):
        stripped = encoded.strip()
        if not stripped:
            return []
        if stripped.startswith("[") or stripped.startswith("{"):
            raw_items = json.loads(stripped)
        else:
            raw_bytes = _b64u_decode(stripped)
            raw_items = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(raw_items, dict):
            raw_items = [raw_items]
    elif isinstance(encoded, dict):
        raw_items = [encoded]
    elif isinstance(encoded, Sequence):
        raw_items = list(encoded)
    else:
        raise ValueError(f"Unsupported delegation chain type: {type(encoded).__name__}")

    if not isinstance(raw_items, list):
        raise ValueError("Decoded delegation chain must be a list of tokens.")

    tokens: list[DelegationToken] = []
    for item in raw_items:
        if isinstance(item, DelegationToken):
            tokens.append(item)
        elif isinstance(item, dict):
            tokens.append(DelegationToken.from_dict(item))
        else:
            raise ValueError("Each item in delegation chain must be a DelegationToken or dict.")
    return tokens


def _role_attenuation_allowed(parent_role: str, child_role: str) -> bool:
    if child_role == parent_role:
        return True
    if parent_role == "executive" and child_role != "executive":
        return True
    return False


def verify_delegation_chain(
    chain: Sequence[DelegationToken | dict[str, Any]] | str | dict[str, Any],
    *,
    revoked_token_ids: set[str] | frozenset[str] = frozenset(),
    trusted_root_public_keys: set[str] | frozenset[str] | None = None,
    call_counts: dict[str, int] | None = None,
    concept_id: str | None = None,
    org_id: str | None = None,
    required_boundary: str | None = None,
    now_utc: datetime | None = None,
) -> DelegationVerificationResult:
    """Stateless offline verifier for an Ed25519-chained DelegationToken chain."""
    checks: list[str] = []
    try:
        tokens = decode_delegation_chain(chain)
    except Exception as exc:
        return DelegationVerificationResult(
            valid=False,
            status="DENIED",
            violation_code="BROKEN_CHAIN",
            reason=f"Failed to decode delegation chain: {exc}",
            token_id="",
            root_token_id="",
            depth=0,
            remaining_calls=0,
            checks=["chain_decode:DENY(BROKEN_CHAIN)"],
        )

    if not tokens:
        return DelegationVerificationResult(
            valid=False,
            status="DENIED",
            violation_code="BROKEN_CHAIN",
            reason="Delegation chain is empty.",
            token_id="",
            root_token_id="",
            depth=0,
            remaining_calls=0,
            checks=["chain_non_empty:DENY(BROKEN_CHAIN)"],
        )

    now = now_utc or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    else:
        now = now.astimezone(UTC)

    revoked_set = set(revoked_token_ids)
    usage_map = call_counts or {}
    root = tokens[0]
    leaf = tokens[-1]

    def _deny(
        code: str,
        reason: str,
        *,
        tok: DelegationToken = leaf,
        rem: int = 0,
    ) -> DelegationVerificationResult:
        checks.append(f"delegation:DENY({code})")
        return DelegationVerificationResult(
            valid=False,
            status="DENIED",
            violation_code=code,
            reason=reason,
            token_id=tok.token_id,
            root_token_id=root.root_token_id,
            depth=tok.depth,
            remaining_calls=max(0, rem),
            checks=checks,
        )

    # Root structural invariants
    if root.schema != DELEGATION_TOKEN_SCHEMA:
        return _deny("BROKEN_CHAIN", f"Unsupported root token schema: {root.schema!r}", tok=root)
    if root.depth != 0 or root.parent_token_id is not None or root.parent_token_hash is not None:
        return _deny(
            "BROKEN_CHAIN",
            "Root delegation token must have depth=0, parent_token_id=None, and parent_token_hash=None.",
            tok=root,
        )
    if root.root_token_id != root.token_id:
        return _deny(
            "BROKEN_CHAIN",
            "Root delegation token root_token_id must match its own token_id.",
            tok=root,
        )

    parsed_expiries: list[datetime] = []
    remaining_per_token: list[int] = []

    for idx, tok in enumerate(tokens):
        if tok.schema != DELEGATION_TOKEN_SCHEMA:
            return _deny("BROKEN_CHAIN", f"Unsupported token schema at depth {idx}: {tok.schema!r}", tok=tok)

        # Verify token hash and Ed25519 signature
        body = tok.signing_body()
        expected_hash = _compute_token_hash(body, tok.signature_b64)
        if tok.token_hash != expected_hash:
            return _deny(
                "INVALID_SIGNATURE",
                f"Token hash mismatch at token '{tok.token_id}' (depth={tok.depth}).",
                tok=tok,
            )
        try:
            pub_bytes = _b64_decode(tok.delegator_public_key_b64)
            sig_bytes = _b64_decode(tok.signature_b64)
        except Exception:
            return _deny(
                "INVALID_SIGNATURE",
                f"Invalid base64 key or signature encoding on token '{tok.token_id}'.",
                tok=tok,
            )
        if not Ed25519KeyPair.verify(pub_bytes, canonical_json_bytes(body), sig_bytes):
            return _deny(
                "INVALID_SIGNATURE",
                f"Ed25519 signature verification failed for token '{tok.token_id}' (depth={tok.depth}).",
                tok=tok,
            )
        checks.append(f"ed25519[{idx}]:OK({tok.delegator_key_id})")

        if idx == 0 and trusted_root_public_keys is not None:
            if tok.delegator_public_key_b64 not in trusted_root_public_keys:
                return _deny(
                    "UNTRUSTED_ROOT_KEY",
                    f"Root delegator public key '{tok.delegator_key_id}' is not in trusted_root_public_keys.",
                    tok=tok,
                )
            checks.append("trusted_root_key:OK")

        # Revocation checks (leaf and any ancestor)
        if tok.token_id in revoked_set:
            if idx == len(tokens) - 1:
                return _deny("TOKEN_REVOKED", f"Delegation token '{tok.token_id}' is revoked.", tok=tok)
            return _deny(
                "PARENT_TOKEN_REVOKED",
                f"Ancestor delegation token '{tok.token_id}' (depth={tok.depth}) is revoked.",
                tok=tok,
            )
        if (tok.parent_token_id and tok.parent_token_id in revoked_set) or tok.root_token_id in revoked_set:
            return _deny(
                "PARENT_TOKEN_REVOKED",
                f"Parent or root ancestor of token '{tok.token_id}' is revoked.",
                tok=tok,
            )

        # Expiry & TTL checks
        try:
            issued_dt = _parse_iso_utc(tok.issued_at_utc)
            expires_dt = _parse_iso_utc(tok.expires_at)
        except Exception as exc:
            return _deny("TOKEN_EXPIRED", f"Invalid timestamp on token '{tok.token_id}': {exc}", tok=tok)
        if expires_dt <= issued_dt:
            return _deny(
                "TOKEN_EXPIRED",
                f"Token '{tok.token_id}' has non-positive TTL (expires_at <= issued_at_utc).",
                tok=tok,
            )
        if now > expires_dt:
            return _deny(
                "TOKEN_EXPIRED",
                f"Token '{tok.token_id}' expired at {tok.expires_at}.",
                tok=tok,
            )
        parsed_expiries.append(expires_dt)

        # Bounds & lattice checks
        if tok.execution_boundary not in EXECUTION_BOUNDARY_RANK:
            return _deny(
                "BOUNDARY_ESCALATION_BLOCKED",
                f"Unknown execution_boundary '{tok.execution_boundary}' on token '{tok.token_id}'.",
                tok=tok,
            )
        if not tok.allowed_concepts or any(not c.strip() for c in tok.allowed_concepts):
            return _deny(
                "CONCEPT_WIDENING_BLOCKED",
                f"Token '{tok.token_id}' must declare at least one non-empty allowed concept.",
                tok=tok,
            )
        if tok.max_calls < 1:
            return _deny(
                "MAX_CALLS_EXCEEDED",
                f"Token '{tok.token_id}' has invalid max_calls={tok.max_calls} (< 1).",
                tok=tok,
            )
        if tok.max_depth < 0 or tok.depth < 0 or tok.depth > tok.max_depth:
            return _deny(
                "MAX_DEPTH_EXCEEDED",
                f"Token '{tok.token_id}' depth={tok.depth} exceeds max_depth={tok.max_depth}.",
                tok=tok,
            )

        # Parent-child linkage and strict monotone attenuation
        if idx > 0:
            parent = tokens[idx - 1]
            parent_exp = parsed_expiries[idx - 1]

            if (
                tok.parent_token_id != parent.token_id
                or tok.parent_token_hash != parent.token_hash
                or tok.root_token_id != root.token_id
            ):
                return _deny(
                    "BROKEN_CHAIN",
                    f"Broken parent linkage between '{parent.token_id}' and '{tok.token_id}'.",
                    tok=tok,
                )

            if tok.depth != parent.depth + 1 or tok.max_depth > parent.max_depth or tok.depth > parent.max_depth:
                return _deny(
                    "MAX_DEPTH_EXCEEDED",
                    f"Depth attenuation violated: child depth={tok.depth}, max_depth={tok.max_depth} vs parent depth={parent.depth}, max_depth={parent.max_depth}.",
                    tok=tok,
                )

            if tok.org_id != parent.org_id:
                return _deny(
                    "ORG_SWITCH_BLOCKED",
                    f"Child token '{tok.token_id}' attempted org switch '{parent.org_id}' -> '{tok.org_id}'.",
                    tok=tok,
                )

            if not _role_attenuation_allowed(parent.role, tok.role):
                return _deny(
                    "ROLE_ESCALATION_BLOCKED",
                    f"Child token '{tok.token_id}' attempted role change '{parent.role}' -> '{tok.role}'.",
                    tok=tok,
                )

            if "*" in tok.allowed_concepts and "*" not in parent.allowed_concepts:
                return _deny(
                    "CONCEPT_WIDENING_BLOCKED",
                    f"Child token '{tok.token_id}' attempted wildcard '*' concept widening.",
                    tok=tok,
                )
            if "*" not in parent.allowed_concepts and not set(tok.allowed_concepts).issubset(set(parent.allowed_concepts)):
                widened = sorted(set(tok.allowed_concepts) - set(parent.allowed_concepts))
                return _deny(
                    "CONCEPT_WIDENING_BLOCKED",
                    f"Child token '{tok.token_id}' widened allowed_concepts with {widened}.",
                    tok=tok,
                )

            if EXECUTION_BOUNDARY_RANK[tok.execution_boundary] > EXECUTION_BOUNDARY_RANK[parent.execution_boundary]:
                return _deny(
                    "BOUNDARY_ESCALATION_BLOCKED",
                    f"Child token '{tok.token_id}' escalated execution_boundary '{parent.execution_boundary}' -> '{tok.execution_boundary}'.",
                    tok=tok,
                )

            if tok.max_calls > parent.max_calls:
                return _deny(
                    "MAX_CALLS_EXCEEDED",
                    f"Child token '{tok.token_id}' max_calls={tok.max_calls} exceeds parent max_calls={parent.max_calls}.",
                    tok=tok,
                )

            if expires_dt > parent_exp:
                return _deny(
                    "EXPIRY_ESCALATION_BLOCKED",
                    f"Child token '{tok.token_id}' expires_at ({tok.expires_at}) exceeds parent ({parent.expires_at}).",
                    tok=tok,
                )

            checks.append(f"attenuate[{idx}]:OK(depth={tok.depth})")

        used = int(usage_map.get(tok.token_id, 0))
        rem = tok.max_calls - used
        if rem <= 0:
            return _deny(
                "CALL_BUDGET_EXHAUSTED",
                f"Call budget exhausted for token '{tok.token_id}' (used={used}, max_calls={tok.max_calls}).",
                tok=tok,
                rem=0,
            )
        remaining_per_token.append(rem)

    effective_remaining = min(remaining_per_token)

    # Request-level scope enforcement against leaf token
    if org_id is not None and org_id != leaf.org_id:
        return _deny(
            "ORG_SWITCH_BLOCKED",
            f"Requested org_id '{org_id}' does not match delegated leaf org_id '{leaf.org_id}'.",
            rem=effective_remaining,
        )

    if concept_id is not None:
        if "*" not in leaf.allowed_concepts and concept_id not in leaf.allowed_concepts:
            return _deny(
                "CONCEPT_WIDENING_BLOCKED",
                f"Requested concept '{concept_id}' is outside delegated allowed_concepts {list(leaf.allowed_concepts)}.",
                rem=effective_remaining,
            )

    if required_boundary is not None:
        if required_boundary not in EXECUTION_BOUNDARY_RANK:
            return _deny(
                "BOUNDARY_ESCALATION_BLOCKED",
                f"Unknown required_boundary '{required_boundary}'.",
                rem=effective_remaining,
            )
        if EXECUTION_BOUNDARY_RANK[required_boundary] > EXECUTION_BOUNDARY_RANK[leaf.execution_boundary]:
            return _deny(
                "BOUNDARY_ESCALATION_BLOCKED",
                f"Required boundary '{required_boundary}' exceeds delegated leaf boundary '{leaf.execution_boundary}'.",
                rem=effective_remaining,
            )

    checks.append(f"scope:OK(org={leaf.org_id}, boundary={leaf.execution_boundary}, rem={effective_remaining})")
    return DelegationVerificationResult(
        valid=True,
        status="VERIFIED",
        violation_code=None,
        reason=f"Verified {len(tokens)}-link delegation chain (leaf={leaf.token_id}, depth={leaf.depth}).",
        token_id=leaf.token_id,
        root_token_id=root.token_id,
        depth=leaf.depth,
        remaining_calls=effective_remaining,
        checks=checks,
    )


class DelegationManager:
    """Authority & runtime manager for Ed25519-chained DelegationTokens."""

    def __init__(
        self,
        *,
        ledger: ReceiptLedger | None = None,
        telemetry: SemanticTelemetry | None = None,
        signer: Ed25519KeyPair | None = None,
        sqlite_path: Path | None = None,
        trusted_root_public_keys: set[str] | None = None,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.telemetry = telemetry if telemetry is not None else SemanticTelemetry()
        self.signer = signer if signer is not None else Ed25519KeyPair.generate(key_id="stp-delegation-authority")
        self.trusted_root_public_keys = (
            set(trusted_root_public_keys) if trusted_root_public_keys is not None else None
        )
        self._lock = threading.RLock()
        self._sqlite_path = sqlite_path
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._tokens: dict[str, DelegationToken] = {}
        self._token_tenants: dict[str, str] = {}
        self._usage: dict[str, int] = {}
        self._revocations: dict[str, dict[str, Any]] = {}

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn: sqlite3.Connection | None = sqlite3.connect(str(sqlite_path), check_same_thread=False)
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)

        self._init_schema()
        self._load_from_sqlite()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _init_schema(self) -> None:
        assert self._conn is not None
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS delegation_tokens (
                token_id TEXT PRIMARY KEY,
                root_token_id TEXT NOT NULL,
                parent_token_id TEXT,
                depth INTEGER NOT NULL,
                org_id TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                token_json TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                issued_at_utc TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delegation_usage (
                token_id TEXT PRIMARY KEY,
                calls_used INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delegation_revocations (
                token_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                revoked_by TEXT NOT NULL,
                revoked_utc TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _load_from_sqlite(self) -> None:
        assert self._conn is not None
        for (token_json,) in self._conn.execute("SELECT token_json FROM delegation_tokens").fetchall():
            tok = DelegationToken.from_dict(json.loads(str(token_json)))
            self._tokens[tok.token_id] = tok

        for token_id, calls_used in self._conn.execute(
            "SELECT token_id, calls_used FROM delegation_usage"
        ).fetchall():
            self._usage[str(token_id)] = int(calls_used)

        for token_id, reason, revoked_by, revoked_utc in self._conn.execute(
            "SELECT token_id, reason, revoked_by, revoked_utc FROM delegation_revocations"
        ).fetchall():
            self._revocations[str(token_id)] = {
                "token_id": str(token_id),
                "reason": str(reason),
                "revoked_by": str(revoked_by),
                "revoked_utc": str(revoked_utc),
            }

    def _persist_token(self, token: DelegationToken, *, tenant_id: str | None = None) -> None:
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        self._token_tenants[token.token_id] = eff_tenant
        if self._storage is not None:
            self._storage.put_record(
                "delegation_tokens",
                eff_tenant,
                token.token_id,
                {**token.to_dict(), "tenant_id": eff_tenant},
            )
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT OR REPLACE INTO delegation_tokens (
                token_id, root_token_id, parent_token_id, depth, org_id, subject_id,
                token_json, token_hash, issued_at_utc, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                token.token_id,
                token.root_token_id,
                token.parent_token_id,
                token.depth,
                token.org_id,
                token.subject_id,
                json.dumps(token.to_dict(), sort_keys=True),
                token.token_hash,
                token.issued_at_utc,
                token.expires_at,
            ),
        )
        self._conn.execute(
            "INSERT OR IGNORE INTO delegation_usage (token_id, calls_used) VALUES (?, 0)",
            (token.token_id,),
        )
        self._conn.commit()

    def _persist_usage_increment(self, token_ids: Sequence[str]) -> None:
        for tid in token_ids:
            self._usage[tid] = self._usage.get(tid, 0) + 1
        if self._conn is not None:
            for tid in token_ids:
                self._conn.execute(
                    """
                    INSERT INTO delegation_usage (token_id, calls_used) VALUES (?, ?)
                    ON CONFLICT(token_id) DO UPDATE SET calls_used = excluded.calls_used
                    """,
                    (tid, self._usage[tid]),
                )
            self._conn.commit()

    def _mint_signed_token(
        self,
        *,
        token_id: str,
        parent_token_id: str | None,
        root_token_id: str,
        issuer_id: str,
        subject_id: str,
        role: str,
        org_id: str,
        allowed_concepts: tuple[str, ...],
        execution_boundary: ExecutionBoundary,
        max_calls: int,
        depth: int,
        max_depth: int,
        issued_at_utc: str,
        expires_at: str,
        traceparent: str,
        parent_token_hash: str | None,
        signer: Ed25519KeyPair,
    ) -> DelegationToken:
        signing_body = {
            "schema": DELEGATION_TOKEN_SCHEMA,
            "token_id": token_id,
            "parent_token_id": parent_token_id,
            "root_token_id": root_token_id,
            "issuer_id": issuer_id,
            "subject_id": subject_id,
            "role": role,
            "org_id": org_id,
            "allowed_concepts": list(allowed_concepts),
            "execution_boundary": execution_boundary,
            "max_calls": max_calls,
            "depth": depth,
            "max_depth": max_depth,
            "issued_at_utc": issued_at_utc,
            "expires_at": expires_at,
            "traceparent": traceparent,
            "delegator_key_id": signer.key_id,
            "delegator_public_key_b64": _b64_encode(signer.public_key),
            "parent_token_hash": parent_token_hash,
        }
        sig = signer.sign(canonical_json_bytes(signing_body))
        sig_b64 = _b64_encode(sig)
        tok_hash = _compute_token_hash(signing_body, sig_b64)
        return DelegationToken(
            schema=DELEGATION_TOKEN_SCHEMA,
            token_id=token_id,
            parent_token_id=parent_token_id,
            root_token_id=root_token_id,
            issuer_id=issuer_id,
            subject_id=subject_id,
            role=role,
            org_id=org_id,
            allowed_concepts=allowed_concepts,
            execution_boundary=execution_boundary,
            max_calls=max_calls,
            depth=depth,
            max_depth=max_depth,
            issued_at_utc=issued_at_utc,
            expires_at=expires_at,
            traceparent=traceparent,
            delegator_key_id=signer.key_id,
            delegator_public_key_b64=_b64_encode(signer.public_key),
            parent_token_hash=parent_token_hash,
            signature_b64=sig_b64,
            token_hash=tok_hash,
        )

    def issue_root_token(
        self,
        *,
        issuer_id: str,
        subject_id: str,
        role: str,
        org_id: str,
        allowed_concepts: Iterable[str],
        execution_boundary: ExecutionBoundary = "read_only",
        max_calls: int = 10,
        max_depth: int = 3,
        ttl_seconds: int = 3600,
        expires_at: str | None = None,
        traceparent: str = "",
        signer: Ed25519KeyPair | None = None,
        tenant_id: str | None = None,
    ) -> tuple[DelegationToken, list[DelegationToken]]:
        if not issuer_id or not issuer_id.strip():
            raise ValueError("issuer_id must be non-empty.")
        if not subject_id or not subject_id.strip():
            raise ValueError("subject_id must be non-empty.")
        if not role or not role.strip():
            raise ValueError("role must be non-empty.")
        if not org_id or not org_id.strip():
            raise ValueError("org_id must be non-empty.")
        if execution_boundary not in EXECUTION_BOUNDARY_RANK:
            raise ValueError(f"Unsupported execution_boundary: {execution_boundary!r}")
        if not _is_int_not_bool(max_calls) or max_calls < 1:
            raise ValueError("max_calls must be >= 1.")
        if not _is_int_not_bool(max_depth) or max_depth < 0:
            raise ValueError("max_depth must be >= 0.")

        concepts = _normalize_concepts(allowed_concepts)
        if not concepts:
            raise ValueError("allowed_concepts must contain at least one non-empty concept_id.")

        now = _utc_now()
        issued_at_utc = now.isoformat()
        if expires_at is not None:
            exp_dt = _parse_iso_utc(expires_at)
            if exp_dt <= now:
                raise ValueError("expires_at must be in the future.")
            eff_expires_at = exp_dt.isoformat()
        else:
            if not _is_int_not_bool(ttl_seconds) or ttl_seconds <= 0:
                raise ValueError("ttl_seconds must be >= 1.")
            eff_expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()

        effective_signer = signer or self.signer
        token_id = f"DEL-{uuid.uuid4().hex[:12]}"

        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            token = self._mint_signed_token(
                token_id=token_id,
                parent_token_id=None,
                root_token_id=token_id,
                issuer_id=issuer_id.strip(),
                subject_id=subject_id.strip(),
                role=role.strip(),
                org_id=org_id.strip(),
                allowed_concepts=concepts,
                execution_boundary=execution_boundary,
                max_calls=max_calls,
                depth=0,
                max_depth=max_depth,
                issued_at_utc=issued_at_utc,
                expires_at=eff_expires_at,
                traceparent=traceparent,
                parent_token_hash=None,
                signer=effective_signer,
            )
            self._tokens[token.token_id] = token
            self._usage.setdefault(token.token_id, 0)
            self._persist_token(token, tenant_id=eff_tenant)

            self.ledger.append(
                {
                    "event": "delegation_root_issued",
                    "status": "VERIFIED",
                    "token_id": token.token_id,
                    "root_token_id": token.root_token_id,
                    "issuer_id": token.issuer_id,
                    "subject_id": token.subject_id,
                    "role": token.role,
                    "org_id": token.org_id,
                    "tenant_id": eff_tenant,
                    "allowed_concepts": list(token.allowed_concepts),
                    "execution_boundary": token.execution_boundary,
                    "max_calls": token.max_calls,
                    "depth": 0,
                    "max_depth": token.max_depth,
                    "expires_at": token.expires_at,
                    "token_hash": token.token_hash,
                    "traceparent": traceparent,
                    "autonomous_action_executed": False,
                }
            )
            self.telemetry.record_delegation_event(
                event="issue",
                status="VERIFIED",
                token_id=token.token_id,
                parent_token_id=None,
                org_id=token.org_id,
                depth=0,
                violation_code=None,
                traceparent=traceparent,
            )
            return token, [token]

    def _block_attenuation(
        self,
        *,
        violation_code: str,
        reason: str,
        parent_token_id: str | None,
        subject_id: str,
        org_id: str,
        depth: int,
        traceparent: str,
        latency_ms: float = 0.0,
    ) -> None:
        self.ledger.append(
            {
                "event": "delegation_escalation_blocked",
                "status": "DENIED",
                "violation_code": violation_code,
                "reason": reason,
                "parent_token_id": parent_token_id,
                "subject_id": subject_id,
                "org_id": org_id,
                "depth": depth,
                "traceparent": traceparent,
                "autonomous_action_executed": False,
            }
        )
        self.telemetry.record_delegation_event(
            event="attenuate",
            status="DENIED",
            token_id="",
            parent_token_id=parent_token_id,
            org_id=org_id,
            depth=depth,
            violation_code=violation_code,
            latency_ms=latency_ms,
            traceparent=traceparent,
        )
        raise PermissionError(f"{violation_code}: {reason}")

    def attenuate_token(
        self,
        parent_chain: Sequence[DelegationToken | dict[str, Any]] | str | dict[str, Any],
        *,
        subject_id: str,
        allowed_concepts: Iterable[str] | None = None,
        org_id: str | None = None,
        role: str | None = None,
        execution_boundary: ExecutionBoundary | None = None,
        max_calls: int | None = None,
        max_depth: int | None = None,
        ttl_seconds: int | None = None,
        expires_at: str | None = None,
        traceparent: str = "",
        signer: Ed25519KeyPair | None = None,
        tenant_id: str | None = None,
    ) -> tuple[DelegationToken, list[DelegationToken]]:
        t0 = time.perf_counter()
        if not subject_id or not subject_id.strip():
            raise ValueError("subject_id must be non-empty.")

        with self._lock:
            try:
                tokens = decode_delegation_chain(parent_chain)
            except Exception as exc:
                self._block_attenuation(
                    violation_code="BROKEN_CHAIN",
                    reason=f"Unable to decode parent delegation chain: {exc}",
                    parent_token_id=None,
                    subject_id=subject_id.strip(),
                    org_id=org_id or "",
                    depth=0,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
                raise  # unreachable

            if not tokens:
                self._block_attenuation(
                    violation_code="BROKEN_CHAIN",
                    reason="Parent delegation chain is empty.",
                    parent_token_id=None,
                    subject_id=subject_id.strip(),
                    org_id=org_id or "",
                    depth=0,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            parent = tokens[-1]
            if is_tenant_scoped(tenant_id or self._tenant_id) and parent.token_id in self._token_tenants:
                enforce_tenant_access(
                    self._token_tenants[parent.token_id],
                    tenant_id or self._tenant_id,
                    resource=f"delegation_token '{parent.token_id}'",
                )
            now = _utc_now()
            parent_res = verify_delegation_chain(
                tokens,
                revoked_token_ids=set(self._revocations.keys()),
                trusted_root_public_keys=self.trusted_root_public_keys,
                call_counts=self._usage,
                now_utc=now,
            )
            if not parent_res.valid:
                vcode = parent_res.violation_code or "BROKEN_CHAIN"
                if vcode == "TOKEN_REVOKED":
                    vcode = "PARENT_TOKEN_REVOKED"
                self._block_attenuation(
                    violation_code=vcode,
                    reason=parent_res.reason,
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=org_id or parent.org_id,
                    depth=parent.depth + 1,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            child_depth = parent.depth + 1
            eff_org = org_id.strip() if org_id is not None else parent.org_id
            if eff_org != parent.org_id:
                self._block_attenuation(
                    violation_code="ORG_SWITCH_BLOCKED",
                    reason=f"Cannot switch org_id from '{parent.org_id}' to '{eff_org}'.",
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            eff_role = role.strip() if role is not None else parent.role
            if not _role_attenuation_allowed(parent.role, eff_role):
                self._block_attenuation(
                    violation_code="ROLE_ESCALATION_BLOCKED",
                    reason=f"Cannot escalate or switch role '{parent.role}' -> '{eff_role}'.",
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            eff_boundary: Any = execution_boundary if execution_boundary is not None else parent.execution_boundary
            if eff_boundary not in EXECUTION_BOUNDARY_RANK:
                self._block_attenuation(
                    violation_code="BOUNDARY_ESCALATION_BLOCKED",
                    reason=f"Unknown execution_boundary '{eff_boundary}'.",
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            if EXECUTION_BOUNDARY_RANK[eff_boundary] > EXECUTION_BOUNDARY_RANK[parent.execution_boundary]:
                self._block_attenuation(
                    violation_code="BOUNDARY_ESCALATION_BLOCKED",
                    reason=f"Cannot escalate execution_boundary '{parent.execution_boundary}' -> '{eff_boundary}'.",
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            if allowed_concepts is None:
                eff_concepts = parent.allowed_concepts
            else:
                eff_concepts = _normalize_concepts(allowed_concepts)
                if not eff_concepts:
                    self._block_attenuation(
                        violation_code="CONCEPT_WIDENING_BLOCKED",
                        reason="Attenuated allowed_concepts cannot be empty.",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                if "*" in eff_concepts and "*" not in parent.allowed_concepts:
                    self._block_attenuation(
                        violation_code="CONCEPT_WIDENING_BLOCKED",
                        reason="Cannot widen allowed_concepts to wildcard '*'.",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                if "*" not in parent.allowed_concepts and not set(eff_concepts).issubset(set(parent.allowed_concepts)):
                    widened = sorted(set(eff_concepts) - set(parent.allowed_concepts))
                    self._block_attenuation(
                        violation_code="CONCEPT_WIDENING_BLOCKED",
                        reason=f"Cannot widen allowed_concepts with {widened}.",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )

            eff_max_depth = parent.max_depth if max_depth is None else max_depth
            if (
                not _is_int_not_bool(eff_max_depth)
                or eff_max_depth < 0
                or eff_max_depth > parent.max_depth
                or child_depth > eff_max_depth
                or child_depth > parent.max_depth
            ):
                self._block_attenuation(
                    violation_code="MAX_DEPTH_EXCEEDED",
                    reason=f"Child depth={child_depth}, max_depth={eff_max_depth} exceeds parent max_depth={parent.max_depth}.",
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            parent_remaining = parent_res.remaining_calls
            eff_max_calls = parent_remaining if max_calls is None else max_calls
            if (
                not _is_int_not_bool(eff_max_calls)
                or eff_max_calls < 1
                or eff_max_calls > parent.max_calls
                or eff_max_calls > parent_remaining
            ):
                self._block_attenuation(
                    violation_code="MAX_CALLS_EXCEEDED",
                    reason=(
                        f"Child max_calls={eff_max_calls} invalid or exceeds parent budget "
                        f"(parent_max={parent.max_calls}, parent_remaining={parent_remaining})."
                    ),
                    parent_token_id=parent.token_id,
                    subject_id=subject_id.strip(),
                    org_id=eff_org,
                    depth=child_depth,
                    traceparent=traceparent,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

            parent_exp_dt = _parse_iso_utc(parent.expires_at)
            if expires_at is not None:
                try:
                    child_exp_dt = _parse_iso_utc(expires_at)
                except Exception as exc:
                    self._block_attenuation(
                        violation_code="TOKEN_EXPIRED",
                        reason=f"Invalid child expires_at: {exc}",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                    raise
                if child_exp_dt <= now:
                    self._block_attenuation(
                        violation_code="TOKEN_EXPIRED",
                        reason=f"Child expires_at ({expires_at}) is already expired.",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                if child_exp_dt > parent_exp_dt:
                    self._block_attenuation(
                        violation_code="EXPIRY_ESCALATION_BLOCKED",
                        reason=f"Child expires_at ({child_exp_dt.isoformat()}) exceeds parent ({parent.expires_at}).",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                eff_expires_at = child_exp_dt.isoformat()
            elif ttl_seconds is not None:
                if not _is_int_not_bool(ttl_seconds) or ttl_seconds <= 0:
                    self._block_attenuation(
                        violation_code="TOKEN_EXPIRED",
                        reason=f"Child ttl_seconds={ttl_seconds} must be >= 1.",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                child_exp_dt = now + timedelta(seconds=ttl_seconds)
                if child_exp_dt > parent_exp_dt:
                    self._block_attenuation(
                        violation_code="EXPIRY_ESCALATION_BLOCKED",
                        reason=f"Child expires_at ({child_exp_dt.isoformat()}) exceeds parent ({parent.expires_at}).",
                        parent_token_id=parent.token_id,
                        subject_id=subject_id.strip(),
                        org_id=eff_org,
                        depth=child_depth,
                        traceparent=traceparent,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    )
                eff_expires_at = child_exp_dt.isoformat()
            else:
                eff_expires_at = parent.expires_at

            effective_signer = signer or self.signer
            child_id = f"DEL-{uuid.uuid4().hex[:12]}"
            child = self._mint_signed_token(
                token_id=child_id,
                parent_token_id=parent.token_id,
                root_token_id=parent.root_token_id,
                issuer_id=parent.subject_id,
                subject_id=subject_id.strip(),
                role=eff_role,
                org_id=eff_org,
                allowed_concepts=eff_concepts,
                execution_boundary=eff_boundary,
                max_calls=eff_max_calls,
                depth=child_depth,
                max_depth=eff_max_depth,
                issued_at_utc=now.isoformat(),
                expires_at=eff_expires_at,
                traceparent=traceparent,
                parent_token_hash=parent.token_hash,
                signer=effective_signer,
            )
            self._tokens[child.token_id] = child
            self._usage.setdefault(child.token_id, 0)
            self._persist_token(child, tenant_id=tenant_id)

            new_chain = [*tokens, child]
            self.ledger.append(
                {
                    "event": "delegation_token_attenuated",
                    "status": "VERIFIED",
                    "token_id": child.token_id,
                    "parent_token_id": child.parent_token_id,
                    "root_token_id": child.root_token_id,
                    "issuer_id": child.issuer_id,
                    "subject_id": child.subject_id,
                    "role": child.role,
                    "org_id": child.org_id,
                    "allowed_concepts": list(child.allowed_concepts),
                    "execution_boundary": child.execution_boundary,
                    "max_calls": child.max_calls,
                    "depth": child.depth,
                    "max_depth": child.max_depth,
                    "expires_at": child.expires_at,
                    "token_hash": child.token_hash,
                    "traceparent": traceparent,
                    "autonomous_action_executed": False,
                }
            )
            self.telemetry.record_delegation_event(
                event="attenuate",
                status="VERIFIED",
                token_id=child.token_id,
                parent_token_id=child.parent_token_id,
                org_id=child.org_id,
                depth=child.depth,
                violation_code=None,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                traceparent=traceparent,
            )
            return child, new_chain

    def verify_chain(
        self,
        chain: Sequence[DelegationToken | dict[str, Any]] | str | dict[str, Any],
        *,
        concept_id: str | None = None,
        org_id: str | None = None,
        required_boundary: ExecutionBoundary | str | None = None,
        consume_call: bool = False,
        now_utc: datetime | None = None,
        traceparent: str = "",
        tenant_id: str | None = None,
    ) -> DelegationVerificationResult:
        t0 = time.perf_counter()
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        with self._lock:
            decoded_tokens: list[DelegationToken] = []
            try:
                decoded_tokens = decode_delegation_chain(chain)
            except Exception:
                decoded_tokens = []

            if scoped and decoded_tokens:
                for tok in decoded_tokens:
                    if tok.token_id in self._token_tenants:
                        enforce_tenant_access(
                            self._token_tenants[tok.token_id],
                            tenant_id or self._tenant_id,
                            resource=f"delegation_token '{tok.token_id}'",
                        )

            revoked_map = dict(self._revocations)
            if self._storage is not None:
                for raw in self._storage.list_records("delegation_revocations", eff_tenant):
                    rtid = str(raw.get("token_id", ""))
                    if rtid:
                        revoked_map[rtid] = dict(raw)

            res = verify_delegation_chain(
                chain,
                revoked_token_ids=set(revoked_map.keys()),
                trusted_root_public_keys=self.trusted_root_public_keys,
                call_counts=self._usage,
                concept_id=concept_id,
                org_id=org_id,
                required_boundary=required_boundary,
                now_utc=now_utc,
            )

            final_remaining = res.remaining_calls
            if res.valid and consume_call and decoded_tokens:
                token_ids = [t.token_id for t in decoded_tokens]
                self._persist_usage_increment(token_ids)
                final_remaining = min(t.max_calls - self._usage.get(t.token_id, 0) for t in decoded_tokens)

            leaf = decoded_tokens[-1] if decoded_tokens else None
            _, receipt_hash = self.ledger.append(
                {
                    "event": "delegation_verified" if res.valid else "delegation_verification_denied",
                    "status": res.status,
                    "violation_code": res.violation_code,
                    "reason": res.reason,
                    "token_id": res.token_id,
                    "parent_token_id": leaf.parent_token_id if leaf else None,
                    "root_token_id": res.root_token_id,
                    "depth": res.depth,
                    "concept_id": concept_id,
                    "org_id": org_id or (leaf.org_id if leaf else ""),
                    "required_boundary": required_boundary,
                    "consume_call": consume_call,
                    "remaining_calls": final_remaining,
                    "traceparent": traceparent,
                    "autonomous_action_executed": False,
                }
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.telemetry.record_delegation_event(
                event="verify",
                status=res.status,
                token_id=res.token_id,
                parent_token_id=leaf.parent_token_id if leaf else None,
                org_id=leaf.org_id if leaf else (org_id or ""),
                depth=res.depth,
                violation_code=res.violation_code,
                latency_ms=latency_ms,
                traceparent=traceparent,
            )
            return DelegationVerificationResult(
                valid=res.valid,
                status=res.status,
                violation_code=res.violation_code,
                reason=res.reason,
                token_id=res.token_id,
                root_token_id=res.root_token_id,
                depth=res.depth,
                remaining_calls=final_remaining,
                checks=list(res.checks),
                receipt_hash=receipt_hash,
            )

    def enforce_chain(
        self,
        chain: Sequence[DelegationToken | dict[str, Any]] | str | dict[str, Any],
        *,
        concept_id: str | None = None,
        org_id: str | None = None,
        required_boundary: ExecutionBoundary | str | None = None,
        consume_call: bool = True,
        now_utc: datetime | None = None,
        traceparent: str = "",
    ) -> DelegationVerificationResult:
        res = self.verify_chain(
            chain,
            concept_id=concept_id,
            org_id=org_id,
            required_boundary=required_boundary,
            consume_call=consume_call,
            now_utc=now_utc,
            traceparent=traceparent,
        )
        if not res.valid:
            raise PermissionError(f"{res.violation_code or 'DELEGATION_DENIED'}: {res.reason}")
        return res

    def revoke_token(
        self,
        token_id: str,
        *,
        reason: str = "revoked_by_authority",
        revoked_by: str = "admin",
        traceparent: str = "",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if not token_id or not token_id.strip():
            raise ValueError("token_id must be non-empty.")
        tid = token_id.strip()
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        now_iso = _utc_now().isoformat()
        with self._lock:
            if is_tenant_scoped(tenant_id or self._tenant_id) and tid in self._token_tenants:
                enforce_tenant_access(
                    self._token_tenants[tid],
                    tenant_id or self._tenant_id,
                    resource=f"delegation_token '{tid}'",
                )
            entry = {
                "token_id": tid,
                "reason": reason,
                "revoked_by": revoked_by,
                "revoked_utc": now_iso,
                "tenant_id": eff_tenant,
            }
            self._revocations[tid] = entry
            if self._storage is not None:
                self._storage.put_record("delegation_revocations", eff_tenant, tid, entry)
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO delegation_revocations (token_id, reason, revoked_by, revoked_utc)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(token_id) DO UPDATE SET
                        reason = excluded.reason,
                        revoked_by = excluded.revoked_by,
                        revoked_utc = excluded.revoked_utc
                    """,
                    (tid, reason, revoked_by, now_iso),
                )
                self._conn.commit()

            tok = self._tokens.get(tid)
            _, receipt_hash = self.ledger.append(
                {
                    "event": "delegation_token_revoked",
                    "status": "VERIFIED",
                    "token_id": tid,
                    "reason": reason,
                    "revoked_by": revoked_by,
                    "revoked_utc": now_iso,
                    "traceparent": traceparent,
                    "autonomous_action_executed": False,
                }
            )
            self.telemetry.record_delegation_event(
                event="revoke",
                status="VERIFIED",
                token_id=tid,
                parent_token_id=tok.parent_token_id if tok else None,
                org_id=tok.org_id if tok else "",
                depth=tok.depth if tok else 0,
                violation_code=None,
                traceparent=traceparent,
            )
            return {
                "revoked": True,
                **entry,
                "receipt_hash": receipt_hash,
            }

    def is_revoked(self, token_id: str) -> tuple[bool, str | None]:
        with self._lock:
            entry = self._revocations.get(token_id)
            if entry is None:
                return False, None
            return True, str(entry.get("reason", "revoked"))

    def get_usage(self, token_id: str) -> int:
        with self._lock:
            return int(self._usage.get(token_id, 0))
