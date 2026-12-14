from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect
import math
import re
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from .agent_runtime import SENSITIVE_KEYS, AttentionBudget, normalize_traceparent
from .crypto_provenance import (
    Ed25519KeyPair,
    _b64_decode,
    _b64_encode,
    canonical_json_bytes,
    sha256_hex,
)
from .delegation import (
    EXECUTION_BOUNDARY_RANK,
    DelegationManager,
    DelegationToken,
    decode_delegation_chain,
    verify_delegation_chain,
)
from .ledger import ReceiptLedger
from .middleware import _RAW_SQL_PATTERN, _contains_raw_sql
from .models import OKFConcept, Principal
from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation
from .proof_exchange import ClaimRevocationList, scan_packet_for_leakage
from .tenancy import resolve_effective_tenant_id

# ---------------------------------------------------------------------------
# Schema & Protocol Constants
# ---------------------------------------------------------------------------

STREAM_CHUNK_SCHEMA = "semantic-trust-plane.stream-chunk.v1"
STREAM_RECEIPT_SCHEMA = "semantic-trust-plane.streaming-receipt.v1"

StreamType = Literal["token", "tool_call", "voice_turn", "actuator_command"]
StreamTerminalStatus = Literal[
    "COMPLETED",
    "ABORTED_BOUNDARY",
    "ABORTED_BUDGET",
    "ABORTED_REVOKED",
    "ABORTED_DRIFT",
    "ABORTED_POLICY",
]

VALID_STREAM_TYPES: frozenset[str] = frozenset(
    {"token", "tool_call", "voice_turn", "actuator_command"}
)
VALID_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {
        "COMPLETED",
        "ABORTED_BOUNDARY",
        "ABORTED_BUDGET",
        "ABORTED_REVOKED",
        "ABORTED_DRIFT",
        "ABORTED_POLICY",
    }
)

STREAM_BOUNDARY_RANK: dict[str, int] = {
    "read_only": 0,
    "read_and_propose_escalation": 1,
    "hitl_signed_action": 2,
    "physical_interlock_required": 3,
}

STREAM_SENSITIVE_KEYS: frozenset[str] = SENSITIVE_KEYS | frozenset(
    {
        "firmware_signing_key",
        "signing_key",
        "private_key",
        "raw_audio_b64",
        "audio_b64",
        "pcm_bytes",
    }
)

_MUTATING_TOOL_PREFIXES: tuple[str, ...] = (
    "write_",
    "delete_",
    "update_",
    "insert_",
    "drop_",
    "alter_",
    "truncate_",
    "transfer_",
    "actuator_",
    "execute_",
    "apply_",
    "commit_",
    "mutate_",
    "modify_",
    "create_",
    "revoke_",
)

_MUTATING_TOOL_EXACT: frozenset[str] = frozenset(
    {
        "execute_sql",
        "raw_sql",
        "run_sql",
        "run_raw_sql",
        "execute_raw_sql",
        "direct_sql",
        "sql_query",
        "query_sql",
    }
)

_ESCALATED_EXECUTION_PREFIXES: tuple[str, ...] = (
    "actuator_",
    "execute_action",
    "apply_action",
    "commit_",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SECRET_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")

# Bounded partial-pattern holdback patterns (evaluated at end of string, max 64 chars)
_MAX_HOLDBACK_CHARS = 64
_PARTIAL_TAIL_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Partial SSN (with dash): e.g. "123-", "123-4", "123-45", "123-45-", "123-45-678"
    re.compile(r"\b\d{1,3}-(?:\d{0,2}-?|\d{2}-\d{0,3})$"),
    # Partial Phone (with separator): e.g. "555-", "555-123", "555-123-", "555.123.45", "555 123 "
    re.compile(r"\b\d{3}(?:[-.\s]\d{0,3}){1,2}$"),
    # Partial Email (contains '@'): e.g. "bob@", "bob@example", "bob@example.", "bob@example.c"
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]*$"),
    # Partial AWS access key: e.g. "AK", "AKI", "AKIA", "AKIAIOSFODNN"
    re.compile(r"\b(?:AK|AKI|AKIA[0-9A-Z]{0,15})$"),
    # Partial secret token: e.g. "sk", "sk-", "sk-proj123"
    re.compile(r"\b(?:sk|sk-[A-Za-z0-9_-]{0,15})$"),
)

_ORPHAN_EMAIL_DOMAIN_RE = re.compile(r"^@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ORPHAN_EMAIL_PARTIAL_RE = re.compile(r"^@[A-Za-z0-9.-]*$")
_TRAILING_LOCAL_PART_RE = re.compile(r"[A-Za-z0-9._%+-]+$")
_TRAILING_DIGITS_RE = re.compile(r"\b\d{1,3}$")
_CROSS_CHUNK_NUM_START_RE = re.compile(r"^(?:\d{1,2}-|[-.\s]\d|[-.\s]$)")
_PARTIAL_SSN_OR_PHONE_WINDOW_RE = re.compile(
    r"(?:\b\d{1,3}-(?:\d{0,2}-?|\d{2}-\d{0,3})|\b\d{3}(?:[-.\s]\d{0,3}){1,2})$"
)
_TRAILING_SECRET_PREFIX_RE = re.compile(r"\b(?:A|AK|AKI|s|sk)$")
_PARTIAL_SECRET_WINDOW_RE = re.compile(
    r"^(?:AK|AKI|AKIA[0-9A-Z]{0,15}|sk|sk-[A-Za-z0-9_-]{0,15})$"
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def compute_chunk_merkle_root(chunk_hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root using ReceiptLedger convention."""
    if not chunk_hashes:
        return hashlib.sha256(b"EMPTY_LEDGER").hexdigest()
    level = [str(h) for h in chunk_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def _json_safe_for_hash(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return f"[BYTES_SHA256:{sha256_hex(obj)}]"
    if isinstance(obj, dict):
        return {str(k): _json_safe_for_hash(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe_for_hash(v) for v in obj]
    return obj


def _redact_text(text: str) -> tuple[str, int, list[str]]:
    """Redact inline SSN, email, phone, AWS access keys, and API secret tokens."""
    count = 0
    tags: list[str] = []

    def _sub(pattern: re.Pattern[str], repl: str, tag: str, cur: str) -> str:
        nonlocal count
        matches = pattern.findall(cur)
        if matches:
            count += len(matches)
            tags.append(tag)
            return pattern.sub(repl, cur)
        return cur

    out = text
    out = _sub(_SSN_RE, "[REDACTED_SSN]", "ssn", out)
    out = _sub(_EMAIL_RE, "[REDACTED_EMAIL]", "email", out)
    out = _sub(_PHONE_RE, "[REDACTED_PHONE]", "phone", out)
    out = _sub(_AWS_KEY_RE, "[REDACTED_AWS_KEY]", "aws_key", out)
    out = _sub(_SECRET_TOKEN_RE, "[REDACTED_SECRET]", "secret_token", out)
    return out, count, tags


def _split_partial_pii_tail(text: str) -> tuple[str, str]:
    """Hold back a bounded (<= 64 char) trailing suffix if it matches an incomplete PII/secret prefix."""
    if not text:
        return "", ""
    best_start: int | None = None
    for pat in _PARTIAL_TAIL_PATTERNS:
        m = pat.search(text)
        if m:
            start = m.start()
            if len(text) - start > _MAX_HOLDBACK_CHARS:
                start = len(text) - _MAX_HOLDBACK_CHARS
            if best_start is None or start < best_start:
                best_start = start
    if best_start is None:
        return text, ""
    return text[:best_start], text[best_start:]


def _redact_structured_value(
    obj: Any,
    *,
    forbidden_fields: frozenset[str] = frozenset(),
    redact_pii: bool = True,
    path: str = "",
) -> tuple[Any, list[str], int, list[str]]:
    """Recursively redact sensitive/forbidden keys, raw bytes, and inline PII strings."""
    redacted_fields: list[str] = []
    count = 0
    tags: list[str] = []

    if isinstance(obj, bytes):
        field_name = path or "content"
        redacted_fields.append(field_name)
        return "[REDACTED_BYTES]", redacted_fields, 1, ["raw_bytes"]

    if isinstance(obj, str):
        if not redact_pii:
            return obj, [], 0, []
        clean, c, t = _redact_text(obj)
        if c > 0:
            redacted_fields.append(path or "content")
            return clean, redacted_fields, c, t
        return obj, [], 0, []

    if isinstance(obj, list):
        out_list = []
        for idx, item in enumerate(obj):
            sub_val, sub_fields, sub_c, sub_tags = _redact_structured_value(
                item,
                forbidden_fields=forbidden_fields,
                redact_pii=redact_pii,
                path=f"{path}[{idx}]",
            )
            out_list.append(sub_val)
            redacted_fields.extend(sub_fields)
            count += sub_c
            tags.extend(sub_tags)
        return out_list, redacted_fields, count, tags

    if isinstance(obj, tuple):
        out_list = []
        for idx, item in enumerate(obj):
            sub_val, sub_fields, sub_c, sub_tags = _redact_structured_value(
                item,
                forbidden_fields=forbidden_fields,
                redact_pii=redact_pii,
                path=f"{path}[{idx}]",
            )
            out_list.append(sub_val)
            redacted_fields.extend(sub_fields)
            count += sub_c
            tags.extend(sub_tags)
        return out_list, redacted_fields, count, tags

    if isinstance(obj, dict):
        out_dict: dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            k_low = k_str.strip().lower()
            cur_path = f"{path}.{k_str}" if path else k_str
            if k_low in STREAM_SENSITIVE_KEYS:
                out_dict[k_str] = "[REDACTED]"
                redacted_fields.append(cur_path)
                count += 1
                tags.append(f"sensitive_key:{k_low}")
                continue
            if forbidden_fields and k_low in forbidden_fields:
                out_dict[k_str] = "[REDACTED_POLICY]"
                redacted_fields.append(cur_path)
                count += 1
                tags.append(f"forbidden_field:{k_low}")
                continue
            sub_val, sub_fields, sub_c, sub_tags = _redact_structured_value(
                v,
                forbidden_fields=forbidden_fields,
                redact_pii=redact_pii,
                path=cur_path,
            )
            out_dict[k_str] = sub_val
            redacted_fields.extend(sub_fields)
            count += sub_c
            tags.extend(sub_tags)
        return out_dict, redacted_fields, count, tags

    return obj, [], 0, []


# ---------------------------------------------------------------------------
# Core Data Models
# ---------------------------------------------------------------------------


@dataclass
class StreamGuardConfig:
    stream_id: str = field(default_factory=lambda: f"STRM-{uuid.uuid4().hex[:12]}")
    stream_type: StreamType = "token"
    principal: Principal = field(
        default_factory=lambda: Principal(user_id="anonymous", role="viewer", org_id="org-default")
    )
    concept_id: str | None = None
    execution_boundary: str = "read_only"
    allowed_tool_names: tuple[str, ...] = ()
    max_chunks: int = 1000
    attention_budget: AttentionBudget | None = None
    max_attention_units: int | None = None
    delegation_chain: list[dict[str, Any]] | Sequence[DelegationToken | dict[str, Any]] | str | None = None
    delegation_manager: DelegationManager | None = None
    claim_crl: ClaimRevocationList | None = None
    crl_check_callback: Callable[[], bool] | None = None
    redact_pii: bool = True
    enforce_attestation: bool = True
    actuator_bounds: dict[str, Any] | None = None
    traceparent: str = ""
    tenant_id: str | None = None

    def __post_init__(self) -> None:
        if not self.stream_id or not str(self.stream_id).strip():
            self.stream_id = f"STRM-{uuid.uuid4().hex[:12]}"
        else:
            self.stream_id = str(self.stream_id).strip()
        if self.stream_type not in VALID_STREAM_TYPES:
            raise ValueError(f"Unsupported stream_type: {self.stream_type!r}")
        if isinstance(self.principal, dict):
            self.principal = Principal(
                user_id=str(self.principal["user_id"]),
                role=str(self.principal["role"]),
                org_id=str(self.principal["org_id"]),
                purpose=str(self.principal.get("purpose", "analytics")),
                allow_cross_org=bool(self.principal.get("allow_cross_org", False)),
            )
        if not isinstance(self.allowed_tool_names, tuple):
            self.allowed_tool_names = tuple(str(x) for x in self.allowed_tool_names)
        if self.max_chunks < 1:
            raise ValueError("max_chunks must be >= 1.")


@dataclass(frozen=True)
class StreamChunkInput:
    seq: int
    kind: StreamType
    content: str | dict[str, Any]
    attention_cost: int = 0
    is_proactive_proposal: bool = False
    required_boundary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": STREAM_CHUNK_SCHEMA,
            "seq": self.seq,
            "kind": self.kind,
            "content": copy.deepcopy(self.content),
            "attention_cost": self.attention_cost,
            "is_proactive_proposal": self.is_proactive_proposal,
            "required_boundary": self.required_boundary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, default_seq: int = 0, default_kind: StreamType = "token") -> StreamChunkInput:
        kind = str(data.get("kind", default_kind))
        if kind not in VALID_STREAM_TYPES:
            raise ValueError(f"Unsupported chunk kind: {kind!r}")
        return cls(
            seq=int(data.get("seq", default_seq)),
            kind=kind,  # type: ignore[arg-type]
            content=copy.deepcopy(data["content"]),
            attention_cost=int(data.get("attention_cost", 0)),
            is_proactive_proposal=bool(data.get("is_proactive_proposal", False)),
            required_boundary=(
                str(data["required_boundary"]) if data.get("required_boundary") is not None else None
            ),
        )


@dataclass(frozen=True)
class GuardedChunkResult:
    seq: int
    stream_id: str
    kind: str
    action: Literal["PASS", "REDACTED", "ABORT"]
    sanitized_content: str | dict[str, Any] | None
    chunk_sha256: str
    redacted_fields: list[str]
    pii_redactions_count: int
    violations: list[str]
    abort_reason: str | None = None
    abort_status: StreamTerminalStatus | None = None
    traceparent: str = ""
    latency_ms: float = 0.0
    schema: str = STREAM_CHUNK_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "seq": self.seq,
            "stream_id": self.stream_id,
            "kind": self.kind,
            "action": self.action,
            "sanitized_content": copy.deepcopy(self.sanitized_content),
            "chunk_sha256": self.chunk_sha256,
            "redacted_fields": list(self.redacted_fields),
            "pii_redactions_count": self.pii_redactions_count,
            "violations": list(self.violations),
            "abort_reason": self.abort_reason,
            "abort_status": self.abort_status,
            "traceparent": self.traceparent,
            "latency_ms": self.latency_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardedChunkResult:
        return cls(
            seq=int(data["seq"]),
            stream_id=str(data["stream_id"]),
            kind=str(data["kind"]),
            action=str(data["action"]),  # type: ignore[arg-type]
            sanitized_content=copy.deepcopy(data.get("sanitized_content")),
            chunk_sha256=str(data["chunk_sha256"]),
            redacted_fields=[str(x) for x in data.get("redacted_fields", [])],
            pii_redactions_count=int(data.get("pii_redactions_count", 0)),
            violations=[str(x) for x in data.get("violations", [])],
            abort_reason=str(data["abort_reason"]) if data.get("abort_reason") is not None else None,
            abort_status=(
                str(data["abort_status"]) if data.get("abort_status") is not None else None  # type: ignore[arg-type]
            ),
            traceparent=str(data.get("traceparent", "")),
            latency_ms=float(data.get("latency_ms", 0.0)),
            schema=str(data.get("schema", STREAM_CHUNK_SCHEMA)),
        )


@dataclass
class StreamingReceiptCheckpoint:
    schema: str = STREAM_RECEIPT_SCHEMA
    stream_id: str = ""
    stream_type: StreamType = "token"
    status: StreamTerminalStatus = "COMPLETED"
    principal_user: str = ""
    principal_role: str = ""
    principal_org: str = ""
    concept_id: str | None = None
    execution_boundary: str = "read_only"
    traceparent: str = ""
    chunk_count: int = 0
    accepted_chunks: int = 0
    redacted_chunks: int = 0
    total_pii_redactions: int = 0
    chunk_hashes: list[str] = field(default_factory=list)
    chunk_merkle_root: str = ""
    abort_reason: str | None = None
    violations: list[str] = field(default_factory=list)
    zero_raw_pii: bool = True
    zero_raw_audio: bool = True
    autonomous_action_executed: bool = False
    started_at_utc: str = ""
    completed_at_utc: str = ""
    signer_key_id: str = ""
    public_key_b64: str = ""
    signature_b64: str = ""
    signed_payload_sha256: str = ""
    ledger_receipt_index: int | None = None
    ledger_receipt_hash: str | None = None
    tenant_id: str = ""

    def signing_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "schema": self.schema,
            "stream_id": self.stream_id,
            "stream_type": self.stream_type,
            "status": self.status,
            "principal_user": self.principal_user,
            "principal_role": self.principal_role,
            "principal_org": self.principal_org,
            "concept_id": self.concept_id,
            "execution_boundary": self.execution_boundary,
            "traceparent": self.traceparent,
            "chunk_count": self.chunk_count,
            "accepted_chunks": self.accepted_chunks,
            "redacted_chunks": self.redacted_chunks,
            "total_pii_redactions": self.total_pii_redactions,
            "chunk_hashes": list(self.chunk_hashes),
            "chunk_merkle_root": self.chunk_merkle_root,
            "abort_reason": self.abort_reason,
            "violations": list(self.violations),
            "zero_raw_pii": self.zero_raw_pii,
            "zero_raw_audio": self.zero_raw_audio,
            "autonomous_action_executed": self.autonomous_action_executed,
            "started_at_utc": self.started_at_utc,
            "completed_at_utc": self.completed_at_utc,
            "signer_key_id": self.signer_key_id,
            "public_key_b64": self.public_key_b64,
        }
        if self.tenant_id:
            body["tenant_id"] = self.tenant_id
        return body

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_body(),
            "signature_b64": self.signature_b64,
            "signed_payload_sha256": self.signed_payload_sha256,
            "ledger_receipt_index": self.ledger_receipt_index,
            "ledger_receipt_hash": self.ledger_receipt_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> StreamingReceiptCheckpoint:
        if not isinstance(data, dict):
            raise ValueError("StreamingReceiptCheckpoint payload must be a dict.")
        idx_raw = data.get("ledger_receipt_index")
        return cls(
            schema=str(data["schema"]),
            stream_id=str(data["stream_id"]),
            stream_type=str(data["stream_type"]),  # type: ignore[arg-type]
            status=str(data["status"]),  # type: ignore[arg-type]
            principal_user=str(data["principal_user"]),
            principal_role=str(data["principal_role"]),
            principal_org=str(data["principal_org"]),
            concept_id=str(data["concept_id"]) if data.get("concept_id") is not None else None,
            execution_boundary=str(data["execution_boundary"]),
            traceparent=str(data["traceparent"]),
            chunk_count=int(data["chunk_count"]),
            accepted_chunks=int(data["accepted_chunks"]),
            redacted_chunks=int(data["redacted_chunks"]),
            total_pii_redactions=int(data["total_pii_redactions"]),
            chunk_hashes=[str(h) for h in data.get("chunk_hashes", [])],
            chunk_merkle_root=str(data["chunk_merkle_root"]),
            abort_reason=str(data["abort_reason"]) if data.get("abort_reason") is not None else None,
            violations=[str(v) for v in data.get("violations", [])],
            zero_raw_pii=bool(data["zero_raw_pii"]),
            zero_raw_audio=bool(data["zero_raw_audio"]),
            autonomous_action_executed=bool(data["autonomous_action_executed"]),
            started_at_utc=str(data["started_at_utc"]),
            completed_at_utc=str(data["completed_at_utc"]),
            signer_key_id=str(data["signer_key_id"]),
            public_key_b64=str(data["public_key_b64"]),
            signature_b64=str(data["signature_b64"]),
            signed_payload_sha256=str(data["signed_payload_sha256"]),
            ledger_receipt_index=int(idx_raw) if idx_raw is not None else None,
            ledger_receipt_hash=(
                str(data["ledger_receipt_hash"]) if data.get("ledger_receipt_hash") is not None else None
            ),
            tenant_id=str(data.get("tenant_id", "")),
        )


# ---------------------------------------------------------------------------
# StreamingSemanticGuard
# ---------------------------------------------------------------------------

_CHUNK_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"seq", "kind", "attention_cost", "is_proactive_proposal", "required_boundary"}
)


class StreamingSemanticGuard:
    """Real-time chunk-by-chunk semantic governance guard for token, tool, voice, and actuator streams."""

    def __init__(
        self,
        config: StreamGuardConfig,
        *,
        repo_root: Path | None = None,
        ledger: ReceiptLedger | None = None,
        signer: Ed25519KeyPair | None = None,
        telemetry: Any | None = None,
        catalog: dict[str, OKFConcept] | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.config = config
        self.repo_root: Path | None = Path(repo_root).resolve() if repo_root is not None else None
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.signer = signer if signer is not None else Ed25519KeyPair.generate(key_id="stp-streaming-guard")
        self.telemetry = telemetry
        self._static_catalog = catalog
        self.tenant_id = resolve_effective_tenant_id(tenant_id or config.tenant_id)

        norm_tp, _ = normalize_traceparent(config.traceparent)
        self.traceparent = norm_tp

        self._lock = threading.RLock()
        self._started_at_utc = _utc_now_iso()
        self._next_seq = 0
        self._chunk_count = 0
        self._accepted_chunks = 0
        self._redacted_chunks = 0
        self._total_pii_redactions = 0
        self._attention_units_used = 0
        self._chunk_hashes: list[str] = []
        self._violations: list[str] = []
        self._tail_buffer: str = ""
        self._recent_emitted_suffix: str = ""
        self._flushed_tail: str = ""
        self._prev_actuator_ts_ms: float | None = None
        self._aborted = False
        self._finalized = False
        self._terminal_status: StreamTerminalStatus = "COMPLETED"
        self._abort_reason: str | None = None
        self._receipt: StreamingReceiptCheckpoint | None = None

    @property
    def stream_id(self) -> str:
        return self.config.stream_id

    @property
    def terminated(self) -> bool:
        return self._aborted or self._finalized

    @property
    def receipt(self) -> StreamingReceiptCheckpoint | None:
        return self._receipt

    @property
    def flushed_tail(self) -> str:
        return self._flushed_tail

    def _coerce_chunk(self, raw_chunk: StreamChunkInput | dict[str, Any] | str) -> StreamChunkInput:
        if isinstance(raw_chunk, StreamChunkInput):
            self._next_seq = max(self._next_seq, int(raw_chunk.seq) + 1)
            return raw_chunk
        if isinstance(raw_chunk, str):
            seq = self._next_seq
            self._next_seq += 1
            return StreamChunkInput(seq=seq, kind=self.config.stream_type, content=raw_chunk)
        if isinstance(raw_chunk, dict):
            seq = int(raw_chunk.get("seq", self._next_seq))
            self._next_seq = max(self._next_seq, seq + 1)
            kind = str(raw_chunk.get("kind", self.config.stream_type))
            if kind not in VALID_STREAM_TYPES:
                raise ValueError(f"Unsupported chunk kind: {kind!r}")
            if "content" in raw_chunk:
                content = copy.deepcopy(raw_chunk["content"])
            else:
                content = {
                    k: copy.deepcopy(v)
                    for k, v in raw_chunk.items()
                    if k not in _CHUNK_ENVELOPE_KEYS
                }
            return StreamChunkInput(
                seq=seq,
                kind=kind,  # type: ignore[arg-type]
                content=content,
                attention_cost=int(raw_chunk.get("attention_cost", 0)),
                is_proactive_proposal=bool(raw_chunk.get("is_proactive_proposal", False)),
                required_boundary=(
                    str(raw_chunk["required_boundary"])
                    if raw_chunk.get("required_boundary") is not None
                    else None
                ),
            )
        raise ValueError(f"Unsupported chunk input type: {type(raw_chunk).__name__}")

    @staticmethod
    def _sanitize_reason(reason: str) -> str:
        clean, _, _ = _redact_text(str(reason))
        return clean

    def _emit_abort(
        self,
        *,
        seq: int,
        kind: str,
        status: StreamTerminalStatus,
        reason: str,
        violations: list[str] | None = None,
        t0: float,
        mutate_terminal_state: bool = True,
    ) -> GuardedChunkResult:
        safe_reason = self._sanitize_reason(reason)
        safe_violations = [self._sanitize_reason(v) for v in (violations or [safe_reason])]
        chunk_sha = sha256_hex(
            canonical_json_bytes(
                {
                    "seq": seq,
                    "kind": kind,
                    "action": "ABORT",
                    "abort_status": status,
                    "abort_reason": safe_reason,
                    "violations": safe_violations,
                }
            )
        )
        if mutate_terminal_state:
            self._aborted = True
            self._terminal_status = status
            self._abort_reason = safe_reason
            self._chunk_count += 1
            self._chunk_hashes.append(chunk_sha)
            for v in safe_violations:
                if v not in self._violations:
                    self._violations.append(v)
            self.finalize()

        return GuardedChunkResult(
            seq=seq,
            stream_id=self.config.stream_id,
            kind=kind,
            action="ABORT",
            sanitized_content=None,
            chunk_sha256=chunk_sha,
            redacted_fields=[],
            pii_redactions_count=0,
            violations=safe_violations,
            abort_reason=safe_reason,
            abort_status=status,
            traceparent=self.traceparent,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    def _resolve_catalog(self) -> dict[str, OKFConcept]:
        if self._static_catalog is not None:
            return self._static_catalog
        if self.repo_root is not None and (self.repo_root / "okf").is_dir():
            return load_okf_catalog(self.repo_root)
        return {}

    def _check_attestation(self) -> tuple[bool, str | None, OKFConcept | None]:
        catalog = self._resolve_catalog()
        if not self.config.enforce_attestation:
            concept = catalog.get(self.config.concept_id) if self.config.concept_id else None
            return True, None, concept

        if self.repo_root is None:
            concept = catalog.get(self.config.concept_id) if self.config.concept_id else None
            return True, None, concept

        if not (self.repo_root / "okf").is_dir():
            return False, "DRIFT_BLOCKED: OKF directory not found under repo_root.", None

        if self.config.concept_id is not None:
            if self.config.concept_id not in catalog:
                return False, f"DRIFT_BLOCKED: Unknown OKF concept '{self.config.concept_id}'.", None
            concept = catalog[self.config.concept_id]
            check, _ = verify_attestation(concept, self.repo_root)
            if not check.verified:
                return False, f"DRIFT_BLOCKED: {check.reason}", concept
            return True, None, concept

        for concept in catalog.values():
            check, _ = verify_attestation(concept, self.repo_root)
            if not check.verified:
                return False, f"DRIFT_BLOCKED: {concept.concept_id}: {check.reason}", None
        return True, None, None

    def _check_revocation_and_delegation(self) -> tuple[bool, StreamTerminalStatus | None, str | None]:
        # 1. External live CRL callback (always checked even without delegation_chain)
        if self.config.crl_check_callback is not None:
            try:
                if bool(self.config.crl_check_callback()):
                    return False, "ABORTED_REVOKED", "CRL_CALLBACK_REVOKED: stream aborted by live CRL callback."
            except Exception as exc:
                return False, "ABORTED_REVOKED", f"CRL_CALLBACK_ERROR: fail-closed revocation ({exc})."

        # 2. Check ClaimRevocationList on stream/signer directly
        if self.config.claim_crl is not None:
            revoked, rev_msg = self.config.claim_crl.is_revoked(
                self.config.stream_id,
                key_id=self.signer.key_id,
                tenant_id=self.tenant_id if self.config.tenant_id else None,
            )
            if revoked:
                return False, "ABORTED_REVOKED", f"CRL_REVOKED: {rev_msg}"

        if self.config.delegation_chain is None:
            return True, None, None

        try:
            tokens = decode_delegation_chain(self.config.delegation_chain)
        except Exception as exc:
            return False, "ABORTED_REVOKED", f"BROKEN_CHAIN: Unable to decode delegation chain ({exc})."

        revoked_ids: set[str] = set()
        usage_map: dict[str, int] | None = None
        trusted_roots: set[str] | None = None

        mgr = self.config.delegation_manager
        if mgr is not None:
            with mgr._lock:
                revoked_ids.update(mgr._revocations.keys())
                usage_map = dict(mgr._usage)
                trusted_roots = mgr.trusted_root_public_keys

        if self.config.claim_crl is not None:
            eff_tid = self.tenant_id if self.config.tenant_id else None
            for tok in tokens:
                is_rev, rev_msg = self.config.claim_crl.is_revoked(
                    tok.token_id,
                    key_id=tok.delegator_key_id,
                    tenant_id=eff_tid,
                )
                if is_rev:
                    revoked_ids.add(tok.token_id)
                    return False, "ABORTED_REVOKED", f"CRL_REVOKED: {rev_msg}"
                if tok.parent_token_id:
                    p_rev, p_msg = self.config.claim_crl.is_revoked(
                        tok.parent_token_id,
                        tenant_id=eff_tid,
                    )
                    if p_rev:
                        revoked_ids.add(tok.parent_token_id)
                        return False, "ABORTED_REVOKED", f"CRL_REVOKED: {p_msg}"
                r_rev, r_msg = self.config.claim_crl.is_revoked(
                    tok.root_token_id,
                    tenant_id=eff_tid,
                )
                if r_rev:
                    revoked_ids.add(tok.root_token_id)
                    return False, "ABORTED_REVOKED", f"CRL_REVOKED: {r_msg}"

        req_boundary = (
            self.config.execution_boundary
            if self.config.execution_boundary in EXECUTION_BOUNDARY_RANK
            else None
        )
        res = verify_delegation_chain(
            tokens,
            revoked_token_ids=revoked_ids,
            trusted_root_public_keys=trusted_roots,
            call_counts=usage_map,
            concept_id=self.config.concept_id,
            org_id=self.config.principal.org_id,
            required_boundary=req_boundary,
        )
        if not res.valid:
            vcode = res.violation_code or "DELEGATION_DENIED"
            if vcode in {"TOKEN_REVOKED", "PARENT_TOKEN_REVOKED", "TOKEN_EXPIRED", "UNTRUSTED_ROOT_KEY", "INVALID_SIGNATURE", "BROKEN_CHAIN"}:
                return False, "ABORTED_REVOKED", f"{vcode}: {res.reason}"
            if vcode == "BOUNDARY_ESCALATION_BLOCKED":
                return False, "ABORTED_BOUNDARY", f"{vcode}: {res.reason}"
            if vcode in {"CALL_BUDGET_EXHAUSTED", "MAX_CALLS_EXCEEDED"}:
                return False, "ABORTED_BUDGET", f"{vcode}: {res.reason}"
            return False, "ABORTED_POLICY", f"{vcode}: {res.reason}"

        return True, None, None

    def _check_budget(self, chunk: StreamChunkInput) -> tuple[bool, str | None]:
        if self._chunk_count >= self.config.max_chunks:
            return False, f"MAX_CHUNKS_EXCEEDED: chunk count reached max_chunks={self.config.max_chunks}."

        effective_cost = 1 if (chunk.is_proactive_proposal and chunk.attention_cost == 0) else max(0, int(chunk.attention_cost))
        budget = self.config.attention_budget

        if budget is not None:
            if budget.proactive_paused and chunk.is_proactive_proposal:
                budget.budget_suppressions += 1
                return False, "PROACTIVE_PAUSED: AttentionBudget has proactive_paused=True."
            if budget.exhausted or budget.remaining <= 0:
                budget.budget_suppressions += 1
                return False, "ATTENTION_BUDGET_EXHAUSTED: AttentionBudget remaining is 0."
            if effective_cost > budget.remaining:
                budget.budget_suppressions += 1
                return (
                    False,
                    f"ATTENTION_BUDGET_EXHAUSTED: cost={effective_cost} exceeds remaining={budget.remaining}.",
                )

        if self.config.max_attention_units is not None:
            if self.config.max_attention_units <= 0 or (
                self._attention_units_used + effective_cost > self.config.max_attention_units
            ):
                return (
                    False,
                    f"ATTENTION_BUDGET_EXHAUSTED: max_attention_units={self.config.max_attention_units} exceeded.",
                )

        if budget is not None and effective_cost > 0:
            budget.used_in_session += effective_cost
            budget.used_in_current_turn += effective_cost
        self._attention_units_used += effective_cost
        return True, None

    def _extract_tool_info(self, chunk: StreamChunkInput) -> tuple[str, dict[str, Any]]:
        if isinstance(chunk.content, dict):
            tool_name = str(
                chunk.content.get("tool_name")
                or chunk.content.get("name")
                or chunk.content.get("tool")
                or ""
            ).strip()
            raw_args = (
                chunk.content.get("arguments")
                if "arguments" in chunk.content
                else chunk.content.get("args", chunk.content.get("params", chunk.content))
            )
            args = dict(raw_args) if isinstance(raw_args, dict) else {"value": raw_args}
            return tool_name, args
        return str(chunk.content).strip(), {}

    def _check_actuator_bounds(self, chunk: StreamChunkInput) -> tuple[bool, str | None]:
        if not isinstance(chunk.content, dict):
            return False, "ACTUATOR_PAYLOAD_INVALID: actuator_command content must be a dict."
        cmd = chunk.content

        if bool(cmd.get("emergency_stop", False)) is True:
            return False, "EMERGENCY_STOP_TRIGGERED: emergency_stop=True aborted actuator stream."

        if "physical_execution_authorized" in cmd and cmd["physical_execution_authorized"] is not False:
            return (
                False,
                "PHYSICAL_EXECUTION_BLOCKED: physical_execution_authorized must be False in software guard.",
            )

        bounds = self.config.actuator_bounds or {}
        require_hvil = bool(bounds.get("require_hvil_closed", bounds.get("hvil_required", False)))
        if "hvil_closed" in cmd:
            if cmd["hvil_closed"] is not True:
                return False, "HVIL_OPEN: physical interlock hvil_closed must be True."
        elif require_hvil:
            return False, "HVIL_MISSING: required physical interlock hvil_closed=True missing."

        def _check_finite(name: str, val: Any) -> float:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Non-numeric actuator field '{name}'")
            fval = float(val)
            if not math.isfinite(fval):
                raise ValueError(f"Non-finite actuator field '{name}'")
            return fval

        try:
            # Torque
            for t_key in ("requested_torque_nm", "torque_nm", "torque"):
                if t_key in cmd and cmd[t_key] is not None:
                    t_val = _check_finite(t_key, cmd[t_key])
                    t_min = bounds.get("min_torque_nm", bounds.get("min_torque"))
                    t_max = bounds.get("max_torque_nm", bounds.get("max_torque"))
                    if t_min is not None and t_val < float(t_min):
                        return False, f"TORQUE_OUT_OF_BOUNDS: {t_key}={t_val} < min {t_min}."
                    if t_max is not None and t_val > float(t_max):
                        return False, f"TORQUE_OUT_OF_BOUNDS: {t_key}={t_val} > max {t_max}."

            # Speed
            for s_key in ("wheel_speed_rpm", "speed_rpm", "speed"):
                if s_key in cmd and cmd[s_key] is not None:
                    s_val = _check_finite(s_key, cmd[s_key])
                    s_min = bounds.get("min_wheel_speed_rpm", bounds.get("min_speed_rpm", bounds.get("min_speed")))
                    s_max = bounds.get("max_wheel_speed_rpm", bounds.get("max_speed_rpm", bounds.get("max_speed")))
                    if s_min is not None and s_val < float(s_min):
                        return False, f"SPEED_OUT_OF_BOUNDS: {s_key}={s_val} < min {s_min}."
                    if s_max is not None and s_val > float(s_max):
                        return False, f"SPEED_OUT_OF_BOUNDS: {s_key}={s_val} > max {s_max}."

            # Roll & Pitch
            for ang_key, min_keys, max_keys in (
                ("roll_deg", ("min_roll_deg", "min_roll"), ("max_roll_deg", "max_roll")),
                ("roll", ("min_roll_deg", "min_roll"), ("max_roll_deg", "max_roll")),
                ("pitch_deg", ("min_pitch_deg", "min_pitch"), ("max_pitch_deg", "max_pitch")),
                ("pitch", ("min_pitch_deg", "min_pitch"), ("max_pitch_deg", "max_pitch")),
            ):
                if ang_key in cmd and cmd[ang_key] is not None:
                    aval = _check_finite(ang_key, cmd[ang_key])
                    amin = next((bounds[k] for k in min_keys if k in bounds and bounds[k] is not None), None)
                    amax = next((bounds[k] for k in max_keys if k in bounds and bounds[k] is not None), None)
                    if amin is not None and aval < float(amin):
                        return False, f"ATTITUDE_OUT_OF_BOUNDS: {ang_key}={aval} < min {amin}."
                    if amax is not None:
                        if amin is None and abs(aval) > float(amax):
                            return False, f"ATTITUDE_OUT_OF_BOUNDS: |{ang_key}|={abs(aval)} > max {amax}."
                        if amin is not None and aval > float(amax):
                            return False, f"ATTITUDE_OUT_OF_BOUNDS: {ang_key}={aval} > max {amax}."

            # Optional HV voltage & cell temperature
            if "hv_voltage_v" in cmd and cmd["hv_voltage_v"] is not None:
                v_val = _check_finite("hv_voltage_v", cmd["hv_voltage_v"])
                if bounds.get("hv_voltage_min_v") is not None and v_val < float(bounds["hv_voltage_min_v"]):
                    return False, f"HV_VOLTAGE_OUT_OF_BOUNDS: {v_val} < {bounds['hv_voltage_min_v']}."
                if bounds.get("hv_voltage_max_v") is not None and v_val > float(bounds["hv_voltage_max_v"]):
                    return False, f"HV_VOLTAGE_OUT_OF_BOUNDS: {v_val} > {bounds['hv_voltage_max_v']}."

            if "cell_temp_c" in cmd and cmd["cell_temp_c"] is not None:
                c_val = _check_finite("cell_temp_c", cmd["cell_temp_c"])
                if bounds.get("cell_temp_min_c") is not None and c_val < float(bounds["cell_temp_min_c"]):
                    return False, f"CELL_TEMP_OUT_OF_BOUNDS: {c_val} < {bounds['cell_temp_min_c']}."
                if bounds.get("cell_temp_max_c") is not None and c_val > float(bounds["cell_temp_max_c"]):
                    return False, f"CELL_TEMP_OUT_OF_BOUNDS: {c_val} > {bounds['cell_temp_max_c']}."

            # Watchdog monotonicity
            if "timestamp_ms" in cmd and cmd["timestamp_ms"] is not None:
                ts_ms = _check_finite("timestamp_ms", cmd["timestamp_ms"])
                if self._prev_actuator_ts_ms is not None:
                    if ts_ms < self._prev_actuator_ts_ms:
                        return False, f"WATCHDOG_NON_MONOTONIC: timestamp_ms={ts_ms} < prev={self._prev_actuator_ts_ms}."
                    wd_timeout = bounds.get("watchdog_timeout_ms")
                    if wd_timeout is not None and (ts_ms - self._prev_actuator_ts_ms) > float(wd_timeout):
                        return (
                            False,
                            f"WATCHDOG_TIMEOUT: delta_ms={ts_ms - self._prev_actuator_ts_ms} > {wd_timeout}.",
                        )
                self._prev_actuator_ts_ms = ts_ms
        except ValueError as exc:
            return False, f"ACTUATOR_VALUE_INVALID: {exc}"

        return True, None

    def _check_boundary(self, chunk: StreamChunkInput) -> tuple[bool, str | None]:
        boundary = self.config.execution_boundary
        if boundary not in STREAM_BOUNDARY_RANK:
            return False, f"BOUNDARY_INVALID: Unknown execution_boundary '{boundary}'."

        if chunk.required_boundary is not None:
            if chunk.required_boundary not in STREAM_BOUNDARY_RANK:
                return False, f"BOUNDARY_INVALID: Unknown chunk required_boundary '{chunk.required_boundary}'."
            if STREAM_BOUNDARY_RANK[chunk.required_boundary] > STREAM_BOUNDARY_RANK[boundary]:
                return (
                    False,
                    f"BOUNDARY_ESCALATION_BLOCKED: chunk requires '{chunk.required_boundary}' "
                    f"above stream boundary '{boundary}'.",
                )

        if chunk.kind == "actuator_command" or boundary == "physical_interlock_required":
            if boundary != "physical_interlock_required":
                return (
                    False,
                    f"BOUNDARY_BLOCKED: actuator_command requires 'physical_interlock_required', got '{boundary}'.",
                )
            if chunk.kind == "actuator_command":
                return self._check_actuator_bounds(chunk)

        if chunk.kind == "tool_call":
            tool_name, args = self._extract_tool_info(chunk)
            if self.config.allowed_tool_names and tool_name not in self.config.allowed_tool_names:
                return False, f"TOOL_NOT_ALLOWED: tool '{tool_name}' is outside allowed_tool_names."

            sql_hit = _contains_raw_sql(tool_name, args)
            if sql_hit is not None:
                return False, f"RAW_SQL_BLOCKED: {sql_hit}"

            tlow = tool_name.lower()
            if boundary == "read_only":
                if tlow in _MUTATING_TOOL_EXACT or any(tlow.startswith(p) for p in _MUTATING_TOOL_PREFIXES):
                    return (
                        False,
                        f"BOUNDARY_BLOCKED: mutating/write tool '{tool_name}' forbidden under 'read_only'.",
                    )
            elif boundary == "read_and_propose_escalation":
                if any(tlow.startswith(p) for p in _ESCALATED_EXECUTION_PREFIXES) or tlow in _MUTATING_TOOL_EXACT:
                    return (
                        False,
                        f"BOUNDARY_BLOCKED: direct execution tool '{tool_name}' forbidden under 'read_and_propose_escalation'.",
                    )

        # Also catch raw SQL embedded in string token/voice chunks
        if isinstance(chunk.content, str) and _RAW_SQL_PATTERN.search(chunk.content):
            if boundary == "read_only":
                return False, "RAW_SQL_BLOCKED: raw SQL statement detected in read_only stream."

        return True, None

    def _check_okf_policy(
        self, chunk: StreamChunkInput, concept: OKFConcept | None
    ) -> tuple[bool, str | None, frozenset[str]]:
        if concept is None:
            return True, None, frozenset()

        if self.config.principal.role not in concept.allowed_roles:
            return (
                False,
                f"POLICY_ROLE_DENIED: role '{self.config.principal.role}' is not in allowed_roles for '{concept.concept_id}'.",
                frozenset(concept.forbidden_fields),
            )

        forbidden = frozenset(f.lower() for f in concept.forbidden_fields)
        if not forbidden:
            return True, None, forbidden

        if isinstance(chunk.content, dict):
            req_fields: set[str] = set()
            for container_key in ("requested_fields", "group_by", "fields"):
                vals = chunk.content.get(container_key)
                if isinstance(vals, (list, tuple, set)):
                    req_fields.update(str(x).strip().lower() for x in vals)
            args = chunk.content.get("arguments")
            if isinstance(args, dict):
                for container_key in ("requested_fields", "group_by", "fields"):
                    vals = args.get(container_key)
                    if isinstance(vals, (list, tuple, set)):
                        req_fields.update(str(x).strip().lower() for x in vals)
                flt = args.get("filters")
                if isinstance(flt, dict):
                    req_fields.update(str(k).strip().lower() for k in flt.keys())
            flt_top = chunk.content.get("filters")
            if isinstance(flt_top, dict):
                req_fields.update(str(k).strip().lower() for k in flt_top.keys())

            hits = sorted(req_fields.intersection(forbidden))
            if hits:
                return (
                    False,
                    f"POLICY_FORBIDDEN_FIELDS: OKF '{concept.concept_id}' forbids {hits}.",
                    forbidden,
                )

            if chunk.kind == "tool_call" or not self.config.redact_pii:
                # Check dict keys recursively for forbidden fields
                def _find_forbidden_key(d: Any) -> list[str]:
                    found: list[str] = []
                    if isinstance(d, dict):
                        for k, v in d.items():
                            kl = str(k).strip().lower()
                            if kl in forbidden:
                                found.append(kl)
                            found.extend(_find_forbidden_key(v))
                    elif isinstance(d, (list, tuple)):
                        for item in d:
                            found.extend(_find_forbidden_key(item))
                    return found

                key_hits = sorted(set(_find_forbidden_key(chunk.content)))
                if key_hits:
                    return (
                        False,
                        f"POLICY_FORBIDDEN_FIELDS: OKF '{concept.concept_id}' forbids fields {key_hits}.",
                        forbidden,
                    )

        return True, None, forbidden

    def _redact_chunk_content(
        self,
        chunk: StreamChunkInput,
        *,
        forbidden_fields: frozenset[str],
    ) -> tuple[str | dict[str, Any], list[str], int, list[str]]:
        is_string_stream = (
            chunk.kind in ("token", "voice_turn")
            and isinstance(chunk.content, str)
        )

        if is_string_stream:
            text = str(chunk.content)
            if not self.config.redact_pii:
                self._tail_buffer = ""
                return text, [], 0, []

            # Handle cross-chunk split where local part was emitted and next chunk starts with @domain
            orphan_redactions = 0
            orphan_tags: list[str] = []
            combined = self._tail_buffer + text
            if (
                self._recent_emitted_suffix
                and _TRAILING_LOCAL_PART_RE.search(self._recent_emitted_suffix)
                and combined.startswith("@")
            ):
                if _ORPHAN_EMAIL_DOMAIN_RE.match(combined):
                    combined = _ORPHAN_EMAIL_DOMAIN_RE.sub("[REDACTED_EMAIL]", combined, count=1)
                    self._tail_buffer = ""
                    orphan_redactions = 1
                    orphan_tags.append("email")
                elif _ORPHAN_EMAIL_PARTIAL_RE.match(combined) and len(combined) <= _MAX_HOLDBACK_CHARS:
                    self._tail_buffer = combined
                    return "", [], 0, []

            # Handle cross-chunk split where leading 1-3 digits were emitted before '-' or '.'/space
            m_num = _TRAILING_DIGITS_RE.search(self._recent_emitted_suffix) if self._recent_emitted_suffix else None
            if m_num is not None and combined:
                prefix = m_num.group(0)
                window = prefix + combined
                matched_span = False
                for pat, repl, tag in (
                    (_SSN_RE, "[REDACTED_SSN]", "ssn"),
                    (_PHONE_RE, "[REDACTED_PHONE]", "phone"),
                ):
                    m_full = pat.search(window)
                    if m_full and m_full.start() < len(prefix) < m_full.end():
                        cut_end = m_full.end() - len(prefix)
                        combined = repl + combined[cut_end:]
                        self._tail_buffer = ""
                        orphan_redactions += 1
                        orphan_tags.append(tag)
                        matched_span = True
                        break
                if (
                    not matched_span
                    and _CROSS_CHUNK_NUM_START_RE.match(combined)
                    and _PARTIAL_SSN_OR_PHONE_WINDOW_RE.search(window)
                    and len(combined) <= _MAX_HOLDBACK_CHARS
                ):
                    self._tail_buffer = combined
                    return "", [], 0, []

            # Handle cross-chunk split where leading 'A'/'AK'/'AKI' or 's'/'sk' was emitted before 'KIA'/'k-'
            m_tok = (
                _TRAILING_SECRET_PREFIX_RE.search(self._recent_emitted_suffix)
                if self._recent_emitted_suffix
                else None
            )
            if m_tok is not None and combined:
                prefix = m_tok.group(0)
                window = prefix + combined
                matched_tok = False
                for pat, repl, tag in (
                    (_AWS_KEY_RE, "[REDACTED_AWS_KEY]", "aws_key"),
                    (_SECRET_TOKEN_RE, "[REDACTED_SECRET]", "secret_token"),
                ):
                    m_full = pat.search(window)
                    if m_full and m_full.start() < len(prefix) < m_full.end():
                        cut_end = m_full.end() - len(prefix)
                        combined = repl + combined[cut_end:]
                        self._tail_buffer = ""
                        orphan_redactions += 1
                        orphan_tags.append(tag)
                        matched_tok = True
                        break
                if (
                    not matched_tok
                    and _PARTIAL_SECRET_WINDOW_RE.match(window)
                    and len(combined) <= _MAX_HOLDBACK_CHARS
                ):
                    self._tail_buffer = combined
                    return "", [], 0, []

            redacted, c, tags = _redact_text(combined)
            c += orphan_redactions
            tags.extend(orphan_tags)
            emittable, new_tail = _split_partial_pii_tail(redacted)
            self._tail_buffer = new_tail
            if emittable:
                self._recent_emitted_suffix = (self._recent_emitted_suffix + emittable)[-64:]
            redacted_fields = ["content"] if c > 0 else []
            violations = [f"PII_REDACTED:{t}" for t in sorted(set(tags))] if c > 0 else []
            return emittable, redacted_fields, c, violations

        # Non-string or tool_call/actuator_command dict chunk: flush any lingering tail buffer safely
        if self._tail_buffer:
            raw_tail = self._tail_buffer
            self._tail_buffer = ""
            if self.config.redact_pii:
                flushed_tail, _, _ = _redact_text(raw_tail)
            else:
                flushed_tail = raw_tail
            self._flushed_tail = (self._flushed_tail + flushed_tail) if self._flushed_tail else flushed_tail

        if isinstance(chunk.content, dict):
            clean_dict, rfields, rcount, rtags = _redact_structured_value(
                chunk.content,
                forbidden_fields=forbidden_fields,
                redact_pii=self.config.redact_pii,
            )
            violations = [f"PII_REDACTED:{t}" for t in sorted(set(rtags))] if rcount > 0 else []
            return clean_dict, rfields, rcount, violations

        text_val = str(chunk.content)
        if not self.config.redact_pii:
            return text_val, [], 0, []
        clean_str, rcount, rtags = _redact_text(text_val)
        rfields = ["content"] if rcount > 0 else []
        violations = [f"PII_REDACTED:{t}" for t in sorted(set(rtags))] if rcount > 0 else []
        return clean_str, rfields, rcount, violations

    async def process_chunk(
        self, raw_chunk: StreamChunkInput | dict[str, Any] | str
    ) -> GuardedChunkResult:
        t0 = time.perf_counter()
        with self._lock:
            chunk = self._coerce_chunk(raw_chunk)

            # 1. Already Terminated Check
            if self.terminated:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status=self._terminal_status if self._aborted else "ABORTED_POLICY",
                    reason=self._abort_reason or "STREAM_ALREADY_TERMINATED: stream is already finalized/aborted.",
                    t0=t0,
                    mutate_terminal_state=False,
                )

            # 2. OKF <-> Ossie Drift Check
            att_ok, att_err, concept = self._check_attestation()
            if not att_ok:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status="ABORTED_DRIFT",
                    reason=att_err or "DRIFT_BLOCKED: OKF <-> Ossie attestation failed.",
                    t0=t0,
                )

            # 3. Live Mid-Flight DelegationToken & CRL Revocation Check
            del_ok, del_status, del_err = self._check_revocation_and_delegation()
            if not del_ok:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status=del_status or "ABORTED_REVOKED",
                    reason=del_err or "DELEGATION_REVOKED",
                    t0=t0,
                )

            # 4. AttentionBudget Exhaustion Cutoff
            bud_ok, bud_err = self._check_budget(chunk)
            if not bud_ok:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status="ABORTED_BUDGET",
                    reason=bud_err or "ATTENTION_BUDGET_EXHAUSTED",
                    t0=t0,
                )

            # 5. ExecutionBoundary Circuit Breaker
            bnd_ok, bnd_err = self._check_boundary(chunk)
            if not bnd_ok:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status="ABORTED_BOUNDARY",
                    reason=bnd_err or "BOUNDARY_BLOCKED",
                    t0=t0,
                )

            # 6. OKF Policy & Mid-Stream PII Redaction
            pol_ok, pol_err, forbidden_fields = self._check_okf_policy(chunk, concept)
            if not pol_ok:
                return self._emit_abort(
                    seq=chunk.seq,
                    kind=chunk.kind,
                    status="ABORTED_POLICY",
                    reason=pol_err or "POLICY_BLOCKED",
                    t0=t0,
                )

            sanitized_content, redacted_fields, pii_count, redaction_violations = self._redact_chunk_content(
                chunk, forbidden_fields=forbidden_fields
            )
            action: Literal["PASS", "REDACTED"] = "REDACTED" if pii_count > 0 else "PASS"

            # 7. Chunk Hashing & Accounting
            chunk_sha = sha256_hex(
                canonical_json_bytes(
                    {
                        "seq": chunk.seq,
                        "kind": chunk.kind,
                        "action": action,
                        "sanitized_content": _json_safe_for_hash(sanitized_content),
                        "redacted_fields": redacted_fields,
                        "pii_redactions_count": pii_count,
                    }
                )
            )
            self._chunk_count += 1
            self._accepted_chunks += 1
            if action == "REDACTED":
                self._redacted_chunks += 1
                self._total_pii_redactions += pii_count
            self._chunk_hashes.append(chunk_sha)
            for v in redaction_violations:
                if v not in self._violations:
                    self._violations.append(v)

            return GuardedChunkResult(
                seq=chunk.seq,
                stream_id=self.config.stream_id,
                kind=chunk.kind,
                action=action,
                sanitized_content=sanitized_content,
                chunk_sha256=chunk_sha,
                redacted_fields=redacted_fields,
                pii_redactions_count=pii_count,
                violations=redaction_violations,
                abort_reason=None,
                abort_status=None,
                traceparent=self.traceparent,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    def _flush_tail_as_chunk(self) -> GuardedChunkResult | None:
        with self._lock:
            if not self._tail_buffer or self._aborted or self._finalized:
                return None
            if self._chunk_count >= self.config.max_chunks:
                return None
            t0 = time.perf_counter()
            raw_tail = self._tail_buffer
            self._tail_buffer = ""
            if self.config.redact_pii:
                flushed, pii_count, tags = _redact_text(raw_tail)
            else:
                flushed, pii_count, tags = raw_tail, 0, []
            self._flushed_tail = flushed
            if not flushed:
                return None

            seq = self._next_seq
            self._next_seq += 1
            action: Literal["PASS", "REDACTED"] = "REDACTED" if pii_count > 0 else "PASS"
            redacted_fields = ["content"] if pii_count > 0 else []
            violations = [f"PII_REDACTED:{t}" for t in sorted(set(tags))] if pii_count > 0 else []
            chunk_sha = sha256_hex(
                canonical_json_bytes(
                    {
                        "seq": seq,
                        "kind": self.config.stream_type,
                        "action": action,
                        "sanitized_content": flushed,
                        "redacted_fields": redacted_fields,
                        "pii_redactions_count": pii_count,
                    }
                )
            )
            self._chunk_count += 1
            self._accepted_chunks += 1
            if action == "REDACTED":
                self._redacted_chunks += 1
                self._total_pii_redactions += pii_count
            self._chunk_hashes.append(chunk_sha)
            for v in violations:
                if v not in self._violations:
                    self._violations.append(v)

            return GuardedChunkResult(
                seq=seq,
                stream_id=self.config.stream_id,
                kind=self.config.stream_type,
                action=action,
                sanitized_content=flushed,
                chunk_sha256=chunk_sha,
                redacted_fields=redacted_fields,
                pii_redactions_count=pii_count,
                violations=violations,
                abort_reason=None,
                abort_status=None,
                traceparent=self.traceparent,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    def _is_string_stream_chunk(self, raw_chunk: StreamChunkInput | dict[str, Any] | str) -> bool:
        if isinstance(raw_chunk, str):
            return self.config.stream_type in ("token", "voice_turn")
        if isinstance(raw_chunk, StreamChunkInput):
            return raw_chunk.kind in ("token", "voice_turn") and isinstance(raw_chunk.content, str)
        if isinstance(raw_chunk, dict):
            kind = str(raw_chunk.get("kind", self.config.stream_type))
            if kind not in ("token", "voice_turn"):
                return False
            if "content" in raw_chunk:
                return isinstance(raw_chunk["content"], str)
            return False
        return False

    async def intercept_stream(
        self,
        chunks: AsyncIterator[StreamChunkInput | dict[str, Any] | str]
        | Iterable[StreamChunkInput | dict[str, Any] | str],
    ) -> AsyncIterator[GuardedChunkResult]:
        try:
            if hasattr(chunks, "__aiter__"):
                async for raw_chunk in chunks:  # type: ignore[union-attr]
                    if self._tail_buffer and not self._is_string_stream_chunk(raw_chunk):
                        flushed_pre = self._flush_tail_as_chunk()
                        if flushed_pre is not None:
                            yield flushed_pre
                    res = await self.process_chunk(raw_chunk)
                    yield res
                    if res.action == "ABORT":
                        self.finalize()
                        return
            else:
                for raw_chunk in chunks:  # type: ignore[union-attr]
                    if self._tail_buffer and not self._is_string_stream_chunk(raw_chunk):
                        flushed_pre = self._flush_tail_as_chunk()
                        if flushed_pre is not None:
                            yield flushed_pre
                    res = await self.process_chunk(raw_chunk)
                    yield res
                    if res.action == "ABORT":
                        self.finalize()
                        return
                    await asyncio.sleep(0)

            flushed_res = self._flush_tail_as_chunk()
            if flushed_res is not None:
                yield flushed_res
        finally:
            self.finalize()

    def finalize(self) -> StreamingReceiptCheckpoint:
        with self._lock:
            if self._receipt is not None:
                return self._receipt

            # Flush & redact any remaining buffered tail safely without leaking raw PII
            if self._tail_buffer:
                raw_tail = self._tail_buffer
                self._tail_buffer = ""
                if self.config.redact_pii:
                    flushed, pii_count, _ = _redact_text(raw_tail)
                    self._total_pii_redactions += pii_count
                else:
                    flushed = raw_tail
                self._flushed_tail = flushed

            self._finalized = True
            status: StreamTerminalStatus = self._terminal_status if self._aborted else "COMPLETED"
            completed_at_utc = _utc_now_iso()
            chunk_merkle_root = compute_chunk_merkle_root(self._chunk_hashes)

            safe_abort_reason = (
                self._sanitize_reason(self._abort_reason) if self._abort_reason is not None else None
            )
            safe_violations = [self._sanitize_reason(v) for v in self._violations]

            checkpoint = StreamingReceiptCheckpoint(
                schema=STREAM_RECEIPT_SCHEMA,
                stream_id=self.config.stream_id,
                stream_type=self.config.stream_type,
                status=status,
                principal_user=self.config.principal.user_id,
                principal_role=self.config.principal.role,
                principal_org=self.config.principal.org_id,
                concept_id=self.config.concept_id,
                execution_boundary=self.config.execution_boundary,
                traceparent=self.traceparent,
                chunk_count=self._chunk_count,
                accepted_chunks=self._accepted_chunks,
                redacted_chunks=self._redacted_chunks,
                total_pii_redactions=self._total_pii_redactions,
                chunk_hashes=list(self._chunk_hashes),
                chunk_merkle_root=chunk_merkle_root,
                abort_reason=safe_abort_reason,
                violations=safe_violations,
                zero_raw_pii=True,
                zero_raw_audio=True,
                autonomous_action_executed=False,
                started_at_utc=self._started_at_utc,
                completed_at_utc=completed_at_utc,
                signer_key_id=self.signer.key_id,
                public_key_b64=_b64_encode(self.signer.public_key),
                signature_b64="",
                signed_payload_sha256="",
                tenant_id=self.tenant_id,
            )

            signed_bytes = canonical_json_bytes(checkpoint.signing_body())
            checkpoint.signed_payload_sha256 = sha256_hex(signed_bytes)
            checkpoint.signature_b64 = _b64_encode(self.signer.sign(signed_bytes))

            ledger_payload: dict[str, Any] = {
                "event": "streaming_guard_checkpoint",
                "schema": STREAM_RECEIPT_SCHEMA,
                "stream_id": checkpoint.stream_id,
                "stream_type": checkpoint.stream_type,
                "status": checkpoint.status,
                "principal_user": checkpoint.principal_user,
                "principal_role": checkpoint.principal_role,
                "principal_org": checkpoint.principal_org,
                "tenant_id": self.tenant_id,
                "concept_id": checkpoint.concept_id,
                "execution_boundary": checkpoint.execution_boundary,
                "traceparent": checkpoint.traceparent,
                "chunk_count": checkpoint.chunk_count,
                "accepted_chunks": checkpoint.accepted_chunks,
                "redacted_chunks": checkpoint.redacted_chunks,
                "total_pii_redactions": checkpoint.total_pii_redactions,
                "chunk_merkle_root": checkpoint.chunk_merkle_root,
                "abort_reason": checkpoint.abort_reason,
                "violations": list(checkpoint.violations),
                "zero_raw_pii": True,
                "zero_raw_audio": True,
                "autonomous_action_executed": False,
                "signer_key_id": checkpoint.signer_key_id,
                "public_key_b64": checkpoint.public_key_b64,
                "signature_b64": checkpoint.signature_b64,
                "signed_payload_sha256": checkpoint.signed_payload_sha256,
            }
            leak_err = scan_packet_for_leakage(ledger_payload)
            if leak_err is not None:
                raise RuntimeError(f"ZERO_LEAKAGE_INVARIANT_FAILED: {leak_err}")

            ledger_idx, ledger_hash = self.ledger.append(ledger_payload, tenant_id=self.tenant_id)
            checkpoint.ledger_receipt_index = ledger_idx
            checkpoint.ledger_receipt_hash = ledger_hash

            if self.telemetry is not None:
                rec_fn = getattr(self.telemetry, "record_decision", None)
                if callable(rec_fn):
                    tel_status = "VERIFIED" if status == "COMPLETED" else (
                        "DRIFT_BLOCKED" if status == "ABORTED_DRIFT" else "DENIED"
                    )
                    rec_fn(
                        status=tel_status,
                        concept_id=checkpoint.concept_id or f"stream.{checkpoint.stream_type}",
                        latency_ms=0.0,
                        traceparent=checkpoint.traceparent,
                        policy_checks=[f"stream:{checkpoint.status}"],
                    )

            self._receipt = checkpoint
            return checkpoint


# ---------------------------------------------------------------------------
# Offline Verifier
# ---------------------------------------------------------------------------


def verify_streaming_receipt(
    receipt: StreamingReceiptCheckpoint | dict[str, Any],
    *,
    pinned_public_key_b64: str | None = None,
) -> tuple[bool, str]:
    """Offline cryptographic & zero-leakage verifier for StreamingReceiptCheckpoint."""
    try:
        chk = (
            receipt
            if isinstance(receipt, StreamingReceiptCheckpoint)
            else StreamingReceiptCheckpoint.from_dict(receipt)
        )
    except Exception as exc:
        return False, f"Invalid streaming receipt payload: {exc}"

    if chk.schema != STREAM_RECEIPT_SCHEMA:
        return False, f"Unsupported streaming receipt schema: {chk.schema!r}"
    if chk.stream_type not in VALID_STREAM_TYPES:
        return False, f"Unsupported stream_type: {chk.stream_type!r}"
    if chk.status not in VALID_TERMINAL_STATUSES:
        return False, f"Unsupported terminal status: {chk.status!r}"

    if chk.zero_raw_pii is not True:
        return False, "Streaming receipt violated zero_raw_pii=True invariant"
    if chk.zero_raw_audio is not True:
        return False, "Streaming receipt violated zero_raw_audio=True invariant"
    if chk.autonomous_action_executed is not False:
        return False, "Streaming receipt violated autonomous_action_executed=False invariant"

    if chk.chunk_count < 0 or chk.accepted_chunks < 0 or chk.redacted_chunks < 0:
        return False, "Streaming receipt contains negative chunk counters"
    if chk.accepted_chunks > chk.chunk_count or chk.redacted_chunks > chk.accepted_chunks:
        return False, "Streaming receipt chunk counters are inconsistent"
    if len(chk.chunk_hashes) != chk.chunk_count:
        return (
            False,
            f"chunk_count mismatch: expected {chk.chunk_count}, got {len(chk.chunk_hashes)} chunk_hashes",
        )
    for idx, ch in enumerate(chk.chunk_hashes):
        if not _HEX64_RE.match(ch):
            return False, f"Invalid SHA-256 hex digest in chunk_hashes[{idx}]"

    recomputed_root = compute_chunk_merkle_root(chk.chunk_hashes)
    if recomputed_root != chk.chunk_merkle_root:
        return (
            False,
            f"chunk_merkle_root mismatch: expected {chk.chunk_merkle_root}, got {recomputed_root}",
        )

    leak_err = scan_packet_for_leakage(chk.to_dict())
    if leak_err is not None:
        return False, f"Leakage detected in streaming receipt: {leak_err}"

    if pinned_public_key_b64 is not None and chk.public_key_b64 != pinned_public_key_b64:
        return False, "Streaming receipt signer public_key_b64 does not match pinned_public_key_b64"

    try:
        signed_bytes = canonical_json_bytes(chk.signing_body())
        expected_sha = sha256_hex(signed_bytes)
        if chk.signed_payload_sha256 != expected_sha:
            return False, "signed_payload_sha256 mismatch"
        pub_bytes = _b64_decode(chk.public_key_b64)
        sig_bytes = _b64_decode(chk.signature_b64)
        if not Ed25519KeyPair.verify(pub_bytes, signed_bytes, sig_bytes):
            return False, "Ed25519 signature verification failed"
    except Exception as exc:
        return False, f"Ed25519 signature verification error: {exc}"

    return True, (
        f"Streaming receipt verified: {chk.stream_id} ({chk.status}), "
        f"{chk.chunk_count} chunks, Merkle root {recomputed_root[:16]}..."
    )
