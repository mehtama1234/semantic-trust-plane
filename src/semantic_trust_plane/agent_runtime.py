from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .authority import check_authority_and_boundaries
from .crypto_provenance import Ed25519KeyPair, canonical_json_bytes, sha256_hex
from .delegation import (
    DelegationManager,
    DelegationToken,
    DelegationVerificationResult,
    decode_delegation_chain,
)
from .engine import SemanticTrustEngine
from .ledger import ReceiptLedger
from .models import DecisionStatus, Principal, QueryDecision, QueryRequest
from .nl_router import resolve_nl_question
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id
from .warehouse import init_warehouse

PlaneName = Literal[
    "personal_preferences",
    "team_work_state",
    "authoritative_business_records",
    "tamper_evident_receipts",
]
ProposalControlAction = Literal["correct", "dismiss", "defer", "stop"]
SessionProposalStatus = Literal[
    "PROPOSED",
    "CORRECTED",
    "DISMISSED",
    "DEFERRED",
    "STOPPED",
    "EXPIRED",
]

PLANE_NAMES: tuple[PlaneName, ...] = (
    "personal_preferences",
    "team_work_state",
    "authoritative_business_records",
    "tamper_evident_receipts",
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "raw_audio",
        "audio_bytes",
        "audio_transcript",
        "raw_transcript",
        "transcript_raw",
        "customer_email",
        "employee_ssn",
        "tax_id",
        "bank_account",
        "ssn",
        "password",
        "secret",
        "api_key",
    }
)

_RAW_TEXT_RECEIPT_KEYS: frozenset[str] = frozenset({"utterance", "transcript"})

_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b")

_TRACEPARENT_RE = re.compile(
    r"^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$"
)


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def validate_traceparent(traceparent: str | None) -> bool:
    """Return True if *traceparent* is a valid non-zero W3C traceparent header."""
    if not traceparent or not isinstance(traceparent, str):
        return False
    return bool(_TRACEPARENT_RE.match(traceparent.strip()))


def _generate_traceparent() -> str:
    trace_id = secrets.token_hex(16)
    while trace_id == "0" * 32:
        trace_id = secrets.token_hex(16)
    parent_id = secrets.token_hex(8)
    while parent_id == "0" * 16:
        parent_id = secrets.token_hex(8)
    return f"00-{trace_id}-{parent_id}-01"


def normalize_traceparent(traceparent: str | None) -> tuple[str, bool]:
    """Validate W3C traceparent or regenerate a valid non-zero header.

    Returns ``(normalized_traceparent, traceparent_normalized)`` where
    ``traceparent_normalized`` is True when a non-empty invalid/all-zero header
    was replaced.
    """
    if traceparent is None:
        return _generate_traceparent(), False
    stripped = str(traceparent).strip()
    if not stripped:
        return _generate_traceparent(), False
    if _TRACEPARENT_RE.match(stripped):
        return stripped, False
    return _generate_traceparent(), True


def _redact_string(text: str) -> str:
    redacted = _SSN_RE.sub("[REDACTED_SSN]", text)
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    return redacted


def _has_unredacted_pii_text(text: str) -> bool:
    return bool(_SSN_RE.search(text) or _EMAIL_RE.search(text) or _PHONE_RE.search(text))


def redact_sensitive_payload(payload: Any, *, drop_sensitive_keys: bool = False) -> Any:
    """Recursively redact sensitive PII/audio keys and inline SSN/email/phone patterns."""
    if isinstance(payload, str):
        return _redact_string(payload)
    if isinstance(payload, bytes):
        return "[REDACTED_BYTES]"
    if isinstance(payload, list):
        return [redact_sensitive_payload(item, drop_sensitive_keys=drop_sensitive_keys) for item in payload]
    if isinstance(payload, tuple):
        return [redact_sensitive_payload(item, drop_sensitive_keys=drop_sensitive_keys) for item in payload]
    if isinstance(payload, dict):
        out: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            key_low = key_str.lower()
            if key_low in SENSITIVE_KEYS:
                if drop_sensitive_keys:
                    continue
                out[key_str] = "[REDACTED]"
                continue
            if drop_sensitive_keys and key_low in _RAW_TEXT_RECEIPT_KEYS:
                raw_text = str(v) if v is not None else ""
                out[f"{key_low}_sha256"] = sha256_hex(raw_text.encode("utf-8"))
                out["redacted_summary"] = _redact_string(raw_text)[:120]
                continue
            out[key_str] = redact_sensitive_payload(v, drop_sensitive_keys=drop_sensitive_keys)
        return out
    return payload


def _compute_merkle_root(entry_hashes: list[str]) -> str:
    if not entry_hashes:
        return hashlib.sha256(b"EMPTY_LEDGER").hexdigest()
    level = [str(h) for h in entry_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def compute_proposal_dedupe_key(
    *,
    concept_id: str,
    origin: str,
    signal_key: str | None,
    what_changed: str,
    target_scope: str = "",
) -> str:
    summary_norm = " ".join(what_changed.strip().lower().split())
    return sha256_hex(
        canonical_json_bytes(
            {
                "concept_id": concept_id,
                "origin": origin,
                "signal_key": signal_key or "",
                "summary_norm": summary_norm,
                "target_scope": target_scope,
            }
        )
    )


@dataclass(frozen=True)
class PlanePolicy:
    plane: PlaneName
    access_mode: Literal["READ_WRITE", "READ_ONLY", "APPEND_ONLY"]
    writable: bool
    deletable: bool
    append_only: bool
    scope: str
    retention_policy: str
    max_age_hours: int | None = None
    authority_effect: Literal["NONE"] = "NONE"
    pii_redacted: bool = True
    zero_raw_pii: bool = False
    zero_raw_audio: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


PLANE_POLICIES: dict[PlaneName, PlanePolicy] = {
    "personal_preferences": PlanePolicy(
        plane="personal_preferences",
        access_mode="READ_WRITE",
        writable=True,
        deletable=True,
        append_only=False,
        scope="user_org",
        retention_policy="user_controlled",
        authority_effect="NONE",
        pii_redacted=True,
        zero_raw_pii=False,
        zero_raw_audio=False,
    ),
    "team_work_state": PlanePolicy(
        plane="team_work_state",
        access_mode="READ_WRITE",
        writable=True,
        deletable=True,
        append_only=False,
        scope="org_work",
        retention_policy="bounded_ttl",
        max_age_hours=24,
        authority_effect="NONE",
        pii_redacted=True,
        zero_raw_pii=True,
        zero_raw_audio=True,
    ),
    "authoritative_business_records": PlanePolicy(
        plane="authoritative_business_records",
        access_mode="READ_ONLY",
        writable=False,
        deletable=False,
        append_only=False,
        scope="attested_ossie_readonly",
        retention_policy="attested_ossie_snapshot",
        authority_effect="NONE",
        pii_redacted=True,
        zero_raw_pii=True,
        zero_raw_audio=True,
    ),
    "tamper_evident_receipts": PlanePolicy(
        plane="tamper_evident_receipts",
        access_mode="APPEND_ONLY",
        writable=False,
        deletable=False,
        append_only=True,
        scope="session_audit_chain",
        retention_policy="immutable_audit_chain",
        authority_effect="NONE",
        pii_redacted=True,
        zero_raw_pii=True,
        zero_raw_audio=True,
    ),
}


@dataclass
class MemoryPlaneState:
    plane: PlaneName
    policy: PlanePolicy
    data: dict[str, Any] = field(default_factory=dict)
    entries: list[dict[str, Any]] = field(default_factory=list)
    updated_utc: str = field(default_factory=_utc_now_iso)

    @property
    def item_count(self) -> int:
        if self.plane in {"authoritative_business_records", "tamper_evident_receipts"}:
            return len(self.entries)
        return len(self.data)

    @property
    def state_digest(self) -> str:
        if self.plane in {"authoritative_business_records", "tamper_evident_receipts"}:
            return sha256_hex(canonical_json_bytes(self.entries))
        return sha256_hex(canonical_json_bytes(self.data))

    def to_dict(self, *, redact_entries: bool = False, redaction_reason: str | None = None) -> dict[str, Any]:
        digest = self.state_digest
        entries_out = [] if redact_entries else copy.deepcopy(self.entries)
        item_count = 0 if redact_entries else self.item_count
        out: dict[str, Any] = {
            "plane": self.plane,
            "access_mode": self.policy.access_mode,
            "writable": self.policy.writable,
            "deletable": self.policy.deletable,
            "append_only": self.policy.append_only,
            "scope": self.policy.scope,
            "retention_policy": self.policy.retention_policy,
            "max_age_hours": self.policy.max_age_hours,
            "authority_effect": self.policy.authority_effect,
            "pii_redacted": self.policy.pii_redacted,
            "zero_raw_pii": self.policy.zero_raw_pii,
            "zero_raw_audio": self.policy.zero_raw_audio,
            "item_count": item_count,
            "state_digest": digest,
            "updated_utc": self.updated_utc,
            "data": copy.deepcopy(self.data),
            "entries": entries_out,
        }
        if redact_entries:
            out["rows_redacted"] = True
            out["redaction_reason"] = redaction_reason or "REVOKED"
        elif self.plane == "authoritative_business_records":
            out["rows_redacted"] = False
        return out


@dataclass
class AttentionBudget:
    max_proposals_per_session: int = 5
    max_proposals_per_turn: int = 2
    used_in_session: int = 0
    used_in_current_turn: int = 0
    deduplicated_suppressions: int = 0
    budget_suppressions: int = 0
    proactive_paused: bool = False
    stopped_signals: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.max_proposals_per_session < 1:
            raise ValueError("max_proposals_per_session must be >= 1.")
        if self.max_proposals_per_turn < 1:
            raise ValueError("max_proposals_per_turn must be >= 1.")

    @property
    def remaining(self) -> int:
        return max(0, self.max_proposals_per_session - self.used_in_session)

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_proposals_per_session": self.max_proposals_per_session,
            "max_proposals_per_turn": self.max_proposals_per_turn,
            "used_in_session": self.used_in_session,
            "used_in_current_turn": self.used_in_current_turn,
            "remaining": self.remaining,
            "exhausted": self.exhausted,
            "deduplicated_suppressions": self.deduplicated_suppressions,
            "budget_suppressions": self.budget_suppressions,
            "proactive_paused": self.proactive_paused,
            "stopped_signals": list(self.stopped_signals),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttentionBudget:
        return cls(
            max_proposals_per_session=int(data.get("max_proposals_per_session", 5)),
            max_proposals_per_turn=int(data.get("max_proposals_per_turn", 2)),
            used_in_session=int(data.get("used_in_session", 0)),
            used_in_current_turn=int(data.get("used_in_current_turn", 0)),
            deduplicated_suppressions=int(data.get("deduplicated_suppressions", 0)),
            budget_suppressions=int(data.get("budget_suppressions", 0)),
            proactive_paused=bool(data.get("proactive_paused", False)),
            stopped_signals=[str(s) for s in data.get("stopped_signals", [])],
        )


@dataclass
class SessionProposal:
    proposal_id: str
    session_id: str
    dedupe_key: str
    origin: Literal["HUMAN_REQUEST", "ENABLED_SIGNAL", "DISCUSSION_IDEA"]
    signal_key: str | None
    concept_id: str
    what_changed: str
    source_ref: str
    facts: list[str]
    inferences: list[str]
    next_safe_step: str
    status: SessionProposalStatus
    authority_effect: Literal["NONE"] = "NONE"
    external_writes: Literal[0] = 0
    surfaced_turn: int = 0
    deferred_until_turn: int | None = None
    defer_count: int = 0
    correction_note: str | None = None
    control_history: list[dict[str, Any]] = field(default_factory=list)
    created_utc: str = field(default_factory=_utc_now_iso)
    updated_utc: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionProposal:
        return cls(
            proposal_id=str(data["proposal_id"]),
            session_id=str(data["session_id"]),
            dedupe_key=str(data["dedupe_key"]),
            origin=data["origin"],
            signal_key=data.get("signal_key"),
            concept_id=str(data["concept_id"]),
            what_changed=str(data["what_changed"]),
            source_ref=str(data["source_ref"]),
            facts=[str(x) for x in data.get("facts", [])],
            inferences=[str(x) for x in data.get("inferences", [])],
            next_safe_step=str(data["next_safe_step"]),
            status=data["status"],
            authority_effect="NONE",
            external_writes=0,
            surfaced_turn=int(data.get("surfaced_turn", 0)),
            deferred_until_turn=(
                int(data["deferred_until_turn"]) if data.get("deferred_until_turn") is not None else None
            ),
            defer_count=int(data.get("defer_count", 0)),
            correction_note=data.get("correction_note"),
            control_history=list(data.get("control_history", [])),
            created_utc=str(data.get("created_utc", "")),
            updated_utc=str(data.get("updated_utc", "")),
        )


@dataclass
class GovernedAgentSession:
    session_id: str
    traceparent: str
    traceparent_normalized: bool
    principal: Principal
    initial_principal: Principal
    planes: dict[PlaneName, MemoryPlaneState]
    attention_budget: AttentionBudget
    turn_count: int = 0
    revoked: bool = False
    revocation_reason: str | None = None
    revocation_details: dict[str, Any] | None = None
    last_authority_status: DecisionStatus = "VERIFIED"
    last_authority_checks: list[str] = field(default_factory=list)
    proposals: dict[str, SessionProposal] = field(default_factory=dict)
    proposal_seq: int = 0
    _suppressed_dedupe_keys: set[str] = field(default_factory=set)
    concepts_accessed: list[str] = field(default_factory=list)
    okf_sha256s: list[str] = field(default_factory=list)
    ossie_sha256s: list[str] = field(default_factory=list)
    delegation_chain: list[dict[str, Any]] = field(default_factory=list)
    delegation_token_id: str | None = None
    created_utc: str = field(default_factory=_utc_now_iso)
    updated_utc: str = field(default_factory=_utc_now_iso)
    tenant_id: str = "default"

    @property
    def merkle_root(self) -> str:
        entries = self.planes["tamper_evident_receipts"].entries
        return _compute_merkle_root([str(e["entry_hash"]) for e in entries])

    def plane_digests(self) -> dict[str, str]:
        return {name: self.planes[name].state_digest for name in PLANE_NAMES}

    def to_dict(
        self,
        *,
        redact_authoritative: bool = False,
        redaction_reason: str | None = None,
    ) -> dict[str, Any]:
        planes_dict = {}
        for name in PLANE_NAMES:
            if name == "authoritative_business_records" and redact_authoritative:
                planes_dict[name] = self.planes[name].to_dict(
                    redact_entries=True,
                    redaction_reason=redaction_reason or self.revocation_reason or "REVOKED",
                )
            else:
                planes_dict[name] = self.planes[name].to_dict()
        return {
            "session_id": self.session_id,
            "traceparent": self.traceparent,
            "traceparent_normalized": self.traceparent_normalized,
            "principal": asdict(self.principal),
            "initial_principal": asdict(self.initial_principal),
            "turn_count": self.turn_count,
            "revoked": self.revoked,
            "revocation_reason": self.revocation_reason,
            "revocation_details": copy.deepcopy(self.revocation_details),
            "last_authority_status": self.last_authority_status,
            "last_authority_checks": list(self.last_authority_checks),
            "planes": planes_dict,
            "plane_digests": self.plane_digests(),
            "attention_budget": self.attention_budget.to_dict(),
            "proposals": [p.to_dict() for p in self.proposals.values()],
            "concepts_accessed": list(self.concepts_accessed),
            "okf_sha256s": list(self.okf_sha256s),
            "ossie_sha256s": list(self.ossie_sha256s),
            "delegation_token_id": self.delegation_token_id,
            "delegation_chain": copy.deepcopy(self.delegation_chain),
            "merkle_root": self.merkle_root,
            "created_utc": self.created_utc,
            "updated_utc": self.updated_utc,
            "tenant_id": self.tenant_id,
        }


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _scan_receipt_for_violations(obj: Any, path: str = "root") -> str | None:
    if isinstance(obj, str):
        if _HEX64_RE.match(obj) or validate_traceparent(obj):
            return None
        if _has_unredacted_pii_text(obj):
            return f"Unredacted PII pattern detected at {path}"
        return None
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            err = _scan_receipt_for_violations(item, f"{path}[{idx}]")
            if err:
                return err
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in SENSITIVE_KEYS or kl in _RAW_TEXT_RECEIPT_KEYS:
                return f"Forbidden raw PII/audio key '{k}' found at {path}"
            err = _scan_receipt_for_violations(v, f"{path}.{k}")
            if err:
                return err
        return None
    return None


def verify_session_receipt_bundle(bundle: dict[str, Any]) -> tuple[bool, str]:
    """Offline verifier for an exported GovernedAgentSession receipt bundle."""
    try:
        session_id = str(bundle.get("session_id", ""))
        traceparent = str(bundle.get("traceparent", ""))
        if not session_id:
            return False, "Bundle missing session_id"
        if not validate_traceparent(traceparent):
            return False, f"Invalid or all-zero W3C traceparent in bundle: {traceparent!r}"

        summary = bundle.get("transcript_summary")
        if not isinstance(summary, dict):
            return False, "Bundle missing transcript_summary"
        if summary.get("session_id") != session_id:
            return False, "transcript_summary.session_id mismatch"
        if summary.get("traceparent") != traceparent:
            return False, "transcript_summary.traceparent mismatch"
        if summary.get("zero_raw_pii") is not True or summary.get("zero_raw_audio") is not True:
            return False, "transcript_summary must assert zero_raw_pii=True and zero_raw_audio=True"

        receipts = bundle.get("receipts")
        if not isinstance(receipts, list):
            return False, "Bundle receipts must be a list"
        if "receipt_count" in bundle and int(bundle["receipt_count"]) != len(receipts):
            return False, f"receipt_count mismatch: expected {bundle.get('receipt_count')}, got {len(receipts)}"

        expected_prev = "GENESIS"
        entry_hashes: list[str] = []
        for i, receipt in enumerate(receipts):
            if not isinstance(receipt, dict):
                return False, f"Receipt at index {i} is not a dict"
            if receipt.get("session_receipt_index") != i:
                return False, f"Receipt index mismatch at position {i}"
            if receipt.get("prev_hash") != expected_prev:
                return False, f"Broken receipt hash chain at index {i}"
            if not validate_traceparent(receipt.get("traceparent")):
                return False, f"Invalid W3C traceparent on receipt {i}"
            if receipt.get("autonomous_action_executed") is not False:
                return False, f"Receipt {i} violated autonomous_action_executed=False invariant"

            pii_err = _scan_receipt_for_violations(receipt, f"receipts[{i}]")
            if pii_err:
                return False, pii_err

            body = {
                "session_receipt_index": receipt["session_receipt_index"],
                "timestamp_utc": receipt["timestamp_utc"],
                "prev_hash": receipt["prev_hash"],
                "session_id": receipt["session_id"],
                "traceparent": receipt["traceparent"],
                "traceparent_normalized": receipt.get("traceparent_normalized", False),
                "turn_index": receipt["turn_index"],
                "event": receipt["event"],
                "authority_status": receipt["authority_status"],
                "okf_sha256": receipt.get("okf_sha256"),
                "ossie_sha256": receipt.get("ossie_sha256"),
                "plane_digests": receipt.get("plane_digests", {}),
                "utterance_sha256": receipt.get("utterance_sha256"),
                "autonomous_action_executed": receipt["autonomous_action_executed"],
                "payload": receipt.get("payload", {}),
            }
            recomputed = sha256_hex(canonical_json_bytes(body))
            if receipt.get("entry_hash") != recomputed:
                return False, f"Tampered receipt detected at index {i}"
            expected_prev = recomputed
            entry_hashes.append(recomputed)

        recomputed_root = _compute_merkle_root(entry_hashes)
        if recomputed_root != bundle.get("merkle_root"):
            return False, f"Merkle root mismatch: expected {bundle.get('merkle_root')}, got {recomputed_root}"

        ed = bundle.get("ed25519")
        if not isinstance(ed, dict):
            return False, "Bundle missing ed25519 signature block"
        signed_bytes = canonical_json_bytes(
            {
                "schema": "semantic-trust-plane.session-receipt-summary.v1",
                "session_id": session_id,
                "traceparent": traceparent,
                "merkle_root": recomputed_root,
                "transcript_summary": summary,
            }
        )
        expected_sha = sha256_hex(signed_bytes)
        if ed.get("signed_payload_sha256") != expected_sha:
            return False, "Ed25519 signed_payload_sha256 mismatch"
        pub = base64.b64decode(str(ed["public_key_b64"]).encode("ascii"), validate=True)
        sig = base64.b64decode(str(ed["signature_b64"]).encode("ascii"), validate=True)
        if not Ed25519KeyPair.verify(pub, signed_bytes, sig):
            return False, "Ed25519 session transcript summary signature invalid"

        return True, (
            f"Session receipt bundle verified: {len(receipts)} receipts, "
            f"Merkle root {recomputed_root[:16]}..., Ed25519 signature valid."
        )
    except Exception as exc:
        return False, f"Session receipt bundle verification error: {exc}"


class SessionRuntimeManager:
    """Governed multi-turn agent session runtime with 4-plane isolation and per-turn re-check."""

    def __init__(
        self,
        engine: SemanticTrustEngine | None = None,
        *,
        repo_root: Path | None = None,
        ledger: ReceiptLedger | None = None,
        signer: Ed25519KeyPair | None = None,
        sqlite_path: Path | None = None,
        authority_resolver: Callable[[str, Principal], Principal | None] | None = None,
        federated_knowledge: Any | None = None,
        delegation_manager: DelegationManager | None = None,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        if engine is None:
            resolved_root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
            effective_ledger = ledger if ledger is not None else ReceiptLedger()
            engine = SemanticTrustEngine(
                repo_root=resolved_root,
                warehouse_conn=init_warehouse(":memory:"),
                ledger=effective_ledger,
            )
        else:
            effective_ledger = ledger if ledger is not None else engine.ledger

        self.engine = engine
        self.repo_root = engine.repo_root
        self.ledger = effective_ledger
        self.signer = signer if signer is not None else Ed25519KeyPair.generate(key_id="stp-session-runtime")
        self.authority_resolver = authority_resolver
        self.federated_knowledge = federated_knowledge
        self.delegation_manager = (
            delegation_manager
            if delegation_manager is not None
            else DelegationManager(ledger=effective_ledger, telemetry=engine.telemetry)
        )
        self._sqlite_path = sqlite_path
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._lock = threading.RLock()
        self._sessions: dict[str, GovernedAgentSession] = {}
        self._revocations: dict[str, dict[str, Any]] = {}

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(sqlite_path), check_same_thread=False)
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
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                traceparent TEXT NOT NULL,
                traceparent_normalized INTEGER NOT NULL,
                principal_json TEXT NOT NULL,
                initial_principal_json TEXT NOT NULL,
                turn_count INTEGER NOT NULL,
                revoked INTEGER NOT NULL,
                revocation_reason TEXT,
                revocation_details_json TEXT,
                last_authority_status TEXT NOT NULL,
                last_authority_checks_json TEXT NOT NULL,
                attention_budget_json TEXT NOT NULL,
                proposal_seq INTEGER NOT NULL,
                suppressed_dedupe_keys_json TEXT NOT NULL,
                concepts_accessed_json TEXT NOT NULL,
                okf_sha256s_json TEXT NOT NULL,
                ossie_sha256s_json TEXT NOT NULL,
                delegation_token_id TEXT,
                delegation_chain_json TEXT,
                created_utc TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_planes (
                session_id TEXT NOT NULL,
                plane_name TEXT NOT NULL,
                data_json TEXT NOT NULL,
                entries_json TEXT NOT NULL,
                updated_utc TEXT NOT NULL,
                PRIMARY KEY (session_id, plane_name)
            );

            CREATE TABLE IF NOT EXISTS session_proposals (
                proposal_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                dedupe_key TEXT NOT NULL,
                status TEXT NOT NULL,
                proposal_json TEXT NOT NULL,
                updated_utc TEXT NOT NULL,
                PRIMARY KEY (session_id, proposal_id)
            );

            CREATE TABLE IF NOT EXISTS session_revocations (
                revocation_key TEXT PRIMARY KEY,
                session_id TEXT,
                user_id TEXT,
                role TEXT,
                org_id TEXT,
                reason TEXT NOT NULL,
                revoked_utc TEXT NOT NULL,
                details_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_receipts (
                session_id TEXT NOT NULL,
                session_receipt_index INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                traceparent TEXT NOT NULL,
                turn_index INTEGER NOT NULL,
                event TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (session_id, session_receipt_index)
            );
            """
        )
        existing_cols = {
            str(r[1]) for r in self._conn.execute("PRAGMA table_info(sessions)").fetchall()
        }
        if "delegation_token_id" not in existing_cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN delegation_token_id TEXT")
        if "delegation_chain_json" not in existing_cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN delegation_chain_json TEXT")
        self._conn.commit()

    def _load_from_sqlite(self) -> None:
        assert self._conn is not None
        rev_rows = self._conn.execute(
            "SELECT revocation_key, details_json FROM session_revocations"
        ).fetchall()
        for rev_key, details_json in rev_rows:
            self._revocations[str(rev_key)] = json.loads(str(details_json))

        sess_rows = self._conn.execute(
            """
            SELECT session_id, traceparent, traceparent_normalized, principal_json,
                   initial_principal_json, turn_count, revoked, revocation_reason,
                   revocation_details_json, last_authority_status, last_authority_checks_json,
                   attention_budget_json, proposal_seq, suppressed_dedupe_keys_json,
                   concepts_accessed_json, okf_sha256s_json, ossie_sha256s_json,
                   created_utc, updated_utc, delegation_token_id, delegation_chain_json
            FROM sessions
            ORDER BY created_utc ASC
            """
        ).fetchall()

        for row in sess_rows:
            sid = str(row[0])
            principal = Principal(**json.loads(str(row[3])))
            initial_principal = Principal(**json.loads(str(row[4])))

            planes: dict[PlaneName, MemoryPlaneState] = {}
            plane_rows = self._conn.execute(
                "SELECT plane_name, data_json, entries_json, updated_utc FROM session_planes WHERE session_id = ?",
                (sid,),
            ).fetchall()
            for pname_raw, data_json, entries_json, p_updated in plane_rows:
                pname: PlaneName = pname_raw  # type: ignore[assignment]
                planes[pname] = MemoryPlaneState(
                    plane=pname,
                    policy=PLANE_POLICIES[pname],
                    data=json.loads(str(data_json)),
                    entries=json.loads(str(entries_json)),
                    updated_utc=str(p_updated),
                )
            for pname in PLANE_NAMES:
                if pname not in planes:
                    planes[pname] = MemoryPlaneState(plane=pname, policy=PLANE_POLICIES[pname])

            prop_rows = self._conn.execute(
                "SELECT proposal_json FROM session_proposals WHERE session_id = ? ORDER BY seq ASC",
                (sid,),
            ).fetchall()
            proposals: dict[str, SessionProposal] = {}
            for (p_json,) in prop_rows:
                prop = SessionProposal.from_dict(json.loads(str(p_json)))
                proposals[prop.proposal_id] = prop

            receipt_rows = self._conn.execute(
                "SELECT payload_json FROM session_receipts WHERE session_id = ? ORDER BY session_receipt_index ASC",
                (sid,),
            ).fetchall()
            if receipt_rows and not planes["tamper_evident_receipts"].entries:
                planes["tamper_evident_receipts"].entries = [
                    json.loads(str(r[0])) for r in receipt_rows
                ]

            session = GovernedAgentSession(
                session_id=sid,
                traceparent=str(row[1]),
                traceparent_normalized=bool(row[2]),
                principal=principal,
                initial_principal=initial_principal,
                planes=planes,
                attention_budget=AttentionBudget.from_dict(json.loads(str(row[11]))),
                turn_count=int(row[5]),
                revoked=bool(row[6]),
                revocation_reason=row[7],
                revocation_details=json.loads(str(row[8])) if row[8] else None,
                last_authority_status=row[9],  # type: ignore[arg-type]
                last_authority_checks=json.loads(str(row[10])),
                proposals=proposals,
                proposal_seq=int(row[12]),
                _suppressed_dedupe_keys=set(json.loads(str(row[13]))),
                concepts_accessed=list(json.loads(str(row[14]))),
                okf_sha256s=list(json.loads(str(row[15]))),
                ossie_sha256s=list(json.loads(str(row[16]))),
                delegation_token_id=str(row[19]) if row[19] is not None else None,
                delegation_chain=list(json.loads(str(row[20]))) if row[20] else [],
                created_utc=str(row[17]),
                updated_utc=str(row[18]),
            )
            self._sessions[sid] = session

    @staticmethod
    def _session_to_storage_doc(session: GovernedAgentSession) -> dict[str, Any]:
        doc = session.to_dict(redact_authoritative=False)
        doc["proposal_seq"] = session.proposal_seq
        doc["suppressed_dedupe_keys"] = sorted(session._suppressed_dedupe_keys)
        return doc

    @staticmethod
    def _session_from_storage_doc(data: dict[str, Any]) -> GovernedAgentSession:
        planes: dict[PlaneName, MemoryPlaneState] = {}
        raw_planes = data.get("planes") or {}
        for pname in PLANE_NAMES:
            pdata = raw_planes.get(pname) or {}
            planes[pname] = MemoryPlaneState(
                plane=pname,
                policy=PLANE_POLICIES[pname],
                data=copy.deepcopy(dict(pdata.get("data") or {})),
                entries=copy.deepcopy(list(pdata.get("entries") or [])),
                updated_utc=str(pdata.get("updated_utc") or _utc_now_iso()),
            )
        proposals: dict[str, SessionProposal] = {}
        for raw_p in data.get("proposals") or []:
            prop = SessionProposal.from_dict(raw_p)
            proposals[prop.proposal_id] = prop
        return GovernedAgentSession(
            session_id=str(data["session_id"]),
            traceparent=str(data["traceparent"]),
            traceparent_normalized=bool(data.get("traceparent_normalized", False)),
            principal=Principal(**dict(data["principal"])),
            initial_principal=Principal(**dict(data["initial_principal"])),
            planes=planes,
            attention_budget=AttentionBudget.from_dict(dict(data.get("attention_budget") or {})),
            turn_count=int(data.get("turn_count", 0)),
            revoked=bool(data.get("revoked", False)),
            revocation_reason=data.get("revocation_reason"),
            revocation_details=copy.deepcopy(data.get("revocation_details")),
            last_authority_status=data.get("last_authority_status", "VERIFIED"),
            last_authority_checks=list(data.get("last_authority_checks") or []),
            proposals=proposals,
            proposal_seq=int(data.get("proposal_seq", len(proposals))),
            _suppressed_dedupe_keys=set(data.get("suppressed_dedupe_keys") or []),
            concepts_accessed=list(data.get("concepts_accessed") or []),
            okf_sha256s=list(data.get("okf_sha256s") or []),
            ossie_sha256s=list(data.get("ossie_sha256s") or []),
            delegation_chain=copy.deepcopy(list(data.get("delegation_chain") or [])),
            delegation_token_id=data.get("delegation_token_id"),
            created_utc=str(data.get("created_utc") or _utc_now_iso()),
            updated_utc=str(data.get("updated_utc") or _utc_now_iso()),
            tenant_id=str(data.get("tenant_id", "default")),
        )

    def _persist_session(self, session: GovernedAgentSession) -> None:
        session.updated_utc = _utc_now_iso()
        if self._storage is not None:
            self._storage.put_record(
                "sessions",
                session.tenant_id,
                session.session_id,
                self._session_to_storage_doc(session),
            )
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT INTO sessions (
                session_id, traceparent, traceparent_normalized, principal_json,
                initial_principal_json, turn_count, revoked, revocation_reason,
                revocation_details_json, last_authority_status, last_authority_checks_json,
                attention_budget_json, proposal_seq, suppressed_dedupe_keys_json,
                concepts_accessed_json, okf_sha256s_json, ossie_sha256s_json,
                delegation_token_id, delegation_chain_json,
                created_utc, updated_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                traceparent = excluded.traceparent,
                traceparent_normalized = excluded.traceparent_normalized,
                principal_json = excluded.principal_json,
                turn_count = excluded.turn_count,
                revoked = excluded.revoked,
                revocation_reason = excluded.revocation_reason,
                revocation_details_json = excluded.revocation_details_json,
                last_authority_status = excluded.last_authority_status,
                last_authority_checks_json = excluded.last_authority_checks_json,
                attention_budget_json = excluded.attention_budget_json,
                proposal_seq = excluded.proposal_seq,
                suppressed_dedupe_keys_json = excluded.suppressed_dedupe_keys_json,
                concepts_accessed_json = excluded.concepts_accessed_json,
                okf_sha256s_json = excluded.okf_sha256s_json,
                ossie_sha256s_json = excluded.ossie_sha256s_json,
                delegation_token_id = excluded.delegation_token_id,
                delegation_chain_json = excluded.delegation_chain_json,
                updated_utc = excluded.updated_utc
            """,
            (
                session.session_id,
                session.traceparent,
                1 if session.traceparent_normalized else 0,
                json.dumps(asdict(session.principal), sort_keys=True),
                json.dumps(asdict(session.initial_principal), sort_keys=True),
                session.turn_count,
                1 if session.revoked else 0,
                session.revocation_reason,
                json.dumps(session.revocation_details, sort_keys=True) if session.revocation_details else None,
                session.last_authority_status,
                json.dumps(session.last_authority_checks),
                json.dumps(session.attention_budget.to_dict(), sort_keys=True),
                session.proposal_seq,
                json.dumps(sorted(session._suppressed_dedupe_keys)),
                json.dumps(session.concepts_accessed),
                json.dumps(session.okf_sha256s),
                json.dumps(session.ossie_sha256s),
                session.delegation_token_id,
                json.dumps(session.delegation_chain, sort_keys=True),
                session.created_utc,
                session.updated_utc,
            ),
        )
        for pname in PLANE_NAMES:
            plane = session.planes[pname]
            self._conn.execute(
                """
                INSERT INTO session_planes (session_id, plane_name, data_json, entries_json, updated_utc)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, plane_name) DO UPDATE SET
                    data_json = excluded.data_json,
                    entries_json = excluded.entries_json,
                    updated_utc = excluded.updated_utc
                """,
                (
                    session.session_id,
                    pname,
                    json.dumps(plane.data, sort_keys=True),
                    json.dumps(plane.entries, sort_keys=True),
                    plane.updated_utc,
                ),
            )
        self._conn.commit()

    def _persist_proposal(self, proposal: SessionProposal) -> None:
        if self._conn is None:
            return
        try:
            seq = int(proposal.proposal_id.split("-")[1])
        except (IndexError, ValueError):
            seq = 0
        self._conn.execute(
            """
            INSERT INTO session_proposals (
                proposal_id, session_id, seq, dedupe_key, status, proposal_json, updated_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id, proposal_id) DO UPDATE SET
                status = excluded.status,
                proposal_json = excluded.proposal_json,
                updated_utc = excluded.updated_utc
            """,
            (
                proposal.proposal_id,
                proposal.session_id,
                seq,
                proposal.dedupe_key,
                proposal.status,
                json.dumps(proposal.to_dict(), sort_keys=True),
                proposal.updated_utc,
            ),
        )
        self._conn.commit()

    def _persist_revocation(self, rev_key: str, rule: dict[str, Any]) -> None:
        if self._storage is not None:
            self._storage.put_record(
                "session_revocations",
                str(rule.get("tenant_id", "default")),
                rev_key,
                copy.deepcopy(rule),
            )
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT INTO session_revocations (
                revocation_key, session_id, user_id, role, org_id, reason, revoked_utc, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(revocation_key) DO UPDATE SET
                reason = excluded.reason,
                revoked_utc = excluded.revoked_utc,
                details_json = excluded.details_json
            """,
            (
                rev_key,
                rule.get("session_id"),
                rule.get("user_id"),
                rule.get("role"),
                rule.get("org_id"),
                str(rule.get("reason", "revoked")),
                str(rule.get("revoked_utc", _utc_now_iso())),
                json.dumps(rule, sort_keys=True),
            ),
        )
        self._conn.commit()

    def _persist_receipt(self, receipt: dict[str, Any]) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT OR REPLACE INTO session_receipts (
                session_id, session_receipt_index, prev_hash, entry_hash,
                timestamp_utc, traceparent, turn_index, event, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                receipt["session_id"],
                receipt["session_receipt_index"],
                receipt["prev_hash"],
                receipt["entry_hash"],
                receipt["timestamp_utc"],
                receipt["traceparent"],
                receipt["turn_index"],
                receipt["event"],
                json.dumps(receipt, sort_keys=True),
            ),
        )
        self._conn.commit()

    def _append_session_receipt(
        self,
        session: GovernedAgentSession,
        *,
        event: str,
        turn_index: int,
        authority_status: str,
        traceparent: str | None = None,
        traceparent_normalized: bool = False,
        okf_sha256: str | None = None,
        ossie_sha256: str | None = None,
        utterance: str | None = None,
        payload: dict[str, Any] | None = None,
        also_append_ledger: bool = True,
    ) -> tuple[dict[str, Any], int | None, str | None]:
        receipt_plane = session.planes["tamper_evident_receipts"]
        idx = len(receipt_plane.entries)
        prev_hash = str(receipt_plane.entries[-1]["entry_hash"]) if receipt_plane.entries else "GENESIS"
        ts = _utc_now_iso()
        effective_tp = traceparent or session.traceparent
        utterance_sha = sha256_hex(utterance.encode("utf-8")) if utterance is not None else None

        raw_payload = dict(payload or {})
        if utterance is not None and "redacted_summary" not in raw_payload:
            raw_payload["redacted_summary"] = _redact_string(utterance)[:120]
        clean_payload = redact_sensitive_payload(raw_payload, drop_sensitive_keys=True)

        body = {
            "session_receipt_index": idx,
            "timestamp_utc": ts,
            "prev_hash": prev_hash,
            "session_id": session.session_id,
            "traceparent": effective_tp,
            "traceparent_normalized": bool(traceparent_normalized),
            "turn_index": int(turn_index),
            "event": str(event),
            "authority_status": str(authority_status),
            "okf_sha256": okf_sha256,
            "ossie_sha256": ossie_sha256,
            "plane_digests": session.plane_digests(),
            "utterance_sha256": utterance_sha,
            "autonomous_action_executed": False,
            "payload": clean_payload,
        }
        entry_hash = sha256_hex(canonical_json_bytes(body))
        receipt = {**body, "entry_hash": entry_hash}

        receipt_plane.entries.append(receipt)
        receipt_plane.updated_utc = ts
        self._persist_receipt(receipt)

        ledger_idx: int | None = None
        ledger_hash: str | None = None
        if also_append_ledger:
            ledger_payload = {
                "event": f"session.{event}",
                "session_id": session.session_id,
                "session_receipt_index": idx,
                "session_receipt_hash": entry_hash,
                "traceparent": effective_tp,
                "turn_index": int(turn_index),
                "authority_status": str(authority_status),
                "okf_sha256": okf_sha256,
                "ossie_sha256": ossie_sha256,
                "utterance_sha256": utterance_sha,
                "autonomous_action_executed": False,
                **clean_payload,
            }
            ledger_idx, ledger_hash = self.ledger.append(ledger_payload)

        return receipt, ledger_idx, ledger_hash

    @staticmethod
    def _rule_matches(rule: dict[str, Any], session_id: str, principal: Principal) -> bool:
        rule_sid = rule.get("session_id")
        if rule_sid is not None and rule_sid != session_id:
            return False
        rule_uid = rule.get("user_id")
        rule_role = rule.get("role")
        rule_org = rule.get("org_id")
        if rule_uid is not None and rule_uid != principal.user_id:
            return False
        if rule_role is not None and rule_role != principal.role:
            return False
        if rule_org is not None and rule_org != principal.org_id:
            return False
        return True

    def _check_revocation(
        self,
        session: GovernedAgentSession,
        principal: Principal,
    ) -> tuple[bool, str | None, dict[str, Any] | None]:
        if self._storage is not None:
            for raw in self._storage.list_records("session_revocations", session.tenant_id):
                rkey = str(raw.get("revocation_key", ""))
                if rkey:
                    self._revocations[rkey] = copy.deepcopy(raw)
        for rule in self._revocations.values():
            rule_tid = rule.get("tenant_id")
            if rule_tid is not None and str(rule_tid) != session.tenant_id:
                continue
            if self._rule_matches(rule, session.session_id, principal):
                return True, str(rule.get("reason", "revoked_mid_session")), rule
        if session.revoked:
            return True, session.revocation_reason or "revoked_mid_session", session.revocation_details
        return False, None, None

    def _require_session(
        self,
        session_id: str,
        *,
        tenant_id: str | None = None,
    ) -> GovernedAgentSession:
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        if self._storage is not None:
            raw = self._storage.get_record("sessions", eff_tenant, session_id)
            if raw is not None:
                sess = self._session_from_storage_doc(raw)
                self._sessions[session_id] = sess
                enforce_tenant_access(
                    sess.tenant_id,
                    tenant_id or self._tenant_id,
                    resource=f"session '{session_id}'",
                )
                return sess
        if session_id not in self._sessions:
            raise KeyError(f"Unknown session_id: {session_id}")
        sess = self._sessions[session_id]
        enforce_tenant_access(
            sess.tenant_id,
            tenant_id or self._tenant_id,
            resource=f"session '{session_id}'",
        )
        return sess

    def _prune_team_work_state_ttl(self, session: GovernedAgentSession) -> None:
        plane = session.planes["team_work_state"]
        max_age = plane.policy.max_age_hours
        if max_age is None or not plane.data:
            return
        try:
            updated_dt = datetime.fromisoformat(plane.updated_utc)
            if updated_dt.tzinfo is None:
                updated_dt = updated_dt.replace(tzinfo=UTC)
        except ValueError:
            return
        if _utc_now() - updated_dt > timedelta(hours=max_age):
            plane.data = {
                "active_concepts": [],
                "open_questions": [],
                "pending_proposal_ids": [],
                "route_generation": 0,
                "last_status": "TTL_EXPIRED",
            }
            plane.updated_utc = _utc_now_iso()

    def create_session(
        self,
        *,
        principal: Principal | None = None,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        allow_cross_org: bool = False,
        purpose: str = "analytics",
        attention_budget_max: int = 5,
        max_proposals_per_turn: int = 2,
        preferences: dict[str, Any] | None = None,
        traceparent: str | None = None,
        session_id: str | None = None,
        delegation_chain: Sequence[DelegationToken | dict[str, Any]] | list[dict[str, Any]] | str | None = None,
        tenant_id: str | None = None,
    ) -> GovernedAgentSession:
        if principal is None:
            if not user_id or not role or not org_id:
                raise ValueError("Either 'principal' or ('user_id', 'role', 'org_id') must be provided.")
            principal = Principal(
                user_id=str(user_id),
                role=str(role),
                org_id=str(org_id),
                purpose=str(purpose),
                allow_cross_org=bool(allow_cross_org),
            )

        norm_tp, tp_normalized = normalize_traceparent(traceparent)
        bound_chain: list[dict[str, Any]] = []
        bound_token_id: str | None = None
        if delegation_chain is not None:
            del_res = self.delegation_manager.verify_chain(
                delegation_chain,
                org_id=principal.org_id,
                consume_call=False,
                traceparent=norm_tp,
            )
            if not del_res.valid:
                raise PermissionError(f"DELEGATION_DENIED: {del_res.reason}")
            bound_chain = [t.to_dict() for t in decode_delegation_chain(delegation_chain)]
            bound_token_id = del_res.token_id

        budget = AttentionBudget(
            max_proposals_per_session=int(attention_budget_max),
            max_proposals_per_turn=int(max_proposals_per_turn),
        )
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        now = _utc_now_iso()

        with self._lock:
            sid = session_id or f"SESS-{uuid.uuid4().hex[:12]}"
            while sid in self._sessions:
                sid = f"SESS-{uuid.uuid4().hex[:12]}"

            pref_data = redact_sensitive_payload(dict(preferences or {}))
            if not isinstance(pref_data, dict):
                pref_data = {}

            planes: dict[PlaneName, MemoryPlaneState] = {
                "personal_preferences": MemoryPlaneState(
                    plane="personal_preferences",
                    policy=PLANE_POLICIES["personal_preferences"],
                    data=pref_data,
                    updated_utc=now,
                ),
                "team_work_state": MemoryPlaneState(
                    plane="team_work_state",
                    policy=PLANE_POLICIES["team_work_state"],
                    data={
                        "active_concepts": [],
                        "open_questions": [],
                        "pending_proposal_ids": [],
                        "route_generation": 0,
                        "last_status": "INITIALIZED",
                    },
                    updated_utc=now,
                ),
                "authoritative_business_records": MemoryPlaneState(
                    plane="authoritative_business_records",
                    policy=PLANE_POLICIES["authoritative_business_records"],
                    entries=[],
                    updated_utc=now,
                ),
                "tamper_evident_receipts": MemoryPlaneState(
                    plane="tamper_evident_receipts",
                    policy=PLANE_POLICIES["tamper_evident_receipts"],
                    entries=[],
                    updated_utc=now,
                ),
            }

            session = GovernedAgentSession(
                session_id=sid,
                traceparent=norm_tp,
                traceparent_normalized=tp_normalized,
                principal=principal,
                initial_principal=principal,
                planes=planes,
                attention_budget=budget,
                delegation_chain=bound_chain,
                delegation_token_id=bound_token_id,
                created_utc=now,
                updated_utc=now,
                tenant_id=eff_tenant,
            )

            is_revoked, rev_reason, rev_details = self._check_revocation(session, principal)
            if is_revoked:
                session.revoked = True
                session.revocation_reason = rev_reason
                session.revocation_details = copy.deepcopy(rev_details)
                session.last_authority_status = "DENIED"
                session.last_authority_checks = [f"authority_recheck:DENIED_REVOKED({rev_reason})"]
                session.planes["team_work_state"].data["last_status"] = "DENIED"
            else:
                session.last_authority_checks = [f"session_init:ACTIVE(role={principal.role}, org={principal.org_id})"]

            self._sessions[sid] = session
            self._append_session_receipt(
                session,
                event="session_created",
                turn_index=0,
                authority_status=session.last_authority_status,
                traceparent=norm_tp,
                traceparent_normalized=tp_normalized,
                payload={
                    "role": principal.role,
                    "org_id": principal.org_id,
                    "purpose": principal.purpose,
                    "allow_cross_org": principal.allow_cross_org,
                    "revoked": session.revoked,
                    "delegation_token_id": bound_token_id,
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return session

    def get_session_object(self, session_id: str, *, tenant_id: str | None = None) -> GovernedAgentSession:
        with self._lock:
            return self._require_session(session_id, tenant_id=tenant_id)

    def _is_authoritative_plane_redacted(
        self,
        session: GovernedAgentSession,
        principal: Principal | None = None,
    ) -> tuple[bool, str | None, set[str]]:
        effective_p = principal or session.principal
        if self.authority_resolver is not None:
            resolved = self.authority_resolver(session.session_id, effective_p)
            if resolved is None:
                return True, "DENIED_REVOKED", set()
            effective_p = resolved

        revoked, rev_reason, _ = self._check_revocation(session, effective_p)
        if revoked:
            return True, f"DENIED_REVOKED:{rev_reason}", set()

        auth_plane = session.planes["authoritative_business_records"]
        if not auth_plane.entries:
            return False, None, set()

        catalog = self.engine.load_catalog()
        denied_concepts: set[str] = set()
        for entry in auth_plane.entries:
            cid = str(entry.get("concept_id", ""))
            concept = catalog.get(cid)
            if concept is None:
                denied_concepts.add(cid)
                continue
            allowed, _, _ = check_authority_and_boundaries(
                concept,
                QueryRequest(principal=effective_p, concept_id=cid),
            )
            if not allowed:
                denied_concepts.add(cid)

        if denied_concepts:
            return True, "DENIED_UNAUTHORIZED_CONCEPT", denied_concepts
        return False, None, set()

    def get_session(
        self,
        session_id: str,
        *,
        principal: Principal | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            self._prune_team_work_state_ttl(session)
            redact, reason, denied_concepts = self._is_authoritative_plane_redacted(session, principal)
            if redact and not denied_concepts:
                return session.to_dict(redact_authoritative=True, redaction_reason=reason)
            result = session.to_dict(redact_authoritative=False)
            if redact and denied_concepts:
                # Redact unauthorized concept rows while retaining metadata and original state_digest.
                result["planes"]["authoritative_business_records"] = session.planes[
                    "authoritative_business_records"
                ].to_dict(redact_entries=True, redaction_reason=reason)
            return result

    def list_sessions(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if self._storage is not None:
                for raw in self._storage.list_records("sessions", eff_tenant):
                    sess = self._session_from_storage_doc(raw)
                    self._sessions[sess.session_id] = sess
            sids = sorted(
                sid
                for sid, sess in self._sessions.items()
                if not scoped or sess.tenant_id == eff_tenant
            )
            return [self.get_session(sid, tenant_id=eff_tenant if scoped else None) for sid in sids]

    def read_plane(
        self,
        session_id: str,
        plane_name: PlaneName,
        *,
        principal: Principal | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if plane_name not in PLANE_POLICIES:
            raise ValueError(f"Unknown memory plane: {plane_name}")
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            if plane_name == "team_work_state":
                self._prune_team_work_state_ttl(session)
                return session.planes[plane_name].to_dict()
            if plane_name == "authoritative_business_records":
                redact, reason, _ = self._is_authoritative_plane_redacted(session, principal)
                return session.planes[plane_name].to_dict(
                    redact_entries=redact,
                    redaction_reason=reason,
                )
            return session.planes[plane_name].to_dict()

    def write_plane(
        self,
        session_id: str,
        plane_name: PlaneName,
        data: dict[str, Any],
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if plane_name not in PLANE_POLICIES:
            raise ValueError(f"Unknown memory plane: {plane_name}")
        if plane_name == "authoritative_business_records":
            raise PermissionError(
                "READ_ONLY_PLANE: authoritative_business_records can only be populated via attested Ossie SQL reads."
            )
        if plane_name == "tamper_evident_receipts":
            raise PermissionError(
                "IMMUTABLE_PLANE: tamper_evident_receipts is append-only and cannot be modified or deleted."
            )
        if not isinstance(data, dict):
            raise ValueError("Plane write payload must be a JSON object/dict.")

        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            plane = session.planes[plane_name]
            if plane_name == "team_work_state":
                self._prune_team_work_state_ttl(session)
                cleaned = redact_sensitive_payload(data, drop_sensitive_keys=False)
                if isinstance(cleaned, dict):
                    for raw_key in list(cleaned.keys()):
                        if raw_key.lower() in _RAW_TEXT_RECEIPT_KEYS:
                            raw_val = str(data.get(raw_key, ""))
                            cleaned.pop(raw_key, None)
                            cleaned[f"{raw_key.lower()}_sha256"] = sha256_hex(raw_val.encode("utf-8"))
                            cleaned["redacted_summary"] = _redact_string(raw_val)[:120]
                    plane.data.update(cleaned)
            else:
                cleaned = redact_sensitive_payload(data, drop_sensitive_keys=False)
                if isinstance(cleaned, dict):
                    plane.data.update(cleaned)

            plane.updated_utc = _utc_now_iso()
            self._append_session_receipt(
                session,
                event="plane_written",
                turn_index=session.turn_count,
                authority_status=session.last_authority_status,
                payload={
                    "plane": plane_name,
                    "keys_written": sorted(str(k) for k in data.keys() if str(k).lower() not in SENSITIVE_KEYS),
                    "authority_effect": "NONE",
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return plane.to_dict()

    def clear_plane(
        self,
        session_id: str,
        plane_name: PlaneName,
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if plane_name not in PLANE_POLICIES:
            raise ValueError(f"Unknown memory plane: {plane_name}")
        if plane_name == "authoritative_business_records":
            raise PermissionError(
                "READ_ONLY_PLANE: authoritative_business_records is read-only and cannot be deleted via plane controls."
            )
        if plane_name == "tamper_evident_receipts":
            raise PermissionError(
                "IMMUTABLE_PLANE: tamper_evident_receipts is append-only and cannot be modified or deleted."
            )

        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            plane = session.planes[plane_name]
            plane.data = {}
            plane.updated_utc = _utc_now_iso()
            self._append_session_receipt(
                session,
                event="plane_cleared",
                turn_index=session.turn_count,
                authority_status=session.last_authority_status,
                payload={
                    "plane": plane_name,
                    "authority_effect": "NONE",
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return plane.to_dict()

    def evict_cache(self, session_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Internal non-HTTP helper to drop local authoritative read-cache snapshots without mutating domain state."""
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            auth_plane = session.planes["authoritative_business_records"]
            evicted_count = len(auth_plane.entries)
            auth_plane.entries = []
            auth_plane.updated_utc = _utc_now_iso()
            self._append_session_receipt(
                session,
                event="cache_evicted",
                turn_index=session.turn_count,
                authority_status=session.last_authority_status,
                payload={
                    "plane": "authoritative_business_records",
                    "evicted_entries": evicted_count,
                    "authority_effect": "NONE",
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return {
                "session_id": session_id,
                "evicted_entries": evicted_count,
                "plane": auth_plane.to_dict(),
            }

    def revoke(
        self,
        session_id: str,
        *,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        reason: str = "revoked_mid_session",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            now = _utc_now_iso()
            rule_id = (
                f"session:{session_id}"
                if (user_id is None and role is None and org_id is None)
                else f"session:{session_id}:user={user_id or '*'}:role={role or '*'}:org={org_id or '*'}"
            )
            rule = {
                "revocation_key": rule_id,
                "scope": "session",
                "session_id": session_id,
                "tenant_id": session.tenant_id,
                "user_id": user_id,
                "role": role,
                "org_id": org_id,
                "reason": reason,
                "revoked_utc": now,
            }
            self._revocations[rule_id] = rule
            self._persist_revocation(rule_id, rule)

            if self._rule_matches(rule, session.session_id, session.principal):
                session.revoked = True
                session.revocation_reason = reason
                session.revocation_details = copy.deepcopy(rule)
                session.last_authority_status = "DENIED"
                session.last_authority_checks = [f"authority_recheck:DENIED_REVOKED({reason})"]
                session.planes["team_work_state"].data["last_status"] = "DENIED"
                session.planes["team_work_state"].updated_utc = now

            receipt, _, ledger_hash = self._append_session_receipt(
                session,
                event="session_revoked",
                turn_index=session.turn_count,
                authority_status="DENIED",
                payload={
                    "revocation_scope": "session",
                    "reason": reason,
                    "target_user_id": user_id,
                    "target_role": role,
                    "target_org_id": org_id,
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return {
                "session_id": session_id,
                "revoked": True,
                "revocation": copy.deepcopy(rule),
                "receipt_hash": receipt["entry_hash"],
                "ledger_receipt_hash": ledger_hash,
            }

    def revoke_global(
        self,
        *,
        user_id: str | None = None,
        role: str | None = None,
        org_id: str | None = None,
        reason: str = "revoked_globally",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if user_id is None and role is None and org_id is None:
            raise ValueError("revoke_global requires at least one of user_id, role, or org_id.")
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            now = _utc_now_iso()
            rule_id = f"global:{eff_tenant}:user={user_id or '*'}:role={role or '*'}:org={org_id or '*'}"
            rule = {
                "revocation_key": rule_id,
                "scope": "global",
                "session_id": None,
                "tenant_id": eff_tenant,
                "user_id": user_id,
                "role": role,
                "org_id": org_id,
                "reason": reason,
                "revoked_utc": now,
            }
            self._revocations[rule_id] = rule
            self._persist_revocation(rule_id, rule)

            affected_sessions: list[str] = []
            last_receipt_hash: str | None = None
            for session in self._sessions.values():
                if scoped and session.tenant_id != eff_tenant:
                    continue
                if self._rule_matches(rule, session.session_id, session.principal):
                    affected_sessions.append(session.session_id)
                    session.revoked = True
                    session.revocation_reason = reason
                    session.revocation_details = copy.deepcopy(rule)
                    session.last_authority_status = "DENIED"
                    session.last_authority_checks = [f"authority_recheck:DENIED_REVOKED({reason})"]
                    session.planes["team_work_state"].data["last_status"] = "DENIED"
                    session.planes["team_work_state"].updated_utc = now
                    receipt, _, _ = self._append_session_receipt(
                        session,
                        event="global_revocation_applied",
                        turn_index=session.turn_count,
                        authority_status="DENIED",
                        payload={
                            "revocation_scope": "global",
                            "reason": reason,
                            "target_user_id": user_id,
                            "target_role": role,
                            "target_org_id": org_id,
                        },
                        also_append_ledger=True,
                    )
                    last_receipt_hash = receipt["entry_hash"]
                    self._persist_session(session)

            if not affected_sessions:
                _, last_receipt_hash = self.ledger.append(
                    {
                        "event": "session.global_revocation_registered",
                        "reason": reason,
                        "target_user_id": user_id,
                        "target_role": role,
                        "target_org_id": org_id,
                        "autonomous_action_executed": False,
                    }
                )

            return {
                "revoked": True,
                "revocation": copy.deepcopy(rule),
                "affected_sessions": affected_sessions,
                "receipt_hash": last_receipt_hash,
            }

    def execute_turn(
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
        principal: Principal | None = None,
        group_by: tuple[str, ...] | list[str] = (),
        filters: dict[str, str] | None = None,
        requested_fields: tuple[str, ...] | list[str] = (),
        requested_epistemic_label: str | None = None,
        proactive_signals: list[dict[str, Any]] | None = None,
        traceparent: str | None = None,
        delegation_chain: Sequence[DelegationToken | dict[str, Any]] | list[dict[str, Any]] | str | None = None,
        required_boundary: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            if traceparent is not None:
                turn_tp, tp_norm = normalize_traceparent(traceparent)
            else:
                turn_tp, tp_norm = session.traceparent, False

            session.turn_count += 1
            turn_index = session.turn_count
            session.attention_budget.used_in_current_turn = 0

            # Never inherit prior turn's grant; build fresh principal & re-resolve
            base_p = principal or session.principal
            candidate_p = Principal(
                user_id=str(user_id if user_id is not None else base_p.user_id),
                role=str(role if role is not None else base_p.role),
                org_id=str(org_id if org_id is not None else base_p.org_id),
                purpose=str(purpose if purpose is not None else base_p.purpose),
                allow_cross_org=bool(
                    allow_cross_org if allow_cross_org is not None else base_p.allow_cross_org
                ),
            )

            resolver_revoked = False
            if self.authority_resolver is not None:
                resolved_p = self.authority_resolver(session_id, candidate_p)
                if resolved_p is None:
                    resolver_revoked = True
                    effective_p = candidate_p
                else:
                    effective_p = resolved_p
            else:
                effective_p = candidate_p

            session.principal = effective_p

            is_revoked, rev_reason, rev_details = self._check_revocation(session, effective_p)
            if resolver_revoked:
                is_revoked = True
                rev_reason = "authority_resolver_revoked"
                rev_details = {"scope": "authority_resolver", "reason": rev_reason}

            if is_revoked:
                effective_reason = rev_reason or "revoked_mid_session"
                session.revoked = True
                session.revocation_reason = effective_reason
                session.revocation_details = copy.deepcopy(rev_details)
                session.last_authority_status = "DENIED"
                session.last_authority_checks = [
                    f"authority_recheck:DENIED_REVOKED({effective_reason})"
                ]
                session.planes["team_work_state"].data["last_status"] = "DENIED"
                session.planes["team_work_state"].data["route_generation"] = (
                    int(session.planes["team_work_state"].data.get("route_generation", 0)) + 1
                )
                session.planes["team_work_state"].updated_utc = _utc_now_iso()

                receipt, ledger_idx, ledger_hash = self._append_session_receipt(
                    session,
                    event="session_turn_denied_revoked",
                    turn_index=turn_index,
                    authority_status="DENIED",
                    traceparent=turn_tp,
                    traceparent_normalized=tp_norm,
                    utterance=question,
                    payload={
                        "authority_recheck": "DENIED_REVOKED",
                        "concept_id": concept_id or "",
                        "reason": effective_reason,
                        "role": effective_p.role,
                        "org_id": effective_p.org_id,
                    },
                    also_append_ledger=True,
                )
                denied_decision = {
                    "status": "DENIED",
                    "concept_id": concept_id or "",
                    "summary": f"Access denied: session or principal revoked ({effective_reason}).",
                    "rows": [],
                    "compiled_sql": None,
                    "okf_sha256": None,
                    "ossie_sha256": None,
                    "attestation_verified": False,
                    "policy_checks": list(session.last_authority_checks),
                    "citation": None,
                    "receipt_hash": ledger_hash or receipt["entry_hash"],
                    "receipt_index": ledger_idx if ledger_idx is not None else -1,
                    "abstention_or_denial_reason": effective_reason,
                    "recommended_next_step": "Re-authenticate with an active, authorized principal.",
                }
                self._persist_session(session)
                return {
                    "session_id": session.session_id,
                    "turn_index": turn_index,
                    "traceparent": turn_tp,
                    "traceparent_normalized": tp_norm,
                    "authority_recheck": "DENIED_REVOKED",
                    "principal": asdict(effective_p),
                    "decision": denied_decision,
                    "surfaced_proposals": [],
                    "suppressed_proposals": [],
                    "attention_budget": session.attention_budget.to_dict(),
                    "plane_digests": session.plane_digests(),
                    "receipt_hash": receipt["entry_hash"],
                    "ledger_receipt_hash": ledger_hash,
                }

            if question is None and not concept_id:
                raise ValueError("execute_turn requires either 'question' or 'concept_id'.")

            if concept_id:
                req = QueryRequest(
                    principal=effective_p,
                    concept_id=concept_id,
                    group_by=tuple(str(g) for g in group_by),
                    filters={str(k): str(v) for k, v in (filters or {}).items()},
                    requested_fields=tuple(str(f) for f in requested_fields),
                    traceparent=turn_tp,
                    requested_epistemic_label=requested_epistemic_label,
                )
            else:
                assert question is not None
                catalog = self.engine.load_catalog()
                nl_res = resolve_nl_question(
                    question,
                    effective_p,
                    catalog,
                    traceparent=turn_tp,
                )
                merged_group_by = tuple(
                    dict.fromkeys([*nl_res.extracted_group_by, *(str(g) for g in group_by)])
                )
                merged_filters = dict(nl_res.extracted_filters)
                if filters:
                    merged_filters.update({str(k): str(v) for k, v in filters.items()})
                merged_fields = tuple(
                    dict.fromkeys([*nl_res.extracted_requested_fields, *(str(f) for f in requested_fields)])
                )
                eff_ep_label = (
                    requested_epistemic_label
                    if requested_epistemic_label is not None
                    else nl_res.extracted_epistemic_label
                )
                req = QueryRequest(
                    principal=effective_p,
                    concept_id=nl_res.matched_concept_id,
                    group_by=merged_group_by,
                    filters=merged_filters,
                    requested_fields=merged_fields,
                    traceparent=turn_tp,
                    requested_epistemic_label=eff_ep_label,
                )

            eff_chain: Any = (
                delegation_chain
                if delegation_chain is not None
                else (session.delegation_chain if session.delegation_chain else None)
            )
            del_res: DelegationVerificationResult | None = None
            if eff_chain is not None:
                decoded_chain: list[DelegationToken] = []
                decode_err: str | None = None
                try:
                    decoded_chain = decode_delegation_chain(eff_chain)
                except Exception as exc:
                    decoded_chain = []
                    decode_err = str(exc)

                if delegation_chain is not None and session.delegation_chain:
                    bound_hashes = [str(t["token_hash"]) for t in session.delegation_chain]
                    supplied_prefix_hashes = [t.token_hash for t in decoded_chain[: len(bound_hashes)]]
                    if (
                        decode_err is not None
                        or len(decoded_chain) < len(bound_hashes)
                        or supplied_prefix_hashes != bound_hashes
                    ):
                        leaf_tid = (
                            decoded_chain[-1].token_id
                            if decoded_chain
                            else (session.delegation_token_id or "")
                        )
                        root_tid = (
                            decoded_chain[0].root_token_id
                            if decoded_chain
                            else str(session.delegation_chain[0].get("root_token_id", ""))
                        )
                        leaf_depth = (
                            decoded_chain[-1].depth
                            if decoded_chain
                            else max(0, len(bound_hashes) - 1)
                        )
                        leaf_parent = decoded_chain[-1].parent_token_id if decoded_chain else None
                        del_res = DelegationVerificationResult(
                            valid=False,
                            status="DENIED",
                            violation_code="BROKEN_CHAIN",
                            reason=(
                                "Supplied delegation_chain does not strictly extend the session-bound "
                                "delegation_chain."
                            ),
                            token_id=leaf_tid,
                            root_token_id=root_tid,
                            depth=leaf_depth,
                            remaining_calls=0,
                            checks=["session_chain_binding:DENY(BROKEN_CHAIN)"],
                        )
                        self.delegation_manager.telemetry.record_delegation_event(
                            event="verify",
                            status="DENIED",
                            token_id=leaf_tid,
                            parent_token_id=leaf_parent,
                            org_id=effective_p.org_id,
                            depth=leaf_depth,
                            violation_code="BROKEN_CHAIN",
                            traceparent=turn_tp,
                        )

                if del_res is None and decoded_chain:
                    leaf = decoded_chain[-1]
                    if effective_p.role != leaf.role:
                        del_res = DelegationVerificationResult(
                            valid=False,
                            status="DENIED",
                            violation_code="ROLE_ESCALATION_BLOCKED",
                            reason=(
                                f"Principal role '{effective_p.role}' does not match delegated leaf role "
                                f"'{leaf.role}'."
                            ),
                            token_id=leaf.token_id,
                            root_token_id=leaf.root_token_id,
                            depth=leaf.depth,
                            remaining_calls=max(0, leaf.max_calls - self.delegation_manager.get_usage(leaf.token_id)),
                            checks=[f"role_pin:DENY(principal={effective_p.role}, token={leaf.role})"],
                        )
                        self.delegation_manager.telemetry.record_delegation_event(
                            event="verify",
                            status="DENIED",
                            token_id=leaf.token_id,
                            parent_token_id=leaf.parent_token_id,
                            org_id=effective_p.org_id,
                            depth=leaf.depth,
                            violation_code="ROLE_ESCALATION_BLOCKED",
                            traceparent=turn_tp,
                        )
                    elif "org_id" in req.filters and req.filters["org_id"] != leaf.org_id:
                        del_res = DelegationVerificationResult(
                            valid=False,
                            status="DENIED",
                            violation_code="ORG_SWITCH_BLOCKED",
                            reason=(
                                f"Requested filter org_id '{req.filters['org_id']}' does not match delegated "
                                f"leaf org_id '{leaf.org_id}'."
                            ),
                            token_id=leaf.token_id,
                            root_token_id=leaf.root_token_id,
                            depth=leaf.depth,
                            remaining_calls=max(0, leaf.max_calls - self.delegation_manager.get_usage(leaf.token_id)),
                            checks=[f"org_filter_pin:DENY(filter={req.filters['org_id']}, token={leaf.org_id})"],
                        )
                        self.delegation_manager.telemetry.record_delegation_event(
                            event="verify",
                            status="DENIED",
                            token_id=leaf.token_id,
                            parent_token_id=leaf.parent_token_id,
                            org_id=effective_p.org_id,
                            depth=leaf.depth,
                            violation_code="ORG_SWITCH_BLOCKED",
                            traceparent=turn_tp,
                        )
                    elif effective_p.allow_cross_org and effective_p.org_id != leaf.org_id:
                        del_res = DelegationVerificationResult(
                            valid=False,
                            status="DENIED",
                            violation_code="ORG_SWITCH_BLOCKED",
                            reason=(
                                f"Cross-org principal '{effective_p.org_id}' cannot bypass delegated leaf "
                                f"org_id '{leaf.org_id}'."
                            ),
                            token_id=leaf.token_id,
                            root_token_id=leaf.root_token_id,
                            depth=leaf.depth,
                            remaining_calls=max(0, leaf.max_calls - self.delegation_manager.get_usage(leaf.token_id)),
                            checks=[f"cross_org_pin:DENY(principal={effective_p.org_id}, token={leaf.org_id})"],
                        )
                        self.delegation_manager.telemetry.record_delegation_event(
                            event="verify",
                            status="DENIED",
                            token_id=leaf.token_id,
                            parent_token_id=leaf.parent_token_id,
                            org_id=effective_p.org_id,
                            depth=leaf.depth,
                            violation_code="ORG_SWITCH_BLOCKED",
                            traceparent=turn_tp,
                        )

                if del_res is None:
                    del_res = self.delegation_manager.verify_chain(
                        eff_chain,
                        concept_id=req.concept_id,
                        org_id=effective_p.org_id,
                        required_boundary=required_boundary,
                        consume_call=True,
                        traceparent=turn_tp,
                    )

                if not del_res.valid:
                    session.last_authority_status = "DENIED"
                    session.last_authority_checks = [
                        f"delegation:DENY({del_res.violation_code}:{del_res.reason})"
                    ]
                    session.planes["team_work_state"].data["last_status"] = "DENIED"
                    session.planes["team_work_state"].data["route_generation"] = (
                        int(session.planes["team_work_state"].data.get("route_generation", 0)) + 1
                    )
                    session.planes["team_work_state"].updated_utc = _utc_now_iso()

                    receipt, ledger_idx, ledger_hash = self._append_session_receipt(
                        session,
                        event="session_turn_denied_delegation",
                        turn_index=turn_index,
                        authority_status="DENIED",
                        traceparent=turn_tp,
                        traceparent_normalized=tp_norm,
                        utterance=question,
                        payload={
                            "authority_recheck": "DENIED_DELEGATION",
                            "concept_id": req.concept_id,
                            "violation_code": del_res.violation_code,
                            "reason": del_res.reason,
                            "delegation_token_id": del_res.token_id,
                            "role": effective_p.role,
                            "org_id": effective_p.org_id,
                        },
                        also_append_ledger=True,
                    )
                    denied_decision = {
                        "status": "DENIED",
                        "concept_id": req.concept_id,
                        "summary": f"Delegation denied ({del_res.violation_code}): {del_res.reason}",
                        "rows": [],
                        "compiled_sql": None,
                        "okf_sha256": None,
                        "ossie_sha256": None,
                        "attestation_verified": False,
                        "policy_checks": list(session.last_authority_checks),
                        "citation": None,
                        "receipt_hash": ledger_hash or receipt["entry_hash"],
                        "receipt_index": ledger_idx if ledger_idx is not None else -1,
                        "abstention_or_denial_reason": del_res.reason,
                        "recommended_next_step": "Obtain a valid, non-expired, attenuated DelegationToken within scope.",
                    }
                    self._persist_session(session)
                    return {
                        "session_id": session.session_id,
                        "turn_index": turn_index,
                        "traceparent": turn_tp,
                        "traceparent_normalized": tp_norm,
                        "authority_recheck": "DENIED_DELEGATION",
                        "principal": asdict(effective_p),
                        "decision": denied_decision,
                        "delegation_verification": del_res.to_dict(),
                        "surfaced_proposals": [],
                        "suppressed_proposals": [],
                        "attention_budget": session.attention_budget.to_dict(),
                        "plane_digests": session.plane_digests(),
                        "receipt_hash": receipt["entry_hash"],
                        "ledger_receipt_hash": ledger_hash,
                    }

                if req.principal.allow_cross_org:
                    req = replace(req, principal=replace(req.principal, allow_cross_org=False))

            decision: QueryDecision = self.engine.execute(req)
            session.last_authority_status = decision.status
            session.last_authority_checks = list(decision.policy_checks)

            if decision.concept_id and decision.concept_id not in session.concepts_accessed:
                session.concepts_accessed.append(decision.concept_id)
            if decision.okf_sha256 and decision.okf_sha256 not in session.okf_sha256s:
                session.okf_sha256s.append(decision.okf_sha256)
            if decision.ossie_sha256 and decision.ossie_sha256 not in session.ossie_sha256s:
                session.ossie_sha256s.append(decision.ossie_sha256)

            now = _utc_now_iso()
            if decision.status == "VERIFIED":
                auth_plane = session.planes["authoritative_business_records"]
                rows_sha = sha256_hex(canonical_json_bytes(decision.rows))
                auth_plane.entries.append(
                    {
                        "turn_index": turn_index,
                        "concept_id": decision.concept_id,
                        "okf_sha256": decision.okf_sha256,
                        "ossie_sha256": decision.ossie_sha256,
                        "receipt_hash": decision.receipt_hash,
                        "checked_at_utc": now,
                        "rows_sha256": rows_sha,
                        "rows": copy.deepcopy(decision.rows),
                    }
                )
                auth_plane.updated_utc = now

            work_plane = session.planes["team_work_state"]
            self._prune_team_work_state_ttl(session)
            active_concepts = list(work_plane.data.get("active_concepts", []))
            if decision.status == "VERIFIED" and decision.concept_id not in active_concepts:
                active_concepts.append(decision.concept_id)
            open_questions = list(work_plane.data.get("open_questions", []))
            if question and decision.status != "VERIFIED":
                redacted_q = _redact_string(question)[:120]
                if redacted_q and redacted_q not in open_questions:
                    open_questions.append(redacted_q)
            work_plane.data["active_concepts"] = active_concepts
            work_plane.data["open_questions"] = open_questions
            work_plane.data["route_generation"] = int(work_plane.data.get("route_generation", 0)) + 1
            work_plane.data["last_status"] = decision.status
            work_plane.updated_utc = now

            surfaced_proposals: list[dict[str, Any]] = []
            suppressed_proposals: list[dict[str, Any]] = []
            for sig in proactive_signals or []:
                prop_res = self.propose_proactive(
                    session_id,
                    concept_id=str(sig.get("concept_id") or decision.concept_id),
                    origin=sig.get("origin", "ENABLED_SIGNAL"),
                    signal_key=sig.get("signal_key"),
                    what_changed=str(sig.get("what_changed", "")),
                    source_ref=str(sig.get("source_ref", decision.receipt_hash)),
                    facts=list(sig.get("facts", [])),
                    inferences=list(sig.get("inferences", [])),
                    next_safe_step=str(
                        sig.get(
                            "next_safe_step",
                            "Review attested metrics and confirm before taking external action.",
                        )
                    ),
                    target_scope=str(sig.get("target_scope", "")),
                )
                if prop_res.get("surfaced") and prop_res.get("proposal") is not None:
                    surfaced_proposals.append(prop_res["proposal"])
                else:
                    suppressed_proposals.append(prop_res)

            work_plane.data["pending_proposal_ids"] = [
                p.proposal_id for p in session.proposals.values() if p.status == "PROPOSED"
            ]

            authority_recheck = decision.status
            receipt_payload: dict[str, Any] = {
                "authority_recheck": authority_recheck,
                "concept_id": decision.concept_id,
                "role": effective_p.role,
                "org_id": effective_p.org_id,
                "ledger_receipt_hash": decision.receipt_hash,
                "ledger_receipt_index": decision.receipt_index,
                "row_count": len(decision.rows),
                "surfaced_proposal_count": len(surfaced_proposals),
            }
            if del_res is not None:
                receipt_payload["delegation_token_id"] = del_res.token_id

            receipt, _, _ = self._append_session_receipt(
                session,
                event="session_turn_executed",
                turn_index=turn_index,
                authority_status=decision.status,
                traceparent=turn_tp,
                traceparent_normalized=tp_norm,
                okf_sha256=decision.okf_sha256,
                ossie_sha256=decision.ossie_sha256,
                utterance=question,
                payload=receipt_payload,
                also_append_ledger=False,  # SemanticTrustEngine.execute() already appended to self.ledger
            )
            self._persist_session(session)

            turn_result: dict[str, Any] = {
                "session_id": session.session_id,
                "turn_index": turn_index,
                "traceparent": turn_tp,
                "traceparent_normalized": tp_norm,
                "authority_recheck": authority_recheck,
                "principal": asdict(effective_p),
                "decision": asdict(decision),
                "surfaced_proposals": surfaced_proposals,
                "suppressed_proposals": suppressed_proposals,
                "attention_budget": session.attention_budget.to_dict(),
                "plane_digests": session.plane_digests(),
                "receipt_hash": receipt["entry_hash"],
                "ledger_receipt_hash": decision.receipt_hash,
            }
            if del_res is not None:
                turn_result["delegation_verification"] = del_res.to_dict()
            return turn_result

    def propose_proactive(
        self,
        session_id: str,
        *,
        concept_id: str,
        origin: Literal["HUMAN_REQUEST", "ENABLED_SIGNAL", "DISCUSSION_IDEA"] = "ENABLED_SIGNAL",
        signal_key: str | None = None,
        what_changed: str,
        source_ref: str,
        facts: list[str] | tuple[str, ...] = (),
        inferences: list[str] | tuple[str, ...] = (),
        next_safe_step: str = "Review attested metrics and confirm before taking external action.",
        target_scope: str = "",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            budget = session.attention_budget

            is_revoked, rev_reason, _ = self._check_revocation(session, session.principal)
            if is_revoked:
                return {
                    "surfaced": False,
                    "deduplicated": False,
                    "suppressed_reason": "DENIED_REVOKED",
                    "reason": f"DENIED_REVOKED ({rev_reason})",
                    "proposal": None,
                    "attention_budget": budget.to_dict(),
                }

            clean_what_changed = _redact_string(str(what_changed))
            clean_source_ref = _redact_string(str(source_ref))
            clean_facts = [_redact_string(str(f)) for f in facts]
            clean_inferences = [_redact_string(str(inf)) for inf in inferences]
            clean_next_step = _redact_string(str(next_safe_step))

            dedupe_key = compute_proposal_dedupe_key(
                concept_id=concept_id,
                origin=origin,
                signal_key=signal_key,
                what_changed=clean_what_changed,
                target_scope=target_scope,
            )

            stop_candidates = {k for k in (signal_key, concept_id) if k}
            if budget.proactive_paused or any(k in budget.stopped_signals for k in stop_candidates):
                return {
                    "surfaced": False,
                    "deduplicated": False,
                    "suppressed_reason": "STOPPED_BY_USER",
                    "reason": "STOPPED_BY_USER",
                    "proposal": None,
                    "attention_budget": budget.to_dict(),
                }

            matching_proposal: SessionProposal | None = None
            for existing in session.proposals.values():
                if existing.dedupe_key == dedupe_key:
                    matching_proposal = existing

            if dedupe_key in session._suppressed_dedupe_keys:
                budget.deduplicated_suppressions += 1
                self._persist_session(session)
                return {
                    "surfaced": False,
                    "deduplicated": True,
                    "suppressed_reason": "DEDUPLICATED",
                    "reason": "DEDUPLICATED",
                    "existing_proposal_id": matching_proposal.proposal_id if matching_proposal else None,
                    "proposal": None,
                    "attention_budget": budget.to_dict(),
                }

            if matching_proposal is not None:
                if matching_proposal.status == "DEFERRED":
                    defer_until = matching_proposal.deferred_until_turn or 0
                    if session.turn_count < defer_until:
                        budget.deduplicated_suppressions += 1
                        self._persist_session(session)
                        return {
                            "surfaced": False,
                            "deduplicated": True,
                            "suppressed_reason": "DEFERRED_COOLDOWN",
                            "reason": "DEFERRED_COOLDOWN",
                            "existing_proposal_id": matching_proposal.proposal_id,
                            "proposal": None,
                            "attention_budget": budget.to_dict(),
                        }
                    # Elapsed DEFERRED proposal is eligible to resurface if budget allows
                    if (
                        budget.used_in_session >= budget.max_proposals_per_session
                        or budget.used_in_current_turn >= budget.max_proposals_per_turn
                    ):
                        budget.budget_suppressions += 1
                        self._persist_session(session)
                        return {
                            "surfaced": False,
                            "deduplicated": False,
                            "suppressed_reason": "ATTENTION_BUDGET_EXHAUSTED",
                            "reason": "ATTENTION_BUDGET_EXHAUSTED",
                            "existing_proposal_id": matching_proposal.proposal_id,
                            "proposal": None,
                            "attention_budget": budget.to_dict(),
                        }

                    now = _utc_now_iso()
                    matching_proposal.status = "PROPOSED"
                    matching_proposal.surfaced_turn = session.turn_count
                    matching_proposal.deferred_until_turn = None
                    matching_proposal.updated_utc = now
                    matching_proposal.control_history.append(
                        {
                            "action": "resurfaced",
                            "turn": session.turn_count,
                            "timestamp_utc": now,
                            "authority_effect": "NONE",
                        }
                    )
                    budget.used_in_session += 1
                    budget.used_in_current_turn += 1
                    session.planes["team_work_state"].data["pending_proposal_ids"] = [
                        p.proposal_id for p in session.proposals.values() if p.status == "PROPOSED"
                    ]
                    session.planes["team_work_state"].updated_utc = now
                    self._persist_proposal(matching_proposal)
                    self._append_session_receipt(
                        session,
                        event="proactive_proposal_resurfaced",
                        turn_index=session.turn_count,
                        authority_status=session.last_authority_status,
                        payload={
                            "proposal_id": matching_proposal.proposal_id,
                            "concept_id": concept_id,
                            "dedupe_key": dedupe_key,
                            "authority_effect": "NONE",
                            "external_writes": 0,
                        },
                        also_append_ledger=True,
                    )
                    self._persist_session(session)
                    return {
                        "surfaced": True,
                        "deduplicated": False,
                        "resurfaced": True,
                        "suppressed_reason": None,
                        "proposal": matching_proposal.to_dict(),
                        "attention_budget": budget.to_dict(),
                    }

                # Active (PROPOSED) or non-resurfacing status (DISMISSED/STOPPED/EXPIRED/CORRECTED)
                budget.deduplicated_suppressions += 1
                self._persist_session(session)
                return {
                    "surfaced": False,
                    "deduplicated": True,
                    "suppressed_reason": "DEDUPLICATED",
                    "reason": "DEDUPLICATED",
                    "existing_proposal_id": matching_proposal.proposal_id,
                    "proposal": None,
                    "attention_budget": budget.to_dict(),
                }

            if (
                budget.used_in_session >= budget.max_proposals_per_session
                or budget.used_in_current_turn >= budget.max_proposals_per_turn
            ):
                budget.budget_suppressions += 1
                self._persist_session(session)
                return {
                    "surfaced": False,
                    "deduplicated": False,
                    "suppressed_reason": "ATTENTION_BUDGET_EXHAUSTED",
                    "reason": "ATTENTION_BUDGET_EXHAUSTED",
                    "proposal": None,
                    "attention_budget": budget.to_dict(),
                }

            session.proposal_seq += 1
            pid = f"SPROP-{session.proposal_seq:04d}"
            now = _utc_now_iso()
            proposal = SessionProposal(
                proposal_id=pid,
                session_id=session.session_id,
                dedupe_key=dedupe_key,
                origin=origin,
                signal_key=signal_key,
                concept_id=concept_id,
                what_changed=clean_what_changed,
                source_ref=clean_source_ref,
                facts=clean_facts,
                inferences=clean_inferences,
                next_safe_step=clean_next_step,
                status="PROPOSED",
                authority_effect="NONE",
                external_writes=0,
                surfaced_turn=session.turn_count,
                deferred_until_turn=None,
                defer_count=0,
                correction_note=None,
                control_history=[],
                created_utc=now,
                updated_utc=now,
            )
            session.proposals[pid] = proposal
            budget.used_in_session += 1
            budget.used_in_current_turn += 1

            session.planes["team_work_state"].data["pending_proposal_ids"] = [
                p.proposal_id for p in session.proposals.values() if p.status == "PROPOSED"
            ]
            session.planes["team_work_state"].updated_utc = now

            self._persist_proposal(proposal)
            self._append_session_receipt(
                session,
                event="proactive_proposal_surfaced",
                turn_index=session.turn_count,
                authority_status=session.last_authority_status,
                payload={
                    "proposal_id": pid,
                    "concept_id": concept_id,
                    "origin": origin,
                    "signal_key": signal_key,
                    "dedupe_key": dedupe_key,
                    "authority_effect": "NONE",
                    "external_writes": 0,
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return {
                "surfaced": True,
                "deduplicated": False,
                "suppressed_reason": None,
                "proposal": proposal.to_dict(),
                "attention_budget": budget.to_dict(),
            }

    def control_proposal(
        self,
        session_id: str,
        proposal_id: str,
        action: ProposalControlAction,
        *,
        actor_id: str | None = None,
        note: str = "",
        defer_turns: int = 1,
        scope: Literal["signal", "session"] = "signal",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if action not in {"correct", "dismiss", "defer", "stop"}:
            raise ValueError(f"Unsupported proposal control action: {action!r}")
        if scope not in {"signal", "session"}:
            raise ValueError(f"Unsupported stop scope: {scope!r}")

        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            if proposal_id not in session.proposals:
                raise KeyError(f"Unknown proposal_id: {proposal_id}")
            proposal = session.proposals[proposal_id]
            effective_actor = actor_id or session.principal.user_id
            now = _utc_now_iso()

            terminal_statuses = {"DISMISSED", "STOPPED", "EXPIRED", "CORRECTED"}
            if proposal.status in terminal_statuses:
                if action == "stop" and scope == "session":
                    session.attention_budget.proactive_paused = True
                    sig_key = proposal.signal_key or proposal.concept_id
                    if sig_key and sig_key not in session.attention_budget.stopped_signals:
                        session.attention_budget.stopped_signals.append(sig_key)
                    session._suppressed_dedupe_keys.add(proposal.dedupe_key)
                    proposal.control_history.append(
                        {
                            "action": "stop",
                            "scope": "session",
                            "actor_id": effective_actor,
                            "note": _redact_string(note.strip()),
                            "turn": session.turn_count,
                            "timestamp_utc": now,
                            "authority_effect": "NONE",
                        }
                    )
                    proposal.updated_utc = now
                    self._persist_proposal(proposal)
                    receipt, _, ledger_hash = self._append_session_receipt(
                        session,
                        event="proposal_stop_session",
                        turn_index=session.turn_count,
                        authority_status=session.last_authority_status,
                        payload={
                            "proposal_id": proposal_id,
                            "status": proposal.status,
                            "scope": "session",
                            "actor_id": effective_actor,
                            "authority_effect": "NONE",
                            "external_writes": 0,
                        },
                        also_append_ledger=True,
                    )
                    self._persist_session(session)
                    return {
                        "proposal": proposal.to_dict(),
                        "attention_budget": session.attention_budget.to_dict(),
                        "receipt_hash": receipt["entry_hash"],
                        "ledger_receipt_hash": ledger_hash,
                    }
                raise ValueError(
                    f"Proposal '{proposal_id}' is in terminal status '{proposal.status}' "
                    f"and cannot transition via '{action}'."
                )

            history_entry: dict[str, Any] = {
                "action": action,
                "actor_id": effective_actor,
                "scope": scope,
                "turn": session.turn_count,
                "timestamp_utc": now,
                "authority_effect": "NONE",
            }

            if action == "correct":
                clean_note = _redact_string(note.strip())
                if not clean_note:
                    raise ValueError("Proposal 'correct' action requires a non-empty note.")
                proposal.status = "CORRECTED"
                proposal.correction_note = clean_note
                history_entry["note"] = clean_note
                history_entry["dpo_preference"] = {
                    "prompt": f"{proposal.concept_id}: {proposal.what_changed}",
                    "chosen": clean_note,
                    "rejected": proposal.next_safe_step,
                }
            elif action == "dismiss":
                proposal.status = "DISMISSED"
                session._suppressed_dedupe_keys.add(proposal.dedupe_key)
                if note.strip():
                    history_entry["note"] = _redact_string(note.strip())
            elif action == "defer":
                if int(defer_turns) < 1:
                    raise ValueError("defer_turns must be >= 1.")
                proposal.status = "DEFERRED"
                proposal.defer_count += 1
                proposal.deferred_until_turn = session.turn_count + int(defer_turns)
                history_entry["defer_turns"] = int(defer_turns)
                history_entry["deferred_until_turn"] = proposal.deferred_until_turn
            elif action == "stop":
                proposal.status = "STOPPED"
                session._suppressed_dedupe_keys.add(proposal.dedupe_key)
                sig_key = proposal.signal_key or proposal.concept_id
                if sig_key and sig_key not in session.attention_budget.stopped_signals:
                    session.attention_budget.stopped_signals.append(sig_key)
                if scope == "session":
                    session.attention_budget.proactive_paused = True

            proposal.control_history.append(history_entry)
            proposal.updated_utc = now

            session.planes["team_work_state"].data["pending_proposal_ids"] = [
                p.proposal_id for p in session.proposals.values() if p.status == "PROPOSED"
            ]
            session.planes["team_work_state"].updated_utc = now

            self._persist_proposal(proposal)
            receipt, _, ledger_hash = self._append_session_receipt(
                session,
                event=f"proposal_{action}",
                turn_index=session.turn_count,
                authority_status=session.last_authority_status,
                payload={
                    "proposal_id": proposal_id,
                    "concept_id": proposal.concept_id,
                    "action": action,
                    "status": proposal.status,
                    "scope": scope,
                    "actor_id": effective_actor,
                    "authority_effect": "NONE",
                    "external_writes": 0,
                },
                also_append_ledger=True,
            )
            self._persist_session(session)
            return {
                "proposal": proposal.to_dict(),
                "attention_budget": session.attention_budget.to_dict(),
                "receipt_hash": receipt["entry_hash"],
                "ledger_receipt_hash": ledger_hash,
            }

    def export_session_receipts(self, session_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            session = self._require_session(session_id, tenant_id=tenant_id)
            receipts = copy.deepcopy(session.planes["tamper_evident_receipts"].entries)
            merkle_root = _compute_merkle_root([str(r["entry_hash"]) for r in receipts])

            proposal_counts: dict[str, int] = {
                "PROPOSED": 0,
                "CORRECTED": 0,
                "DISMISSED": 0,
                "DEFERRED": 0,
                "STOPPED": 0,
                "EXPIRED": 0,
                "total": len(session.proposals),
            }
            for p in session.proposals.values():
                proposal_counts[p.status] = proposal_counts.get(p.status, 0) + 1

            transcript_summary = {
                "session_id": session.session_id,
                "traceparent": session.traceparent,
                "turn_count": session.turn_count,
                "principal_user": session.principal.user_id,
                "final_role": session.principal.role,
                "org_id": session.principal.org_id,
                "revoked": session.revoked,
                "concepts_accessed": list(session.concepts_accessed),
                "okf_sha256s": list(session.okf_sha256s),
                "ossie_sha256s": list(session.ossie_sha256s),
                "attention_budget": session.attention_budget.to_dict(),
                "proposal_counts": proposal_counts,
                "plane_digests": session.plane_digests(),
                "zero_raw_pii": True,
                "zero_raw_audio": True,
            }

            signed_bytes = canonical_json_bytes(
                {
                    "schema": "semantic-trust-plane.session-receipt-summary.v1",
                    "session_id": session.session_id,
                    "traceparent": session.traceparent,
                    "merkle_root": merkle_root,
                    "transcript_summary": transcript_summary,
                }
            )
            sig = self.signer.sign(signed_bytes)
            ed25519_block = {
                "key_id": self.signer.key_id,
                "public_key_b64": base64.b64encode(self.signer.public_key).decode("ascii"),
                "signature_b64": base64.b64encode(sig).decode("ascii"),
                "signed_payload_sha256": sha256_hex(signed_bytes),
            }

            bundle: dict[str, Any] = {
                "schema": "semantic-trust-plane.session-receipt-bundle.v1",
                "session_id": session.session_id,
                "traceparent": session.traceparent,
                "merkle_root": merkle_root,
                "receipt_count": len(receipts),
                "receipts": receipts,
                "transcript_summary": transcript_summary,
                "ed25519": ed25519_block,
            }
            verified, verification_msg = verify_session_receipt_bundle(bundle)
            bundle["verified"] = verified
            bundle["verification_message"] = verification_msg
            return bundle
