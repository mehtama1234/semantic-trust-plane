from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .crypto_provenance import (
    Ed25519KeyPair,
    _b64_decode,
    _b64_encode,
    _b64u_encode,
    canonical_json_bytes,
    sha256_hex,
)
from .delegation import DelegationManager
from .ledger import ReceiptLedger
from .proof_exchange import ClaimRevocationList
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id

# ---------------------------------------------------------------------------
# Schema & Protocol Constants
# ---------------------------------------------------------------------------

FEDERATION_PEER_SCHEMA = "semantic-trust-plane.federation-peer.v1"
FEDERATION_HANDSHAKE_SCHEMA = "semantic-trust-plane.federation-handshake.v1"
FEDERATION_CHECKPOINT_SCHEMA = "semantic-trust-plane.witness-checkpoint.v1"
FEDERATION_WITNESS_SIG_SCHEMA = "semantic-trust-plane.witness-cosign.v1"
FEDERATION_EQUIVOCATION_SCHEMA = "semantic-trust-plane.equivocation-alert.v1"
FEDERATION_CRL_GOSSIP_SCHEMA = "semantic-trust-plane.crl-gossip.v1"
FEDERATION_JWKS_SCHEMA = "semantic-trust-plane.trustplane-keys.v1"

DEFAULT_GOSSIP_MAX_AGE_SECONDS = 300
DEFAULT_GOSSIP_MAX_CLOCK_SKEW_SECONDS = 60

EMPTY_LEDGER_MERKLE_ROOT = hashlib.sha256(b"EMPTY_LEDGER").hexdigest()
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

PeerStatus = Literal["PENDING", "ENROLLED", "REVOKED", "QUARANTINED"]
EquivocationViolationType = Literal[
    "SPLIT_VIEW_SAME_HEIGHT",
    "HISTORY_REWRITE_LOWER_HEIGHT",
    "TIP_HASH_FORK",
    "SEQUENCE_REGRESSION",
    "SQLITE_LEDGER_TAMPER",
]
WitnessVerificationStatus = Literal[
    "VERIFIED",
    "EQUIVOCATION_DETECTED",
    "QUORUM_NOT_MET",
    "INVALID_SIGNATURE",
    "UNTRUSTED_NODE",
    "TAMPERED",
]

_VALID_PEER_STATUSES: frozenset[str] = frozenset({"PENDING", "ENROLLED", "REVOKED", "QUARANTINED"})
_VALID_GOSSIP_KINDS: frozenset[str] = frozenset({"claim", "key", "delegation_token", "probe", "policy"})
_CONTROL_GOSSIP_KINDS: frozenset[str] = frozenset({"probe", "policy"})


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso_utc(raw: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string.")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_int_not_bool(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _compute_merkle_root_from_hashes(entry_hashes: Sequence[str]) -> str:
    if not entry_hashes:
        return EMPTY_LEDGER_MERKLE_ROOT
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


def _make_ed25519_jwk(public_key_b64: str, key_id: str) -> dict[str, Any]:
    pub_bytes = _b64_decode(public_key_b64)
    if len(pub_bytes) != 32:
        raise ValueError("Ed25519 public_key_b64 must decode to exactly 32 bytes.")
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64u_encode(pub_bytes),
        "kid": key_id,
    }


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class FederationValidationError(ValueError):
    """Raised on malformed federation requests or identity/key mismatches (HTTP 400)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class FederationAuthError(PermissionError):
    """Raised on untrusted peer or invalid Ed25519 signature (HTTP 403)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class FederationConflictError(RuntimeError):
    """Raised on anti-replay, stale timestamp, sequence replay, or revoked/quarantined peer conflict (HTTP 409)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class EquivocationError(RuntimeError):
    """Raised when ledger or checkpoint equivocation / split-view is detected (HTTP 409)."""

    def __init__(self, alert: EquivocationAlert) -> None:
        self.alert = alert
        super().__init__(f"{alert.violation_type}: {alert.reason}")


# ---------------------------------------------------------------------------
# Core Data Models
# ---------------------------------------------------------------------------


@dataclass
class PeerNodeRecord:
    node_id: str
    endpoint_url: str
    key_id: str
    public_key_b64: str
    public_jwk: dict[str, Any]
    status: PeerStatus
    enrolled_at_utc: str
    org_id: str = "org-us"
    last_handshake_utc: str | None = None
    last_witnessed_height: int = 0
    last_witnessed_root: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": FEDERATION_PEER_SCHEMA,
            "node_id": self.node_id,
            "endpoint_url": self.endpoint_url,
            "org_id": self.org_id,
            "key_id": self.key_id,
            "public_key_b64": self.public_key_b64,
            "public_jwk": copy.deepcopy(self.public_jwk),
            "status": self.status,
            "enrolled_at_utc": self.enrolled_at_utc,
            "last_handshake_utc": self.last_handshake_utc,
            "last_witnessed_height": self.last_witnessed_height,
            "last_witnessed_root": self.last_witnessed_root,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PeerNodeRecord:
        if not isinstance(data, dict):
            raise ValueError("PeerNodeRecord must be a dict.")
        status = str(data["status"])
        if status not in _VALID_PEER_STATUSES:
            raise ValueError(f"Unsupported peer status: {status!r}")
        pub_b64 = str(data["public_key_b64"])
        key_id = str(data["key_id"])
        raw_jwk = data.get("public_jwk")
        jwk = copy.deepcopy(raw_jwk) if isinstance(raw_jwk, dict) else _make_ed25519_jwk(pub_b64, key_id)
        return cls(
            node_id=str(data["node_id"]),
            endpoint_url=str(data["endpoint_url"]),
            org_id=str(data.get("org_id", "org-us")),
            key_id=key_id,
            public_key_b64=pub_b64,
            public_jwk=jwk,
            status=status,  # type: ignore[arg-type]
            enrolled_at_utc=str(data["enrolled_at_utc"]),
            last_handshake_utc=(
                str(data["last_handshake_utc"]) if data.get("last_handshake_utc") is not None else None
            ),
            last_witnessed_height=int(data.get("last_witnessed_height", 0)),
            last_witnessed_root=(
                str(data["last_witnessed_root"]) if data.get("last_witnessed_root") is not None else None
            ),
            metadata=copy.deepcopy(data.get("metadata") or {}),
        )


@dataclass
class SignedPeerHandshake:
    node_id: str
    org_id: str
    endpoint_url: str
    key_id: str
    public_key_b64: str
    nonce: str
    timestamp_utc: str
    ledger_height: int
    merkle_root: str
    signature_b64: str
    schema: str = FEDERATION_HANDSHAKE_SCHEMA

    def signing_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "node_id": self.node_id,
            "org_id": self.org_id,
            "endpoint_url": self.endpoint_url,
            "key_id": self.key_id,
            "public_key_b64": self.public_key_b64,
            "nonce": self.nonce,
            "timestamp_utc": self.timestamp_utc,
            "ledger_height": self.ledger_height,
            "merkle_root": self.merkle_root,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_body(),
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedPeerHandshake:
        if not isinstance(data, dict):
            raise ValueError("SignedPeerHandshake must be a dict.")
        lh = data.get("ledger_height")
        if not _is_int_not_bool(lh):
            raise ValueError("SignedPeerHandshake ledger_height must be an integer.")
        return cls(
            schema=str(data.get("schema", FEDERATION_HANDSHAKE_SCHEMA)),
            node_id=str(data["node_id"]),
            org_id=str(data["org_id"]),
            endpoint_url=str(data["endpoint_url"]),
            key_id=str(data["key_id"]),
            public_key_b64=str(data["public_key_b64"]),
            nonce=str(data["nonce"]),
            timestamp_utc=str(data["timestamp_utc"]),
            ledger_height=int(lh),
            merkle_root=str(data["merkle_root"]),
            signature_b64=str(data["signature_b64"]),
        )


@dataclass
class WitnessCosignature:
    checkpoint_id: str
    origin_node_id: str
    sequence: int
    ledger_height: int
    merkle_root: str
    tip_entry_hash: str
    witness_node_id: str
    witness_key_id: str
    witness_public_key_b64: str
    witnessed_at_utc: str
    signature_b64: str
    schema: str = FEDERATION_WITNESS_SIG_SCHEMA

    def cosign_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "checkpoint_id": self.checkpoint_id,
            "origin_node_id": self.origin_node_id,
            "sequence": self.sequence,
            "ledger_height": self.ledger_height,
            "merkle_root": self.merkle_root,
            "tip_entry_hash": self.tip_entry_hash,
            "witness_node_id": self.witness_node_id,
            "witness_key_id": self.witness_key_id,
            "witness_public_key_b64": self.witness_public_key_b64,
            "witnessed_at_utc": self.witnessed_at_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.cosign_body(),
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WitnessCosignature:
        if not isinstance(data, dict):
            raise ValueError("WitnessCosignature must be a dict.")
        seq = data.get("sequence")
        lh = data.get("ledger_height")
        if not (_is_int_not_bool(seq) and _is_int_not_bool(lh)):
            raise ValueError("WitnessCosignature sequence and ledger_height must be integers.")
        return cls(
            schema=str(data.get("schema", FEDERATION_WITNESS_SIG_SCHEMA)),
            checkpoint_id=str(data["checkpoint_id"]),
            origin_node_id=str(data["origin_node_id"]),
            sequence=int(seq),
            ledger_height=int(lh),
            merkle_root=str(data["merkle_root"]),
            tip_entry_hash=str(data["tip_entry_hash"]),
            witness_node_id=str(data["witness_node_id"]),
            witness_key_id=str(data["witness_key_id"]),
            witness_public_key_b64=str(data["witness_public_key_b64"]),
            witnessed_at_utc=str(data["witnessed_at_utc"]),
            signature_b64=str(data["signature_b64"]),
        )


@dataclass
class MerkleWitnessCheckpoint:
    checkpoint_id: str
    node_id: str
    org_id: str
    sequence: int
    ledger_height: int
    tip_index: int
    tip_entry_hash: str
    merkle_root: str
    issued_at_utc: str
    origin_key_id: str
    origin_public_key_b64: str
    origin_signature_b64: str
    witnesses: list[WitnessCosignature] = field(default_factory=list)
    quorum_required: int = 1
    quorum_met: bool = False
    schema: str = FEDERATION_CHECKPOINT_SCHEMA

    def checkpoint_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "checkpoint_id": self.checkpoint_id,
            "node_id": self.node_id,
            "org_id": self.org_id,
            "sequence": self.sequence,
            "ledger_height": self.ledger_height,
            "tip_index": self.tip_index,
            "tip_entry_hash": self.tip_entry_hash,
            "merkle_root": self.merkle_root,
            "issued_at_utc": self.issued_at_utc,
            "origin_key_id": self.origin_key_id,
            "origin_public_key_b64": self.origin_public_key_b64,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.checkpoint_body(),
            "origin_signature_b64": self.origin_signature_b64,
            "witnesses": [w.to_dict() for w in self.witnesses],
            "quorum_required": self.quorum_required,
            "quorum_met": self.quorum_met,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleWitnessCheckpoint:
        if not isinstance(data, dict):
            raise ValueError("MerkleWitnessCheckpoint must be a dict.")
        seq = data.get("sequence")
        lh = data.get("ledger_height")
        tip_idx = data.get("tip_index")
        q_req = data.get("quorum_required", 1)
        if not (
            _is_int_not_bool(seq)
            and _is_int_not_bool(lh)
            and _is_int_not_bool(tip_idx)
            and _is_int_not_bool(q_req)
        ):
            raise ValueError("Checkpoint sequence, ledger_height, tip_index, and quorum_required must be integers.")
        raw_witnesses = data.get("witnesses", [])
        if not isinstance(raw_witnesses, list):
            raise ValueError("Checkpoint witnesses must be a list.")
        witnesses = [
            w if isinstance(w, WitnessCosignature) else WitnessCosignature.from_dict(w)
            for w in raw_witnesses
        ]
        return cls(
            schema=str(data.get("schema", FEDERATION_CHECKPOINT_SCHEMA)),
            checkpoint_id=str(data["checkpoint_id"]),
            node_id=str(data["node_id"]),
            org_id=str(data["org_id"]),
            sequence=int(seq),
            ledger_height=int(lh),
            tip_index=int(tip_idx),
            tip_entry_hash=str(data["tip_entry_hash"]),
            merkle_root=str(data["merkle_root"]),
            issued_at_utc=str(data["issued_at_utc"]),
            origin_key_id=str(data["origin_key_id"]),
            origin_public_key_b64=str(data["origin_public_key_b64"]),
            origin_signature_b64=str(data["origin_signature_b64"]),
            witnesses=witnesses,
            quorum_required=int(q_req),
            quorum_met=bool(data.get("quorum_met", False)),
        )


@dataclass
class EquivocationAlert:
    alert_id: str
    node_id: str
    violation_type: EquivocationViolationType
    detected_at_utc: str
    previous_sequence: int
    previous_height: int
    previous_merkle_root: str
    previous_tip_hash: str
    conflicting_sequence: int
    conflicting_height: int
    conflicting_merkle_root: str
    conflicting_tip_hash: str
    evidence_checkpoints: list[dict[str, Any]]
    reason: str
    schema: str = FEDERATION_EQUIVOCATION_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "alert_id": self.alert_id,
            "node_id": self.node_id,
            "violation_type": self.violation_type,
            "detected_at_utc": self.detected_at_utc,
            "previous_sequence": self.previous_sequence,
            "previous_height": self.previous_height,
            "previous_merkle_root": self.previous_merkle_root,
            "previous_tip_hash": self.previous_tip_hash,
            "conflicting_sequence": self.conflicting_sequence,
            "conflicting_height": self.conflicting_height,
            "conflicting_merkle_root": self.conflicting_merkle_root,
            "conflicting_tip_hash": self.conflicting_tip_hash,
            "evidence_checkpoints": copy.deepcopy(self.evidence_checkpoints),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EquivocationAlert:
        if not isinstance(data, dict):
            raise ValueError("EquivocationAlert must be a dict.")
        return cls(
            schema=str(data.get("schema", FEDERATION_EQUIVOCATION_SCHEMA)),
            alert_id=str(data["alert_id"]),
            node_id=str(data["node_id"]),
            violation_type=str(data["violation_type"]),  # type: ignore[arg-type]
            detected_at_utc=str(data["detected_at_utc"]),
            previous_sequence=int(data["previous_sequence"]),
            previous_height=int(data["previous_height"]),
            previous_merkle_root=str(data["previous_merkle_root"]),
            previous_tip_hash=str(data["previous_tip_hash"]),
            conflicting_sequence=int(data["conflicting_sequence"]),
            conflicting_height=int(data["conflicting_height"]),
            conflicting_merkle_root=str(data["conflicting_merkle_root"]),
            conflicting_tip_hash=str(data["conflicting_tip_hash"]),
            evidence_checkpoints=copy.deepcopy(list(data.get("evidence_checkpoints", []))),
            reason=str(data["reason"]),
        )


@dataclass
class CRLGossipEnvelope:
    gossip_id: str
    sender_node_id: str
    sender_key_id: str
    sender_public_key_b64: str
    lamport_seq: int
    issued_at_utc: str
    nonce: str
    revocations: list[dict[str, Any]]
    signature_b64: str
    schema: str = FEDERATION_CRL_GOSSIP_SCHEMA

    def signing_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "gossip_id": self.gossip_id,
            "sender_node_id": self.sender_node_id,
            "sender_key_id": self.sender_key_id,
            "sender_public_key_b64": self.sender_public_key_b64,
            "lamport_seq": self.lamport_seq,
            "issued_at_utc": self.issued_at_utc,
            "nonce": self.nonce,
            "revocations": copy.deepcopy(self.revocations),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_body(),
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CRLGossipEnvelope:
        if not isinstance(data, dict):
            raise ValueError("CRLGossipEnvelope must be a dict.")
        lseq = data.get("lamport_seq")
        if not _is_int_not_bool(lseq):
            raise ValueError("CRLGossipEnvelope lamport_seq must be an integer.")
        raw_revs = data.get("revocations")
        if not isinstance(raw_revs, list):
            raise ValueError("CRLGossipEnvelope revocations must be a list.")
        return cls(
            schema=str(data.get("schema", FEDERATION_CRL_GOSSIP_SCHEMA)),
            gossip_id=str(data["gossip_id"]),
            sender_node_id=str(data["sender_node_id"]),
            sender_key_id=str(data["sender_key_id"]),
            sender_public_key_b64=str(data["sender_public_key_b64"]),
            lamport_seq=int(lseq),
            issued_at_utc=str(data["issued_at_utc"]),
            nonce=str(data["nonce"]),
            revocations=[dict(item) for item in raw_revs],
            signature_b64=str(data["signature_b64"]),
        )


@dataclass
class WitnessVerificationResult:
    valid: bool
    status: WitnessVerificationStatus
    reason: str
    checkpoint_id: str
    node_id: str
    ledger_height: int
    merkle_root: str
    valid_witness_count: int
    quorum_required: int
    equivocation_detected: bool
    checks: list[str]
    alert: EquivocationAlert | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "valid": self.valid,
            "status": self.status,
            "reason": self.reason,
            "checkpoint_id": self.checkpoint_id,
            "node_id": self.node_id,
            "ledger_height": self.ledger_height,
            "merkle_root": self.merkle_root,
            "valid_witness_count": self.valid_witness_count,
            "quorum_required": self.quorum_required,
            "equivocation_detected": self.equivocation_detected,
            "checks": list(self.checks),
        }
        if self.alert is not None:
            out["alert"] = self.alert.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WitnessVerificationResult:
        raw_alert = data.get("alert")
        return cls(
            valid=bool(data["valid"]),
            status=str(data["status"]),  # type: ignore[arg-type]
            reason=str(data["reason"]),
            checkpoint_id=str(data["checkpoint_id"]),
            node_id=str(data["node_id"]),
            ledger_height=int(data["ledger_height"]),
            merkle_root=str(data["merkle_root"]),
            valid_witness_count=int(data["valid_witness_count"]),
            quorum_required=int(data["quorum_required"]),
            equivocation_detected=bool(data["equivocation_detected"]),
            checks=[str(c) for c in data.get("checks", [])],
            alert=EquivocationAlert.from_dict(raw_alert) if isinstance(raw_alert, dict) else None,
        )


# ---------------------------------------------------------------------------
# Equivocation Detection Helper (Shared by Offline & Manager)
# ---------------------------------------------------------------------------


def _detect_checkpoint_equivocation(
    chk: MerkleWitnessCheckpoint,
    priors: Sequence[MerkleWitnessCheckpoint],
) -> EquivocationAlert | None:
    for prev in priors:
        if prev.node_id != chk.node_id:
            continue

        if chk.checkpoint_id == prev.checkpoint_id:
            if chk.checkpoint_body() != prev.checkpoint_body():
                return EquivocationAlert(
                    alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                    node_id=chk.node_id,
                    violation_type="SPLIT_VIEW_SAME_HEIGHT",
                    detected_at_utc=_utc_now_iso(),
                    previous_sequence=prev.sequence,
                    previous_height=prev.ledger_height,
                    previous_merkle_root=prev.merkle_root,
                    previous_tip_hash=prev.tip_entry_hash,
                    conflicting_sequence=chk.sequence,
                    conflicting_height=chk.ledger_height,
                    conflicting_merkle_root=chk.merkle_root,
                    conflicting_tip_hash=chk.tip_entry_hash,
                    evidence_checkpoints=[prev.to_dict(), chk.to_dict()],
                    reason=(
                        f"Conflicting checkpoint content for same checkpoint_id '{chk.checkpoint_id}' "
                        f"on node '{chk.node_id}'."
                    ),
                )
            continue

        # Same height, different root or tip
        if chk.ledger_height == prev.ledger_height and (
            chk.merkle_root != prev.merkle_root or chk.tip_entry_hash != prev.tip_entry_hash
        ):
            return EquivocationAlert(
                alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                node_id=chk.node_id,
                violation_type="SPLIT_VIEW_SAME_HEIGHT",
                detected_at_utc=_utc_now_iso(),
                previous_sequence=prev.sequence,
                previous_height=prev.ledger_height,
                previous_merkle_root=prev.merkle_root,
                previous_tip_hash=prev.tip_entry_hash,
                conflicting_sequence=chk.sequence,
                conflicting_height=chk.ledger_height,
                conflicting_merkle_root=chk.merkle_root,
                conflicting_tip_hash=chk.tip_entry_hash,
                evidence_checkpoints=[prev.to_dict(), chk.to_dict()],
                reason=(
                    f"Split-view at ledger_height={chk.ledger_height} for node '{chk.node_id}': "
                    f"previous root={prev.merkle_root[:12]} tip={prev.tip_entry_hash[:12]} vs "
                    f"conflicting root={chk.merkle_root[:12]} tip={chk.tip_entry_hash[:12]}."
                ),
            )

        # Lower height (append-only rewrite)
        if chk.ledger_height < prev.ledger_height:
            return EquivocationAlert(
                alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                node_id=chk.node_id,
                violation_type="HISTORY_REWRITE_LOWER_HEIGHT",
                detected_at_utc=_utc_now_iso(),
                previous_sequence=prev.sequence,
                previous_height=prev.ledger_height,
                previous_merkle_root=prev.merkle_root,
                previous_tip_hash=prev.tip_entry_hash,
                conflicting_sequence=chk.sequence,
                conflicting_height=chk.ledger_height,
                conflicting_merkle_root=chk.merkle_root,
                conflicting_tip_hash=chk.tip_entry_hash,
                evidence_checkpoints=[prev.to_dict(), chk.to_dict()],
                reason=(
                    f"History rewrite detected for node '{chk.node_id}': ledger_height regressed "
                    f"from {prev.ledger_height} to {chk.ledger_height}."
                ),
            )

        # Same sequence, different checkpoint content
        if chk.sequence == prev.sequence and (
            chk.merkle_root != prev.merkle_root
            or chk.ledger_height != prev.ledger_height
            or chk.tip_entry_hash != prev.tip_entry_hash
        ):
            return EquivocationAlert(
                alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                node_id=chk.node_id,
                violation_type="SPLIT_VIEW_SAME_HEIGHT",
                detected_at_utc=_utc_now_iso(),
                previous_sequence=prev.sequence,
                previous_height=prev.ledger_height,
                previous_merkle_root=prev.merkle_root,
                previous_tip_hash=prev.tip_entry_hash,
                conflicting_sequence=chk.sequence,
                conflicting_height=chk.ledger_height,
                conflicting_merkle_root=chk.merkle_root,
                conflicting_tip_hash=chk.tip_entry_hash,
                evidence_checkpoints=[prev.to_dict(), chk.to_dict()],
                reason=(
                    f"Split-view at sequence={chk.sequence} for node '{chk.node_id}': "
                    f"conflicting checkpoint content for same sequence."
                ),
            )

        # Sequence regression
        if chk.sequence < prev.sequence:
            return EquivocationAlert(
                alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                node_id=chk.node_id,
                violation_type="SEQUENCE_REGRESSION",
                detected_at_utc=_utc_now_iso(),
                previous_sequence=prev.sequence,
                previous_height=prev.ledger_height,
                previous_merkle_root=prev.merkle_root,
                previous_tip_hash=prev.tip_entry_hash,
                conflicting_sequence=chk.sequence,
                conflicting_height=chk.ledger_height,
                conflicting_merkle_root=chk.merkle_root,
                conflicting_tip_hash=chk.tip_entry_hash,
                evidence_checkpoints=[prev.to_dict(), chk.to_dict()],
                reason=(
                    f"Checkpoint sequence regression for node '{chk.node_id}': "
                    f"sequence {chk.sequence} < prior sequence {prev.sequence}."
                ),
            )

    return None


def _normalize_trusted_peers(
    trusted_peers: dict[str, str] | Sequence[PeerNodeRecord | dict[str, Any]] | None,
) -> dict[str, tuple[str, PeerStatus]] | None:
    if trusted_peers is None:
        return None
    out: dict[str, tuple[str, PeerStatus]] = {}
    if isinstance(trusted_peers, dict):
        for nid, pub in trusted_peers.items():
            out[str(nid)] = (str(pub), "ENROLLED")
        return out
    for item in trusted_peers:
        rec = item if isinstance(item, PeerNodeRecord) else PeerNodeRecord.from_dict(item)
        out[rec.node_id] = (rec.public_key_b64, rec.status)
    return out


# ---------------------------------------------------------------------------
# Pure Offline Witness Checkpoint Verifier
# ---------------------------------------------------------------------------


def verify_witness_checkpoint(
    checkpoint: MerkleWitnessCheckpoint | dict[str, Any],
    *,
    trusted_peers: dict[str, str] | Sequence[PeerNodeRecord | dict[str, Any]] | None = None,
    prior_checkpoints: Sequence[MerkleWitnessCheckpoint | dict[str, Any]] = (),
    quorum_required: int | None = None,
) -> WitnessVerificationResult:
    """Pure offline verifier for MerkleWitnessCheckpoint + WitnessCosignature quorum."""
    checks: list[str] = []

    try:
        chk = (
            checkpoint
            if isinstance(checkpoint, MerkleWitnessCheckpoint)
            else MerkleWitnessCheckpoint.from_dict(checkpoint)
        )
    except Exception as exc:
        return WitnessVerificationResult(
            valid=False,
            status="TAMPERED",
            reason=f"Malformed MerkleWitnessCheckpoint: {exc}",
            checkpoint_id="",
            node_id="",
            ledger_height=0,
            merkle_root="",
            valid_witness_count=0,
            quorum_required=max(1, int(quorum_required)) if _is_int_not_bool(quorum_required) else 1,
            equivocation_detected=False,
            checks=["checkpoint_parse:FAIL"],
        )

    eff_quorum_raw = quorum_required if quorum_required is not None else chk.quorum_required
    if not _is_int_not_bool(eff_quorum_raw):
        return WitnessVerificationResult(
            valid=False,
            status="QUORUM_NOT_MET",
            reason="quorum_required must be an integer >= 1.",
            checkpoint_id=chk.checkpoint_id,
            node_id=chk.node_id,
            ledger_height=chk.ledger_height,
            merkle_root=chk.merkle_root,
            valid_witness_count=0,
            quorum_required=1,
            equivocation_detected=False,
            checks=["quorum_required:FAIL(non_int)"],
        )
    eff_quorum = int(eff_quorum_raw)

    def _fail(
        status: WitnessVerificationStatus,
        reason: str,
        *,
        valid_witness_count: int = 0,
        equivocation_detected: bool = False,
        alert: EquivocationAlert | None = None,
    ) -> WitnessVerificationResult:
        return WitnessVerificationResult(
            valid=False,
            status=status,
            reason=reason,
            checkpoint_id=chk.checkpoint_id,
            node_id=chk.node_id,
            ledger_height=chk.ledger_height,
            merkle_root=chk.merkle_root,
            valid_witness_count=valid_witness_count,
            quorum_required=eff_quorum,
            equivocation_detected=equivocation_detected,
            checks=checks,
            alert=alert,
        )

    # 1. Schema and structural invariants
    if chk.schema != FEDERATION_CHECKPOINT_SCHEMA:
        checks.append("schema:FAIL")
        return _fail("TAMPERED", f"Unsupported checkpoint schema: {chk.schema!r}")
    if not chk.checkpoint_id.strip() or not chk.node_id.strip():
        checks.append("identity:FAIL")
        return _fail("TAMPERED", "checkpoint_id and node_id must be non-empty.")
    if chk.sequence < 1:
        checks.append("sequence:FAIL")
        return _fail("TAMPERED", f"Checkpoint sequence must be >= 1 (got {chk.sequence}).")
    if chk.ledger_height < 0:
        checks.append("ledger_height:FAIL")
        return _fail("TAMPERED", f"Checkpoint ledger_height must be >= 0 (got {chk.ledger_height}).")
    if chk.tip_index != chk.ledger_height - 1:
        checks.append("tip_index:FAIL")
        return _fail(
            "TAMPERED",
            f"Checkpoint tip_index={chk.tip_index} does not match ledger_height - 1 ({chk.ledger_height - 1}).",
        )
    if chk.ledger_height == 0:
        if chk.tip_entry_hash != "GENESIS":
            checks.append("genesis_tip:FAIL")
            return _fail(
                "TAMPERED",
                f"Empty ledger checkpoint must have tip_entry_hash='GENESIS' (got {chk.tip_entry_hash!r}).",
            )
        if chk.merkle_root != EMPTY_LEDGER_MERKLE_ROOT:
            checks.append("genesis_root:FAIL")
            return _fail(
                "TAMPERED",
                "Empty ledger checkpoint merkle_root does not match sha256('EMPTY_LEDGER').",
            )
    else:
        if not _HEX64_RE.match(chk.tip_entry_hash) or not _HEX64_RE.match(chk.merkle_root):
            checks.append("hashes:FAIL")
            return _fail("TAMPERED", "Non-empty checkpoint tip_entry_hash and merkle_root must be 64-hex SHA-256 digests.")

    try:
        _parse_iso_utc(chk.issued_at_utc)
    except Exception as exc:
        checks.append("issued_at_utc:FAIL")
        return _fail("TAMPERED", f"Invalid issued_at_utc timestamp: {exc}")

    checks.append("structure:OK")

    # 2. Quorum lower-bound invariant (quorum_required=0 must fail closed)
    if eff_quorum < 1:
        checks.append("quorum_required:FAIL(<1)")
        return _fail(
            "QUORUM_NOT_MET",
            f"Invalid quorum_required={eff_quorum}: effective quorum must be >= 1.",
        )

    # 3. Trusted peer pinning for origin node
    try:
        peer_map = _normalize_trusted_peers(trusted_peers)
    except Exception as exc:
        checks.append("trusted_peers:FAIL")
        return _fail("UNTRUSTED_NODE", f"Invalid trusted_peers specification: {exc}")

    if peer_map is not None:
        if chk.node_id not in peer_map:
            checks.append(f"origin_trust:FAIL(unknown:{chk.node_id})")
            return _fail("UNTRUSTED_NODE", f"Origin node '{chk.node_id}' is not in trusted_peers.")
        expected_origin_pub, origin_status = peer_map[chk.node_id]
        if origin_status != "ENROLLED":
            checks.append(f"origin_trust:FAIL(status={origin_status})")
            return _fail(
                "UNTRUSTED_NODE",
                f"Origin node '{chk.node_id}' is {origin_status} and cannot be trusted.",
            )
        if chk.origin_public_key_b64 != expected_origin_pub:
            checks.append("origin_key_pin:FAIL")
            return _fail(
                "INVALID_SIGNATURE",
                f"Origin public key for '{chk.node_id}' does not match pinned trusted_peers key.",
            )
        checks.append(f"origin_trust:OK({chk.node_id})")

    # 4. Verify origin Ed25519 signature
    try:
        origin_pub = _b64_decode(chk.origin_public_key_b64)
        origin_sig = _b64_decode(chk.origin_signature_b64)
        if not Ed25519KeyPair.verify(origin_pub, canonical_json_bytes(chk.checkpoint_body()), origin_sig):
            checks.append("origin_sig:FAIL")
            return _fail("INVALID_SIGNATURE", f"Origin Ed25519 signature invalid for '{chk.checkpoint_id}'.")
    except Exception as exc:
        checks.append("origin_sig:FAIL")
        return _fail("INVALID_SIGNATURE", f"Origin signature decoding/verification error: {exc}")
    checks.append(f"origin_sig:OK({chk.origin_key_id})")

    # 5. Equivocation / split-view detection against prior checkpoints
    parsed_priors: list[MerkleWitnessCheckpoint] = []
    for raw_prior in prior_checkpoints:
        try:
            p_obj = (
                raw_prior
                if isinstance(raw_prior, MerkleWitnessCheckpoint)
                else MerkleWitnessCheckpoint.from_dict(raw_prior)
            )
            parsed_priors.append(p_obj)
        except Exception as exc:
            checks.append("prior_checkpoint_parse:FAIL")
            return _fail("TAMPERED", f"Malformed prior checkpoint: {exc}")

    alert = _detect_checkpoint_equivocation(chk, parsed_priors)
    if alert is not None:
        checks.append(f"equivocation:DETECTED({alert.violation_type})")
        return _fail(
            "EQUIVOCATION_DETECTED",
            alert.reason,
            equivocation_detected=True,
            alert=alert,
        )
    checks.append("equivocation:NONE")

    # 6. Validate WitnessCosignature entries
    seen_witness_ids: set[str] = set()
    valid_witness_ids: list[str] = []
    sig_failures: list[str] = []
    trust_failures: list[str] = []
    self_witness_attempted = False

    for idx, w in enumerate(chk.witnesses):
        if w.schema != FEDERATION_WITNESS_SIG_SCHEMA:
            sig_failures.append(f"witness[{idx}] invalid schema {w.schema!r}")
            checks.append(f"witness[{idx}]:FAIL(schema)")
            continue

        if w.witness_node_id == chk.node_id:
            self_witness_attempted = True
            checks.append(f"witness[{idx}]:REJECT(self_witness:{w.witness_node_id})")
            continue

        if (
            w.checkpoint_id != chk.checkpoint_id
            or w.origin_node_id != chk.node_id
            or w.sequence != chk.sequence
            or w.ledger_height != chk.ledger_height
            or w.merkle_root != chk.merkle_root
            or w.tip_entry_hash != chk.tip_entry_hash
        ):
            sig_failures.append(
                f"witness[{idx}] '{w.witness_node_id}' cosignature fields do not match checkpoint"
            )
            checks.append(f"witness[{idx}]:FAIL(field_mismatch)")
            continue

        if peer_map is not None:
            if w.witness_node_id not in peer_map:
                trust_failures.append(f"witness '{w.witness_node_id}' is not in trusted_peers")
                checks.append(f"witness[{idx}]:FAIL(untrusted:{w.witness_node_id})")
                continue
            expected_w_pub, w_status = peer_map[w.witness_node_id]
            if w_status != "ENROLLED":
                trust_failures.append(f"witness '{w.witness_node_id}' status is {w_status}")
                checks.append(f"witness[{idx}]:FAIL(status={w_status})")
                continue
            if w.witness_public_key_b64 != expected_w_pub:
                sig_failures.append(
                    f"witness '{w.witness_node_id}' public key does not match pinned trusted_peers key"
                )
                checks.append(f"witness[{idx}]:FAIL(key_pin_mismatch)")
                continue

        try:
            _parse_iso_utc(w.witnessed_at_utc)
            w_pub = _b64_decode(w.witness_public_key_b64)
            w_sig = _b64_decode(w.signature_b64)
            if not Ed25519KeyPair.verify(w_pub, canonical_json_bytes(w.cosign_body()), w_sig):
                sig_failures.append(f"witness '{w.witness_node_id}' Ed25519 signature invalid")
                checks.append(f"witness[{idx}]:FAIL(invalid_sig)")
                continue
        except Exception as exc:
            sig_failures.append(f"witness '{w.witness_node_id}' signature error: {exc}")
            checks.append(f"witness[{idx}]:FAIL(sig_error)")
            continue

        if w.witness_node_id in seen_witness_ids:
            checks.append(f"witness[{idx}]:DEDUP({w.witness_node_id})")
            continue

        seen_witness_ids.add(w.witness_node_id)
        valid_witness_ids.append(w.witness_node_id)
        checks.append(f"witness[{idx}]:OK({w.witness_node_id})")

    valid_count = len(valid_witness_ids)
    if valid_count < eff_quorum:
        if sig_failures:
            return _fail(
                "INVALID_SIGNATURE",
                f"Witness verification failed ({'; '.join(sig_failures)}); valid={valid_count}/{eff_quorum}.",
                valid_witness_count=valid_count,
            )
        if trust_failures:
            return _fail(
                "UNTRUSTED_NODE",
                f"Untrusted or revoked witness ({'; '.join(trust_failures)}); valid={valid_count}/{eff_quorum}.",
                valid_witness_count=valid_count,
            )
        if self_witness_attempted:
            return _fail(
                "QUORUM_NOT_MET",
                f"Self-witnessing rejected for '{chk.node_id}'; valid={valid_count}/{eff_quorum}.",
                valid_witness_count=valid_count,
            )
        return _fail(
            "QUORUM_NOT_MET",
            f"Witness quorum not met: {valid_count} valid distinct witness(es) < required {eff_quorum}.",
            valid_witness_count=valid_count,
        )

    checks.append(f"quorum:OK({valid_count}/{eff_quorum})")
    return WitnessVerificationResult(
        valid=True,
        status="VERIFIED",
        reason=(
            f"Verified checkpoint '{chk.checkpoint_id}' for '{chk.node_id}' "
            f"(height={chk.ledger_height}, witnesses={valid_count}/{eff_quorum})."
        ),
        checkpoint_id=chk.checkpoint_id,
        node_id=chk.node_id,
        ledger_height=chk.ledger_height,
        merkle_root=chk.merkle_root,
        valid_witness_count=valid_count,
        quorum_required=eff_quorum,
        equivocation_detected=False,
        checks=checks,
    )


# ---------------------------------------------------------------------------
# FederationMeshManager
# ---------------------------------------------------------------------------


class FederationMeshManager:
    """Stateful SQLite-backed multi-node Merkle witness mesh, equivocation detector, and CRL gossip manager."""

    def __init__(
        self,
        *,
        node_id: str = "node-local",
        org_id: str = "org-us",
        endpoint_url: str | None = None,
        ledger: ReceiptLedger | None = None,
        signer: Ed25519KeyPair | None = None,
        sqlite_path: Path | None = None,
        claim_crl: ClaimRevocationList | None = None,
        delegation_manager: DelegationManager | None = None,
        default_quorum: int = 1,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        clean_node = str(node_id).strip()
        if not clean_node:
            raise ValueError("node_id must be non-empty.")
        self.node_id = clean_node
        self.org_id = str(org_id).strip() or "org-us"
        self.endpoint_url = (endpoint_url or f"local://{self.node_id}").strip()
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.signer = signer if signer is not None else Ed25519KeyPair.generate(key_id=f"fed-{self.node_id}")
        self.claim_crl = claim_crl if claim_crl is not None else ClaimRevocationList()
        self.delegation_manager = delegation_manager
        self.default_quorum = max(1, int(default_quorum))

        self._lock = threading.RLock()
        self._sqlite_path = sqlite_path
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._peer_tenants: dict[str, str] = {}
        self._checkpoint_tenants: dict[str, str] = {}
        self._alert_tenants: dict[str, str] = {}
        self._local_quarantined = False
        self._outgoing_lamport_seq = 0
        self._federation_revoked_tokens: dict[str, dict[str, Any]] = {}
        self._revoked_controls: dict[tuple[str, str], dict[str, Any]] = {}

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn: sqlite3.Connection | None = sqlite3.connect(str(sqlite_path), check_same_thread=False)
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)

        self._init_schema()
        self._load_revoked_controls()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _init_schema(self) -> None:
        assert self._conn is not None
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS federation_peers (
                node_id TEXT PRIMARY KEY,
                endpoint_url TEXT NOT NULL,
                org_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL,
                status TEXT NOT NULL,
                enrolled_at_utc TEXT NOT NULL,
                last_handshake_utc TEXT,
                last_witnessed_height INTEGER NOT NULL DEFAULT 0,
                last_witnessed_root TEXT,
                peer_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS federation_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                ledger_height INTEGER NOT NULL,
                tip_index INTEGER NOT NULL,
                tip_entry_hash TEXT NOT NULL,
                merkle_root TEXT NOT NULL,
                issued_at_utc TEXT NOT NULL,
                checkpoint_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_fed_chk_node_height
                ON federation_checkpoints(node_id, sequence, ledger_height);

            CREATE TABLE IF NOT EXISTS federation_equivocations (
                alert_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                violation_type TEXT NOT NULL,
                detected_at_utc TEXT NOT NULL,
                alert_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS federation_crl_gossip_log (
                gossip_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                lamport_seq INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                issued_at_utc TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                received_at_utc TEXT NOT NULL,
                UNIQUE(sender_node_id, nonce)
            );

            CREATE TABLE IF NOT EXISTS federation_handshake_nonces (
                node_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                received_at_utc TEXT NOT NULL,
                PRIMARY KEY (node_id, nonce)
            );

            CREATE TABLE IF NOT EXISTS federation_revoked_controls (
                kind TEXT NOT NULL,
                target_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                revoked_by TEXT NOT NULL,
                issuer_org_id TEXT NOT NULL,
                revoked_utc TEXT NOT NULL,
                PRIMARY KEY (kind, target_id)
            );
            """
        )
        self._conn.commit()

    def _load_revoked_controls(self) -> None:
        with self._lock:
            if self._conn is not None:
                rows = self._conn.execute(
                    "SELECT kind, target_id, reason, revoked_by, issuer_org_id, revoked_utc "
                    "FROM federation_revoked_controls"
                ).fetchall()
                for row in rows:
                    kind = str(row[0])
                    target_id = str(row[1])
                    self._revoked_controls[(kind, target_id)] = {
                        "kind": kind,
                        "target_id": target_id,
                        "reason": str(row[2]),
                        "revoked_by": str(row[3]),
                        "issuer_org_id": str(row[4]),
                        "revoked_utc": str(row[5]),
                    }
            if self._storage is not None:
                eff_tenant = self._eff_tenant()
                for rec in self._storage.list_records("federation_revoked_controls", eff_tenant):
                    kind = str(rec.get("kind", "")).strip()
                    target_id = str(rec.get("target_id", "")).strip()
                    if kind in _CONTROL_GOSSIP_KINDS and target_id:
                        self._revoked_controls[(kind, target_id)] = {
                            "kind": kind,
                            "target_id": target_id,
                            "reason": str(rec.get("reason", "revoked_by_federation")),
                            "revoked_by": str(rec.get("revoked_by", self.node_id)),
                            "issuer_org_id": str(rec.get("issuer_org_id", self.org_id)),
                            "revoked_utc": str(rec.get("revoked_utc", "")),
                        }

    def record_control_revocation(
        self,
        *,
        kind: str,
        target_id: str,
        reason: str = "revoked_by_federation",
        revoked_by: str | None = None,
        issuer_org_id: str | None = None,
        revoked_utc: str | None = None,
        commit: bool = True,
    ) -> dict[str, Any]:
        clean_kind = str(kind).strip()
        clean_target = str(target_id).strip()
        if clean_kind not in _CONTROL_GOSSIP_KINDS:
            raise FederationValidationError(
                "INVALID_REVOCATION",
                f"Control revocation kind must be one of {sorted(_CONTROL_GOSSIP_KINDS)}, got {kind!r}.",
            )
        if not clean_target:
            raise FederationValidationError("INVALID_REVOCATION", "Control target_id must be non-empty.")

        entry = {
            "kind": clean_kind,
            "target_id": clean_target,
            "reason": str(reason or "revoked_by_federation"),
            "revoked_by": str(revoked_by or self.node_id),
            "issuer_org_id": str(issuer_org_id or self.org_id),
            "revoked_utc": str(revoked_utc or _utc_now_iso()),
        }
        with self._lock:
            self._revoked_controls[(clean_kind, clean_target)] = dict(entry)
            if self._storage is not None:
                eff_tenant = self._eff_tenant()
                self._storage.put_record(
                    "federation_revoked_controls",
                    eff_tenant,
                    f"{clean_kind}:{clean_target}",
                    {**entry, "tenant_id": eff_tenant},
                )
            assert self._conn is not None
            self._conn.execute(
                """
                INSERT OR REPLACE INTO federation_revoked_controls (
                    kind, target_id, reason, revoked_by, issuer_org_id, revoked_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["kind"],
                    entry["target_id"],
                    entry["reason"],
                    entry["revoked_by"],
                    entry["issuer_org_id"],
                    entry["revoked_utc"],
                ),
            )
            if commit:
                self._conn.commit()
        return dict(entry)

    def _safe_append_ledger(self, payload: dict[str, Any]) -> tuple[int, str] | None:
        """Append to self.ledger ONLY if local ledger integrity (including on-disk SQLite) is intact."""
        with self._lock:
            if self._local_quarantined:
                return None
            ok, _ = self.ledger.verify_chain()
            if not ok:
                self._local_quarantined = True
                return None
            alert = self.check_local_ledger_equivocation()
            if alert is not None:
                return None
            disk_entries, tamper_err = self._read_verified_ledger_entries()
            if tamper_err is not None or disk_entries is None:
                return None
            mem_entries = self.ledger.entries
            if len(disk_entries) != len(mem_entries):
                return None
            for disk_e, mem_e in zip(disk_entries, mem_entries):
                if str(disk_e.get("entry_hash")) != str(mem_e.get("entry_hash")):
                    return None
            return self.ledger.append(payload)

    def _read_verified_ledger_entries(self) -> tuple[list[dict[str, Any]] | None, str | None]:
        """Re-read SQLite receipt_ledger directly from disk when SQLite-backed and verify chain."""
        entries: list[dict[str, Any]]
        sqlite_path = getattr(self.ledger, "_sqlite_path", None)
        ledger_conn = getattr(self.ledger, "_conn", None)

        if sqlite_path is not None and Path(sqlite_path).exists():
            conn = sqlite3.connect(str(sqlite_path))
            try:
                rows = conn.execute(
                    "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger ORDER BY idx ASC"
                ).fetchall()
            except sqlite3.Error as exc:
                return None, f"Failed to read on-disk receipt_ledger: {exc}"
            finally:
                conn.close()
            entries = []
            for r in rows:
                try:
                    payload_obj = json.loads(str(r[3]))
                except Exception as exc:
                    return None, f"Corrupt payload_json in receipt_ledger at idx {r[0]}: {exc}"
                entries.append(
                    {
                        "index": int(r[0]),
                        "timestamp_utc": str(r[1]),
                        "prev_hash": str(r[2]),
                        "payload": payload_obj,
                        "entry_hash": str(r[4]),
                    }
                )
        elif ledger_conn is not None:
            rows = ledger_conn.execute(
                "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger ORDER BY idx ASC"
            ).fetchall()
            entries = [
                {
                    "index": int(r[0]),
                    "timestamp_utc": str(r[1]),
                    "prev_hash": str(r[2]),
                    "payload": json.loads(str(r[3])),
                    "entry_hash": str(r[4]),
                }
                for r in rows
            ]
        else:
            entries = self.ledger.entries

        # Verify full SHA-256 hash chain over entries
        expected_prev = "GENESIS"
        for i, entry in enumerate(entries):
            if entry.get("index") != i:
                return entries, f"Index mismatch at position {i} (got {entry.get('index')})"
            if entry.get("prev_hash") != expected_prev:
                return entries, f"Broken hash chain at index {i}"
            body = {
                "index": entry["index"],
                "timestamp_utc": entry["timestamp_utc"],
                "prev_hash": entry["prev_hash"],
                "payload": entry["payload"],
            }
            recomputed = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
            if entry.get("entry_hash") != recomputed:
                return entries, f"Tampered entry detected at index {i}"
            expected_prev = recomputed

        return entries, None

    def _eff_tenant(self, tenant_id: str | None = None) -> str:
        return resolve_effective_tenant_id(tenant_id or self._tenant_id)

    def _persist_equivocation(self, alert: EquivocationAlert, *, tenant_id: str | None = None) -> None:
        eff_tenant = self._eff_tenant(tenant_id)
        self._alert_tenants[alert.alert_id] = eff_tenant
        if self._storage is not None:
            doc = {**alert.to_dict(), "tenant_id": eff_tenant}
            self._storage.put_record("federation_equivocations", eff_tenant, alert.alert_id, doc)
        assert self._conn is not None
        self._conn.execute(
            """
            INSERT OR REPLACE INTO federation_equivocations (
                alert_id, node_id, violation_type, detected_at_utc, alert_json
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                alert.alert_id,
                alert.node_id,
                alert.violation_type,
                alert.detected_at_utc,
                json.dumps(alert.to_dict(), sort_keys=True),
            ),
        )
        self._conn.commit()

    def _persist_peer(self, peer: PeerNodeRecord, *, tenant_id: str | None = None) -> None:
        eff_tenant = self._eff_tenant(tenant_id)
        self._peer_tenants[peer.node_id] = eff_tenant
        if self._storage is not None:
            doc = {**peer.to_dict(), "tenant_id": eff_tenant}
            self._storage.put_record("federation_peers", eff_tenant, peer.node_id, doc)
        assert self._conn is not None
        self._conn.execute(
            """
            INSERT INTO federation_peers (
                node_id, endpoint_url, org_id, key_id, public_key_b64, status,
                enrolled_at_utc, last_handshake_utc, last_witnessed_height, last_witnessed_root, peer_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                endpoint_url = excluded.endpoint_url,
                org_id = excluded.org_id,
                key_id = excluded.key_id,
                public_key_b64 = excluded.public_key_b64,
                status = excluded.status,
                enrolled_at_utc = excluded.enrolled_at_utc,
                last_handshake_utc = excluded.last_handshake_utc,
                last_witnessed_height = excluded.last_witnessed_height,
                last_witnessed_root = excluded.last_witnessed_root,
                peer_json = excluded.peer_json
            """,
            (
                peer.node_id,
                peer.endpoint_url,
                peer.org_id,
                peer.key_id,
                peer.public_key_b64,
                peer.status,
                peer.enrolled_at_utc,
                peer.last_handshake_utc,
                peer.last_witnessed_height,
                peer.last_witnessed_root,
                json.dumps(peer.to_dict(), sort_keys=True),
            ),
        )
        self._conn.commit()

    def _load_checkpoints_for_node(self, node_id: str, *, tenant_id: str | None = None) -> list[MerkleWitnessCheckpoint]:
        if self._storage is not None:
            eff_tenant = self._eff_tenant(tenant_id)
            items = [
                MerkleWitnessCheckpoint.from_dict(r)
                for r in self._storage.list_records("federation_checkpoints", eff_tenant)
                if str(r.get("node_id", "")) == node_id
            ]
            if items:
                items.sort(key=lambda c: (c.sequence, c.ledger_height))
                return items
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT checkpoint_json FROM federation_checkpoints WHERE node_id = ? ORDER BY sequence ASC, ledger_height ASC",
            (node_id,),
        ).fetchall()
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = self._eff_tenant(tenant_id)
        out: list[MerkleWitnessCheckpoint] = []
        for r in rows:
            chk = MerkleWitnessCheckpoint.from_dict(json.loads(str(r[0])))
            if scoped and self._checkpoint_tenants.get(chk.checkpoint_id, "default") != eff_tenant:
                continue
            out.append(chk)
        return out

    def _load_checkpoint_by_id(self, checkpoint_id: str, *, tenant_id: str | None = None) -> MerkleWitnessCheckpoint | None:
        if self._storage is not None:
            eff_tenant = self._eff_tenant(tenant_id)
            raw = self._storage.get_record("federation_checkpoints", eff_tenant, checkpoint_id)
            if raw is not None:
                return MerkleWitnessCheckpoint.from_dict(raw)
        assert self._conn is not None
        row = self._conn.execute(
            "SELECT checkpoint_json FROM federation_checkpoints WHERE checkpoint_id = ?",
            (checkpoint_id,),
        ).fetchone()
        if row is None:
            return None
        return MerkleWitnessCheckpoint.from_dict(json.loads(str(row[0])))

    def _insert_checkpoint_append_only(self, chk: MerkleWitnessCheckpoint, *, tenant_id: str | None = None) -> None:
        eff_tenant = self._eff_tenant(tenant_id)
        self._checkpoint_tenants[chk.checkpoint_id] = eff_tenant
        existing = self._load_checkpoint_by_id(chk.checkpoint_id, tenant_id=eff_tenant)
        if existing is not None and existing.checkpoint_body() != chk.checkpoint_body():
            raise FederationConflictError(
                "CHECKPOINT_CONFLICT",
                f"Cannot mutate immutable fields of checkpoint '{chk.checkpoint_id}'.",
            )
        if self._storage is not None:
            doc = {**chk.to_dict(), "tenant_id": eff_tenant}
            self._storage.put_record("federation_checkpoints", eff_tenant, chk.checkpoint_id, doc)
        assert self._conn is not None
        sql_existing = self._conn.execute(
            "SELECT 1 FROM federation_checkpoints WHERE checkpoint_id = ?",
            (chk.checkpoint_id,),
        ).fetchone()
        if sql_existing is None:
            self._conn.execute(
                """
                INSERT INTO federation_checkpoints (
                    checkpoint_id, node_id, sequence, ledger_height, tip_index,
                    tip_entry_hash, merkle_root, issued_at_utc, checkpoint_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    chk.checkpoint_id,
                    chk.node_id,
                    chk.sequence,
                    chk.ledger_height,
                    chk.tip_index,
                    chk.tip_entry_hash,
                    chk.merkle_root,
                    chk.issued_at_utc,
                    json.dumps(chk.to_dict(), sort_keys=True),
                ),
            )
        else:
            self._conn.execute(
                "UPDATE federation_checkpoints SET checkpoint_json = ? WHERE checkpoint_id = ?",
                (json.dumps(chk.to_dict(), sort_keys=True), chk.checkpoint_id),
            )
        self._conn.commit()

    # -----------------------------------------------------------------------
    # Key Discovery (/.well-known/trustplane-keys.json)
    # -----------------------------------------------------------------------

    def export_well_known_keys(self) -> dict[str, Any]:
        with self._lock:
            self_jwk = {
                **self.signer.public_jwk(),
                "use": "sig",
                "public_key_b64": _b64_encode(self.signer.public_key),
                "node_id": self.node_id,
                "status": "QUARANTINED" if self._local_quarantined else "ACTIVE",
            }
            peers_out: list[dict[str, Any]] = []
            for peer in self.list_peers():
                if peer.status == "ENROLLED":
                    peers_out.append(
                        {
                            **copy.deepcopy(peer.public_jwk),
                            "use": "sig",
                            "node_id": peer.node_id,
                            "org_id": peer.org_id,
                            "public_key_b64": peer.public_key_b64,
                            "status": peer.status,
                        }
                    )
            return {
                "schema": FEDERATION_JWKS_SCHEMA,
                "node_id": self.node_id,
                "org_id": self.org_id,
                "issued_at_utc": _utc_now_iso(),
                "keys": [self_jwk],
                "peers": peers_out,
            }

    # -----------------------------------------------------------------------
    # Peer Enrollment & Handshakes
    # -----------------------------------------------------------------------

    def create_signed_handshake(
        self,
        *,
        nonce: str | None = None,
        timestamp_utc: str | None = None,
    ) -> SignedPeerHandshake:
        with self._lock:
            entries = self.ledger.entries
            height = len(entries)
            merkle_root = self.ledger.compute_merkle_root()
            eff_nonce = (nonce or secrets.token_hex(16)).strip()
            if len(eff_nonce) < 16:
                raise FederationValidationError("INVALID_NONCE", "Handshake nonce must be at least 16 characters.")
            ts = timestamp_utc or _utc_now_iso()
            pub_b64 = _b64_encode(self.signer.public_key)
            body = {
                "schema": FEDERATION_HANDSHAKE_SCHEMA,
                "node_id": self.node_id,
                "org_id": self.org_id,
                "endpoint_url": self.endpoint_url,
                "key_id": self.signer.key_id,
                "public_key_b64": pub_b64,
                "nonce": eff_nonce,
                "timestamp_utc": ts,
                "ledger_height": height,
                "merkle_root": merkle_root,
            }
            sig_b64 = _b64_encode(self.signer.sign(canonical_json_bytes(body)))
            return SignedPeerHandshake(
                schema=FEDERATION_HANDSHAKE_SCHEMA,
                node_id=self.node_id,
                org_id=self.org_id,
                endpoint_url=self.endpoint_url,
                key_id=self.signer.key_id,
                public_key_b64=pub_b64,
                nonce=eff_nonce,
                timestamp_utc=ts,
                ledger_height=height,
                merkle_root=merkle_root,
                signature_b64=sig_b64,
            )

    def enroll_peer(
        self,
        *,
        node_id: str,
        endpoint_url: str,
        public_key_b64: str,
        org_id: str = "org-us",
        key_id: str | None = None,
        handshake: SignedPeerHandshake | dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        now_utc: datetime | None = None,
        max_age_seconds: int = DEFAULT_GOSSIP_MAX_AGE_SECONDS,
        max_clock_skew_seconds: int = DEFAULT_GOSSIP_MAX_CLOCK_SKEW_SECONDS,
    ) -> PeerNodeRecord:
        clean_id = str(node_id).strip()
        clean_ep = str(endpoint_url).strip()
        clean_org = str(org_id).strip() or "org-us"
        clean_pub = str(public_key_b64).strip()

        if not clean_id or not clean_ep or not clean_pub:
            raise FederationValidationError(
                "INVALID_PEER",
                "node_id, endpoint_url, and public_key_b64 must be non-empty.",
            )

        try:
            pub_bytes = _b64_decode(clean_pub)
        except Exception as exc:
            raise FederationValidationError("INVALID_PUBLIC_KEY", f"Invalid base64 public_key_b64: {exc}") from exc
        if len(pub_bytes) != 32:
            raise FederationValidationError("INVALID_PUBLIC_KEY", "Ed25519 public_key_b64 must decode to 32 bytes.")

        eff_key_id = (key_id or f"ed25519:{sha256_hex(pub_bytes)[:16]}").strip()
        jwk = _make_ed25519_jwk(clean_pub, eff_key_id)

        with self._lock:
            existing = self.get_peer(clean_id)
            if existing is not None and existing.status in ("REVOKED", "QUARANTINED"):
                raise FederationConflictError(
                    "PEER_BLOCKED",
                    f"Cannot re-enroll peer '{clean_id}' with status '{existing.status}'.",
                )

            last_handshake_utc = existing.last_handshake_utc if existing is not None else None
            last_height = existing.last_witnessed_height if existing is not None else 0
            last_root = existing.last_witnessed_root if existing is not None else None

            if handshake is not None:
                try:
                    hs = (
                        handshake
                        if isinstance(handshake, SignedPeerHandshake)
                        else SignedPeerHandshake.from_dict(handshake)
                    )
                except Exception as exc:
                    raise FederationValidationError("INVALID_HANDSHAKE", f"Malformed handshake: {exc}") from exc

                if hs.schema != FEDERATION_HANDSHAKE_SCHEMA:
                    raise FederationValidationError("INVALID_HANDSHAKE", f"Unsupported handshake schema: {hs.schema!r}")
                if hs.node_id != clean_id or hs.org_id != clean_org or hs.public_key_b64 != clean_pub:
                    raise FederationValidationError(
                        "HANDSHAKE_IDENTITY_MISMATCH",
                        "Handshake node_id, org_id, or public_key_b64 does not match peer enrollment payload.",
                    )
                if len(hs.nonce.strip()) < 16:
                    raise FederationValidationError(
                        "INVALID_NONCE",
                        "Handshake nonce must be at least 16 characters.",
                    )
                if hs.ledger_height < 0:
                    raise FederationValidationError("INVALID_HANDSHAKE", "Handshake ledger_height must be >= 0.")

                try:
                    sig_bytes = _b64_decode(hs.signature_b64)
                except Exception as exc:
                    raise FederationAuthError("INVALID_SIGNATURE", f"Invalid handshake signature encoding: {exc}") from exc
                if not Ed25519KeyPair.verify(pub_bytes, canonical_json_bytes(hs.signing_body()), sig_bytes):
                    raise FederationAuthError("INVALID_SIGNATURE", "Handshake Ed25519 signature verification failed.")

                try:
                    ts = _parse_iso_utc(hs.timestamp_utc)
                except Exception as exc:
                    raise FederationValidationError("INVALID_TIMESTAMP", f"Invalid handshake timestamp_utc: {exc}") from exc

                now = _normalize_utc(now_utc) if now_utc is not None else _utc_now()
                if ts > now + timedelta(seconds=max_clock_skew_seconds) or (
                    now - ts
                ) > timedelta(seconds=max_age_seconds):
                    raise FederationConflictError(
                        "STALE_OR_FUTURE_TIMESTAMP",
                        f"Handshake timestamp '{hs.timestamp_utc}' is outside allowed freshness window.",
                    )

                assert self._conn is not None
                seen_row = self._conn.execute(
                    "SELECT 1 FROM federation_handshake_nonces WHERE node_id = ? AND nonce = ?",
                    (clean_id, hs.nonce),
                ).fetchone()
                if seen_row is not None:
                    raise FederationConflictError(
                        "HANDSHAKE_REPLAY_DETECTED",
                        f"Handshake nonce '{hs.nonce}' already seen for peer '{clean_id}'.",
                    )

                self._conn.execute(
                    "INSERT INTO federation_handshake_nonces (node_id, nonce, received_at_utc) VALUES (?, ?, ?)",
                    (clean_id, hs.nonce, _utc_now_iso()),
                )
                self._conn.commit()
                last_handshake_utc = hs.timestamp_utc
                last_height = max(last_height, hs.ledger_height)
                last_root = hs.merkle_root

            enrolled_at = existing.enrolled_at_utc if existing is not None else _utc_now_iso()
            peer = PeerNodeRecord(
                node_id=clean_id,
                endpoint_url=clean_ep,
                org_id=clean_org,
                key_id=eff_key_id,
                public_key_b64=clean_pub,
                public_jwk=jwk,
                status="ENROLLED",
                enrolled_at_utc=enrolled_at,
                last_handshake_utc=last_handshake_utc,
                last_witnessed_height=last_height,
                last_witnessed_root=last_root,
                metadata=copy.deepcopy(metadata or (existing.metadata if existing else {})),
            )
            self._persist_peer(peer)
            self._safe_append_ledger(
                {
                    "event": "federation_peer_enrolled",
                    "status": "VERIFIED",
                    "peer_node_id": peer.node_id,
                    "peer_org_id": peer.org_id,
                    "peer_key_id": peer.key_id,
                    "autonomous_action_executed": False,
                }
            )
            return peer

    def revoke_peer(self, node_id: str, *, reason: str = "revoked_by_operator") -> PeerNodeRecord:
        with self._lock:
            peer = self.get_peer(node_id)
            if peer is None:
                raise FederationValidationError("UNKNOWN_PEER", f"Unknown peer '{node_id}'.")
            peer.status = "REVOKED"
            peer.metadata = {**peer.metadata, "revocation_reason": reason, "revoked_at_utc": _utc_now_iso()}
            self._persist_peer(peer)
            self._safe_append_ledger(
                {
                    "event": "federation_peer_revoked",
                    "status": "VERIFIED",
                    "peer_node_id": peer.node_id,
                    "reason": reason,
                    "autonomous_action_executed": False,
                }
            )
            return peer

    def quarantine_peer(self, node_id: str, *, reason: str = "equivocation_detected") -> PeerNodeRecord:
        with self._lock:
            peer = self.get_peer(node_id)
            if peer is None:
                raise FederationValidationError("UNKNOWN_PEER", f"Unknown peer '{node_id}'.")
            peer.status = "QUARANTINED"
            peer.metadata = {**peer.metadata, "quarantine_reason": reason, "quarantined_at_utc": _utc_now_iso()}
            self._persist_peer(peer)
            return peer

    def get_peer(self, node_id: str, *, tenant_id: str | None = None) -> PeerNodeRecord | None:
        eff_tenant = self._eff_tenant(tenant_id)
        with self._lock:
            if self._storage is not None:
                raw = self._storage.get_record("federation_peers", eff_tenant, str(node_id))
                if raw is not None:
                    return PeerNodeRecord.from_dict(raw)
            assert self._conn is not None
            row = self._conn.execute(
                "SELECT peer_json FROM federation_peers WHERE node_id = ?",
                (str(node_id),),
            ).fetchone()
            if row is None:
                return None
            rec = PeerNodeRecord.from_dict(json.loads(str(row[0])))
            if is_tenant_scoped(tenant_id or self._tenant_id):
                owner = self._peer_tenants.get(rec.node_id, "default")
                enforce_tenant_access(owner, tenant_id or self._tenant_id, resource=f"federation_peer '{node_id}'")
            return rec

    def list_peers(self, *, tenant_id: str | None = None) -> list[PeerNodeRecord]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = self._eff_tenant(tenant_id)
        with self._lock:
            if self._storage is not None:
                records = [
                    PeerNodeRecord.from_dict(r)
                    for r in self._storage.list_records("federation_peers", eff_tenant)
                ]
                if records:
                    records.sort(key=lambda p: p.node_id)
                    return records
            assert self._conn is not None
            rows = self._conn.execute(
                "SELECT peer_json FROM federation_peers ORDER BY node_id ASC"
            ).fetchall()
            out = [PeerNodeRecord.from_dict(json.loads(str(r[0]))) for r in rows]
            if scoped:
                out = [p for p in out if self._peer_tenants.get(p.node_id, "default") == eff_tenant]
            return out

    def list_equivocations(self, *, tenant_id: str | None = None) -> list[EquivocationAlert]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = self._eff_tenant(tenant_id)
        with self._lock:
            if self._storage is not None:
                alerts = [
                    EquivocationAlert.from_dict(r)
                    for r in self._storage.list_records("federation_equivocations", eff_tenant)
                ]
                if alerts:
                    alerts.sort(key=lambda a: (a.detected_at_utc, a.alert_id))
                    return alerts
            assert self._conn is not None
            rows = self._conn.execute(
                "SELECT alert_json FROM federation_equivocations ORDER BY detected_at_utc ASC, alert_id ASC"
            ).fetchall()
            out = [EquivocationAlert.from_dict(json.loads(str(r[0]))) for r in rows]
            if scoped:
                out = [a for a in out if self._alert_tenants.get(a.alert_id, "default") == eff_tenant]
            return out

    def list_checkpoints(self, node_id: str | None = None, *, tenant_id: str | None = None) -> list[MerkleWitnessCheckpoint]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = self._eff_tenant(tenant_id)
        with self._lock:
            if node_id is not None:
                return self._load_checkpoints_for_node(node_id, tenant_id=tenant_id)
            if self._storage is not None:
                chks = [
                    MerkleWitnessCheckpoint.from_dict(r)
                    for r in self._storage.list_records("federation_checkpoints", eff_tenant)
                ]
                if chks:
                    chks.sort(key=lambda c: (c.node_id, c.sequence, c.ledger_height))
                    return chks
            assert self._conn is not None
            rows = self._conn.execute(
                "SELECT checkpoint_json FROM federation_checkpoints ORDER BY node_id ASC, sequence ASC, ledger_height ASC"
            ).fetchall()
            out = [MerkleWitnessCheckpoint.from_dict(json.loads(str(r[0]))) for r in rows]
            if scoped:
                out = [c for c in out if self._checkpoint_tenants.get(c.checkpoint_id, "default") == eff_tenant]
            return out

    # -----------------------------------------------------------------------
    # Local SQLite Ledger Equivocation & Tamper Detection
    # -----------------------------------------------------------------------

    def check_local_ledger_equivocation(self) -> EquivocationAlert | None:
        """Re-read SQLite receipt_ledger from disk (if SQLite-backed) and verify chain & prior checkpoint prefixes."""
        with self._lock:
            entries, chain_err = self._read_verified_ledger_entries()
            priors = self._load_checkpoints_for_node(self.node_id)
            latest_prev = priors[-1] if priors else None

            prev_seq = latest_prev.sequence if latest_prev is not None else 0
            prev_height = latest_prev.ledger_height if latest_prev is not None else 0
            prev_root = latest_prev.merkle_root if latest_prev is not None else EMPTY_LEDGER_MERKLE_ROOT
            prev_tip = latest_prev.tip_entry_hash if latest_prev is not None else "GENESIS"
            evidence_base = [latest_prev.to_dict()] if latest_prev is not None else []

            if chain_err is not None:
                curr_entries = entries or []
                curr_height = len(curr_entries)
                curr_root = _compute_merkle_root_from_hashes([str(e.get("entry_hash", "")) for e in curr_entries])
                curr_tip = str(curr_entries[-1].get("entry_hash", "GENESIS")) if curr_entries else "GENESIS"
                alert = EquivocationAlert(
                    alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                    node_id=self.node_id,
                    violation_type="SQLITE_LEDGER_TAMPER",
                    detected_at_utc=_utc_now_iso(),
                    previous_sequence=prev_seq,
                    previous_height=prev_height,
                    previous_merkle_root=prev_root,
                    previous_tip_hash=prev_tip,
                    conflicting_sequence=prev_seq,
                    conflicting_height=curr_height,
                    conflicting_merkle_root=curr_root,
                    conflicting_tip_hash=curr_tip,
                    evidence_checkpoints=[
                        *evidence_base,
                        {"snapshot_source": "sqlite_receipt_ledger", "height": curr_height, "merkle_root": curr_root, "tip_entry_hash": curr_tip},
                    ],
                    reason=f"On-disk receipt_ledger integrity check failed: {chain_err}",
                )
                self._local_quarantined = True
                self._persist_equivocation(alert)
                return alert

            assert entries is not None
            curr_height = len(entries)
            curr_hashes = [str(e["entry_hash"]) for e in entries]
            curr_root = _compute_merkle_root_from_hashes(curr_hashes)
            curr_tip = curr_hashes[-1] if curr_hashes else "GENESIS"

            # Check against in-memory ReceiptLedger snapshot if SQLite-backed
            mem_entries = self.ledger.entries
            if curr_height < len(mem_entries):
                alert = EquivocationAlert(
                    alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                    node_id=self.node_id,
                    violation_type="HISTORY_REWRITE_LOWER_HEIGHT",
                    detected_at_utc=_utc_now_iso(),
                    previous_sequence=prev_seq,
                    previous_height=max(prev_height, len(mem_entries)),
                    previous_merkle_root=prev_root if prev_height >= len(mem_entries) else _compute_merkle_root_from_hashes([str(e["entry_hash"]) for e in mem_entries]),
                    previous_tip_hash=prev_tip if prev_height >= len(mem_entries) else (str(mem_entries[-1]["entry_hash"]) if mem_entries else "GENESIS"),
                    conflicting_sequence=prev_seq,
                    conflicting_height=curr_height,
                    conflicting_merkle_root=curr_root,
                    conflicting_tip_hash=curr_tip,
                    evidence_checkpoints=[
                        *evidence_base,
                        {"snapshot_source": "sqlite_receipt_ledger", "height": curr_height, "merkle_root": curr_root, "tip_entry_hash": curr_tip},
                    ],
                    reason=(
                        f"On-disk SQLite receipt_ledger height ({curr_height}) shrunk below "
                        f"in-memory ledger height ({len(mem_entries)})."
                    ),
                )
                self._local_quarantined = True
                self._persist_equivocation(alert)
                return alert

            for i in range(len(mem_entries)):
                if str(entries[i]["entry_hash"]) != str(mem_entries[i]["entry_hash"]):
                    alert = EquivocationAlert(
                        alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                        node_id=self.node_id,
                        violation_type="TIP_HASH_FORK",
                        detected_at_utc=_utc_now_iso(),
                        previous_sequence=prev_seq,
                        previous_height=len(mem_entries),
                        previous_merkle_root=_compute_merkle_root_from_hashes([str(e["entry_hash"]) for e in mem_entries]),
                        previous_tip_hash=str(mem_entries[-1]["entry_hash"]),
                        conflicting_sequence=prev_seq,
                        conflicting_height=curr_height,
                        conflicting_merkle_root=curr_root,
                        conflicting_tip_hash=curr_tip,
                        evidence_checkpoints=[
                            *evidence_base,
                            {"snapshot_source": "sqlite_receipt_ledger", "diverged_index": i, "height": curr_height, "merkle_root": curr_root, "tip_entry_hash": curr_tip},
                        ],
                        reason=f"On-disk SQLite receipt_ledger diverged from prior prefix at index {i}.",
                    )
                    self._local_quarantined = True
                    self._persist_equivocation(alert)
                    return alert

            # Check against all prior local checkpoints
            for prev in priors:
                h_prev = prev.ledger_height
                if curr_height < h_prev:
                    alert = EquivocationAlert(
                        alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                        node_id=self.node_id,
                        violation_type="HISTORY_REWRITE_LOWER_HEIGHT",
                        detected_at_utc=_utc_now_iso(),
                        previous_sequence=prev.sequence,
                        previous_height=h_prev,
                        previous_merkle_root=prev.merkle_root,
                        previous_tip_hash=prev.tip_entry_hash,
                        conflicting_sequence=prev.sequence,
                        conflicting_height=curr_height,
                        conflicting_merkle_root=curr_root,
                        conflicting_tip_hash=curr_tip,
                        evidence_checkpoints=[
                            prev.to_dict(),
                            {"snapshot_source": "sqlite_receipt_ledger", "height": curr_height, "merkle_root": curr_root, "tip_entry_hash": curr_tip},
                        ],
                        reason=(
                            f"On-disk ledger height ({curr_height}) is lower than previously witnessed "
                            f"checkpoint height ({h_prev})."
                        ),
                    )
                    self._local_quarantined = True
                    self._persist_equivocation(alert)
                    return alert

                if h_prev > 0:
                    prefix_tip = curr_hashes[h_prev - 1]
                    prefix_root = _compute_merkle_root_from_hashes(curr_hashes[:h_prev])
                    if prefix_tip != prev.tip_entry_hash or prefix_root != prev.merkle_root:
                        alert = EquivocationAlert(
                            alert_id=f"EQV-{uuid.uuid4().hex[:12]}",
                            node_id=self.node_id,
                            violation_type="TIP_HASH_FORK",
                            detected_at_utc=_utc_now_iso(),
                            previous_sequence=prev.sequence,
                            previous_height=h_prev,
                            previous_merkle_root=prev.merkle_root,
                            previous_tip_hash=prev.tip_entry_hash,
                            conflicting_sequence=prev.sequence,
                            conflicting_height=curr_height,
                            conflicting_merkle_root=curr_root,
                            conflicting_tip_hash=curr_tip,
                            evidence_checkpoints=[
                                prev.to_dict(),
                                {
                                    "snapshot_source": "sqlite_receipt_ledger",
                                    "height": curr_height,
                                    "prefix_height": h_prev,
                                    "prefix_tip_hash": prefix_tip,
                                    "prefix_merkle_root": prefix_root,
                                    "merkle_root": curr_root,
                                    "tip_entry_hash": curr_tip,
                                },
                            ],
                            reason=(
                                f"On-disk ledger prefix at height {h_prev} forked from witnessed checkpoint "
                                f"'{prev.checkpoint_id}' (tip/root mismatch)."
                            ),
                        )
                        self._local_quarantined = True
                        self._persist_equivocation(alert)
                        return alert

            return None

    # -----------------------------------------------------------------------
    # Checkpoint Creation, Co-Signing & Verification
    # -----------------------------------------------------------------------

    def create_checkpoint(
        self,
        *,
        quorum_required: int | None = None,
        issued_at_utc: str | None = None,
    ) -> MerkleWitnessCheckpoint:
        with self._lock:
            alert = self.check_local_ledger_equivocation()
            if alert is not None:
                raise EquivocationError(alert)

            eff_quorum = quorum_required if quorum_required is not None else self.default_quorum
            if not _is_int_not_bool(eff_quorum) or eff_quorum < 1:
                raise FederationValidationError("INVALID_QUORUM", "quorum_required must be >= 1.")

            entries, err = self._read_verified_ledger_entries()
            if err is not None or entries is None:
                raise FederationConflictError("LEDGER_TAMPERED", err or "Ledger verification failed.")

            priors = self._load_checkpoints_for_node(self.node_id)
            next_seq = (max(p.sequence for p in priors) + 1) if priors else 1
            height = len(entries)
            tip_index = height - 1
            entry_hashes = [str(e["entry_hash"]) for e in entries]
            tip_hash = entry_hashes[-1] if entry_hashes else "GENESIS"
            merkle_root = _compute_merkle_root_from_hashes(entry_hashes)
            ts = issued_at_utc or _utc_now_iso()
            chk_id = f"WCHK-{uuid.uuid4().hex[:12]}"
            pub_b64 = _b64_encode(self.signer.public_key)

            chk = MerkleWitnessCheckpoint(
                schema=FEDERATION_CHECKPOINT_SCHEMA,
                checkpoint_id=chk_id,
                node_id=self.node_id,
                org_id=self.org_id,
                sequence=next_seq,
                ledger_height=height,
                tip_index=tip_index,
                tip_entry_hash=tip_hash,
                merkle_root=merkle_root,
                issued_at_utc=ts,
                origin_key_id=self.signer.key_id,
                origin_public_key_b64=pub_b64,
                origin_signature_b64="",
                witnesses=[],
                quorum_required=int(eff_quorum),
                quorum_met=False,
            )
            chk.origin_signature_b64 = _b64_encode(
                self.signer.sign(canonical_json_bytes(chk.checkpoint_body()))
            )
            self._insert_checkpoint_append_only(chk)
            return chk

    def witness_checkpoint(
        self,
        checkpoint: MerkleWitnessCheckpoint | dict[str, Any],
        *,
        quorum_required: int | None = None,
    ) -> MerkleWitnessCheckpoint:
        try:
            chk = (
                copy.deepcopy(checkpoint)
                if isinstance(checkpoint, MerkleWitnessCheckpoint)
                else MerkleWitnessCheckpoint.from_dict(checkpoint)
            )
        except Exception as exc:
            raise FederationValidationError("INVALID_CHECKPOINT", f"Malformed checkpoint: {exc}") from exc

        if chk.schema != FEDERATION_CHECKPOINT_SCHEMA:
            raise FederationValidationError("INVALID_CHECKPOINT", f"Unsupported checkpoint schema: {chk.schema!r}")
        if chk.node_id == self.node_id:
            raise FederationValidationError(
                "SELF_WITNESS_FORBIDDEN",
                f"Node '{self.node_id}' cannot witness its own checkpoint.",
            )

        with self._lock:
            local_alert = self.check_local_ledger_equivocation()
            if local_alert is not None:
                raise EquivocationError(local_alert)

            # Check structural invariants
            if (
                chk.sequence < 1
                or chk.ledger_height < 0
                or chk.tip_index != chk.ledger_height - 1
                or (chk.ledger_height == 0 and (chk.tip_entry_hash != "GENESIS" or chk.merkle_root != EMPTY_LEDGER_MERKLE_ROOT))
                or (chk.ledger_height > 0 and (not _HEX64_RE.match(chk.tip_entry_hash) or not _HEX64_RE.match(chk.merkle_root)))
            ):
                raise FederationValidationError("INVALID_CHECKPOINT", "Checkpoint structural invariants failed.")

            peer = self.get_peer(chk.node_id)
            if peer is None:
                raise FederationAuthError("UNTRUSTED_NODE", f"Origin node '{chk.node_id}' is not enrolled.")
            if peer.status in ("REVOKED", "QUARANTINED"):
                raise FederationConflictError(
                    "PEER_BLOCKED",
                    f"Origin node '{chk.node_id}' is {peer.status} and cannot be witnessed.",
                )
            if chk.origin_public_key_b64 != peer.public_key_b64:
                raise FederationAuthError(
                    "INVALID_SIGNATURE",
                    f"Checkpoint origin_public_key_b64 does not match pinned key for '{chk.node_id}'.",
                )

            try:
                origin_pub = _b64_decode(chk.origin_public_key_b64)
                origin_sig = _b64_decode(chk.origin_signature_b64)
                if not Ed25519KeyPair.verify(origin_pub, canonical_json_bytes(chk.checkpoint_body()), origin_sig):
                    raise FederationAuthError("INVALID_SIGNATURE", "Checkpoint origin Ed25519 signature invalid.")
            except FederationAuthError:
                raise
            except Exception as exc:
                raise FederationAuthError("INVALID_SIGNATURE", f"Checkpoint signature decode failed: {exc}") from exc

            # Equivocation detection against prior witnessed checkpoints for chk.node_id
            priors = self._load_checkpoints_for_node(chk.node_id)
            alert = _detect_checkpoint_equivocation(chk, priors)
            if alert is not None:
                self._persist_equivocation(alert)
                self.quarantine_peer(chk.node_id, reason=f"{alert.violation_type}: {alert.reason}")
                self._safe_append_ledger(
                    {
                        "event": "federation_equivocation_detected",
                        "status": "EQUIVOCATION_DETECTED",
                        "alert_id": alert.alert_id,
                        "node_id": alert.node_id,
                        "violation_type": alert.violation_type,
                        "reason": alert.reason,
                        "autonomous_action_executed": False,
                    }
                )
                raise EquivocationError(alert)

            eff_quorum = quorum_required if quorum_required is not None else max(1, chk.quorum_required)
            if not _is_int_not_bool(eff_quorum) or eff_quorum < 1:
                raise FederationValidationError("INVALID_QUORUM", "quorum_required must be >= 1.")
            chk.quorum_required = int(eff_quorum)

            # Build & attach local witness cosignature (deduplicated by witness_node_id)
            existing_by_witness = {w.witness_node_id: w for w in chk.witnesses}
            if self.node_id not in existing_by_witness:
                cosign = WitnessCosignature(
                    schema=FEDERATION_WITNESS_SIG_SCHEMA,
                    checkpoint_id=chk.checkpoint_id,
                    origin_node_id=chk.node_id,
                    sequence=chk.sequence,
                    ledger_height=chk.ledger_height,
                    merkle_root=chk.merkle_root,
                    tip_entry_hash=chk.tip_entry_hash,
                    witness_node_id=self.node_id,
                    witness_key_id=self.signer.key_id,
                    witness_public_key_b64=_b64_encode(self.signer.public_key),
                    witnessed_at_utc=_utc_now_iso(),
                    signature_b64="",
                )
                cosign.signature_b64 = _b64_encode(
                    self.signer.sign(canonical_json_bytes(cosign.cosign_body()))
                )
                chk.witnesses.append(cosign)

            # Compute quorum_met: strictly enforce enrolled/pinned status for known peers,
            # while allowing valid non-self cosignatures from co-witnesses not directly peered with this node.
            known_peers = {p.node_id: p for p in self._trusted_records_including_self()}
            effective_witness_map: dict[str, str] = {
                nid: p.public_key_b64
                for nid, p in known_peers.items()
                if p.status == "ENROLLED"
            }
            for w in chk.witnesses:
                if w.witness_node_id not in known_peers and w.witness_node_id != chk.node_id:
                    effective_witness_map[w.witness_node_id] = w.witness_public_key_b64
            ver = verify_witness_checkpoint(
                chk,
                trusted_peers=effective_witness_map,
                prior_checkpoints=priors,
                quorum_required=eff_quorum,
            )
            chk.quorum_met = ver.valid and ver.valid_witness_count >= eff_quorum

            self._insert_checkpoint_append_only(chk)

            if chk.ledger_height >= peer.last_witnessed_height:
                peer.last_witnessed_height = chk.ledger_height
                peer.last_witnessed_root = chk.merkle_root
                self._persist_peer(peer)

            self._safe_append_ledger(
                {
                    "event": "federation_checkpoint_witnessed",
                    "status": "VERIFIED",
                    "checkpoint_id": chk.checkpoint_id,
                    "origin_node_id": chk.node_id,
                    "sequence": chk.sequence,
                    "ledger_height": chk.ledger_height,
                    "merkle_root": chk.merkle_root,
                    "quorum_met": chk.quorum_met,
                    "autonomous_action_executed": False,
                }
            )
            return chk

    def _trusted_records_including_self(self) -> list[PeerNodeRecord]:
        peers = self.list_peers()
        self_record = PeerNodeRecord(
            node_id=self.node_id,
            endpoint_url=self.endpoint_url,
            org_id=self.org_id,
            key_id=self.signer.key_id,
            public_key_b64=_b64_encode(self.signer.public_key),
            public_jwk=self.signer.public_jwk(),
            status="QUARANTINED" if self._local_quarantined else "ENROLLED",
            enrolled_at_utc=_utc_now_iso(),
        )
        return [self_record, *[p for p in peers if p.node_id != self.node_id]]

    def verify_witness(
        self,
        checkpoint: MerkleWitnessCheckpoint | dict[str, Any],
        *,
        trusted_peers: dict[str, str] | Sequence[PeerNodeRecord | dict[str, Any]] | None = None,
        prior_checkpoints: Sequence[MerkleWitnessCheckpoint | dict[str, Any]] | None = None,
        quorum_required: int | None = None,
    ) -> WitnessVerificationResult:
        with self._lock:
            try:
                chk_obj = (
                    checkpoint
                    if isinstance(checkpoint, MerkleWitnessCheckpoint)
                    else MerkleWitnessCheckpoint.from_dict(checkpoint)
                )
            except Exception:
                return verify_witness_checkpoint(
                    checkpoint,
                    trusted_peers=trusted_peers,
                    prior_checkpoints=prior_checkpoints or (),
                    quorum_required=quorum_required,
                )

            if chk_obj.node_id == self.node_id:
                local_alert = self.check_local_ledger_equivocation()
                if local_alert is not None:
                    return WitnessVerificationResult(
                        valid=False,
                        status="EQUIVOCATION_DETECTED",
                        reason=local_alert.reason,
                        checkpoint_id=chk_obj.checkpoint_id,
                        node_id=chk_obj.node_id,
                        ledger_height=chk_obj.ledger_height,
                        merkle_root=chk_obj.merkle_root,
                        valid_witness_count=0,
                        quorum_required=quorum_required if quorum_required is not None else max(1, chk_obj.quorum_required),
                        equivocation_detected=True,
                        checks=[f"local_ledger_equivocation:DETECTED({local_alert.violation_type})"],
                        alert=local_alert,
                    )

            eff_trusted = (
                trusted_peers
                if trusted_peers is not None
                else self._trusted_records_including_self()
            )
            eff_priors: list[MerkleWitnessCheckpoint | dict[str, Any]] = list(
                self._load_checkpoints_for_node(chk_obj.node_id)
            )
            if prior_checkpoints:
                eff_priors.extend(prior_checkpoints)

            res = verify_witness_checkpoint(
                chk_obj,
                trusted_peers=eff_trusted,
                prior_checkpoints=eff_priors,
                quorum_required=quorum_required,
            )
            if res.equivocation_detected and res.alert is not None:
                self._persist_equivocation(res.alert)
                peer = self.get_peer(chk_obj.node_id)
                if peer is not None and peer.status != "QUARANTINED":
                    self.quarantine_peer(chk_obj.node_id, reason=f"{res.alert.violation_type}: {res.alert.reason}")
                self._safe_append_ledger(
                    {
                        "event": "federation_equivocation_detected",
                        "status": "EQUIVOCATION_DETECTED",
                        "alert_id": res.alert.alert_id,
                        "node_id": res.alert.node_id,
                        "violation_type": res.alert.violation_type,
                        "reason": res.alert.reason,
                        "autonomous_action_executed": False,
                    }
                )
            return res

    # -----------------------------------------------------------------------
    # CRL & DelegationToken Gossip
    # -----------------------------------------------------------------------

    def publish_crl_gossip(
        self,
        revocations: Sequence[dict[str, Any]],
        *,
        lamport_seq: int | None = None,
        nonce: str | None = None,
        issued_at_utc: str | None = None,
    ) -> CRLGossipEnvelope:
        with self._lock:
            normalized_revs: list[dict[str, Any]] = []
            for item in revocations:
                if not isinstance(item, dict):
                    raise FederationValidationError("INVALID_REVOCATION", "Each revocation must be a dict.")
                kind = str(item.get("kind", "")).strip()
                target_id = str(item.get("target_id", "")).strip()
                if kind not in _VALID_GOSSIP_KINDS:
                    raise FederationValidationError(
                        "INVALID_REVOCATION",
                        f"Unsupported revocation kind {kind!r}; expected one of {sorted(_VALID_GOSSIP_KINDS)}.",
                    )
                if not target_id:
                    raise FederationValidationError("INVALID_REVOCATION", "Revocation target_id must be non-empty.")
                normalized_revs.append(
                    {
                        "kind": kind,
                        "target_id": target_id,
                        "reason": str(item.get("reason", "revoked_by_federation")),
                        "revoked_by": str(item.get("revoked_by", self.node_id)),
                        "revoked_utc": str(item.get("revoked_utc", _utc_now_iso())),
                        "issuer_org_id": str(item.get("issuer_org_id", self.org_id)),
                    }
                )

            if lamport_seq is None:
                self._outgoing_lamport_seq += 1
                eff_seq = self._outgoing_lamport_seq
            else:
                if not _is_int_not_bool(lamport_seq) or lamport_seq < 1:
                    raise FederationValidationError("INVALID_LAMPORT_SEQ", "lamport_seq must be >= 1.")
                eff_seq = int(lamport_seq)
                self._outgoing_lamport_seq = max(self._outgoing_lamport_seq, eff_seq)

            eff_nonce = (nonce or secrets.token_hex(16)).strip()
            if not eff_nonce:
                raise FederationValidationError("INVALID_NONCE", "Gossip nonce must be non-empty.")
            ts = issued_at_utc or _utc_now_iso()
            gossip_id = f"GOSSIP-{uuid.uuid4().hex[:12]}"
            pub_b64 = _b64_encode(self.signer.public_key)

            env = CRLGossipEnvelope(
                schema=FEDERATION_CRL_GOSSIP_SCHEMA,
                gossip_id=gossip_id,
                sender_node_id=self.node_id,
                sender_key_id=self.signer.key_id,
                sender_public_key_b64=pub_b64,
                lamport_seq=eff_seq,
                issued_at_utc=ts,
                nonce=eff_nonce,
                revocations=normalized_revs,
                signature_b64="",
            )
            env.signature_b64 = _b64_encode(
                self.signer.sign(canonical_json_bytes(env.signing_body()))
            )
            return env

    def ingest_crl_gossip(
        self,
        envelope: CRLGossipEnvelope | dict[str, Any],
        *,
        now_utc: datetime | None = None,
        max_age_seconds: int = DEFAULT_GOSSIP_MAX_AGE_SECONDS,
        max_clock_skew_seconds: int = DEFAULT_GOSSIP_MAX_CLOCK_SKEW_SECONDS,
    ) -> dict[str, Any]:
        try:
            env = (
                envelope
                if isinstance(envelope, CRLGossipEnvelope)
                else CRLGossipEnvelope.from_dict(envelope)
            )
        except Exception as exc:
            raise FederationValidationError("INVALID_GOSSIP", f"Malformed CRLGossipEnvelope: {exc}") from exc

        if env.schema != FEDERATION_CRL_GOSSIP_SCHEMA:
            raise FederationValidationError("INVALID_GOSSIP", f"Unsupported CRL gossip schema: {env.schema!r}")

        with self._lock:
            peer = self.get_peer(env.sender_node_id)
            if peer is None:
                raise FederationAuthError(
                    "UNTRUSTED_NODE",
                    f"Gossip sender '{env.sender_node_id}' is not an ENROLLED peer.",
                )
            if peer.status == "QUARANTINED":
                raise FederationConflictError(
                    "PEER_BLOCKED",
                    f"Gossip sender '{env.sender_node_id}' is QUARANTINED and blocked from CRL gossip.",
                )
            if peer.status != "ENROLLED":
                raise FederationAuthError(
                    "UNTRUSTED_NODE",
                    f"Gossip sender '{env.sender_node_id}' is not an ENROLLED peer.",
                )
            if env.sender_public_key_b64 != peer.public_key_b64:
                raise FederationAuthError(
                    "INVALID_SIGNATURE",
                    f"Gossip sender_public_key_b64 does not match pinned key for '{env.sender_node_id}'.",
                )

            try:
                pub_bytes = _b64_decode(peer.public_key_b64)
                sig_bytes = _b64_decode(env.signature_b64)
                if not Ed25519KeyPair.verify(pub_bytes, canonical_json_bytes(env.signing_body()), sig_bytes):
                    raise FederationAuthError("INVALID_SIGNATURE", "CRL gossip Ed25519 signature invalid.")
            except FederationAuthError:
                raise
            except Exception as exc:
                raise FederationAuthError("INVALID_SIGNATURE", f"CRL gossip signature decode failed: {exc}") from exc

            # Timestamp freshness & skew window
            try:
                issued_dt = _parse_iso_utc(env.issued_at_utc)
            except Exception as exc:
                raise FederationValidationError("INVALID_TIMESTAMP", f"Invalid gossip issued_at_utc: {exc}") from exc

            now = _normalize_utc(now_utc) if now_utc is not None else _utc_now()
            if issued_dt > now + timedelta(seconds=max_clock_skew_seconds) or (
                now - issued_dt
            ) > timedelta(seconds=max_age_seconds):
                raise FederationConflictError(
                    "STALE_OR_FUTURE_TIMESTAMP",
                    f"Gossip timestamp '{env.issued_at_utc}' is outside freshness window.",
                )

            # Anti-replay: (gossip_id), (sender_node_id, nonce), and monotonic lamport_seq >= 1
            if not env.nonce.strip():
                raise FederationValidationError("INVALID_NONCE", "Gossip nonce must be non-empty.")

            assert self._conn is not None
            dup_id = self._conn.execute(
                "SELECT 1 FROM federation_crl_gossip_log WHERE gossip_id = ?",
                (env.gossip_id,),
            ).fetchone()
            if dup_id is not None:
                raise FederationConflictError(
                    "REPLAY_DETECTED",
                    f"Duplicate gossip_id '{env.gossip_id}' rejected.",
                )

            dup_nonce = self._conn.execute(
                "SELECT 1 FROM federation_crl_gossip_log WHERE sender_node_id = ? AND nonce = ?",
                (env.sender_node_id, env.nonce),
            ).fetchone()
            if dup_nonce is not None:
                raise FederationConflictError(
                    "REPLAY_DETECTED",
                    f"Replayed gossip nonce '{env.nonce}' from '{env.sender_node_id}' rejected.",
                )

            max_row = self._conn.execute(
                "SELECT MAX(lamport_seq) FROM federation_crl_gossip_log WHERE sender_node_id = ?",
                (env.sender_node_id,),
            ).fetchone()
            prev_max_seq = int(max_row[0]) if (max_row is not None and max_row[0] is not None) else 0
            if env.lamport_seq < 1 or env.lamport_seq <= prev_max_seq:
                raise FederationConflictError(
                    "STALE_SEQUENCE_REPLAY",
                    f"Gossip lamport_seq={env.lamport_seq} must be >= 1 and > prior max {prev_max_seq}.",
                )

            # Validate all revocation entries before applying any (atomicity)
            validated: list[tuple[str, str, str, str, str]] = []
            for item in env.revocations:
                if not isinstance(item, dict):
                    raise FederationValidationError("INVALID_REVOCATION", "Revocation item must be a dict.")
                kind = str(item.get("kind", "")).strip()
                target_id = str(item.get("target_id", "")).strip()
                if kind not in _VALID_GOSSIP_KINDS or not target_id:
                    raise FederationValidationError(
                        "INVALID_REVOCATION",
                        f"Invalid revocation entry kind={kind!r}, target_id={target_id!r}.",
                    )
                reason = str(item.get("reason", "revoked_by_federation"))
                revoked_by = str(item.get("revoked_by", env.sender_node_id))
                issuer_org_id = str(item.get("issuer_org_id", peer.org_id))
                validated.append((kind, target_id, reason, revoked_by, issuer_org_id))

            applied: list[dict[str, Any]] = []
            for kind, target_id, reason, revoked_by, issuer_org_id in validated:
                if kind == "claim":
                    entry = self.claim_crl.revoke_claim(
                        target_id,
                        reason=reason,
                        revoked_by=revoked_by,
                        issuer_org_id=issuer_org_id,
                    )
                    applied.append(entry)
                elif kind == "key":
                    entry = self.claim_crl.revoke_key(
                        target_id,
                        reason=reason,
                        revoked_by=revoked_by,
                        issuer_org_id=issuer_org_id,
                    )
                    applied.append(entry)
                elif kind == "delegation_token":
                    self._federation_revoked_tokens[target_id] = {
                        "kind": "delegation_token",
                        "target_id": target_id,
                        "reason": reason,
                        "revoked_by": revoked_by,
                        "issuer_org_id": issuer_org_id,
                        "revoked_utc": _utc_now_iso(),
                    }
                    if self.delegation_manager is not None:
                        rev_res = self.delegation_manager.revoke_token(
                            target_id,
                            reason=reason,
                            revoked_by=revoked_by,
                        )
                        applied.append({"kind": "delegation_token", **rev_res})
                    else:
                        applied.append(dict(self._federation_revoked_tokens[target_id]))
                elif kind in _CONTROL_GOSSIP_KINDS:
                    entry = self.record_control_revocation(
                        kind=kind,
                        target_id=target_id,
                        reason=reason,
                        revoked_by=revoked_by,
                        issuer_org_id=issuer_org_id,
                        commit=False,
                    )
                    applied.append(entry)

            payload_sha = sha256_hex(canonical_json_bytes(env.signing_body()))
            self._conn.execute(
                """
                INSERT INTO federation_crl_gossip_log (
                    gossip_id, sender_node_id, lamport_seq, nonce, issued_at_utc, payload_sha256, received_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    env.gossip_id,
                    env.sender_node_id,
                    env.lamport_seq,
                    env.nonce,
                    env.issued_at_utc,
                    payload_sha,
                    _utc_now_iso(),
                ),
            )
            self._conn.commit()

            self._safe_append_ledger(
                {
                    "event": "federation_crl_gossip_applied",
                    "status": "VERIFIED",
                    "gossip_id": env.gossip_id,
                    "sender_node_id": env.sender_node_id,
                    "lamport_seq": env.lamport_seq,
                    "applied_count": len(applied),
                    "payload_sha256": payload_sha,
                    "autonomous_action_executed": False,
                }
            )

            return {
                "accepted": True,
                "gossip_id": env.gossip_id,
                "sender_node_id": env.sender_node_id,
                "lamport_seq": env.lamport_seq,
                "applied_count": len(applied),
                "applied": applied,
            }

    def is_token_revoked(self, token_id: str) -> bool:
        with self._lock:
            if token_id in self._federation_revoked_tokens:
                return True
            if self.delegation_manager is not None:
                revoked, _ = self.delegation_manager.is_revoked(token_id)
                return revoked
            return False

    def is_probe_revoked(self, target_id: str) -> bool:
        clean_id = str(target_id).strip()
        if not clean_id:
            return False
        with self._lock:
            if ("probe", clean_id) in self._revoked_controls:
                return True
            if self._storage is not None:
                rec = self._storage.get_record(
                    "federation_revoked_controls",
                    self._eff_tenant(),
                    f"probe:{clean_id}",
                )
                if rec is not None:
                    self._revoked_controls[("probe", clean_id)] = dict(rec)
                    return True
            if self._conn is not None:
                row = self._conn.execute(
                    "SELECT 1 FROM federation_revoked_controls WHERE kind = 'probe' AND target_id = ?",
                    (clean_id,),
                ).fetchone()
                if row is not None:
                    return True
            return False

    def is_policy_revoked(self, target_id: str) -> bool:
        clean_id = str(target_id).strip()
        if not clean_id:
            return False
        with self._lock:
            if ("policy", clean_id) in self._revoked_controls:
                return True
            if self._storage is not None:
                rec = self._storage.get_record(
                    "federation_revoked_controls",
                    self._eff_tenant(),
                    f"policy:{clean_id}",
                )
                if rec is not None:
                    self._revoked_controls[("policy", clean_id)] = dict(rec)
                    return True
            if self._conn is not None:
                row = self._conn.execute(
                    "SELECT 1 FROM federation_revoked_controls WHERE kind = 'policy' AND target_id = ?",
                    (clean_id,),
                ).fetchone()
                if row is not None:
                    return True
            return False

    def list_revoked_controls(self, kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if kind is not None and kind not in _CONTROL_GOSSIP_KINDS:
                raise FederationValidationError(
                    "INVALID_REVOCATION",
                    f"Unsupported control kind {kind!r}; expected one of {sorted(_CONTROL_GOSSIP_KINDS)}.",
                )
            items = [
                dict(entry)
                for (entry_kind, _), entry in self._revoked_controls.items()
                if kind is None or entry_kind == kind
            ]
            items.sort(key=lambda item: (item["kind"], item["target_id"]))
            return items
