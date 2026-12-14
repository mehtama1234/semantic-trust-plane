from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import re
import secrets
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .agent_runtime import SENSITIVE_KEYS, normalize_traceparent, validate_traceparent
from .crypto_provenance import (
    CosignAttestor,
    Ed25519KeyPair,
    SoftwareRekorLog,
    _b64_decode,
    _b64_encode,
    _dsse_pae,
    canonical_json_bytes,
    sha256_hex,
)
from .engine import SemanticTrustEngine
from .ledger import ReceiptLedger
from .models import Principal, QueryRequest
from .ossie_compiler import verify_attestation
from .tenancy import is_tenant_scoped, resolve_effective_tenant_id
from .warehouse import init_warehouse

# ---------------------------------------------------------------------------
# Canonical Schema Constants & Leakage Scanner
# ---------------------------------------------------------------------------

EXCHANGE_PACKET_SCHEMA = "semantic-trust-plane.okf-exchange.v1"
EXCHANGE_ACCEPTANCE_SCHEMA = "semantic-trust-plane.okf-exchange-acceptance.v1"
EXCHANGE_CRL_SCHEMA = "semantic-trust-plane.okf-exchange-crl.v1"
EXCHANGE_PREDICATE_TYPE = "https://semantic-trust-plane.dev/okf-exchange/v1"

FORBIDDEN_EXCHANGE_KEYS: frozenset[str] = SENSITIVE_KEYS | frozenset(
    {
        "rows",
        "raw_rows",
        "tenant_rows",
        "records",
        "compiled_sql",
        "raw_sql",
        "sql",
        "utterance",
        "transcript",
        "supplier_bank_account",
        "personal_phone",
        "vendor_bank_routing",
        "session_token",
        "password_hash",
        "signer_ssn",
        "privileged_memo",
        "foundry_pdk_secret",
        "base_salary_usd",
        "home_address",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_B64_STRICT_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SECRET_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")

_CRYPTO_B64_TRANSPORT_KEYS: frozenset[str] = frozenset(
    {
        "public_key_b64",
        "issuer_public_key_b64",
        "receiver_public_key_b64",
        "receiver_signature_b64",
        "signed_entry_timestamp_b64",
        "log_public_key_b64",
        "signature_b64",
        "sig",
    }
)


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _scan_string_for_pii(text: str, path: str) -> str | None:
    if _HEX64_RE.match(text) or validate_traceparent(text):
        return None
    if _SSN_RE.search(text):
        return f"PII pattern (SSN) detected at {path}"
    if _EMAIL_RE.search(text):
        return f"PII pattern (email) detected at {path}"
    if _PHONE_RE.search(text):
        return f"PII pattern (phone) detected at {path}"
    if _AWS_KEY_RE.search(text):
        return f"Secret pattern (AWS access key) detected at {path}"
    if _SECRET_TOKEN_RE.search(text):
        return f"Secret pattern (API secret token) detected at {path}"
    return None


def scan_packet_for_leakage(
    obj: Any,
    *,
    extra_forbidden_keys: Iterable[str] = (),
    _path: str = "root",
) -> str | None:
    """Recursively scan a packet or payload for forbidden keys, raw rows, SQL, or PII/secrets.

    Returns a descriptive violation string if any leakage is detected; otherwise None.
    """
    forbidden = FORBIDDEN_EXCHANGE_KEYS | {str(k).strip().lower() for k in extra_forbidden_keys if str(k).strip()}

    if isinstance(obj, bytes):
        return f"Raw bytes payload is forbidden at {_path}"

    if isinstance(obj, str):
        return _scan_string_for_pii(obj, _path)

    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            err = scan_packet_for_leakage(
                item,
                extra_forbidden_keys=extra_forbidden_keys,
                _path=f"{_path}[{idx}]",
            )
            if err:
                return err
        return None

    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            k_low = k_str.strip().lower()
            if k_low in forbidden:
                return f"Forbidden key '{k_str}' found at {_path}"

            if isinstance(v, str):
                # Check if a metric/field name itself embeds PII patterns
                k_err = _scan_string_for_pii(k_str, f"{_path}.<key:{k_str}>")
                if k_err:
                    return k_err

                # Cryptographic key/signature transport fields are validated base64 blobs
                if k_low in _CRYPTO_B64_TRANSPORT_KEYS and _B64_STRICT_RE.match(v) and len(v) % 4 == 0:
                    continue

                # DSSE base64-encoded JSON payload: exempt ONLY at exact path root.cosign.dsse_envelope.payload
                if _path == "root.cosign.dsse_envelope" and k_low == "payload" and _B64_STRICT_RE.match(v) and len(v) % 4 == 0:
                    try:
                        decoded = base64.b64decode(v.encode("ascii"), validate=True).decode("utf-8")
                        parsed = json.loads(decoded)
                        if isinstance(parsed, (dict, list)):
                            inner_err = scan_packet_for_leakage(
                                parsed,
                                extra_forbidden_keys=extra_forbidden_keys,
                                _path=f"{_path}.{k_str}(decoded)",
                            )
                            if inner_err:
                                return inner_err
                            continue
                    except Exception:
                        pass

                # Outside cosign.dsse_envelope.payload, if a "payload" field is base64-encoded,
                # inspect the decoded text/JSON as well so encoded PII cannot bypass scanning.
                if k_low == "payload" and _B64_STRICT_RE.match(v) and len(v) % 4 == 0:
                    try:
                        decoded = base64.b64decode(v.encode("ascii"), validate=True).decode("utf-8")
                        try:
                            parsed = json.loads(decoded)
                            inner_err = scan_packet_for_leakage(
                                parsed,
                                extra_forbidden_keys=extra_forbidden_keys,
                                _path=f"{_path}.{k_str}(decoded)",
                            )
                        except Exception:
                            inner_err = _scan_string_for_pii(decoded, f"{_path}.{k_str}(decoded)")
                        if inner_err:
                            return inner_err
                    except Exception:
                        pass

                v_err = _scan_string_for_pii(v, f"{_path}.{k_str}")
                if v_err:
                    return v_err
            else:
                k_err = _scan_string_for_pii(k_str, f"{_path}.<key:{k_str}>")
                if k_err:
                    return k_err
                v_err = scan_packet_for_leakage(
                    v,
                    extra_forbidden_keys=extra_forbidden_keys,
                    _path=f"{_path}.{k_str}",
                )
                if v_err:
                    return v_err
        return None

    return None


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

AssertionOp = Literal[">=", ">", "<=", "<", "==", "!="]
DisclosureMode = Literal["threshold_only", "aggregate_and_threshold"]

_VALID_ASSERTION_OPS: frozenset[str] = frozenset({">=", ">", "<=", "<", "==", "!="})
_VALID_DISCLOSURE_MODES: frozenset[str] = frozenset({"threshold_only", "aggregate_and_threshold"})


@dataclass(frozen=True)
class ClaimAssertion:
    metric: str
    op: AssertionOp
    threshold: float | int | str | bool
    satisfied: bool
    unit: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric": self.metric,
            "op": self.op,
            "threshold": self.threshold,
            "satisfied": self.satisfied,
            "unit": self.unit,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ClaimAssertion:
        op = str(data["op"])
        if op not in _VALID_ASSERTION_OPS:
            raise ValueError(f"Unsupported assertion operator: {op!r}")
        return cls(
            metric=str(data["metric"]),
            op=op,  # type: ignore[arg-type]
            threshold=data["threshold"],
            satisfied=bool(data["satisfied"]),
            unit=str(data.get("unit", "")),
        )


@dataclass(frozen=True)
class MerkleProofStep:
    position: Literal["left", "right"]
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {"position": self.position, "hash": self.hash}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleProofStep:
        pos = str(data["position"])
        if pos not in ("left", "right"):
            raise ValueError(f"Invalid Merkle proof step position: {pos!r}")
        return cls(position=pos, hash=str(data["hash"]))  # type: ignore[arg-type]


@dataclass(frozen=True)
class MerkleInclusionProof:
    leaf_hash: str
    leaf_index: int
    tree_size: int
    merkle_root: str
    siblings: tuple[MerkleProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_hash": self.leaf_hash,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "merkle_root": self.merkle_root,
            "siblings": [s.to_dict() for s in self.siblings],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleInclusionProof:
        siblings = tuple(MerkleProofStep.from_dict(s) for s in data.get("siblings", []))
        return cls(
            leaf_hash=str(data["leaf_hash"]),
            leaf_index=int(data["leaf_index"]),
            tree_size=int(data["tree_size"]),
            merkle_root=str(data["merkle_root"]),
            siblings=siblings,
        )


@dataclass(frozen=True)
class BilateralCountersignature:
    schema: str
    claim_id: str
    packet_sha256: str
    issuer_org_id: str
    issuer_merkle_root: str
    receiver_org_id: str
    receiver_key_id: str
    receiver_public_key_b64: str
    receiver_signature_b64: str
    receiver_receipt_index: int
    receiver_receipt_hash: str
    receiver_merkle_root: str
    accepted_at_utc: str
    acceptance_note: str = ""
    issuer_countersign_receipt_index: int | None = None
    issuer_countersign_receipt_hash: str | None = None
    issuer_updated_merkle_root: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "claim_id": self.claim_id,
            "packet_sha256": self.packet_sha256,
            "issuer_org_id": self.issuer_org_id,
            "issuer_merkle_root": self.issuer_merkle_root,
            "receiver_org_id": self.receiver_org_id,
            "receiver_key_id": self.receiver_key_id,
            "receiver_public_key_b64": self.receiver_public_key_b64,
            "receiver_signature_b64": self.receiver_signature_b64,
            "receiver_receipt_index": self.receiver_receipt_index,
            "receiver_receipt_hash": self.receiver_receipt_hash,
            "receiver_merkle_root": self.receiver_merkle_root,
            "accepted_at_utc": self.accepted_at_utc,
            "acceptance_note": self.acceptance_note,
            "issuer_countersign_receipt_index": self.issuer_countersign_receipt_index,
            "issuer_countersign_receipt_hash": self.issuer_countersign_receipt_hash,
            "issuer_updated_merkle_root": self.issuer_updated_merkle_root,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BilateralCountersignature:
        idx_raw = data.get("issuer_countersign_receipt_index")
        return cls(
            schema=str(data["schema"]),
            claim_id=str(data["claim_id"]),
            packet_sha256=str(data["packet_sha256"]),
            issuer_org_id=str(data["issuer_org_id"]),
            issuer_merkle_root=str(data["issuer_merkle_root"]),
            receiver_org_id=str(data["receiver_org_id"]),
            receiver_key_id=str(data["receiver_key_id"]),
            receiver_public_key_b64=str(data["receiver_public_key_b64"]),
            receiver_signature_b64=str(data["receiver_signature_b64"]),
            receiver_receipt_index=int(data["receiver_receipt_index"]),
            receiver_receipt_hash=str(data["receiver_receipt_hash"]),
            receiver_merkle_root=str(data["receiver_merkle_root"]),
            accepted_at_utc=str(data["accepted_at_utc"]),
            acceptance_note=str(data.get("acceptance_note", "")),
            issuer_countersign_receipt_index=int(idx_raw) if idx_raw is not None else None,
            issuer_countersign_receipt_hash=(
                str(data["issuer_countersign_receipt_hash"])
                if data.get("issuer_countersign_receipt_hash") is not None
                else None
            ),
            issuer_updated_merkle_root=(
                str(data["issuer_updated_merkle_root"])
                if data.get("issuer_updated_merkle_root") is not None
                else None
            ),
        )


@dataclass
class VerifiableClaimPacket:
    schema: str
    claim_id: str
    issuer_org_id: str
    audience_org_id: str
    concept_id: str
    okf_sha256: str
    ossie_sha256: str
    epistemic_class: str
    claimed_epistemic_class: str
    disclosure_mode: DisclosureMode
    disclosed_aggregates: dict[str, float | int | str | bool]
    assertions: list[ClaimAssertion]
    merkle_proof: MerkleInclusionProof
    issued_at_utc: str
    expires_at_utc: str
    ttl_seconds: int
    nonce: str
    traceparent: str
    issuer_key_id: str
    issuer_public_key_b64: str
    cosign: dict[str, Any]
    packet_sha256: str
    zero_raw_tenant_rows: bool = True
    zero_pii: bool = True
    countersignature: BilateralCountersignature | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "claim_id": self.claim_id,
            "issuer_org_id": self.issuer_org_id,
            "audience_org_id": self.audience_org_id,
            "concept_id": self.concept_id,
            "okf_sha256": self.okf_sha256,
            "ossie_sha256": self.ossie_sha256,
            "epistemic_class": self.epistemic_class,
            "claimed_epistemic_class": self.claimed_epistemic_class,
            "disclosure_mode": self.disclosure_mode,
            "disclosed_aggregates": dict(self.disclosed_aggregates),
            "assertions": [a.to_dict() for a in self.assertions],
            "merkle_proof": self.merkle_proof.to_dict(),
            "issued_at_utc": self.issued_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "ttl_seconds": self.ttl_seconds,
            "nonce": self.nonce,
            "traceparent": self.traceparent,
            "issuer_key_id": self.issuer_key_id,
            "issuer_public_key_b64": self.issuer_public_key_b64,
            "zero_raw_tenant_rows": self.zero_raw_tenant_rows,
            "zero_pii": self.zero_pii,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["cosign"] = copy.deepcopy(self.cosign)
        out["packet_sha256"] = self.packet_sha256
        out["countersignature"] = self.countersignature.to_dict() if self.countersignature is not None else None
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerifiableClaimPacket:
        dmode = str(data["disclosure_mode"])
        if dmode not in _VALID_DISCLOSURE_MODES:
            raise ValueError(f"Unsupported disclosure_mode: {dmode!r}")
        raw_aggs = data.get("disclosed_aggregates")
        if not isinstance(raw_aggs, dict):
            raise ValueError("disclosed_aggregates must be a dict")
        raw_assertions = data.get("assertions")
        if not isinstance(raw_assertions, list):
            raise ValueError("assertions must be a list")
        cs_raw = data.get("countersignature")
        return cls(
            schema=str(data["schema"]),
            claim_id=str(data["claim_id"]),
            issuer_org_id=str(data["issuer_org_id"]),
            audience_org_id=str(data["audience_org_id"]),
            concept_id=str(data["concept_id"]),
            okf_sha256=str(data["okf_sha256"]),
            ossie_sha256=str(data["ossie_sha256"]),
            epistemic_class=str(data["epistemic_class"]),
            claimed_epistemic_class=str(data["claimed_epistemic_class"]),
            disclosure_mode=dmode,  # type: ignore[arg-type]
            disclosed_aggregates=dict(raw_aggs),
            assertions=[ClaimAssertion.from_dict(a) for a in raw_assertions],
            merkle_proof=MerkleInclusionProof.from_dict(data["merkle_proof"]),
            issued_at_utc=str(data["issued_at_utc"]),
            expires_at_utc=str(data["expires_at_utc"]),
            ttl_seconds=int(data["ttl_seconds"]),
            nonce=str(data["nonce"]),
            traceparent=str(data["traceparent"]),
            issuer_key_id=str(data["issuer_key_id"]),
            issuer_public_key_b64=str(data["issuer_public_key_b64"]),
            cosign=copy.deepcopy(data["cosign"]),
            packet_sha256=str(data["packet_sha256"]),
            zero_raw_tenant_rows=bool(data.get("zero_raw_tenant_rows", False)),
            zero_pii=bool(data.get("zero_pii", False)),
            countersignature=BilateralCountersignature.from_dict(cs_raw) if cs_raw is not None else None,
        )


@dataclass(frozen=True)
class ClaimVerificationResult:
    valid: bool
    claim_id: str
    status: Literal[
        "VERIFIED",
        "DENIED",
        "EXPIRED",
        "REVOKED",
        "TAMPERED",
        "EPISTEMIC_BLOCKED",
        "LEAKAGE_BLOCKED",
    ]
    reason: str
    checks: list[str]
    packet_sha256: str
    issuer_org_id: str = ""
    concept_id: str = ""
    epistemic_class: str = ""
    bilateral_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "claim_id": self.claim_id,
            "status": self.status,
            "reason": self.reason,
            "checks": list(self.checks),
            "packet_sha256": self.packet_sha256,
            "issuer_org_id": self.issuer_org_id,
            "concept_id": self.concept_id,
            "epistemic_class": self.epistemic_class,
            "bilateral_verified": self.bilateral_verified,
        }


# ---------------------------------------------------------------------------
# Merkle Inclusion Proofs (Compatible with ReceiptLedger.compute_merkle_root)
# ---------------------------------------------------------------------------


def build_ledger_merkle_proof(entries: list[dict[str, Any]], leaf_index: int) -> MerkleInclusionProof:
    """Build a binary SHA-256 Merkle inclusion proof compatible with ReceiptLedger._compute_merkle_root_locked."""
    if not entries:
        raise ValueError("Cannot build Merkle inclusion proof for an empty ledger")
    level = [str(e["entry_hash"]) for e in entries]
    tree_size = len(level)
    if leaf_index < 0 or leaf_index >= tree_size:
        raise IndexError(f"leaf_index {leaf_index} out of range for tree_size {tree_size}")

    leaf_hash = level[leaf_index]
    siblings: list[MerkleProofStep] = []
    idx = leaf_index

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if idx % 2 == 0:
            siblings.append(MerkleProofStep(position="right", hash=level[idx + 1]))
        else:
            siblings.append(MerkleProofStep(position="left", hash=level[idx - 1]))

        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
        idx //= 2

    return MerkleInclusionProof(
        leaf_hash=leaf_hash,
        leaf_index=leaf_index,
        tree_size=tree_size,
        merkle_root=level[0],
        siblings=tuple(siblings),
    )


def verify_ledger_merkle_proof(proof: MerkleInclusionProof) -> bool:
    """Verify a binary SHA-256 Merkle inclusion proof against its claimed merkle_root."""
    if proof.tree_size <= 0 or proof.leaf_index < 0 or proof.leaf_index >= proof.tree_size:
        return False
    if not _HEX64_RE.match(proof.leaf_hash) or not _HEX64_RE.match(proof.merkle_root):
        return False

    expected_steps = 0 if proof.tree_size == 1 else math.ceil(math.log2(proof.tree_size))
    if len(proof.siblings) != expected_steps:
        return False

    cur = proof.leaf_hash
    idx = proof.leaf_index
    for step in proof.siblings:
        expected_pos = "right" if idx % 2 == 0 else "left"
        if step.position != expected_pos or not _HEX64_RE.match(step.hash):
            return False
        if step.position == "right":
            combined = (cur + step.hash).encode("utf-8")
        else:
            combined = (step.hash + cur).encode("utf-8")
        cur = hashlib.sha256(combined).hexdigest()
        idx //= 2

    if idx != 0:
        return False

    return cur == proof.merkle_root


# ---------------------------------------------------------------------------
# Claim Revocation List (CRL)
# ---------------------------------------------------------------------------


class ClaimRevocationList:
    """Thread-safe Claim & Key Revocation List with optional SQLite or shared HA StorageBackend persistence."""

    _COLLECTION = "claim_crl"

    def __init__(
        self,
        sqlite_path: Path | None = None,
        *,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._sqlite_path = sqlite_path
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._conn: sqlite3.Connection | None = None
        self._entries: dict[str, dict[str, Any]] = {}
        self._tenant_entries: dict[str, dict[str, dict[str, Any]]] = {}

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(sqlite_path), check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS claim_crl (
                    revocation_key TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    issuer_org_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    revoked_utc TEXT NOT NULL,
                    revoked_by TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT revocation_key, kind, target_id, issuer_org_id, reason, revoked_utc, revoked_by FROM claim_crl"
            ).fetchall()
            for r in rows:
                entry = {
                    "revocation_key": str(r[0]),
                    "kind": str(r[1]),
                    "target_id": str(r[2]),
                    "issuer_org_id": str(r[3]),
                    "reason": str(r[4]),
                    "revoked_utc": str(r[5]),
                    "revoked_by": str(r[6]),
                    "tenant_id": "default",
                }
                self._entries[str(r[0])] = entry
                self._tenant_entries.setdefault("default", {})[str(r[0])] = entry

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _sync_storage_tenant_locked(self, eff_tenant: str) -> dict[str, dict[str, Any]]:
        bucket = self._tenant_entries.setdefault(eff_tenant, {})
        if self._storage is not None:
            for raw in self._storage.list_records(self._COLLECTION, eff_tenant):
                rk = str(raw.get("revocation_key", ""))
                if rk:
                    bucket[rk] = dict(raw)
        return bucket

    def _upsert_revocation(
        self,
        *,
        kind: Literal["claim", "key"],
        target_id: str,
        issuer_org_id: str,
        reason: str,
        revoked_by: str,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        target_norm = str(target_id).strip()
        if not target_norm:
            raise ValueError(f"{kind} id cannot be empty")
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        rev_key = f"{kind}:{target_norm}"
        entry = {
            "revocation_key": rev_key,
            "kind": kind,
            "target_id": target_norm,
            "issuer_org_id": str(issuer_org_id),
            "reason": str(reason),
            "revoked_utc": _utc_now_iso(),
            "revoked_by": str(revoked_by),
            "tenant_id": eff_tenant,
        }
        with self._lock:
            self._tenant_entries.setdefault(eff_tenant, {})[rev_key] = entry
            if not is_tenant_scoped(tenant_id or self._tenant_id) or eff_tenant == "default":
                self._entries[rev_key] = entry
            if self._storage is not None:
                self._storage.put_record(self._COLLECTION, eff_tenant, rev_key, entry)
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO claim_crl (revocation_key, kind, target_id, issuer_org_id, reason, revoked_utc, revoked_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(revocation_key) DO UPDATE SET
                        issuer_org_id = excluded.issuer_org_id,
                        reason = excluded.reason,
                        revoked_utc = excluded.revoked_utc,
                        revoked_by = excluded.revoked_by
                    """,
                    (
                        entry["revocation_key"],
                        entry["kind"],
                        entry["target_id"],
                        entry["issuer_org_id"],
                        entry["reason"],
                        entry["revoked_utc"],
                        entry["revoked_by"],
                    ),
                )
                self._conn.commit()
        return dict(entry)

    def revoke_claim(
        self,
        claim_id: str,
        *,
        reason: str = "revoked_by_issuer",
        revoked_by: str = "issuer",
        issuer_org_id: str = "",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        return self._upsert_revocation(
            kind="claim",
            target_id=claim_id,
            issuer_org_id=issuer_org_id,
            reason=reason,
            revoked_by=revoked_by,
            tenant_id=tenant_id,
        )

    def revoke_key(
        self,
        key_id: str,
        *,
        reason: str = "key_compromised",
        revoked_by: str = "issuer",
        issuer_org_id: str = "",
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        return self._upsert_revocation(
            kind="key",
            target_id=key_id,
            issuer_org_id=issuer_org_id,
            reason=reason,
            revoked_by=revoked_by,
            tenant_id=tenant_id,
        )

    def is_revoked(
        self,
        claim_id: str,
        key_id: str | None = None,
        *,
        tenant_id: str | None = None,
    ) -> tuple[bool, str | None]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if scoped or self._storage is not None:
                bucket = self._sync_storage_tenant_locked(eff_tenant)
            else:
                bucket = self._entries
            claim_entry = bucket.get(f"claim:{claim_id}")
            if claim_entry is not None:
                return True, f"Claim '{claim_id}' revoked: {claim_entry['reason']}"
            if key_id:
                key_entry = bucket.get(f"key:{key_id}")
                if key_entry is not None:
                    return True, f"Issuer key '{key_id}' revoked: {key_entry['reason']}"
            return False, None

    def list_revocations(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if scoped or self._storage is not None:
                bucket = self._sync_storage_tenant_locked(eff_tenant)
            else:
                bucket = self._entries
            return [dict(bucket[k]) for k in sorted(bucket)]

    def export_signed_crl(self, signer: Ed25519KeyPair, *, tenant_id: str | None = None) -> dict[str, Any]:
        body = {
            "schema": EXCHANGE_CRL_SCHEMA,
            "exported_at_utc": _utc_now_iso(),
            "revocations": self.list_revocations(tenant_id=tenant_id),
        }
        sig = signer.sign(canonical_json_bytes(body))
        return {
            **body,
            "signer_key_id": signer.key_id,
            "signer_public_key_b64": _b64_encode(signer.public_key),
            "signature_b64": _b64_encode(sig),
        }

    @staticmethod
    def verify_signed_crl(crl_doc: dict[str, Any], pinned_public_key_b64: str) -> bool:
        try:
            if crl_doc.get("schema") != EXCHANGE_CRL_SCHEMA:
                return False
            if str(crl_doc.get("signer_public_key_b64", "")) != pinned_public_key_b64:
                return False
            body = {
                "schema": crl_doc["schema"],
                "exported_at_utc": crl_doc["exported_at_utc"],
                "revocations": crl_doc["revocations"],
            }
            pub = _b64_decode(pinned_public_key_b64)
            sig = _b64_decode(str(crl_doc["signature_b64"]))
            return Ed25519KeyPair.verify(pub, canonical_json_bytes(body), sig)
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Internal Helpers for Assertions & Signatures
# ---------------------------------------------------------------------------


def _evaluate_assertion(
    raw_assertion: dict[str, Any] | ClaimAssertion,
    metrics: dict[str, float | int | str | bool],
) -> ClaimAssertion:
    if isinstance(raw_assertion, ClaimAssertion):
        metric = raw_assertion.metric
        op = raw_assertion.op
        threshold = raw_assertion.threshold
        unit = raw_assertion.unit
    elif isinstance(raw_assertion, dict):
        if "metric" not in raw_assertion or "op" not in raw_assertion or "threshold" not in raw_assertion:
            raise ValueError("Each assertion must specify 'metric', 'op', and 'threshold'")
        metric = str(raw_assertion["metric"])
        op_raw = str(raw_assertion["op"])
        if op_raw not in _VALID_ASSERTION_OPS:
            raise ValueError(f"Unsupported assertion operator: {op_raw!r}")
        op = op_raw  # type: ignore[assignment]
        threshold = raw_assertion["threshold"]
        unit = str(raw_assertion.get("unit", ""))
    else:
        raise ValueError("Assertion entries must be dicts or ClaimAssertion instances")

    if not isinstance(threshold, (int, float, str, bool)):
        raise ValueError(f"Assertion threshold for '{metric}' must be scalar (int, float, str, bool)")
    if isinstance(threshold, float) and not math.isfinite(threshold):
        raise ValueError(f"NON_FINITE_METRIC: non-finite float threshold for '{metric}' is forbidden")

    if metric not in metrics:
        raise ValueError(f"ASSERTION_FAILED: metric '{metric}' not available for assertion evaluation")

    actual = metrics[metric]
    if actual is None:
        raise ValueError(f"ASSERTION_FAILED: metric '{metric}' is None")
    if isinstance(actual, float) and not math.isfinite(actual):
        raise ValueError(f"NON_FINITE_METRIC: non-finite float metric '{metric}' is forbidden")

    # Reject bool vs numeric conflation (bool subclasses int in Python)
    is_actual_bool = isinstance(actual, bool)
    is_thresh_bool = isinstance(threshold, bool)
    if is_actual_bool != is_thresh_bool:
        raise ValueError(f"ASSERTION_FAILED: incompatible types for metric '{metric}' ({type(actual).__name__} vs {type(threshold).__name__})")

    if is_actual_bool or isinstance(actual, str) or isinstance(threshold, str):
        if op == "==":
            ok = actual == threshold
        elif op == "!=":
            ok = actual != threshold
        elif isinstance(actual, str) and isinstance(threshold, str):
            if op == ">=":
                ok = actual >= threshold
            elif op == ">":
                ok = actual > threshold
            elif op == "<=":
                ok = actual <= threshold
            else:
                ok = actual < threshold
        else:
            raise ValueError(f"ASSERTION_FAILED: operator '{op}' invalid for metric '{metric}'")
    else:
        a_num = float(actual)
        t_num = float(threshold)
        if op == ">=":
            ok = a_num >= t_num
        elif op == ">":
            ok = a_num > t_num
        elif op == "<=":
            ok = a_num <= t_num
        elif op == "<":
            ok = a_num < t_num
        elif op == "==":
            ok = a_num == t_num
        else:
            ok = a_num != t_num

    if not ok:
        raise ValueError(
            f"ASSERTION_FAILED: assertion '{metric} {op} {threshold}' failed (actual={actual})"
        )

    return ClaimAssertion(
        metric=metric,
        op=op,
        threshold=threshold,
        satisfied=True,
        unit=unit,
    )


def _find_non_finite_float(obj: Any, _path: str = "root") -> str | None:
    if isinstance(obj, float) and not math.isfinite(obj):
        return f"Non-finite float ({obj!r}) detected at {_path}"
    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            err = _find_non_finite_float(item, f"{_path}[{idx}]")
            if err:
                return err
    elif isinstance(obj, dict):
        for k, v in obj.items():
            err = _find_non_finite_float(v, f"{_path}.{k}")
            if err:
                return err
    return None


def _acceptance_signing_bytes(
    *,
    schema: str,
    claim_id: str,
    packet_sha256: str,
    issuer_org_id: str,
    issuer_merkle_root: str,
    receiver_org_id: str,
    receiver_key_id: str,
    accepted_at_utc: str,
    acceptance_note: str,
) -> bytes:
    return canonical_json_bytes(
        {
            "schema": schema,
            "claim_id": claim_id,
            "packet_sha256": packet_sha256,
            "issuer_org_id": issuer_org_id,
            "issuer_merkle_root": issuer_merkle_root,
            "receiver_org_id": receiver_org_id,
            "receiver_key_id": receiver_key_id,
            "accepted_at_utc": accepted_at_utc,
            "acceptance_note": acceptance_note,
        }
    )


def _emit_exchange_telemetry(
    telemetry: Any | None,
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
    if telemetry is None:
        return
    fn = getattr(telemetry, "record_exchange_event", None)
    if callable(fn):
        fn(
            event=event,
            status=status,
            claim_id=claim_id,
            concept_id=concept_id,
            issuer_org_id=issuer_org_id,
            audience_org_id=audience_org_id,
            violation_code=violation_code,
            latency_ms=latency_ms,
            traceparent=traceparent,
        )


# ---------------------------------------------------------------------------
# ClaimIssuer
# ---------------------------------------------------------------------------


class ClaimIssuer:
    """Issues zero-leakage, Ed25519 + Cosign DSSE + Merkle verifiable claim packets."""

    def __init__(
        self,
        engine: SemanticTrustEngine | None = None,
        *,
        repo_root: Path | None = None,
        issuer_org_id: str = "org-us",
        signer: Ed25519KeyPair | None = None,
        ledger: ReceiptLedger | None = None,
        cosign_attestor: CosignAttestor | None = None,
        crl: ClaimRevocationList | None = None,
        telemetry: Any | None = None,
    ) -> None:
        if engine is None:
            resolved_root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
            effective_ledger = ledger if ledger is not None else ReceiptLedger()
            engine = SemanticTrustEngine(
                repo_root=resolved_root,
                warehouse_conn=init_warehouse(":memory:"),
                ledger=effective_ledger,
                telemetry=telemetry,
            )
        else:
            effective_ledger = ledger if ledger is not None else engine.ledger

        self.engine = engine
        self.repo_root = engine.repo_root
        self.issuer_org_id = issuer_org_id
        self.ledger = effective_ledger
        self.signer = (
            signer
            if signer is not None
            else Ed25519KeyPair.generate(key_id=f"exchange-issuer:{issuer_org_id}")
        )
        self.cosign_attestor = cosign_attestor if cosign_attestor is not None else CosignAttestor(mode="simulator")
        self.crl = crl if crl is not None else ClaimRevocationList()
        self.telemetry = telemetry if telemetry is not None else engine.telemetry

    def _record_denial(
        self,
        *,
        event: str,
        claim_id: str,
        concept_id: str,
        audience_org_id: str,
        status: str,
        violation_code: str,
        reason: str,
        traceparent: str,
    ) -> None:
        self.ledger.append(
            {
                "event": event,
                "status": status,
                "violation_code": violation_code,
                "claim_id": claim_id,
                "concept_id": concept_id,
                "issuer_org_id": self.issuer_org_id,
                "audience_org_id": audience_org_id,
                "reason": reason,
                "traceparent": traceparent,
                "zero_raw_tenant_rows": True,
                "zero_pii": True,
                "autonomous_action_executed": False,
            }
        )
        _emit_exchange_telemetry(
            self.telemetry,
            event="issue",
            status=status,
            claim_id=claim_id,
            concept_id=concept_id,
            issuer_org_id=self.issuer_org_id,
            audience_org_id=audience_org_id,
            violation_code=violation_code,
            traceparent=traceparent,
        )

    def issue_claim(
        self,
        *,
        principal: Principal | None = None,
        concept_id: str,
        audience_org_id: str,
        assertions: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        disclosed_aggregates: dict[str, float | int | str | bool] | None = None,
        disclosure_mode: DisclosureMode = "aggregate_and_threshold",
        group_by: tuple[str, ...] = (),
        filters: dict[str, str] | None = None,
        requested_epistemic_label: str | None = None,
        ttl_seconds: int = 3600,
        traceparent: str = "",
        raw_rows: list[dict[str, Any]] | None = None,
        extra_metrics: dict[str, float | int | str | bool] | None = None,
    ) -> VerifiableClaimPacket:
        if int(ttl_seconds) < 1:
            raise ValueError("ttl_seconds must be >= 1")
        aud_norm = str(audience_org_id).strip()
        if not aud_norm:
            raise ValueError("audience_org_id must be a non-empty string")
        if disclosure_mode not in _VALID_DISCLOSURE_MODES:
            raise ValueError(f"Unsupported disclosure_mode: {disclosure_mode!r}")

        norm_tp, _ = normalize_traceparent(traceparent)
        claim_id = f"clm-{secrets.token_hex(12)}"

        # Step 2: Fail-closed zero-leakage input check
        if raw_rows:
            reason = "LEAKAGE_BLOCKED: raw_rows cannot be provided or serialized in OKF-Exchange packets"
            self._record_denial(
                event="okf_exchange_denied",
                claim_id=claim_id,
                concept_id=concept_id,
                audience_org_id=aud_norm,
                status="DENIED",
                violation_code="LEAKAGE_BLOCKED",
                reason=reason,
                traceparent=norm_tp,
            )
            raise PermissionError(reason)

        input_scan_target = {
            "disclosed_aggregates": disclosed_aggregates or {},
            "assertions": list(assertions),
            "extra_metrics": extra_metrics or {},
            "filters": filters or {},
            "group_by": list(group_by),
        }
        leak_err = scan_packet_for_leakage(input_scan_target)
        if leak_err is not None:
            reason = f"LEAKAGE_BLOCKED: {leak_err}"
            self._record_denial(
                event="okf_exchange_denied",
                claim_id=claim_id,
                concept_id=concept_id,
                audience_org_id=aud_norm,
                status="DENIED",
                violation_code="LEAKAGE_BLOCKED",
                reason=reason,
                traceparent=norm_tp,
            )
            raise PermissionError(reason)

        # Validate scalar and finite float values in disclosed_aggregates, extra_metrics, and assertions
        for map_name, mapping in (
            ("disclosed_aggregates", disclosed_aggregates or {}),
            ("extra_metrics", extra_metrics or {}),
        ):
            for mk, mv in mapping.items():
                if not isinstance(mv, (int, float, str, bool)):
                    reason = f"LEAKAGE_BLOCKED: non-scalar value in {map_name}['{mk}'] is forbidden"
                    self._record_denial(
                        event="okf_exchange_denied",
                        claim_id=claim_id,
                        concept_id=concept_id,
                        audience_org_id=aud_norm,
                        status="DENIED",
                        violation_code="LEAKAGE_BLOCKED",
                        reason=reason,
                        traceparent=norm_tp,
                    )
                    raise PermissionError(reason)
                if isinstance(mv, float) and not math.isfinite(mv):
                    reason = f"NON_FINITE_METRIC: non-finite float value in {map_name}['{mk}'] is forbidden"
                    self._record_denial(
                        event="okf_exchange_denied",
                        claim_id=claim_id,
                        concept_id=concept_id,
                        audience_org_id=aud_norm,
                        status="DENIED",
                        violation_code="NON_FINITE_METRIC",
                        reason=reason,
                        traceparent=norm_tp,
                    )
                    raise ValueError(reason)

        for raw_a in assertions:
            thresh_val = raw_a.threshold if isinstance(raw_a, ClaimAssertion) else (
                raw_a.get("threshold") if isinstance(raw_a, dict) else None
            )
            if isinstance(thresh_val, float) and not math.isfinite(thresh_val):
                reason = "NON_FINITE_METRIC: non-finite float threshold in assertion is forbidden"
                self._record_denial(
                    event="okf_exchange_denied",
                    claim_id=claim_id,
                    concept_id=concept_id,
                    audience_org_id=aud_norm,
                    status="DENIED",
                    violation_code="NON_FINITE_METRIC",
                    reason=reason,
                    traceparent=norm_tp,
                )
                raise ValueError(reason)

        # Step 3: Resolve OKFConcept from catalog
        catalog = self.engine.load_catalog()
        if concept_id not in catalog:
            reason = f"Unknown OKF concept '{concept_id}'"
            self._record_denial(
                event="okf_exchange_denied",
                claim_id=claim_id,
                concept_id=concept_id,
                audience_org_id=aud_norm,
                status="ABSTAINED",
                violation_code="UNKNOWN_CONCEPT",
                reason=reason,
                traceparent=norm_tp,
            )
            raise KeyError(reason)

        concept = catalog[concept_id]

        # Re-run leakage scan including concept-specific forbidden_fields
        if concept.forbidden_fields:
            concept_leak_err = scan_packet_for_leakage(
                input_scan_target,
                extra_forbidden_keys=concept.forbidden_fields,
            )
            if concept_leak_err is not None:
                reason = f"LEAKAGE_BLOCKED: {concept_leak_err}"
                self._record_denial(
                    event="okf_exchange_denied",
                    claim_id=claim_id,
                    concept_id=concept_id,
                    audience_org_id=aud_norm,
                    status="DENIED",
                    violation_code="LEAKAGE_BLOCKED",
                    reason=reason,
                    traceparent=norm_tp,
                )
                raise PermissionError(reason)

        # Step 4: Verify OKF <-> Ossie SHA-256 attestation
        att_check, ossie_model = verify_attestation(concept, self.engine.repo_root)
        if not att_check.verified or ossie_model is None:
            reason = f"DRIFT_BLOCKED: {att_check.reason}"
            self._record_denial(
                event="okf_exchange_denied",
                claim_id=claim_id,
                concept_id=concept_id,
                audience_org_id=aud_norm,
                status="DRIFT_BLOCKED",
                violation_code="DRIFT_BLOCKED",
                reason=reason,
                traceparent=norm_tp,
            )
            raise PermissionError(reason)

        # Step 5: Epistemic Guard (fail-closed)
        if requested_epistemic_label is not None:
            req_lbl = requested_epistemic_label.strip().lower()
            if req_lbl == "measured" and concept.epistemic_class.lower() != "measured":
                reason = (
                    f"EPISTEMIC_BLOCKED: concept '{concept_id}' has epistemic_class="
                    f"'{concept.epistemic_class}' and cannot be presented as 'measured'."
                )
                self._record_denial(
                    event="okf_exchange_denied",
                    claim_id=claim_id,
                    concept_id=concept_id,
                    audience_org_id=aud_norm,
                    status="DENIED",
                    violation_code="EPISTEMIC_BLOCKED",
                    reason=reason,
                    traceparent=norm_tp,
                )
                raise PermissionError(reason)
            claimed_epistemic = requested_epistemic_label.strip() or concept.epistemic_class
        else:
            claimed_epistemic = concept.epistemic_class

        # Step 6: Warehouse Execution vs principal is None Path
        computed_aggregates: dict[str, float | int | str | bool] = {}
        if principal is not None:
            decision = self.engine.execute(
                QueryRequest(
                    principal=principal,
                    concept_id=concept_id,
                    group_by=tuple(group_by),
                    filters=dict(filters or {}),
                    traceparent=norm_tp,
                    requested_epistemic_label=requested_epistemic_label,
                )
            )
            if decision.status != "VERIFIED":
                reason = f"{decision.status}: {decision.abstention_or_denial_reason or decision.summary}"
                if self.ledger is not self.engine.ledger:
                    self._record_denial(
                        event="okf_exchange_denied",
                        claim_id=claim_id,
                        concept_id=concept_id,
                        audience_org_id=aud_norm,
                        status=decision.status,
                        violation_code=decision.status,
                        reason=reason,
                        traceparent=norm_tp,
                    )
                else:
                    _emit_exchange_telemetry(
                        self.telemetry,
                        event="issue",
                        status=decision.status,
                        claim_id=claim_id,
                        concept_id=concept_id,
                        issuer_org_id=self.issuer_org_id,
                        audience_org_id=aud_norm,
                        violation_code=decision.status,
                        traceparent=norm_tp,
                    )
                raise PermissionError(reason)

            metric_key = concept.ossie_metric
            raw_vals = [
                r[metric_key]
                for r in decision.rows
                if isinstance(r, dict) and metric_key in r and r[metric_key] is not None
            ]
            if raw_vals:
                if all(isinstance(v, int) and not isinstance(v, bool) for v in raw_vals):
                    computed_aggregates[metric_key] = sum(int(v) for v in raw_vals)
                elif all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in raw_vals):
                    computed_aggregates[metric_key] = round(sum(float(v) for v in raw_vals), 6)
                elif len(raw_vals) == 1 and isinstance(raw_vals[0], (str, bool)):
                    computed_aggregates[metric_key] = raw_vals[0]

            # Anti-spoofing rule: disallow caller overrides of warehouse-computed metric keys
            caller_keys = set(disclosed_aggregates or {}) | set(extra_metrics or {})
            overlap = sorted(caller_keys.intersection(computed_aggregates))
            if overlap:
                reason = (
                    f"METRIC_OVERRIDE_FORBIDDEN: caller cannot override warehouse-computed metric(s): {overlap}"
                )
                self._record_denial(
                    event="okf_exchange_denied",
                    claim_id=claim_id,
                    concept_id=concept_id,
                    audience_org_id=aud_norm,
                    status="DENIED",
                    violation_code="METRIC_OVERRIDE_FORBIDDEN",
                    reason=reason,
                    traceparent=norm_tp,
                )
                raise ValueError(reason)

        # Step 7: Evaluate all assertions
        eval_metrics: dict[str, float | int | str | bool] = {
            **computed_aggregates,
            **(disclosed_aggregates or {}),
            **(extra_metrics or {}),
        }
        evaluated_assertions: list[ClaimAssertion] = []
        for raw_a in assertions:
            try:
                evaluated_assertions.append(_evaluate_assertion(raw_a, eval_metrics))
            except ValueError as exc:
                vcode = "NON_FINITE_METRIC" if "NON_FINITE_METRIC" in str(exc) else "ASSERTION_FAILED"
                self._record_denial(
                    event="okf_exchange_denied",
                    claim_id=claim_id,
                    concept_id=concept_id,
                    audience_org_id=aud_norm,
                    status="DENIED",
                    violation_code=vcode,
                    reason=str(exc),
                    traceparent=norm_tp,
                )
                raise

        # Step 8: Selective Disclosure Mode
        if disclosure_mode == "threshold_only":
            disclosed_aggregates_out: dict[str, float | int | str | bool] = {}
        else:
            disclosed_aggregates_out = {**computed_aggregates, **(disclosed_aggregates or {})}

        # Step 9: Append okf_exchange_issued event to self.ledger
        leaf_idx, _leaf_hash = self.ledger.append(
            {
                "event": "okf_exchange_issued",
                "status": "VERIFIED",
                "claim_id": claim_id,
                "concept_id": concept_id,
                "okf_sha256": concept.doc_sha256,
                "ossie_sha256": ossie_model.actual_sha256,
                "epistemic_class": concept.epistemic_class,
                "issuer_org_id": self.issuer_org_id,
                "audience_org_id": aud_norm,
                "assertion_count": len(evaluated_assertions),
                "zero_raw_tenant_rows": True,
                "zero_pii": True,
                "autonomous_action_executed": False,
            }
        )

        # Step 10: Build MerkleInclusionProof from self.ledger.entries
        merkle_proof = build_ledger_merkle_proof(self.ledger.entries, leaf_idx)

        # Step 11: Construct body, packet_sha256, Cosign DSSE envelope, final leakage scan
        issued_dt = _utc_now()
        expires_dt = issued_dt + timedelta(seconds=int(ttl_seconds))
        nonce = secrets.token_hex(16)
        issuer_pub_b64 = _b64_encode(self.signer.public_key)

        packet = VerifiableClaimPacket(
            schema=EXCHANGE_PACKET_SCHEMA,
            claim_id=claim_id,
            issuer_org_id=self.issuer_org_id,
            audience_org_id=aud_norm,
            concept_id=concept_id,
            okf_sha256=concept.doc_sha256,
            ossie_sha256=ossie_model.actual_sha256,
            epistemic_class=concept.epistemic_class,
            claimed_epistemic_class=claimed_epistemic,
            disclosure_mode=disclosure_mode,
            disclosed_aggregates=disclosed_aggregates_out,
            assertions=evaluated_assertions,
            merkle_proof=merkle_proof,
            issued_at_utc=issued_dt.isoformat(),
            expires_at_utc=expires_dt.isoformat(),
            ttl_seconds=int(ttl_seconds),
            nonce=nonce,
            traceparent=norm_tp,
            issuer_key_id=self.signer.key_id,
            issuer_public_key_b64=issuer_pub_b64,
            cosign={},
            packet_sha256="",
            zero_raw_tenant_rows=True,
            zero_pii=True,
            countersignature=None,
        )

        body = packet.body_dict()
        packet_sha256 = sha256_hex(canonical_json_bytes(body))
        packet.packet_sha256 = packet_sha256

        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": f"okf-exchange:{claim_id}", "digest": {"sha256": packet_sha256}}],
            "predicateType": EXCHANGE_PREDICATE_TYPE,
            "predicate": body,
        }
        payload_type = "application/vnd.in-toto+json"
        payload_bytes = canonical_json_bytes(statement)
        pae = _dsse_pae(payload_type, payload_bytes)
        sig = self.signer.sign(pae)
        dsse_envelope = {
            "payloadType": payload_type,
            "payload": _b64_encode(payload_bytes),
            "signatures": [
                {
                    "keyid": self.signer.key_id,
                    "sig": _b64_encode(sig),
                    "public_key_b64": issuer_pub_b64,
                }
            ],
        }

        if self.cosign_attestor.mode == "live":
            if not self.cosign_attestor.rekor_url:
                raise RuntimeError("CosignAttestor mode='live' requires SIGSTORE_REKOR_URL or rekor_url.")
            rekor_entry = self.cosign_attestor._submit_live_rekor(dsse_envelope)
            cosign_mode = "live"
        elif self.cosign_attestor.mode == "auto" and self.cosign_attestor.rekor_url:
            try:
                rekor_entry = self.cosign_attestor._submit_live_rekor(dsse_envelope)
                cosign_mode = "live"
            except Exception:
                rekor_entry = self.cosign_attestor.rekor_log.append_dsse(dsse_envelope)
                cosign_mode = "simulator"
        else:
            rekor_entry = self.cosign_attestor.rekor_log.append_dsse(dsse_envelope)
            cosign_mode = "simulator"

        packet.cosign = {
            "mode": cosign_mode,
            "dsse_envelope": dsse_envelope,
            "rekor_entry": rekor_entry,
        }

        final_leak = scan_packet_for_leakage(
            packet.to_dict(),
            extra_forbidden_keys=concept.forbidden_fields,
        )
        if final_leak is not None:
            reason = f"LEAKAGE_BLOCKED: {final_leak}"
            self._record_denial(
                event="okf_exchange_denied",
                claim_id=claim_id,
                concept_id=concept_id,
                audience_org_id=aud_norm,
                status="DENIED",
                violation_code="LEAKAGE_BLOCKED",
                reason=reason,
                traceparent=norm_tp,
            )
            raise PermissionError(reason)

        _emit_exchange_telemetry(
            self.telemetry,
            event="issue",
            status="VERIFIED",
            claim_id=claim_id,
            concept_id=concept_id,
            issuer_org_id=self.issuer_org_id,
            audience_org_id=aud_norm,
            traceparent=norm_tp,
        )
        return packet

    def record_countersignature(
        self,
        packet: VerifiableClaimPacket | dict[str, Any],
        countersig: BilateralCountersignature | dict[str, Any],
        *,
        pinned_receiver_public_key_b64: str | None = None,
    ) -> VerifiableClaimPacket:
        pkt = copy.deepcopy(packet) if isinstance(packet, VerifiableClaimPacket) else VerifiableClaimPacket.from_dict(packet)
        cs = countersig if isinstance(countersig, BilateralCountersignature) else BilateralCountersignature.from_dict(countersig)

        if cs.schema != EXCHANGE_ACCEPTANCE_SCHEMA:
            raise PermissionError(f"TAMPERED: invalid countersignature schema {cs.schema!r}")
        if cs.claim_id != pkt.claim_id:
            raise PermissionError("TAMPERED: countersignature claim_id mismatch")
        if cs.packet_sha256 != pkt.packet_sha256:
            raise PermissionError("TAMPERED: countersignature packet_sha256 mismatch")
        if cs.issuer_org_id != pkt.issuer_org_id:
            raise PermissionError("TAMPERED: countersignature issuer_org_id mismatch")
        if cs.issuer_merkle_root != pkt.merkle_proof.merkle_root:
            raise PermissionError("TAMPERED: countersignature issuer_merkle_root mismatch")
        if cs.receiver_org_id != pkt.audience_org_id:
            raise PermissionError("TAMPERED: countersignature receiver_org_id does not match audience_org_id")

        leak_err = scan_packet_for_leakage(cs.to_dict())
        if leak_err is not None:
            raise PermissionError(f"LEAKAGE_BLOCKED: {leak_err}")

        if pinned_receiver_public_key_b64 is not None and cs.receiver_public_key_b64 != pinned_receiver_public_key_b64:
            raise PermissionError("TAMPERED: receiver_public_key_b64 does not match pinned receiver key")

        pub_b64 = pinned_receiver_public_key_b64 or cs.receiver_public_key_b64
        try:
            pub_bytes = _b64_decode(pub_b64)
            sig_bytes = _b64_decode(cs.receiver_signature_b64)
        except Exception as exc:
            raise PermissionError(f"TAMPERED: invalid countersignature key/signature encoding: {exc}") from exc

        acc_bytes = _acceptance_signing_bytes(
            schema=cs.schema,
            claim_id=cs.claim_id,
            packet_sha256=cs.packet_sha256,
            issuer_org_id=cs.issuer_org_id,
            issuer_merkle_root=cs.issuer_merkle_root,
            receiver_org_id=cs.receiver_org_id,
            receiver_key_id=cs.receiver_key_id,
            accepted_at_utc=cs.accepted_at_utc,
            acceptance_note=cs.acceptance_note,
        )
        if not Ed25519KeyPair.verify(pub_bytes, acc_bytes, sig_bytes):
            raise PermissionError("TAMPERED: receiver Ed25519 countersignature verification failed")

        idx, receipt_hash = self.ledger.append(
            {
                "event": "okf_exchange_countersigned",
                "status": "VERIFIED",
                "claim_id": pkt.claim_id,
                "packet_sha256": pkt.packet_sha256,
                "concept_id": pkt.concept_id,
                "issuer_org_id": pkt.issuer_org_id,
                "receiver_org_id": cs.receiver_org_id,
                "receiver_key_id": cs.receiver_key_id,
                "receiver_receipt_index": cs.receiver_receipt_index,
                "receiver_receipt_hash": cs.receiver_receipt_hash,
                "receiver_merkle_root": cs.receiver_merkle_root,
                "zero_raw_tenant_rows": True,
                "zero_pii": True,
                "autonomous_action_executed": False,
            }
        )
        updated_root = self.ledger.compute_merkle_root()
        updated_cs = replace(
            cs,
            issuer_countersign_receipt_index=idx,
            issuer_countersign_receipt_hash=receipt_hash,
            issuer_updated_merkle_root=updated_root,
        )
        pkt.countersignature = updated_cs

        _emit_exchange_telemetry(
            self.telemetry,
            event="countersign_recorded",
            status="VERIFIED",
            claim_id=pkt.claim_id,
            concept_id=pkt.concept_id,
            issuer_org_id=pkt.issuer_org_id,
            audience_org_id=pkt.audience_org_id,
            traceparent=pkt.traceparent,
        )
        return pkt


# ---------------------------------------------------------------------------
# ClaimVerifier & Bilateral Handshake
# ---------------------------------------------------------------------------


class ClaimVerifier:
    """Offline fail-closed verifier and bilateral countersigner for OKF-Exchange v1 packets."""

    def __init__(
        self,
        *,
        receiver_org_id: str = "org-eu",
        signer: Ed25519KeyPair | None = None,
        ledger: ReceiptLedger | None = None,
        crl: ClaimRevocationList | None = None,
        telemetry: Any | None = None,
    ) -> None:
        self.receiver_org_id = receiver_org_id
        self.signer = (
            signer
            if signer is not None
            else Ed25519KeyPair.generate(key_id=f"exchange-verifier:{receiver_org_id}")
        )
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.crl = crl if crl is not None else ClaimRevocationList()
        self.telemetry = telemetry

    def verify_claim(
        self,
        packet: VerifiableClaimPacket | dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        expected_audience_org_id: str | None = None,
        require_measured: bool = False,
        crl: ClaimRevocationList | None = None,
        now_utc: datetime | None = None,
    ) -> ClaimVerificationResult:
        checks: list[str] = []
        raw_dict = packet.to_dict() if isinstance(packet, VerifiableClaimPacket) else packet
        if not isinstance(raw_dict, dict):
            return ClaimVerificationResult(
                valid=False,
                claim_id="",
                status="TAMPERED",
                reason="Packet must be a VerifiableClaimPacket or dict",
                checks=["schema:FAIL"],
                packet_sha256="",
            )

        claim_id_hint = str(raw_dict.get("claim_id", ""))
        pkt_sha_hint = str(raw_dict.get("packet_sha256", ""))
        issuer_hint = str(raw_dict.get("issuer_org_id", ""))
        concept_hint = str(raw_dict.get("concept_id", ""))
        epistemic_hint = str(raw_dict.get("epistemic_class", ""))
        traceparent_hint = str(raw_dict.get("traceparent", ""))

        def _fail(
            status: Literal[
                "DENIED",
                "EXPIRED",
                "REVOKED",
                "TAMPERED",
                "EPISTEMIC_BLOCKED",
                "LEAKAGE_BLOCKED",
            ],
            reason: str,
            check_tag: str,
        ) -> ClaimVerificationResult:
            checks.append(check_tag)
            _emit_exchange_telemetry(
                self.telemetry,
                event="verify",
                status=status,
                claim_id=claim_id_hint,
                concept_id=concept_hint,
                issuer_org_id=issuer_hint,
                audience_org_id=str(raw_dict.get("audience_org_id", "")),
                violation_code=status,
                traceparent=traceparent_hint,
            )
            return ClaimVerificationResult(
                valid=False,
                claim_id=claim_id_hint,
                status=status,
                reason=reason,
                checks=checks,
                packet_sha256=pkt_sha_hint,
                issuer_org_id=issuer_hint,
                concept_id=concept_hint,
                epistemic_class=epistemic_hint,
                bilateral_verified=False,
            )

        # 1. Parse & validate schema
        if raw_dict.get("schema") != EXCHANGE_PACKET_SCHEMA:
            return _fail("TAMPERED", f"Unsupported or missing packet schema: {raw_dict.get('schema')!r}", "schema:FAIL")
        non_finite_err = _find_non_finite_float(raw_dict)
        if non_finite_err is not None:
            return _fail("TAMPERED", non_finite_err, "non_finite:FAIL")
        try:
            pkt = packet if isinstance(packet, VerifiableClaimPacket) else VerifiableClaimPacket.from_dict(raw_dict)
        except Exception as exc:
            return _fail("TAMPERED", f"Malformed VerifiableClaimPacket: {exc}", "schema:FAIL")
        checks.append(f"schema:OK({pkt.schema})")

        # 2. Zero-leakage scan
        if pkt.zero_raw_tenant_rows is not True or pkt.zero_pii is not True:
            return _fail(
                "LEAKAGE_BLOCKED",
                "Packet must assert zero_raw_tenant_rows=True and zero_pii=True",
                "zero_leakage:FAIL",
            )
        leak_err = scan_packet_for_leakage(raw_dict)
        if leak_err is not None:
            return _fail("LEAKAGE_BLOCKED", f"Zero-leakage scan failed: {leak_err}", "zero_leakage:FAIL")
        checks.append("zero_leakage:OK")

        # 3. Recompute canonical packet_sha256 from body
        body = pkt.body_dict()
        recomputed_sha = sha256_hex(canonical_json_bytes(body))
        if recomputed_sha != pkt.packet_sha256:
            return _fail(
                "TAMPERED",
                f"packet_sha256 mismatch: expected {recomputed_sha}, got {pkt.packet_sha256}",
                "packet_sha256:FAIL",
            )
        checks.append("packet_sha256:OK")

        # 4. Decode and verify DSSE + Cosign + SoftwareRekorLog (offline, no downgrade)
        if not isinstance(pkt.cosign, dict):
            return _fail("TAMPERED", "Missing cosign envelope block", "cosign:FAIL")
        dsse = pkt.cosign.get("dsse_envelope")
        if not isinstance(dsse, dict):
            return _fail("TAMPERED", "Missing dsse_envelope in cosign block", "dsse:FAIL")
        try:
            payload_type = str(dsse["payloadType"])
            if payload_type != "application/vnd.in-toto+json":
                return _fail("TAMPERED", f"Unexpected DSSE payloadType: {payload_type!r}", "dsse:FAIL")
            payload_bytes = _b64_decode(str(dsse["payload"]))
            statement = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            return _fail("TAMPERED", f"Invalid DSSE payload encoding: {exc}", "dsse:FAIL")

        if statement.get("_type") != "https://in-toto.io/Statement/v1":
            return _fail("TAMPERED", "DSSE statement _type is not in-toto Statement/v1", "dsse:FAIL")
        stmt_non_finite = _find_non_finite_float(statement)
        if stmt_non_finite is not None:
            return _fail("TAMPERED", f"DSSE statement contains non-finite float: {stmt_non_finite}", "non_finite:FAIL")
        if statement.get("predicateType") != EXCHANGE_PREDICATE_TYPE:
            return _fail("TAMPERED", "DSSE statement predicateType mismatch", "dsse:FAIL")
        subjects = statement.get("subject")
        if not isinstance(subjects, list) or not subjects:
            return _fail("TAMPERED", "DSSE statement missing subject", "dsse:FAIL")
        if subjects[0].get("digest", {}).get("sha256") != pkt.packet_sha256:
            return _fail("TAMPERED", "DSSE subject digest does not match packet_sha256", "dsse:FAIL")
        if canonical_json_bytes(statement.get("predicate")) != canonical_json_bytes(body):
            return _fail("TAMPERED", "DSSE predicate does not match canonical packet body", "dsse:FAIL")

        if pkt.issuer_public_key_b64 != pinned_issuer_public_key_b64:
            return _fail(
                "TAMPERED",
                "Packet issuer_public_key_b64 does not match pinned issuer public key",
                "issuer_key_pin:FAIL",
            )

        try:
            pinned_pub_bytes = _b64_decode(pinned_issuer_public_key_b64)
        except Exception as exc:
            return _fail("TAMPERED", f"Invalid pinned_issuer_public_key_b64: {exc}", "issuer_key_pin:FAIL")

        signatures = dsse.get("signatures")
        if not isinstance(signatures, list) or not signatures:
            return _fail("TAMPERED", "DSSE envelope contains no signatures", "dsse_sig:FAIL")

        pae = _dsse_pae(payload_type, payload_bytes)
        sig_verified = False
        for sig_item in signatures:
            if not isinstance(sig_item, dict):
                continue
            sig_b64 = sig_item.get("sig")
            if not sig_b64:
                continue
            item_pub = sig_item.get("public_key_b64")
            if item_pub is not None and str(item_pub) != pinned_issuer_public_key_b64:
                continue
            try:
                sig_bytes = _b64_decode(str(sig_b64))
            except Exception:
                continue
            if Ed25519KeyPair.verify(pinned_pub_bytes, pae, sig_bytes):
                sig_verified = True
                break

        if not sig_verified:
            return _fail("TAMPERED", "DSSE Ed25519 signature verification failed against pinned key", "dsse_sig:FAIL")
        checks.append("dsse_ed25519:OK")

        # Offline Rekor verification (no downgrade allowed)
        rekor_entry = pkt.cosign.get("rekor_entry")
        if not isinstance(rekor_entry, dict):
            return _fail("TAMPERED", "Cosign payload missing rekor_entry", "rekor:FAIL")
        if not rekor_entry.get("signed_entry_timestamp_b64") or not rekor_entry.get("log_public_key_b64"):
            return _fail(
                "TAMPERED",
                "Rekor entry missing signed_entry_timestamp_b64 or log_public_key_b64 (offline verification required)",
                "rekor:FAIL",
            )
        rk_ok, rk_msg = SoftwareRekorLog.verify_entry(dsse, rekor_entry)
        if not rk_ok:
            return _fail("TAMPERED", f"Rekor verification failed: {rk_msg}", "rekor:FAIL")
        checks.append("rekor_set_merkle:OK")

        # 5. Verify Merkle inclusion proof
        if not verify_ledger_merkle_proof(pkt.merkle_proof):
            return _fail("TAMPERED", "Merkle inclusion proof verification failed", "merkle_proof:FAIL")
        checks.append(f"merkle_proof:OK(leaf={pkt.merkle_proof.leaf_index}/{pkt.merkle_proof.tree_size})")

        # 6. Pinning checks (OKF, Ossie, Audience)
        if expected_okf_sha256 is not None and pkt.okf_sha256 != expected_okf_sha256:
            return _fail(
                "TAMPERED",
                f"okf_sha256 mismatch: expected {expected_okf_sha256}, got {pkt.okf_sha256}",
                "okf_pin:FAIL",
            )
        if expected_ossie_sha256 is not None and pkt.ossie_sha256 != expected_ossie_sha256:
            return _fail(
                "TAMPERED",
                f"ossie_sha256 mismatch: expected {expected_ossie_sha256}, got {pkt.ossie_sha256}",
                "ossie_pin:FAIL",
            )
        if expected_audience_org_id is not None and pkt.audience_org_id != expected_audience_org_id:
            return _fail(
                "DENIED",
                f"Audience mismatch: expected '{expected_audience_org_id}', got '{pkt.audience_org_id}'",
                "audience_pin:FAIL",
            )
        checks.append("pins:OK")

        # 7. TTL & Expiry check
        if pkt.ttl_seconds <= 0:
            return _fail("EXPIRED", f"Invalid ttl_seconds ({pkt.ttl_seconds} <= 0)", "ttl:FAIL")
        try:
            issued_dt = _parse_iso_utc(pkt.issued_at_utc)
            expires_dt = _parse_iso_utc(pkt.expires_at_utc)
        except Exception as exc:
            return _fail("EXPIRED", f"Invalid issued_at_utc or expires_at_utc timestamp: {exc}", "ttl:FAIL")

        eff_now = _parse_iso_utc(now_utc.isoformat()) if now_utc is not None else _utc_now()
        if issued_dt > expires_dt:
            return _fail("EXPIRED", "issued_at_utc is later than expires_at_utc", "ttl:FAIL")
        if eff_now < issued_dt - timedelta(seconds=5):
            return _fail("EXPIRED", "Claim packet is not yet valid (issued_at_utc in future)", "ttl:FAIL")
        if eff_now > expires_dt:
            return _fail("EXPIRED", f"Claim packet expired at {pkt.expires_at_utc}", "ttl:FAIL")
        checks.append("ttl:OK")

        # 8. CRL check
        effective_crl = crl if crl is not None else self.crl
        revoked, rev_reason = effective_crl.is_revoked(pkt.claim_id, pkt.issuer_key_id)
        if revoked:
            return _fail("REVOKED", rev_reason or "Claim or issuer key revoked", "crl:REVOKED")
        checks.append("crl:OK")

        # 9. Epistemic guard
        if pkt.claimed_epistemic_class.strip().lower() == "measured" and pkt.epistemic_class.strip().lower() != "measured":
            return _fail(
                "EPISTEMIC_BLOCKED",
                f"Epistemic escalation blocked: packet has epistemic_class='{pkt.epistemic_class}' "
                f"but claimed '{pkt.claimed_epistemic_class}'",
                "epistemic_guard:FAIL",
            )
        if require_measured and pkt.epistemic_class.strip().lower() != "measured":
            return _fail(
                "EPISTEMIC_BLOCKED",
                f"Measured evidence required, but packet has epistemic_class='{pkt.epistemic_class}'",
                "epistemic_guard:FAIL",
            )
        checks.append(f"epistemic_guard:OK({pkt.epistemic_class})")

        # Ensure assertions inside packet are marked satisfied
        if any(not a.satisfied for a in pkt.assertions):
            return _fail("DENIED", "Packet contains unsatisfied claim assertion(s)", "assertions:FAIL")
        checks.append(f"assertions:OK({len(pkt.assertions)})")

        # 10. Bilateral counter-signature verification (if attached)
        bilateral_verified = False
        if pkt.countersignature is not None:
            cs = pkt.countersignature
            if cs.schema != EXCHANGE_ACCEPTANCE_SCHEMA:
                return _fail("TAMPERED", f"Invalid countersignature schema {cs.schema!r}", "bilateral:FAIL")
            if cs.claim_id != pkt.claim_id:
                return _fail("TAMPERED", "Countersignature claim_id mismatch", "bilateral:FAIL")
            if cs.packet_sha256 != pkt.packet_sha256:
                return _fail("TAMPERED", "Countersignature packet_sha256 mismatch", "bilateral:FAIL")
            if cs.issuer_org_id != pkt.issuer_org_id:
                return _fail("TAMPERED", "Countersignature issuer_org_id mismatch", "bilateral:FAIL")
            if cs.issuer_merkle_root != pkt.merkle_proof.merkle_root:
                return _fail("TAMPERED", "Countersignature issuer_merkle_root mismatch", "bilateral:FAIL")
            if cs.receiver_org_id != pkt.audience_org_id:
                return _fail("TAMPERED", "Countersignature receiver_org_id mismatch", "bilateral:FAIL")

            try:
                rec_pub = _b64_decode(cs.receiver_public_key_b64)
                rec_sig = _b64_decode(cs.receiver_signature_b64)
            except Exception as exc:
                return _fail("TAMPERED", f"Invalid countersignature encoding: {exc}", "bilateral:FAIL")

            acc_bytes = _acceptance_signing_bytes(
                schema=cs.schema,
                claim_id=cs.claim_id,
                packet_sha256=cs.packet_sha256,
                issuer_org_id=cs.issuer_org_id,
                issuer_merkle_root=cs.issuer_merkle_root,
                receiver_org_id=cs.receiver_org_id,
                receiver_key_id=cs.receiver_key_id,
                accepted_at_utc=cs.accepted_at_utc,
                acceptance_note=cs.acceptance_note,
            )
            if not Ed25519KeyPair.verify(rec_pub, acc_bytes, rec_sig):
                return _fail("TAMPERED", "Receiver Ed25519 countersignature invalid", "bilateral:FAIL")
            bilateral_verified = True
            checks.append(f"bilateral:VERIFIED({cs.receiver_org_id})")

        _emit_exchange_telemetry(
            self.telemetry,
            event="verify",
            status="VERIFIED",
            claim_id=pkt.claim_id,
            concept_id=pkt.concept_id,
            issuer_org_id=pkt.issuer_org_id,
            audience_org_id=pkt.audience_org_id,
            traceparent=pkt.traceparent,
        )
        return ClaimVerificationResult(
            valid=True,
            claim_id=pkt.claim_id,
            status="VERIFIED",
            reason="Offline Ed25519, Cosign DSSE, Rekor SET, Merkle proof, CRL, and epistemic checks verified.",
            checks=checks,
            packet_sha256=pkt.packet_sha256,
            issuer_org_id=pkt.issuer_org_id,
            concept_id=pkt.concept_id,
            epistemic_class=pkt.epistemic_class,
            bilateral_verified=bilateral_verified,
        )

    def countersign(
        self,
        packet: VerifiableClaimPacket | dict[str, Any],
        *,
        pinned_issuer_public_key_b64: str,
        expected_okf_sha256: str | None = None,
        expected_ossie_sha256: str | None = None,
        require_measured: bool = False,
        crl: ClaimRevocationList | None = None,
        acceptance_note: str = "Verified offline and accepted.",
        now_utc: datetime | None = None,
    ) -> tuple[VerifiableClaimPacket, BilateralCountersignature]:
        pkt = copy.deepcopy(packet) if isinstance(packet, VerifiableClaimPacket) else VerifiableClaimPacket.from_dict(packet)
        res = self.verify_claim(
            pkt,
            pinned_issuer_public_key_b64=pinned_issuer_public_key_b64,
            expected_okf_sha256=expected_okf_sha256,
            expected_ossie_sha256=expected_ossie_sha256,
            expected_audience_org_id=self.receiver_org_id,
            require_measured=require_measured,
            crl=crl,
            now_utc=now_utc,
        )
        if not res.valid:
            raise PermissionError(f"{res.status}: {res.reason}")

        note_leak = scan_packet_for_leakage({"acceptance_note": acceptance_note})
        if note_leak is not None:
            raise PermissionError(f"LEAKAGE_BLOCKED: {note_leak}")

        accepted_at = _utc_now_iso()
        acc_bytes = _acceptance_signing_bytes(
            schema=EXCHANGE_ACCEPTANCE_SCHEMA,
            claim_id=pkt.claim_id,
            packet_sha256=pkt.packet_sha256,
            issuer_org_id=pkt.issuer_org_id,
            issuer_merkle_root=pkt.merkle_proof.merkle_root,
            receiver_org_id=self.receiver_org_id,
            receiver_key_id=self.signer.key_id,
            accepted_at_utc=accepted_at,
            acceptance_note=acceptance_note,
        )
        sig = self.signer.sign(acc_bytes)

        rec_idx, rec_hash = self.ledger.append(
            {
                "event": "okf_exchange_claim_accepted",
                "status": "VERIFIED",
                "claim_id": pkt.claim_id,
                "packet_sha256": pkt.packet_sha256,
                "concept_id": pkt.concept_id,
                "issuer_org_id": pkt.issuer_org_id,
                "issuer_merkle_root": pkt.merkle_proof.merkle_root,
                "receiver_org_id": self.receiver_org_id,
                "receiver_key_id": self.signer.key_id,
                "accepted_at_utc": accepted_at,
                "zero_raw_tenant_rows": True,
                "zero_pii": True,
                "autonomous_action_executed": False,
            }
        )
        rec_merkle_root = self.ledger.compute_merkle_root()

        countersig = BilateralCountersignature(
            schema=EXCHANGE_ACCEPTANCE_SCHEMA,
            claim_id=pkt.claim_id,
            packet_sha256=pkt.packet_sha256,
            issuer_org_id=pkt.issuer_org_id,
            issuer_merkle_root=pkt.merkle_proof.merkle_root,
            receiver_org_id=self.receiver_org_id,
            receiver_key_id=self.signer.key_id,
            receiver_public_key_b64=_b64_encode(self.signer.public_key),
            receiver_signature_b64=_b64_encode(sig),
            receiver_receipt_index=rec_idx,
            receiver_receipt_hash=rec_hash,
            receiver_merkle_root=rec_merkle_root,
            accepted_at_utc=accepted_at,
            acceptance_note=acceptance_note,
        )
        pkt.countersignature = countersig

        _emit_exchange_telemetry(
            self.telemetry,
            event="countersign",
            status="VERIFIED",
            claim_id=pkt.claim_id,
            concept_id=pkt.concept_id,
            issuer_org_id=pkt.issuer_org_id,
            audience_org_id=self.receiver_org_id,
            traceparent=pkt.traceparent,
        )
        return pkt, countersig


def execute_bilateral_handshake(
    issuer: ClaimIssuer,
    verifier: ClaimVerifier,
    packet: VerifiableClaimPacket,
    *,
    expected_okf_sha256: str | None = None,
    require_measured: bool = False,
    acceptance_note: str = "Verified offline and accepted.",
) -> VerifiableClaimPacket:
    """Execute the full bilateral counter-signature handshake across verifier and issuer vaults."""
    pinned_issuer_pub = _b64_encode(issuer.signer.public_key)
    pinned_receiver_pub = _b64_encode(verifier.signer.public_key)
    signed_pkt, countersig = verifier.countersign(
        packet,
        pinned_issuer_public_key_b64=pinned_issuer_pub,
        expected_okf_sha256=expected_okf_sha256,
        require_measured=require_measured,
        crl=issuer.crl,
        acceptance_note=acceptance_note,
    )
    return issuer.record_countersignature(
        signed_pkt,
        countersig,
        pinned_receiver_public_key_b64=pinned_receiver_pub,
    )
