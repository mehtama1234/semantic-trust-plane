from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from .ledger import ReceiptLedger
from .models import OKFConcept, Principal
from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id


class ActionContractStatus(str, Enum):
    DRAFTED = "DRAFTED"
    QUORUM_PENDING = "QUORUM_PENDING"
    QUORUM_MET = "QUORUM_MET"
    EXECUTED = "EXECUTED"
    ROLLED_BACK = "ROLLED_BACK"
    BLOCKED_PRECONDITION = "BLOCKED_PRECONDITION"
    BLOCKED_QUORUM = "BLOCKED_QUORUM"
    REJECTED = "REJECTED"


_TERMINAL_SIGN_STATUSES = {
    ActionContractStatus.REJECTED,
    ActionContractStatus.EXECUTED,
    ActionContractStatus.ROLLED_BACK,
}

_AUTHORIZED_ROLLBACK_ROLES = {
    "finance_controller",
    "supply_chain_director",
    "executive",
}


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(obj)).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _get_ed25519_cls() -> Any:
    try:
        from .crypto_provenance import Ed25519KeyPair

        return Ed25519KeyPair
    except ImportError as exc:
        raise RuntimeError(
            "crypto_provenance.Ed25519KeyPair is required for asymmetric action contract signatures."
        ) from exc


def _decode_key_or_sig(raw: str) -> bytes:
    text = raw.strip()
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return bytes.fromhex(text)


@dataclass(frozen=True)
class ActionPrecondition:
    field: str
    op: str
    value: Any = None
    description: str = ""

    def evaluate(self, context: dict[str, Any]) -> tuple[bool, str]:
        op_norm = self.op.strip().lower()
        present = self.field in context
        actual = context.get(self.field)

        if op_norm == "exists":
            ok = present and actual is not None
            return ok, f"{self.field} exists ({actual!r})"
        if op_norm == "not_exists":
            ok = not present or actual is None
            return ok, f"{self.field} not_exists"
        if not present:
            return False, f"Precondition field '{self.field}' missing from evaluation context"

        if op_norm == "==":
            ok = actual == self.value
        elif op_norm == "!=":
            ok = actual != self.value
        elif op_norm == ">":
            ok = float(actual) > float(self.value)
        elif op_norm == ">=":
            ok = float(actual) >= float(self.value)
        elif op_norm == "<":
            ok = float(actual) < float(self.value)
        elif op_norm == "<=":
            ok = float(actual) <= float(self.value)
        elif op_norm == "in":
            ok = actual in self.value
        elif op_norm == "not_in":
            ok = actual not in self.value
        elif op_norm == "contains":
            ok = self.value in actual
        else:
            raise ValueError(f"Unsupported precondition operator '{self.op}'")

        detail = self.description or f"{self.field} ({actual!r}) {self.op} {self.value!r}"
        return bool(ok), detail


@dataclass(frozen=True)
class ShadowDiff:
    pre_state_sha256: str
    before_state: dict[str, Any]
    after_state: dict[str, Any]
    field_diffs: list[dict[str, Any]]
    blast_radius: dict[str, Any]
    diff_sha256: str


@dataclass(frozen=True)
class QuorumSignature:
    signer_id: str
    signer_role: str
    org_id: str
    approve: bool
    meaning: str
    timestamp_utc: str
    hmac_sha256: str
    ed25519_signature: str
    ed25519_public_key: str
    key_id: str = ""


@dataclass
class ActionContract:
    contract_id: str
    concept_id: str
    action_type: str
    target_system: str
    target_resource_id: str
    proposed_by: str
    org_id: str
    status: ActionContractStatus
    read_receipt_hash: str
    okf_sha256: str
    ossie_sha256: str
    epistemic_class: str
    execution_boundary: str
    preconditions: list[ActionPrecondition]
    shadow_diff: ShadowDiff
    required_quorum: int = 2
    required_roles: tuple[str, ...] = ()
    signatures: list[QuorumSignature] = field(default_factory=list)
    proposed_changes: dict[str, Any] = field(default_factory=dict)
    action_params: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    created_utc: str = ""
    executed_utc: str | None = None
    rolled_back_utc: str | None = None
    pre_state_sha256: str = ""
    post_state_sha256: str | None = None
    post_rollback_state_sha256: str | None = None
    rollback_token: str | None = None
    rollback_verified: bool | None = None
    compensating_action: dict[str, Any] = field(default_factory=dict)
    execution_receipt_hash: str | None = None
    rollback_receipt_hash: str | None = None
    context: dict[str, Any] = field(default_factory=dict)
    allow_cross_org: bool = False
    proposed_role: str = ""
    tenant_id: str = "default"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value if isinstance(self.status, ActionContractStatus) else str(self.status)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionContract:
        preconditions = [
            p if isinstance(p, ActionPrecondition) else ActionPrecondition(**p)
            for p in data.get("preconditions", [])
        ]
        sd_raw = data["shadow_diff"]
        shadow_diff = sd_raw if isinstance(sd_raw, ShadowDiff) else ShadowDiff(**sd_raw)
        signatures = [
            s if isinstance(s, QuorumSignature) else QuorumSignature(**s)
            for s in data.get("signatures", [])
        ]
        status_raw = data["status"]
        status = status_raw if isinstance(status_raw, ActionContractStatus) else ActionContractStatus(str(status_raw))
        return cls(
            contract_id=str(data["contract_id"]),
            concept_id=str(data["concept_id"]),
            action_type=str(data["action_type"]),
            target_system=str(data["target_system"]),
            target_resource_id=str(data["target_resource_id"]),
            proposed_by=str(data["proposed_by"]),
            org_id=str(data["org_id"]),
            status=status,
            read_receipt_hash=str(data["read_receipt_hash"]),
            okf_sha256=str(data["okf_sha256"]),
            ossie_sha256=str(data["ossie_sha256"]),
            epistemic_class=str(data["epistemic_class"]),
            execution_boundary=str(data["execution_boundary"]),
            preconditions=preconditions,
            shadow_diff=shadow_diff,
            required_quorum=int(data.get("required_quorum", 2)),
            required_roles=tuple(str(r) for r in data.get("required_roles", ())),
            signatures=signatures,
            proposed_changes=dict(data.get("proposed_changes", {})),
            action_params=dict(data.get("action_params", {})),
            rationale=str(data.get("rationale", "")),
            created_utc=str(data.get("created_utc", "")),
            executed_utc=data.get("executed_utc"),
            rolled_back_utc=data.get("rolled_back_utc"),
            pre_state_sha256=str(data.get("pre_state_sha256", shadow_diff.pre_state_sha256)),
            post_state_sha256=data.get("post_state_sha256"),
            post_rollback_state_sha256=data.get("post_rollback_state_sha256"),
            rollback_token=data.get("rollback_token"),
            rollback_verified=data.get("rollback_verified"),
            compensating_action=dict(data.get("compensating_action", {})),
            execution_receipt_hash=data.get("execution_receipt_hash"),
            rollback_receipt_hash=data.get("rollback_receipt_hash"),
            context=dict(data.get("context", {})),
            allow_cross_org=bool(data.get("allow_cross_org", False)),
            proposed_role=str(data.get("proposed_role", "")),
            tenant_id=str(data.get("tenant_id", "default")),
        )


class ActionTargetConnector(Protocol):
    def get_state(self, target_system: str, resource_id: str) -> dict[str, Any]: ...

    def apply_action(self, contract: ActionContract) -> dict[str, Any]: ...

    def compensate_action(self, contract: ActionContract) -> dict[str, Any]: ...


class InMemoryActionTargetConnector:
    """Deterministic in-memory target connector supporting isolated dry-runs and rollback."""

    def __init__(self, initial_states: dict[tuple[str, str], dict[str, Any]] | None = None) -> None:
        self._lock = threading.Lock()
        self._states: dict[tuple[str, str], dict[str, Any]] = {}
        if initial_states:
            for key, val in initial_states.items():
                self._states[key] = copy.deepcopy(val)

    def seed_state(self, target_system: str, resource_id: str, state: dict[str, Any]) -> None:
        with self._lock:
            self._states[(target_system, resource_id)] = copy.deepcopy(state)

    set_state = seed_state

    def get_state(self, target_system: str, resource_id: str) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._states.get((target_system, resource_id), {}))

    def apply_action(self, contract: ActionContract) -> dict[str, Any]:
        key = (contract.target_system, contract.target_resource_id)
        with self._lock:
            current = copy.deepcopy(self._states.get(key, {}))
            updates = contract.proposed_changes or contract.action_params
            if updates:
                current.update(copy.deepcopy(updates))
            else:
                current["last_action"] = contract.action_type
                current["action_status"] = "APPLIED"
            self._states[key] = current
            return copy.deepcopy(current)

    def compensate_action(self, contract: ActionContract) -> dict[str, Any]:
        key = (contract.target_system, contract.target_resource_id)
        with self._lock:
            comp = contract.compensating_action or {}
            if "before_state" in comp and isinstance(comp["before_state"], dict):
                restored = copy.deepcopy(comp["before_state"])
            else:
                restored = copy.deepcopy(contract.shadow_diff.before_state)
            self._states[key] = restored
            return copy.deepcopy(restored)


class ActionContractManager:
    """Lifecycle engine for Read -> Draft -> Shadow Diff -> Quorum Sign -> Execute -> Rollback."""

    def __init__(
        self,
        repo_root: Path,
        ledger: ReceiptLedger,
        connector: ActionTargetConnector | None = None,
        *,
        sqlite_path: Path | None = None,
        signing_secret: str = "dev-local-hmac-key",
        signer_keys: dict[str, Any] | None = None,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.ledger = ledger
        self.connector: ActionTargetConnector = connector if connector is not None else InMemoryActionTargetConnector()
        self._sqlite_path = sqlite_path
        self._secret = signing_secret.encode("utf-8")
        self._signer_keys: dict[str, Any] = dict(signer_keys) if signer_keys else {}
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._contracts: dict[str, ActionContract] = {}
        self._seq: int = 0

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(sqlite_path), check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS action_contracts (
                    seq INTEGER PRIMARY KEY,
                    contract_id TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL,
                    contract_json TEXT NOT NULL,
                    updated_utc TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            max_row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) FROM action_contracts").fetchone()
            self._seq = int(max_row[0]) if max_row else 0
            rows = self._conn.execute(
                "SELECT contract_json FROM action_contracts ORDER BY seq ASC"
            ).fetchall()
            for (raw_json,) in rows:
                c = ActionContract.from_dict(json.loads(str(raw_json)))
                self._contracts[c.contract_id] = c

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _persist(self, contract: ActionContract, seq: int | None = None) -> None:
        if self._storage is not None:
            self._storage.put_record(
                "action_contracts",
                contract.tenant_id,
                contract.contract_id,
                contract.to_dict(),
            )
        if self._conn is None:
            return
        if seq is None:
            try:
                seq = int(contract.contract_id.split("-")[1])
            except (ValueError, IndexError):
                seq = self._seq
        now = _utc_now_iso()
        status_str = contract.status.value if isinstance(contract.status, ActionContractStatus) else str(contract.status)
        self._conn.execute(
            """
            INSERT INTO action_contracts (seq, contract_id, status, contract_json, updated_utc)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(contract_id) DO UPDATE SET
                status = excluded.status,
                contract_json = excluded.contract_json,
                updated_utc = excluded.updated_utc
            """,
            (seq, contract.contract_id, status_str, json.dumps(contract.to_dict(), sort_keys=True), now),
        )
        self._conn.commit()

    def _lookup_verified_read_receipt(
        self,
        *,
        read_receipt_hash: str,
        concept_id: str,
        principal: Principal,
    ) -> dict[str, Any]:
        match = None
        for entry in self.ledger.entries:
            if entry.get("entry_hash") == read_receipt_hash:
                match = entry
                break
        if match is None:
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Unknown read_receipt_hash '{read_receipt_hash}' in ReceiptLedger."
            )
        payload = match.get("payload") or {}
        if payload.get("status") != "VERIFIED":
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Read receipt '{read_receipt_hash}' has status={payload.get('status')!r}, expected 'VERIFIED'."
            )
        if payload.get("attestation_verified") is not True:
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Read receipt '{read_receipt_hash}' is not attestation_verified."
            )
        if payload.get("concept_id") != concept_id:
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Read receipt concept_id={payload.get('concept_id')!r} does not match '{concept_id}'."
            )
        receipt_org = payload.get("principal_org")
        is_cross_exec = principal.role == "executive" and principal.allow_cross_org
        if receipt_org != principal.org_id and not is_cross_exec:
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Read receipt org '{receipt_org}' does not match principal org '{principal.org_id}'."
            )
        return dict(payload)

    def _build_eval_context(
        self,
        *,
        live_state: dict[str, Any],
        receipt_payload: dict[str, Any],
        concept: OKFConcept,
        extra_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ctx: dict[str, Any] = {}
        ctx.update(receipt_payload)
        if extra_context:
            ctx.update(extra_context)
        ctx.update(live_state)
        ctx.setdefault("concept_id", concept.concept_id)
        ctx["execution_boundary"] = concept.execution_boundary
        ctx["action_boundary"] = concept.action_boundary
        ctx["epistemic_class"] = concept.epistemic_class
        return ctx

    def _compute_shadow_diff(
        self,
        *,
        before_state: dict[str, Any],
        proposed_changes: dict[str, Any],
        action_params: dict[str, Any],
        action_type: str,
        target_system: str,
        target_resource_id: str,
        org_id: str,
    ) -> tuple[ShadowDiff, dict[str, Any]]:
        before_copy = copy.deepcopy(before_state)
        pre_sha = _sha256_canonical(before_copy)
        after_copy = copy.deepcopy(before_copy)
        updates = proposed_changes or action_params
        if updates:
            after_copy.update(copy.deepcopy(updates))
        else:
            after_copy["last_action"] = action_type
            after_copy["action_status"] = "APPLIED"

        all_keys = sorted(set(before_copy.keys()) | set(after_copy.keys()))
        field_diffs: list[dict[str, Any]] = []
        changed_fields: list[str] = []
        for k in all_keys:
            b_val = before_copy.get(k)
            a_val = after_copy.get(k)
            if k not in before_copy or k not in after_copy or b_val != a_val:
                changed_fields.append(k)
                field_diffs.append({"field": k, "before": b_val, "after": a_val})

        blast_radius = {
            "target_system": target_system,
            "target_resource_id": target_resource_id,
            "action_type": action_type,
            "org_id": org_id,
            "changed_fields": changed_fields,
            "field_count": len(changed_fields),
        }
        diff_body = {
            "pre_state_sha256": pre_sha,
            "before_state": before_copy,
            "after_state": after_copy,
            "field_diffs": field_diffs,
            "blast_radius": blast_radius,
        }
        diff_sha = _sha256_canonical(diff_body)
        shadow_diff = ShadowDiff(
            pre_state_sha256=pre_sha,
            before_state=before_copy,
            after_state=after_copy,
            field_diffs=field_diffs,
            blast_radius=blast_radius,
            diff_sha256=diff_sha,
        )
        compensating_action = {
            "action": "restore_pre_state",
            "target_system": target_system,
            "target_resource_id": target_resource_id,
            "before_state": before_copy,
            "revert_fields": {k: before_copy.get(k) for k in changed_fields if k in before_copy},
            "remove_fields": [k for k in changed_fields if k not in before_copy],
        }
        return shadow_diff, compensating_action

    @staticmethod
    def _normalize_preconditions(
        preconditions: list[ActionPrecondition | dict[str, Any]] | None,
    ) -> list[ActionPrecondition]:
        if not preconditions:
            return []
        result: list[ActionPrecondition] = []
        for p in preconditions:
            if isinstance(p, ActionPrecondition):
                result.append(p)
            else:
                result.append(
                    ActionPrecondition(
                        field=str(p["field"]),
                        op=str(p["op"]),
                        value=p.get("value"),
                        description=str(p.get("description", "")),
                    )
                )
        return result

    @staticmethod
    def _signing_payload_bytes(
        *,
        contract: ActionContract,
        signer_id: str,
        signer_role: str,
        org_id: str,
        approve: bool,
        meaning: str,
        timestamp_utc: str,
    ) -> bytes:
        return _canonical_json_bytes(
            {
                "contract_id": contract.contract_id,
                "concept_id": contract.concept_id,
                "diff_sha256": contract.shadow_diff.diff_sha256,
                "pre_state_sha256": contract.shadow_diff.pre_state_sha256,
                "read_receipt_hash": contract.read_receipt_hash,
                "signer_id": signer_id,
                "signer_role": signer_role,
                "org_id": org_id,
                "approve": approve,
                "meaning": meaning,
                "timestamp_utc": timestamp_utc,
            }
        )

    def _get_contract_locked(
        self,
        contract_id: str,
        *,
        tenant_id: str | None = None,
    ) -> ActionContract:
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        contract = self._contracts.get(contract_id)
        if self._storage is not None:
            raw = self._storage.get_record("action_contracts", eff_tenant, contract_id)
            if raw is not None:
                contract = ActionContract.from_dict(raw)
                self._contracts[contract_id] = contract
        if contract is None:
            raise KeyError(f"Unknown contract_id: {contract_id}")
        enforce_tenant_access(
            contract.tenant_id,
            tenant_id or self._tenant_id,
            resource=f"action_contract '{contract_id}'",
        )
        return contract

    def draft(
        self,
        *,
        principal: Principal,
        concept_id: str,
        action_type: str,
        target_system: str,
        target_resource_id: str,
        read_receipt_hash: str,
        proposed_changes: dict[str, Any] | None = None,
        action_params: dict[str, Any] | None = None,
        preconditions: list[ActionPrecondition | dict[str, Any]] | None = None,
        required_quorum: int = 2,
        required_roles: tuple[str, ...] | list[str] = (),
        rationale: str = "",
        read_context: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> ActionContract:
        if required_quorum < 1:
            raise ValueError("required_quorum must be at least 1.")

        catalog = load_okf_catalog(self.repo_root)
        if concept_id not in catalog:
            raise KeyError(f"Unknown OKF concept '{concept_id}'.")
        concept = catalog[concept_id]

        if principal.role not in concept.allowed_roles:
            raise PermissionError(
                f"Access denied: role '{principal.role}' is not authorized to draft actions for '{concept_id}'."
            )

        if concept.execution_boundary.strip().lower() == "read_only":
            raise PermissionError(
                f"BLOCKED_PRECONDITION: Concept '{concept_id}' has execution_boundary='read_only' and forbids external actions."
            )

        att_check, ossie_model = verify_attestation(concept, self.repo_root)
        if not att_check.verified or ossie_model is None:
            raise PermissionError(f"DRIFT_BLOCKED: {att_check.reason}")

        receipt_payload = self._lookup_verified_read_receipt(
            read_receipt_hash=read_receipt_hash,
            concept_id=concept_id,
            principal=principal,
        )

        live_state = self.connector.get_state(target_system, target_resource_id)
        norm_preconditions = self._normalize_preconditions(preconditions)
        eval_ctx = self._build_eval_context(
            live_state=live_state,
            receipt_payload=receipt_payload,
            concept=concept,
            extra_context=read_context,
        )
        for pre in norm_preconditions:
            ok, detail = pre.evaluate(eval_ctx)
            if not ok:
                raise PermissionError(f"BLOCKED_PRECONDITION: Precondition failed ({detail}).")

        changes = dict(proposed_changes or {})
        params = dict(action_params or {})
        shadow_diff, compensating_action = self._compute_shadow_diff(
            before_state=live_state,
            proposed_changes=changes,
            action_params=params,
            action_type=action_type,
            target_system=target_system,
            target_resource_id=target_resource_id,
            org_id=principal.org_id,
        )

        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if self._storage is not None:
                for raw in self._storage.list_records("action_contracts", eff_tenant):
                    cid_str = str(raw.get("contract_id", ""))
                    if cid_str.startswith("ACT-"):
                        try:
                            self._seq = max(self._seq, int(cid_str.split("-", 1)[1]))
                        except ValueError:
                            pass
            self._seq += 1
            seq = self._seq
            contract_id = f"ACT-{seq:04d}"
            contract = ActionContract(
                contract_id=contract_id,
                concept_id=concept_id,
                action_type=action_type,
                target_system=target_system,
                target_resource_id=target_resource_id,
                proposed_by=principal.user_id,
                org_id=principal.org_id,
                status=ActionContractStatus.DRAFTED,
                read_receipt_hash=read_receipt_hash,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=ossie_model.actual_sha256,
                epistemic_class=concept.epistemic_class,
                execution_boundary=concept.execution_boundary,
                preconditions=norm_preconditions,
                shadow_diff=shadow_diff,
                required_quorum=int(required_quorum),
                required_roles=tuple(str(r) for r in required_roles),
                signatures=[],
                proposed_changes=changes,
                action_params=params,
                rationale=rationale.strip(),
                created_utc=_utc_now_iso(),
                pre_state_sha256=shadow_diff.pre_state_sha256,
                compensating_action=compensating_action,
                context=dict(read_context or {}),
                allow_cross_org=bool(principal.allow_cross_org),
                proposed_role=principal.role,
                tenant_id=eff_tenant,
            )
            self._contracts[contract_id] = contract
            self._persist(contract, seq=seq)

        self.ledger.append(
            {
                "event": "action_contract_drafted",
                "status": ActionContractStatus.DRAFTED.value,
                "contract_id": contract_id,
                "concept_id": concept_id,
                "action_type": action_type,
                "target_system": target_system,
                "target_resource_id": target_resource_id,
                "proposed_by": principal.user_id,
                "principal_org": principal.org_id,
                "tenant_id": eff_tenant,
                "read_receipt_hash": read_receipt_hash,
                "okf_sha256": concept.doc_sha256,
                "ossie_sha256": ossie_model.actual_sha256,
                "pre_state_sha256": shadow_diff.pre_state_sha256,
                "diff_sha256": shadow_diff.diff_sha256,
                "required_quorum": contract.required_quorum,
                "required_roles": list(contract.required_roles),
                "autonomous_action_executed": False,
            }
        )
        return contract

    def sign(
        self,
        contract_id: str,
        *,
        signer_id: str,
        signer_role: str,
        org_id: str,
        approve: bool,
        meaning: str,
        allow_cross_org: bool = False,
        key_pair: Any | None = None,
        tenant_id: str | None = None,
    ) -> ActionContract:
        if len(meaning.strip()) < 10:
            raise ValueError("Electronic signature meaning must be at least 10 characters.")

        ed25519_cls = _get_ed25519_cls()

        with self._lock:
            contract = self._get_contract_locked(contract_id, tenant_id=tenant_id)

            if contract.status in _TERMINAL_SIGN_STATUSES:
                raise ValueError(
                    f"Cannot sign contract '{contract_id}' in terminal status '{contract.status.value}'."
                )

            if any(s.signer_id == signer_id for s in contract.signatures):
                raise ValueError(f"Duplicate signer_id '{signer_id}' for contract '{contract_id}'.")

            if org_id != contract.org_id and not allow_cross_org:
                raise PermissionError(
                    f"Cross-org signer '{signer_id}' ({org_id}) cannot sign contract for org '{contract.org_id}' without allow_cross_org."
                )

            ts = _utc_now_iso()
            meaning_clean = meaning.strip()
            payload_bytes = self._signing_payload_bytes(
                contract=contract,
                signer_id=signer_id,
                signer_role=signer_role,
                org_id=org_id,
                approve=approve,
                meaning=meaning_clean,
                timestamp_utc=ts,
            )
            hmac_sig = hmac.new(self._secret, payload_bytes, hashlib.sha256).hexdigest()

            kp = key_pair
            if kp is None:
                kp = self._signer_keys.get(signer_id)
                if kp is None:
                    kp = ed25519_cls.generate(key_id=f"stp-{signer_id}")
                    self._signer_keys[signer_id] = kp

            ed_sig_bytes = kp.sign(payload_bytes)
            ed_sig_b64 = base64.b64encode(ed_sig_bytes).decode("ascii")
            ed_pub_b64 = base64.b64encode(kp.public_key).decode("ascii")

            sig_obj = QuorumSignature(
                signer_id=signer_id,
                signer_role=signer_role,
                org_id=org_id,
                approve=bool(approve),
                meaning=meaning_clean,
                timestamp_utc=ts,
                hmac_sha256=hmac_sig,
                ed25519_signature=ed_sig_b64,
                ed25519_public_key=ed_pub_b64,
                key_id=str(getattr(kp, "key_id", "")),
            )
            contract.signatures.append(sig_obj)

            if not approve:
                contract.status = ActionContractStatus.REJECTED
            else:
                approvals = [s for s in contract.signatures if s.approve]
                approved_roles = {s.signer_role for s in approvals}
                roles_ok = set(contract.required_roles).issubset(approved_roles)
                if len(approvals) >= contract.required_quorum and roles_ok:
                    contract.status = ActionContractStatus.QUORUM_MET
                else:
                    contract.status = ActionContractStatus.QUORUM_PENDING

            self._persist(contract)

        self.ledger.append(
            {
                "event": "action_contract_signed",
                "status": contract.status.value,
                "contract_id": contract.contract_id,
                "concept_id": contract.concept_id,
                "signer_id": signer_id,
                "signer_role": signer_role,
                "org_id": org_id,
                "approve": bool(approve),
                "hmac_sha256": hmac_sig,
                "ed25519_signature": ed_sig_b64,
                "ed25519_public_key": ed_pub_b64,
                "autonomous_action_executed": False,
            }
        )
        return contract

    def _verify_signature_cryptography(self, contract: ActionContract, sig: QuorumSignature) -> bool:
        ed25519_cls = _get_ed25519_cls()
        payload_bytes = self._signing_payload_bytes(
            contract=contract,
            signer_id=sig.signer_id,
            signer_role=sig.signer_role,
            org_id=sig.org_id,
            approve=sig.approve,
            meaning=sig.meaning,
            timestamp_utc=sig.timestamp_utc,
        )
        expected_hmac = hmac.new(self._secret, payload_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_hmac, sig.hmac_sha256):
            return False
        try:
            pub_bytes = _decode_key_or_sig(sig.ed25519_public_key)
            sig_bytes = _decode_key_or_sig(sig.ed25519_signature)
        except (ValueError, binascii.Error):
            return False
        return bool(ed25519_cls.verify(pub_bytes, payload_bytes, sig_bytes))

    def execute(
        self,
        contract_id: str,
        *,
        executed_by: str = "system",
        tenant_id: str | None = None,
    ) -> ActionContract:
        with self._lock:
            contract = self._get_contract_locked(contract_id, tenant_id=tenant_id)

            if contract.status != ActionContractStatus.QUORUM_MET:
                self.ledger.append(
                    {
                        "event": "action_execution_blocked",
                        "status": ActionContractStatus.BLOCKED_QUORUM.value,
                        "contract_id": contract.contract_id,
                        "current_status": contract.status.value,
                        "reason": f"Contract is in status '{contract.status.value}', expected 'QUORUM_MET'.",
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(
                    f"BLOCKED_QUORUM: Contract '{contract_id}' cannot execute in status '{contract.status.value}'."
                )

            approvals = [s for s in contract.signatures if s.approve]
            approved_roles = {s.signer_role for s in approvals}
            if len(approvals) < contract.required_quorum or not set(contract.required_roles).issubset(approved_roles):
                contract.status = ActionContractStatus.BLOCKED_QUORUM
                self._persist(contract)
                self.ledger.append(
                    {
                        "event": "action_execution_blocked",
                        "status": ActionContractStatus.BLOCKED_QUORUM.value,
                        "contract_id": contract.contract_id,
                        "reason": "Quorum count or required roles not satisfied.",
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError("BLOCKED_QUORUM: Multi-party quorum requirements are not satisfied.")

            for sig in approvals:
                if not self._verify_signature_cryptography(contract, sig):
                    contract.status = ActionContractStatus.BLOCKED_QUORUM
                    self._persist(contract)
                    self.ledger.append(
                        {
                            "event": "action_execution_blocked",
                            "status": ActionContractStatus.BLOCKED_QUORUM.value,
                            "contract_id": contract.contract_id,
                            "signer_id": sig.signer_id,
                            "reason": "HMAC-SHA256 or Ed25519 signature verification failed.",
                            "autonomous_action_executed": False,
                        }
                    )
                    raise PermissionError(
                        f"BLOCKED_QUORUM: Cryptographic signature verification failed for signer '{sig.signer_id}'."
                    )

            # Re-verify OKF <-> Ossie attestation
            catalog = load_okf_catalog(self.repo_root)
            concept = catalog.get(contract.concept_id)
            if concept is None:
                self.ledger.append(
                    {
                        "event": "action_execution_drift_blocked",
                        "status": "DRIFT_BLOCKED",
                        "contract_id": contract.contract_id,
                        "reason": f"Concept '{contract.concept_id}' removed from catalog.",
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(f"DRIFT_BLOCKED: Concept '{contract.concept_id}' missing from OKF catalog.")

            att_check, ossie_model = verify_attestation(concept, self.repo_root)
            if (
                not att_check.verified
                or ossie_model is None
                or concept.doc_sha256 != contract.okf_sha256
                or ossie_model.actual_sha256 != contract.ossie_sha256
            ):
                self.ledger.append(
                    {
                        "event": "action_execution_drift_blocked",
                        "status": "DRIFT_BLOCKED",
                        "contract_id": contract.contract_id,
                        "concept_id": contract.concept_id,
                        "reason": att_check.reason,
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(f"DRIFT_BLOCKED: {att_check.reason}")

            if concept.execution_boundary.strip().lower() == "read_only":
                contract.status = ActionContractStatus.BLOCKED_PRECONDITION
                self._persist(contract)
                raise PermissionError(
                    f"BLOCKED_PRECONDITION: Concept '{contract.concept_id}' execution_boundary is now 'read_only'."
                )

            # TOCTOU target state check
            live_state = self.connector.get_state(contract.target_system, contract.target_resource_id)
            current_state_sha256 = _sha256_canonical(live_state)
            if current_state_sha256 != contract.shadow_diff.pre_state_sha256:
                contract.status = ActionContractStatus.BLOCKED_PRECONDITION
                self._persist(contract)
                self.ledger.append(
                    {
                        "event": "action_execution_blocked",
                        "status": ActionContractStatus.BLOCKED_PRECONDITION.value,
                        "contract_id": contract.contract_id,
                        "expected_pre_state_sha256": contract.shadow_diff.pre_state_sha256,
                        "current_state_sha256": current_state_sha256,
                        "reason": "TOCTOU state drift detected prior to execution.",
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(
                    "BLOCKED_PRECONDITION: Target state changed after shadow diff (TOCTOU drift detected)."
                )

            # Re-verify preconditions at execution time
            exec_role = contract.proposed_role or (
                "executive"
                if contract.allow_cross_org
                else (concept.allowed_roles[0] if concept.allowed_roles else "executive")
            )
            receipt_payload = self._lookup_verified_read_receipt(
                read_receipt_hash=contract.read_receipt_hash,
                concept_id=contract.concept_id,
                principal=Principal(
                    user_id=contract.proposed_by,
                    role=exec_role,
                    org_id=contract.org_id,
                    allow_cross_org=contract.allow_cross_org,
                ),
            )
            eval_ctx = self._build_eval_context(
                live_state=live_state,
                receipt_payload=receipt_payload,
                concept=concept,
                extra_context=contract.context,
            )
            for pre in contract.preconditions:
                ok, detail = pre.evaluate(eval_ctx)
                if not ok:
                    contract.status = ActionContractStatus.BLOCKED_PRECONDITION
                    self._persist(contract)
                    self.ledger.append(
                        {
                            "event": "action_execution_blocked",
                            "status": ActionContractStatus.BLOCKED_PRECONDITION.value,
                            "contract_id": contract.contract_id,
                            "reason": f"Precondition failed at execution time: {detail}",
                            "autonomous_action_executed": False,
                        }
                    )
                    raise PermissionError(
                        f"BLOCKED_PRECONDITION: Precondition failed at execution time ({detail})."
                    )

            post_state = self.connector.apply_action(contract)
            post_state_sha256 = _sha256_canonical(post_state)
            rollback_token = f"rb-{secrets.token_hex(16)}"

            _, exec_receipt_hash = self.ledger.append(
                {
                    "event": "ExecutionReceipt",
                    "status": ActionContractStatus.EXECUTED.value,
                    "contract_id": contract.contract_id,
                    "concept_id": contract.concept_id,
                    "action_type": contract.action_type,
                    "target_system": contract.target_system,
                    "target_resource_id": contract.target_resource_id,
                    "executed_by": executed_by,
                    "okf_sha256": contract.okf_sha256,
                    "ossie_sha256": contract.ossie_sha256,
                    "pre_state_sha256": contract.shadow_diff.pre_state_sha256,
                    "post_state_sha256": post_state_sha256,
                    "diff_sha256": contract.shadow_diff.diff_sha256,
                    "rollback_token_sha256": hashlib.sha256(rollback_token.encode("utf-8")).hexdigest(),
                    "signers": [
                        {
                            "signer_id": s.signer_id,
                            "signer_role": s.signer_role,
                            "hmac_sha256": s.hmac_sha256,
                            "ed25519_public_key": s.ed25519_public_key,
                        }
                        for s in approvals
                    ],
                    "autonomous_action_executed": False,
                    "governed_action_executed": True,
                }
            )

            contract.status = ActionContractStatus.EXECUTED
            contract.executed_utc = _utc_now_iso()
            contract.post_state_sha256 = post_state_sha256
            contract.rollback_token = rollback_token
            contract.execution_receipt_hash = exec_receipt_hash
            self._persist(contract)
            return contract

    def rollback(
        self,
        contract_id: str,
        *,
        rollback_token: str,
        actor_id: str,
        actor_role: str = "executive",
        reason: str = "",
        tenant_id: str | None = None,
    ) -> ActionContract:
        with self._lock:
            contract = self._get_contract_locked(contract_id, tenant_id=tenant_id)

            if contract.status != ActionContractStatus.EXECUTED:
                raise ValueError(
                    f"Cannot rollback contract '{contract_id}' from status '{contract.status.value}'; must be 'EXECUTED'."
                )

            if not contract.rollback_token or not hmac.compare_digest(contract.rollback_token, rollback_token):
                raise ValueError(f"Invalid rollback_token for contract '{contract_id}'.")

            authorized = (
                actor_id == contract.proposed_by
                or any(s.signer_id == actor_id for s in contract.signatures)
                or actor_role in _AUTHORIZED_ROLLBACK_ROLES
            )
            if not authorized:
                raise PermissionError(
                    f"Actor '{actor_id}' ({actor_role}) is not authorized to rollback contract '{contract_id}'."
                )

            post_rb_state = self.connector.compensate_action(contract)
            post_rb_sha256 = _sha256_canonical(post_rb_state)
            rollback_verified = post_rb_sha256 == contract.shadow_diff.pre_state_sha256

            _, rb_receipt_hash = self.ledger.append(
                {
                    "event": "RollbackReceipt",
                    "status": ActionContractStatus.ROLLED_BACK.value,
                    "contract_id": contract.contract_id,
                    "concept_id": contract.concept_id,
                    "actor_id": actor_id,
                    "actor_role": actor_role,
                    "reason": reason.strip(),
                    "pre_state_sha256": contract.shadow_diff.pre_state_sha256,
                    "post_state_sha256": contract.post_state_sha256,
                    "post_rollback_state_sha256": post_rb_sha256,
                    "rollback_verified": rollback_verified,
                    "autonomous_action_executed": False,
                }
            )

            contract.status = ActionContractStatus.ROLLED_BACK
            contract.rolled_back_utc = _utc_now_iso()
            contract.post_rollback_state_sha256 = post_rb_sha256
            contract.rollback_verified = rollback_verified
            contract.rollback_receipt_hash = rb_receipt_hash
            self._persist(contract)
            return contract

    def get(self, contract_id: str, *, tenant_id: str | None = None) -> ActionContract:
        with self._lock:
            return self._get_contract_locked(contract_id, tenant_id=tenant_id)

    def list_all(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if self._storage is not None:
                for raw in self._storage.list_records("action_contracts", eff_tenant):
                    c = ActionContract.from_dict(raw)
                    self._contracts[c.contract_id] = c
            items = list(self._contracts.values())
            if scoped:
                items = [c for c in items if c.tenant_id == eff_tenant]
            return [c.to_dict() for c in items]

    list_contracts = list_all


ActionContractEngine = ActionContractManager
