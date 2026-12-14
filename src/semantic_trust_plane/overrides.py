from __future__ import annotations

import hashlib
import hmac
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from .ledger import ReceiptLedger
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id


ProposalStatus = Literal["PENDING_APPROVAL", "APPROVED", "REJECTED"]


@dataclass(frozen=True)
class GovernedProposal:
    """Human-in-the-loop (HITL) override or escalation proposal with cryptographic signature."""

    proposal_id: str
    kind: Literal["escalation_action", "policy_override"]
    concept_id: str
    receipt_hash: str
    proposed_by: str
    summary: str
    rationale: str
    status: ProposalStatus
    created_utc: str
    decision_by: str | None = None
    decision_meaning: str | None = None
    decision_signature: str | None = None
    tenant_id: str = "default"


class OverrideGovernanceQueue:
    """Prevents silent agent memory poisoning and enforces HITL sign-off for actions.

    - Consequential actions (e.g., issuing a replenishment PO from `concept.inventory_at_risk`)
      are never executed autonomously; they enter this queue as `PENDING_APPROVAL`.
    - Human overrides of metric interpretations are recorded with mandatory rationale (>= 10 chars)
      and bound to an HMAC-SHA256 electronic signature in the shared ReceiptLedger.
    """

    _COLLECTION = "proposals"

    def __init__(
        self,
        ledger: ReceiptLedger,
        signing_secret: str = "dev-local-hmac-key",
        *,
        storage_backend: Any | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self._ledger = ledger
        self._secret = signing_secret.encode("utf-8")
        self._storage = storage_backend
        self._tenant_id = tenant_id
        self._lock = threading.RLock()
        self._proposals_by_tenant: dict[tuple[str, str], GovernedProposal] = {}
        self._proposals: dict[str, GovernedProposal] = {}

    @staticmethod
    def _from_dict(data: dict[str, Any]) -> GovernedProposal:
        return GovernedProposal(
            proposal_id=str(data["proposal_id"]),
            kind=data["kind"],
            concept_id=str(data["concept_id"]),
            receipt_hash=str(data["receipt_hash"]),
            proposed_by=str(data["proposed_by"]),
            summary=str(data["summary"]),
            rationale=str(data["rationale"]),
            status=data["status"],
            created_utc=str(data["created_utc"]),
            decision_by=data.get("decision_by"),
            decision_meaning=data.get("decision_meaning"),
            decision_signature=data.get("decision_signature"),
            tenant_id=str(data.get("tenant_id", "default")),
        )

    def _next_proposal_id_locked(self, eff_tenant: str) -> str:
        tenant_items = [prop for (tid, _), prop in self._proposals_by_tenant.items() if tid == eff_tenant]
        max_num = len(tenant_items)
        for prop in tenant_items:
            pid = prop.proposal_id
            if pid.startswith("PROP-"):
                try:
                    max_num = max(max_num, int(pid.split("-", 1)[1]))
                except ValueError:
                    pass
        if self._storage is not None:
            for rec in self._storage.list_records(self._COLLECTION, eff_tenant):
                pid = str(rec.get("proposal_id", ""))
                if pid.startswith("PROP-"):
                    try:
                        max_num = max(max_num, int(pid.split("-", 1)[1]))
                    except ValueError:
                        pass
        return f"PROP-{max_num + 1:04d}"

    def submit(
        self,
        *,
        kind: Literal["escalation_action", "policy_override"],
        concept_id: str,
        receipt_hash: str,
        proposed_by: str,
        summary: str,
        rationale: str,
        tenant_id: str | None = None,
    ) -> GovernedProposal:
        if len(rationale.strip()) < 10:
            raise ValueError("Mandatory governance rationale must be at least 10 characters.")

        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        with self._lock:
            pid = self._next_proposal_id_locked(eff_tenant)
            prop = GovernedProposal(
                proposal_id=pid,
                kind=kind,
                concept_id=concept_id,
                receipt_hash=receipt_hash,
                proposed_by=proposed_by,
                summary=summary,
                rationale=rationale.strip(),
                status="PENDING_APPROVAL",
                created_utc=now,
                tenant_id=eff_tenant,
            )
            self._proposals_by_tenant[(eff_tenant, pid)] = prop
            self._proposals[pid] = prop
            if self._storage is not None:
                self._storage.put_record(self._COLLECTION, eff_tenant, pid, asdict(prop))

        self._ledger.append(
            {
                "event": "hitl_proposal_submitted",
                "proposal_id": pid,
                "kind": kind,
                "concept_id": concept_id,
                "receipt_hash": receipt_hash,
                "proposed_by": proposed_by,
                "tenant_id": eff_tenant,
                "autonomous_action_executed": False,
            },
            tenant_id=eff_tenant,
        )
        return prop

    def review(
        self,
        *,
        proposal_id: str,
        reviewer_id: str,
        reviewer_role: str,
        approve: bool,
        meaning: str,
        tenant_id: str | None = None,
    ) -> GovernedProposal:
        if reviewer_role not in {"finance_controller", "supply_chain_director", "executive"}:
            raise PermissionError(
                f"Role '{reviewer_role}' is not authorized to sign HITL governance decisions."
            )
        if len(meaning.strip()) < 10:
            raise ValueError("Electronic signature meaning/rationale must be at least 10 characters.")

        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        with self._lock:
            existing: GovernedProposal | None = None
            if self._storage is not None:
                raw = self._storage.get_record(self._COLLECTION, eff_tenant, proposal_id)
                if raw is not None:
                    existing = self._from_dict(raw)
                    self._proposals_by_tenant[(existing.tenant_id, proposal_id)] = existing
                    self._proposals[proposal_id] = existing
            if existing is None:
                existing = self._proposals_by_tenant.get((eff_tenant, proposal_id))
            if existing is None:
                legacy = self._proposals.get(proposal_id)
                if legacy is not None and legacy.tenant_id == eff_tenant:
                    existing = legacy
            if existing is None:
                # Check if proposal_id exists under a different tenant so cross-tenant
                # checks report CROSS_TENANT_FORBIDDEN when scoped, or resolve when unscoped.
                for (_, pid), prop in self._proposals_by_tenant.items():
                    if pid == proposal_id:
                        existing = prop
                        break
            if existing is None:
                existing = self._proposals.get(proposal_id)
            if existing is None and self._storage is not None and not scoped:
                for raw in self._storage.list_records(self._COLLECTION, None):
                    if str(raw.get("proposal_id", "")) == proposal_id:
                        existing = self._from_dict(raw)
                        self._proposals_by_tenant[(existing.tenant_id, proposal_id)] = existing
                        self._proposals[proposal_id] = existing
                        break
            if existing is None:
                raise KeyError(f"Unknown proposal_id: {proposal_id}")
            enforce_tenant_access(existing.tenant_id, tenant_id or self._tenant_id, resource=f"proposal '{proposal_id}'")

            new_status: ProposalStatus = "APPROVED" if approve else "REJECTED"
            sig_payload = f"{proposal_id}|{new_status}|{reviewer_id}|{reviewer_role}|{existing.receipt_hash}|{meaning.strip()}"
            signature = hmac.new(self._secret, sig_payload.encode("utf-8"), hashlib.sha256).hexdigest()

            updated = GovernedProposal(
                proposal_id=existing.proposal_id,
                kind=existing.kind,
                concept_id=existing.concept_id,
                receipt_hash=existing.receipt_hash,
                proposed_by=existing.proposed_by,
                summary=existing.summary,
                rationale=existing.rationale,
                status=new_status,
                created_utc=existing.created_utc,
                decision_by=f"{reviewer_id} ({reviewer_role})",
                decision_meaning=meaning.strip(),
                decision_signature=signature,
                tenant_id=existing.tenant_id,
            )
            self._proposals_by_tenant[(updated.tenant_id, proposal_id)] = updated
            self._proposals[proposal_id] = updated
            if self._storage is not None:
                self._storage.put_record(self._COLLECTION, updated.tenant_id, proposal_id, asdict(updated))

        self._ledger.append(
            {
                "event": "hitl_proposal_reviewed",
                "proposal_id": proposal_id,
                "status": new_status,
                "reviewer_id": reviewer_id,
                "reviewer_role": reviewer_role,
                "tenant_id": updated.tenant_id,
                "signature_hmac_sha256": signature,
            },
            tenant_id=updated.tenant_id,
        )
        return updated

    def _load_scoped_proposals(self, tenant_id: str | None = None) -> list[GovernedProposal]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        with self._lock:
            if self._storage is not None:
                partition = eff_tenant if scoped else None
                for raw in self._storage.list_records(self._COLLECTION, partition):
                    prop = self._from_dict(raw)
                    self._proposals_by_tenant[(prop.tenant_id, prop.proposal_id)] = prop
                    self._proposals[prop.proposal_id] = prop
            merged = dict(self._proposals_by_tenant)
            if self._storage is None:
                for pid, prop in self._proposals.items():
                    same_pid_count = sum(1 for (_, p) in merged if p == pid)
                    if same_pid_count <= 1:
                        merged[(prop.tenant_id, pid)] = prop
            items = list(merged.values())
            if scoped:
                items = [p for p in items if p.tenant_id == eff_tenant]
            return items

    def list_all(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        return [asdict(p) for p in self._load_scoped_proposals(tenant_id=tenant_id)]

    def export_dpo_pairs(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """Export approved policy overrides as dataforge-align preference pairs."""
        pairs: list[dict[str, Any]] = []
        for p in self._load_scoped_proposals(tenant_id=tenant_id):
            if p.kind == "policy_override" and p.status == "APPROVED":
                pairs.append(
                    {
                        "id": f"stp_{p.proposal_id.lower()}",
                        "domain": "semantic_governance",
                        "tenant_id": p.tenant_id,
                        "prompt": f"Apply governed OKF policy for {p.concept_id}: {p.summary}",
                        "chosen": p.decision_meaning or p.rationale,
                        "rejected": f"Unverified agent answer prior to override (receipt {p.receipt_hash[:12]}).",
                        "receipt_hash": p.receipt_hash,
                        "signature_hmac_sha256": p.decision_signature,
                    }
                )
        return pairs
