from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from .ledger import ReceiptLedger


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


class OverrideGovernanceQueue:
    """Prevents silent agent memory poisoning and enforces HITL sign-off for actions.

    - Consequential actions (e.g., issuing a replenishment PO from `concept.inventory_at_risk`)
      are never executed autonomously; they enter this queue as `PENDING_APPROVAL`.
    - Human overrides of metric interpretations are recorded with mandatory rationale (>= 10 chars)
      and bound to an HMAC-SHA256 electronic signature in the shared ReceiptLedger.
    """

    def __init__(self, ledger: ReceiptLedger, signing_secret: str = "dev-local-hmac-key") -> None:
        self._ledger = ledger
        self._secret = signing_secret.encode("utf-8")
        self._proposals: dict[str, GovernedProposal] = {}

    def submit(
        self,
        *,
        kind: Literal["escalation_action", "policy_override"],
        concept_id: str,
        receipt_hash: str,
        proposed_by: str,
        summary: str,
        rationale: str,
    ) -> GovernedProposal:
        if len(rationale.strip()) < 10:
            raise ValueError("Mandatory governance rationale must be at least 10 characters.")

        pid = f"PROP-{len(self._proposals) + 1:04d}"
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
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
        )
        self._proposals[pid] = prop
        self._ledger.append(
            {
                "event": "hitl_proposal_submitted",
                "proposal_id": pid,
                "kind": kind,
                "concept_id": concept_id,
                "receipt_hash": receipt_hash,
                "proposed_by": proposed_by,
                "autonomous_action_executed": False,
            }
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
    ) -> GovernedProposal:
        if proposal_id not in self._proposals:
            raise KeyError(f"Unknown proposal_id: {proposal_id}")
        if reviewer_role not in {"finance_controller", "supply_chain_director", "executive"}:
            raise PermissionError(
                f"Role '{reviewer_role}' is not authorized to sign HITL governance decisions."
            )
        if len(meaning.strip()) < 10:
            raise ValueError("Electronic signature meaning/rationale must be at least 10 characters.")

        existing = self._proposals[proposal_id]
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
        )
        self._proposals[proposal_id] = updated
        self._ledger.append(
            {
                "event": "hitl_proposal_reviewed",
                "proposal_id": proposal_id,
                "status": new_status,
                "reviewer_id": reviewer_id,
                "reviewer_role": reviewer_role,
                "signature_hmac_sha256": signature,
            }
        )
        return updated

    def list_all(self) -> list[dict[str, Any]]:
        from dataclasses import asdict

        return [asdict(p) for p in self._proposals.values()]

    def export_dpo_pairs(self) -> list[dict[str, Any]]:
        """Export approved policy overrides as dataforge-align preference pairs."""
        pairs: list[dict[str, Any]] = []
        for p in self._proposals.values():
            if p.kind == "policy_override" and p.status == "APPROVED":
                pairs.append(
                    {
                        "id": f"stp_{p.proposal_id.lower()}",
                        "domain": "semantic_governance",
                        "prompt": f"Apply governed OKF policy for {p.concept_id}: {p.summary}",
                        "chosen": p.decision_meaning or p.rationale,
                        "rejected": f"Unverified agent answer prior to override (receipt {p.receipt_hash[:12]}).",
                        "receipt_hash": p.receipt_hash,
                        "signature_hmac_sha256": p.decision_signature,
                    }
                )
        return pairs
