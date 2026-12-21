"""Bridge between semantic-trust-plane FederationMeshManager and MechTrust OS witness & CRL controls."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from typing import Any

from .federation_mesh import (
    CRLGossipEnvelope,
    EquivocationError,
    FederationConflictError,
    FederationMeshManager,
    FederationValidationError,
    MerkleWitnessCheckpoint,
    PeerNodeRecord,
    WitnessVerificationResult,
    verify_witness_checkpoint,
)


class MechWitnessBridge:
    """Bridges FederationMeshManager with MechTrust OS witness co-signing, CRL controls, and quarantine."""

    def __init__(self, federation: FederationMeshManager) -> None:
        self.federation = federation

    def check_control_allowed(
        self,
        *,
        probe_ids: Sequence[str] = (),
        registry_digest: str | None = None,
        policy_id: str | None = None,
        policy_version: str | None = None,
    ) -> dict[str, Any]:
        """Fail closed if any referenced probe/registry or steering policy has been revoked via CRL."""
        probe_candidates: list[str] = [str(p).strip() for p in probe_ids if str(p).strip()]
        if registry_digest and str(registry_digest).strip():
            probe_candidates.append(str(registry_digest).strip())

        for target in probe_candidates:
            if self.federation.is_probe_revoked(target):
                raise FederationConflictError(
                    "REVOKED_PROBE_OR_POLICY",
                    f"Probe/registry target '{target}' is revoked by federation CRL.",
                )

        policy_candidates: list[str] = []
        if policy_id and str(policy_id).strip():
            clean_pid = str(policy_id).strip()
            policy_candidates.append(clean_pid)
            if policy_version and str(policy_version).strip():
                policy_candidates.append(f"{clean_pid}@{str(policy_version).strip()}")

        for target in policy_candidates:
            if self.federation.is_policy_revoked(target):
                raise FederationConflictError(
                    "REVOKED_PROBE_OR_POLICY",
                    f"SteeringPolicy target '{target}' is revoked by federation CRL.",
                )

        return {
            "allowed": True,
            "revoked": False,
            "checked_probes": probe_candidates,
            "checked_policies": policy_candidates,
        }

    def publish_control_revocation(
        self,
        revocations: Sequence[dict[str, Any]],
        *,
        apply_locally: bool = True,
        lamport_seq: int | None = None,
        nonce: str | None = None,
        issued_at_utc: str | None = None,
    ) -> CRLGossipEnvelope:
        """Publish signed CRL gossip for probe/policy/claim/key/delegation revocations."""
        env = self.federation.publish_crl_gossip(
            revocations,
            lamport_seq=lamport_seq,
            nonce=nonce,
            issued_at_utc=issued_at_utc,
        )
        if apply_locally:
            for item in env.revocations:
                kind = str(item.get("kind", "")).strip()
                target_id = str(item.get("target_id", "")).strip()
                if kind in ("probe", "policy") and target_id:
                    self.federation.record_control_revocation(
                        kind=kind,
                        target_id=target_id,
                        reason=str(item.get("reason", "revoked_by_federation")),
                        revoked_by=str(item.get("revoked_by", self.federation.node_id)),
                        issuer_org_id=str(item.get("issuer_org_id", self.federation.org_id)),
                        revoked_utc=str(item.get("revoked_utc", "")),
                    )
        return env

    def ingest_crl_gossip(
        self,
        envelope: CRLGossipEnvelope | dict[str, Any],
    ) -> dict[str, Any]:
        """Ingest signed CRL gossip (validating signature, freshness, replay, and peer quarantine)."""
        return self.federation.ingest_crl_gossip(envelope)

    def cosign_mech_checkpoint(
        self,
        checkpoint: MerkleWitnessCheckpoint | dict[str, Any],
        *,
        quorum_required: int | None = None,
        probe_ids: Sequence[str] = (),
        registry_digest: str | None = None,
        policy_id: str | None = None,
        policy_version: str | None = None,
    ) -> MerkleWitnessCheckpoint:
        """Enforce CRL control status fail-closed, then witness/cosign the checkpoint."""
        self.check_control_allowed(
            probe_ids=probe_ids,
            registry_digest=registry_digest,
            policy_id=policy_id,
            policy_version=policy_version,
        )
        return self.federation.witness_checkpoint(
            checkpoint,
            quorum_required=quorum_required,
        )

    def verify_quorum_offline(
        self,
        checkpoint: MerkleWitnessCheckpoint | dict[str, Any],
        *,
        trusted_peers: dict[str, str] | Sequence[PeerNodeRecord | dict[str, Any]] | None = None,
        prior_checkpoints: Sequence[MerkleWitnessCheckpoint | dict[str, Any]] | None = None,
        quorum_required: int | None = None,
    ) -> WitnessVerificationResult:
        return verify_witness_checkpoint(
            checkpoint,
            trusted_peers=trusted_peers,
            prior_checkpoints=prior_checkpoints or (),
            quorum_required=quorum_required,
        )

    def revoked_controls_summary(self) -> dict[str, Any]:
        probes = self.federation.list_revoked_controls("probe")
        policies = self.federation.list_revoked_controls("policy")
        return {
            "node_id": self.federation.node_id,
            "revoked_probes": probes,
            "revoked_policies": policies,
            "count": len(probes) + len(policies),
        }

    def equivocation_summary(self) -> dict[str, Any]:
        alerts = [a.to_dict() for a in self.federation.list_equivocations()]
        quarantined = [
            p.to_dict()
            for p in self.federation.list_peers()
            if p.status == "QUARANTINED"
        ]
        return {
            "node_id": self.federation.node_id,
            "local_quarantined": bool(self.federation._local_quarantined),
            "equivocations_count": len(alerts),
            "equivocations": alerts,
            "quarantined_count": len(quarantined),
            "quarantined_peers": quarantined,
        }

    def status_summary(self) -> dict[str, Any]:
        peers = [p.to_dict() for p in self.federation.list_peers()]
        controls = self.revoked_controls_summary()
        eqv = self.equivocation_summary()
        return {
            "node_id": self.federation.node_id,
            "org_id": self.federation.org_id,
            "endpoint_url": self.federation.endpoint_url,
            "key_id": self.federation.signer.key_id,
            "public_key_b64": base64.b64encode(self.federation.signer.public_key).decode("ascii"),
            "local_quarantined": eqv["local_quarantined"],
            "peers": peers,
            "revoked_probes": controls["revoked_probes"],
            "revoked_policies": controls["revoked_policies"],
            "equivocations": eqv["equivocations"],
            "quarantined_peers": eqv["quarantined_peers"],
        }


__all__ = [
    "EquivocationError",
    "FederationConflictError",
    "FederationValidationError",
    "MechWitnessBridge",
]
