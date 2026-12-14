"""Typed Pydantic v2 models for the Semantic Trust Plane Python SDK (v8.0.0)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SDKModel(BaseModel):
    """Base model allowing forward-compatible extra fields."""

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Health, Liveness, Readiness & Ops
# ---------------------------------------------------------------------------


class HealthResponse(SDKModel):
    status: str
    concepts_loaded: int = 0
    attestations_verified: int = 0
    ledger_verified: bool = True
    ledger_note: str = ""


class HealthzResponse(SDKModel):
    status: str = "alive"
    version: str = "8.0.0"
    draining: bool = False
    active_streams: int = 0


class ReadyzResponse(SDKModel):
    status: str = "ready"
    version: str = "8.0.0"
    draining: bool = False
    active_streams: int = 0
    checks: dict[str, Any] = Field(default_factory=dict)


class OpsStatusResponse(SDKModel):
    version: str = "8.0.0"
    auth_enforced: bool = False
    tenancy_enforced: bool = False
    liveness: dict[str, Any] = Field(default_factory=dict)
    storage: dict[str, Any] = Field(default_factory=dict)
    coordinator: dict[str, Any] = Field(default_factory=dict)
    kms: dict[str, Any] = Field(default_factory=dict)
    tenants_count: int = 0
    plugins_count: int = 0


class OpsKeysResponse(SDKModel):
    configured: bool = True
    provider: str = "local"
    active_kid: str = ""
    keys: list[dict[str, Any]] = Field(default_factory=list)
    jwks: dict[str, Any] = Field(default_factory=dict)


class OpsKeyRotateResponse(SDKModel):
    rotated: bool = True
    provider: str = "local"
    active_kid: str = ""
    key: dict[str, Any] = Field(default_factory=dict)
    jwks: dict[str, Any] = Field(default_factory=dict)


class OpsTenantsResponse(SDKModel):
    count: int = 0
    tenants: list[dict[str, Any]] = Field(default_factory=list)


class OpsTenantUpsertResponse(SDKModel):
    upserted: bool = True
    tenant: dict[str, Any] = Field(default_factory=dict)


class OpsPluginsResponse(SDKModel):
    groups: list[str] = Field(default_factory=list)
    count: int = 0
    plugins: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Core Semantic & Query Models
# ---------------------------------------------------------------------------


class ConceptSummary(SDKModel):
    concept_id: str
    title: str = ""
    domain: str = ""
    owner: str = ""
    ossie_model: str = ""
    ossie_metric: str = ""
    attestation_sha256: str = ""
    allowed_roles: list[str] = Field(default_factory=list)
    forbidden_fields: list[str] = Field(default_factory=list)
    max_staleness_hours: int = 24
    action_boundary: str = ""
    epistemic_class: str = "measured"
    execution_boundary: str = "read_only"


class AttestationCheckModel(SDKModel):
    concept_id: str
    ossie_model: str = ""
    expected_sha256: str = ""
    actual_sha256: str = ""
    verified: bool = False
    reason: str = ""


class VerifyResponse(SDKModel):
    all_verified: bool = False
    checks: list[AttestationCheckModel] = Field(default_factory=list)


class ObservatoryResponse(SDKModel):
    schema_id: str | None = Field(default=None, alias="schema")
    mesh_version: str = "8.0.0"
    generated_utc: str = ""
    workspace_root: str = ""
    summary: dict[str, Any] = Field(default_factory=dict)
    repos: list[dict[str, Any]] = Field(default_factory=list)
    provenance: dict[str, Any] | None = None


class LineageGraphResponse(SDKModel):
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    mermaid: str = ""


class CompileResponse(SDKModel):
    status: str
    dialect: str | None = None
    concept_id: str | None = None
    ossie_sha256: str | None = None
    sql: str | None = None
    params: dict[str, Any] | list[Any] | None = None
    reason: str | None = None


class TokenResponse(SDKModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str = ""
    role: str = ""
    org_id: str = ""


class PolicyCitationModel(SDKModel):
    concept_id: str
    source_path: str = ""
    doc_sha256: str = ""
    start_char: int = 0
    end_char: int = 0


class QueryResponse(SDKModel):
    status: str
    concept_id: str = ""
    summary: str = ""
    rows: list[dict[str, Any]] = Field(default_factory=list)
    compiled_sql: str | None = None
    okf_sha256: str | None = None
    ossie_sha256: str | None = None
    attestation_verified: bool = False
    policy_checks: list[str] = Field(default_factory=list)
    citation: PolicyCitationModel | None = None
    receipt_hash: str = ""
    receipt_index: int = 0
    abstention_or_denial_reason: str | None = None
    recommended_next_step: str | None = None


class AskResponse(SDKModel):
    question: str
    nl_resolution: dict[str, Any] = Field(default_factory=dict)
    decision: QueryResponse


class ReceiptListResponse(SDKModel):
    chain_verified: bool = True
    verification_message: str = ""
    merkle_root: str = ""
    count: int = 0
    entries: list[dict[str, Any]] = Field(default_factory=list)


class ReceiptBundleResponse(SDKModel):
    merkle_root: str = ""
    entry_count: int = 0
    entries: list[dict[str, Any]] = Field(default_factory=list)
    provenance: dict[str, Any] | None = None


class ProvenanceVerifyResponse(SDKModel):
    verified: bool
    message: str = ""
    merkle_root: str | None = None
    entry_count: int = 0
    has_provenance: bool = False


class WarehousesStatusResponse(SDKModel):
    count: int = 0
    warehouses: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)


class FederatedQueryResponse(SDKModel):
    status: str
    summary: str = ""
    rows: list[dict[str, Any]] = Field(default_factory=list)
    sub_receipts: list[dict[str, Any]] = Field(default_factory=list)
    federated_merkle_root: str = ""
    receipt_hash: str = ""
    receipt_index: int = 0
    policy_checks: list[str] = Field(default_factory=list)
    abstention_or_denial_reason: str | None = None


class FederatedKnowledgeResponse(SDKModel):
    status: str = "VERIFIED"
    query: str = ""
    results: list[dict[str, Any]] = Field(default_factory=list)
    observatory: dict[str, Any] | None = None


class EvalGateResponse(SDKModel):
    passed: bool = False
    accuracy: float | None = None
    results: list[dict[str, Any]] = Field(default_factory=list)
    red_team_passed: bool | None = None


class PreflightResponse(SDKModel):
    passed: bool = False
    gates: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Governance: Actions, Healing, Adapters, Proposals, Sentinel, Sessions
# ---------------------------------------------------------------------------


class ActionContractResponse(SDKModel):
    contract_id: str
    concept_id: str = ""
    action_type: str = ""
    target_system: str = ""
    target_resource_id: str = ""
    proposed_by: str = ""
    org_id: str = ""
    status: str = ""
    read_receipt_hash: str = ""
    okf_sha256: str = ""
    ossie_sha256: str = ""
    epistemic_class: str = ""
    execution_boundary: str = ""
    required_quorum: int = 2
    required_roles: list[str] = Field(default_factory=list)
    signatures: list[dict[str, Any]] = Field(default_factory=list)
    shadow_diff: dict[str, Any] = Field(default_factory=dict)
    rollback_token: str | None = None
    rollback_verified: bool | None = None
    tenant_id: str = "default"


class HealProposalResponse(SDKModel):
    proposal_id: str = ""
    status: str = ""


class AdapterImportResponse(SDKModel):
    format: str = ""
    count: int = 0
    artifacts: list[dict[str, Any]] = Field(default_factory=list)


class AdapterExportResponse(SDKModel):
    format: str = ""
    model_name: str = ""
    concept_ids: list[str] = Field(default_factory=list)
    content: str = ""


class OverrideProposalResponse(SDKModel):
    proposal_id: str = ""
    kind: str = ""
    concept_id: str = ""
    status: str = ""


class ProposalsExportDPOResponse(SDKModel):
    count: int = 0
    pairs: list[dict[str, Any]] = Field(default_factory=list)


class SentinelStatusResponse(SDKModel):
    status: str
    mesh_version: str = "8.0.0"
    total_scans: int = 0
    total_incidents: int = 0
    p1_blocks: int = 0
    reattestation_bundles: int = 0
    merkle_root: str = ""
    chain_verified: bool = True
    last_scan_utc: str | None = None


class SentinelScanResponse(SDKModel):
    scan_id: str = ""
    status: str = ""
    incidents: list[dict[str, Any]] = Field(default_factory=list)


class SentinelBundleResponse(SDKModel):
    merkle_root: str = ""
    incidents: list[dict[str, Any]] = Field(default_factory=list)
    provenance: dict[str, Any] | None = None


class SentinelIncidentsResponse(SDKModel):
    count: int = 0
    incidents: list[dict[str, Any]] = Field(default_factory=list)


class SentinelIncidentResponse(SDKModel):
    incident_id: str = ""
    outcome: str = ""


class SessionResponse(SDKModel):
    session_id: str
    user_id: str = ""
    role: str = ""
    org_id: str = ""
    purpose: str = "analytics"
    status: str = "ACTIVE"
    planes: dict[str, Any] = Field(default_factory=dict)
    turns: list[dict[str, Any]] = Field(default_factory=list)
    proposals: list[dict[str, Any]] = Field(default_factory=list)


class SessionListResponse(SDKModel):
    count: int = 0
    sessions: list[dict[str, Any]] = Field(default_factory=list)


class SessionTurnResponse(SDKModel):
    session_id: str = ""
    turn_index: int = 0
    authority_recheck: str = ""
    decision: dict[str, Any] | None = None
    proposals: list[dict[str, Any]] = Field(default_factory=list)


class SessionRevokeResponse(SDKModel):
    session_id: str = ""
    revoked: bool = True
    status: str = "REVOKED"


class SessionProposalResponse(SDKModel):
    proposal_id: str = ""
    status: str = ""


class SessionProposalControlResponse(SDKModel):
    proposal_id: str = ""
    status: str = ""


class SessionPlaneResponse(SDKModel):
    session_id: str = ""
    plane_name: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


class SessionReceiptsResponse(SDKModel):
    session_id: str = ""
    merkle_root: str = ""
    receipts: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# OKF-Exchange & Multi-Agent Delegation
# ---------------------------------------------------------------------------


class ExchangeIssueResponse(SDKModel):
    packet: dict[str, Any] = Field(default_factory=dict)
    issuer_merkle_root: str = ""


class ExchangeVerifyResponse(SDKModel):
    verified: bool = False
    valid: bool = False
    status: str = ""
    reason: str = ""


class ExchangeCountersignResponse(SDKModel):
    packet: dict[str, Any] = Field(default_factory=dict)
    countersignature: dict[str, Any] = Field(default_factory=dict)
    issuer_merkle_root: str = ""
    receiver_merkle_root: str = ""


class ExchangeRevokeResponse(SDKModel):
    revoked: bool = True
    entry: dict[str, Any] = Field(default_factory=dict)
    entries: list[dict[str, Any]] = Field(default_factory=list)
    crl_count: int = 0


class DelegationIssueResponse(SDKModel):
    token: dict[str, Any] = Field(default_factory=dict)
    chain: list[dict[str, Any]] = Field(default_factory=list)
    token_hash: str = ""


class DelegationVerifyResponse(SDKModel):
    valid: bool = False
    status: str = ""
    reason: str = ""
    violation_code: str | None = None
    remaining_calls: int | None = None


class DelegationRevokeResponse(SDKModel):
    revoked: bool = True
    token_id: str = ""


# ---------------------------------------------------------------------------
# Compliance & Counterfactual Replay
# ---------------------------------------------------------------------------


class ComplianceMatrixResponse(SDKModel):
    schema_id: str | None = Field(default=None, alias="schema")
    overall_status: str = ""
    frameworks: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)


class ComplianceCertifyResponse(SDKModel):
    schema_id: str | None = Field(default=None, alias="schema")
    bundle_id: str = ""
    overall_status: str = ""
    matrix: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] | None = None
    html_dossier: str | None = None


class ComplianceVerifyBundleResponse(SDKModel):
    verified: bool = False
    valid: bool = False
    errors: list[str] = Field(default_factory=list)


class ReplaySimulateResponse(SDKModel):
    schema_id: str | None = Field(default=None, alias="schema")
    verdict: str = ""
    summary: dict[str, Any] = Field(default_factory=dict)
    deltas: list[dict[str, Any]] = Field(default_factory=list)
    blast_radius: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Federation Witness Mesh & Streaming Guard
# ---------------------------------------------------------------------------


class JWKSetResponse(SDKModel):
    keys: list[dict[str, Any]] = Field(default_factory=list)
    node_id: str | None = None
    org_id: str | None = None


class FederationPeersResponse(SDKModel):
    node_id: str = ""
    org_id: str = ""
    endpoint_url: str = ""
    key_id: str = ""
    public_key_b64: str = ""
    ledger_height: int = 0
    merkle_root: str = ""
    count: int = 0
    peers: list[dict[str, Any]] = Field(default_factory=list)
    equivocations_count: int = 0
    equivocation_alerts: list[dict[str, Any]] = Field(default_factory=list)
    checkpoints_count: int = 0
    checkpoints: list[dict[str, Any]] = Field(default_factory=list)


class FederationPeerEnrollResponse(SDKModel):
    enrolled: bool = True
    peer: dict[str, Any] = Field(default_factory=dict)


class FederationWitnessResponse(SDKModel):
    checkpoint_id: str = ""
    node_id: str = ""
    merkle_root: str = ""
    quorum_met: bool = False


class FederationVerifyWitnessResponse(SDKModel):
    valid: bool = False
    status: str = ""
    reason: str = ""
    equivocation_detected: bool = False


class FederationGossipCRLResponse(SDKModel):
    accepted: bool | None = None
    envelope_id: str | None = None


class StreamEvent(SDKModel):
    """Single parsed Server-Sent Event from /v1/stream/govern."""

    event: str
    data: dict[str, Any] = Field(default_factory=dict)


class StreamGovernResponse(SDKModel):
    chunks: list[dict[str, Any]] = Field(default_factory=list)
    receipt: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "SDKModel",
    "HealthResponse",
    "HealthzResponse",
    "ReadyzResponse",
    "OpsStatusResponse",
    "OpsKeysResponse",
    "OpsKeyRotateResponse",
    "OpsTenantsResponse",
    "OpsTenantUpsertResponse",
    "OpsPluginsResponse",
    "ConceptSummary",
    "AttestationCheckModel",
    "VerifyResponse",
    "ObservatoryResponse",
    "LineageGraphResponse",
    "CompileResponse",
    "TokenResponse",
    "PolicyCitationModel",
    "QueryResponse",
    "AskResponse",
    "ReceiptListResponse",
    "ReceiptBundleResponse",
    "ProvenanceVerifyResponse",
    "WarehousesStatusResponse",
    "FederatedQueryResponse",
    "FederatedKnowledgeResponse",
    "EvalGateResponse",
    "PreflightResponse",
    "ActionContractResponse",
    "HealProposalResponse",
    "AdapterImportResponse",
    "AdapterExportResponse",
    "OverrideProposalResponse",
    "ProposalsExportDPOResponse",
    "SentinelStatusResponse",
    "SentinelScanResponse",
    "SentinelBundleResponse",
    "SentinelIncidentsResponse",
    "SentinelIncidentResponse",
    "SessionResponse",
    "SessionListResponse",
    "SessionTurnResponse",
    "SessionRevokeResponse",
    "SessionProposalResponse",
    "SessionProposalControlResponse",
    "SessionPlaneResponse",
    "SessionReceiptsResponse",
    "ExchangeIssueResponse",
    "ExchangeVerifyResponse",
    "ExchangeCountersignResponse",
    "ExchangeRevokeResponse",
    "DelegationIssueResponse",
    "DelegationVerifyResponse",
    "DelegationRevokeResponse",
    "ComplianceMatrixResponse",
    "ComplianceCertifyResponse",
    "ComplianceVerifyBundleResponse",
    "ReplaySimulateResponse",
    "JWKSetResponse",
    "FederationPeersResponse",
    "FederationPeerEnrollResponse",
    "FederationWitnessResponse",
    "FederationVerifyWitnessResponse",
    "FederationGossipCRLResponse",
    "StreamEvent",
    "StreamGovernResponse",
]
