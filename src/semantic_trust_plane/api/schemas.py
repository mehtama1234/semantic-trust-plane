from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from ..streaming_guard import StreamType


class CompilePayload(BaseModel):
    concept_id: str = Field(..., examples=["concept.net_revenue"])
    dialect: str = Field(
        default="bigquery",
        pattern="^(sqlite|duckdb|postgres|snowflake|bigquery|databricks)$",
    )
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    group_by: list[str] = Field(default_factory=lambda: ["customer_segment"])
    filters: dict[str, str] = Field(default_factory=lambda: {"fiscal_quarter": "Q3-2026"})


class AskPayload(BaseModel):
    question: str = Field(..., min_length=2, examples=["What was Q3 Net Revenue by customer segment?"])
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class QueryPayload(BaseModel):
    concept_id: str = Field(..., examples=["concept.net_revenue"])
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    group_by: list[str] = Field(default_factory=lambda: ["customer_segment"])
    filters: dict[str, str] = Field(default_factory=lambda: {"fiscal_quarter": "Q3-2026"})
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None


class ProposalPayload(BaseModel):
    kind: str = Field(..., pattern="^(escalation_action|policy_override)$")
    concept_id: str
    receipt_hash: str
    proposed_by: str
    summary: str
    rationale: str


class ReviewPayload(BaseModel):
    reviewer_id: str
    reviewer_role: str
    approve: bool
    meaning: str


class TokenIssuePayload(BaseModel):
    api_key: str
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)


class FederatedSubQueryPayload(BaseModel):
    concept_id: str
    dialect: str = Field(
        default="sqlite",
        pattern="^(sqlite|duckdb|postgres|snowflake|bigquery|databricks)$",
    )
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None
    alias: str | None = None


class FederatedQueryPayload(BaseModel):
    sub_queries: list[FederatedSubQueryPayload] = Field(default_factory=list)
    join_keys: list[str] = Field(default_factory=lambda: ["org_id"])
    join_type: str = Field(default="INNER", pattern="^(INNER|LEFT)$")
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class ActionDraftPayload(BaseModel):
    concept_id: str
    action_type: str
    target_system: str
    target_resource_id: str
    read_receipt_hash: str
    proposed_changes: dict[str, Any] = Field(default_factory=dict)
    action_params: dict[str, Any] = Field(default_factory=dict)
    preconditions: list[dict[str, Any]] = Field(default_factory=list)
    required_quorum: int = Field(default=2, ge=1)
    required_roles: list[str] = Field(default_factory=list)
    rationale: str = ""
    read_context: dict[str, Any] | None = None
    user_id: str = "bob"
    role: str = "supply_chain_ops"
    org_id: str = "org-us"
    allow_cross_org: bool = False


class ActionSignPayload(BaseModel):
    signer_id: str
    signer_role: str
    org_id: str = "org-us"
    approve: bool = True
    meaning: str
    allow_cross_org: bool = False


class ActionExecutePayload(BaseModel):
    executed_by: str = "system"


class ActionRollbackPayload(BaseModel):
    rollback_token: str
    actor_id: str
    actor_role: str = "executive"
    reason: str = ""


class HealProposePayload(BaseModel):
    overrides: list[dict[str, Any]] | None = None
    drift_diagnostics: list[dict[str, Any]] | None = None
    target_concepts: list[str] | None = None
    holdout_records: list[dict[str, Any]] | None = None
    allow_metric_formula_change: bool = False


class AdapterImportPayload(BaseModel):
    format: str | None = None
    fmt: str | None = None
    source: str
    domain: str = "analytics"
    owner: str = "data-platform@enterprise.local"
    out_root: str | None = None


class AdapterExportPayload(BaseModel):
    format: str | None = None
    fmt: str | None = None
    concept_id: str | None = None
    ossie_model: str | None = None


class SentinelScanPayload(BaseModel):
    workspace_root: str | None = None
    repo_path: str | None = None
    baseline_ref: str | None = None
    baseline_yamls: dict[str, str] | None = None
    include_provenance: bool = True


class SessionCreatePayload(BaseModel):
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    purpose: str = "analytics"
    attention_budget_max: int = 5
    max_proposals_per_turn: int = 2
    preferences: dict[str, Any] = Field(default_factory=dict)
    delegation_chain: list[dict[str, Any]] | str | None = None


class SessionTurnPayload(BaseModel):
    question: str | None = None
    concept_id: str | None = None
    user_id: str | None = None
    role: str | None = None
    org_id: str | None = None
    allow_cross_org: bool | None = None
    purpose: str | None = None
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_fields: list[str] = Field(default_factory=list)
    requested_epistemic_label: str | None = None
    proactive_signals: list[dict[str, Any]] = Field(default_factory=list)
    delegation_chain: list[dict[str, Any]] | str | None = None
    required_boundary: str | None = None


class ExchangeIssuePayload(BaseModel):
    concept_id: str
    audience_org_id: str
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    assertions: list[dict[str, Any]] = Field(default_factory=list)
    disclosed_aggregates: dict[str, Any] | None = None
    disclosure_mode: Literal["threshold_only", "aggregate_and_threshold"] = "aggregate_and_threshold"
    group_by: list[str] = Field(default_factory=list)
    filters: dict[str, str] = Field(default_factory=dict)
    requested_epistemic_label: str | None = None
    ttl_seconds: int = 3600
    raw_rows: list[dict[str, Any]] | None = None
    extra_metrics: dict[str, Any] | None = None


class ExchangeVerifyPayload(BaseModel):
    packet: dict[str, Any]
    pinned_issuer_public_key_b64: str | None = None
    expected_okf_sha256: str | None = None
    expected_ossie_sha256: str | None = None
    expected_audience_org_id: str | None = None
    require_measured: bool = False


class ExchangeCountersignPayload(BaseModel):
    packet: dict[str, Any]
    pinned_issuer_public_key_b64: str | None = None
    expected_okf_sha256: str | None = None
    expected_ossie_sha256: str | None = None
    require_measured: bool = False
    receiver_org_id: str = "org-eu"
    acceptance_note: str = "Verified offline and accepted."


class ExchangeRevokePayload(BaseModel):
    claim_id: str | None = None
    key_id: str | None = None
    reason: str = "revoked_by_issuer"
    revoked_by: str = "admin"


class DelegationIssuePayload(BaseModel):
    issuer_id: str = "orchestrator"
    subject_id: str
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allowed_concepts: list[str] = Field(default_factory=lambda: ["concept.net_revenue"])
    execution_boundary: Literal["read_only", "read_and_propose_escalation", "hitl_signed_action"] = "read_only"
    max_calls: int = 10
    max_depth: int = 3
    ttl_seconds: int = 3600
    expires_at: str | None = None


class DelegationAttenuatePayload(BaseModel):
    parent_chain: list[dict[str, Any]] | str | dict[str, Any]
    subject_id: str
    allowed_concepts: list[str] | None = None
    org_id: str | None = None
    role: str | None = None
    execution_boundary: str | None = None
    max_calls: int | None = None
    max_depth: int | None = None
    ttl_seconds: int | None = None
    expires_at: str | None = None


class DelegationVerifyPayload(BaseModel):
    chain: list[dict[str, Any]] | str | dict[str, Any]
    concept_id: str | None = None
    org_id: str | None = None
    required_boundary: str | None = None
    consume_call: bool = False


class DelegationRevokePayload(BaseModel):
    token_id: str
    reason: str = "revoked_by_authority"
    revoked_by: str = "admin"


class SessionRevokePayload(BaseModel):
    user_id: str | None = None
    role: str | None = None
    org_id: str | None = None
    reason: str = "revoked_mid_session"


class SessionProposalPayload(BaseModel):
    concept_id: str
    origin: Literal["HUMAN_REQUEST", "ENABLED_SIGNAL", "DISCUSSION_IDEA"] = "ENABLED_SIGNAL"
    signal_key: str | None = None
    what_changed: str
    source_ref: str = "manual"
    facts: list[str] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    next_safe_step: str = "Review attested metrics and confirm before taking external action."
    target_scope: str = ""


class SessionProposalControlPayload(BaseModel):
    action: str
    actor_id: str | None = None
    note: str | None = None
    defer_turns: int = 1
    scope: str = "signal"


class SessionPlaneWritePayload(BaseModel):
    data: dict[str, Any] = Field(default_factory=dict)


class ComplianceCertifyPayload(BaseModel):
    frameworks: list[str] | None = None
    run_eval: bool = False
    include_tee: bool = False
    include_html_dossier: bool = True
    clinical_evidence: dict[str, Any] | None = None


class ReplaySimulatePayload(BaseModel):
    traces: list[dict[str, Any]] | None = None
    candidate_okf_policies: dict[str, str] = Field(default_factory=dict)
    candidate_ossie_yamls: dict[str, str] = Field(default_factory=dict)
    rbac_overrides: dict[str, list[str]] = Field(default_factory=dict)
    staleness_overrides: dict[str, int] = Field(default_factory=dict)
    forbidden_fields_overrides: dict[str, list[str]] = Field(default_factory=dict)
    auto_reattest_candidate: bool = True
    allow_synthetic_baseline: bool = True
    limit: int | None = None
    finance_age_hours: float = 2.0
    inventory_age_hours: float = 1.5


class FederationPeerEnrollPayload(BaseModel):
    node_id: str
    endpoint_url: str
    public_key_b64: str
    org_id: str = "org-us"
    key_id: str | None = None
    handshake: dict[str, Any] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class StreamGovernPayload(BaseModel):
    stream_id: str | None = None
    stream_type: StreamType = "token"
    chunks: list[Any] = Field(default_factory=list)
    user_id: str = "alice"
    role: str = "finance_analyst"
    org_id: str = "org-us"
    allow_cross_org: bool = False
    concept_id: str | None = None
    execution_boundary: str = "read_only"
    allowed_tool_names: list[str] = Field(default_factory=list)
    max_chunks: int = 1000
    max_attention_units: int | None = None
    attention_budget_max: int | None = None
    delegation_chain: list[dict[str, Any]] | str | None = None
    redact_pii: bool = True
    enforce_attestation: bool = True
    actuator_bounds: dict[str, Any] | None = None
    stream: bool = True


# v8.0.0 Operational & Multi-Tenancy Schemas


class TenantUpsertPayload(BaseModel):
    tenant_id: str = Field(..., min_length=1)
    org_id: str = Field(..., min_length=1)
    display_name: str = ""
    status: Literal["ACTIVE", "SUSPENDED", "REVOKED"] = "ACTIVE"
    config: dict[str, Any] = Field(default_factory=dict)


class KeyRotatePayload(BaseModel):
    new_kid: str | None = None
    tenant_id: str = "default"


class OpsDoctorResponse(BaseModel):
    status: str
    version: str = "8.0.0"
    production_ready: bool
    checks: list[dict[str, Any]] = Field(default_factory=list)


__all__ = [
    "CompilePayload",
    "AskPayload",
    "QueryPayload",
    "ProposalPayload",
    "ReviewPayload",
    "TokenIssuePayload",
    "FederatedSubQueryPayload",
    "FederatedQueryPayload",
    "ActionDraftPayload",
    "ActionSignPayload",
    "ActionExecutePayload",
    "ActionRollbackPayload",
    "HealProposePayload",
    "AdapterImportPayload",
    "AdapterExportPayload",
    "SentinelScanPayload",
    "SessionCreatePayload",
    "SessionTurnPayload",
    "ExchangeIssuePayload",
    "ExchangeVerifyPayload",
    "ExchangeCountersignPayload",
    "ExchangeRevokePayload",
    "DelegationIssuePayload",
    "DelegationAttenuatePayload",
    "DelegationVerifyPayload",
    "DelegationRevokePayload",
    "SessionRevokePayload",
    "SessionProposalPayload",
    "SessionProposalControlPayload",
    "SessionPlaneWritePayload",
    "ComplianceCertifyPayload",
    "ReplaySimulatePayload",
    "FederationPeerEnrollPayload",
    "StreamGovernPayload",
    "TenantUpsertPayload",
    "KeyRotatePayload",
    "OpsDoctorResponse",
]
