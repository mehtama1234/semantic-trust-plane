from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


DecisionStatus = Literal["VERIFIED", "ABSTAINED", "DENIED", "DRIFT_BLOCKED"]


@dataclass(frozen=True)
class Principal:
    """Authenticated caller whose permissions are re-checked on every request."""

    user_id: str
    role: str
    org_id: str
    purpose: str = "analytics"
    allow_cross_org: bool = False


@dataclass(frozen=True)
class OKFConcept:
    """Parsed Open Knowledge Format (OKF) institutional policy document."""

    concept_id: str
    title: str
    domain: str
    owner: str
    ossie_model: str
    ossie_metric: str
    attestation_sha256: str
    allowed_roles: tuple[str, ...]
    forbidden_fields: tuple[str, ...]
    max_staleness_hours: int
    action_boundary: str
    source_path: str
    doc_sha256: str
    body_markdown: str
    body_start_char: int
    body_end_char: int
    epistemic_class: str = "measured"
    execution_boundary: str = "read_only"
    source_repo: str | None = None
    fixture_index: str | None = None


@dataclass(frozen=True)
class OssieRelationship:
    name: str
    from_table: str
    from_column: str
    to_table: str
    to_column: str
    join_type: str = "INNER"


@dataclass(frozen=True)
class OssieDimension:
    name: str
    sql: str
    dtype: str
    rls_key: bool = False
    allowed_values: tuple[str, ...] = ()


@dataclass(frozen=True)
class OssieFilter:
    name: str
    sql: str


@dataclass(frozen=True)
class OssieMetric:
    name: str
    description: str
    sql: str
    unit: str
    requires_joins: tuple[str, ...] = ()


@dataclass(frozen=True)
class OssieModel:
    """Parsed Apache Ossie semantic interchange YAML model."""

    model_name: str
    domain: str
    owner: str
    base_table: str
    freshness_column: str
    relationships: dict[str, OssieRelationship]
    dimensions: dict[str, OssieDimension]
    default_filters: tuple[OssieFilter, ...]
    metrics: dict[str, OssieMetric]
    source_path: str
    actual_sha256: str
    incompatible_comparisons: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class AttestationCheck:
    concept_id: str
    ossie_model: str
    expected_sha256: str
    actual_sha256: str
    verified: bool
    reason: str


@dataclass(frozen=True)
class QueryRequest:
    principal: Principal
    concept_id: str
    group_by: tuple[str, ...] = ()
    filters: dict[str, str] = field(default_factory=dict)
    requested_fields: tuple[str, ...] = ()
    traceparent: str = ""
    requested_epistemic_label: str | None = None


@dataclass(frozen=True)
class PolicyCitation:
    concept_id: str
    source_path: str
    doc_sha256: str
    start_char: int
    end_char: int


@dataclass(frozen=True)
class QueryDecision:
    status: DecisionStatus
    concept_id: str
    summary: str
    rows: list[dict[str, Any]]
    compiled_sql: str | None
    okf_sha256: str | None
    ossie_sha256: str | None
    attestation_verified: bool
    policy_checks: list[str]
    citation: PolicyCitation | None
    receipt_hash: str
    receipt_index: int
    abstention_or_denial_reason: str | None = None
    recommended_next_step: str | None = None


@dataclass(frozen=True)
class FederatedSubQuery:
    concept_id: str
    dialect: str
    group_by: tuple[str, ...] = ()
    filters: dict[str, str] = field(default_factory=dict)
    requested_fields: tuple[str, ...] = ()
    requested_epistemic_label: str | None = None
    alias: str | None = None


@dataclass(frozen=True)
class FederatedQueryRequest:
    principal: Principal
    sub_queries: tuple[FederatedSubQuery, ...]
    join_keys: tuple[str, ...] = ("org_id",)
    join_type: Literal["INNER", "LEFT"] = "INNER"
    traceparent: str = ""


@dataclass(frozen=True)
class SubQueryExecutionReceipt:
    concept_id: str
    dialect: str
    execution_mode: Literal["live", "simulator"]
    status: DecisionStatus
    okf_sha256: str | None
    ossie_sha256: str | None
    sql_sha256: str | None
    compiled_sql: str | None
    row_count: int
    rows_sha256: str
    rows: list[dict[str, Any]]


@dataclass(frozen=True)
class FederatedQueryDecision:
    status: DecisionStatus
    summary: str
    rows: list[dict[str, Any]]
    sub_receipts: list[SubQueryExecutionReceipt]
    federated_merkle_root: str
    receipt_hash: str
    receipt_index: int
    policy_checks: list[str]
    abstention_or_denial_reason: str | None = None
