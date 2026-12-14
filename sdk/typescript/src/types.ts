/**
 * Strict TypeScript interfaces for Semantic Trust Plane v8.0.0 (v1–v8 endpoints).
 */

// ---------------------------------------------------------------------------
// Core Primitives & Client Options
// ---------------------------------------------------------------------------

export type DecisionStatus = "VERIFIED" | "ABSTAINED" | "DENIED" | "DRIFT_BLOCKED";

export type ExecutionBoundary =
  | "read_only"
  | "read_and_propose_escalation"
  | "hitl_signed_action"
  | "physical_interlock_required";

export type EpistemicClass = "measured" | "simulated" | "synthetic" | "policy_only";

export type SqlDialect =
  | "sqlite"
  | "duckdb"
  | "postgres"
  | "snowflake"
  | "bigquery"
  | "databricks";

export type StreamType = "token" | "tool_call" | "voice_turn" | "actuator_command";

export type StreamTerminalStatus =
  | "COMPLETED"
  | "ABORTED_BOUNDARY"
  | "ABORTED_BUDGET"
  | "ABORTED_REVOKED"
  | "ABORTED_DRIFT"
  | "ABORTED_POLICY";

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface TrustPlaneClientOptions {
  baseUrl?: string;
  apiKey?: string;
  bearerToken?: string;
  tenantId?: string;
  timeoutMs?: number;
  maxRetries?: number;
  retryBackoffMs?: number;
  fetchImpl?: FetchLike;
}

export interface RequestOptions {
  traceparent?: string;
  apiKey?: string;
  bearerToken?: string;
  tenantId?: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface Principal {
  user_id: string;
  role: string;
  org_id: string;
  purpose?: string;
  allow_cross_org?: boolean;
}

// ---------------------------------------------------------------------------
// Health, Readiness, Auth & Ops (v1 + v8)
// ---------------------------------------------------------------------------

export interface HealthResponse {
  status: "ok" | "degraded" | string;
  concepts_loaded: number;
  attestations_verified: number;
  ledger_verified: boolean;
  ledger_note: string;
  version?: string;
}

export interface HealthzResponse {
  status: "alive" | string;
  version: string;
  draining: boolean;
  active_streams: number;
}

export interface ReadyzCheck {
  ok: boolean;
  detail: string;
}

export interface ReadyzResponse {
  status: "ready" | "not_ready" | string;
  version: string;
  draining: boolean;
  active_streams: number;
  checks: Record<string, ReadyzCheck>;
}

export interface JWKKey {
  kty: string;
  crv: string;
  x: string;
  kid: string;
  use?: string;
  alg?: string;
  status?: "ACTIVE" | "VERIFY_ONLY" | "RETIRED" | string;
  tenant_id?: string;
  [key: string]: unknown;
}

export interface JWKSet {
  keys: JWKKey[];
}

export interface KeyRecord {
  kid: string;
  algorithm: string;
  public_key_b64: string;
  status: "ACTIVE" | "VERIFY_ONLY" | "RETIRED" | string;
  created_utc: string;
  rotated_utc?: string | null;
  tenant_id: string;
  provider: string;
}

export interface OpsBackendHealth {
  backend: string;
  ok: boolean;
  detail: string;
}

export interface OpsKmsInfo {
  configured: boolean;
  provider?: string;
  active_kid?: string;
  jwks_count?: number;
  error?: string;
}

export interface OpsStatusResponse {
  version: string;
  auth_enforced: boolean;
  tenancy_enforced: boolean;
  liveness: HealthzResponse;
  storage: OpsBackendHealth;
  coordinator: OpsBackendHealth;
  kms: OpsKmsInfo;
  tenants_count: number;
  plugins_count: number;
}

export interface OpsKeysResponse {
  configured: boolean;
  provider: string;
  active_kid: string;
  keys: KeyRecord[];
  jwks: JWKSet;
}

export interface KeyRotateRequest {
  new_kid?: string;
  tenant_id?: string;
}

export interface KeyRotateResponse {
  rotated: boolean;
  provider?: string;
  active_kid: string;
  key: KeyRecord;
  jwks: JWKSet;
}

export interface TenantRecord {
  tenant_id: string;
  org_id: string;
  display_name?: string;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED" | string;
  allowed_oidc_issuers?: string[];
  metadata?: Record<string, unknown>;
  created_utc?: string;
  updated_utc?: string;
}

export interface OpsTenantsResponse {
  count: number;
  tenants: TenantRecord[];
}

export interface TenantUpsertRequest {
  tenant_id: string;
  org_id?: string;
  display_name?: string;
  status?: "ACTIVE" | "SUSPENDED" | "REVOKED";
  config?: Record<string, unknown>;
}

export interface TenantUpsertResponse {
  upserted: boolean;
  tenant: TenantRecord;
}

export interface PluginDescriptor {
  group: string;
  name: string;
  source: "builtin" | "entry_point" | "manual" | string;
  version: string;
  factory?: string;
}

export interface OpsPluginsOptions extends RequestOptions {
  group?: string;
}

export interface OpsPluginsResponse {
  groups: string[];
  count: number;
  plugins: PluginDescriptor[];
}

export interface AuthTokenRequest {
  api_key: string;
  ttl_seconds?: number;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: "bearer" | string;
  user_id: string;
  role: string;
  org_id: string;
  tenant_id?: string;
}

// ---------------------------------------------------------------------------
// Core Semantic, Compile, Query, Observatory & Receipts (v1–v4)
// ---------------------------------------------------------------------------

export interface OKFConcept {
  concept_id: string;
  title: string;
  domain: string;
  owner: string;
  ossie_model: string;
  ossie_metric: string;
  attestation_sha256: string;
  allowed_roles: string[];
  forbidden_fields: string[];
  max_staleness_hours: number;
  action_boundary: string;
  source_path: string;
  doc_sha256: string;
  body_markdown: string;
  body_start_char: number;
  body_end_char: number;
  epistemic_class: EpistemicClass | string;
  execution_boundary: ExecutionBoundary | string;
  source_repo?: string | null;
  fixture_index?: string | null;
}

export interface AttestationCheck {
  concept_id: string;
  ossie_model: string;
  expected_sha256: string;
  actual_sha256: string;
  verified: boolean;
  reason: string;
}

export interface VerifyResponse {
  all_verified: boolean;
  checks: AttestationCheck[];
}

export interface WorkspaceObservatoryConcept {
  concept_id: string;
  title: string;
  domain: string;
  ossie_model: string;
  ossie_metric: string;
  epistemic_class: string;
  execution_boundary: string;
  source_repo?: string | null;
  fixture_index?: string | null;
  expected_sha256: string;
  actual_sha256: string;
  doc_sha256: string;
  verified: boolean;
  status: "VERIFIED" | "DRIFT_BLOCKED" | string;
  reason: string;
}

export interface WorkspaceObservatoryRepo {
  repo: string;
  path: string;
  host_repo: string;
  pack_mode: "local" | "centralized_fixture" | string;
  fixture_index?: string | null;
  concepts_count: number;
  verified_count: number;
  all_verified: boolean;
  error?: string | null;
  epistemic_classes: string[];
  execution_boundaries: string[];
  concepts: WorkspaceObservatoryConcept[];
}

export interface WorkspaceObservatorySummary {
  repos_audited: number;
  repos_all_verified: number;
  total_concepts: number;
  total_verified: number;
  all_verified: boolean;
  epistemic_distribution: Record<string, number>;
  execution_boundary_distribution: Record<string, number>;
}

export interface WorkspaceObservatoryResponse {
  schema: string;
  mesh_version: string;
  generated_utc: string;
  workspace_root: string;
  summary: WorkspaceObservatorySummary;
  repos: WorkspaceObservatoryRepo[];
  provenance?: {
    schema: string;
    snapshot_sha256: string;
    ed25519: Record<string, unknown>;
    cosign: Record<string, unknown>;
  };
}

export interface LineageGraphNode {
  id: string;
  kind: "okf_policy" | "ossie_model" | "physical_table" | string;
  domain?: string;
  epistemic_class?: string;
  execution_boundary?: string;
  verified?: boolean;
  sha256?: string;
  table?: string;
}

export interface LineageGraphEdge {
  from: string;
  to: string;
  label: string;
  verified?: boolean;
}

export interface LineageGraphResponse {
  repo: string;
  node_count: number;
  edge_count: number;
  nodes: LineageGraphNode[];
  edges: LineageGraphEdge[];
  mermaid: string;
}

export interface CompileRequest {
  concept_id: string;
  dialect?: SqlDialect;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  group_by?: string[];
  filters?: Record<string, string>;
}

export interface CompileResponse {
  status: "COMPILED" | "ABSTAINED" | "DRIFT_BLOCKED" | string;
  reason?: string;
  dialect?: SqlDialect | string;
  concept_id?: string;
  ossie_sha256?: string;
  sql?: string;
  params?: unknown[];
}

export interface QueryRequest {
  concept_id: string;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  group_by?: string[];
  filters?: Record<string, string>;
  requested_fields?: string[];
  requested_epistemic_label?: string | null;
}

export interface PolicyCitation {
  concept_id: string;
  source_path: string;
  doc_sha256: string;
  start_char: number;
  end_char: number;
}

export interface QueryDecision {
  status: DecisionStatus;
  concept_id: string;
  summary: string;
  rows: Record<string, unknown>[];
  compiled_sql: string | null;
  okf_sha256: string | null;
  ossie_sha256: string | null;
  attestation_verified: boolean;
  policy_checks: string[];
  citation: PolicyCitation | null;
  receipt_hash: string;
  receipt_index: number;
  abstention_or_denial_reason?: string | null;
  recommended_next_step?: string | null;
}

export interface AskRequest {
  question: string;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
}

export interface NLResolution {
  matched_concept_id: string | null;
  confidence: number;
  group_by: string[];
  filters: Record<string, string>;
  requested_fields: string[];
  requested_epistemic_label: string | null;
}

export interface AskResponse {
  question: string;
  nl_resolution: NLResolution;
  decision: QueryDecision;
}

export interface ReceiptEntry {
  index: number;
  timestamp_utc: string;
  prev_hash: string;
  payload: Record<string, unknown>;
  entry_hash: string;
  tenant_id?: string;
}

export interface ReceiptsResponse {
  chain_verified: boolean;
  verification_message: string;
  merkle_root: string;
  count: number;
  entries: ReceiptEntry[];
}

export interface ProvenanceBlock {
  schema: string;
  okf_attestations?: Array<Record<string, string>>;
  ed25519?: Record<string, unknown>;
  cosign?: Record<string, unknown>;
  tee?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface AuditBundle {
  schema: string;
  exported_utc: string;
  chain_verified: boolean;
  verification_message: string;
  entry_count: number;
  merkle_root: string;
  entries: ReceiptEntry[];
  provenance?: ProvenanceBlock | null;
}

export interface ProvenanceVerifyRequest {
  bundle: AuditBundle | Record<string, unknown>;
  require_provenance?: boolean;
}

export interface ProvenanceVerifyResponse {
  verified: boolean;
  message: string;
  merkle_root: string | null;
  entry_count: number;
  has_provenance: boolean;
}

export interface WarehouseStatusItem {
  dialect: string;
  mode: string;
  available?: boolean;
  [key: string]: unknown;
}

export interface WarehousesStatusResponse {
  count: number;
  warehouses: WarehouseStatusItem[];
}

export interface FederatedSubQuery {
  concept_id: string;
  dialect?: SqlDialect;
  group_by?: string[];
  filters?: Record<string, string>;
  requested_fields?: string[];
  requested_epistemic_label?: string | null;
  alias?: string | null;
}

export interface FederatedQueryRequest {
  sub_queries: FederatedSubQuery[];
  join_keys?: string[];
  join_type?: "INNER" | "LEFT";
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
}

export interface SubQueryExecutionReceipt {
  concept_id: string;
  dialect: string;
  execution_mode: "live" | "simulator" | string;
  status: DecisionStatus;
  okf_sha256: string | null;
  ossie_sha256: string | null;
  sql_sha256: string | null;
  compiled_sql: string | null;
  row_count: number;
  rows_sha256: string;
  rows: Record<string, unknown>[];
}

export interface FederatedQueryDecision {
  status: DecisionStatus;
  summary: string;
  rows: Record<string, unknown>[];
  sub_receipts: SubQueryExecutionReceipt[];
  federated_merkle_root: string;
  receipt_hash: string;
  receipt_index: number;
  policy_checks: string[];
  abstention_or_denial_reason?: string | null;
}

export interface FederatedKnowledgeQueryParams {
  q: string;
  concept_id?: string;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  top_k?: number;
  requested_epistemic_label?: string;
  workspace_root?: string;
  include_observatory?: boolean;
}

export interface UnstructuredHit {
  doc_id: string;
  concept_id: string;
  source_repo: string;
  title: string;
  section: string;
  snippet: string;
  bm25_score: number;
  doc_sha256: string;
  start_char: number;
  end_char: number;
  epistemic_class: string;
  execution_boundary: string;
  source_kind: "okf_policy" | "knowledge_fixture" | "vericite_adapter" | string;
}

export interface StructuredMetricResult {
  concept_id: string;
  ossie_model: string;
  ossie_sha256: string | null;
  okf_sha256: string | null;
  compiled_sql: string | null;
  rows: Record<string, unknown>[];
  status: DecisionStatus;
  summary: string;
  policy_checks: string[];
}

export interface FederatedKnowledgeResponse {
  status: DecisionStatus;
  query: string;
  concept_id: string | null;
  zero_split_brain: boolean;
  unstructured_hits: UnstructuredHit[];
  structured_result: StructuredMetricResult | null;
  observatory: WorkspaceObservatoryResponse | Record<string, unknown> | null;
  provenance_graph: Record<string, unknown>;
  merkle_root: string;
  receipt_hash: string;
  receipt_index: number;
  policy_checks: string[];
  reason?: string | null;
  traceparent: string;
}

export interface GateCheckResult {
  name: string;
  category: "accuracy" | "red_team" | string;
  passed: boolean;
  detail: string;
}

export interface EvalGateReport {
  passed: boolean;
  accuracy_passed: number;
  accuracy_total: number;
  red_team_blocked: number;
  red_team_total: number;
  ledger_verified: boolean;
  checks: GateCheckResult[];
}

export interface PreflightGate {
  gate: string;
  passed: boolean;
  detail: string;
}

export interface PreflightReport {
  passed: boolean;
  gates_passed: number;
  gates_total: number;
  gates: PreflightGate[];
}

// ---------------------------------------------------------------------------
// Actions, Healing, Adapters, Proposals (v2–v4)
// ---------------------------------------------------------------------------

export type ActionContractStatus =
  | "DRAFTED"
  | "QUORUM_PENDING"
  | "QUORUM_MET"
  | "EXECUTED"
  | "ROLLED_BACK"
  | "BLOCKED_PRECONDITION"
  | "BLOCKED_QUORUM"
  | "REJECTED";

export interface ActionPrecondition {
  field: string;
  op: string;
  value?: unknown;
  description?: string;
}

export interface ShadowDiff {
  pre_state_sha256: string;
  before_state: Record<string, unknown>;
  after_state: Record<string, unknown>;
  field_diffs: Array<Record<string, unknown>>;
  blast_radius: Record<string, unknown>;
  diff_sha256: string;
}

export interface QuorumSignature {
  signer_id: string;
  signer_role: string;
  org_id: string;
  approve: boolean;
  meaning: string;
  timestamp_utc: string;
  hmac_sha256: string;
  ed25519_signature: string;
  ed25519_public_key: string;
  key_id?: string;
}

export interface ActionContract {
  contract_id: string;
  concept_id: string;
  action_type: string;
  target_system: string;
  target_resource_id: string;
  proposed_by: string;
  org_id: string;
  status: ActionContractStatus | string;
  read_receipt_hash: string;
  okf_sha256: string;
  ossie_sha256: string;
  epistemic_class: string;
  execution_boundary: string;
  preconditions: ActionPrecondition[];
  shadow_diff: ShadowDiff;
  required_quorum: number;
  required_roles: string[];
  signatures: QuorumSignature[];
  proposed_changes: Record<string, unknown>;
  action_params: Record<string, unknown>;
  rationale: string;
  created_utc: string;
  executed_utc?: string | null;
  rolled_back_utc?: string | null;
  pre_state_sha256: string;
  post_state_sha256?: string | null;
  post_rollback_state_sha256?: string | null;
  rollback_token?: string | null;
  rollback_verified?: boolean | null;
  compensating_action: Record<string, unknown>;
  execution_receipt_hash?: string | null;
  rollback_receipt_hash?: string | null;
  context: Record<string, unknown>;
  allow_cross_org: boolean;
  proposed_role: string;
  tenant_id?: string;
}

export interface ActionDraftRequest {
  concept_id: string;
  action_type: string;
  target_system: string;
  target_resource_id: string;
  read_receipt_hash: string;
  proposed_changes?: Record<string, unknown>;
  action_params?: Record<string, unknown>;
  preconditions?: ActionPrecondition[];
  required_quorum?: number;
  required_roles?: string[];
  rationale?: string;
  read_context?: Record<string, unknown> | null;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
}

export interface ActionSignRequest {
  signer_id: string;
  signer_role: string;
  org_id?: string;
  approve?: boolean;
  meaning: string;
  allow_cross_org?: boolean;
}

export interface ActionExecuteRequest {
  executed_by?: string;
}

export interface ActionRollbackRequest {
  rollback_token: string;
  actor_id: string;
  actor_role?: string;
  reason?: string;
}

export interface HealProposeRequest {
  overrides?: Array<Record<string, unknown>> | null;
  drift_diagnostics?: Array<Record<string, unknown>> | null;
  target_concepts?: string[] | null;
  holdout_records?: Array<Record<string, unknown>> | null;
  allow_metric_formula_change?: boolean;
}

export interface HealingProposal {
  proposal_id: string;
  target_concepts: string[];
  status: string;
  gate_passed: boolean;
  created_utc: string;
  overrides_count: number;
  clean_overrides_count: number;
  quarantined_count: number;
  quarantined_reasons: Array<Record<string, unknown>>;
  diagnostics: Array<Record<string, unknown>>;
  diff_reports: Array<Record<string, unknown>>;
  meridian_passed: boolean;
  meridian_result: Record<string, unknown>;
  staging_dir: string | null;
  allow_metric_formula_change: boolean;
  promoted: boolean;
  attest_results: Array<Record<string, unknown>>;
  vericite_synced: boolean;
  vericite_sync_result: Record<string, unknown> | null;
  receipt_hash: string | null;
  receipt_index: number | null;
  message: string;
}

export interface AdapterImportRequest {
  format?: string | null;
  fmt?: string | null;
  source: string;
  domain?: string;
  owner?: string;
  out_root?: string | null;
}

export interface ImportedAdapterArtifact {
  format: string;
  model_name: string;
  concept_ids: string[];
  ossie_path: string;
  okf_paths: string[];
  attestation_sha256: string;
}

export interface AdapterImportResponse {
  format: string;
  count: number;
  artifacts: ImportedAdapterArtifact[];
}

export interface AdapterExportRequest {
  format?: string | null;
  fmt?: string | null;
  concept_id?: string | null;
  ossie_model?: string | null;
}

export interface AdapterExportResponse {
  format: string;
  model_name: string;
  concept_ids: string[];
  content: string;
}

export type ProposalKind = "escalation_action" | "policy_override";
export type ProposalStatus = "PENDING_APPROVAL" | "APPROVED" | "REJECTED";

export interface GovernedProposal {
  proposal_id: string;
  kind: ProposalKind | string;
  concept_id: string;
  receipt_hash: string;
  proposed_by: string;
  summary: string;
  rationale: string;
  status: ProposalStatus | string;
  created_utc: string;
  decision_by?: string | null;
  decision_meaning?: string | null;
  decision_signature?: string | null;
  tenant_id?: string;
}

export interface ProposalCreateRequest {
  kind: ProposalKind;
  concept_id: string;
  receipt_hash: string;
  proposed_by: string;
  summary: string;
  rationale: string;
}

export interface ProposalReviewRequest {
  reviewer_id: string;
  reviewer_role: string;
  approve: boolean;
  meaning: string;
}

export interface DpoPair {
  id: string;
  domain: string;
  prompt: string;
  chosen: string;
  rejected: string;
  [key: string]: unknown;
}

export interface ProposalsExportDpoResponse {
  count: number;
  pairs: DpoPair[];
}

// ---------------------------------------------------------------------------
// Drift Sentinel & Multi-Turn Session Runtime (v4)
// ---------------------------------------------------------------------------

export type DriftClassification =
  | "SAFE_EDIT"
  | "GOVERNANCE_REGRESSION"
  | "MISSING_OR_INVALID_MODEL"
  | "BASELINE_UNAVAILABLE";

export type IncidentOutcome = "P1_GOVERNANCE_BLOCK" | "REATTESTATION_PR_BUNDLE";
export type IncidentSeverity = "P1" | "INFO";

export interface SentinelStatusResponse {
  status: "ok" | "drift_detected" | "p1_blocked" | "degraded" | string;
  mesh_version: string;
  total_scans: number;
  total_incidents: number;
  p1_blocks: number;
  reattestation_bundles: number;
  merkle_root: string;
  chain_verified: boolean;
  last_scan_utc: string | null;
}

export interface SentinelScanRequest {
  workspace_root?: string | null;
  repo_path?: string | null;
  baseline_ref?: string | null;
  baseline_yamls?: Record<string, string> | null;
  include_provenance?: boolean;
}

export interface SentinelIncident {
  incident_id: string;
  detected_utc: string;
  repo: string;
  repo_path: string;
  concept_id: string;
  okf_source_path: string;
  ossie_model: string;
  expected_sha256: string;
  actual_sha256: string;
  classification: DriftClassification | string;
  regression_codes: string[];
  diff_report: Record<string, unknown> | null;
  baseline_source: string;
  eval_passed: boolean;
  eval_summary: Record<string, unknown>;
  outcome: IncidentOutcome | string;
  severity: IncidentSeverity | string;
  requires_human_approval: boolean;
  p1_block_report: Record<string, unknown> | null;
  reattestation_pr_bundle: Record<string, unknown> | null;
  receipt_index: number;
  receipt_hash: string;
  provenance: Record<string, unknown>;
}

export interface SentinelScanResponse {
  schema: string;
  scan_id: string;
  generated_utc: string;
  workspace_root: string;
  repos_scanned: number;
  concepts_checked: number;
  drifted_concepts: number;
  p1_block_count: number;
  reattestation_bundle_count: number;
  all_clean: boolean;
  has_p1_blocks: boolean;
  merkle_root: string;
  incidents: SentinelIncident[];
  provenance?: Record<string, unknown> | null;
  audit_bundle?: AuditBundle | Record<string, unknown> | null;
}

export interface SentinelIncidentsResponse {
  count: number;
  incidents: SentinelIncident[];
}

export interface SentinelBundleResponse extends AuditBundle {
  sentinel_status?: SentinelStatusResponse;
  incidents?: SentinelIncident[];
  [key: string]: unknown;
}

export type PlaneName =
  | "personal_preferences"
  | "team_work_state"
  | "authoritative_business_records"
  | "tamper_evident_receipts";

export type ProposalControlAction = "correct" | "dismiss" | "defer" | "stop";

export type SessionProposalStatus =
  | "PROPOSED"
  | "CORRECTED"
  | "DISMISSED"
  | "DEFERRED"
  | "STOPPED"
  | "EXPIRED";

export interface MemoryPlaneState {
  plane: PlaneName | string;
  access_mode: "READ_WRITE" | "READ_ONLY" | "APPEND_ONLY" | string;
  writable: boolean;
  deletable: boolean;
  append_only: boolean;
  scope: string;
  retention_policy: string;
  max_age_hours?: number | null;
  authority_effect: "NONE" | string;
  pii_redacted: boolean;
  zero_raw_pii: boolean;
  zero_raw_audio: boolean;
  item_count: number;
  state_digest: string;
  updated_utc: string;
  data: Record<string, unknown>;
  entries: Array<Record<string, unknown>>;
  rows_redacted?: boolean;
  redaction_reason?: string;
}

export interface AttentionBudget {
  max_proposals_per_session: number;
  max_proposals_per_turn: number;
  used_in_session: number;
  used_in_current_turn: number;
  remaining: number;
  exhausted: boolean;
  deduplicated_suppressions: number;
  budget_suppressions: number;
  proactive_paused: boolean;
  stopped_signals: string[];
}

export interface SessionProposal {
  proposal_id: string;
  session_id: string;
  dedupe_key: string;
  origin: "HUMAN_REQUEST" | "ENABLED_SIGNAL" | "DISCUSSION_IDEA" | string;
  signal_key: string | null;
  concept_id: string;
  what_changed: string;
  source_ref: string;
  facts: string[];
  inferences: string[];
  next_safe_step: string;
  status: SessionProposalStatus | string;
  authority_effect: "NONE" | string;
  external_writes: number;
  surfaced_turn: number;
  deferred_until_turn: number | null;
  defer_count: number;
  correction_note: string | null;
  control_history: Array<Record<string, unknown>>;
  created_utc: string;
  updated_utc: string;
}

export interface GovernedAgentSession {
  session_id: string;
  traceparent: string;
  traceparent_normalized: boolean;
  principal: Principal;
  initial_principal: Principal;
  turn_count: number;
  revoked: boolean;
  revocation_reason: string | null;
  revocation_details: Record<string, unknown> | null;
  last_authority_status: DecisionStatus;
  last_authority_checks: string[];
  planes: Record<PlaneName, MemoryPlaneState>;
  plane_digests: Record<string, string>;
  attention_budget: AttentionBudget;
  proposals: SessionProposal[];
  concepts_accessed: string[];
  okf_sha256s: string[];
  ossie_sha256s: string[];
  delegation_token_id: string | null;
  delegation_chain: Array<Record<string, unknown>>;
  merkle_root: string;
  created_utc: string;
  updated_utc: string;
  tenant_id?: string;
}

export interface SessionCreateRequest {
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  purpose?: string;
  attention_budget_max?: number;
  max_proposals_per_turn?: number;
  preferences?: Record<string, unknown>;
  delegation_chain?: Array<Record<string, unknown>> | string | null;
}

export interface SessionsListResponse {
  count: number;
  sessions: GovernedAgentSession[];
}

export interface SessionTurnRequest {
  question?: string | null;
  concept_id?: string | null;
  user_id?: string | null;
  role?: string | null;
  org_id?: string | null;
  allow_cross_org?: boolean | null;
  purpose?: string | null;
  group_by?: string[];
  filters?: Record<string, string>;
  requested_fields?: string[];
  requested_epistemic_label?: string | null;
  proactive_signals?: Array<Record<string, unknown>>;
  delegation_chain?: Array<Record<string, unknown>> | string | null;
  required_boundary?: string | null;
}

export interface SessionTurnResponse {
  session_id: string;
  turn_index: number;
  traceparent: string;
  traceparent_normalized: boolean;
  authority_recheck: string;
  principal: Principal;
  decision: QueryDecision;
  surfaced_proposals: SessionProposal[];
  suppressed_proposals: Array<Record<string, unknown>>;
  attention_budget: AttentionBudget;
  plane_digests: Record<string, string>;
  receipt_hash: string;
  ledger_receipt_hash: string | null;
  delegation_verification?: DelegationVerificationResult;
}

export interface SessionRevokeRequest {
  user_id?: string | null;
  role?: string | null;
  org_id?: string | null;
  reason?: string;
}

export interface SessionRevokeResponse {
  session_id: string;
  revoked: boolean;
  revocation: Record<string, unknown>;
  receipt_hash: string;
  ledger_receipt_hash: string | null;
}

export interface SessionProposalRequest {
  concept_id: string;
  origin?: "HUMAN_REQUEST" | "ENABLED_SIGNAL" | "DISCUSSION_IDEA";
  signal_key?: string | null;
  what_changed: string;
  source_ref?: string;
  facts?: string[];
  inferences?: string[];
  next_safe_step?: string;
  target_scope?: string;
}

export interface SessionProposalSurfaceResponse {
  surfaced: boolean;
  deduplicated: boolean;
  resurfaced?: boolean;
  suppressed_reason: string | null;
  reason?: string;
  existing_proposal_id?: string | null;
  proposal: SessionProposal | null;
  attention_budget: AttentionBudget;
}

export interface SessionProposalControlRequest {
  action: ProposalControlAction;
  actor_id?: string | null;
  note?: string | null;
  defer_turns?: number;
  scope?: "signal" | "session";
}

export interface SessionProposalControlResponse {
  proposal: SessionProposal;
  attention_budget: AttentionBudget;
  receipt_hash: string;
  ledger_receipt_hash: string | null;
}

export interface SessionPlaneWriteRequest {
  data: Record<string, unknown>;
}

export interface SessionReceiptBundle {
  schema: string;
  session_id: string;
  traceparent: string;
  merkle_root: string;
  receipt_count: number;
  receipts: Array<Record<string, unknown>>;
  transcript_summary: Record<string, unknown>;
  ed25519: Record<string, unknown>;
  verified: boolean;
  verification_message: string;
}

// ---------------------------------------------------------------------------
// OKF-Exchange v1 & Multi-Agent Delegation (v5)
// ---------------------------------------------------------------------------

export type AssertionOp = ">=" | ">" | "<=" | "<" | "==" | "!=";
export type DisclosureMode = "threshold_only" | "aggregate_and_threshold";

export interface ClaimAssertionInput {
  metric: string;
  op: AssertionOp;
  threshold: number | string | boolean;
  unit?: string;
}

export interface ClaimAssertion extends ClaimAssertionInput {
  satisfied: boolean;
  unit: string;
}

export interface MerkleProofStep {
  position: "left" | "right";
  hash: string;
}

export interface MerkleInclusionProof {
  leaf_hash: string;
  leaf_index: number;
  tree_size: number;
  merkle_root: string;
  siblings: MerkleProofStep[];
}

export interface BilateralCountersignature {
  schema: string;
  claim_id: string;
  packet_sha256: string;
  issuer_org_id: string;
  issuer_merkle_root: string;
  receiver_org_id: string;
  receiver_key_id: string;
  receiver_public_key_b64: string;
  receiver_signature_b64: string;
  receiver_receipt_index: number;
  receiver_receipt_hash: string;
  receiver_merkle_root: string;
  accepted_at_utc: string;
  acceptance_note: string;
  issuer_countersign_receipt_index?: number | null;
  issuer_countersign_receipt_hash?: string | null;
  issuer_updated_merkle_root?: string | null;
}

export interface VerifiableClaimPacket {
  schema: string;
  claim_id: string;
  issuer_org_id: string;
  audience_org_id: string;
  concept_id: string;
  okf_sha256: string;
  ossie_sha256: string;
  epistemic_class: string;
  claimed_epistemic_class: string;
  disclosure_mode: DisclosureMode;
  disclosed_aggregates: Record<string, number | string | boolean>;
  assertions: ClaimAssertion[];
  merkle_proof: MerkleInclusionProof;
  issued_at_utc: string;
  expires_at_utc: string;
  ttl_seconds: number;
  nonce: string;
  traceparent: string;
  issuer_key_id: string;
  issuer_public_key_b64: string;
  zero_raw_tenant_rows: boolean;
  zero_pii: boolean;
  cosign: Record<string, unknown>;
  packet_sha256: string;
  countersignature: BilateralCountersignature | null;
}

export interface ExchangeIssueRequest {
  concept_id: string;
  audience_org_id: string;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  assertions?: ClaimAssertionInput[];
  disclosed_aggregates?: Record<string, unknown> | null;
  disclosure_mode?: DisclosureMode;
  group_by?: string[];
  filters?: Record<string, string>;
  requested_epistemic_label?: string | null;
  ttl_seconds?: number;
  raw_rows?: Array<Record<string, unknown>> | null;
  extra_metrics?: Record<string, unknown> | null;
}

export interface ExchangeIssueResponse {
  packet: VerifiableClaimPacket;
  issuer_merkle_root: string;
}

export interface ExchangeVerifyRequest {
  packet: VerifiableClaimPacket | Record<string, unknown>;
  pinned_issuer_public_key_b64?: string | null;
  expected_okf_sha256?: string | null;
  expected_ossie_sha256?: string | null;
  expected_audience_org_id?: string | null;
  require_measured?: boolean;
}

export interface ClaimVerificationResult {
  verified: boolean;
  valid: boolean;
  claim_id: string;
  status:
    | "VERIFIED"
    | "DENIED"
    | "EXPIRED"
    | "REVOKED"
    | "TAMPERED"
    | "EPISTEMIC_BLOCKED"
    | "LEAKAGE_BLOCKED"
    | string;
  reason: string;
  checks: string[];
  packet_sha256: string;
  issuer_org_id: string;
  concept_id: string;
  epistemic_class: string;
  bilateral_verified: boolean;
}

export interface ExchangeCountersignRequest {
  packet: VerifiableClaimPacket | Record<string, unknown>;
  pinned_issuer_public_key_b64?: string | null;
  expected_okf_sha256?: string | null;
  expected_ossie_sha256?: string | null;
  require_measured?: boolean;
  receiver_org_id?: string;
  acceptance_note?: string;
}

export interface ExchangeCountersignResponse {
  packet: VerifiableClaimPacket;
  countersignature: BilateralCountersignature;
  issuer_merkle_root: string;
  receiver_merkle_root: string;
}

export interface ExchangeRevokeRequest {
  claim_id?: string | null;
  key_id?: string | null;
  reason?: string;
  revoked_by?: string;
}

export interface ExchangeRevokeResponse {
  revoked: boolean;
  entry: Record<string, unknown>;
  entries: Array<Record<string, unknown>>;
  crl_count: number;
}

export interface DelegationToken {
  schema: string;
  token_id: string;
  parent_token_id: string | null;
  root_token_id: string;
  issuer_id: string;
  subject_id: string;
  role: string;
  org_id: string;
  allowed_concepts: string[];
  execution_boundary: ExecutionBoundary | string;
  max_calls: number;
  depth: number;
  max_depth: number;
  issued_at_utc: string;
  expires_at: string;
  traceparent: string;
  delegator_key_id: string;
  delegator_public_key_b64: string;
  parent_token_hash: string | null;
  signature_b64: string;
  token_hash: string;
}

export interface DelegationIssueRequest {
  issuer_id?: string;
  subject_id: string;
  role?: string;
  org_id?: string;
  allowed_concepts?: string[];
  execution_boundary?: "read_only" | "read_and_propose_escalation" | "hitl_signed_action";
  max_calls?: number;
  max_depth?: number;
  ttl_seconds?: number;
  expires_at?: string | null;
}

export interface DelegationIssueResponse {
  token: DelegationToken;
  chain: DelegationToken[];
  token_hash: string;
}

export interface DelegationAttenuateRequest {
  parent_chain: DelegationToken[] | Array<Record<string, unknown>> | string | Record<string, unknown>;
  subject_id: string;
  allowed_concepts?: string[] | null;
  org_id?: string | null;
  role?: string | null;
  execution_boundary?: string | null;
  max_calls?: number | null;
  max_depth?: number | null;
  ttl_seconds?: number | null;
  expires_at?: string | null;
}

export interface DelegationAttenuateResponse {
  token: DelegationToken;
  chain: DelegationToken[];
  token_hash: string;
}

export interface DelegationVerifyRequest {
  chain: DelegationToken[] | Array<Record<string, unknown>> | string | Record<string, unknown>;
  concept_id?: string | null;
  org_id?: string | null;
  required_boundary?: string | null;
  consume_call?: boolean;
}

export interface DelegationVerificationResult {
  valid: boolean;
  status: "VERIFIED" | "DENIED" | string;
  violation_code: string | null;
  reason: string;
  token_id: string;
  root_token_id: string;
  depth: number;
  remaining_calls: number;
  checks: string[];
  receipt_hash?: string | null;
}

export interface DelegationRevokeRequest {
  token_id: string;
  reason?: string;
  revoked_by?: string;
}

export interface DelegationRevokeResponse {
  revoked: boolean;
  token_id: string;
  reason?: string;
  revoked_by?: string;
  revoked_utc?: string;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Continuous Compliance & Counterfactual Policy Replay (v6)
// ---------------------------------------------------------------------------

export type RegulatoryFrameworkId =
  | "eu_ai_act"
  | "soc2_type2"
  | "hipaa_safe_harbor"
  | "cfr_part_11"
  | "iso_42001";

export type ControlVerdict = "PASS" | "GAP" | "NOT_APPLICABLE";

export interface EvidencePointer {
  source_kind: string;
  source_id: string;
  artifact_path: string;
  sha256: string;
  detail: string;
}

export interface ControlEvaluation {
  control_id: string;
  framework: RegulatoryFrameworkId;
  clause: string;
  title: string;
  description: string;
  verdict: ControlVerdict;
  rationale: string;
  evidence_pointers: EvidencePointer[];
  evaluated_checks: string[];
  remediation: string | null;
}

export interface FrameworkMatrixReport {
  framework: RegulatoryFrameworkId;
  framework_name: string;
  version: string;
  controls: ControlEvaluation[];
  pass_count: number;
  gap_count: number;
  not_applicable_count: number;
  applicable_count: number;
  coverage_pct: number;
  status: "COMPLIANT" | "GAPS_DETECTED" | "NOT_APPLICABLE" | string;
  matrix_sha256: string;
}

export interface ComplianceMatrixSnapshot {
  schema: string;
  generated_utc: string;
  repo_root: string;
  frameworks: Record<RegulatoryFrameworkId, FrameworkMatrixReport>;
  overall_status: "COMPLIANT" | "GAPS_DETECTED" | string;
  total_controls: number;
  total_passed: number;
  total_gaps: number;
  total_not_applicable: number;
  overall_coverage_pct: number;
  merkle_root: string;
  ledger_verified: boolean;
}

export interface ComplianceCertifyRequest {
  frameworks?: RegulatoryFrameworkId[] | string[] | null;
  run_eval?: boolean;
  include_tee?: boolean;
  include_html_dossier?: boolean;
  clinical_evidence?: Record<string, unknown> | null;
}

export interface ComplianceCertificationBundle {
  schema: string;
  bundle_id: string;
  generated_utc: string;
  repo_root: string;
  frameworks_evaluated: RegulatoryFrameworkId[];
  matrix: ComplianceMatrixSnapshot;
  evidence_digests: Record<string, string>;
  okf_attestations: Array<Record<string, string>>;
  merkle_root: string;
  ledger_entry_count: number;
  certification_receipt_index: number;
  certification_receipt_hash: string;
  html_dossier_included: boolean;
  dossier_sha256: string;
  bundle_sha256: string;
  provenance: ProvenanceBlock;
  auditor_dossier_html: string;
  tenant_id?: string;
}

export interface ComplianceVerifyBundleRequest {
  bundle: ComplianceCertificationBundle | Record<string, unknown>;
  require_provenance?: boolean;
}

export interface ComplianceBundleVerificationResult {
  verified: boolean;
  valid: boolean;
  status: "VERIFIED" | "TAMPERED" | "INVALID_SIGNATURE" | "MALFORMED" | string;
  reason: string;
  bundle_id: string;
  merkle_root: string;
  bundle_sha256: string;
  checks: string[];
  ed25519_verified: boolean;
  cosign_verified: boolean;
  merkle_verified: boolean;
  dossier_sha256_verified: boolean;
  zero_cdn_verified: boolean;
}

export type SafetyVerdict = "SAFE_TIGHTENING" | "BREAKING_REGRESSION" | "NEUTRAL";

export interface ReplayTraceEvent {
  trace_id?: string;
  concept_id: string;
  user_id?: string;
  role?: string;
  org_id?: string;
  purpose?: string;
  allow_cross_org?: boolean;
  group_by?: string[];
  filters?: Record<string, string>;
  requested_fields?: string[];
  requested_epistemic_label?: string | null;
  delegation_chain?: Array<Record<string, unknown>> | string | null;
  required_boundary?: string | null;
  traceparent?: string;
  source?: "ledger" | "session" | "custom";
  baseline_status_hint?: string | null;
}

export interface ReplayEventDelta {
  trace_id: string;
  concept_id: string;
  principal_user: string;
  principal_role: string;
  principal_org: string;
  baseline_status: DecisionStatus;
  candidate_status: DecisionStatus;
  decision_flipped: boolean;
  flip_type: string | null;
  baseline_metric_value: number | null;
  candidate_metric_value: number | null;
  metric_delta: number | null;
  baseline_reason: string | null;
  candidate_reason: string | null;
}

export interface ReplaySimulateRequest {
  traces?: ReplayTraceEvent[] | Array<Record<string, unknown>> | null;
  candidate_okf_policies?: Record<string, string>;
  candidate_ossie_yamls?: Record<string, string>;
  rbac_overrides?: Record<string, string[]>;
  staleness_overrides?: Record<string, number>;
  forbidden_fields_overrides?: Record<string, string[]>;
  auto_reattest_candidate?: boolean;
  allow_synthetic_baseline?: boolean;
  limit?: number | null;
  finance_age_hours?: number;
  inventory_age_hours?: number;
}

export interface ReplayImpactReport {
  schema: string;
  simulation_id: string;
  generated_utc: string;
  non_mutating: boolean;
  sandbox_isolated: boolean;
  total_replayed: number;
  flipped_count: number;
  flipped_decisions: Record<string, number>;
  affected_principals: string[];
  affected_orgs: string[];
  affected_concepts: string[];
  numeric_metric_deltas: Record<string, Record<string, unknown>>;
  total_numeric_delta: number;
  governance_safety_verdict: SafetyVerdict | string;
  verdict_reasons: string[];
  diff_reports: Array<Record<string, unknown>>;
  events: ReplayEventDelta[];
  report_sha256: string;
  ed25519: Record<string, unknown>;
  simulation_receipt_index: number | null;
  simulation_receipt_hash: string | null;
  merkle_root: string | null;
}

// ---------------------------------------------------------------------------
// Federation Witness Mesh, Key Discovery & Streaming Guard (v7 + v8)
// ---------------------------------------------------------------------------

export type PeerStatus = "PENDING" | "ENROLLED" | "REVOKED" | "QUARANTINED";

export type EquivocationViolationType =
  | "SPLIT_VIEW_SAME_HEIGHT"
  | "HISTORY_REWRITE_LOWER_HEIGHT"
  | "TIP_HASH_FORK"
  | "SEQUENCE_REGRESSION"
  | "SQLITE_LEDGER_TAMPER";

export type WitnessVerificationStatus =
  | "VERIFIED"
  | "EQUIVOCATION_DETECTED"
  | "QUORUM_NOT_MET"
  | "INVALID_SIGNATURE"
  | "UNTRUSTED_NODE"
  | "TAMPERED";

export interface WellKnownKeysResponse {
  schema: string;
  node_id: string;
  org_id: string;
  issued_at_utc: string;
  keys: JWKKey[];
  peers: Array<{
    node_id: string;
    org_id: string;
    endpoint_url: string;
    key_id: string;
    status: PeerStatus | string;
    public_jwk: JWKKey;
    [key: string]: unknown;
  }>;
}

export interface PeerNodeRecord {
  schema?: string;
  node_id: string;
  endpoint_url: string;
  org_id: string;
  key_id: string;
  public_key_b64: string;
  public_jwk: JWKKey;
  status: PeerStatus | string;
  enrolled_at_utc: string;
  last_handshake_utc: string | null;
  last_witnessed_height: number;
  last_witnessed_root: string | null;
  metadata: Record<string, unknown>;
}

export interface SignedPeerHandshake {
  schema?: string;
  node_id: string;
  org_id: string;
  endpoint_url: string;
  key_id: string;
  public_key_b64: string;
  nonce: string;
  timestamp_utc: string;
  ledger_height: number;
  merkle_root: string;
  signature_b64: string;
}

export interface WitnessCosignature {
  schema?: string;
  checkpoint_id: string;
  origin_node_id: string;
  sequence: number;
  ledger_height: number;
  merkle_root: string;
  tip_entry_hash: string;
  witness_node_id: string;
  witness_key_id: string;
  witness_public_key_b64: string;
  witnessed_at_utc: string;
  signature_b64: string;
}

export interface MerkleWitnessCheckpoint {
  schema?: string;
  checkpoint_id: string;
  node_id: string;
  org_id: string;
  sequence: number;
  ledger_height: number;
  tip_index: number;
  tip_entry_hash: string;
  merkle_root: string;
  issued_at_utc: string;
  origin_key_id: string;
  origin_public_key_b64: string;
  origin_signature_b64: string;
  witnesses: WitnessCosignature[];
  quorum_required: number;
  quorum_met: boolean;
}

export interface EquivocationAlert {
  schema?: string;
  alert_id: string;
  node_id: string;
  violation_type: EquivocationViolationType | string;
  detected_at_utc: string;
  previous_sequence: number;
  previous_height: number;
  previous_merkle_root: string;
  previous_tip_hash: string;
  conflicting_sequence: number;
  conflicting_height: number;
  conflicting_merkle_root: string;
  conflicting_tip_hash: string;
  evidence_checkpoints: Array<Record<string, unknown>>;
  reason: string;
}

export interface CRLGossipEnvelope {
  schema?: string;
  gossip_id: string;
  sender_node_id: string;
  sender_key_id: string;
  sender_public_key_b64: string;
  lamport_seq: number;
  issued_at_utc: string;
  nonce: string;
  revocations: Array<Record<string, unknown>>;
  signature_b64: string;
}

export interface WitnessVerificationResult {
  valid: boolean;
  status: WitnessVerificationStatus | string;
  reason: string;
  checkpoint_id: string;
  node_id: string;
  ledger_height: number;
  merkle_root: string;
  valid_witness_count: number;
  quorum_required: number;
  equivocation_detected: boolean;
  checks: string[];
  alert?: EquivocationAlert;
}

export interface FederationPeersResponse {
  node_id: string;
  org_id: string;
  endpoint_url: string;
  key_id: string;
  public_key_b64: string;
  ledger_height: number;
  merkle_root: string;
  count: number;
  peers: PeerNodeRecord[];
  equivocations_count: number;
  equivocation_alerts: EquivocationAlert[];
  checkpoints_count: number;
  checkpoints: MerkleWitnessCheckpoint[];
}

export interface FederationPeerEnrollRequest {
  node_id: string;
  endpoint_url: string;
  public_key_b64: string;
  org_id?: string;
  key_id?: string | null;
  handshake?: SignedPeerHandshake | Record<string, unknown> | null;
  metadata?: Record<string, unknown>;
}

export interface FederationPeerEnrollResponse {
  enrolled: boolean;
  peer: PeerNodeRecord;
}

export interface FederationWitnessRequest {
  action?: "checkpoint" | string;
  quorum_required?: number | null;
  checkpoint?: MerkleWitnessCheckpoint | Record<string, unknown>;
  [key: string]: unknown;
}

export interface FederationVerifyWitnessRequest {
  checkpoint: MerkleWitnessCheckpoint | Record<string, unknown>;
  trusted_peers?: Record<string, string> | PeerNodeRecord[] | null;
  prior_checkpoints?: MerkleWitnessCheckpoint[] | null;
  quorum_required?: number | null;
}

export interface FederationGossipCrlRequest {
  action?: "publish" | string;
  revocations?: Array<{
    kind: "claim" | "key" | "delegation_token" | string;
    target_id: string;
    reason?: string;
    revoked_by?: string;
    issuer_org_id?: string;
  }>;
  lamport_seq?: number | null;
  nonce?: string | null;
  issued_at_utc?: string | null;
  envelope?: CRLGossipEnvelope | Record<string, unknown>;
  [key: string]: unknown;
}

export interface FederationGossipCrlIngestResponse {
  accepted: boolean;
  gossip_id: string;
  sender_node_id: string;
  lamport_seq: number;
  applied_count: number;
  applied: Array<Record<string, unknown>>;
}

export interface StreamChunkInput {
  seq?: number;
  kind?: StreamType;
  content: string | Record<string, unknown>;
  attention_cost?: number;
  is_proactive_proposal?: boolean;
  required_boundary?: string | null;
}

export interface StreamGovernRequest {
  stream_id?: string | null;
  stream_type?: StreamType;
  chunks?: Array<StreamChunkInput | Record<string, unknown> | string>;
  user_id?: string;
  role?: string;
  org_id?: string;
  allow_cross_org?: boolean;
  concept_id?: string | null;
  execution_boundary?: string;
  allowed_tool_names?: string[];
  max_chunks?: number;
  max_attention_units?: number | null;
  attention_budget_max?: number | null;
  delegation_chain?: Array<Record<string, unknown>> | string | null;
  redact_pii?: boolean;
  enforce_attestation?: boolean;
  actuator_bounds?: Record<string, unknown> | null;
  stream?: boolean;
}

export interface GuardedChunkResult {
  schema: string;
  seq: number;
  stream_id: string;
  kind: StreamType | string;
  action: "PASS" | "REDACTED" | "ABORT" | string;
  sanitized_content: string | Record<string, unknown> | null;
  chunk_sha256: string;
  redacted_fields: string[];
  pii_redactions_count: number;
  violations: string[];
  abort_reason: string | null;
  abort_status: StreamTerminalStatus | null;
  traceparent: string;
  latency_ms: number;
}

export interface StreamingReceiptCheckpoint {
  schema: string;
  stream_id: string;
  stream_type: StreamType;
  status: StreamTerminalStatus;
  principal_user: string;
  principal_role: string;
  principal_org: string;
  concept_id: string | null;
  execution_boundary: string;
  traceparent: string;
  chunk_count: number;
  accepted_chunks: number;
  redacted_chunks: number;
  total_pii_redactions: number;
  chunk_hashes: string[];
  chunk_merkle_root: string;
  abort_reason: string | null;
  violations: string[];
  zero_raw_pii: boolean;
  zero_raw_audio: boolean;
  autonomous_action_executed: boolean;
  started_at_utc: string;
  completed_at_utc: string;
  signer_key_id: string;
  public_key_b64: string;
  signature_b64: string;
  signed_payload_sha256: string;
  ledger_receipt_index: number | null;
  ledger_receipt_hash: string | null;
  tenant_id?: string;
}

export interface StreamGovernBatchResponse {
  chunks: GuardedChunkResult[];
  receipt: StreamingReceiptCheckpoint;
}

// ---------------------------------------------------------------------------
// SSE Events for POST /v1/stream/govern
// ---------------------------------------------------------------------------

export interface StreamStartedPayload {
  stream_id: string;
  stream_type: StreamType | string;
  execution_boundary: string;
  traceparent: string;
}

export interface CircuitBreakerPayload {
  stream_id: string;
  seq: number;
  kind: string;
  abort_status: StreamTerminalStatus | string | null;
  abort_reason: string | null;
  violations: string[];
  traceparent: string;
}

export interface StreamStartedEvent {
  event: "stream_started";
  data: StreamStartedPayload;
}

export interface StreamChunkEvent {
  event: "chunk";
  data: GuardedChunkResult;
}

export interface CircuitBreakerEvent {
  event: "circuit_breaker";
  data: CircuitBreakerPayload;
}

export interface ReceiptCheckpointEvent {
  event: "receipt_checkpoint";
  data: StreamingReceiptCheckpoint;
}

export type StreamEvent =
  | StreamStartedEvent
  | StreamChunkEvent
  | CircuitBreakerEvent
  | ReceiptCheckpointEvent;
