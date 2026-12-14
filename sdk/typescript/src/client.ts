import type {
  ActionContract,
  ActionDraftRequest,
  ActionExecuteRequest,
  ActionRollbackRequest,
  ActionSignRequest,
  AdapterExportRequest,
  AdapterExportResponse,
  AdapterImportRequest,
  AdapterImportResponse,
  AskRequest,
  AskResponse,
  AuditBundle,
  AuthTokenRequest,
  AuthTokenResponse,
  ClaimVerificationResult,
  CompileRequest,
  CompileResponse,
  ComplianceBundleVerificationResult,
  ComplianceCertificationBundle,
  ComplianceCertifyRequest,
  ComplianceMatrixSnapshot,
  ComplianceVerifyBundleRequest,
  CRLGossipEnvelope,
  DelegationAttenuateRequest,
  DelegationAttenuateResponse,
  DelegationIssueRequest,
  DelegationIssueResponse,
  DelegationRevokeRequest,
  DelegationRevokeResponse,
  DelegationVerificationResult,
  DelegationVerifyRequest,
  EvalGateReport,
  ExchangeCountersignRequest,
  ExchangeCountersignResponse,
  ExchangeIssueRequest,
  ExchangeIssueResponse,
  ExchangeRevokeRequest,
  ExchangeRevokeResponse,
  ExchangeVerifyRequest,
  FederatedKnowledgeQueryParams,
  FederatedKnowledgeResponse,
  FederatedQueryDecision,
  FederatedQueryRequest,
  FederationGossipCrlIngestResponse,
  FederationGossipCrlRequest,
  FederationPeerEnrollRequest,
  FederationPeerEnrollResponse,
  FederationPeersResponse,
  FederationVerifyWitnessRequest,
  FederationWitnessRequest,
  FetchLike,
  GovernedAgentSession,
  GovernedProposal,
  HealingProposal,
  HealProposeRequest,
  HealthResponse,
  HealthzResponse,
  KeyRotateRequest,
  KeyRotateResponse,
  LineageGraphResponse,
  MemoryPlaneState,
  MerkleWitnessCheckpoint,
  OKFConcept,
  OpsKeysResponse,
  OpsPluginsOptions,
  OpsPluginsResponse,
  OpsStatusResponse,
  OpsTenantsResponse,
  PlaneName,
  PreflightReport,
  ProposalCreateRequest,
  ProposalReviewRequest,
  ProposalsExportDpoResponse,
  ProvenanceVerifyRequest,
  ProvenanceVerifyResponse,
  QueryDecision,
  QueryRequest,
  ReadyzResponse,
  ReceiptsResponse,
  RegulatoryFrameworkId,
  ReplayImpactReport,
  ReplaySimulateRequest,
  RequestOptions,
  SentinelBundleResponse,
  SentinelIncident,
  SentinelIncidentsResponse,
  SentinelScanRequest,
  SentinelScanResponse,
  SentinelStatusResponse,
  SessionCreateRequest,
  SessionPlaneWriteRequest,
  SessionProposalControlRequest,
  SessionProposalControlResponse,
  SessionProposalRequest,
  SessionProposalSurfaceResponse,
  SessionReceiptBundle,
  SessionRevokeRequest,
  SessionRevokeResponse,
  SessionsListResponse,
  SessionTurnRequest,
  SessionTurnResponse,
  StreamEvent,
  StreamGovernBatchResponse,
  StreamGovernRequest,
  TenantUpsertRequest,
  TenantUpsertResponse,
  TrustPlaneClientOptions,
  VerifyResponse,
  WarehousesStatusResponse,
  WellKnownKeysResponse,
  WitnessVerificationResult,
  WorkspaceObservatoryResponse,
} from "./types.js";

const RETRYABLE_STATUS_CODES = new Set([502, 503, 504]);

/**
 * Structured HTTP error raised for non-2xx Semantic Trust Plane responses.
 */
export class TrustPlaneError extends Error {
  public readonly statusCode: number;
  public readonly detail: string;
  public readonly body: Record<string, unknown>;

  constructor(
    statusCode: number,
    detail: string,
    body: Record<string, unknown> = {},
    message?: string,
  ) {
    super(message ?? `TrustPlane HTTP ${statusCode}: ${detail}`);
    this.name = "TrustPlaneError";
    this.statusCode = statusCode;
    this.detail = detail;
    this.body = body;
    Object.setPrototypeOf(this, TrustPlaneError.prototype);
  }
}

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteCount; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Generate a non-zero W3C traceparent header (`00-<32hex>-<16hex>-01`).
 */
export function generateTraceparent(): string {
  let traceId = randomHex(16);
  if (/^0+$/.test(traceId)) {
    traceId = "1" + traceId.slice(1);
  }
  let spanId = randomHex(8);
  if (/^0+$/.test(spanId)) {
    spanId = "1" + spanId.slice(1);
  }
  return `00-${traceId}-${spanId}-01`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function parseSseFrame(rawBlock: string): StreamEvent | null {
  const lines = rawBlock.split("\n");
  let eventName = "message";
  const dataLines: string[] = [];

  for (const rawLine of lines) {
    if (!rawLine || rawLine.startsWith(":")) {
      continue;
    }
    const colonIdx = rawLine.indexOf(":");
    const field = colonIdx === -1 ? rawLine : rawLine.slice(0, colonIdx);
    let value = colonIdx === -1 ? "" : rawLine.slice(colonIdx + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    if (field === "event") {
      eventName = value.trim();
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0) {
    return null;
  }

  const dataStr = dataLines.join("\n").trim();
  const parsed = dataStr ? (JSON.parse(dataStr) as unknown) : {};

  switch (eventName) {
    case "stream_started":
      return { event: "stream_started", data: parsed as StreamEvent extends { event: "stream_started"; data: infer D } ? D : never };
    case "chunk":
      return { event: "chunk", data: parsed as StreamEvent extends { event: "chunk"; data: infer D } ? D : never };
    case "circuit_breaker":
      return { event: "circuit_breaker", data: parsed as StreamEvent extends { event: "circuit_breaker"; data: infer D } ? D : never };
    case "receipt_checkpoint":
      return { event: "receipt_checkpoint", data: parsed as StreamEvent extends { event: "receipt_checkpoint"; data: infer D } ? D : never };
    default:
      return { event: eventName, data: parsed } as unknown as StreamEvent;
  }
}

/**
 * Zero-dependency TypeScript client for Semantic Trust Plane v8.0.0.
 */
export class TrustPlaneClient {
  public readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly bearerToken?: string;
  private readonly tenantId?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBackoffMs: number;
  private readonly fetchImpl: FetchLike;

  constructor(options: TrustPlaneClientOptions = {}) {
    const rawBase = options.baseUrl ?? "http://127.0.0.1:8000";
    this.baseUrl = rawBase.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.bearerToken = options.bearerToken;
    this.tenantId = options.tenantId;
    this.timeoutMs = options.timeoutMs ?? 15000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 2);
    this.retryBackoffMs = Math.max(0, options.retryBackoffMs ?? 50);
    this.fetchImpl =
      options.fetchImpl ??
      ((input, init) => globalThis.fetch(input, init));
  }

  private buildUrl(
    path: string,
    query?: Record<string, string | number | boolean | undefined | null>,
  ): string {
    const cleanPath = path.startsWith("/") ? path : `/${path}`;
    const url = new URL(`${this.baseUrl}${cleanPath}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== null) {
          url.searchParams.set(key, String(value));
        }
      }
    }
    return url.toString();
  }

  private buildHeaders(
    options: RequestOptions | undefined,
    hasJsonBody: boolean,
    accept = "application/json",
  ): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: accept,
      traceparent: options?.traceparent?.trim() || generateTraceparent(),
    };
    if (hasJsonBody) {
      headers["Content-Type"] = "application/json";
    }
    const apiKey = options?.apiKey ?? this.apiKey;
    if (apiKey) {
      headers["X-API-Key"] = apiKey;
    }
    const bearer = options?.bearerToken ?? this.bearerToken;
    if (bearer) {
      headers["Authorization"] = `Bearer ${bearer}`;
    }
    const tenantId = options?.tenantId ?? this.tenantId;
    if (tenantId) {
      headers["X-Tenant-ID"] = tenantId;
    }
    if (options?.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        headers[k] = v;
      }
    }
    return headers;
  }

  private async toTrustPlaneError(resp: Response): Promise<TrustPlaneError> {
    let rawText = "";
    try {
      rawText = await resp.text();
    } catch {
      rawText = "";
    }
    let body: Record<string, unknown> = {};
    let detail = resp.statusText || `HTTP ${resp.status}`;
    if (rawText) {
      try {
        const parsed = JSON.parse(rawText) as unknown;
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
          if (typeof body.detail === "string" && body.detail.length > 0) {
            detail = body.detail;
          } else if (body.detail !== undefined) {
            detail = JSON.stringify(body.detail);
          } else if (typeof body.message === "string" && body.message.length > 0) {
            detail = body.message;
          } else {
            detail = rawText;
          }
        } else {
          body = { raw: parsed };
          detail = rawText;
        }
      } catch {
        body = { raw: rawText };
        detail = rawText;
      }
    }
    return new TrustPlaneError(resp.status, detail, body);
  }

  private async sendWithRetry(
    method: string,
    path: string,
    init: {
      body?: unknown;
      query?: Record<string, string | number | boolean | undefined | null>;
      options?: RequestOptions;
      accept?: string;
    } = {},
  ): Promise<Response> {
    const url = this.buildUrl(path, init.query);
    const hasBody = init.body !== undefined;
    const serializedBody = hasBody ? JSON.stringify(init.body) : undefined;
    const timeoutMs = init.options?.timeoutMs ?? this.timeoutMs;
    const externalSignal = init.options?.signal;

    let lastError: unknown;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      if (externalSignal?.aborted) {
        throw externalSignal.reason ?? new DOMException("The operation was aborted.", "AbortError");
      }

      const headers = this.buildHeaders(init.options, hasBody, init.accept ?? "application/json");
      const controller = new AbortController();
      let timedOut = false;

      const onExternalAbort = (): void => {
        controller.abort(externalSignal?.reason);
      };
      externalSignal?.addEventListener("abort", onExternalAbort, { once: true });

      const timer =
        timeoutMs > 0
          ? setTimeout(() => {
              timedOut = true;
              controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
            }, timeoutMs)
          : undefined;

      try {
        const resp = await this.fetchImpl(url, {
          method,
          headers,
          body: serializedBody,
          signal: controller.signal,
        });

        if (RETRYABLE_STATUS_CODES.has(resp.status) && attempt < this.maxRetries) {
          // Drain body to release connection before retrying
          try {
            await resp.text();
          } catch {
            // ignore drain failure
          }
          await sleep(this.retryBackoffMs * Math.pow(2, attempt));
          continue;
        }

        if (!resp.ok) {
          throw await this.toTrustPlaneError(resp);
        }

        return resp;
      } catch (err) {
        if (err instanceof TrustPlaneError) {
          throw err;
        }
        if (externalSignal?.aborted || (isAbortError(err) && !timedOut)) {
          throw err;
        }
        lastError = err;
        if (attempt < this.maxRetries) {
          await sleep(this.retryBackoffMs * Math.pow(2, attempt));
          continue;
        }
        throw err;
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
        externalSignal?.removeEventListener("abort", onExternalAbort);
      }
    }

    throw lastError instanceof Error ? lastError : new Error(String(lastError));
  }

  private async requestJson<T>(
    method: string,
    path: string,
    init: {
      body?: unknown;
      query?: Record<string, string | number | boolean | undefined | null>;
      options?: RequestOptions;
    } = {},
  ): Promise<T> {
    const resp = await this.sendWithRetry(method, path, {
      ...init,
      accept: "application/json",
    });
    return (await resp.json()) as T;
  }

  private async requestText(
    method: string,
    path: string,
    init: {
      query?: Record<string, string | number | boolean | undefined | null>;
      options?: RequestOptions;
      accept?: string;
    } = {},
  ): Promise<string> {
    const resp = await this.sendWithRetry(method, path, {
      ...init,
      accept: init.accept ?? "text/plain",
    });
    return await resp.text();
  }

  // -------------------------------------------------------------------------
  // Health, Readiness, Metrics & Ops (v1 + v8)
  // -------------------------------------------------------------------------

  health(options?: RequestOptions): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>("GET", "/health", { options });
  }

  healthz(options?: RequestOptions): Promise<HealthzResponse> {
    return this.requestJson<HealthzResponse>("GET", "/healthz", { options });
  }

  readyz(options?: RequestOptions): Promise<ReadyzResponse> {
    return this.requestJson<ReadyzResponse>("GET", "/readyz", { options });
  }

  metrics(options?: RequestOptions): Promise<string> {
    return this.requestText("GET", "/metrics", {
      options,
      accept: "text/plain; version=0.0.4, text/plain",
    });
  }

  opsStatus(options?: RequestOptions): Promise<OpsStatusResponse> {
    return this.requestJson<OpsStatusResponse>("GET", "/v1/ops/status", { options });
  }

  opsKeys(options?: RequestOptions): Promise<OpsKeysResponse> {
    return this.requestJson<OpsKeysResponse>("GET", "/v1/ops/keys", { options });
  }

  rotateKeys(request: KeyRotateRequest = {}, options?: RequestOptions): Promise<KeyRotateResponse> {
    return this.requestJson<KeyRotateResponse>("POST", "/v1/ops/keys/rotate", {
      body: request,
      options,
    });
  }

  opsTenants(options?: RequestOptions): Promise<OpsTenantsResponse> {
    return this.requestJson<OpsTenantsResponse>("GET", "/v1/ops/tenants", { options });
  }

  upsertTenant(request: TenantUpsertRequest, options?: RequestOptions): Promise<TenantUpsertResponse> {
    return this.requestJson<TenantUpsertResponse>("POST", "/v1/ops/tenants", {
      body: request,
      options,
    });
  }

  opsPlugins(
    params?: OpsPluginsOptions,
    options?: RequestOptions,
  ): Promise<OpsPluginsResponse> {
    const { group, ...restOptions } = params ?? {};
    return this.requestJson<OpsPluginsResponse>("GET", "/v1/ops/plugins", {
      query: group !== undefined ? { group } : undefined,
      options: { ...restOptions, ...options },
    });
  }

  // -------------------------------------------------------------------------
  // Core Semantic, Compile, Auth, Query & Receipts (v1–v4)
  // -------------------------------------------------------------------------

  concepts(options?: RequestOptions): Promise<OKFConcept[]> {
    return this.requestJson<OKFConcept[]>("GET", "/v1/concepts", { options });
  }

  verify(options?: RequestOptions): Promise<VerifyResponse> {
    return this.requestJson<VerifyResponse>("GET", "/v1/verify", { options });
  }

  observatory(
    params?: { workspace_root?: string; include_provenance?: boolean },
    options?: RequestOptions,
  ): Promise<WorkspaceObservatoryResponse> {
    return this.requestJson<WorkspaceObservatoryResponse>("GET", "/v1/workspace/observatory", {
      query: params,
      options,
    });
  }

  graph(options?: RequestOptions): Promise<LineageGraphResponse> {
    return this.requestJson<LineageGraphResponse>("GET", "/v1/graph", { options });
  }

  compile(request: CompileRequest, options?: RequestOptions): Promise<CompileResponse> {
    return this.requestJson<CompileResponse>("POST", "/v1/compile", {
      body: request,
      options,
    });
  }

  issueToken(request: AuthTokenRequest, options?: RequestOptions): Promise<AuthTokenResponse> {
    return this.requestJson<AuthTokenResponse>("POST", "/v1/auth/token", {
      body: request,
      options,
    });
  }

  query(request: QueryRequest, options?: RequestOptions): Promise<QueryDecision> {
    return this.requestJson<QueryDecision>("POST", "/v1/query", {
      body: request,
      options,
    });
  }

  ask(request: AskRequest, options?: RequestOptions): Promise<AskResponse> {
    return this.requestJson<AskResponse>("POST", "/v1/ask", {
      body: request,
      options,
    });
  }

  receipts(options?: RequestOptions): Promise<ReceiptsResponse> {
    return this.requestJson<ReceiptsResponse>("GET", "/v1/receipts", { options });
  }

  receiptsBundle(
    params?: { include_provenance?: boolean },
    options?: RequestOptions,
  ): Promise<AuditBundle> {
    return this.requestJson<AuditBundle>("GET", "/v1/receipts/bundle", {
      query: params,
      options,
    });
  }

  verifyProvenance(
    payload: ProvenanceVerifyRequest | AuditBundle | Record<string, unknown>,
    params?: { require_provenance?: boolean },
    options?: RequestOptions,
  ): Promise<ProvenanceVerifyResponse> {
    return this.requestJson<ProvenanceVerifyResponse>("POST", "/v1/provenance/verify", {
      body: payload,
      query: params,
      options,
    });
  }

  warehousesStatus(options?: RequestOptions): Promise<WarehousesStatusResponse> {
    return this.requestJson<WarehousesStatusResponse>("GET", "/v1/warehouses/status", { options });
  }

  federatedQuery(
    request: FederatedQueryRequest,
    options?: RequestOptions,
  ): Promise<FederatedQueryDecision> {
    return this.requestJson<FederatedQueryDecision>("POST", "/v1/federated/query", {
      body: request,
      options,
    });
  }

  federatedKnowledgeQuery(
    params: FederatedKnowledgeQueryParams,
    options?: RequestOptions,
  ): Promise<FederatedKnowledgeResponse> {
    return this.requestJson<FederatedKnowledgeResponse>("GET", "/v1/knowledge/federated-query", {
      query: { ...params },
      options,
    });
  }

  evalGate(options?: RequestOptions): Promise<EvalGateReport> {
    return this.requestJson<EvalGateReport>("GET", "/v1/eval", { options });
  }

  preflight(options?: RequestOptions): Promise<PreflightReport> {
    return this.requestJson<PreflightReport>("GET", "/v1/preflight", { options });
  }

  // -------------------------------------------------------------------------
  // Actions, Self-Healing, Adapters & Proposals (v2–v4)
  // -------------------------------------------------------------------------

  draftAction(request: ActionDraftRequest, options?: RequestOptions): Promise<ActionContract> {
    return this.requestJson<ActionContract>("POST", "/v1/actions/draft", {
      body: request,
      options,
    });
  }

  listActions(options?: RequestOptions): Promise<ActionContract[]> {
    return this.requestJson<ActionContract[]>("GET", "/v1/actions", { options });
  }

  getAction(contractId: string, options?: RequestOptions): Promise<ActionContract> {
    return this.requestJson<ActionContract>(
      "GET",
      `/v1/actions/${encodeURIComponent(contractId)}`,
      { options },
    );
  }

  signAction(
    contractId: string,
    request: ActionSignRequest,
    options?: RequestOptions,
  ): Promise<ActionContract> {
    return this.requestJson<ActionContract>(
      "POST",
      `/v1/actions/${encodeURIComponent(contractId)}/sign`,
      { body: request, options },
    );
  }

  executeAction(
    contractId: string,
    request?: ActionExecuteRequest,
    options?: RequestOptions,
  ): Promise<ActionContract> {
    return this.requestJson<ActionContract>(
      "POST",
      `/v1/actions/${encodeURIComponent(contractId)}/execute`,
      { body: request, options },
    );
  }

  rollbackAction(
    contractId: string,
    request: ActionRollbackRequest,
    options?: RequestOptions,
  ): Promise<ActionContract> {
    return this.requestJson<ActionContract>(
      "POST",
      `/v1/actions/${encodeURIComponent(contractId)}/rollback`,
      { body: request, options },
    );
  }

  proposeHeal(request: HealProposeRequest, options?: RequestOptions): Promise<HealingProposal> {
    return this.requestJson<HealingProposal>("POST", "/v1/heal/propose", {
      body: request,
      options,
    });
  }

  promoteHeal(proposalId: string, options?: RequestOptions): Promise<HealingProposal> {
    return this.requestJson<HealingProposal>(
      "POST",
      `/v1/heal/${encodeURIComponent(proposalId)}/promote`,
      { options },
    );
  }

  importAdapter(
    request: AdapterImportRequest,
    options?: RequestOptions,
  ): Promise<AdapterImportResponse> {
    return this.requestJson<AdapterImportResponse>("POST", "/v1/adapters/import", {
      body: request,
      options,
    });
  }

  exportAdapter(
    request: AdapterExportRequest,
    options?: RequestOptions,
  ): Promise<AdapterExportResponse> {
    return this.requestJson<AdapterExportResponse>("POST", "/v1/adapters/export", {
      body: request,
      options,
    });
  }

  listProposals(options?: RequestOptions): Promise<GovernedProposal[]> {
    return this.requestJson<GovernedProposal[]>("GET", "/v1/proposals", { options });
  }

  exportDpo(options?: RequestOptions): Promise<ProposalsExportDpoResponse> {
    return this.requestJson<ProposalsExportDpoResponse>("GET", "/v1/proposals/export-dpo", {
      options,
    });
  }

  createProposal(
    request: ProposalCreateRequest,
    options?: RequestOptions,
  ): Promise<GovernedProposal> {
    return this.requestJson<GovernedProposal>("POST", "/v1/proposals", {
      body: request,
      options,
    });
  }

  reviewProposal(
    proposalId: string,
    request: ProposalReviewRequest,
    options?: RequestOptions,
  ): Promise<GovernedProposal> {
    return this.requestJson<GovernedProposal>(
      "POST",
      `/v1/proposals/${encodeURIComponent(proposalId)}/review`,
      { body: request, options },
    );
  }

  // -------------------------------------------------------------------------
  // Drift Sentinel & Sessions (v4)
  // -------------------------------------------------------------------------

  sentinelStatus(options?: RequestOptions): Promise<SentinelStatusResponse> {
    return this.requestJson<SentinelStatusResponse>("GET", "/v1/sentinel/status", { options });
  }

  sentinelScan(
    request: SentinelScanRequest = {},
    options?: RequestOptions,
  ): Promise<SentinelScanResponse> {
    return this.requestJson<SentinelScanResponse>("POST", "/v1/sentinel/scan", {
      body: request,
      options,
    });
  }

  sentinelBundle(
    params?: { include_provenance?: boolean },
    options?: RequestOptions,
  ): Promise<SentinelBundleResponse> {
    return this.requestJson<SentinelBundleResponse>("GET", "/v1/sentinel/bundle", {
      query: params,
      options,
    });
  }

  sentinelIncidents(
    params?: { outcome?: string },
    options?: RequestOptions,
  ): Promise<SentinelIncidentsResponse> {
    return this.requestJson<SentinelIncidentsResponse>("GET", "/v1/sentinel/incidents", {
      query: params,
      options,
    });
  }

  sentinelIncident(incidentId: string, options?: RequestOptions): Promise<SentinelIncident> {
    return this.requestJson<SentinelIncident>(
      "GET",
      `/v1/sentinel/incidents/${encodeURIComponent(incidentId)}`,
      { options },
    );
  }

  createSession(
    request: SessionCreateRequest = {},
    options?: RequestOptions,
  ): Promise<GovernedAgentSession> {
    return this.requestJson<GovernedAgentSession>("POST", "/v1/sessions", {
      body: request,
      options,
    });
  }

  listSessions(options?: RequestOptions): Promise<SessionsListResponse> {
    return this.requestJson<SessionsListResponse>("GET", "/v1/sessions", { options });
  }

  getSession(sessionId: string, options?: RequestOptions): Promise<GovernedAgentSession> {
    return this.requestJson<GovernedAgentSession>(
      "GET",
      `/v1/sessions/${encodeURIComponent(sessionId)}`,
      { options },
    );
  }

  executeSessionTurn(
    sessionId: string,
    request: SessionTurnRequest,
    options?: RequestOptions,
  ): Promise<SessionTurnResponse> {
    return this.requestJson<SessionTurnResponse>(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/turns`,
      { body: request, options },
    );
  }

  revokeSession(
    sessionId: string,
    request: SessionRevokeRequest = {},
    options?: RequestOptions,
  ): Promise<SessionRevokeResponse> {
    return this.requestJson<SessionRevokeResponse>(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/revoke`,
      { body: request, options },
    );
  }

  proposeSessionProposal(
    sessionId: string,
    request: SessionProposalRequest,
    options?: RequestOptions,
  ): Promise<SessionProposalSurfaceResponse> {
    return this.requestJson<SessionProposalSurfaceResponse>(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/proposals`,
      { body: request, options },
    );
  }

  controlSessionProposal(
    sessionId: string,
    proposalId: string,
    request: SessionProposalControlRequest,
    options?: RequestOptions,
  ): Promise<SessionProposalControlResponse> {
    return this.requestJson<SessionProposalControlResponse>(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/proposals/${encodeURIComponent(proposalId)}/control`,
      { body: request, options },
    );
  }

  writeSessionPlane(
    sessionId: string,
    planeName: PlaneName | string,
    request: SessionPlaneWriteRequest,
    options?: RequestOptions,
  ): Promise<MemoryPlaneState> {
    return this.requestJson<MemoryPlaneState>(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/planes/${encodeURIComponent(planeName)}`,
      { body: request, options },
    );
  }

  clearSessionPlane(
    sessionId: string,
    planeName: PlaneName | string,
    options?: RequestOptions,
  ): Promise<MemoryPlaneState> {
    return this.requestJson<MemoryPlaneState>(
      "DELETE",
      `/v1/sessions/${encodeURIComponent(sessionId)}/planes/${encodeURIComponent(planeName)}`,
      { options },
    );
  }

  getSessionReceipts(
    sessionId: string,
    options?: RequestOptions,
  ): Promise<SessionReceiptBundle> {
    return this.requestJson<SessionReceiptBundle>(
      "GET",
      `/v1/sessions/${encodeURIComponent(sessionId)}/receipts`,
      { options },
    );
  }

  // -------------------------------------------------------------------------
  // OKF-Exchange v1 & Multi-Agent Delegation (v5)
  // -------------------------------------------------------------------------

  exchangeIssue(
    request: ExchangeIssueRequest,
    options?: RequestOptions,
  ): Promise<ExchangeIssueResponse> {
    return this.requestJson<ExchangeIssueResponse>("POST", "/v1/exchange/issue", {
      body: request,
      options,
    });
  }

  exchangeVerify(
    request: ExchangeVerifyRequest,
    options?: RequestOptions,
  ): Promise<ClaimVerificationResult> {
    return this.requestJson<ClaimVerificationResult>("POST", "/v1/exchange/verify", {
      body: request,
      options,
    });
  }

  exchangeCountersign(
    request: ExchangeCountersignRequest,
    options?: RequestOptions,
  ): Promise<ExchangeCountersignResponse> {
    return this.requestJson<ExchangeCountersignResponse>("POST", "/v1/exchange/countersign", {
      body: request,
      options,
    });
  }

  exchangeRevoke(
    request: ExchangeRevokeRequest,
    options?: RequestOptions,
  ): Promise<ExchangeRevokeResponse> {
    return this.requestJson<ExchangeRevokeResponse>("POST", "/v1/exchange/revoke", {
      body: request,
      options,
    });
  }

  delegationIssue(
    request: DelegationIssueRequest,
    options?: RequestOptions,
  ): Promise<DelegationIssueResponse> {
    return this.requestJson<DelegationIssueResponse>("POST", "/v1/delegation/issue", {
      body: request,
      options,
    });
  }

  delegationAttenuate(
    request: DelegationAttenuateRequest,
    options?: RequestOptions,
  ): Promise<DelegationAttenuateResponse> {
    return this.requestJson<DelegationAttenuateResponse>("POST", "/v1/delegation/attenuate", {
      body: request,
      options,
    });
  }

  delegationVerify(
    request: DelegationVerifyRequest,
    options?: RequestOptions,
  ): Promise<DelegationVerificationResult> {
    return this.requestJson<DelegationVerificationResult>("POST", "/v1/delegation/verify", {
      body: request,
      options,
    });
  }

  delegationRevoke(
    request: DelegationRevokeRequest,
    options?: RequestOptions,
  ): Promise<DelegationRevokeResponse> {
    return this.requestJson<DelegationRevokeResponse>("POST", "/v1/delegation/revoke", {
      body: request,
      options,
    });
  }

  // -------------------------------------------------------------------------
  // Continuous Compliance & Counterfactual Policy Replay (v6)
  // -------------------------------------------------------------------------

  complianceMatrix(
    params?: {
      frameworks?: RegulatoryFrameworkId[] | string;
      run_eval?: boolean;
    },
    options?: RequestOptions,
  ): Promise<ComplianceMatrixSnapshot> {
    const fwStr = Array.isArray(params?.frameworks)
      ? params.frameworks.join(",")
      : params?.frameworks;
    return this.requestJson<ComplianceMatrixSnapshot>("GET", "/v1/compliance/matrix", {
      query: {
        frameworks: fwStr,
        run_eval: params?.run_eval,
      },
      options,
    });
  }

  certifyCompliance(
    request: ComplianceCertifyRequest = {},
    options?: RequestOptions,
  ): Promise<ComplianceCertificationBundle> {
    return this.requestJson<ComplianceCertificationBundle>("POST", "/v1/compliance/certify", {
      body: request,
      options,
    });
  }

  verifyComplianceBundle(
    payload: ComplianceVerifyBundleRequest | ComplianceCertificationBundle | Record<string, unknown>,
    params?: { require_provenance?: boolean },
    options?: RequestOptions,
  ): Promise<ComplianceBundleVerificationResult> {
    return this.requestJson<ComplianceBundleVerificationResult>(
      "POST",
      "/v1/compliance/verify-bundle",
      {
        body: payload,
        query: params,
        options,
      },
    );
  }

  simulateReplay(
    request: ReplaySimulateRequest = {},
    options?: RequestOptions,
  ): Promise<ReplayImpactReport> {
    return this.requestJson<ReplayImpactReport>("POST", "/v1/replay/simulate", {
      body: request,
      options,
    });
  }

  // -------------------------------------------------------------------------
  // Federation Witness Mesh, Key Discovery & Streaming Guard (v7)
  // -------------------------------------------------------------------------

  wellKnownKeys(options?: RequestOptions): Promise<WellKnownKeysResponse> {
    return this.requestJson<WellKnownKeysResponse>("GET", "/.well-known/trustplane-keys.json", {
      options,
    });
  }

  listFederationPeers(options?: RequestOptions): Promise<FederationPeersResponse> {
    return this.requestJson<FederationPeersResponse>("GET", "/v1/federation/peers", { options });
  }

  enrollFederationPeer(
    request: FederationPeerEnrollRequest,
    options?: RequestOptions,
  ): Promise<FederationPeerEnrollResponse> {
    return this.requestJson<FederationPeerEnrollResponse>("POST", "/v1/federation/peers", {
      body: request,
      options,
    });
  }

  witnessFederation(
    request: FederationWitnessRequest = {},
    options?: RequestOptions,
  ): Promise<MerkleWitnessCheckpoint> {
    return this.requestJson<MerkleWitnessCheckpoint>("POST", "/v1/federation/witness", {
      body: request,
      options,
    });
  }

  verifyFederationWitness(
    payload: FederationVerifyWitnessRequest | MerkleWitnessCheckpoint | Record<string, unknown>,
    options?: RequestOptions,
  ): Promise<WitnessVerificationResult> {
    return this.requestJson<WitnessVerificationResult>(
      "POST",
      "/v1/federation/verify-witness",
      {
        body: payload,
        options,
      },
    );
  }

  gossipFederationCrl(
    request: FederationGossipCrlRequest | CRLGossipEnvelope | Record<string, unknown>,
    options?: RequestOptions,
  ): Promise<CRLGossipEnvelope | FederationGossipCrlIngestResponse> {
    return this.requestJson<CRLGossipEnvelope | FederationGossipCrlIngestResponse>(
      "POST",
      "/v1/federation/gossip-crl",
      {
        body: request,
        options,
      },
    );
  }

  governStreamBatch(
    request: StreamGovernRequest,
    options?: RequestOptions,
  ): Promise<StreamGovernBatchResponse> {
    return this.requestJson<StreamGovernBatchResponse>("POST", "/v1/stream/govern", {
      body: { ...request, stream: false },
      options,
    });
  }

  async *streamGovern(
    request: StreamGovernRequest,
    options?: RequestOptions,
  ): AsyncGenerator<StreamEvent, void, unknown> {
    const resp = await this.sendWithRetry("POST", "/v1/stream/govern", {
      body: { ...request, stream: true },
      options,
      accept: "text/event-stream",
    });

    if (!resp.body) {
      throw new TrustPlaneError(resp.status, "Streaming response body is empty");
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const combined = buffer + decoder.decode(value, { stream: true });
        if (combined.endsWith("\r")) {
          buffer = combined.slice(0, -1).replace(/\r\n/g, "\n").replace(/\r/g, "\n") + "\r";
        } else {
          buffer = combined.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
        }

        let boundaryIdx = buffer.indexOf("\n\n");
        while (boundaryIdx !== -1) {
          const rawBlock = buffer.slice(0, boundaryIdx);
          buffer = buffer.slice(boundaryIdx + 2);
          const trimmed = rawBlock.trim();
          if (trimmed) {
            const ev = parseSseFrame(trimmed);
            if (ev !== null) {
              yield ev;
            }
          }
          boundaryIdx = buffer.indexOf("\n\n");
        }
      }

      buffer = (buffer + decoder.decode()).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const trailing = buffer.trim();
      if (trailing) {
        const parts = trailing.split("\n\n");
        for (const part of parts) {
          const trimmed = part.trim();
          if (trimmed) {
            const ev = parseSseFrame(trimmed);
            if (ev !== null) {
              yield ev;
            }
          }
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}
