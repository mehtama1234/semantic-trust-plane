import assert from "node:assert/strict";
import test from "node:test";
import {
  TrustPlaneClient,
  TrustPlaneError,
  generateTraceparent,
} from "../dist/index.js";

test("generateTraceparent produces valid non-zero W3C traceparent", () => {
  const tp = generateTraceparent();
  assert.match(
    tp,
    /^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-01$/,
  );
});

test("TrustPlaneClient injects auth, tenant, and traceparent headers", async () => {
  let capturedHeaders = {};
  let capturedUrl = "";

  const mockFetch = async (input, init) => {
    capturedUrl = String(input);
    capturedHeaders = init?.headers ?? {};
    return new Response(
      JSON.stringify({
        status: "VERIFIED",
        concept_id: "concept.net_revenue",
        summary: "OK",
        rows: [{ customer_segment: "Enterprise", net_revenue: 2500000 }],
        compiled_sql: "SELECT ...",
        okf_sha256: "a".repeat(64),
        ossie_sha256: "b".repeat(64),
        attestation_verified: true,
        policy_checks: ["rbac:PASS"],
        citation: null,
        receipt_hash: "c".repeat(64),
        receipt_index: 0,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const client = new TrustPlaneClient({
    baseUrl: "https://trust.example.internal/",
    apiKey: "stp-key-123",
    bearerToken: "jwt-abc",
    tenantId: "org-us",
    fetchImpl: mockFetch,
  });

  const decision = await client.query({ concept_id: "concept.net_revenue" });
  assert.equal(capturedUrl, "https://trust.example.internal/v1/query");
  assert.equal(capturedHeaders["X-API-Key"], "stp-key-123");
  assert.equal(capturedHeaders["Authorization"], "Bearer jwt-abc");
  assert.equal(capturedHeaders["X-Tenant-ID"], "org-us");
  assert.match(capturedHeaders["traceparent"], /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
  assert.equal(decision.status, "VERIFIED");
});

test("TrustPlaneClient retries transient 502/503/504 and surfaces TrustPlaneError on 403", async () => {
  let attempts = 0;
  const retryFetch = async () => {
    attempts++;
    if (attempts < 3) {
      return new Response("bad gateway", { status: 503 });
    }
    return new Response(
      JSON.stringify({ status: "alive", version: "8.0.0", draining: false, active_streams: 0 }),
      { status: 200 },
    );
  };

  const client = new TrustPlaneClient({
    maxRetries: 2,
    retryBackoffMs: 1,
    fetchImpl: retryFetch,
  });
  const hz = await client.healthz();
  assert.equal(attempts, 3);
  assert.equal(hz.version, "8.0.0");

  let errAttempts = 0;
  const forbiddenFetch = async () => {
    errAttempts++;
    return new Response(
      JSON.stringify({ detail: "CROSS_TENANT_FORBIDDEN: tenant mismatch", code: "CROSS_TENANT" }),
      { status: 403 },
    );
  };

  const errClient = new TrustPlaneClient({
    maxRetries: 2,
    retryBackoffMs: 1,
    fetchImpl: forbiddenFetch,
  });

  await assert.rejects(
    () => errClient.opsStatus(),
    (err) => {
      assert.ok(err instanceof TrustPlaneError);
      assert.equal(err.statusCode, 403);
      assert.match(err.detail, /CROSS_TENANT_FORBIDDEN/);
      assert.equal(err.body.code, "CROSS_TENANT");
      return true;
    },
  );
  assert.equal(errAttempts, 1);
});

test("streamGovern parses chunked SSE frames across arbitrary boundaries", async () => {
  const sseChunks = [
    "event: stream_started\r",
    '\ndata: {"stream_id":"STRM-1","stream_type":"tool_call","execution_boundary":"read_only","traceparent":"00-11111111111111111111111111111111-2222222222222222-01"}\r\n\r\n',
    'event: chunk\ndata: {"schema":"semantic-trust-plane.stream-chunk.v1","seq":0,"stream_id":"STRM-1","kind":"tool_call","action":"ABORT","sanitized_content":null,"chunk_sha256":"',
    "a".repeat(64),
    '","redacted_fields":[],"pii_redactions_count":0,"violations":["BOUNDARY_EXCEEDED"],"abort_reason":"blocked","abort_status":"ABORTED_BOUNDARY","traceparent":"00-11111111111111111111111111111111-2222222222222222-01","latency_ms":1.2}\n\n',
    'event: circuit_breaker\ndata: {"stream_id":"STRM-1","seq":0,"kind":"tool_call","abort_status":"ABORTED_BOUNDARY","abort_reason":"blocked","violations":["BOUNDARY_EXCEEDED"],"traceparent":"00-11111111111111111111111111111111-2222222222222222-01"}\n\n',
    'event: receipt_checkpoint\ndata: {"schema":"semantic-trust-plane.streaming-receipt.v1","stream_id":"STRM-1","stream_type":"tool_call","status":"ABORTED_BOUNDARY","principal_user":"alice","principal_role":"finance_analyst","principal_org":"org-us","concept_id":null,"execution_boundary":"read_only","traceparent":"00-11111111111111111111111111111111-2222222222222222-01","chunk_count":1,"accepted_chunks":0,"redacted_chunks":0,"total_pii_redactions":0,"chunk_hashes":[],"chunk_merkle_root":"',
    "b".repeat(64),
    '","abort_reason":"blocked","violations":["BOUNDARY_EXCEEDED"],"zero_raw_pii":true,"zero_raw_audio":true,"autonomous_action_executed":false,"started_at_utc":"2026-12-14T00:00:00+00:00","completed_at_utc":"2026-12-14T00:00:01+00:00","signer_key_id":"k1","public_key_b64":"cHVi","signature_b64":"c2ln","signed_payload_sha256":"',
    "c".repeat(64),
    '","ledger_receipt_index":1,"ledger_receipt_hash":"',
    "d".repeat(64),
    '"}',
  ];

  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    start(controller) {
      for (const part of sseChunks) {
        controller.enqueue(encoder.encode(part));
      }
      controller.close();
    },
  });

  const client = new TrustPlaneClient({
    fetchImpl: async () =>
      new Response(stream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      }),
  });

  const events = [];
  for await (const ev of client.streamGovern({
    stream_type: "tool_call",
    chunks: [{ kind: "tool_call", content: { tool_name: "execute_sql" } }],
  })) {
    events.push(ev);
  }

  assert.equal(events.length, 4);
  assert.equal(events[0].event, "stream_started");
  assert.equal(events[1].event, "chunk");
  assert.equal(events[2].event, "circuit_breaker");
  assert.equal(events[3].event, "receipt_checkpoint");
  assert.equal(events[3].data.status, "ABORTED_BOUNDARY");
  assert.equal(events[3].data.ledger_receipt_index, 1);
});

test("opsStatus, readyz, upsertTenant, and opsPlugins(group) match v8 API contracts", async () => {
  const requests = [];
  const mockFetch = async (input, init) => {
    const url = new URL(String(input));
    requests.push({ path: url.pathname + url.search, method: init?.method, body: init?.body });
    if (url.pathname === "/readyz") {
      return new Response(
        JSON.stringify({
          status: "ready",
          version: "8.0.0",
          draining: false,
          active_streams: 2,
          checks: { storage: { ok: true, detail: "sqlite_ok" } },
        }),
        { status: 200 },
      );
    }
    if (url.pathname === "/v1/ops/status") {
      return new Response(
        JSON.stringify({
          version: "8.0.0",
          auth_enforced: true,
          tenancy_enforced: true,
          liveness: { status: "alive", version: "8.0.0", draining: false, active_streams: 2 },
          storage: { backend: "sqlite", ok: true, detail: "ok" },
          coordinator: { backend: "in_memory", ok: true, detail: "ok" },
          kms: { configured: true, provider: "local", active_kid: "kid-1", jwks_count: 1 },
          tenants_count: 2,
          plugins_count: 15,
        }),
        { status: 200 },
      );
    }
    if (url.pathname === "/v1/ops/tenants" && init?.method === "POST") {
      return new Response(
        JSON.stringify({
          upserted: true,
          tenant: {
            tenant_id: "tenant-alpha",
            org_id: "org-us",
            display_name: "Alpha",
            status: "ACTIVE",
          },
        }),
        { status: 200 },
      );
    }
    if (url.pathname === "/v1/ops/plugins") {
      return new Response(
        JSON.stringify({
          groups: ["trustplane.storage", "trustplane.kms", "trustplane.adapters", "trustplane.compliance_packs"],
          count: 1,
          plugins: [{ group: "trustplane.kms", name: "local", source: "builtin", version: "8.0.0" }],
        }),
        { status: 200 },
      );
    }
    return new Response("Not Found", { status: 404 });
  };

  const client = new TrustPlaneClient({ fetchImpl: mockFetch });
  const r = await client.readyz();
  assert.equal(r.active_streams, 2);
  assert.equal(r.checks.storage.ok, true);

  const st = await client.opsStatus();
  assert.equal(st.liveness.active_streams, 2);
  assert.equal(st.storage.backend, "sqlite");
  assert.equal(st.kms.active_kid, "kid-1");

  const up = await client.upsertTenant({
    tenant_id: "tenant-alpha",
    org_id: "org-us",
    display_name: "Alpha",
    status: "ACTIVE",
    config: { tier: "enterprise" },
  });
  assert.equal(up.upserted, true);
  assert.equal(up.tenant.tenant_id, "tenant-alpha");

  const pl = await client.opsPlugins({ group: "trustplane.kms" });
  assert.deepEqual(pl.groups.includes("trustplane.kms"), true);
  assert.equal(pl.count, 1);
  assert.equal(requests[3].path, "/v1/ops/plugins?group=trustplane.kms");
});
