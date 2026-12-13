# Semantic Trust Plane

**Cryptographically Verifiable Enterprise Knowledge & Semantic Control Plane** — uniting **Open Knowledge Format (OKF)** ("The Why"), **Apache Ossie** ("The How"), **Fail-Closed SHA-256 Attestation**, **Per-Request RBAC/RLS**, **Calibrated Abstention**, **Tamper-Evident Receipts**, and a **Meridian-Style Locked-Exam + Red-Team CI Gate**.

## North Star Vision

Open semantic standards like OKF and Apache Ossie solve read-only analytics drift by pinning human-curated institutional policies (Markdown) to executable semantic models (YAML) via SHA-256 hashes. **Semantic Trust Plane** extends that foundation into a production enterprise control plane:

1. **Fail-Closed Cryptographic Attestation**: If an Apache Ossie YAML model changes without re-attesting its SHA-256 hash in the OKF Markdown policy, execution is blocked (`DRIFT_BLOCKED`) instead of silently guessing SQL.
2. **Per-Request Authority & RLS**: Every query re-checks caller role, `org_id` Row-Level Security, and forbidden PII/compliance fields (`customer_email`, `tax_id`, `bank_account`) at runtime.
3. **Calibrated Abstention**: Stale warehouse snapshots (exceeding OKF `max_staleness_hours`), unattested concepts, or unapproved dimensions trigger explicit `ABSTAINED` decisions with policy citations.
4. **Tamper-Evident Receipts**: Every `VERIFIED`, `DENIED`, `ABSTAINED`, and `DRIFT_BLOCKED` decision is appended to a SHA-256 hash-chained ledger with offline tamper verification.
5. **Locked-Exam + 6/6 Red-Team CI Gate**: Any change to OKF policies or Ossie models must keep zero drift (`verify`) and pass golden accuracy checks and 6 adversarial probes (drift, RBAC escalation, RLS bypass, PII exfiltration, stale data, unattested concept) before shipping. The accuracy checks and probes currently exercise 3 of the 10 concepts (net revenue, inventory at risk, gross margin); the other concepts are covered by attestation only.

## Architecture

```text
Caller (Principal: user_id, role, org_id, traceparent)
   │
   ▼
[1] OKF Knowledge Catalog (okf/*.md) ───────► Policy, RBAC, PII Boundary, Freshness SLA
   │  (SHA-256 Attestation — Fail-Closed)
   ▼
[2] Apache Ossie Compiler (ossie/*.yaml) ───► Deterministic Parameterized SQL + Mandatory RLS
   │
   ▼
[3] Warehouse (Finance + Supply Chain) ─────► Clean Physical Tables + Freshness Check
   │
   ▼
[4] Receipt Ledger + Eval Gate ─────────────► Hash-Chained Audit Receipt + Span Citation
```

## Quickstart

```powershell
# Verify all OKF <-> Apache Ossie SHA-256 attestations
python -m semantic_trust_plane.cli verify

# Execute a governed Q3 Net Revenue query ($2.5M Enterprise, $1.7M SMB = $4.2M)
python -m semantic_trust_plane.cli query --concept concept.net_revenue --group-by customer_segment --filter fiscal_quarter=Q3-2026

# Run the locked accuracy exam + 6/6 red-team gauntlet
python -m semantic_trust_plane.cli eval

# Eval-gated re-attestation (refuses to update OKF SHA-256 if locked exam fails)
python -m semantic_trust_plane.cli attest --concept concept.net_revenue

# Launch the JSON-RPC 2.0 MCP server over stdio for Gemini/Antigravity/Claude agents
python -m semantic_trust_plane.cli mcp

# Launch FastAPI control plane & Signal-Desk UI (:8090)
python -m semantic_trust_plane.cli serve

# Run full pytest suite
pytest -v

# Optional browser smoke test of the studio (skipped when Playwright is absent)
pip install -e ".[e2e]" && playwright install chromium
pytest -q tests/test_studio_e2e.py
```

## API & MCP Surface

- **HTTP Control Plane (`api.py`)**: `GET /health`, `GET /v1/concepts`, `GET /v1/verify`, `POST /v1/query`, `GET /v1/receipts`, `GET /v1/eval`, `GET/POST /v1/proposals`, `POST /v1/proposals/{id}/review`, and interactive dashboard at `/`.
- **MCP Tool Server (`mcp_server.py`)**: `list_okf_concepts`, `verify_attestations`, `query_attested_metric`, `submit_hitl_proposal`, and `get_receipt_chain`.
- **CI Gate (`.github/workflows/ci.yml`)**: Runs `verify` (zero drift), `eval` (3/3 accuracy + 6/6 red-team gauntlet), and `pytest` on every push and PR.
