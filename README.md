# Semantic Trust Plane

[![CI](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml)
[![Pages](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/pages.yml/badge.svg)](https://mehtama1234.github.io/semantic-trust-plane/)

**[Live Interactive Showcase](https://mehtama1234.github.io/semantic-trust-plane/)** · **[11-Repo / 20-Concept Proof Report](https://mehtama1234.github.io/semantic-trust-plane/workspace-audit.html)** · **[AI Platform Mesh (Hop 6)](https://github.com/mehtama1234/ai-platform-mesh)**

**Cryptographically Verifiable Enterprise Knowledge & Semantic Control Plane** — uniting **Open Knowledge Format (OKF)** ("The Why"), **Apache Ossie** ("The How"), **Fail-Closed SHA-256 Attestation**, **Multi-Warehouse SQL Dialects** (BigQuery, Snowflake, Postgres 17 RLS, DuckDB, SQLite), **Governed Natural-Language Routing (`POST /v1/ask`)**, **Merkle-Root Audit Vault**, **HITL E-Signatures + DPO Export**, **MCP Server**, and a **Meridian-Style Locked-Exam + 6/6 Red-Team CI Gate**.

## Architecture

```mermaid
flowchart LR
    U["User / Agent<br/>(Plain English or MCP)"] --> NL["Governed NL Router<br/>(Zero Raw LLM SQL)"]
    NL --> OKF["Layer 1: OKF Policies<br/>(RBAC · PII · Epistemic · SLA)"]
    OKF -- "SHA-256 Pinning<br/>(Fail-Closed)" --> OSSIE["Layer 2: Apache Ossie<br/>(Metrics · Joins · RLS)"]
    OSSIE --> SQL["Multi-Warehouse Compiler<br/>(BigQuery · Snowflake · PG17 RLS · DuckDB · SQLite)"]
    SQL --> RECEIPT["Merkle-Root Receipt Vault<br/>+ HITL E-Sign Queue → DPO Export"]
```

## Drop-In Reusable GitHub Action (Zero-Drift CI for Any Repo)

```yaml
- uses: mehtama1234/semantic-trust-plane@main
  with:
    repo-root: "."
    run-eval: "true"
```

## Quickstart

```powershell
# Verify all OKF <-> Apache Ossie SHA-256 attestations (Zero Drift)
python -m semantic_trust_plane.cli verify

# Ask a plain-English business question (never generates raw LLM SQL)
python -m semantic_trust_plane.cli ask "What was Q3 Net Revenue by customer segment?"

# Run Meridian-style locked accuracy exam + 6/6 red-team gauntlet
python -m semantic_trust_plane.cli eval

# Eval-gated re-attestation (refuses to update OKF SHA-256 if locked exam fails)
python -m semantic_trust_plane.cli attest --concept concept.net_revenue

# Import an existing dbt schema.yml into SHA-256-attested OKF + Ossie packs
python -m semantic_trust_plane.cli import-dbt --schema path/to/schema.yml

# Emit OKF -> SHA-256 -> Ossie -> Table lineage graph & governance-aware semantic diff
python -m semantic_trust_plane.cli graph
python -m semantic_trust_plane.cli diff baseline.yaml candidate.yaml

# Audit every OKF-enabled repo in a multi-repo workspace + generate HTML proof report
python -m semantic_trust_plane.cli audit-workspace --root .. --html-out docs/workspace-audit.html

# Launch JSON-RPC 2.0 MCP server (stdio) or Interactive Governance Studio (:8090)
python -m semantic_trust_plane.cli mcp
python -m semantic_trust_plane.cli serve
```

## HTTP & MCP Surface

- **HTTP Control Plane (`api.py`)**: `GET /health`, `GET /v1/concepts`, `GET /v1/verify`, `GET /v1/graph`, `POST /v1/compile`, `POST /v1/query`, `POST /v1/ask`, `GET /v1/receipts`, `GET /v1/receipts/bundle`, `GET /v1/eval`, `GET/POST /v1/proposals`, `POST /v1/proposals/{id}/review`, `GET /v1/proposals/export-dpo`, and Live Governance Studio at `/`.
- **MCP Tool Server (`mcp_server.py`)**: `list_okf_concepts`, `verify_attestations`, `query_attested_metric`, `submit_hitl_proposal`, and `get_receipt_chain`.
