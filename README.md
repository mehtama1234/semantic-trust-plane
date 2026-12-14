# Semantic Trust Plane (`v7.0.0`)

[![CI](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml)
[![Drift Sentinel](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/drift-sentinel.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/drift-sentinel.yml)
[![Release](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/release.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/release.yml)
[![Pages](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/pages.yml/badge.svg)](https://mehtama1234.github.io/semantic-trust-plane/)

**[Live Interactive Showcase](https://mehtama1234.github.io/semantic-trust-plane/)** · **[21-Repo / 30-Concept Proof Report](https://mehtama1234.github.io/semantic-trust-plane/workspace-audit.html)** · **[AI Platform Mesh (Hop 6)](https://github.com/mehtama1234/ai-platform-mesh)**

**Cryptographically Verifiable Enterprise Knowledge & Semantic Control Plane (`v7.0.0`)** — uniting **Open Knowledge Format (OKF)** ("The Why"), **Apache Ossie** ("The How"), **Fail-Closed SHA-256 Attestation**, **Federated Multi-Node Merkle Witness Mesh** (`federation_mesh.py`, `/.well-known/trustplane-keys.json`, `/v1/federation/*`, `trustplane federation`), **Real-Time Streaming Semantic Guard** (`streaming_guard.py`, `POST /v1/stream/govern` SSE, `trustplane stream-guard`), **Continuous Regulatory Compliance Certification** (`compliance_engine.py`, `eu_ai_act`, `soc2_type2`, `hipaa_safe_harbor`, `cfr_part_11`, `iso_42001`, `/v1/compliance/*`, `trustplane compliance`), **Deterministic Counterfactual Policy Replay Simulator** (`replay_simulator.py`, `/v1/replay/simulate`, `trustplane replay`), **Inter-Org Zero-Leakage Verifiable Claim Exchange (`OKF-Exchange v1`)** (`proof_exchange.py`, `/v1/exchange/*`, `trustplane exchange`), **Cryptographically Attenuated Multi-Agent Delegation (`DelegationToken`)** (`delegation.py`, `/v1/delegation/*`, Hop 1 + Hop 6 enforcement), **Governed Multi-Turn Agent Session Runtime** (`agent_runtime.py`, `/v1/sessions/*`, `trustplane session`, `/v1/mesh/sessions/*`), **21-Repo / 30-Concept Universal Knowledge Federation** (`federated_knowledge.py`, `GET /v1/knowledge/federated-query`, 4 centralized research/knowledge fixture packs), **Autonomous Cross-Repo Drift Sentinel** (`trustplane sentinel`, `/v1/sentinel/*`, `<SentinelStatusPanel />`, `<SessionBoundaryInspector />`), **Live 21-Repo / 30-Concept Governance Observatory (`GET /v1/workspace/observatory`)**, **Multi-Warehouse SQL Dialects** (BigQuery, Snowflake, real Postgres 17 `NOBYPASSRLS` + `SET LOCAL app.org_id` RLS, DuckDB Parquet, SQLite, Databricks), **Governed Natural-Language Routing (`POST /v1/ask`)**, **Merkle-Root Audit Vault**, **HITL E-Signatures + DPO Export**, **MCP Server**, **Meridian-Style Locked-Exam + 6/6 Red-Team CI Gate**, and **PyPI / CycloneDX 1.5 SBOM Release Hardening**.

## Phase 7 Highlights (`v7.0.0`)

- **Federated Multi-Node Merkle Witness Mesh (`src/semantic_trust_plane/federation_mesh.py`, `/.well-known/trustplane-keys.json`, `/v1/federation/*`, `trustplane federation`)**: Multi-node Ed25519 peer enrollment with `SignedPeerHandshake` anti-replay nonces, JWKS key discovery (`/.well-known/trustplane-keys.json`), append-only `MerkleWitnessCheckpoint` co-signing (`WitnessCosignature`) with configurable witness quorum, offline verification (`verify_witness_checkpoint()`), split-view / history-rewrite / SQLite on-disk ledger tamper equivocation detection (`SPLIT_VIEW_SAME_HEIGHT`, `HISTORY_REWRITE_LOWER_HEIGHT`, `TIP_HASH_FORK`, `SEQUENCE_REGRESSION`, `SQLITE_LEDGER_TAMPER`) with automatic quarantine (`409 Conflict`), and anti-replay signed CRL / `DelegationToken` gossip (`CRLGossipEnvelope` with Lamport sequence + nonce + timestamp freshness).
- **Real-Time Streaming Semantic Guard (`src/semantic_trust_plane/streaming_guard.py`, `POST /v1/stream/govern` SSE, `trustplane stream-guard`)**: Chunk-by-chunk governance for `token`, `tool_call`, `voice_turn`, and `actuator_command` streams. Enforces OKF <-> Ossie drift checks, live mid-flight `DelegationToken` & CRL revocation (`ABORTED_REVOKED`), `AttentionBudget` exhaustion cutoffs (`ABORTED_BUDGET`), `ExecutionBoundary` circuit breakers (`ABORTED_BOUNDARY` for mutating/raw-SQL tools and physical actuator envelope/E-stop bounds), and bounded partial-pattern tail holdback PII/raw-audio redaction (`zero_raw_pii=True`, `zero_raw_audio=True`). Emits SSE events (`stream_started`, `chunk`, `circuit_breaker`, `receipt_checkpoint`) and signs an offline-verifiable `StreamingReceiptCheckpoint` (`verify_streaming_receipt()`).
- **Federation & Streaming Control Room UI (`<FederationTopologyGraph />`, `<StreamingGuardMonitor />`, Governance Studio Tab 6)**: Visualizes witness quorum, peer quarantine/equivocation alerts, CRL gossip sync, and live SSE streaming chunk redaction/circuit-breaker states across `signal-desk-ui`, `ai-platform-mesh` (`/v1/mesh/federation/witness`, `/v1/mesh/stream/govern`), `auralis-voice-os`, `machine-spine-hal`, and Governance Studio (`/`).

## Phase 6 Highlights (`v6.0.0`)

- **Continuous Regulatory Compliance Certification Engine (`src/semantic_trust_plane/compliance_engine.py`, `/v1/compliance/*`, `trustplane compliance`)**: Compiles live workspace evidence (OKF policies, Apache Ossie SHA-256 attestations, Merkle receipt vaults, Ed25519/Cosign proofs, HITL quorum e-signatures, Delegation attenuation chains, Drift Sentinel scans, and Epistemic boundaries) into 5 machine-verifiable regulatory control matrices (`eu_ai_act`, `soc2_type2`, `hipaa_safe_harbor`, `cfr_part_11`, `iso_42001`) with explicit `PASS | GAP | NOT_APPLICABLE` verdicts and exact SHA-256 evidence pointers. Emits an offline-verifiable Ed25519 + Cosign + Merkle Compliance Certification Bundle (JSON + zero-CDN HTML Auditor Dossier) verified by `verify_compliance_bundle()`, wired across `ai-platform-mesh` (`POST /v1/mesh/compliance/certify`) and `clinical-audit-workbench` (`POST /v1/governance/compliance/certify|verify-bundle`).
- **Deterministic Incident Replay & Counterfactual Policy Simulator (`src/semantic_trust_plane/replay_simulator.py`, `POST /v1/replay/simulate`, `trustplane replay`)**: Deterministically replays historical receipt/session/delegation traces (or deterministic baseline probes) against candidate OKF policies, candidate Apache Ossie YAMLs, or RBAC/staleness/PII overrides inside an isolated, non-mutating temporary sandbox. Computes a Blast-Radius & Policy-Impact Report (`flipped_decisions`, `affected_principals`, `affected_orgs`, `numeric_metric_deltas`, and `SAFE_TIGHTENING | BREAKING_REGRESSION | NEUTRAL` safety verdict), signs it with Ed25519, and appends a single `non_mutating: true` simulation receipt to the Merkle vault.
- **Compliance & Replay Control Room UI (`<ComplianceMatrixCard />`, `<ReplayBlastRadiusPanel />`, Governance Studio Tab 5)**: Surfaces 5-framework control coverage, offline Ed25519 + Cosign + Merkle bundle verification, and counterfactual decision-flip / metric-delta inspection across `signal-desk-ui` and Governance Studio (`/`).

## Phase 5 Highlights (`v5.0.0`)

- **Inter-Org Zero-Leakage Verifiable Claim Exchange (`OKF-Exchange v1`, `src/semantic_trust_plane/proof_exchange.py`, `/v1/exchange/*`, `trustplane exchange`)**: `ClaimIssuer` emits signed `VerifiableClaimPacket` artifacts carrying an Ed25519 + Cosign DSSE in-toto v1 envelope, binary SHA-256 Merkle inclusion proof, `okf_sha256`, `ossie_sha256`, `epistemic_class`, and selectively disclosed aggregate/threshold assertions with zero raw tenant rows or PII ever serialized. `ClaimVerifier` verifies packets completely offline against a pinned issuer Ed25519 public key, expected `okf_sha256`, TTL/expiry, Claim Revocation List (`ClaimRevocationList`), and fail-closed epistemic guard (blocking `simulated`/`synthetic` presented as `measured`), with bilateral counter-signature chaining into both orgs' Merkle receipt vaults.
- **Cryptographically Attenuated Multi-Agent Delegation (`src/semantic_trust_plane/delegation.py`, `/v1/delegation/*`, `agent_runtime.py`)**: Ed25519-chained `DelegationToken` capabilities enforce strict monotone attenuation across `allowed_concepts`, `org_id`, `execution_boundary` (`read_only` < `read_and_propose_escalation` < `hitl_signed_action`), `max_calls`, `max_depth`, and `expires_at` (plus role non-escalation). Any widening, escalation, expiry, broken hash chain, or revoked ancestor is blocked fail-closed, appended to the Merkle receipt vault, and recorded as an OTel span across `GovernedAgentSession`, `trustplane-firewall` (Hop 1), and `ai-platform-mesh` (`/v1/mesh/delegate`).
- **B2B Claim & Multi-Agent Delegation Control Room UI (`<DelegationChainGraph />`, `<VerifiableClaimCard />`, Governance Studio Tab 4)**: Visualizes attenuated agent chains, blocked escalation indicators, offline Ed25519 + Merkle verification status, and bilateral counter-signature badges.

## Phase 4 Highlights (`v4.0.0`)

- **Governed Multi-Turn Agent Session Runtime (`src/semantic_trust_plane/agent_runtime.py`, `/v1/sessions/*`, `trustplane session`, `/v1/mesh/sessions/*`)**: Enforces per-turn principal authority re-checks (mid-session role/org revocation immediately denies subsequent turns), four strictly isolated memory/state planes (`personal_preferences`, `team_work_state`, `authoritative_business_records` read-only via attested Ossie SQL, and `tamper_evident_receipts` with zero raw PII/audio retention), proactive proposal deduplication + Attention Budget (`correct | dismiss | defer | stop` controls), and Ed25519-signed Merkle receipt chains bound to W3C `traceparent`.
- **21-Repo / 30-Concept Universal Knowledge Federation (`src/semantic_trust_plane/federated_knowledge.py`, `GET /v1/knowledge/federated-query`)**: Unites SQLite FTS5/BM25 retrieval (`okf/**/*.md`, `fixtures/knowledge_packs/*.json`, and optional `vericite-rag` parity), attested Apache Ossie SQL, and 21-repo Observatory metadata under one zero-split-brain SHA-256 provenance graph, onboarding 4 centralized packs (`knowledge-base`, `notebooklm-knowledge-hub`, `nature-topics`, `neuro-foundation-platform` with `epistemic_class: simulated`) alongside the 17 Phase 3 repositories (`30/30` zero drift).
- **Live Drift Sentinel & Session Boundary Control Room UI (`<SentinelStatusPanel />`, `<SessionBoundaryInspector />`, Governance Studio Tab)**: Surfaces live P1 Governance Blocks vs. Re-Attestation PR Bundles, 4-plane isolation digests, per-turn authority re-checks, and attention budget controls across `signal-desk-ui` and the Governance Studio (`/`).

## Phase 3 Highlights (`v3.0.0`)

- **Autonomous Cross-Repo Drift Sentinel (`src/semantic_trust_plane/sentinel.py`)**: Scans all OKF-enabled repos via `trustplane sentinel scan|status|report`, `/v1/sentinel/*`, and `.github/workflows/drift-sentinel.yml`; classifies governance regressions (`DEFAULT_FILTER_WEAKENED_OR_REMOVED`, `RLS_KEY_REMOVED`, `METRIC_FORMULA_CHANGED`) vs. safe edits; runs locked-exam evaluation; emits Ed25519 + Cosign incident receipts into the Merkle vault; and outputs either a **P1 Governance Block Report** or a **Re-Attestation PR Bundle** requiring human approval.
- **17-Repo / 26-Concept Workspace Observatory (`GET /v1/workspace/observatory`)**: Preserves all 11 existing repos (20 concepts) and onboards 6 flagship repositories with zero runtime dependencies and strict epistemic/safety boundaries:
  - `ai-hardware-analysis` (`epistemic_class: simulated`, `s2s promote-measured` & Two-Room privacy boundary)
  - `invention-os` (`epistemic_class: simulated`, `UNFILED TECHNICAL DRAFT` legal boundary & zero-CDN `/deal-room/` isolation)
  - `continual-rl-os` (`epistemic_class: simulated`, immutable `verifier_oracle` & Goodhart divergence freeze)
  - `doe-pia-buildings` (`epistemic_class: simulated`, DOE M&V compliance & HITL PE sign-off gate)
  - `industry-SOTA` (`epistemic_class: measured`, evidence-tier normalization separating `full_paper`/`calibrated_b2` from `discovery_lead`/`uncalibrated_b0`)
  - `startups-landscape` (`epistemic_class: policy_only`, 670-startup Wave-1 atlas scoring boundary separate from held comparative themes)
- **Live Postgres 17 RLS + DuckDB Parquet CI & PyPI/SBOM Release**: `.github/workflows/ci.yml` runs a live `postgres:17` service container (`NOBYPASSRLS` role + `SET LOCAL app.org_id`) and DuckDB Parquet round-trip checks (`tests/test_live_warehouses_ci.py`, with automatic local fallback when Docker/Postgres or `duckdb` is absent). `.github/workflows/release.yml` validates wheel/sdist metadata (`python -m build`, `twine check`), generates a deterministic CycloneDX 1.5 SBOM (`sbom_v3.0.0.cdx.json`) + `SHA256SUMS.txt` + `release_manifest_v3.0.0.json`, and gates PyPI OIDC publishing strictly on `v*` tag pushes.

## Architecture

```mermaid
flowchart LR
    U["User / Agent<br/>(Plain English or MCP)"] --> NL["Governed NL Router<br/>(Zero Raw LLM SQL)"]
    NL --> OKF["Layer 1: OKF Policies<br/>(RBAC · PII · Epistemic · SLA)"]
    OKF -- "SHA-256 Pinning<br/>(Fail-Closed + Sentinel)" --> OSSIE["Layer 2: Apache Ossie<br/>(Metrics · Joins · RLS)"]
    OSSIE --> SQL["Multi-Warehouse Compiler<br/>(BigQuery · Snowflake · PG17 RLS · DuckDB · SQLite · Databricks)"]
    SQL --> RECEIPT["Merkle-Root Receipt Vault<br/>+ Ed25519/Cosign + HITL E-Sign → DPO Export"]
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

# Run Meridian-style locked accuracy exam + 6/6 red-team gauntlet & 6-gate preflight
python -m semantic_trust_plane.cli eval
python -m semantic_trust_plane.cli preflight

# Scan workspace or repo for cryptographic drift & generate P1 block / Re-Attestation PR bundle
python -m semantic_trust_plane.cli sentinel scan --root ..
python -m semantic_trust_plane.cli sentinel status

# Eval-gated re-attestation (refuses to update OKF SHA-256 if locked exam fails)
python -m semantic_trust_plane.cli attest --concept concept.net_revenue

# Import an existing dbt schema.yml into SHA-256-attested OKF + Ossie packs
python -m semantic_trust_plane.cli import-dbt --schema path/to/schema.yml

# Emit OKF -> SHA-256 -> Ossie -> Table lineage graph & governance-aware semantic diff
python -m semantic_trust_plane.cli graph
python -m semantic_trust_plane.cli diff baseline.yaml candidate.yaml

# Audit every OKF-enabled repo in a multi-repo workspace (21 repos / 30 concepts) + HTML proof report
python -m semantic_trust_plane.cli audit-workspace --root .. --html-out docs/workspace-audit.html

# Multi-turn governed agent sessions, federated knowledge queries & OKF-Exchange v1
python -m semantic_trust_plane.cli session start --user alice --role finance_analyst --org org-us
python -m semantic_trust_plane.cli exchange issue --concept concept.net_revenue --audience-org org-eu --assert net_revenue:>=:4000000 --out claim.json
python -m semantic_trust_plane.cli exchange verify --packet claim.json --issuer-pubkey-b64 <PINNED_PUBKEY_B64> --require-measured

# Continuous compliance certification & deterministic counterfactual policy replay (v6.0.0)
python -m semantic_trust_plane.cli compliance certify --out compliance-bundle.json --html-out compliance-dossier.html
python -m semantic_trust_plane.cli compliance verify-bundle --bundle compliance-bundle.json
python -m semantic_trust_plane.cli replay --rbac-override concept.net_revenue=executive --out replay-report.json

# Federated Merkle witness mesh & real-time streaming semantic guard (v7.0.0)
python -m semantic_trust_plane.cli federation status
python -m semantic_trust_plane.cli federation witness --out checkpoint.json
python -m semantic_trust_plane.cli federation gossip-crl --publish --revoke-token TOK-demo --out gossip.json
python -m semantic_trust_plane.cli stream-guard --stream-type token --chunk "SSN 123-45-" --chunk "6789"

# Launch JSON-RPC 2.0 MCP server (stdio) or Interactive Governance Studio (:8090)
python -m semantic_trust_plane.cli mcp
python -m semantic_trust_plane.cli serve
```

## HTTP & MCP Surface

- **HTTP Control Plane (`api.py`)**: `GET /health`, `GET /.well-known/trustplane-keys.json`, `GET/POST /v1/federation/peers`, `POST /v1/federation/witness`, `POST /v1/federation/verify-witness`, `POST /v1/federation/gossip-crl`, `POST /v1/stream/govern` (SSE + JSON), `GET /v1/concepts`, `GET /v1/verify`, `GET /v1/workspace/observatory`, `GET /v1/compliance/matrix`, `POST /v1/compliance/certify`, `POST /v1/compliance/verify-bundle`, `POST /v1/replay/simulate`, `GET /v1/sentinel/status`, `POST /v1/sentinel/scan`, `GET /v1/sentinel/bundle`, `GET /v1/sentinel/incidents`, `GET /v1/sentinel/incidents/{incident_id}`, `GET /v1/knowledge/federated-query`, `/v1/sessions/*`, `POST /v1/exchange/{issue,verify,countersign,revoke}`, `POST /v1/delegation/{issue,attenuate,verify,revoke}`, `GET /v1/graph`, `POST /v1/compile`, `POST /v1/query`, `POST /v1/ask`, `GET /v1/receipts`, `GET /v1/receipts/bundle`, `POST /v1/provenance/verify`, `GET /v1/warehouses/status`, `POST /v1/federated/query`, `GET /v1/eval`, `GET /v1/preflight`, `GET/POST /v1/proposals`, `POST /v1/proposals/{id}/review`, `GET /v1/proposals/export-dpo`, and Live Governance Studio at `/`.
- **MCP Tool Server (`mcp_server.py`)**: `list_okf_concepts`, `verify_attestations`, `query_attested_metric`, `submit_hitl_proposal`, and `get_receipt_chain`.
