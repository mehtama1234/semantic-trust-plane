# Semantic Trust Plane (`v8.0.0`)

[![CI](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/ci.yml)
[![Drift Sentinel](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/drift-sentinel.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/drift-sentinel.yml)
[![Release](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/release.yml/badge.svg)](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/release.yml)
[![Pages](https://github.com/mehtama1234/semantic-trust-plane/actions/workflows/pages.yml/badge.svg)](https://mehtama1234.github.io/semantic-trust-plane/)

**Every AI answer, live phone turn, tool call, and robot command checked against your own written rules — with tamper-proof receipts anyone can verify offline.**

---

## Start Here (Live Studio, Plain-Language Whitepaper & Distributable Decks)

| Resource | What It Is | Direct Link |
| :--- | :--- | :--- |
| **Live Product Studio** | 12-page interactive Signal-Desk workbench (Walkthrough + Worktools) | [Open Live Studio](https://mehtama1234.github.io/semantic-trust-plane/) |
| **10-Chapter Whitepaper (2026–2031)** | Plain-English field guide: problem, SOTA, 6 fields, 3–5 yr outlook & commercial model | [Read / Print PDF](https://mehtama1234.github.io/semantic-trust-plane/whitepaper.html) · [Markdown](./docs/FIELD_GUIDE_2026_2031.md) |
| **14-Slide Architecture & System Design Deck** | End-to-end architecture, system design decisions, data structures & patterns with custom diagrams | [Open / Print PDF](https://mehtama1234.github.io/semantic-trust-plane/architecture-deck.html) · [ARCHITECTURE.md](./ARCHITECTURE.md) |
| **12-Slide Investor Pitch Deck** | Problem, Why Now, SOTA vs. Us, 6 Verticals, Business Model & 3–5 Year Vision | [Open / Print PDF](https://mehtama1234.github.io/semantic-trust-plane/investor-deck.html) |
| **10-Slide Product Keynote Deck** | Core technical capabilities, streaming guards, compliance & HA deployment | [Open / Print PDF](https://mehtama1234.github.io/semantic-trust-plane/product-deck.html) |
| **Enterprise Buyer & Pilot Guide** | Open Core vs. Enterprise HA tiers, 1-week pilot checklist & security FAQ | [ENTERPRISE_BUYER_GUIDE.md](./docs/ENTERPRISE_BUYER_GUIDE.md) |
| **Agent-Ready Operating Manual** | Repo map, verification commands, invariants & extension recipes for AI coding agents | [AGENTS.md](./AGENTS.md) · [llms.txt](./llms.txt) · [CLAUDE.md](./CLAUDE.md) |

---

## How It Works in Four Everyday Building Blocks

1. **Sealed Recipe Book (`okf/` + `ossie/`):** Human teams write rules in plain Markdown files locked by SHA-256 to tested Apache Ossie calculations across 5 databases (Postgres 17 RLS, Snowflake, BigQuery, DuckDB, SQLite). Any 1-byte mismatch halts immediately (`HTTP 409`).
2. **Live Safety Valve (`streaming_guard.py`):** Screens live text, tool calls, voice turns (0 bytes raw audio kept), and robot actuator commands (clamping overloads to `0 Nm SAFE_STOP`) chunk-by-chunk with split-packet PII masking.
3. **Human Sign-Off & Shrinking Passes (`delegation.py`, `agent_runtime.py`):** Four isolated memory chambers prevent cross-contamination, shrinking Ed25519 delegation passes block scope escalation (`HTTP 403`), and real-world side effects require named specialist sign-off.
4. **Three-Witness Receipt Book (`ledger.py`, `federation_mesh.py`, `compliance_engine.py`):** Append-only Merkle ledger co-signed by independent witnesses catches `5/5` tamper/fork attacks, compiles 5 live regulatory matrices (EU AI Act, SOC 2 Type II, HIPAA Safe Harbor, FDA 21 CFR Part 11, ISO 42001), and exports zero-CDN offline Auditor Dossiers.

---

## Run Locally in 60 Seconds

```bash
pip install semantic-trust-plane==8.0.0
trustplane doctor --mode=prod
uvicorn semantic_trust_plane.server:app --port 8000
# Open http://127.0.0.1:8000/app for the live Signal-Desk Studio
```

### 5-Minute Runnable Vertical Starters
- **Finance Zero-Drift Check:** `PYTHONPATH=src python examples/01_finance_zero_drift.py`
- **Clinical & Voice Live PII Masking:** `PYTHONPATH=src python examples/02_clinical_hipaa_stream.py`
- **Robotics 50 Nm Safety Envelope Clamp:** `PYTHONPATH=src python examples/03_robot_safety_envelope.py`

---

## Repository Structure

```text
├── AGENTS.md / CLAUDE.md / llms.txt   # End-to-end AI coding agent navigation & invariants
├── ARCHITECTURE.md / CONTRIBUTING.md  # Plain-language system design & contributor guide
├── okf/ & ossie/                      # Sealed business rules & executable metric models
├── src/semantic_trust_plane/          # Core v8.0.0 engine + 8 modular FastAPI routers
├── sdk/typescript/                    # Typed TypeScript SDK (@trustplane/sdk)
├── web/                               # Signal-Desk React SPA (built into docs/)
├── deploy/                            # docker-compose.ha.yml & Kubernetes Helm Chart
├── examples/                          # 3 runnable 5-minute vertical starters
├── docs/                              # Live GitHub Pages SPA, Whitepaper, 3 Decks & openapi.json
└── tests/                             # 700+ unit, integration, concurrency & red-team tests
```

---

## Production Scale (`v8.0.0`) & Drop-In GitHub Action

- **Horizontally Scalable:** 8 modular FastAPI routers, 75 frozen OpenAPI 3.1 paths, Postgres advisory-locked Merkle ledger, Redis distributed rate limits & CRL gossip, AWS/GCP/Vault KMS key rotation, and graceful `SIGTERM` stream draining.
- **Zero-Drift CI Gate for Any Repo:**
```yaml
- uses: mehtama1234/semantic-trust-plane@main
  with:
    repo-root: "."
    run-eval: "true"
```

License: **Apache-2.0** · See [CONTRIBUTING.md](./CONTRIBUTING.md) and [AGENTS.md](./AGENTS.md) to get started.
