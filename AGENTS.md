# AGENTS.md — AI Coding Agent Operating Manual (`semantic-trust-plane` v8.0.0)

This repository is designed to be **agent-ready end-to-end**. Follow this guide before editing files, adding endpoints, modifying business rules, or opening pull requests.

---

## 1. Repository Map (Where Everything Lives)

```text
semantic-trust-plane/
├── AGENTS.md                   # This agent operating manual
├── CLAUDE.md                   # Quick pointer for Claude Code / IDE agents
├── llms.txt                    # Machine-readable index of docs, decks & APIs
├── ARCHITECTURE.md             # Plain-language end-to-end system design & patterns
├── CONTRIBUTING.md             # Contributor setup & PR checklist
├── README.md                   # Project landing page & quickstart
├── okf/                        # Layer 1: Human-curated business rules (Markdown + YAML frontmatter)
├── ossie/                      # Layer 2: Executable Apache Ossie metric blueprints (YAML)
├── src/semantic_trust_plane/   # Core Python v8.0.0 control plane & 8 modular FastAPI routers
│   ├── server.py               # FastAPI app factory, lifespan, SIGTERM stream drain
│   ├── routers/                # 8 modular routers (core, sessions, compliance, federation, stream, exchange, delegation, ops)
│   ├── okf_loader.py           # OKF parser & canonical SHA-256 hashing
│   ├── ossie_compiler.py       # 5-dialect SQL compiler (Postgres RLS, Snowflake, BigQuery, DuckDB, SQLite)
│   ├── streaming_guard.py      # Live chunk valve (text, tool, voice, robot actuator) + tail-holdback PII mask
│   ├── ledger.py               # Append-only Merkle receipt chain (SQLite WAL & Postgres advisory lock)
│   ├── federation_mesh.py      # 3-witness quorum co-signing & 5/5 tamper/fork quarantine
│   ├── compliance_engine.py    # 5 regulatory matrices + offline Auditor Dossier generator
│   ├── replay_simulator.py     # Non-mutating counterfactual policy replay sandbox
│   ├── delegation.py           # Monotone shrinking Ed25519 delegation tokens
│   ├── proof_exchange.py       # Zero-leakage B2B verifiable claims (OKF-Exchange v1)
│   ├── kms.py                  # Pluggable Ed25519 signing & zero-downtime JWKS key rotation
│   ├── tenancy.py              # Hard multi-tenant isolation & Row-Level Security context
│   ├── plugins.py              # Python entry_points plugin registry
│   └── runtime_ops.py          # /healthz, /readyz, /metrics, `trustplane doctor --mode=prod`
├── sdk/typescript/             # Typed TypeScript SDK (@trustplane/sdk)
├── web/                        # Vite + React SPA mounting @mehtama1234/signal-desk-ui/governance
├── deploy/                     # docker-compose.ha.yml & Kubernetes Helm Chart (HPA, PDB, NetworkPolicy)
├── examples/                   # 3 runnable 5-minute vertical starters (Finance, Clinical, Robotics)
├── docs/                       # Live GitHub Pages SPA + standalone HTML/PDF Whitepaper & 3 Slide Decks + openapi.json
└── tests/                      # 700+ automated unit, integration, concurrency, red-team & parity tests
```

---

## 2. Exact Verification Commands (Windows PowerShell & POSIX)

Always run the relevant check before committing:

```powershell
# 1. Verify zero drift across all OKF <-> Apache Ossie pairs
$env:PYTHONPATH = "src"; python -m semantic_trust_plane.cli verify

# 2. Run fast v8.0 ops, OpenAPI, SDK & SPA parity tests
$env:PYTHONPATH = "src"; python -m pytest tests/test_v8_ops_sdk_concurrency.py -q

# 3. Run full backend test suite
$env:PYTHONPATH = "src"; python -m pytest -q

# 4. Run production readiness doctor (9/9 checks)
$env:PYTHONPATH = "src"; python -m semantic_trust_plane.cli doctor --mode=prod

# 5. Rebuild web/ SPA and sync to GitHub Pages docs/
Set-Location web
$env:NODE_PATH = "..\signal-desk-ui\node_modules"
& "..\signal-desk-ui\node_modules\.bin\vite.cmd" build
Copy-Item -Force dist\index.html ..\docs\index.html
Copy-Item -Recurse -Force dist\assets ..\docs\assets
```

---

## 3. Non-Negotiable Architectural Invariants

1. **Zero Silent Drift (Fail Closed):** Never edit an `ossie/*.yaml` model without re-attesting its linked `okf/*.md` SHA-256 via `python -m semantic_trust_plane.cli attest --concept <id>`. Any mismatch MUST return HTTP `409`.
2. **Never Generate Raw LLM SQL:** Queries must always compile deterministically through `ossie_compiler.py`.
3. **Zero Raw PII / Raw Audio in Receipts:** `StreamingReceiptCheckpoint` and ledger entries must keep `zero_raw_pii=True` and `zero_raw_audio=True`.
4. **Monotone Delegation Only:** Sub-agent tokens in `delegation.py` may only narrow scope, boundary rank, call budget, or TTL — never widen.
5. **OpenAPI & Docs Parity:** `docs/openapi.json` is frozen and tested by `tests/test_v8_ops_sdk_concurrency.py`. `docs/index.html` must retain the `SEMANTIC TRUST PLANE` metadata string.
6. **Frontend Design System Rules (when editing `web/` or `signal-desk-ui`):** Warm archival paper (`#f3ede2` / `#fbf7f0`), deep ink (`#2b2622`), rust accent (`#9a4a22`), **zero green hex/rgb values**, **zero inline `style=` attributes**, `0 axe-core violations`.

---

## 4. Safe Extension Recipes for Agents

- **Add a new governed metric:** Create `ossie/<name>.yaml` + `okf/<name>.md` → run `cli attest` → add a deterministic golden case in `tests/`.
- **Add a new API route:** Add to the matching router under `src/semantic_trust_plane/routers/` → update `docs/openapi.json` → update `sdk/typescript/` if public → run `pytest tests/test_v8_ops_sdk_concurrency.py`.
- **Add a new storage or KMS plugin:** Register via Python `entry_points` in `pyproject.toml` (see `plugins.py` and `kms.py`).
