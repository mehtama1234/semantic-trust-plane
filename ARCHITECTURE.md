# Semantic Trust Plane — End-to-End Architecture & System Design Guide

**Written in plain, everyday English — zero clichés, zero unexplained jargon.**  
*For the visual version with 14 custom handcrafted diagrams and charts, open [docs/architecture-deck.html](./docs/architecture-deck.html) (live at https://mehtama1234.github.io/semantic-trust-plane/architecture-deck.html).*

---

## 1. The Big Picture: Five Simple Layers

Every question, phone turn, tool call, or robot command passes through five clean layers from top to bottom. Each layer has **one clear job** and refuses to guess if something looks wrong:

```text
Layer 1 · Front Door & ID Check       (FastAPI Gateway, Tenant Wall, Role Check, Rate Limit)
   │
Layer 2 · Sealed Rulebook & Compiler  (Written Rule File + Exact Seal Check -> Tested SQL)
   │
Layer 3 · Live Safety Valve           (Watches every word, phone turn, or robot move in flight)
   │
Layer 4 · Human Sign-Off & Isolation  (4-Wall Memory Vault + Shrinking Agent Passes + Human Quorum)
   │
Layer 5 · Permanent Receipt Book      (Append-Only Chain + 3 Independent Checkers + Offline Proofs)
```

---

## 2. Six Core System Design Decisions (And Why We Made Them)

### Decision 1: Separate "Why" (Written Rule) from "How" (Executable Math)
- **What most systems do:** Stuff business definitions and database schemas into one giant AI prompt and hope the AI writes the right query.
- **What we do:** Keep the human-approved business rule in a readable Markdown file (`okf/`) and keep the tested calculation blueprint in a structured YAML file (`ossie/`). Lock them together with a digital fingerprint (SHA-256).
- **Trade-off:** Updating a metric requires a deliberate two-step approval (`cli attest`). In exchange, silent formula drift drops to **zero**.

### Decision 2: Always Fail Closed (Stop Instead of Guessing)
- **What happens on trouble:** If a rule file and its calculation disagree by even 1 character, the server stops immediately with HTTP `409`. If an assistant tries to use a revoked pass, it stops with HTTP `403`. If a robot planner asks for 84 Nm of force when the limit is 50 Nm, the valve clamps to `0 Nm SAFE_STOP`.
- **Why:** In accounting, medicine, and robotics, a clean refusal is always safer than a confident wrong answer.

### Decision 3: One Codebase for Both Laptop Edge (SQLite) and Cloud HA (Postgres + Redis)
- **Why:** Developers need a 60-second install with zero external servers, while regulated enterprises need multi-server high availability with zero single points of failure.
- **How:** A clean storage adapter swaps between SQLite WAL (single node) and PostgreSQL with advisory locks + Row-Level Security + Redis distributed rate limits and revocation gossip — with zero changes to business rules or APIs.

### Decision 4: Catch Split-Packet Privacy Leaks Without Slowing Down Streams
- **The tricky edge case:** In live text or phone streams, a Social Security number or email can arrive split across two packets (`"jane.doe@"` then `"hospital.org"`).
- **Our design:** A tiny sliding **tail-holdback window** keeps only the last few characters of each chunk until the next chunk arrives, catching split patterns in milliseconds while streaming smoothly and keeping **zero raw audio** on disk.

### Decision 5: Four-Wall Memory Isolation & Shrinking Permission Passes
- **Why:** If an untrusted customer chat message lives in the same memory bucket as locked company facts, prompt injection can corrupt answers. And if Agent A delegates to Agent B using a shared admin key, Agent B can run actions the original user was never allowed to run.
- **Our design:** Four strictly separate memory chambers (`personal_preferences`, `team_work_state`, `authoritative_business_records`, `tamper_evident_receipts`) plus signed delegation tokens whose permissions can **only shrink** across every handoff.

### Decision 6: Three Independent Checkers Instead of One Self-Grading Log
- **Why:** If one company writes its own log on its own server, an outside auditor cannot tell whether it was edited later.
- **Our design:** Every receipt links cryptographically to the previous receipt (append-only Merkle chain), and three independent witness nodes co-sign checkpoints. Any attempt to fork, roll back, rewrite, or tamper with the database is detected deterministically (`5/5` attack classes caught) and quarantined.

---

## 3. Core Data Structures Under the Hood

| Structure | Everyday Analogy | Where It Lives |
| :--- | :--- | :--- |
| **OKF Concept Spec** | A signed page in a company policy binder | `src/semantic_trust_plane/okf_loader.py` |
| **Apache Ossie Plan** | A tested calculator blueprint compiled to 5 databases | `src/semantic_trust_plane/ossie_compiler.py` |
| **Append-Only Receipt Chain** | A numbered ledger where every page includes the fingerprint of the page before it | `src/semantic_trust_plane/ledger.py` |
| **Streaming Tail-Holdback Buffer** | A short inspection window on a conveyor belt | `src/semantic_trust_plane/streaming_guard.py` |
| **Shrinking Delegation Chain** | A visitor badge that can only grant equal or fewer rooms when passed along | `src/semantic_trust_plane/delegation.py` |
| **Non-Mutating Replay Sandbox** | A flight simulator running last month's flights against tomorrow's rules | `src/semantic_trust_plane/replay_simulator.py` |

---

## 4. Six Software Design Patterns Used Across the Codebase

1. **Strategy Pattern (5-Dialect SQL Compiler):** One Ossie metric definition compiles identically to Postgres 17 RLS, Snowflake, BigQuery, DuckDB Parquet, and SQLite Edge.
2. **Repository / Adapter Pattern (Storage & Cache):** Swaps SQLite ↔ Postgres and in-memory ↔ Redis cleanly behind stable interfaces (`backends.py`, `ledger.py`).
3. **Chain of Responsibility (Live Stream Valve):** Every chunk passes sequentially through revocation check → budget check → boundary check → PII tail-holdback mask → receipt hash update.
4. **Plugin Registry (`entry_points`):** External teams register custom KMS providers, storage engines, or compliance packs via standard Python `entry_points` (`plugins.py`).
5. **Graceful Drain / Circuit Breaker (`SIGTERM`):** On container shutdown, active streams flush partial signed receipts cleanly before the process exits (`server.py`, `runtime_ops.py`).
6. **Zero-Downtime Dual-Key Rollover (JWKS):** During key rotation, `/.well-known/trustplane-keys.json` publishes both the retiring key (`v1`) and the active key (`v2`) so in-flight proofs verify without interruption (`kms.py`).

---

## 5. Modular Router Decomposition (8 Routers, 75 OpenAPI 3.1 Paths)

All HTTP endpoints live cleanly under `src/semantic_trust_plane/routers/`:
- `core.py` — Governed `/v1/ask`, OKF verification, lineage graph, semantic diff
- `sessions.py` — Multi-turn governed agent sessions & 4-plane memory isolation
- `stream.py` — Live SSE streaming guard (`/v1/stream/open|chunk|finalize|govern`)
- `delegation.py` — Shrinking Ed25519 delegation token minting, verification & revocation
- `compliance.py` — 5 regulatory matrices, offline Auditor Dossiers & counterfactual replay
- `federation.py` — Witness peer enrollment, checkpoint co-signing, CRL gossip & JWKS
- `exchange.py` — Cross-company zero-leakage verifiable claim exchange (`OKF-Exchange v1`)
- `ops.py` — `/healthz`, `/readyz`, `/metrics`, `/v1/workspace/observatory`, KMS status
