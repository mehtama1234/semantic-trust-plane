# Semantic Trust Plane v8.0 — Enterprise Buyer & Community Launch Guide

## 1. Edition Comparison (Community Open Core vs. Enterprise vs. Witness Network)

| Capability | Community Open Core (Free · Apache-2.0) | Enterprise HA Platform (Annual VPC / Cloud) | Federated Witness & B2B Network |
| :--- | :--- | :--- | :--- |
| **OKF + Apache Ossie 5-Dialect Compiler** | Included | Included | Included |
| **Streaming Guard (Text, Tool, Voice, Robotics)** | Included | Included | Included |
| **Local SQLite WAL Merkle Receipt Ledger** | Included | Included | Included |
| **Python & TypeScript SDKs, CLI, MCP Server** | Included | Included | Included |
| **Signal-Desk Visual Studio (`/app`)** | Included | Included + Custom Branding | Included |
| **Multi-Tenant Postgres HA + Redis CRL Gossip** | Self-hosted | Managed / Supported HA Helm Chart | Multi-region HA |
| **AWS KMS / GCP KMS / HashiCorp Vault Rotation** | Plug-in interface | Supported Enterprise KMS & HSM | Managed Witness HSM |
| **5 Live Regulatory Packs (EU AI Act, SOC 2, HIPAA, FDA 21 CFR 11, ISO 42001)** | Core verifier | Full Live Matrix + Offline Auditor Dossiers | Cross-Org Attestation |
| **Independent 3-Node Witness Quorum & B2B Proof Exchange** | Local test peers | Private Enterprise Mesh | Hosted Independent Witnesses |
| **Support & SLA** | GitHub Community | 24/7 SLA + Dedicated Architect | Custom Regulated SLA |

---

## 2. One-Week Enterprise Pilot Checklist

1. **Day 1 — Install & Health Gate:** Deploy via Docker Compose (`docker-compose.ha.yml`) or Helm (`deploy/helm/semantic-trust-plane`), run `trustplane doctor --mode=prod` (9/9 gates pass).
2. **Day 2 — Lock First 3 High-Risk Rules:** Author 3 OKF Markdown policies (e.g., Net Revenue, Patient Discharge Summary, Support Refund Limit) and pin their Apache Ossie YAML SHA-256 digests.
3. **Day 3 — Connect Streaming Guard:** Route one live LLM, voice, or tool stream through `StreamingSemanticGuard` and verify 0 unmasked PII leaks and 0 raw audio retention.
4. **Day 4 — Counterfactual Replay:** Test a candidate policy tightening against 100+ recorded historical traces in the non-mutating replay sandbox.
5. **Day 5 — Export Offline Auditor Dossier:** Generate a zero-CDN signed compliance bundle and hand it to Security, Legal, or Finance to verify offline in seconds.

---

## 3. Security & Procurement FAQ

- **Does Semantic Trust Plane send our raw customer data to an external cloud?** No. It runs 100% inside your VPC, on-premise cluster, or air-gapped enclave. B2B proof exchange shares only cryptographic digests and verified compliance claims — zero raw rows.
- **What happens if a rule file and a SQL model disagree by even 1 character?** Execution fails closed with HTTP `409 Conflict` before any database query runs.
- **How do external auditors verify records without creating an account?** Every compliance export is a self-contained, zero-CDN bundle verifiable offline via `verify_compliance_bundle()` or the built-in Offline Auditor Verifier.
- **How do we connect the frontend to our own server?** Launch `uvicorn semantic_trust_plane.server:app --port 8000` and open `/app`, or click **Live / Sandbox → Connect Server** in the hosted Signal-Desk UI.
