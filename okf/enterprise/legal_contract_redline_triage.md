---
id: concept.legal_contract_redline_triage
title: High-Risk Redline Triage Count
domain: legal
owner: general-counsel@enterprise.local
ossie_model: ossie/legal_contracts.yaml
ossie_metric: high_risk_redline_count
attestation_sha256: db71744b7889ff550d9e373c970d0cc5bebb714398c8d67a0ed13af07d2217a0
allowed_roles:
  - legal_counsel
  - executive
forbidden_fields:
  - signer_ssn
  - privileged_memo
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_and_propose_escalation
action_boundary: read_and_propose_escalation
---

# High-Risk Redline Triage Count (OKF Institutional Policy)

## Business Meaning ("The Why")
Counts in-review contracts with high-risk redline clauses requiring counsel escalation.
