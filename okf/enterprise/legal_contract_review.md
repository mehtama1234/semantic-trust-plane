---
id: concept.legal_contract_review
title: In-Review Contract Liability Cap
domain: legal
owner: general-counsel@enterprise.local
ossie_model: ossie/legal_contracts.yaml
ossie_metric: in_review_liability_cap_usd
attestation_sha256: db71744b7889ff550d9e373c970d0cc5bebb714398c8d67a0ed13af07d2217a0
allowed_roles:
  - legal_counsel
  - executive
forbidden_fields:
  - signer_ssn
  - privileged_memo
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_only
action_boundary: read_only
---

# In-Review Contract Liability Cap (OKF Institutional Policy)

## Business Meaning ("The Why")
Summarizes total liability cap exposure for commercial contracts currently in legal review.
