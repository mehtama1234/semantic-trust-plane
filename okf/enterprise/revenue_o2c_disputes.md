---
id: concept.revenue_o2c_disputes
title: Open O2C Dispute Exposure
domain: finance
owner: o2c-controller@enterprise.local
ossie_model: ossie/revenue_o2c_disputes.yaml
ossie_metric: open_dispute_exposure_usd
attestation_sha256: 676618a02f3b75a3330c8ca18d932a31aa6be88e895407eca5e877e40eae7929
allowed_roles:
  - finance_analyst
  - finance_controller
  - executive
forbidden_fields:
  - customer_email
  - bank_account
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_and_propose_escalation
action_boundary: read_and_propose_escalation
---

# Open O2C Dispute Exposure (OKF Institutional Policy)

## Business Meaning ("The Why")
Tracks open non-test order-to-cash billing disputes requiring credit memo or collection resolution.
