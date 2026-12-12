---
id: concept.procurement_duplicate_review
title: Duplicate AP Invoice Exposure
domain: procurement
owner: ap-director@enterprise.local
ossie_model: ossie/procurement_duplicate_review.yaml
ossie_metric: duplicate_invoice_exposure_usd
attestation_sha256: f4d4fccfc82437b8fcb87b40c17ae06c2aa039b3225f0b7618942fdaeadfe9e6
allowed_roles:
  - procurement_ops
  - finance_controller
  - executive
forbidden_fields:
  - vendor_bank_routing
  - tax_id
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_and_propose_escalation
action_boundary: read_and_propose_escalation
---

# Duplicate AP Invoice Exposure (OKF Institutional Policy)

## Business Meaning ("The Why")
Quantifies pending AP invoices flagged as suspected duplicates before payment release.
