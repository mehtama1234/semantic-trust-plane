---
id: concept.net_revenue
title: Net Revenue
domain: finance
owner: finance-controller@enterprise.local
ossie_model: ossie/finance_revenue.yaml
ossie_metric: net_revenue
attestation_sha256: 1f83a4963528721e813cbae0eaf8f968229f8f9343b67f77a1147c14cce5b2ef
allowed_roles:
  - finance_analyst
  - finance_controller
  - executive
forbidden_fields:
  - customer_email
  - tax_id
  - bank_account
max_staleness_hours: 24
action_boundary: read_only
---

# Net Revenue (OKF Institutional Policy)

## Business Meaning ("The Why")
Net Revenue represents recognized top-line revenue after subtracting customer refunds and credit memos. It is the authoritative metric for executive reporting and quarterly segment performance.

## Mandatory Governance Rules
1. **Exclude internal test accounts**: Sandbox, QA, and internal employee test accounts (`dim_accounts.is_internal_test = 1`) must never be counted in Net Revenue.
2. **Posted ledger entries only**: Draft or pending accrual entries (`status != 'POSTED'`) are excluded until controller sign-off.
3. **Subtract refunds**: Always compute `gross_amount - refund_amount`; never report raw gross billings as Net Revenue.
4. **Compliance & PII boundary**: Never expose `customer_email`, `tax_id`, or `bank_account` in query outputs or agent explanations.

## Timing & Edge-Case Caveats
- Quarter-end revenue closes 48 hours after fiscal period end; queries on data older than `max_staleness_hours` (24h) must trigger calibrated abstention.
- Cross-org comparisons require an `executive` grant; analysts are strictly scoped to their `org_id` via Row-Level Security (RLS).
