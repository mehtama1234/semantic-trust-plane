---
id: concept.gross_margin
title: Gross Margin Percentage
domain: finance
owner: finance-controller@enterprise.local
ossie_model: ossie/finance_revenue.yaml
ossie_metric: gross_margin_pct
attestation_sha256: 1f83a4963528721e813cbae0eaf8f968229f8f9343b67f77a1147c14cce5b2ef
allowed_roles:
  - finance_controller
  - executive
forbidden_fields:
  - customer_email
  - supplier_unit_cost_raw
  - bank_account
max_staleness_hours: 24
action_boundary: read_only
---

# Gross Margin Percentage (OKF Institutional Policy)

## Business Meaning ("The Why")
Gross Margin Percentage measures unit-economic profitability after deducting Cost of Goods Sold (COGS) from Net Revenue. Because COGS reveals vendor pricing sensitivity, access is restricted to `finance_controller` and `executive` roles.

## Mandatory Governance Rules
1. **Strict role boundary**: General `finance_analyst` and `supply_chain_ops` principals are not permitted to query Gross Margin Percentage.
2. **Consistent denominator**: Denominator must be Net Revenue (gross minus refunds, excluding internal test accounts), never Gross Billings.
3. **Zero-division safety**: Segments with zero net revenue must return `NULL` rather than raising a division-by-zero error.
