---
id: concept.inventory_at_risk
title: Inventory at Risk (USD)
domain: supply_chain
owner: supply-chain-director@enterprise.local
ossie_model: ossie/supply_chain_inventory.yaml
ossie_metric: inventory_at_risk_usd
attestation_sha256: b4be0b4d5fb9a6ce0699d385a6dfebad52471828fc29fd1f4921b76d7d098606
allowed_roles:
  - supply_chain_ops
  - executive
forbidden_fields:
  - supplier_bank_account
  - personal_phone
max_staleness_hours: 12
action_boundary: read_and_propose_escalation
---

# Inventory at Risk (OKF Institutional Policy)

## Business Meaning ("The Why")
Inventory at Risk quantifies the dollar exposure of active warehouse stock whose `days_of_supply` has fallen below `safety_threshold_days`. It drives expedited replenishment proposals.

## Mandatory Governance Rules
1. **Active warehouses only**: Decommissioned or maintenance warehouses (`is_active = 0`) are excluded.
2. **Exclude test SKUs**: Quarantine/test SKUs (`is_test_sku = 1`) must be excluded from risk exposure.
3. **Action boundary**: Agents may *read* risk exposure and *propose* a replenishment escalation, but may **never** autonomously issue a purchase order without human approval.
4. **Tighter freshness SLA**: Supply chain inventory snapshots older than 12 hours must trigger calibrated abstention.
