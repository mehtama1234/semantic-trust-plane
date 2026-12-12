---
id: concept.hr_people_ops_exceptions
title: Open HR Policy Exceptions
domain: hr
owner: vp-people@enterprise.local
ossie_model: ossie/hr_people_ops_exceptions.yaml
ossie_metric: open_hr_exception_count
attestation_sha256: 927e5732f55431d73e5b8bc7d258cf7066158d0d9d3d810fe8d51f0e4a298cfa
allowed_roles:
  - hr_partner
  - executive
forbidden_fields:
  - employee_ssn
  - base_salary_usd
  - home_address
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_only
action_boundary: read_only
---

# Open HR Policy Exceptions (OKF Institutional Policy)

## Business Meaning ("The Why")
Aggregate count of open People Ops policy exception cases; individual SSN and compensation fields are strictly forbidden.
