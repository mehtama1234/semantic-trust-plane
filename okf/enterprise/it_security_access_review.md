---
id: concept.it_security_access_review
title: Overprivileged IT Access Reviews
domain: it_security
owner: ciso@enterprise.local
ossie_model: ossie/it_security_access_review.yaml
ossie_metric: overprivileged_access_count
attestation_sha256: db3904149501aacb1b08a7dd0b54cbd4c613410498ac1ea89ea1436fc9213d30
allowed_roles:
  - security_reviewer
  - it_admin
  - executive
forbidden_fields:
  - session_token
  - password_hash
max_staleness_hours: 24
epistemic_class: measured
execution_boundary: read_and_propose_escalation
action_boundary: read_and_propose_escalation
---

# Overprivileged IT Access Reviews (OKF Institutional Policy)

## Business Meaning ("The Why")
Counts open overprivileged admin grants pending revocation sign-off; agents may propose revocation but never mutate IAM autonomously.
