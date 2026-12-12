---
id: concept.silicon_simulated_efficiency
title: Pre-Silicon Simulated TOPS/W
domain: deep_tech
owner: silicon-architect@enterprise.local
ossie_model: ossie/silicon_benchmarks.yaml
ossie_metric: simulated_tops_per_watt
attestation_sha256: 5486309d51f5e28f0994fa7529f9924371f6e3fb9cd122b350f5d9a9fc7ab631
allowed_roles:
  - hardware_engineer
  - executive
forbidden_fields:
  - foundry_pdk_secret
max_staleness_hours: 24
epistemic_class: simulated
execution_boundary: read_only
action_boundary: read_only
---

# Pre-Silicon Simulated TOPS/W (OKF Institutional Policy)

## Business Meaning ("The Why")
Pre-silicon simulated TOPS/W from Sense-to-Silicon and EdgeForge-MAX. Strictly simulated: never eligible_for_measured until P05 board bring-up.
