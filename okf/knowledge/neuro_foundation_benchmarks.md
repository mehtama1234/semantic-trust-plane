---
id: concept.neuroflow_fnirs_eeg_icc
title: NeuroFlow-FM TD-fNIRS + EEG Benchmark ICC(2,1)
domain: neuro_foundation_benchmarks
owner: neuroflow-principal-scientist@research.local
source_repo: neuro-foundation-platform
fixture_index: fixtures/knowledge_packs/neuroflow_benchmarks_index.json
ossie_model: ossie/neuro_foundation_benchmarks.yaml
ossie_metric: trait_subspace_icc_2_1
attestation_sha256: f0eebab2117c581f4b24e94feb822e5c52818c99dea8d4490e10dcf60143e03f
allowed_roles:
  - neuro_researcher
  - ml_engineer
  - research_analyst
  - executive
forbidden_fields:
  - subject_raw_name
  - clinical_mrn
max_staleness_hours: 168
epistemic_class: simulated
execution_boundary: read_only
action_boundary: read_only
---

# NeuroFlow-FM TD-fNIRS + EEG Benchmark Boundary (OKF Institutional Policy)

## Business Meaning ("The Why")
Governs the `neuro-foundation-platform` `NeuroFlow-FM` multimodal TD-fNIRS + EEG benchmark ledger (`ICC(2,1)` = `0.997` trait vs `0.036` state, `ds006545` zero-shot cross-visit `0.656`, `mci_roc_auc = 1.000`, `brain_age_mae_years = 11.05`).

## Mandatory Governance Rules
1. **Strict Epistemic Simulation Boundary (`epistemic_class: simulated`)**: All benchmark scores are research simulation/validation artifacts and MUST NEVER be promoted or labeled as `measured` clinical evidence (`requested_epistemic_label="measured"` fails closed with `DENIED`).
2. **Subject-Disjoint Split Boundary**: Default filters enforce `subject_disjoint = 1` and isolate `subject_leaky_split` from `subject_disjoint_split`.
3. **Clinical Privacy Boundary**: Strictly forbids exposing `subject_raw_name` or `clinical_mrn`.
