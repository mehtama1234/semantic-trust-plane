---
id: concept.nature_topics_reviewed_coverage
title: Nature Topics Deep-Review Coverage Ledger
domain: nature_topics
owner: nature-curation-lead@research.local
source_repo: nature-topics
fixture_index: fixtures/knowledge_packs/nature_topics_ledger_index.json
ossie_model: ossie/nature_topics_ledger.yaml
ossie_metric: deep_reviewed_papers_count
attestation_sha256: 7a554cff20de6a5f69b250c4f13b13b0ffcac109f527635fe76232565af64f8a
allowed_roles:
  - research_analyst
  - knowledge_analyst
  - science_curator
  - executive
forbidden_fields:
  - reviewer_cookie
  - raw_pdf_license_key
max_staleness_hours: 168
epistemic_class: policy_only
execution_boundary: read_only
action_boundary: read_only
---

# Nature Topics Deep-Review Coverage Ledger (OKF Institutional Policy)

## Business Meaning ("The Why")
Governs the `nature-topics` `COVERAGE-LEDGER.csv` deep-review inclusion and exclusion boundary across the five active tracks (`01-ai-for-science`, `02-analog-mixed-signal-hardware`, `03-ai-systems`, `04-robotics-physical-ai`, `05-energy-compute-sensing`), tracking `journal`, `date_window_start`, `date_window_end`, `results_seen`, `eligible_primary`, `reviewed`, `excluded`, `cursor`, and `status`.

## Mandatory Governance Rules
1. **Deep-Review Inclusion Boundary**: Default filters enforce `inclusion_status = 'deep_reviewed'` and `sensitive_excluded = 0`.
2. **Incompatible Comparison Isolation**: Blocks comparing or mixing `excluded_sensitive` (human/clinical/pathogen exclusions) or `non_research_erratum` (correction/erratum records) against `deep_reviewed` coverage.
3. **Credential & License Protection**: Strictly forbids exposing `reviewer_cookie` or `raw_pdf_license_key`.
