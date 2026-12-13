---
id: concept.notebooklm_hub_synthesized_catalog
title: NotebookLM Knowledge Hub Synthesized Catalog
domain: notebooklm_knowledge_hub
owner: knowledge-hub-curator@enterprise.local
source_repo: notebooklm-knowledge-hub
fixture_index: fixtures/knowledge_packs/notebooklm_catalog_index.json
ossie_model: ossie/notebooklm_knowledge_hub.yaml
ossie_metric: synthesized_notebooks_count
attestation_sha256: cf9f44cf8e43c7f9db482c7c582f2e28b213cd2ca1caf4d537d5c3cb6fd6e2f2
allowed_roles:
  - knowledge_analyst
  - research_analyst
  - executive
forbidden_fields:
  - account_cookie
  - session_token
max_staleness_hours: 168
epistemic_class: policy_only
execution_boundary: read_only
action_boundary: read_only
---

# NotebookLM Knowledge Hub Synthesized Catalog (OKF Institutional Policy)

## Business Meaning ("The Why")
Governs the `notebooklm-knowledge-hub` master synthesis taxonomy (`notebooks_master.yaml`, `810` notebooks, `13,044` sources across `6` domains, `22` themes, and `58` subthemes, organized by `repo -> subfolder -> subtheme` and `tier`).

## Mandatory Governance Rules
1. **Active & Synthesized Status Boundary**: Queries enforce `status IN ('active-workstream', 'synthesized')` and block incompatible comparisons mixing `cleanup_candidate` empty notebooks with `active-workstream` entries.
2. **Zero Credential Exposure**: Strictly forbids exposing `account_cookie` or `session_token` from NotebookLM account metadata.
3. **Epistemic Boundary (`epistemic_class: policy_only`)**: Catalog counts reflect taxonomy curation metadata, never empirical experimental measurements.
