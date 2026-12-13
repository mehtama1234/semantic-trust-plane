---
id: concept.knowledge_base_unique_documents
title: Knowledge Base Deduplicated FTS5 Corpus
domain: knowledge_base
owner: knowledge-platform@enterprise.local
source_repo: knowledge-base
fixture_index: fixtures/knowledge_packs/knowledge_base_index.json
ossie_model: ossie/knowledge_base_fts5.yaml
ossie_metric: unique_documents_count
attestation_sha256: 649ad3f42496b005d4edc5a94e2329aaa3046c4d8373bca351f63aeaae1ff1dc
allowed_roles:
  - knowledge_analyst
  - research_analyst
  - executive
forbidden_fields:
  - raw_audio_transcript
  - unredacted_drive_token
max_staleness_hours: 168
epistemic_class: measured
execution_boundary: read_only
action_boundary: read_only
---

# Knowledge Base Deduplicated FTS5 Corpus (OKF Institutional Policy)

## Business Meaning ("The Why")
Governs the centralized fixture index and SQLite FTS5 Markdown corpus extracted from `knowledge-base` (`books`, `fireflies-transcripts`, `notes`, `onedrive-381`, `trint-courses`, and companion collections), reporting content-hash deduplicated unique documents (`46,706` unique across `49,899` total indexed, excluding `3,193` duplicates).

## Mandatory Governance Rules
1. **Deduplication Boundary (`is_duplicate = 0`)**: Metrics count only `dedupe_status = 'deduplicated_unique'` records; duplicate SHA-256 content hashes (`duplicate_content_hash`) must never be double-counted alongside unique documents.
2. **PII & Credential Isolation**: Never expose `raw_audio_transcript` or `unredacted_drive_token` in query responses, FTS5 snippets, or session receipts.
3. **Provenance Parity**: Every document span in `fixtures/knowledge_packs/knowledge_base_index.json` is pinned by LF-normalized `doc_sha256` with zero split-brain drift.
