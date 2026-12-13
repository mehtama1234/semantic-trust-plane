"""Black-box acceptance tests for the 4 centralized OKF + Ossie + fixture packs (M2)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.nl_router import resolve_nl_question
from semantic_trust_plane.observatory import collect_workspace_observatory
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent

CENTRALIZED_PACKS = [
    {
        "source_repo": "knowledge-base",
        "concept_id": "concept.knowledge_base_unique_documents",
        "okf_path": "okf/knowledge/knowledge_base_fts5.md",
        "ossie_model": "ossie/knowledge_base_fts5.yaml",
        "fixture_index": "fixtures/knowledge_packs/knowledge_base_index.json",
        "epistemic_class": "measured",
        "pii_field": "raw_audio_transcript",
        "nl_question": "How many unique documents are in the knowledge-base by collection?",
        "blocked_filter": {"dedupe_status": "duplicate_content_hash"},
    },
    {
        "source_repo": "notebooklm-knowledge-hub",
        "concept_id": "concept.notebooklm_hub_synthesized_catalog",
        "okf_path": "okf/knowledge/notebooklm_knowledge_hub.md",
        "ossie_model": "ossie/notebooklm_knowledge_hub.yaml",
        "fixture_index": "fixtures/knowledge_packs/notebooklm_catalog_index.json",
        "epistemic_class": "policy_only",
        "pii_field": "session_token",
        "nl_question": "Show synthesized notebooks in notebooklm-knowledge-hub by repo.",
        "blocked_filter": {"status": "cleanup_candidate"},
    },
    {
        "source_repo": "nature-topics",
        "concept_id": "concept.nature_topics_reviewed_coverage",
        "okf_path": "okf/knowledge/nature_topics_ledger.md",
        "ossie_model": "ossie/nature_topics_ledger.yaml",
        "fixture_index": "fixtures/knowledge_packs/nature_topics_ledger_index.json",
        "epistemic_class": "policy_only",
        "pii_field": "reviewer_cookie",
        "nl_question": "What is the deep reviewed papers count in nature-topics by track?",
        "blocked_filter": {"inclusion_status": "excluded_sensitive"},
    },
    {
        "source_repo": "neuro-foundation-platform",
        "concept_id": "concept.neuroflow_fnirs_eeg_icc",
        "okf_path": "okf/knowledge/neuro_foundation_benchmarks.md",
        "ossie_model": "ossie/neuro_foundation_benchmarks.yaml",
        "fixture_index": "fixtures/knowledge_packs/neuroflow_benchmarks_index.json",
        "epistemic_class": "simulated",
        "pii_field": "clinical_mrn",
        "nl_question": "What is the NeuroFlow-FM trait subspace ICC(2,1) benchmark by split_policy?",
        "blocked_filter": {"split_policy": "subject_leaky_split"},
    },
]


def _canon_sha256(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def test_four_centralized_packs_attestation_and_fixture_schema() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    catalog = engine.load_catalog()
    checks = {c.concept_id: c for c in engine.verify_all_attestations()}
    assert len(checks) >= 14

    for pack in CENTRALIZED_PACKS:
        cid = pack["concept_id"]
        assert cid in catalog
        concept = catalog[cid]
        assert concept.source_repo == pack["source_repo"]
        assert concept.epistemic_class == pack["epistemic_class"]
        assert concept.execution_boundary == "read_only"
        assert (REPO_ROOT / pack["okf_path"]).exists()
        assert (REPO_ROOT / pack["ossie_model"]).exists()
        assert checks[cid].verified is True

        fixture_file = REPO_ROOT / pack["fixture_index"]
        assert fixture_file.exists()
        fixture = json.loads(fixture_file.read_text(encoding="utf-8"))
        assert fixture["schema"] == "semantic-trust-plane.knowledge-fixture.v1"
        assert fixture["source_repo"] == pack["source_repo"]
        assert fixture["concept_id"] == cid
        assert fixture["epistemic_class"] == pack["epistemic_class"]
        assert len(fixture["documents"]) >= 1
        assert len(fixture["rows"]) >= 1
        for doc in fixture["documents"]:
            assert doc["doc_sha256"] == _canon_sha256(doc["content"])


def test_neuro_foundation_simulated_boundary_blocks_measured_claim() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    principal = Principal(user_id="alice", role="neuro_researcher", org_id="org-us")

    ok = engine.execute(
        QueryRequest(
            principal=principal,
            concept_id="concept.neuroflow_fnirs_eeg_icc",
            requested_epistemic_label="simulated",
        )
    )
    assert ok.status == "VERIFIED"
    assert len(ok.rows) >= 1

    blocked = engine.execute(
        QueryRequest(
            principal=principal,
            concept_id="concept.neuroflow_fnirs_eeg_icc",
            requested_epistemic_label="measured",
        )
    )
    assert blocked.status == "DENIED"
    assert blocked.rows == []


def test_incompatible_comparisons_allowed_values_and_pii_blocks() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    principal = Principal(user_id="carol", role="executive", org_id="org-us", allow_cross_org=True)

    for pack in CENTRALIZED_PACKS:
        cid = pack["concept_id"]
        valid = engine.execute(QueryRequest(principal=principal, concept_id=cid))
        assert valid.status == "VERIFIED", (
            f"{cid} expected VERIFIED, got {valid.status}: {valid.abstention_or_denial_reason}"
        )
        assert len(valid.rows) >= 1

        # Incompatible / disallowed filter value must ABSTAIN at query time
        abstained = engine.execute(
            QueryRequest(
                principal=principal,
                concept_id=cid,
                filters=pack["blocked_filter"],
            )
        )
        assert abstained.status == "ABSTAINED", f"{cid} should ABSTAIN on {pack['blocked_filter']}"
        assert abstained.rows == []

        # Forbidden PII field must be DENIED
        denied = engine.execute(
            QueryRequest(
                principal=principal,
                concept_id=cid,
                requested_fields=(pack["pii_field"],),
            )
        )
        assert denied.status == "DENIED"
        assert denied.rows == []


def test_nl_router_resolves_all_four_centralized_packs() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    catalog = engine.load_catalog()
    principal = Principal(user_id="alice", role="executive", org_id="org-us", allow_cross_org=True)

    for pack in CENTRALIZED_PACKS:
        resolved = resolve_nl_question(pack["nl_question"], principal, catalog)
        assert resolved.confidence > 0.0
        assert resolved.matched_concept_id == pack["concept_id"]


def test_observatory_reports_21_repos_and_30_concepts_zero_drift() -> None:
    report = collect_workspace_observatory(WORKSPACE_ROOT, include_provenance=False)
    summary = report["summary"]
    assert summary["repos_audited"] >= 21
    assert summary["total_concepts"] >= 30
    assert summary["total_verified"] == summary["total_concepts"]
    assert summary["all_verified"] is True

    by_repo = {r["repo"]: r for r in report["repos"]}
    for pack in CENTRALIZED_PACKS:
        repo_name = pack["source_repo"]
        assert repo_name in by_repo
        entry = by_repo[repo_name]
        assert entry["pack_mode"] == "centralized_fixture"
        assert entry["host_repo"] == "semantic-trust-plane"
        assert entry["all_verified"] is True
        assert pack["epistemic_class"] in entry["epistemic_classes"]
