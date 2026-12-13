"""Black-box acceptance tests for Phase 4 M2 (`semantic_trust_plane.federated_knowledge`)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.federated_knowledge import (
    FederatedKnowledgeEngine,
    FederatedKnowledgeRequest,
)
from semantic_trust_plane.models import Principal
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _clone_full_repo(tmp_path: Path, name: str = "fed_repo") -> Path:
    dest = tmp_path / name
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    if (REPO_ROOT / "fixtures").exists():
        shutil.copytree(REPO_ROOT / "fixtures", dest / "fixtures")
    return dest


def test_federated_knowledge_unifies_fts5_ossie_observatory_and_provenance_graph() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    fed = FederatedKnowledgeEngine(
        REPO_ROOT,
        engine=engine,
        ledger=engine.ledger,
        workspace_root=WORKSPACE_ROOT,
    )

    resp = fed.query(
        FederatedKnowledgeRequest(
            query="unique documents deduplication knowledge-base",
            concept_id="concept.knowledge_base_unique_documents",
            principal=Principal(user_id="alice", role="knowledge_analyst", org_id="org-us"),
            top_k=5,
            include_observatory=True,
        )
    )
    assert _field(resp, "status") == "VERIFIED"
    assert _field(resp, "zero_split_brain") is True

    hits = _field(resp, "unstructured_hits") or []
    assert len(hits) >= 1
    assert any(_field(h, "doc_sha256") for h in hits)

    sr = _field(resp, "structured_result")
    assert sr is not None
    assert _field(sr, "concept_id") == "concept.knowledge_base_unique_documents"
    assert _field(sr, "status") == "VERIFIED"
    assert len(_field(sr, "rows") or []) >= 1

    obs = _field(resp, "observatory")
    assert obs is not None
    obs_summary = _field(obs, "summary", obs)
    assert _field(obs_summary, "repos_audited", 0) >= 21
    assert _field(obs_summary, "total_concepts", 0) >= 30

    pg = _field(resp, "provenance_graph")
    assert pg is not None
    assert len(_field(pg, "nodes") or []) >= 1
    assert len(_field(pg, "edges") or []) >= 1
    assert _field(pg, "graph_sha256")
    assert _field(pg, "zero_split_brain") is True
    assert _field(resp, "merkle_root")

    ok_chain, msg = engine.ledger.verify_chain()
    assert ok_chain is True, msg


def test_federated_knowledge_blocks_split_brain_drift_on_tampered_okf_or_fixture(tmp_path: Path) -> None:
    # 1. Tamper an OKF file after index build -> DRIFT_BLOCKED
    repo_okf = _clone_full_repo(tmp_path, "tampered_okf")
    conn1 = init_warehouse(":memory:", fixtures_dir=repo_okf / "fixtures" / "knowledge_packs")
    eng1 = SemanticTrustEngine(repo_okf, conn1)
    fed1 = FederatedKnowledgeEngine(repo_okf, engine=eng1, ledger=eng1.ledger)

    okf_file = repo_okf / "okf" / "knowledge" / "knowledge_base_fts5.md"
    okf_file.write_text(okf_file.read_text(encoding="utf-8") + "\n# Tampered line\n", encoding="utf-8")

    drift_resp = fed1.query(
        FederatedKnowledgeRequest(
            query="unique documents knowledge-base",
            concept_id="concept.knowledge_base_unique_documents",
            principal=Principal(user_id="alice", role="knowledge_analyst", org_id="org-us"),
        )
    )
    assert _field(drift_resp, "status") == "DRIFT_BLOCKED"
    assert _field(drift_resp, "zero_split_brain") is False

    # 2. Tamper a fixture document doc_sha256 -> DRIFT_BLOCKED
    repo_fix = _clone_full_repo(tmp_path, "tampered_fixture")
    fix_file = repo_fix / "fixtures" / "knowledge_packs" / "knowledge_base_index.json"
    fix_data = json.loads(fix_file.read_text(encoding="utf-8"))
    fix_data["documents"][0]["content"] += "\nTAMPERED_FIXTURE_BODY\n"
    fix_file.write_text(json.dumps(fix_data), encoding="utf-8")

    conn2 = init_warehouse(":memory:", fixtures_dir=repo_fix / "fixtures" / "knowledge_packs")
    eng2 = SemanticTrustEngine(repo_fix, conn2)
    fed2 = FederatedKnowledgeEngine(repo_fix, engine=eng2, ledger=eng2.ledger)
    fix_resp = fed2.query(
        FederatedKnowledgeRequest(
            query="unique documents knowledge-base",
            concept_id="concept.knowledge_base_unique_documents",
            principal=Principal(user_id="alice", role="knowledge_analyst", org_id="org-us"),
        )
    )
    assert _field(fix_resp, "status") == "DRIFT_BLOCKED"
    assert _field(fix_resp, "zero_split_brain") is False


def test_federated_knowledge_filters_unauthorized_and_epistemic_hits_even_without_concept_id() -> None:
    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(REPO_ROOT, conn)
    fed = FederatedKnowledgeEngine(
        REPO_ROOT,
        engine=engine,
        ledger=engine.ledger,
        workspace_root=WORKSPACE_ROOT,
    )

    # 1. Explicit concept_id with disallowed role -> DENIED before retrieval
    denied_explicit = fed.query(
        FederatedKnowledgeRequest(
            query="net revenue enterprise",
            concept_id="concept.net_revenue",
            principal=Principal(user_id="eve", role="support_agent", org_id="org-us"),
        )
    )
    assert _field(denied_explicit, "status") == "DENIED"
    assert (_field(denied_explicit, "unstructured_hits") or []) == []
    assert _field(denied_explicit, "structured_result") is None

    # 2. Omitted concept_id querying NeuroFlow-FM while asserting requested_epistemic_label="measured"
    # Using an authorized role so epistemic_guard (not RBAC) enforces DENIED with zero leaked spans
    denied_epistemic = fed.query(
        FederatedKnowledgeRequest(
            query="NeuroFlow-FM trait_subspace_icc_2_1 EEG fNIRS",
            concept_id=None,
            principal=Principal(user_id="alice", role="neuro_researcher", org_id="org-us"),
            requested_epistemic_label="measured",
        )
    )
    assert _field(denied_epistemic, "status") == "DENIED"
    assert (_field(denied_epistemic, "unstructured_hits") or []) == []
    assert _field(denied_epistemic, "structured_result") is None
