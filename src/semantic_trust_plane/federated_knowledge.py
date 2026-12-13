from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from .authority import check_authority_and_boundaries
from .crypto_provenance import canonical_json_bytes, sha256_hex
from .engine import SemanticTrustEngine
from .ledger import ReceiptLedger
from .models import DecisionStatus, OKFConcept, Principal, QueryRequest
from .nl_router import resolve_nl_question
from .observatory import collect_workspace_observatory
from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation
from .warehouse import init_warehouse


@dataclass(frozen=True)
class FederatedKnowledgeRequest:
    query: str
    principal: Principal
    concept_id: str | None = None
    top_k: int = 5
    group_by: tuple[str, ...] = ()
    filters: dict[str, str] = field(default_factory=dict)
    requested_fields: tuple[str, ...] = ()
    requested_epistemic_label: str | None = None
    traceparent: str = ""
    include_observatory: bool = True


@dataclass(frozen=True)
class UnstructuredHit:
    doc_id: str
    concept_id: str
    source_repo: str
    title: str
    section: str
    snippet: str
    bm25_score: float
    doc_sha256: str
    start_char: int
    end_char: int
    epistemic_class: str
    execution_boundary: str
    source_kind: Literal["okf_policy", "knowledge_fixture", "vericite_adapter"]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StructuredMetricResult:
    concept_id: str
    ossie_model: str
    ossie_sha256: str | None
    okf_sha256: str | None
    compiled_sql: str | None
    rows: list[dict[str, Any]]
    status: DecisionStatus
    summary: str = ""
    policy_checks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FederatedKnowledgeResponse:
    status: DecisionStatus
    query: str
    concept_id: str | None
    zero_split_brain: bool
    unstructured_hits: list[UnstructuredHit]
    structured_result: StructuredMetricResult | None
    observatory: dict[str, Any] | None
    provenance_graph: dict[str, Any]
    merkle_root: str
    receipt_hash: str
    receipt_index: int
    policy_checks: list[str]
    reason: str | None = None
    traceparent: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "query": self.query,
            "concept_id": self.concept_id,
            "zero_split_brain": self.zero_split_brain,
            "unstructured_hits": [h.to_dict() for h in self.unstructured_hits],
            "structured_result": (
                self.structured_result.to_dict() if self.structured_result is not None else None
            ),
            "observatory": self.observatory,
            "provenance_graph": self.provenance_graph,
            "merkle_root": self.merkle_root,
            "receipt_hash": self.receipt_hash,
            "receipt_index": self.receipt_index,
            "policy_checks": list(self.policy_checks),
            "reason": self.reason,
            "traceparent": self.traceparent,
        }


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n")


def _sha256_text(text: str) -> str:
    return sha256_hex(_normalize_lf(text).encode("utf-8"))


def _build_fts5_match_expr(query_text: str) -> str | None:
    tokens = re.findall(r"[A-Za-z0-9_]+", query_text)
    if not tokens:
        return None
    unique_tokens = list(dict.fromkeys(tokens))
    return " OR ".join(f'"{tok}"' for tok in unique_tokens)


class FederatedKnowledgeEngine:
    """Unified FTS5/BM25 + Attested Ossie SQL + 21-Repo Observatory Federation Engine."""

    def __init__(
        self,
        repo_root: Path | str,
        *,
        engine: SemanticTrustEngine | None = None,
        ledger: ReceiptLedger | None = None,
        workspace_root: Path | str | None = None,
        vericite_adapter: Any = None,
        fts_db_path: Path | str = ":memory:",
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        if workspace_root is not None:
            self.workspace_root = Path(workspace_root).resolve()
        elif (self.repo_root.parent / "semantic-trust-plane").is_dir():
            self.workspace_root = self.repo_root.parent.resolve()
        else:
            self.workspace_root = self.repo_root

        self.ledger = (
            ledger
            if ledger is not None
            else (engine.ledger if engine is not None else ReceiptLedger())
        )
        if engine is not None:
            self.engine = engine
        else:
            fixtures_dir = self.repo_root / "fixtures" / "knowledge_packs"
            conn = init_warehouse(
                ":memory:",
                fixtures_dir=fixtures_dir if fixtures_dir.is_dir() else None,
            )
            self.engine = SemanticTrustEngine(self.repo_root, conn, ledger=self.ledger)

        self.vericite_adapter = vericite_adapter
        self.fts_conn = sqlite3.connect(str(fts_db_path), check_same_thread=False)
        self.fts_conn.row_factory = sqlite3.Row
        self._index_time_drift: list[str] = []
        self.rebuild_index()

    def close(self) -> None:
        self.fts_conn.close()

    def rebuild_index(self) -> dict[str, int]:
        """Index `okf/**/*.md` and `fixtures/knowledge_packs/*.json` into SQLite FTS5."""
        self._index_time_drift = []
        cur = self.fts_conn.cursor()
        cur.executescript(
            """
            DROP TABLE IF EXISTS chunks_fts;
            DROP TABLE IF EXISTS corpus_docs;

            CREATE TABLE corpus_docs (
                doc_id TEXT PRIMARY KEY,
                concept_id TEXT NOT NULL,
                source_repo TEXT NOT NULL,
                title TEXT NOT NULL,
                section TEXT NOT NULL,
                content TEXT NOT NULL,
                doc_sha256 TEXT NOT NULL,
                start_char INTEGER NOT NULL,
                end_char INTEGER NOT NULL,
                epistemic_class TEXT NOT NULL,
                execution_boundary TEXT NOT NULL,
                source_kind TEXT NOT NULL
            );

            CREATE VIRTUAL TABLE chunks_fts USING fts5(
                doc_id UNINDEXED,
                concept_id UNINDEXED,
                title,
                section,
                content,
                tokenize='porter unicode61'
            );
            """
        )

        okf_count = 0
        catalog = load_okf_catalog(self.repo_root)
        for concept in sorted(catalog.values(), key=lambda c: c.concept_id):
            md_path = self.repo_root / concept.source_path
            raw = _normalize_lf(md_path.read_text(encoding="utf-8"))
            src_repo = concept.source_repo or self.repo_root.name
            cur.execute(
                "INSERT INTO corpus_docs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    concept.concept_id,
                    concept.concept_id,
                    src_repo,
                    concept.title,
                    "OKF Institutional Policy",
                    raw,
                    concept.doc_sha256,
                    concept.body_start_char,
                    concept.body_end_char,
                    concept.epistemic_class,
                    concept.execution_boundary,
                    "okf_policy",
                ),
            )
            cur.execute(
                "INSERT INTO chunks_fts (doc_id, concept_id, title, section, content) VALUES (?, ?, ?, ?, ?)",
                (
                    concept.concept_id,
                    concept.concept_id,
                    concept.title,
                    concept.domain,
                    raw,
                ),
            )
            okf_count += 1

        fixture_count = 0
        fixtures_dir = self.repo_root / "fixtures" / "knowledge_packs"
        if fixtures_dir.is_dir():
            for fx_path in sorted(fixtures_dir.glob("*.json")):
                payload = json.loads(fx_path.read_text(encoding="utf-8"))
                for d in payload.get("documents") or []:
                    content = _normalize_lf(str(d.get("content", "")))
                    declared_sha = str(d.get("doc_sha256", "")).strip().lower()
                    actual_sha = _sha256_text(content)
                    if declared_sha != actual_sha:
                        self._index_time_drift.append(
                            f"Fixture document '{d.get('doc_id')}' SHA-256 mismatch at ingest "
                            f"(declared={declared_sha[:12]}, actual={actual_sha[:12]})."
                        )
                    doc_id = str(d["doc_id"])
                    cid = str(d["concept_id"])
                    src_repo = str(d.get("source_repo") or payload.get("source_repo") or self.repo_root.name)
                    title = str(d.get("title", doc_id))
                    section = str(d.get("section", "Knowledge Fixture"))
                    ep_class = str(d.get("epistemic_class") or payload.get("epistemic_class") or "measured")
                    ex_bound = "read_only"
                    if cid in catalog:
                        ex_bound = catalog[cid].execution_boundary
                    cur.execute(
                        "INSERT OR REPLACE INTO corpus_docs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            doc_id,
                            cid,
                            src_repo,
                            title,
                            section,
                            content,
                            declared_sha or actual_sha,
                            0,
                            len(content),
                            ep_class,
                            ex_bound,
                            "knowledge_fixture",
                        ),
                    )
                    cur.execute(
                        "INSERT INTO chunks_fts (doc_id, concept_id, title, section, content) VALUES (?, ?, ?, ?, ?)",
                        (doc_id, cid, title, section, content),
                    )
                    fixture_count += 1

        self.fts_conn.commit()
        return {"okf_docs": okf_count, "fixture_docs": fixture_count}

    def verify_parity(
        self,
        catalog: dict[str, OKFConcept] | None = None,
        *,
        target_concept_id: str | None = None,
    ) -> tuple[bool, list[str], list[str]]:
        """Check zero-split-brain SHA-256 parity across FTS5 index, live OKF, fixtures, and VeriCite."""
        cat = catalog if catalog is not None else load_okf_catalog(self.repo_root)
        checks: list[str] = []
        mismatches: list[str] = list(self._index_time_drift)

        rows = self.fts_conn.execute(
            "SELECT doc_id, concept_id, doc_sha256, source_kind FROM corpus_docs"
        ).fetchall()
        indexed_okf = {
            str(r["concept_id"]): str(r["doc_sha256"])
            for r in rows
            if str(r["source_kind"]) == "okf_policy"
        }
        indexed_fx = {
            str(r["doc_id"]): str(r["doc_sha256"])
            for r in rows
            if str(r["source_kind"]) == "knowledge_fixture"
        }

        for cid, concept in sorted(cat.items()):
            idx_sha = indexed_okf.get(cid)
            if idx_sha is None:
                mismatches.append(f"OKF concept '{cid}' missing from FTS5 index.")
            elif idx_sha != concept.doc_sha256:
                mismatches.append(
                    f"OKF split-brain drift for '{cid}': indexed={idx_sha[:12]} != live={concept.doc_sha256[:12]}"
                )
        for cid in sorted(set(indexed_okf) - set(cat)):
            mismatches.append(f"Stale indexed OKF concept '{cid}' removed from disk.")

        fixtures_dir = self.repo_root / "fixtures" / "knowledge_packs"
        if fixtures_dir.is_dir():
            for fx_path in sorted(fixtures_dir.glob("*.json")):
                payload = json.loads(fx_path.read_text(encoding="utf-8"))
                for d in payload.get("documents") or []:
                    did = str(d.get("doc_id", ""))
                    declared_sha = str(d.get("doc_sha256", "")).strip().lower()
                    actual_sha = _sha256_text(str(d.get("content", "")))
                    if declared_sha != actual_sha:
                        mismatches.append(
                            f"Fixture '{did}' content hash mismatch (declared={declared_sha[:12]}, actual={actual_sha[:12]})."
                        )
                    if did not in indexed_fx:
                        mismatches.append(f"Fixture '{did}' missing from FTS5 index.")
                    elif indexed_fx[did] != actual_sha:
                        mismatches.append(
                            f"Fixture split-brain drift for '{did}': indexed={indexed_fx[did][:12]} != live={actual_sha[:12]}"
                        )

        if self.vericite_adapter is not None:
            v_parity = self.vericite_adapter.verify_corpus_parity(self.repo_root / "okf")
            if not v_parity.get("parity_ok", False):
                mismatches.append(
                    f"VeriCite adapter parity failed: drifted={v_parity.get('drifted_concepts')}, "
                    f"missing={v_parity.get('missing_concepts')}"
                )
            else:
                checks.append("vericite_parity:OK")

        if target_concept_id is not None and target_concept_id in cat:
            att, _ = verify_attestation(cat[target_concept_id], self.repo_root)
            if not att.verified:
                mismatches.append(att.reason)
            else:
                checks.append(f"ossie_attestation:{att.actual_sha256[:12]}")

        if mismatches:
            checks.append("zero_split_brain:DRIFT_BLOCKED")
            return False, mismatches, checks
        checks.append("zero_split_brain:VERIFIED")
        return True, [], checks

    def _search_fts5(
        self,
        query_text: str,
        *,
        concept_id: str | None = None,
        limit: int = 20,
    ) -> list[UnstructuredHit]:
        match_expr = _build_fts5_match_expr(query_text)
        hits: list[UnstructuredHit] = []
        if match_expr:
            sql = """
                SELECT
                    d.doc_id,
                    d.concept_id,
                    d.source_repo,
                    d.title,
                    d.section,
                    d.content,
                    d.doc_sha256,
                    d.start_char,
                    d.end_char,
                    d.epistemic_class,
                    d.execution_boundary,
                    d.source_kind,
                    bm25(chunks_fts) AS raw_bm25
                FROM chunks_fts
                JOIN corpus_docs d ON d.doc_id = chunks_fts.doc_id
                WHERE chunks_fts MATCH ?
            """
            params: list[Any] = [match_expr]
            if concept_id is not None:
                sql += " AND d.concept_id = ?"
                params.append(concept_id)
            sql += " ORDER BY raw_bm25 ASC, d.doc_id ASC LIMIT ?"
            params.append(limit)
            rows = self.fts_conn.execute(sql, params).fetchall()
            for r in rows:
                content = str(r["content"])
                snippet = content[:280] + ("..." if len(content) > 280 else "")
                score = round(max(0.0001, -float(r["raw_bm25"])), 6)
                hits.append(
                    UnstructuredHit(
                        doc_id=str(r["doc_id"]),
                        concept_id=str(r["concept_id"]),
                        source_repo=str(r["source_repo"]),
                        title=str(r["title"]),
                        section=str(r["section"]),
                        snippet=snippet,
                        bm25_score=score,
                        doc_sha256=str(r["doc_sha256"]),
                        start_char=int(r["start_char"]),
                        end_char=int(r["end_char"]),
                        epistemic_class=str(r["epistemic_class"]),
                        execution_boundary=str(r["execution_boundary"]),
                        source_kind=r["source_kind"],
                    )
                )

        if not hits and concept_id is not None:
            rows = self.fts_conn.execute(
                """
                SELECT doc_id, concept_id, source_repo, title, section, content,
                       doc_sha256, start_char, end_char, epistemic_class, execution_boundary, source_kind
                FROM corpus_docs
                WHERE concept_id = ?
                ORDER BY CASE WHEN source_kind = 'knowledge_fixture' THEN 0 ELSE 1 END, doc_id ASC
                LIMIT ?
                """,
                (concept_id, limit),
            ).fetchall()
            for r in rows:
                content = str(r["content"])
                snippet = content[:280] + ("..." if len(content) > 280 else "")
                hits.append(
                    UnstructuredHit(
                        doc_id=str(r["doc_id"]),
                        concept_id=str(r["concept_id"]),
                        source_repo=str(r["source_repo"]),
                        title=str(r["title"]),
                        section=str(r["section"]),
                        snippet=snippet,
                        bm25_score=0.5,
                        doc_sha256=str(r["doc_sha256"]),
                        start_char=int(r["start_char"]),
                        end_char=int(r["end_char"]),
                        epistemic_class=str(r["epistemic_class"]),
                        execution_boundary=str(r["execution_boundary"]),
                        source_kind=r["source_kind"],
                    )
                )
        return hits

    def _build_observatory_payload(self, include_observatory: bool) -> dict[str, Any] | None:
        if not include_observatory:
            return None
        ws_root = self.workspace_root if self.workspace_root.is_dir() else self.repo_root
        obs = collect_workspace_observatory(ws_root, include_provenance=False)
        return {
            "schema": obs["schema"],
            "mesh_version": obs["mesh_version"],
            "workspace_root": obs["workspace_root"],
            "summary": obs["summary"],
            "repos": [
                {
                    "repo": r["repo"],
                    "pack_mode": r.get("pack_mode", "local"),
                    "host_repo": r.get("host_repo", r["repo"]),
                    "concepts_count": r["concepts_count"],
                    "verified_count": r["verified_count"],
                    "all_verified": r["all_verified"],
                    "epistemic_classes": r["epistemic_classes"],
                    "execution_boundaries": r["execution_boundaries"],
                }
                for r in obs["repos"]
            ],
        }

    def _build_provenance_graph(
        self,
        *,
        status: DecisionStatus,
        query: str,
        principal: Principal,
        concept: OKFConcept | None,
        hits: list[UnstructuredHit],
        structured: StructuredMetricResult | None,
        observatory: dict[str, Any] | None,
        zero_split_brain: bool,
    ) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        q_node_id = f"query:{sha256_hex(query.encode('utf-8'))[:12]}"
        nodes.append(
            {
                "id": q_node_id,
                "kind": "federated_query",
                "principal_user": principal.user_id,
                "principal_role": principal.role,
                "principal_org": principal.org_id,
                "status": status,
            }
        )

        if concept is not None:
            okf_node_id = f"okf:{concept.concept_id}"
            nodes.append(
                {
                    "id": okf_node_id,
                    "kind": "okf_policy",
                    "concept_id": concept.concept_id,
                    "source_repo": concept.source_repo or self.repo_root.name,
                    "doc_sha256": concept.doc_sha256,
                    "epistemic_class": concept.epistemic_class,
                    "execution_boundary": concept.execution_boundary,
                }
            )
            edges.append({"from": q_node_id, "to": okf_node_id, "relation": "governed_by"})

            if structured is not None:
                ossie_node_id = f"ossie:{structured.ossie_model}"
                nodes.append(
                    {
                        "id": ossie_node_id,
                        "kind": "ossie_model",
                        "ossie_model": structured.ossie_model,
                        "ossie_sha256": structured.ossie_sha256,
                        "status": structured.status,
                    }
                )
                edges.append(
                    {
                        "from": okf_node_id,
                        "to": ossie_node_id,
                        "relation": "attested_sha256",
                        "sha256": structured.ossie_sha256,
                    }
                )

        for hit in hits:
            hit_node_id = f"doc:{hit.doc_id}"
            nodes.append(
                {
                    "id": hit_node_id,
                    "kind": hit.source_kind,
                    "concept_id": hit.concept_id,
                    "source_repo": hit.source_repo,
                    "doc_sha256": hit.doc_sha256,
                    "bm25_score": hit.bm25_score,
                }
            )
            edges.append(
                {
                    "from": q_node_id,
                    "to": hit_node_id,
                    "relation": "fts5_bm25_hit",
                    "doc_sha256": hit.doc_sha256,
                }
            )

        if observatory is not None:
            obs_summary = observatory["summary"]
            obs_node_id = "observatory:workspace"
            nodes.append(
                {
                    "id": obs_node_id,
                    "kind": "workspace_observatory",
                    "repos_audited": obs_summary["repos_audited"],
                    "total_concepts": obs_summary["total_concepts"],
                    "total_verified": obs_summary["total_verified"],
                }
            )
            edges.append({"from": q_node_id, "to": obs_node_id, "relation": "attested_inventory"})

        graph_sha256 = sha256_hex(canonical_json_bytes({"nodes": nodes, "edges": edges}))
        return {
            "schema": "semantic-trust-plane.provenance-graph.v1",
            "zero_split_brain": zero_split_brain,
            "graph_sha256": graph_sha256,
            "nodes": nodes,
            "edges": edges,
        }

    def _record_and_return(
        self,
        *,
        status: DecisionStatus,
        request: FederatedKnowledgeRequest,
        concept: OKFConcept | None,
        zero_split_brain: bool,
        unstructured_hits: list[UnstructuredHit],
        structured_result: StructuredMetricResult | None,
        observatory: dict[str, Any] | None,
        policy_checks: list[str],
        reason: str | None,
    ) -> FederatedKnowledgeResponse:
        prov_graph = self._build_provenance_graph(
            status=status,
            query=request.query,
            principal=request.principal,
            concept=concept,
            hits=unstructured_hits,
            structured=structured_result,
            observatory=observatory,
            zero_split_brain=zero_split_brain,
        )
        r_idx, r_hash = self.ledger.append(
            {
                "event": "federated_knowledge_query",
                "status": status,
                "concept_id": concept.concept_id if concept is not None else request.concept_id,
                "principal_user": request.principal.user_id,
                "principal_role": request.principal.role,
                "principal_org": request.principal.org_id,
                "traceparent": request.traceparent,
                "zero_split_brain": zero_split_brain,
                "okf_sha256": concept.doc_sha256 if concept is not None else None,
                "ossie_sha256": structured_result.ossie_sha256 if structured_result is not None else None,
                "graph_sha256": prov_graph["graph_sha256"],
                "hit_count": len(unstructured_hits),
                "policy_checks": list(policy_checks),
                "autonomous_action_executed": False,
            }
        )
        merkle_root = self.ledger.compute_merkle_root()
        prov_graph["merkle_root"] = merkle_root
        return FederatedKnowledgeResponse(
            status=status,
            query=request.query,
            concept_id=concept.concept_id if concept is not None else request.concept_id,
            zero_split_brain=zero_split_brain,
            unstructured_hits=unstructured_hits,
            structured_result=structured_result,
            observatory=observatory,
            provenance_graph=prov_graph,
            merkle_root=merkle_root,
            receipt_hash=r_hash,
            receipt_index=r_idx,
            policy_checks=policy_checks,
            reason=reason,
            traceparent=request.traceparent,
        )

    def query(self, request: FederatedKnowledgeRequest) -> FederatedKnowledgeResponse:
        """Execute a governed federated query across FTS5/BM25, Ossie SQL, and Observatory."""
        catalog = load_okf_catalog(self.repo_root)
        policy_checks: list[str] = []
        observatory = self._build_observatory_payload(request.include_observatory)

        nl_res = resolve_nl_question(
            request.query,
            request.principal,
            catalog,
            traceparent=request.traceparent,
        )
        eff_epistemic = request.requested_epistemic_label or nl_res.extracted_epistemic_label
        eff_fields = tuple(dict.fromkeys([*request.requested_fields, *nl_res.extracted_requested_fields]))
        eff_group_by = tuple(dict.fromkeys([*request.group_by, *nl_res.extracted_group_by]))
        eff_filters = {**nl_res.extracted_filters, **request.filters}

        # 1. Explicit concept_id: check authority FIRST (before FTS5 retrieval)
        explicit_concept: OKFConcept | None = None
        if request.concept_id is not None:
            if request.concept_id not in catalog:
                policy_checks.append("okf_catalog:MISS")
                return self._record_and_return(
                    status="ABSTAINED",
                    request=request,
                    concept=None,
                    zero_split_brain=True,
                    unstructured_hits=[],
                    structured_result=None,
                    observatory=observatory,
                    policy_checks=policy_checks,
                    reason=f"Unattested concept '{request.concept_id}': no OKF policy exists in catalog.",
                )
            explicit_concept = catalog[request.concept_id]
            allowed, auth_checks, deny_reason = check_authority_and_boundaries(
                explicit_concept,
                QueryRequest(
                    principal=request.principal,
                    concept_id=request.concept_id,
                    group_by=eff_group_by,
                    filters=eff_filters,
                    requested_fields=eff_fields,
                    traceparent=request.traceparent,
                    requested_epistemic_label=eff_epistemic,
                ),
            )
            policy_checks.extend(auth_checks)
            if not allowed:
                return self._record_and_return(
                    status="DENIED",
                    request=request,
                    concept=explicit_concept,
                    zero_split_brain=True,
                    unstructured_hits=[],
                    structured_result=None,
                    observatory=observatory,
                    policy_checks=policy_checks,
                    reason=deny_reason,
                )

        # 2. Zero-split-brain SHA-256 parity check
        parity_ok, mismatches, parity_checks = self.verify_parity(
            catalog, target_concept_id=request.concept_id
        )
        policy_checks.extend(parity_checks)
        if not parity_ok:
            return self._record_and_return(
                status="DRIFT_BLOCKED",
                request=request,
                concept=explicit_concept,
                zero_split_brain=False,
                unstructured_hits=[],
                structured_result=None,
                observatory=observatory,
                policy_checks=policy_checks,
                reason="; ".join(mismatches),
            )

        # 3. FTS5 BM25 retrieval + per-hit authority & epistemic filtering
        candidates = self._search_fts5(
            request.query,
            concept_id=request.concept_id,
            limit=max(20, request.top_k * 4),
        )
        authorized_hits: list[UnstructuredHit] = []
        denied_hits: list[tuple[UnstructuredHit, list[str], str | None]] = []

        for hit in candidates:
            c_obj = catalog.get(hit.concept_id)
            if c_obj is None:
                continue
            allowed, h_checks, h_deny = check_authority_and_boundaries(
                c_obj,
                QueryRequest(
                    principal=request.principal,
                    concept_id=hit.concept_id,
                    group_by=eff_group_by,
                    filters=eff_filters,
                    requested_fields=eff_fields,
                    traceparent=request.traceparent,
                    requested_epistemic_label=eff_epistemic,
                ),
            )
            if allowed:
                if len(authorized_hits) < request.top_k:
                    authorized_hits.append(hit)
            else:
                denied_hits.append((hit, h_checks, h_deny))

        # 4. Fail-closed check when concept_id is omitted
        if request.concept_id is None:
            nl_cid = nl_res.matched_concept_id if nl_res.matched_concept_id in catalog else None
            if nl_cid is not None:
                nl_allowed, nl_checks, nl_deny = check_authority_and_boundaries(
                    catalog[nl_cid],
                    QueryRequest(
                        principal=request.principal,
                        concept_id=nl_cid,
                        group_by=eff_group_by,
                        filters=eff_filters,
                        requested_fields=eff_fields,
                        traceparent=request.traceparent,
                        requested_epistemic_label=eff_epistemic,
                    ),
                )
                if not nl_allowed:
                    policy_checks.extend(nl_checks)
                    return self._record_and_return(
                        status="DENIED",
                        request=request,
                        concept=catalog[nl_cid],
                        zero_split_brain=True,
                        unstructured_hits=[],
                        structured_result=None,
                        observatory=observatory,
                        policy_checks=policy_checks,
                        reason=nl_deny,
                    )

            top_candidate_denied = bool(
                candidates and denied_hits and candidates[0].doc_id == denied_hits[0][0].doc_id
            )
            if denied_hits and (top_candidate_denied or not authorized_hits):
                d_hit, d_checks, d_reason = denied_hits[0]
                policy_checks.extend(d_checks)
                return self._record_and_return(
                    status="DENIED",
                    request=request,
                    concept=catalog.get(d_hit.concept_id),
                    zero_split_brain=True,
                    unstructured_hits=[],
                    structured_result=None,
                    observatory=observatory,
                    policy_checks=policy_checks,
                    reason=d_reason,
                )

            target_cid = nl_cid or (authorized_hits[0].concept_id if authorized_hits else None)
            if target_cid is None or target_cid not in catalog:
                policy_checks.append("federated_resolution:ABSTAIN")
                return self._record_and_return(
                    status="ABSTAINED",
                    request=request,
                    concept=None,
                    zero_split_brain=True,
                    unstructured_hits=[],
                    structured_result=None,
                    observatory=observatory,
                    policy_checks=policy_checks,
                    reason="No attested OKF concept matched the query; calibrated abstention triggered.",
                )
        else:
            target_cid = request.concept_id

        target_concept = catalog[target_cid]

        # Verify OKF <-> Ossie attestation on the resolved target concept
        att, _ = verify_attestation(target_concept, self.repo_root)
        if not att.verified:
            policy_checks.append("sha256_attestation:DRIFT_BLOCKED")
            return self._record_and_return(
                status="DRIFT_BLOCKED",
                request=request,
                concept=target_concept,
                zero_split_brain=False,
                unstructured_hits=[],
                structured_result=None,
                observatory=observatory,
                policy_checks=policy_checks,
                reason=att.reason,
            )

        # 5. Execute attested Apache Ossie structured query
        decision = self.engine.execute(
            QueryRequest(
                principal=request.principal,
                concept_id=target_cid,
                group_by=eff_group_by,
                filters=eff_filters,
                requested_fields=eff_fields,
                traceparent=request.traceparent,
                requested_epistemic_label=eff_epistemic,
            )
        )
        policy_checks.extend(
            c for c in decision.policy_checks if c not in policy_checks
        )

        if decision.status == "DRIFT_BLOCKED":
            return self._record_and_return(
                status="DRIFT_BLOCKED",
                request=request,
                concept=target_concept,
                zero_split_brain=False,
                unstructured_hits=[],
                structured_result=None,
                observatory=observatory,
                policy_checks=policy_checks,
                reason=decision.abstention_or_denial_reason,
            )

        if decision.status == "DENIED":
            return self._record_and_return(
                status="DENIED",
                request=request,
                concept=target_concept,
                zero_split_brain=True,
                unstructured_hits=[],
                structured_result=None,
                observatory=observatory,
                policy_checks=policy_checks,
                reason=decision.abstention_or_denial_reason,
            )

        structured = StructuredMetricResult(
            concept_id=target_cid,
            ossie_model=target_concept.ossie_model,
            ossie_sha256=decision.ossie_sha256,
            okf_sha256=decision.okf_sha256,
            compiled_sql=decision.compiled_sql,
            rows=list(decision.rows),
            status=decision.status,
            summary=decision.summary,
            policy_checks=list(decision.policy_checks),
        )
        return self._record_and_return(
            status=decision.status,
            request=request,
            concept=target_concept,
            zero_split_brain=True,
            unstructured_hits=authorized_hits,
            structured_result=structured,
            observatory=observatory,
            policy_checks=policy_checks,
            reason=decision.abstention_or_denial_reason,
        )
