from __future__ import annotations

from pathlib import Path
from typing import Any

from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation


def build_lineage_graph(repo_root: Path) -> dict[str, Any]:
    """Build a structured JSON + Mermaid lineage graph: OKF -> SHA-256 -> Ossie -> Tables."""
    root = repo_root.resolve()
    catalog = load_okf_catalog(root)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    mermaid_lines = ["flowchart LR"]

    seen_models: set[str] = set()
    seen_tables: set[str] = set()

    for concept in catalog.values():
        att, model = verify_attestation(concept, root)
        cid_safe = concept.concept_id.replace(".", "_").replace("-", "_")
        nodes.append(
            {
                "id": concept.concept_id,
                "kind": "okf_policy",
                "domain": concept.domain,
                "epistemic_class": concept.epistemic_class,
                "execution_boundary": concept.execution_boundary,
                "verified": att.verified,
            }
        )
        mermaid_lines.append(
            f'  {cid_safe}["OKF: {concept.concept_id} ({concept.epistemic_class})"]'
        )
        if model is None:
            continue

        mid = f"ossie.{model.model_name}"
        mid_safe = mid.replace(".", "_").replace("-", "_")
        if mid not in seen_models:
            seen_models.add(mid)
            nodes.append(
                {
                    "id": mid,
                    "kind": "ossie_model",
                    "domain": model.domain,
                    "sha256": model.actual_sha256,
                }
            )
            mermaid_lines.append(f'  {mid_safe}["Ossie: {model.model_name}"]')

        edge_lbl = f"SHA-256 {model.actual_sha256[:8]}" if att.verified else "DRIFT_BLOCKED"
        edges.append({"from": concept.concept_id, "to": mid, "label": edge_lbl, "verified": att.verified})
        mermaid_lines.append(f'  {cid_safe} -->|"{edge_lbl}"| {mid_safe}')

        tables = {model.base_table} | {r.to_table for r in model.relationships.values()}
        for tbl in sorted(tables):
            tid = f"table.{tbl}"
            tid_safe = tid.replace(".", "_").replace("-", "_")
            if tid not in seen_tables:
                seen_tables.add(tid)
                nodes.append({"id": tid, "kind": "physical_table", "table": tbl})
                mermaid_lines.append(f'  {tid_safe}[("Table: {tbl}")]')
            edges.append({"from": mid, "to": tid, "label": "compiles_sql"})
            mermaid_lines.append(f"  {mid_safe} --> {tid_safe}")

    return {
        "repo": root.name,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
        "mermaid": "\n".join(mermaid_lines),
    }
