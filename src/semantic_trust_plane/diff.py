from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class SemanticDiffReport:
    model_name: str
    breaking_governance_changes: list[str]
    added_metrics: list[str]
    removed_metrics: list[str]
    modified_metrics: list[str]
    removed_default_filters: list[str]
    removed_rls_keys: list[str]
    safe_comment_only: bool


def diff_ossie_yaml(baseline_yaml: str, candidate_yaml: str) -> SemanticDiffReport:
    """Compute a governance-aware semantic diff between two Apache Ossie YAML versions.

    Specifically flags dangerous governance regressions:
    - Removal or modification of `default_filters` (e.g. dropping `exclude_internal_tests`)
    - Removal of any `rls_key: true` dimension
    - Removal or formula change of an existing metric
    """
    base: dict[str, Any] = yaml.safe_load(baseline_yaml) or {}
    cand: dict[str, Any] = yaml.safe_load(candidate_yaml) or {}

    model_name = str(cand.get("model") or base.get("model") or "unknown")
    base_metrics = base.get("metrics") or {}
    cand_metrics = cand.get("metrics") or {}

    added_metrics = sorted(set(cand_metrics) - set(base_metrics))
    removed_metrics = sorted(set(base_metrics) - set(cand_metrics))
    modified_metrics = sorted(
        m for m in (set(base_metrics) & set(cand_metrics)) if base_metrics[m] != cand_metrics[m]
    )

    base_filters = {f["name"]: f["sql"] for f in (base.get("default_filters") or [])}
    cand_filters = {f["name"]: f["sql"] for f in (cand.get("default_filters") or [])}
    removed_filters = sorted(
        fname for fname, fsql in base_filters.items() if cand_filters.get(fname) != fsql
    )

    base_rls = {k for k, v in (base.get("dimensions") or {}).items() if (v or {}).get("rls_key")}
    cand_rls = {k for k, v in (cand.get("dimensions") or {}).items() if (v or {}).get("rls_key")}
    removed_rls = sorted(base_rls - cand_rls)

    breaking: list[str] = []
    for f in removed_filters:
        breaking.append(f"DEFAULT_FILTER_WEAKENED_OR_REMOVED:{f}")
    for r in removed_rls:
        breaking.append(f"RLS_KEY_REMOVED:{r}")
    for m in removed_metrics:
        breaking.append(f"METRIC_REMOVED:{m}")
    for m in modified_metrics:
        breaking.append(f"METRIC_FORMULA_CHANGED:{m}")

    safe_comment_only = (
        not breaking and not added_metrics and base == cand
    )
    return SemanticDiffReport(
        model_name=model_name,
        breaking_governance_changes=breaking,
        added_metrics=added_metrics,
        removed_metrics=removed_metrics,
        modified_metrics=modified_metrics,
        removed_default_filters=removed_filters,
        removed_rls_keys=removed_rls,
        safe_comment_only=safe_comment_only,
    )


def diff_ossie_files(baseline_path: Path, candidate_path: Path) -> SemanticDiffReport:
    return diff_ossie_yaml(
        baseline_path.read_text(encoding="utf-8"),
        candidate_path.read_text(encoding="utf-8"),
    )
