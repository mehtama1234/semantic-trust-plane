from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import (
    AttestationCheck,
    OKFConcept,
    OssieDimension,
    OssieFilter,
    OssieMetric,
    OssieModel,
    OssieRelationship,
    Principal,
)
from .okf_loader import canonical_sha256


def load_ossie_model(path: Path, repo_root: Path) -> OssieModel:
    """Load and validate an Apache Ossie semantic interchange YAML model."""
    raw = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    data: dict[str, Any] = yaml.safe_load(raw) or {}

    if data.get("standard") != "apache-ossie":
        raise ValueError(f"File {path} is not declared as standard: apache-ossie")

    relationships: dict[str, OssieRelationship] = {}
    for rel in data.get("relationships", []):
        r = OssieRelationship(
            name=str(rel["name"]),
            from_table=str(rel["from_table"]),
            from_column=str(rel["from_column"]),
            to_table=str(rel["to_table"]),
            to_column=str(rel["to_column"]),
            join_type=str(rel.get("join_type", "INNER")).upper(),
        )
        relationships[r.name] = r

    dimensions: dict[str, OssieDimension] = {}
    for dname, dspec in (data.get("dimensions") or {}).items():
        dimensions[str(dname)] = OssieDimension(
            name=str(dname),
            sql=str(dspec["sql"]),
            dtype=str(dspec.get("type", "string")),
            rls_key=bool(dspec.get("rls_key", False)),
            allowed_values=tuple(str(v) for v in dspec.get("allowed_values", [])),
        )

    default_filters = tuple(
        OssieFilter(name=str(f["name"]), sql=str(f["sql"]))
        for f in (data.get("default_filters") or [])
    )

    metrics: dict[str, OssieMetric] = {}
    for mname, mspec in (data.get("metrics") or {}).items():
        metrics[str(mname)] = OssieMetric(
            name=str(mname),
            description=str(mspec.get("description", "")),
            sql=str(mspec["sql"]),
            unit=str(mspec.get("unit", "")),
            requires_joins=tuple(str(j) for j in mspec.get("requires_joins", [])),
        )

    incompat_list: list[tuple[str, str, str]] = []
    for item in data.get("incompatible_comparisons") or []:
        if isinstance(item, dict):
            pair = item.get("pair") or []
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                incompat_list.append(
                    (str(pair[0]), str(pair[1]), str(item.get("reason", "Incompatible comparison.")))
                )
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            incompat_list.append((str(item[0]), str(item[1]), "Incompatible comparison."))

    rel_path = path.relative_to(repo_root).as_posix()
    return OssieModel(
        model_name=str(data["model"]),
        domain=str(data["domain"]),
        owner=str(data["owner"]),
        base_table=str(data["base_table"]),
        freshness_column=str(data.get("freshness_column", "updated_at")),
        relationships=relationships,
        dimensions=dimensions,
        default_filters=default_filters,
        metrics=metrics,
        source_path=rel_path,
        actual_sha256=canonical_sha256(path),
        incompatible_comparisons=tuple(incompat_list),
    )


def verify_attestation(concept: OKFConcept, repo_root: Path) -> tuple[AttestationCheck, OssieModel | None]:
    """Fail-closed cryptographic SHA-256 verification between OKF policy and Ossie YAML."""
    ossie_path = (repo_root / concept.ossie_model).resolve()
    try:
        ossie_path.relative_to(repo_root.resolve())
    except ValueError:
        return (
            AttestationCheck(
                concept_id=concept.concept_id,
                ossie_model=concept.ossie_model,
                expected_sha256=concept.attestation_sha256,
                actual_sha256="",
                verified=False,
                reason="Path traversal blocked: ossie_model escapes repository root.",
            ),
            None,
        )

    if not ossie_path.exists():
        return (
            AttestationCheck(
                concept_id=concept.concept_id,
                ossie_model=concept.ossie_model,
                expected_sha256=concept.attestation_sha256,
                actual_sha256="",
                verified=False,
                reason=f"Attested Ossie model not found: {concept.ossie_model}",
            ),
            None,
        )

    model = load_ossie_model(ossie_path, repo_root)
    if concept.ossie_metric not in model.metrics:
        return (
            AttestationCheck(
                concept_id=concept.concept_id,
                ossie_model=concept.ossie_model,
                expected_sha256=concept.attestation_sha256,
                actual_sha256=model.actual_sha256,
                verified=False,
                reason=f"Metric '{concept.ossie_metric}' not defined in {concept.ossie_model}",
            ),
            model,
        )

    if model.actual_sha256 != concept.attestation_sha256:
        return (
            AttestationCheck(
                concept_id=concept.concept_id,
                ossie_model=concept.ossie_model,
                expected_sha256=concept.attestation_sha256,
                actual_sha256=model.actual_sha256,
                verified=False,
                reason=(
                    "Cryptographic drift detected: Ossie YAML SHA-256 does not match "
                    "OKF attestation_sha256. Execution blocked (fail-closed)."
                ),
            ),
            model,
        )

    return (
        AttestationCheck(
            concept_id=concept.concept_id,
            ossie_model=concept.ossie_model,
            expected_sha256=concept.attestation_sha256,
            actual_sha256=model.actual_sha256,
            verified=True,
            reason="SHA-256 attestation verified (zero drift).",
        ),
        model,
    )


def compile_ossie_sql(
    model: OssieModel,
    metric_name: str,
    principal: Principal,
    group_by: tuple[str, ...] = (),
    filters: dict[str, str] | None = None,
    dialect: str = "sqlite",
) -> tuple[str, list[Any]]:
    """Compile an attested Apache Ossie metric into parameterized SQL with mandatory RLS.

    Supported dialects: `sqlite`, `duckdb`, `postgres`, `snowflake`, `bigquery`, `databricks`.
    """
    dialect_norm = dialect.strip().lower()
    if dialect_norm not in {"sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks"}:
        raise ValueError(f"Unsupported SQL dialect '{dialect}'")

    if metric_name not in model.metrics:
        raise ValueError(f"Unknown metric '{metric_name}' in model '{model.model_name}'")

    metric = model.metrics[metric_name]
    filters = filters or {}

    def _placeholder(idx: int) -> str:
        if dialect_norm in {"postgres", "snowflake"}:
            return "%s"
        if dialect_norm == "bigquery":
            return f"@p{idx}"
        return "?"

    def _quote_table(tbl: str) -> str:
        return f"`{tbl}`" if dialect_norm == "bigquery" else tbl

    select_parts: list[str] = []
    group_parts: list[str] = []
    for dim_name in group_by:
        if dim_name not in model.dimensions:
            raise ValueError(f"Unknown or unapproved dimension '{dim_name}'")
        dim = model.dimensions[dim_name]
        select_parts.append(f"{dim.sql} AS {dim_name}")
        group_parts.append(dim.sql)

    select_parts.append(f"{metric.sql} AS {metric.name}")
    select_parts.append(f"MAX({model.base_table}.{model.freshness_column}) AS latest_updated_at")

    join_clauses: list[str] = []
    for rel_name in metric.requires_joins:
        rel = model.relationships[rel_name]
        join_clauses.append(
            f"{rel.join_type} JOIN {_quote_table(rel.to_table)} "
            f"ON {rel.from_table}.{rel.from_column} = {rel.to_table}.{rel.to_column}"
        )

    where_clauses: list[str] = [f"({flt.sql})" for flt in model.default_filters]
    params: list[Any] = []

    # Mandatory Row-Level Security (RLS) unless principal has explicit executive cross-org grant
    rls_dims = [d for d in model.dimensions.values() if d.rls_key]
    if rls_dims and not (principal.role == "executive" and principal.allow_cross_org):
        for rls_dim in rls_dims:
            params.append(principal.org_id)
            where_clauses.append(f"({rls_dim.sql} = {_placeholder(len(params))})")

    # Enforce incompatible_comparisons before parameterizing caller filters
    if model.incompatible_comparisons and filters:
        default_filter_text = " ".join(flt.sql for flt in model.default_filters).lower()

        def _is_positively_pinned(token: str) -> bool:
            tok = token.strip().lower()
            if f"!= '{tok}'" in default_filter_text or f"<> '{tok}'" in default_filter_text:
                return False
            return f"'{tok}'" in default_filter_text

        def _is_explicitly_excluded(token: str) -> bool:
            tok = token.strip().lower()
            return f"!= '{tok}'" in default_filter_text or f"<> '{tok}'" in default_filter_text

        restricted_markers = (
            "cleanup",
            "excluded",
            "erratum",
            "leaky",
            "held",
            "hold",
            "discovery",
            "uncalibrated",
            "duplicate",
            "measured_clinical",
        )
        all_filter_vals_low = [str(v).strip().lower() for v in filters.values()]
        for left, right, reason in model.incompatible_comparisons:
            l_low = left.strip().lower()
            r_low = right.strip().lower()
            if any(l_low in fv for fv in all_filter_vals_low) and any(
                r_low in fv for fv in all_filter_vals_low
            ):
                raise ValueError(f"Incompatible comparison blocked: {reason}")
            l_pinned = _is_positively_pinned(left)
            r_pinned = _is_positively_pinned(right)
            for fv in all_filter_vals_low:
                if fv == l_low and not l_pinned:
                    if (
                        r_pinned
                        or _is_explicitly_excluded(left)
                        or any(m in l_low for m in restricted_markers)
                    ):
                        raise ValueError(f"Incompatible comparison blocked: {reason}")
                if fv == r_low and not r_pinned:
                    if (
                        l_pinned
                        or _is_explicitly_excluded(right)
                        or any(m in r_low for m in restricted_markers)
                    ):
                        raise ValueError(f"Incompatible comparison blocked: {reason}")

    # Parameterized caller filters (validated against declared Ossie dimensions)
    for fdim, fval in sorted(filters.items()):
        if fdim not in model.dimensions:
            raise ValueError(f"Filter on undeclared dimension '{fdim}' is forbidden")
        dim = model.dimensions[fdim]
        if dim.rls_key and not (principal.role == "executive" and principal.allow_cross_org):
            if fval != principal.org_id:
                raise PermissionError(
                    f"RLS violation: principal '{principal.user_id}' ({principal.org_id}) "
                    f"cannot filter {fdim}='{fval}'."
                )
            continue
        if dim.allowed_values and fval not in dim.allowed_values:
            raise ValueError(
                f"Invalid filter value '{fval}' for dimension '{fdim}'; "
                f"allowed values: {list(dim.allowed_values)}"
            )
        params.append(fval)
        where_clauses.append(f"({dim.sql} = {_placeholder(len(params))})")

    sql_lines = [
        f"SELECT {', '.join(select_parts)}",
        f"FROM {_quote_table(model.base_table)}",
        *join_clauses,
    ]
    if where_clauses:
        sql_lines.append("WHERE " + " AND ".join(where_clauses))
    if group_parts:
        sql_lines.append("GROUP BY " + ", ".join(group_parts))
        sql_lines.append("ORDER BY " + ", ".join(group_parts))

    return "\n".join(sql_lines), params
