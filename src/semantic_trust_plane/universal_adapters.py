from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import OKFConcept, OssieModel
from .okf_loader import canonical_sha256, parse_okf_file
from .ossie_compiler import load_ossie_model

SUPPORTED_ADAPTER_FORMATS = frozenset({"dbt_metricflow", "lookml", "cube", "snowflake_sv"})

_PII_TOKENS = ("email", "ssn", "tax_id", "salary", "bank_account", "phone")
_RLS_DIM_NAMES = frozenset({"org_id", "tenant_id"})


@dataclass(frozen=True)
class ImportedAdapterArtifact:
    format: str
    model_name: str
    concept_ids: tuple[str, ...]
    ossie_path: str
    okf_paths: tuple[str, ...]
    attestation_sha256: str
    model: OssieModel
    concepts: tuple[OKFConcept, ...]

    @property
    def concept_id(self) -> str:
        return self.concept_ids[0] if self.concept_ids else ""

    @property
    def okf_path(self) -> str:
        return self.okf_paths[0] if self.okf_paths else ""


def _normalize_format(fmt: str) -> str:
    if not isinstance(fmt, str) or not fmt.strip():
        raise ValueError("Adapter format must be a non-empty string.")
    norm = fmt.strip().lower().replace("-", "_")
    if norm not in SUPPORTED_ADAPTER_FORMATS:
        raise ValueError(
            f"Unsupported adapter format '{fmt}'. Supported formats: {sorted(SUPPORTED_ADAPTER_FORMATS)}"
        )
    return norm


def _read_source_text(source: str | Path) -> str:
    if isinstance(source, Path):
        if not source.exists():
            raise ValueError(f"Adapter source path does not exist: {source}")
        text = source.read_text(encoding="utf-8")
    elif isinstance(source, str):
        if not source.strip():
            raise ValueError("Adapter source content is empty.")
        if "\n" not in source and "\r" not in source and len(source) < 260:
            candidate = Path(source)
            if candidate.exists() and candidate.is_file():
                text = candidate.read_text(encoding="utf-8")
            else:
                text = source
        else:
            text = source
    else:
        raise ValueError(f"Unsupported adapter source type: {type(source).__name__}")

    if not text.strip():
        raise ValueError("Adapter source content is empty.")
    return text.replace("\r\n", "\n")


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_]+", "_", value.strip().lower()).strip("_")
    return slug or "metric"


def _is_pii_name(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in _PII_TOKENS)


def _strip_ref(model_ref: str) -> str:
    m = re.match(r"^\s*ref\(\s*['\"]([^'\"]+)['\"]\s*\)\s*$", model_ref)
    if m:
        return m.group(1)
    return model_ref.strip()


def _materialize_ossie_and_okf(
    *,
    fmt: str,
    model_dict: dict[str, Any],
    concept_specs: list[dict[str, Any]],
    out_root: Path | None,
    domain: str,
    owner: str,
) -> ImportedAdapterArtifact:
    model_name = _slugify(str(model_dict["model"]))

    def _write_and_load(root: Path) -> ImportedAdapterArtifact:
        ossie_dir = root / "ossie"
        okf_dir = root / "okf" / domain
        ossie_dir.mkdir(parents=True, exist_ok=True)
        okf_dir.mkdir(parents=True, exist_ok=True)

        ossie_file = ossie_dir / f"{model_name}.yaml"
        ossie_file.write_text(yaml.safe_dump(model_dict, sort_keys=False), encoding="utf-8")
        digest = canonical_sha256(ossie_file)
        loaded_model = load_ossie_model(ossie_file, root)

        loaded_concepts: list[OKFConcept] = []
        concept_ids: list[str] = []
        okf_paths: list[str] = []

        for spec in concept_specs:
            cid = str(spec["concept_id"])
            metric_name = str(spec["ossie_metric"])
            title = str(spec.get("title") or metric_name.replace("_", " ").title())
            allowed_roles = list(spec.get("allowed_roles") or ["analyst", "executive"])
            forbidden_fields = [str(f).lower() for f in (spec.get("forbidden_fields") or ["internal_secret"])]
            max_staleness = int(spec.get("max_staleness_hours", 24))
            epistemic_class = str(spec.get("epistemic_class") or "measured")
            execution_boundary = str(spec.get("execution_boundary") or "read_only")
            action_boundary = str(spec.get("action_boundary") or execution_boundary)
            body = str(
                spec.get("body_markdown")
                or f"# {title} (Imported via {fmt})\n\nGoverned metric `{metric_name}` from `{model_name}`.\n"
            )
            frontmatter = {
                "id": cid,
                "title": title,
                "domain": domain,
                "owner": owner,
                "ossie_model": f"ossie/{model_name}.yaml",
                "ossie_metric": metric_name,
                "attestation_sha256": digest,
                "allowed_roles": allowed_roles,
                "forbidden_fields": forbidden_fields,
                "max_staleness_hours": max_staleness,
                "epistemic_class": epistemic_class,
                "execution_boundary": execution_boundary,
                "action_boundary": action_boundary,
            }
            md_content = f"---\n{yaml.safe_dump(frontmatter, sort_keys=False).strip()}\n---\n\n{body.strip()}\n"
            slug = _slugify(cid.removeprefix("concept."))
            okf_file = okf_dir / f"{slug}.md"
            # Avoid filename collision if multiple concepts exist in same domain
            if okf_file.exists():
                okf_file = okf_dir / f"{model_name}_{slug}.md"
            okf_file.write_text(md_content, encoding="utf-8")
            parsed_concept = parse_okf_file(okf_file, root)
            loaded_concepts.append(parsed_concept)
            concept_ids.append(parsed_concept.concept_id)
            okf_paths.append(parsed_concept.source_path)

        return ImportedAdapterArtifact(
            format=fmt,
            model_name=model_name,
            concept_ids=tuple(concept_ids),
            ossie_path=f"ossie/{model_name}.yaml",
            okf_paths=tuple(okf_paths),
            attestation_sha256=digest,
            model=loaded_model,
            concepts=tuple(loaded_concepts),
        )

    if out_root is not None:
        return _write_and_load(out_root.resolve())
    with tempfile.TemporaryDirectory() as tmpdir:
        return _write_and_load(Path(tmpdir))


def _default_concept_specs(
    *,
    model_name: str,
    metrics: dict[str, dict[str, Any]],
    forbidden_fields: list[str],
    model_meta: dict[str, Any],
) -> list[dict[str, Any]]:
    explicit_concepts = model_meta.get("concepts")
    if isinstance(explicit_concepts, list) and explicit_concepts:
        specs: list[dict[str, Any]] = []
        for c in explicit_concepts:
            if isinstance(c, dict) and c.get("ossie_metric") in metrics:
                specs.append(dict(c))
        if specs:
            return specs

    allowed_roles = list(model_meta.get("allowed_roles") or ["analyst", "executive"])
    meta_forbidden = [str(f).lower() for f in (model_meta.get("forbidden_fields") or [])]
    combined_forbidden = list(dict.fromkeys([*meta_forbidden, *forbidden_fields])) or ["internal_secret"]
    epistemic = str(model_meta.get("epistemic_class") or "measured")
    exec_boundary = str(model_meta.get("execution_boundary") or model_meta.get("action_boundary") or "read_only")
    max_staleness = int(model_meta.get("max_staleness_hours", 24))

    specs = []
    for mname, mspec in metrics.items():
        m_meta = (mspec.get("_concept_meta") or {}) if isinstance(mspec, dict) else {}
        cid = str(m_meta.get("concept_id") or f"concept.{mname}")
        specs.append(
            {
                "concept_id": cid,
                "title": str(m_meta.get("title") or mname.replace("_", " ").title()),
                "ossie_metric": mname,
                "allowed_roles": list(m_meta.get("allowed_roles") or allowed_roles),
                "forbidden_fields": list(m_meta.get("forbidden_fields") or combined_forbidden),
                "max_staleness_hours": int(m_meta.get("max_staleness_hours", max_staleness)),
                "epistemic_class": str(m_meta.get("epistemic_class") or epistemic),
                "execution_boundary": str(m_meta.get("execution_boundary") or exec_boundary),
                "action_boundary": str(m_meta.get("action_boundary") or m_meta.get("execution_boundary") or exec_boundary),
            }
        )
    return specs


# ---------------------------------------------------------------------------
# 1. dbt MetricFlow Adapter
# ---------------------------------------------------------------------------


def _agg_to_sql(agg: str, expr: str, table: str) -> str:
    expr_clean = expr.strip() if expr else "*"
    if expr_clean != "*" and "." not in expr_clean and "(" not in expr_clean:
        expr_clean = f"{table}.{expr_clean}"
    agg_norm = (agg or "sum").strip().lower()
    if agg_norm == "count":
        return f"COUNT({expr_clean})"
    if agg_norm == "count_distinct":
        return f"COUNT(DISTINCT {expr_clean})"
    if agg_norm in {"average", "avg"}:
        return f"AVG({expr_clean})"
    if agg_norm == "min":
        return f"MIN({expr_clean})"
    if agg_norm == "max":
        return f"MAX({expr_clean})"
    if agg_norm == "sum":
        return f"SUM({expr_clean})"
    return f"{agg_norm.upper()}({expr_clean})"


def _import_dbt_metricflow(
    text: str,
    out_root: Path | None,
    *,
    domain: str,
    owner: str,
) -> list[ImportedAdapterArtifact]:
    try:
        loaded = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed dbt MetricFlow YAML: {exc}") from exc

    merged: dict[str, Any] = {}
    semantic_models: list[dict[str, Any]] = []
    top_metrics: list[dict[str, Any]] = []
    for doc in loaded:
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ValueError("dbt MetricFlow YAML documents must be mappings.")
        if "semantic_models" in doc and isinstance(doc["semantic_models"], list):
            semantic_models.extend(doc["semantic_models"])
        elif "semantic_model" in doc and isinstance(doc["semantic_model"], dict):
            semantic_models.append(doc["semantic_model"])
        if "metrics" in doc and isinstance(doc["metrics"], list):
            top_metrics.extend(doc["metrics"])
        for k, v in doc.items():
            if k not in {"semantic_models", "semantic_model", "metrics"}:
                merged[k] = v

    if not semantic_models:
        raise ValueError("dbt MetricFlow source contains no 'semantic_models' definitions.")

    metrics_by_name: dict[str, dict[str, Any]] = {}
    for m in top_metrics:
        if isinstance(m, dict) and m.get("name"):
            metrics_by_name[str(m["name"])] = m

    artifacts: list[ImportedAdapterArtifact] = []
    for sm in semantic_models:
        if not isinstance(sm, dict) or not sm.get("name"):
            raise ValueError("Each dbt MetricFlow semantic_model must define 'name'.")
        sm_name = str(sm["name"])
        sm_meta = dict(sm.get("meta") or {})
        base_table = str(sm_meta.get("base_table") or _strip_ref(str(sm.get("model") or sm_name)))
        defaults = sm.get("defaults") or {}
        freshness_col = str(sm_meta.get("freshness_column") or defaults.get("agg_time_dimension") or "updated_at")
        sm_domain = str(sm_meta.get("domain") or domain)
        sm_owner = str(sm_meta.get("owner") or owner)

        dimensions: dict[str, dict[str, Any]] = {}
        forbidden: list[str] = []

        for ent in sm.get("entities") or []:
            if not isinstance(ent, dict) or not ent.get("name"):
                continue
            ename = str(ent["name"])
            emeta = ent.get("meta") or {}
            if _is_pii_name(ename) or emeta.get("pii"):
                forbidden.append(ename.lower())
                continue
            expr = str(emeta.get("sql") or ent.get("expr") or f"{base_table}.{ename}")
            if "." not in expr:
                expr = f"{base_table}.{expr}"
            is_rls = bool(emeta.get("rls_key", False)) or ename.lower() in _RLS_DIM_NAMES
            dim_spec: dict[str, Any] = {"sql": expr, "type": str(emeta.get("type") or "string")}
            if is_rls:
                dim_spec["rls_key"] = True
            if emeta.get("allowed_values"):
                dim_spec["allowed_values"] = list(emeta["allowed_values"])
            if ent.get("type") == "foreign" or is_rls:
                dimensions.setdefault(ename, dim_spec)

        for dim in sm.get("dimensions") or []:
            if not isinstance(dim, dict) or not dim.get("name"):
                continue
            dname = str(dim["name"])
            dmeta = dim.get("meta") or {}
            if _is_pii_name(dname) or dmeta.get("pii"):
                forbidden.append(dname.lower())
                continue
            expr = str(dmeta.get("sql") or dim.get("expr") or f"{base_table}.{dname}")
            if "." not in expr and "(" not in expr:
                expr = f"{base_table}.{expr}"
            dtype = str(dmeta.get("dtype") or dim.get("type") or "string")
            if dtype == "categorical":
                dtype = "string"
            is_rls = bool(dmeta.get("rls_key", False)) or dname.lower() in _RLS_DIM_NAMES
            dim_spec = {"sql": expr, "type": dtype}
            if is_rls:
                dim_spec["rls_key"] = True
            if dmeta.get("allowed_values"):
                dim_spec["allowed_values"] = list(dmeta["allowed_values"])
            dimensions[dname] = dim_spec

        relationships = list(sm_meta.get("relationships") or [])
        default_filters = list(sm_meta.get("default_filters") or [])

        measure_sql_map: dict[str, dict[str, Any]] = {}
        for meas in sm.get("measures") or []:
            if not isinstance(meas, dict) or not meas.get("name"):
                continue
            mname = str(meas["name"])
            mmeta = meas.get("meta") or {}
            sql_expr = str(
                mmeta.get("sql")
                or _agg_to_sql(str(meas.get("agg", "sum")), str(meas.get("expr") or "*"), base_table)
            )
            measure_sql_map[mname] = {
                "description": str(meas.get("description") or f"Measure {mname} from {sm_name}"),
                "sql": sql_expr,
                "unit": str(mmeta.get("unit") or "COUNT"),
                "requires_joins": list(mmeta.get("requires_joins") or []),
                "meta": mmeta,
            }

        ossie_metrics: dict[str, dict[str, Any]] = {}
        concept_meta_map: dict[str, dict[str, Any]] = {}

        # Match top-level metrics that belong to this semantic model's measures or explicitly reference it
        for mname, mdef in metrics_by_name.items():
            mmeta = dict(mdef.get("meta") or {})
            owner_model = mmeta.get("model")
            if owner_model and owner_model != sm_name and len(semantic_models) > 1:
                continue
            tp = mdef.get("type_params") or {}
            meas_ref = tp.get("measure")
            meas_name = meas_ref.get("name") if isinstance(meas_ref, dict) else meas_ref
            if owner_model is None and len(semantic_models) > 1 and meas_name not in measure_sql_map:
                continue

            if mmeta.get("sql"):
                sql_expr = str(mmeta["sql"])
            elif meas_name and str(meas_name) in measure_sql_map:
                sql_expr = measure_sql_map[str(meas_name)]["sql"]
            elif tp.get("expr"):
                sql_expr = str(tp["expr"])
            else:
                sql_expr = f"SUM({base_table}.{mname})"

            unit = str(mmeta.get("unit") or (measure_sql_map.get(str(meas_name), {}).get("unit")) or "UNIT")
            req_joins = list(
                mmeta.get("requires_joins")
                or (measure_sql_map.get(str(meas_name), {}).get("requires_joins"))
                or []
            )
            entry: dict[str, Any] = {
                "description": str(mdef.get("description") or f"Metric {mname}"),
                "sql": sql_expr,
                "unit": unit,
            }
            if req_joins:
                entry["requires_joins"] = req_joins
            ossie_metrics[mname] = entry
            if mmeta:
                concept_meta_map[mname] = mmeta

        if not ossie_metrics:
            for mname, minfo in measure_sql_map.items():
                entry = {
                    "description": minfo["description"],
                    "sql": minfo["sql"],
                    "unit": minfo["unit"],
                }
                if minfo["requires_joins"]:
                    entry["requires_joins"] = minfo["requires_joins"]
                ossie_metrics[mname] = entry
                if minfo["meta"]:
                    concept_meta_map[mname] = minfo["meta"]

        if not ossie_metrics:
            raise ValueError(f"dbt MetricFlow semantic_model '{sm_name}' defines no measures or metrics.")

        ossie_doc = {
            "version": "1.0",
            "standard": "apache-ossie",
            "model": sm_name,
            "domain": sm_domain,
            "owner": sm_owner,
            "base_table": base_table,
            "freshness_column": freshness_col,
            "relationships": relationships,
            "dimensions": dimensions,
            "default_filters": default_filters,
            "metrics": ossie_metrics,
        }
        metrics_with_meta = {
            k: {**v, "_concept_meta": concept_meta_map.get(k, {})} for k, v in ossie_metrics.items()
        }
        concept_specs = _default_concept_specs(
            model_name=sm_name,
            metrics=metrics_with_meta,
            forbidden_fields=forbidden,
            model_meta=sm_meta,
        )
        artifacts.append(
            _materialize_ossie_and_okf(
                fmt="dbt_metricflow",
                model_dict=ossie_doc,
                concept_specs=concept_specs,
                out_root=out_root,
                domain=sm_domain,
                owner=sm_owner,
            )
        )
    return artifacts


def _export_dbt_metricflow(model: OssieModel, concepts: list[OKFConcept] | None = None) -> str:
    concept_by_metric = {c.ossie_metric: c for c in (concepts or [])}
    first_concept = concepts[0] if concepts else None

    sm_meta: dict[str, Any] = {
        "domain": model.domain,
        "owner": model.owner,
        "base_table": model.base_table,
        "freshness_column": model.freshness_column,
        "relationships": [
            {
                "name": r.name,
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            }
            for r in model.relationships.values()
        ],
        "default_filters": [{"name": f.name, "sql": f.sql} for f in model.default_filters],
    }
    if first_concept is not None:
        sm_meta.update(
            {
                "allowed_roles": list(first_concept.allowed_roles),
                "forbidden_fields": list(first_concept.forbidden_fields),
                "max_staleness_hours": first_concept.max_staleness_hours,
                "epistemic_class": first_concept.epistemic_class,
                "execution_boundary": first_concept.execution_boundary,
                "action_boundary": first_concept.action_boundary,
            }
        )
    if concepts:
        sm_meta["concepts"] = [
            {
                "concept_id": c.concept_id,
                "title": c.title,
                "ossie_metric": c.ossie_metric,
                "allowed_roles": list(c.allowed_roles),
                "forbidden_fields": list(c.forbidden_fields),
                "max_staleness_hours": c.max_staleness_hours,
                "epistemic_class": c.epistemic_class,
                "execution_boundary": c.execution_boundary,
                "action_boundary": c.action_boundary,
            }
            for c in concepts
        ]

    mf_dimensions = []
    for d in model.dimensions.values():
        d_meta: dict[str, Any] = {"sql": d.sql, "dtype": d.dtype, "rls_key": d.rls_key}
        if d.allowed_values:
            d_meta["allowed_values"] = list(d.allowed_values)
        mf_dimensions.append(
            {
                "name": d.name,
                "type": "time" if d.dtype in {"date", "timestamp", "datetime"} else "categorical",
                "expr": d.sql,
                "meta": d_meta,
            }
        )

    mf_measures = []
    mf_metrics = []
    for m in model.metrics.values():
        c = concept_by_metric.get(m.name)
        m_meta: dict[str, Any] = {
            "model": model.model_name,
            "sql": m.sql,
            "unit": m.unit,
            "requires_joins": list(m.requires_joins),
        }
        if c is not None:
            m_meta.update(
                {
                    "concept_id": c.concept_id,
                    "title": c.title,
                    "allowed_roles": list(c.allowed_roles),
                    "forbidden_fields": list(c.forbidden_fields),
                    "max_staleness_hours": c.max_staleness_hours,
                    "epistemic_class": c.epistemic_class,
                    "execution_boundary": c.execution_boundary,
                    "action_boundary": c.action_boundary,
                }
            )
        mf_measures.append(
            {
                "name": f"{m.name}_measure",
                "description": m.description,
                "agg": "sum",
                "expr": m.sql,
                "meta": m_meta,
            }
        )
        mf_metrics.append(
            {
                "name": m.name,
                "description": m.description,
                "type": "simple",
                "label": m.name.replace("_", " ").title(),
                "type_params": {"measure": f"{m.name}_measure"},
                "meta": m_meta,
            }
        )

    doc = {
        "semantic_models": [
            {
                "name": model.model_name,
                "model": f"ref('{model.base_table}')",
                "defaults": {"agg_time_dimension": model.freshness_column},
                "entities": [{"name": model.base_table, "type": "primary"}],
                "dimensions": mf_dimensions,
                "measures": mf_measures,
                "meta": sm_meta,
            }
        ],
        "metrics": mf_metrics,
    }
    return yaml.safe_dump(doc, sort_keys=False)


# ---------------------------------------------------------------------------
# 2. Pure-Python LookML Tokenizer & Recursive Block Parser / Emitter
# ---------------------------------------------------------------------------


def _parse_lookml_blocks(text: str) -> dict[str, Any]:
    """Pure-Python recursive brace/block tokenizer & parser for LookML.

    Supports `view:`, `explore:`, `dimension:`, `dimension_group:`, `measure:`,
    `filter:`, `join:`, `;;`-terminated SQL properties, bracketed lists, quoted
    strings, and `# @ossie-meta: <json>` metadata comments.
    """
    n = len(text)

    def _skip_ws(pos: int) -> int:
        while pos < n and text[pos].isspace():
            pos += 1
        return pos

    def _read_quoted(pos: int) -> tuple[str, int]:
        pos += 1  # skip opening "
        buf: list[str] = []
        while pos < n:
            ch = text[pos]
            if ch == "\\" and pos + 1 < n:
                buf.append(text[pos + 1])
                pos += 2
                continue
            if ch == '"':
                return "".join(buf), pos + 1
            buf.append(ch)
            pos += 1
        raise ValueError("Unterminated double-quoted string in LookML.")

    def _read_list(pos: int) -> tuple[list[str], int]:
        pos += 1  # skip [
        items: list[str] = []
        while pos < n:
            pos = _skip_ws(pos)
            if pos >= n:
                raise ValueError("Unterminated '[' list in LookML.")
            if text[pos] == "]":
                return items, pos + 1
            if text[pos] == '"':
                val, pos = _read_quoted(pos)
                items.append(val)
            else:
                start = pos
                while pos < n and text[pos] not in ",]":
                    pos += 1
                tok = text[start:pos].strip()
                if tok:
                    items.append(tok)
            pos = _skip_ws(pos)
            if pos < n and text[pos] == ",":
                pos += 1
        raise ValueError("Unterminated '[' list in LookML.")

    _LOOKML_SQL_KEYS = frozenset(
        {
            "sql",
            "sql_table_name",
            "sql_on",
            "sql_always_where",
            "sql_distinct_key",
            "sql_trigger_value",
            "html",
            "expression",
        }
    )

    def _read_sql_terminated(pos: int, key: str) -> tuple[str, int]:
        start = pos
        in_single = False
        in_double = False
        while pos < n:
            ch = text[pos]
            if in_single:
                if ch == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if ch == "'" and pos + 1 < n and text[pos + 1] == "'":
                    pos += 2
                    continue
                if ch == "'":
                    in_single = False
                pos += 1
                continue
            if in_double:
                if ch == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if ch == '"':
                    in_double = False
                pos += 1
                continue
            if ch == "'":
                in_single = True
                pos += 1
                continue
            if ch == '"':
                in_double = True
                pos += 1
                continue
            if text[pos : pos + 2] == ";;":
                return text[start:pos].strip(), pos + 2
            pos += 1
        raise ValueError(f"Missing ';;' terminator for LookML '{key}:' near offset {start}.")

    def _parse_block(pos: int, top_level: bool = False) -> tuple[dict[str, Any], int]:
        node: dict[str, Any] = {
            "blocks": [],
            "props": {},
            "meta": {},
        }
        pending_meta: dict[str, Any] = {}

        while pos < n:
            pos = _skip_ws(pos)
            if pos >= n:
                break

            if text[pos] == "}":
                if top_level:
                    raise ValueError("Unexpected '}' at top level of LookML.")
                return node, pos + 1

            if text[pos] == "#":
                eol = text.find("\n", pos)
                if eol == -1:
                    eol = n
                comment = text[pos + 1 : eol].strip()
                if comment.startswith("@ossie-meta:"):
                    raw_json = comment[len("@ossie-meta:") :].strip()
                    try:
                        parsed_meta = json.loads(raw_json)
                        if isinstance(parsed_meta, dict):
                            pending_meta.update(parsed_meta)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Malformed @ossie-meta JSON in LookML: {exc}") from exc
                pos = eol + 1
                continue

            # Expect `<key>: ...`
            colon = text.find(":", pos)
            if colon == -1:
                raise ValueError(f"Expected ':' in LookML near offset {pos}.")
            key = text[pos:colon].strip()
            if not key or not re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", key):
                raise ValueError(f"Invalid LookML identifier '{key}' near offset {pos}.")
            pos = _skip_ws(colon + 1)

            if pos >= n:
                raise ValueError(f"Unexpected EOF after '{key}:' in LookML.")

            # Case 1: `;;`-terminated SQL/expression property (must precede block '{' heuristics)
            if key.startswith("sql") or key in _LOOKML_SQL_KEYS:
                if pending_meta:
                    node["meta"].update(pending_meta)
                    pending_meta = {}
                val, pos = _read_sql_terminated(pos, key)
                node["props"][key] = val
                continue

            # Case 2: Block `<type>: <name> { ... }` or `<type>: { ... }`
            if key in {"view", "explore", "dimension", "dimension_group", "measure", "filter", "join"} or (
                re.match(r"^[a-zA-Z0-9_]+", text[pos:]) and "{" in text[pos : text.find("\n", pos) if text.find("\n", pos) != -1 else n]
            ):
                # Read optional block name before `{`
                brace_pos = text.find("{", pos)
                if brace_pos == -1:
                    raise ValueError(f"Expected '{{' for LookML block '{key}' near offset {pos}.")
                name_part = text[pos:brace_pos].strip()
                if name_part.startswith('"') and name_part.endswith('"'):
                    name_part = name_part[1:-1]
                child, pos = _parse_block(brace_pos + 1, top_level=False)
                child["type"] = key
                child["name"] = name_part
                if pending_meta:
                    merged_meta = dict(pending_meta)
                    merged_meta.update(child["meta"])
                    child["meta"] = merged_meta
                    pending_meta = {}
                node["blocks"].append(child)
                continue

            # Attach any pending @ossie-meta to current block if not consumed by a child block
            if pending_meta:
                node["meta"].update(pending_meta)
                pending_meta = {}

            # Case 3: Quoted string value
            if text[pos] == '"':
                val, pos = _read_quoted(pos)
                node["props"][key] = val
                continue

            # Case 4: Bracketed list value
            if text[pos] == "[":
                val_list, pos = _read_list(pos)
                node["props"][key] = val_list
                continue

            # Case 5: Bare scalar value until whitespace/newline/`}`/`#`
            start = pos
            while pos < n and text[pos] not in "\r\n}#":
                pos += 1
            node["props"][key] = text[start:pos].strip()

        if not top_level:
            raise ValueError("Unclosed '{' block in LookML.")
        if pending_meta:
            node["meta"].update(pending_meta)
        return node, pos

    parsed, _ = _parse_block(0, top_level=True)
    return parsed


def _clean_lookml_sql(sql_expr: str, base_table: str) -> str:
    cleaned = sql_expr.strip()
    cleaned = cleaned.replace("${TABLE}.", f"{base_table}.")
    cleaned = re.sub(r"\$\{([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\}", r"\1.\2", cleaned)
    return cleaned


def _lookml_measure_to_sql(mtype: str, sql_expr: str, base_table: str) -> str:
    mtype_norm = (mtype or "number").strip().lower()
    cleaned = _clean_lookml_sql(sql_expr, base_table) if sql_expr else "*"
    if mtype_norm == "count":
        return f"COUNT({cleaned})" if cleaned != "*" else "COUNT(*)"
    if mtype_norm == "count_distinct":
        return f"COUNT(DISTINCT {cleaned})"
    if mtype_norm == "sum":
        return f"SUM({cleaned})"
    if mtype_norm in {"average", "avg"}:
        return f"AVG({cleaned})"
    if mtype_norm == "min":
        return f"MIN({cleaned})"
    if mtype_norm == "max":
        return f"MAX({cleaned})"
    return cleaned


def _import_lookml(
    text: str,
    out_root: Path | None,
    *,
    domain: str,
    owner: str,
) -> list[ImportedAdapterArtifact]:
    ast = _parse_lookml_blocks(text)
    views = [b for b in ast["blocks"] if b["type"] == "view"]
    explores = [b for b in ast["blocks"] if b["type"] == "explore"]
    if not views:
        raise ValueError("LookML source must define at least one 'view:' block.")

    explore_by_name = {e["name"]: e for e in explores}
    artifacts: list[ImportedAdapterArtifact] = []

    for view in views:
        vname = str(view["name"])
        vmeta = dict(ast.get("meta") or {})
        vmeta.update(view.get("meta") or {})
        props = view.get("props") or {}
        base_table = str(vmeta.get("base_table") or props.get("sql_table_name") or vname)
        freshness_col = str(vmeta.get("freshness_column") or "updated_at")
        vdomain = str(vmeta.get("domain") or domain)
        vowner = str(vmeta.get("owner") or owner)

        dimensions: dict[str, dict[str, Any]] = {}
        metrics: dict[str, dict[str, Any]] = {}
        concept_meta_map: dict[str, dict[str, Any]] = {}
        forbidden: list[str] = []

        for child in view["blocks"]:
            ctype = child["type"]
            cname = str(child["name"])
            cprops = child.get("props") or {}
            cmeta = dict(child.get("meta") or {})

            if ctype in {"dimension", "dimension_group"}:
                if _is_pii_name(cname) or cmeta.get("pii") or str(cprops.get("hidden", "")).lower() == "yes" and _is_pii_name(cname):
                    forbidden.append(cname.lower())
                    continue
                if cname in {"updated_at", "loaded_at", "ingested_at"} and not cmeta.get("as_dimension"):
                    freshness_col = cname
                    continue
                sql_raw = str(cmeta.get("sql") or _clean_lookml_sql(str(cprops.get("sql") or f"{base_table}.{cname}"), base_table))
                dtype = str(cmeta.get("dtype") or cprops.get("type") or "string")
                is_rls = bool(cmeta.get("rls_key", False)) or cname.lower() in _RLS_DIM_NAMES
                dim_entry: dict[str, Any] = {"sql": sql_raw, "type": dtype}
                if is_rls:
                    dim_entry["rls_key"] = True
                allowed_vals = cmeta.get("allowed_values") or cprops.get("allowed_values")
                if allowed_vals:
                    dim_entry["allowed_values"] = list(allowed_vals)
                dimensions[cname] = dim_entry

            elif ctype == "measure":
                sql_expr = str(
                    cmeta.get("raw_sql")
                    or cmeta.get("sql")
                    or _lookml_measure_to_sql(
                        str(cprops.get("type") or "number"),
                        str(cprops.get("sql") or "*"),
                        base_table,
                    )
                )
                unit = str(cmeta.get("unit") or cprops.get("value_format_name") or "UNIT").upper()
                m_entry: dict[str, Any] = {
                    "description": str(cprops.get("description") or f"LookML measure {cname}"),
                    "sql": sql_expr,
                    "unit": unit,
                }
                if cmeta.get("requires_joins"):
                    m_entry["requires_joins"] = list(cmeta["requires_joins"])
                metrics[cname] = m_entry
                if cmeta:
                    concept_meta_map[cname] = cmeta

        relationships: list[dict[str, Any]] = list(vmeta.get("relationships") or [])
        default_filters: list[dict[str, Any]] = list(vmeta.get("default_filters") or [])

        # Parse explore joins & sql_always_where if matching explore exists
        explore = explore_by_name.get(vname) or (explores[0] if len(views) == 1 and explores else None)
        if explore is not None:
            emeta = explore.get("meta") or {}
            eprops = explore.get("props") or {}
            if not relationships:
                for jb in explore["blocks"]:
                    if jb["type"] == "join":
                        jmeta = jb.get("meta") or {}
                        jprops = jb.get("props") or {}
                        if jmeta.get("from_table") and jmeta.get("to_table"):
                            relationships.append(
                                {
                                    "name": str(jb["name"]),
                                    "from_table": str(jmeta["from_table"]),
                                    "from_column": str(jmeta["from_column"]),
                                    "to_table": str(jmeta["to_table"]),
                                    "to_column": str(jmeta["to_column"]),
                                    "join_type": str(jmeta.get("join_type") or jprops.get("type") or "INNER").upper(),
                                }
                            )
                        else:
                            sql_on = _clean_lookml_sql(str(jprops.get("sql_on") or ""), base_table)
                            m_on = re.search(
                                r"([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)",
                                sql_on,
                            )
                            if m_on:
                                relationships.append(
                                    {
                                        "name": str(jb["name"]),
                                        "from_table": m_on.group(1),
                                        "from_column": m_on.group(2),
                                        "to_table": m_on.group(3),
                                        "to_column": m_on.group(4),
                                        "join_type": str(jprops.get("type") or "INNER").upper(),
                                    }
                                )
            if not default_filters and emeta.get("default_filters"):
                default_filters = list(emeta["default_filters"])
            elif not default_filters and eprops.get("sql_always_where"):
                raw_where = _clean_lookml_sql(str(eprops["sql_always_where"]), base_table)
                for idx, part in enumerate(re.split(r"\s+AND\s+", raw_where, flags=re.IGNORECASE), start=1):
                    part_clean = part.strip().strip("()")
                    if part_clean:
                        default_filters.append({"name": f"lookml_filter_{idx}", "sql": part_clean})

        if not metrics:
            raise ValueError(f"LookML view '{vname}' defines no 'measure:' blocks.")

        ossie_doc = {
            "version": "1.0",
            "standard": "apache-ossie",
            "model": vname,
            "domain": vdomain,
            "owner": vowner,
            "base_table": base_table,
            "freshness_column": freshness_col,
            "relationships": relationships,
            "dimensions": dimensions,
            "default_filters": default_filters,
            "metrics": metrics,
        }
        metrics_with_meta = {k: {**v, "_concept_meta": concept_meta_map.get(k, {})} for k, v in metrics.items()}
        concept_specs = _default_concept_specs(
            model_name=vname,
            metrics=metrics_with_meta,
            forbidden_fields=forbidden,
            model_meta=vmeta,
        )
        artifacts.append(
            _materialize_ossie_and_okf(
                fmt="lookml",
                model_dict=ossie_doc,
                concept_specs=concept_specs,
                out_root=out_root,
                domain=vdomain,
                owner=vowner,
            )
        )
    return artifacts


def _export_lookml(model: OssieModel, concepts: list[OKFConcept] | None = None) -> str:
    concept_by_metric = {c.ossie_metric: c for c in (concepts or [])}
    first_concept = concepts[0] if concepts else None

    vmeta: dict[str, Any] = {
        "domain": model.domain,
        "owner": model.owner,
        "base_table": model.base_table,
        "freshness_column": model.freshness_column,
        "relationships": [
            {
                "name": r.name,
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            }
            for r in model.relationships.values()
        ],
        "default_filters": [{"name": f.name, "sql": f.sql} for f in model.default_filters],
    }
    if first_concept is not None:
        vmeta.update(
            {
                "allowed_roles": list(first_concept.allowed_roles),
                "forbidden_fields": list(first_concept.forbidden_fields),
                "max_staleness_hours": first_concept.max_staleness_hours,
                "epistemic_class": first_concept.epistemic_class,
                "execution_boundary": first_concept.execution_boundary,
                "action_boundary": first_concept.action_boundary,
            }
        )
    if concepts:
        vmeta["concepts"] = [
            {
                "concept_id": c.concept_id,
                "title": c.title,
                "ossie_metric": c.ossie_metric,
                "allowed_roles": list(c.allowed_roles),
                "forbidden_fields": list(c.forbidden_fields),
                "max_staleness_hours": c.max_staleness_hours,
                "epistemic_class": c.epistemic_class,
                "execution_boundary": c.execution_boundary,
                "action_boundary": c.action_boundary,
            }
            for c in concepts
        ]

    lines = [
        f"view: {model.model_name} {{",
        f"  # @ossie-meta: {json.dumps(vmeta, sort_keys=True)}",
        f"  sql_table_name: {model.base_table} ;;",
        "",
    ]

    for d in model.dimensions.values():
        dmeta: dict[str, Any] = {"sql": d.sql, "dtype": d.dtype, "rls_key": d.rls_key}
        if d.allowed_values:
            dmeta["allowed_values"] = list(d.allowed_values)
        lines.append(f"  dimension: {d.name} {{")
        lines.append(f"    # @ossie-meta: {json.dumps(dmeta, sort_keys=True)}")
        lines.append(f"    type: {d.dtype}")
        lines.append(f"    sql: {d.sql} ;;")
        if d.allowed_values:
            vals = ", ".join(json.dumps(v) for v in d.allowed_values)
            lines.append(f"    allowed_values: [{vals}]")
        lines.append("  }")
        lines.append("")

    for m in model.metrics.values():
        c = concept_by_metric.get(m.name)
        mmeta: dict[str, Any] = {
            "raw_sql": m.sql,
            "unit": m.unit,
            "requires_joins": list(m.requires_joins),
        }
        if c is not None:
            mmeta.update(
                {
                    "concept_id": c.concept_id,
                    "title": c.title,
                    "allowed_roles": list(c.allowed_roles),
                    "forbidden_fields": list(c.forbidden_fields),
                    "max_staleness_hours": c.max_staleness_hours,
                    "epistemic_class": c.epistemic_class,
                    "execution_boundary": c.execution_boundary,
                    "action_boundary": c.action_boundary,
                }
            )
        lines.append(f"  measure: {m.name} {{")
        lines.append(f"    # @ossie-meta: {json.dumps(mmeta, sort_keys=True)}")
        lines.append("    type: number")
        lines.append(f"    description: {json.dumps(m.description)}")
        lines.append(f"    sql: {m.sql} ;;")
        lines.append("  }")
        lines.append("")

    lines.append("}")

    if model.relationships or model.default_filters:
        lines.append("")
        lines.append(f"explore: {model.model_name} {{")
        lines.append(
            f"  # @ossie-meta: {json.dumps({'default_filters': [{'name': f.name, 'sql': f.sql} for f in model.default_filters]}, sort_keys=True)}"
        )
        if model.default_filters:
            where_expr = " AND ".join(f"({f.sql})" for f in model.default_filters)
            lines.append(f"  sql_always_where: {where_expr} ;;")
        for r in model.relationships.values():
            rmeta = {
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            }
            lines.append(f"  join: {r.name} {{")
            lines.append(f"    # @ossie-meta: {json.dumps(rmeta, sort_keys=True)}")
            lines.append(f"    type: {r.join_type.lower()}")
            lines.append(f"    sql_on: {r.from_table}.{r.from_column} = {r.to_table}.{r.to_column} ;;")
            lines.append("  }")
        lines.append("}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 3. Cube Schema Adapter (YAML / JSON)
# ---------------------------------------------------------------------------


def _clean_cube_sql(expr: str, base_table: str) -> str:
    cleaned = expr.strip()
    cleaned = cleaned.replace("{CUBE}.", f"{base_table}.")
    cleaned = re.sub(r"\{([a-zA-Z0-9_]+)\}\.", r"\1.", cleaned)
    return cleaned


def _cube_measure_to_sql(mtype: str, sql_expr: str, base_table: str) -> str:
    mtype_norm = (mtype or "number").strip().lower()
    cleaned = _clean_cube_sql(sql_expr, base_table) if sql_expr else "*"
    if cleaned != "*" and "." not in cleaned and "(" not in cleaned:
        cleaned = f"{base_table}.{cleaned}"
    if mtype_norm == "count":
        return "COUNT(*)" if cleaned == "*" else f"COUNT({cleaned})"
    if mtype_norm == "count_distinct":
        return f"COUNT(DISTINCT {cleaned})"
    if mtype_norm == "sum":
        return f"SUM({cleaned})"
    if mtype_norm == "avg":
        return f"AVG({cleaned})"
    if mtype_norm == "min":
        return f"MIN({cleaned})"
    if mtype_norm == "max":
        return f"MAX({cleaned})"
    return cleaned


def _import_cube(
    text: str,
    out_root: Path | None,
    *,
    domain: str,
    owner: str,
) -> list[ImportedAdapterArtifact]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed Cube YAML/JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Cube schema must decode to a mapping.")

    raw_cubes = data.get("cubes")
    cube_list: list[dict[str, Any]] = []
    if isinstance(raw_cubes, list):
        cube_list = [dict(c) for c in raw_cubes if isinstance(c, dict)]
    elif isinstance(raw_cubes, dict):
        for cname, cbody in raw_cubes.items():
            if isinstance(cbody, dict):
                entry = dict(cbody)
                entry.setdefault("name", cname)
                cube_list.append(entry)
    elif data.get("name") and (data.get("measures") or data.get("dimensions")):
        cube_list = [data]

    if not cube_list:
        raise ValueError("Cube source defines no 'cubes' entries.")

    artifacts: list[ImportedAdapterArtifact] = []
    for cube in cube_list:
        cname = str(cube.get("name") or "")
        if not cname:
            raise ValueError("Every Cube definition requires 'name'.")
        cmeta = dict(cube.get("meta") or {})
        base_table = str(cmeta.get("base_table") or cube.get("sql_table") or cube.get("sql") or cname)
        freshness_col = str(cmeta.get("freshness_column") or "updated_at")
        cdomain = str(cmeta.get("domain") or domain)
        cowner = str(cmeta.get("owner") or owner)

        dimensions: dict[str, dict[str, Any]] = {}
        forbidden: list[str] = []
        raw_dims = cube.get("dimensions") or []
        dim_items: list[dict[str, Any]] = []
        if isinstance(raw_dims, list):
            dim_items = [dict(d) for d in raw_dims if isinstance(d, dict)]
        elif isinstance(raw_dims, dict):
            for dname, dbody in raw_dims.items():
                if isinstance(dbody, dict):
                    d_entry = dict(dbody)
                    d_entry.setdefault("name", dname)
                    dim_items.append(d_entry)

        for dim in dim_items:
            dname = str(dim.get("name") or "")
            if not dname:
                continue
            dmeta = dict(dim.get("meta") or {})
            if _is_pii_name(dname) or dmeta.get("pii"):
                forbidden.append(dname.lower())
                continue
            sql_expr = str(dmeta.get("sql") or _clean_cube_sql(str(dim.get("sql") or f"{base_table}.{dname}"), base_table))
            if "." not in sql_expr and "(" not in sql_expr:
                sql_expr = f"{base_table}.{sql_expr}"
            dtype = str(dmeta.get("dtype") or dim.get("type") or "string")
            is_rls = bool(dmeta.get("rls_key", False)) or dname.lower() in _RLS_DIM_NAMES
            dspec: dict[str, Any] = {"sql": sql_expr, "type": dtype}
            if is_rls:
                dspec["rls_key"] = True
            if dmeta.get("allowed_values"):
                dspec["allowed_values"] = list(dmeta["allowed_values"])
            dimensions[dname] = dspec

        relationships = list(cmeta.get("relationships") or [])
        if not relationships:
            raw_joins = cube.get("joins") or []
            join_items: list[dict[str, Any]] = []
            if isinstance(raw_joins, list):
                join_items = [dict(j) for j in raw_joins if isinstance(j, dict)]
            elif isinstance(raw_joins, dict):
                for jname, jbody in raw_joins.items():
                    if isinstance(jbody, dict):
                        j_entry = dict(jbody)
                        j_entry.setdefault("name", jname)
                        join_items.append(j_entry)
            for jb in join_items:
                jmeta = jb.get("meta") or {}
                if jmeta.get("from_table") and jmeta.get("to_table"):
                    relationships.append(
                        {
                            "name": str(jb["name"]),
                            "from_table": str(jmeta["from_table"]),
                            "from_column": str(jmeta["from_column"]),
                            "to_table": str(jmeta["to_table"]),
                            "to_column": str(jmeta["to_column"]),
                            "join_type": str(jmeta.get("join_type") or "INNER").upper(),
                        }
                    )
                else:
                    jsql = _clean_cube_sql(str(jb.get("sql") or ""), base_table)
                    m_on = re.search(
                        r"([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)",
                        jsql,
                    )
                    if m_on:
                        relationships.append(
                            {
                                "name": str(jb["name"]),
                                "from_table": m_on.group(1),
                                "from_column": m_on.group(2),
                                "to_table": m_on.group(3),
                                "to_column": m_on.group(4),
                                "join_type": "INNER",
                            }
                        )

        default_filters = list(cmeta.get("default_filters") or [])
        if not default_filters and isinstance(cube.get("segments"), list):
            for seg in cube["segments"]:
                if isinstance(seg, dict) and seg.get("name") and seg.get("sql"):
                    default_filters.append(
                        {"name": str(seg["name"]), "sql": _clean_cube_sql(str(seg["sql"]), base_table)}
                    )

        metrics: dict[str, dict[str, Any]] = {}
        concept_meta_map: dict[str, dict[str, Any]] = {}
        raw_measures = cube.get("measures") or []
        meas_items: list[dict[str, Any]] = []
        if isinstance(raw_measures, list):
            meas_items = [dict(m) for m in raw_measures if isinstance(m, dict)]
        elif isinstance(raw_measures, dict):
            for mname, mbody in raw_measures.items():
                if isinstance(mbody, dict):
                    m_entry = dict(mbody)
                    m_entry.setdefault("name", mname)
                    meas_items.append(m_entry)

        for meas in meas_items:
            mname = str(meas.get("name") or "")
            if not mname:
                continue
            mmeta = dict(meas.get("meta") or {})
            sql_expr = str(
                mmeta.get("raw_sql")
                or mmeta.get("sql")
                or _cube_measure_to_sql(str(meas.get("type") or "number"), str(meas.get("sql") or "*"), base_table)
            )
            entry: dict[str, Any] = {
                "description": str(meas.get("description") or f"Cube measure {mname}"),
                "sql": sql_expr,
                "unit": str(mmeta.get("unit") or "UNIT"),
            }
            if mmeta.get("requires_joins"):
                entry["requires_joins"] = list(mmeta["requires_joins"])
            metrics[mname] = entry
            if mmeta:
                concept_meta_map[mname] = mmeta

        if not metrics:
            raise ValueError(f"Cube '{cname}' defines no 'measures'.")

        ossie_doc = {
            "version": "1.0",
            "standard": "apache-ossie",
            "model": cname,
            "domain": cdomain,
            "owner": cowner,
            "base_table": base_table,
            "freshness_column": freshness_col,
            "relationships": relationships,
            "dimensions": dimensions,
            "default_filters": default_filters,
            "metrics": metrics,
        }
        metrics_with_meta = {k: {**v, "_concept_meta": concept_meta_map.get(k, {})} for k, v in metrics.items()}
        concept_specs = _default_concept_specs(
            model_name=cname,
            metrics=metrics_with_meta,
            forbidden_fields=forbidden,
            model_meta=cmeta,
        )
        artifacts.append(
            _materialize_ossie_and_okf(
                fmt="cube",
                model_dict=ossie_doc,
                concept_specs=concept_specs,
                out_root=out_root,
                domain=cdomain,
                owner=cowner,
            )
        )
    return artifacts


def _export_cube(model: OssieModel, concepts: list[OKFConcept] | None = None) -> str:
    concept_by_metric = {c.ossie_metric: c for c in (concepts or [])}
    first_concept = concepts[0] if concepts else None

    cmeta: dict[str, Any] = {
        "domain": model.domain,
        "owner": model.owner,
        "base_table": model.base_table,
        "freshness_column": model.freshness_column,
        "relationships": [
            {
                "name": r.name,
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            }
            for r in model.relationships.values()
        ],
        "default_filters": [{"name": f.name, "sql": f.sql} for f in model.default_filters],
    }
    if first_concept is not None:
        cmeta.update(
            {
                "allowed_roles": list(first_concept.allowed_roles),
                "forbidden_fields": list(first_concept.forbidden_fields),
                "max_staleness_hours": first_concept.max_staleness_hours,
                "epistemic_class": first_concept.epistemic_class,
                "execution_boundary": first_concept.execution_boundary,
                "action_boundary": first_concept.action_boundary,
            }
        )
    if concepts:
        cmeta["concepts"] = [
            {
                "concept_id": c.concept_id,
                "title": c.title,
                "ossie_metric": c.ossie_metric,
                "allowed_roles": list(c.allowed_roles),
                "forbidden_fields": list(c.forbidden_fields),
                "max_staleness_hours": c.max_staleness_hours,
                "epistemic_class": c.epistemic_class,
                "execution_boundary": c.execution_boundary,
                "action_boundary": c.action_boundary,
            }
            for c in concepts
        ]

    cube_joins = [
        {
            "name": r.name,
            "relationship": "many_to_one",
            "sql": f"{r.from_table}.{r.from_column} = {r.to_table}.{r.to_column}",
            "meta": {
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            },
        }
        for r in model.relationships.values()
    ]

    cube_dims = []
    for d in model.dimensions.values():
        dmeta: dict[str, Any] = {"sql": d.sql, "dtype": d.dtype, "rls_key": d.rls_key}
        if d.allowed_values:
            dmeta["allowed_values"] = list(d.allowed_values)
        cube_dims.append(
            {
                "name": d.name,
                "sql": d.sql,
                "type": d.dtype,
                "meta": dmeta,
            }
        )

    cube_measures = []
    for m in model.metrics.values():
        c = concept_by_metric.get(m.name)
        mmeta: dict[str, Any] = {
            "raw_sql": m.sql,
            "unit": m.unit,
            "requires_joins": list(m.requires_joins),
        }
        if c is not None:
            mmeta.update(
                {
                    "concept_id": c.concept_id,
                    "title": c.title,
                    "allowed_roles": list(c.allowed_roles),
                    "forbidden_fields": list(c.forbidden_fields),
                    "max_staleness_hours": c.max_staleness_hours,
                    "epistemic_class": c.epistemic_class,
                    "execution_boundary": c.execution_boundary,
                    "action_boundary": c.action_boundary,
                }
            )
        cube_measures.append(
            {
                "name": m.name,
                "type": "number",
                "sql": m.sql,
                "description": m.description,
                "meta": mmeta,
            }
        )

    doc = {
        "cubes": [
            {
                "name": model.model_name,
                "sql_table": model.base_table,
                "joins": cube_joins,
                "dimensions": cube_dims,
                "measures": cube_measures,
                "segments": [{"name": f.name, "sql": f.sql} for f in model.default_filters],
                "meta": cmeta,
            }
        ]
    }
    return yaml.safe_dump(doc, sort_keys=False)


# ---------------------------------------------------------------------------
# 4. Pure-Python Snowflake Semantic View DDL Parser & Emitter
# ---------------------------------------------------------------------------


def _split_top_level_commas(body: str) -> list[str]:
    """Split a DDL clause body on top-level commas, respecting quotes & nested parens."""
    items: list[str] = []
    depth = 0
    in_quote = False
    start = 0
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if in_quote:
            if ch == "'" and i + 1 < n and body[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_quote = False
            i += 1
            continue
        if ch == "'":
            in_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced ')' inside Snowflake Semantic View DDL clause.")
        elif ch == "," and depth == 0:
            item = body[start:i].strip()
            if item:
                items.append(item)
            start = i + 1
        i += 1
    if in_quote or depth != 0:
        raise ValueError("Unterminated string or parentheses in Snowflake Semantic View DDL clause.")
    tail = body[start:].strip()
    if tail:
        items.append(tail)
    return items


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    in_quote = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_quote = False
            i += 1
            continue
        if ch == "'":
            in_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("Unclosed '(' in Snowflake Semantic View DDL.")


def _read_sql_quoted(text: str, quote_idx: int) -> tuple[str, int]:
    i = quote_idx + 1
    n = len(text)
    buf: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "'" and i + 1 < n and text[i + 1] == "'":
            buf.append("'")
            i += 2
            continue
        if ch == "'":
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    raise ValueError("Unterminated SQL single-quoted string in Snowflake Semantic View DDL.")


def _extract_comment_and_meta(item_text: str) -> tuple[str, str | None, dict[str, Any]]:
    """Strip trailing `COMMENT = '...'` outside parens and decode `ossie_meta:<json>`."""
    depth = 0
    in_quote = False
    n = len(item_text)
    i = 0
    comment_start = -1
    while i < n:
        ch = item_text[i]
        if in_quote:
            if ch == "'" and i + 1 < n and item_text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_quote = False
            i += 1
            continue
        if ch == "'":
            in_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and item_text[i : i + 7].upper() == "COMMENT":
            # Ensure word boundary before COMMENT
            if (i == 0 or item_text[i - 1].isspace() or item_text[i - 1] == ")") and re.match(
                r"COMMENT\s*=\s*'", item_text[i:], re.IGNORECASE
            ):
                comment_start = i
                break
        i += 1

    if comment_start == -1:
        return item_text.strip(), None, {}

    before = item_text[:comment_start].strip()
    m_eq = re.match(r"COMMENT\s*=\s*", item_text[comment_start:], re.IGNORECASE)
    assert m_eq is not None
    q_idx = comment_start + m_eq.end()
    comment_val, _ = _read_sql_quoted(item_text, q_idx)
    meta: dict[str, Any] = {}
    if comment_val.startswith("ossie_meta:"):
        raw_json = comment_val[len("ossie_meta:") :].strip()
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                meta = parsed
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed ossie_meta JSON in Snowflake SV COMMENT: {exc}") from exc
    return before, comment_val, meta


def _parse_snowflake_sv_ddl(text: str) -> dict[str, Any]:
    header_m = re.match(
        r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?SEMANTIC\s+VIEW\s+([a-zA-Z_][a-zA-Z0-9_\.]*)\s*",
        text,
        re.IGNORECASE,
    )
    if not header_m:
        raise ValueError("Invalid Snowflake Semantic View DDL: missing 'CREATE [OR REPLACE] SEMANTIC VIEW <name>'.")

    view_name = header_m.group(1).split(".")[-1]
    pos = header_m.end()
    n = len(text)
    clauses: dict[str, list[str]] = {
        "TABLES": [],
        "RELATIONSHIPS": [],
        "DIMENSIONS": [],
        "METRICS": [],
        "FACTS": [],
    }
    view_comment: str | None = None
    view_meta: dict[str, Any] = {}

    while pos < n:
        while pos < n and (text[pos].isspace() or text[pos] == ";"):
            pos += 1
        if pos >= n:
            break

        # Check COMMENT = '...'
        if re.match(r"COMMENT\s*=\s*'", text[pos:], re.IGNORECASE):
            m_eq = re.match(r"COMMENT\s*=\s*", text[pos:], re.IGNORECASE)
            assert m_eq is not None
            q_idx = pos + m_eq.end()
            view_comment, pos = _read_sql_quoted(text, q_idx)
            if view_comment.startswith("ossie_meta:"):
                raw_json = view_comment[len("ossie_meta:") :].strip()
                try:
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, dict):
                        view_meta = parsed
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Malformed view-level ossie_meta JSON: {exc}") from exc
            continue

        clause_m = re.match(
            r"(TABLES|RELATIONSHIPS|DIMENSIONS|METRICS|FACTS)\s*\(",
            text[pos:],
            re.IGNORECASE,
        )
        if not clause_m:
            snippet = text[pos : pos + 40].strip()
            raise ValueError(f"Unexpected token in Snowflake Semantic View DDL near: {snippet!r}")
        kw = clause_m.group(1).upper()
        open_idx = pos + clause_m.end() - 1
        close_idx = _find_matching_paren(text, open_idx)
        body = text[open_idx + 1 : close_idx]
        clauses[kw].extend(_split_top_level_commas(body))
        pos = close_idx + 1

    return {
        "view_name": view_name,
        "clauses": clauses,
        "view_comment": view_comment,
        "view_meta": view_meta,
    }


def _import_snowflake_sv(
    text: str,
    out_root: Path | None,
    *,
    domain: str,
    owner: str,
) -> list[ImportedAdapterArtifact]:
    parsed = _parse_snowflake_sv_ddl(text)
    vname = parsed["view_name"]
    vmeta = parsed["view_meta"]
    clauses = parsed["clauses"]

    sv_domain = str(vmeta.get("domain") or domain)
    sv_owner = str(vmeta.get("owner") or owner)

    table_aliases: dict[str, str] = {}
    base_table = str(vmeta.get("base_table") or "")
    for idx, titem in enumerate(clauses["TABLES"]):
        expr_clean, _, _ = _extract_comment_and_meta(titem)
        # e.g., `fact_ledger AS fact_ledger PRIMARY KEY (id)` or `alias AS physical_table` or `table_name`
        m_alias = re.match(
            r"^([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s+([a-zA-Z_][a-zA-Z0-9_\.]*)",
            expr_clean,
            re.IGNORECASE,
        )
        if m_alias:
            alias = m_alias.group(1)
            phys = m_alias.group(2).split(".")[-1]
        else:
            m_plain = re.match(r"^([a-zA-Z_][a-zA-Z0-9_\.]*)", expr_clean)
            phys = m_plain.group(1).split(".")[-1] if m_plain else vname
            alias = phys
        table_aliases[alias] = phys
        if idx == 0 and not base_table:
            base_table = phys

    if not base_table:
        base_table = vname

    freshness_col = str(vmeta.get("freshness_column") or "updated_at")

    relationships: list[dict[str, Any]] = list(vmeta.get("relationships") or [])
    if not relationships:
        for ritem in clauses["RELATIONSHIPS"]:
            expr_clean, _, rmeta = _extract_comment_and_meta(ritem)
            m_rel = re.match(
                r"^([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s+REFERENCES\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
                expr_clean,
                re.IGNORECASE,
            )
            if m_rel:
                from_t = table_aliases.get(m_rel.group(2), m_rel.group(2))
                to_t = table_aliases.get(m_rel.group(4), m_rel.group(4))
                relationships.append(
                    {
                        "name": m_rel.group(1),
                        "from_table": from_t,
                        "from_column": m_rel.group(3),
                        "to_table": to_t,
                        "to_column": m_rel.group(5),
                        "join_type": str(rmeta.get("join_type") or "INNER").upper(),
                    }
                )

    dimensions: dict[str, dict[str, Any]] = {}
    forbidden: list[str] = []
    for ditem in clauses["DIMENSIONS"]:
        expr_clean, _, dmeta = _extract_comment_and_meta(ditem)
        m_dim = re.match(
            r"^(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s+(.+)$",
            expr_clean,
            re.IGNORECASE | re.DOTALL,
        )
        if not m_dim:
            raise ValueError(f"Invalid Snowflake Semantic View dimension clause: {ditem!r}")
        dname = m_dim.group(1)
        dsql = str(dmeta.get("sql") or m_dim.group(2).strip())
        if _is_pii_name(dname) or dmeta.get("pii"):
            forbidden.append(dname.lower())
            continue
        is_rls = bool(dmeta.get("rls_key", False)) or dname.lower() in _RLS_DIM_NAMES
        dspec: dict[str, Any] = {
            "sql": dsql,
            "type": str(dmeta.get("dtype") or "string"),
        }
        if is_rls:
            dspec["rls_key"] = True
        if dmeta.get("allowed_values"):
            dspec["allowed_values"] = list(dmeta["allowed_values"])
        dimensions[dname] = dspec

    metrics: dict[str, dict[str, Any]] = {}
    concept_meta_map: dict[str, dict[str, Any]] = {}
    for mitem in clauses["METRICS"]:
        expr_clean, comment_raw, mmeta = _extract_comment_and_meta(mitem)
        m_met = re.match(
            r"^(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s+(.+)$",
            expr_clean,
            re.IGNORECASE | re.DOTALL,
        )
        if not m_met:
            raise ValueError(f"Invalid Snowflake Semantic View metric clause: {mitem!r}")
        mname = m_met.group(1)
        msql = str(mmeta.get("sql") or m_met.group(2).strip())
        desc = str(mmeta.get("description") or (comment_raw if comment_raw and not mmeta else "") or f"Snowflake SV metric {mname}")
        entry: dict[str, Any] = {
            "description": desc,
            "sql": msql,
            "unit": str(mmeta.get("unit") or "UNIT"),
        }
        if mmeta.get("requires_joins"):
            entry["requires_joins"] = list(mmeta["requires_joins"])
        metrics[mname] = entry
        if mmeta:
            concept_meta_map[mname] = mmeta

    if not metrics:
        raise ValueError(f"Snowflake Semantic View '{vname}' defines no METRICS.")

    default_filters = list(vmeta.get("default_filters") or [])
    ossie_doc = {
        "version": "1.0",
        "standard": "apache-ossie",
        "model": vname,
        "domain": sv_domain,
        "owner": sv_owner,
        "base_table": base_table,
        "freshness_column": freshness_col,
        "relationships": relationships,
        "dimensions": dimensions,
        "default_filters": default_filters,
        "metrics": metrics,
    }
    metrics_with_meta = {k: {**v, "_concept_meta": concept_meta_map.get(k, {})} for k, v in metrics.items()}
    concept_specs = _default_concept_specs(
        model_name=vname,
        metrics=metrics_with_meta,
        forbidden_fields=forbidden,
        model_meta=vmeta,
    )
    return [
        _materialize_ossie_and_okf(
            fmt="snowflake_sv",
            model_dict=ossie_doc,
            concept_specs=concept_specs,
            out_root=out_root,
            domain=sv_domain,
            owner=sv_owner,
        )
    ]


def _sql_escape(val: str) -> str:
    return val.replace("'", "''")


def _export_snowflake_sv(model: OssieModel, concepts: list[OKFConcept] | None = None) -> str:
    concept_by_metric = {c.ossie_metric: c for c in (concepts or [])}
    first_concept = concepts[0] if concepts else None

    tables_seen: list[str] = [model.base_table]
    for r in model.relationships.values():
        if r.from_table not in tables_seen:
            tables_seen.append(r.from_table)
        if r.to_table not in tables_seen:
            tables_seen.append(r.to_table)

    table_lines = [f"    {tbl} AS {tbl}" for tbl in tables_seen]

    rel_lines = [
        f"    {r.name} AS {r.from_table}({r.from_column}) REFERENCES {r.to_table}({r.to_column}) "
        f"COMMENT = 'ossie_meta:{_sql_escape(json.dumps({'join_type': r.join_type}, sort_keys=True))}'"
        for r in model.relationships.values()
    ]

    dim_lines = []
    for d in model.dimensions.values():
        dmeta: dict[str, Any] = {"sql": d.sql, "dtype": d.dtype, "rls_key": d.rls_key}
        if d.allowed_values:
            dmeta["allowed_values"] = list(d.allowed_values)
        dim_lines.append(
            f"    {model.base_table}.{d.name} AS {d.sql} "
            f"COMMENT = 'ossie_meta:{_sql_escape(json.dumps(dmeta, sort_keys=True))}'"
        )

    met_lines = []
    for m in model.metrics.values():
        c = concept_by_metric.get(m.name)
        mmeta: dict[str, Any] = {
            "description": m.description,
            "sql": m.sql,
            "unit": m.unit,
            "requires_joins": list(m.requires_joins),
        }
        if c is not None:
            mmeta.update(
                {
                    "concept_id": c.concept_id,
                    "title": c.title,
                    "allowed_roles": list(c.allowed_roles),
                    "forbidden_fields": list(c.forbidden_fields),
                    "max_staleness_hours": c.max_staleness_hours,
                    "epistemic_class": c.epistemic_class,
                    "execution_boundary": c.execution_boundary,
                    "action_boundary": c.action_boundary,
                }
            )
        met_lines.append(
            f"    {model.base_table}.{m.name} AS {m.sql} "
            f"COMMENT = 'ossie_meta:{_sql_escape(json.dumps(mmeta, sort_keys=True))}'"
        )

    vmeta: dict[str, Any] = {
        "domain": model.domain,
        "owner": model.owner,
        "base_table": model.base_table,
        "freshness_column": model.freshness_column,
        "relationships": [
            {
                "name": r.name,
                "from_table": r.from_table,
                "from_column": r.from_column,
                "to_table": r.to_table,
                "to_column": r.to_column,
                "join_type": r.join_type,
            }
            for r in model.relationships.values()
        ],
        "default_filters": [{"name": f.name, "sql": f.sql} for f in model.default_filters],
    }
    if first_concept is not None:
        vmeta.update(
            {
                "allowed_roles": list(first_concept.allowed_roles),
                "forbidden_fields": list(first_concept.forbidden_fields),
                "max_staleness_hours": first_concept.max_staleness_hours,
                "epistemic_class": first_concept.epistemic_class,
                "execution_boundary": first_concept.execution_boundary,
                "action_boundary": first_concept.action_boundary,
            }
        )
    if concepts:
        vmeta["concepts"] = [
            {
                "concept_id": c.concept_id,
                "title": c.title,
                "ossie_metric": c.ossie_metric,
                "allowed_roles": list(c.allowed_roles),
                "forbidden_fields": list(c.forbidden_fields),
                "max_staleness_hours": c.max_staleness_hours,
                "epistemic_class": c.epistemic_class,
                "execution_boundary": c.execution_boundary,
                "action_boundary": c.action_boundary,
            }
            for c in concepts
        ]

    parts = [
        f"CREATE OR REPLACE SEMANTIC VIEW {model.model_name}",
        "  TABLES (\n" + ",\n".join(table_lines) + "\n  )",
    ]
    if rel_lines:
        parts.append("  RELATIONSHIPS (\n" + ",\n".join(rel_lines) + "\n  )")
    if dim_lines:
        parts.append("  DIMENSIONS (\n" + ",\n".join(dim_lines) + "\n  )")
    parts.append("  METRICS (\n" + ",\n".join(met_lines) + "\n  )")
    parts.append(f"  COMMENT = 'ossie_meta:{_sql_escape(json.dumps(vmeta, sort_keys=True))}';")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Unified Public Entrypoints
# ---------------------------------------------------------------------------


def import_adapter(
    fmt: str,
    source: str | Path,
    out_root: Path | None = None,
    *,
    domain: str = "analytics",
    owner: str = "data-platform@enterprise.local",
) -> list[ImportedAdapterArtifact]:
    """Import a semantic layer artifact (`dbt_metricflow`, `lookml`, `cube`, `snowflake_sv`)
    into SHA-256-attested Apache Ossie + OKF artifacts.
    """
    fmt_norm = _normalize_format(fmt)
    text = _read_source_text(source)

    if fmt_norm == "dbt_metricflow":
        return _import_dbt_metricflow(text, out_root, domain=domain, owner=owner)
    if fmt_norm == "lookml":
        return _import_lookml(text, out_root, domain=domain, owner=owner)
    if fmt_norm == "cube":
        return _import_cube(text, out_root, domain=domain, owner=owner)
    if fmt_norm == "snowflake_sv":
        return _import_snowflake_sv(text, out_root, domain=domain, owner=owner)
    raise ValueError(f"Unsupported adapter format '{fmt}'")


def export_adapter(
    fmt: str,
    model: OssieModel,
    concepts: list[OKFConcept] | None = None,
) -> str:
    """Export an Apache Ossie model (and optional OKF governance policies) to a target format."""
    fmt_norm = _normalize_format(fmt)
    if fmt_norm == "dbt_metricflow":
        return _export_dbt_metricflow(model, concepts)
    if fmt_norm == "lookml":
        return _export_lookml(model, concepts)
    if fmt_norm == "cube":
        return _export_cube(model, concepts)
    if fmt_norm == "snowflake_sv":
        return _export_snowflake_sv(model, concepts)
    raise ValueError(f"Unsupported adapter format '{fmt}'")


def _compare_models_and_concepts(
    left_model: OssieModel,
    left_concepts: tuple[OKFConcept, ...] | list[OKFConcept],
    right_model: OssieModel,
    right_concepts: tuple[OKFConcept, ...] | list[OKFConcept],
) -> list[str]:
    diffs: list[str] = []
    if left_model.base_table != right_model.base_table:
        diffs.append(f"base_table: {left_model.base_table!r} != {right_model.base_table!r}")
    if left_model.freshness_column != right_model.freshness_column:
        diffs.append(f"freshness_column: {left_model.freshness_column!r} != {right_model.freshness_column!r}")
    if left_model.dimensions != right_model.dimensions:
        diffs.append(f"dimensions: {left_model.dimensions!r} != {right_model.dimensions!r}")
    if left_model.metrics != right_model.metrics:
        diffs.append(f"metrics: {left_model.metrics!r} != {right_model.metrics!r}")
    if left_model.default_filters != right_model.default_filters:
        diffs.append(f"default_filters: {left_model.default_filters!r} != {right_model.default_filters!r}")
    if left_model.relationships != right_model.relationships:
        diffs.append(f"relationships: {left_model.relationships!r} != {right_model.relationships!r}")

    lc_map = {c.ossie_metric: c for c in left_concepts}
    rc_map = {c.ossie_metric: c for c in right_concepts}
    if set(lc_map) != set(rc_map):
        diffs.append(f"concept metrics: {sorted(lc_map)} != {sorted(rc_map)}")
    else:
        for mname, lc in lc_map.items():
            rc = rc_map[mname]
            if lc.allowed_roles != rc.allowed_roles:
                diffs.append(f"{mname}.allowed_roles: {lc.allowed_roles} != {rc.allowed_roles}")
            if lc.forbidden_fields != rc.forbidden_fields:
                diffs.append(f"{mname}.forbidden_fields: {lc.forbidden_fields} != {rc.forbidden_fields}")
            if lc.epistemic_class != rc.epistemic_class:
                diffs.append(f"{mname}.epistemic_class: {lc.epistemic_class} != {rc.epistemic_class}")
            if lc.execution_boundary != rc.execution_boundary:
                diffs.append(f"{mname}.execution_boundary: {lc.execution_boundary} != {rc.execution_boundary}")
    return diffs


def verify_adapter_roundtrip(
    fmt: str,
    source_or_model: str | Path | OssieModel,
    concepts: list[OKFConcept] | None = None,
    *,
    domain: str = "analytics",
    owner: str = "data-platform@enterprise.local",
) -> dict[str, Any]:
    """Verify bidirectional import -> export -> import structural parity for an adapter format."""
    fmt_norm = _normalize_format(fmt)

    if isinstance(source_or_model, OssieModel):
        base_model = source_or_model
        base_concepts = list(concepts or [])
        exported_text = export_adapter(fmt_norm, base_model, base_concepts)
        reimported = import_adapter(
            fmt_norm,
            exported_text,
            domain=base_model.domain,
            owner=base_model.owner,
        )
        if not reimported:
            raise ValueError("Round-trip re-import produced zero artifacts.")
        target = next((a for a in reimported if a.model_name == _slugify(base_model.model_name)), reimported[0])
        diffs = _compare_models_and_concepts(base_model, base_concepts, target.model, target.concepts)
        if not base_concepts:
            # Ignore concept comparison when caller passed no OKF concepts
            diffs = [d for d in diffs if not d.startswith("concept metrics:")]
        if diffs:
            raise ValueError(f"Adapter round-trip mismatch for '{fmt_norm}': {diffs}")
        return {
            "verified": True,
            "format": fmt_norm,
            "model_name": target.model_name,
            "concept_ids": list(target.concept_ids),
            "attestation_sha256": target.attestation_sha256,
            "exported_text": exported_text,
            "diffs": [],
        }

    initial = import_adapter(fmt_norm, source_or_model, domain=domain, owner=owner)
    if not initial:
        raise ValueError("Initial import produced zero artifacts.")

    all_diffs: list[str] = []
    exported_texts: list[str] = []
    for art in initial:
        exported = export_adapter(fmt_norm, art.model, list(art.concepts))
        exported_texts.append(exported)
        reimported = import_adapter(
            fmt_norm,
            exported,
            domain=art.model.domain,
            owner=art.model.owner,
        )
        if not reimported:
            raise ValueError(f"Re-import produced zero artifacts for model '{art.model_name}'.")
        match = next((r for r in reimported if r.model_name == art.model_name), reimported[0])
        diffs = _compare_models_and_concepts(art.model, art.concepts, match.model, match.concepts)
        all_diffs.extend(diffs)

    if all_diffs:
        raise ValueError(f"Adapter round-trip mismatch for '{fmt_norm}': {all_diffs}")

    return {
        "verified": True,
        "format": fmt_norm,
        "model_name": initial[0].model_name,
        "concept_ids": [cid for art in initial for cid in art.concept_ids],
        "attestation_sha256": initial[0].attestation_sha256,
        "exported_text": "\n".join(exported_texts),
        "diffs": [],
    }
