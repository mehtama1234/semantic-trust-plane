from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .okf_loader import canonical_sha256


@dataclass(frozen=True)
class ImportedDbtArtifact:
    model_name: str
    concept_id: str
    ossie_path: str
    okf_path: str
    attestation_sha256: str


def import_dbt_schema(
    schema_path: Path,
    out_root: Path,
    *,
    domain: str = "analytics",
    owner: str = "data-platform@enterprise.local",
) -> list[ImportedDbtArtifact]:
    """Import a dbt `schema.yml` file into SHA-256-attested Apache Ossie + OKF files."""
    data: dict[str, Any] = yaml.safe_load(schema_path.read_text(encoding="utf-8")) or {}
    models = data.get("models") or []
    if not models:
        raise ValueError(f"No dbt models found in {schema_path}")

    out_root = out_root.resolve()
    ossie_dir = out_root / "ossie"
    okf_dir = out_root / "okf" / domain
    ossie_dir.mkdir(parents=True, exist_ok=True)
    okf_dir.mkdir(parents=True, exist_ok=True)

    imported: list[ImportedDbtArtifact] = []
    for m in models:
        name = str(m["name"])
        desc = str(m.get("description") or f"Governed dbt model {name}.")
        cols = m.get("columns") or []

        dimensions: dict[str, dict[str, Any]] = {}
        forbidden: list[str] = []
        freshness_col = "updated_at"

        for col in cols:
            cname = str(col["name"])
            cdesc = str(col.get("description") or "").lower()
            meta = col.get("meta") or {}
            if meta.get("pii") or any(tok in cname.lower() for tok in ("email", "ssn", "tax_id", "salary")):
                forbidden.append(cname.lower())
                continue
            if cname in {"updated_at", "loaded_at", "ingested_at"}:
                freshness_col = cname
                continue
            dim_entry: dict[str, Any] = {"sql": f"{name}.{cname}", "type": "string"}
            if cname == "org_id" or meta.get("rls_key"):
                dim_entry["rls_key"] = True
            dimensions[cname] = dim_entry

        ossie_doc = {
            "version": "1.0",
            "standard": "apache-ossie",
            "model": name,
            "domain": domain,
            "owner": owner,
            "base_table": name,
            "freshness_column": freshness_col,
            "dimensions": dimensions,
            "default_filters": [],
            "metrics": {
                "record_count": {
                    "description": f"Total governed row count for dbt model {name}.",
                    "sql": "COUNT(*)",
                    "unit": "COUNT",
                }
            },
        }
        ossie_file = ossie_dir / f"{name}.yaml"
        ossie_file.write_text(yaml.safe_dump(ossie_doc, sort_keys=False), encoding="utf-8")
        digest = canonical_sha256(ossie_file)

        concept_id = f"concept.{name}_count"
        forbid_yaml = "\n".join(f"  - {f}" for f in forbidden) if forbidden else "  - internal_secret"
        okf_file = okf_dir / f"{name}.md"
        okf_file.write_text(
            f"---\n"
            f"id: {concept_id}\n"
            f"title: {name.replace('_', ' ').title()} Count\n"
            f"domain: {domain}\n"
            f"owner: {owner}\n"
            f"ossie_model: ossie/{name}.yaml\n"
            f"ossie_metric: record_count\n"
            f"attestation_sha256: {digest}\n"
            f"allowed_roles:\n"
            f"  - analyst\n"
            f"  - executive\n"
            f"forbidden_fields:\n"
            f"{forbid_yaml}\n"
            f"max_staleness_hours: 24\n"
            f"epistemic_class: measured\n"
            f"execution_boundary: read_only\n"
            f"action_boundary: read_only\n"
            f"---\n\n"
            f"# {name.replace('_', ' ').title()} (Imported from dbt)\n\n"
            f"{desc}\n",
            encoding="utf-8",
        )
        imported.append(
            ImportedDbtArtifact(
                model_name=name,
                concept_id=concept_id,
                ossie_path=f"ossie/{name}.yaml",
                okf_path=f"okf/{domain}/{name}.md",
                attestation_sha256=digest,
            )
        )
    return imported
