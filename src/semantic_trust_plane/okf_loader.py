from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import yaml

from .models import OKFConcept


def canonical_sha256(path: Path) -> str:
    """Compute canonical UTF-8 SHA-256 hash with normalized LF line endings."""
    raw = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def parse_okf_file(path: Path, repo_root: Path) -> OKFConcept:
    """Parse a Git-native OKF Markdown file with YAML frontmatter and span offsets."""
    raw = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    if not raw.startswith("---\n"):
        raise ValueError(f"OKF file missing YAML frontmatter delimiter: {path}")

    end_idx = raw.find("\n---\n", 4)
    if end_idx == -1:
        raise ValueError(f"OKF file missing closing frontmatter delimiter: {path}")

    frontmatter_str = raw[4:end_idx]
    body_start = end_idx + len("\n---\n")
    body = raw[body_start:].strip()
    meta: dict[str, Any] = yaml.safe_load(frontmatter_str) or {}

    required = [
        "id",
        "title",
        "domain",
        "owner",
        "ossie_model",
        "ossie_metric",
        "attestation_sha256",
        "allowed_roles",
    ]
    missing = [k for k in required if k not in meta]
    if missing:
        raise ValueError(f"OKF file {path} missing required frontmatter keys: {missing}")

    rel_path = path.relative_to(repo_root).as_posix()
    raw_source_repo = meta.get("source_repo")
    raw_fixture_index = meta.get("fixture_index")
    return OKFConcept(
        concept_id=str(meta["id"]),
        title=str(meta["title"]),
        domain=str(meta["domain"]),
        owner=str(meta["owner"]),
        ossie_model=str(meta["ossie_model"]),
        ossie_metric=str(meta["ossie_metric"]),
        attestation_sha256=str(meta["attestation_sha256"]).strip().lower(),
        allowed_roles=tuple(str(r) for r in meta.get("allowed_roles", [])),
        forbidden_fields=tuple(str(f).lower() for f in meta.get("forbidden_fields", [])),
        max_staleness_hours=int(meta.get("max_staleness_hours", 24)),
        action_boundary=str(meta.get("action_boundary", "read_only")),
        epistemic_class=str(meta.get("epistemic_class", "measured")),
        execution_boundary=str(meta.get("execution_boundary", meta.get("action_boundary", "read_only"))),
        source_repo=str(raw_source_repo).strip() if raw_source_repo else None,
        fixture_index=str(raw_fixture_index).strip() if raw_fixture_index else None,
        source_path=rel_path,
        doc_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        body_markdown=body,
        body_start_char=body_start,
        body_end_char=len(raw),
    )


def load_okf_catalog(repo_root: Path) -> dict[str, OKFConcept]:
    """Load all OKF Markdown policies under `<repo_root>/okf/`."""
    okf_dir = repo_root / "okf"
    catalog: dict[str, OKFConcept] = {}
    if not okf_dir.exists():
        return catalog
    for md_path in sorted(okf_dir.rglob("*.md")):
        concept = parse_okf_file(md_path, repo_root)
        if concept.concept_id in catalog:
            raise ValueError(f"Duplicate OKF concept id: {concept.concept_id}")
        catalog[concept.concept_id] = concept
    return catalog
