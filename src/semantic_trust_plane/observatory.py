from __future__ import annotations

import base64
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto_provenance import (
    CosignAttestor,
    Ed25519KeyPair,
    canonical_json_bytes,
    sha256_hex,
)
from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation

MESH_VERSION = "3.0.0"


def _discover_okf_repos(ws_root: Path) -> list[Path]:
    """Discover deduplicated, deterministically sorted OKF-enabled repo directories."""
    seen: dict[Path, Path] = {}

    if (ws_root / "okf").is_dir():
        resolved = ws_root.resolve()
        seen[resolved] = resolved

    for child in sorted(ws_root.iterdir(), key=lambda p: p.name):
        if child.is_dir() and (child / "okf").is_dir():
            resolved = child.resolve()
            seen[resolved] = resolved

    return sorted(seen.values(), key=lambda p: (p.name, str(p)))


def collect_workspace_observatory(
    workspace_root: Path,
    *,
    include_provenance: bool = False,
) -> dict[str, Any]:
    """Aggregate zero-drift OKF <-> Ossie attestation status across a workspace."""
    ws_root = workspace_root.resolve()
    if not ws_root.exists() or not ws_root.is_dir():
        raise ValueError(
            f"Workspace root does not exist or is not a directory: {workspace_root}"
        )

    repo_dirs = _discover_okf_repos(ws_root)
    repos_list: list[dict[str, Any]] = []
    total_concepts = 0
    total_verified = 0
    epistemic_distribution: dict[str, int] = {}
    execution_boundary_distribution: dict[str, int] = {}
    okf_attestations: list[dict[str, str]] = []

    for repo_dir in repo_dirs:
        repo_error: str | None = None
        concepts_entries: list[dict[str, Any]] = []
        epistemic_classes_set: set[str] = set()
        execution_boundaries_set: set[str] = set()
        verified_count = 0

        try:
            catalog = load_okf_catalog(repo_dir)
        except Exception as exc:
            repo_error = str(exc)
            repos_list.append(
                {
                    "repo": repo_dir.name,
                    "path": str(repo_dir),
                    "concepts_count": 0,
                    "verified_count": 0,
                    "all_verified": False,
                    "error": repo_error,
                    "epistemic_classes": [],
                    "execution_boundaries": [],
                    "concepts": [],
                }
            )
            continue

        if not catalog:
            continue

        for concept in sorted(catalog.values(), key=lambda c: c.concept_id):
            ep_class = concept.epistemic_class
            ex_boundary = concept.execution_boundary
            epistemic_classes_set.add(ep_class)
            execution_boundaries_set.add(ex_boundary)
            epistemic_distribution[ep_class] = epistemic_distribution.get(ep_class, 0) + 1
            execution_boundary_distribution[ex_boundary] = (
                execution_boundary_distribution.get(ex_boundary, 0) + 1
            )

            try:
                att, _ = verify_attestation(concept, repo_dir)
                verified = bool(att.verified)
                expected_sha = att.expected_sha256
                actual_sha = att.actual_sha256
                reason = att.reason
            except Exception as exc:
                verified = False
                expected_sha = concept.attestation_sha256
                actual_sha = ""
                reason = f"Verification error: {exc}"
                if repo_error is None:
                    repo_error = str(exc)

            if verified:
                verified_count += 1

            status = "VERIFIED" if verified else "DRIFT_BLOCKED"
            concepts_entries.append(
                {
                    "concept_id": concept.concept_id,
                    "title": concept.title,
                    "domain": concept.domain,
                    "ossie_model": concept.ossie_model,
                    "ossie_metric": concept.ossie_metric,
                    "epistemic_class": ep_class,
                    "execution_boundary": ex_boundary,
                    "expected_sha256": expected_sha,
                    "actual_sha256": actual_sha,
                    "doc_sha256": concept.doc_sha256,
                    "verified": verified,
                    "status": status,
                    "reason": reason,
                }
            )
            okf_attestations.append(
                {
                    "concept_id": f"{repo_dir.name}:{concept.concept_id}",
                    "okf_sha256": concept.doc_sha256,
                    "ossie_sha256": actual_sha or expected_sha,
                }
            )

        total_concepts += len(concepts_entries)
        total_verified += verified_count
        repo_all_verified = (
            repo_error is None
            and len(concepts_entries) > 0
            and verified_count == len(concepts_entries)
        )
        repos_list.append(
            {
                "repo": repo_dir.name,
                "path": str(repo_dir),
                "concepts_count": len(concepts_entries),
                "verified_count": verified_count,
                "all_verified": repo_all_verified,
                "error": repo_error,
                "epistemic_classes": sorted(epistemic_classes_set),
                "execution_boundaries": sorted(execution_boundaries_set),
                "concepts": concepts_entries,
            }
        )

    repos_audited = len(repos_list)
    repos_all_verified = sum(1 for r in repos_list if r["all_verified"])
    summary = {
        "repos_audited": repos_audited,
        "repos_all_verified": repos_all_verified,
        "total_concepts": total_concepts,
        "total_verified": total_verified,
        "all_verified": (
            repos_audited > 0
            and total_concepts > 0
            and total_verified == total_concepts
            and repos_all_verified == repos_audited
        ),
        "epistemic_distribution": dict(sorted(epistemic_distribution.items())),
        "execution_boundary_distribution": dict(
            sorted(execution_boundary_distribution.items())
        ),
    }

    snapshot: dict[str, Any] = {
        "schema": "semantic-trust-plane.workspace-observatory.v1",
        "mesh_version": MESH_VERSION,
        "generated_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "workspace_root": str(ws_root),
        "summary": summary,
        "repos": repos_list,
    }

    if include_provenance:
        snapshot_bytes = canonical_json_bytes(snapshot)
        snapshot_sha256 = sha256_hex(snapshot_bytes)
        signer = Ed25519KeyPair.generate(key_id="stp-observatory-auditor")
        signature = signer.sign(snapshot_bytes)
        cosign = CosignAttestor(mode="simulator")
        cosign_payload = cosign.attest_bundle(
            merkle_root=snapshot_sha256,
            entry_count=total_concepts,
            okf_attestations=okf_attestations,
            signer=signer,
        )
        snapshot["provenance"] = {
            "schema": "semantic-trust-plane.observatory-provenance.v1",
            "snapshot_sha256": snapshot_sha256,
            "ed25519": {
                "key_id": signer.key_id,
                "public_key_b64": base64.b64encode(signer.public_key).decode("ascii"),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "signed_payload_sha256": snapshot_sha256,
            },
            "cosign": cosign_payload,
        }

    return snapshot
