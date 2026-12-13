from __future__ import annotations

import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .eval_gate import run_locked_eval_gate
from .okf_loader import canonical_sha256, load_okf_catalog
from .ossie_compiler import load_ossie_model

if TYPE_CHECKING:
    from .ledger import ReceiptLedger


@dataclass(frozen=True)
class AttestResult:
    concept_id: str
    updated: bool
    old_sha256: str
    new_sha256: str
    gate_passed: bool
    message: str


def _replace_attestation_in_file(md_path: Path, new_sha256: str) -> None:
    raw = md_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    updated, count = re.subn(
        r"(?m)^(attestation_sha256:\s*)[0-9a-fA-F]+(\s*)$",
        rf"\g<1>{new_sha256}\g<2>",
        raw,
        count=1,
    )
    if count != 1:
        raise ValueError(f"Could not locate attestation_sha256 line in {md_path}")
    md_path.write_text(updated, encoding="utf-8")


def governed_attest_concept(
    repo_root: Path,
    concept_id: str,
    *,
    ledger: ReceiptLedger | None = None,
) -> AttestResult:
    """Safely re-attest an OKF file to its Ossie YAML ONLY if it passes the locked eval gate."""
    root = repo_root.resolve()
    catalog = load_okf_catalog(root)
    if concept_id not in catalog:
        raise KeyError(f"Unknown OKF concept: {concept_id}")

    concept = catalog[concept_id]
    ossie_path = (root / concept.ossie_model).resolve()
    # Validate YAML schema before computing hash
    model = load_ossie_model(ossie_path, root)
    if concept.ossie_metric not in model.metrics:
        res = AttestResult(
            concept_id=concept_id,
            updated=False,
            old_sha256=concept.attestation_sha256,
            new_sha256=model.actual_sha256,
            gate_passed=False,
            message=f"Refused: metric '{concept.ossie_metric}' missing from {concept.ossie_model}.",
        )
        if ledger is not None:
            ledger.append(
                {
                    "event": "governed_attestation_refused",
                    "concept_id": concept_id,
                    "old_sha256": concept.attestation_sha256,
                    "new_sha256": model.actual_sha256,
                    "gate_passed": False,
                    "reason": res.message,
                    "autonomous_action_executed": False,
                }
            )
        return res

    new_sha = canonical_sha256(ossie_path)
    if new_sha == concept.attestation_sha256:
        return AttestResult(
            concept_id=concept_id,
            updated=False,
            old_sha256=concept.attestation_sha256,
            new_sha256=new_sha,
            gate_passed=True,
            message="Already attested (SHA-256 unchanged).",
        )

    # Test proposed attestation in an isolated sandbox against the locked eval gate
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        shutil.copytree(root / "okf", tmp_root / "okf")
        shutil.copytree(root / "ossie", tmp_root / "ossie")
        _replace_attestation_in_file(tmp_root / concept.source_path, new_sha)
        report = run_locked_eval_gate(tmp_root)

    if not report.passed:
        res = AttestResult(
            concept_id=concept_id,
            updated=False,
            old_sha256=concept.attestation_sha256,
            new_sha256=new_sha,
            gate_passed=False,
            message=(
                f"Refused to re-attest '{concept_id}': locked eval gate failed "
                f"(accuracy={report.accuracy_passed}/{report.accuracy_total}, "
                f"red_team={report.red_team_blocked}/{report.red_team_total})."
            ),
        )
        if ledger is not None:
            ledger.append(
                {
                    "event": "governed_attestation_refused",
                    "concept_id": concept_id,
                    "old_sha256": concept.attestation_sha256,
                    "new_sha256": new_sha,
                    "gate_passed": False,
                    "reason": res.message,
                    "autonomous_action_executed": False,
                }
            )
        return res

    _replace_attestation_in_file(root / concept.source_path, new_sha)
    res = AttestResult(
        concept_id=concept_id,
        updated=True,
        old_sha256=concept.attestation_sha256,
        new_sha256=new_sha,
        gate_passed=True,
        message=f"Locked eval gate passed; re-attested '{concept_id}' to SHA-256 {new_sha[:12]}.",
    )
    if ledger is not None:
        ledger.append(
            {
                "event": "governed_attestation_promoted",
                "concept_id": concept_id,
                "old_sha256": concept.attestation_sha256,
                "new_sha256": new_sha,
                "gate_passed": True,
                "autonomous_action_executed": False,
            }
        )
    return res
