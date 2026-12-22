"""5-Minute Starter 01: Finance Zero-Drift Net Revenue Check.

Run:
    PYTHONPATH=src python examples/01_finance_zero_drift.py
"""
from __future__ import annotations

from pathlib import Path

from semantic_trust_plane.okf_loader import canonical_sha256, load_okf_catalog


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    catalog = load_okf_catalog(repo_root / "okf")
    verified = 0
    for concept in catalog.values():
        ossie_path = repo_root / concept.ossie_model
        actual = canonical_sha256(ossie_path)
        if actual != concept.attestation_sha256:
            raise SystemExit(
                f"DRIFT DETECTED on {concept.concept_id}: expected {concept.attestation_sha256[:12]}, got {actual[:12]}"
            )
        verified += 1
    print(f"OK — {verified}/{len(catalog)} OKF business rules match their executable Apache Ossie models with 0-byte drift.")


if __name__ == "__main__":
    main()
