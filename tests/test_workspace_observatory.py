from __future__ import annotations

import base64
import copy
import hashlib
import re
import shutil
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

import semantic_trust_plane
from semantic_trust_plane.api import create_app
from semantic_trust_plane.crypto_provenance import CosignAttestor, Ed25519KeyPair, canonical_json_bytes
from semantic_trust_plane.observatory import MESH_VERSION, collect_workspace_observatory

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = REPO_ROOT.parent

REQUIRED_PACKS = {
    "bci-startup-factory": {
        "concept_id": "concept.bci_fnirs_icc_reliability",
        "ossie_model": "ossie/bci_fnirs_qc.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "read_only",
    },
    "silicon-startup-factory": {
        "concept_id": "concept.silicon_tapeout_readiness",
        "ossie_model": "ossie/silicon_tapeout_gates.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "hitl_signed_action",
    },
    "cns-pharma-startup-factory": {
        "concept_id": "concept.cns_biomarker_stage_gate",
        "ossie_model": "ossie/cns_biomarker_gates.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "read_and_propose_escalation",
    },
    "atlas-mep": {
        "concept_id": "concept.mep_clash_free_pass_rate",
        "ossie_model": "ossie/mep_codepack_safety.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "hitl_signed_action",
    },
    "machine-spine-hal": {
        "concept_id": "concept.machine_safety_envelope_compliance",
        "ossie_model": "ossie/machine_policy_passport.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "physical_interlock_required",
    },
    "ai-for-sciences-gh": {
        "concept_id": "concept.sdl_safety_gate_clearance",
        "ossie_model": "ossie/sdl_safety_protocols.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "hitl_signed_action",
    },
}

ADDITIONAL_OKF_REPOS = [
    "semantic-trust-plane",
    "clinical-audit-workbench",
    "edgeforge-max",
    "energy-compute-sensing-research",
    "mystuff",
]

PHASE3_ONBOARDED_PACKS = {
    "ai-hardware-analysis": {
        "concept_id": "concept.guide_presilicon_simulation_boundary",
        "ossie_model": "ossie/guide_epistemic_boundary.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "read_only",
    },
    "invention-os": {
        "concept_id": "concept.invention_os_unfiled_draft_readiness",
        "ossie_model": "ossie/invention_os_guardrails.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "read_only",
    },
    "continual-rl-os": {
        "concept_id": "concept.continual_rl_goodhart_safety_gate",
        "ossie_model": "ossie/continual_rl_safety.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "hitl_signed_action",
    },
    "doe-pia-buildings": {
        "concept_id": "concept.doe_pia_mv_energy_compliance",
        "ossie_model": "ossie/doe_pia_mv_compliance.yaml",
        "epistemic_class": "simulated",
        "execution_boundary": "hitl_signed_action",
    },
    "industry-SOTA": {
        "concept_id": "concept.industry_sota_normalized_full_papers",
        "ossie_model": "ossie/industry_sota_evidence_tiers.yaml",
        "epistemic_class": "measured",
        "execution_boundary": "read_only",
    },
    "startups-landscape": {
        "concept_id": "concept.startups_landscape_wave1_scored",
        "ossie_model": "ossie/startups_landscape_atlas.yaml",
        "epistemic_class": "policy_only",
        "execution_boundary": "read_only",
    },
}


def _make_synthetic_workspace(tmp_path: Path, *, include_broken_repo: bool = False) -> Path:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)

    healthy_a = ws / "repo-alpha"
    shutil.copytree(REPO_ROOT / "okf", healthy_a / "okf")
    shutil.copytree(REPO_ROOT / "ossie", healthy_a / "ossie")

    healthy_b = ws / "repo-beta"
    (healthy_b / "okf").mkdir(parents=True)
    (healthy_b / "ossie").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "okf" / "finance" / "net_revenue.md", healthy_b / "okf" / "net_revenue.md")
    shutil.copy2(REPO_ROOT / "ossie" / "finance_revenue.yaml", healthy_b / "ossie" / "finance_revenue.yaml")

    if include_broken_repo:
        broken = ws / "repo-malformed"
        (broken / "okf").mkdir(parents=True)
        (broken / "okf" / "broken.md").write_text(
            "---\nid: [unterminated\n---\nBroken OKF\n",
            encoding="utf-8",
        )

    return ws


def test_package_backwards_compatibility_and_mesh_version() -> None:
    assert semantic_trust_plane.__version__ == "8.0.0"
    assert MESH_VERSION == "8.0.0"


def test_workspace_observatory_live_workspace_all_okf_repos_zero_drift() -> None:
    all_expected = {**REQUIRED_PACKS, **PHASE3_ONBOARDED_PACKS}
    if not all((WORKSPACE_ROOT / repo).is_dir() for repo in all_expected):
        # Fallback if tests run in an isolated single-repo checkout
        return

    app = create_app(repo_root=REPO_ROOT, workspace_root=WORKSPACE_ROOT)
    client = TestClient(app)

    resp = client.get("/v1/workspace/observatory")
    assert resp.status_code == 200
    body = resp.json()

    assert body["schema"] == "semantic-trust-plane.workspace-observatory.v1"
    assert body["mesh_version"] == "8.0.0"
    assert isinstance(body["generated_utc"], str) and "T" in body["generated_utc"]
    assert Path(body["workspace_root"]).resolve() == WORKSPACE_ROOT.resolve()

    summary = body["summary"]
    assert summary["repos_audited"] >= 21
    assert summary["repos_all_verified"] == summary["repos_audited"]
    assert summary["total_concepts"] >= 30
    assert summary["total_verified"] == summary["total_concepts"]
    assert summary["all_verified"] is True

    ep_dist = summary["epistemic_distribution"]
    assert isinstance(ep_dist, dict)
    assert ep_dist.get("measured", 0) >= 1
    assert ep_dist.get("simulated", 0) >= 10
    assert ep_dist.get("policy_only", 0) >= 1
    assert sum(ep_dist.values()) == summary["total_concepts"]

    eb_dist = summary["execution_boundary_distribution"]
    assert isinstance(eb_dist, dict)
    assert eb_dist.get("read_only", 0) >= 1
    assert eb_dist.get("hitl_signed_action", 0) >= 5
    assert eb_dist.get("physical_interlock_required", 0) >= 1
    assert sum(eb_dist.values()) == summary["total_concepts"]

    repos_by_name = {r["repo"]: r for r in body["repos"]}
    for repo_name, expected in all_expected.items():
        assert repo_name in repos_by_name, f"Missing required repo {repo_name} in observatory"
        entry = repos_by_name[repo_name]
        assert entry["all_verified"] is True
        assert entry["error"] is None
        assert entry["concepts_count"] >= 1
        assert entry["verified_count"] == entry["concepts_count"]

        concepts_by_id = {c["concept_id"]: c for c in entry["concepts"]}
        cid = expected["concept_id"]
        assert cid in concepts_by_id, f"Missing {cid} in {repo_name}"
        concept = concepts_by_id[cid]
        assert concept["verified"] is True
        assert concept["status"] == "VERIFIED"
        assert concept["ossie_model"] == expected["ossie_model"]
        assert concept["epistemic_class"] == expected["epistemic_class"]
        assert concept["execution_boundary"] == expected["execution_boundary"]
        assert concept["expected_sha256"] == concept["actual_sha256"]
        assert len(concept["actual_sha256"]) == 64

    for extra_repo in ADDITIONAL_OKF_REPOS:
        assert extra_repo in repos_by_name
        assert repos_by_name[extra_repo]["all_verified"] is True

    # Docs and portfolio README must reflect the 17+ repos / 26+ concepts observatory
    docs_index = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    docs_audit = (REPO_ROOT / "docs" / "workspace-audit.html").read_text(encoding="utf-8")
    assert "17" in docs_index and "26" in docs_index
    assert "17" in docs_audit and "26" in docs_audit
    for repo_name in PHASE3_ONBOARDED_PACKS:
        assert repo_name in docs_audit

    portfolio_readme = WORKSPACE_ROOT / "ai-engineering-portfolio" / "README.md"
    if portfolio_readme.is_file():
        readme_text = portfolio_readme.read_text(encoding="utf-8")
        assert "17" in readme_text and "26" in readme_text
        assert "/v1/workspace/observatory" in readme_text


def test_workspace_observatory_include_provenance_offline_ed25519_and_cosign(tmp_path: Path) -> None:
    ws = _make_synthetic_workspace(tmp_path)
    app = create_app(repo_root=REPO_ROOT, workspace_root=ws)
    client = TestClient(app)

    resp = client.get("/v1/workspace/observatory", params={"include_provenance": "true"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["mesh_version"] == "8.0.0"
    assert body["summary"]["repos_audited"] == 6
    assert body["summary"]["all_verified"] is True

    prov = body["provenance"]
    assert isinstance(prov, dict), "include_provenance=true must emit provenance bundle"

    # Unconditional canonical snapshot SHA-256 verification
    snapshot_without_provenance = copy.deepcopy(body)
    snapshot_without_provenance.pop("provenance")
    cbytes = canonical_json_bytes(snapshot_without_provenance)
    expected_snapshot_sha256 = hashlib.sha256(cbytes).hexdigest()
    assert prov["snapshot_sha256"] == expected_snapshot_sha256

    # Unconditional offline Ed25519 signature verification
    ed_block = prov["ed25519"]
    assert ed_block["signed_payload_sha256"] == expected_snapshot_sha256
    pub = base64.b64decode(ed_block["public_key_b64"])
    sig = base64.b64decode(ed_block["signature_b64"])
    assert Ed25519KeyPair.verify(pub, cbytes, sig) is True

    # Unconditional offline Cosign (simulator mode, no live Rekor) verification
    cosign_block = prov["cosign"]
    assert cosign_block["mode"] == "simulator"
    assert "dsse_envelope" in cosign_block
    ok, reason = CosignAttestor.verify_attestation(cosign_block, prov["snapshot_sha256"])
    assert ok is True, reason

    # Negative tamper assertions: mutating snapshot payload or signature/attestation must fail closed
    tampered_snapshot = copy.deepcopy(snapshot_without_provenance)
    tampered_snapshot["summary"]["total_verified"] = -1
    tampered_cbytes = canonical_json_bytes(tampered_snapshot)
    assert Ed25519KeyPair.verify(pub, tampered_cbytes, sig) is False

    tampered_sig = bytearray(sig)
    tampered_sig[0] ^= 0xFF
    assert Ed25519KeyPair.verify(pub, cbytes, bytes(tampered_sig)) is False

    tampered_digest = ("0" if expected_snapshot_sha256[0] != "0" else "1") + expected_snapshot_sha256[1:]
    ok_bad_digest, _ = CosignAttestor.verify_attestation(cosign_block, tampered_digest)
    assert ok_bad_digest is False

    tampered_cosign = copy.deepcopy(cosign_block)
    dsse_sig_b64 = tampered_cosign["dsse_envelope"]["signatures"][0]["sig"]
    dsse_sig_bytes = bytearray(base64.b64decode(dsse_sig_b64))
    dsse_sig_bytes[0] ^= 0xFF
    tampered_cosign["dsse_envelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(dsse_sig_bytes)).decode("ascii")
    ok_bad_sig, _ = CosignAttestor.verify_attestation(tampered_cosign, prov["snapshot_sha256"])
    assert ok_bad_sig is False


def test_workspace_observatory_invalid_workspace_root_returns_400(tmp_path: Path) -> None:
    app = create_app(repo_root=REPO_ROOT, workspace_root=tmp_path)
    client = TestClient(app)

    missing_dir = tmp_path / "does-not-exist"
    resp = client.get("/v1/workspace/observatory", params={"workspace_root": str(missing_dir)})
    assert resp.status_code == 400

    regular_file = tmp_path / "not-a-dir.txt"
    regular_file.write_text("hello", encoding="utf-8")
    resp_file = client.get("/v1/workspace/observatory", params={"workspace_root": str(regular_file)})
    assert resp_file.status_code == 400


def test_workspace_observatory_per_repo_error_isolation(tmp_path: Path) -> None:
    ws = _make_synthetic_workspace(tmp_path, include_broken_repo=True)
    app = create_app(repo_root=REPO_ROOT, workspace_root=ws)
    client = TestClient(app)

    resp = client.get("/v1/workspace/observatory")
    assert resp.status_code == 200
    body: dict[str, Any] = resp.json()

    assert body["summary"]["repos_audited"] == 7
    assert body["summary"]["all_verified"] is False
    assert body["summary"]["repos_all_verified"] == 6

    by_repo = {r["repo"]: r for r in body["repos"]}
    assert by_repo["repo-alpha"]["all_verified"] is True
    assert by_repo["repo-alpha"]["error"] is None
    assert by_repo["repo-beta"]["all_verified"] is True
    assert by_repo["repo-beta"]["error"] is None

    broken = by_repo["repo-malformed"]
    assert broken["all_verified"] is False
    assert broken["verified_count"] == 0
    assert isinstance(broken["error"], str) and len(broken["error"]) > 0


def test_observatory_collector_single_repo_fallback(tmp_path: Path) -> None:
    single = tmp_path / "single-repo"
    shutil.copytree(REPO_ROOT / "okf", single / "okf")
    shutil.copytree(REPO_ROOT / "ossie", single / "ossie")

    snap = collect_workspace_observatory(single)
    assert snap["mesh_version"] == "8.0.0"
    assert snap["summary"]["repos_audited"] == 5
    assert snap["summary"]["all_verified"] is True


def test_governance_studio_html_has_workspace_observatory_tab(tmp_path: Path) -> None:
    ws = _make_synthetic_workspace(tmp_path)
    app = create_app(repo_root=REPO_ROOT, workspace_root=ws)
    client = TestClient(app)

    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text

    assert "Workspace Observatory" in html
    assert "/v1/workspace/observatory" in html
    assert "DRIFT_BLOCKED" in html
    assert "VERIFIED" in html
    # Zero external CDN links in Governance Studio HTML
    external_urls = re.findall(r"""(?:src|href)=["']https?://[^"']+["']""", html, flags=re.IGNORECASE)
    assert external_urls == [], f"Unexpected external CDN assets: {external_urls}"
