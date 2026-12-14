from __future__ import annotations

import copy
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane import __version__
from semantic_trust_plane.api import create_app
from semantic_trust_plane.cli import main as cli_main
from semantic_trust_plane.compliance_engine import (
    ALL_FRAMEWORKS,
    COMPLIANCE_BUNDLE_SCHEMA,
    COMPLIANCE_MATRIX_SCHEMA,
)
from semantic_trust_plane.observatory import MESH_VERSION
from semantic_trust_plane.replay_simulator import REPLAY_REPORT_SCHEMA, verify_replay_report

REPO_ROOT = Path(__file__).resolve().parents[1]

_ZERO_CDN_RES = (
    re.compile(r"<script[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<link[^>]*\bhref\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<img[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<iframe[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
)


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(
        REPO_ROOT,
        session_db_path=tmp_path / "sessions.db",
        receipt_db_path=tmp_path / "receipts.db",
    )
    return TestClient(app)


def test_http_compliance_matrix_certify_and_verify_bundle(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. GET /v1/compliance/matrix (all 5 frameworks)
    r_all = client.get("/v1/compliance/matrix")
    assert r_all.status_code == 200
    m_all = r_all.json()
    assert m_all["schema"] == COMPLIANCE_MATRIX_SCHEMA
    assert set(m_all["frameworks"].keys()) == set(ALL_FRAMEWORKS)

    # Subset query
    r_sub = client.get("/v1/compliance/matrix", params={"frameworks": "eu_ai_act,cfr_part_11"})
    assert r_sub.status_code == 200
    assert list(r_sub.json()["frameworks"].keys()) == ["eu_ai_act", "cfr_part_11"]

    # Invalid framework -> 400
    r_bad = client.get("/v1/compliance/matrix", params={"frameworks": "not_a_framework"})
    assert r_bad.status_code == 400

    # 2. POST /v1/compliance/certify (JSON + zero-CDN HTML + TEE)
    r_cert = client.post(
        "/v1/compliance/certify",
        json={"include_tee": True, "include_html_dossier": True},
    )
    assert r_cert.status_code == 200
    bundle = r_cert.json()
    assert bundle["schema"] == COMPLIANCE_BUNDLE_SCHEMA
    assert bundle["html_dossier_included"] is True
    html_doc = bundle["auditor_dossier_html"]
    assert bundle["bundle_id"] in html_doc
    for pat in _ZERO_CDN_RES:
        assert not pat.search(html_doc)
    assert "ed25519" in bundle["provenance"]
    assert "cosign" in bundle["provenance"]
    assert "tee" in bundle["provenance"]

    # Invalid framework on certify -> 400 / 422
    r_cert_bad = client.post(
        "/v1/compliance/certify",
        json={"frameworks": ["invalid_fw"]},
    )
    assert r_cert_bad.status_code in (400, 422)

    # 3. POST /v1/compliance/verify-bundle (wrapped {"bundle": ...} and raw bundle dict)
    r_ver_wrap = client.post(
        "/v1/compliance/verify-bundle",
        json={"bundle": bundle, "require_provenance": True},
    )
    assert r_ver_wrap.status_code == 200
    assert r_ver_wrap.json()["verified"] is True
    assert r_ver_wrap.json()["status"] == "VERIFIED"

    r_ver_raw = client.post("/v1/compliance/verify-bundle", json=bundle)
    assert r_ver_raw.status_code == 200
    assert r_ver_raw.json()["verified"] is True

    # Tampered bundle -> verified=False, status=TAMPERED
    tampered = copy.deepcopy(bundle)
    tampered["matrix"]["frameworks"]["eu_ai_act"]["controls"][0]["verdict"] = "GAP"
    r_ver_tamp = client.post(
        "/v1/compliance/verify-bundle",
        json={"bundle": tampered, "require_provenance": True},
    )
    assert r_ver_tamp.status_code == 200
    assert r_ver_tamp.json()["verified"] is False
    assert r_ver_tamp.json()["status"] == "TAMPERED"


def test_http_replay_simulate_verdicts_errors_and_non_mutating_receipt(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. Empty traces=[] -> 400
    r_empty = client.post("/v1/replay/simulate", json={"traces": []})
    assert r_empty.status_code == 400

    # 2. allow_synthetic_baseline=False with empty ledger -> 400
    r_nosynth = client.post(
        "/v1/replay/simulate",
        json={"allow_synthetic_baseline": False},
    )
    assert r_nosynth.status_code == 400

    # 3. allow_synthetic_baseline=True with SAFE_TIGHTENING
    r_tight = client.post(
        "/v1/replay/simulate",
        json={
            "allow_synthetic_baseline": True,
            "rbac_overrides": {"concept.net_revenue": ["executive"]},
        },
    )
    assert r_tight.status_code == 200
    tight_rep = r_tight.json()
    assert tight_rep["schema"] == REPLAY_REPORT_SCHEMA
    assert tight_rep["non_mutating"] is True
    assert tight_rep["sandbox_isolated"] is True
    assert tight_rep["governance_safety_verdict"] == "SAFE_TIGHTENING"
    assert tight_rep["flipped_decisions"].get("VERIFIED -> DENIED", 0) >= 1
    ok_sig, _ = verify_replay_report(tight_rep)
    assert ok_sig is True

    # Check non-mutating simulation receipt chained into ledger
    r_rec = client.get("/v1/receipts")
    assert r_rec.status_code == 200
    entries = r_rec.json()["entries"]
    sim_entries = [
        e for e in entries if e["payload"].get("event") == "policy_replay_simulation"
    ]
    assert len(sim_entries) == 1
    assert sim_entries[0]["payload"]["non_mutating"] is True
    assert sim_entries[0]["payload"]["autonomous_action_executed"] is False

    # 4. BREAKING_REGRESSION (DENIED -> VERIFIED)
    r_break = client.post(
        "/v1/replay/simulate",
        json={
            "allow_synthetic_baseline": True,
            "rbac_overrides": {
                "concept.net_revenue": ["finance_analyst", "executive", "unauthorized_guest"]
            },
        },
    )
    assert r_break.status_code == 200
    assert r_break.json()["governance_safety_verdict"] == "BREAKING_REGRESSION"


def test_cli_compliance_certify_verify_and_replay_exit_codes(
    tmp_path: Path, capsys: object
) -> None:
    bundle_out = tmp_path / "comp_bundle.json"
    html_out = tmp_path / "comp_dossier.html"
    receipt_db = tmp_path / "cli_receipts.db"

    rc_cert = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "compliance",
            "certify",
            "--frameworks",
            "eu_ai_act,cfr_part_11",
            "--include-tee",
            "--out",
            str(bundle_out),
            "--html-out",
            str(html_out),
            "--receipt-db",
            str(receipt_db),
        ]
    )
    assert rc_cert == 0
    assert bundle_out.is_file()
    assert html_out.is_file()
    for pat in _ZERO_CDN_RES:
        assert not pat.search(html_out.read_text(encoding="utf-8"))

    # Capture & verify bundle via CLI
    _ = capsys.readouterr()  # type: ignore[attr-defined]
    rc_vb = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "compliance",
            "verify-bundle",
            "--bundle",
            str(bundle_out),
        ]
    )
    assert rc_vb == 0
    vb_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert vb_out["verified"] is True
    assert vb_out["status"] == "VERIFIED"

    # Tampered bundle CLI returns non-zero (1)
    tampered_path = tmp_path / "tampered_bundle.json"
    t_data = json.loads(bundle_out.read_text(encoding="utf-8"))
    t_data["bundle_id"] = "COMP-tampered0000"
    tampered_path.write_text(json.dumps(t_data), encoding="utf-8")
    rc_vb_bad = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "compliance",
            "verify-bundle",
            "--bundle",
            str(tampered_path),
        ]
    )
    assert rc_vb_bad == 1
    _ = capsys.readouterr()  # type: ignore[attr-defined]

    # Replay CLI: NEUTRAL -> exit 0; SAFE_TIGHTENING -> exit 0; BREAKING_REGRESSION -> exit 2
    rep_neutral_out = tmp_path / "replay_neutral.json"
    rc_rep_neutral = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "replay",
            "--out",
            str(rep_neutral_out),
        ]
    )
    assert rc_rep_neutral == 0
    assert json.loads(rep_neutral_out.read_text(encoding="utf-8"))["governance_safety_verdict"] == "NEUTRAL"
    _ = capsys.readouterr()  # type: ignore[attr-defined]

    rc_rep_tight = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "replay",
            "--rbac-override",
            "concept.net_revenue=executive",
        ]
    )
    assert rc_rep_tight == 0
    tight_json = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert tight_json["governance_safety_verdict"] == "SAFE_TIGHTENING"

    rc_rep_break = cli_main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "replay",
            "--rbac-override",
            "concept.net_revenue=finance_analyst,executive,unauthorized_guest",
        ]
    )
    assert rc_rep_break == 2
    break_json = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert break_json["governance_safety_verdict"] == "BREAKING_REGRESSION"


def test_studio_html_tab5_and_v6_metadata_surfaces(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r_home = client.get("/")
    assert r_home.status_code == 200
    studio_html = r_home.text
    assert "v6.0.0" in studio_html
    assert 'id="tab-compliance"' in studio_html
    assert 'id="panel-compliance"' in studio_html
    assert "/v1/compliance/matrix" in studio_html
    assert "/v1/compliance/certify" in studio_html
    assert "/v1/compliance/verify-bundle" in studio_html
    assert "/v1/replay/simulate" in studio_html
    for pat in _ZERO_CDN_RES:
        assert not pat.search(studio_html)

    assert __version__ == "7.0.0"
    assert MESH_VERSION == "7.0.0"
    assert client.app.version == "7.0.0"  # type: ignore[union-attr]

    pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "7.0.0"' in pyproject_txt

    docs_html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "v6.0.0" in docs_html
    for pat in _ZERO_CDN_RES:
        assert not pat.search(docs_html)

    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "v6.0.0" in readme_txt
    assert "/v1/compliance/" in readme_txt
    assert "/v1/replay/simulate" in readme_txt
