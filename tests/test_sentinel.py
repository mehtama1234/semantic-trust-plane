from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from semantic_trust_plane import cli
from semantic_trust_plane.api import create_app
from semantic_trust_plane.ledger import verify_audit_bundle
from semantic_trust_plane.sentinel import DriftSentinel

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo_from_core(dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copytree(REPO_ROOT / "okf", dst / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dst / "ossie")
    _git(dst, "init")
    _git(dst, "config", "user.email", "sentinel-test@example.local")
    _git(dst, "config", "user.name", "Sentinel Test")
    _git(dst, "add", "okf", "ossie")
    _git(dst, "commit", "-m", "chore: baseline attested okf and ossie")
    return dst


def _init_external_git_repo(dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "okf" / "sim").mkdir(parents=True, exist_ok=True)
    (dst / "ossie").mkdir(parents=True, exist_ok=True)

    ossie_text = (
        'version: "1.0"\n'
        'standard: "apache-ossie"\n'
        'model: "sim_safety"\n'
        'domain: "simulation"\n'
        'owner: "sim-team"\n'
        'base_table: "fact_sim_runs"\n'
        'freshness_column: "updated_at"\n'
        "dimensions:\n"
        "  org_id:\n"
        '    sql: "fact_sim_runs.org_id"\n'
        '    type: "string"\n'
        "    rls_key: true\n"
        "  env_name:\n"
        '    sql: "fact_sim_runs.env_name"\n'
        '    type: "string"\n'
        "default_filters:\n"
        '  - name: "verified_sim_only"\n'
        '    sql: "fact_sim_runs.is_simulated = 1"\n'
        "metrics:\n"
        "  sim_pass_rate:\n"
        '    description: "Simulated safety pass rate."\n'
        '    sql: "ROUND(100.0 * AVG(fact_sim_runs.passed), 2)"\n'
        '    unit: "PERCENT"\n'
    )
    ossie_path = dst / "ossie" / "sim_safety.yaml"
    ossie_path.write_text(ossie_text, encoding="utf-8")

    import hashlib

    canon_sha = hashlib.sha256(ossie_text.replace("\r\n", "\n").encode("utf-8")).hexdigest()
    okf_text = (
        "---\n"
        "id: concept.sim_safety_pass_rate\n"
        "title: Simulated Safety Pass Rate\n"
        "domain: simulation\n"
        "owner: sim@example.local\n"
        "ossie_model: ossie/sim_safety.yaml\n"
        "ossie_metric: sim_pass_rate\n"
        f"attestation_sha256: {canon_sha}\n"
        "allowed_roles:\n"
        "  - sim_engineer\n"
        "  - executive\n"
        "forbidden_fields:\n"
        "  - raw_secret_key\n"
        "max_staleness_hours: 24\n"
        "epistemic_class: simulated\n"
        "execution_boundary: read_only\n"
        "action_boundary: read_only\n"
        "---\n\n"
        "# Simulated Safety Pass Rate\n"
        "Simulated metric only; never promote to measured without lab airlock.\n"
    )
    (dst / "okf" / "sim" / "sim_safety_pass_rate.md").write_text(okf_text, encoding="utf-8")

    _git(dst, "init")
    _git(dst, "config", "user.email", "sentinel-test@example.local")
    _git(dst, "config", "user.name", "Sentinel Test")
    _git(dst, "add", "okf", "ossie")
    _git(dst, "commit", "-m", "chore: baseline external repo")
    return dst


def test_sentinel_clean_scan_and_cli_exit_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    db_path = tmp_path / "sentinel.ledger.db"

    sentinel = DriftSentinel(repo_root=repo, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=repo)

    assert report.schema == "semantic-trust-plane.sentinel-scan.v1"
    assert report.repos_scanned == 1
    assert report.concepts_checked == 14
    assert report.drifted_concepts == 0
    assert report.p1_block_count == 0
    assert report.reattestation_bundle_count == 0
    assert report.all_clean is True
    assert report.has_p1_blocks is False
    assert report.incidents == []

    rc = cli.main(
        [
            "--repo-root",
            str(repo),
            "sentinel",
            "scan",
            "--repo",
            str(repo),
            "--receipt-db",
            str(db_path),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["all_clean"] is True
    assert payload["drifted_concepts"] == 0


@pytest.mark.parametrize(
    ("mutation_kind", "expected_code_prefix"),
    [
        ("drop_default_filter", "DEFAULT_FILTER_WEAKENED_OR_REMOVED:"),
        ("drop_rls_key", "RLS_KEY_REMOVED:"),
        ("change_metric_formula", "METRIC_FORMULA_CHANGED:"),
    ],
)
def test_sentinel_detects_governance_regressions_and_blocks_p1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mutation_kind: str,
    expected_code_prefix: str,
) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    ossie_file = repo / "ossie" / "finance_revenue.yaml"
    data = yaml.safe_load(ossie_file.read_text(encoding="utf-8"))

    if mutation_kind == "drop_default_filter":
        data["default_filters"] = [
            f for f in data["default_filters"] if f["name"] != "exclude_internal_tests"
        ]
    elif mutation_kind == "drop_rls_key":
        data["dimensions"]["org_id"]["rls_key"] = False
    elif mutation_kind == "change_metric_formula":
        data["metrics"]["net_revenue"]["sql"] = "ROUND(SUM(fact_ledger.gross_amount), 2)"

    ossie_file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=repo, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=repo)

    assert report.all_clean is False
    assert report.has_p1_blocks is True
    assert report.p1_block_count >= 1
    assert report.reattestation_bundle_count == 0
    assert len(report.incidents) == 2  # net_revenue + gross_margin share finance_revenue.yaml

    for inc in report.incidents:
        assert inc.classification == "GOVERNANCE_REGRESSION"
        assert inc.outcome == "P1_GOVERNANCE_BLOCK"
        assert inc.severity == "P1"
        assert inc.eval_passed is False
        assert inc.requires_human_approval is False
        assert any(code.startswith(expected_code_prefix) for code in inc.regression_codes)
        assert inc.p1_block_report is not None
        assert inc.p1_block_report["report_type"] == "P1_GOVERNANCE_BLOCK"
        assert inc.p1_block_report["status"] == "DRIFT_BLOCKED"
        assert inc.p1_block_report["auto_attest_allowed"] is False
        assert inc.reattestation_pr_bundle is None
        assert "ed25519" in inc.provenance
        assert "cosign" in inc.provenance

    assert report.audit_bundle is not None
    ok, msg = verify_audit_bundle(report.audit_bundle, verify_provenance=True, require_provenance=True)
    assert ok is True, msg

    # CLI scan returns exit code 1 on P1 governance blocks
    db_path = tmp_path / "sentinel.ledger.db"
    out_path = tmp_path / "scan_out.json"
    rc = cli.main(
        [
            "--repo-root",
            str(repo),
            "sentinel",
            "scan",
            "--repo",
            str(repo),
            "--out",
            str(out_path),
            "--receipt-db",
            str(db_path),
        ]
    )
    assert rc == 1
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["has_p1_blocks"] is True
    assert out_path.is_file()


def test_sentinel_committed_regression_uses_head_parent_baseline(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    ossie_file = repo / "ossie" / "supply_chain_inventory.yaml"
    data = yaml.safe_load(ossie_file.read_text(encoding="utf-8"))
    data["dimensions"]["org_id"]["rls_key"] = False
    ossie_file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    _git(repo, "add", "ossie/supply_chain_inventory.yaml")
    _git(repo, "commit", "-m", "chore: accidental rls removal")

    sentinel = DriftSentinel(repo_root=repo, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=repo)

    assert report.has_p1_blocks is True
    assert len(report.incidents) == 1
    inc = report.incidents[0]
    assert inc.classification == "GOVERNANCE_REGRESSION"
    assert inc.outcome == "P1_GOVERNANCE_BLOCK"
    assert any(code.startswith("RLS_KEY_REMOVED:org_id") for code in inc.regression_codes)


def test_sentinel_missing_model_and_unavailable_baseline_fail_closed(tmp_path: Path) -> None:
    # 1. Missing / invalid Ossie YAML
    ws1 = tmp_path / "ws_missing"
    repo1 = _init_git_repo_from_core(ws1 / "repo-missing")
    (repo1 / "ossie" / "supply_chain_inventory.yaml").unlink()

    report1 = DriftSentinel(repo_root=repo1, workspace_root=ws1).scan(workspace_root=ws1, repo_path=repo1)
    assert report1.has_p1_blocks is True
    missing_incs = [i for i in report1.incidents if i.concept_id == "concept.inventory_at_risk"]
    assert len(missing_incs) == 1
    assert missing_incs[0].classification == "MISSING_OR_INVALID_MODEL"
    assert missing_incs[0].regression_codes == ["OSSIE_MODEL_MISSING_OR_INVALID"]
    assert missing_incs[0].outcome == "P1_GOVERNANCE_BLOCK"
    assert missing_incs[0].eval_passed is False

    # 2. Non-git repo (no baseline recoverable) -> BASELINE_UNAVAILABLE fail-closed
    ws2 = tmp_path / "ws_nogit"
    repo2 = ws2 / "non-git-repo"
    shutil.copytree(REPO_ROOT / "okf", repo2 / "okf")
    shutil.copytree(REPO_ROOT / "ossie", repo2 / "ossie")
    inv_yaml = repo2 / "ossie" / "supply_chain_inventory.yaml"
    inv_yaml.write_text(inv_yaml.read_text(encoding="utf-8") + "\n# harmless comment\n", encoding="utf-8")

    report2 = DriftSentinel(repo_root=repo2, workspace_root=ws2).scan(workspace_root=ws2, repo_path=repo2)
    assert report2.has_p1_blocks is True
    no_base_incs = [i for i in report2.incidents if i.concept_id == "concept.inventory_at_risk"]
    assert len(no_base_incs) == 1
    assert no_base_incs[0].baseline_source == "unavailable"
    assert no_base_incs[0].classification == "BASELINE_UNAVAILABLE"
    assert no_base_incs[0].regression_codes == ["BASELINE_UNAVAILABLE"]
    assert no_base_incs[0].outcome == "P1_GOVERNANCE_BLOCK"
    assert no_base_incs[0].eval_passed is False


def test_sentinel_safe_edit_core_repo_produces_reattestation_bundle_and_exit_2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")

    net_rev_okf = repo / "okf" / "finance" / "net_revenue.md"
    gross_margin_okf = repo / "okf" / "finance" / "gross_margin.md"
    orig_net_rev_text = net_rev_okf.read_text(encoding="utf-8")
    orig_gm_text = gross_margin_okf.read_text(encoding="utf-8")

    # Additive non-breaking metric + comment edit on shared Ossie file
    fin_yaml = repo / "ossie" / "finance_revenue.yaml"
    data = yaml.safe_load(fin_yaml.read_text(encoding="utf-8"))
    data["metrics"]["order_count"] = {
        "description": "Count of posted non-test ledger entries.",
        "sql": "COUNT(*)",
        "unit": "ORDERS",
        "requires_joins": ["ledger_to_accounts"],
    }
    fin_yaml.write_text("# Safe additive update\n" + yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=repo, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=repo)

    assert report.all_clean is False
    assert report.has_p1_blocks is False
    assert report.p1_block_count == 0
    assert report.reattestation_bundle_count == 2
    assert len(report.incidents) == 2

    for inc in report.incidents:
        assert inc.classification == "SAFE_EDIT"
        assert inc.eval_passed is True
        assert inc.outcome == "REATTESTATION_PR_BUNDLE"
        assert inc.severity == "INFO"
        assert inc.requires_human_approval is True
        assert inc.p1_block_report is None
        bundle_payload = inc.reattestation_pr_bundle
        assert bundle_payload is not None
        assert bundle_payload["bundle_type"] == "REATTESTATION_PR_BUNDLE"
        assert bundle_payload["eval_passed"] is True
        assert bundle_payload["requires_human_approval"] is True
        assert bundle_payload["old_sha256"] != bundle_payload["new_sha256"]
        assert bundle_payload["patch_preview"]["field"] == "attestation_sha256"

    # Live OKF files must NOT be auto-mutated before human approval
    assert net_rev_okf.read_text(encoding="utf-8") == orig_net_rev_text
    assert gross_margin_okf.read_text(encoding="utf-8") == orig_gm_text

    assert report.audit_bundle is not None
    ok, msg = verify_audit_bundle(report.audit_bundle, verify_provenance=True, require_provenance=True)
    assert ok is True, msg

    # Tampering with audit bundle entries must fail offline verification
    tampered_bundle = copy.deepcopy(report.audit_bundle)
    tampered_bundle["entries"][0]["payload"]["classification"] = "TAMPERED"
    tampered_ok, _ = verify_audit_bundle(tampered_bundle, verify_provenance=True, require_provenance=True)
    assert tampered_ok is False

    # CLI exit code == 2 for Re-Attestation PR Bundle pending human approval
    db_path = tmp_path / "sentinel.ledger.db"
    rc = cli.main(
        [
            "--repo-root",
            str(repo),
            "sentinel",
            "scan",
            "--repo",
            str(repo),
            "--receipt-db",
            str(db_path),
        ]
    )
    assert rc == 2
    capsys.readouterr()

    # CLI status & report
    rc_status = cli.main(["--repo-root", str(repo), "sentinel", "status", "--receipt-db", str(db_path)])
    assert rc_status == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["chain_verified"] is True
    assert status_out["total_incidents"] == 2
    assert status_out["reattestation_bundles"] == 2
    incident_id = status_out["latest_incidents"][0]["incident_id"]

    rc_report = cli.main(
        [
            "--repo-root",
            str(repo),
            "sentinel",
            "report",
            "--incident-id",
            incident_id,
            "--receipt-db",
            str(db_path),
        ]
    )
    assert rc_report == 0
    report_out = json.loads(capsys.readouterr().out)
    assert report_out["incident_id"] == incident_id

    rc_missing = cli.main(
        [
            "--repo-root",
            str(repo),
            "sentinel",
            "report",
            "--incident-id",
            "SENT-DOES-NOT-EXIST",
            "--receipt-db",
            str(db_path),
        ]
    )
    assert rc_missing == 1
    capsys.readouterr()


def test_sentinel_meridian_evaluator_hook_pass_and_fail_gates(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    inv_yaml = repo / "ossie" / "supply_chain_inventory.yaml"
    inv_yaml.write_text("# comment-only safe edit\n" + inv_yaml.read_text(encoding="utf-8"), encoding="utf-8")

    calls: list[dict[str, Any]] = []

    def _passing_meridian(
        cand_dir: Path,
        *,
        baseline_root: Path | None = None,
        target_concepts: list[str] | None = None,
    ) -> dict[str, Any]:
        calls.append(
            {
                "cand_dir": cand_dir,
                "baseline_root": baseline_root,
                "target_concepts": list(target_concepts or []),
            }
        )
        return {"passed": True, "engine": "meridian_mock", "score": 1.0}

    pass_report = DriftSentinel(
        repo_root=repo,
        workspace_root=ws,
        meridian_evaluator=_passing_meridian,
    ).scan(workspace_root=ws, repo_path=repo)

    assert len(calls) == 1
    assert "concept.inventory_at_risk" in calls[0]["target_concepts"]
    assert pass_report.has_p1_blocks is False
    assert pass_report.reattestation_bundle_count == 1
    assert pass_report.incidents[0].eval_passed is True
    assert pass_report.incidents[0].outcome == "REATTESTATION_PR_BUNDLE"

    def _failing_meridian(
        cand_dir: Path,
        *,
        baseline_root: Path | None = None,
        target_concepts: list[str] | None = None,
    ) -> dict[str, Any]:
        return {"passed": False, "engine": "meridian_mock", "reason": "Locked exam accuracy dropped"}

    fail_report = DriftSentinel(
        repo_root=repo,
        workspace_root=ws,
        meridian_evaluator=_failing_meridian,
    ).scan(workspace_root=ws, repo_path=repo)

    assert fail_report.has_p1_blocks is True
    assert fail_report.p1_block_count == 1
    assert fail_report.incidents[0].classification == "SAFE_EDIT"
    assert fail_report.incidents[0].eval_passed is False
    assert fail_report.incidents[0].outcome == "P1_GOVERNANCE_BLOCK"
    assert fail_report.incidents[0].p1_block_report is not None
    assert fail_report.incidents[0].p1_block_report["auto_attest_allowed"] is False


def test_sentinel_safe_edit_on_external_connected_repo(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ext_repo = _init_external_git_repo(ws / "sim-connected-repo")
    ossie_file = ext_repo / "ossie" / "sim_safety.yaml"
    ossie_file.write_text("# Safe doc comment in external repo\n" + ossie_file.read_text(encoding="utf-8"), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=REPO_ROOT, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=ext_repo)

    assert report.repos_scanned == 1
    assert report.drifted_concepts == 1
    assert report.has_p1_blocks is False
    assert report.reattestation_bundle_count == 1
    inc = report.incidents[0]
    assert inc.repo == "sim-connected-repo"
    assert inc.classification == "SAFE_EDIT"
    assert inc.eval_passed is True
    assert inc.outcome == "REATTESTATION_PR_BUNDLE"
    assert inc.requires_human_approval is True


def test_sentinel_http_api_endpoints_and_offline_bundle_verification(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    fin_yaml = repo / "ossie" / "finance_revenue.yaml"
    data = yaml.safe_load(fin_yaml.read_text(encoding="utf-8"))
    data["default_filters"] = []
    fin_yaml.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    app = create_app(repo_root=REPO_ROOT, workspace_root=ws)
    client = TestClient(app)

    status_resp = client.get("/v1/sentinel/status")
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert status_body["mesh_version"] == "7.0.0"
    assert status_body["chain_verified"] is True

    bad_resp = client.post(
        "/v1/sentinel/scan",
        json={"workspace_root": str(tmp_path / "does-not-exist")},
    )
    assert bad_resp.status_code == 400

    scan_resp = client.post(
        "/v1/sentinel/scan",
        json={"workspace_root": str(ws), "repo_path": str(repo), "include_provenance": True},
    )
    assert scan_resp.status_code == 200
    scan_body = scan_resp.json()
    assert scan_body["has_p1_blocks"] is True
    assert scan_body["p1_block_count"] == 2
    assert scan_body["audit_bundle"] is not None

    ok, msg = verify_audit_bundle(scan_body["audit_bundle"], verify_provenance=True, require_provenance=True)
    assert ok is True, msg

    bundle_resp = client.get("/v1/sentinel/bundle", params={"include_provenance": "true"})
    assert bundle_resp.status_code == 200
    bundle_body = bundle_resp.json()
    ok2, msg2 = verify_audit_bundle(bundle_body, verify_provenance=True, require_provenance=True)
    assert ok2 is True, msg2

    incidents_resp = client.get("/v1/sentinel/incidents", params={"outcome": "P1_GOVERNANCE_BLOCK"})
    assert incidents_resp.status_code == 200
    incidents_body = incidents_resp.json()
    assert incidents_body["count"] == 2
    inc_id = incidents_body["incidents"][0]["incident_id"]

    single_resp = client.get(f"/v1/sentinel/incidents/{inc_id}")
    assert single_resp.status_code == 200
    assert single_resp.json()["incident_id"] == inc_id

    not_found = client.get("/v1/sentinel/incidents/SENT-UNKNOWN-9999")
    assert not_found.status_code == 404


def test_drift_sentinel_github_workflow_exists_and_valid() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "drift-sentinel.yml"
    assert wf_path.is_file(), "Missing .github/workflows/drift-sentinel.yml"

    raw = wf_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)

    # PyYAML parses bare `on:` as boolean True unless quoted; support both keys
    triggers = parsed.get("on", parsed.get(True))
    assert isinstance(triggers, dict)
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers
    assert "sentinel scan" in raw


@pytest.mark.parametrize(
    "bad_baseline",
    [
        "not: [valid: yaml:::",
        "- list_not_dict\n",
    ],
)
def test_sentinel_malformed_or_nondict_baseline_yaml_fails_closed(
    tmp_path: Path,
    bad_baseline: str,
) -> None:
    ws = tmp_path / "ws"
    repo = _init_git_repo_from_core(ws / "semantic-trust-plane")
    inv_yaml = repo / "ossie" / "supply_chain_inventory.yaml"
    inv_yaml.write_text("# harmless comment\n" + inv_yaml.read_text(encoding="utf-8"), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=repo, workspace_root=ws)
    report = sentinel.scan(
        workspace_root=ws,
        repo_path=repo,
        baseline_yamls={"ossie/supply_chain_inventory.yaml": bad_baseline},
    )

    assert report.has_p1_blocks is True
    assert report.p1_block_count == 1
    assert report.reattestation_bundle_count == 0
    inc = report.incidents[0]
    assert inc.concept_id == "concept.inventory_at_risk"
    assert inc.classification != "SAFE_EDIT"
    assert inc.outcome == "P1_GOVERNANCE_BLOCK"
    assert inc.severity == "P1"
    assert inc.eval_passed is False
    assert inc.p1_block_report is not None
    assert inc.p1_block_report["auto_attest_allowed"] is False


def test_sentinel_rls_key_sql_tampering_blocks_p1(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ext_repo = _init_external_git_repo(ws / "sim-connected-rls-tamper")
    ossie_file = ext_repo / "ossie" / "sim_safety.yaml"
    data = yaml.safe_load(ossie_file.read_text(encoding="utf-8"))
    # Keep rls_key: true while tampering SQL expression to a constant tenant literal
    assert data["dimensions"]["org_id"]["rls_key"] is True
    data["dimensions"]["org_id"]["sql"] = "'org-us'"
    ossie_file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=REPO_ROOT, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=ext_repo)

    assert report.has_p1_blocks is True
    assert report.p1_block_count == 1
    assert report.reattestation_bundle_count == 0
    inc = report.incidents[0]
    assert inc.classification == "GOVERNANCE_REGRESSION"
    assert inc.outcome == "P1_GOVERNANCE_BLOCK"
    assert inc.severity == "P1"
    assert inc.eval_passed is False
    assert any(code.startswith("RLS_KEY_SQL_CHANGED:org_id") for code in inc.regression_codes)


def test_sentinel_incompatible_comparisons_removal_blocks_p1(tmp_path: Path) -> None:
    import hashlib

    ws = tmp_path / "ws"
    ext_repo = ws / "observatory-boundary-repo"
    (ext_repo / "okf" / "research").mkdir(parents=True, exist_ok=True)
    (ext_repo / "ossie").mkdir(parents=True, exist_ok=True)

    ossie_text = (
        'version: "1.0"\n'
        'standard: "apache-ossie"\n'
        'model: "evidence_tiers"\n'
        'domain: "research"\n'
        'owner: "research-team"\n'
        'base_table: "fact_records"\n'
        'freshness_column: "updated_at"\n'
        "dimensions:\n"
        "  org_id:\n"
        '    sql: "fact_records.org_id"\n'
        '    type: "string"\n'
        "    rls_key: true\n"
        "default_filters:\n"
        '  - name: "full_paper_only"\n'
        '    sql: "fact_records.evidence_depth = \'full_paper\'"\n'
        "incompatible_comparisons:\n"
        '  - ["discovery_lead", "full_paper"]\n'
        '  - ["uncalibrated_b0_estimate", "calibrated_b2_telemetry"]\n'
        "metrics:\n"
        "  normalized_full_paper_count:\n"
        '    description: "Normalized full-paper records."\n'
        '    sql: "COUNT(*)"\n'
        '    unit: "RECORDS"\n'
    )
    ossie_path = ext_repo / "ossie" / "evidence_tiers.yaml"
    ossie_path.write_text(ossie_text, encoding="utf-8")
    canon_sha = hashlib.sha256(ossie_text.replace("\r\n", "\n").encode("utf-8")).hexdigest()

    okf_text = (
        "---\n"
        "id: concept.evidence_tier_boundary\n"
        "title: Evidence Tier Boundary\n"
        "domain: research\n"
        "owner: research@example.local\n"
        "ossie_model: ossie/evidence_tiers.yaml\n"
        "ossie_metric: normalized_full_paper_count\n"
        f"attestation_sha256: {canon_sha}\n"
        "allowed_roles:\n"
        "  - research_analyst\n"
        "forbidden_fields:\n"
        "  - private_reviewer_identity\n"
        "max_staleness_hours: 24\n"
        "epistemic_class: measured\n"
        "execution_boundary: read_only\n"
        "action_boundary: read_only\n"
        "---\n\n"
        "# Evidence Tier Boundary\n"
        "Never compare incomparable evidence tiers.\n"
    )
    (ext_repo / "okf" / "research" / "evidence_tier_boundary.md").write_text(okf_text, encoding="utf-8")

    _git(ext_repo, "init")
    _git(ext_repo, "config", "user.email", "sentinel-test@example.local")
    _git(ext_repo, "config", "user.name", "Sentinel Test")
    _git(ext_repo, "add", "okf", "ossie")
    _git(ext_repo, "commit", "-m", "chore: baseline evidence tier boundaries")

    # Remove an incompatible_comparisons pair
    data = yaml.safe_load(ossie_path.read_text(encoding="utf-8"))
    data["incompatible_comparisons"] = [["discovery_lead", "full_paper"]]
    ossie_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    sentinel = DriftSentinel(repo_root=REPO_ROOT, workspace_root=ws)
    report = sentinel.scan(workspace_root=ws, repo_path=ext_repo)

    assert report.has_p1_blocks is True
    assert report.p1_block_count == 1
    assert report.reattestation_bundle_count == 0
    inc = report.incidents[0]
    assert inc.classification == "GOVERNANCE_REGRESSION"
    assert inc.outcome == "P1_GOVERNANCE_BLOCK"
    assert inc.severity == "P1"
    assert inc.eval_passed is False
    assert any(code.startswith("INCOMPATIBLE_COMPARISONS_WEAKENED") for code in inc.regression_codes)
