from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .auth import ApiKeyIdentity, SemanticAuthenticator
from .engine import SemanticTrustEngine
from .eval_gate import run_locked_eval_gate
from .ledger import ReceiptLedger, verify_audit_bundle
from .models import Principal
from .ossie_compiler import compile_ossie_sql, verify_attestation
from .warehouse import init_warehouse


@dataclass(frozen=True)
class PreflightGate:
    gate: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class PreflightReport:
    passed: bool
    gates_passed: int
    gates_total: int
    gates: list[PreflightGate]


def run_production_preflight(repo_root: Path) -> PreflightReport:
    """Run a 6-gate deterministic production readiness preflight check."""
    root = repo_root.resolve()
    gates: list[PreflightGate] = []

    conn = init_warehouse(":memory:")
    engine = SemanticTrustEngine(root, conn)

    # Gate 1: Zero-Drift OKF <-> Apache Ossie SHA-256 Attestation
    att = engine.verify_all_attestations()
    g1_ok = len(att) > 0 and all(a.verified for a in att)
    gates.append(
        PreflightGate(
            gate="1_zero_drift_sha256_attestations",
            passed=g1_ok,
            detail=f"{sum(1 for a in att if a.verified)}/{len(att)} OKF<->Ossie contracts verified.",
        )
    )

    # Gate 2: Locked Accuracy Exam + 6/6 Red-Team Gauntlet
    ev = run_locked_eval_gate(root)
    gates.append(
        PreflightGate(
            gate="2_locked_exam_and_red_team_gauntlet",
            passed=ev.passed,
            detail=f"accuracy={ev.accuracy_passed}/{ev.accuracy_total}, red_team={ev.red_team_blocked}/{ev.red_team_total}.",
        )
    )

    # Gate 3: HS256 JWT Anti-Spoofing & Rate-Limit Self-Test
    auth = SemanticAuthenticator(
        jwt_secret="preflight-secret",
        api_keys={"pf": ApiKeyIdentity("pf", Principal("pf-user", "finance_analyst", "org-us"), rate_limit_rpm=2)},
    )
    p, _ = auth.authenticate(x_api_key="pf")
    jwt = auth.issue_jwt(p, rate_limit_rpm=2)
    p2, _ = auth.authenticate(authorization=f"Bearer {jwt}")
    rate_blocked = False
    try:
        auth.authenticate(authorization=f"Bearer {jwt}")
    except OverflowError:
        rate_blocked = True
    g3_ok = p2.role == "finance_analyst" and rate_blocked
    gates.append(
        PreflightGate(
            gate="3_hs256_jwt_auth_and_rate_limiter",
            passed=g3_ok,
            detail="HS256 JWT verified and sliding-window rate limiter tripped on excess call.",
        )
    )

    # Gate 4: 6-Dialect SQL Compiler Check (sqlite, duckdb, postgres, snowflake, bigquery, databricks)
    cat = engine.load_catalog()
    nr = cat["concept.net_revenue"]
    _, nr_model = verify_attestation(nr, root)
    dialects = ("sqlite", "duckdb", "postgres", "snowflake", "bigquery", "databricks")
    dialect_ok = nr_model is not None
    if nr_model is not None:
        for d in dialects:
            sql, _ = compile_ossie_sql(nr_model, nr.ossie_metric, p, group_by=("customer_segment",), dialect=d)
            if not sql:
                dialect_ok = False
    gates.append(
        PreflightGate(
            gate="4_multi_warehouse_sql_dialects",
            passed=dialect_ok,
            detail=f"Compiled cleanly across all {len(dialects)} dialects: {', '.join(dialects)}.",
        )
    )

    # Gate 5: Merkle-Root Audit Bundle & Offline Tamper Detection
    led = ReceiptLedger()
    led.append({"event": "preflight_probe_1"})
    led.append({"event": "preflight_probe_2"})
    bundle = led.export_audit_bundle()
    ok_clean, _ = verify_audit_bundle(bundle)
    bundle["merkle_root"] = "0" * 64
    ok_tampered, _ = verify_audit_bundle(bundle)
    g5_ok = ok_clean and not ok_tampered
    gates.append(
        PreflightGate(
            gate="5_merkle_receipt_vault_integrity",
            passed=g5_ok,
            detail="Offline Merkle-root verification passed and detected simulated tampering.",
        )
    )

    # Gate 6: Production Deployment & Observability Manifests Present
    required_files = [
        "Dockerfile",
        "fly.toml",
        "render.yaml",
        "action.yml",
        "deploy/observability/prometheus-alerts.yml",
        "deploy/observability/grafana-dashboard.json",
        "deploy/helm/semantic-trust-plane/Chart.yaml",
        "deploy/helm/semantic-trust-plane/templates/deployment.yaml",
    ]
    missing = [f for f in required_files if not (root / f).exists()]
    gates.append(
        PreflightGate(
            gate="6_deploy_and_observability_manifests",
            passed=(len(missing) == 0),
            detail="All 8 deployment/observability manifests present." if not missing else f"Missing: {missing}",
        )
    )

    passed_count = sum(1 for g in gates if g.passed)
    return PreflightReport(
        passed=(passed_count == len(gates)),
        gates_passed=passed_count,
        gates_total=len(gates),
        gates=gates,
    )
