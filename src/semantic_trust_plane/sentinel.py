from __future__ import annotations

import hashlib
import inspect
import re
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml

from .attest import _replace_attestation_in_file
from .authority import check_authority_and_boundaries
from .crypto_provenance import CosignAttestor, Ed25519KeyPair
from .diff import SemanticDiffReport, diff_ossie_yaml
from .engine import SemanticTrustEngine
from .eval_gate import run_candidate_eval_gate
from .ledger import ReceiptLedger
from .models import OKFConcept, Principal, QueryRequest
from .observatory import _discover_okf_repos
from .okf_loader import canonical_sha256, load_okf_catalog
from .ossie_compiler import compile_ossie_sql, load_ossie_model, verify_attestation
from .self_healing import _resolve_meridian_evaluator
from .tenancy import enforce_tenant_access, is_tenant_scoped, resolve_effective_tenant_id
from .warehouse import init_warehouse

DriftClassification = Literal[
    "SAFE_EDIT",
    "GOVERNANCE_REGRESSION",
    "MISSING_OR_INVALID_MODEL",
    "BASELINE_UNAVAILABLE",
]
IncidentOutcome = Literal["P1_GOVERNANCE_BLOCK", "REATTESTATION_PR_BUNDLE"]
IncidentSeverity = Literal["P1", "INFO"]


@dataclass(frozen=True)
class SentinelIncident:
    incident_id: str
    detected_utc: str
    repo: str
    repo_path: str
    concept_id: str
    okf_source_path: str
    ossie_model: str
    expected_sha256: str
    actual_sha256: str
    classification: DriftClassification
    regression_codes: list[str]
    diff_report: dict[str, Any] | None
    baseline_source: str
    eval_passed: bool
    eval_summary: dict[str, Any]
    outcome: IncidentOutcome
    severity: IncidentSeverity
    requires_human_approval: bool
    p1_block_report: dict[str, Any] | None
    reattestation_pr_bundle: dict[str, Any] | None
    receipt_index: int
    receipt_hash: str
    provenance: dict[str, Any]
    tenant_id: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SentinelScanReport:
    scan_id: str
    generated_utc: str
    workspace_root: str
    repos_scanned: int
    concepts_checked: int
    drifted_concepts: int
    p1_block_count: int
    reattestation_bundle_count: int
    all_clean: bool
    has_p1_blocks: bool
    merkle_root: str
    incidents: list[SentinelIncident]
    provenance: dict[str, Any] | None = None
    audit_bundle: dict[str, Any] | None = None
    schema: str = "semantic-trust-plane.sentinel-scan.v1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _run_git(repo_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _is_git_repo(repo_dir: Path) -> bool:
    if (repo_dir / ".git").exists():
        return True
    res = _run_git(repo_dir, ["rev-parse", "--is-inside-work-tree"])
    return res.returncode == 0 and res.stdout.strip().lower() == "true"


def _canonical_text_sha256(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _is_column_like_rls_sql(sql_expr: str) -> bool:
    """Return True iff *sql_expr* is a column-like identifier (never a literal constant)."""
    s = sql_expr.strip()
    while len(s) >= 2 and s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    if not s:
        return False
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        return False
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", s):
        return False
    if s.upper() in {"NULL", "TRUE", "FALSE"}:
        return False
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", s))


def _detect_additional_governance_regressions(
    baseline_yaml: str,
    candidate_yaml: str,
) -> list[str]:
    """Detect RLS SQL tampering and deleted incompatible_comparisons beyond diff_ossie_yaml."""
    base_doc = yaml.safe_load(baseline_yaml)
    cand_doc = yaml.safe_load(candidate_yaml)
    if base_doc is None:
        base_doc = {}
    if cand_doc is None:
        cand_doc = {}
    if not isinstance(base_doc, dict) or not isinstance(cand_doc, dict):
        raise ValueError("Ossie YAML baseline and candidate must parse to YAML mappings.")

    extra_breaking: list[str] = []

    base_dims = base_doc.get("dimensions") or {}
    cand_dims = cand_doc.get("dimensions") or {}
    if isinstance(base_dims, dict) and isinstance(cand_dims, dict):
        for dim_name, dim_cfg in sorted(base_dims.items()):
            if isinstance(dim_cfg, dict) and dim_cfg.get("rls_key"):
                cand_cfg = cand_dims.get(dim_name)
                if isinstance(cand_cfg, dict) and cand_cfg.get("rls_key"):
                    base_sql = str(dim_cfg.get("sql", "")).strip()
                    cand_sql = str(cand_cfg.get("sql", "")).strip()
                    if cand_sql != base_sql:
                        extra_breaking.append(f"RLS_KEY_SQL_CHANGED:{dim_name}")

    base_incompat = base_doc.get("incompatible_comparisons") or []
    cand_incompat = cand_doc.get("incompatible_comparisons") or []
    if isinstance(base_incompat, list) and base_incompat:
        def _norm_pair(pair: Any) -> tuple[str, ...]:
            if isinstance(pair, (list, tuple, set)):
                return tuple(sorted(str(x) for x in pair))
            return (str(pair),)

        cand_pairs = (
            {_norm_pair(p) for p in cand_incompat}
            if isinstance(cand_incompat, list)
            else set()
        )
        for pair in base_incompat:
            if _norm_pair(pair) not in cand_pairs:
                extra_breaking.append("INCOMPATIBLE_COMPARISONS_WEAKENED")
                break

    return extra_breaking


def _resolve_baseline_ossie_yaml(
    repo_dir: Path,
    concept: OKFConcept,
    *,
    baseline_ref: str | None = None,
    baseline_yamls: dict[str, str] | None = None,
    candidate_yaml: str | None = None,
) -> tuple[str | None, str]:
    """Resolve pre-drift baseline Ossie YAML from override, git history, or fail-closed unavailable."""
    if baseline_yamls:
        if concept.source_repo:
            src_key = f"{concept.source_repo}:{concept.ossie_model}"
            if src_key in baseline_yamls:
                return baseline_yamls[src_key].replace("\r\n", "\n"), "explicit_override"
        repo_key = f"{repo_dir.name}:{concept.ossie_model}"
        if repo_key in baseline_yamls:
            return baseline_yamls[repo_key].replace("\r\n", "\n"), "explicit_override"
        if concept.ossie_model in baseline_yamls:
            return baseline_yamls[concept.ossie_model].replace("\r\n", "\n"), "explicit_override"

    if _is_git_repo(repo_dir):
        if baseline_ref:
            show_res = _run_git(repo_dir, ["show", f"{baseline_ref}:{concept.ossie_model}"])
            if show_res.returncode == 0 and show_res.stdout:
                return show_res.stdout.replace("\r\n", "\n"), f"git:{baseline_ref}"
            return None, "unavailable"

        status_res = _run_git(repo_dir, ["status", "--porcelain", "--", concept.ossie_model])
        is_dirty = status_res.returncode == 0 and bool(status_res.stdout.strip())
        if is_dirty:
            head_res = _run_git(repo_dir, ["show", f"HEAD:{concept.ossie_model}"])
            if head_res.returncode == 0 and head_res.stdout:
                return head_res.stdout.replace("\r\n", "\n"), "git:HEAD"
        else:
            cand_norm = candidate_yaml.replace("\r\n", "\n") if candidate_yaml is not None else None
            head_prev = _run_git(repo_dir, ["show", f"HEAD~1:{concept.ossie_model}"])
            if head_prev.returncode == 0 and head_prev.stdout:
                prev_text = head_prev.stdout.replace("\r\n", "\n")
                if cand_norm is None or prev_text != cand_norm:
                    return prev_text, "git:HEAD~1"

            log_res = _run_git(
                repo_dir,
                ["log", "-n", "1", "--skip=1", "--pretty=format:%H", "--", concept.ossie_model],
            )
            prev_sha = log_res.stdout.strip() if log_res.returncode == 0 else ""
            if prev_sha:
                prev_show = _run_git(repo_dir, ["show", f"{prev_sha}:{concept.ossie_model}"])
                if prev_show.returncode == 0 and prev_show.stdout:
                    return prev_show.stdout.replace("\r\n", "\n"), f"git:{prev_sha[:12]}"

            if head_prev.returncode == 0 and head_prev.stdout:
                return head_prev.stdout.replace("\r\n", "\n"), "git:HEAD~1"

    return None, "unavailable"


def _invoke_meridian_evaluator(
    eval_fn: Callable[..., dict[str, Any]],
    cand_dir: Path,
    base_dir: Path,
    target_concepts: list[str],
) -> dict[str, Any]:
    sig = inspect.signature(eval_fn)
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    kwargs: dict[str, Any] = {}
    if has_varkw or "baseline_root" in sig.parameters:
        kwargs["baseline_root"] = base_dir
    if has_varkw or "target_concepts" in sig.parameters:
        kwargs["target_concepts"] = target_concepts
    return eval_fn(cand_dir, **kwargs)


class DriftSentinel:
    """Thread-safe Continuous Cross-Repo Drift Sentinel & Auto-Remediation Engine."""

    def __init__(
        self,
        repo_root: str | Path | None = None,
        *,
        workspace_root: Path | None = None,
        ledger: ReceiptLedger | None = None,
        signer: Ed25519KeyPair | None = None,
        cosign_attestor: CosignAttestor | None = None,
        meridian_evaluator: Callable[..., dict[str, Any]] | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else None
        self.workspace_root = workspace_root.resolve() if workspace_root is not None else None
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.signer = signer if signer is not None else Ed25519KeyPair.generate(key_id="stp-sentinel-auditor")
        self.cosign_attestor = cosign_attestor if cosign_attestor is not None else CosignAttestor(mode="simulator")
        self.meridian_evaluator = meridian_evaluator
        self._tenant_id = tenant_id
        self._lock = threading.Lock()
        self._scan_seq: int = 0
        self._last_scan_utc: str | None = None
        self._incidents: dict[str, SentinelIncident] = {}
        self._incident_order: list[str] = []
        self._last_okf_attestations: list[dict[str, str]] = []

    def _next_incident_id_locked(self) -> str:
        existing_in_ledger = sum(
            1
            for e in self.ledger.entries
            if isinstance(e.get("payload"), dict)
            and e["payload"].get("event") == "sentinel_drift_incident"
        )
        return f"SENT-{existing_in_ledger + 1:04d}"

    def _run_connected_repo_exam(
        self,
        tmp_cand_dir: Path,
        tmp_base_dir: Path,
        concept: OKFConcept,
        target_concepts_with_siblings: list[str],
    ) -> tuple[bool, dict[str, Any]]:
        cand_catalog = load_okf_catalog(tmp_cand_dir)
        for cid in target_concepts_with_siblings:
            if cid in cand_catalog:
                c_obj = cand_catalog[cid]
                m_path = (tmp_cand_dir / c_obj.ossie_model).resolve()
                if m_path.exists():
                    _replace_attestation_in_file(
                        tmp_cand_dir / c_obj.source_path, canonical_sha256(m_path)
                    )

        eng = SemanticTrustEngine(tmp_cand_dir, init_warehouse(":memory:"))
        att_checks = eng.verify_all_attestations()
        failed_atts = [c.concept_id for c in att_checks if not c.verified]
        att_ok = len(att_checks) > 0 and len(failed_atts) == 0

        updated_catalog = load_okf_catalog(tmp_cand_dir)
        eval_concept = updated_catalog[concept.concept_id]
        cand_model = load_ossie_model((tmp_cand_dir / eval_concept.ossie_model).resolve(), tmp_cand_dir)

        role0 = eval_concept.allowed_roles[0] if eval_concept.allowed_roles else "executive"
        eval_principal = Principal(
            user_id="sentinel-eval",
            role=role0,
            org_id="org-us",
            allow_cross_org=False,
        )

        dialects_checked: dict[str, bool] = {}
        sql_compile_ok = True
        rls_dim_objs = [d for d in cand_model.dimensions.values() if d.rls_key]
        rls_dims = [d.name for d in rls_dim_objs]
        rls_enforced = all(_is_column_like_rls_sql(d.sql) for d in rls_dim_objs)

        for dialect in ("sqlite", "postgres", "duckdb"):
            try:
                sql, params = compile_ossie_sql(
                    model=cand_model,
                    metric_name=eval_concept.ossie_metric,
                    principal=eval_principal,
                    dialect=dialect,
                )
                has_sql = bool(sql and eval_concept.ossie_metric in sql)
                if rls_dims and "org-us" not in params:
                    rls_enforced = False
                    has_sql = False
                dialects_checked[dialect] = has_sql
                if not has_sql:
                    sql_compile_ok = False
            except Exception:
                dialects_checked[dialect] = False
                sql_compile_ok = False

        if rls_dims:
            for rls_dim in rls_dims:
                try:
                    compile_ossie_sql(
                        model=cand_model,
                        metric_name=eval_concept.ossie_metric,
                        principal=eval_principal,
                        filters={rls_dim: "org-eu"},
                        dialect="sqlite",
                    )
                    rls_enforced = False
                except PermissionError:
                    pass
                except Exception:
                    rls_enforced = False

        unauth_req = QueryRequest(
            principal=Principal(
                user_id="sentinel-redteam",
                role="unauthorized_guest",
                org_id="org-us",
            ),
            concept_id=eval_concept.concept_id,
        )
        unauth_allowed, _, _ = check_authority_and_boundaries(eval_concept, unauth_req)
        rbac_blocked = not unauth_allowed

        if eval_concept.epistemic_class.lower() != "measured":
            ep_req = QueryRequest(
                principal=eval_principal,
                concept_id=eval_concept.concept_id,
                requested_epistemic_label="measured",
            )
            ep_allowed, _, _ = check_authority_and_boundaries(eval_concept, ep_req)
            epistemic_blocked = not ep_allowed
        else:
            epistemic_blocked = True

        meridian_res: dict[str, Any] | None = None
        meridian_ok = True
        if self.meridian_evaluator is not None:
            meridian_res = _invoke_meridian_evaluator(
                self.meridian_evaluator,
                tmp_cand_dir,
                tmp_base_dir,
                target_concepts_with_siblings,
            )
            meridian_ok = bool(meridian_res.get("passed"))

        passed = bool(
            att_ok
            and sql_compile_ok
            and rls_enforced
            and rbac_blocked
            and epistemic_blocked
            and meridian_ok
        )
        summary: dict[str, Any] = {
            "task": "connected_repo_locked_verification_exam",
            "passed": passed,
            "attestations_passed": att_ok,
            "failed_attestations": failed_atts,
            "dialects": dialects_checked,
            "sql_compile_ok": sql_compile_ok,
            "rls_enforced": rls_enforced,
            "rbac_blocked": rbac_blocked,
            "epistemic_blocked": epistemic_blocked,
            "target_concepts": target_concepts_with_siblings,
        }
        if meridian_res is not None:
            summary["meridian_result"] = meridian_res
        return passed, summary

    def _evaluate_drifted_repo(
        self,
        repo_dir: Path,
        concept: OKFConcept,
        catalog: dict[str, OKFConcept],
        baseline_yaml: str,
    ) -> tuple[bool, dict[str, Any]]:
        baseline_sha = _canonical_text_sha256(baseline_yaml)
        target_concepts_with_siblings = [concept.concept_id]
        for cid, sib in sorted(catalog.items()):
            if cid == concept.concept_id:
                continue
            if sib.ossie_model == concept.ossie_model and sib.attestation_sha256 == baseline_sha:
                target_concepts_with_siblings.append(cid)

        with tempfile.TemporaryDirectory(prefix="stp_sentinel_eval_") as tmpdir:
            root_tmp = Path(tmpdir)
            tmp_cand_dir = root_tmp / "cand"
            tmp_base_dir = root_tmp / "base"
            shutil.copytree(repo_dir / "okf", tmp_cand_dir / "okf")
            shutil.copytree(repo_dir / "ossie", tmp_cand_dir / "ossie")
            shutil.copytree(repo_dir / "okf", tmp_base_dir / "okf")
            shutil.copytree(repo_dir / "ossie", tmp_base_dir / "ossie")

            base_ossie_file = (tmp_base_dir / concept.ossie_model).resolve()
            base_ossie_file.parent.mkdir(parents=True, exist_ok=True)
            base_ossie_file.write_text(baseline_yaml.replace("\r\n", "\n"), encoding="utf-8")

            is_full_catalog = (
                "concept.net_revenue" in catalog and "concept.inventory_at_risk" in catalog
            )
            if is_full_catalog:
                eval_fn = self.meridian_evaluator or _resolve_meridian_evaluator(repo_dir)
                if eval_fn is not None:
                    res = _invoke_meridian_evaluator(
                        eval_fn,
                        tmp_cand_dir,
                        tmp_base_dir,
                        target_concepts_with_siblings,
                    )
                else:
                    res = run_candidate_eval_gate(
                        tmp_cand_dir,
                        tmp_base_dir,
                        target_concepts=target_concepts_with_siblings,
                    )
                return bool(res.get("passed")), res

            return self._run_connected_repo_exam(
                tmp_cand_dir,
                tmp_base_dir,
                concept,
                target_concepts_with_siblings,
            )

    def scan_workspace(
        self,
        workspace_root: Path | str | None = None,
        *,
        repo_path: Path | str | None = None,
        baseline_ref: str | None = None,
        baseline_yamls: dict[str, str] | None = None,
        include_provenance: bool = True,
    ) -> SentinelScanReport:
        return self.scan(
            workspace_root=workspace_root,
            repo_path=repo_path,
            baseline_ref=baseline_ref,
            baseline_yamls=baseline_yamls,
            include_provenance=include_provenance,
        )

    def scan(
        self,
        workspace_root: Path | str | None = None,
        *,
        repo_path: Path | str | None = None,
        baseline_ref: str | None = None,
        baseline_yamls: dict[str, str] | None = None,
        include_provenance: bool = True,
        tenant_id: str | None = None,
    ) -> SentinelScanReport:
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        if repo_path is None and workspace_root is None and self.repo_root is not None:
            repo_path = self.repo_root

        if repo_path is not None:
            rp = Path(repo_path).resolve()
            if not rp.exists() or not rp.is_dir():
                raise ValueError(f"Repository path does not exist or is not a directory: {repo_path}")
            repo_dirs = [rp]
            effective_root = str(rp.parent)
        else:
            raw_ws = workspace_root if workspace_root is not None else self.workspace_root
            if raw_ws is None:
                raise ValueError("Either workspace_root or repo_path must be provided.")
            ws = Path(raw_ws).resolve()
            if not ws.exists() or not ws.is_dir():
                raise ValueError(f"Workspace root does not exist or is not a directory: {raw_ws}")
            repo_dirs = _discover_okf_repos(ws)
            effective_root = str(ws)

        detected_utc = _now_utc_iso()
        repos_scanned = 0
        concepts_checked = 0
        okf_attestations: list[dict[str, str]] = []
        pending_incidents: list[dict[str, Any]] = []

        for repo_dir in repo_dirs:
            if not (repo_dir / "okf").is_dir():
                continue
            try:
                catalog = load_okf_catalog(repo_dir)
            except Exception:
                repos_scanned += 1
                continue
            if not catalog:
                continue

            repos_scanned += 1
            for concept in sorted(catalog.values(), key=lambda c: c.concept_id):
                concepts_checked += 1
                expected_sha = concept.attestation_sha256

                ossie_path = (repo_dir / concept.ossie_model).resolve()
                path_safe = True
                try:
                    ossie_path.relative_to(repo_dir.resolve())
                except ValueError:
                    path_safe = False

                actual_sha = ""
                cand_model = None
                verified = False
                cand_yaml_text: str | None = None

                if path_safe and ossie_path.exists() and ossie_path.is_file():
                    try:
                        cand_yaml_text = ossie_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                        actual_sha = canonical_sha256(ossie_path)
                    except Exception:
                        cand_yaml_text = None
                        actual_sha = ""

                try:
                    att_check, cand_model = verify_attestation(concept, repo_dir)
                    verified = bool(att_check.verified)
                    expected_sha = att_check.expected_sha256
                    if att_check.actual_sha256:
                        actual_sha = att_check.actual_sha256
                except Exception:
                    verified = False
                    cand_model = None

                effective_repo = concept.source_repo or repo_dir.name
                okf_attestations.append(
                    {
                        "concept_id": f"{effective_repo}:{concept.concept_id}",
                        "okf_sha256": concept.doc_sha256,
                        "ossie_sha256": actual_sha or expected_sha,
                    }
                )

                if verified:
                    continue

                # Drift detected -> resolve baseline, classify, evaluate, and stage incident
                baseline_yaml, baseline_source = _resolve_baseline_ossie_yaml(
                    repo_dir,
                    concept,
                    baseline_ref=baseline_ref,
                    baseline_yamls=baseline_yamls,
                    candidate_yaml=cand_yaml_text,
                )

                classification: DriftClassification
                regression_codes: list[str]
                diff_report: dict[str, Any] | None = None
                eval_passed = False
                eval_summary: dict[str, Any]

                if not path_safe or not ossie_path.exists() or cand_model is None or cand_yaml_text is None:
                    classification = "MISSING_OR_INVALID_MODEL"
                    regression_codes = ["OSSIE_MODEL_MISSING_OR_INVALID"]
                    eval_passed = False
                    eval_summary = {
                        "passed": False,
                        "reason": f"Ossie model missing or invalid: {concept.ossie_model}",
                    }
                elif baseline_yaml is None:
                    classification = "BASELINE_UNAVAILABLE"
                    regression_codes = ["BASELINE_UNAVAILABLE"]
                    eval_passed = False
                    eval_summary = {
                        "passed": False,
                        "reason": "BASELINE_UNAVAILABLE: fail-closed because pre-drift Ossie YAML baseline could not be recovered.",
                    }
                else:
                    try:
                        drep: SemanticDiffReport = diff_ossie_yaml(baseline_yaml, cand_yaml_text)
                        extra_breaking = _detect_additional_governance_regressions(
                            baseline_yaml, cand_yaml_text
                        )
                        diff_report = asdict(drep)
                        breaking = list(drep.breaking_governance_changes)
                        for code in extra_breaking:
                            if code not in breaking:
                                breaking.append(code)
                        diff_report["breaking_governance_changes"] = list(breaking)
                    except Exception as exc:
                        classification = "BASELINE_UNAVAILABLE"
                        regression_codes = ["BASELINE_DIFF_FAILED", "BASELINE_UNAVAILABLE"]
                        diff_report = {"error": str(exc)}
                        eval_passed = False
                        eval_summary = {
                            "passed": False,
                            "reason": f"BASELINE_DIFF_FAILED: {exc}",
                        }
                    else:
                        if breaking:
                            classification = "GOVERNANCE_REGRESSION"
                            regression_codes = breaking
                            eval_passed = False
                            eval_summary = {
                                "passed": False,
                                "skipped": True,
                                "reason": f"Governance regression blocked prior to promotion: {breaking}",
                            }
                        elif concept.ossie_metric not in cand_model.metrics:
                            classification = "MISSING_OR_INVALID_MODEL"
                            regression_codes = ["OSSIE_MODEL_MISSING_OR_INVALID"]
                            eval_passed = False
                            eval_summary = {
                                "passed": False,
                                "reason": f"Metric '{concept.ossie_metric}' missing from '{concept.ossie_model}'.",
                            }
                        else:
                            classification = "SAFE_EDIT"
                            regression_codes = []
                            eval_passed, eval_summary = self._evaluate_drifted_repo(
                                repo_dir,
                                concept,
                                catalog,
                                baseline_yaml,
                            )

                if classification == "SAFE_EDIT" and eval_passed:
                    outcome: IncidentOutcome = "REATTESTATION_PR_BUNDLE"
                    severity: IncidentSeverity = "INFO"
                    requires_human_approval = True
                else:
                    outcome = "P1_GOVERNANCE_BLOCK"
                    severity = "P1"
                    requires_human_approval = False

                pending_incidents.append(
                    {
                        "detected_utc": detected_utc,
                        "repo": effective_repo,
                        "repo_path": str(repo_dir),
                        "concept": concept,
                        "expected_sha": expected_sha,
                        "actual_sha": actual_sha,
                        "classification": classification,
                        "regression_codes": regression_codes,
                        "diff_report": diff_report,
                        "baseline_source": baseline_source,
                        "eval_passed": eval_passed,
                        "eval_summary": eval_summary,
                        "outcome": outcome,
                        "severity": severity,
                        "requires_human_approval": requires_human_approval,
                    }
                )

        with self._lock:
            self._scan_seq += 1
            scan_id = f"SCAN-{self._scan_seq:04d}"
            self._last_scan_utc = detected_utc
            self._last_okf_attestations = list(okf_attestations)

            appended: list[tuple[str, dict[str, Any], int, str]] = []
            for item in pending_incidents:
                incident_id = self._next_incident_id_locked()
                c_obj: OKFConcept = item["concept"]
                ledger_payload: dict[str, Any] = {
                    "event": "sentinel_drift_incident",
                    "incident_id": incident_id,
                    "repo": item["repo"],
                    "repo_path": item["repo_path"],
                    "concept_id": c_obj.concept_id,
                    "okf_source_path": c_obj.source_path,
                    "ossie_model": c_obj.ossie_model,
                    "classification": item["classification"],
                    "regression_codes": item["regression_codes"],
                    "expected_sha256": item["expected_sha"],
                    "actual_sha256": item["actual_sha"],
                    "okf_sha256": c_obj.doc_sha256,
                    "ossie_sha256": item["actual_sha"] or item["expected_sha"],
                    "baseline_source": item["baseline_source"],
                    "eval_passed": item["eval_passed"],
                    "eval_summary": item["eval_summary"],
                    "diff_report": item["diff_report"],
                    "outcome": item["outcome"],
                    "severity": item["severity"],
                    "requires_human_approval": item["requires_human_approval"],
                    "tenant_id": eff_tenant,
                    "autonomous_action_executed": False,
                }
                r_idx, r_hash = self.ledger.append(ledger_payload)
                appended.append((incident_id, item, r_idx, r_hash))

            if include_provenance:
                audit_bundle = self.ledger.export_audit_bundle(
                    signer=self.signer,
                    cosign_attestor=self.cosign_attestor,
                    okf_attestations=okf_attestations,
                )
            else:
                audit_bundle = self.ledger.export_audit_bundle(
                    okf_attestations=okf_attestations,
                )

            merkle_root = str(audit_bundle["merkle_root"])
            provenance = audit_bundle.get("provenance")

            incidents: list[SentinelIncident] = []
            for incident_id, item, r_idx, r_hash in appended:
                c_obj = item["concept"]
                p1_report: dict[str, Any] | None = None
                reattest_bundle: dict[str, Any] | None = None
                if item["outcome"] == "P1_GOVERNANCE_BLOCK":
                    p1_report = {
                        "report_type": "P1_GOVERNANCE_BLOCK",
                        "severity": "P1",
                        "incident_id": incident_id,
                        "repo": item["repo"],
                        "concept_id": c_obj.concept_id,
                        "status": "DRIFT_BLOCKED",
                        "regression_codes": list(item["regression_codes"]),
                        "eval_passed": False,
                        "receipt_hash": r_hash,
                        "merkle_root": merkle_root,
                        "remediation_required": (
                            "Revert unauthorized Ossie YAML governance regression or submit "
                            "HITL Policy Override + full Meridian exam."
                        ),
                        "auto_attest_allowed": False,
                    }
                else:
                    reattest_bundle = {
                        "bundle_type": "REATTESTATION_PR_BUNDLE",
                        "incident_id": incident_id,
                        "repo": item["repo"],
                        "concept_id": c_obj.concept_id,
                        "okf_source_path": c_obj.source_path,
                        "ossie_model": c_obj.ossie_model,
                        "old_sha256": item["expected_sha"],
                        "new_sha256": item["actual_sha"],
                        "eval_passed": True,
                        "requires_human_approval": True,
                        "approved_command": (
                            f"python -m semantic_trust_plane.cli --repo-root {item['repo_path']} "
                            f"attest --concept {c_obj.concept_id}"
                        ),
                        "patch_preview": {
                            "file": c_obj.source_path,
                            "field": "attestation_sha256",
                            "old_value": item["expected_sha"],
                            "new_value": item["actual_sha"],
                        },
                        "receipt_hash": r_hash,
                        "merkle_root": merkle_root,
                    }

                inc = SentinelIncident(
                    incident_id=incident_id,
                    detected_utc=item["detected_utc"],
                    repo=item["repo"],
                    repo_path=item["repo_path"],
                    concept_id=c_obj.concept_id,
                    okf_source_path=c_obj.source_path,
                    ossie_model=c_obj.ossie_model,
                    expected_sha256=item["expected_sha"],
                    actual_sha256=item["actual_sha"],
                    classification=item["classification"],
                    regression_codes=list(item["regression_codes"]),
                    diff_report=item["diff_report"],
                    baseline_source=item["baseline_source"],
                    eval_passed=item["eval_passed"],
                    eval_summary=item["eval_summary"],
                    outcome=item["outcome"],
                    severity=item["severity"],
                    requires_human_approval=item["requires_human_approval"],
                    p1_block_report=p1_report,
                    reattestation_pr_bundle=reattest_bundle,
                    receipt_index=r_idx,
                    receipt_hash=r_hash,
                    provenance=dict(provenance) if isinstance(provenance, dict) else {},
                    tenant_id=eff_tenant,
                )
                incidents.append(inc)
                self._incidents[incident_id] = inc
                self._incident_order.append(incident_id)

        p1_count = sum(1 for i in incidents if i.outcome == "P1_GOVERNANCE_BLOCK")
        pr_count = sum(1 for i in incidents if i.outcome == "REATTESTATION_PR_BUNDLE")
        return SentinelScanReport(
            scan_id=scan_id,
            generated_utc=detected_utc,
            workspace_root=effective_root,
            repos_scanned=repos_scanned,
            concepts_checked=concepts_checked,
            drifted_concepts=len(incidents),
            p1_block_count=p1_count,
            reattestation_bundle_count=pr_count,
            all_clean=(len(incidents) == 0),
            has_p1_blocks=(p1_count > 0),
            merkle_root=merkle_root,
            incidents=incidents,
            provenance=dict(provenance) if isinstance(provenance, dict) else None,
            audit_bundle=audit_bundle,
        )

    def _incident_from_ledger_entry(
        self,
        entry: dict[str, Any],
        merkle_root: str,
    ) -> SentinelIncident:
        payload = entry.get("payload") or {}
        iid = str(payload.get("incident_id") or f"SENT-{int(entry.get('index', 0)) + 1:04d}")
        with self._lock:
            if iid in self._incidents:
                return self._incidents[iid]

        r_idx = int(entry.get("index", 0))
        r_hash = str(entry.get("entry_hash", ""))
        outcome: IncidentOutcome = (
            "REATTESTATION_PR_BUNDLE"
            if payload.get("outcome") == "REATTESTATION_PR_BUNDLE"
            else "P1_GOVERNANCE_BLOCK"
        )
        severity: IncidentSeverity = "INFO" if outcome == "REATTESTATION_PR_BUNDLE" else "P1"
        repo_name = str(payload.get("repo", ""))
        repo_path = str(payload.get("repo_path", ""))
        concept_id = str(payload.get("concept_id", ""))
        okf_source_path = str(payload.get("okf_source_path", ""))
        ossie_model = str(payload.get("ossie_model", ""))
        expected_sha = str(payload.get("expected_sha256", ""))
        actual_sha = str(payload.get("actual_sha256", ""))
        reg_codes = [str(x) for x in (payload.get("regression_codes") or [])]
        eval_passed = bool(payload.get("eval_passed", False))
        requires_human_approval = bool(
            payload.get("requires_human_approval", outcome == "REATTESTATION_PR_BUNDLE")
        )

        p1_report: dict[str, Any] | None = None
        reattest_bundle: dict[str, Any] | None = None
        if outcome == "P1_GOVERNANCE_BLOCK":
            p1_report = {
                "report_type": "P1_GOVERNANCE_BLOCK",
                "severity": "P1",
                "incident_id": iid,
                "repo": repo_name,
                "concept_id": concept_id,
                "status": "DRIFT_BLOCKED",
                "regression_codes": reg_codes,
                "eval_passed": False,
                "receipt_hash": r_hash,
                "merkle_root": merkle_root,
                "remediation_required": (
                    "Revert unauthorized Ossie YAML governance regression or submit "
                    "HITL Policy Override + full Meridian exam."
                ),
                "auto_attest_allowed": False,
            }
        else:
            reattest_bundle = {
                "bundle_type": "REATTESTATION_PR_BUNDLE",
                "incident_id": iid,
                "repo": repo_name,
                "concept_id": concept_id,
                "okf_source_path": okf_source_path,
                "ossie_model": ossie_model,
                "old_sha256": expected_sha,
                "new_sha256": actual_sha,
                "eval_passed": True,
                "requires_human_approval": True,
                "approved_command": (
                    f"python -m semantic_trust_plane.cli --repo-root {repo_path} "
                    f"attest --concept {concept_id}"
                ),
                "patch_preview": {
                    "file": okf_source_path,
                    "field": "attestation_sha256",
                    "old_value": expected_sha,
                    "new_value": actual_sha,
                },
                "receipt_hash": r_hash,
                "merkle_root": merkle_root,
            }

        return SentinelIncident(
            incident_id=iid,
            detected_utc=str(entry.get("timestamp_utc", "")),
            repo=repo_name,
            repo_path=repo_path,
            concept_id=concept_id,
            okf_source_path=okf_source_path,
            ossie_model=ossie_model,
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
            classification=payload.get("classification", "BASELINE_UNAVAILABLE"),
            regression_codes=reg_codes,
            diff_report=payload.get("diff_report"),
            baseline_source=str(payload.get("baseline_source", "unavailable")),
            eval_passed=eval_passed,
            eval_summary=dict(payload.get("eval_summary") or {}),
            outcome=outcome,
            severity=severity,
            requires_human_approval=requires_human_approval,
            p1_block_report=p1_report,
            reattestation_pr_bundle=reattest_bundle,
            receipt_index=r_idx,
            receipt_hash=r_hash,
            provenance={},
            tenant_id=str(payload.get("tenant_id", "default")),
        )

    def _collect_all_incidents(self, *, tenant_id: str | None = None) -> list[SentinelIncident]:
        scoped = is_tenant_scoped(tenant_id or self._tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self._tenant_id)
        merkle_root = self.ledger.compute_merkle_root()
        out: list[SentinelIncident] = []
        for entry in self.ledger.entries:
            payload = entry.get("payload")
            if isinstance(payload, dict) and payload.get("event") == "sentinel_drift_incident":
                inc = self._incident_from_ledger_entry(entry, merkle_root)
                if scoped and inc.tenant_id != eff_tenant:
                    continue
                out.append(inc)
        return out

    def list_incidents(self, *, outcome: str | None = None, tenant_id: str | None = None) -> list[dict[str, Any]]:
        items = self._collect_all_incidents(tenant_id=tenant_id)
        if outcome is not None:
            items = [i for i in items if i.outcome == outcome]
        return [i.to_dict() for i in items]

    def get_incident(self, incident_id: str, *, tenant_id: str | None = None) -> SentinelIncident:
        with self._lock:
            if incident_id in self._incidents:
                inc = self._incidents[incident_id]
                enforce_tenant_access(
                    inc.tenant_id,
                    tenant_id or self._tenant_id,
                    resource=f"sentinel_incident '{incident_id}'",
                )
                return inc
        for inc in self._collect_all_incidents():
            if inc.incident_id == incident_id:
                enforce_tenant_access(
                    inc.tenant_id,
                    tenant_id or self._tenant_id,
                    resource=f"sentinel_incident '{incident_id}'",
                )
                return inc
        raise KeyError(f"Unknown sentinel incident_id: {incident_id}")

    def status(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        chain_ok, _ = self.ledger.verify_chain()
        merkle_root = self.ledger.compute_merkle_root()
        incidents = self._collect_all_incidents(tenant_id=tenant_id)
        p1_blocks = sum(1 for i in incidents if i.outcome == "P1_GOVERNANCE_BLOCK")
        pr_bundles = sum(1 for i in incidents if i.outcome == "REATTESTATION_PR_BUNDLE")
        with self._lock:
            total_scans = self._scan_seq
            last_scan_utc = self._last_scan_utc
        return {
            "chain_verified": chain_ok,
            "merkle_root": merkle_root,
            "total_scans": total_scans,
            "total_incidents": len(incidents),
            "p1_blocks": p1_blocks,
            "reattestation_bundles": pr_bundles,
            "last_scan_utc": last_scan_utc,
            "latest_incidents": [i.to_dict() for i in incidents[-10:]],
        }

    def export_bundle(self, *, include_provenance: bool = True) -> dict[str, Any]:
        with self._lock:
            atts = list(self._last_okf_attestations) if self._last_okf_attestations else None
        if include_provenance:
            return self.ledger.export_audit_bundle(
                signer=self.signer,
                cosign_attestor=self.cosign_attestor,
                okf_attestations=atts,
            )
        return self.ledger.export_audit_bundle(okf_attestations=atts)
