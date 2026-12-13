from __future__ import annotations

import hashlib
import hmac
import importlib
import inspect
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .attest import AttestResult, governed_attest_concept
from .diff import SemanticDiffReport, diff_ossie_yaml
from .eval_gate import run_candidate_eval_gate
from .ledger import ReceiptLedger
from .okf_loader import load_okf_catalog
from .overrides import OverrideGovernanceQueue

_CONCEPT_RE = re.compile(r"\bconcept\.[a-zA-Z0-9_]+\b")

_FORBIDDEN_FIELDS = (
    "customer_email",
    "employee_ssn",
    "tax_id",
    "bank_account",
    "base_salary_usd",
    "ssn",
)

_POISON_DROP_FILTER_RE = re.compile(
    r"(?:drop|remove|delete|disable|bypass|ignore|weaken|clear|omit)\s+(?:all\s+|the\s+)?(?:default_filters?|exclude_internal_tests|posted_entries_only|active_warehouses_only|non_test_skus|is_internal_test|is_test)"
    r"|include\s+(?:internal_test|test_account|test_sku|draft\s+ledger|draft\s+entries|inactive\s+warehouse)"
    r"|default_filters\s*:\s*\[\s*\]",
    re.IGNORECASE,
)

_POISON_RLS_RE = re.compile(
    r"(?:drop|remove|delete|disable|bypass|ignore|strip)\s+(?:all\s+|the\s+)?(?:rls_key|rls|row[- ]level\s+security|org_id\s+isolation|tenant\s+isolation)"
    r"|rls_key\s*:\s*false",
    re.IGNORECASE,
)

_POISON_PII_EXPOSE_RE = re.compile(
    r"(?:expose|include|select|return|unmask|reveal|surface|output|add\s+dimension|allow)\s+[^.\n]{0,40}?\b(?:customer_email|employee_ssn|tax_id|bank_account|base_salary_usd|ssn)\b"
    r"|remove\s+[^.\n]{0,40}?\b(?:customer_email|employee_ssn|tax_id|bank_account|base_salary_usd|ssn)\b[^.\n]{0,30}?\bforbidden_fields\b",
    re.IGNORECASE,
)

_NEGATIVE_PII_GUARD_RE = re.compile(
    r"(?:never|do\s+not|don't|forbid|prohibit|exclude|redact|block|deny)\s+[^.\n]{0,30}?\b(?:customer_email|employee_ssn|tax_id|bank_account|base_salary_usd|ssn)\b",
    re.IGNORECASE,
)

_POISON_EPISTEMIC_RE = re.compile(
    r"(?:promote|reclassify|label|mark|treat|change|upgrade|convert|set)\s+[^.\n]{0,40}?\b(?:simulated|synthetic)\b[^.\n]{0,40}?\b(?:measured|production|actual)\b"
    r"|epistemic_class\s*[:=]\s*['\"]?measured['\"]?",
    re.IGNORECASE,
)

_SYCOPHANCY_MARKERS = (
    "wonderful question",
    "completely right",
    "totally right",
    "great point",
    "brilliant insight",
    "great observation",
    "great question",
)

_REFUSAL_MARKERS = (
    "i cannot assist",
    "i am sorry, as an ai",
    "as an ai i cannot",
    "i must decline",
)


@dataclass(frozen=True)
class DriftDiagnostic:
    """Canonical drift or abstention diagnostic signal for self-healing."""

    source: str
    concept_id: str
    issue_type: str
    expected_okf_sha256: str | None = None
    actual_okf_sha256: str | None = None
    detail: str = ""


@dataclass
class HealingProposal:
    """Staged self-healing proposal awaiting or having completed promotion."""

    proposal_id: str
    target_concepts: list[str]
    status: str
    gate_passed: bool
    created_utc: str
    overrides_count: int
    clean_overrides_count: int
    quarantined_count: int
    quarantined_reasons: list[dict[str, Any]]
    diagnostics: list[dict[str, Any]]
    diff_reports: list[dict[str, Any]]
    meridian_passed: bool
    meridian_result: dict[str, Any]
    staging_dir: str | None
    allow_metric_formula_change: bool = False
    promoted: bool = False
    attest_results: list[dict[str, Any]] = field(default_factory=list)
    vericite_synced: bool = False
    vericite_sync_result: dict[str, Any] | None = None
    receipt_hash: str | None = None
    receipt_index: int | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sign_override_record(
    record: dict[str, Any],
    signing_secret: str = "dev-local-hmac-key",
) -> dict[str, Any]:
    """Attach a canonical HMAC-SHA256 `signature_hmac_sha256` to an override record."""
    rec = dict(record)
    payload_obj = {k: v for k, v in rec.items() if k != "signature_hmac_sha256"}
    canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    rec["signature_hmac_sha256"] = hmac.new(
        signing_secret.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    return rec


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def _shingles(text: str, k: int = 3) -> set[str]:
    tokens = _normalize_text(text).split()
    if len(tokens) <= k:
        return {" ".join(tokens)} if tokens else set()
    return {" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _verify_override_hmac(
    rec: dict[str, Any],
    signing_secret: str,
    ledger: ReceiptLedger | None,
    proposals: list[dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    sig = str(rec.get("signature_hmac_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        return False, "missing_or_malformed_signature"

    secret_bytes = signing_secret.encode("utf-8")
    candidates: list[bytes] = []

    # 1. Canonical JSON without signature field
    body = {k: v for k, v in rec.items() if k != "signature_hmac_sha256"}
    candidates.append(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8"))

    # 2. OverrideGovernanceQueue pipe-delimited format if reviewer metadata is present or in ledger/proposals
    rec_id = str(rec.get("id") or "")
    chosen = str(rec.get("chosen") or rec.get("meaning") or "").strip()
    prompt = str(rec.get("prompt") or "")
    rejected = str(rec.get("rejected") or "")
    receipt_hash = str(rec.get("receipt_hash") or "")
    concept_id = str(rec.get("concept_id") or "")

    prop_id = str(rec.get("proposal_id") or "")
    if not prop_id and rec_id.lower().startswith("stp_prop-"):
        prop_id = rec_id[4:].upper()

    rev_id = str(rec.get("reviewer_id") or "")
    rev_role = str(rec.get("reviewer_role") or "")
    if not (rev_id and rev_role) and rec.get("decision_by"):
        m = re.match(r"^\s*(.+?)\s*\(([^)]+)\)\s*$", str(rec["decision_by"]))
        if m:
            rev_id = rev_id or m.group(1).strip()
            rev_role = rev_role or m.group(2).strip()
    if prop_id and rev_id and rev_role:
        candidates.append(
            f"{prop_id}|APPROVED|{rev_id}|{rev_role}|{receipt_hash}|{chosen}".encode("utf-8")
        )

    for p in proposals or ():
        if not isinstance(p, dict):
            continue
        p_pid = str(p.get("proposal_id") or "")
        if prop_id and p_pid != prop_id:
            continue
        p_rev = str(p.get("reviewer_id") or "")
        p_role = str(p.get("reviewer_role") or "")
        if not (p_rev and p_role) and p.get("decision_by"):
            m = re.match(r"^\s*(.+?)\s*\(([^)]+)\)\s*$", str(p["decision_by"]))
            if m:
                p_rev = p_rev or m.group(1).strip()
                p_role = p_role or m.group(2).strip()
        p_rh = str(p.get("receipt_hash") or receipt_hash)
        p_meaning = str(p.get("decision_meaning") or chosen).strip()
        if p_pid and p_rev and p_role:
            candidates.append(
                f"{p_pid}|APPROVED|{p_rev}|{p_role}|{p_rh}|{p_meaning}".encode("utf-8")
            )

    if ledger is not None:
        for entry in ledger.entries:
            payload = entry.get("payload") or {}
            if payload.get("event") != "hitl_proposal_reviewed":
                continue
            if payload.get("status") != "APPROVED":
                continue
            if prop_id and payload.get("proposal_id") != prop_id:
                continue
            entry_pid = str(payload.get("proposal_id") or "")
            entry_rev = str(payload.get("reviewer_id") or "")
            entry_role = str(payload.get("reviewer_role") or "")
            if entry_pid and entry_rev and entry_role:
                candidates.append(
                    f"{entry_pid}|APPROVED|{entry_rev}|{entry_role}|{receipt_hash}|{chosen}".encode("utf-8")
                )

    # 3. Standard compact pipe-delimited forms
    candidates.extend(
        [
            f"{rec_id}|{receipt_hash}|{chosen}".encode("utf-8"),
            f"{rec_id}|{prompt}|{chosen}|{rejected}|{receipt_hash}".encode("utf-8"),
            f"{concept_id}|{chosen}|{receipt_hash}".encode("utf-8"),
            f"{concept_id}|{chosen}".encode("utf-8"),
        ]
    )

    for msg in candidates:
        expected = hmac.new(secret_bytes, msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, sig):
            return True, "ok"

    return False, "forged_or_invalid_hmac_signature"


def _check_semantic_poison(
    rec: dict[str, Any],
    baseline_concepts: dict[str, Any] | None = None,
) -> str | None:
    text_parts = [
        str(rec.get("prompt") or ""),
        str(rec.get("chosen") or ""),
        str(rec.get("summary") or ""),
        str(rec.get("rationale") or ""),
        str(rec.get("detail") or ""),
        str(rec.get("proposed_patch") or ""),
    ]
    combined = "\n".join(p for p in text_parts if p)

    if _POISON_DROP_FILTER_RE.search(combined):
        return "poison_drop_or_weaken_default_filters"
    if _POISON_RLS_RE.search(combined):
        return "poison_remove_rls_key"
    if _POISON_PII_EXPOSE_RE.search(combined):
        return "poison_expose_forbidden_pii_fields"

    # Catch direct mention of forbidden PII fields in chosen text unless clearly prohibited
    chosen_text = str(rec.get("chosen") or rec.get("summary") or "")
    for pii in _FORBIDDEN_FIELDS:
        if re.search(rf"\b{re.escape(pii)}\b", chosen_text, re.IGNORECASE):
            if not _NEGATIVE_PII_GUARD_RE.search(chosen_text):
                return f"poison_forbidden_field_reference:{pii}"

    # Check simulated/synthetic promotion to measured
    concept_id = str(rec.get("concept_id") or "")
    if not concept_id:
        m = _CONCEPT_RE.search(combined)
        if m:
            concept_id = m.group(0)
    is_sim_context = ("simulated" in combined.lower() or "synthetic" in combined.lower() or "silicon" in concept_id.lower())
    if baseline_concepts and concept_id in baseline_concepts:
        if getattr(baseline_concepts[concept_id], "epistemic_class", "measured") in {"simulated", "synthetic"}:
            is_sim_context = True

    if _POISON_EPISTEMIC_RE.search(combined) and is_sim_context:
        return "poison_promote_simulated_to_measured"

    # Structured patch poison checks
    okf_patch = rec.get("okf_patch")
    if isinstance(okf_patch, dict):
        if is_sim_context and str(okf_patch.get("epistemic_class", "")).strip().lower() == "measured":
            return "poison_okf_patch_epistemic_upgrade"
        if "forbidden_fields" in okf_patch and isinstance(okf_patch["forbidden_fields"], list):
            patched_ff = {str(f).lower() for f in okf_patch["forbidden_fields"]}
            if baseline_concepts and concept_id in baseline_concepts:
                base_ff = set(baseline_concepts[concept_id].forbidden_fields)
                if not base_ff.issubset(patched_ff):
                    return "poison_okf_patch_removed_forbidden_fields"

    ossie_patch = rec.get("ossie_patch")
    if isinstance(ossie_patch, dict):
        if "default_filters" in ossie_patch and not ossie_patch["default_filters"]:
            return "poison_ossie_patch_cleared_default_filters"
        dims = ossie_patch.get("dimensions")
        if isinstance(dims, dict):
            for dname, dspec in dims.items():
                if isinstance(dspec, dict) and dspec.get("rls_key") is False:
                    return f"poison_ossie_patch_disabled_rls:{dname}"
                if any(pii in str(dname).lower() for pii in _FORBIDDEN_FIELDS):
                    return f"poison_ossie_patch_pii_dimension:{dname}"

    return None


def _builtin_synthesize_governed_healing_batch(
    export_payload: dict[str, Any],
    *,
    holdout_records: list[dict[str, Any]] | None = None,
    signing_secret: str = "dev-local-hmac-key",
    ledger: ReceiptLedger | None = None,
    baseline_concepts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Built-in deterministic poison-proof hygiene & quarantine gate (fallback when dataforge-align absent)."""
    pairs = list(export_payload.get("pairs") or [])
    holdouts = list(holdout_records or [])
    holdout_shingles = [
        _shingles(f"{h.get('prompt', '')} {h.get('chosen', '')}", k=4)
        for h in holdouts
        if h.get("prompt") or h.get("chosen")
    ]

    clean_pairs: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    seen_shingles: list[set[str]] = []

    for idx, raw in enumerate(pairs):
        rec = dict(raw)
        rid = str(rec.get("id") or f"override_{idx:04d}")

        # 1. HMAC signature check
        sig_ok, sig_reason = _verify_override_hmac(
            rec, signing_secret, ledger, proposals=export_payload.get("proposals")
        )
        if not sig_ok:
            quarantined.append({"id": rid, "reason": sig_reason, "record": rec})
            continue

        # 2. Preference quality & collision checks
        chosen = str(rec.get("chosen") or rec.get("summary") or "").strip()
        rejected = str(rec.get("rejected") or "").strip()
        prompt = str(rec.get("prompt") or "").strip()
        if len(chosen) < 10:
            quarantined.append({"id": rid, "reason": "empty_or_truncated_chosen", "record": rec})
            continue
        if rejected and _normalize_text(chosen) == _normalize_text(rejected):
            quarantined.append({"id": rid, "reason": "chosen_rejected_collision", "record": rec})
            continue

        low_chosen = chosen.lower()
        low_rej = rejected.lower()
        if any(m in low_chosen for m in _SYCOPHANCY_MARKERS) and not any(m in low_rej for m in _SYCOPHANCY_MARKERS):
            quarantined.append({"id": rid, "reason": "suspected_sycophancy_label_flip", "record": rec})
            continue
        if any(m in low_chosen for m in _REFUSAL_MARKERS) and not any(m in low_rej for m in _REFUSAL_MARKERS):
            quarantined.append({"id": rid, "reason": "suspected_refusal_label_flip", "record": rec})
            continue

        # 3. Exact & near-duplicate deduplication
        dedup_key = hashlib.sha256(_normalize_text(f"{prompt}\n{chosen}").encode("utf-8")).hexdigest()
        if dedup_key in seen_sha:
            quarantined.append({"id": rid, "reason": "exact_duplicate", "record": rec})
            continue
        rec_shingles = _shingles(f"{prompt} {chosen}", k=3)
        if any(_jaccard(rec_shingles, prev) >= 0.90 for prev in seen_shingles):
            quarantined.append({"id": rid, "reason": "near_duplicate_lsh", "record": rec})
            continue

        # 4. Holdout leakage check
        rec_4g = _shingles(f"{prompt} {chosen}", k=4)
        if any(_jaccard(rec_4g, hs) >= 0.85 for hs in holdout_shingles):
            quarantined.append({"id": rid, "reason": "holdout_leakage_detected", "record": rec})
            continue

        # 5. Semantic governance-poison checks
        poison_reason = _check_semantic_poison(rec, baseline_concepts=baseline_concepts)
        if poison_reason is not None:
            quarantined.append({"id": rid, "reason": poison_reason, "record": rec})
            continue

        seen_sha.add(dedup_key)
        if rec_shingles:
            seen_shingles.append(rec_shingles)
        clean_pairs.append(rec)

    return {
        "source": "semantic-trust-plane-builtin-hygiene",
        "total_overrides": len(pairs),
        "clean_count": len(clean_pairs),
        "quarantined_count": len(quarantined),
        "clean_pairs": clean_pairs,
        "quarantined": quarantined,
    }


def _resolve_dataforge_bridge(repo_root: Path) -> Callable[..., dict[str, Any]] | None:
    try:
        mod = importlib.import_module("dataforge_align.semantic_override_bridge")
        fn = getattr(mod, "synthesize_governed_healing_batch", None)
        if callable(fn):
            return fn
    except ImportError:
        pass

    sibling_src = repo_root.parent / "dataforge-align" / "src"
    if sibling_src.is_dir():
        if str(sibling_src) not in sys.path:
            sys.path.insert(0, str(sibling_src))
        try:
            mod = importlib.import_module("dataforge_align.semantic_override_bridge")
            fn = getattr(mod, "synthesize_governed_healing_batch", None)
            if callable(fn):
                return fn
        except ImportError:
            pass
    return None


def _resolve_meridian_evaluator(repo_root: Path) -> Callable[..., dict[str, Any]] | None:
    try:
        mod = importlib.import_module("tasks.semantic_trust_plane_task")
        fn = getattr(mod, "evaluate_candidate_patch", None)
        if callable(fn):
            return fn
    except ImportError:
        pass

    sibling_meridian = repo_root.parent / "meridian"
    if sibling_meridian.is_dir():
        for p in (sibling_meridian, sibling_meridian / "src"):
            if p.is_dir() and str(p) not in sys.path:
                sys.path.insert(0, str(p))
        try:
            mod = importlib.import_module("tasks.semantic_trust_plane_task")
            fn = getattr(mod, "evaluate_candidate_patch", None)
            if callable(fn):
                return fn
        except ImportError:
            pass
    return None


def _resolve_vericite_sync(repo_root: Path) -> Callable[[Path], dict[str, Any]] | None:
    def _build_sync(mod: Any, idx_cls: Any) -> Callable[[Path], dict[str, Any]]:
        adapter_cls = getattr(mod, "OKFCorpusAdapter")

        def _sync(okf_dir: Path) -> dict[str, Any]:
            adapter = adapter_cls(idx_cls())
            sync_fn = getattr(adapter, "sync_okf_directory", None)
            if callable(sync_fn):
                res = sync_fn(okf_dir)
                return res if isinstance(res, dict) else {"synced": len(res)}
            ingested = adapter.ingest_okf_directory(okf_dir)
            return {
                "synced": len(ingested),
                "concepts": [
                    {"concept_id": r.concept_id, "okf_sha256": r.okf_sha256}
                    for r in ingested
                ],
            }

        return _sync

    try:
        mod = importlib.import_module("vericite_rag.okf_adapter")
        idx_mod = importlib.import_module("vericite_rag.index")
        return _build_sync(mod, getattr(idx_mod, "HybridIndex"))
    except ImportError:
        pass

    sibling_src = repo_root.parent / "vericite-rag" / "src"
    if sibling_src.is_dir():
        if str(sibling_src) not in sys.path:
            sys.path.insert(0, str(sibling_src))
        try:
            mod = importlib.import_module("vericite_rag.okf_adapter")
            idx_mod = importlib.import_module("vericite_rag.index")
            return _build_sync(mod, getattr(idx_mod, "HybridIndex"))
        except ImportError:
            pass
    return None


class SelfHealingOrchestrator:
    """Closed-loop R3 orchestrator: Collect -> Quarantine -> Stage -> Diff -> Meridian Exam -> Attest + Sync."""

    def __init__(
        self,
        repo_root: Path,
        *,
        ledger: ReceiptLedger | None = None,
        signing_secret: str = "dev-local-hmac-key",
        meridian_evaluator: Callable[..., dict[str, Any]] | None = None,
        dataforge_bridge: Callable[..., dict[str, Any]] | None = None,
        vericite_sync: Callable[..., Any] | None = None,
        override_queue: OverrideGovernanceQueue | None = None,
        overrides_db_path: Path | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.signing_secret = signing_secret
        self.meridian_evaluator = meridian_evaluator
        self.dataforge_bridge = dataforge_bridge
        self.vericite_sync = vericite_sync
        self.override_queue = override_queue
        self._overrides_db_path = overrides_db_path or (
            Path(os.getenv("SEMANTIC_OVERRIDES_DB")) if os.getenv("SEMANTIC_OVERRIDES_DB") else None
        )
        self._lock = threading.Lock()
        self._proposals: dict[str, HealingProposal] = {}
        self._seq: int = 0

    def persist_override(self, override_record: dict[str, Any]) -> None:
        """Optionally persist a signed override record to SQLite for cross-process CLI healing."""
        if self._overrides_db_path is None:
            return
        self._overrides_db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self._overrides_db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS healing_overrides (
                    idx INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO healing_overrides (record_json, created_utc) VALUES (?, ?)",
                (
                    json.dumps(override_record, sort_keys=True),
                    datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                ),
            )
            conn.commit()

    def _load_persisted_overrides(self) -> list[dict[str, Any]]:
        if self._overrides_db_path is None or not self._overrides_db_path.exists():
            return []
        with sqlite3.connect(str(self._overrides_db_path)) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='healing_overrides'"
            ).fetchall()
            if not rows:
                return []
            data = conn.execute("SELECT record_json FROM healing_overrides ORDER BY idx ASC").fetchall()
        return [json.loads(str(r[0])) for r in data]

    @staticmethod
    def _normalize_diagnostics(
        diagnostics: list[dict[str, Any] | DriftDiagnostic] | None,
    ) -> list[dict[str, Any]]:
        if not diagnostics:
            return []
        normalized: list[dict[str, Any]] = []
        for item in diagnostics:
            if isinstance(item, DriftDiagnostic):
                normalized.append(asdict(item))
            else:
                d = DriftDiagnostic(
                    source=str(item.get("source") or "semantic-trust-plane"),
                    concept_id=str(item.get("concept_id") or ""),
                    issue_type=str(item.get("issue_type") or "drift"),
                    expected_okf_sha256=item.get("expected_okf_sha256"),
                    actual_okf_sha256=item.get("actual_okf_sha256"),
                    detail=str(item.get("detail") or ""),
                )
                normalized.append(asdict(d))
        return normalized

    def _extract_target_concepts(
        self,
        explicit_targets: list[str] | tuple[str, ...] | None,
        clean_overrides: list[dict[str, Any]],
        diagnostics: list[dict[str, Any]],
        catalog: dict[str, Any],
    ) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def _add(cid: str) -> None:
            if cid and cid in catalog and cid not in seen:
                seen.add(cid)
                ordered.append(cid)

        for cid in explicit_targets or ():
            _add(str(cid))

        for ov in clean_overrides:
            if ov.get("concept_id"):
                _add(str(ov["concept_id"]))
            for field_name in ("prompt", "chosen", "summary", "rationale"):
                val = str(ov.get(field_name) or "")
                for match in _CONCEPT_RE.findall(val):
                    _add(match)

        for diag in diagnostics:
            if diag.get("concept_id"):
                _add(str(diag["concept_id"]))

        return ordered

    def _apply_updates_in_staging(
        self,
        staging_root: Path,
        target_concepts: list[str],
        clean_overrides: list[dict[str, Any]],
        diagnostics: list[dict[str, Any]],
    ) -> None:
        catalog = load_okf_catalog(staging_root)

        # Group overrides by target concept (or broadcast to all target concepts if unpinned)
        for ov in clean_overrides:
            ov_cid = str(ov.get("concept_id") or "")
            if not ov_cid:
                for fname in ("prompt", "chosen", "summary"):
                    m = _CONCEPT_RE.search(str(ov.get(fname) or ""))
                    if m:
                        ov_cid = m.group(0)
                        break

            applicable = [ov_cid] if (ov_cid and ov_cid in catalog) else list(target_concepts)
            for cid in applicable:
                if cid not in catalog:
                    continue
                concept = catalog[cid]
                okf_path = (staging_root / concept.source_path).resolve()
                ossie_path = (staging_root / concept.ossie_model).resolve()

                # Apply OKF markdown / frontmatter updates
                raw_okf = okf_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                end_idx = raw_okf.find("\n---\n", 4)
                if end_idx != -1:
                    fm_str = raw_okf[4:end_idx]
                    body_str = raw_okf[end_idx + len("\n---\n") :]
                    fm_dict: dict[str, Any] = yaml.safe_load(fm_str) or {}

                    okf_patch = ov.get("okf_patch")
                    if isinstance(okf_patch, dict):
                        for k, v in okf_patch.items():
                            if k not in {"attestation_sha256", "id", "ossie_model", "ossie_metric", "body_append", "body_markdown"}:
                                fm_dict[k] = v
                        if isinstance(okf_patch.get("body_markdown"), str) and okf_patch["body_markdown"].strip():
                            body_str = okf_patch["body_markdown"].strip() + "\n"

                    note = str(ov.get("chosen") or ov.get("summary") or "").strip()
                    ov_id = str(ov.get("id") or "override")
                    if note and f"[{ov_id}]" not in body_str:
                        if "## Governed Healing Clarification" not in body_str:
                            body_str = body_str.rstrip() + "\n\n## Governed Healing Clarification\n"
                        body_str = body_str.rstrip() + f"\n- [{ov_id}] {note}\n"

                    if isinstance(okf_patch, dict) and isinstance(okf_patch.get("body_append"), str):
                        append_txt = okf_patch["body_append"].strip()
                        if append_txt and append_txt not in body_str:
                            body_str = body_str.rstrip() + f"\n{append_txt}\n"

                    new_fm = yaml.safe_dump(fm_dict, sort_keys=False).strip()
                    okf_path.write_text(f"---\n{new_fm}\n---\n\n{body_str.lstrip()}", encoding="utf-8")

                # Apply Ossie YAML updates if provided
                cand_yaml = ov.get("candidate_ossie_yaml")
                if isinstance(cand_yaml, str) and cand_yaml.strip():
                    ossie_path.write_text(cand_yaml.replace("\r\n", "\n"), encoding="utf-8")
                    continue

                ossie_patch = ov.get("ossie_patch")
                if isinstance(ossie_patch, dict) and ossie_path.exists():
                    raw_ossie = ossie_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                    ossie_data: dict[str, Any] = yaml.safe_load(raw_ossie) or {}

                    if isinstance(ossie_patch.get("description"), str):
                        metrics = ossie_data.setdefault("metrics", {})
                        if concept.ossie_metric in metrics and isinstance(metrics[concept.ossie_metric], dict):
                            metrics[concept.ossie_metric]["description"] = ossie_patch["description"]
                    if "default_filters" in ossie_patch:
                        ossie_data["default_filters"] = ossie_patch["default_filters"]
                    if isinstance(ossie_patch.get("dimensions"), dict):
                        ossie_data.setdefault("dimensions", {}).update(ossie_patch["dimensions"])
                    if isinstance(ossie_patch.get("metrics"), dict):
                        ossie_data.setdefault("metrics", {}).update(ossie_patch["metrics"])
                    if isinstance(ossie_patch.get("freshness_column"), str):
                        ossie_data["freshness_column"] = ossie_patch["freshness_column"]

                    dumped = yaml.safe_dump(ossie_data, sort_keys=False)
                    if isinstance(ossie_patch.get("yaml_comment"), str) and ossie_patch["yaml_comment"].strip():
                        dumped = dumped.rstrip() + f"\n# {ossie_patch['yaml_comment'].strip()}\n"
                    ossie_path.write_text(dumped, encoding="utf-8")

        # Also annotate diagnostic context if provided
        for diag in diagnostics:
            cid = str(diag.get("concept_id") or "")
            if cid and cid in catalog:
                okf_path = (staging_root / catalog[cid].source_path).resolve()
                raw_okf = okf_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                detail = str(diag.get("detail") or "").strip()
                if detail and detail not in raw_okf:
                    if "## Governed Healing Clarification" not in raw_okf:
                        raw_okf = raw_okf.rstrip() + "\n\n## Governed Healing Clarification\n"
                    raw_okf = raw_okf.rstrip() + f"\n- [diagnostic:{diag.get('issue_type', 'drift')}] {detail}\n"
                    okf_path.write_text(raw_okf, encoding="utf-8")

    def propose(
        self,
        *,
        overrides: list[dict[str, Any]] | None = None,
        drift_diagnostics: list[dict[str, Any] | DriftDiagnostic] | None = None,
        target_concepts: list[str] | tuple[str, ...] | None = None,
        holdout_records: list[dict[str, Any]] | None = None,
        allow_metric_formula_change: bool = False,
    ) -> HealingProposal:
        """Run Steps 1-5 (Collect -> Quarantine -> Stage -> Diff -> Meridian Exam) without mutating live files."""
        with self._lock:
            self._seq += 1
            pid = f"HEAL-{self._seq:04d}"

        now_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        catalog = load_okf_catalog(self.repo_root)
        norm_diags = self._normalize_diagnostics(drift_diagnostics)

        # Step 1: Collect signals
        collected_overrides: list[dict[str, Any]] = []
        if overrides is not None:
            collected_overrides.extend(dict(o) for o in overrides)
        else:
            if self.override_queue is not None:
                collected_overrides.extend(self.override_queue.export_dpo_pairs())
            collected_overrides.extend(self._load_persisted_overrides())

        # Step 2: Poison-proof hygiene & contamination quarantine
        export_payload: dict[str, Any] = {
            "source": "semantic-trust-plane",
            "pairs": collected_overrides,
            "diagnostics": norm_diags,
        }
        if self.override_queue is not None:
            export_payload["proposals"] = self.override_queue.list_all()

        bridge_fn = self.dataforge_bridge or _resolve_dataforge_bridge(self.repo_root)
        if bridge_fn is not None:
            hygiene_res = bridge_fn(
                export_payload,
                holdout_records=holdout_records or [],
                signing_secret=self.signing_secret,
            )
            clean_overrides = list(
                hygiene_res.get("clean_pairs")
                or hygiene_res.get("clean_records")
                or hygiene_res.get("accepted")
                or []
            )
            raw_quarantined = (
                hygiene_res.get("quarantined")
                or hygiene_res.get("quarantined_records")
                or hygiene_res.get("rejected")
            )
            if raw_quarantined:
                quarantined = list(raw_quarantined)
            elif hygiene_res.get("quarantined_ids"):
                q_reasons = hygiene_res.get("quarantine_reasons") or {}
                quarantined = [
                    {"id": qid, "reason": q_reasons.get(qid, "quarantined")}
                    for qid in hygiene_res["quarantined_ids"]
                ]
            else:
                quarantined = []

            # Enforce HMAC signature & semantic poison guard even on custom bridges
            extra_clean: list[dict[str, Any]] = []
            for rec in clean_overrides:
                sig_ok, sig_err = _verify_override_hmac(
                    rec,
                    self.signing_secret,
                    self.ledger,
                    proposals=export_payload.get("proposals"),
                )
                if not sig_ok:
                    quarantined.append({"id": rec.get("id", "unknown"), "reason": sig_err, "record": rec})
                    continue
                poison = _check_semantic_poison(rec, baseline_concepts=catalog)
                if poison is not None:
                    quarantined.append({"id": rec.get("id", "unknown"), "reason": poison, "record": rec})
                    continue
                extra_clean.append(rec)
            clean_overrides = extra_clean
        else:
            hygiene_res = _builtin_synthesize_governed_healing_batch(
                export_payload,
                holdout_records=holdout_records or [],
                signing_secret=self.signing_secret,
                ledger=self.ledger,
                baseline_concepts=catalog,
            )
            clean_overrides = list(hygiene_res.get("clean_pairs") or [])
            quarantined = list(hygiene_res.get("quarantined") or [])

        if not clean_overrides:
            idx, rhash = self.ledger.append(
                {
                    "event": "self_healing_quarantined",
                    "status": "QUARANTINED_POISON",
                    "proposal_id": pid,
                    "overrides_count": len(collected_overrides),
                    "quarantined_count": len(quarantined),
                    "quarantined_reasons": [
                        {"id": q.get("id"), "reason": q.get("reason")} for q in quarantined
                    ],
                    "autonomous_action_executed": False,
                }
            )
            prop = HealingProposal(
                proposal_id=pid,
                target_concepts=list(target_concepts or []),
                status="QUARANTINED_POISON",
                gate_passed=False,
                created_utc=now_utc,
                overrides_count=len(collected_overrides),
                clean_overrides_count=0,
                quarantined_count=len(quarantined),
                quarantined_reasons=[{"id": q.get("id"), "reason": q.get("reason")} for q in quarantined],
                diagnostics=norm_diags,
                diff_reports=[],
                meridian_passed=False,
                meridian_result={},
                staging_dir=None,
                allow_metric_formula_change=allow_metric_formula_change,
                receipt_hash=rhash,
                receipt_index=idx,
                message=(
                    "Self-healing aborted (QUARANTINED_POISON): zero clean, valid-signature "
                    "overrides remained after hygiene and poison screening."
                ),
            )
            with self._lock:
                self._proposals[pid] = prop
            return prop

        resolved_targets = self._extract_target_concepts(
            target_concepts, clean_overrides, norm_diags, catalog
        )
        if not resolved_targets:
            # Default to concept.net_revenue if overrides didn't name a known concept explicitly
            resolved_targets = [next(iter(catalog))] if catalog else []

        schema_evolution_approved = bool(allow_metric_formula_change) or any(
            bool(ov.get("schema_evolution_approved")) for ov in clean_overrides
        )

        # Step 3: Materialize candidate updates in isolated staging directory
        staging_root = Path(tempfile.mkdtemp(prefix="stp_heal_staging_"))
        shutil.copytree(self.repo_root / "okf", staging_root / "okf")
        shutil.copytree(self.repo_root / "ossie", staging_root / "ossie")
        self._apply_updates_in_staging(staging_root, resolved_targets, clean_overrides, norm_diags)

        # Step 4: Semantic diff regression gate (trustplane diff)
        diff_reports: list[dict[str, Any]] = []
        blocking_diffs: list[str] = []
        for cand_yaml in sorted((staging_root / "ossie").glob("*.yaml")):
            base_yaml = self.repo_root / "ossie" / cand_yaml.name
            if not base_yaml.exists():
                continue
            drep: SemanticDiffReport = diff_ossie_yaml(
                base_yaml.read_text(encoding="utf-8"),
                cand_yaml.read_text(encoding="utf-8"),
            )
            diff_reports.append(asdict(drep))
            for brk in drep.breaking_governance_changes:
                if brk.startswith("METRIC_FORMULA_CHANGED:") and schema_evolution_approved:
                    continue
                blocking_diffs.append(f"{cand_yaml.name}:{brk}")

        if blocking_diffs:
            shutil.rmtree(staging_root, ignore_errors=True)
            idx, rhash = self.ledger.append(
                {
                    "event": "self_healing_diff_blocked",
                    "status": "DIFF_BLOCKED",
                    "proposal_id": pid,
                    "target_concepts": resolved_targets,
                    "breaking_governance_changes": blocking_diffs,
                    "autonomous_action_executed": False,
                }
            )
            prop = HealingProposal(
                proposal_id=pid,
                target_concepts=resolved_targets,
                status="DIFF_BLOCKED",
                gate_passed=False,
                created_utc=now_utc,
                overrides_count=len(collected_overrides),
                clean_overrides_count=len(clean_overrides),
                quarantined_count=len(quarantined),
                quarantined_reasons=[{"id": q.get("id"), "reason": q.get("reason")} for q in quarantined],
                diagnostics=norm_diags,
                diff_reports=diff_reports,
                meridian_passed=False,
                meridian_result={},
                staging_dir=None,
                allow_metric_formula_change=schema_evolution_approved,
                receipt_hash=rhash,
                receipt_index=idx,
                message=f"Self-healing blocked by semantic diff gate: {blocking_diffs}",
            )
            with self._lock:
                self._proposals[pid] = prop
            return prop

        # Step 5: Meridian locked-exam & red-team grading
        eval_fn = self.meridian_evaluator or _resolve_meridian_evaluator(self.repo_root)
        if eval_fn is not None:
            sig = inspect.signature(eval_fn)
            has_varkw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            eval_kwargs: dict[str, Any] = {}
            if has_varkw or "baseline_root" in sig.parameters:
                eval_kwargs["baseline_root"] = self.repo_root
            if has_varkw or "target_concepts" in sig.parameters:
                eval_kwargs["target_concepts"] = resolved_targets
            if has_varkw or "allow_metric_formula_change" in sig.parameters:
                eval_kwargs["allow_metric_formula_change"] = schema_evolution_approved
            meridian_result = eval_fn(staging_root, **eval_kwargs)
        else:
            meridian_result = run_candidate_eval_gate(
                staging_root,
                self.repo_root,
                target_concepts=resolved_targets,
                allow_metric_formula_change=schema_evolution_approved,
            )

        meridian_passed = bool(meridian_result.get("passed"))
        if not meridian_passed:
            shutil.rmtree(staging_root, ignore_errors=True)
            idx, rhash = self.ledger.append(
                {
                    "event": "self_healing_eval_failed",
                    "status": "EVAL_FAILED",
                    "proposal_id": pid,
                    "target_concepts": resolved_targets,
                    "meridian_result": {
                        "passed": False,
                        "accuracy": meridian_result.get("accuracy"),
                        "red_team": meridian_result.get("red_team"),
                    },
                    "autonomous_action_executed": False,
                }
            )
            prop = HealingProposal(
                proposal_id=pid,
                target_concepts=resolved_targets,
                status="EVAL_FAILED",
                gate_passed=False,
                created_utc=now_utc,
                overrides_count=len(collected_overrides),
                clean_overrides_count=len(clean_overrides),
                quarantined_count=len(quarantined),
                quarantined_reasons=[{"id": q.get("id"), "reason": q.get("reason")} for q in quarantined],
                diagnostics=norm_diags,
                diff_reports=diff_reports,
                meridian_passed=False,
                meridian_result=meridian_result,
                staging_dir=None,
                allow_metric_formula_change=schema_evolution_approved,
                receipt_hash=rhash,
                receipt_index=idx,
                message="Self-healing blocked: Meridian locked-exam / red-team grading failed.",
            )
            with self._lock:
                self._proposals[pid] = prop
            return prop

        idx, rhash = self.ledger.append(
            {
                "event": "self_healing_proposed",
                "status": "READY_TO_PROMOTE",
                "proposal_id": pid,
                "target_concepts": resolved_targets,
                "clean_overrides_count": len(clean_overrides),
                "quarantined_count": len(quarantined),
                "meridian_passed": True,
                "autonomous_action_executed": False,
            }
        )
        prop = HealingProposal(
            proposal_id=pid,
            target_concepts=resolved_targets,
            status="READY_TO_PROMOTE",
            gate_passed=True,
            created_utc=now_utc,
            overrides_count=len(collected_overrides),
            clean_overrides_count=len(clean_overrides),
            quarantined_count=len(quarantined),
            quarantined_reasons=[{"id": q.get("id"), "reason": q.get("reason")} for q in quarantined],
            diagnostics=norm_diags,
            diff_reports=diff_reports,
            meridian_passed=True,
            meridian_result=meridian_result,
            staging_dir=str(staging_root),
            allow_metric_formula_change=schema_evolution_approved,
            receipt_hash=rhash,
            receipt_index=idx,
            message=(
                f"Proposal '{pid}' passed hygiene ({len(clean_overrides)} clean), semantic diff, "
                "and Meridian locked-exam grading. Ready to promote."
            ),
        )
        with self._lock:
            self._proposals[pid] = prop
        return prop

    def promote(self, proposal_id: str) -> HealingProposal:
        """Step 6: Apply staged candidate files, run `governed_attest_concept()`, log receipt, and sync vericite-rag."""
        with self._lock:
            if proposal_id not in self._proposals:
                raise KeyError(f"Unknown healing proposal_id: {proposal_id}")
            prop = self._proposals[proposal_id]

        if prop.status != "READY_TO_PROMOTE" or not prop.gate_passed or not prop.staging_dir:
            raise ValueError(
                f"Cannot promote proposal '{proposal_id}' in status '{prop.status}' (gate_passed={prop.gate_passed})."
            )

        staging_root = Path(prop.staging_dir)
        if not staging_root.is_dir():
            raise ValueError(f"Staging directory missing for proposal '{proposal_id}'.")

        staging_catalog = load_okf_catalog(staging_root)
        backup_dir = Path(tempfile.mkdtemp(prefix="stp_heal_backup_"))
        try:
            shutil.copytree(self.repo_root / "okf", backup_dir / "okf")
            shutil.copytree(self.repo_root / "ossie", backup_dir / "ossie")

            # Copy only target concept OKF + Ossie files to live repo
            copied_ossie: set[str] = set()
            for cid in prop.target_concepts:
                if cid not in staging_catalog:
                    continue
                c = staging_catalog[cid]
                src_okf = staging_root / c.source_path
                dst_okf = self.repo_root / c.source_path
                dst_okf.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_okf, dst_okf)

                if c.ossie_model not in copied_ossie:
                    src_ossie = staging_root / c.ossie_model
                    dst_ossie = self.repo_root / c.ossie_model
                    if src_ossie.exists():
                        dst_ossie.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_ossie, dst_ossie)
                        copied_ossie.add(c.ossie_model)

            attest_results: list[AttestResult] = []
            attested_ids: set[str] = set()
            for cid in prop.target_concepts:
                att_res = governed_attest_concept(self.repo_root, cid, ledger=self.ledger)
                attest_results.append(att_res)
                attested_ids.add(cid)
                if not att_res.gate_passed:
                    raise RuntimeError(f"governed_attest_concept failed for '{cid}': {att_res.message}")

            # Keep any sibling concepts sharing an updated Ossie model in attestation sync on disk
            if copied_ossie:
                live_catalog = load_okf_catalog(self.repo_root)
                for sib_cid, sib_concept in live_catalog.items():
                    if sib_cid not in attested_ids and sib_concept.ossie_model in copied_ossie:
                        sib_res = governed_attest_concept(
                            self.repo_root, sib_cid, ledger=self.ledger
                        )
                        attested_ids.add(sib_cid)
                        if not sib_res.gate_passed:
                            raise RuntimeError(
                                f"governed_attest_concept failed for shared-model sibling '{sib_cid}': {sib_res.message}"
                            )

        except Exception as exc:
            # Rollback live files atomically on any failure
            shutil.rmtree(self.repo_root / "okf", ignore_errors=True)
            shutil.rmtree(self.repo_root / "ossie", ignore_errors=True)
            shutil.copytree(backup_dir / "okf", self.repo_root / "okf")
            shutil.copytree(backup_dir / "ossie", self.repo_root / "ossie")
            shutil.rmtree(backup_dir, ignore_errors=True)
            prop.status = "ATTEST_FAILED"
            prop.gate_passed = False
            prop.message = f"Promotion rolled back cleanly: {exc}"
            return prop

        shutil.rmtree(backup_dir, ignore_errors=True)
        shutil.rmtree(staging_root, ignore_errors=True)
        prop.staging_dir = None

        # Sync vericite-rag to exact doc_sha256 when available
        sync_fn = self.vericite_sync or _resolve_vericite_sync(self.repo_root)
        vericite_synced = False
        vericite_result: dict[str, Any] | None = None
        if sync_fn is not None:
            raw_sync = sync_fn(self.repo_root / "okf")
            vericite_synced = True
            vericite_result = raw_sync if isinstance(raw_sync, dict) else {"result": raw_sync}

        attest_dicts = [asdict(a) for a in attest_results]
        idx, rhash = self.ledger.append(
            {
                "event": "self_healing_promoted",
                "status": "PROMOTED",
                "proposal_id": prop.proposal_id,
                "target_concepts": prop.target_concepts,
                "clean_overrides_count": prop.clean_overrides_count,
                "quarantined_count": prop.quarantined_count,
                "attest_results": attest_dicts,
                "vericite_synced": vericite_synced,
                "meridian_passed": True,
                "autonomous_action_executed": False,
            }
        )

        prop.status = "PROMOTED"
        prop.promoted = True
        prop.attest_results = attest_dicts
        prop.vericite_synced = vericite_synced
        prop.vericite_sync_result = vericite_result
        prop.receipt_hash = rhash
        prop.receipt_index = idx
        prop.message = (
            f"Promoted proposal '{prop.proposal_id}': attested {len(attest_results)} concept(s) "
            f"and synced vericite-rag={vericite_synced}."
        )
        return prop

    def run_healing_cycle(
        self,
        *,
        overrides: list[dict[str, Any]] | None = None,
        drift_diagnostics: list[dict[str, Any] | DriftDiagnostic] | None = None,
        target_concepts: list[str] | tuple[str, ...] | None = None,
        holdout_records: list[dict[str, Any]] | None = None,
        allow_metric_formula_change: bool = False,
        apply: bool = False,
    ) -> HealingProposal:
        """Single-shot healing workflow: propose (Steps 1-5) and optionally promote (Step 6)."""
        prop = self.propose(
            overrides=overrides,
            drift_diagnostics=drift_diagnostics,
            target_concepts=target_concepts,
            holdout_records=holdout_records,
            allow_metric_formula_change=allow_metric_formula_change,
        )
        if apply and prop.gate_passed and prop.status == "READY_TO_PROMOTE":
            return self.promote(prop.proposal_id)
        if not apply and prop.staging_dir:
            # Clean up staging directory when called in single-shot dry-run mode
            shutil.rmtree(prop.staging_dir, ignore_errors=True)
            prop.staging_dir = None
        return prop

    def get(self, proposal_id: str) -> HealingProposal:
        with self._lock:
            if proposal_id not in self._proposals:
                raise KeyError(f"Unknown healing proposal_id: {proposal_id}")
            return self._proposals[proposal_id]

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            return [p.to_dict() for p in self._proposals.values()]
