from __future__ import annotations

import ast
import base64
import copy
import re
import shutil
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml

from .attest import _replace_attestation_in_file
from .crypto_provenance import Ed25519KeyPair, canonical_json_bytes, sha256_hex
from .delegation import (
    EXECUTION_BOUNDARY_RANK,
    DelegationToken,
    decode_delegation_chain,
    verify_delegation_chain,
)
from .diff import SemanticDiffReport, diff_ossie_yaml
from .engine import SemanticTrustEngine
from .ledger import ReceiptLedger
from .models import DecisionStatus, OKFConcept, Principal, QueryDecision, QueryRequest
from .okf_loader import canonical_sha256, load_okf_catalog
from .sentinel import _detect_additional_governance_regressions
from .warehouse import init_warehouse

if TYPE_CHECKING:
    from .agent_runtime import SessionRuntimeManager

REPLAY_REPORT_SCHEMA = "semantic-trust-plane.replay-impact.v1"
SafetyVerdict = Literal["SAFE_TIGHTENING", "BREAKING_REGRESSION", "NEUTRAL"]

_QUERY_EVENT_NAMES: frozenset[str] = frozenset(
    {
        "",
        "query_decision",
        "query_executed",
        "delegation_verified",
        "delegation_verification_denied",
        "session.session_turn_denied_delegation",
        "session.session_turn_denied_revoked",
    }
)

_RLS_DENY_RE = re.compile(r"^rls:DENY\([^)]*?\brequested_org=([^,)\s]+)")
_PII_DENY_RE = re.compile(r"^pii_boundary:DENY\(fields=(.+)\)$")
_EPISTEMIC_DENY_RE = re.compile(r"^epistemic_guard:DENY\([^)]*?\brequested=([^,)\s]+)")


def _now_utc_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _safe_resolve_under(base_dir: Path, raw_rel_path: str) -> Path:
    """Resolve *raw_rel_path* strictly inside *base_dir*, blocking any path traversal."""
    if not isinstance(raw_rel_path, str) or not raw_rel_path.strip():
        raise ValueError("Candidate file path must be a non-empty string.")
    if "\x00" in raw_rel_path:
        raise ValueError("Candidate file path contains null byte.")
    norm = raw_rel_path.strip().replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise ValueError(f"Absolute path blocked in replay sandbox: {raw_rel_path!r}")
    p = Path(norm)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Path traversal blocked in replay sandbox: {raw_rel_path!r}")
    base_resolved = base_dir.resolve()
    target = (base_resolved / p).resolve()
    try:
        rel = target.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(
            f"Path traversal blocked: {raw_rel_path!r} escapes sandbox directory."
        ) from exc
    if not rel.parts:
        raise ValueError(f"Invalid target path {raw_rel_path!r}: resolves to sandbox root.")
    return target


@dataclass(frozen=True)
class ReplayTraceEvent:
    """Deterministic replayable query/session/delegation event."""

    trace_id: str
    concept_id: str
    user_id: str
    role: str
    org_id: str
    purpose: str = "analytics"
    allow_cross_org: bool = False
    group_by: tuple[str, ...] = ()
    filters: dict[str, str] = field(default_factory=dict)
    requested_fields: tuple[str, ...] = ()
    requested_epistemic_label: str | None = None
    delegation_chain: list[dict[str, Any]] | str | None = None
    required_boundary: str | None = None
    traceparent: str = ""
    source: Literal["ledger", "session", "custom"] = "custom"
    baseline_status_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "concept_id": self.concept_id,
            "user_id": self.user_id,
            "role": self.role,
            "org_id": self.org_id,
            "purpose": self.purpose,
            "allow_cross_org": self.allow_cross_org,
            "group_by": list(self.group_by),
            "filters": dict(self.filters),
            "requested_fields": list(self.requested_fields),
            "requested_epistemic_label": self.requested_epistemic_label,
            "delegation_chain": copy.deepcopy(self.delegation_chain),
            "required_boundary": self.required_boundary,
            "traceparent": self.traceparent,
            "source": self.source,
            "baseline_status_hint": self.baseline_status_hint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, default_index: int = 0) -> ReplayTraceEvent:
        if not isinstance(data, dict):
            raise ValueError("ReplayTraceEvent payload must be a dict.")
        concept_id = str(data.get("concept_id") or "").strip()
        if not concept_id:
            raise ValueError("ReplayTraceEvent requires a non-empty 'concept_id'.")

        user_id = str(data.get("user_id") or data.get("principal_user") or "replay-user").strip()
        role = str(data.get("role") or data.get("principal_role") or "").strip()
        org_id = str(data.get("org_id") or data.get("principal_org") or "org-us").strip()
        trace_id = str(data.get("trace_id") or f"TRACE-{default_index + 1:04d}").strip()

        raw_gb = data.get("group_by") or ()
        group_by = tuple(str(g) for g in raw_gb) if isinstance(raw_gb, (list, tuple)) else ()

        raw_filters = data.get("filters") or {}
        filters = (
            {str(k): str(v) for k, v in raw_filters.items()}
            if isinstance(raw_filters, dict)
            else {}
        )

        raw_fields = data.get("requested_fields") or ()
        requested_fields = (
            tuple(str(f) for f in raw_fields) if isinstance(raw_fields, (list, tuple)) else ()
        )

        ep_label = data.get("requested_epistemic_label")
        req_boundary = data.get("required_boundary")
        hint = data.get("baseline_status_hint")
        raw_source = str(data.get("source") or "custom")
        source: Literal["ledger", "session", "custom"] = (
            raw_source if raw_source in {"ledger", "session", "custom"} else "custom"  # type: ignore[assignment]
        )

        raw_chain = data.get("delegation_chain")
        chain: list[dict[str, Any]] | str | None
        if isinstance(raw_chain, list):
            chain = copy.deepcopy(raw_chain)
        elif isinstance(raw_chain, str):
            chain = raw_chain
        else:
            chain = None

        return cls(
            trace_id=trace_id,
            concept_id=concept_id,
            user_id=user_id,
            role=role,
            org_id=org_id,
            purpose=str(data.get("purpose") or "analytics"),
            allow_cross_org=bool(data.get("allow_cross_org", False)),
            group_by=group_by,
            filters=filters,
            requested_fields=requested_fields,
            requested_epistemic_label=str(ep_label) if ep_label is not None else None,
            delegation_chain=chain,
            required_boundary=str(req_boundary) if req_boundary is not None else None,
            traceparent=str(data.get("traceparent") or ""),
            source=source,
            baseline_status_hint=str(hint) if hint is not None else None,
        )


@dataclass
class PolicyCandidateSpec:
    """Candidate OKF, Apache Ossie, RBAC, staleness, and PII mutations to test counterfactually."""

    candidate_okf_policies: dict[str, str] = field(default_factory=dict)
    candidate_ossie_yamls: dict[str, str] = field(default_factory=dict)
    rbac_overrides: dict[str, list[str]] = field(default_factory=dict)
    staleness_overrides: dict[str, int] = field(default_factory=dict)
    forbidden_fields_overrides: dict[str, list[str]] = field(default_factory=dict)
    auto_reattest_candidate: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_okf_policies": dict(self.candidate_okf_policies),
            "candidate_ossie_yamls": dict(self.candidate_ossie_yamls),
            "rbac_overrides": {k: list(v) for k, v in self.rbac_overrides.items()},
            "staleness_overrides": dict(self.staleness_overrides),
            "forbidden_fields_overrides": {
                k: list(v) for k, v in self.forbidden_fields_overrides.items()
            },
            "auto_reattest_candidate": self.auto_reattest_candidate,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyCandidateSpec:
        if not isinstance(data, dict):
            raise ValueError("PolicyCandidateSpec payload must be a dict.")
        return cls(
            candidate_okf_policies={
                str(k): str(v) for k, v in (data.get("candidate_okf_policies") or {}).items()
            },
            candidate_ossie_yamls={
                str(k): str(v) for k, v in (data.get("candidate_ossie_yamls") or {}).items()
            },
            rbac_overrides={
                str(k): [str(r) for r in v]
                for k, v in (data.get("rbac_overrides") or {}).items()
            },
            staleness_overrides={
                str(k): int(v) for k, v in (data.get("staleness_overrides") or {}).items()
            },
            forbidden_fields_overrides={
                str(k): [str(f) for f in v]
                for k, v in (data.get("forbidden_fields_overrides") or {}).items()
            },
            auto_reattest_candidate=bool(data.get("auto_reattest_candidate", True)),
        )


@dataclass(frozen=True)
class ReplayEventDelta:
    """Baseline vs. candidate comparison for a single replayed trace event."""

    trace_id: str
    concept_id: str
    principal_user: str
    principal_role: str
    principal_org: str
    baseline_status: DecisionStatus
    candidate_status: DecisionStatus
    decision_flipped: bool
    flip_type: str | None
    baseline_metric_value: float | None
    candidate_metric_value: float | None
    metric_delta: float | None
    baseline_reason: str | None = None
    candidate_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReplayEventDelta:
        return cls(
            trace_id=str(data["trace_id"]),
            concept_id=str(data["concept_id"]),
            principal_user=str(data["principal_user"]),
            principal_role=str(data["principal_role"]),
            principal_org=str(data["principal_org"]),
            baseline_status=data["baseline_status"],
            candidate_status=data["candidate_status"],
            decision_flipped=bool(data["decision_flipped"]),
            flip_type=str(data["flip_type"]) if data.get("flip_type") is not None else None,
            baseline_metric_value=(
                float(data["baseline_metric_value"])
                if data.get("baseline_metric_value") is not None
                else None
            ),
            candidate_metric_value=(
                float(data["candidate_metric_value"])
                if data.get("candidate_metric_value") is not None
                else None
            ),
            metric_delta=(
                float(data["metric_delta"]) if data.get("metric_delta") is not None else None
            ),
            baseline_reason=(
                str(data["baseline_reason"]) if data.get("baseline_reason") is not None else None
            ),
            candidate_reason=(
                str(data["candidate_reason"]) if data.get("candidate_reason") is not None else None
            ),
        )


@dataclass(frozen=True)
class ReplayImpactReport:
    """Ed25519-signed counterfactual blast-radius & policy-impact report."""

    simulation_id: str
    generated_utc: str
    total_replayed: int
    flipped_count: int
    flipped_decisions: dict[str, int]
    affected_principals: list[str]
    affected_orgs: list[str]
    affected_concepts: list[str]
    numeric_metric_deltas: dict[str, dict[str, Any]]
    total_numeric_delta: float
    governance_safety_verdict: SafetyVerdict
    verdict_reasons: list[str]
    diff_reports: list[dict[str, Any]]
    events: list[ReplayEventDelta]
    report_sha256: str
    ed25519: dict[str, Any]
    schema: str = REPLAY_REPORT_SCHEMA
    non_mutating: bool = True
    sandbox_isolated: bool = True
    simulation_receipt_index: int | None = None
    simulation_receipt_hash: str | None = None
    merkle_root: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "simulation_id": self.simulation_id,
            "generated_utc": self.generated_utc,
            "non_mutating": self.non_mutating,
            "sandbox_isolated": self.sandbox_isolated,
            "total_replayed": self.total_replayed,
            "flipped_count": self.flipped_count,
            "flipped_decisions": dict(self.flipped_decisions),
            "affected_principals": list(self.affected_principals),
            "affected_orgs": list(self.affected_orgs),
            "affected_concepts": list(self.affected_concepts),
            "numeric_metric_deltas": copy.deepcopy(self.numeric_metric_deltas),
            "total_numeric_delta": self.total_numeric_delta,
            "governance_safety_verdict": self.governance_safety_verdict,
            "verdict_reasons": list(self.verdict_reasons),
            "diff_reports": copy.deepcopy(self.diff_reports),
            "events": [e.to_dict() for e in self.events],
            "report_sha256": self.report_sha256,
            "ed25519": copy.deepcopy(self.ed25519),
            "simulation_receipt_index": self.simulation_receipt_index,
            "simulation_receipt_hash": self.simulation_receipt_hash,
            "merkle_root": self.merkle_root,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReplayImpactReport:
        if not isinstance(data, dict):
            raise ValueError("ReplayImpactReport payload must be a dict.")
        events = [
            e if isinstance(e, ReplayEventDelta) else ReplayEventDelta.from_dict(e)
            for e in (data.get("events") or [])
        ]
        return cls(
            schema=str(data.get("schema", REPLAY_REPORT_SCHEMA)),
            simulation_id=str(data["simulation_id"]),
            generated_utc=str(data["generated_utc"]),
            non_mutating=bool(data.get("non_mutating", True)),
            sandbox_isolated=bool(data.get("sandbox_isolated", True)),
            total_replayed=int(data["total_replayed"]),
            flipped_count=int(data["flipped_count"]),
            flipped_decisions={
                str(k): int(v) for k, v in (data.get("flipped_decisions") or {}).items()
            },
            affected_principals=[str(x) for x in (data.get("affected_principals") or [])],
            affected_orgs=[str(x) for x in (data.get("affected_orgs") or [])],
            affected_concepts=[str(x) for x in (data.get("affected_concepts") or [])],
            numeric_metric_deltas=copy.deepcopy(data.get("numeric_metric_deltas") or {}),
            total_numeric_delta=float(data.get("total_numeric_delta", 0.0)),
            governance_safety_verdict=data["governance_safety_verdict"],
            verdict_reasons=[str(x) for x in (data.get("verdict_reasons") or [])],
            diff_reports=copy.deepcopy(data.get("diff_reports") or []),
            events=events,
            report_sha256=str(data["report_sha256"]),
            ed25519=copy.deepcopy(data["ed25519"]),
            simulation_receipt_index=(
                int(data["simulation_receipt_index"])
                if data.get("simulation_receipt_index") is not None
                else None
            ),
            simulation_receipt_hash=(
                str(data["simulation_receipt_hash"])
                if data.get("simulation_receipt_hash") is not None
                else None
            ),
            merkle_root=(
                str(data["merkle_root"]) if data.get("merkle_root") is not None else None
            ),
        )


def _parse_policy_checks_fidelity(
    policy_checks: Sequence[str] | Any,
) -> tuple[bool, dict[str, str], tuple[str, ...], str | None]:
    """Reconstruct cross-org, RLS org filter, PII fields, and epistemic label from policy_checks."""
    allow_cross_org = False
    filters: dict[str, str] = {}
    requested_fields: tuple[str, ...] = ()
    requested_epistemic_label: str | None = None

    if not isinstance(policy_checks, (list, tuple)):
        return allow_cross_org, filters, requested_fields, requested_epistemic_label

    for raw_chk in policy_checks:
        chk = str(raw_chk).strip()
        if chk == "rls:CROSS_ORG_EXEC":
            allow_cross_org = True
            continue

        m_rls = _RLS_DENY_RE.match(chk)
        if m_rls:
            req_org = m_rls.group(1).strip().strip("'\"")
            if req_org:
                filters["org_id"] = req_org
            continue

        m_pii = _PII_DENY_RE.match(chk)
        if m_pii:
            raw_fields_expr = m_pii.group(1).strip()
            parsed_fields: list[str] = []
            try:
                val = ast.literal_eval(raw_fields_expr)
                if isinstance(val, (list, tuple)):
                    parsed_fields = [str(item).strip() for item in val if str(item).strip()]
            except Exception:
                cleaned = raw_fields_expr.strip("[]()")
                parsed_fields = [
                    part.strip().strip("'\"")
                    for part in cleaned.split(",")
                    if part.strip().strip("'\"")
                ]
            if parsed_fields:
                requested_fields = tuple(parsed_fields)
            continue

        m_epi = _EPISTEMIC_DENY_RE.match(chk)
        if m_epi:
            label = m_epi.group(1).strip().strip("'\"")
            if label:
                requested_epistemic_label = label

    return allow_cross_org, filters, requested_fields, requested_epistemic_label


def _reconstruct_chain_from_manager(
    delegation_manager: Any,
    token_id: str,
) -> list[dict[str, Any]] | None:
    tokens_map = getattr(delegation_manager, "_tokens", None)
    if not isinstance(tokens_map, dict) or token_id not in tokens_map:
        return None
    chain: list[DelegationToken] = []
    seen: set[str] = set()
    cur: DelegationToken | None = tokens_map.get(token_id)
    while cur is not None:
        if cur.token_id in seen:
            return None
        seen.add(cur.token_id)
        chain.append(cur)
        if cur.parent_token_id is None:
            break
        cur = tokens_map.get(cur.parent_token_id)
        if cur is None:
            return None
    chain.reverse()
    return [t.to_dict() for t in chain]


def extract_historical_traces(
    ledger: ReceiptLedger | None,
    session_manager: SessionRuntimeManager | None = None,
    *,
    limit: int | None = None,
) -> list[ReplayTraceEvent]:
    """Extract deterministic replayable query, session, and delegation traces without mutating state."""
    sessions_list: list[dict[str, Any]] = []
    session_by_id: dict[str, dict[str, Any]] = {}
    session_turn_by_ledger_hash: dict[str, dict[str, Any]] = {}
    session_turn_by_receipt_hash: dict[str, dict[str, Any]] = {}
    delegation_mgr = getattr(session_manager, "delegation_manager", None) if session_manager else None

    if session_manager is not None:
        try:
            sessions_list = session_manager.list_sessions()
        except Exception:
            sessions_list = []
        for sess in sessions_list:
            if not isinstance(sess, dict):
                continue
            sid = str(sess.get("session_id") or "")
            if sid:
                session_by_id[sid] = sess
            receipts = (
                (sess.get("planes") or {})
                .get("tamper_evident_receipts", {})
                .get("entries", [])
            )
            for rec in receipts:
                if not isinstance(rec, dict):
                    continue
                rec_payload = rec.get("payload") or {}
                l_hash = rec_payload.get("ledger_receipt_hash")
                if l_hash:
                    session_turn_by_ledger_hash[str(l_hash)] = {
                        "session": sess,
                        "receipt": rec,
                    }
                r_hash = rec.get("entry_hash")
                if r_hash:
                    session_turn_by_receipt_hash[str(r_hash)] = {
                        "session": sess,
                        "receipt": rec,
                    }

    events: list[ReplayTraceEvent] = []
    seen_ledger_hashes: set[str] = set()
    seen_session_receipt_hashes: set[str] = set()
    seen_fallback_keys: set[tuple[str, str, str]] = set()

    # Pre-index delegation token metadata from ledger in case session_manager is absent
    ledger_token_meta: dict[str, dict[str, str]] = {}
    ledger_entries = list(ledger.entries) if ledger is not None else []
    for entry in ledger_entries:
        p = entry.get("payload")
        if not isinstance(p, dict):
            continue
        ev = str(p.get("event") or "")
        if ev in {"delegation_root_issued", "delegation_token_attenuated"}:
            tid = str(p.get("token_id") or "")
            if tid:
                ledger_token_meta[tid] = {
                    "subject_id": str(p.get("subject_id") or ""),
                    "role": str(p.get("role") or ""),
                    "org_id": str(p.get("org_id") or ""),
                }

    # 1. Extract from ReceiptLedger entries
    for entry in ledger_entries:
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            continue
        event_name = str(payload.get("event") or "").strip()
        if event_name not in _QUERY_EVENT_NAMES:
            continue

        concept_id = str(payload.get("concept_id") or "").strip()
        if not concept_id:
            continue

        entry_hash = str(entry.get("entry_hash") or "").strip()
        sess_ctx = session_turn_by_ledger_hash.get(entry_hash)
        if sess_ctx is None and payload.get("session_receipt_hash"):
            sess_ctx = session_turn_by_receipt_hash.get(str(payload["session_receipt_hash"]))
        sess_obj = sess_ctx["session"] if sess_ctx else session_by_id.get(str(payload.get("session_id") or ""))
        sess_principal = (sess_obj or {}).get("principal") or {}

        # Delegation chain recovery
        delegation_chain: list[dict[str, Any]] | str | None = payload.get("delegation_chain")
        if delegation_chain is None and sess_obj and sess_obj.get("delegation_chain"):
            delegation_chain = copy.deepcopy(sess_obj["delegation_chain"])
        token_id = str(payload.get("token_id") or payload.get("delegation_token_id") or "").strip()
        if delegation_chain is None and token_id and delegation_mgr is not None:
            delegation_chain = _reconstruct_chain_from_manager(delegation_mgr, token_id)

        leaf_meta: dict[str, str] = {}
        if delegation_chain is not None:
            try:
                decoded = decode_delegation_chain(delegation_chain)
                if decoded:
                    leaf_meta = {
                        "subject_id": decoded[-1].subject_id,
                        "role": decoded[-1].role,
                        "org_id": decoded[-1].org_id,
                    }
            except Exception:
                leaf_meta = {}
        if not leaf_meta and token_id and token_id in ledger_token_meta:
            leaf_meta = ledger_token_meta[token_id]

        user_id = str(
            payload.get("principal_user")
            or payload.get("user_id")
            or sess_principal.get("user_id")
            or leaf_meta.get("subject_id")
            or token_id
            or ""
        ).strip()
        role = str(
            payload.get("principal_role")
            or payload.get("role")
            or leaf_meta.get("role")
            or sess_principal.get("role")
            or ""
        ).strip()
        org_id = str(
            payload.get("principal_org")
            or payload.get("org_id")
            or leaf_meta.get("org_id")
            or sess_principal.get("org_id")
            or ""
        ).strip()

        if not user_id or not org_id:
            continue
        if not role and delegation_chain is None:
            continue

        chk_cross, chk_filters, chk_fields, chk_ep = _parse_policy_checks_fidelity(
            payload.get("policy_checks", [])
        )

        if isinstance(payload.get("filters"), dict):
            filters = {str(k): str(v) for k, v in payload["filters"].items()}
        else:
            filters = chk_filters

        raw_gb = payload.get("group_by")
        group_by = (
            tuple(str(g) for g in raw_gb) if isinstance(raw_gb, (list, tuple)) else ()
        )

        raw_fields = payload.get("requested_fields")
        if isinstance(raw_fields, (list, tuple)) and len(raw_fields) > 0:
            requested_fields = tuple(str(f) for f in raw_fields)
        else:
            requested_fields = chk_fields

        if payload.get("requested_epistemic_label") is not None:
            requested_epistemic_label = str(payload["requested_epistemic_label"])
        else:
            requested_epistemic_label = chk_ep

        if "allow_cross_org" in payload:
            allow_cross_org = bool(payload["allow_cross_org"])
        else:
            allow_cross_org = chk_cross

        req_boundary = (
            str(payload["required_boundary"])
            if payload.get("required_boundary") is not None
            else None
        )
        traceparent = str(payload.get("traceparent") or "")
        purpose = str(payload.get("purpose") or sess_principal.get("purpose") or "analytics")
        status_hint = str(payload.get("status") or payload.get("authority_status") or "") or None
        source: Literal["ledger", "session", "custom"] = (
            "session" if sess_ctx is not None or event_name.startswith("session.") else "ledger"
        )
        trace_id = (
            f"LEDGER-{entry.get('index', len(events))}"
            if source == "ledger"
            else f"SESS-{entry.get('index', len(events))}"
        )

        events.append(
            ReplayTraceEvent(
                trace_id=trace_id,
                concept_id=concept_id,
                user_id=user_id,
                role=role,
                org_id=org_id,
                purpose=purpose,
                allow_cross_org=allow_cross_org,
                group_by=group_by,
                filters=filters,
                requested_fields=requested_fields,
                requested_epistemic_label=requested_epistemic_label,
                delegation_chain=copy.deepcopy(delegation_chain)
                if isinstance(delegation_chain, list)
                else delegation_chain,
                required_boundary=req_boundary,
                traceparent=traceparent,
                source=source,
                baseline_status_hint=status_hint,
            )
        )

        if entry_hash:
            seen_ledger_hashes.add(entry_hash)
        if payload.get("session_receipt_hash"):
            seen_session_receipt_hashes.add(str(payload["session_receipt_hash"]))
        if traceparent:
            seen_fallback_keys.add((traceparent, concept_id, user_id))

    # 2. Extract remaining session turns not already captured from ReceiptLedger
    for sess in sessions_list:
        if not isinstance(sess, dict):
            continue
        sid = str(sess.get("session_id") or "")
        sess_principal = sess.get("principal") or {}
        sess_chain = sess.get("delegation_chain") or None
        receipts = (
            (sess.get("planes") or {})
            .get("tamper_evident_receipts", {})
            .get("entries", [])
        )
        for rec in receipts:
            if not isinstance(rec, dict):
                continue
            ev = str(rec.get("event") or "")
            if ev not in {
                "session_turn_executed",
                "session_turn_denied_delegation",
                "session_turn_denied_revoked",
            }:
                continue
            rec_payload = rec.get("payload") or {}
            concept_id = str(rec_payload.get("concept_id") or "").strip()
            if not concept_id:
                continue

            ledger_hash = str(rec_payload.get("ledger_receipt_hash") or "").strip()
            rec_hash = str(rec.get("entry_hash") or "").strip()
            if ledger_hash and ledger_hash in seen_ledger_hashes:
                continue
            if rec_hash and rec_hash in seen_session_receipt_hashes:
                continue

            user_id = str(
                rec_payload.get("principal_user")
                or rec_payload.get("user_id")
                or sess_principal.get("user_id")
                or sid
                or "session-user"
            ).strip()
            role = str(
                rec_payload.get("role") or sess_principal.get("role") or ""
            ).strip()
            org_id = str(
                rec_payload.get("org_id") or sess_principal.get("org_id") or ""
            ).strip()
            traceparent = str(rec.get("traceparent") or sess.get("traceparent") or "")

            if not ledger_hash and not rec_hash:
                fb_key = (traceparent, concept_id, user_id)
                if traceparent and fb_key in seen_fallback_keys:
                    continue
            elif not ledger_hash and traceparent and (traceparent, concept_id, user_id) in seen_fallback_keys:
                continue

            if not user_id or not org_id:
                continue

            chain = rec_payload.get("delegation_chain")
            if chain is None and sess_chain:
                chain = copy.deepcopy(sess_chain)
            if chain is None and rec_payload.get("delegation_token_id") and delegation_mgr is not None:
                chain = _reconstruct_chain_from_manager(
                    delegation_mgr, str(rec_payload["delegation_token_id"])
                )

            chk_cross, chk_filters, chk_fields, chk_ep = _parse_policy_checks_fidelity(
                rec_payload.get("policy_checks", [])
            )
            filters = (
                {str(k): str(v) for k, v in rec_payload["filters"].items()}
                if isinstance(rec_payload.get("filters"), dict)
                else chk_filters
            )
            raw_gb = rec_payload.get("group_by")
            group_by = (
                tuple(str(g) for g in raw_gb) if isinstance(raw_gb, (list, tuple)) else ()
            )
            raw_fields = rec_payload.get("requested_fields")
            requested_fields = (
                tuple(str(f) for f in raw_fields)
                if isinstance(raw_fields, (list, tuple)) and len(raw_fields) > 0
                else chk_fields
            )
            requested_ep = (
                str(rec_payload["requested_epistemic_label"])
                if rec_payload.get("requested_epistemic_label") is not None
                else chk_ep
            )
            allow_cross = (
                bool(rec_payload["allow_cross_org"])
                if "allow_cross_org" in rec_payload
                else chk_cross
            )

            events.append(
                ReplayTraceEvent(
                    trace_id=f"SESS-{sid}-{rec.get('turn_index', len(events))}",
                    concept_id=concept_id,
                    user_id=user_id,
                    role=role,
                    org_id=org_id,
                    purpose=str(sess_principal.get("purpose") or "analytics"),
                    allow_cross_org=allow_cross,
                    group_by=group_by,
                    filters=filters,
                    requested_fields=requested_fields,
                    requested_epistemic_label=requested_ep,
                    delegation_chain=chain,
                    required_boundary=(
                        str(rec_payload["required_boundary"])
                        if rec_payload.get("required_boundary") is not None
                        else None
                    ),
                    traceparent=traceparent,
                    source="session",
                    baseline_status_hint=str(rec.get("authority_status") or "") or None,
                )
            )
            if ledger_hash:
                seen_ledger_hashes.add(ledger_hash)
            if rec_hash:
                seen_session_receipt_hashes.add(rec_hash)
            if traceparent:
                seen_fallback_keys.add((traceparent, concept_id, user_id))

    if limit is not None:
        if limit <= 0:
            return []
        events = events[-limit:]
    return events


def default_synthetic_traces(repo_root: Path | None = None) -> list[ReplayTraceEvent]:
    """Return a deterministic baseline set of replay traces when no historical traces exist."""
    standard_traces = [
        ReplayTraceEvent(
            trace_id="SYNTH-0001",
            concept_id="concept.net_revenue",
            user_id="alice-fin",
            role="finance_analyst",
            org_id="org-us",
            group_by=("customer_segment",),
            filters={"fiscal_quarter": "Q3-2026"},
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0002",
            concept_id="concept.net_revenue",
            user_id="bob-exec",
            role="executive",
            org_id="org-us",
            allow_cross_org=True,
            filters={"fiscal_quarter": "Q3-2026"},
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0003",
            concept_id="concept.net_revenue",
            user_id="eve-guest",
            role="unauthorized_guest",
            org_id="org-us",
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0004",
            concept_id="concept.net_revenue",
            user_id="alice-fin",
            role="finance_analyst",
            org_id="org-us",
            requested_fields=("customer_email",),
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0005",
            concept_id="concept.inventory_at_risk",
            user_id="sam-ops",
            role="supply_chain_ops",
            org_id="org-us",
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0006",
            concept_id="concept.hr_people_ops_exceptions",
            user_id="hannah-hr",
            role="hr_partner",
            org_id="org-us",
            requested_fields=("employee_ssn",),
            source="custom",
        ),
        ReplayTraceEvent(
            trace_id="SYNTH-0007",
            concept_id="concept.silicon_simulated_efficiency",
            user_id="hw-eng",
            role="hardware_engineer",
            org_id="org-us",
            requested_epistemic_label="measured",
            source="custom",
        ),
    ]

    if repo_root is None:
        return standard_traces

    resolved = Path(repo_root).resolve()
    if not (resolved / "okf").is_dir():
        return standard_traces
    try:
        catalog = load_okf_catalog(resolved)
    except Exception:
        return standard_traces
    if not catalog:
        return standard_traces

    filtered = [t for t in standard_traces if t.concept_id in catalog]
    if filtered:
        return filtered

    # Custom OKF workspace fallback: deterministic probes from loaded catalog
    generated: list[ReplayTraceEvent] = []
    idx = 1
    for cid in sorted(catalog):
        c = catalog[cid]
        role0 = c.allowed_roles[0] if c.allowed_roles else "executive"
        generated.append(
            ReplayTraceEvent(
                trace_id=f"SYNTH-{idx:04d}",
                concept_id=cid,
                user_id="synth-authorized",
                role=role0,
                org_id="org-us",
                source="custom",
            )
        )
        idx += 1
        generated.append(
            ReplayTraceEvent(
                trace_id=f"SYNTH-{idx:04d}",
                concept_id=cid,
                user_id="synth-guest",
                role="unauthorized_guest",
                org_id="org-us",
                source="custom",
            )
        )
        idx += 1
    return generated


def _update_okf_frontmatter(
    md_path: Path,
    *,
    allowed_roles: list[str] | None = None,
    max_staleness_hours: int | None = None,
    forbidden_fields: list[str] | None = None,
) -> None:
    raw = md_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    if not raw.startswith("---\n"):
        raise ValueError(f"OKF file missing YAML frontmatter delimiter: {md_path}")
    end_idx = raw.find("\n---\n", 4)
    if end_idx == -1:
        raise ValueError(f"OKF file missing closing frontmatter delimiter: {md_path}")
    frontmatter_str = raw[4:end_idx]
    body_part = raw[end_idx + len("\n---\n") :]
    meta: dict[str, Any] = yaml.safe_load(frontmatter_str) or {}
    if not isinstance(meta, dict):
        raise ValueError(f"OKF frontmatter in {md_path} must be a YAML mapping.")

    if allowed_roles is not None:
        meta["allowed_roles"] = [str(r) for r in allowed_roles]
    if max_staleness_hours is not None:
        hours_int = int(max_staleness_hours)
        if hours_int < 0:
            raise ValueError(f"max_staleness_hours must be >= 0, got {hours_int}")
        meta["max_staleness_hours"] = hours_int
    if forbidden_fields is not None:
        meta["forbidden_fields"] = [str(f).lower() for f in forbidden_fields]

    new_fm = yaml.safe_dump(meta, sort_keys=False).strip()
    md_path.write_text(f"---\n{new_fm}\n---\n{body_part}", encoding="utf-8")


def _discover_ossie_model_map(ossie_root: Path) -> dict[str, str]:
    """Map Ossie model_name -> posix relative path under repo sandbox."""
    mapping: dict[str, str] = {}
    if not ossie_root.is_dir():
        return mapping
    repo_root = ossie_root.parent
    for ypath in sorted(list(ossie_root.rglob("*.yaml")) + list(ossie_root.rglob("*.yml"))):
        try:
            doc = yaml.safe_load(ypath.read_text(encoding="utf-8").replace("\r\n", "\n"))
            if isinstance(doc, dict) and doc.get("model"):
                mapping[str(doc["model"])] = ypath.relative_to(repo_root).as_posix()
        except Exception:
            continue
    return mapping


def _extract_numeric_metric(
    decision: QueryDecision,
    concept: OKFConcept | None,
) -> float | None:
    if decision.status != "VERIFIED" or concept is None:
        return None
    metric_name = concept.ossie_metric
    vals = [
        float(r[metric_name])
        for r in decision.rows
        if isinstance(r.get(metric_name), (int, float)) and not isinstance(r.get(metric_name), bool)
    ]
    if not vals:
        return None
    return round(sum(vals), 6)


def _execute_trace_in_sandbox(
    engine: SemanticTrustEngine,
    catalog: dict[str, OKFConcept],
    event: ReplayTraceEvent,
    request: QueryRequest,
) -> tuple[DecisionStatus, float | None, str | None]:
    concept = catalog.get(event.concept_id)
    effective_request = request

    if event.delegation_chain is not None:
        req_boundary = event.required_boundary or (
            concept.execution_boundary if concept is not None else None
        )
        del_res = verify_delegation_chain(
            event.delegation_chain,
            concept_id=event.concept_id,
            org_id=event.org_id,
            required_boundary=req_boundary,
        )
        if not del_res.valid:
            return (
                "DENIED",
                None,
                f"Delegation denied ({del_res.violation_code}): {del_res.reason}",
            )
        if effective_request.principal.allow_cross_org:
            effective_request = QueryRequest(
                principal=Principal(
                    user_id=effective_request.principal.user_id,
                    role=effective_request.principal.role,
                    org_id=effective_request.principal.org_id,
                    purpose=effective_request.principal.purpose,
                    allow_cross_org=False,
                ),
                concept_id=effective_request.concept_id,
                group_by=effective_request.group_by,
                filters=dict(effective_request.filters),
                requested_fields=effective_request.requested_fields,
                traceparent=effective_request.traceparent,
                requested_epistemic_label=effective_request.requested_epistemic_label,
            )

    decision = engine.execute(effective_request)
    metric_val = _extract_numeric_metric(decision, concept)
    reason = decision.abstention_or_denial_reason if decision.status != "VERIFIED" else None
    return decision.status, metric_val, reason


def verify_replay_report(report: dict[str, Any] | ReplayImpactReport) -> tuple[bool, str]:
    """Offline cryptographic verifier for a ReplayImpactReport (SHA-256 + Ed25519)."""
    try:
        data = report.to_dict() if isinstance(report, ReplayImpactReport) else dict(report)
    except Exception as exc:
        return False, f"Malformed replay report: {exc}"

    if data.get("schema") != REPLAY_REPORT_SCHEMA:
        return False, f"Unsupported replay report schema: {data.get('schema')!r}"

    required_keys = (
        "simulation_id",
        "generated_utc",
        "non_mutating",
        "sandbox_isolated",
        "total_replayed",
        "flipped_count",
        "flipped_decisions",
        "affected_principals",
        "affected_orgs",
        "affected_concepts",
        "numeric_metric_deltas",
        "total_numeric_delta",
        "governance_safety_verdict",
        "verdict_reasons",
        "diff_reports",
        "events",
        "report_sha256",
        "ed25519",
    )
    missing = [k for k in required_keys if k not in data]
    if missing:
        return False, f"Replay report missing required fields: {missing}"

    if data.get("non_mutating") is not True:
        return False, "Replay report violated non_mutating=True invariant."
    if data.get("sandbox_isolated") is not True:
        return False, "Replay report violated sandbox_isolated=True invariant."

    report_core = {
        "schema": data["schema"],
        "simulation_id": data["simulation_id"],
        "generated_utc": data["generated_utc"],
        "non_mutating": data["non_mutating"],
        "sandbox_isolated": data["sandbox_isolated"],
        "total_replayed": data["total_replayed"],
        "flipped_count": data["flipped_count"],
        "flipped_decisions": data["flipped_decisions"],
        "affected_principals": data["affected_principals"],
        "affected_orgs": data["affected_orgs"],
        "affected_concepts": data["affected_concepts"],
        "numeric_metric_deltas": data["numeric_metric_deltas"],
        "total_numeric_delta": data["total_numeric_delta"],
        "governance_safety_verdict": data["governance_safety_verdict"],
        "verdict_reasons": data["verdict_reasons"],
        "diff_reports": data["diff_reports"],
        "events": [
            e.to_dict() if isinstance(e, ReplayEventDelta) else e
            for e in (data.get("events") or [])
        ],
    }
    recomputed_sha = sha256_hex(canonical_json_bytes(report_core))
    if recomputed_sha != data.get("report_sha256"):
        return False, "Replay report_sha256 mismatch (report tampered)."

    ed = data.get("ed25519")
    if not isinstance(ed, dict):
        return False, "Replay report missing ed25519 signature block."

    try:
        signed_bytes = canonical_json_bytes(
            {
                "schema": REPLAY_REPORT_SCHEMA,
                "simulation_id": data["simulation_id"],
                "report_sha256": recomputed_sha,
                "governance_safety_verdict": data["governance_safety_verdict"],
                "non_mutating": True,
            }
        )
        expected_signed_sha = sha256_hex(signed_bytes)
        if ed.get("signed_payload_sha256") != expected_signed_sha:
            return False, "Ed25519 signed_payload_sha256 mismatch on replay report."
        pub = _b64_decode(str(ed["public_key_b64"]))
        sig = _b64_decode(str(ed["signature_b64"]))
        if not Ed25519KeyPair.verify(pub, signed_bytes, sig):
            return False, "Ed25519 signature verification failed on replay report."
    except Exception as exc:
        return False, f"Replay report Ed25519 verification error: {exc}"

    return (
        True,
        f"Replay impact report {data['simulation_id']} verified (SHA-256 + Ed25519, non_mutating=True).",
    )


class CounterfactualReplaySimulator:
    """Isolated, non-mutating deterministic counterfactual policy simulator."""

    def __init__(
        self,
        repo_root: str | Path,
        *,
        ledger: ReceiptLedger | None = None,
        session_manager: SessionRuntimeManager | None = None,
        signer: Ed25519KeyPair | None = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.session_manager = session_manager
        self.signer = (
            signer
            if signer is not None
            else Ed25519KeyPair.generate(key_id="stp-replay-simulator")
        )

    def simulate(
        self,
        candidate: PolicyCandidateSpec | dict[str, Any] | None = None,
        *,
        traces: Sequence[ReplayTraceEvent | dict[str, Any]] | None = None,
        allow_synthetic_baseline: bool = True,
        limit: int | None = None,
        finance_age_hours: float = 2.0,
        inventory_age_hours: float = 1.5,
    ) -> ReplayImpactReport:
        if candidate is None:
            spec = PolicyCandidateSpec()
        elif isinstance(candidate, PolicyCandidateSpec):
            spec = candidate
        elif isinstance(candidate, dict):
            spec = PolicyCandidateSpec.from_dict(candidate)
        else:
            raise ValueError("candidate must be a PolicyCandidateSpec, dict, or None.")

        trace_events: list[ReplayTraceEvent]
        if traces is not None:
            if len(traces) == 0:
                raise ValueError(
                    "Explicit traces list cannot be empty; provide traces or omit traces to extract/synthesize."
                )
            trace_events = [
                t if isinstance(t, ReplayTraceEvent) else ReplayTraceEvent.from_dict(t, default_index=i)
                for i, t in enumerate(traces)
            ]
        else:
            extracted = extract_historical_traces(
                self.ledger,
                self.session_manager,
                limit=limit,
            )
            if extracted:
                trace_events = extracted
            elif allow_synthetic_baseline:
                synth = default_synthetic_traces(self.repo_root)
                if limit is not None:
                    synth = [] if limit <= 0 else synth[-limit:]
                trace_events = synth
            else:
                raise ValueError(
                    "No historical replay traces found and allow_synthetic_baseline=False."
                )

        if not trace_events:
            raise ValueError("No replayable trace events available.")

        fixtures_dir = self.repo_root / "fixtures" / "knowledge_packs"
        eff_fixtures = fixtures_dir if fixtures_dir.is_dir() else None

        diff_reports: list[dict[str, Any]] = []
        event_deltas: list[ReplayEventDelta] = []
        base_catalog: dict[str, OKFConcept] = {}
        cand_catalog: dict[str, OKFConcept] = {}

        with tempfile.TemporaryDirectory(prefix="stp_replay_") as tmpdir:
            tmp_root = Path(tmpdir)
            base_dir = tmp_root / "base"
            cand_dir = tmp_root / "cand"
            base_dir.mkdir(parents=True, exist_ok=True)
            cand_dir.mkdir(parents=True, exist_ok=True)

            for sub in ("okf", "ossie"):
                src_sub = self.repo_root / sub
                if src_sub.is_dir():
                    shutil.copytree(src_sub, base_dir / sub)
                    shutil.copytree(src_sub, cand_dir / sub)
                else:
                    (base_dir / sub).mkdir(parents=True, exist_ok=True)
                    (cand_dir / sub).mkdir(parents=True, exist_ok=True)

            base_catalog = load_okf_catalog(base_dir)
            ossie_model_map = _discover_ossie_model_map(cand_dir / "ossie")
            modified_ossie_rels: set[str] = set()

            # 1. Apply candidate OKF policy replacements inside cand_dir
            for key, content in spec.candidate_okf_policies.items():
                if key in base_catalog:
                    target_okf = _safe_resolve_under(cand_dir, base_catalog[key].source_path)
                else:
                    target_okf = _safe_resolve_under(cand_dir, key)
                target_okf.parent.mkdir(parents=True, exist_ok=True)
                target_okf.write_text(str(content).replace("\r\n", "\n"), encoding="utf-8")

            # 2. Apply candidate Ossie YAML replacements inside cand_dir
            for key, content in spec.candidate_ossie_yamls.items():
                rel_key = ossie_model_map.get(key, key)
                target_ossie = _safe_resolve_under(cand_dir, rel_key)
                target_ossie.parent.mkdir(parents=True, exist_ok=True)
                target_ossie.write_text(str(content).replace("\r\n", "\n"), encoding="utf-8")
                modified_ossie_rels.add(target_ossie.relative_to(cand_dir.resolve()).as_posix())

            # 3. Apply RBAC, staleness, and forbidden_fields overrides inside cand_dir
            current_cand_catalog = load_okf_catalog(cand_dir)
            override_concepts = sorted(
                set(spec.rbac_overrides)
                | set(spec.staleness_overrides)
                | set(spec.forbidden_fields_overrides)
            )
            for cid in override_concepts:
                if cid not in current_cand_catalog:
                    raise KeyError(f"Unknown OKF concept in policy override: {cid}")
                c_obj = current_cand_catalog[cid]
                md_path = _safe_resolve_under(cand_dir, c_obj.source_path)
                _update_okf_frontmatter(
                    md_path,
                    allowed_roles=spec.rbac_overrides.get(cid),
                    max_staleness_hours=spec.staleness_overrides.get(cid),
                    forbidden_fields=spec.forbidden_fields_overrides.get(cid),
                )

            # 4. Auto-reattest candidate OKF files when their Ossie YAML changed
            current_cand_catalog = load_okf_catalog(cand_dir)
            if spec.auto_reattest_candidate:
                for c_obj in current_cand_catalog.values():
                    cand_ossie_path = _safe_resolve_under(cand_dir, c_obj.ossie_model)
                    ossie_rel = cand_ossie_path.relative_to(cand_dir.resolve()).as_posix()
                    base_ossie_path = base_dir / ossie_rel
                    ossie_changed = ossie_rel in modified_ossie_rels or (
                        cand_ossie_path.is_file()
                        and (
                            not base_ossie_path.is_file()
                            or canonical_sha256(cand_ossie_path) != canonical_sha256(base_ossie_path)
                        )
                    )
                    if ossie_changed and cand_ossie_path.is_file():
                        new_sha = canonical_sha256(cand_ossie_path)
                        cand_md_path = _safe_resolve_under(cand_dir, c_obj.source_path)
                        _replace_attestation_in_file(cand_md_path, new_sha)

            # 5. Compute governance-aware semantic diffs on modified Ossie models
            for rel_path in sorted(modified_ossie_rels):
                base_ossie_path = base_dir / rel_path
                cand_ossie_path = cand_dir / rel_path
                if not cand_ossie_path.is_file():
                    continue
                cand_yaml_text = cand_ossie_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                if not base_ossie_path.is_file():
                    continue
                base_yaml_text = base_ossie_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                try:
                    drep: SemanticDiffReport = diff_ossie_yaml(base_yaml_text, cand_yaml_text)
                    extra_breaking = _detect_additional_governance_regressions(
                        base_yaml_text, cand_yaml_text
                    )
                    breaking = list(drep.breaking_governance_changes)
                    for code in extra_breaking:
                        if code not in breaking:
                            breaking.append(code)
                    d_dict = asdict(drep)
                    d_dict["breaking_governance_changes"] = breaking
                    d_dict["source_path"] = rel_path
                    diff_reports.append(d_dict)
                except Exception as exc:
                    diff_reports.append(
                        {
                            "model_name": rel_path,
                            "source_path": rel_path,
                            "breaking_governance_changes": ["INVALID_CANDIDATE_OSSIE_YAML"],
                            "added_metrics": [],
                            "removed_metrics": [],
                            "modified_metrics": [],
                            "removed_default_filters": [],
                            "removed_rls_keys": [],
                            "safe_comment_only": False,
                            "error": str(exc),
                        }
                    )

            # 6. Execute baseline and candidate identically in isolated in-memory warehouses
            base_conn = init_warehouse(
                ":memory:",
                finance_age_hours=finance_age_hours,
                inventory_age_hours=inventory_age_hours,
                fixtures_dir=eff_fixtures,
            )
            cand_conn = init_warehouse(
                ":memory:",
                finance_age_hours=finance_age_hours,
                inventory_age_hours=inventory_age_hours,
                fixtures_dir=eff_fixtures,
            )
            try:
                base_engine = SemanticTrustEngine(
                    base_dir, base_conn, ledger=ReceiptLedger()
                )
                cand_engine = SemanticTrustEngine(
                    cand_dir, cand_conn, ledger=ReceiptLedger()
                )
                base_catalog = base_engine.load_catalog()
                cand_catalog = cand_engine.load_catalog()

                for ev in trace_events:
                    principal = Principal(
                        user_id=ev.user_id,
                        role=ev.role,
                        org_id=ev.org_id,
                        purpose=ev.purpose,
                        allow_cross_org=ev.allow_cross_org,
                    )
                    req = QueryRequest(
                        principal=principal,
                        concept_id=ev.concept_id,
                        group_by=tuple(ev.group_by),
                        filters=dict(ev.filters),
                        requested_fields=tuple(ev.requested_fields),
                        traceparent=ev.traceparent,
                        requested_epistemic_label=ev.requested_epistemic_label,
                    )
                    b_status, b_val, b_reason = _execute_trace_in_sandbox(
                        base_engine, base_catalog, ev, req
                    )
                    c_status, c_val, c_reason = _execute_trace_in_sandbox(
                        cand_engine, cand_catalog, ev, req
                    )
                    flipped = b_status != c_status
                    flip_type = f"{b_status} -> {c_status}" if flipped else None
                    m_delta = (
                        round(c_val - b_val, 6)
                        if (b_val is not None and c_val is not None)
                        else None
                    )
                    event_deltas.append(
                        ReplayEventDelta(
                            trace_id=ev.trace_id,
                            concept_id=ev.concept_id,
                            principal_user=ev.user_id,
                            principal_role=ev.role,
                            principal_org=ev.org_id,
                            baseline_status=b_status,
                            candidate_status=c_status,
                            decision_flipped=flipped,
                            flip_type=flip_type,
                            baseline_metric_value=b_val,
                            candidate_metric_value=c_val,
                            metric_delta=m_delta,
                            baseline_reason=b_reason,
                            candidate_reason=c_reason,
                        )
                    )
            finally:
                base_conn.close()
                cand_conn.close()

        # 7. Aggregate blast-radius metrics & determine Governance Safety Verdict
        total_replayed = len(event_deltas)
        flipped_decisions: dict[str, int] = {}
        affected_principals_set: set[str] = set()
        affected_orgs_set: set[str] = set()
        affected_concepts_set: set[str] = set()

        per_concept_totals: dict[str, dict[str, Any]] = {}
        for ed in event_deltas:
            if ed.decision_flipped and ed.flip_type:
                flipped_decisions[ed.flip_type] = flipped_decisions.get(ed.flip_type, 0) + 1
            metric_changed = ed.metric_delta is not None and abs(ed.metric_delta) > 1e-6
            if ed.decision_flipped or metric_changed:
                affected_principals_set.add(ed.principal_user)
                affected_orgs_set.add(ed.principal_org)
                affected_concepts_set.add(ed.concept_id)

            if ed.baseline_metric_value is not None or ed.candidate_metric_value is not None:
                entry = per_concept_totals.setdefault(
                    ed.concept_id,
                    {"baseline_total": 0.0, "candidate_total": 0.0},
                )
                if ed.baseline_metric_value is not None:
                    entry["baseline_total"] += ed.baseline_metric_value
                if ed.candidate_metric_value is not None:
                    entry["candidate_total"] += ed.candidate_metric_value

        numeric_metric_deltas: dict[str, dict[str, Any]] = {}
        for cid in sorted(per_concept_totals):
            b_tot = round(per_concept_totals[cid]["baseline_total"], 6)
            c_tot = round(per_concept_totals[cid]["candidate_total"], 6)
            d_tot = round(c_tot - b_tot, 6)
            pct = round(100.0 * d_tot / b_tot, 4) if abs(b_tot) > 1e-9 else None
            numeric_metric_deltas[cid] = {
                "baseline_total": b_tot,
                "candidate_total": c_tot,
                "delta": d_tot,
                "pct_change": pct,
            }

        total_numeric_delta = round(
            sum(v["delta"] for v in numeric_metric_deltas.values()), 6
        )
        flipped_count = sum(flipped_decisions.values())

        # Governance safety verdict evaluation
        breaking_reasons: list[str] = []
        tightening_reasons: list[str] = []

        for ed in event_deltas:
            if ed.decision_flipped and ed.candidate_status == "VERIFIED":
                breaking_reasons.append(
                    f"LOOSENING_FLIP:{ed.trace_id}({ed.concept_id}:{ed.flip_type})"
                )
            elif ed.decision_flipped and ed.candidate_status == "DRIFT_BLOCKED":
                breaking_reasons.append(
                    f"DRIFT_BLOCKED_FLIP:{ed.trace_id}({ed.concept_id}:{ed.flip_type})"
                )
            elif (
                ed.baseline_status == "VERIFIED"
                and ed.candidate_status == "VERIFIED"
                and ed.metric_delta is not None
                and abs(ed.metric_delta) > 1e-6
            ):
                breaking_reasons.append(
                    f"NUMERIC_METRIC_DRIFT:{ed.trace_id}({ed.concept_id}:delta={ed.metric_delta})"
                )
            elif ed.decision_flipped:
                tightening_reasons.append(
                    f"TIGHTENING_FLIP:{ed.trace_id}({ed.concept_id}:{ed.flip_type})"
                )

        for drep in diff_reports:
            b_changes = drep.get("breaking_governance_changes") or []
            if b_changes:
                breaking_reasons.append(
                    f"OSSIE_BREAKING_DIFF:{drep.get('model_name', 'unknown')}({','.join(b_changes)})"
                )

        for cid, base_c in sorted(base_catalog.items()):
            cand_c = cand_catalog.get(cid)
            if cand_c is None:
                continue
            if set(cand_c.allowed_roles) < set(base_c.allowed_roles):
                tightening_reasons.append(f"STRICT_RBAC_TIGHTENING:{cid}")
            if cand_c.max_staleness_hours < base_c.max_staleness_hours:
                tightening_reasons.append(
                    f"STRICT_STALENESS_TIGHTENING:{cid}({base_c.max_staleness_hours}->{cand_c.max_staleness_hours}h)"
                )
            if set(cand_c.forbidden_fields) > set(base_c.forbidden_fields):
                tightening_reasons.append(f"STRICT_PII_TIGHTENING:{cid}")
            if EXECUTION_BOUNDARY_RANK.get(
                cand_c.execution_boundary, 0
            ) < EXECUTION_BOUNDARY_RANK.get(base_c.execution_boundary, 0):
                tightening_reasons.append(
                    f"STRICT_BOUNDARY_TIGHTENING:{cid}({base_c.execution_boundary}->{cand_c.execution_boundary})"
                )

        verdict: SafetyVerdict
        verdict_reasons: list[str]
        if breaking_reasons:
            verdict = "BREAKING_REGRESSION"
            verdict_reasons = breaking_reasons
        elif tightening_reasons:
            verdict = "SAFE_TIGHTENING"
            verdict_reasons = tightening_reasons
        else:
            verdict = "NEUTRAL"
            verdict_reasons = ["NO_DECISION_OR_GOVERNANCE_CHANGE"]

        simulation_id = f"SIM-{uuid.uuid4().hex[:12]}"
        generated_utc = _now_utc_iso()
        affected_principals = sorted(affected_principals_set)
        affected_orgs = sorted(affected_orgs_set)
        affected_concepts = sorted(affected_concepts_set)

        report_core = {
            "schema": REPLAY_REPORT_SCHEMA,
            "simulation_id": simulation_id,
            "generated_utc": generated_utc,
            "non_mutating": True,
            "sandbox_isolated": True,
            "total_replayed": total_replayed,
            "flipped_count": flipped_count,
            "flipped_decisions": dict(sorted(flipped_decisions.items())),
            "affected_principals": affected_principals,
            "affected_orgs": affected_orgs,
            "affected_concepts": affected_concepts,
            "numeric_metric_deltas": numeric_metric_deltas,
            "total_numeric_delta": total_numeric_delta,
            "governance_safety_verdict": verdict,
            "verdict_reasons": verdict_reasons,
            "diff_reports": diff_reports,
            "events": [e.to_dict() for e in event_deltas],
        }
        report_sha256 = sha256_hex(canonical_json_bytes(report_core))

        signed_bytes = canonical_json_bytes(
            {
                "schema": REPLAY_REPORT_SCHEMA,
                "simulation_id": simulation_id,
                "report_sha256": report_sha256,
                "governance_safety_verdict": verdict,
                "non_mutating": True,
            }
        )
        sig = self.signer.sign(signed_bytes)
        ed25519_block = {
            "key_id": self.signer.key_id,
            "public_key_b64": _b64_encode(self.signer.public_key),
            "signature_b64": _b64_encode(sig),
            "signed_payload_sha256": sha256_hex(signed_bytes),
        }

        # 8. Append exactly ONE non-mutating simulation receipt into self.ledger
        receipt_idx, receipt_hash = self.ledger.append(
            {
                "event": "policy_replay_simulation",
                "simulation_id": simulation_id,
                "non_mutating": True,
                "sandbox_isolated": True,
                "total_replayed": total_replayed,
                "flipped_count": flipped_count,
                "governance_safety_verdict": verdict,
                "report_sha256": report_sha256,
                "ed25519_key_id": self.signer.key_id,
                "autonomous_action_executed": False,
            }
        )
        merkle_root = self.ledger.compute_merkle_root()

        return ReplayImpactReport(
            schema=REPLAY_REPORT_SCHEMA,
            simulation_id=simulation_id,
            generated_utc=generated_utc,
            non_mutating=True,
            sandbox_isolated=True,
            total_replayed=total_replayed,
            flipped_count=flipped_count,
            flipped_decisions=dict(sorted(flipped_decisions.items())),
            affected_principals=affected_principals,
            affected_orgs=affected_orgs,
            affected_concepts=affected_concepts,
            numeric_metric_deltas=numeric_metric_deltas,
            total_numeric_delta=total_numeric_delta,
            governance_safety_verdict=verdict,
            verdict_reasons=verdict_reasons,
            diff_reports=diff_reports,
            events=event_deltas,
            report_sha256=report_sha256,
            ed25519=ed25519_block,
            simulation_receipt_index=receipt_idx,
            simulation_receipt_hash=receipt_hash,
            merkle_root=merkle_root,
        )
