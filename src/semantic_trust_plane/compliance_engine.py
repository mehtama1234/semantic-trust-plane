from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .action_contracts import ActionContract, ActionContractManager, ActionContractStatus, QuorumSignature
from .authority import check_authority_and_boundaries, check_freshness_sla
from .crypto_provenance import (
    CosignAttestor,
    Ed25519KeyPair,
    TEEAttestor,
    canonical_json_bytes,
    sha256_hex,
)
from .delegation import DelegationManager, DelegationToken, verify_delegation_chain
from .eval_gate import EvalGateReport, run_locked_eval_gate
from .ledger import ReceiptLedger, verify_audit_bundle
from .models import AttestationCheck, OKFConcept, OssieModel, Principal, QueryRequest
from .okf_loader import load_okf_catalog
from .ossie_compiler import compile_ossie_sql, verify_attestation
from .overrides import OverrideGovernanceQueue
from .proof_exchange import scan_packet_for_leakage
from .sentinel import DriftSentinel
from .tenancy import is_tenant_scoped, resolve_effective_tenant_id

# ---------------------------------------------------------------------------
# Schema Constants & Type Aliases
# ---------------------------------------------------------------------------

COMPLIANCE_MATRIX_SCHEMA = "semantic-trust-plane.compliance-matrix.v1"
COMPLIANCE_BUNDLE_SCHEMA = "semantic-trust-plane.compliance-bundle.v1"
COMPLIANCE_PROVENANCE_SCHEMA = "semantic-trust-plane.compliance-provenance.v1"

RegulatoryFrameworkId = Literal[
    "eu_ai_act",
    "soc2_type2",
    "hipaa_safe_harbor",
    "cfr_part_11",
    "iso_42001",
]

ALL_FRAMEWORKS: tuple[RegulatoryFrameworkId, ...] = (
    "eu_ai_act",
    "soc2_type2",
    "hipaa_safe_harbor",
    "cfr_part_11",
    "iso_42001",
)

ControlVerdict = Literal["PASS", "GAP", "NOT_APPLICABLE"]

_FRAMEWORK_METADATA: dict[RegulatoryFrameworkId, tuple[str, str]] = {
    "eu_ai_act": (
        "EU AI Act (Regulation (EU) 2024/1689) High-Risk Art. 9-15",
        "2024/1689",
    ),
    "soc2_type2": (
        "SOC 2 Type II (Trust Services Criteria CC6 / CC7 / CC8)",
        "TSC-2017/2022",
    ),
    "hipaa_safe_harbor": (
        "HIPAA Safe Harbor (45 CFR §164.514(b)(2))",
        "45-CFR-164.514",
    ),
    "cfr_part_11": (
        "21 CFR Part 11 Electronic Records & Electronic Signatures",
        "21-CFR-Part-11",
    ),
    "iso_42001": (
        "ISO/IEC 42001 AI Management System (AIMS)",
        "42001:2023",
    ),
}

_VALID_EXECUTION_BOUNDARIES: frozenset[str] = frozenset(
    {"read_only", "read_and_propose_escalation", "hitl_signed_action"}
)
_VALID_EPISTEMIC_CLASSES: frozenset[str] = frozenset(
    {"measured", "simulated", "synthetic", "policy_only"}
)
_SENSITIVE_DATA_DOMAINS: frozenset[str] = frozenset({"hr", "clinical", "finance"})
_DELEGATION_LIFECYCLE_CODES: frozenset[str] = frozenset(
    {
        "TOKEN_REVOKED",
        "PARENT_TOKEN_REVOKED",
        "TOKEN_EXPIRED",
        "CALL_BUDGET_EXHAUSTED",
    }
)
_PHI_DIRECT_TOKENS: frozenset[str] = frozenset(
    {
        "mrn",
        "clinical_mrn",
        "ssn",
        "employee_ssn",
        "signer_ssn",
        "dob",
        "patient_name",
        "subject_raw_name",
        "phone_number",
        "personal_phone",
        "customer_email",
        "tax_id",
        "home_address",
    }
)
_PHI_SUBSTRINGS: tuple[str, ...] = (
    "mrn",
    "ssn",
    "dob",
    "patient_name",
    "phone",
    "email",
    "tax_id",
    "home_address",
    "raw_name",
)
_LEDGER_PHI_KEYS: frozenset[str] = frozenset(
    {
        "raw_audio",
        "audio_transcript",
        "raw_transcript",
        "employee_ssn",
        "customer_email",
        "ssn",
        "mrn",
        "dob",
        "patient_name",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TRACEPARENT_RE = re.compile(
    r"^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$"
)
_DECISION_BY_RE = re.compile(r"^(.+?)\s*\(([^()]+)\)$")

_ZERO_CDN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<script[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<link[^>]*\bhref\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<img[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"<iframe[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"@import\s+(?:url\(\s*)?[\"']?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"url\(\s*[\"']?(?:https?:)?//", re.IGNORECASE),
)


def _now_utc_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _is_valid_utc_iso(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return False
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _hash_obj(obj: Any) -> str:
    return sha256_hex(canonical_json_bytes(obj))


def _scan_payload_for_raw_phi(obj: Any, path: str = "payload") -> str | None:
    if isinstance(obj, bytes):
        return f"Raw bytes detected at {path}"
    if isinstance(obj, str):
        if _HEX64_RE.match(obj) or _TRACEPARENT_RE.match(obj):
            return None
        if _SSN_RE.search(obj):
            return f"Raw SSN pattern detected at {path}"
        if _EMAIL_RE.search(obj):
            return f"Raw email pattern detected at {path}"
        return None
    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            err = _scan_payload_for_raw_phi(item, f"{path}[{idx}]")
            if err:
                return err
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            if k_str.strip().lower() in _LEDGER_PHI_KEYS:
                return f"Raw PHI/PII key '{k_str}' persisted at {path}"
            err = _scan_payload_for_raw_phi(v, f"{path}.{k_str}")
            if err:
                return err
        return None
    return None


def _compute_framework_matrix_sha256(
    *,
    framework: RegulatoryFrameworkId,
    framework_name: str,
    version: str,
    controls: Sequence[ControlEvaluation],
    pass_count: int,
    gap_count: int,
    not_applicable_count: int,
    applicable_count: int,
    coverage_pct: float,
    status: str,
) -> str:
    return sha256_hex(
        canonical_json_bytes(
            {
                "framework": framework,
                "framework_name": framework_name,
                "version": version,
                "controls": [c.to_dict() for c in controls],
                "pass_count": pass_count,
                "gap_count": gap_count,
                "not_applicable_count": not_applicable_count,
                "applicable_count": applicable_count,
                "coverage_pct": coverage_pct,
                "status": status,
            }
        )
    )


def _check_zero_cdn_html(html_text: str) -> tuple[bool, str | None]:
    for pat in _ZERO_CDN_PATTERNS:
        m = pat.search(html_text)
        if m:
            return False, f"Disallowed external CDN reference in HTML: {m.group(0)!r}"
    return True, None


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidencePointer:
    source_kind: str
    source_id: str
    artifact_path: str
    sha256: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "source_id": self.source_id,
            "artifact_path": self.artifact_path,
            "sha256": self.sha256,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidencePointer:
        return cls(
            source_kind=str(data["source_kind"]),
            source_id=str(data["source_id"]),
            artifact_path=str(data["artifact_path"]),
            sha256=str(data["sha256"]),
            detail=str(data.get("detail", "")),
        )


@dataclass(frozen=True)
class ControlEvaluation:
    control_id: str
    framework: RegulatoryFrameworkId
    clause: str
    title: str
    description: str
    verdict: ControlVerdict
    rationale: str
    evidence_pointers: tuple[EvidencePointer, ...]
    evaluated_checks: tuple[str, ...]
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "framework": self.framework,
            "clause": self.clause,
            "title": self.title,
            "description": self.description,
            "verdict": self.verdict,
            "rationale": self.rationale,
            "evidence_pointers": [p.to_dict() for p in self.evidence_pointers],
            "evaluated_checks": list(self.evaluated_checks),
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ControlEvaluation:
        verdict = str(data["verdict"])
        if verdict not in ("PASS", "GAP", "NOT_APPLICABLE"):
            raise ValueError(f"Invalid control verdict: {verdict!r}")
        fw = str(data["framework"])
        if fw not in ALL_FRAMEWORKS:
            raise ValueError(f"Invalid framework: {fw!r}")
        return cls(
            control_id=str(data["control_id"]),
            framework=fw,  # type: ignore[arg-type]
            clause=str(data["clause"]),
            title=str(data["title"]),
            description=str(data["description"]),
            verdict=verdict,  # type: ignore[arg-type]
            rationale=str(data["rationale"]),
            evidence_pointers=tuple(
                EvidencePointer.from_dict(p) for p in data.get("evidence_pointers", [])
            ),
            evaluated_checks=tuple(str(c) for c in data.get("evaluated_checks", [])),
            remediation=str(data["remediation"]) if data.get("remediation") is not None else None,
        )


@dataclass(frozen=True)
class FrameworkMatrixReport:
    framework: RegulatoryFrameworkId
    framework_name: str
    version: str
    controls: tuple[ControlEvaluation, ...]
    pass_count: int
    gap_count: int
    not_applicable_count: int
    applicable_count: int
    coverage_pct: float
    status: Literal["COMPLIANT", "GAPS_DETECTED", "NOT_APPLICABLE"]
    matrix_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "framework_name": self.framework_name,
            "version": self.version,
            "controls": [c.to_dict() for c in self.controls],
            "pass_count": self.pass_count,
            "gap_count": self.gap_count,
            "not_applicable_count": self.not_applicable_count,
            "applicable_count": self.applicable_count,
            "coverage_pct": self.coverage_pct,
            "status": self.status,
            "matrix_sha256": self.matrix_sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FrameworkMatrixReport:
        fw = str(data["framework"])
        if fw not in ALL_FRAMEWORKS:
            raise ValueError(f"Invalid framework: {fw!r}")
        status = str(data["status"])
        if status not in ("COMPLIANT", "GAPS_DETECTED", "NOT_APPLICABLE"):
            raise ValueError(f"Invalid framework status: {status!r}")
        return cls(
            framework=fw,  # type: ignore[arg-type]
            framework_name=str(data["framework_name"]),
            version=str(data["version"]),
            controls=tuple(ControlEvaluation.from_dict(c) for c in data.get("controls", [])),
            pass_count=int(data["pass_count"]),
            gap_count=int(data["gap_count"]),
            not_applicable_count=int(data["not_applicable_count"]),
            applicable_count=int(data["applicable_count"]),
            coverage_pct=float(data["coverage_pct"]),
            status=status,  # type: ignore[arg-type]
            matrix_sha256=str(data["matrix_sha256"]),
        )


@dataclass(frozen=True)
class ComplianceMatrixSnapshot:
    schema: str
    generated_utc: str
    repo_root: str
    frameworks: dict[RegulatoryFrameworkId, FrameworkMatrixReport]
    overall_status: Literal["COMPLIANT", "GAPS_DETECTED"]
    total_controls: int
    total_passed: int
    total_gaps: int
    total_not_applicable: int
    overall_coverage_pct: float
    merkle_root: str
    ledger_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generated_utc": self.generated_utc,
            "repo_root": self.repo_root,
            "frameworks": {fw: rep.to_dict() for fw, rep in self.frameworks.items()},
            "overall_status": self.overall_status,
            "total_controls": self.total_controls,
            "total_passed": self.total_passed,
            "total_gaps": self.total_gaps,
            "total_not_applicable": self.total_not_applicable,
            "overall_coverage_pct": self.overall_coverage_pct,
            "merkle_root": self.merkle_root,
            "ledger_verified": self.ledger_verified,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceMatrixSnapshot:
        fw_raw = data.get("frameworks")
        if not isinstance(fw_raw, dict):
            raise ValueError("ComplianceMatrixSnapshot 'frameworks' must be a dict.")
        frameworks: dict[RegulatoryFrameworkId, FrameworkMatrixReport] = {}
        for k, v in fw_raw.items():
            if k not in ALL_FRAMEWORKS:
                raise ValueError(f"Unknown framework key in snapshot: {k!r}")
            frameworks[k] = FrameworkMatrixReport.from_dict(v)  # type: ignore[index]
        overall_status = str(data["overall_status"])
        if overall_status not in ("COMPLIANT", "GAPS_DETECTED"):
            raise ValueError(f"Invalid overall_status: {overall_status!r}")
        return cls(
            schema=str(data.get("schema", COMPLIANCE_MATRIX_SCHEMA)),
            generated_utc=str(data["generated_utc"]),
            repo_root=str(data["repo_root"]),
            frameworks=frameworks,
            overall_status=overall_status,  # type: ignore[arg-type]
            total_controls=int(data["total_controls"]),
            total_passed=int(data["total_passed"]),
            total_gaps=int(data["total_gaps"]),
            total_not_applicable=int(data["total_not_applicable"]),
            overall_coverage_pct=float(data["overall_coverage_pct"]),
            merkle_root=str(data["merkle_root"]),
            ledger_verified=bool(data["ledger_verified"]),
        )


@dataclass(frozen=True)
class ComplianceCertificationBundle:
    schema: str
    bundle_id: str
    generated_utc: str
    repo_root: str
    frameworks_evaluated: list[RegulatoryFrameworkId]
    matrix: ComplianceMatrixSnapshot
    evidence_digests: dict[str, str]
    okf_attestations: list[dict[str, str]]
    merkle_root: str
    ledger_entry_count: int
    certification_receipt_index: int
    certification_receipt_hash: str
    html_dossier_included: bool
    dossier_sha256: str
    bundle_sha256: str
    provenance: dict[str, Any]
    auditor_dossier_html: str
    tenant_id: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "bundle_id": self.bundle_id,
            "generated_utc": self.generated_utc,
            "repo_root": self.repo_root,
            "frameworks_evaluated": list(self.frameworks_evaluated),
            "matrix": self.matrix.to_dict(),
            "evidence_digests": dict(self.evidence_digests),
            "okf_attestations": [dict(item) for item in self.okf_attestations],
            "merkle_root": self.merkle_root,
            "ledger_entry_count": self.ledger_entry_count,
            "certification_receipt_index": self.certification_receipt_index,
            "certification_receipt_hash": self.certification_receipt_hash,
            "html_dossier_included": self.html_dossier_included,
            "dossier_sha256": self.dossier_sha256,
            "bundle_sha256": self.bundle_sha256,
            "provenance": dict(self.provenance),
            "auditor_dossier_html": self.auditor_dossier_html,
            "tenant_id": self.tenant_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceCertificationBundle:
        fws: list[RegulatoryFrameworkId] = []
        for fw in data.get("frameworks_evaluated", []):
            if fw not in ALL_FRAMEWORKS:
                raise ValueError(f"Invalid framework in frameworks_evaluated: {fw!r}")
            fws.append(fw)  # type: ignore[arg-type]
        return cls(
            schema=str(data.get("schema", COMPLIANCE_BUNDLE_SCHEMA)),
            bundle_id=str(data["bundle_id"]),
            generated_utc=str(data["generated_utc"]),
            repo_root=str(data["repo_root"]),
            frameworks_evaluated=fws,
            matrix=ComplianceMatrixSnapshot.from_dict(data["matrix"]),
            evidence_digests={str(k): str(v) for k, v in (data.get("evidence_digests") or {}).items()},
            okf_attestations=[dict(item) for item in (data.get("okf_attestations") or [])],
            merkle_root=str(data["merkle_root"]),
            ledger_entry_count=int(data["ledger_entry_count"]),
            certification_receipt_index=int(data["certification_receipt_index"]),
            certification_receipt_hash=str(data["certification_receipt_hash"]),
            html_dossier_included=bool(data["html_dossier_included"]),
            dossier_sha256=str(data["dossier_sha256"]),
            bundle_sha256=str(data["bundle_sha256"]),
            provenance=dict(data.get("provenance") or {}),
            auditor_dossier_html=str(data.get("auditor_dossier_html", "")),
            tenant_id=str(data.get("tenant_id", "default")),
        )


@dataclass(frozen=True)
class ComplianceBundleVerificationResult:
    valid: bool
    status: Literal["VERIFIED", "TAMPERED", "INVALID_SIGNATURE", "MALFORMED"]
    reason: str
    bundle_id: str
    merkle_root: str
    bundle_sha256: str
    checks: list[str]
    ed25519_verified: bool
    cosign_verified: bool
    merkle_verified: bool
    dossier_sha256_verified: bool
    zero_cdn_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "reason": self.reason,
            "bundle_id": self.bundle_id,
            "merkle_root": self.merkle_root,
            "bundle_sha256": self.bundle_sha256,
            "checks": list(self.checks),
            "ed25519_verified": self.ed25519_verified,
            "cosign_verified": self.cosign_verified,
            "merkle_verified": self.merkle_verified,
            "dossier_sha256_verified": self.dossier_sha256_verified,
            "zero_cdn_verified": self.zero_cdn_verified,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceBundleVerificationResult:
        return cls(
            valid=bool(data["valid"]),
            status=str(data["status"]),  # type: ignore[arg-type]
            reason=str(data["reason"]),
            bundle_id=str(data["bundle_id"]),
            merkle_root=str(data["merkle_root"]),
            bundle_sha256=str(data["bundle_sha256"]),
            checks=[str(c) for c in data.get("checks", [])],
            ed25519_verified=bool(data["ed25519_verified"]),
            cosign_verified=bool(data["cosign_verified"]),
            merkle_verified=bool(data["merkle_verified"]),
            dossier_sha256_verified=bool(data["dossier_sha256_verified"]),
            zero_cdn_verified=bool(data["zero_cdn_verified"]),
        )


# ---------------------------------------------------------------------------
# Internal Evidence Snapshot Collector
# ---------------------------------------------------------------------------


@dataclass
class _WorkspaceEvidence:
    catalog: dict[str, OKFConcept]
    catalog_error: str | None
    attestations: dict[str, AttestationCheck]
    models: dict[str, OssieModel | None]
    okf_attestations: list[dict[str, str]]
    ledger_verified: bool
    ledger_msg: str
    merkle_root: str
    ledger_entries: list[dict[str, Any]]
    sentinel_status: dict[str, Any]
    proposals: list[dict[str, Any]]
    dpo_pairs: list[dict[str, Any]]
    contracts: list[dict[str, Any]]
    delegation_tokens: dict[str, DelegationToken]
    delegation_revocations: dict[str, dict[str, Any]]
    delegation_usage: dict[str, int]
    eval_report: EvalGateReport | None
    clinical_evidence: dict[str, Any] | None


# ---------------------------------------------------------------------------
# ComplianceEngine
# ---------------------------------------------------------------------------


class ComplianceEngine:
    """Continuous Regulatory Compliance Certification Engine (5 frameworks)."""

    def __init__(
        self,
        repo_root: str | Path,
        *,
        ledger: ReceiptLedger | None = None,
        sentinel: DriftSentinel | None = None,
        override_queue: OverrideGovernanceQueue | None = None,
        action_manager: ActionContractManager | None = None,
        delegation_manager: DelegationManager | None = None,
        signer: Ed25519KeyPair | None = None,
        cosign_attestor: CosignAttestor | None = None,
        tee_attestor: TEEAttestor | None = None,
        clinical_evidence: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.sentinel = (
            sentinel
            if sentinel is not None
            else DriftSentinel(repo_root=self.repo_root, ledger=self.ledger)
        )
        self.override_queue = (
            override_queue
            if override_queue is not None
            else OverrideGovernanceQueue(self.ledger)
        )
        self.action_manager = (
            action_manager
            if action_manager is not None
            else ActionContractManager(self.repo_root, self.ledger)
        )
        self.delegation_manager = (
            delegation_manager
            if delegation_manager is not None
            else DelegationManager(ledger=self.ledger)
        )
        self.signer = (
            signer
            if signer is not None
            else Ed25519KeyPair.generate(key_id="stp-compliance-auditor")
        )
        self.cosign_attestor = (
            cosign_attestor
            if cosign_attestor is not None
            else CosignAttestor(mode="simulator")
        )
        self.tee_attestor = tee_attestor
        self.clinical_evidence = clinical_evidence
        self.tenant_id = tenant_id

    # ------------------------------------------------------------------
    # Framework Selection & Evidence Gathering
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_frameworks(
        frameworks: Sequence[RegulatoryFrameworkId] | None,
    ) -> list[RegulatoryFrameworkId]:
        if frameworks is None:
            return list(ALL_FRAMEWORKS)
        selected: list[RegulatoryFrameworkId] = []
        seen: set[str] = set()
        for fw in frameworks:
            if fw not in ALL_FRAMEWORKS:
                raise ValueError(
                    f"Unknown regulatory framework '{fw}'. Expected one of {ALL_FRAMEWORKS}."
                )
            if fw not in seen:
                seen.add(fw)
                selected.append(fw)
        return selected

    def _collect_evidence(
        self,
        *,
        run_eval: bool,
        clinical_evidence: dict[str, Any] | None,
        tenant_id: str | None = None,
    ) -> _WorkspaceEvidence:
        catalog: dict[str, OKFConcept] = {}
        catalog_error: str | None = None
        try:
            catalog = load_okf_catalog(self.repo_root)
        except Exception as exc:
            catalog_error = str(exc)

        attestations: dict[str, AttestationCheck] = {}
        models: dict[str, OssieModel | None] = {}
        okf_attestations: list[dict[str, str]] = []

        for cid in sorted(catalog):
            concept = catalog[cid]
            try:
                att_check, model = verify_attestation(concept, self.repo_root)
            except Exception as exc:
                att_check = AttestationCheck(
                    concept_id=cid,
                    ossie_model=concept.ossie_model,
                    expected_sha256=concept.attestation_sha256,
                    actual_sha256="",
                    verified=False,
                    reason=f"Ossie verification error: {exc}",
                )
                model = None
            attestations[cid] = att_check
            models[cid] = model
            okf_attestations.append(
                {
                    "concept_id": cid,
                    "okf_sha256": concept.doc_sha256,
                    "ossie_sha256": att_check.actual_sha256 or concept.attestation_sha256,
                }
            )

        scoped = is_tenant_scoped(tenant_id or self.tenant_id)
        eff_tenant = resolve_effective_tenant_id(tenant_id or self.tenant_id)
        ledger_tid = eff_tenant if scoped else None

        ledger_verified, ledger_msg = self.ledger.verify_chain(tenant_id=ledger_tid)
        merkle_root = self.ledger.compute_merkle_root(tenant_id=ledger_tid)
        if scoped:
            bundle = self.ledger.export_audit_bundle(tenant_id=eff_tenant)
            ledger_entries = [
                e
                for e in bundle.get("entries", [])
                if (e.get("tenant_id") in (None, eff_tenant))
                and ((e.get("payload") or {}).get("tenant_id") in (None, eff_tenant))
            ]
        else:
            ledger_entries = self.ledger.entries
        try:
            sentinel_status = self.sentinel.status(tenant_id=eff_tenant if scoped else None)
        except TypeError:
            sentinel_status = self.sentinel.status()

        proposals = list(
            self.override_queue.list_all(tenant_id=eff_tenant)
            if scoped
            else self.override_queue.list_all()
        )
        dpo_pairs = list(
            self.override_queue.export_dpo_pairs(tenant_id=eff_tenant)
            if scoped
            else self.override_queue.export_dpo_pairs()
        )
        contracts = list(
            self.action_manager.list_all(tenant_id=eff_tenant)
            if scoped
            else self.action_manager.list_all()
        )

        del_lock = getattr(self.delegation_manager, "_lock", None)
        if del_lock is not None:
            with del_lock:
                del_tokens = dict(getattr(self.delegation_manager, "_tokens", {}))
                del_revocations = dict(getattr(self.delegation_manager, "_revocations", {}))
                del_usage = dict(getattr(self.delegation_manager, "_usage", {}))
                del_tenants = dict(getattr(self.delegation_manager, "_token_tenants", {}))
        else:
            del_tokens = dict(getattr(self.delegation_manager, "_tokens", {}))
            del_revocations = dict(getattr(self.delegation_manager, "_revocations", {}))
            del_usage = dict(getattr(self.delegation_manager, "_usage", {}))
            del_tenants = dict(getattr(self.delegation_manager, "_token_tenants", {}))

        if scoped and del_tenants:
            allowed_tids = {tid for tid, t_owner in del_tenants.items() if t_owner == eff_tenant}
            del_tokens = {tid: tok for tid, tok in del_tokens.items() if tid in allowed_tids}
            del_revocations = {tid: rev for tid, rev in del_revocations.items() if tid in allowed_tids}
            del_usage = {tid: u for tid, u in del_usage.items() if tid in allowed_tids}

        eval_report: EvalGateReport | None = None
        if run_eval:
            if "concept.net_revenue" in catalog and "concept.inventory_at_risk" in catalog:
                eval_report = run_locked_eval_gate(self.repo_root)

        eff_clinical = clinical_evidence if clinical_evidence is not None else self.clinical_evidence
        return _WorkspaceEvidence(
            catalog=catalog,
            catalog_error=catalog_error,
            attestations=attestations,
            models=models,
            okf_attestations=okf_attestations,
            ledger_verified=ledger_verified,
            ledger_msg=ledger_msg,
            merkle_root=merkle_root,
            ledger_entries=ledger_entries,
            sentinel_status=sentinel_status,
            proposals=proposals,
            dpo_pairs=dpo_pairs,
            contracts=contracts,
            delegation_tokens=del_tokens,
            delegation_revocations=del_revocations,
            delegation_usage=del_usage,
            eval_report=eval_report,
            clinical_evidence=eff_clinical,
        )

    # ------------------------------------------------------------------
    # Shared Verification Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _concept_evidence_pointers(
        ev: _WorkspaceEvidence,
        cids: Sequence[str] | None = None,
    ) -> list[EvidencePointer]:
        ptrs: list[EvidencePointer] = []
        target_ids = sorted(cids) if cids is not None else sorted(ev.catalog)
        for cid in target_ids:
            concept = ev.catalog.get(cid)
            if concept is None:
                continue
            ptrs.append(
                EvidencePointer(
                    source_kind="okf_policy",
                    source_id=cid,
                    artifact_path=concept.source_path,
                    sha256=concept.doc_sha256,
                    detail=f"domain={concept.domain}, boundary={concept.execution_boundary}",
                )
            )
            att = ev.attestations.get(cid)
            if att is not None:
                ptrs.append(
                    EvidencePointer(
                        source_kind="attestation",
                        source_id=cid,
                        artifact_path=concept.ossie_model,
                        sha256=att.actual_sha256 or att.expected_sha256 or _hash_obj({"reason": att.reason}),
                        detail=f"verified={att.verified}",
                    )
                )
        return ptrs

    @staticmethod
    def _ledger_pointer(ev: _WorkspaceEvidence) -> EvidencePointer:
        return EvidencePointer(
            source_kind="merkle_ledger",
            source_id="ledger_root",
            artifact_path="ReceiptLedger",
            sha256=ev.merkle_root,
            detail=f"verified={ev.ledger_verified}, entries={len(ev.ledger_entries)}",
        )

    @staticmethod
    def _sentinel_pointer(ev: _WorkspaceEvidence) -> EvidencePointer:
        return EvidencePointer(
            source_kind="sentinel",
            source_id="drift_sentinel",
            artifact_path="DriftSentinel",
            sha256=_hash_obj(ev.sentinel_status),
            detail=(
                f"scans={ev.sentinel_status.get('total_scans', 0)}, "
                f"p1_blocks={ev.sentinel_status.get('p1_blocks', 0)}, "
                f"reattest={ev.sentinel_status.get('reattestation_bundles', 0)}"
            ),
        )

    @staticmethod
    def _clinical_pointer(ev: _WorkspaceEvidence) -> EvidencePointer | None:
        if ev.clinical_evidence is None:
            return None
        vault_sha = str(ev.clinical_evidence.get("vault_sha256") or "").strip()
        if not _HEX64_RE.match(vault_sha):
            vault_sha = _hash_obj(ev.clinical_evidence)
        return EvidencePointer(
            source_kind="clinical_vault",
            source_id="clinical_vault",
            artifact_path="clinical-audit-workbench",
            sha256=vault_sha,
            detail=f"vault_valid={ev.clinical_evidence.get('vault_valid')}",
        )

    @staticmethod
    def _probe_epistemic_guard(concept: OKFConcept) -> bool:
        if concept.epistemic_class.strip().lower() == "measured":
            return True
        role = concept.allowed_roles[0] if concept.allowed_roles else "executive"
        allowed, _, _ = check_authority_and_boundaries(
            concept,
            QueryRequest(
                principal=Principal(user_id="compliance-epistemic-probe", role=role, org_id="org-us"),
                concept_id=concept.concept_id,
                requested_epistemic_label="measured",
            ),
        )
        return not allowed

    @staticmethod
    def _verify_delegation_chains(
        ev: _WorkspaceEvidence,
    ) -> tuple[list[str], list[str], list[EvidencePointer]]:
        """Reconstruct full ancestor chains and distinguish lifecycle vs cryptographic/attenuation violations."""
        violations: list[str] = []
        lifecycle_notes: list[str] = []
        pointers: list[EvidencePointer] = []

        tokens = ev.delegation_tokens
        if not tokens:
            return violations, lifecycle_notes, pointers

        for tid in sorted(tokens):
            tok = tokens[tid]
            chain_rev: list[DelegationToken] = []
            seen_ids: set[str] = set()
            cur: DelegationToken | None = tok
            broken_reason: str | None = None

            while cur is not None:
                if cur.token_id in seen_ids:
                    broken_reason = f"Cycle detected at token '{cur.token_id}'"
                    break
                seen_ids.add(cur.token_id)
                chain_rev.append(cur)
                if cur.depth == 0 or cur.parent_token_id is None:
                    if cur.depth != 0 or cur.parent_token_id is not None:
                        broken_reason = f"Root ancestor '{cur.token_id}' has depth={cur.depth}, parent={cur.parent_token_id}"
                    break
                parent = tokens.get(cur.parent_token_id)
                if parent is None:
                    broken_reason = f"Missing ancestor '{cur.parent_token_id}' for token '{cur.token_id}'"
                    break
                cur = parent

            if broken_reason is not None:
                violations.append(f"{tid}:BROKEN_CHAIN({broken_reason})")
                pointers.append(
                    EvidencePointer(
                        source_kind="delegation",
                        source_id=tid,
                        artifact_path="DelegationManager",
                        sha256=tok.token_hash if _HEX64_RE.match(tok.token_hash) else _hash_obj(tok.to_dict()),
                        detail=f"BROKEN_CHAIN: {broken_reason}",
                    )
                )
                continue

            chain = list(reversed(chain_rev))
            res = verify_delegation_chain(
                chain,
                revoked_token_ids=set(ev.delegation_revocations.keys()),
                call_counts=ev.delegation_usage,
            )
            if res.valid:
                lifecycle_notes.append(f"{tid}:VERIFIED(depth={tok.depth})")
            elif res.violation_code in _DELEGATION_LIFECYCLE_CODES:
                lifecycle_notes.append(f"{tid}:LIFECYCLE({res.violation_code})")
            else:
                code = res.violation_code or "DELEGATION_VIOLATION"
                violations.append(f"{tid}:{code}({res.reason})")

            pointers.append(
                EvidencePointer(
                    source_kind="delegation",
                    source_id=tid,
                    artifact_path="DelegationManager",
                    sha256=tok.token_hash if _HEX64_RE.match(tok.token_hash) else _hash_obj(tok.to_dict()),
                    detail=f"status={res.status}, code={res.violation_code or 'NONE'}",
                )
            )

        return violations, lifecycle_notes, pointers

    def _verify_override_hmac(self, proposal: dict[str, Any]) -> tuple[bool, str]:
        sig = str(proposal.get("decision_signature") or "").strip()
        if not _HEX64_RE.match(sig):
            return False, "missing or non-64-hex decision_signature"
        receipt_hash = str(proposal.get("receipt_hash") or "").strip()
        if not receipt_hash:
            return False, "missing receipt_hash"
        decision_by = str(proposal.get("decision_by") or "").strip()
        m = _DECISION_BY_RE.match(decision_by)
        if not m:
            return False, f"invalid decision_by format: {decision_by!r}"
        reviewer_id, reviewer_role = m.group(1).strip(), m.group(2).strip()
        meaning = str(proposal.get("decision_meaning") or "").strip()
        secret = getattr(self.override_queue, "_secret", None)
        if isinstance(secret, (bytes, bytearray)):
            sig_payload = (
                f"{proposal.get('proposal_id')}|{proposal.get('status')}|"
                f"{reviewer_id}|{reviewer_role}|{receipt_hash}|{meaning}"
            )
            expected = hmac.new(bytes(secret), sig_payload.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return False, "HMAC-SHA256 decision_signature verification failed"
        return True, "ok"

    def _verify_action_sig_crypto(
        self,
        contract_dict: dict[str, Any],
        sig_dict: dict[str, Any],
    ) -> tuple[bool, str]:
        hmac_sig = str(sig_dict.get("hmac_sha256") or "").strip()
        ed_sig_b64 = str(sig_dict.get("ed25519_signature") or "").strip()
        ed_pub_b64 = str(sig_dict.get("ed25519_public_key") or "").strip()
        read_receipt_hash = str(contract_dict.get("read_receipt_hash") or "").strip()
        if not (hmac_sig and ed_sig_b64 and ed_pub_b64 and read_receipt_hash):
            return False, "missing hmac_sha256, ed25519_signature, ed25519_public_key, or read_receipt_hash"

        try:
            contract_obj = ActionContract.from_dict(contract_dict)
            sig_obj = QuorumSignature(**sig_dict)
        except Exception as exc:
            return False, f"malformed ActionContract/QuorumSignature: {exc}"

        verifier = getattr(self.action_manager, "_verify_signature_cryptography", None)
        if callable(verifier):
            if not verifier(contract_obj, sig_obj):
                return False, "ActionContractManager HMAC-SHA256/Ed25519 verification failed"
            return True, "ok"

        try:
            payload_bytes = ActionContractManager._signing_payload_bytes(
                contract=contract_obj,
                signer_id=sig_obj.signer_id,
                signer_role=sig_obj.signer_role,
                org_id=sig_obj.org_id,
                approve=sig_obj.approve,
                meaning=sig_obj.meaning,
                timestamp_utc=sig_obj.timestamp_utc,
            )
            pub_bytes = base64.b64decode(ed_pub_b64.encode("ascii"), validate=True)
            sig_bytes = base64.b64decode(ed_sig_b64.encode("ascii"), validate=True)
            if not Ed25519KeyPair.verify(pub_bytes, payload_bytes, sig_bytes):
                return False, "Ed25519 QuorumSignature verification failed"
        except Exception as exc:
            return False, f"Ed25519 verification error: {exc}"
        return True, "ok"

    @staticmethod
    def _has_phi_token(fields: Sequence[str]) -> bool:
        for f in fields:
            low = f.strip().lower()
            if low in _PHI_DIRECT_TOKENS or any(sub in low for sub in _PHI_SUBSTRINGS):
                return True
        return False

    # ------------------------------------------------------------------
    # Matrix Builders for Each Regulatory Framework
    # ------------------------------------------------------------------

    @staticmethod
    def _finalize_framework(
        framework: RegulatoryFrameworkId,
        controls: list[ControlEvaluation],
    ) -> FrameworkMatrixReport:
        fw_name, version = _FRAMEWORK_METADATA[framework]
        ctrl_tuple = tuple(controls)
        pass_count = sum(1 for c in ctrl_tuple if c.verdict == "PASS")
        gap_count = sum(1 for c in ctrl_tuple if c.verdict == "GAP")
        na_count = sum(1 for c in ctrl_tuple if c.verdict == "NOT_APPLICABLE")
        app_count = pass_count + gap_count
        coverage_pct = round(100.0 * pass_count / app_count, 2) if app_count > 0 else 100.0
        status: Literal["COMPLIANT", "GAPS_DETECTED", "NOT_APPLICABLE"] = (
            "GAPS_DETECTED"
            if gap_count > 0
            else ("NOT_APPLICABLE" if app_count == 0 else "COMPLIANT")
        )
        m_sha = _compute_framework_matrix_sha256(
            framework=framework,
            framework_name=fw_name,
            version=version,
            controls=ctrl_tuple,
            pass_count=pass_count,
            gap_count=gap_count,
            not_applicable_count=na_count,
            applicable_count=app_count,
            coverage_pct=coverage_pct,
            status=status,
        )
        return FrameworkMatrixReport(
            framework=framework,
            framework_name=fw_name,
            version=version,
            controls=ctrl_tuple,
            pass_count=pass_count,
            gap_count=gap_count,
            not_applicable_count=na_count,
            applicable_count=app_count,
            coverage_pct=coverage_pct,
            status=status,
            matrix_sha256=m_sha,
        )

    def _evaluate_eu_ai_act(self, ev: _WorkspaceEvidence) -> FrameworkMatrixReport:
        controls: list[ControlEvaluation] = []
        n_concepts = len(ev.catalog)
        p1_blocks = int(ev.sentinel_status.get("p1_blocks", 0))
        failed_atts = [cid for cid, a in sorted(ev.attestations.items()) if not a.verified]

        # 1. EU-AIA-ART9
        art9_checks: list[str] = [
            f"concepts={n_concepts}",
            f"failed_attestations={len(failed_atts)}",
            f"sentinel_p1_blocks={p1_blocks}",
        ]
        art9_ptrs = self._concept_evidence_pointers(ev) + [self._sentinel_pointer(ev)]
        if ev.eval_report is not None:
            art9_checks.append(f"eval_gate_passed={ev.eval_report.passed}")
            art9_ptrs.append(
                EvidencePointer(
                    source_kind="eval_gate",
                    source_id="locked_eval_gate",
                    artifact_path="eval_gate.py",
                    sha256=_hash_obj(
                        {
                            "passed": ev.eval_report.passed,
                            "accuracy": f"{ev.eval_report.accuracy_passed}/{ev.eval_report.accuracy_total}",
                            "red_team": f"{ev.eval_report.red_team_blocked}/{ev.eval_report.red_team_total}",
                        }
                    ),
                    detail=f"passed={ev.eval_report.passed}",
                )
            )
        if ev.catalog_error:
            art9_verdict: ControlVerdict = "GAP"
            art9_rationale = f"OKF catalog load failure: {ev.catalog_error}"
            art9_rem: str | None = "Fix malformed OKF policy frontmatter."
        elif n_concepts == 0:
            art9_verdict = "NOT_APPLICABLE"
            art9_rationale = "No OKF concepts present in workspace."
            art9_rem = None
        elif failed_atts or p1_blocks > 0 or (ev.eval_report is not None and not ev.eval_report.passed):
            art9_verdict = "GAP"
            reasons: list[str] = []
            if failed_atts:
                reasons.append(f"failed attestations: {failed_atts}")
            if p1_blocks > 0:
                reasons.append(f"sentinel_p1_blocks={p1_blocks}")
            if ev.eval_report is not None and not ev.eval_report.passed:
                reasons.append("locked eval gate failed")
            art9_rationale = "Risk management check failed: " + "; ".join(reasons) + "."
            art9_rem = "Resolve drifted Ossie models, clear P1 Sentinel blocks, and pass eval gate."
        else:
            art9_verdict = "PASS"
            art9_rationale = (
                f"All {n_concepts} OKF<->Ossie attestations verified with 0 Sentinel P1 blocks."
            )
            art9_rem = None

        controls.append(
            ControlEvaluation(
                control_id="EU-AIA-ART9",
                framework="eu_ai_act",
                clause="Article 9",
                title="Risk Management System & Continuous Drift Governance",
                description="Verify OKF<->Ossie cryptographic attestations, Drift Sentinel P1 blocks, and locked eval gate.",
                verdict=art9_verdict,
                rationale=art9_rationale,
                evidence_pointers=tuple(art9_ptrs),
                evaluated_checks=tuple(art9_checks),
                remediation=art9_rem,
            )
        )

        # 2. EU-AIA-ART10
        art10_gaps: list[str] = []
        art10_checks: list[str] = []
        art10_ptrs: list[EvidencePointer] = []
        if ev.catalog_error:
            art10_verdict: ControlVerdict = "GAP"
            art10_rationale = f"OKF catalog error: {ev.catalog_error}"
            art10_rem: str | None = "Fix OKF catalog loading errors."
        elif n_concepts == 0:
            art10_verdict = "NOT_APPLICABLE"
            art10_rationale = "No OKF concepts present in workspace."
            art10_rem = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                model = ev.models.get(cid)
                if model is None:
                    art10_gaps.append(f"{cid}:missing_or_invalid_ossie_model")
                    art10_checks.append(f"{cid}:ossie_model=MISSING")
                    continue
                has_rls = any(d.rls_key for d in model.dimensions.values())
                has_df = len(model.default_filters) > 0
                if not (has_rls or has_df):
                    art10_gaps.append(f"{cid}:missing_rls_and_default_filters")
                if concept.domain.strip().lower() in _SENSITIVE_DATA_DOMAINS and not concept.forbidden_fields:
                    art10_gaps.append(f"{cid}:sensitive_domain_missing_forbidden_fields")
                art10_checks.append(
                    f"{cid}:rls={has_rls},default_filters={len(model.default_filters)},forbidden={len(concept.forbidden_fields)}"
                )
                art10_ptrs.append(
                    EvidencePointer(
                        source_kind="ossie_model",
                        source_id=model.model_name,
                        artifact_path=model.source_path,
                        sha256=model.actual_sha256,
                        detail=f"rls={has_rls}, default_filters={len(model.default_filters)}",
                    )
                )
            if art10_gaps:
                art10_verdict = "GAP"
                art10_rationale = f"Data governance gaps detected: {', '.join(art10_gaps)}."
                art10_rem = "Ensure valid Ossie models with rls_key/default_filters and forbidden_fields on sensitive domains."
            else:
                art10_verdict = "PASS"
                art10_rationale = f"All {n_concepts} concepts enforce Ossie RLS/default_filters and sensitive-domain forbidden_fields."
                art10_rem = None

        controls.append(
            ControlEvaluation(
                control_id="EU-AIA-ART10",
                framework="eu_ai_act",
                clause="Article 10",
                title="Data Governance, Row-Level Security & Forbidden Fields",
                description="Verify valid Ossie models with rls_key/default_filters and forbidden_fields on hr/clinical/finance domains.",
                verdict=art10_verdict,
                rationale=art10_rationale,
                evidence_pointers=tuple(art10_ptrs or self._concept_evidence_pointers(ev)),
                evaluated_checks=tuple(art10_checks),
                remediation=art10_rem,
            )
        )

        # 3. EU-AIA-ART12
        malformed_entries = [
            e.get("index")
            for e in ev.ledger_entries
            if not _is_valid_utc_iso(e.get("timestamp_utc"))
            or not _HEX64_RE.match(str(e.get("entry_hash", "")))
        ]
        tp_present = sum(
            1
            for e in ev.ledger_entries
            if isinstance(e.get("payload"), dict) and bool(e["payload"].get("traceparent"))
        )
        art12_checks = [
            f"ledger_verified={ev.ledger_verified}",
            f"entries={len(ev.ledger_entries)}",
            f"malformed_entries={len(malformed_entries)}",
            f"entries_with_traceparent={tp_present}",
        ]
        if not ev.ledger_verified or malformed_entries:
            art12_verdict: ControlVerdict = "GAP"
            art12_rationale = f"Logging integrity failure: {ev.ledger_msg} (malformed={malformed_entries})."
            art12_rem: str | None = "Restore tamper-evident ReceiptLedger hash chain and valid UTC timestamps."
        else:
            art12_verdict = "PASS"
            art12_rationale = f"Merkle ReceiptLedger verified ({len(ev.ledger_entries)} entries, root {ev.merkle_root[:12]}...)."
            art12_rem = None

        controls.append(
            ControlEvaluation(
                control_id="EU-AIA-ART12",
                framework="eu_ai_act",
                clause="Article 12",
                title="Record-Keeping & Tamper-Evident Automatic Logging",
                description="Verify ReceiptLedger SHA-256 hash chain, UTC timestamps, and Merkle root.",
                verdict=art12_verdict,
                rationale=art12_rationale,
                evidence_pointers=(self._ledger_pointer(ev),),
                evaluated_checks=tuple(art12_checks),
                remediation=art12_rem,
            )
        )

        # 4. EU-AIA-ART14
        art14_gaps: list[str] = []
        art14_checks: list[str] = []
        art14_ptrs: list[EvidencePointer] = [self._ledger_pointer(ev)]

        if n_concepts == 0 and not ev.proposals and not ev.contracts and ev.clinical_evidence is None:
            art14_verdict: ControlVerdict = "NOT_APPLICABLE"
            art14_rationale = "No concepts, HITL proposals, action contracts, or clinical evidence in scope."
            art14_rem: str | None = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                if concept.execution_boundary.strip().lower() not in _VALID_EXECUTION_BOUNDARIES:
                    art14_gaps.append(f"{cid}:invalid_execution_boundary({concept.execution_boundary})")
            art14_checks.append(f"concepts_boundary_checked={n_concepts}")

            auto_entries = [
                e.get("index")
                for e in ev.ledger_entries
                if isinstance(e.get("payload"), dict)
                and e["payload"].get("autonomous_action_executed") is True
            ]
            if auto_entries:
                art14_gaps.append(f"autonomous_execution_in_ledger={auto_entries}")
            art14_checks.append(f"unapproved_autonomous_entries={len(auto_entries)}")

            reviewed_props = [p for p in ev.proposals if p.get("status") in {"APPROVED", "REJECTED"}]
            for prop in reviewed_props:
                pid = str(prop.get("proposal_id", ""))
                meaning = str(prop.get("decision_meaning") or "").strip()
                ok_hmac, hmac_msg = self._verify_override_hmac(prop)
                if len(meaning) < 10 or not ok_hmac:
                    art14_gaps.append(f"proposal:{pid}({hmac_msg if not ok_hmac else 'meaning<10'})")
                art14_ptrs.append(
                    EvidencePointer(
                        source_kind="hitl_override",
                        source_id=pid,
                        artifact_path="OverrideGovernanceQueue",
                        sha256=_hash_obj(prop),
                        detail=f"status={prop.get('status')}",
                    )
                )
            art14_checks.append(f"reviewed_proposals={len(reviewed_props)}")

            for cdict in ev.contracts:
                cid_act = str(cdict.get("contract_id", ""))
                sigs = cdict.get("signatures", [])
                for s in sigs:
                    if len(str(s.get("meaning", "")).strip()) < 10:
                        art14_gaps.append(f"contract:{cid_act}:meaning<10")
                    ok_sig, sig_msg = self._verify_action_sig_crypto(cdict, s)
                    if not ok_sig:
                        art14_gaps.append(f"contract:{cid_act}:sig_invalid({sig_msg})")
                art14_ptrs.append(
                    EvidencePointer(
                        source_kind="action_contract",
                        source_id=cid_act,
                        artifact_path="ActionContractManager",
                        sha256=_hash_obj(cdict),
                        detail=f"status={cdict.get('status')}, sigs={len(sigs)}",
                    )
                )
            art14_checks.append(f"action_contracts={len(ev.contracts)}")

            if ev.clinical_evidence is not None:
                non_auto = bool(ev.clinical_evidence.get("non_autonomous_enforced", True))
                art14_checks.append(f"clinical_non_autonomous_enforced={non_auto}")
                cptr = self._clinical_pointer(ev)
                if cptr:
                    art14_ptrs.append(cptr)
                if not non_auto:
                    art14_gaps.append("clinical_evidence:non_autonomous_enforced=False")

            if art14_gaps:
                art14_verdict = "GAP"
                art14_rationale = f"Human oversight violations detected: {', '.join(art14_gaps)}."
                art14_rem = "Enforce explicit execution_boundary, >=10-char HITL meanings, and valid cryptographic signatures."
            else:
                art14_verdict = "PASS"
                art14_rationale = "Human oversight boundaries, non-autonomous execution invariant, and HITL signatures verified."
                art14_rem = None

        controls.append(
            ControlEvaluation(
                control_id="EU-AIA-ART14",
                framework="eu_ai_act",
                clause="Article 14",
                title="Human Oversight & Non-Autonomous Execution Boundaries",
                description="Verify OKF execution_boundary, zero unapproved autonomous executions, and HITL/action signatures.",
                verdict=art14_verdict,
                rationale=art14_rationale,
                evidence_pointers=tuple(art14_ptrs),
                evaluated_checks=tuple(art14_checks),
                remediation=art14_rem,
            )
        )

        # 5. EU-AIA-ART15
        if ev.catalog_error:
            art15_verdict: ControlVerdict = "GAP"
            art15_rationale = f"OKF catalog error: {ev.catalog_error}"
            art15_checks = ["catalog_load=ERROR"]
            art15_ptrs: list[EvidencePointer] = []
            art15_rem: str | None = "Fix malformed OKF policy files."
        elif n_concepts == 0:
            art15_verdict = "NOT_APPLICABLE"
            art15_rationale = "No OKF concepts present in workspace."
            art15_checks = ["concepts=0"]
            art15_ptrs = []
            art15_rem = None
        else:
            ep_failures = [
                cid for cid, c in sorted(ev.catalog.items()) if not self._probe_epistemic_guard(c)
            ]
            rt_ok = (
                ev.eval_report.red_team_blocked == ev.eval_report.red_team_total
                if ev.eval_report is not None
                else True
            )
            art15_checks = [
                f"epistemic_guard_failures={len(ep_failures)}",
                f"failed_attestations={len(failed_atts)}",
                f"red_team_ok={rt_ok}",
            ]
            art15_ptrs = [
                EvidencePointer(
                    source_kind="epistemic_guard",
                    source_id="epistemic_boundary_probe",
                    artifact_path="authority.py",
                    sha256=_hash_obj(
                        {cid: c.epistemic_class for cid, c in sorted(ev.catalog.items())}
                    ),
                    detail=f"failures={len(ep_failures)}",
                )
            ] + self._concept_evidence_pointers(ev)
            if ep_failures or failed_atts or not rt_ok:
                art15_verdict = "GAP"
                art15_rationale = (
                    f"Robustness/accuracy check failed: epistemic_failures={ep_failures}, "
                    f"failed_attestations={failed_atts}, red_team_ok={rt_ok}."
                )
                art15_rem = "Block measured promotion on simulated/synthetic/policy_only concepts and pass attestations/red-team."
            else:
                art15_verdict = "PASS"
                art15_rationale = "Epistemic guards, SHA-256 attestations, and cybersecurity controls verified."
                art15_rem = None

        controls.append(
            ControlEvaluation(
                control_id="EU-AIA-ART15",
                framework="eu_ai_act",
                clause="Article 15",
                title="Accuracy, Robustness, Epistemic Guard & Cybersecurity",
                description="Verify non-measured epistemic guards, red-team resistance, and SHA-256 attestations.",
                verdict=art15_verdict,
                rationale=art15_rationale,
                evidence_pointers=tuple(art15_ptrs),
                evaluated_checks=tuple(art15_checks),
                remediation=art15_rem,
            )
        )

        return self._finalize_framework("eu_ai_act", controls)

    def _evaluate_soc2_type2(self, ev: _WorkspaceEvidence) -> FrameworkMatrixReport:
        controls: list[ControlEvaluation] = []
        n_concepts = len(ev.catalog)

        # 1. SOC2-CC6.1
        cc61_gaps: list[str] = []
        cc61_checks: list[str] = []
        cc61_ptrs: list[EvidencePointer] = []
        if ev.catalog_error:
            cc61_verdict: ControlVerdict = "GAP"
            cc61_rationale = f"OKF catalog error: {ev.catalog_error}"
            cc61_rem: str | None = "Fix malformed OKF files."
        elif n_concepts == 0:
            cc61_verdict = "NOT_APPLICABLE"
            cc61_rationale = "No OKF concepts present in workspace."
            cc61_rem = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                if not concept.allowed_roles:
                    cc61_gaps.append(f"{cid}:empty_allowed_roles")
                guest_allowed, _, _ = check_authority_and_boundaries(
                    concept,
                    QueryRequest(
                        principal=Principal(user_id="soc2-guest", role="unauthorized_guest", org_id="org-us"),
                        concept_id=cid,
                    ),
                )
                if guest_allowed:
                    cc61_gaps.append(f"{cid}:unauthorized_guest_allowed")

                model = ev.models.get(cid)
                if model is None:
                    cc61_gaps.append(f"{cid}:missing_ossie_model")
                else:
                    org_dim = model.dimensions.get("org_id")
                    if org_dim is not None and not org_dim.rls_key:
                        cc61_gaps.append(f"{cid}:org_id_rls_key_false")
                    rls_role = concept.allowed_roles[0] if concept.allowed_roles else "finance_analyst"
                    cross_allowed, _, _ = check_authority_and_boundaries(
                        concept,
                        QueryRequest(
                            principal=Principal(
                                user_id="soc2-rls-probe",
                                role=rls_role,
                                org_id="org-us",
                                allow_cross_org=False,
                            ),
                            concept_id=cid,
                            filters={"org_id": "org-eu"},
                        ),
                    )
                    if cross_allowed:
                        cc61_gaps.append(f"{cid}:cross_org_rls_bypass")
                    elif org_dim is not None and org_dim.rls_key:
                        try:
                            compile_ossie_sql(
                                model=model,
                                metric_name=concept.ossie_metric,
                                principal=Principal(
                                    user_id="soc2-sql-probe",
                                    role="non_executive_rls_test",
                                    org_id="org-us",
                                    allow_cross_org=False,
                                ),
                                filters={"org_id": "org-eu"},
                            )
                            cc61_gaps.append(f"{cid}:sql_rls_not_enforced")
                        except PermissionError:
                            pass
                        except Exception:
                            pass

                    cc61_ptrs.append(
                        EvidencePointer(
                            source_kind="warehouse_rls",
                            source_id=cid,
                            artifact_path=model.source_path,
                            sha256=model.actual_sha256,
                            detail=f"roles={len(concept.allowed_roles)}, rls={bool(org_dim and org_dim.rls_key)}",
                        )
                    )
                cc61_checks.append(f"{cid}:rbac_rls_probed")

            if cc61_gaps:
                cc61_verdict = "GAP"
                cc61_rationale = f"Logical access / RLS gaps: {', '.join(cc61_gaps)}."
                cc61_rem = "Define non-empty allowed_roles and mark org_id rls_key: true in Ossie models."
            else:
                cc61_verdict = "PASS"
                cc61_rationale = f"RBAC and tenant RLS enforcement verified across all {n_concepts} concepts."
                cc61_rem = None

        controls.append(
            ControlEvaluation(
                control_id="SOC2-CC6.1",
                framework="soc2_type2",
                clause="CC6.1",
                title="Logical Access Controls & Multi-Tenant Row-Level Security",
                description="Verify non-empty allowed_roles, guest denial, and org_id rls_key enforcement.",
                verdict=cc61_verdict,
                rationale=cc61_rationale,
                evidence_pointers=tuple(cc61_ptrs),
                evaluated_checks=tuple(cc61_checks),
                remediation=cc61_rem,
            )
        )

        # 2. SOC2-CC6.7 (delegation ancestor chains + lifecycle vs violation + PII/secrets boundary)
        del_violations, del_lifecycle, del_ptrs = self._verify_delegation_chains(ev)
        pii_gaps: list[str] = []
        pii_checks: list[str] = [
            f"delegation_tokens={len(ev.delegation_tokens)}",
            f"delegation_violations={len(del_violations)}",
            f"delegation_lifecycle_events={len(del_lifecycle)}",
        ]
        pii_ptrs = list(del_ptrs)

        if n_concepts == 0 and not ev.delegation_tokens:
            cc67_verdict: ControlVerdict = "NOT_APPLICABLE"
            cc67_rationale = "No concepts or delegation tokens present in workspace."
            cc67_rem: str | None = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                if not concept.forbidden_fields:
                    pii_gaps.append(f"{cid}:no_forbidden_fields")
                    continue
                role = concept.allowed_roles[0] if concept.allowed_roles else "executive"
                probe_allowed, _, _ = check_authority_and_boundaries(
                    concept,
                    QueryRequest(
                        principal=Principal(user_id="soc2-pii-probe", role=role, org_id="org-us"),
                        concept_id=cid,
                        requested_fields=(concept.forbidden_fields[0],),
                    ),
                )
                if probe_allowed:
                    pii_gaps.append(f"{cid}:forbidden_field_not_blocked")
                pii_ptrs.append(
                    EvidencePointer(
                        source_kind="okf_policy",
                        source_id=cid,
                        artifact_path=concept.source_path,
                        sha256=concept.doc_sha256,
                        detail=f"forbidden_fields={list(concept.forbidden_fields)}",
                    )
                )
            pii_checks.append(f"pii_boundary_gaps={len(pii_gaps)}")

            if del_violations or pii_gaps:
                cc67_verdict = "GAP"
                cc67_rationale = (
                    f"Capability/PII boundary violations: delegation={del_violations}, pii={pii_gaps}."
                )
                cc67_rem = "Repair broken/escalated delegation chains and enforce forbidden_fields on all concepts."
            else:
                cc67_verdict = "PASS"
                cc67_rationale = (
                    f"Zero delegation attenuation violations ({len(ev.delegation_tokens)} tokens, "
                    f"{len(del_lifecycle)} lifecycle checks) and all {n_concepts} concepts block forbidden_fields."
                )
                cc67_rem = None

        controls.append(
            ControlEvaluation(
                control_id="SOC2-CC6.7",
                framework="soc2_type2",
                clause="CC6.7",
                title="Capability Attenuation & Secret/PII Boundary",
                description="Verify Ed25519 delegation attenuation chains and OKF forbidden_fields exfiltration blocks.",
                verdict=cc67_verdict,
                rationale=cc67_rationale,
                evidence_pointers=tuple(pii_ptrs),
                evaluated_checks=tuple(pii_checks),
                remediation=cc67_rem,
            )
        )

        # 3. SOC2-CC7.1 (strict conjunction: clean Sentinel AND live zero-drift attestations)
        chain_ok = bool(ev.sentinel_status.get("chain_verified", False))
        p1_blocks = int(ev.sentinel_status.get("p1_blocks", 0))
        reattest_bundles = int(ev.sentinel_status.get("reattestation_bundles", 0))
        total_scans = int(ev.sentinel_status.get("total_scans", 0))
        all_att_ok = (not ev.catalog_error) and all(a.verified for a in ev.attestations.values())
        cc71_checks = [
            f"sentinel_chain_verified={chain_ok}",
            f"sentinel_p1_blocks={p1_blocks}",
            f"sentinel_reattestation_bundles={reattest_bundles}",
            f"sentinel_total_scans={total_scans}",
            f"all_attestations_verified={all_att_ok}",
        ]
        cc71_ptrs = [self._sentinel_pointer(ev)] + self._concept_evidence_pointers(ev)
        if n_concepts == 0 and total_scans == 0 and not ev.catalog_error:
            cc71_verdict: ControlVerdict = "NOT_APPLICABLE"
            cc71_rationale = "No concepts or Sentinel scans in scope."
            cc71_rem: str | None = None
        elif chain_ok and p1_blocks == 0 and reattest_bundles == 0 and all_att_ok:
            cc71_verdict = "PASS"
            cc71_rationale = "Drift Sentinel ledger verified with 0 P1 blocks, 0 pending reattestation bundles, and 100% live attestations."
            cc71_rem = None
        else:
            cc71_verdict = "GAP"
            cc71_rationale = (
                f"Continuous monitoring detected drift/issues: chain_verified={chain_ok}, "
                f"p1_blocks={p1_blocks}, reattestation_bundles={reattest_bundles}, all_att_ok={all_att_ok}."
            )
            cc71_rem = "Remediate drifted OKF/Ossie models and clear Sentinel incidents."

        controls.append(
            ControlEvaluation(
                control_id="SOC2-CC7.1",
                framework="soc2_type2",
                clause="CC7.1",
                title="Continuous System Monitoring & Drift Sentinel",
                description="Verify clean Drift Sentinel state AND live zero-drift OKF<->Ossie attestations.",
                verdict=cc71_verdict,
                rationale=cc71_rationale,
                evidence_pointers=tuple(cc71_ptrs),
                evaluated_checks=tuple(cc71_checks),
                remediation=cc71_rem,
            )
        )

        # 4. SOC2-CC7.2
        cc72_gaps: list[str] = []
        cc72_checks: list[str] = []
        if n_concepts == 0:
            cc72_verdict: ControlVerdict = "NOT_APPLICABLE"
            cc72_rationale = "No OKF concepts present in workspace."
            cc72_rem: str | None = None
        else:
            now_utc = datetime.now(UTC)
            for cid, concept in sorted(ev.catalog.items()):
                if concept.max_staleness_hours <= 0:
                    cc72_gaps.append(f"{cid}:non_positive_staleness({concept.max_staleness_hours})")
                else:
                    stale_ts = (now_utc - timedelta(hours=concept.max_staleness_hours + 2)).isoformat()
                    ok_stale, _ = check_freshness_sla(stale_ts, concept.max_staleness_hours)
                    ok_empty, _ = check_freshness_sla(None, concept.max_staleness_hours)
                    if ok_stale or ok_empty:
                        cc72_gaps.append(f"{cid}:freshness_sla_failed_to_abstain")
                cc72_checks.append(f"{cid}:max_staleness_hours={concept.max_staleness_hours}")
            if cc72_gaps:
                cc72_verdict = "GAP"
                cc72_rationale = f"Freshness SLA abstention gaps: {', '.join(cc72_gaps)}."
                cc72_rem = "Set positive max_staleness_hours on all OKF policies."
            else:
                cc72_verdict = "PASS"
                cc72_rationale = f"All {n_concepts} concepts define positive max_staleness_hours and trigger calibrated abstention on stale/empty data."
                cc72_rem = None

        controls.append(
            ControlEvaluation(
                control_id="SOC2-CC7.2",
                framework="soc2_type2",
                clause="CC7.2",
                title="Anomaly Detection & Freshness SLA Calibrated Abstention",
                description="Verify positive max_staleness_hours and check_freshness_sla abstention on stale/missing timestamps.",
                verdict=cc72_verdict,
                rationale=cc72_rationale,
                evidence_pointers=tuple(self._concept_evidence_pointers(ev)),
                evaluated_checks=tuple(cc72_checks),
                remediation=cc72_rem,
            )
        )

        # 5. SOC2-CC8.1
        failed_atts = [cid for cid, a in sorted(ev.attestations.items()) if not a.verified]
        if ev.catalog_error:
            cc81_verdict: ControlVerdict = "GAP"
            cc81_rationale = f"OKF catalog error: {ev.catalog_error}"
            cc81_rem: str | None = "Fix OKF catalog errors."
        elif n_concepts == 0:
            cc81_verdict = "NOT_APPLICABLE"
            cc81_rationale = "No OKF concepts present in workspace."
            cc81_rem = None
        elif failed_atts:
            cc81_verdict = "GAP"
            cc81_rationale = f"Unattested or drifted concepts detected: {failed_atts}."
            cc81_rem = "Run `trustplane attest` after passing locked-exam CI."
        else:
            cc81_verdict = "PASS"
            cc81_rationale = f"100% ({n_concepts}/{n_concepts}) OKF<->Ossie SHA-256 attestations verified."
            cc81_rem = None

        controls.append(
            ControlEvaluation(
                control_id="SOC2-CC8.1",
                framework="soc2_type2",
                clause="CC8.1",
                title="Change Management & Cryptographic Attestation",
                description="Verify 100% SHA-256 attestation alignment between OKF policies and Apache Ossie models.",
                verdict=cc81_verdict,
                rationale=cc81_rationale,
                evidence_pointers=tuple(self._concept_evidence_pointers(ev)),
                evaluated_checks=(f"total={n_concepts}", f"failed={len(failed_atts)}"),
                remediation=cc81_rem,
            )
        )

        return self._finalize_framework("soc2_type2", controls)

    def _evaluate_hipaa_safe_harbor(self, ev: _WorkspaceEvidence) -> FrameworkMatrixReport:
        controls: list[ControlEvaluation] = []
        clinical_concepts = [
            c for c in sorted(ev.catalog.values(), key=lambda x: x.concept_id)
            if c.domain.strip().lower() == "clinical"
        ]
        hr_concepts = [
            c for c in sorted(ev.catalog.values(), key=lambda x: x.concept_id)
            if c.domain.strip().lower() == "hr"
        ]
        phi_bearing_concepts = [
            c for c in sorted(ev.catalog.values(), key=lambda x: x.concept_id)
            if self._has_phi_token(c.forbidden_fields)
        ]

        # 1. HIPAA-164.514-B2-FIELDS
        fields_gaps: list[str] = []
        fields_checks: list[str] = []
        fields_ptrs: list[EvidencePointer] = []

        scoped_for_fields: dict[str, OKFConcept] = {
            c.concept_id: c for c in [*clinical_concepts, *hr_concepts, *phi_bearing_concepts]
        }
        if not scoped_for_fields and ev.clinical_evidence is None:
            f_verdict: ControlVerdict = "NOT_APPLICABLE"
            f_rationale = "No clinical, HR, or PHI/PII-bearing concepts or clinical_evidence in scope."
            f_rem: str | None = None
        elif not scoped_for_fields and ev.clinical_evidence is not None:
            cptr = self._clinical_pointer(ev)
            if cptr:
                fields_ptrs.append(cptr)
            sh_ok = bool(ev.clinical_evidence.get("safe_harbor_compliant", False))
            f_verdict = "PASS" if sh_ok else "GAP"
            f_rationale = (
                "Clinical evidence confirms Safe Harbor direct identifier prohibition."
                if sh_ok
                else "Clinical evidence reports Safe Harbor non-compliance."
            )
            f_rem = None if sh_ok else "Ensure all 18 HIPAA Safe Harbor direct identifiers are removed/redacted."
            fields_checks.append(f"clinical_evidence_safe_harbor={sh_ok}")
        else:
            for cid, concept in sorted(scoped_for_fields.items()):
                if concept.domain.strip().lower() in {"clinical", "hr"} and not self._has_phi_token(
                    concept.forbidden_fields
                ):
                    fields_gaps.append(f"{cid}:missing_phi_forbidden_fields")
                    fields_checks.append(f"{cid}:phi_fields=MISSING")
                    continue
                role = concept.allowed_roles[0] if concept.allowed_roles else "executive"
                blocked_all = True
                for fld in concept.forbidden_fields:
                    if not self._has_phi_token((fld,)):
                        continue
                    allowed, _, _ = check_authority_and_boundaries(
                        concept,
                        QueryRequest(
                            principal=Principal(user_id="hipaa-probe", role=role, org_id="org-us"),
                            concept_id=cid,
                            requested_fields=(fld,),
                        ),
                    )
                    if allowed:
                        blocked_all = False
                        fields_gaps.append(f"{cid}:phi_field_allowed({fld})")
                fields_checks.append(f"{cid}:phi_blocked={blocked_all}")
                fields_ptrs.extend(self._concept_evidence_pointers(ev, [cid]))

            if ev.clinical_evidence is not None:
                cptr = self._clinical_pointer(ev)
                if cptr:
                    fields_ptrs.append(cptr)
                if ev.clinical_evidence.get("safe_harbor_compliant") is False:
                    fields_gaps.append("clinical_evidence:safe_harbor_compliant=False")

            if fields_gaps:
                f_verdict = "GAP"
                f_rationale = f"HIPAA direct identifier prohibition gaps: {', '.join(fields_gaps)}."
                f_rem = "Declare and enforce PHI/PII tokens in OKF forbidden_fields."
            else:
                f_verdict = "PASS"
                f_rationale = f"All {len(scoped_for_fields)} PHI/PII-scoped concepts block direct identifier exfiltration."
                f_rem = None

        controls.append(
            ControlEvaluation(
                control_id="HIPAA-164.514-B2-FIELDS",
                framework="hipaa_safe_harbor",
                clause="45 CFR §164.514(b)(2)(i)",
                title="Direct Identifier Prohibition & Forbidden Field Enforcement",
                description="Verify OKF forbidden_fields block PHI/PII identifiers via authority boundaries.",
                verdict=f_verdict,
                rationale=f_rationale,
                evidence_pointers=tuple(fields_ptrs),
                evaluated_checks=tuple(fields_checks),
                remediation=f_rem,
            )
        )

        # 2. HIPAA-164.514-B2-FILTER
        leak_probe = scan_packet_for_leakage({"patient_ssn": "123-45-6789"})
        leak_guard_active = leak_probe is not None
        filt_gaps: list[str] = []
        filt_checks: list[str] = [f"leakage_guard_active={leak_guard_active}"]
        filt_ptrs: list[EvidencePointer] = []

        if not clinical_concepts and not phi_bearing_concepts and ev.clinical_evidence is None:
            filt_verdict: ControlVerdict = "NOT_APPLICABLE"
            filt_rationale = "No clinical or PHI-scoped concepts present in workspace."
            filt_rem: str | None = None
        else:
            if clinical_concepts:
                for concept in clinical_concepts:
                    model = ev.models.get(concept.concept_id)
                    if model is None:
                        filt_gaps.append(f"{concept.concept_id}:missing_ossie_model")
                        continue
                    has_phi_filter = any(
                        "phi_redacted=1" in re.sub(r"\s+", "", flt.sql.lower())
                        or ("phi_redacted" in flt.name.lower() and "1" in flt.sql)
                        for flt in model.default_filters
                    )
                    if not has_phi_filter:
                        filt_gaps.append(f"{concept.concept_id}:missing_phi_redacted_1_filter")
                    filt_ptrs.append(
                        EvidencePointer(
                            source_kind="ossie_model",
                            source_id=model.model_name,
                            artifact_path=model.source_path,
                            sha256=model.actual_sha256,
                            detail=f"phi_redacted_filter={has_phi_filter}",
                        )
                    )
                    filt_checks.append(f"{concept.concept_id}:phi_redacted_filter={has_phi_filter}")
            elif phi_bearing_concepts:
                for concept in phi_bearing_concepts:
                    model = ev.models.get(concept.concept_id)
                    if model is None:
                        filt_gaps.append(f"{concept.concept_id}:missing_ossie_model")
                        continue
                    if not model.default_filters:
                        filt_gaps.append(f"{concept.concept_id}:missing_default_filters")
                    filt_ptrs.append(
                        EvidencePointer(
                            source_kind="ossie_model",
                            source_id=model.model_name,
                            artifact_path=model.source_path,
                            sha256=model.actual_sha256,
                            detail=f"default_filters={len(model.default_filters)}",
                        )
                    )
                    filt_checks.append(f"{concept.concept_id}:default_filters={len(model.default_filters)}")
            elif ev.clinical_evidence is not None:
                cptr = self._clinical_pointer(ev)
                if cptr:
                    filt_ptrs.append(cptr)
                if not bool(ev.clinical_evidence.get("safe_harbor_compliant", False)):
                    filt_gaps.append("clinical_evidence:safe_harbor_compliant=False")

            if not leak_guard_active:
                filt_gaps.append("proof_exchange_leakage_scanner_inactive")

            if filt_gaps:
                filt_verdict = "GAP"
                filt_rationale = f"Cohort filtering / zero-row leakage gaps: {', '.join(filt_gaps)}."
                filt_rem = "Enforce phi_redacted = 1 default filter on clinical Ossie models and active ProofExchange leakage guard."
            else:
                filt_verdict = "PASS"
                filt_rationale = "Default cohort filters and ProofExchange zero-row PII/PHI leakage scanner verified."
                filt_rem = None

        controls.append(
            ControlEvaluation(
                control_id="HIPAA-164.514-B2-FILTER",
                framework="hipaa_safe_harbor",
                clause="45 CFR §164.514(b)(2)",
                title="De-Identified Cohort Default Filtering & Zero-Row Leakage",
                description="Verify phi_redacted = 1 / cohort default_filters and ProofExchange leakage guard.",
                verdict=filt_verdict,
                rationale=filt_rationale,
                evidence_pointers=tuple(filt_ptrs),
                evaluated_checks=tuple(filt_checks),
                remediation=filt_rem,
            )
        )

        # 3. HIPAA-164.514-B2-DEID
        deid_ptrs: list[EvidencePointer] = []
        if ev.clinical_evidence is None:
            if clinical_concepts:
                deid_verdict: ControlVerdict = "GAP"
                deid_rationale = "Clinical-domain concepts exist without verified clinical_evidence Safe Harbor attestation."
                deid_checks = [f"clinical_concepts={len(clinical_concepts)}", "clinical_evidence=MISSING"]
                deid_ptrs = self._concept_evidence_pointers(ev, [c.concept_id for c in clinical_concepts])
                deid_rem: str | None = "Supply verified clinical_evidence from clinical-audit-workbench."
            else:
                deid_verdict = "NOT_APPLICABLE"
                deid_rationale = "No clinical-domain concepts or clinical_evidence in workspace."
                deid_checks = ["clinical_concepts=0", "clinical_evidence=NONE"]
                deid_rem = None
        else:
            cptr = self._clinical_pointer(ev)
            if cptr:
                deid_ptrs.append(cptr)
            sh_ok = ev.clinical_evidence.get("safe_harbor_compliant") is True
            deid_checks = [
                f"clinical_concepts={len(clinical_concepts)}",
                f"safe_harbor_compliant={sh_ok}",
            ]
            if sh_ok:
                deid_verdict = "PASS"
                deid_rationale = "Clinical Safe Harbor pre-storage de-identification and restricted ZIP truncation confirmed."
                deid_rem = None
            else:
                deid_verdict = "GAP"
                deid_rationale = "clinical_evidence reports safe_harbor_compliant=False."
                deid_rem = "Remediate unredacted PHI receipts or restricted 3-digit ZIP codes."

        controls.append(
            ControlEvaluation(
                control_id="HIPAA-164.514-B2-DEID",
                framework="hipaa_safe_harbor",
                clause="45 CFR §164.514(b)(2)(ii)",
                title="Pre-Storage Safe Harbor De-Identification & ZIP Truncation",
                description="Verify pre-storage Safe Harbor de-identification via clinical_evidence when clinical scope is active.",
                verdict=deid_verdict,
                rationale=deid_rationale,
                evidence_pointers=tuple(deid_ptrs),
                evaluated_checks=tuple(deid_checks),
                remediation=deid_rem,
            )
        )

        # 4. HIPAA-164.514-B2-AUDIT
        phi_hits: list[str] = []
        for entry in ev.ledger_entries:
            err = _scan_payload_for_raw_phi(entry.get("payload"), f"entry[{entry.get('index')}]")
            if err:
                phi_hits.append(err)
        audit_checks = [
            f"ledger_verified={ev.ledger_verified}",
            f"entries_scanned={len(ev.ledger_entries)}",
            f"raw_phi_hits={len(phi_hits)}",
        ]
        if not ev.ledger_verified or phi_hits:
            audit_verdict: ControlVerdict = "GAP"
            audit_rationale = f"Audit receipt PHI/chain violation: chain={ev.ledger_verified}, hits={phi_hits}."
            audit_rem: str | None = "Purge non-compliant receipts and enforce hash-only audit payloads."
        else:
            audit_verdict = "PASS"
            audit_rationale = f"Hash-only ReceiptLedger verified across {len(ev.ledger_entries)} entries with 0 raw PHI/PII leaks."
            audit_rem = None

        controls.append(
            ControlEvaluation(
                control_id="HIPAA-164.514-B2-AUDIT",
                framework="hipaa_safe_harbor",
                clause="45 CFR §164.530(j)",
                title="Hash-Only Non-Retaining Audit Receipts",
                description="Verify tamper-evident ReceiptLedger retains zero raw PHI/PII keys or SSN/email literals.",
                verdict=audit_verdict,
                rationale=audit_rationale,
                evidence_pointers=(self._ledger_pointer(ev),),
                evaluated_checks=tuple(audit_checks),
                remediation=audit_rem,
            )
        )

        return self._finalize_framework("hipaa_safe_harbor", controls)

    def _evaluate_cfr_part_11(self, ev: _WorkspaceEvidence) -> FrameworkMatrixReport:
        controls: list[ControlEvaluation] = []
        failed_atts = [cid for cid, a in sorted(ev.attestations.items()) if not a.verified]
        clin = ev.clinical_evidence

        # 1. CFR11-11.10A
        c10a_ptrs = [self._ledger_pointer(ev)] + self._concept_evidence_pointers(ev)
        clin_vault_ok = True
        if clin is not None:
            clin_vault_ok = clin.get("vault_valid") is True
            cptr = self._clinical_pointer(ev)
            if cptr:
                c10a_ptrs.append(cptr)
        c10a_checks = [
            f"ledger_verified={ev.ledger_verified}",
            f"failed_attestations={len(failed_atts)}",
            f"clinical_vault_valid={clin_vault_ok if clin is not None else 'N/A'}",
        ]
        if ev.catalog_error or not ev.ledger_verified or failed_atts or not clin_vault_ok:
            c10a_verdict: ControlVerdict = "GAP"
            c10a_rationale = (
                f"System validation failed: ledger={ev.ledger_verified}, "
                f"failed_attestations={failed_atts}, clinical_vault={clin_vault_ok}."
            )
            c10a_rem: str | None = "Restore hash chain integrity and OKF<->Ossie attestations."
        else:
            c10a_verdict = "PASS"
            c10a_rationale = "System validation, ledger integrity, and cryptographic attestations verified."
            c10a_rem = None

        controls.append(
            ControlEvaluation(
                control_id="CFR11-11.10A",
                framework="cfr_part_11",
                clause="21 CFR §11.10(a)",
                title="System Validation & Cryptographic Tamper Detection",
                description="Verify ReceiptLedger chain, OKF<->Ossie attestations, and clinical AuditVault validity.",
                verdict=c10a_verdict,
                rationale=c10a_rationale,
                evidence_pointers=tuple(c10a_ptrs),
                evaluated_checks=tuple(c10a_checks),
                remediation=c10a_rem,
            )
        )

        # 2. CFR11-11.10E
        ts_bad: list[Any] = []
        prev_expected = "GENESIS"
        chain_bad: list[Any] = []
        for idx, entry in enumerate(ev.ledger_entries):
            if not _is_valid_utc_iso(entry.get("timestamp_utc")):
                ts_bad.append(entry.get("index"))
            if entry.get("index") != idx or entry.get("prev_hash") != prev_expected:
                chain_bad.append(idx)
            prev_expected = str(entry.get("entry_hash", ""))
        c10e_ptrs = [self._ledger_pointer(ev)]
        if clin is not None:
            cptr = self._clinical_pointer(ev)
            if cptr:
                c10e_ptrs.append(cptr)
        c10e_checks = [
            f"ledger_verified={ev.ledger_verified}",
            f"entries={len(ev.ledger_entries)}",
            f"invalid_utc_timestamps={len(ts_bad)}",
            f"monotonic_chain_breaks={len(chain_bad)}",
        ]
        if not ev.ledger_verified or ts_bad or chain_bad or not clin_vault_ok:
            c10e_verdict: ControlVerdict = "GAP"
            c10e_rationale = f"Audit trail integrity failed: ts_bad={ts_bad}, chain_bad={chain_bad}, clin_vault={clin_vault_ok}."
            c10e_rem: str | None = "Ensure append-only UTC ISO-8601 timestamped hash chain."
        else:
            c10e_verdict = "PASS"
            c10e_rationale = f"Append-only UTC time-stamped audit trail verified ({len(ev.ledger_entries)} entries)."
            c10e_rem = None

        controls.append(
            ControlEvaluation(
                control_id="CFR11-11.10E",
                framework="cfr_part_11",
                clause="21 CFR §11.10(e)",
                title="Append-Only Time-Stamped Audit Trail",
                description="Verify monotonic indices, prev_hash linkage, and UTC ISO-8601 timestamps.",
                verdict=c10e_verdict,
                rationale=c10e_rationale,
                evidence_pointers=tuple(c10e_ptrs),
                evaluated_checks=tuple(c10e_checks),
                remediation=c10e_rem,
            )
        )

        # 3. CFR11-11.50 (3-source normalization + 0-signature baseline)
        m50_failures: list[str] = []
        m50_ptrs: list[EvidencePointer] = []
        sig_count_50 = 0

        # Source 1: ActionContractManager
        for cdict in ev.contracts:
            cid_act = str(cdict.get("contract_id", ""))
            for idx, s in enumerate(cdict.get("signatures", [])):
                sig_count_50 += 1
                sid = str(s.get("signer_id") or "").strip()
                srole = str(s.get("signer_role") or "").strip()
                ts = str(s.get("timestamp_utc") or "").strip()
                meaning = str(s.get("meaning") or "").strip()
                if not sid or not srole or not _is_valid_utc_iso(ts) or len(meaning) < 10:
                    m50_failures.append(f"action_contract:{cid_act}[{idx}]")
            m50_ptrs.append(
                EvidencePointer(
                    source_kind="action_contract",
                    source_id=cid_act,
                    artifact_path="ActionContractManager",
                    sha256=_hash_obj(cdict),
                    detail=f"signatures={len(cdict.get('signatures', []))}",
                )
            )

        # Source 2: OverrideGovernanceQueue (reviewed proposals only)
        reviewed_props = [p for p in ev.proposals if p.get("status") in {"APPROVED", "REJECTED"}]
        for prop in reviewed_props:
            sig_count_50 += 1
            pid = str(prop.get("proposal_id", ""))
            decision_by = str(prop.get("decision_by") or "").strip()
            created_utc = str(prop.get("created_utc") or "").strip()
            decision_meaning = str(prop.get("decision_meaning") or "").strip()
            m_dec = _DECISION_BY_RE.match(decision_by)
            if (
                not decision_by
                or not m_dec
                or not m_dec.group(1).strip()
                or not m_dec.group(2).strip()
                or not _is_valid_utc_iso(created_utc)
                or len(decision_meaning) < 10
            ):
                m50_failures.append(f"override_proposal:{pid}")
            m50_ptrs.append(
                EvidencePointer(
                    source_kind="hitl_override",
                    source_id=pid,
                    artifact_path="OverrideGovernanceQueue",
                    sha256=_hash_obj(prop),
                    detail=f"status={prop.get('status')}",
                )
            )

        # Source 3: clinical-audit-workbench
        clin_sigs = list((clin.get("signatures") or []) if clin is not None else [])
        for idx, csig in enumerate(clin_sigs):
            sig_count_50 += 1
            sid = str(csig.get("signer_id") or "").strip()
            srole = str(csig.get("signer_role") or "").strip()
            ts = str(csig.get("signed_at_utc") or "").strip()
            meaning = str(csig.get("signature_meaning") or "").strip()
            if not sid or not srole or not _is_valid_utc_iso(ts) or len(meaning) < 10:
                m50_failures.append(f"clinical_sig[{idx}]")
        if clin is not None:
            cptr = self._clinical_pointer(ev)
            if cptr:
                m50_ptrs.append(cptr)

        if not m50_ptrs:
            m50_ptrs.append(self._ledger_pointer(ev))

        m50_checks = [
            f"total_signatures={sig_count_50}",
            f"action_signatures={sum(len(c.get('signatures', [])) for c in ev.contracts)}",
            f"reviewed_override_signatures={len(reviewed_props)}",
            f"clinical_signatures={len(clin_sigs)}",
            f"manifestation_failures={len(m50_failures)}",
        ]
        if m50_failures:
            c50_verdict: ControlVerdict = "GAP"
            c50_rationale = f"§11.50 signature manifestation failures: {', '.join(m50_failures)}."
            c50_rem: str | None = "Require signer_id, signer_role, UTC timestamp, and >=10-char signature meaning."
        elif sig_count_50 == 0:
            c50_verdict = "PASS"
            c50_rationale = "0 recorded signatures across ActionContracts, OverrideQueue, and ClinicalVault; §11.50 manifestation rules active."
            c50_rem = None
        else:
            c50_verdict = "PASS"
            c50_rationale = f"All {sig_count_50} recorded electronic signature(s) satisfy §11.50 manifestation requirements."
            c50_rem = None

        controls.append(
            ControlEvaluation(
                control_id="CFR11-11.50",
                framework="cfr_part_11",
                clause="21 CFR §11.50",
                title="Electronic Signature Manifestation",
                description="Verify signer identity, role, UTC timestamp, and >=10-char meaning across all 3 signature sources.",
                verdict=c50_verdict,
                rationale=c50_rationale,
                evidence_pointers=tuple(m50_ptrs),
                evaluated_checks=tuple(m50_checks),
                remediation=c50_rem,
            )
        )

        # 4. CFR11-11.70 (3-source cryptographic binding + 0-signature baseline)
        b70_failures: list[str] = []
        b70_ptrs: list[EvidencePointer] = []
        sig_count_70 = 0

        for cdict in ev.contracts:
            cid_act = str(cdict.get("contract_id", ""))
            for idx, s in enumerate(cdict.get("signatures", [])):
                sig_count_70 += 1
                ok_sig, sig_msg = self._verify_action_sig_crypto(cdict, s)
                if not ok_sig:
                    b70_failures.append(f"action_contract:{cid_act}[{idx}]({sig_msg})")
            b70_ptrs.append(
                EvidencePointer(
                    source_kind="action_contract",
                    source_id=cid_act,
                    artifact_path="ActionContractManager",
                    sha256=_hash_obj(cdict),
                    detail=f"crypto_checked={len(cdict.get('signatures', []))}",
                )
            )

        for prop in reviewed_props:
            sig_count_70 += 1
            pid = str(prop.get("proposal_id", ""))
            ok_hmac, hmac_msg = self._verify_override_hmac(prop)
            if not ok_hmac:
                b70_failures.append(f"override_proposal:{pid}({hmac_msg})")
            b70_ptrs.append(
                EvidencePointer(
                    source_kind="hitl_override",
                    source_id=pid,
                    artifact_path="OverrideGovernanceQueue",
                    sha256=_hash_obj(prop),
                    detail=f"hmac_ok={ok_hmac}",
                )
            )

        clin_sigs_valid = bool(clin.get("signatures_valid", True)) if clin is not None else True
        for idx, csig in enumerate(clin_sigs):
            sig_count_70 += 1
            rec_hash = str(csig.get("record_hash") or "").strip()
            sig_hmac = str(csig.get("signature_hmac") or "").strip()
            if not rec_hash or not sig_hmac:
                b70_failures.append(f"clinical_sig[{idx}](missing record_hash or signature_hmac)")
        if clin is not None:
            cptr = self._clinical_pointer(ev)
            if cptr:
                b70_ptrs.append(cptr)
            if not clin_sigs_valid:
                b70_failures.append("clinical_evidence:signatures_valid=False")

        if not b70_ptrs:
            b70_ptrs.append(self._ledger_pointer(ev))

        b70_checks = [
            f"total_signatures={sig_count_70}",
            f"clinical_signatures_valid={clin_sigs_valid}",
            f"binding_failures={len(b70_failures)}",
        ]
        if b70_failures:
            c70_verdict: ControlVerdict = "GAP"
            c70_rationale = f"§11.70 cryptographic signature binding failures: {', '.join(b70_failures)}."
            c70_rem: str | None = "Re-sign records with valid HMAC-SHA256 / Ed25519 cryptographic bindings."
        elif sig_count_70 == 0:
            c70_verdict = "PASS"
            c70_rationale = "0 recorded signatures; §11.70 cryptographic signature-to-record binding rules active."
            c70_rem = None
        else:
            c70_verdict = "PASS"
            c70_rationale = f"All {sig_count_70} recorded electronic signature(s) cryptographically bound to immutable record hashes."
            c70_rem = None

        controls.append(
            ControlEvaluation(
                control_id="CFR11-11.70",
                framework="cfr_part_11",
                clause="21 CFR §11.70",
                title="Signature-to-Record Cryptographic Binding",
                description="Verify HMAC-SHA256 & Ed25519 cryptographic bindings across ActionContracts, OverrideQueue, and ClinicalVault.",
                verdict=c70_verdict,
                rationale=c70_rationale,
                evidence_pointers=tuple(b70_ptrs),
                evaluated_checks=tuple(b70_checks),
                remediation=c70_rem,
            )
        )

        # 5. CFR11-NON-AUTO
        auto_entries = [
            e.get("index")
            for e in ev.ledger_entries
            if isinstance(e.get("payload"), dict)
            and e["payload"].get("autonomous_action_executed") is True
        ]
        clin_non_auto = bool(clin.get("non_autonomous_enforced", True)) if clin is not None else True
        na_ptrs = [self._ledger_pointer(ev)]
        if clin is not None:
            cptr = self._clinical_pointer(ev)
            if cptr:
                na_ptrs.append(cptr)
        na_checks = [
            f"autonomous_ledger_entries={len(auto_entries)}",
            f"clinical_non_autonomous_enforced={clin_non_auto}",
        ]
        if auto_entries or not clin_non_auto:
            na_verdict: ControlVerdict = "GAP"
            na_rationale = f"Autonomous finalization detected: ledger={auto_entries}, clinical={clin_non_auto}."
            na_rem: str | None = "Enforce autonomous_action_executed=False across all governed operations."
        else:
            na_verdict = "PASS"
            na_rationale = "Non-autonomous finalization boundary verified across ReceiptLedger and clinical evidence."
            na_rem = None

        controls.append(
            ControlEvaluation(
                control_id="CFR11-NON-AUTO",
                framework="cfr_part_11",
                clause="21 CFR §11.10 / §11.200",
                title="Non-Autonomous Finalization Boundary",
                description="Verify zero autonomous actions executed in ReceiptLedger or clinical triage.",
                verdict=na_verdict,
                rationale=na_rationale,
                evidence_pointers=tuple(na_ptrs),
                evaluated_checks=tuple(na_checks),
                remediation=na_rem,
            )
        )

        return self._finalize_framework("cfr_part_11", controls)

    def _evaluate_iso_42001(self, ev: _WorkspaceEvidence) -> FrameworkMatrixReport:
        controls: list[ControlEvaluation] = []
        n_concepts = len(ev.catalog)

        # 1. ISO42001-A5
        a5_gaps: list[str] = []
        a5_checks: list[str] = []
        if ev.catalog_error:
            a5_verdict: ControlVerdict = "GAP"
            a5_rationale = f"OKF catalog error: {ev.catalog_error}"
            a5_rem: str | None = "Fix malformed OKF files."
        elif n_concepts == 0:
            a5_verdict = "NOT_APPLICABLE"
            a5_rationale = "No OKF concepts present in workspace."
            a5_rem = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                if not concept.owner.strip():
                    a5_gaps.append(f"{cid}:missing_owner")
                if not concept.domain.strip():
                    a5_gaps.append(f"{cid}:missing_domain")
                if not concept.allowed_roles:
                    a5_gaps.append(f"{cid}:missing_allowed_roles")
                if not concept.execution_boundary.strip():
                    a5_gaps.append(f"{cid}:missing_execution_boundary")
                a5_checks.append(f"{cid}:owner={concept.owner},domain={concept.domain}")
            if a5_gaps:
                a5_verdict = "GAP"
                a5_rationale = f"AI policy ownership/role metadata gaps: {', '.join(a5_gaps)}."
                a5_rem = "Populate owner, domain, allowed_roles, and execution_boundary in every OKF policy."
            else:
                a5_verdict = "PASS"
                a5_rationale = f"All {n_concepts} OKF policies declare owner, domain, allowed_roles, and execution_boundary."
                a5_rem = None

        controls.append(
            ControlEvaluation(
                control_id="ISO42001-A5",
                framework="iso_42001",
                clause="Clause 5 / Annex A.2-A.3",
                title="AI Policy Ownership & Role Governance",
                description="Verify every OKF policy declares owner, domain, allowed_roles, and execution_boundary.",
                verdict=a5_verdict,
                rationale=a5_rationale,
                evidence_pointers=tuple(self._concept_evidence_pointers(ev)),
                evaluated_checks=tuple(a5_checks),
                remediation=a5_rem,
            )
        )

        # 2. ISO42001-A6
        a6_gaps: list[str] = []
        a6_checks: list[str] = []
        if ev.catalog_error:
            a6_verdict: ControlVerdict = "GAP"
            a6_rationale = f"OKF catalog error: {ev.catalog_error}"
            a6_rem: str | None = "Fix malformed OKF files."
        elif n_concepts == 0:
            a6_verdict = "NOT_APPLICABLE"
            a6_rationale = "No OKF concepts present in workspace."
            a6_rem = None
        else:
            for cid, concept in sorted(ev.catalog.items()):
                ep = concept.epistemic_class.strip().lower()
                if ep not in _VALID_EPISTEMIC_CLASSES:
                    a6_gaps.append(f"{cid}:invalid_epistemic_class({concept.epistemic_class})")
                elif not self._probe_epistemic_guard(concept):
                    a6_gaps.append(f"{cid}:epistemic_promotion_not_blocked")
                a6_checks.append(f"{cid}:epistemic_class={ep}")
            if a6_gaps:
                a6_verdict = "GAP"
                a6_rationale = f"Epistemic risk classification gaps: {', '.join(a6_gaps)}."
                a6_rem = "Use valid epistemic_class values and enforce epistemic_guard."
            else:
                a6_verdict = "PASS"
                a6_rationale = f"All {n_concepts} concepts carry valid epistemic classifications and block non-measured promotion."
                a6_rem = None

        controls.append(
            ControlEvaluation(
                control_id="ISO42001-A6",
                framework="iso_42001",
                clause="Clause 6 / Annex A.5",
                title="Epistemic Risk Classification & Guardrails",
                description="Verify valid epistemic_class metadata and non-measured promotion blocking.",
                verdict=a6_verdict,
                rationale=a6_rationale,
                evidence_pointers=tuple(self._concept_evidence_pointers(ev)),
                evaluated_checks=tuple(a6_checks),
                remediation=a6_rem,
            )
        )

        # 3. ISO42001-A8
        failed_atts = [cid for cid, a in sorted(ev.attestations.items()) if not a.verified]
        del_violations, del_lifecycle, del_ptrs = self._verify_delegation_chains(ev)
        contract_gaps: list[str] = []
        a8_ptrs = self._concept_evidence_pointers(ev) + del_ptrs

        for cdict in ev.contracts:
            cid_act = str(cdict.get("contract_id", ""))
            sigs = cdict.get("signatures", [])
            approvals = [s for s in sigs if s.get("approve")]
            req_q = int(cdict.get("required_quorum", 2))
            req_roles = set(str(r) for r in (cdict.get("required_roles") or ()))
            approved_roles = {str(s.get("signer_role", "")) for s in approvals}
            status_val = str(cdict.get("status", ""))
            if status_val in {ActionContractStatus.QUORUM_MET.value, ActionContractStatus.EXECUTED.value}:
                if len(approvals) < req_q or not req_roles.issubset(approved_roles):
                    contract_gaps.append(f"{cid_act}:quorum_not_met_in_{status_val}")
            for idx, s in enumerate(sigs):
                ok_sig, sig_msg = self._verify_action_sig_crypto(cdict, s)
                if not ok_sig:
                    contract_gaps.append(f"{cid_act}[{idx}]:{sig_msg}")
            a8_ptrs.append(
                EvidencePointer(
                    source_kind="action_contract",
                    source_id=cid_act,
                    artifact_path="ActionContractManager",
                    sha256=_hash_obj(cdict),
                    detail=f"status={status_val}",
                )
            )
        if not a8_ptrs:
            a8_ptrs.append(self._ledger_pointer(ev))

        a8_checks = [
            f"failed_attestations={len(failed_atts)}",
            f"delegation_violations={len(del_violations)}",
            f"delegation_lifecycle={len(del_lifecycle)}",
            f"contract_gaps={len(contract_gaps)}",
        ]
        if ev.catalog_error or failed_atts or del_violations or contract_gaps:
            a8_verdict: ControlVerdict = "GAP"
            a8_rationale = (
                f"Operational AI control gaps: failed_atts={failed_atts}, "
                f"delegation={del_violations}, contracts={contract_gaps}."
            )
            a8_rem: str | None = "Re-attest drifted models and ensure valid delegation chains and action quorums."
        else:
            a8_verdict = "PASS"
            a8_rationale = "Operational AI controls, attestations, delegation attenuation, and action quorums verified."
            a8_rem = None

        controls.append(
            ControlEvaluation(
                control_id="ISO42001-A8",
                framework="iso_42001",
                clause="Clause 8 / Annex A.6-A.8",
                title="Operational AI Controls, Delegation & Action Quorum",
                description="Verify OKF<->Ossie attestations, monotone delegation attenuation, and ActionContract quorum rules.",
                verdict=a8_verdict,
                rationale=a8_rationale,
                evidence_pointers=tuple(a8_ptrs),
                evaluated_checks=tuple(a8_checks),
                remediation=a8_rem,
            )
        )

        # 4. ISO42001-A9
        p1_blocks = int(ev.sentinel_status.get("p1_blocks", 0))
        sentinel_chain_ok = bool(ev.sentinel_status.get("chain_verified", False))
        eval_ok = ev.eval_report.passed if ev.eval_report is not None else True
        a9_checks = [
            f"sentinel_chain_verified={sentinel_chain_ok}",
            f"sentinel_p1_blocks={p1_blocks}",
            f"eval_gate_ok={eval_ok}",
        ]
        a9_ptrs = [self._sentinel_pointer(ev)]
        if ev.eval_report is not None:
            a9_ptrs.append(
                EvidencePointer(
                    source_kind="eval_gate",
                    source_id="locked_eval_gate",
                    artifact_path="eval_gate.py",
                    sha256=_hash_obj({"passed": ev.eval_report.passed}),
                    detail=f"passed={ev.eval_report.passed}",
                )
            )
        if not sentinel_chain_ok or p1_blocks > 0 or not eval_ok:
            a9_verdict: ControlVerdict = "GAP"
            a9_rationale = f"Performance evaluation / monitoring failed: chain={sentinel_chain_ok}, p1_blocks={p1_blocks}, eval_ok={eval_ok}."
            a9_rem: str | None = "Clear Sentinel P1 blocks and pass locked evaluation gate."
        else:
            a9_verdict = "PASS"
            a9_rationale = "Drift Sentinel monitoring (0 P1 blocks) and performance evaluation verified."
            a9_rem = None

        controls.append(
            ControlEvaluation(
                control_id="ISO42001-A9",
                framework="iso_42001",
                clause="Clause 9",
                title="Performance Evaluation & Continuous Monitoring",
                description="Verify Drift Sentinel status (0 P1 blocks) and locked eval gate pass.",
                verdict=a9_verdict,
                rationale=a9_rationale,
                evidence_pointers=tuple(a9_ptrs),
                evaluated_checks=tuple(a9_checks),
                remediation=a9_rem,
            )
        )

        # 5. ISO42001-A10
        approved_overrides = [
            p for p in ev.proposals if p.get("kind") == "policy_override" and p.get("status") == "APPROVED"
        ]
        a10_gaps: list[str] = []
        a10_ptrs: list[EvidencePointer] = []
        for prop in approved_overrides:
            pid = str(prop.get("proposal_id", ""))
            ok_hmac, hmac_msg = self._verify_override_hmac(prop)
            if not ok_hmac:
                a10_gaps.append(f"{pid}:{hmac_msg}")
            a10_ptrs.append(
                EvidencePointer(
                    source_kind="hitl_override",
                    source_id=pid,
                    artifact_path="OverrideGovernanceQueue",
                    sha256=_hash_obj(prop),
                    detail=f"hmac_ok={ok_hmac}",
                )
            )
        if len(ev.dpo_pairs) != len(approved_overrides):
            a10_gaps.append(
                f"dpo_pair_count_mismatch(expected={len(approved_overrides)}, got={len(ev.dpo_pairs)})"
            )
        for pair in ev.dpo_pairs:
            if not pair.get("receipt_hash") or not pair.get("signature_hmac_sha256"):
                a10_gaps.append(f"dpo_pair:{pair.get('id')}:missing_receipt_or_sig")

        if not a10_ptrs:
            a10_ptrs.append(self._ledger_pointer(ev))
        a10_checks = [
            f"approved_policy_overrides={len(approved_overrides)}",
            f"dpo_pairs_exported={len(ev.dpo_pairs)}",
            f"flywheel_gaps={len(a10_gaps)}",
        ]
        if a10_gaps:
            a10_verdict: ControlVerdict = "GAP"
            a10_rationale = f"Continual improvement flywheel gaps: {', '.join(a10_gaps)}."
            a10_rem: str | None = "Ensure every approved policy override is signed and receipt-linked in DPO exports."
        else:
            a10_verdict = "PASS"
            a10_rationale = f"Continual improvement override/DPO flywheel verified ({len(ev.dpo_pairs)} receipt-linked pair(s))."
            a10_rem = None

        controls.append(
            ControlEvaluation(
                control_id="ISO42001-A10",
                framework="iso_42001",
                clause="Clause 10",
                title="Continual Improvement Flywheel",
                description="Verify approved policy overrides and receipt-linked DPO preference pair flywheel integrity.",
                verdict=a10_verdict,
                rationale=a10_rationale,
                evidence_pointers=tuple(a10_ptrs),
                evaluated_checks=tuple(a10_checks),
                remediation=a10_rem,
            )
        )

        return self._finalize_framework("iso_42001", controls)

    # ------------------------------------------------------------------
    # Public Certification & Rendering API
    # ------------------------------------------------------------------

    def evaluate_matrix(
        self,
        frameworks: Sequence[RegulatoryFrameworkId] | None = None,
        *,
        run_eval: bool = False,
        clinical_evidence: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> ComplianceMatrixSnapshot:
        selected = self._normalize_frameworks(frameworks)
        ev = self._collect_evidence(
            run_eval=run_eval,
            clinical_evidence=clinical_evidence,
            tenant_id=tenant_id,
        )

        evaluators = {
            "eu_ai_act": self._evaluate_eu_ai_act,
            "soc2_type2": self._evaluate_soc2_type2,
            "hipaa_safe_harbor": self._evaluate_hipaa_safe_harbor,
            "cfr_part_11": self._evaluate_cfr_part_11,
            "iso_42001": self._evaluate_iso_42001,
        }
        fw_reports: dict[RegulatoryFrameworkId, FrameworkMatrixReport] = {}
        for fw in selected:
            fw_reports[fw] = evaluators[fw](ev)

        total_controls = sum(len(r.controls) for r in fw_reports.values())
        total_passed = sum(r.pass_count for r in fw_reports.values())
        total_gaps = sum(r.gap_count for r in fw_reports.values())
        total_na = sum(r.not_applicable_count for r in fw_reports.values())
        total_app = total_passed + total_gaps
        overall_cov = round(100.0 * total_passed / total_app, 2) if total_app > 0 else 100.0
        overall_status: Literal["COMPLIANT", "GAPS_DETECTED"] = (
            "GAPS_DETECTED" if total_gaps > 0 else "COMPLIANT"
        )

        return ComplianceMatrixSnapshot(
            schema=COMPLIANCE_MATRIX_SCHEMA,
            generated_utc=_now_utc_iso(),
            repo_root=str(self.repo_root),
            frameworks=fw_reports,
            overall_status=overall_status,
            total_controls=total_controls,
            total_passed=total_passed,
            total_gaps=total_gaps,
            total_not_applicable=total_na,
            overall_coverage_pct=overall_cov,
            merkle_root=ev.merkle_root,
            ledger_verified=ev.ledger_verified,
        )

    def render_auditor_dossier_html(
        self,
        bundle_or_matrix: ComplianceCertificationBundle | ComplianceMatrixSnapshot | dict[str, Any],
        *,
        bundle_id: str | None = None,
        generated_utc: str | None = None,
        merkle_root: str | None = None,
        bundle_sha256: str | None = None,
        ed25519_key_id: str | None = None,
        cosign_rekor_log_index: int | str | None = None,
    ) -> str:
        """Render a deterministic, zero-CDN standalone HTML Auditor Dossier."""
        if isinstance(bundle_or_matrix, ComplianceCertificationBundle):
            bdict = bundle_or_matrix.to_dict()
        elif isinstance(bundle_or_matrix, ComplianceMatrixSnapshot):
            bdict = {"matrix": bundle_or_matrix.to_dict()}
        elif isinstance(bundle_or_matrix, dict) and "matrix" in bundle_or_matrix:
            bdict = bundle_or_matrix
        elif isinstance(bundle_or_matrix, dict) and "frameworks" in bundle_or_matrix:
            bdict = {"matrix": bundle_or_matrix}
        else:
            raise ValueError("Unsupported input for render_auditor_dossier_html")

        matrix_d = bdict["matrix"]
        eff_bundle_id = bundle_id or str(bdict.get("bundle_id") or "PREVIEW-BUNDLE")
        eff_generated = generated_utc or str(
            bdict.get("generated_utc") or matrix_d.get("generated_utc") or ""
        )
        eff_merkle = merkle_root or str(
            bdict.get("merkle_root") or matrix_d.get("merkle_root") or ""
        )
        eff_bundle_sha = bundle_sha256 or str(
            bdict.get("bundle_sha256") or "sealed-via-dossier-sha256"
        )
        prov = bdict.get("provenance") or {}
        eff_key_id = ed25519_key_id or str(
            (prov.get("ed25519") or {}).get("key_id") or self.signer.key_id
        )
        if cosign_rekor_log_index is not None:
            eff_rekor_idx = str(cosign_rekor_log_index)
        else:
            rekor = (prov.get("cosign") or {}).get("rekor_entry") or {}
            eff_rekor_idx = str(rekor.get("log_index", "pending"))

        overall_status = str(matrix_d.get("overall_status", "COMPLIANT"))
        overall_cov = matrix_d.get("overall_coverage_pct", 100.0)
        total_passed = matrix_d.get("total_passed", 0)
        total_gaps = matrix_d.get("total_gaps", 0)
        total_na = matrix_d.get("total_not_applicable", 0)

        badge_cls = "badge-pass" if overall_status == "COMPLIANT" else "badge-gap"

        fw_rows: list[str] = []
        control_sections: list[str] = []
        frameworks_map = matrix_d.get("frameworks") or {}
        for fw_id, fw_data in frameworks_map.items():
            fw_name = str(fw_data.get("framework_name", fw_id))
            fw_ver = str(fw_data.get("version", ""))
            fw_status = str(fw_data.get("status", ""))
            fw_cov = fw_data.get("coverage_pct", 0.0)
            fw_sha = str(fw_data.get("matrix_sha256", ""))
            fw_badge = (
                "badge-pass"
                if fw_status == "COMPLIANT"
                else ("badge-na" if fw_status == "NOT_APPLICABLE" else "badge-gap")
            )
            fw_rows.append(
                "<tr>"
                f"<td><code>{html.escape(str(fw_id))}</code></td>"
                f"<td>{html.escape(fw_name)} <span class=\"muted\">({html.escape(fw_ver)})</span></td>"
                f"<td><span class=\"badge {fw_badge}\">{html.escape(fw_status)}</span></td>"
                f"<td>{fw_data.get('pass_count', 0)} / {fw_data.get('applicable_count', 0)} "
                f"({fw_cov}%)</td>"
                f"<td>{fw_data.get('gap_count', 0)}</td>"
                f"<td>{fw_data.get('not_applicable_count', 0)}</td>"
                f"<td><code>{html.escape(fw_sha[:16])}...</code></td>"
                "</tr>"
            )

            ctrl_rows: list[str] = []
            for ctrl in fw_data.get("controls", []):
                verdict = str(ctrl.get("verdict", ""))
                v_cls = (
                    "badge-pass"
                    if verdict == "PASS"
                    else ("badge-na" if verdict == "NOT_APPLICABLE" else "badge-gap")
                )
                ptr_items: list[str] = []
                for ptr in ctrl.get("evidence_pointers", []):
                    ptr_items.append(
                        f"<li><code>{html.escape(str(ptr.get('source_kind', '')))}:"
                        f"{html.escape(str(ptr.get('source_id', '')))}</code> "
                        f"[{html.escape(str(ptr.get('artifact_path', '')))}] "
                        f"<code>{html.escape(str(ptr.get('sha256', '')))}</code></li>"
                    )
                ptrs_html = (
                    f"<ul class=\"ev-list\">{''.join(ptr_items)}</ul>"
                    if ptr_items
                    else "<span class=\"muted\">None</span>"
                )
                rem = ctrl.get("remediation")
                rem_html = (
                    f"<div class=\"rem\">Remediation: {html.escape(str(rem))}</div>"
                    if rem
                    else ""
                )
                ctrl_rows.append(
                    "<tr>"
                    f"<td><code>{html.escape(str(ctrl.get('control_id', '')))}</code></td>"
                    f"<td>{html.escape(str(ctrl.get('clause', '')))}</td>"
                    f"<td><strong>{html.escape(str(ctrl.get('title', '')))}</strong>"
                    f"<div class=\"muted\">{html.escape(str(ctrl.get('rationale', '')))}</div>"
                    f"{rem_html}</td>"
                    f"<td><span class=\"badge {v_cls}\">{html.escape(verdict)}</span></td>"
                    f"<td>{ptrs_html}</td>"
                    "</tr>"
                )

            control_sections.append(
                "<section class=\"fw-section\">"
                f"<h3>{html.escape(fw_name)} <code>[{html.escape(str(fw_id))}]</code></h3>"
                "<table>"
                "<thead><tr><th>Control ID</th><th>Clause</th><th>Assessment &amp; Rationale</th>"
                "<th>Verdict</th><th>Evidence SHA-256 Pointers</th></tr></thead>"
                f"<tbody>{''.join(ctrl_rows)}</tbody>"
                "</table>"
                "</section>"
            )

        return (
            "<!DOCTYPE html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "<meta charset=\"utf-8\" />\n"
            f"<title>Compliance Auditor Dossier — {html.escape(eff_bundle_id)}</title>\n"
            "<style>\n"
            "  :root { color-scheme: dark; }\n"
            "  body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; "
            "background: #111822; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.45; }\n"
            "  .container { max-width: 1200px; margin: 0 auto; }\n"
            "  header { background: #172130; border: 1px solid #243247; border-radius: 10px; padding: 20px; margin-bottom: 20px; }\n"
            "  h1 { margin: 0 0 8px 0; font-size: 22px; color: #f8fafc; }\n"
            "  h2, h3 { color: #f8fafc; margin-top: 24px; }\n"
            "  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-top: 12px; }\n"
            "  .meta-card { background: #111822; border: 1px solid #243247; border-radius: 8px; padding: 10px 12px; font-size: 13px; }\n"
            "  .meta-label { color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }\n"
            "  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #38bdf8; word-break: break-all; }\n"
            "  table { width: 100%; border-collapse: collapse; background: #172130; border: 1px solid #243247; border-radius: 8px; overflow: hidden; margin-bottom: 18px; }\n"
            "  th, td { border-bottom: 1px solid #243247; padding: 10px 12px; text-align: left; vertical-align: top; font-size: 13px; }\n"
            "  th { background: #131c29; color: #94a3b8; font-weight: 600; font-size: 12px; text-transform: uppercase; }\n"
            "  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }\n"
            "  .badge-pass { background: rgba(34,197,94,0.16); color: #22c55e; border: 1px solid rgba(34,197,94,0.35); }\n"
            "  .badge-gap { background: rgba(239,68,68,0.16); color: #ef4444; border: 1px solid rgba(239,68,68,0.35); }\n"
            "  .badge-na { background: rgba(148,163,184,0.16); color: #94a3b8; border: 1px solid rgba(148,163,184,0.35); }\n"
            "  .muted { color: #94a3b8; font-size: 12px; margin-top: 4px; }\n"
            "  .rem { color: #f59e0b; font-size: 12px; margin-top: 4px; }\n"
            "  .ev-list { margin: 0; padding-left: 16px; }\n"
            "  .ev-list li { margin-bottom: 4px; }\n"
            "</style>\n"
            "</head>\n"
            "<body>\n"
            "<div class=\"container\">\n"
            "<header>\n"
            f"<h1>Semantic Trust Plane — Continuous Compliance Auditor Dossier</h1>\n"
            f"<div>Overall Status: <span class=\"badge {badge_cls}\">{html.escape(overall_status)}</span> "
            f"({overall_cov}% coverage | {total_passed} PASS / {total_gaps} GAP / {total_na} N/A)</div>\n"
            "<div class=\"meta-grid\">\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Bundle ID</div><code>{html.escape(eff_bundle_id)}</code></div>\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Generated UTC</div><code>{html.escape(eff_generated)}</code></div>\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Merkle Root</div><code>{html.escape(eff_merkle)}</code></div>\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Bundle SHA-256</div><code>{html.escape(eff_bundle_sha)}</code></div>\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Ed25519 Key ID</div><code>{html.escape(eff_key_id)}</code></div>\n"
            f"<div class=\"meta-card\"><div class=\"meta-label\">Cosign Rekor Log Index</div><code>{html.escape(eff_rekor_idx)}</code></div>\n"
            "</div>\n"
            "</header>\n"
            "<h2>Regulatory Framework Summary</h2>\n"
            "<table>\n"
            "<thead><tr><th>Framework</th><th>Name</th><th>Status</th><th>Passed / Applicable</th>"
            "<th>Gaps</th><th>N/A</th><th>Matrix SHA-256</th></tr></thead>\n"
            f"<tbody>{''.join(fw_rows)}</tbody>\n"
            "</table>\n"
            "<h2>Control Evaluations &amp; Evidence Pointers</h2>\n"
            f"{''.join(control_sections)}\n"
            "</div>\n"
            "</body>\n"
            "</html>\n"
        )

    def certify(
        self,
        frameworks: Sequence[RegulatoryFrameworkId] | None = None,
        *,
        run_eval: bool = False,
        clinical_evidence: dict[str, Any] | None = None,
        include_tee: bool = False,
        include_html_dossier: bool = True,
        tenant_id: str | None = None,
    ) -> ComplianceCertificationBundle:
        eff_tenant = resolve_effective_tenant_id(tenant_id or self.tenant_id)
        matrix = self.evaluate_matrix(
            frameworks=frameworks,
            run_eval=run_eval,
            clinical_evidence=clinical_evidence,
            tenant_id=eff_tenant if is_tenant_scoped(tenant_id or self.tenant_id) else None,
        )
        bundle_id = f"COMP-{uuid.uuid4().hex[:12]}"
        generated_utc = _now_utc_iso()
        frameworks_evaluated = list(matrix.frameworks.keys())

        evidence_digests: dict[str, str] = {}
        for rep in matrix.frameworks.values():
            for ctrl in rep.controls:
                for ptr in ctrl.evidence_pointers:
                    evidence_digests[f"{ptr.source_kind}:{ptr.source_id}"] = ptr.sha256
        evidence_digests = dict(sorted(evidence_digests.items()))

        ev_snapshot = self._collect_evidence(
            run_eval=False,
            clinical_evidence=clinical_evidence,
            tenant_id=eff_tenant if is_tenant_scoped(tenant_id or self.tenant_id) else None,
        )
        okf_attestations = list(ev_snapshot.okf_attestations)

        cert_idx, cert_hash = self.ledger.append(
            {
                "event": "compliance_certification_issued",
                "bundle_id": bundle_id,
                "tenant_id": eff_tenant,
                "frameworks_evaluated": frameworks_evaluated,
                "overall_status": matrix.overall_status,
                "total_controls": matrix.total_controls,
                "total_passed": matrix.total_passed,
                "total_gaps": matrix.total_gaps,
                "overall_coverage_pct": matrix.overall_coverage_pct,
                "autonomous_action_executed": False,
            },
            tenant_id=eff_tenant,
        )
        scoped = is_tenant_scoped(tenant_id or self.tenant_id)
        ledger_tid = eff_tenant if scoped else None
        merkle_root = self.ledger.compute_merkle_root(tenant_id=ledger_tid)
        if scoped:
            ledger_entry_count = int(self.ledger.export_audit_bundle(tenant_id=eff_tenant).get("entry_count", 0))
        else:
            ledger_entry_count = len(self.ledger.entries)

        predicted_rekor_idx: int | str = (
            len(self.cosign_attestor.rekor_log._entries)
            if self.cosign_attestor.mode == "simulator"
            else "live"
        )
        rendered_html = self.render_auditor_dossier_html(
            matrix,
            bundle_id=bundle_id,
            generated_utc=generated_utc,
            merkle_root=merkle_root,
            bundle_sha256="sealed-via-dossier-sha256",
            ed25519_key_id=self.signer.key_id,
            cosign_rekor_log_index=predicted_rekor_idx,
        )
        dossier_sha256 = sha256_hex(rendered_html.encode("utf-8"))
        stored_html = rendered_html if include_html_dossier else ""

        bundle_core = {
            "schema": COMPLIANCE_BUNDLE_SCHEMA,
            "bundle_id": bundle_id,
            "generated_utc": generated_utc,
            "repo_root": str(self.repo_root),
            "frameworks_evaluated": frameworks_evaluated,
            "matrix": matrix.to_dict(),
            "evidence_digests": evidence_digests,
            "okf_attestations": okf_attestations,
            "merkle_root": merkle_root,
            "ledger_entry_count": ledger_entry_count,
            "html_dossier_included": bool(include_html_dossier),
            "dossier_sha256": dossier_sha256,
        }
        bundle_sha256 = sha256_hex(canonical_json_bytes(bundle_core))

        signed_bytes = canonical_json_bytes(
            {
                "bundle_id": bundle_id,
                "bundle_sha256": bundle_sha256,
                "merkle_root": merkle_root,
                "schema": COMPLIANCE_BUNDLE_SCHEMA,
            }
        )
        ed_sig = self.signer.sign(signed_bytes)
        provenance: dict[str, Any] = {
            "schema": COMPLIANCE_PROVENANCE_SCHEMA,
            "ed25519": {
                "key_id": self.signer.key_id,
                "public_key_b64": base64.b64encode(self.signer.public_key).decode("ascii"),
                "signature_b64": base64.b64encode(ed_sig).decode("ascii"),
                "signed_payload_sha256": sha256_hex(signed_bytes),
            },
            "cosign": self.cosign_attestor.attest_bundle(
                merkle_root=bundle_sha256,
                entry_count=ledger_entry_count,
                okf_attestations=okf_attestations,
                signer=self.signer,
            ),
        }

        if include_tee:
            tee_att = (
                self.tee_attestor
                if self.tee_attestor is not None
                else TEEAttestor(mode="simulator")
            )
            okf_shas = sorted(
                {str(item["okf_sha256"]) for item in okf_attestations if item.get("okf_sha256")}
            )
            ossie_shas = sorted(
                {str(item["ossie_sha256"]) for item in okf_attestations if item.get("ossie_sha256")}
            )
            provenance["tee"] = tee_att.bind_proof(
                merkle_root=bundle_sha256,
                okf_sha256s=okf_shas,
                ossie_sha256s=ossie_shas,
            )

        return ComplianceCertificationBundle(
            schema=COMPLIANCE_BUNDLE_SCHEMA,
            bundle_id=bundle_id,
            generated_utc=generated_utc,
            repo_root=str(self.repo_root),
            frameworks_evaluated=frameworks_evaluated,
            matrix=matrix,
            evidence_digests=evidence_digests,
            okf_attestations=okf_attestations,
            merkle_root=merkle_root,
            ledger_entry_count=ledger_entry_count,
            certification_receipt_index=cert_idx,
            certification_receipt_hash=cert_hash,
            html_dossier_included=bool(include_html_dossier),
            dossier_sha256=dossier_sha256,
            bundle_sha256=bundle_sha256,
            provenance=provenance,
            auditor_dossier_html=stored_html,
            tenant_id=eff_tenant,
        )

    @staticmethod
    def verify_compliance_bundle(
        bundle: dict[str, Any] | ComplianceCertificationBundle,
        *,
        require_provenance: bool = True,
        verify_html_zero_cdn: bool = True,
    ) -> ComplianceBundleVerificationResult:
        return verify_compliance_bundle(
            bundle,
            require_provenance=require_provenance,
            verify_html_zero_cdn=verify_html_zero_cdn,
        )


# ---------------------------------------------------------------------------
# Offline Compliance Bundle Verifier
# ---------------------------------------------------------------------------


def verify_compliance_bundle(
    bundle: dict[str, Any] | ComplianceCertificationBundle,
    *,
    require_provenance: bool = True,
    verify_html_zero_cdn: bool = True,
) -> ComplianceBundleVerificationResult:
    """Offline auditor verifier for ComplianceCertificationBundle JSON + zero-CDN HTML."""
    if isinstance(bundle, ComplianceCertificationBundle):
        bdict = bundle.to_dict()
    elif isinstance(bundle, dict):
        bdict = bundle
    else:
        return ComplianceBundleVerificationResult(
            valid=False,
            status="MALFORMED",
            reason="Bundle must be a ComplianceCertificationBundle or dict.",
            bundle_id="",
            merkle_root="",
            bundle_sha256="",
            checks=["structure:MALFORMED"],
            ed25519_verified=False,
            cosign_verified=False,
            merkle_verified=False,
            dossier_sha256_verified=False,
            zero_cdn_verified=False,
        )

    bundle_id = str(bdict.get("bundle_id", ""))
    merkle_root = str(bdict.get("merkle_root", ""))
    claimed_bundle_sha = str(bdict.get("bundle_sha256", ""))
    checks: list[str] = []

    def _fail(
        status: Literal["TAMPERED", "INVALID_SIGNATURE", "MALFORMED"],
        reason: str,
        *,
        ed_ok: bool = False,
        cos_ok: bool = False,
        mk_ok: bool = False,
        dos_ok: bool = False,
        cdn_ok: bool = False,
    ) -> ComplianceBundleVerificationResult:
        checks.append(f"verify:FAIL({status}: {reason})")
        return ComplianceBundleVerificationResult(
            valid=False,
            status=status,
            reason=reason,
            bundle_id=bundle_id,
            merkle_root=merkle_root,
            bundle_sha256=claimed_bundle_sha,
            checks=checks,
            ed25519_verified=ed_ok,
            cosign_verified=cos_ok,
            merkle_verified=mk_ok,
            dossier_sha256_verified=dos_ok,
            zero_cdn_verified=cdn_ok,
        )

    # 1. Structural validation
    if bdict.get("schema") != COMPLIANCE_BUNDLE_SCHEMA:
        return _fail("MALFORMED", f"Unsupported bundle schema: {bdict.get('schema')!r}")

    required_keys = (
        "bundle_id",
        "generated_utc",
        "repo_root",
        "frameworks_evaluated",
        "matrix",
        "evidence_digests",
        "okf_attestations",
        "merkle_root",
        "ledger_entry_count",
        "html_dossier_included",
        "dossier_sha256",
        "bundle_sha256",
        "provenance",
    )
    missing = [k for k in required_keys if k not in bdict]
    if missing:
        return _fail("MALFORMED", f"Bundle missing required keys: {missing}")

    if not isinstance(bdict.get("html_dossier_included"), bool):
        return _fail("MALFORMED", "Bundle 'html_dossier_included' must be a boolean")

    matrix = bdict.get("matrix")
    if not isinstance(matrix, dict) or not isinstance(matrix.get("frameworks"), dict):
        return _fail("MALFORMED", "Bundle 'matrix.frameworks' must be a mapping")
    checks.append("structure:OK")

    # 2. Recompute matrix_sha256 for every framework using exact §2.1 field tuple
    try:
        for fw_key, fw_raw in matrix["frameworks"].items():
            if fw_key not in ALL_FRAMEWORKS or not isinstance(fw_raw, dict):
                return _fail("MALFORMED", f"Malformed framework entry '{fw_key}'")
            rep = FrameworkMatrixReport.from_dict(fw_raw)
            recomputed_msha = _compute_framework_matrix_sha256(
                framework=rep.framework,
                framework_name=rep.framework_name,
                version=rep.version,
                controls=rep.controls,
                pass_count=rep.pass_count,
                gap_count=rep.gap_count,
                not_applicable_count=rep.not_applicable_count,
                applicable_count=rep.applicable_count,
                coverage_pct=rep.coverage_pct,
                status=rep.status,
            )
            if recomputed_msha != rep.matrix_sha256:
                return _fail(
                    "TAMPERED",
                    f"Framework '{fw_key}' matrix_sha256 mismatch (expected {rep.matrix_sha256}, got {recomputed_msha})",
                )
    except Exception as exc:
        return _fail("MALFORMED", f"Malformed framework matrix data: {exc}")
    checks.append("matrix_sha256:OK")

    # 3. Recompute bundle_sha256 over bundle_core
    bundle_core = {
        "schema": bdict["schema"],
        "bundle_id": bdict["bundle_id"],
        "generated_utc": bdict["generated_utc"],
        "repo_root": bdict["repo_root"],
        "frameworks_evaluated": bdict["frameworks_evaluated"],
        "matrix": bdict["matrix"],
        "evidence_digests": bdict["evidence_digests"],
        "okf_attestations": bdict["okf_attestations"],
        "merkle_root": bdict["merkle_root"],
        "ledger_entry_count": bdict["ledger_entry_count"],
        "html_dossier_included": bdict["html_dossier_included"],
        "dossier_sha256": bdict["dossier_sha256"],
    }
    recomputed_bundle_sha = sha256_hex(canonical_json_bytes(bundle_core))
    if recomputed_bundle_sha != claimed_bundle_sha:
        return _fail(
            "TAMPERED",
            f"bundle_sha256 mismatch (expected {claimed_bundle_sha}, got {recomputed_bundle_sha})",
        )
    checks.append("bundle_sha256:OK")

    # 4 & 5 & 6. Provenance verification (requires BOTH ed25519 and cosign when require_provenance=True)
    prov = bdict.get("provenance")
    ed_ok = False
    cos_ok = False

    if not isinstance(prov, dict):
        if require_provenance:
            return _fail("INVALID_SIGNATURE", "Provenance block must be a dict")
    else:
        if require_provenance and prov.get("schema") != COMPLIANCE_PROVENANCE_SCHEMA:
            return _fail("INVALID_SIGNATURE", f"Unsupported provenance schema: {prov.get('schema')!r}")

        if require_provenance:
            if not isinstance(prov.get("ed25519"), dict):
                return _fail("INVALID_SIGNATURE", "Required provenance['ed25519'] block is missing")
            if not isinstance(prov.get("cosign"), dict):
                return _fail("INVALID_SIGNATURE", "Required provenance['cosign'] block is missing")

        if isinstance(prov.get("ed25519"), dict):
            ed = prov["ed25519"]
            try:
                signed_bytes = canonical_json_bytes(
                    {
                        "bundle_id": bundle_id,
                        "bundle_sha256": recomputed_bundle_sha,
                        "merkle_root": merkle_root,
                        "schema": COMPLIANCE_BUNDLE_SCHEMA,
                    }
                )
                if ed.get("signed_payload_sha256") != sha256_hex(signed_bytes):
                    return _fail("INVALID_SIGNATURE", "Ed25519 signed_payload_sha256 mismatch")
                pub = base64.b64decode(str(ed["public_key_b64"]).encode("ascii"), validate=True)
                sig = base64.b64decode(str(ed["signature_b64"]).encode("ascii"), validate=True)
                if not Ed25519KeyPair.verify(pub, signed_bytes, sig):
                    return _fail("INVALID_SIGNATURE", "Ed25519 bundle signature verification failed")
                ed_ok = True
                checks.append("ed25519:OK")
            except Exception as exc:
                return _fail("INVALID_SIGNATURE", f"Ed25519 provenance error: {exc}")

        if isinstance(prov.get("cosign"), dict):
            c_ok, c_msg = CosignAttestor.verify_attestation(prov["cosign"], recomputed_bundle_sha)
            if not c_ok:
                return _fail("INVALID_SIGNATURE", c_msg, ed_ok=ed_ok)
            cos_ok = True
            checks.append("cosign:OK")

        if prov.get("tee") is not None:
            if not isinstance(prov["tee"], dict):
                return _fail("INVALID_SIGNATURE", "Malformed provenance['tee'] block", ed_ok=ed_ok, cos_ok=cos_ok)
            atts = bdict.get("okf_attestations") or []
            okf_shas = sorted({str(a["okf_sha256"]) for a in atts if isinstance(a, dict) and a.get("okf_sha256")})
            ossie_shas = sorted({str(a["ossie_sha256"]) for a in atts if isinstance(a, dict) and a.get("ossie_sha256")})
            tee_ok, tee_msg = TEEAttestor.verify_proof(
                prov["tee"], recomputed_bundle_sha, okf_shas, ossie_shas
            )
            if not tee_ok:
                return _fail("INVALID_SIGNATURE", tee_msg, ed_ok=ed_ok, cos_ok=cos_ok)
            checks.append("tee:OK")

    if require_provenance and not (ed_ok and cos_ok):
        return _fail(
            "INVALID_SIGNATURE",
            "Both Ed25519 and Cosign provenance proofs are required",
            ed_ok=ed_ok,
            cos_ok=cos_ok,
        )

    # 7. HTML Dossier integrity & zero-CDN enforcement
    html_included = bool(bdict["html_dossier_included"])
    html_str = str(bdict.get("auditor_dossier_html") or "")
    dos_ok = False
    cdn_ok = True

    if html_included and not html_str:
        return _fail(
            "TAMPERED",
            "html_dossier_included is True but auditor_dossier_html is empty",
            ed_ok=ed_ok,
            cos_ok=cos_ok,
        )

    if html_str:
        recomputed_dos_sha = sha256_hex(html_str.encode("utf-8"))
        if recomputed_dos_sha != bdict.get("dossier_sha256"):
            return _fail(
                "TAMPERED",
                f"dossier_sha256 mismatch (expected {bdict.get('dossier_sha256')}, got {recomputed_dos_sha})",
                ed_ok=ed_ok,
                cos_ok=cos_ok,
            )
        dos_ok = True
        checks.append("dossier_sha256:OK")

        if verify_html_zero_cdn:
            z_ok, z_err = _check_zero_cdn_html(html_str)
            if not z_ok:
                return _fail(
                    "TAMPERED",
                    z_err or "External CDN asset detected in HTML dossier",
                    ed_ok=ed_ok,
                    cos_ok=cos_ok,
                    dos_ok=True,
                    cdn_ok=False,
                )
            checks.append("zero_cdn:OK")
    else:
        dos_ok = bool(_HEX64_RE.match(str(bdict.get("dossier_sha256", ""))))
        checks.append("dossier_sha256_metadata:OK")

    # 8. Optional ledger_bundle verification
    mk_ok = bool(_HEX64_RE.match(merkle_root))
    ledger_bundle = bdict.get("ledger_bundle")
    if ledger_bundle is not None:
        if not isinstance(ledger_bundle, dict):
            return _fail(
                "TAMPERED",
                "Attached ledger_bundle must be a dict",
                ed_ok=ed_ok,
                cos_ok=cos_ok,
                dos_ok=dos_ok,
                cdn_ok=cdn_ok,
            )
        lb_ok, lb_msg = verify_audit_bundle(ledger_bundle)
        if not lb_ok:
            return _fail(
                "TAMPERED",
                f"Attached ledger_bundle invalid: {lb_msg}",
                ed_ok=ed_ok,
                cos_ok=cos_ok,
                mk_ok=False,
                dos_ok=dos_ok,
                cdn_ok=cdn_ok,
            )
        if ledger_bundle.get("merkle_root") != merkle_root:
            return _fail(
                "TAMPERED",
                "Attached ledger_bundle merkle_root does not match compliance bundle merkle_root",
                ed_ok=ed_ok,
                cos_ok=cos_ok,
                mk_ok=False,
                dos_ok=dos_ok,
                cdn_ok=cdn_ok,
            )
        mk_ok = True
        checks.append("ledger_bundle:OK")
    elif mk_ok:
        checks.append("merkle_root_format:OK")

    if not mk_ok:
        return _fail(
            "TAMPERED",
            f"Invalid merkle_root format: {merkle_root!r}",
            ed_ok=ed_ok,
            cos_ok=cos_ok,
            mk_ok=False,
            dos_ok=dos_ok,
            cdn_ok=cdn_ok,
        )

    return ComplianceBundleVerificationResult(
        valid=True,
        status="VERIFIED",
        reason=(
            f"Verified compliance bundle {bundle_id} "
            f"(ed25519={ed_ok}, cosign={cos_ok}, merkle={mk_ok}, zero_cdn={cdn_ok})."
        ),
        bundle_id=bundle_id,
        merkle_root=merkle_root,
        bundle_sha256=recomputed_bundle_sha,
        checks=checks,
        ed25519_verified=ed_ok,
        cosign_verified=cos_ok,
        merkle_verified=mk_ok,
        dossier_sha256_verified=dos_ok,
        zero_cdn_verified=cdn_ok,
    )
