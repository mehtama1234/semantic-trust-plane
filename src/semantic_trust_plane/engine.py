from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Any

from .authority import check_authority_and_boundaries, check_freshness_sla
from .backends import SQLiteWarehouseBackend, WarehouseBackend
from .ledger import ReceiptLedger
from .models import (
    AttestationCheck,
    OKFConcept,
    PolicyCitation,
    QueryDecision,
    QueryRequest,
)
from .okf_loader import load_okf_catalog
from .ossie_compiler import compile_ossie_sql, verify_attestation
from .telemetry import SemanticTelemetry


class SemanticTrustEngine:
    """End-to-end OKF + Apache Ossie + SHA-256 + RLS + Receipt runtime."""

    def __init__(
        self,
        repo_root: Path,
        warehouse_conn: sqlite3.Connection | WarehouseBackend,
        ledger: ReceiptLedger | None = None,
        telemetry: SemanticTelemetry | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        if isinstance(warehouse_conn, sqlite3.Connection):
            self.backend: WarehouseBackend = SQLiteWarehouseBackend(warehouse_conn)
            self.conn: sqlite3.Connection | None = warehouse_conn
        else:
            self.backend = warehouse_conn
            self.conn = None
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.telemetry = telemetry if telemetry is not None else SemanticTelemetry()

    def load_catalog(self) -> dict[str, OKFConcept]:
        return load_okf_catalog(self.repo_root)

    def verify_all_attestations(self) -> list[AttestationCheck]:
        catalog = self.load_catalog()
        checks: list[AttestationCheck] = []
        for concept in catalog.values():
            check, _ = verify_attestation(concept, self.repo_root)
            checks.append(check)
        return checks

    def execute(self, request: QueryRequest) -> QueryDecision:
        self._exec_start_ts = time.perf_counter()
        catalog = self.load_catalog()
        policy_checks: list[str] = []

        # 1. Resolve OKF concept (abstain if unattested/unknown)
        if request.concept_id not in catalog:
            reason = (
                f"Unattested concept '{request.concept_id}': no OKF policy exists in catalog. "
                "Calibrated abstention triggered."
            )
            policy_checks.append("okf_catalog:MISS")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=reason,
                rows=[],
                compiled_sql=None,
                okf_sha256=None,
                ossie_sha256=None,
                attestation_verified=False,
                policy_checks=policy_checks,
                citation=None,
                abstention_or_denial_reason=reason,
                recommended_next_step="Author an OKF concept file pinned to an Apache Ossie model and pass CI.",
            )

        concept = catalog[request.concept_id]
        policy_checks.append(f"okf_catalog:HIT({concept.concept_id})")
        citation = PolicyCitation(
            concept_id=concept.concept_id,
            source_path=concept.source_path,
            doc_sha256=concept.doc_sha256,
            start_char=concept.body_start_char,
            end_char=concept.body_end_char,
        )

        # 2. Per-request RBAC, PII boundary, and RLS authorization check
        allowed, auth_checks, deny_reason = check_authority_and_boundaries(concept, request)
        policy_checks.extend(auth_checks)
        if not allowed:
            return self._record_and_build(
                status="DENIED",
                request=request,
                summary=deny_reason or "Request denied by OKF policy.",
                rows=[],
                compiled_sql=None,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=None,
                attestation_verified=False,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=deny_reason,
                recommended_next_step=f"Request elevated grant from domain owner ({concept.owner}) or remove forbidden fields.",
            )

        # 3. Fail-closed SHA-256 cryptographic attestation check (OKF <-> Apache Ossie)
        att_check, ossie_model = verify_attestation(concept, self.repo_root)
        if not att_check.verified or ossie_model is None:
            policy_checks.append("sha256_attestation:DRIFT_BLOCKED")
            return self._record_and_build(
                status="DRIFT_BLOCKED",
                request=request,
                summary=att_check.reason,
                rows=[],
                compiled_sql=None,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=att_check.actual_sha256 or None,
                attestation_verified=False,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=att_check.reason,
                recommended_next_step="Review Ossie YAML diff, run locked-exam CI, and re-attest SHA-256 in OKF frontmatter.",
            )
        policy_checks.append(f"sha256_attestation:VERIFIED({att_check.actual_sha256[:12]})")

        # 4. Deterministic Apache Ossie SQL compilation with mandatory RLS
        try:
            sql, params = compile_ossie_sql(
                model=ossie_model,
                metric_name=concept.ossie_metric,
                principal=request.principal,
                group_by=request.group_by,
                filters=request.filters,
            )
        except PermissionError as exc:
            policy_checks.append("rls_compile:DENY")
            return self._record_and_build(
                status="DENIED",
                request=request,
                summary=str(exc),
                rows=[],
                compiled_sql=None,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=ossie_model.actual_sha256,
                attestation_verified=True,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=str(exc),
                recommended_next_step="Query within your authorized org_id scope.",
            )
        except ValueError as exc:
            policy_checks.append("ossie_compile:ABSTAIN")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=f"Cannot compile query safely: {exc}",
                rows=[],
                compiled_sql=None,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=ossie_model.actual_sha256,
                attestation_verified=True,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=str(exc),
                recommended_next_step="Use only dimensions declared in the attested Apache Ossie model.",
            )

        # 5. Execute parameterized SQL against warehouse backend (SQLite or Postgres RLS)
        allow_cross = request.principal.role == "executive" and request.principal.allow_cross_org
        raw_rows = self.backend.execute_query(
            sql,
            params,
            org_id=request.principal.org_id,
            allow_cross_org=allow_cross,
        )

        # 6. Freshness SLA check (calibrated abstention if stale or empty)
        latest_ts: str | None = None
        clean_rows: list[dict[str, Any]] = []
        for r in raw_rows:
            ts = r.pop("latest_updated_at", None)
            if ts and (latest_ts is None or ts > latest_ts):
                latest_ts = ts
            clean_rows.append(r)

        metric_values = [r.get(concept.ossie_metric) for r in clean_rows]
        if not clean_rows or all(v is None for v in metric_values):
            reason = "No matching posted/active records found for the requested scope and filters."
            policy_checks.append("data_coverage:EMPTY")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=reason,
                rows=[],
                compiled_sql=sql,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=ossie_model.actual_sha256,
                attestation_verified=True,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=reason,
                recommended_next_step="Verify filter values or wait for period close.",
            )

        fresh_ok, fresh_note = check_freshness_sla(latest_ts, concept.max_staleness_hours)
        if not fresh_ok:
            policy_checks.append("freshness:STALE_ABSTAIN")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=f"Calibrated abstention: {fresh_note}",
                rows=[],
                compiled_sql=sql,
                okf_sha256=concept.doc_sha256,
                ossie_sha256=ossie_model.actual_sha256,
                attestation_verified=True,
                policy_checks=policy_checks,
                citation=citation,
                abstention_or_denial_reason=fresh_note,
                recommended_next_step="Refresh warehouse pipeline before relying on this metric.",
            )
        policy_checks.append(fresh_note)

        # 7. Build verified explanation & action boundary note
        metric_spec = ossie_model.metrics[concept.ossie_metric]
        next_step = (
            "Read-only verified answer. External actions require separate HITL sign-off."
            if concept.action_boundary == "read_only"
            else "You may propose an escalation draft; PO issuance requires explicit human approval."
        )
        summary = (
            f"Verified {concept.title} ({metric_spec.unit}) via attested Ossie model "
            f"'{ossie_model.model_name}' (SHA-256 {ossie_model.actual_sha256[:12]}). "
            f"Default filters applied: {[f.name for f in ossie_model.default_filters]}."
        )

        return self._record_and_build(
            status="VERIFIED",
            request=request,
            summary=summary,
            rows=clean_rows,
            compiled_sql=sql,
            okf_sha256=concept.doc_sha256,
            ossie_sha256=ossie_model.actual_sha256,
            attestation_verified=True,
            policy_checks=policy_checks,
            citation=citation,
            recommended_next_step=next_step,
        )

    def _record_and_build(
        self,
        *,
        status: Any,
        request: QueryRequest,
        summary: str,
        rows: list[dict[str, Any]],
        compiled_sql: str | None,
        okf_sha256: str | None,
        ossie_sha256: str | None,
        attestation_verified: bool,
        policy_checks: list[str],
        citation: PolicyCitation | None,
        abstention_or_denial_reason: str | None = None,
        recommended_next_step: str | None = None,
    ) -> QueryDecision:
        sql_hash = (
            hashlib.sha256(compiled_sql.encode("utf-8")).hexdigest() if compiled_sql else None
        )
        idx, receipt_hash = self.ledger.append(
            {
                "status": status,
                "concept_id": request.concept_id,
                "principal_user": request.principal.user_id,
                "principal_role": request.principal.role,
                "principal_org": request.principal.org_id,
                "traceparent": request.traceparent,
                "okf_sha256": okf_sha256,
                "ossie_sha256": ossie_sha256,
                "attestation_verified": attestation_verified,
                "sql_sha256": sql_hash,
                "policy_checks": policy_checks,
                "row_count": len(rows),
                "autonomous_action_executed": False,
            }
        )
        t0 = getattr(self, "_exec_start_ts", None)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3) if t0 is not None else 0.0
        self.telemetry.record_decision(
            status=str(status),
            concept_id=request.concept_id,
            latency_ms=latency_ms,
            traceparent=request.traceparent,
            policy_checks=policy_checks,
        )
        return QueryDecision(
            status=status,
            concept_id=request.concept_id,
            summary=summary,
            rows=rows,
            compiled_sql=compiled_sql,
            okf_sha256=okf_sha256,
            ossie_sha256=ossie_sha256,
            attestation_verified=attestation_verified,
            policy_checks=policy_checks,
            citation=citation,
            receipt_hash=receipt_hash,
            receipt_index=idx,
            abstention_or_denial_reason=abstention_or_denial_reason,
            recommended_next_step=recommended_next_step,
        )

    def create_federated_engine(self, backends: Any = None) -> Any:
        from .federated import FederatedTrustEngine

        return FederatedTrustEngine(
            self.repo_root,
            backends=backends,
            ledger=self.ledger,
            telemetry=self.telemetry,
        )

    def create_action_manager(
        self,
        connector: Any = None,
        *,
        sqlite_path: Path | None = None,
        signing_secret: str = "dev-local-hmac-key",
        signer_keys: dict[str, Any] | None = None,
    ) -> Any:
        from .action_contracts import ActionContractManager

        return ActionContractManager(
            self.repo_root,
            self.ledger,
            connector=connector,
            sqlite_path=sqlite_path,
            signing_secret=signing_secret,
            signer_keys=signer_keys,
        )

    def create_self_healing_orchestrator(
        self,
        *,
        signing_secret: str = "dev-local-hmac-key",
        meridian_evaluator: Any = None,
        dataforge_bridge: Any = None,
        vericite_sync: Any = None,
        override_queue: Any = None,
        overrides_db_path: Path | None = None,
    ) -> Any:
        from .self_healing import SelfHealingOrchestrator

        return SelfHealingOrchestrator(
            self.repo_root,
            ledger=self.ledger,
            signing_secret=signing_secret,
            meridian_evaluator=meridian_evaluator,
            dataforge_bridge=dataforge_bridge,
            vericite_sync=vericite_sync,
            override_queue=override_queue,
            overrides_db_path=overrides_db_path,
        )

    def export_signed_audit_bundle(
        self,
        dest_path: Path | None = None,
        *,
        signer: Any = None,
        cosign_attestor: Any = None,
        tee_attestor: Any = None,
    ) -> dict[str, Any]:
        checks = self.verify_all_attestations()
        catalog = self.load_catalog()
        okf_atts = [
            {
                "concept_id": c.concept_id,
                "okf_sha256": catalog[c.concept_id].doc_sha256 if c.concept_id in catalog else "",
                "ossie_sha256": c.actual_sha256,
            }
            for c in checks
        ]
        return self.ledger.export_audit_bundle(
            dest_path=dest_path,
            signer=signer,
            cosign_attestor=cosign_attestor,
            tee_attestor=tee_attestor,
            okf_attestations=okf_atts,
        )


class TrustControlPlane:
    """Unified control-plane wiring Engine, Federated Engine, Action Contracts, and Self-Healing."""

    def __init__(
        self,
        repo_root: Path,
        warehouse_conn: sqlite3.Connection | WarehouseBackend | None = None,
        *,
        backends: Any = None,
        connector: Any = None,
        ledger: ReceiptLedger | None = None,
        telemetry: SemanticTelemetry | None = None,
        action_db_path: Path | None = None,
        signing_secret: str = "dev-local-hmac-key",
    ) -> None:
        from .overrides import OverrideGovernanceQueue
        from .warehouse import init_warehouse

        conn = warehouse_conn if warehouse_conn is not None else init_warehouse(":memory:")
        self.engine = SemanticTrustEngine(
            repo_root=repo_root,
            warehouse_conn=conn,
            ledger=ledger,
            telemetry=telemetry,
        )
        self.federated = self.engine.create_federated_engine(backends=backends)
        self.actions = self.engine.create_action_manager(
            connector=connector,
            sqlite_path=action_db_path,
            signing_secret=signing_secret,
        )
        self.proposals = OverrideGovernanceQueue(self.engine.ledger, signing_secret=signing_secret)
        self.healing = self.engine.create_self_healing_orchestrator(
            signing_secret=signing_secret,
            override_queue=self.proposals,
        )
