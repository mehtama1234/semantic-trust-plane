from __future__ import annotations

import hashlib
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .authority import check_authority_and_boundaries, check_freshness_sla
from .backends import WarehouseBackend, WarehouseBackendRegistry
from .crypto_provenance import canonical_json_bytes, sha256_hex
from .ledger import ReceiptLedger
from .models import (
    DecisionStatus,
    FederatedQueryDecision,
    FederatedQueryRequest,
    FederatedSubQuery,
    OKFConcept,
    OssieModel,
    QueryRequest,
    SubQueryExecutionReceipt,
)
from .okf_loader import load_okf_catalog
from .ossie_compiler import compile_ossie_sql, verify_attestation
from .telemetry import SemanticTelemetry

_STATUS_PRECEDENCE: dict[DecisionStatus, int] = {
    "DENIED": 3,
    "DRIFT_BLOCKED": 2,
    "ABSTAINED": 1,
    "VERIFIED": 0,
}


def _compute_merkle_root(leaf_digests: list[str]) -> str:
    if not leaf_digests:
        return hashlib.sha256(b"EMPTY_FEDERATED_QUERY").hexdigest()
    level = list(leaf_digests)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def _sub_receipt_leaf_digest(sr: SubQueryExecutionReceipt) -> str:
    return sha256_hex(
        canonical_json_bytes(
            {
                "concept_id": sr.concept_id,
                "dialect": sr.dialect,
                "execution_mode": sr.execution_mode,
                "okf_sha256": sr.okf_sha256,
                "ossie_sha256": sr.ossie_sha256,
                "row_count": sr.row_count,
                "rows_sha256": sr.rows_sha256,
                "sql_sha256": sr.sql_sha256,
                "status": sr.status,
            }
        )
    )


@dataclass
class _PreparedSubQuery:
    index: int
    sub: FederatedSubQuery
    dialect: str
    concept: OKFConcept | None = None
    ossie_model: OssieModel | None = None
    backend: WarehouseBackend | None = None
    compiled_sql: str | None = None
    params: list[Any] | None = None
    effective_group_by: tuple[str, ...] = ()
    status: DecisionStatus = "VERIFIED"
    reason: str | None = None


class FederatedTrustEngine:
    """Cross-domain federated semantic query planner & executor under one Merkle receipt."""

    def __init__(
        self,
        repo_root: Path,
        backends: dict[str, WarehouseBackend] | WarehouseBackendRegistry | None = None,
        *,
        ledger: ReceiptLedger | None = None,
        telemetry: SemanticTelemetry | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        if backends is None:
            self.registry = WarehouseBackendRegistry.from_env()
        elif isinstance(backends, WarehouseBackendRegistry):
            self.registry = backends
        else:
            self.registry = WarehouseBackendRegistry(backends)
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self.telemetry = telemetry if telemetry is not None else SemanticTelemetry()

    def load_catalog(self) -> dict[str, OKFConcept]:
        return load_okf_catalog(self.repo_root)

    def execute(self, request: FederatedQueryRequest) -> FederatedQueryDecision:
        t0 = time.perf_counter()
        policy_checks: list[str] = []

        # 1. Request shape validation
        if not request.sub_queries:
            reason = "At least one sub_query is required."
            policy_checks.append("federated_request:EMPTY_SUB_QUERIES")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=reason,
                rows=[],
                sub_receipts=[],
                policy_checks=policy_checks,
                abstention_or_denial_reason=reason,
                t0=t0,
            )

        if len(request.sub_queries) > 1 and not request.join_keys:
            reason = "join_keys must be non-empty when federating multiple sub_queries."
            policy_checks.append("federated_request:EMPTY_JOIN_KEYS")
            return self._record_and_build(
                status="ABSTAINED",
                request=request,
                summary=reason,
                rows=[],
                sub_receipts=[],
                policy_checks=policy_checks,
                abstention_or_denial_reason=reason,
                t0=t0,
            )

        catalog = self.load_catalog()

        # 2. Preflight ALL sub-queries before executing or returning merged rows
        prepared: list[_PreparedSubQuery] = []
        for idx, sub in enumerate(request.sub_queries):
            dialect_norm = sub.dialect.strip().lower()
            prep = _PreparedSubQuery(index=idx, sub=sub, dialect=dialect_norm)

            if sub.concept_id not in catalog:
                prep.status = "ABSTAINED"
                prep.reason = (
                    f"Unattested concept '{sub.concept_id}': no OKF policy exists in catalog."
                )
                policy_checks.append(f"sub[{idx}].okf_catalog:MISS({sub.concept_id})")
                prepared.append(prep)
                continue

            concept = catalog[sub.concept_id]
            prep.concept = concept
            policy_checks.append(f"sub[{idx}].okf_catalog:HIT({concept.concept_id})")

            sub_req = QueryRequest(
                principal=request.principal,
                concept_id=sub.concept_id,
                group_by=sub.group_by,
                filters=sub.filters,
                requested_fields=sub.requested_fields,
                traceparent=request.traceparent,
                requested_epistemic_label=sub.requested_epistemic_label,
            )
            allowed, auth_checks, deny_reason = check_authority_and_boundaries(concept, sub_req)
            policy_checks.extend(f"sub[{idx}].{chk}" for chk in auth_checks)
            if not allowed:
                prep.status = "DENIED"
                prep.reason = deny_reason or f"Request denied by OKF policy '{concept.concept_id}'."
                prepared.append(prep)
                continue

            att_check, ossie_model = verify_attestation(concept, self.repo_root)
            prep.ossie_model = ossie_model
            if not att_check.verified or ossie_model is None:
                prep.status = "DRIFT_BLOCKED"
                prep.reason = att_check.reason
                policy_checks.append(f"sub[{idx}].sha256_attestation:DRIFT_BLOCKED")
                prepared.append(prep)
                continue
            policy_checks.append(
                f"sub[{idx}].sha256_attestation:VERIFIED({att_check.actual_sha256[:12]})"
            )

            missing_join_keys = [k for k in request.join_keys if k not in ossie_model.dimensions]
            if missing_join_keys:
                prep.status = "ABSTAINED"
                prep.reason = (
                    f"Join key(s) {missing_join_keys} not declared in Ossie model "
                    f"'{ossie_model.model_name}' for '{concept.concept_id}'."
                )
                policy_checks.append(f"sub[{idx}].join_keys:MISSING({missing_join_keys})")
                prepared.append(prep)
                continue

            if not self.registry.has(dialect_norm):
                prep.status = "ABSTAINED"
                prep.reason = f"No warehouse backend registered for dialect '{sub.dialect}'."
                policy_checks.append(f"sub[{idx}].backend:MISSING({dialect_norm})")
                prepared.append(prep)
                continue
            prep.backend = self.registry.get(dialect_norm)

            # Auto-inject missing join_keys into effective group_by
            effective_group_by = tuple(sub.group_by) + tuple(
                k for k in request.join_keys if k not in sub.group_by
            )
            prep.effective_group_by = effective_group_by

            try:
                sql, params = compile_ossie_sql(
                    model=ossie_model,
                    metric_name=concept.ossie_metric,
                    principal=request.principal,
                    group_by=effective_group_by,
                    filters=sub.filters,
                    dialect=dialect_norm,
                )
                prep.compiled_sql = sql
                prep.params = params
            except PermissionError as exc:
                prep.status = "DENIED"
                prep.reason = str(exc)
                policy_checks.append(f"sub[{idx}].rls_compile:DENY")
            except ValueError as exc:
                prep.status = "ABSTAINED"
                prep.reason = f"Cannot compile query safely: {exc}"
                policy_checks.append(f"sub[{idx}].ossie_compile:ABSTAIN")

            prepared.append(prep)

        preflight_failures = [p for p in prepared if p.status != "VERIFIED"]
        if preflight_failures:
            worst = max(preflight_failures, key=lambda p: _STATUS_PRECEDENCE[p.status])
            fail_receipts = [self._build_preflight_receipt(p) for p in prepared]
            return self._record_and_build(
                status=worst.status,
                request=request,
                summary=worst.reason or f"Federated query failed preflight ({worst.status}).",
                rows=[],
                sub_receipts=fail_receipts,
                policy_checks=policy_checks,
                abstention_or_denial_reason=worst.reason,
                t0=t0,
            )

        # 3. Execute all preflight-verified sub-queries
        allow_cross = request.principal.role == "executive" and request.principal.allow_cross_org
        sub_receipts: list[SubQueryExecutionReceipt] = []
        exec_failures: list[tuple[DecisionStatus, str]] = []

        for prep in prepared:
            assert prep.concept is not None
            assert prep.ossie_model is not None
            assert prep.backend is not None
            assert prep.compiled_sql is not None
            assert prep.params is not None

            exec_mode_raw = getattr(prep.backend, "execution_mode", "simulator")
            exec_mode: str = "live" if exec_mode_raw == "live" else "simulator"
            sql_sha = sha256_hex(prep.compiled_sql.encode("utf-8"))

            try:
                raw_rows = prep.backend.execute_query(
                    prep.compiled_sql,
                    prep.params,
                    org_id=request.principal.org_id,
                    allow_cross_org=allow_cross,
                )
                exec_mode = "live" if getattr(prep.backend, "execution_mode", exec_mode) == "live" else "simulator"
            except PermissionError as exc:
                msg = str(exc)
                policy_checks.append(f"sub[{prep.index}].execute:DENY")
                exec_failures.append(("DENIED", msg))
                sub_receipts.append(
                    SubQueryExecutionReceipt(
                        concept_id=prep.concept.concept_id,
                        dialect=prep.dialect,
                        execution_mode=exec_mode,  # type: ignore[arg-type]
                        status="DENIED",
                        okf_sha256=prep.concept.doc_sha256,
                        ossie_sha256=prep.ossie_model.actual_sha256,
                        sql_sha256=sql_sha,
                        compiled_sql=prep.compiled_sql,
                        row_count=0,
                        rows_sha256=sha256_hex(canonical_json_bytes([])),
                        rows=[],
                    )
                )
                continue

            latest_ts: str | None = None
            clean_rows: list[dict[str, Any]] = []
            for row in raw_rows:
                row_copy = dict(row)
                ts = row_copy.pop("latest_updated_at", None)
                if ts and (latest_ts is None or str(ts) > latest_ts):
                    latest_ts = str(ts)
                clean_rows.append(row_copy)

            metric_name = prep.concept.ossie_metric
            metric_values = [r.get(metric_name) for r in clean_rows]
            if not clean_rows or all(v is None for v in metric_values):
                reason = (
                    f"No matching posted/active records for '{prep.concept.concept_id}' "
                    f"on dialect '{prep.dialect}'."
                )
                policy_checks.append(f"sub[{prep.index}].data_coverage:EMPTY")
                exec_failures.append(("ABSTAINED", reason))
                sub_receipts.append(
                    SubQueryExecutionReceipt(
                        concept_id=prep.concept.concept_id,
                        dialect=prep.dialect,
                        execution_mode=exec_mode,  # type: ignore[arg-type]
                        status="ABSTAINED",
                        okf_sha256=prep.concept.doc_sha256,
                        ossie_sha256=prep.ossie_model.actual_sha256,
                        sql_sha256=sql_sha,
                        compiled_sql=prep.compiled_sql,
                        row_count=0,
                        rows_sha256=sha256_hex(canonical_json_bytes([])),
                        rows=[],
                    )
                )
                continue

            fresh_ok, fresh_note = check_freshness_sla(latest_ts, prep.concept.max_staleness_hours)
            if not fresh_ok:
                policy_checks.append(f"sub[{prep.index}].freshness:STALE_ABSTAIN")
                exec_failures.append(("ABSTAINED", fresh_note))
                sub_receipts.append(
                    SubQueryExecutionReceipt(
                        concept_id=prep.concept.concept_id,
                        dialect=prep.dialect,
                        execution_mode=exec_mode,  # type: ignore[arg-type]
                        status="ABSTAINED",
                        okf_sha256=prep.concept.doc_sha256,
                        ossie_sha256=prep.ossie_model.actual_sha256,
                        sql_sha256=sql_sha,
                        compiled_sql=prep.compiled_sql,
                        row_count=0,
                        rows_sha256=sha256_hex(canonical_json_bytes([])),
                        rows=[],
                    )
                )
                continue

            policy_checks.append(f"sub[{prep.index}].{fresh_note}")
            rows_sha = sha256_hex(canonical_json_bytes(clean_rows))
            sub_receipts.append(
                SubQueryExecutionReceipt(
                    concept_id=prep.concept.concept_id,
                    dialect=prep.dialect,
                    execution_mode=exec_mode,  # type: ignore[arg-type]
                    status="VERIFIED",
                    okf_sha256=prep.concept.doc_sha256,
                    ossie_sha256=prep.ossie_model.actual_sha256,
                    sql_sha256=sql_sha,
                    compiled_sql=prep.compiled_sql,
                    row_count=len(clean_rows),
                    rows_sha256=rows_sha,
                    rows=clean_rows,
                )
            )

        if exec_failures:
            worst_status, worst_reason = max(
                exec_failures, key=lambda pair: _STATUS_PRECEDENCE[pair[0]]
            )
            return self._record_and_build(
                status=worst_status,
                request=request,
                summary=worst_reason,
                rows=[],
                sub_receipts=sub_receipts,
                policy_checks=policy_checks,
                abstention_or_denial_reason=worst_reason,
                t0=t0,
            )

        # 4. Deterministic relational join across sub_receipts
        joined_rows = self._join_sub_results(prepared, sub_receipts, request)
        concept_labels = [
            f"{sr.concept_id}@{sr.dialect}({sr.execution_mode})" for sr in sub_receipts
        ]
        summary = (
            f"Verified federated {request.join_type} JOIN across {len(sub_receipts)} attested "
            f"domain queries [{', '.join(concept_labels)}] on join_keys={list(request.join_keys)}."
        )
        return self._record_and_build(
            status="VERIFIED",
            request=request,
            summary=summary,
            rows=joined_rows,
            sub_receipts=sub_receipts,
            policy_checks=policy_checks,
            abstention_or_denial_reason=None,
            t0=t0,
        )

    def _build_preflight_receipt(self, prep: _PreparedSubQuery) -> SubQueryExecutionReceipt:
        exec_mode: str = "simulator"
        if prep.backend is not None:
            exec_mode = (
                "live" if getattr(prep.backend, "execution_mode", "simulator") == "live" else "simulator"
            )
        sql_sha = (
            sha256_hex(prep.compiled_sql.encode("utf-8")) if prep.compiled_sql is not None else None
        )
        return SubQueryExecutionReceipt(
            concept_id=prep.sub.concept_id,
            dialect=prep.dialect,
            execution_mode=exec_mode,  # type: ignore[arg-type]
            status=prep.status,
            okf_sha256=prep.concept.doc_sha256 if prep.concept is not None else None,
            ossie_sha256=prep.ossie_model.actual_sha256 if prep.ossie_model is not None else None,
            sql_sha256=sql_sha,
            compiled_sql=prep.compiled_sql,
            row_count=0,
            rows_sha256=sha256_hex(canonical_json_bytes([])),
            rows=[],
        )

    def _join_sub_results(
        self,
        prepared: list[_PreparedSubQuery],
        sub_receipts: list[SubQueryExecutionReceipt],
        request: FederatedQueryRequest,
    ) -> list[dict[str, Any]]:
        join_keys = request.join_keys
        join_key_set = set(join_keys)

        metric_counts = Counter(
            prep.concept.ossie_metric for prep in prepared if prep.concept is not None
        )
        non_join_dim_counts: Counter[str] = Counter()
        for prep in prepared:
            for dim in prep.effective_group_by:
                if dim not in join_key_set:
                    non_join_dim_counts[dim] += 1

        # Build column mapping for each sub-query
        mapped_tables: list[tuple[list[str], list[dict[str, Any]]]] = []
        for prep, sr in zip(prepared, sub_receipts):
            assert prep.concept is not None
            alias = prep.sub.alias or prep.concept.concept_id
            metric_name = prep.concept.ossie_metric

            col_map: dict[str, str] = {}
            for k in join_keys:
                col_map[k] = k
            for dim in prep.effective_group_by:
                if dim in join_key_set:
                    continue
                if prep.sub.alias or non_join_dim_counts[dim] > 1:
                    col_map[dim] = f"{alias}__{dim}"
                else:
                    col_map[dim] = dim

            if prep.sub.alias or metric_counts[metric_name] > 1:
                col_map[metric_name] = f"{alias}__{metric_name}"
            else:
                col_map[metric_name] = metric_name

            non_join_out_cols = [v for k, v in col_map.items() if k not in join_key_set]
            remapped_rows: list[dict[str, Any]] = []
            for row in sr.rows:
                out_row: dict[str, Any] = {}
                for src_col, dst_col in col_map.items():
                    out_row[dst_col] = row.get(src_col)
                remapped_rows.append(out_row)

            mapped_tables.append((non_join_out_cols, remapped_rows))

        if not mapped_tables:
            return []

        current_rows = [dict(r) for r in mapped_tables[0][1]]
        for non_join_cols, right_rows in mapped_tables[1:]:
            right_index: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
            for rrow in right_rows:
                key = tuple(rrow.get(k) for k in join_keys)
                right_index[key].append(rrow)

            next_rows: list[dict[str, Any]] = []
            for lrow in current_rows:
                key = tuple(lrow.get(k) for k in join_keys)
                matches = right_index.get(key, [])
                if matches:
                    for rrow in matches:
                        combined = dict(lrow)
                        for col in non_join_cols:
                            combined[col] = rrow.get(col)
                        next_rows.append(combined)
                elif request.join_type == "LEFT":
                    combined = dict(lrow)
                    for col in non_join_cols:
                        combined[col] = None
                    next_rows.append(combined)
            current_rows = next_rows

        if join_keys:
            current_rows.sort(key=lambda r: tuple("" if r.get(k) is None else str(r.get(k)) for k in join_keys))
        return current_rows

    def _record_and_build(
        self,
        *,
        status: DecisionStatus,
        request: FederatedQueryRequest,
        summary: str,
        rows: list[dict[str, Any]],
        sub_receipts: list[SubQueryExecutionReceipt],
        policy_checks: list[str],
        abstention_or_denial_reason: str | None,
        t0: float,
    ) -> FederatedQueryDecision:
        leaf_digests = [_sub_receipt_leaf_digest(sr) for sr in sub_receipts]
        federated_merkle_root = _compute_merkle_root(leaf_digests)

        idx, receipt_hash = self.ledger.append(
            {
                "event": "federated_query",
                "status": status,
                "principal_user": request.principal.user_id,
                "principal_role": request.principal.role,
                "principal_org": request.principal.org_id,
                "traceparent": request.traceparent,
                "join_keys": list(request.join_keys),
                "join_type": request.join_type,
                "federated_merkle_root": federated_merkle_root,
                "sub_receipts": [
                    {
                        "concept_id": sr.concept_id,
                        "dialect": sr.dialect,
                        "execution_mode": sr.execution_mode,
                        "status": sr.status,
                        "okf_sha256": sr.okf_sha256,
                        "ossie_sha256": sr.ossie_sha256,
                        "sql_sha256": sr.sql_sha256,
                        "row_count": sr.row_count,
                        "rows_sha256": sr.rows_sha256,
                    }
                    for sr in sub_receipts
                ],
                "policy_checks": policy_checks,
                "row_count": len(rows),
                "autonomous_action_executed": False,
            }
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        concept_label = (
            "+".join(sq.concept_id for sq in request.sub_queries) if request.sub_queries else "federated.empty"
        )
        self.telemetry.record_decision(
            status=str(status),
            concept_id=concept_label,
            latency_ms=latency_ms,
            traceparent=request.traceparent,
            policy_checks=policy_checks,
        )

        return FederatedQueryDecision(
            status=status,
            summary=summary,
            rows=rows,
            sub_receipts=sub_receipts,
            federated_merkle_root=federated_merkle_root,
            receipt_hash=receipt_hash,
            receipt_index=idx,
            policy_checks=policy_checks,
            abstention_or_denial_reason=abstention_or_denial_reason,
        )
