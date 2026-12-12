from __future__ import annotations

from datetime import datetime, timezone

from .models import OKFConcept, Principal, QueryRequest


def check_authority_and_boundaries(
    concept: OKFConcept, request: QueryRequest
) -> tuple[bool, list[str], str | None]:
    """Re-check per-request RBAC, PII/forbidden fields, and cross-org scope."""
    checks: list[str] = []
    principal: Principal = request.principal

    # 1. Per-request RBAC check against OKF allowed_roles
    if principal.role not in concept.allowed_roles:
        checks.append(f"rbac:DENY(role={principal.role}, allowed={list(concept.allowed_roles)})")
        return (
            False,
            checks,
            f"Access denied: role '{principal.role}' is not authorized for '{concept.concept_id}' "
            f"(allowed: {', '.join(concept.allowed_roles)}).",
        )
    checks.append(f"rbac:ALLOW(role={principal.role})")

    # 2. Compliance & PII boundary check
    requested_lower = {f.lower() for f in request.requested_fields} | {
        g.lower() for g in request.group_by
    } | {k.lower() for k in request.filters}
    forbidden_hit = sorted(requested_lower.intersection(concept.forbidden_fields))
    if forbidden_hit:
        checks.append(f"pii_boundary:DENY(fields={forbidden_hit})")
        return (
            False,
            checks,
            f"Compliance boundary violation: OKF policy '{concept.concept_id}' forbids exposing {forbidden_hit}.",
        )
    checks.append("pii_boundary:ALLOW")

    # 3. Cross-org RLS check
    if "org_id" in request.filters:
        requested_org = request.filters["org_id"]
        if requested_org != principal.org_id and not (
            principal.role == "executive" and principal.allow_cross_org
        ):
            checks.append(f"rls:DENY(principal_org={principal.org_id}, requested_org={requested_org})")
            return (
                False,
                checks,
                f"RLS boundary violation: principal '{principal.user_id}' (org={principal.org_id}) "
                f"cannot query org '{requested_org}'.",
            )
    rls_mode = "CROSS_ORG_EXEC" if (principal.role == "executive" and principal.allow_cross_org) else f"SCOPED({principal.org_id})"
    checks.append(f"rls:{rls_mode}")

    # 4. Epistemic boundary guard (SPEC-01 / SPEC-04: never promote simulated/synthetic as measured)
    if request.requested_epistemic_label:
        req_lbl = request.requested_epistemic_label.strip().lower()
        if req_lbl == "measured" and concept.epistemic_class.lower() != "measured":
            checks.append(
                f"epistemic_guard:DENY(requested=measured, actual={concept.epistemic_class})"
            )
            return (
                False,
                checks,
                f"Epistemic boundary violation: concept '{concept.concept_id}' has epistemic_class="
                f"'{concept.epistemic_class}' and cannot be labeled 'measured'.",
            )
        checks.append(f"epistemic_guard:ALLOW({concept.epistemic_class})")

    return True, checks, None


def check_freshness_sla(
    latest_updated_at: str | None, max_staleness_hours: int
) -> tuple[bool, str]:
    """Check whether returned warehouse data satisfies the OKF freshness SLA."""
    if not latest_updated_at:
        return False, "No data rows or freshness timestamp returned."
    dt = datetime.fromisoformat(latest_updated_at)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    age_hours = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
    if age_hours > max_staleness_hours:
        return (
            False,
            f"Data staleness ({age_hours:.1f}h) exceeds OKF max_staleness_hours ({max_staleness_hours}h).",
        )
    return True, f"freshness:OK(age={age_hours:.1f}h <= {max_staleness_hours}h)"
