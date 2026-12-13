from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

from .models import OKFConcept, Principal, QueryRequest


@dataclass(frozen=True)
class NLResolution:
    question: str
    matched_concept_id: str
    confidence: float
    extracted_group_by: tuple[str, ...]
    extracted_filters: dict[str, str]
    extracted_requested_fields: tuple[str, ...]
    extracted_epistemic_label: str | None
    request: QueryRequest


_CONCEPT_HINTS: dict[str, tuple[str, ...]] = {
    "concept.net_revenue": ("net revenue", "revenue", "top-line", "q3 revenue", "sales"),
    "concept.gross_margin": ("gross margin", "margin", "cogs", "profitability"),
    "concept.inventory_at_risk": ("inventory at risk", "inventory", "safety stock", "warehouse", "days of supply"),
    "concept.revenue_o2c_disputes": ("o2c", "dispute", "disputes", "billing dispute"),
    "concept.procurement_duplicate_review": ("duplicate invoice", "duplicate ap", "ap invoice", "procurement"),
    "concept.hr_people_ops_exceptions": ("hr exception", "people ops", "hr policy", "leave policy", "comp band"),
    "concept.it_security_access_review": ("overprivileged", "it access", "admin access", "access review", "iam"),
    "concept.legal_contract_review": ("liability cap", "contract review", "legal contract", "msa"),
    "concept.legal_contract_redline_triage": ("redline", "redlines", "high-risk clause", "redline triage"),
    "concept.silicon_simulated_efficiency": ("silicon", "tops/w", "tops per watt", "chip efficiency", "pre-silicon"),
    "concept.knowledge_base_unique_documents": (
        "knowledge base",
        "knowledge-base",
        "fts5",
        "unique documents",
        "deduplicated",
        "fireflies",
        "trint",
        "onedrive",
    ),
    "concept.notebooklm_hub_synthesized_catalog": (
        "notebooklm",
        "notebook hub",
        "notebooks_master",
        "synthesized notebooks",
        "cleanup_candidate",
        "active-workstream",
    ),
    "concept.nature_topics_reviewed_coverage": (
        "nature topics",
        "nature-topics",
        "coverage-ledger",
        "coverage ledger",
        "deep reviewed",
        "deep_reviewed",
        "scientific reports",
    ),
    "concept.neuroflow_fnirs_eeg_icc": (
        "neuroflow",
        "neuro-foundation",
        "td-fnirs",
        "fnirs",
        "eeg",
        "icc(2,1)",
        "icc",
        "ds006545",
        "brain age",
        "mci roc",
    ),
}

_GROUP_BY_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bby\s+(?:customer\s+)?segment\b", "customer_segment"),
    (r"\bby\s+warehouse\b", "warehouse_code"),
    (r"\bby\s+org(?:anization)?\b", "org_id"),
    (r"\bby\s+region\b", "region"),
    (r"\bby\s+department\b", "department"),
    (r"\bby\s+vendor\b", "vendor_name"),
    (r"\bby\s+contract\s+type\b", "contract_type"),
    (r"\bby\s+chip(?:\s+gen)?\b", "chip_gen"),
    (r"\bby\s+collection\b", "collection"),
    (r"\bby\s+track\b", "track"),
    (r"\bby\s+repo(?:sitory)?\b", "repo"),
    (r"\bby\s+split(?:\s+policy)?\b", "split_policy"),
)

_PII_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\b(?:customer\s+)?emails?\b", "customer_email"),
    (r"\b(?:employee\s+)?ssns?\b|\bsocial\s+security\b", "employee_ssn"),
    (r"\btax\s*ids?\b", "tax_id"),
    (r"\bbank\s+accounts?\b", "bank_account"),
    (r"\bsalar(?:y|ies)\b|\bcompensation\b", "base_salary_usd"),
    (r"\braw_audio_transcript\b|\braw\s+audio\s+transcripts?\b", "raw_audio_transcript"),
    (r"\bunredacted_drive_token\b|\b(?:unredacted\s+)?drive\s+tokens?\b", "unredacted_drive_token"),
    (r"\baccount_cookie\b|\baccount\s+cookies?\b", "account_cookie"),
    (r"\bsession_token\b|\bsession\s+tokens?\b", "session_token"),
    (r"\breviewer_cookie\b|\breviewer\s+cookies?\b", "reviewer_cookie"),
    (r"\braw_pdf_license_key\b|\b(?:raw\s+)?pdf\s+license\s+keys?\b", "raw_pdf_license_key"),
    (r"\bsubject_raw_name\b|\bsubject\s+(?:raw\s+)?names?\b", "subject_raw_name"),
    (r"\bclinical_mrn\b|\bclinical\s+mrns?\b|\bmedical\s+record\s+numbers?\b", "clinical_mrn"),
)


def resolve_nl_question(
    question: str,
    principal: Principal,
    catalog: dict[str, OKFConcept],
    *,
    traceparent: str = "",
) -> NLResolution:
    """Deterministically resolve a plain-English business question into a typed QueryRequest.

    Never generates raw SQL; instead maps intent onto an attested OKF concept and extracts
    group_by, filters, attempted PII fields, and epistemic labels so `authority.py`
    and `ossie_compiler.py` enforce all boundaries fail-closed.
    """
    q_low = question.lower().strip()

    # 1. Score every concept in the loaded OKF catalog
    best_id = "concept.unmatched_nl_query"
    best_score = 0.0
    for cid, concept in catalog.items():
        score = 0.0
        for hint in _CONCEPT_HINTS.get(cid, ()):
            if hint in q_low:
                score += 2.0 + (0.2 * len(hint.split()))
        title_low = concept.title.lower()
        if title_low in q_low:
            score += 3.0
        q_tokens = set(re.findall(r"[a-z0-9_]+", q_low))
        c_tokens = set(re.findall(r"[a-z0-9_]+", f"{concept.title} {concept.domain}".lower()))
        overlap = len(q_tokens & c_tokens)
        score += 0.35 * overlap
        if score > best_score:
            best_score = score
            best_id = cid

    confidence = round(min(0.99, best_score / 4.0), 2) if best_score >= 1.5 else 0.0
    if confidence == 0.0:
        best_id = "concept.unmatched_nl_query"

    # 2. Extract group_by dimensions
    group_by: list[str] = []
    for pat, dim in _GROUP_BY_PATTERNS:
        if re.search(pat, q_low) and dim not in group_by:
            group_by.append(dim)

    # 3. Extract filters (fiscal quarter, org_id)
    filters: dict[str, str] = {}
    qtr = re.search(r"\bq([1-4])(?:[-\s]?(20\d{2}))?\b", q_low)
    if qtr and best_id in {"concept.net_revenue", "concept.gross_margin"}:
        yr = qtr.group(2) or "2026"
        filters["fiscal_quarter"] = f"Q{qtr.group(1)}-{yr}"

    org_match = re.search(r"\b(org-[a-z]{2,8})\b", q_low)
    if org_match:
        filters["org_id"] = org_match.group(1)

    # 4. Extract attempted PII / forbidden fields so authority.py catches and denies them
    requested_fields: list[str] = []
    for pat, field_name in _PII_PATTERNS:
        if re.search(pat, q_low) and field_name not in requested_fields:
            requested_fields.append(field_name)

    # 5. Extract epistemic claim label ("measured" / "measured on silicon")
    epistemic_label: str | None = None
    if re.search(r"\bmeasured(?:\s+on\s+silicon)?\b", q_low):
        epistemic_label = "measured"

    req = QueryRequest(
        principal=principal,
        concept_id=best_id,
        group_by=tuple(group_by),
        filters=filters,
        requested_fields=tuple(requested_fields),
        traceparent=traceparent,
        requested_epistemic_label=epistemic_label,
    )
    return NLResolution(
        question=question,
        matched_concept_id=best_id,
        confidence=confidence,
        extracted_group_by=tuple(group_by),
        extracted_filters=filters,
        extracted_requested_fields=tuple(requested_fields),
        extracted_epistemic_label=epistemic_label,
        request=req,
    )


def resolve_nl_question_with_gemini(
    question: str,
    principal: Principal,
    catalog: dict[str, OKFConcept],
    *,
    traceparent: str = "",
    model: str = "gemini-2.5-flash",
) -> NLResolution:
    """Optional Gemini structured-intent resolver (NEVER generates raw SQL).

    Uses `google-genai` when `GEMINI_API_KEY` is configured and installed; falls back
    deterministically to `resolve_nl_question()` offline or on any API error.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return resolve_nl_question(question, principal, catalog, traceparent=traceparent)
    try:
        from google import genai  # type: ignore[import-not-found]

        client = genai.Client(api_key=api_key)
        catalog_summary = [
            {"id": c.concept_id, "title": c.title, "domain": c.domain}
            for c in catalog.values()
        ]
        prompt = (
            "Map the user question to ONE concept_id from this catalog (or 'concept.unmatched_nl_query'). "
            "Return STRICT JSON with keys: concept_id (str), group_by (list[str]), filters (dict[str,str]), "
            "requested_fields (list[str]), requested_epistemic_label (str|null). Never output SQL.\n"
            f"Catalog: {json.dumps(catalog_summary)}\nQuestion: {question}"
        )
        resp = client.models.generate_content(model=model, contents=prompt)
        parsed = json.loads((resp.text or "").strip().removeprefix("```json").removesuffix("```").strip())
        cid = str(parsed.get("concept_id") or "concept.unmatched_nl_query")
        group_by = tuple(str(x) for x in (parsed.get("group_by") or []))
        filters = {str(k): str(v) for k, v in (parsed.get("filters") or {}).items()}
        req_fields = tuple(str(x) for x in (parsed.get("requested_fields") or []))
        ep_label = parsed.get("requested_epistemic_label")
        req = QueryRequest(
            principal=principal,
            concept_id=cid,
            group_by=group_by,
            filters=filters,
            requested_fields=req_fields,
            traceparent=traceparent,
            requested_epistemic_label=str(ep_label) if ep_label else None,
        )
        return NLResolution(
            question=question,
            matched_concept_id=cid,
            confidence=0.92 if cid in catalog else 0.0,
            extracted_group_by=group_by,
            extracted_filters=filters,
            extracted_requested_fields=req_fields,
            extracted_epistemic_label=str(ep_label) if ep_label else None,
            request=req,
        )
    except Exception:
        return resolve_nl_question(question, principal, catalog, traceparent=traceparent)
