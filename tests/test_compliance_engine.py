from __future__ import annotations

import copy
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from semantic_trust_plane.action_contracts import (
    ActionContractManager,
    ActionPrecondition,
    InMemoryActionTargetConnector,
)
from semantic_trust_plane.compliance_engine import (
    ALL_FRAMEWORKS,
    COMPLIANCE_BUNDLE_SCHEMA,
    COMPLIANCE_MATRIX_SCHEMA,
    COMPLIANCE_PROVENANCE_SCHEMA,
    ComplianceEngine,
    _compute_framework_matrix_sha256,
    verify_compliance_bundle,
)
from semantic_trust_plane.crypto_provenance import CosignAttestor, Ed25519KeyPair, canonical_json_bytes, sha256_hex
from semantic_trust_plane.delegation import DelegationManager
from semantic_trust_plane.engine import SemanticTrustEngine
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.models import Principal, QueryRequest
from semantic_trust_plane.overrides import OverrideGovernanceQueue
from semantic_trust_plane.warehouse import init_warehouse

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_workspace(tmp_path: Path, name: str = "ws") -> Path:
    dest = tmp_path / name
    shutil.copytree(REPO_ROOT / "okf", dest / "okf")
    shutil.copytree(REPO_ROOT / "ossie", dest / "ossie")
    return dest


def _seed_clinical_concept(ws: Path, *, with_phi_filter: bool = True) -> None:
    (ws / "okf" / "clinical").mkdir(parents=True, exist_ok=True)
    ossie_rel = "ossie/clinical_kpis.yaml"
    filter_block = (
        "default_filters:\n"
        "  - name: safe_harbor_phi_redacted\n"
        "    sql: \"phi_redacted = 1\"\n"
        if with_phi_filter
        else "default_filters: []\n"
    )
    ossie_yaml = (
        'version: "1.0"\n'
        'standard: "apache-ossie"\n'
        "model: clinical_kpis\n"
        "domain: clinical\n"
        "owner: clinical-lead\n"
        "base_table: fact_clinical_triage\n"
        "freshness_column: updated_at\n"
        "dimensions:\n"
        "  org_id:\n"
        "    sql: org_id\n"
        "    rls_key: true\n"
        "    allowed_values: [org-us, org-eu]\n"
        f"{filter_block}"
        "metrics:\n"
        "  escalation_rate:\n"
        "    sql: \"AVG(escalated)\"\n"
        "    type: number\n"
    )
    ossie_path = ws / ossie_rel
    ossie_path.write_text(ossie_yaml, encoding="utf-8")

    from semantic_trust_plane.okf_loader import canonical_sha256

    ossie_sha = canonical_sha256(ossie_path)
    okf_md = (
        "---\n"
        "id: concept.clinical_escalation\n"
        "title: Clinical Escalation Rate\n"
        "domain: clinical\n"
        "owner: clinical-lead\n"
        f"ossie_model: {ossie_rel}\n"
        "ossie_metric: escalation_rate\n"
        f"attestation_sha256: {ossie_sha}\n"
        "allowed_roles: [clinician, executive]\n"
        "forbidden_fields: [mrn, ssn, dob, patient_name]\n"
        "max_staleness_hours: 24\n"
        "epistemic_class: synthetic\n"
        "execution_boundary: hitl_signed_action\n"
        "---\n\n"
        "# Clinical Escalation Rate\n\n"
        "HIPAA Safe Harbor de-identified clinical escalation KPI.\n"
    )
    (ws / "okf" / "clinical" / "clinical_escalation.md").write_text(okf_md, encoding="utf-8")


def test_evaluate_matrix_all_five_frameworks_verdicts_pointers_and_hashes(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    engine = ComplianceEngine(ws)
    snapshot = engine.evaluate_matrix()

    assert snapshot.schema == COMPLIANCE_MATRIX_SCHEMA
    assert set(snapshot.frameworks.keys()) == set(ALL_FRAMEWORKS)
    assert snapshot.ledger_verified is True
    assert len(snapshot.merkle_root) == 64

    expected_controls = {
        "eu_ai_act": {"EU-AIA-ART9", "EU-AIA-ART10", "EU-AIA-ART12", "EU-AIA-ART14", "EU-AIA-ART15"},
        "soc2_type2": {"SOC2-CC6.1", "SOC2-CC6.7", "SOC2-CC7.1", "SOC2-CC7.2", "SOC2-CC8.1"},
        "hipaa_safe_harbor": {
            "HIPAA-164.514-B2-FIELDS",
            "HIPAA-164.514-B2-FILTER",
            "HIPAA-164.514-B2-DEID",
            "HIPAA-164.514-B2-AUDIT",
        },
        "cfr_part_11": {"CFR11-11.10A", "CFR11-11.10E", "CFR11-11.50", "CFR11-11.70", "CFR11-NON-AUTO"},
        "iso_42001": {"ISO42001-A5", "ISO42001-A6", "ISO42001-A8", "ISO42001-A9", "ISO42001-A10"},
    }

    for fw_id, expected_ids in expected_controls.items():
        rep = snapshot.frameworks[fw_id]  # type: ignore[index]
        assert {c.control_id for c in rep.controls} == expected_ids
        recomputed = _compute_framework_matrix_sha256(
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
        assert rep.matrix_sha256 == recomputed
        for ctrl in rep.controls:
            assert ctrl.verdict in ("PASS", "GAP", "NOT_APPLICABLE")
            for ptr in ctrl.evidence_pointers:
                assert len(ptr.sha256) == 64

    # Pure finance/supply-chain workspace has no clinical concepts or clinical_evidence -> DEID is NOT_APPLICABLE
    hipaa = snapshot.frameworks["hipaa_safe_harbor"]
    deid_ctrl = next(c for c in hipaa.controls if c.control_id == "HIPAA-164.514-B2-DEID")
    assert deid_ctrl.verdict == "NOT_APPLICABLE"
    assert snapshot.overall_status == "COMPLIANT"
    assert snapshot.total_gaps == 0

    # Framework subsetting & unknown framework validation
    sub = engine.evaluate_matrix(frameworks=["eu_ai_act", "cfr_part_11"])
    assert list(sub.frameworks.keys()) == ["eu_ai_act", "cfr_part_11"]
    with pytest.raises(ValueError, match="Unknown regulatory framework"):
        engine.evaluate_matrix(frameworks=["unknown_fw"])  # type: ignore[list-item]


def test_certify_bundle_dossier_provenance_and_offline_verification(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    ledger = ReceiptLedger()
    signer = Ed25519KeyPair.generate(key_id="phase6-test-auditor")
    engine = ComplianceEngine(ws, ledger=ledger, signer=signer)

    bundle = engine.certify(include_tee=True, include_html_dossier=True)
    assert bundle.schema == COMPLIANCE_BUNDLE_SCHEMA
    assert bundle.bundle_id.startswith("COMP-")
    assert bundle.html_dossier_included is True
    assert bundle.auditor_dossier_html
    assert bundle.bundle_id in bundle.auditor_dossier_html
    assert bundle.merkle_root in bundle.auditor_dossier_html
    assert "http://" not in bundle.auditor_dossier_html.lower()
    assert "https://" not in bundle.auditor_dossier_html.lower()

    assert bundle.provenance["schema"] == COMPLIANCE_PROVENANCE_SCHEMA
    assert bundle.provenance["ed25519"]["key_id"] == "phase6-test-auditor"
    assert "cosign" in bundle.provenance
    assert "tee" in bundle.provenance

    # Verify certification receipt was chained with autonomous_action_executed=False
    last_entry = ledger.entries[-1]
    assert last_entry["payload"]["event"] == "compliance_certification_issued"
    assert last_entry["payload"]["bundle_id"] == bundle.bundle_id
    assert last_entry["payload"]["autonomous_action_executed"] is False
    assert bundle.certification_receipt_hash == last_entry["entry_hash"]

    # Offline verification passes
    res = verify_compliance_bundle(bundle.to_dict(), require_provenance=True, verify_html_zero_cdn=True)
    assert res.valid is True
    assert res.status == "VERIFIED"
    assert res.ed25519_verified is True
    assert res.cosign_verified is True
    assert res.merkle_verified is True
    assert res.dossier_sha256_verified is True
    assert res.zero_cdn_verified is True

    # Also verify include_html_dossier=False works cleanly
    bundle_no_html = engine.certify(include_html_dossier=False)
    assert bundle_no_html.html_dossier_included is False
    assert bundle_no_html.auditor_dossier_html == ""
    res_no_html = verify_compliance_bundle(bundle_no_html)
    assert res_no_html.valid is True
    assert res_no_html.status == "VERIFIED"


def test_verify_compliance_bundle_tamper_signature_cdn_and_ledger_bundle(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    ledger = ReceiptLedger()
    engine = ComplianceEngine(ws, ledger=ledger)
    bundle = engine.certify(include_tee=True, include_html_dossier=True).to_dict()

    # 1. Tampered control inside matrix -> TAMPERED (matrix_sha256 mismatch)
    t_matrix = copy.deepcopy(bundle)
    t_matrix["matrix"]["frameworks"]["eu_ai_act"]["controls"][0]["rationale"] = "TAMPERED"
    r1 = verify_compliance_bundle(t_matrix)
    assert r1.valid is False
    assert r1.status == "TAMPERED"

    # 2. Tampered top-level evidence_digests -> TAMPERED (bundle_sha256 mismatch)
    t_bundle = copy.deepcopy(bundle)
    t_bundle["evidence_digests"]["tamper"] = "f" * 64
    r2 = verify_compliance_bundle(t_bundle)
    assert r2.valid is False
    assert r2.status == "TAMPERED"

    # 3. Invalid Ed25519 signature -> INVALID_SIGNATURE
    t_ed = copy.deepcopy(bundle)
    t_ed["provenance"]["ed25519"]["signature_b64"] = "AAAA"
    r3 = verify_compliance_bundle(t_ed)
    assert r3.valid is False
    assert r3.status == "INVALID_SIGNATURE"

    # 4. Missing Cosign block when require_provenance=True -> INVALID_SIGNATURE
    t_cos = copy.deepcopy(bundle)
    del t_cos["provenance"]["cosign"]
    r4 = verify_compliance_bundle(t_cos, require_provenance=True)
    assert r4.valid is False
    assert r4.status == "INVALID_SIGNATURE"

    # 5. Stripped auditor_dossier_html when html_dossier_included=True -> TAMPERED
    t_strip = copy.deepcopy(bundle)
    t_strip["auditor_dossier_html"] = ""
    r5 = verify_compliance_bundle(t_strip)
    assert r5.valid is False
    assert r5.status == "TAMPERED"

    # 6. External CDN injection in HTML (even if hashes were recomputed) -> TAMPERED, zero_cdn_verified=False
    t_cdn = copy.deepcopy(bundle)
    evil_html = t_cdn["auditor_dossier_html"].replace(
        "</body>",
        '<script src="https://cdn.example.com/tracker.js"></script></body>',
    )
    t_cdn["auditor_dossier_html"] = evil_html
    t_cdn["dossier_sha256"] = sha256_hex(evil_html.encode("utf-8"))
    # Re-sign bundle_core so only zero_cdn check catches it
    bundle_core = {
        "schema": t_cdn["schema"],
        "bundle_id": t_cdn["bundle_id"],
        "generated_utc": t_cdn["generated_utc"],
        "repo_root": t_cdn["repo_root"],
        "frameworks_evaluated": t_cdn["frameworks_evaluated"],
        "matrix": t_cdn["matrix"],
        "evidence_digests": t_cdn["evidence_digests"],
        "okf_attestations": t_cdn["okf_attestations"],
        "merkle_root": t_cdn["merkle_root"],
        "ledger_entry_count": t_cdn["ledger_entry_count"],
        "html_dossier_included": t_cdn["html_dossier_included"],
        "dossier_sha256": t_cdn["dossier_sha256"],
    }
    new_bsha = sha256_hex(canonical_json_bytes(bundle_core))
    t_cdn["bundle_sha256"] = new_bsha
    import base64

    signed_bytes = canonical_json_bytes(
        {
            "bundle_id": t_cdn["bundle_id"],
            "bundle_sha256": new_bsha,
            "merkle_root": t_cdn["merkle_root"],
            "schema": COMPLIANCE_BUNDLE_SCHEMA,
        }
    )
    t_cdn["provenance"]["ed25519"]["signed_payload_sha256"] = sha256_hex(signed_bytes)
    t_cdn["provenance"]["ed25519"]["signature_b64"] = base64.b64encode(
        engine.signer.sign(signed_bytes)
    ).decode("ascii")
    t_cdn["provenance"]["cosign"] = engine.cosign_attestor.attest_bundle(
        merkle_root=new_bsha,
        entry_count=t_cdn["ledger_entry_count"],
        okf_attestations=t_cdn["okf_attestations"],
        signer=engine.signer,
    )
    atts = t_cdn["okf_attestations"]
    okf_shas = sorted({str(a["okf_sha256"]) for a in atts if a.get("okf_sha256")})
    ossie_shas = sorted({str(a["ossie_sha256"]) for a in atts if a.get("ossie_sha256")})
    from semantic_trust_plane.crypto_provenance import TEEAttestor

    t_cdn["provenance"]["tee"] = TEEAttestor(mode="simulator").bind_proof(
        merkle_root=new_bsha, okf_sha256s=okf_shas, ossie_sha256s=ossie_shas
    )
    r6 = verify_compliance_bundle(t_cdn, verify_html_zero_cdn=True)
    assert r6.valid is False
    assert r6.status == "TAMPERED"
    assert r6.zero_cdn_verified is False

    # 7. Attached ledger_bundle verification (matching vs mismatched merkle_root)
    lb = ledger.export_audit_bundle()
    with_lb = copy.deepcopy(bundle)
    with_lb["ledger_bundle"] = lb
    r7_ok = verify_compliance_bundle(with_lb)
    assert r7_ok.valid is True
    assert "ledger_bundle:OK" in r7_ok.checks

    bad_lb = copy.deepcopy(with_lb)
    bad_lb["ledger_bundle"]["merkle_root"] = "0" * 64
    r7_bad = verify_compliance_bundle(bad_lb)
    assert r7_bad.valid is False
    assert r7_bad.status == "TAMPERED"

    # 8. Malformed inputs
    assert verify_compliance_bundle({"schema": "wrong"}).status == "MALFORMED"
    assert verify_compliance_bundle("not-a-dict").status == "MALFORMED"  # type: ignore[arg-type]


def test_cfr11_three_source_signatures_and_tamper_gaps(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    ledger = ReceiptLedger()
    conn = init_warehouse(":memory:")
    trust_engine = SemanticTrustEngine(ws, conn, ledger=ledger)
    q_dec = trust_engine.execute(
        QueryRequest(
            principal=Principal(user_id="bob", role="supply_chain_ops", org_id="org-us"),
            concept_id="concept.inventory_at_risk",
        )
    )
    assert q_dec.status == "VERIFIED"

    connector = InMemoryActionTargetConnector()
    connector.seed_state("erp", "RES-1", {"replenishment_status": "NONE"})
    action_mgr = ActionContractManager(ws, ledger, connector=connector)
    contract = action_mgr.draft(
        principal=Principal(user_id="bob", role="supply_chain_ops", org_id="org-us"),
        concept_id="concept.inventory_at_risk",
        action_type="issue_replenishment_po",
        target_system="erp",
        target_resource_id="RES-1",
        read_receipt_hash=q_dec.receipt_hash,
        proposed_changes={"replenishment_status": "EXPEDITED"},
        preconditions=[ActionPrecondition(field="replenishment_status", op="==", value="NONE")],
        required_quorum=1,
        required_roles=("supply_chain_director",),
        rationale="Expedite inventory replenishment after verified risk review.",
    )
    action_mgr.sign(
        contract.contract_id,
        signer_id="dir-1",
        signer_role="supply_chain_director",
        org_id="org-us",
        approve=True,
        meaning="Director verified inventory at risk and approved replenishment PO.",
    )

    override_q = OverrideGovernanceQueue(ledger)
    prop = override_q.submit(
        kind="policy_override",
        concept_id="concept.inventory_at_risk",
        receipt_hash=q_dec.receipt_hash,
        proposed_by="bob",
        summary="Clarify inventory risk threshold classification.",
        rationale="Threshold classification aligned with supply chain director memo.",
    )
    override_q.review(
        proposal_id=prop.proposal_id,
        reviewer_id="dir-1",
        reviewer_role="supply_chain_director",
        approve=True,
        meaning="Approved inventory threshold classification policy override per memo.",
    )

    valid_clin_ev: dict[str, Any] = {
        "vault_valid": True,
        "signatures_valid": True,
        "safe_harbor_compliant": True,
        "non_autonomous_enforced": True,
        "signatures": [
            {
                "signer_id": "MD-4410",
                "signer_role": "Attending Physician",
                "signed_at_utc": datetime.now(UTC).isoformat(),
                "signature_meaning": "Attending reviewed Safe Harbor note and signed off.",
                "record_hash": "a" * 64,
                "signature_hmac": "b" * 64,
            }
        ],
    }

    comp_engine = ComplianceEngine(
        ws,
        ledger=ledger,
        override_queue=override_q,
        action_manager=action_mgr,
        clinical_evidence=valid_clin_ev,
    )
    snap_ok = comp_engine.evaluate_matrix(frameworks=["cfr_part_11"])
    cfr_ok = {c.control_id: c.verdict for c in snap_ok.frameworks["cfr_part_11"].controls}
    assert cfr_ok["CFR11-11.50"] == "PASS"
    assert cfr_ok["CFR11-11.70"] == "PASS"

    # Tamper clinical signature meaning (<10 chars) and missing HMAC -> both 11.50 and 11.70 become GAP
    bad_clin_ev = copy.deepcopy(valid_clin_ev)
    bad_clin_ev["signatures"][0]["signature_meaning"] = "ok"
    bad_clin_ev["signatures"][0]["signature_hmac"] = ""
    snap_bad_clin = comp_engine.evaluate_matrix(
        frameworks=["cfr_part_11"], clinical_evidence=bad_clin_ev
    )
    cfr_bad = {c.control_id: c.verdict for c in snap_bad_clin.frameworks["cfr_part_11"].controls}
    assert cfr_bad["CFR11-11.50"] == "GAP"
    assert cfr_bad["CFR11-11.70"] == "GAP"

    # Tamper OverrideQueue HMAC signature -> 11.70 becomes GAP
    orig_prop = override_q._proposals[prop.proposal_id]
    from dataclasses import replace

    override_q._proposals[prop.proposal_id] = replace(orig_prop, decision_signature="f" * 64)
    snap_bad_hmac = comp_engine.evaluate_matrix(
        frameworks=["cfr_part_11"], clinical_evidence=valid_clin_ev
    )
    cfr_bad_hmac = {c.control_id: c.verdict for c in snap_bad_hmac.frameworks["cfr_part_11"].controls}
    assert cfr_bad_hmac["CFR11-11.70"] == "GAP"

    conn.close()


def test_soc2_cc67_delegation_chain_reconstruction_and_cc71_unscanned_drift(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    ledger = ReceiptLedger()
    del_mgr = DelegationManager(ledger=ledger)

    root_tok, root_chain = del_mgr.issue_root_token(
        issuer_id="exec-1",
        subject_id="planner-1",
        role="executive",
        org_id="org-us",
        allowed_concepts=["concept.net_revenue"],
        execution_boundary="hitl_signed_action",
        max_calls=2,
        max_depth=2,
    )
    child_tok, _ = del_mgr.attenuate_token(
        root_chain,
        subject_id="worker-1",
        role="finance_analyst",
        execution_boundary="read_only",
        max_calls=1,
    )
    # Revoke child token -> lifecycle control, MUST still PASS SOC2-CC6.7
    del_mgr.revoke_token(child_tok.token_id, reason="routine_rotation")

    comp_engine = ComplianceEngine(ws, ledger=ledger, delegation_manager=del_mgr)
    snap_ok = comp_engine.evaluate_matrix(frameworks=["soc2_type2"])
    soc2_ok = {c.control_id: c.verdict for c in snap_ok.frameworks["soc2_type2"].controls}
    assert soc2_ok["SOC2-CC6.7"] == "PASS"
    assert soc2_ok["SOC2-CC7.1"] == "PASS"

    # Remove root ancestor from _tokens while leaving child -> BROKEN_CHAIN -> SOC2-CC6.7 GAP
    del del_mgr._tokens[root_tok.token_id]
    snap_broken = comp_engine.evaluate_matrix(frameworks=["soc2_type2"])
    soc2_broken = {c.control_id: c.verdict for c in snap_broken.frameworks["soc2_type2"].controls}
    assert soc2_broken["SOC2-CC6.7"] == "GAP"

    # Unscanned drifted workspace (total_scans == 0, Ossie modified without reattestation) -> CC7.1 GAP (no false PASS!)
    ws_drift = _copy_workspace(tmp_path, "ws_drift")
    ossie_file = ws_drift / "ossie" / "finance.yml"
    if not ossie_file.exists():
        ossie_file = next((ws_drift / "ossie").rglob("*.y*ml"))
    ossie_file.write_text(ossie_file.read_text(encoding="utf-8") + "\n# unattested drift\n", encoding="utf-8")

    drift_engine = ComplianceEngine(ws_drift)
    assert drift_engine.sentinel.status()["total_scans"] == 0
    snap_drift = drift_engine.evaluate_matrix(frameworks=["soc2_type2", "eu_ai_act"])
    soc2_drift = {c.control_id: c.verdict for c in snap_drift.frameworks["soc2_type2"].controls}
    assert soc2_drift["SOC2-CC7.1"] == "GAP"
    assert soc2_drift["SOC2-CC8.1"] == "GAP"


def test_hipaa_audit_raw_pii_rejection_and_clinical_deid(tmp_path: Path) -> None:
    ws = _copy_workspace(tmp_path)
    _seed_clinical_concept(ws, with_phi_filter=True)

    # Clinical concept present without clinical_evidence -> HIPAA-164.514-B2-DEID is GAP
    engine_no_clin = ComplianceEngine(ws)
    snap_no_clin = engine_no_clin.evaluate_matrix(frameworks=["hipaa_safe_harbor"])
    verdicts_no_clin = {
        c.control_id: c.verdict for c in snap_no_clin.frameworks["hipaa_safe_harbor"].controls
    }
    assert verdicts_no_clin["HIPAA-164.514-B2-FIELDS"] == "PASS"
    assert verdicts_no_clin["HIPAA-164.514-B2-FILTER"] == "PASS"
    assert verdicts_no_clin["HIPAA-164.514-B2-DEID"] == "GAP"
    assert verdicts_no_clin["HIPAA-164.514-B2-AUDIT"] == "PASS"

    # Supplying verified clinical_evidence turns DEID -> PASS
    snap_with_clin = engine_no_clin.evaluate_matrix(
        frameworks=["hipaa_safe_harbor"],
        clinical_evidence={
            "vault_valid": True,
            "safe_harbor_compliant": True,
            "non_autonomous_enforced": True,
            "signatures_valid": True,
            "signatures": [],
        },
    )
    verdicts_with_clin = {
        c.control_id: c.verdict for c in snap_with_clin.frameworks["hipaa_safe_harbor"].controls
    }
    assert verdicts_with_clin["HIPAA-164.514-B2-DEID"] == "PASS"

    # Raw PII key or SSN pattern in ReceiptLedger triggers HIPAA-164.514-B2-AUDIT GAP
    dirty_ledger = ReceiptLedger()
    dirty_ledger.append({"event": "bad_log", "raw_audio": "sensitive", "note": "SSN 123-45-6789"})
    engine_dirty = ComplianceEngine(ws, ledger=dirty_ledger)
    snap_dirty = engine_dirty.evaluate_matrix(frameworks=["hipaa_safe_harbor"])
    verdicts_dirty = {
        c.control_id: c.verdict for c in snap_dirty.frameworks["hipaa_safe_harbor"].controls
    }
    assert verdicts_dirty["HIPAA-164.514-B2-AUDIT"] == "GAP"


@pytest.mark.parametrize(
    "css_payload",
    [
        "@import url(//evil.cdn/x.css);",
        '@import "//evil.cdn/x.css";',
        "body { background: url(//evil.cdn/x.png); }",
    ],
)
def test_verify_compliance_bundle_rejects_protocol_relative_css_cdn_patterns(
    tmp_path: Path, css_payload: str
) -> None:
    import base64

    ws = _copy_workspace(tmp_path)
    engine = ComplianceEngine(ws)
    bundle = engine.certify(include_html_dossier=True).to_dict()

    evil_html = bundle["auditor_dossier_html"].replace("</style>", f"\n{css_payload}\n</style>")
    bundle["auditor_dossier_html"] = evil_html
    bundle["dossier_sha256"] = sha256_hex(evil_html.encode("utf-8"))

    bundle_core = {
        "schema": bundle["schema"],
        "bundle_id": bundle["bundle_id"],
        "generated_utc": bundle["generated_utc"],
        "repo_root": bundle["repo_root"],
        "frameworks_evaluated": bundle["frameworks_evaluated"],
        "matrix": bundle["matrix"],
        "evidence_digests": bundle["evidence_digests"],
        "okf_attestations": bundle["okf_attestations"],
        "merkle_root": bundle["merkle_root"],
        "ledger_entry_count": bundle["ledger_entry_count"],
        "html_dossier_included": bundle["html_dossier_included"],
        "dossier_sha256": bundle["dossier_sha256"],
    }
    new_bsha = sha256_hex(canonical_json_bytes(bundle_core))
    bundle["bundle_sha256"] = new_bsha
    signed_bytes = canonical_json_bytes(
        {
            "bundle_id": bundle["bundle_id"],
            "bundle_sha256": new_bsha,
            "merkle_root": bundle["merkle_root"],
            "schema": COMPLIANCE_BUNDLE_SCHEMA,
        }
    )
    bundle["provenance"]["ed25519"]["signed_payload_sha256"] = sha256_hex(signed_bytes)
    bundle["provenance"]["ed25519"]["signature_b64"] = base64.b64encode(
        engine.signer.sign(signed_bytes)
    ).decode("ascii")
    bundle["provenance"]["cosign"] = engine.cosign_attestor.attest_bundle(
        merkle_root=new_bsha,
        entry_count=bundle["ledger_entry_count"],
        okf_attestations=bundle["okf_attestations"],
        signer=engine.signer,
    )

    res = verify_compliance_bundle(bundle, require_provenance=True, verify_html_zero_cdn=True)
    assert res.valid is False
    assert res.status == "TAMPERED"
    assert res.zero_cdn_verified is False

