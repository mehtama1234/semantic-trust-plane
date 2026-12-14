"""Cross-anchoring with the TrustPlane Firewall audit log: tamper and gap detection."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane.api import create_app
from semantic_trust_plane.ledger import ReceiptLedger
from semantic_trust_plane.peer_chain import (
    peer_entry_hash,
    record_anchor,
    verify_anchors,
    verify_peer_chain,
)

# A real audit export produced by trustplane-firewall (GET /v1/audit/export).
FIREWALL = json.loads((Path(__file__).parent / "fixtures" / "firewall_audit.json").read_text())["events"]


def test_firewall_export_verifies_with_its_own_hash_rule() -> None:
    result = verify_peer_chain(FIREWALL)
    assert result.valid and result.checked_entries == len(FIREWALL)


def test_anchor_then_verify_links_both_chains() -> None:
    ledger = ReceiptLedger()
    anchor = record_anchor(ledger, FIREWALL)
    assert anchor["peer_head_index"] == FIREWALL[-1]["id"]
    result = verify_anchors(ledger, FIREWALL)
    assert result.valid and result.anchors_checked == 1


def test_tampered_firewall_event_is_detected() -> None:
    ledger = ReceiptLedger()
    record_anchor(ledger, FIREWALL)
    tampered = copy.deepcopy(FIREWALL)
    tampered[0]["summary"] = "edited"
    assert "Tampered" in (verify_peer_chain(tampered).error or "")
    result = verify_anchors(ledger, tampered)
    assert not result.valid and not result.peer_chain_valid


def test_firewall_gap_is_detected() -> None:
    missing_middle = [e for e in FIREWALL if e["id"] != 2]
    assert "Gap" in (verify_peer_chain(missing_middle).error or "")

    ledger = ReceiptLedger()
    record_anchor(ledger, FIREWALL)
    result = verify_anchors(ledger, FIREWALL[:-1])
    assert not result.valid and result.peer_chain_valid
    assert "Gap: anchored audit event" in (result.error or "")


def test_rewritten_firewall_head_no_longer_matches_anchor() -> None:
    ledger = ReceiptLedger()
    record_anchor(ledger, FIREWALL)
    rewritten = copy.deepcopy(FIREWALL)
    rewritten[-1]["timestamp"] = "2000-01-01T00:00:00+00:00"
    rewritten[-1]["entry_hash"] = peer_entry_hash(rewritten[-1])
    assert verify_peer_chain(rewritten).valid
    result = verify_anchors(ledger, rewritten)
    assert not result.valid and "no longer matches its anchor" in (result.error or "")


def test_tampered_own_anchor_is_detected() -> None:
    ledger = ReceiptLedger()
    record_anchor(ledger, FIREWALL)
    ledger._entries[-1]["payload"]["peer_head_hash"] = "0" * 64  # simulate an edit at rest
    result = verify_anchors(ledger, FIREWALL)
    assert not result.valid and not result.own_chain_valid


def test_anchor_endpoints() -> None:
    client = TestClient(create_app())
    broken = [e for e in FIREWALL if e["id"] != 1]
    assert client.post("/v1/anchors", json={"events": broken}).status_code == 400
    assert client.post("/v1/anchors", json={"events": FIREWALL}).status_code == 200
    verdict = client.post("/v1/anchors/verify", json={"events": FIREWALL}).json()
    assert verdict["valid"] is True and verdict["anchors_checked"] == 1
