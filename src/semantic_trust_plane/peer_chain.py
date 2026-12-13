"""Cross-anchoring with the TrustPlane Firewall audit log.

Each product keeps its own hash chain. A ``chain_anchor`` receipt in this ledger
records the head of the firewall's audit chain, and the firewall records ours the
same way. Anchor payload (identical in both products, plus this ledger's ``event``):

    {"peer": str, "peer_head_index": int, "peer_head_hash": str, "peer_entry_count": int}

``verify_anchors`` re-verifies the firewall's chain with the firewall's own hashing
rule (trustplane_firewall/audit.py) and checks every anchor against it, so tampering
(a hash that no longer matches) and gaps (an anchored or intermediate entry that is
missing) are both detected without a package dependency between the products.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from .ledger import ReceiptLedger

PEER_NAME = "trustplane-firewall"
PEER_GENESIS = "0" * 64
ANCHOR_EVENT = "chain_anchor"


@dataclass
class PeerChainResult:
    valid: bool
    checked_entries: int
    broken_at_id: int | None = None
    error: str | None = None


@dataclass
class AnchorVerification:
    valid: bool
    own_chain_valid: bool
    peer_chain_valid: bool
    anchors_checked: int
    error: str | None = None


def peer_entry_hash(event: dict[str, Any]) -> str:
    """Recompute a firewall audit hash exactly as its logger does."""
    payload_json = json.dumps(event["payload"], sort_keys=True, separators=(",", ":"), default=str)
    canonical = "|".join(
        [
            str(event["prev_hash"]),
            str(event["timestamp"]),
            str(event["event_type"]),
            str(event["trace_id"]),
            str(event["decision"]),
            f"{float(event['risk_score']):.6f}",
            str(event["subject"]),
            str(event["summary"]),
            payload_json,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_peer_chain(events: list[dict[str, Any]]) -> PeerChainResult:
    """Verify a full firewall audit export: contiguous ids from 1, links and hashes."""
    expected_prev = PEER_GENESIS
    for position, event in enumerate(sorted(events, key=lambda e: int(e["id"])), 1):
        event_id = int(event["id"])
        if event_id != position:
            return PeerChainResult(False, position - 1, position, f"Gap: audit event #{position} is missing")
        if event.get("prev_hash") != expected_prev:
            return PeerChainResult(False, position - 1, event_id, f"Broken link at audit event #{event_id}")
        if peer_entry_hash(event) != event.get("entry_hash"):
            return PeerChainResult(False, position - 1, event_id, f"Tampered audit event #{event_id}")
        expected_prev = str(event["entry_hash"])
    return PeerChainResult(True, len(events))


def record_anchor(ledger: ReceiptLedger, peer_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Append an anchor to the firewall's current head. Refuses a broken or empty peer chain."""
    check = verify_peer_chain(peer_events)
    if not check.valid:
        raise ValueError(f"Peer chain does not verify: {check.error}")
    if not peer_events:
        raise ValueError("Peer chain is empty; nothing to anchor.")
    head = max(peer_events, key=lambda e: int(e["id"]))
    anchor = {
        "peer": PEER_NAME,
        "peer_head_index": int(head["id"]),
        "peer_head_hash": str(head["entry_hash"]),
        "peer_entry_count": len(peer_events),
    }
    ledger.append({"event": ANCHOR_EVENT, **anchor})
    return anchor


def verify_anchors(ledger: ReceiptLedger, peer_events: list[dict[str, Any]]) -> AnchorVerification:
    """Verify our ledger, the firewall's chain, and every anchor that links them."""
    own_ok, own_msg = ledger.verify_chain()
    if not own_ok:
        return AnchorVerification(False, False, False, 0, f"Own chain: {own_msg}")
    peer = verify_peer_chain(peer_events)
    if not peer.valid:
        return AnchorVerification(False, True, False, 0, f"Peer chain: {peer.error}")
    by_id = {int(e["id"]): e for e in peer_events}
    anchors = [e["payload"] for e in ledger.entries if e["payload"].get("event") == ANCHOR_EVENT]
    for n, a in enumerate(anchors, 1):
        idx = int(a["peer_head_index"])
        if idx not in by_id:
            return AnchorVerification(
                False, True, True, n, f"Gap: anchored audit event #{idx} is missing from the peer export"
            )
        if by_id[idx]["entry_hash"] != a["peer_head_hash"]:
            return AnchorVerification(
                False, True, True, n, f"Tampered: audit event #{idx} no longer matches its anchor"
            )
    return AnchorVerification(True, True, True, len(anchors))
