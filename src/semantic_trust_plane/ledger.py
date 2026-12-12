from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ReceiptLedger:
    """Append-only SHA-256 hash-chained receipt ledger with offline tamper verification."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._entries: list[dict[str, Any]] = []
        if path and path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._entries.append(json.loads(line))

    @property
    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def append(self, payload: dict[str, Any]) -> tuple[int, str]:
        index = len(self._entries)
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else "GENESIS"
        record = {
            "index": index,
            "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "prev_hash": prev_hash,
            "payload": payload,
        }
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        record["entry_hash"] = entry_hash
        self._entries.append(record)

        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")

        return index, entry_hash

    def verify_chain(self) -> tuple[bool, str]:
        expected_prev = "GENESIS"
        for i, entry in enumerate(self._entries):
            if entry.get("index") != i:
                return False, f"Index mismatch at position {i}"
            if entry.get("prev_hash") != expected_prev:
                return False, f"Broken hash chain at index {i}"
            body = {
                "index": entry["index"],
                "timestamp_utc": entry["timestamp_utc"],
                "prev_hash": entry["prev_hash"],
                "payload": entry["payload"],
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            recomputed = hashlib.sha256(canonical).hexdigest()
            if entry.get("entry_hash") != recomputed:
                return False, f"Tampered entry detected at index {i}"
            expected_prev = recomputed
        return True, f"Verified {len(self._entries)} chained receipt(s) with zero tampering."
