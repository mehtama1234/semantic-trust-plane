from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ReceiptLedger:
    """Append-only SHA-256 hash-chained receipt ledger with JSONL or SQLite persistence."""

    def __init__(self, path: Path | None = None, *, sqlite_path: Path | None = None) -> None:
        self._path = path
        self._sqlite_path = sqlite_path
        self._conn: sqlite3.Connection | None = None
        self._entries: list[dict[str, Any]] = []

        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(sqlite_path), check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipt_ledger (
                    idx INTEGER PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT idx, timestamp_utc, prev_hash, payload_json, entry_hash FROM receipt_ledger ORDER BY idx ASC"
            ).fetchall()
            for r in rows:
                self._entries.append(
                    {
                        "index": int(r[0]),
                        "timestamp_utc": str(r[1]),
                        "prev_hash": str(r[2]),
                        "payload": json.loads(str(r[3])),
                        "entry_hash": str(r[4]),
                    }
                )
        elif path and path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._entries.append(json.loads(line))

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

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

        if self._conn is not None:
            self._conn.execute(
                "INSERT INTO receipt_ledger (idx, timestamp_utc, prev_hash, payload_json, entry_hash) VALUES (?, ?, ?, ?, ?)",
                (
                    index,
                    record["timestamp_utc"],
                    prev_hash,
                    json.dumps(payload, sort_keys=True),
                    entry_hash,
                ),
            )
            self._conn.commit()
        elif self._path:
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

    def compute_merkle_root(self) -> str:
        """Compute SHA-256 binary Merkle root over all chained receipt hashes."""
        if not self._entries:
            return hashlib.sha256(b"EMPTY_LEDGER").hexdigest()
        level = [str(e["entry_hash"]) for e in self._entries]
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level: list[str] = []
            for i in range(0, len(level), 2):
                combined = (level[i] + level[i + 1]).encode("utf-8")
                next_level.append(hashlib.sha256(combined).hexdigest())
            level = next_level
        return level[0]

    def export_audit_bundle(self, dest_path: Path | None = None) -> dict[str, Any]:
        """Export an offline-verifiable audit bundle with SHA-256 chain & Merkle root."""
        ok, msg = self.verify_chain()
        bundle = {
            "schema": "semantic-trust-plane.audit-bundle.v1",
            "exported_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "chain_verified": ok,
            "verification_message": msg,
            "entry_count": len(self._entries),
            "merkle_root": self.compute_merkle_root(),
            "entries": self.entries,
        }
        if dest_path is not None:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
        return bundle


def verify_audit_bundle(bundle: dict[str, Any]) -> tuple[bool, str]:
    """Offline verifier for an exported Semantic Trust Plane audit bundle."""
    tmp = ReceiptLedger()
    tmp._entries = list(bundle.get("entries", []))
    ok, msg = tmp.verify_chain()
    if not ok:
        return False, f"Bundle chain invalid: {msg}"
    recomputed_root = tmp.compute_merkle_root()
    if recomputed_root != bundle.get("merkle_root"):
        return False, f"Merkle root mismatch: expected {bundle.get('merkle_root')}, got {recomputed_root}"
    return True, f"Offline bundle verified: {len(tmp._entries)} receipts, Merkle root {recomputed_root[:16]}..."
