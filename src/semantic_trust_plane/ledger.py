from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .crypto_provenance import (
    CosignAttestor,
    Ed25519KeyPair,
    TEEAttestor,
    canonical_json_bytes,
    sha256_hex,
)

if TYPE_CHECKING:
    from .storage.base import StorageBackend


def _safe_get_current_tenant() -> Any | None:
    try:
        from .tenancy import get_current_tenant

        return get_current_tenant()
    except Exception:
        return None


def _extract_attestation_digests(
    entries: list[dict[str, Any]],
    okf_attestations: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, str]], list[str], list[str]]:
    """Collect deterministic OKF and Ossie SHA-256 lists for Cosign/TEE provenance."""
    if okf_attestations is not None:
        att_list = [dict(item) for item in okf_attestations]
        okf_shas = sorted({str(item["okf_sha256"]) for item in att_list if item.get("okf_sha256")})
        ossie_shas = sorted({str(item["ossie_sha256"]) for item in att_list if item.get("ossie_sha256")})
        return att_list, okf_shas, ossie_shas

    seen: dict[tuple[str, str, str], dict[str, str]] = {}
    okf_set: set[str] = set()
    ossie_set: set[str] = set()

    def _collect(cid: str, okf_sha: str | None, ossie_sha: str | None) -> None:
        if okf_sha:
            okf_set.add(okf_sha)
        if ossie_sha:
            ossie_set.add(ossie_sha)
        if cid and (okf_sha or ossie_sha):
            key = (cid, okf_sha or "", ossie_sha or "")
            seen[key] = {
                "concept_id": cid,
                "okf_sha256": okf_sha or "",
                "ossie_sha256": ossie_sha or "",
            }

    for entry in entries:
        payload = entry.get("payload") or {}
        if not isinstance(payload, dict):
            continue
        _collect(
            str(payload.get("concept_id", "")),
            payload.get("okf_sha256"),
            payload.get("ossie_sha256"),
        )
        for sub in payload.get("sub_receipts", []) or []:
            if isinstance(sub, dict):
                _collect(
                    str(sub.get("concept_id", "")),
                    sub.get("okf_sha256"),
                    sub.get("ossie_sha256"),
                )

    att_list = [seen[k] for k in sorted(seen)]
    return att_list, sorted(okf_set), sorted(ossie_set)


class ReceiptLedger:
    """Thread-safe append-only SHA-256 hash-chained receipt ledger with JSONL, SQLite, or StorageBackend persistence."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        sqlite_path: Path | None = None,
        storage_backend: StorageBackend | None = None,
        tenant_id: str = "default",
        isolate_tenants: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self._path = path
        self._sqlite_path = sqlite_path
        self._storage_backend = storage_backend
        self._tenant_id = (tenant_id or "default").strip() or "default"
        self._isolate_tenants = bool(isolate_tenants or storage_backend is not None)
        self._conn: sqlite3.Connection | None = None
        self._entries: list[dict[str, Any]] = []
        self._tenant_entries: dict[str, list[dict[str, Any]]] = {}

        if self._storage_backend is not None:
            return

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

    def _resolve_tenant_id(self, tenant_id: str | None = None) -> str:
        if tenant_id:
            return tenant_id.strip() or self._tenant_id
        ctx = _safe_get_current_tenant()
        if ctx is not None and getattr(ctx, "tenant_id", None):
            if self._storage_backend is not None or self._isolate_tenants:
                return str(ctx.tenant_id)
        return self._tenant_id

    def _entries_ref_locked(self, effective_tenant: str) -> list[dict[str, Any]]:
        if not self._isolate_tenants or effective_tenant == "default":
            return self._entries
        return self._tenant_entries.setdefault(effective_tenant, [])

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    @property
    def entries(self) -> list[dict[str, Any]]:
        eff = self._resolve_tenant_id(None)
        if self._storage_backend is not None:
            return self._storage_backend.list_receipts(eff)
        with self._lock:
            return list(self._entries_ref_locked(eff))

    def append(self, payload: dict[str, Any], *, tenant_id: str | None = None) -> tuple[int, str]:
        eff = self._resolve_tenant_id(tenant_id)
        if self._storage_backend is not None:
            entry = self._storage_backend.append_receipt(eff, payload)
            return int(entry["index"]), str(entry["entry_hash"])

        with self._lock:
            target = self._entries_ref_locked(eff)
            index = len(target)
            prev_hash = target[-1]["entry_hash"] if target else "GENESIS"
            record: dict[str, Any] = {
                "index": index,
                "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "prev_hash": prev_hash,
                "payload": payload,
            }
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            record["entry_hash"] = entry_hash
            if self._isolate_tenants:
                record["tenant_id"] = eff
            target.append(record)

            if self._conn is not None and target is self._entries:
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
            elif self._path and target is self._entries:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record, sort_keys=True) + "\n")

            return index, entry_hash

    @staticmethod
    def _verify_entries(entries_list: list[dict[str, Any]]) -> tuple[bool, str]:
        expected_prev = "GENESIS"
        for i, entry in enumerate(entries_list):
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
        return True, f"Verified {len(entries_list)} chained receipt(s) with zero tampering."

    def verify_chain(self, *, tenant_id: str | None = None) -> tuple[bool, str]:
        eff = self._resolve_tenant_id(tenant_id)
        if self._storage_backend is not None:
            entries_list = self._storage_backend.list_receipts(eff)
            return self._verify_entries(entries_list)
        with self._lock:
            return self._verify_entries(self._entries_ref_locked(eff))

    @staticmethod
    def _merkle_root_from_entries(entries_list: list[dict[str, Any]]) -> str:
        if not entries_list:
            return hashlib.sha256(b"EMPTY_LEDGER").hexdigest()
        level = [str(e["entry_hash"]) for e in entries_list]
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level: list[str] = []
            for i in range(0, len(level), 2):
                combined = (level[i] + level[i + 1]).encode("utf-8")
                next_level.append(hashlib.sha256(combined).hexdigest())
            level = next_level
        return level[0]

    def compute_merkle_root(self, *, tenant_id: str | None = None) -> str:
        """Compute SHA-256 binary Merkle root over all chained receipt hashes."""
        eff = self._resolve_tenant_id(tenant_id)
        if self._storage_backend is not None:
            entries_list = self._storage_backend.list_receipts(eff)
            return self._merkle_root_from_entries(entries_list)
        with self._lock:
            return self._merkle_root_from_entries(self._entries_ref_locked(eff))

    def export_audit_bundle(
        self,
        dest_path: Path | None = None,
        *,
        signer: Ed25519KeyPair | None = None,
        cosign_attestor: CosignAttestor | None = None,
        tee_attestor: TEEAttestor | None = None,
        okf_attestations: list[dict[str, str]] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Export an offline-verifiable audit bundle with SHA-256 chain, Merkle root, and optional provenance."""
        eff = self._resolve_tenant_id(tenant_id)
        if self._storage_backend is not None:
            entries_snapshot = self._storage_backend.list_receipts(eff)
            ok, msg = self._verify_entries(entries_snapshot)
            merkle_root = self._merkle_root_from_entries(entries_snapshot)
        else:
            with self._lock:
                entries_snapshot = list(self._entries_ref_locked(eff))
                ok, msg = self._verify_entries(entries_snapshot)
                merkle_root = self._merkle_root_from_entries(entries_snapshot)

        bundle: dict[str, Any] = {
            "schema": "semantic-trust-plane.audit-bundle.v1",
            "exported_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "chain_verified": ok,
            "verification_message": msg,
            "entry_count": len(entries_snapshot),
            "merkle_root": merkle_root,
            "entries": entries_snapshot,
        }
        if self._storage_backend is not None or self._isolate_tenants or eff != "default":
            bundle["tenant_id"] = eff

        if signer is not None or cosign_attestor is not None or tee_attestor is not None:
            att_list, okf_shas, ossie_shas = _extract_attestation_digests(
                entries_snapshot, okf_attestations=okf_attestations
            )
            provenance: dict[str, Any] = {
                "schema": "semantic-trust-plane.provenance.v1",
            }
            if okf_attestations is not None:
                provenance["okf_attestations"] = att_list

            if signer is not None:
                signed_bytes = canonical_json_bytes(
                    {
                        "entry_count": bundle["entry_count"],
                        "merkle_root": merkle_root,
                        "schema": bundle["schema"],
                    }
                )
                sig = signer.sign(signed_bytes)
                provenance["ed25519"] = {
                    "key_id": signer.key_id,
                    "public_key_b64": base64.b64encode(signer.public_key).decode("ascii"),
                    "signature_b64": base64.b64encode(sig).decode("ascii"),
                    "signed_payload_sha256": sha256_hex(signed_bytes),
                }

            if cosign_attestor is not None:
                effective_signer = signer or Ed25519KeyPair.generate(key_id="cosign-ephemeral")
                provenance["cosign"] = cosign_attestor.attest_bundle(
                    merkle_root=merkle_root,
                    entry_count=bundle["entry_count"],
                    okf_attestations=att_list,
                    signer=effective_signer,
                )

            if tee_attestor is not None:
                provenance["tee"] = tee_attestor.bind_proof(
                    merkle_root=merkle_root,
                    okf_sha256s=okf_shas,
                    ossie_sha256s=ossie_shas,
                )

            bundle["provenance"] = provenance

        if dest_path is not None:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
        return bundle


def verify_audit_bundle(
    bundle: dict[str, Any],
    verify_provenance: bool = True,
    *,
    require_provenance: bool = False,
) -> tuple[bool, str]:
    """Offline verifier for an exported Semantic Trust Plane audit bundle."""
    tmp = ReceiptLedger()
    tmp._entries = list(bundle.get("entries", []))
    ok, msg = tmp.verify_chain()
    if not ok:
        return False, f"Bundle chain invalid: {msg}"
    if "entry_count" in bundle and int(bundle["entry_count"]) != len(tmp._entries):
        return (
            False,
            f"Entry count mismatch: expected {bundle.get('entry_count')}, got {len(tmp._entries)}",
        )
    recomputed_root = tmp.compute_merkle_root()
    if recomputed_root != bundle.get("merkle_root"):
        return False, f"Merkle root mismatch: expected {bundle.get('merkle_root')}, got {recomputed_root}"

    provenance = bundle.get("provenance")
    if provenance is None:
        if require_provenance:
            return False, "Bundle missing required cryptographic provenance block"
        return True, f"Offline bundle verified: {len(tmp._entries)} receipts, Merkle root {recomputed_root[:16]}..."

    if not verify_provenance:
        return True, f"Offline bundle verified: {len(tmp._entries)} receipts, Merkle root {recomputed_root[:16]}..."

    if not isinstance(provenance, dict) or provenance.get("schema") != "semantic-trust-plane.provenance.v1":
        return False, "Invalid or unsupported provenance schema"

    verified_parts: list[str] = []

    if "ed25519" in provenance:
        ed = provenance["ed25519"]
        try:
            signed_bytes = canonical_json_bytes(
                {
                    "entry_count": len(tmp._entries),
                    "merkle_root": recomputed_root,
                    "schema": bundle.get("schema", "semantic-trust-plane.audit-bundle.v1"),
                }
            )
            expected_payload_sha = sha256_hex(signed_bytes)
            if ed.get("signed_payload_sha256") != expected_payload_sha:
                return False, "Ed25519 signed_payload_sha256 mismatch"
            pub = base64.b64decode(str(ed["public_key_b64"]).encode("ascii"), validate=True)
            sig = base64.b64decode(str(ed["signature_b64"]).encode("ascii"), validate=True)
            if not Ed25519KeyPair.verify(pub, signed_bytes, sig):
                return False, "Ed25519 bundle signature verification failed"
            verified_parts.append("ed25519")
        except Exception as exc:
            return False, f"Ed25519 provenance verification error: {exc}"

    if "cosign" in provenance:
        cos_ok, cos_msg = CosignAttestor.verify_attestation(provenance["cosign"], recomputed_root)
        if not cos_ok:
            return False, cos_msg
        verified_parts.append("cosign")

    if "tee" in provenance:
        explicit_atts = provenance.get("okf_attestations")
        if explicit_atts is None and isinstance(provenance.get("cosign"), dict):
            try:
                dsse_payload = base64.b64decode(
                    str(provenance["cosign"]["dsse_envelope"]["payload"]).encode("ascii")
                )
                stmt = json.loads(dsse_payload.decode("utf-8"))
                pred_atts = stmt.get("predicate", {}).get("okf_attestations")
                if isinstance(pred_atts, list):
                    explicit_atts = pred_atts
            except Exception:
                explicit_atts = None
        _, okf_shas, ossie_shas = _extract_attestation_digests(
            tmp._entries, okf_attestations=explicit_atts
        )
        tee_ok, tee_msg = TEEAttestor.verify_proof(
            provenance["tee"], recomputed_root, okf_shas, ossie_shas
        )
        if not tee_ok:
            return False, tee_msg
        verified_parts.append("tee")

    if require_provenance and not verified_parts:
        return False, "Provenance block contains no verifiable cryptographic proofs"

    summary = (
        f"Offline bundle + provenance ({', '.join(verified_parts) or 'none'}) verified: "
        f"{len(tmp._entries)} receipts, Merkle root {recomputed_root[:16]}..."
    )
    return True, summary
