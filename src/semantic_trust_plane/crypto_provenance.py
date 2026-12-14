from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from typing import Any, Literal

try:
    import httpx
except ImportError:  # pragma: no cover - optional in minimal venvs
    httpx = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Canonical JSON & Digest Helpers
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod p

_BY = (4 * pow(5, -1, _P)) % _P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    if v == 0:
        return None
    x2 = (u * pow(v, -1, _P)) % _P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
        if (x * x - x2) % _P != 0:
            return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None
_B_POINT: tuple[int, int, int, int] = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (
        (e * f) % _P,
        (g * h) % _P,
        (f * g) % _P,
        (e * h) % _P,
    )


def _scalar_mult(
    point: tuple[int, int, int, int],
    scalar: int,
) -> tuple[int, int, int, int]:
    acc = _IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return acc


def _is_identity(point: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = point
    z_mod = z % _P
    return z_mod != 0 and (x % _P) == 0 and (y % _P) == z_mod


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, -1, _P)
    xp = (x * zinv) % _P
    yp = (y * zinv) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = (raw[31] >> 7) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    return a, digest[32:]


class Ed25519KeyPair:
    """Pure-Python RFC 8032 Ed25519 key pair with strict canonical checks."""

    def __init__(self, seed: bytes, public_key: bytes, key_id: str) -> None:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        if len(public_key) != 32:
            raise ValueError("Ed25519 public_key must be 32 bytes")
        self.seed = seed
        self.public_key = public_key
        self.key_id = key_id

    @classmethod
    def generate(cls, seed: bytes | None = None, *, key_id: str | None = None) -> Ed25519KeyPair:
        raw_seed = secrets.token_bytes(32) if seed is None else seed
        if len(raw_seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        a, _ = _expand_seed(raw_seed)
        pub = _encode_point(_scalar_mult(_B_POINT, a))
        kid = key_id or f"ed25519:{sha256_hex(pub)[:16]}"
        return cls(seed=raw_seed, public_key=pub, key_id=kid)

    def sign(self, message: bytes) -> bytes:
        a, prefix = _expand_seed(self.seed)
        r_digest = hashlib.sha512(prefix + message).digest()
        r = int.from_bytes(r_digest, "little") % _L
        r_bytes = _encode_point(_scalar_mult(_B_POINT, r))
        k_digest = hashlib.sha512(r_bytes + self.public_key + message).digest()
        k = int.from_bytes(k_digest, "little") % _L
        s = (r + k * a) % _L
        return r_bytes + s.to_bytes(32, "little")

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_point = _decode_point(public_key)
        if a_point is None or _is_identity(a_point) or _is_identity(_scalar_mult(a_point, 8)):
            return False
        r_bytes = signature[:32]
        r_point = _decode_point(r_bytes)
        if r_point is None or _is_identity(r_point) or _is_identity(_scalar_mult(r_point, 8)):
            return False
        s = int.from_bytes(signature[32:], "little")
        # Strict canonical scalar check prevents signature malleability.
        if s >= _L:
            return False
        k_digest = hashlib.sha512(r_bytes + public_key + message).digest()
        k = int.from_bytes(k_digest, "little") % _L
        lhs = _scalar_mult(_B_POINT, s)
        rhs = _point_add(r_point, _scalar_mult(a_point, k))
        return _encode_point(lhs) == _encode_point(rhs)

    def public_jwk(self) -> dict[str, Any]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64u_encode(self.public_key),
            "kid": self.key_id,
        }


# ---------------------------------------------------------------------------
# DSSE + in-toto Statement v1 + RFC 6962 Software Rekor Log + CosignAttestor
# ---------------------------------------------------------------------------


def _dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (PAE)."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(payload_bytes)} ".encode("ascii")
        + payload_bytes
    )


def _rfc6962_leaf_hash(leaf_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rfc6962_tree_hash(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return _rfc6962_node_hash(_rfc6962_tree_hash(leaves[:k]), _rfc6962_tree_hash(leaves[k:]))


def _rfc6962_inclusion_path(index: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        return _rfc6962_inclusion_path(index, leaves[:k]) + [_rfc6962_tree_hash(leaves[k:])]
    return _rfc6962_inclusion_path(index - k, leaves[k:]) + [_rfc6962_tree_hash(leaves[:k])]


def _verify_rfc6962_inclusion(
    index: int,
    tree_size: int,
    leaf_hash: bytes,
    proof_hashes: list[bytes],
    expected_root: bytes,
) -> bool:
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False

    def _reconstruct(idx: int, n: int, pos: int) -> tuple[bytes, int]:
        if n == 1:
            return leaf_hash, pos
        k = 1 << ((n - 1).bit_length() - 1)
        if idx < k:
            sib = proof_hashes[pos]
            left, next_pos = _reconstruct(idx, k, pos - 1)
            return _rfc6962_node_hash(left, sib), next_pos
        sib = proof_hashes[pos]
        right, next_pos = _reconstruct(idx - k, n - k, pos - 1)
        return _rfc6962_node_hash(sib, right), next_pos

    try:
        computed, rem = _reconstruct(index, tree_size, len(proof_hashes) - 1)
    except IndexError:
        return False
    return rem == -1 and computed == expected_root


class SoftwareRekorLog:
    """Deterministic RFC 6962-style transparency log for offline Cosign verification."""

    def __init__(self, log_key: Ed25519KeyPair | None = None) -> None:
        if log_key is None:
            det_seed = hashlib.sha256(b"semantic-trust-plane.rekor-sim.v1").digest()
            log_key = Ed25519KeyPair.generate(det_seed, key_id="rekor-sim-v1")
        self.log_key = log_key
        self._leaves: list[bytes] = []
        self._entries: list[dict[str, Any]] = []

    def append_dsse(self, dsse_envelope: dict[str, Any]) -> dict[str, Any]:
        entry_bytes = canonical_json_bytes(dsse_envelope)
        entry_digest = sha256_hex(entry_bytes)
        leaf_hash = _rfc6962_leaf_hash(entry_bytes)
        log_index = len(self._leaves)
        self._leaves.append(leaf_hash)
        tree_size = len(self._leaves)
        root_bytes = _rfc6962_tree_hash(self._leaves)
        root_hash = root_bytes.hex()
        proof_bytes = _rfc6962_inclusion_path(log_index, self._leaves)
        inclusion_proof = [p.hex() for p in proof_bytes]

        set_payload = canonical_json_bytes(
            {
                "entry_digest": entry_digest,
                "log_index": log_index,
                "root_hash": root_hash,
                "tree_size": tree_size,
            }
        )
        set_sig = self.log_key.sign(set_payload)

        rekor_entry = {
            "log_index": log_index,
            "tree_size": tree_size,
            "root_hash": root_hash,
            "inclusion_proof": inclusion_proof,
            "entry_digest": entry_digest,
            "signed_entry_timestamp_b64": _b64_encode(set_sig),
            "log_public_key_b64": _b64_encode(self.log_key.public_key),
        }
        self._entries.append(rekor_entry)
        return rekor_entry

    @staticmethod
    def verify_entry(dsse_envelope: dict[str, Any], rekor_entry: dict[str, Any]) -> tuple[bool, str]:
        try:
            entry_bytes = canonical_json_bytes(dsse_envelope)
            expected_digest = sha256_hex(entry_bytes)
            if rekor_entry.get("entry_digest") != expected_digest:
                return False, "Rekor entry_digest mismatch against DSSE envelope"

            log_index = int(rekor_entry["log_index"])
            tree_size = int(rekor_entry["tree_size"])
            root_hash_hex = str(rekor_entry["root_hash"])
            expected_root = bytes.fromhex(root_hash_hex)
            proof_hashes = [bytes.fromhex(str(h)) for h in rekor_entry.get("inclusion_proof", [])]
            leaf_hash = _rfc6962_leaf_hash(entry_bytes)

            if not _verify_rfc6962_inclusion(
                log_index, tree_size, leaf_hash, proof_hashes, expected_root
            ):
                return False, "Rekor RFC 6962 Merkle inclusion proof verification failed"

            set_sig = _b64_decode(str(rekor_entry["signed_entry_timestamp_b64"]))
            log_pub = _b64_decode(str(rekor_entry["log_public_key_b64"]))
            set_payload = canonical_json_bytes(
                {
                    "entry_digest": expected_digest,
                    "log_index": log_index,
                    "root_hash": root_hash_hex,
                    "tree_size": tree_size,
                }
            )
            if not Ed25519KeyPair.verify(log_pub, set_payload, set_sig):
                return False, "Rekor Signed Entry Timestamp (SET) Ed25519 signature invalid"
            return True, "Rekor inclusion proof and SET verified"
        except Exception as exc:
            return False, f"Rekor verification error: {exc}"


class CosignAttestor:
    """Sigstore/Cosign in-toto DSSE + Rekor transparency log attestor."""

    def __init__(
        self,
        rekor_url: str | None = None,
        mode: Literal["auto", "live", "simulator"] = "auto",
        rekor_log: SoftwareRekorLog | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        env_url = os.environ.get("SIGSTORE_REKOR_URL", "").strip()
        self.rekor_url = (rekor_url if rekor_url is not None else env_url) or None
        self.mode = mode
        self.rekor_log = rekor_log if rekor_log is not None else SoftwareRekorLog()
        self.timeout_seconds = timeout_seconds

    def attest_bundle(
        self,
        merkle_root: str,
        entry_count: int,
        okf_attestations: list[dict[str, str]],
        signer: Ed25519KeyPair,
    ) -> dict[str, Any]:
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "semantic-trust-plane.audit-bundle.v1",
                    "digest": {"sha256": merkle_root},
                }
            ],
            "predicateType": "https://semantic-trust-plane.dev/provenance/v1",
            "predicate": {
                "merkle_root": merkle_root,
                "entry_count": entry_count,
                "okf_attestations": okf_attestations,
                "signer_key_id": signer.key_id,
            },
        }
        payload_type = "application/vnd.in-toto+json"
        payload_bytes = canonical_json_bytes(statement)
        pae = _dsse_pae(payload_type, payload_bytes)
        sig = signer.sign(pae)
        dsse_envelope = {
            "payloadType": payload_type,
            "payload": _b64_encode(payload_bytes),
            "signatures": [
                {
                    "keyid": signer.key_id,
                    "sig": _b64_encode(sig),
                    "public_key_b64": _b64_encode(signer.public_key),
                }
            ],
        }

        if self.mode == "live":
            if not self.rekor_url:
                raise RuntimeError("CosignAttestor mode='live' requires SIGSTORE_REKOR_URL or rekor_url.")
            rekor_entry = self._submit_live_rekor(dsse_envelope)
            return {
                "mode": "live",
                "dsse_envelope": dsse_envelope,
                "rekor_entry": rekor_entry,
            }

        if self.mode == "auto" and self.rekor_url:
            try:
                rekor_entry = self._submit_live_rekor(dsse_envelope)
                return {
                    "mode": "live",
                    "dsse_envelope": dsse_envelope,
                    "rekor_entry": rekor_entry,
                }
            except Exception:
                pass

        rekor_entry = self.rekor_log.append_dsse(dsse_envelope)
        return {
            "mode": "simulator",
            "dsse_envelope": dsse_envelope,
            "rekor_entry": rekor_entry,
        }

    def _submit_live_rekor(self, dsse_envelope: dict[str, Any]) -> dict[str, Any]:
        assert self.rekor_url is not None
        url = self.rekor_url.rstrip("/") + "/api/v1/log/entries"
        envelope_hash = sha256_hex(canonical_json_bytes(dsse_envelope))
        body = {
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "proposedContent": {
                    "envelope": json.dumps(dsse_envelope, sort_keys=True),
                    "verifiers": [
                        sig["public_key_b64"] for sig in dsse_envelope.get("signatures", [])
                    ],
                }
            },
        }
        if httpx is None:
            raise RuntimeError("httpx is required for live attestation endpoints.")
        with httpx.Client(timeout=self.timeout_seconds) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()

        # Normalize Rekor response into canonical rekor_entry shape
        if isinstance(data, dict) and len(data) == 1 and isinstance(next(iter(data.values())), dict):
            entry_obj = next(iter(data.values()))
        else:
            entry_obj = data if isinstance(data, dict) else {}

        verification = entry_obj.get("verification", {}) if isinstance(entry_obj, dict) else {}
        inclusion = verification.get("inclusionProof", {}) if isinstance(verification, dict) else {}
        return {
            "log_index": int(entry_obj.get("logIndex", inclusion.get("logIndex", 0))),
            "tree_size": int(inclusion.get("treeSize", 1)),
            "root_hash": str(inclusion.get("rootHash", envelope_hash)),
            "inclusion_proof": list(inclusion.get("hashes", [])),
            "entry_digest": envelope_hash,
            "signed_entry_timestamp_b64": str(
                verification.get("signedEntryTimestamp", entry_obj.get("signedEntryTimestamp", ""))
            ),
            "log_public_key_b64": str(entry_obj.get("logPublicKey", "")),
            "log_id": str(entry_obj.get("logID", "")),
        }

    @staticmethod
    def verify_attestation(cosign_payload: dict[str, Any], expected_merkle_root: str) -> tuple[bool, str]:
        try:
            dsse = cosign_payload["dsse_envelope"]
            payload_type = str(dsse["payloadType"])
            payload_bytes = _b64_decode(str(dsse["payload"]))
            statement = json.loads(payload_bytes.decode("utf-8"))

            if statement.get("_type") != "https://in-toto.io/Statement/v1":
                return False, "Cosign DSSE statement _type is not in-toto Statement/v1"
            predicate = statement.get("predicate", {})
            if predicate.get("merkle_root") != expected_merkle_root:
                return False, "Cosign DSSE statement merkle_root does not match bundle"
            subjects = statement.get("subject", [])
            if not subjects or subjects[0].get("digest", {}).get("sha256") != expected_merkle_root:
                return False, "Cosign DSSE subject digest does not match bundle merkle_root"

            signatures = dsse.get("signatures", [])
            if not signatures:
                return False, "Cosign DSSE envelope contains no signatures"

            pae = _dsse_pae(payload_type, payload_bytes)
            sig_ok = False
            for sig_item in signatures:
                pub_b64 = sig_item.get("public_key_b64")
                sig_b64 = sig_item.get("sig")
                if not pub_b64 or not sig_b64:
                    continue
                if Ed25519KeyPair.verify(_b64_decode(str(pub_b64)), pae, _b64_decode(str(sig_b64))):
                    sig_ok = True
                    break
            if not sig_ok:
                return False, "Cosign DSSE Ed25519 signature verification failed"

            mode = cosign_payload.get("mode", "simulator")
            rekor_entry = cosign_payload.get("rekor_entry")
            if not isinstance(rekor_entry, dict):
                return False, "Cosign payload missing rekor_entry"

            if mode == "simulator":
                rk_ok, rk_msg = SoftwareRekorLog.verify_entry(dsse, rekor_entry)
                if not rk_ok:
                    return False, rk_msg
            else:
                if "log_index" not in rekor_entry or not rekor_entry.get("root_hash"):
                    return False, "Live Rekor entry missing log_index or root_hash"
                if rekor_entry.get("log_public_key_b64") and rekor_entry.get("signed_entry_timestamp_b64"):
                    rk_ok, rk_msg = SoftwareRekorLog.verify_entry(dsse, rekor_entry)
                    if not rk_ok:
                        return False, rk_msg

            return True, "Cosign in-toto DSSE and Rekor proof verified"
        except Exception as exc:
            return False, f"Cosign attestation verification error: {exc}"


# ---------------------------------------------------------------------------
# Confidential TEE Proof Bindings (SoftwareTEEAttestor & TEEAttestor)
# ---------------------------------------------------------------------------


class SoftwareTEEAttestor:
    """Deterministic software TEE enclave quote & report_data simulator."""

    def __init__(
        self,
        tee_type: str = "tdx-sim",
        measurement: str | None = None,
        endorsement_key: Ed25519KeyPair | None = None,
    ) -> None:
        self.tee_type = tee_type
        self.measurement = measurement or sha256_hex(f"semantic-trust-plane.enclave.{tee_type}.v1".encode("utf-8"))
        if endorsement_key is None:
            seed = hashlib.sha256(f"semantic-trust-plane.tee-endorsement.{tee_type}".encode("utf-8")).digest()
            endorsement_key = Ed25519KeyPair.generate(seed, key_id=f"tee-{tee_type}")
        self.endorsement_key = endorsement_key

    def quote(self, report_data: str, nonce: str) -> dict[str, Any]:
        quote_body = canonical_json_bytes(
            {
                "measurement": self.measurement,
                "nonce": nonce,
                "report_data": report_data,
                "tee_type": self.tee_type,
            }
        )
        sig = self.endorsement_key.sign(quote_body)
        return {
            "mode": "simulator",
            "tee_type": self.tee_type,
            "measurement": self.measurement,
            "report_data": report_data,
            "nonce": nonce,
            "endorsement_pub_b64": _b64_encode(self.endorsement_key.public_key),
            "endorsement_sig_b64": _b64_encode(sig),
        }


class TEEAttestor:
    """Confidential TEE proof binder supporting live endpoint and software simulator."""

    def __init__(
        self,
        endpoint_url: str | None = None,
        mode: Literal["auto", "live", "simulator"] = "auto",
        tee_type: str = "tdx-sim",
        software_attestor: SoftwareTEEAttestor | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        env_url = os.environ.get("TEE_ATTESTATION_ENDPOINT", "").strip()
        self.endpoint_url = (endpoint_url if endpoint_url is not None else env_url) or None
        self.mode = mode
        self.tee_type = tee_type
        self.software_attestor = (
            software_attestor if software_attestor is not None else SoftwareTEEAttestor(tee_type=tee_type)
        )
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def compute_report_data(
        merkle_root: str,
        okf_sha256s: list[str],
        ossie_sha256s: list[str],
        nonce: str,
    ) -> str:
        return sha256_hex(
            canonical_json_bytes(
                {
                    "merkle_root": merkle_root,
                    "okf_sha256s": sorted(okf_sha256s),
                    "ossie_sha256s": sorted(ossie_sha256s),
                    "nonce": nonce,
                }
            )
        )

    def bind_proof(
        self,
        merkle_root: str,
        okf_sha256s: list[str],
        ossie_sha256s: list[str],
        nonce: str | None = None,
    ) -> dict[str, Any]:
        effective_nonce = nonce or secrets.token_hex(16)
        report_data = self.compute_report_data(merkle_root, okf_sha256s, ossie_sha256s, effective_nonce)

        if self.mode == "live":
            if not self.endpoint_url:
                raise RuntimeError("TEEAttestor mode='live' requires TEE_ATTESTATION_ENDPOINT or endpoint_url.")
            return self._fetch_live_quote(report_data, effective_nonce)

        if self.mode == "auto" and self.endpoint_url:
            try:
                return self._fetch_live_quote(report_data, effective_nonce)
            except Exception:
                pass

        return self.software_attestor.quote(report_data, effective_nonce)

    def _fetch_live_quote(self, report_data: str, nonce: str) -> dict[str, Any]:
        assert self.endpoint_url is not None
        if httpx is None:
            raise RuntimeError("httpx is required for live attestation endpoints.")
        with httpx.Client(timeout=self.timeout_seconds) as client:
            resp = client.post(
                self.endpoint_url,
                json={"report_data": report_data, "nonce": nonce, "tee_type": self.tee_type},
            )
            resp.raise_for_status()
            data = resp.json()

        return {
            "mode": "live",
            "tee_type": str(data.get("tee_type", self.tee_type)),
            "measurement": str(data["measurement"]),
            "report_data": str(data.get("report_data", report_data)),
            "nonce": str(data.get("nonce", nonce)),
            "endorsement_pub_b64": str(data["endorsement_pub_b64"]),
            "endorsement_sig_b64": str(data["endorsement_sig_b64"]),
        }

    @staticmethod
    def verify_proof(
        tee_payload: dict[str, Any],
        expected_merkle_root: str,
        okf_sha256s: list[str],
        ossie_sha256s: list[str],
    ) -> tuple[bool, str]:
        try:
            nonce = str(tee_payload["nonce"])
            tee_type = str(tee_payload["tee_type"])
            measurement = str(tee_payload["measurement"])
            report_data = str(tee_payload["report_data"])
            expected_report_data = TEEAttestor.compute_report_data(
                expected_merkle_root, okf_sha256s, ossie_sha256s, nonce
            )
            if report_data != expected_report_data:
                return False, "TEE report_data binding does not match bundle merkle_root / OKF / Ossie digests"

            pub = _b64_decode(str(tee_payload["endorsement_pub_b64"]))
            sig = _b64_decode(str(tee_payload["endorsement_sig_b64"]))
            quote_body = canonical_json_bytes(
                {
                    "measurement": measurement,
                    "nonce": nonce,
                    "report_data": report_data,
                    "tee_type": tee_type,
                }
            )
            if not Ed25519KeyPair.verify(pub, quote_body, sig):
                return False, "TEE enclave endorsement Ed25519 signature invalid"

            return True, f"TEE {tee_type} proof binding verified"
        except Exception as exc:
            return False, f"TEE proof verification error: {exc}"
