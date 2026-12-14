from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import secrets
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, runtime_checkable

from .crypto_provenance import Ed25519KeyPair, _b64_decode, _b64_encode, _b64u_encode, sha256_hex

KeyStatus = Literal["ACTIVE", "VERIFY_ONLY", "RETIRED"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 key derivation (pure Python stdlib)."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _xor_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def _encrypt_seed(master_key: bytes, seed: bytes, *, kid: str, tenant_id: str) -> dict[str, Any]:
    """Encrypt a 32-byte Ed25519 seed using HKDF-SHA256 + AES-256-GCM (or stdlib EtM fallback)."""
    aad = f"{tenant_id}|{kid}".encode("utf-8")
    salt = secrets.token_bytes(16)
    derived = _hkdf_sha256(master_key, salt=salt, info=b"stp-kms-seed-wrap-v8:" + aad, length=64)
    enc_key = derived[:32]
    mac_key = derived[32:64]

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]

        nonce = secrets.token_bytes(12)
        ct = AESGCM(enc_key).encrypt(nonce, seed, aad)
        return {
            "alg": "HKDF-SHA256-AES-256-GCM",
            "salt_b64": _b64_encode(salt),
            "nonce_b64": _b64_encode(nonce),
            "ciphertext_b64": _b64_encode(ct),
        }
    except ImportError:
        nonce = secrets.token_bytes(16)
        ks = _xor_keystream(enc_key, nonce, len(seed))
        ct = bytes(a ^ b for a, b in zip(seed, ks))
        tag = hmac.new(mac_key, nonce + aad + ct, hashlib.sha256).digest()
        return {
            "alg": "HKDF-SHA256-CTR-HMAC",
            "salt_b64": _b64_encode(salt),
            "nonce_b64": _b64_encode(nonce),
            "ciphertext_b64": _b64_encode(ct),
            "tag_b64": _b64_encode(tag),
        }


def _decrypt_seed(master_key: bytes, envelope: dict[str, Any], *, kid: str, tenant_id: str) -> bytes:
    aad = f"{tenant_id}|{kid}".encode("utf-8")
    salt = _b64_decode(str(envelope["salt_b64"]))
    nonce = _b64_decode(str(envelope["nonce_b64"]))
    ct = _b64_decode(str(envelope["ciphertext_b64"]))
    alg = str(envelope["alg"])
    derived = _hkdf_sha256(master_key, salt=salt, info=b"stp-kms-seed-wrap-v8:" + aad, length=64)
    enc_key = derived[:32]
    mac_key = derived[32:64]

    if alg == "HKDF-SHA256-AES-256-GCM":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]

        return AESGCM(enc_key).decrypt(nonce, ct, aad)

    if alg == "HKDF-SHA256-CTR-HMAC":
        expected_tag = hmac.new(mac_key, nonce + aad + ct, hashlib.sha256).digest()
        actual_tag = _b64_decode(str(envelope["tag_b64"]))
        if not hmac.compare_digest(expected_tag, actual_tag):
            raise ValueError("KMS encrypted seed integrity check (HMAC tag) failed.")
        ks = _xor_keystream(enc_key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))

    raise ValueError(f"Unsupported encrypted seed algorithm: {alg!r}")


@dataclass(frozen=True)
class KeyRecord:
    """Versioned signing key metadata record."""

    kid: str
    algorithm: str = "Ed25519"
    public_key_b64: str = ""
    status: KeyStatus = "ACTIVE"
    created_utc: str = ""
    rotated_utc: str | None = None
    tenant_id: str = "default"
    provider: str = "local"

    def to_jwk(self) -> dict[str, Any]:
        pub_bytes = _b64_decode(self.public_key_b64) if self.public_key_b64 else b""
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": self.kid,
            "x": _b64u_encode(pub_bytes) if pub_bytes else "",
            "status": self.status,
            "tenant_id": self.tenant_id,
            "provider": self.provider,
            "public_key_b64": self.public_key_b64,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KeyRecord:
        return cls(
            kid=str(data["kid"]),
            algorithm=str(data.get("algorithm", "Ed25519")),
            public_key_b64=str(data.get("public_key_b64", "")),
            status=str(data.get("status", "ACTIVE")),  # type: ignore[arg-type]
            created_utc=str(data.get("created_utc", "")),
            rotated_utc=str(data["rotated_utc"]) if data.get("rotated_utc") is not None else None,
            tenant_id=str(data.get("tenant_id", "default")),
            provider=str(data.get("provider", "local")),
        )


@runtime_checkable
class KeyManager(Protocol):
    """Protocol for KMS-backed signing, verification, rotation, and JWKS publishing."""

    provider_name: str

    def active_kid(self, *, tenant_id: str = "default") -> str: ...

    def sign(
        self,
        message: bytes,
        *,
        kid: str | None = None,
        tenant_id: str = "default",
    ) -> tuple[str, bytes]: ...

    def verify(
        self,
        message: bytes,
        signature: bytes,
        *,
        kid: str | None = None,
        public_key_b64: str | None = None,
    ) -> bool: ...

    def rotate(self, *, new_kid: str | None = None, tenant_id: str = "default") -> KeyRecord: ...

    def retire(self, kid: str) -> KeyRecord: ...

    def public_jwks(self) -> dict[str, Any]: ...

    def get_signer(self, *, kid: str | None = None, tenant_id: str = "default") -> Any: ...

    def list_keys(self, *, tenant_id: str | None = None) -> list[KeyRecord]: ...


class RemoteKMSSigner:
    """Signer proxy compatible with Ed25519KeyPair consumers for cloud/HSM KMS adapters."""

    def __init__(
        self,
        *,
        key_id: str,
        public_key: bytes,
        sign_fn: Any,
    ) -> None:
        self.key_id = key_id
        self.public_key = public_key
        self._sign_fn = sign_fn

    def sign(self, message: bytes) -> bytes:
        return bytes(self._sign_fn(message))

    def public_jwk(self) -> dict[str, Any]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64u_encode(self.public_key),
            "kid": self.key_id,
        }


class LocalEncryptedKeyManager:
    """Zero-dependency local Ed25519 KeyManager with HKDF-SHA256 encrypted seed persistence."""

    provider_name = "local"
    _COLLECTION = "kms_keys"
    _ALL_PARTITION = "__all__"

    def __init__(
        self,
        master_key: bytes | str | None = None,
        storage: Any | None = None,
        *,
        default_tenant_id: str = "default",
        auto_bootstrap: bool = True,
    ) -> None:
        raw_mk = master_key
        if raw_mk is None:
            raw_mk = os.getenv("SEMANTIC_KMS_MASTER_KEY", "").strip() or "semantic-trust-plane-dev-kms-master-key"
        if isinstance(raw_mk, str):
            self._master_key = hashlib.sha256(raw_mk.encode("utf-8")).digest()
        else:
            if len(raw_mk) < 16:
                raise ValueError("master_key bytes must be at least 16 bytes.")
            self._master_key = bytes(raw_mk)

        self._storage = storage
        self._default_tenant_id = default_tenant_id
        self._lock = threading.RLock()
        self._records: dict[str, KeyRecord] = {}
        self._encrypted_envelopes: dict[str, dict[str, Any]] = {}
        self._signers: dict[str, Ed25519KeyPair] = {}
        self._seq = 0

        self._load_from_storage()
        if auto_bootstrap and not self._active_record_for_tenant(self._default_tenant_id):
            self.rotate(tenant_id=self._default_tenant_id)

    def _load_from_storage(self) -> None:
        if self._storage is None:
            return
        with self._lock:
            rows = list(self._storage.list_records(self._COLLECTION, self._ALL_PARTITION))
            if not rows:
                rows = list(self._storage.list_records(self._COLLECTION, self._default_tenant_id))
            for doc in rows:
                rec = KeyRecord.from_dict(doc)
                self._records[rec.kid] = rec
                env = doc.get("encrypted_seed_json")
                if isinstance(env, dict):
                    self._encrypted_envelopes[rec.kid] = copy.deepcopy(env)
                elif isinstance(env, str):
                    self._encrypted_envelopes[rec.kid] = json.loads(env)
            self._seq = max(self._seq, len(self._records))

    def _persist_record(self, rec: KeyRecord, envelope: dict[str, Any]) -> None:
        if self._storage is None:
            return
        doc = {
            **rec.to_dict(),
            "encrypted_seed_json": copy.deepcopy(envelope),
        }
        self._storage.put_record(self._COLLECTION, rec.tenant_id, rec.kid, doc)
        if rec.tenant_id != self._ALL_PARTITION:
            self._storage.put_record(self._COLLECTION, self._ALL_PARTITION, rec.kid, doc)

    def _active_record_for_tenant(self, tenant_id: str) -> KeyRecord | None:
        candidates = [
            rec
            for rec in self._records.values()
            if rec.tenant_id == tenant_id and rec.status == "ACTIVE"
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda r: (r.created_utc, r.kid), reverse=True)
        return candidates[0]

    def _ensure_signer(self, rec: KeyRecord) -> Ed25519KeyPair:
        if rec.kid in self._signers:
            return self._signers[rec.kid]
        env = self._encrypted_envelopes.get(rec.kid)
        if env is None:
            raise KeyError(f"Missing encrypted seed material for key '{rec.kid}'.")
        seed = _decrypt_seed(self._master_key, env, kid=rec.kid, tenant_id=rec.tenant_id)
        kp = Ed25519KeyPair.generate(seed=seed, key_id=rec.kid)
        self._signers[rec.kid] = kp
        return kp

    def active_kid(self, *, tenant_id: str = "default") -> str:
        with self._lock:
            self._load_from_storage()
            rec = self._active_record_for_tenant(tenant_id)
            if rec is None and tenant_id != self._default_tenant_id:
                rec = self._active_record_for_tenant(self._default_tenant_id)
            if rec is None:
                rec = self.rotate(tenant_id=tenant_id)
            return rec.kid

    def get_signer(self, *, kid: str | None = None, tenant_id: str = "default") -> Ed25519KeyPair:
        with self._lock:
            self._load_from_storage()
            target_kid = kid or self.active_kid(tenant_id=tenant_id)
            rec = self._records.get(target_kid)
            if rec is None:
                raise KeyError(f"Unknown key id '{target_kid}'.")
            if rec.status == "RETIRED":
                raise PermissionError(f"Key '{target_kid}' is RETIRED and cannot be used for signing.")
            return self._ensure_signer(rec)

    def sign(
        self,
        message: bytes,
        *,
        kid: str | None = None,
        tenant_id: str = "default",
    ) -> tuple[str, bytes]:
        with self._lock:
            self._load_from_storage()
            target_kid = kid or self.active_kid(tenant_id=tenant_id)
            rec = self._records.get(target_kid)
            if rec is None:
                raise KeyError(f"Unknown key id '{target_kid}'.")
            if rec.status != "ACTIVE" and kid is None:
                raise PermissionError(f"Key '{target_kid}' has status '{rec.status}', expected ACTIVE.")
            if rec.status == "RETIRED":
                raise PermissionError(f"Key '{target_kid}' is RETIRED and cannot sign.")
            signer = self._ensure_signer(rec)
            return rec.kid, signer.sign(message)

    def verify(
        self,
        message: bytes,
        signature: bytes,
        *,
        kid: str | None = None,
        public_key_b64: str | None = None,
    ) -> bool:
        with self._lock:
            self._load_from_storage()
            if public_key_b64 is not None:
                try:
                    return Ed25519KeyPair.verify(_b64_decode(public_key_b64), message, signature)
                except Exception:
                    return False
            if kid is not None:
                rec = self._records.get(kid)
                if rec is None or rec.status == "RETIRED":
                    return False
                try:
                    return Ed25519KeyPair.verify(_b64_decode(rec.public_key_b64), message, signature)
                except Exception:
                    return False
            # Try all non-retired keys
            for rec in self._records.values():
                if rec.status == "RETIRED":
                    continue
                try:
                    if Ed25519KeyPair.verify(_b64_decode(rec.public_key_b64), message, signature):
                        return True
                except Exception:
                    continue
            return False

    def rotate(self, *, new_kid: str | None = None, tenant_id: str = "default") -> KeyRecord:
        with self._lock:
            self._load_from_storage()
            now = _utc_now_iso()
            self._seq += 1
            eff_kid = (new_kid or f"stp-ed25519-{tenant_id}-v{self._seq}-{secrets.token_hex(4)}").strip()
            if eff_kid in self._records:
                raise ValueError(f"Key id '{eff_kid}' already exists.")

            # Demote current ACTIVE key(s) for this tenant to VERIFY_ONLY
            for old_kid, old_rec in list(self._records.items()):
                if old_rec.tenant_id == tenant_id and old_rec.status == "ACTIVE":
                    demoted = KeyRecord(
                        kid=old_rec.kid,
                        algorithm=old_rec.algorithm,
                        public_key_b64=old_rec.public_key_b64,
                        status="VERIFY_ONLY",
                        created_utc=old_rec.created_utc,
                        rotated_utc=now,
                        tenant_id=old_rec.tenant_id,
                        provider=self.provider_name,
                    )
                    self._records[old_kid] = demoted
                    if old_kid in self._encrypted_envelopes:
                        self._persist_record(demoted, self._encrypted_envelopes[old_kid])

            kp = Ed25519KeyPair.generate(key_id=eff_kid)
            envelope = _encrypt_seed(self._master_key, kp.seed, kid=eff_kid, tenant_id=tenant_id)
            rec = KeyRecord(
                kid=eff_kid,
                algorithm="Ed25519",
                public_key_b64=_b64_encode(kp.public_key),
                status="ACTIVE",
                created_utc=now,
                rotated_utc=None,
                tenant_id=tenant_id,
                provider=self.provider_name,
            )
            self._records[eff_kid] = rec
            self._encrypted_envelopes[eff_kid] = envelope
            self._signers[eff_kid] = kp
            self._persist_record(rec, envelope)
            return rec

    def retire(self, kid: str) -> KeyRecord:
        with self._lock:
            self._load_from_storage()
            if kid not in self._records:
                raise KeyError(f"Unknown key id '{kid}'.")
            rec = self._records[kid]
            if rec.status == "ACTIVE":
                has_other_active = any(
                    r.kid != kid and r.tenant_id == rec.tenant_id and r.status == "ACTIVE"
                    for r in self._records.values()
                )
                if not has_other_active:
                    raise ValueError(f"Cannot retire sole ACTIVE key '{kid}'; call rotate() first.")
            retired = KeyRecord(
                kid=rec.kid,
                algorithm=rec.algorithm,
                public_key_b64=rec.public_key_b64,
                status="RETIRED",
                created_utc=rec.created_utc,
                rotated_utc=rec.rotated_utc or _utc_now_iso(),
                tenant_id=rec.tenant_id,
                provider=self.provider_name,
            )
            self._records[kid] = retired
            self._signers.pop(kid, None)
            if kid in self._encrypted_envelopes:
                self._persist_record(retired, self._encrypted_envelopes[kid])
            return retired

    def public_jwks(self) -> dict[str, Any]:
        with self._lock:
            self._load_from_storage()
            keys = [
                rec.to_jwk()
                for rec in sorted(self._records.values(), key=lambda r: (r.created_utc, r.kid))
                if rec.status in ("ACTIVE", "VERIFY_ONLY")
            ]
            return {"keys": keys}

    def list_keys(self, *, tenant_id: str | None = None) -> list[KeyRecord]:
        with self._lock:
            self._load_from_storage()
            recs = list(self._records.values())
            if tenant_id is not None:
                recs = [r for r in recs if r.tenant_id == tenant_id]
            recs.sort(key=lambda r: (r.created_utc, r.kid))
            return recs


class _BaseCloudKMSAdapter:
    """Shared versioned KeyRecord lifecycle for cloud KMS adapters with injectable clients."""

    provider_name: str = "cloud"

    def __init__(self, *, primary_kid: str, default_tenant_id: str = "default") -> None:
        self._lock = threading.RLock()
        self._primary_kid = primary_kid
        self._default_tenant_id = default_tenant_id
        self._records: dict[str, KeyRecord] = {}
        self._seq = 1

    def _register_record(self, rec: KeyRecord) -> KeyRecord:
        self._records[rec.kid] = rec
        return rec

    def _active_kid_locked(self, tenant_id: str) -> str:
        active = [r for r in self._records.values() if r.tenant_id == tenant_id and r.status == "ACTIVE"]
        if not active:
            active = [r for r in self._records.values() if r.status == "ACTIVE"]
        if active:
            active.sort(key=lambda r: (r.created_utc, r.kid), reverse=True)
            return active[0].kid
        return self._primary_kid

    def active_kid(self, *, tenant_id: str = "default") -> str:
        with self._lock:
            return self._active_kid_locked(tenant_id)

    def list_keys(self, *, tenant_id: str | None = None) -> list[KeyRecord]:
        with self._lock:
            recs = list(self._records.values())
            if tenant_id is not None:
                recs = [r for r in recs if r.tenant_id == tenant_id]
            return sorted(recs, key=lambda r: (r.created_utc, r.kid))

    def retire(self, kid: str) -> KeyRecord:
        with self._lock:
            if kid not in self._records:
                raise KeyError(f"Unknown key id '{kid}'.")
            rec = self._records[kid]
            retired = KeyRecord(
                kid=rec.kid,
                algorithm=rec.algorithm,
                public_key_b64=rec.public_key_b64,
                status="RETIRED",
                created_utc=rec.created_utc,
                rotated_utc=rec.rotated_utc or _utc_now_iso(),
                tenant_id=rec.tenant_id,
                provider=self.provider_name,
            )
            self._records[kid] = retired
            return retired

    def public_jwks(self) -> dict[str, Any]:
        with self._lock:
            return {
                "keys": [
                    rec.to_jwk()
                    for rec in sorted(self._records.values(), key=lambda r: (r.created_utc, r.kid))
                    if rec.status in ("ACTIVE", "VERIFY_ONLY")
                ]
            }


class AWSKMSAdapter(_BaseCloudKMSAdapter):
    """AWS KMS KeyManager adapter supporting boto3 or injected test-double client."""

    provider_name = "aws"

    def __init__(
        self,
        key_arn: str,
        *,
        client: Any | None = None,
        region_name: str = "us-east-1",
        signing_algorithm: str = "EDDSA",
        default_tenant_id: str = "default",
    ) -> None:
        if not str(key_arn).strip():
            raise ValueError("AWSKMSAdapter requires a non-empty key_arn.")
        self.key_arn = str(key_arn).strip()
        self.region_name = region_name
        self.signing_algorithm = signing_algorithm
        self._client = client
        super().__init__(primary_kid=self.key_arn, default_tenant_id=default_tenant_id)
        pub_b64 = self._try_fetch_pubkey_b64(self.key_arn)
        self._register_record(
            KeyRecord(
                kid=self.key_arn,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=_utc_now_iso(),
                tenant_id=default_tenant_id,
                provider=self.provider_name,
            )
        )

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "AWSKMSAdapter requires 'boto3' when no client= double is provided "
                "(install semantic-trust-plane[kms])."
            ) from exc
        try:
            self._client = boto3.client("kms", region_name=self.region_name)
        except Exception as exc:
            raise RuntimeError(f"Failed to initialize AWS KMS client: {exc}") from exc
        return self._client

    def _try_fetch_pubkey_b64(self, key_id: str) -> str:
        if self._client is None:
            return ""
        fn = getattr(self._client, "get_public_key", None)
        if not callable(fn):
            return ""
        try:
            resp = fn(KeyId=key_id)
            raw = resp.get("PublicKey") if isinstance(resp, dict) else getattr(resp, "PublicKey", None)
            if isinstance(raw, bytes):
                return _b64_encode(raw[-32:] if len(raw) >= 32 else raw)
            if isinstance(raw, str):
                return raw
        except Exception:
            pass
        return ""

    def sign(
        self,
        message: bytes,
        *,
        kid: str | None = None,
        tenant_id: str = "default",
    ) -> tuple[str, bytes]:
        client = self._get_client()
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            raise PermissionError(f"AWS KMS key '{target_kid}' is RETIRED.")
        resp = client.sign(
            KeyId=target_kid,
            Message=message,
            MessageType="RAW",
            SigningAlgorithm=self.signing_algorithm,
        )
        sig = resp["Signature"] if isinstance(resp, dict) else resp.Signature
        used_kid = str(resp.get("KeyId", target_kid)) if isinstance(resp, dict) else target_kid
        return used_kid, bytes(sig)

    def verify(
        self,
        message: bytes,
        signature: bytes,
        *,
        kid: str | None = None,
        public_key_b64: str | None = None,
    ) -> bool:
        if public_key_b64:
            try:
                pub = _b64_decode(public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                pass
        client = self._get_client()
        target_kid = kid or self.active_kid()
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            return False
        verify_fn = getattr(client, "verify", None)
        if callable(verify_fn):
            try:
                resp = verify_fn(
                    KeyId=target_kid,
                    Message=message,
                    Signature=signature,
                    MessageType="RAW",
                    SigningAlgorithm=self.signing_algorithm,
                )
                return bool(resp.get("SignatureValid", False) if isinstance(resp, dict) else resp.SignatureValid)
            except Exception:
                return False
        if rec is not None and rec.public_key_b64:
            try:
                pub = _b64_decode(rec.public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                return False
        return False

    def rotate(self, *, new_kid: str | None = None, tenant_id: str = "default") -> KeyRecord:
        client = self._get_client()
        now = _utc_now_iso()
        with self._lock:
            self._seq += 1
            eff_kid = new_kid
            if eff_kid is None:
                create_fn = getattr(client, "create_key", None)
                if callable(create_fn):
                    created = create_fn(Description=f"stp-{tenant_id}-v{self._seq}")
                    meta = created.get("KeyMetadata", {}) if isinstance(created, dict) else {}
                    eff_kid = str(meta.get("Arn") or meta.get("KeyId") or f"{self.key_arn}-v{self._seq}")
                else:
                    eff_kid = f"{self.key_arn}-v{self._seq}"

            for k, old in list(self._records.items()):
                if old.tenant_id == tenant_id and old.status == "ACTIVE":
                    self._records[k] = KeyRecord(
                        kid=old.kid,
                        algorithm=old.algorithm,
                        public_key_b64=old.public_key_b64,
                        status="VERIFY_ONLY",
                        created_utc=old.created_utc,
                        rotated_utc=now,
                        tenant_id=old.tenant_id,
                        provider=self.provider_name,
                    )

            pub_b64 = self._try_fetch_pubkey_b64(eff_kid)
            rec = KeyRecord(
                kid=eff_kid,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=now,
                tenant_id=tenant_id,
                provider=self.provider_name,
            )
            return self._register_record(rec)

    def get_signer(self, *, kid: str | None = None, tenant_id: str = "default") -> RemoteKMSSigner:
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        pub = _b64_decode(rec.public_key_b64) if (rec and rec.public_key_b64) else hashlib.sha256(target_kid.encode("utf-8")).digest()
        return RemoteKMSSigner(
            key_id=target_kid,
            public_key=pub,
            sign_fn=lambda msg: self.sign(msg, kid=target_kid, tenant_id=tenant_id)[1],
        )


class GCPKMSAdapter(_BaseCloudKMSAdapter):
    """Google Cloud KMS KeyManager adapter supporting google-cloud-kms or injected client."""

    provider_name = "gcp"

    def __init__(
        self,
        key_resource_name: str,
        *,
        client: Any | None = None,
        default_tenant_id: str = "default",
    ) -> None:
        if not str(key_resource_name).strip():
            raise ValueError("GCPKMSAdapter requires a non-empty key_resource_name.")
        self.key_resource_name = str(key_resource_name).strip()
        self._client = client
        super().__init__(primary_kid=self.key_resource_name, default_tenant_id=default_tenant_id)
        pub_b64 = self._try_fetch_pubkey_b64(self.key_resource_name)
        self._register_record(
            KeyRecord(
                kid=self.key_resource_name,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=_utc_now_iso(),
                tenant_id=default_tenant_id,
                provider=self.provider_name,
            )
        )

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from google.cloud import kms  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "GCPKMSAdapter requires 'google-cloud-kms' when no client= double is provided "
                "(install semantic-trust-plane[kms])."
            ) from exc
        try:
            self._client = kms.KeyManagementServiceClient()
        except Exception as exc:
            raise RuntimeError(f"Failed to initialize GCP KMS client: {exc}") from exc
        return self._client

    def _try_fetch_pubkey_b64(self, key_name: str) -> str:
        if self._client is None:
            return ""
        fn = getattr(self._client, "get_public_key", None)
        if not callable(fn):
            return ""
        try:
            resp = fn(request={"name": key_name})
            raw = resp.get("public_key_b64") if isinstance(resp, dict) else getattr(resp, "pem", "")
            if isinstance(raw, bytes):
                return _b64_encode(raw[-32:] if len(raw) >= 32 else raw)
            if isinstance(raw, str) and not raw.startswith("-----"):
                return raw
        except Exception:
            pass
        return ""

    def sign(
        self,
        message: bytes,
        *,
        kid: str | None = None,
        tenant_id: str = "default",
    ) -> tuple[str, bytes]:
        client = self._get_client()
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            raise PermissionError(f"GCP KMS key '{target_kid}' is RETIRED.")
        digest = hashlib.sha256(message).digest()
        resp = client.asymmetric_sign(
            request={
                "name": target_kid,
                "digest": {"sha256": digest},
                "data": message,
            }
        )
        sig = resp["signature"] if isinstance(resp, dict) else resp.signature
        return target_kid, bytes(sig)

    def verify(
        self,
        message: bytes,
        signature: bytes,
        *,
        kid: str | None = None,
        public_key_b64: str | None = None,
    ) -> bool:
        if public_key_b64:
            try:
                pub = _b64_decode(public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                pass
        client = self._get_client()
        target_kid = kid or self.active_kid()
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            return False
        verify_fn = getattr(client, "verify", None)
        if callable(verify_fn):
            try:
                res = verify_fn(name=target_kid, message=message, signature=signature)
                return bool(res.get("valid", res) if isinstance(res, dict) else res)
            except Exception:
                return False
        if rec is not None and rec.public_key_b64:
            try:
                pub = _b64_decode(rec.public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                return False
        return False

    def rotate(self, *, new_kid: str | None = None, tenant_id: str = "default") -> KeyRecord:
        client = self._get_client()
        now = _utc_now_iso()
        with self._lock:
            self._seq += 1
            eff_kid = new_kid
            if eff_kid is None:
                create_fn = getattr(client, "create_crypto_key_version", None)
                if callable(create_fn):
                    parent = self.key_resource_name.split("/cryptoKeyVersions/")[0]
                    created = create_fn(request={"parent": parent})
                    eff_kid = str(
                        created.get("name") if isinstance(created, dict) else getattr(created, "name", "")
                    ) or f"{parent}/cryptoKeyVersions/{self._seq}"
                else:
                    base = self.key_resource_name.split("/cryptoKeyVersions/")[0]
                    eff_kid = f"{base}/cryptoKeyVersions/{self._seq}"

            for k, old in list(self._records.items()):
                if old.tenant_id == tenant_id and old.status == "ACTIVE":
                    self._records[k] = KeyRecord(
                        kid=old.kid,
                        algorithm=old.algorithm,
                        public_key_b64=old.public_key_b64,
                        status="VERIFY_ONLY",
                        created_utc=old.created_utc,
                        rotated_utc=now,
                        tenant_id=old.tenant_id,
                        provider=self.provider_name,
                    )

            pub_b64 = self._try_fetch_pubkey_b64(eff_kid)
            rec = KeyRecord(
                kid=eff_kid,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=now,
                tenant_id=tenant_id,
                provider=self.provider_name,
            )
            return self._register_record(rec)

    def get_signer(self, *, kid: str | None = None, tenant_id: str = "default") -> RemoteKMSSigner:
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        pub = _b64_decode(rec.public_key_b64) if (rec and rec.public_key_b64) else hashlib.sha256(target_kid.encode("utf-8")).digest()
        return RemoteKMSSigner(
            key_id=target_kid,
            public_key=pub,
            sign_fn=lambda msg: self.sign(msg, kid=target_kid, tenant_id=tenant_id)[1],
        )


class VaultTransitAdapter(_BaseCloudKMSAdapter):
    """HashiCorp Vault Transit KeyManager adapter supporting hvac or injected client."""

    provider_name = "vault"

    def __init__(
        self,
        vault_addr: str,
        key_name: str,
        *,
        token: str | None = None,
        mount_point: str = "transit",
        client: Any | None = None,
        default_tenant_id: str = "default",
    ) -> None:
        if not str(vault_addr).strip() or not str(key_name).strip():
            raise ValueError("VaultTransitAdapter requires non-empty vault_addr and key_name.")
        self.vault_addr = str(vault_addr).strip()
        self.key_name = str(key_name).strip()
        self.token = token or os.getenv("VAULT_TOKEN")
        self.mount_point = mount_point
        self._client = client
        super().__init__(primary_kid=f"{self.key_name}:v1", default_tenant_id=default_tenant_id)
        pub_b64 = self._try_fetch_pubkey_b64(version=1)
        self._register_record(
            KeyRecord(
                kid=f"{self.key_name}:v1",
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=_utc_now_iso(),
                tenant_id=default_tenant_id,
                provider=self.provider_name,
            )
        )

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import hvac  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "VaultTransitAdapter requires 'hvac' when no client= double is provided "
                "(install semantic-trust-plane[kms])."
            ) from exc
        if not self.token:
            raise RuntimeError("VaultTransitAdapter requires a Vault token (token= or VAULT_TOKEN).")
        self._client = hvac.Client(url=self.vault_addr, token=self.token)
        return self._client

    def _transit(self) -> Any:
        client = self._get_client()
        secrets_attr = getattr(client, "secrets", None)
        if secrets_attr is not None and getattr(secrets_attr, "transit", None) is not None:
            return secrets_attr.transit
        return client

    def _try_fetch_pubkey_b64(self, *, version: int = 1) -> str:
        if self._client is None:
            return ""
        transit = self._transit()
        read_fn = getattr(transit, "read_key", None)
        if not callable(read_fn):
            return ""
        try:
            resp = read_fn(name=self.key_name, mount_point=self.mount_point)
            keys = resp.get("data", {}).get("keys", {}) if isinstance(resp, dict) else {}
            entry = keys.get(str(version)) or {}
            pub = entry.get("public_key", "")
            if isinstance(pub, str) and pub:
                return pub
        except Exception:
            pass
        return ""

    @staticmethod
    def _extract_version(kid: str) -> int | None:
        if ":v" in kid:
            try:
                return int(kid.rsplit(":v", 1)[1])
            except ValueError:
                return None
        return None

    def sign(
        self,
        message: bytes,
        *,
        kid: str | None = None,
        tenant_id: str = "default",
    ) -> tuple[str, bytes]:
        transit = self._transit()
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            raise PermissionError(f"Vault Transit key '{target_kid}' is RETIRED.")
        ver = self._extract_version(target_kid)
        b64_input = _b64_encode(message)
        kwargs: dict[str, Any] = {
            "name": self.key_name,
            "hash_input": b64_input,
            "mount_point": self.mount_point,
        }
        if ver is not None:
            kwargs["key_version"] = ver
        resp = transit.sign_data(**kwargs)
        raw_sig = resp.get("data", {}).get("signature", "") if isinstance(resp, dict) else str(resp)
        if isinstance(raw_sig, bytes):
            return target_kid, raw_sig
        sig_str = str(raw_sig)
        if sig_str.startswith("vault:"):
            parts = sig_str.split(":", 2)
            sig_b64 = parts[2] if len(parts) == 3 else sig_str
            return target_kid, _b64_decode(sig_b64)
        return target_kid, _b64_decode(sig_str)

    def verify(
        self,
        message: bytes,
        signature: bytes,
        *,
        kid: str | None = None,
        public_key_b64: str | None = None,
    ) -> bool:
        if public_key_b64:
            try:
                pub = _b64_decode(public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                pass
        transit = self._transit()
        target_kid = kid or self.active_kid()
        rec = self._records.get(target_kid)
        if rec is not None and rec.status == "RETIRED":
            return False
        ver = self._extract_version(target_kid) or 1
        vault_sig = f"vault:v{ver}:{_b64_encode(signature)}"
        verify_fn = getattr(transit, "verify_signed_data", None)
        if callable(verify_fn):
            try:
                resp = verify_fn(
                    name=self.key_name,
                    hash_input=_b64_encode(message),
                    signature=vault_sig,
                    mount_point=self.mount_point,
                )
                return bool(resp.get("data", {}).get("valid", False) if isinstance(resp, dict) else resp)
            except Exception:
                return False
        if rec is not None and rec.public_key_b64:
            try:
                pub = _b64_decode(rec.public_key_b64)
                if len(pub) == 32:
                    return Ed25519KeyPair.verify(pub, message, signature)
            except Exception:
                return False
        return False

    def rotate(self, *, new_kid: str | None = None, tenant_id: str = "default") -> KeyRecord:
        transit = self._transit()
        now = _utc_now_iso()
        with self._lock:
            rotate_fn = getattr(transit, "rotate_key", None)
            if callable(rotate_fn):
                rotate_fn(name=self.key_name, mount_point=self.mount_point)
            self._seq += 1
            eff_kid = new_kid or f"{self.key_name}:v{self._seq}"

            for k, old in list(self._records.items()):
                if old.tenant_id == tenant_id and old.status == "ACTIVE":
                    self._records[k] = KeyRecord(
                        kid=old.kid,
                        algorithm=old.algorithm,
                        public_key_b64=old.public_key_b64,
                        status="VERIFY_ONLY",
                        created_utc=old.created_utc,
                        rotated_utc=now,
                        tenant_id=old.tenant_id,
                        provider=self.provider_name,
                    )

            pub_b64 = self._try_fetch_pubkey_b64(version=self._seq)
            rec = KeyRecord(
                kid=eff_kid,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="ACTIVE",
                created_utc=now,
                tenant_id=tenant_id,
                provider=self.provider_name,
            )
            return self._register_record(rec)

    def get_signer(self, *, kid: str | None = None, tenant_id: str = "default") -> RemoteKMSSigner:
        target_kid = kid or self.active_kid(tenant_id=tenant_id)
        rec = self._records.get(target_kid)
        pub = _b64_decode(rec.public_key_b64) if (rec and rec.public_key_b64) else hashlib.sha256(target_kid.encode("utf-8")).digest()
        return RemoteKMSSigner(
            key_id=target_kid,
            public_key=pub,
            sign_fn=lambda msg: self.sign(msg, kid=target_kid, tenant_id=tenant_id)[1],
        )


def build_key_manager_from_env(storage: Any | None = None) -> KeyManager:
    """Instantiate the configured KeyManager provider from environment variables."""
    provider = os.getenv("SEMANTIC_KMS_PROVIDER", "local").strip().lower() or "local"
    if provider == "aws":
        return AWSKMSAdapter(
            key_arn=os.getenv("SEMANTIC_AWS_KMS_KEY_ARN", ""),
            region_name=os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", "us-east-1")),
        )
    if provider == "gcp":
        return GCPKMSAdapter(
            key_resource_name=os.getenv("SEMANTIC_GCP_KMS_KEY_NAME", ""),
        )
    if provider == "vault":
        return VaultTransitAdapter(
            vault_addr=os.getenv("VAULT_ADDR", "http://127.0.0.1:8200"),
            key_name=os.getenv("SEMANTIC_VAULT_TRANSIT_KEY", "semantic-trust-plane"),
            token=os.getenv("VAULT_TOKEN"),
        )
    return LocalEncryptedKeyManager(storage=storage)
