from __future__ import annotations

import base64
import hashlib
import importlib
import importlib.util
import json
import os
import re
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import httpx

from .authority import check_authority_and_boundaries
from .ledger import ReceiptLedger
from .models import AttestationCheck, OKFConcept, Principal, QueryRequest
from .okf_loader import load_okf_catalog
from .ossie_compiler import verify_attestation

_RAW_SQL_TOOL_NAMES = frozenset(
    {
        "raw_sql",
        "execute_sql",
        "execute_raw_sql",
        "run_sql",
        "run_raw_sql",
        "sql_query",
        "query_sql",
        "direct_sql",
    }
)

_RAW_SQL_ARG_KEYS = frozenset({"sql", "raw_sql", "sql_query", "statement", "ddl", "dml"})

_RAW_SQL_PATTERN = re.compile(
    r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|VIEW|DATABASE|SCHEMA)|ALTER\s+TABLE|TRUNCATE\s+TABLE)\b",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class SemanticMiddlewareConfig:
    repo_root: Path | None = None
    remote_url: str | None = None
    enforce_attestation: bool = True
    enforce_rls: bool = True
    enforce_epistemic: bool = True
    block_raw_sql: bool = True
    guarded_prefixes: tuple[str, ...] = ("/v1/",)


def _is_stp_repo_root(candidate: Path) -> bool:
    return (candidate / "okf").is_dir() and (candidate / "ossie").is_dir()


def resolve_semantic_trust_plane(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Resolve `semantic_trust_plane` from direct import, env/sibling repo, or remote URL.

    Search order:
      1. Explicit `repo_root` (or sibling `repo_root.parent / 'semantic-trust-plane'`)
      2. `SEMANTIC_TRUST_PLANE_REPO` environment variable
      3. Package root inferred from `__file__`
      4. Sibling search from `Path.cwd()` / parent directories
      5. Optional HTTP/MCP endpoint fallback (`SEMANTIC_TRUST_PLANE_URL`)
    """
    candidates: list[Path] = []
    if repo_root is not None:
        p = Path(repo_root).resolve()
        candidates.append(p)
        candidates.append(p.parent / "semantic-trust-plane")

    env_repo = os.getenv("SEMANTIC_TRUST_PLANE_REPO")
    if env_repo:
        candidates.append(Path(env_repo).resolve())

    pkg_root = Path(__file__).resolve().parents[2]
    candidates.append(pkg_root)

    cwd = Path.cwd().resolve()
    candidates.extend([cwd, cwd / "semantic-trust-plane", cwd.parent / "semantic-trust-plane"])

    resolved_root: Path | None = None
    for cand in candidates:
        if _is_stp_repo_root(cand) or (cand / "src" / "semantic_trust_plane").is_dir():
            resolved_root = cand
            break

    src_path: Path | None = None
    if resolved_root is not None and (resolved_root / "src" / "semantic_trust_plane").is_dir():
        src_path = resolved_root / "src"
        if str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))

    pkg_mod: Any = None
    if importlib.util.find_spec("semantic_trust_plane") is not None:
        pkg_mod = importlib.import_module("semantic_trust_plane")

    remote_url = os.getenv("SEMANTIC_TRUST_PLANE_URL")
    if pkg_mod is not None:
        mode = "local"
        resolved = True
    elif remote_url:
        mode = "remote"
        resolved = True
    else:
        mode = "unavailable"
        resolved = False

    return {
        "resolved": resolved,
        "mode": mode,
        "repo_root": resolved_root,
        "src_path": src_path,
        "remote_url": remote_url,
        "package": pkg_mod,
    }


def _normalize_principal(principal: Principal | dict[str, Any] | None) -> Principal:
    if isinstance(principal, Principal):
        return principal
    if isinstance(principal, dict):
        user_id = principal.get("user_id")
        role = principal.get("role")
        org_id = principal.get("org_id")
        if not user_id or not role or not org_id:
            raise PermissionError("Principal dict must include non-empty 'user_id', 'role', and 'org_id'.")
        return Principal(
            user_id=str(user_id),
            role=str(role),
            org_id=str(org_id),
            purpose=str(principal.get("purpose", "analytics")),
            allow_cross_org=bool(principal.get("allow_cross_org", False)),
        )
    raise PermissionError("A valid Principal is required for governed tool execution.")


def _scan_value_for_raw_sql(key_path: str, val: Any, *, check_sql_key: bool = False) -> str | None:
    if isinstance(val, str):
        if check_sql_key and val.strip():
            return f"Raw SQL argument '{key_path}' is forbidden."
        if _RAW_SQL_PATTERN.search(val):
            return f"Raw SQL statement detected in argument '{key_path}'."
        return None
    if isinstance(val, dict):
        for nk, nv in val.items():
            nk_str = str(nk)
            nk_low = nk_str.strip().lower()
            hit = _scan_value_for_raw_sql(
                f"{key_path}.{nk_str}" if key_path else nk_str,
                nv,
                check_sql_key=(nk_low in _RAW_SQL_ARG_KEYS),
            )
            if hit:
                return hit
        return None
    if isinstance(val, (list, tuple, set, frozenset)):
        items = sorted(val, key=str) if isinstance(val, (set, frozenset)) else val
        for idx, item in enumerate(items):
            hit = _scan_value_for_raw_sql(
                f"{key_path}[{idx}]",
                item,
                check_sql_key=check_sql_key,
            )
            if hit:
                return hit
        return None
    return None


def _contains_raw_sql(tool_name: str, arguments: dict[str, Any]) -> str | None:
    tname = tool_name.strip().lower()
    if tname in _RAW_SQL_TOOL_NAMES or "raw_sql" in tname or "direct_sql" in tname:
        return f"Tool '{tool_name}' is a raw SQL execution endpoint."

    return _scan_value_for_raw_sql("", arguments)


def _get_ed25519_cls() -> Any:
    try:
        from .crypto_provenance import Ed25519KeyPair

        return Ed25519KeyPair
    except ImportError as exc:
        raise RuntimeError(
            "crypto_provenance.Ed25519KeyPair is required to sign governed middleware tool calls."
        ) from exc


class TrustPlaneMiddleware:
    """Drop-in SDK, MCP tool wrapper, and pure-ASGI FastAPI middleware."""

    def __init__(
        self,
        config: SemanticMiddlewareConfig | None = None,
        *,
        ledger: ReceiptLedger | None = None,
        key_pair: Any | None = None,
    ) -> None:
        self.config = config or SemanticMiddlewareConfig()
        resolution = resolve_semantic_trust_plane(self.config.repo_root)
        self.repo_root: Path | None = (
            self.config.repo_root.resolve() if self.config.repo_root is not None else resolution["repo_root"]
        )
        self.remote_url: str | None = self.config.remote_url or resolution["remote_url"]
        self.ledger = ledger if ledger is not None else ReceiptLedger()
        self._key_pair = key_pair

    def _get_key_pair(self) -> Any:
        if self._key_pair is None:
            cls = _get_ed25519_cls()
            self._key_pair = cls.generate(key_id="stp-middleware")
        return self._key_pair

    def _load_catalog(self) -> dict[str, OKFConcept]:
        if self.repo_root is None or not (self.repo_root / "okf").is_dir():
            return {}
        return load_okf_catalog(self.repo_root)

    def verify_or_block(self, concept_id: str | None = None) -> list[AttestationCheck]:
        """Verify OKF <-> Ossie SHA-256 attestations and raise PermissionError on drift."""
        if self.repo_root is not None and (self.repo_root / "okf").is_dir():
            catalog = load_okf_catalog(self.repo_root)
            if concept_id is not None:
                if concept_id not in catalog:
                    raise PermissionError(f"DRIFT_BLOCKED: Unknown OKF concept '{concept_id}'.")
                check, _ = verify_attestation(catalog[concept_id], self.repo_root)
                if not check.verified:
                    raise PermissionError(f"DRIFT_BLOCKED: {check.reason}")
                return [check]

            checks: list[AttestationCheck] = []
            for concept in catalog.values():
                check, _ = verify_attestation(concept, self.repo_root)
                checks.append(check)
                if self.config.enforce_attestation and not check.verified:
                    raise PermissionError(f"DRIFT_BLOCKED: {concept.concept_id}: {check.reason}")
            return checks

        if self.remote_url:
            resp = httpx.get(f"{self.remote_url.rstrip('/')}/v1/verify", timeout=10.0)
            resp.raise_for_status()
            payload = resp.json()
            checks = [
                AttestationCheck(
                    concept_id=str(c["concept_id"]),
                    ossie_model=str(c["ossie_model"]),
                    expected_sha256=str(c["expected_sha256"]),
                    actual_sha256=str(c["actual_sha256"]),
                    verified=bool(c["verified"]),
                    reason=str(c["reason"]),
                )
                for c in payload.get("checks", [])
            ]
            if concept_id is not None:
                checks = [c for c in checks if c.concept_id == concept_id]
                if not checks:
                    raise PermissionError(f"DRIFT_BLOCKED: Unknown remote OKF concept '{concept_id}'.")
            if self.config.enforce_attestation and any(not c.verified for c in checks):
                bad = next(c for c in checks if not c.verified)
                raise PermissionError(f"DRIFT_BLOCKED: {bad.concept_id}: {bad.reason}")
            return checks

        if self.config.enforce_attestation:
            raise PermissionError("DRIFT_BLOCKED: Neither local OKF repo nor remote_url is configured.")
        return []

    def _compute_okf_header_digest(self, catalog: dict[str, OKFConcept]) -> str:
        if not catalog:
            return hashlib.sha256(b"EMPTY_OKF_CATALOG").hexdigest()
        if len(catalog) == 1:
            return next(iter(catalog.values())).doc_sha256
        pairs = sorted((cid, c.doc_sha256) for cid, c in catalog.items())
        return hashlib.sha256(json.dumps(pairs, separators=(",", ":")).encode("utf-8")).hexdigest()

    def wrap_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        principal: Principal | dict[str, Any] | None = None,
        *,
        handler: Callable[[str, dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        """Enforce capability, raw-SQL blocking, attestation, and attach Ed25519 provenance."""
        args = dict(arguments or {})
        norm_principal = _normalize_principal(principal)

        if self.config.block_raw_sql:
            sql_violation = _contains_raw_sql(tool_name, args)
            if sql_violation is not None:
                self.ledger.append(
                    {
                        "event": "middleware_raw_sql_blocked",
                        "status": "DENIED",
                        "tool_name": tool_name,
                        "principal_user": norm_principal.user_id,
                        "principal_role": norm_principal.role,
                        "principal_org": norm_principal.org_id,
                        "reason": sql_violation,
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(f"RAW_SQL_BLOCKED: {sql_violation}")

        concept_id = args.get("concept_id")
        concept_id_str = str(concept_id) if concept_id else None

        checks: list[AttestationCheck] = []
        if self.config.enforce_attestation:
            checks = self.verify_or_block(concept_id_str)

        catalog = self._load_catalog()
        okf_sha256: str | None = None
        ossie_sha256: str | None = None

        if concept_id_str is not None and concept_id_str in catalog:
            concept = catalog[concept_id_str]
            okf_sha256 = concept.doc_sha256
            if checks:
                ossie_sha256 = checks[0].actual_sha256

            raw_filters = args.get("filters") or {}
            filters = {str(k): str(v) for k, v in raw_filters.items()} if isinstance(raw_filters, dict) else {}
            if not self.config.enforce_rls and "org_id" in filters:
                filters = {k: v for k, v in filters.items() if k != "org_id"}

            req_epistemic = args.get("requested_epistemic_label")
            if not self.config.enforce_epistemic:
                req_epistemic = None

            req = QueryRequest(
                principal=norm_principal,
                concept_id=concept_id_str,
                group_by=tuple(str(g) for g in (args.get("group_by") or ())),
                filters=filters,
                requested_fields=tuple(str(f) for f in (args.get("requested_fields") or ())),
                requested_epistemic_label=str(req_epistemic) if req_epistemic is not None else None,
            )
            allowed, _, deny_reason = check_authority_and_boundaries(concept, req)
            if not allowed:
                self.ledger.append(
                    {
                        "event": "middleware_authority_denied",
                        "status": "DENIED",
                        "tool_name": tool_name,
                        "concept_id": concept_id_str,
                        "principal_user": norm_principal.user_id,
                        "principal_role": norm_principal.role,
                        "principal_org": norm_principal.org_id,
                        "reason": deny_reason,
                        "autonomous_action_executed": False,
                    }
                )
                raise PermissionError(deny_reason or "Access denied by OKF middleware policy.")
        elif checks:
            okf_sha256 = self._compute_okf_header_digest(catalog)
            ossie_sha256 = hashlib.sha256(
                json.dumps([c.actual_sha256 for c in checks], separators=(",", ":")).encode("utf-8")
            ).hexdigest()

        result_payload = handler(tool_name, args) if handler is not None else None

        receipt_idx, receipt_hash = self.ledger.append(
            {
                "event": "middleware_tool_call",
                "status": "VERIFIED",
                "tool_name": tool_name,
                "concept_id": concept_id_str,
                "principal_user": norm_principal.user_id,
                "principal_role": norm_principal.role,
                "principal_org": norm_principal.org_id,
                "okf_sha256": okf_sha256,
                "ossie_sha256": ossie_sha256,
                "attestation_verified": True,
                "autonomous_action_executed": False,
            }
        )

        kp = self._get_key_pair()
        sign_input = json.dumps(
            {
                "tool_name": tool_name,
                "concept_id": concept_id_str,
                "principal_user": norm_principal.user_id,
                "principal_role": norm_principal.role,
                "principal_org": norm_principal.org_id,
                "okf_sha256": okf_sha256,
                "ossie_sha256": ossie_sha256,
                "receipt_hash": receipt_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ed_sig_b64 = base64.b64encode(kp.sign(sign_input)).decode("ascii")
        ed_pub_b64 = base64.b64encode(kp.public_key).decode("ascii")

        return {
            "status": "VERIFIED",
            "tool_name": tool_name,
            "concept_id": concept_id_str,
            "principal": asdict(norm_principal),
            "arguments": args,
            "attestation_verified": True,
            "okf_sha256": okf_sha256,
            "ossie_sha256": ossie_sha256,
            "receipt_hash": receipt_hash,
            "receipt_index": receipt_idx,
            "ed25519_signature": ed_sig_b64,
            "ed25519_public_key": ed_pub_b64,
            "result": result_payload,
        }

    def create_fastapi_middleware(self) -> type[Any]:
        """Return a pure-ASGI middleware class that preserves SSE streaming without buffering."""
        trust = self

        class PureASGISemanticTrustMiddleware:
            def __init__(self, app: Any) -> None:
                self.app = app

            async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
                if scope.get("type") != "http":
                    await self.app(scope, receive, send)
                    return

                path = str(scope.get("path") or "")
                prefixes = trust.config.guarded_prefixes
                if prefixes and not any(path.startswith(p) for p in prefixes):
                    await self.app(scope, receive, send)
                    return

                okf_header_val = ""
                if trust.config.enforce_attestation:
                    try:
                        trust.verify_or_block()
                    except PermissionError as exc:
                        body = json.dumps(
                            {
                                "status": "DRIFT_BLOCKED",
                                "detail": str(exc),
                                "path": path,
                            }
                        ).encode("utf-8")
                        await send(
                            {
                                "type": "http.response.start",
                                "status": 409,
                                "headers": [
                                    (b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode("ascii")),
                                    (b"x-semantic-trust-verified", b"false"),
                                ],
                            }
                        )
                        await send(
                            {
                                "type": "http.response.body",
                                "body": body,
                                "more_body": False,
                            }
                        )
                        return

                catalog = trust._load_catalog()
                if catalog:
                    okf_header_val = trust._compute_okf_header_digest(catalog)

                async def send_wrapper(message: dict[str, Any]) -> None:
                    if message.get("type") == "http.response.start":
                        headers = list(message.get("headers") or [])
                        existing = {k.lower() for k, _ in headers}
                        if b"x-semantic-trust-verified" not in existing:
                            headers.append((b"x-semantic-trust-verified", b"true"))
                        if b"x-okf-sha256" not in existing and okf_header_val:
                            headers.append((b"x-okf-sha256", okf_header_val.encode("ascii")))
                        message = {**message, "headers": headers}
                    await send(message)

                await self.app(scope, receive, send_wrapper)

        return PureASGISemanticTrustMiddleware
