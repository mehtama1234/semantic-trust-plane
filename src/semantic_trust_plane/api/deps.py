from __future__ import annotations

import inspect
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request

from ..action_contracts import ActionContractManager
from ..agent_runtime import SessionRuntimeManager
from ..auth import SemanticAuthenticator
from ..compliance_engine import ComplianceEngine
from ..coordination import DistributedCoordinator
from ..crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
from ..delegation import DelegationManager
from ..engine import SemanticTrustEngine
from ..federated import FederatedTrustEngine
from ..federated_knowledge import FederatedKnowledgeEngine
from ..federation_mesh import FederationMeshManager
from ..ledger import ReceiptLedger
from ..models import Principal
from ..overrides import OverrideGovernanceQueue
from ..plugins import PluginRegistry
from ..proof_exchange import ClaimIssuer, ClaimRevocationList, ClaimVerifier
from ..replay_simulator import CounterfactualReplaySimulator
from ..self_healing import SelfHealingOrchestrator
from ..sentinel import DriftSentinel
from ..storage.base import StorageBackend
from ..telemetry import SemanticTelemetry


@dataclass
class AppContainer:
    """Shared dependency container wired into FastAPI app.state."""

    root: Path
    workspace_root: Path
    enforced: bool
    tenancy_enforced: bool
    auth: SemanticAuthenticator
    storage: StorageBackend
    coordinator: DistributedCoordinator
    key_manager: Any
    tenant_registry: Any
    plugin_registry: PluginRegistry
    runtime_ops: Any
    ledger: ReceiptLedger
    telemetry: SemanticTelemetry
    engine: SemanticTrustEngine
    proposals: OverrideGovernanceQueue
    federated: FederatedTrustEngine
    actions: ActionContractManager
    healing: SelfHealingOrchestrator
    bundle_signer: Ed25519KeyPair
    cosign_attestor: CosignAttestor
    tee_attestor: TEEAttestor
    sentinel: DriftSentinel
    federated_knowledge: FederatedKnowledgeEngine
    delegation_manager: DelegationManager
    sessions: SessionRuntimeManager
    claim_crl: ClaimRevocationList
    claim_issuer: ClaimIssuer
    claim_verifier: ClaimVerifier
    receiver_verifiers: dict[str, ClaimVerifier]
    compliance_engine: ComplianceEngine
    replay_simulator: CounterfactualReplaySimulator
    federation: FederationMeshManager
    static_web_dir: Path | None = None

    def active_bundle_signer(self, *, tenant_id: str | None = None) -> Any:
        if self.key_manager is not None and hasattr(self.key_manager, "get_signer"):
            eff_tenant = tenant_id or "default"
            if tenant_id is None:
                try:
                    from ..tenancy import get_current_tenant

                    ctx = get_current_tenant()
                    if ctx is not None and ctx.tenant_id:
                        eff_tenant = ctx.tenant_id
                except Exception:
                    pass
            try:
                return self.key_manager.get_signer(tenant_id=eff_tenant)
            except Exception:
                if eff_tenant != "default":
                    try:
                        return self.key_manager.get_signer(tenant_id="default")
                    except Exception:
                        pass
        return self.bundle_signer


def get_container(request: Request) -> AppContainer:
    container = getattr(request.app.state, "container", None)
    if container is None:
        raise HTTPException(status_code=500, detail="AppContainer is not initialized on app.state.")
    return container


def resolve_principal(
    container: AppContainer,
    *,
    fallback: Principal,
    x_api_key: str | None,
    authorization: str | None,
    x_tenant_id: str | None = None,
) -> Principal:
    if not container.enforced and not x_api_key and not authorization:
        return fallback
    try:
        principal, _ = container.auth.authenticate(x_api_key=x_api_key, authorization=authorization)
    except OverflowError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except PermissionError as exc:
        msg = str(exc)
        if "CROSS_TENANT_FORBIDDEN" in msg:
            raise HTTPException(status_code=403, detail=msg) from exc
        raise HTTPException(status_code=401, detail=msg) from exc

    if x_tenant_id is not None and x_tenant_id.strip():
        expected = principal.org_id or "default"
        if x_tenant_id.strip() != expected and not getattr(principal, "allow_cross_org", False):
            raise HTTPException(
                status_code=403,
                detail=f"CROSS_TENANT_FORBIDDEN: X-Tenant-ID '{x_tenant_id.strip()}' does not match credential tenant '{expected}'.",
            )
    return principal


def call_with_supported_kwargs(target: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke *target* passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(target)
        params = sig.parameters
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            filtered = kwargs
        else:
            filtered = {k: v for k, v in kwargs.items() if k in params}
        return target(*args, **filtered)
    except (TypeError, ValueError):
        return target(*args)


__all__ = [
    "AppContainer",
    "get_container",
    "resolve_principal",
    "call_with_supported_kwargs",
]
