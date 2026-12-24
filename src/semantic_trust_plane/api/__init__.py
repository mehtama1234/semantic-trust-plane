from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from ..action_contracts import ActionContractManager
from ..agent_runtime import AttentionBudget, PlaneName, ProposalControlAction, SessionRuntimeManager
from ..auth import SemanticAuthenticator
from ..compliance_engine import (
    ALL_FRAMEWORKS,
    ComplianceEngine,
    RegulatoryFrameworkId,
    verify_compliance_bundle,
)
from ..coordination import DistributedCoordinator, InMemoryCoordinator, RedisCoordinator
from ..crypto_provenance import CosignAttestor, Ed25519KeyPair, TEEAttestor
from ..delegation import DelegationManager
from ..engine import SemanticTrustEngine
from ..eval_gate import run_locked_eval_gate
from ..federated import FederatedTrustEngine
from ..federated_knowledge import FederatedKnowledgeEngine, FederatedKnowledgeRequest
from ..federation_mesh import (
    EquivocationError,
    FederationAuthError,
    FederationConflictError,
    FederationMeshManager,
    FederationValidationError,
)
from ..graph import build_lineage_graph
from ..ledger import ReceiptLedger, verify_audit_bundle
from ..models import FederatedQueryRequest, FederatedSubQuery, Principal, QueryRequest
from ..nl_router import resolve_nl_question
from ..observatory import MESH_VERSION, collect_workspace_observatory
from ..ossie_compiler import compile_ossie_sql, load_ossie_model, verify_attestation
from ..overrides import OverrideGovernanceQueue
from ..plugins import PluginRegistry
from ..preflight import run_production_preflight
from ..proof_exchange import ClaimIssuer, ClaimRevocationList, ClaimVerifier
from ..replay_simulator import CounterfactualReplaySimulator, PolicyCandidateSpec
from ..self_healing import SelfHealingOrchestrator
from ..sentinel import DriftSentinel
from ..storage.base import StorageBackend
from ..storage.postgres_backend import PostgresStorageBackend
from ..storage.sqlite_backend import SQLiteStorageBackend
from ..streaming_guard import StreamGuardConfig, StreamingSemanticGuard, StreamType
from ..telemetry import SemanticTelemetry
from ..universal_adapters import export_adapter, import_adapter
from ..warehouse import init_warehouse
from .deps import AppContainer, call_with_supported_kwargs
from .routers import ALL_ROUTERS
from .schemas import (
    ActionDraftPayload,
    ActionExecutePayload,
    ActionRollbackPayload,
    ActionSignPayload,
    AdapterExportPayload,
    AdapterImportPayload,
    AskPayload,
    CompilePayload,
    ComplianceCertifyPayload,
    DelegationAttenuatePayload,
    DelegationIssuePayload,
    DelegationRevokePayload,
    DelegationVerifyPayload,
    ExchangeCountersignPayload,
    ExchangeIssuePayload,
    ExchangeRevokePayload,
    ExchangeVerifyPayload,
    FederatedQueryPayload,
    FederatedSubQueryPayload,
    FederationPeerEnrollPayload,
    HealProposePayload,
    KeyRotatePayload,
    OpsDoctorResponse,
    ProposalPayload,
    QueryPayload,
    ReplaySimulatePayload,
    ReviewPayload,
    SentinelScanPayload,
    SessionCreatePayload,
    SessionPlaneWritePayload,
    SessionProposalControlPayload,
    SessionProposalPayload,
    SessionRevokePayload,
    SessionTurnPayload,
    StreamGovernPayload,
    TenantUpsertPayload,
    TokenIssuePayload,
)


def _resolve_repo_root(repo_root: Path | None) -> Path:
    if repo_root is not None:
        return repo_root.resolve()
    env_root = os.getenv("SEMANTIC_REPO_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "okf").is_dir():
        return candidate
    if Path("/app/okf").is_dir():
        return Path("/app").resolve()
    return candidate


def _init_storage(storage_backend: StorageBackend | None) -> tuple[StorageBackend, StorageBackend | None]:
    if storage_backend is not None:
        return storage_backend, storage_backend
    env_backend = os.getenv("SEMANTIC_STORAGE_BACKEND", "").strip().lower()
    pg_dsn = (
        os.getenv("SEMANTIC_STORAGE_DSN", "").strip()
        or os.getenv("SEMANTIC_POSTGRES_DSN", "").strip()
        or os.getenv("DATABASE_URL", "").strip()
    )
    sqlite_db = os.getenv("SEMANTIC_STORAGE_DB", "").strip()
    if env_backend == "postgres" or (not env_backend and pg_dsn):
        pg = PostgresStorageBackend(dsn=pg_dsn or None)
        return pg, pg
    if env_backend == "sqlite" or sqlite_db:
        sq = SQLiteStorageBackend(sqlite_db or ":memory:")
        return sq, sq
    return SQLiteStorageBackend(":memory:"), None


def _init_coordinator(coordinator: DistributedCoordinator | None) -> DistributedCoordinator:
    if coordinator is not None:
        return coordinator
    redis_url = os.getenv("SEMANTIC_REDIS_URL", "").strip()
    if redis_url:
        return RedisCoordinator(redis_url=redis_url, fallback=InMemoryCoordinator())
    return InMemoryCoordinator()


def _init_key_manager(key_manager: Any | None, storage: StorageBackend) -> Any | None:
    if key_manager is not None:
        return key_manager
    try:
        from ..kms import build_key_manager_from_env
    except ImportError:
        return None
    return build_key_manager_from_env(storage=storage)


def _init_tenancy(
    storage: StorageBackend,
) -> tuple[Any | None, Any | None]:
    try:
        from ..tenancy import TenantContextMiddleware, TenantRegistry
    except ImportError:
        return None, None
    registry = call_with_supported_kwargs(
        TenantRegistry,
        storage_backend=storage,
        seed_defaults=True,
    )
    return registry, TenantContextMiddleware


def _init_runtime_ops(
    runtime_ops: Any | None,
) -> tuple[Any | None, Any | None, Any | None]:
    try:
        from ..runtime_ops import RuntimeOpsManager, RuntimeOpsMiddleware, StructuredJsonLogger
    except ImportError:
        return runtime_ops, None, None
    mgr = runtime_ops or call_with_supported_kwargs(RuntimeOpsManager, version=MESH_VERSION)
    logger = getattr(mgr, "logger", None) or StructuredJsonLogger()
    return mgr, RuntimeOpsMiddleware, logger


def create_app(
    repo_root: Path | None = None,
    *,
    workspace_root: Path | None = None,
    receipt_db_path: Path | None = None,
    otel_span_file: Path | None = None,
    auth_enforced: bool | None = None,
    authenticator: SemanticAuthenticator | None = None,
    backends: Any | None = None,
    action_connector: Any | None = None,
    action_db_path: Path | None = None,
    session_db_path: Path | None = None,
    federation_db_path: Path | None = None,
    node_id: str | None = None,
    meridian_evaluator: Any | None = None,
    dataforge_bridge: Any | None = None,
    vericite_sync: Any | None = None,
    signing_secret: str = "dev-local-hmac-key",
    storage_backend: StorageBackend | None = None,
    coordinator: DistributedCoordinator | None = None,
    key_manager: Any | None = None,
    tenancy_enforced: bool | None = None,
    plugin_registry: PluginRegistry | None = None,
    runtime_ops: Any | None = None,
    oidc_validator: Any | None = None,
    static_web_dir: Path | None = None,
) -> FastAPI:
    root = _resolve_repo_root(repo_root)
    ws_env = os.getenv("SEMANTIC_WORKSPACE_ROOT", "").strip()
    default_workspace_root = (
        workspace_root.resolve()
        if workspace_root is not None
        else (Path(ws_env).resolve() if ws_env else root.parent)
    )
    fixtures_dir = root / "fixtures" / "knowledge_packs"
    conn = init_warehouse(":memory:", fixtures_dir=fixtures_dir if fixtures_dir.is_dir() else None)
    db_env = os.getenv("SEMANTIC_RECEIPT_DB")
    sess_db_env = os.getenv("SEMANTIC_SESSION_DB")
    otel_env = os.getenv("SEMANTIC_OTEL_SPAN_FILE")

    enforced = auth_enforced if auth_enforced is not None else (os.getenv("SEMANTIC_AUTH_ENFORCED", "0") == "1")
    tenancy_active = (
        tenancy_enforced
        if tenancy_enforced is not None
        else (os.getenv("SEMANTIC_TENANCY_ENFORCED", "0") == "1")
    )

    resolved_storage, shared_storage = _init_storage(storage_backend)
    resolved_coordinator = _init_coordinator(coordinator)
    resolved_kms = _init_key_manager(key_manager, resolved_storage)
    resolved_plugins = plugin_registry or PluginRegistry()
    tenant_registry, tenant_middleware_cls = _init_tenancy(resolved_storage)
    resolved_runtime_ops, runtime_middleware_cls, ops_logger = _init_runtime_ops(runtime_ops)

    auth = authenticator or call_with_supported_kwargs(
        SemanticAuthenticator,
        jwt_secret=os.getenv("SEMANTIC_JWT_SECRET", "semantic-trust-plane-dev-jwt-secret"),
        coordinator=resolved_coordinator,
        oidc_validator=oidc_validator,
    )

    resolved_receipt_db = receipt_db_path or (Path(db_env) if db_env else None)
    ledger = ReceiptLedger(
        sqlite_path=None if shared_storage is not None else resolved_receipt_db,
        storage_backend=shared_storage,
        isolate_tenants=tenancy_active or shared_storage is not None,
    )
    telemetry = SemanticTelemetry(otel_span_file=otel_span_file or (Path(otel_env) if otel_env else None))
    shared_histogram = getattr(resolved_runtime_ops, "histogram", None)
    if shared_histogram is not None and hasattr(telemetry, "attach_histogram"):
        telemetry.attach_histogram(shared_histogram)
    engine = SemanticTrustEngine(repo_root=root, warehouse_conn=conn, ledger=ledger, telemetry=telemetry)
    proposals = call_with_supported_kwargs(
        OverrideGovernanceQueue,
        engine.ledger,
        signing_secret=signing_secret,
        storage_backend=shared_storage,
    )
    federated = FederatedTrustEngine(root, backends=backends, ledger=engine.ledger, telemetry=telemetry)
    actions = call_with_supported_kwargs(
        ActionContractManager,
        root,
        engine.ledger,
        connector=action_connector,
        sqlite_path=action_db_path,
        signing_secret=signing_secret,
        storage_backend=shared_storage,
    )
    healing = SelfHealingOrchestrator(
        root,
        ledger=engine.ledger,
        signing_secret=signing_secret,
        meridian_evaluator=meridian_evaluator,
        dataforge_bridge=dataforge_bridge,
        vericite_sync=vericite_sync,
        override_queue=proposals,
    )

    if resolved_kms is not None and hasattr(resolved_kms, "get_signer"):
        try:
            bundle_signer = resolved_kms.get_signer()
        except Exception:
            bundle_signer = Ed25519KeyPair.generate(key_id="stp-api-auditor")
    else:
        bundle_signer = Ed25519KeyPair.generate(key_id="stp-api-auditor")

    cosign_attestor = CosignAttestor()
    tee_attestor = TEEAttestor()
    sentinel = DriftSentinel(
        workspace_root=default_workspace_root,
        ledger=engine.ledger,
        signer=bundle_signer,
        cosign_attestor=cosign_attestor,
        meridian_evaluator=meridian_evaluator,
    )
    federated_knowledge = FederatedKnowledgeEngine(
        root,
        engine=engine,
        ledger=engine.ledger,
        workspace_root=default_workspace_root,
    )
    resolved_session_db = session_db_path or (Path(sess_db_env) if sess_db_env else None)
    delegation_manager = call_with_supported_kwargs(
        DelegationManager,
        ledger=engine.ledger,
        telemetry=telemetry,
        storage_backend=shared_storage,
    )
    sessions = call_with_supported_kwargs(
        SessionRuntimeManager,
        engine=engine,
        ledger=engine.ledger,
        signer=bundle_signer,
        sqlite_path=resolved_session_db,
        federated_knowledge=federated_knowledge,
        delegation_manager=delegation_manager,
        storage_backend=shared_storage,
    )
    claim_crl = call_with_supported_kwargs(
        ClaimRevocationList,
        storage_backend=shared_storage,
    )
    claim_issuer = ClaimIssuer(
        engine=engine,
        ledger=engine.ledger,
        cosign_attestor=cosign_attestor,
        crl=claim_crl,
        telemetry=telemetry,
    )
    claim_verifier = ClaimVerifier(
        receiver_org_id="org-eu",
        ledger=ReceiptLedger(),
        crl=claim_crl,
        telemetry=telemetry,
    )
    receiver_verifiers: dict[str, ClaimVerifier] = {claim_verifier.receiver_org_id: claim_verifier}
    compliance_engine = ComplianceEngine(
        root,
        ledger=engine.ledger,
        sentinel=sentinel,
        override_queue=proposals,
        action_manager=actions,
        delegation_manager=delegation_manager,
        signer=bundle_signer,
        cosign_attestor=cosign_attestor,
        tee_attestor=tee_attestor,
    )
    replay_simulator = CounterfactualReplaySimulator(
        root,
        ledger=engine.ledger,
        session_manager=sessions,
        signer=bundle_signer,
    )
    fed_db_env = os.getenv("SEMANTIC_FEDERATION_DB")
    resolved_fed_db = federation_db_path or (Path(fed_db_env) if fed_db_env else None)
    resolved_node_id = (node_id or os.getenv("SEMANTIC_NODE_ID") or "node-local").strip() or "node-local"
    federation = call_with_supported_kwargs(
        FederationMeshManager,
        node_id=resolved_node_id,
        org_id="org-us",
        ledger=engine.ledger,
        signer=bundle_signer,
        sqlite_path=resolved_fed_db,
        claim_crl=claim_crl,
        delegation_manager=delegation_manager,
        storage_backend=shared_storage,
    )

    container = AppContainer(
        root=root,
        workspace_root=default_workspace_root,
        enforced=enforced,
        tenancy_enforced=tenancy_active,
        auth=auth,
        storage=resolved_storage,
        coordinator=resolved_coordinator,
        key_manager=resolved_kms,
        tenant_registry=tenant_registry,
        plugin_registry=resolved_plugins,
        runtime_ops=resolved_runtime_ops,
        ledger=ledger,
        telemetry=telemetry,
        engine=engine,
        proposals=proposals,
        federated=federated,
        actions=actions,
        healing=healing,
        bundle_signer=bundle_signer,
        cosign_attestor=cosign_attestor,
        tee_attestor=tee_attestor,
        sentinel=sentinel,
        federated_knowledge=federated_knowledge,
        delegation_manager=delegation_manager,
        sessions=sessions,
        claim_crl=claim_crl,
        claim_issuer=claim_issuer,
        claim_verifier=claim_verifier,
        receiver_verifiers=receiver_verifiers,
        compliance_engine=compliance_engine,
        replay_simulator=replay_simulator,
        federation=federation,
        static_web_dir=static_web_dir,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if resolved_runtime_ops is not None and hasattr(resolved_runtime_ops, "drain_active_streams"):
                try:
                    resolved_runtime_ops.drain_active_streams()
                except Exception:
                    pass

    app = FastAPI(
        title="Semantic Trust Plane",
        version=MESH_VERSION,
        description="OKF + Apache Ossie + SHA-256 Attestation + RLS + OKF-Exchange v1 + DelegationToken + Continuous Compliance + Counterfactual Replay + Federation Witness Mesh + Streaming Semantic Guard",
        lifespan=lifespan,
    )
    app.openapi_version = "3.1.0"

    # Pure ASGI middlewares (non-buffering for SSE)
    if tenant_middleware_cls is not None:
        app.add_middleware(
            tenant_middleware_cls,
            authenticator=auth,
            tenancy_enforced=tenancy_active,
            tenant_registry=tenant_registry,
        )
    if runtime_middleware_cls is not None and resolved_runtime_ops is not None:
        # Avoid double-counting latency when telemetry shares resolved_runtime_ops.histogram
        mw_telemetry = None if (shared_histogram is not None and telemetry.histogram is shared_histogram) else telemetry
        app.add_middleware(
            runtime_middleware_cls,
            runtime_ops=resolved_runtime_ops,
            telemetry=mw_telemetry,
            logger=ops_logger,
        )

    for router in ALL_ROUTERS:
        app.include_router(router)

    static_dir = Path(__file__).resolve().parents[1] / "static"
    if static_dir.is_dir():
        from fastapi.staticfiles import StaticFiles

        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
        app.mount("/guide", StaticFiles(directory=str(static_dir), html=True), name="guide")

    # Wire container and all backwards-compatible app.state attributes
    app.state.container = container
    app.state.engine = engine
    app.state.federated = federated
    app.state.actions = actions
    app.state.healing = healing
    app.state.proposals = proposals
    app.state.sentinel = sentinel
    app.state.sessions = sessions
    app.state.federated_knowledge = federated_knowledge
    app.state.workspace_root = default_workspace_root
    app.state.claim_issuer = claim_issuer
    app.state.claim_verifier = claim_verifier
    app.state.claim_crl = claim_crl
    app.state.delegation_manager = delegation_manager
    app.state.compliance_engine = compliance_engine
    app.state.replay_simulator = replay_simulator
    app.state.federation = federation
    app.state.storage_backend = resolved_storage
    app.state.coordinator = resolved_coordinator
    app.state.key_manager = resolved_kms
    app.state.tenant_registry = tenant_registry
    app.state.plugin_registry = resolved_plugins
    app.state.runtime_ops = resolved_runtime_ops

    return app


app = create_app()

__all__ = [
    "app",
    "create_app",
    "AppContainer",
    # Module re-exports for 100% backwards compatibility
    "Principal",
    "QueryRequest",
    "FederatedQueryRequest",
    "FederatedSubQuery",
    "SemanticAuthenticator",
    "SemanticTrustEngine",
    "ReceiptLedger",
    "verify_audit_bundle",
    "ActionContractManager",
    "SessionRuntimeManager",
    "AttentionBudget",
    "PlaneName",
    "ProposalControlAction",
    "ComplianceEngine",
    "ALL_FRAMEWORKS",
    "RegulatoryFrameworkId",
    "verify_compliance_bundle",
    "CosignAttestor",
    "Ed25519KeyPair",
    "TEEAttestor",
    "DelegationManager",
    "run_locked_eval_gate",
    "FederatedTrustEngine",
    "FederatedKnowledgeEngine",
    "FederatedKnowledgeRequest",
    "FederationMeshManager",
    "EquivocationError",
    "FederationAuthError",
    "FederationConflictError",
    "FederationValidationError",
    "build_lineage_graph",
    "resolve_nl_question",
    "collect_workspace_observatory",
    "compile_ossie_sql",
    "load_ossie_model",
    "verify_attestation",
    "OverrideGovernanceQueue",
    "run_production_preflight",
    "ClaimIssuer",
    "ClaimRevocationList",
    "ClaimVerifier",
    "CounterfactualReplaySimulator",
    "PolicyCandidateSpec",
    "SelfHealingOrchestrator",
    "DriftSentinel",
    "StreamGuardConfig",
    "StreamingSemanticGuard",
    "StreamType",
    "SemanticTelemetry",
    "export_adapter",
    "import_adapter",
    "init_warehouse",
    # Pydantic payload schemas
    "CompilePayload",
    "AskPayload",
    "QueryPayload",
    "ProposalPayload",
    "ReviewPayload",
    "TokenIssuePayload",
    "FederatedSubQueryPayload",
    "FederatedQueryPayload",
    "ActionDraftPayload",
    "ActionSignPayload",
    "ActionExecutePayload",
    "ActionRollbackPayload",
    "HealProposePayload",
    "AdapterImportPayload",
    "AdapterExportPayload",
    "SentinelScanPayload",
    "SessionCreatePayload",
    "SessionTurnPayload",
    "ExchangeIssuePayload",
    "ExchangeVerifyPayload",
    "ExchangeCountersignPayload",
    "ExchangeRevokePayload",
    "DelegationIssuePayload",
    "DelegationAttenuatePayload",
    "DelegationVerifyPayload",
    "DelegationRevokePayload",
    "SessionRevokePayload",
    "SessionProposalPayload",
    "SessionProposalControlPayload",
    "SessionPlaneWritePayload",
    "ComplianceCertifyPayload",
    "ReplaySimulatePayload",
    "FederationPeerEnrollPayload",
    "StreamGovernPayload",
    "TenantUpsertPayload",
    "KeyRotatePayload",
    "OpsDoctorResponse",
]
