from __future__ import annotations

from .compliance import router as compliance_router
from .core import router as core_router
from .federation import router as federation_router
from .governance import router as governance_router
from .ops import router as ops_router
from .replay import router as replay_router
from .streaming import router as streaming_router
from .studio import router as studio_router

ALL_ROUTERS = (
    ops_router,
    core_router,
    governance_router,
    compliance_router,
    replay_router,
    federation_router,
    streaming_router,
    studio_router,
)

__all__ = [
    "ALL_ROUTERS",
    "ops_router",
    "core_router",
    "governance_router",
    "compliance_router",
    "replay_router",
    "federation_router",
    "streaming_router",
    "studio_router",
]
