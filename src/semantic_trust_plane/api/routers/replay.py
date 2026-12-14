from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException

from ...models import Principal
from ...replay_simulator import PolicyCandidateSpec
from ..deps import AppContainer, get_container, resolve_principal
from ..schemas import ReplaySimulatePayload

router = APIRouter(tags=["replay"])


@router.post("/v1/replay/simulate")
def simulate_policy_replay(
    payload: ReplaySimulatePayload = Body(default_factory=ReplaySimulatePayload),
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    resolve_principal(
        container,
        fallback=Principal(user_id="anonymous", role="viewer", org_id="org-us"),
        x_api_key=x_api_key,
        authorization=authorization,
    )
    spec = PolicyCandidateSpec(
        candidate_okf_policies=dict(payload.candidate_okf_policies),
        candidate_ossie_yamls=dict(payload.candidate_ossie_yamls),
        rbac_overrides={k: list(v) for k, v in payload.rbac_overrides.items()},
        staleness_overrides=dict(payload.staleness_overrides),
        forbidden_fields_overrides={
            k: list(v) for k, v in payload.forbidden_fields_overrides.items()
        },
        auto_reattest_candidate=payload.auto_reattest_candidate,
    )
    try:
        report = container.replay_simulator.simulate(
            spec,
            traces=payload.traces,
            allow_synthetic_baseline=payload.allow_synthetic_baseline,
            limit=payload.limit,
            finance_age_hours=payload.finance_age_hours,
            inventory_age_hours=payload.inventory_age_hours,
        )
        return report.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
