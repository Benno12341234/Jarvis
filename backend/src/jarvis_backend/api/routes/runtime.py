"""Policy-gated lifecycle control reserved for the supervising desktop process."""

from __future__ import annotations

import logging
from collections.abc import Callable
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status

from jarvis_backend.policy.gateway import PolicyGateway
from jarvis_backend.policy.models import Capability, PolicyContext
from jarvis_backend.runtime.lifecycle import RuntimeNotSupervisedError
from jarvis_backend.security.session import require_session

_LOGGER = logging.getLogger("jarvis_backend.runtime")

router = APIRouter(
    prefix="/api/v1/runtime",
    tags=["runtime"],
    dependencies=[Depends(require_session)],
)


@router.post("/shutdown", status_code=status.HTTP_204_NO_CONTENT)
async def request_shutdown(request: Request) -> Response:
    """Authorize and request graceful shutdown of this exact child runtime."""

    policy_gateway: PolicyGateway = request.app.state.policy_gateway
    correlation_id: UUID = request.state.correlation_id
    decision = policy_gateway.authorize(
        PolicyContext(
            actor_id="windows-current-user",
            correlation_id=correlation_id,
            capability=Capability.RUNTIME_SHUTDOWN_LOCAL,
            resource_id="desktop-supervised-backend",
        )
    )

    callback: Callable[[], None] | None = request.app.state.request_runtime_shutdown
    if callback is None:
        raise RuntimeNotSupervisedError

    _LOGGER.info(
        "runtime.shutdown.accepted",
        extra={
            "category": "System",
            "event_id": "JARVIS-2101",
            "event_data": {
                "policy_id": decision.policy_id,
                "policy_version": decision.policy_version,
                "capability": decision.capability.value,
            },
        },
    )
    callback()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

