"""Safe and correlated API error responses."""

from __future__ import annotations

import logging
from uuid import UUID, uuid4

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from jarvis_backend.api.models import ErrorResponse
from jarvis_backend.policy.gateway import AuthorizationDeniedError
from jarvis_backend.runtime.lifecycle import RuntimeNotSupervisedError
from jarvis_backend.security.session import SessionAuthenticationError
from jarvis_backend.voice.errors import VoiceRequestError

_LOGGER = logging.getLogger("jarvis_backend.api")


def _correlation_id(request: Request) -> UUID:
    value: UUID | None = getattr(request.state, "correlation_id", None)
    return value or uuid4()


def _response(
    request: Request,
    *,
    status_code: int,
    code: str,
    message: str,
    fields: tuple[str, ...] = (),
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = ErrorResponse(
        code=code,
        message=message,
        correlation_id=_correlation_id(request),
        fields=fields,
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(mode="json"),
        headers=headers,
    )


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(SessionAuthenticationError)
    async def handle_session_authentication(
        request: Request,
        _error: SessionAuthenticationError,
    ) -> JSONResponse:
        _LOGGER.warning(
            "security.session.denied",
            extra={"category": "Security", "event_id": "JARVIS-2401"},
        )
        return _response(
            request,
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="JARVIS-2401",
            message="Local session authentication failed.",
            headers={"WWW-Authenticate": "JarvisSession"},
        )

    @app.exception_handler(AuthorizationDeniedError)
    async def handle_authorization_denied(
        request: Request,
        error: AuthorizationDeniedError,
    ) -> JSONResponse:
        _LOGGER.warning(
            "policy.execution.denied",
            extra={
                "category": "Security",
                "event_id": "JARVIS-2403",
                "event_data": {
                    "policy_id": error.decision.policy_id,
                    "policy_version": error.decision.policy_version,
                    "capability": error.decision.capability.value,
                    "reason_code": error.decision.reason_code,
                },
            },
        )
        return _response(
            request,
            status_code=status.HTTP_403_FORBIDDEN,
            code="JARVIS-2403",
            message="The requested capability is not authorized.",
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        error: RequestValidationError,
    ) -> JSONResponse:
        fields = tuple(
            ".".join(str(segment) for segment in item["loc"] if segment != "body")
            for item in error.errors()
        )
        _LOGGER.info(
            "api.request.invalid",
            extra={
                "category": "Application",
                "event_id": "JARVIS-2422",
                "event_data": {"fields": fields},
            },
        )
        return _response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="JARVIS-2422",
            message="Request validation failed.",
            fields=fields,
        )

    @app.exception_handler(VoiceRequestError)
    async def handle_voice_request_error(
        request: Request,
        error: VoiceRequestError,
    ) -> JSONResponse:
        _LOGGER.info(
            "voice.request.rejected",
            extra={
                "category": "Application",
                "event_id": error.code,
                "event_data": {"reason_code": error.reason_code},
            },
        )
        headers = None
        if error.retry_after_seconds is not None:
            headers = {"Retry-After": str(error.retry_after_seconds)}
        return _response(
            request,
            status_code=error.status_code,
            code=error.code,
            message=error.public_message,
            headers=headers,
        )

    @app.exception_handler(RuntimeNotSupervisedError)
    async def handle_runtime_not_supervised(
        request: Request,
        _error: RuntimeNotSupervisedError,
    ) -> JSONResponse:
        _LOGGER.error(
            "runtime.shutdown.unavailable",
            extra={"category": "System", "event_id": "JARVIS-2503"},
        )
        return _response(
            request,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="JARVIS-2503",
            message="The local backend is not running under its trusted supervisor.",
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, error: Exception) -> JSONResponse:
        _LOGGER.exception(
            "api.request.failed",
            exc_info=error,
            extra={"category": "Application", "event_id": "JARVIS-2500"},
        )
        return _response(
            request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="JARVIS-2500",
            message="The local backend could not complete the request.",
        )
