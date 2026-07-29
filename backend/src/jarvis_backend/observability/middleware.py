"""Correlation and security response middleware."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from uuid import UUID, uuid4

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from jarvis_backend.observability.context import correlation_id_context

CORRELATION_HEADER = "X-Correlation-ID"


def _parse_correlation_id(candidate: str | None) -> UUID:
    if candidate is None:
        return uuid4()
    try:
        return UUID(candidate)
    except (ValueError, AttributeError):
        return uuid4()


class CorrelationMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        correlation_id = _parse_correlation_id(request.headers.get(CORRELATION_HEADER))
        request.state.correlation_id = correlation_id
        context_token = correlation_id_context.set(correlation_id)
        try:
            response = await call_next(request)
            response.headers[CORRELATION_HEADER] = str(correlation_id)
            return response
        finally:
            correlation_id_context.reset(context_token)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

