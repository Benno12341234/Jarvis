"""Constant-time authentication of the per-start desktop/backend session."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Header, Request

SESSION_HEADER = "X-JARVIS-Session"
MINIMUM_SESSION_TOKEN_LENGTH = 43


class SessionAuthenticationError(RuntimeError):
    """Raised when a request lacks the exact per-start session token."""


class SessionAuthenticator:
    def __init__(self, expected_token: str) -> None:
        if len(expected_token) < MINIMUM_SESSION_TOKEN_LENGTH:
            raise ValueError("The session token must contain at least 43 characters.")
        self._expected_token = expected_token.encode("utf-8")

    def authenticate(self, provided_token: str | None) -> None:
        if provided_token is None:
            raise SessionAuthenticationError
        if not hmac.compare_digest(
            self._expected_token,
            provided_token.encode("utf-8"),
        ):
            raise SessionAuthenticationError


def resolve_session_token(explicit_token: str | None) -> str:
    if explicit_token is None:
        raise RuntimeError(
            "The session token must be supplied through the inherited bootstrap pipe."
        )
    return explicit_token


def require_session(
    request: Request,
    session_token: Annotated[str | None, Header(alias=SESSION_HEADER)] = None,
) -> None:
    authenticator: SessionAuthenticator = request.app.state.session_authenticator
    authenticator.authenticate(session_token)
