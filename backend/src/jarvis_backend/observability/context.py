"""Correlation state shared across one asynchronous request."""

from __future__ import annotations

from contextvars import ContextVar
from uuid import UUID

correlation_id_context: ContextVar[UUID | None] = ContextVar(
    "jarvis_correlation_id",
    default=None,
)

