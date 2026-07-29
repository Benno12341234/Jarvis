"""Structured JSON logging that redacts content and credentials by construction."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from jarvis_backend.observability.context import correlation_id_context

_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "audio",
        "audio_hash",
        "authorization",
        "content",
        "cookie",
        "document",
        "hash",
        "message",
        "password",
        "prompt",
        "response",
        "secret",
        "session_token",
        "token",
        "transcript",
    }
)


def _sanitize(value: Any, *, key: str | None = None) -> Any:
    if key is not None and key.casefold() in _SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {
            str(item_key): _sanitize(item_value, key=str(item_key))
            for item_key, item_value in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_sanitize(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


class SafeJsonFormatter(logging.Formatter):
    """Emit a stable machine-readable envelope and redact sensitive metadata."""

    def format(self, record: logging.LogRecord) -> str:
        correlation_id = correlation_id_context.get()
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "category": getattr(record, "category", "Application"),
            "component": record.name,
            "event_id": getattr(record, "event_id", "JARVIS-0000"),
            "correlation_id": str(correlation_id) if correlation_id else None,
            "message": record.getMessage(),
            "metadata": _sanitize(getattr(record, "event_data", {})),
        }
        exception_type = record.exc_info[0] if record.exc_info else None
        if exception_type is not None:
            payload["exception_type"] = exception_type.__name__
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(SafeJsonFormatter())

    logger = logging.getLogger("jarvis_backend")
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
