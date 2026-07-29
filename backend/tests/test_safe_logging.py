"""Privacy guarantees for structured logging."""

from __future__ import annotations

import json
import logging

from jarvis_backend.observability.logging import SafeJsonFormatter


def test_sensitive_metadata_is_redacted() -> None:
    record = logging.LogRecord(
        name="jarvis_backend.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="safe.event",
        args=(),
        exc_info=None,
    )
    record.event_data = {
        "audio": "private recording",
        "content": "private conversation",
        "nested": {
            "api_key": "secret-value",
            "hash": "private-fingerprint",
            "safe": "visible",
            "transcript": "private transcript",
        },
    }

    payload = json.loads(SafeJsonFormatter().format(record))

    assert payload["metadata"]["content"] == "[REDACTED]"
    assert payload["metadata"]["audio"] == "[REDACTED]"
    assert payload["metadata"]["nested"]["api_key"] == "[REDACTED]"
    assert payload["metadata"]["nested"]["hash"] == "[REDACTED]"
    assert payload["metadata"]["nested"]["transcript"] == "[REDACTED]"
    assert payload["metadata"]["nested"]["safe"] == "visible"
    serialized = json.dumps(payload)
    assert "private conversation" not in serialized
    assert "secret-value" not in serialized
    assert "private recording" not in serialized
    assert "private-fingerprint" not in serialized
    assert "private transcript" not in serialized
