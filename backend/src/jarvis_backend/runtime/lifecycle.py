"""Safe runtime lifecycle errors shared with the API boundary."""

from __future__ import annotations


class RuntimeNotSupervisedError(RuntimeError):
    """Raised when lifecycle control is unavailable outside a supervised runtime."""

