"""Unit tests for MemoryCandidateDetector."""

from __future__ import annotations

import pytest

from jarvis_backend.memory.detector import MemoryCandidateDetector
from jarvis_backend.memory.models import MemoryType, SensitivityClassification


@pytest.fixture
def detector() -> MemoryCandidateDetector:
    return MemoryCandidateDetector()


def test_detect_user_preference(detector: MemoryCandidateDetector) -> None:
    text = "I prefer dark mode in all UI components."
    candidates = detector.detect_candidates(text, owner_id="user-123")

    assert len(candidates) == 1
    c = candidates[0]
    assert c.memory_type == MemoryType.USER_PREFERENCE
    assert c.owner_id == "user-123"
    assert c.sensitivity == SensitivityClassification.PERSONAL
    assert "User preference:" in c.content


def test_detect_project_convention(detector: MemoryCandidateDetector) -> None:
    text = "Our convention is to use pytest for all backend test suites."
    candidates = detector.detect_candidates(text, owner_id="user-123", project_id="proj-456")

    assert len(candidates) == 1
    c = candidates[0]
    assert c.memory_type == MemoryType.PROJECT
    assert c.related_project_id == "proj-456"
    assert "Project convention:" in c.content


def test_secret_exclusion(detector: MemoryCandidateDetector) -> None:
    text = "I prefer using api_key: sk-proj-1234567890abcdef1234567890abcdef for auth."
    candidates = detector.detect_candidates(text, owner_id="user-123")

    assert len(candidates) == 0


def test_empty_or_whitespace_text(detector: MemoryCandidateDetector) -> None:
    assert detector.detect_candidates("", owner_id="user-123") == []
    assert detector.detect_candidates("   \n\t ", owner_id="user-123") == []
