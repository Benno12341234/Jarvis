"""Automated pattern-based Memory Candidate Detector with privacy and secret exclusion."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from hashlib import sha256
from typing import NamedTuple
from uuid import uuid4

from jarvis_backend.memory.models import (
    ExpirationMode,
    MemoryAccessScope,
    MemoryAuthority,
    MemoryCandidate,
    MemoryExpirationPolicy,
    MemoryProvenance,
    MemoryRetentionPolicy,
    MemoryScopeKind,
    MemorySource,
    MemorySourceKind,
    MemoryTrustLevel,
    MemoryType,
    RetentionMode,
    SensitivityClassification,
    contains_raw_secret,
)


class DetectionRule(NamedTuple):
    pattern: re.Pattern[str]
    memory_type: MemoryType
    sensitivity: SensitivityClassification
    confidence: int
    template: str


_PATTERNS: tuple[DetectionRule, ...] = (
    DetectionRule(
        pattern=re.compile(
            r"(?i)\b(?:i prefer|i always use|my preferred|my default is|always use|never use)\s+"
            r"([^.!?\n]{3,120})",
        ),
        memory_type=MemoryType.USER_PREFERENCE,
        sensitivity=SensitivityClassification.PERSONAL,
        confidence=9,
        template="User preference: {fact}",
    ),
    DetectionRule(
        pattern=re.compile(
            r"(?i)\b(?:our convention|project rule|code style|our standard|always format)\s+"
            r"([^.!?\n]{3,120})",
        ),
        memory_type=MemoryType.PROJECT,
        sensitivity=SensitivityClassification.INTERNAL,
        confidence=8,
        template="Project convention: {fact}",
    ),
    DetectionRule(
        pattern=re.compile(
            r"(?i)\b(?:my name is|i am a|my role is|i work as)\s+([^.!?\n]{3,120})",
        ),
        memory_type=MemoryType.DURABLE_FACT,
        sensitivity=SensitivityClassification.PERSONAL,
        confidence=9,
        template="Personal identity fact: {fact}",
    ),
    DetectionRule(
        pattern=re.compile(
            r"(?i)\b(?:we are using|tech stack is|this app is built with|the framework is)\s+"
            r"([^.!?\n]{3,120})",
        ),
        memory_type=MemoryType.PROJECT,
        sensitivity=SensitivityClassification.INTERNAL,
        confidence=8,
        template="Project architecture: {fact}",
    ),
)


class MemoryCandidateDetector:
    """Detects reviewable memory candidates from chat text while excluding sensitive secrets."""

    def __init__(self, rules: tuple[DetectionRule, ...] = _PATTERNS) -> None:
        self._rules = rules

    def detect_candidates(
        self,
        text: str,
        *,
        owner_id: str,
        project_id: str | None = None,
    ) -> list[MemoryCandidate]:
        """Scan input text and extract reviewable MemoryCandidate proposals."""
        if not text or not text.strip():
            return []

        if contains_raw_secret(text):
            return []

        candidates: list[MemoryCandidate] = []
        now = datetime.now(UTC)

        for rule in self._rules:
            for match in rule.pattern.finditer(text):
                raw_fact = match.group(0).strip()
                if contains_raw_secret(raw_fact):
                    continue

                formatted_content = rule.template.format(fact=match.group(1).strip())
                if contains_raw_secret(formatted_content):
                    continue

                content_sha = sha256(formatted_content.encode("utf-8")).hexdigest()
                evidence_sha = sha256(raw_fact.encode("utf-8")).hexdigest()

                source = MemorySource(
                    kind=MemorySourceKind.USER,
                    source_id=f"chat-{uuid4().hex[:8]}",
                )

                provenance = MemoryProvenance(
                    provenance_id=uuid4(),
                    source=source,
                    recorded_at=now,
                    evidence_sha256=evidence_sha,
                    statement=f"Extracted from statement: '{raw_fact}'",
                )

                retention = MemoryRetentionPolicy(
                    policy_id="durable-manual-deletion",
                    mode=RetentionMode.UNTIL_MANUAL_DELETION,
                )
                expiration = MemoryExpirationPolicy(mode=ExpirationMode.NEVER)

                if project_id:
                    scope = MemoryAccessScope(
                        kind=MemoryScopeKind.PROJECT,
                        owner_id=owner_id,
                        workspace_id="default-workspace",
                        project_id=project_id,
                    )
                else:
                    scope = MemoryAccessScope(
                        kind=MemoryScopeKind.OWNER,
                        owner_id=owner_id,
                    )

                candidate = MemoryCandidate(
                    candidate_id=uuid4(),
                    owner_id=owner_id,
                    memory_type=rule.memory_type,
                    content=formatted_content,
                    content_sha256=content_sha,
                    source=source,
                    proposed_at=now,
                    confidence_score=rule.confidence,
                    sensitivity=rule.sensitivity,
                    trust_level=MemoryTrustLevel.DERIVED,
                    provenance=(provenance,),
                    retention_policy=retention,
                    expiration_policy=expiration,
                    related_project_id=project_id,
                    access_scope=scope,
                    authority=MemoryAuthority.CONTEXT_ONLY,
                )
                candidates.append(candidate)

        return candidates
