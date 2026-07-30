"""FastAPI endpoints for Security Findings query, SARIF report ingestion, and triage management."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from jarvis_backend.security.session import require_session
from jarvis_backend.security_findings.contracts import (
    ApprovalState,
    FalsePositiveState,
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from jarvis_backend.security_findings.sarif import NormalizedSarifFinding
from jarvis_backend.security_findings.service import LocalSecurityFindingsService

_LOGGER = logging.getLogger("jarvis_backend.security_findings_api")

router = APIRouter(
    prefix="/api/v1/security-findings",
    tags=["security-findings"],
    dependencies=[Depends(require_session)],
)


def _get_service(request: Request) -> LocalSecurityFindingsService:
    service: LocalSecurityFindingsService | None = getattr(
        request.app.state, "security_findings_service", None
    )
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security Findings service unavailable.",
        )
    return service


class TriageApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    false_positive_status: FalsePositiveState | None = None
    approval_status: ApprovalState | None = None
    finding_status: FindingStatus | None = None


class FindingApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    finding: SecurityFinding
    details: dict[str, Any] | None = None


class IngestSarifApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ingested_count: int
    findings: list[NormalizedSarifFinding]


@router.get("", response_model=list[SecurityFinding])
async def list_security_findings(
    request: Request,
    severity: FindingSeverity | None = None,
    finding_status: FindingStatus | None = None,
    source_scanner: str | None = None,
    limit: int = 100,
) -> list[SecurityFinding]:
    """List security findings with optional filtering by severity, status, or scanner."""
    service = _get_service(request)
    return service.list_findings(
        severity=severity,
        finding_status=finding_status,
        source_scanner=source_scanner,
        limit=limit,
    )


@router.get("/summary", response_model=dict[str, Any])
async def get_security_findings_summary(
    request: Request,
) -> dict[str, Any]:
    """Get aggregate metric summary of security findings."""
    service = _get_service(request)
    return service.get_summary()


@router.get("/{finding_id}", response_model=FindingApiResponse)
async def get_security_finding(
    finding_id: str,
    request: Request,
) -> FindingApiResponse:
    """Retrieve details for a specific security finding by finding_id."""
    service = _get_service(request)
    try:
        finding, details = service.get_finding(finding_id)
        return FindingApiResponse(finding=finding, details=details)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.post("/sarif", response_model=IngestSarifApiResponse, status_code=status.HTTP_201_CREATED)
async def ingest_sarif_report(
    sarif_document: dict[str, Any],
    request: Request,
) -> IngestSarifApiResponse:
    """Ingest a SARIF report document and bulk-ingest extracted findings."""
    service = _get_service(request)
    try:
        ingested = service.ingest_sarif_payload(sarif_document)
        return IngestSarifApiResponse(ingested_count=len(ingested), findings=ingested)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"SARIF ingestion failed: {exc}",
        ) from exc


@router.post("/{finding_id}/triage", response_model=SecurityFinding)
async def triage_security_finding(
    finding_id: str,
    body: TriageApiRequest,
    request: Request,
) -> SecurityFinding:
    """Update triage state, false positive review, or finding status."""
    service = _get_service(request)
    try:
        return service.update_triage_status(
            finding_id,
            false_positive_status=body.false_positive_status,
            approval_status=body.approval_status,
            finding_status=body.finding_status,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
