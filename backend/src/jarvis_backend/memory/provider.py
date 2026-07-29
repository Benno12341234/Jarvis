"""Provider and local-only boundaries for controlled memory workflows."""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Protocol, runtime_checkable
from uuid import UUID

from jarvis_backend.memory.models import (
    MAX_IMPORT_BYTES,
    ConfirmedMemoryPromotion,
    DurableMemory,
    MemoryCandidate,
    MemoryCandidateRequest,
    MemoryDeleteRequest,
    MemoryImportRequest,
    MemoryListRequest,
    MemoryListResult,
    MemoryLookupRequest,
    MemoryRecordResult,
    MemoryRetrievalRequest,
    MemoryRetrievalResult,
    MemoryStoreRequest,
    ValidatedMemoryImport,
)

_WINDOWS_REPARSE_POINT_ATTRIBUTE = 0x400


@runtime_checkable
class MemoryProvider(Protocol):
    """External-safe port that accepts only confirmed canonical records.

    Candidate staging, import parsing, approval, provenance history, and local
    ledger mutations intentionally do not appear on this boundary.
    """

    @property
    def provider_id(self) -> str:
        """Return a stable provider identifier for diagnostics and provenance."""
        ...

    async def store_confirmed(self, request: MemoryStoreRequest) -> MemoryRecordResult:
        """Store one already-confirmed canonical memory version idempotently."""
        ...

    async def get(self, request: MemoryLookupRequest) -> MemoryRecordResult:
        """Retrieve one canonical memory by ID within one exact scope."""
        ...

    async def search(self, request: MemoryRetrievalRequest) -> MemoryRetrievalResult:
        """Search within one exact scope and result limit."""
        ...

    async def list_page(self, request: MemoryListRequest) -> MemoryListResult:
        """List one bounded page using an opaque provider cursor."""
        ...

    async def delete(self, request: MemoryDeleteRequest) -> MemoryRecordResult:
        """Delete provider-side versions for one canonical scoped deletion."""
        ...

    async def health(self, *, correlation_id: UUID) -> bool:
        """Report provider readiness without leaking memory contents."""
        ...


@runtime_checkable
class MemoryCandidateStore(Protocol):
    """Local-only candidate staging and atomic approval-consumption port."""

    @property
    def store_id(self) -> str:
        """Return a stable local store identifier."""
        ...

    async def stage(self, candidate: MemoryCandidate) -> MemoryCandidate:
        """Persist a reviewable candidate locally without promoting it."""
        ...

    async def get(self, request: MemoryCandidateRequest) -> MemoryCandidate | None:
        """Return one candidate only from its exact local scope."""
        ...

    async def consume_confirmed(
        self,
        promotion: ConfirmedMemoryPromotion,
    ) -> DurableMemory:
        """Atomically consume the exact candidate/hash/approval binding."""
        ...

    async def discard(self, request: MemoryCandidateRequest) -> None:
        """Discard one unpromoted candidate from its exact local scope."""
        ...


@runtime_checkable
class MemoryImportValidator(Protocol):
    """Trusted-root, actual-filesystem validation and single-read boundary."""

    @property
    def trusted_import_root(self) -> Path:
        """Return the configured, canonical local import root."""
        ...

    def validate_and_read(self, request: MemoryImportRequest) -> ValidatedMemoryImport:
        """Resolve, inspect, and read one regular non-reparse file exactly once."""
        ...


def _is_symlink_or_reparse(file_stat: os.stat_result) -> bool:
    attributes = getattr(file_stat, "st_file_attributes", 0)
    return stat.S_ISLNK(file_stat.st_mode) or bool(attributes & _WINDOWS_REPARSE_POINT_ATTRIBUTE)


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(os.fspath(left)) == os.path.normcase(os.fspath(right))


def _is_strictly_within(root: Path, candidate: Path) -> bool:
    try:
        common = Path(os.path.commonpath((root, candidate)))
    except ValueError:
        return False
    return _same_path(common, root) and not _same_path(candidate, root)


class LocalFileMemoryImportValidator:
    """Fail-closed local import reader using a configured trusted root.

    Every path component below the root is inspected with ``lstat``. The final
    regular file is then opened without following a final symlink where the OS
    supports that flag, identity-checked against the opened descriptor, read
    with a hard bound, and checked again after the read. The returned payload
    contains those exact bytes so downstream code never reopens the path.
    """

    def __init__(self, trusted_import_root: str | os.PathLike[str]) -> None:
        configured_root = Path(trusted_import_root)
        if not configured_root.is_absolute():
            raise ValueError("trusted import root must be absolute")
        lexical_root = Path(os.path.abspath(configured_root))
        try:
            root_stat = os.lstat(lexical_root)
        except OSError as error:
            raise ValueError("trusted import root is not accessible") from error
        if _is_symlink_or_reparse(root_stat):
            raise ValueError("trusted import root cannot be a symlink or reparse point")
        if not stat.S_ISDIR(root_stat.st_mode):
            raise ValueError("trusted import root must be a directory")
        canonical_root = lexical_root.resolve(strict=True)
        self._trusted_import_root = canonical_root

    @property
    def trusted_import_root(self) -> Path:
        return self._trusted_import_root

    def validate_and_read(self, request: MemoryImportRequest) -> ValidatedMemoryImport:
        candidate = Path(request.requested_path)
        if os.pardir in candidate.parts:
            raise ValueError("requested path lexically escapes the import root")
        if not candidate.is_absolute():
            candidate = self._trusted_import_root / candidate
        lexical_path = Path(os.path.abspath(candidate))
        if not _is_strictly_within(self._trusted_import_root, lexical_path):
            raise ValueError("requested path is outside the trusted import root")

        relative_path = Path(os.path.relpath(lexical_path, self._trusted_import_root))
        current = self._trusted_import_root
        try:
            for component in relative_path.parts:
                if component in {os.curdir, os.pardir}:
                    raise ValueError("requested path lexically escapes the import root")
                current /= component
                component_stat = os.lstat(current)
                if _is_symlink_or_reparse(component_stat):
                    raise ValueError("import path contains a symlink, junction, or reparse point")
        except OSError as error:
            raise ValueError("requested import file is not accessible") from error

        before_open = os.lstat(current)
        if not stat.S_ISREG(before_open.st_mode):
            raise ValueError("requested import path must be a regular file")
        if before_open.st_size < 1 or before_open.st_size > MAX_IMPORT_BYTES:
            raise ValueError("requested import file size is outside the allowed bound")

        canonical_path = current.resolve(strict=True)
        if not _is_strictly_within(self._trusted_import_root, canonical_path) or not _same_path(
            canonical_path, lexical_path
        ):
            raise ValueError("resolved import path is outside the trusted import root")

        flags = os.O_RDONLY
        flags |= getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOINHERIT", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor: int | None = None
        try:
            descriptor = os.open(canonical_path, flags)
            opened = os.fstat(descriptor)
            if _is_symlink_or_reparse(opened) or not stat.S_ISREG(opened.st_mode):
                raise ValueError("opened import path is not a regular non-reparse file")
            if not os.path.samestat(before_open, opened):
                raise ValueError("import file changed while it was being opened")

            chunks: list[bytes] = []
            remaining = MAX_IMPORT_BYTES + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            if len(content) > MAX_IMPORT_BYTES:
                raise ValueError("requested import file exceeds the allowed bound")
            after_read = os.fstat(descriptor)
            if not os.path.samestat(opened, after_read) or after_read.st_size != len(content):
                raise ValueError("import file changed while it was being read")
        except OSError as error:
            raise ValueError("requested import file could not be read safely") from error
        finally:
            if descriptor is not None:
                os.close(descriptor)

        try:
            after_close = os.lstat(canonical_path)
        except OSError as error:
            raise ValueError("import file changed after it was read") from error
        if _is_symlink_or_reparse(after_close) or not os.path.samestat(opened, after_close):
            raise ValueError("import file changed after it was read")

        return ValidatedMemoryImport(
            request=request,
            trusted_import_root=os.fspath(self._trusted_import_root),
            canonical_path=os.fspath(canonical_path),
            file_size_bytes=len(content),
            content_sha256=sha256(content, usedforsecurity=True).hexdigest(),
            content=content,
            validated_at=datetime.now(UTC),
        )
