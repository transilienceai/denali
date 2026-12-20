"""Durable normalization and deletion workers for hosted runtime evidence."""

from __future__ import annotations

import hashlib
import json
import logging
import stat
import struct
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlsplit

from denali.api.runtime_evidence import (
    RuntimeEvidenceObjectIntegrityError,
    RuntimeEvidenceObjectStore,
)
from denali.connectors.agent_beacon import (
    AgentBeaconConnector,
    AgentBeaconEvidence,
    AgentBeaconImportError,
)
from denali.connectors.openshell import (
    OpenShellConnector,
    OpenShellEvidence,
    OpenShellImportError,
)
from denali.connectors.otlp_genai import (
    OtlpGenAiConnector,
    OtlpGenAiEvidence,
    OtlpGenAiImportError,
)
from denali.connectors.runtime_sensor import (
    RuntimeSensorConnector,
    RuntimeSensorEvidence,
    RuntimeSensorImportError,
)
from denali.domain import (
    ActivityBatch,
    ActivityCorrelation,
    ActivityEntity,
    ActivityEntityRole,
    AssetKind,
    AssetRef,
    CoverageState,
    Evidence,
    FindingBatch,
    InventoryBatch,
)
from denali.otlp_genai_profile import RESOURCE_ATTRIBUTE_RULES, SPAN_ATTRIBUTE_RULES
from denali.runtime_evidence_protocol import RUNTIME_EVIDENCE_LOSS_REASONS
from denali.store.repository import (
    RuntimeEvidenceClaimLost,
    RuntimeEvidenceObservationConflict,
    RuntimeEvidenceProvenanceMismatch,
)
from denali.worker_limits import (
    RUNTIME_EVIDENCE_CLEANUP_WORKER_LEASE_SECONDS,
    RUNTIME_EVIDENCE_EVALUATION_WORKER_LEASE_SECONDS,
    RUNTIME_EVIDENCE_WORKER_LEASE_SECONDS,
)

logger = logging.getLogger(__name__)

MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_PATH_BYTES = 1_024
MAX_ARCHIVE_DEPTH = 32
MAX_EXPANDED_ARCHIVE_BYTES = 300 * 1024 * 1024
MAX_EXPANDED_MEMBER_BYTES = 250 * 1024 * 1024
MAX_CENTRAL_DIRECTORY_BYTES = 16 * 1024 * 1024
RUNTIME_OTLP_ATTEMPT_PURGE_LIMIT = 10_000
_COPY_CHUNK_BYTES = 1024 * 1024
_SUPPORTED_COMPRESSION = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_PERMANENT_FAILURE_CODES = frozenset(
    {
        "archive_invalid",
        "normalization_failed",
        "object_integrity_mismatch",
        "privacy_boundary_violation",
        "receipt_provenance_mismatch",
        "receipt_interval_mismatch",
        "schema_unsupported",
        "source_uid_conflict",
        "workload_binding_mismatch",
    }
)


class RuntimeEvidenceWorkerRepository(Protocol):
    def claim_runtime_evidence_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None: ...

    def publish_runtime_evidence_job(
        self,
        job_id: str,
        tenant_id: str,
        *,
        attempt_count: int,
        inventory: InventoryBatch,
        activity: ActivityBatch,
        findings: FindingBatch | None,
        result: dict[str, Any],
    ) -> dict[str, Any]: ...

    def record_runtime_evidence_job_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ) -> bool | None: ...

    def claim_runtime_evidence_evaluation_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None: ...

    def publish_runtime_evidence_evaluation_job(
        self,
        job_id: str,
        *,
        attempt_count: int,
        behavior_reasoner_configured: bool,
    ) -> dict[str, Any]: ...

    def record_runtime_evidence_evaluation_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ) -> bool | None: ...

    def set_runtime_evidence_evaluation_call_id(
        self, job_id: str, call_id: str
    ) -> bool: ...

    def set_runtime_behavior_call_id(self, job_id: str, call_id: str) -> bool: ...

    def claim_runtime_evidence_cleanup_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None: ...

    def complete_runtime_evidence_cleanup_job(
        self, job_id: str, *, generation: int, attempt_count: int
    ) -> str | None: ...

    def record_runtime_evidence_cleanup_failure(
        self,
        job_id: str,
        *,
        generation: int,
        attempt_count: int,
        error_code: str,
    ) -> bool | None: ...

    def reconcile_runtime_evidence_jobs(self, *, limit: int) -> list[dict[str, Any]]: ...

    def reconcile_runtime_evidence_evaluation_jobs(
        self, *, limit: int
    ) -> list[dict[str, Any]]: ...

    def reconcile_runtime_evidence_cleanup_jobs(
        self, *, limit: int
    ) -> list[dict[str, Any]]: ...

    def expire_runtime_evidence_uploads(self, *, limit: int) -> list[str]: ...

    def purge_runtime_sensor_nonces(self, *, limit: int) -> int: ...

    def purge_runtime_sensor_rate_windows(
        self, *, retention_hours: int, limit: int
    ) -> int: ...

    def purge_runtime_otlp_ingress_attempts(self, *, limit: int) -> int: ...

    def list_due_runtime_evidence_jobs(self, *, limit: int) -> list[str]: ...

    def list_due_runtime_evidence_evaluation_jobs(self, *, limit: int) -> list[str]: ...

    def materialize_pending_runtime_behavior_jobs(self, *, limit: int) -> list[str]: ...

    def reconcile_runtime_behavior_jobs(self, *, limit: int) -> list[dict[str, Any]]: ...

    def list_due_runtime_behavior_jobs(self, *, limit: int) -> list[str]: ...

    def list_due_runtime_evidence_cleanup_jobs(self, *, limit: int) -> list[str]: ...


class RuntimeEvidenceWorkerFailure(RuntimeError):
    """A closed, non-sensitive normalization failure classification."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _ArchiveContractError(ValueError):
    pass


class _PrivacyBoundaryError(ValueError):
    pass


def reconcile_and_dispatch_runtime_evidence(
    repository: RuntimeEvidenceWorkerRepository,
    normalization_dispatcher: Callable[[str], str | None],
    evaluation_dispatcher: Callable[[str], str | None],
    behavior_dispatcher: Callable[[str], str | None],
    cleanup_dispatcher: Callable[[str], str | None],
    *,
    limit: int = 100,
) -> dict[str, int]:
    """Recover every durable queue using identifier-only, duplicate-safe dispatch."""

    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("runtime evidence reconciliation limit is invalid")
    normalization_reconciled = repository.reconcile_runtime_evidence_jobs(limit=limit)
    evaluation_reconciled = repository.reconcile_runtime_evidence_evaluation_jobs(limit=limit)
    behavior_reconciled = repository.reconcile_runtime_behavior_jobs(limit=limit)
    cleanup_reconciled = repository.reconcile_runtime_evidence_cleanup_jobs(limit=limit)
    expired = repository.expire_runtime_evidence_uploads(limit=limit)
    sensor_nonces_purged = repository.purge_runtime_sensor_nonces(limit=10_000)
    sensor_rate_windows_purged = repository.purge_runtime_sensor_rate_windows(
        retention_hours=24,
        limit=10_000,
    )
    # Attempt intake is independently bounded at a much higher rate than queue
    # dispatch. A dedicated budget prevents seven-day retention from accumulating
    # a permanent backlog even when a sensor continuously reaches its wire limit.
    otlp_attempts_purged = repository.purge_runtime_otlp_ingress_attempts(
        limit=RUNTIME_OTLP_ATTEMPT_PURGE_LIMIT
    )
    behavior_materialized = repository.materialize_pending_runtime_behavior_jobs(limit=limit)
    normalization_ids = repository.list_due_runtime_evidence_jobs(limit=limit)
    evaluation_ids = repository.list_due_runtime_evidence_evaluation_jobs(limit=limit)
    behavior_ids = repository.list_due_runtime_behavior_jobs(limit=limit)
    cleanup_ids = repository.list_due_runtime_evidence_cleanup_jobs(limit=limit)
    normalization_dispatched = 0
    evaluation_dispatched = 0
    behavior_dispatched = 0
    cleanup_dispatched = 0
    dispatch_failed = 0
    for job_id in normalization_ids:
        try:
            if normalization_dispatcher(job_id) is not None:
                normalization_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "runtime evidence normalization redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    for job_id in evaluation_ids:
        try:
            call_id = evaluation_dispatcher(job_id)
            if call_id is not None:
                repository.set_runtime_evidence_evaluation_call_id(job_id, call_id)
                evaluation_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "runtime evidence evaluation redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    for job_id in behavior_ids:
        try:
            call_id = behavior_dispatcher(job_id)
            if call_id is not None:
                repository.set_runtime_behavior_call_id(job_id, call_id)
                behavior_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "behavioral runtime redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    for job_id in cleanup_ids:
        try:
            if cleanup_dispatcher(job_id) is not None:
                cleanup_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "runtime evidence cleanup redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    return {
        "normalization_dispatched": normalization_dispatched,
        "evaluation_dispatched": evaluation_dispatched,
        "behavior_dispatched": behavior_dispatched,
        "cleanup_dispatched": cleanup_dispatched,
        "normalization_reconciled": len(normalization_reconciled),
        "evaluation_reconciled": len(evaluation_reconciled),
        "behavior_reconciled": len(behavior_reconciled),
        "behavior_materialized": len(behavior_materialized),
        "cleanup_reconciled": len(cleanup_reconciled),
        "uploads_expired": len(expired),
        "sensor_nonces_purged": sensor_nonces_purged,
        "sensor_rate_windows_purged": sensor_rate_windows_purged,
        "otlp_attempts_purged": otlp_attempts_purged,
        "dispatch_failed": dispatch_failed,
    }


def run_durable_runtime_evidence_job(
    repository: RuntimeEvidenceWorkerRepository,
    object_store: RuntimeEvidenceObjectStore,
    job_id: str,
    *,
    lease_seconds: int = RUNTIME_EVIDENCE_WORKER_LEASE_SECONDS,
    max_attempts: int = 5,
) -> str | None:
    """Make exactly one fenced attempt; durable scheduling owns retry pacing."""

    if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
        raise ValueError("runtime evidence attempts must be between 1 and 5")
    job = repository.claim_runtime_evidence_job(job_id, lease_seconds=lease_seconds)
    if job is None:
        return None
    tenant_id = str(job["tenant_id"])
    receipt_id = str(job["receipt_id"])
    sensor_id = str(job["sensor_id"])
    attempt_count = int(job["attempt_count"])
    try:
        normalized, result = _normalize_claimed_receipt(object_store, job=job)
        completed = repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=attempt_count,
            inventory=normalized.inventory,
            activity=normalized.activity,
            findings=normalized.findings,
            result=result,
        )
        return str(completed["cleanup_job_id"])
    except RuntimeEvidenceClaimLost:
        # Another fenced attempt owns the job. It is responsible for status
        # and cleanup; the stale writer must not mutate either.
        return None
    except RuntimeEvidenceObservationConflict:
        error_code = "source_uid_conflict"
    except RuntimeEvidenceProvenanceMismatch:
        error_code = "receipt_provenance_mismatch"
    except RuntimeEvidenceWorkerFailure as error:
        error_code = error.code
    except Exception as error:  # storage/database/runtime failure, never source text
        error_code = "worker_unavailable"
        error_type = type(error).__name__
        logger.warning(
            "runtime evidence worker attempt failed (%s)",
            error_type,
            extra={
                "tenant_id": tenant_id,
                "job_id": job_id,
                "receipt_id": receipt_id,
                "sensor_id": sensor_id,
                "error_code": error_code,
                "error_type": error_type,
            },
        )
    repository.record_runtime_evidence_job_failure(
        job_id,
        attempt_count=attempt_count,
        error_code=error_code,
        retryable=error_code not in _PERMANENT_FAILURE_CODES,
    )
    return None


def run_durable_runtime_evidence_evaluation_job(
    repository: RuntimeEvidenceWorkerRepository,
    job_id: str,
    *,
    behavior_reasoner_configured: bool,
    lease_seconds: int = RUNTIME_EVIDENCE_EVALUATION_WORKER_LEASE_SECONDS,
) -> None:
    """Make one fenced deterministic evaluation attempt from a durable UUID."""

    if type(behavior_reasoner_configured) is not bool:
        raise ValueError("behavioral reasoner configuration state is invalid")
    job = repository.claim_runtime_evidence_evaluation_job(
        job_id, lease_seconds=lease_seconds
    )
    if job is None:
        return
    tenant_id = str(job["tenant_id"])
    receipt_id = str(job["receipt_id"])
    attempt_count = int(job["attempt_count"])
    try:
        repository.publish_runtime_evidence_evaluation_job(
            job_id,
            attempt_count=attempt_count,
            behavior_reasoner_configured=behavior_reasoner_configured,
        )
    except RuntimeEvidenceClaimLost:
        return
    except Exception as error:
        error_type = type(error).__name__
        logger.warning(
            "runtime evidence evaluation attempt failed (%s)",
            error_type,
            extra={
                "tenant_id": tenant_id,
                "job_id": job_id,
                "receipt_id": receipt_id,
                "error_code": "worker_unavailable",
                "error_type": error_type,
            },
        )
        repository.record_runtime_evidence_evaluation_failure(
            job_id,
            attempt_count=attempt_count,
            error_code="worker_unavailable",
        )


def run_durable_runtime_evidence_cleanup_job(
    repository: RuntimeEvidenceWorkerRepository,
    object_store: RuntimeEvidenceObjectStore,
    job_id: str,
    *,
    lease_seconds: int = RUNTIME_EVIDENCE_CLEANUP_WORKER_LEASE_SECONDS,
    max_attempts: int = 5,
) -> None:
    """Make exactly one idempotent deletion attempt under the cleanup fence."""

    if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
        raise ValueError("runtime evidence cleanup attempts must be between 1 and 5")
    job = repository.claim_runtime_evidence_cleanup_job(job_id, lease_seconds=lease_seconds)
    if job is None:
        return
    generation = int(job["generation"])
    attempt_count = int(job["attempt_count"])
    try:
        object_key = job.get("object_key")
        if object_key is not None:
            object_store.delete_object(str(object_key))
        repository.complete_runtime_evidence_cleanup_job(
            job_id,
            generation=generation,
            attempt_count=attempt_count,
        )
    except Exception as error:
        error_type = type(error).__name__
        logger.warning(
            "runtime evidence object cleanup attempt failed (%s)",
            error_type,
            extra={
                "tenant_id": str(job["tenant_id"]),
                "job_id": job_id,
                "error_code": "object_delete_failed",
                "error_type": error_type,
            },
        )
        repository.record_runtime_evidence_cleanup_failure(
            job_id,
            generation=generation,
            attempt_count=attempt_count,
            error_code="object_delete_failed",
        )


def _normalize_claimed_receipt(
    object_store: RuntimeEvidenceObjectStore,
    *,
    job: dict[str, Any],
) -> tuple[_NormalizedEvidence, dict[str, Any]]:
    if job.get("resolved_schema_version") != "1":
        raise RuntimeEvidenceWorkerFailure("schema_unsupported")
    object_key = job.get("object_key")
    if not isinstance(object_key, str) or not object_key:
        raise RuntimeEvidenceWorkerFailure("object_unavailable")
    with tempfile.TemporaryDirectory(prefix="denali-runtime-evidence-") as temporary:
        root = Path(temporary)
        archive = root / "evidence.zip"
        bundle = root / "bundle"
        try:
            object_store.download_object(
                object_key=object_key,
                destination=archive,
                expected_bytes=int(job["byte_count"]),
                expected_sha256=str(job["batch_digest"]),
            )
        except RuntimeEvidenceObjectIntegrityError as error:
            raise RuntimeEvidenceWorkerFailure("object_integrity_mismatch") from error
        except Exception as error:
            raise RuntimeEvidenceWorkerFailure("object_unavailable") from error
        try:
            extract_runtime_evidence_archive(archive, bundle)
            manifest = _validate_bundle_file_boundary(
                bundle, str(job["source_contract"])
            )
            _validate_hosted_manifest(manifest, job)
        except _PrivacyBoundaryError as error:
            raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation") from error
        except RuntimeEvidenceWorkerFailure:
            raise
        except (OSError, ValueError, zipfile.BadZipFile, _ArchiveContractError) as error:
            raise RuntimeEvidenceWorkerFailure("archive_invalid") from error
        try:
            normalized = _collect_evidence(bundle, job)
        except (
            AgentBeaconImportError,
            OpenShellImportError,
            OtlpGenAiImportError,
            RuntimeSensorImportError,
            ValueError,
        ) as error:
            raise RuntimeEvidenceWorkerFailure("normalization_failed") from error

        connection_id = _connection_id(job)
        run_id = f"runtime-evidence:{job['receipt_id']}"
        normalized = _enforce_authoritative_workload_binding(normalized, job)
        normalized = _apply_hosted_privacy_profile(normalized, job)
        normalized = _with_receipt_provenance(
            normalized,
            bundle_root=bundle,
            job=job,
            connection_id=connection_id,
            run_id=run_id,
        )
        return normalized, {
            "normalized_activities": len(normalized.activity.activities),
            "normalized_assets": len(normalized.inventory.assets),
            "normalized_findings": (
                len(normalized.findings.findings) if normalized.findings is not None else 0
            ),
            "normalized_issues": 0,
            "normalized_detections": 0,
            "evaluation_state": "not_requested",
            "coverage_state": _coverage_state(
                normalized, source_contract=str(job["source_contract"])
            ),
        }


class _NormalizedEvidence:
    def __init__(
        self,
        inventory: InventoryBatch,
        activity: ActivityBatch,
        findings: FindingBatch | None,
    ):
        self.inventory = inventory
        self.activity = activity
        self.findings = findings


def _collect_evidence(bundle: Path, job: dict[str, Any]) -> _NormalizedEvidence:
    connection_id = _connection_id(job)
    run_id = f"runtime-evidence:{job['receipt_id']}"
    source_contract = str(job["source_contract"])
    if source_contract == "openshell":
        evidence: OpenShellEvidence = OpenShellConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(evidence.inventory, evidence.activity, evidence.findings)
    if source_contract == "runtime_sensor":
        sensor_evidence: RuntimeSensorEvidence = RuntimeSensorConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(
            sensor_evidence.inventory,
            sensor_evidence.activity,
            None,
        )
    if source_contract == "otlp_genai":
        otlp_evidence: OtlpGenAiEvidence = OtlpGenAiConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(
            otlp_evidence.inventory,
            otlp_evidence.activity,
            None,
        )
    if source_contract == "agent_beacon":
        beacon_evidence: AgentBeaconEvidence = AgentBeaconConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(
            beacon_evidence.inventory,
            beacon_evidence.activity,
            None,
        )
    raise RuntimeEvidenceWorkerFailure("schema_unsupported")


def extract_runtime_evidence_archive(archive: Path, destination: Path) -> None:
    """Extract a ZIP without links, traversal, duplicate paths or decompression bombs."""

    _preflight_zip_central_directory(archive)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if not members or len(members) > MAX_ARCHIVE_MEMBERS:
            raise _ArchiveContractError("archive member count is invalid")
        prepared: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        seen: set[str] = set()
        declared_total = 0
        for member in members:
            relative = _safe_member_path(member.filename)
            canonical = relative.as_posix().casefold()
            if canonical in seen:
                raise _ArchiveContractError("archive contains a duplicate path")
            seen.add(canonical)
            if member.flag_bits & 0x1:
                raise _ArchiveContractError("encrypted archive members are unsupported")
            if member.compress_type not in _SUPPORTED_COMPRESSION:
                raise _ArchiveContractError("archive compression method is unsupported")
            file_type = stat.S_IFMT(member.external_attr >> 16)
            if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                raise _ArchiveContractError("archive links and special files are unsupported")
            if (
                (file_type == stat.S_IFDIR) != member.is_dir()
                or (member.is_dir() and member.file_size != 0)
            ):
                raise _ArchiveContractError("archive directory metadata is inconsistent")
            if member.file_size < 0 or member.file_size > MAX_EXPANDED_MEMBER_BYTES:
                raise _ArchiveContractError("archive member exceeds its expanded limit")
            declared_total += member.file_size
            if declared_total > MAX_EXPANDED_ARCHIVE_BYTES:
                raise _ArchiveContractError("archive exceeds its expanded limit")
            prepared.append((member, relative))

        actual_total = 0
        for member, relative in prepared:
            target = destination.joinpath(*relative.parts)
            if member.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            member_size = 0
            with bundle.open(member, "r") as source, target.open("xb") as output:
                while chunk := source.read(_COPY_CHUNK_BYTES):
                    member_size += len(chunk)
                    actual_total += len(chunk)
                    if (
                        member_size > member.file_size
                        or member_size > MAX_EXPANDED_MEMBER_BYTES
                        or actual_total > MAX_EXPANDED_ARCHIVE_BYTES
                    ):
                        raise _ArchiveContractError("archive expanded beyond its declaration")
                    output.write(chunk)
            if member_size != member.file_size:
                raise _ArchiveContractError("archive member size differs from its declaration")


def _preflight_zip_central_directory(archive: Path) -> None:
    """Bound central-directory parsing before ``zipfile`` allocates one object per entry."""

    try:
        size = archive.stat().st_size
    except OSError as error:
        raise _ArchiveContractError("archive is unavailable") from error
    minimum_eocd = 22
    maximum_comment = 65_535
    if size < minimum_eocd:
        raise _ArchiveContractError("archive end record is unavailable")
    tail_size = min(size, minimum_eocd + maximum_comment)
    with archive.open("rb") as stream:
        stream.seek(size - tail_size)
        tail = stream.read(tail_size)
    signature = b"PK\x05\x06"
    search_end = len(tail)
    eocd_index = -1
    values: tuple[Any, ...] | None = None
    while True:
        candidate = tail.rfind(signature, 0, search_end)
        if candidate < 0:
            break
        if candidate + minimum_eocd <= len(tail):
            unpacked = struct.unpack_from("<4s4H2LH", tail, candidate)
            comment_length = int(unpacked[-1])
            if candidate + minimum_eocd + comment_length == len(tail):
                eocd_index = candidate
                values = unpacked
                break
        search_end = candidate
    if values is None:
        raise _ArchiveContractError("archive end record is invalid")
    (
        _signature,
        disk_number,
        central_disk,
        entries_on_disk,
        total_entries,
        central_size,
        central_offset,
        _comment_length,
    ) = values
    if disk_number != 0 or central_disk != 0 or entries_on_disk != total_entries:
        raise _ArchiveContractError("multi-disk archives are unsupported")
    if (
        total_entries == 0xFFFF
        or central_size == 0xFFFFFFFF
        or central_offset == 0xFFFFFFFF
    ):
        raise _ArchiveContractError("ZIP64 archives are unsupported")
    if not 1 <= total_entries <= MAX_ARCHIVE_MEMBERS:
        raise _ArchiveContractError("archive member count is invalid")
    if not 0 < central_size <= MAX_CENTRAL_DIRECTORY_BYTES:
        raise _ArchiveContractError("archive central directory is too large")
    eocd_offset = size - tail_size + eocd_index
    if central_offset + central_size != eocd_offset:
        raise _ArchiveContractError("archive central directory bounds are invalid")
    with archive.open("rb") as stream:
        stream.seek(central_offset)
        if stream.read(4) != b"PK\x01\x02":
            raise _ArchiveContractError("archive central directory is invalid")


def _safe_member_path(value: str) -> PurePosixPath:
    if (
        not value
        or "\\" in value
        or "\x00" in value
        or len(value.encode("utf-8")) > MAX_ARCHIVE_PATH_BYTES
    ):
        raise _ArchiveContractError("archive path is invalid")
    path = PurePosixPath(value.rstrip("/"))
    if (
        path.is_absolute()
        or not path.parts
        or len(path.parts) > MAX_ARCHIVE_DEPTH
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise _ArchiveContractError("archive path escapes its boundary")
    return path


def _validate_bundle_file_boundary(root: Path, source_contract: str) -> dict[str, Any]:
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file() or manifest_path.stat().st_size > 512 * 1024:
        raise _ArchiveContractError("bundle manifest is unavailable")
    manifest = _strict_json_object(manifest_path.read_bytes())
    if source_contract == "openshell":
        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, dict):
            raise _ArchiveContractError("bundle artifact declaration is invalid")
        declared = list(artifacts.values())
    elif source_contract == "runtime_sensor":
        declared = [manifest.get("events")]
    elif source_contract == "otlp_genai":
        declared = [manifest.get("projection")]
    elif source_contract == "agent_beacon":
        declared = [manifest.get("events")]
    else:
        raise _ArchiveContractError("bundle source contract is unsupported")
    if any(not isinstance(value, str) for value in declared):
        raise _ArchiveContractError("bundle artifact declaration is invalid")
    allowed = {"manifest.json"}
    allowed.update(_safe_member_path(value).as_posix() for value in declared)
    actual = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }
    if actual != allowed:
        raise _PrivacyBoundaryError("bundle contains undeclared files")
    return manifest


def _strict_json_object(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise _ArchiveContractError("JSON contains a duplicate key")
            output[key] = value
        return output

    def reject_constant(_value: str) -> None:
        raise _ArchiveContractError("JSON contains a non-finite number")

    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _ArchiveContractError("manifest is not strict JSON") from error
    if not isinstance(value, dict):
        raise _ArchiveContractError("manifest root is not an object")
    return value


def _validate_hosted_manifest(manifest: dict[str, Any], job: dict[str, Any]) -> None:
    capture = manifest.get("capture")
    if not isinstance(capture, dict):
        raise _ArchiveContractError("manifest capture is invalid")
    loss_signals = capture.get("loss_signals", [])
    if (
        not isinstance(loss_signals, list)
        or len(loss_signals) > 20
        or any(
            not isinstance(item, str) or item not in RUNTIME_EVIDENCE_LOSS_REASONS
            for item in loss_signals
        )
    ):
        raise _PrivacyBoundaryError("capture loss signals are outside the hosted profile")
    started = _manifest_time(capture.get("started_at"))
    ended = _manifest_time(capture.get("ended_at"))
    if ended < started:
        raise _ArchiveContractError("capture interval is reversed")
    expected_started = job.get("source_observed_started_at")
    expected_ended = job.get("source_observed_ended_at")
    if (
        not isinstance(expected_started, datetime)
        or expected_started.tzinfo is None
        or not isinstance(expected_ended, datetime)
        or expected_ended.tzinfo is None
    ):
        raise RuntimeEvidenceWorkerFailure("receipt_interval_mismatch")
    if (
        started != expected_started.astimezone(UTC)
        or ended != expected_ended.astimezone(UTC)
    ):
        raise RuntimeEvidenceWorkerFailure("receipt_interval_mismatch")


def _manifest_time(value: Any) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise _ArchiveContractError("capture time is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise _ArchiveContractError("capture time is invalid") from error
    if parsed.tzinfo is None:
        raise _ArchiveContractError("capture time lacks a timezone")
    return parsed.astimezone(UTC)


def _enforce_authoritative_workload_binding(
    normalized: _NormalizedEvidence, job: dict[str, Any]
) -> _NormalizedEvidence:
    workload_id = job.get("workload_asset_id")
    if workload_id is None:
        return normalized
    if (
        job.get("workload_asset_kind") != AssetKind.AI_WORKLOAD.value
        or not isinstance(job.get("workload_asset_natural_key"), str)
        or not str(job["workload_asset_natural_key"]).strip()
    ):
        raise RuntimeEvidenceWorkerFailure("workload_binding_mismatch")
    expected = AssetRef(
        AssetKind.AI_WORKLOAD,
        str(job["workload_asset_natural_key"]),
    )
    observed_inventory = {
        item.asset
        for item in normalized.inventory.assets
        if item.asset.kind is AssetKind.AI_WORKLOAD
    }
    if observed_inventory and observed_inventory != {expected}:
        raise RuntimeEvidenceWorkerFailure("workload_binding_mismatch")

    activities = []
    for activity in normalized.activity.activities:
        workload_entities = [
            item for item in activity.entities if item.role is ActivityEntityRole.WORKLOAD
        ]
        if any(item.asset is not None and item.asset != expected for item in workload_entities):
            raise RuntimeEvidenceWorkerFailure("workload_binding_mismatch")
        entities = []
        bound = False
        for entity in activity.entities:
            if entity.role is ActivityEntityRole.WORKLOAD:
                bound = True
                entity = replace(
                    entity,
                    asset=expected,
                    correlation=ActivityCorrelation.EXACT_IDENTIFIER,
                    confidence=1.0,
                    attributes={**dict(entity.attributes), "enrollment_binding": True},
                )
            entities.append(entity)
        if not bound:
            entities.append(
                _bound_workload_entity(expected)
            )
        activities.append(replace(activity, entities=tuple(entities)))
    return _NormalizedEvidence(
        normalized.inventory,
        replace(normalized.activity, activities=tuple(activities)),
        normalized.findings,
    )


def _bound_workload_entity(expected: AssetRef) -> ActivityEntity:
    return ActivityEntity(
        role=ActivityEntityRole.WORKLOAD,
        external_uid=expected.natural_key,
        display_name="Enrollment-bound workload",
        asset=expected,
        correlation=ActivityCorrelation.EXACT_IDENTIFIER,
        confidence=1.0,
        attributes={"enrollment_binding": True},
    )


def _apply_hosted_privacy_profile(
    normalized: _NormalizedEvidence, job: dict[str, Any]
) -> _NormalizedEvidence:
    """Remove free-form sender content while preserving reviewed metadata and digests."""

    source_contract = str(job["source_contract"])
    if source_contract not in {
        "agent_beacon",
        "openshell",
        "otlp_genai",
        "runtime_sensor",
    }:
        raise RuntimeEvidenceWorkerFailure("schema_unsupported")
    sensor_name = job.get("sensor_display_name")

    sensor_id = str(job.get("sensor_id", ""))
    if not sensor_id:
        raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")
    canonical_sensor_ref = AssetRef(
        AssetKind.RUNTIME_SENSOR,
        f"runtime-sensor:{sensor_id}",
    )
    canonical_sensor_scope = canonical_sensor_ref.natural_key

    def coverage(items, *, bind_sensor_scope: bool = False):
        return tuple(
            replace(
                item,
                scope=canonical_sensor_scope if bind_sensor_scope else item.scope,
                detail=(
                    None
                    if item.state is CoverageState.COMPLETE
                    else "Source evidence reported incomplete or unsupported coverage."
                ),
            )
            for item in items
        )

    inventory_assets = []
    for assertion in normalized.inventory.assets:
        attributes = dict(assertion.attributes)
        asset = assertion.asset
        assertion_evidence = assertion.evidence
        if source_contract in {"agent_beacon", "runtime_sensor"}:
            attributes.pop("capture_source", None)
            attributes.pop("product_name", None)
            attributes.pop("product_version", None)
            if asset.kind is AssetKind.RUNTIME_SENSOR:
                asset = canonical_sensor_ref
                payload = dict(assertion_evidence.payload)
                assertion_evidence = replace(
                    assertion_evidence,
                    payload={
                        key: payload[key]
                        for key in (
                            "manifest_sha256",
                            "profile_schema",
                            "schema_version",
                            "sha256",
                        )
                        if key in payload
                    },
                )
            if source_contract == "agent_beacon":
                attributes = {
                    key: value
                    for key, value in attributes.items()
                    if key
                    in {
                        "content_field_count",
                        "content_policy",
                        "mapped_record_count",
                        "skipped_record_count",
                        "unknown_field_count",
                        "upstream_agent_versions",
                        "upstream_harness_versions",
                        "upstream_project",
                        "upstream_schema_versions",
                    }
                }
            display_name = (
                str(sensor_name)
                if isinstance(sensor_name, str) and sensor_name.strip()
                else "Runtime evidence sensor"
            )
        elif source_contract == "openshell":
            role = attributes.get("policy_role")
            display_name = (
                f"OpenShell {str(role).replace('_', ' ')}"
                if role in {"declared_policy", "effective_policy", "boundary_policy"}
                else "OpenShell policy boundary check"
                if attributes.get("check") == "boundary"
                else "OpenShell workload"
            )
        else:
            raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")
        inventory_assets.append(
            replace(
                assertion,
                asset=asset,
                display_name=display_name,
                evidence=assertion_evidence,
                attributes=attributes,
            )
        )

    if source_contract == "otlp_genai" and (
        normalized.inventory.assets or normalized.inventory.relationships
    ):
        raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")

    inventory_relationships = tuple(
        replace(
            relationship,
            source=(
                canonical_sensor_ref
                if source_contract in {"agent_beacon", "runtime_sensor"}
                and relationship.source.kind is AssetKind.RUNTIME_SENSOR
                else relationship.source
            ),
            target=(
                canonical_sensor_ref
                if source_contract in {"agent_beacon", "runtime_sensor"}
                and relationship.target.kind is AssetKind.RUNTIME_SENSOR
                else relationship.target
            ),
        )
        for relationship in normalized.inventory.relationships
    )

    activity_records = []
    ocsf_activity_attributes = {
        "ai_attribution_basis",
        "ai_endpoint_observed",
        "ai_endpoint_provider",
        "ai_operation_observed",
        "container_uid",
        "credential_binding_event",
        "destination_domain",
        "destination_ip",
        "destination_port",
        "http_method",
        "http_status_code",
        "mapping_generation",
        "network_protocol",
        "ocsf_activity_id",
        "ocsf_class_uid",
        "policy_generation",
        "policy_state_id",
        "pod_uid",
        "process_name",
        "process_pid",
    }
    otlp_activity_attributes = {
        *RESOURCE_ATTRIBUTE_RULES,
        *SPAN_ATTRIBUTE_RULES,
        "otlp_dropped_attributes_count",
        "otlp_dropped_events_count",
        "otlp_dropped_links_count",
        "otlp_redacted_attribute_count",
        "otlp_signal",
        "otlp_unmapped_attribute_count",
    }
    agent_beacon_activity_attributes = {
        "approval_decision",
        "approval_required",
        "beacon_content_field_count",
        "beacon_known_unmapped_fields",
        "beacon_redacted_metadata_count",
        "beacon_unknown_field_count",
        "collection_method",
        "command_exit_code",
        "destination_domain",
        "destination_port",
        "event_action",
        "event_category",
        "event_fidelity",
        "file_diff_bytes",
        "file_diff_sha256",
        "file_language",
        "file_operation",
        "harness_name",
        "harness_version",
        "input_tokens",
        "mcp_method",
        "mcp_server",
        "model_name",
        "model_provider",
        "origin",
        "output_tokens",
        "policy_decision",
        "policy_enforcement",
        "severity",
        "tool_name",
    }
    allowed_activity_attributes = {
        "agent_beacon": agent_beacon_activity_attributes,
        "openshell": ocsf_activity_attributes,
        "otlp_genai": otlp_activity_attributes,
        "runtime_sensor": ocsf_activity_attributes,
    }[source_contract]
    allowed_entity_attributes = {
        "agent_beacon": {"collection_method", "enrollment_binding", "resource_type"},
        "openshell": {"enrollment_binding", "pid"},
        "otlp_genai": {"enrollment_binding", "identity_basis"},
        "runtime_sensor": {
            "container_uid",
            "enrollment_binding",
            "pid",
            "pod_uid",
            "resource_type",
        },
    }[source_contract]
    for activity in normalized.activity.activities:
        payload = dict(activity.evidence.payload)
        record_digest = payload.get("record_sha256")
        if not isinstance(record_digest, str) or len(record_digest) != 64:
            raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")
        if source_contract == "otlp_genai":
            payload_keys = (
                "convention",
                "profile_schema",
                "projection_sha256",
                "record_sha256",
                "signal",
            )
        elif source_contract == "agent_beacon":
            payload_keys = (
                "file_sha256",
                "profile_schema",
                "record_sha256",
                "upstream_schema_version",
            )
        else:
            payload_keys = ("class_uid", "file_sha256", "record_sha256")
        safe_payload = {key: payload[key] for key in payload_keys if key in payload}
        safe_entities = []
        for entity in activity.entities:
            if (
                source_contract in {"agent_beacon", "runtime_sensor"}
                and entity.asset is not None
                and entity.asset.kind is AssetKind.RUNTIME_SENSOR
            ):
                safe_entities.append(
                    replace(
                        entity,
                        external_uid=canonical_sensor_scope,
                        display_name=(
                            str(sensor_name)
                            if isinstance(sensor_name, str) and sensor_name.strip()
                            else "Runtime evidence sensor"
                        ),
                        asset=canonical_sensor_ref,
                        attributes={
                            key: value
                            for key, value in dict(entity.attributes).items()
                            if key in allowed_entity_attributes
                        },
                    )
                )
                continue
            external_uid = entity.external_uid
            if source_contract == "runtime_sensor" and entity.role is ActivityEntityRole.ACTOR:
                external_uid = (
                    "runtime-actor:"
                    + hashlib.sha256(entity.external_uid.encode()).hexdigest()
                )
            safe_entities.append(
                replace(
                    entity,
                    external_uid=external_uid,
                    display_name=(
                        entity.display_name
                        if source_contract in {"agent_beacon", "otlp_genai"}
                        else external_uid
                        if entity.role
                        in {ActivityEntityRole.RESOURCE, ActivityEntityRole.WORKLOAD}
                        else None
                    ),
                    attributes={
                        key: value
                        for key, value in dict(entity.attributes).items()
                        if key in allowed_entity_attributes
                    },
                )
            )
        class_uid = safe_payload.get("class_uid", 0)
        if source_contract == "otlp_genai":
            title = (
                "OTLP GenAI "
                + activity.category.value.replace("_", " ")
                + " activity"
            )
        elif source_contract == "agent_beacon":
            title = "Agent Beacon harness activity"
        else:
            title = f"{source_contract.replace('_', ' ').title()} OCSF activity {class_uid}"
        activity_records.append(
            replace(
                activity,
                source_uid=(
                    "runtime-event:"
                    + hashlib.sha256(activity.source_uid.encode()).hexdigest()
                ),
                title=title,
                session_uid=(
                    activity.session_uid
                    if source_contract == "otlp_genai"
                    else _opaque_identifier("session", activity.session_uid)
                ),
                trace_uid=(
                    activity.trace_uid
                    if source_contract == "otlp_genai"
                    else _opaque_identifier("trace", activity.trace_uid)
                ),
                span_uid=(
                    activity.span_uid
                    if source_contract == "otlp_genai"
                    else _opaque_identifier("span", activity.span_uid)
                ),
                parent_span_uid=(
                    activity.parent_span_uid
                    if source_contract == "otlp_genai"
                    else _opaque_identifier("span", activity.parent_span_uid)
                ),
                evidence=replace(activity.evidence, payload=safe_payload),
                entities=tuple(safe_entities),
                attributes={
                    key: value
                    for key, value in dict(activity.attributes).items()
                    if key in allowed_activity_attributes
                },
            )
        )

    findings = normalized.findings
    if source_contract == "otlp_genai" and findings is not None:
        raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")
    if findings is not None:
        sanitized = []
        for finding in findings.findings:
            payload = dict(finding.evidence.payload)
            digest = payload.get("record_sha256")
            if not isinstance(digest, str) or len(digest) != 64:
                raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation")
            class_uid = finding.class_uid
            sanitized.append(
                replace(
                    finding,
                    source_uid=(
                        "runtime-finding:"
                        + hashlib.sha256(finding.source_uid.encode()).hexdigest()
                    ),
                    rule_uid=f"runtime-rule:{hashlib.sha256(finding.rule_uid.encode()).hexdigest()}",
                    title=f"OpenShell OCSF finding {class_uid}",
                    description=None,
                    risk=None,
                    remediation=None,
                    remediation_references=(),
                    class_name=f"OCSF Finding {class_uid}",
                    evidence=replace(
                        finding.evidence,
                        payload={
                            key: payload[key]
                            for key in ("class_uid", "record_sha256")
                            if key in payload
                        },
                    ),
                    affected_resources=(),
                    compliance={},
                    attributes={},
                )
            )
        findings = replace(
            findings,
            coverage=coverage(findings.coverage),
            findings=tuple(sanitized),
        )

    return _NormalizedEvidence(
        replace(
            normalized.inventory,
            scope_key=(
                canonical_sensor_scope
                if source_contract in {"agent_beacon", "otlp_genai", "runtime_sensor"}
                else normalized.inventory.scope_key
            ),
            coverage=coverage(
                normalized.inventory.coverage,
                bind_sensor_scope=source_contract
                in {"agent_beacon", "otlp_genai", "runtime_sensor"},
            ),
            assets=tuple(inventory_assets),
            relationships=inventory_relationships,
        ),
        replace(
            normalized.activity,
            scope_key=(
                canonical_sensor_scope
                if source_contract in {"agent_beacon", "otlp_genai", "runtime_sensor"}
                else normalized.activity.scope_key
            ),
            coverage=coverage(
                normalized.activity.coverage,
                bind_sensor_scope=source_contract
                in {"agent_beacon", "otlp_genai", "runtime_sensor"},
            ),
            activities=tuple(activity_records),
        ),
        findings,
    )


def _opaque_identifier(label: str, value: str | None) -> str | None:
    if value is None:
        return None
    return f"runtime-{label}:{hashlib.sha256(value.encode()).hexdigest()}"


def _with_receipt_provenance(
    normalized: _NormalizedEvidence,
    *,
    bundle_root: Path,
    job: dict[str, Any],
    connection_id: str,
    run_id: str,
) -> _NormalizedEvidence:
    observed_at = job["server_received_at"]

    def evidence(value: Evidence) -> Evidence:
        return replace(
            value,
            locator=_stable_locator(value.locator, bundle_root, str(job["receipt_id"])),
            observed_at=observed_at,
            payload={
                **dict(value.payload),
                "runtime_receipt": _receipt_provenance(job),
            },
        )

    inventory = replace(
        normalized.inventory,
        connection_id=connection_id,
        run_id=run_id,
        collected_at=observed_at,
        assets=tuple(
            replace(item, evidence=evidence(item.evidence))
            for item in normalized.inventory.assets
        ),
        relationships=tuple(
            replace(item, evidence=evidence(item.evidence))
            for item in normalized.inventory.relationships
        ),
    )
    activity = replace(
        normalized.activity,
        connection_id=connection_id,
        run_id=run_id,
        collected_at=observed_at,
        activities=tuple(
            replace(
                item,
                observed_at=observed_at,
                evidence=evidence(item.evidence),
            )
            for item in normalized.activity.activities
        ),
    )
    findings = (
        replace(
            normalized.findings,
            connection_id=connection_id,
            run_id=run_id,
            collected_at=observed_at,
            findings=tuple(
                replace(
                    item,
                    observed_at=observed_at,
                    evidence=evidence(item.evidence),
                )
                for item in normalized.findings.findings
            ),
        )
        if normalized.findings is not None
        else None
    )
    return _NormalizedEvidence(inventory, activity, findings)


def _receipt_provenance(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "receipt_id": str(job["receipt_id"]),
        "sensor_id": str(job["sensor_id"]),
        "sensor_epoch": int(job["sensor_epoch"]),
        "key_id": str(job["key_id"]),
        "key_version": int(job["key_version"]),
        "source_contract": str(job["source_contract"]),
        "requested_schema_version": str(job["requested_schema_version"]),
        "resolved_schema_version": str(job["resolved_schema_version"]),
        "batch_digest": str(job["batch_digest"]),
        "sequence_start": int(job["sequence_start"]),
        "sequence_end": int(job["sequence_end"]),
        "source_observed_started_at": job["source_observed_started_at"].isoformat(),
        "source_observed_ended_at": job["source_observed_ended_at"].isoformat(),
        "server_received_at": job["server_received_at"].isoformat(),
    }


def _stable_locator(locator: str, root: Path, receipt_id: str) -> str:
    base, separator, fragment = locator.partition("#")
    parsed = urlsplit(base)
    if parsed.scheme != "file":
        raise RuntimeEvidenceWorkerFailure("normalization_failed")
    try:
        relative = Path(unquote(parsed.path)).resolve().relative_to(root.resolve())
    except (OSError, ValueError) as error:
        raise RuntimeEvidenceWorkerFailure("normalization_failed") from error
    suffix = ""
    if separator:
        label, equals, position = fragment.partition("=")
        if equals and label in {"item", "line"} and position.isdigit():
            suffix = f"#{label}={position}"
    return (
        f"runtime-evidence://receipts/{receipt_id}/"
        f"{quote(relative.as_posix(), safe='/._-')}{suffix}"
    )


def _connection_id(job: dict[str, Any]) -> str:
    return f"runtime-evidence:{job['sensor_id']}:epoch:{int(job['sensor_epoch'])}"


def _coverage_state(
    normalized: _NormalizedEvidence, *, source_contract: str
) -> str:
    states = [
        item.state
        for batch in (
            (normalized.activity,)
            if source_contract == "otlp_genai"
            else (
                normalized.inventory,
                normalized.activity,
                normalized.findings,
            )
        )
        if batch is not None
        for item in batch.coverage
    ]
    if any(state is CoverageState.FAILED for state in states):
        return "failed"
    if any(state in {CoverageState.PARTIAL, CoverageState.UNKNOWN} for state in states):
        return "partial"
    if states and all(state is CoverageState.NOT_SUPPORTED for state in states):
        return "unsupported"
    if any(state is CoverageState.NOT_SUPPORTED for state in states):
        return "partial"
    return "complete"
