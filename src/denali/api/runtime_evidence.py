"""Tenant-bound, replay-resistant hosted runtime evidence receive protocol."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from denali.otlp_genai_bundle import build_otlp_genai_projection_bundle
from denali.otlp_genai_decoder import (
    MAX_OTLP_REQUEST_BYTES,
    OtlpGenAiDecodeError,
    decode_and_project_otlp_protobuf,
)
from denali.runtime_evidence_protocol import (
    CanonicalBinding,
    RuntimeEvidenceCapacityError,
    SensorAuthorization,
    b64url_decode,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_sensor_health import build_runtime_sensor_health
from denali.worker_limits import (
    RUNTIME_EVIDENCE_API_TIMEOUT_SECONDS,
    RUNTIME_EVIDENCE_S3_CONNECT_TIMEOUT_SECONDS,
    RUNTIME_EVIDENCE_S3_READ_TIMEOUT_SECONDS,
    RUNTIME_EVIDENCE_S3_TOTAL_MAX_ATTEMPTS,
    RUNTIME_EVIDENCE_WRITER_QUIESCENCE_MARGIN_SECONDS,
)

logger = logging.getLogger(__name__)

MAX_CONTROL_BODY_BYTES = 16 * 1024
MAX_ARCHIVE_BYTES = 262_144_000
UPLOAD_INTENT_TTL_SECONDS = 600
UPLOAD_URL_MAX_TTL_SECONDS = 600
ENROLLMENT_MAX_TTL_SECONDS = 900
SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS = 300
SENSOR_AUTH_MAX_TTL_SECONDS = 600
OTLP_ATTEMPT_LEASE_SECONDS = 120
OTLP_ATTEMPT_TTL_SECONDS = 600
OTLP_CONTENT_TYPE = "application/x-protobuf"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_AUTH_RE = re.compile(
    r"^Denali-Sensor-V1 "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\."
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\."
    r"([0-9]{10})\.([0-9]{10})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{86})$"
)
_ENROLLMENT_AUTH_RE = re.compile(r"^Denali-Enrollment-V1 ([A-Za-z0-9_-]{43})$")
_OBJECT_KEY_RE = re.compile(
    r"^runtime-evidence/v1/[0-9a-f-]{36}/[0-9a-f-]{36}/[1-9][0-9]*/"
    r"[0-9a-f-]{36}\.zip$"
)
_LOSS_REASONS = Literal[
    "buffer_overflow",
    "local_storage_unavailable",
    "policy_filtered",
    "sender_shutdown",
    "source_unavailable",
    "telemetry_interrupted",
]

if OTLP_ATTEMPT_TTL_SECONDS <= (
    RUNTIME_EVIDENCE_API_TIMEOUT_SECONDS
    + RUNTIME_EVIDENCE_S3_CONNECT_TIMEOUT_SECONDS
    + RUNTIME_EVIDENCE_S3_READ_TIMEOUT_SECONDS
    + RUNTIME_EVIDENCE_WRITER_QUIESCENCE_MARGIN_SECONDS
):
    raise RuntimeError("OTLP attempt expiry must outlive every bounded API object writer")


class RuntimeEvidenceObjectIntegrityError(RuntimeError):
    """The staged object no longer matches its immutable accepted receipt."""


class RuntimeEvidenceRepository(Protocol):
    def create_runtime_sensor_enrollment(self, tenant_id: str, **kwargs: Any) -> dict[str, Any]: ...

    def revoke_runtime_sensor_enrollment(self, tenant_id: str, enrollment_id: str) -> bool: ...

    def consume_runtime_sensor_enrollment(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def runtime_sensor_auth_context(self, sensor_id: str, key_id: str) -> dict[str, Any] | None: ...

    def runtime_sensor_rotation_auth_context(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def consume_runtime_sensor_nonce(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def consume_runtime_sensor_rotation_nonce(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def record_runtime_sensor_auth_failure(self, **kwargs: Any) -> bool: ...

    def list_runtime_sensors(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def runtime_sensor_health_snapshot(self, tenant_id: str) -> dict[str, Any]: ...

    def rotate_runtime_sensor_key(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def disable_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any] | None: ...

    def teardown_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any] | None: ...

    def create_runtime_evidence_upload_intent(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def runtime_evidence_upload_context(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def accept_runtime_evidence_upload(self, **kwargs: Any) -> tuple[dict[str, Any], bool]: ...

    def begin_runtime_otlp_ingress_attempt(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def admit_runtime_otlp_request(self, **kwargs: Any) -> dict[str, Any]: ...

    def discard_runtime_otlp_ingress_attempt(self, **kwargs: Any) -> bool: ...

    def stage_runtime_otlp_projection(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def reject_runtime_otlp_ingress_attempt(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def record_runtime_evidence_loss(self, **kwargs: Any) -> tuple[dict[str, Any], bool]: ...

    def set_runtime_evidence_job_call_id(
        self, job_id: str, call_id: str, *, attempt_count: int
    ) -> bool: ...


class RuntimeEvidenceObjectStore(Protocol):
    def create_upload(
        self,
        *,
        object_key: str,
        content_type: str,
        size_bytes: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> dict[str, Any]: ...

    def inspect_upload(self, *, object_key: str, content_type: str) -> dict[str, Any]: ...

    def put_projection(
        self, *, object_key: str, body: bytes, sha256_hex: str
    ) -> dict[str, Any]: ...

    def download_object(
        self,
        *,
        object_key: str,
        destination: Path,
        expected_bytes: int,
        expected_sha256: str,
    ) -> None: ...

    def delete_object(self, object_key: str) -> None: ...


class S3RuntimeEvidenceObjectStore:
    """Private checksum-bound storage for transient runtime evidence archives."""

    def __init__(self, bucket_name: str, *, s3_client: Any | None = None):
        if not bucket_name.strip():
            raise ValueError("runtime evidence bucket must not be blank")
        self._bucket_name = bucket_name
        self._s3_client = s3_client or _default_s3_client()

    def create_upload(
        self,
        *,
        object_key: str,
        content_type: str,
        size_bytes: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> dict[str, Any]:
        _validate_object_key(object_key)
        if content_type != "application/zip":
            raise ValueError("runtime evidence archive type is unsupported")
        if type(size_bytes) is not int or not 1 <= size_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence archive size is invalid")
        if _SHA256_RE.fullmatch(sha256_hex) is None:
            raise ValueError("runtime evidence checksum is invalid")
        if not 60 <= expires_in_seconds <= UPLOAD_URL_MAX_TTL_SECONDS:
            raise ValueError("runtime evidence upload lifetime is invalid")
        checksum = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(size_bytes),
            "Cache-Control": "no-store",
            "x-amz-server-side-encryption": "AES256",
            "x-amz-checksum-sha256": checksum,
        }
        url = self._s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": self._bucket_name,
                "Key": object_key,
                "ContentType": content_type,
                "ContentLength": size_bytes,
                "CacheControl": "no-store",
                "ServerSideEncryption": "AES256",
                "ChecksumSHA256": checksum,
            },
            ExpiresIn=expires_in_seconds,
        )
        return {"url": url, "headers": headers}

    def inspect_upload(self, *, object_key: str, content_type: str) -> dict[str, Any]:
        _validate_object_key(object_key)
        response = self._s3_client.head_object(
            Bucket=self._bucket_name,
            Key=object_key,
            ChecksumMode="ENABLED",
        )
        checksum = response.get("ChecksumSHA256")
        try:
            digest = base64.b64decode(checksum, validate=True).hex()
        except (TypeError, ValueError) as error:
            raise ValueError("runtime evidence storage checksum is unavailable") from error
        if (
            response.get("ContentType") != content_type
            or response.get("CacheControl") != "no-store"
            or response.get("ServerSideEncryption") != "AES256"
            or _SHA256_RE.fullmatch(digest) is None
        ):
            raise ValueError("runtime evidence storage metadata is invalid")
        size_bytes = response.get("ContentLength")
        if type(size_bytes) is not int or not 0 <= size_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence storage size is invalid")
        return {"size_bytes": size_bytes, "sha256": digest}

    def put_projection(
        self, *, object_key: str, body: bytes, sha256_hex: str
    ) -> dict[str, Any]:
        """Store only a server-created sanitized projection and verify its proof."""

        _validate_object_key(object_key)
        if not isinstance(body, bytes) or not 1 <= len(body) <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence projection size is invalid")
        if (
            _SHA256_RE.fullmatch(sha256_hex) is None
            or hashlib.sha256(body).hexdigest() != sha256_hex
        ):
            raise ValueError("runtime evidence projection checksum is invalid")
        checksum = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        self._s3_client.put_object(
            Bucket=self._bucket_name,
            Key=object_key,
            Body=body,
            ContentType="application/zip",
            ContentLength=len(body),
            CacheControl="no-store",
            ServerSideEncryption="AES256",
            ChecksumSHA256=checksum,
        )
        observed = self.inspect_upload(
            object_key=object_key,
            content_type="application/zip",
        )
        if observed != {"size_bytes": len(body), "sha256": sha256_hex}:
            raise ValueError("runtime evidence projection storage proof differs")
        return observed

    def download_object(
        self,
        *,
        object_key: str,
        destination: Path,
        expected_bytes: int,
        expected_sha256: str,
    ) -> None:
        """Stream one accepted object to a private worker file and verify it again."""

        _validate_object_key(object_key)
        if type(expected_bytes) is not int or not 1 <= expected_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence archive size is invalid")
        if _SHA256_RE.fullmatch(expected_sha256) is None:
            raise ValueError("runtime evidence checksum is invalid")
        response = self._s3_client.get_object(
            Bucket=self._bucket_name,
            Key=object_key,
            ChecksumMode="ENABLED",
        )
        stream = response["Body"]
        digest = hashlib.sha256()
        size = 0
        try:
            with destination.open("xb") as output:
                while chunk := stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > expected_bytes:
                        raise RuntimeEvidenceObjectIntegrityError(
                            "runtime evidence object exceeds its accepted size"
                        )
                    digest.update(chunk)
                    output.write(chunk)
        except Exception:
            destination.unlink(missing_ok=True)
            raise
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                close()
        if size != expected_bytes or digest.hexdigest() != expected_sha256:
            destination.unlink(missing_ok=True)
            raise RuntimeEvidenceObjectIntegrityError(
                "runtime evidence object differs from its accepted receipt"
            )

    def delete_object(self, object_key: str) -> None:
        _validate_object_key(object_key)
        self._s3_client.delete_object(Bucket=self._bucket_name, Key=object_key)
        try:
            self._s3_client.head_object(Bucket=self._bucket_name, Key=object_key)
        except Exception as error:
            from botocore.exceptions import ClientError

            if isinstance(error, ClientError) and str(
                error.response.get("Error", {}).get("Code", "")
            ) in {"404", "NoSuchKey", "NotFound"}:
                return
            raise
        raise RuntimeEvidenceObjectIntegrityError(
            "runtime evidence object still exists after deletion"
        )


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollmentCreate(_StrictModel):
    display_name: str = Field(min_length=1, max_length=120)
    # Agent Beacon is intentionally read-compatible before its separately
    # reviewed activation release.  Keeping it out of this human writer means
    # the compatibility migration cannot create rows that the previous
    # application revision would be unable to interpret during rollback.
    source_contract: Literal["openshell", "runtime_sensor", "otlp_genai"]
    expected_cadence_seconds: int = Field(strict=True, ge=10, le=86_400)
    workload_asset_id: UUID | None = None
    expires_in_seconds: int = Field(
        default=900, strict=True, ge=60, le=ENROLLMENT_MAX_TTL_SECONDS
    )

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("display name is blank")
        return cleaned


class PublicKeyBody(_StrictModel):
    public_key: str = Field(min_length=43, max_length=43)


class UploadIntentBody(_StrictModel):
    source_contract: Literal["agent_beacon", "openshell", "runtime_sensor"]
    schema_version: Literal["1"]
    content_type: Literal["application/zip"]
    expected_bytes: int = Field(strict=True, ge=1, le=MAX_ARCHIVE_BYTES)
    batch_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    sequence_start: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    sequence_end: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    observed_started_at: datetime
    observed_ended_at: datetime

    @model_validator(mode="after")
    def validate_interval(self) -> UploadIntentBody:
        if self.sequence_end < self.sequence_start:
            raise ValueError("sequence interval is reversed")
        if self.observed_started_at.tzinfo is None or self.observed_ended_at.tzinfo is None:
            raise ValueError("observation timestamps require timezones")
        if self.observed_ended_at < self.observed_started_at:
            raise ValueError("observation interval is reversed")
        return self


class UploadCompletionBody(UploadIntentBody):
    pass


class LossReceiptBody(_StrictModel):
    source_contract: Literal[
        "agent_beacon", "openshell", "runtime_sensor", "otlp_genai"
    ]
    schema_version: Literal["1"]
    sequence_start: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    sequence_end: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    loss_reason: _LOSS_REASONS

    @model_validator(mode="after")
    def validate_sequence(self) -> LossReceiptBody:
        if self.sequence_end < self.sequence_start:
            raise ValueError("sequence interval is reversed")
        return self


class SensorRotationBody(PublicKeyBody):
    rotation_id: UUID


def register_runtime_evidence_routes(app: FastAPI) -> None:
    @app.get("/v1/runtime-evidence/sensors")
    async def list_sensors(request: Request) -> dict[str, Any]:
        repository, tenant_id = _human_context(request)
        rows = await run_in_threadpool(repository.list_runtime_sensors, tenant_id)
        return {"items": [_sensor_projection(row) for row in rows], "count": len(rows)}

    @app.get("/v1/runtime-evidence/health")
    async def sensor_health(request: Request) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        snapshot = await run_in_threadpool(
            repository.runtime_sensor_health_snapshot, tenant_id
        )
        return _json_response(200, build_runtime_sensor_health(snapshot))

    @app.post("/v1/runtime-evidence/enrollments", status_code=201)
    async def create_enrollment(request: Request, body: EnrollmentCreate) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        identity = getattr(request.state, "denali_auth", None)
        created_by = identity.user_id if identity is not None else "local-admin"
        environment = str(request.app.state.deployment_execution.environment)
        token = b64url_encode(secrets.token_bytes(32))
        token_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires_at = datetime.now(UTC) + timedelta(seconds=body.expires_in_seconds)
        try:
            row = await run_in_threadpool(
                repository.create_runtime_sensor_enrollment,
                tenant_id,
                enrollment_id=str(uuid4()),
                token_digest=token_digest,
                display_name=body.display_name,
                environment=environment,
                source_contract=body.source_contract,
                workload_asset_id=(
                    str(body.workload_asset_id) if body.workload_asset_id else None
                ),
                expected_cadence_seconds=body.expected_cadence_seconds,
                created_by=created_by,
                expires_at=expires_at,
            )
        except RuntimeEvidenceCapacityError:
            return _runtime_sensor_capacity_error()
        except ValueError as error:
            # A missing, inactive, or cross-tenant workload has one indistinguishable result.
            raise HTTPException(
                status_code=404, detail="runtime sensor workload is unavailable"
            ) from error
        response = {**row, "enrollment_token": token}
        return _json_response(201, response)

    @app.delete("/v1/runtime-evidence/enrollments/{enrollment_id}", status_code=204)
    async def revoke_enrollment(request: Request, enrollment_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        revoked = await run_in_threadpool(
            repository.revoke_runtime_sensor_enrollment, tenant_id, str(enrollment_id)
        )
        if not revoked:
            raise HTTPException(status_code=404, detail="runtime sensor enrollment not found")
        return JSONResponse(status_code=204, content=None, headers={"Cache-Control": "no-store"})

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/keys")
    async def admin_rotate_sensor_key(
        request: Request, sensor_id: UUID, body: PublicKeyBody
    ) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        public_key = _decode_public_key(body.public_key)
        idempotency_key = request.headers.get("Idempotency-Key", "")
        if re.fullmatch(r"[A-Za-z0-9_-]{8,128}", idempotency_key) is None:
            raise HTTPException(status_code=422, detail="valid Idempotency-Key is required")
        rotation_id = str(
            uuid5(
                NAMESPACE_URL,
                f"denali:runtime-sensor-admin-rotation:{tenant_id}:{sensor_id}:{idempotency_key}",
            )
        )
        try:
            result = await run_in_threadpool(
                repository.rotate_runtime_sensor_key,
                sensor_id=str(sensor_id),
                tenant_id=tenant_id,
                rotation_id=rotation_id,
                new_key_id=str(uuid4()),
                public_key=public_key,
            )
        except ValueError as error:
            raise HTTPException(
                status_code=409, detail="runtime sensor rotation conflicts"
            ) from error
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, _rotation_projection(result))

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/disable")
    async def disable_sensor(request: Request, sensor_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        result = await run_in_threadpool(
            repository.disable_runtime_sensor, tenant_id, str(sensor_id)
        )
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, {"sensor_id": result["sensor_id"], "state": "disabled"})

    @app.delete("/v1/runtime-evidence/sensors/{sensor_id}")
    async def delete_sensor(request: Request, sensor_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        result = await run_in_threadpool(
            repository.teardown_runtime_sensor, tenant_id, str(sensor_id)
        )
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, {"sensor_id": result["sensor_id"], "state": "deleted"})

    @app.post("/v1/runtime-evidence/sensors/enroll")
    async def enroll_sensor(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, PublicKeyBody)
        del raw
        token_digest = _enrollment_token_digest(request)
        public_key = _decode_public_key(body.public_key)
        try:
            result = await run_in_threadpool(
                repository.consume_runtime_sensor_enrollment,
                token_digest=token_digest,
                sensor_id=str(uuid4()),
                key_id=str(uuid4()),
                public_key=public_key,
            )
        except RuntimeEvidenceCapacityError:
            return _runtime_sensor_capacity_error()
        if result is None:
            return _sensor_auth_failure("Denali-Enrollment-V1")
        return _json_response(
            201,
            {
                "sensor_id": result["id"],
                "key_id": result["key_id"],
                "key_version": result["key_version"],
                "public_key_fingerprint": result["public_key_fingerprint"],
                "environment": result["environment"],
                "source_contract": result["source_contract"],
                "sensor_epoch": result["epoch"],
                "expected_cadence_seconds": result["expected_cadence_seconds"],
            },
        )

    @app.post("/v1/runtime-evidence/otlp/v1/traces")
    async def receive_otlp_traces(request: Request) -> Response:
        return await _receive_otlp(request, signal="traces")

    @app.post("/v1/runtime-evidence/otlp/v1/logs")
    async def receive_otlp_logs(request: Request) -> Response:
        return await _receive_otlp(request, signal="logs")

    @app.post("/v1/runtime-evidence/uploads")
    async def initiate_upload(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, UploadIntentBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
                object_sha256=body.batch_digest,
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        expires_at = datetime.now(UTC) + timedelta(seconds=UPLOAD_INTENT_TTL_SECONDS)
        try:
            intent, created = await run_in_threadpool(
                repository.create_runtime_evidence_upload_intent,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                intent_id=str(uuid4()),
                source_contract=body.source_contract,
                requested_schema_version=body.schema_version,
                content_type=body.content_type,
                expected_bytes=body.expected_bytes,
                batch_digest=body.batch_digest,
                sequence_start=body.sequence_start,
                sequence_end=body.sequence_end,
                source_observed_started_at=body.observed_started_at,
                source_observed_ended_at=body.observed_ended_at,
                expires_at=expires_at,
            )
        except ValueError as error:
            return _sensor_conflict(str(error))
        if intent["state"] == "accepted":
            return _json_response(
                200,
                {
                    "state": "accepted",
                    "receipt_id": intent["receipt_id"],
                    "replayed": True,
                },
            )
        store = _object_store(request)
        remaining = min(
            UPLOAD_URL_MAX_TTL_SECONDS,
            int((intent["expires_at"] - datetime.now(UTC)).total_seconds()),
        )
        if remaining < 60:
            return _sensor_conflict("runtime evidence upload is expiring")
        try:
            upload = await run_in_threadpool(
                store.create_upload,
                object_key=str(intent["object_key"]),
                content_type=str(intent["content_type"]),
                size_bytes=int(intent["expected_bytes"]),
                sha256_hex=str(intent["batch_digest"]),
                expires_in_seconds=remaining,
            )
        except Exception:
            return _json_response(503, {"code": "runtime_evidence_storage_unavailable"})
        return _json_response(
            201 if created else 200,
            {
                "state": "staging",
                "intent_id": intent["id"],
                "expires_at": intent["expires_at"],
                "upload_url": upload["url"],
                "required_headers": upload["headers"],
                "replayed": not created,
            },
        )

    @app.post("/v1/runtime-evidence/uploads/{intent_id}/complete")
    async def complete_upload(request: Request, intent_id: UUID) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, UploadCompletionBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
                object_sha256=body.batch_digest,
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        intent = await run_in_threadpool(
            repository.runtime_evidence_upload_context,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            intent_id=str(intent_id),
        )
        if intent is None or not _completion_matches(intent, body):
            return _sensor_conflict("runtime evidence upload is unavailable")
        if intent["state"] == "accepted":
            observed = {
                "size_bytes": int(intent["storage_observed_bytes"]),
                "sha256": str(intent["storage_observed_digest"]),
            }
        else:
            store = _object_store(request)
            try:
                observed = await run_in_threadpool(
                    store.inspect_upload,
                    object_key=str(intent["object_key"]),
                    content_type=str(intent["content_type"]),
                )
            except Exception:
                return _json_response(409, {"code": "runtime_evidence_upload_unavailable"})
        try:
            result, created = await run_in_threadpool(
                repository.accept_runtime_evidence_upload,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                intent_id=str(intent_id),
                receipt_id=str(uuid4()),
                job_id=str(uuid4()),
                storage_observed_bytes=observed["size_bytes"],
                storage_observed_digest=observed["sha256"],
            )
        except ValueError:
            return _sensor_conflict("runtime evidence upload is unavailable")
        if result.get("state") == "accepted" and result.get("job_state") == "queued":
            await _dispatch_normalization_job(request, repository, result)
        cleanup_job_id = result.get("cleanup_job_id")
        if cleanup_job_id is not None:
            await _dispatch_cleanup_job(request, str(cleanup_job_id))
        status_code = 409 if result["state"] == "rejected" else (202 if created else 200)
        return _json_response(
            status_code,
            {
                "state": result["state"],
                "receipt_id": result.get("receipt_id"),
                "job_id": result.get("job_id"),
                "job_state": result.get("job_state", "queued" if created else None),
                "duplicate": bool(result.get("duplicate", False)),
                "replayed": not created,
                "rejection_code": result.get("rejection_code"),
            },
        )

    @app.post("/v1/runtime-evidence/losses")
    async def record_loss(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, LossReceiptBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        try:
            result, created = await run_in_threadpool(
                repository.record_runtime_evidence_loss,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                receipt_id=str(uuid4()),
                requested_schema_version=body.schema_version,
                sequence_start=body.sequence_start,
                sequence_end=body.sequence_end,
                loss_reason=body.loss_reason,
            )
        except ValueError:
            return _sensor_conflict("runtime evidence loss receipt conflicts")
        return _json_response(
            201 if created else 200,
            {
                "state": "recorded",
                "receipt_id": result["id"],
                "sensor_epoch": result["sensor_epoch"],
                "replayed": not created,
            },
        )

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/key-rotations")
    async def rotate_sensor_key(request: Request, sensor_id: UUID) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, SensorRotationBody)
        public_key = _decode_public_key(body.public_key)
        fingerprint = hashlib.sha256(public_key).hexdigest()
        auth, _context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(source_contract="-"),
            rotation_id=str(body.rotation_id),
            rotation_fingerprint=fingerprint,
        )
        if str(sensor_id) != auth.sensor_id:
            return _binding_failure(repository, auth)
        try:
            result = await run_in_threadpool(
                repository.rotate_runtime_sensor_key,
                sensor_id=auth.sensor_id,
                current_key_id=auth.key_id,
                rotation_id=str(body.rotation_id),
                new_key_id=str(uuid4()),
                public_key=public_key,
            )
        except ValueError:
            return _sensor_conflict("runtime sensor rotation conflicts")
        if result is None:
            return _sensor_auth_failure("Denali-Sensor-V1")
        return _json_response(200, _rotation_projection(result))


class _OtlpRequestFailure(Exception):
    def __init__(self, status_code: int, code: str, *, retry_after: int | None = None):
        self.status_code = status_code
        self.code = code
        self.retry_after = retry_after
        super().__init__(code)


async def _receive_otlp(request: Request, *, signal: Literal["traces", "logs"]) -> Response:
    repository = _repository(request)
    try:
        _validate_otlp_envelope(request)
        sequence_start, sequence_end = _otlp_sequence(request)
    except _OtlpRequestFailure as error:
        return _otlp_error(error.status_code, error.code, retry_after=error.retry_after)
    auth, context, claimed_body_digest = await _authenticate_sensor_headers(
        request,
        repository,
        CanonicalBinding(
            source_contract="-",
            schema_version="1",
            sequence_start=str(sequence_start),
            sequence_end=str(sequence_end),
            content_type=OTLP_CONTENT_TYPE,
        ),
    )
    if context["source_contract"] != "otlp_genai":
        consumed = await _consume_verified_sensor_nonce(repository, auth)
        if consumed is None:
            await _record_auth_failure(repository, auth, "nonce_replay_or_window")
            raise _SensorAuthFailure
        return await _binding_failure(repository, auth)
    try:
        raw = await _otlp_body(request)
    except _OtlpRequestFailure as error:
        return _otlp_error(error.status_code, error.code, retry_after=error.retry_after)
    if hashlib.sha256(raw).hexdigest() != claimed_body_digest:
        await _record_auth_failure(repository, auth, "body_digest_mismatch")
        raise _SensorAuthFailure
    request_digest = hashlib.sha256(raw).hexdigest()
    nonce_digest = hashlib.sha256(auth.nonce.encode("ascii")).hexdigest()
    try:
        admission = await run_in_threadpool(
            repository.admit_runtime_otlp_request,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            verified_public_key_fingerprint=str(context["public_key_fingerprint"]),
            verified_environment=str(context["environment"]),
            verified_sensor_epoch=int(context["epoch"]),
            nonce_digest=nonce_digest,
            signed_at=auth.signed_at,
            nonce_expires_at=auth.expires_at,
            request_bytes=len(raw),
        )
    except ValueError:
        return _sensor_auth_failure("Denali-Sensor-V1")
    except Exception:
        return _otlp_error(503, "receiver_unavailable", retry_after=1)
    if admission["state"] == "authentication_failed":
        await _record_auth_failure(repository, auth, "nonce_replay_or_window")
        raise _SensorAuthFailure
    if admission["state"] == "rate_limited":
        return _otlp_error(429, "rate_limited", retry_after=60)
    if not raw:
        return _otlp_success(replayed=False)

    try:
        store = _object_store(request)
    except HTTPException:
        return _otlp_error(
            503,
            "runtime_evidence_storage_unavailable",
            retry_after=1,
        )

    now = datetime.now(UTC)
    try:
        attempt, created = await run_in_threadpool(
            repository.begin_runtime_otlp_ingress_attempt,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            attempt_id=str(uuid4()),
            signal=signal,
            request_digest=request_digest,
            request_bytes=len(raw),
            sequence_start=sequence_start,
            sequence_end=sequence_end,
            lease_expires_at=now + timedelta(seconds=OTLP_ATTEMPT_LEASE_SECONDS),
            expires_at=now + timedelta(seconds=OTLP_ATTEMPT_TTL_SECONDS),
        )
    except ValueError:
        return _otlp_error(409, "runtime_evidence_conflict")
    except Exception:
        return _otlp_error(503, "receiver_unavailable", retry_after=1)
    for cleanup_job_id in attempt.get("cleanup_job_ids", ()):
        await _dispatch_cleanup_job(request, str(cleanup_job_id))
    if attempt["state"] == "conflict":
        return _otlp_error(409, "runtime_evidence_conflict")
    if attempt["state"] == "accepted":
        return _otlp_success(
            receipt_id=attempt.get("receipt_id"),
            job_id=attempt.get("job_id"),
            replayed=True,
        )
    if attempt["state"] in {"rejected", "expired"}:
        return _otlp_rejection(str(attempt.get("rejection_code") or "invalid_payload"))
    if not created and not attempt.get("reclaimed"):
        return _otlp_error(503, "receiver_unavailable", retry_after=1)

    generation = int(attempt["generation"])
    attempt_id = str(attempt["id"])
    try:
        projection = decode_and_project_otlp_protobuf(raw, signal=signal)
    except OtlpGenAiDecodeError as error:
        try:
            rejected, _ = await run_in_threadpool(
                repository.reject_runtime_otlp_ingress_attempt,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                attempt_id=attempt_id,
                generation=generation,
                rejection_code=error.code,
            )
        except (RuntimeError, ValueError):
            return _otlp_error(503, "receiver_unavailable", retry_after=1)
        return _otlp_rejection(str(rejected["rejection_code"]))
    if projection.summary.record_count == 0:
        discarded = await run_in_threadpool(
            repository.discard_runtime_otlp_ingress_attempt,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            attempt_id=attempt_id,
            generation=generation,
        )
        return _otlp_success(replayed=False) if discarded else _otlp_error(
            503, "receiver_unavailable", retry_after=1
        )
    try:
        bundle = build_otlp_genai_projection_bundle(projection)
    except ValueError:
        try:
            await run_in_threadpool(
                repository.reject_runtime_otlp_ingress_attempt,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                attempt_id=attempt_id,
                generation=generation,
                rejection_code="invalid_payload",
            )
        except (RuntimeError, ValueError):
            return _otlp_error(503, "receiver_unavailable", retry_after=1)
        return _otlp_error(400, "invalid_payload")
    del raw
    try:
        intent, _ = await run_in_threadpool(
            repository.stage_runtime_otlp_projection,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            attempt_id=attempt_id,
            generation=generation,
            intent_id=str(uuid4()),
            expected_bytes=bundle.byte_count,
            batch_digest=bundle.sha256,
            source_observed_started_at=bundle.source_observed_started_at,
            source_observed_ended_at=bundle.source_observed_ended_at,
            expires_at=attempt["expires_at"],
        )
    except (RuntimeError, ValueError):
        return _otlp_error(503, "receiver_unavailable", retry_after=1)
    try:
        observed = await run_in_threadpool(
            store.put_projection,
            object_key=str(intent["object_key"]),
            body=bundle.body,
            sha256_hex=bundle.sha256,
        )
    except Exception:
        return _otlp_error(503, "runtime_evidence_storage_unavailable", retry_after=1)
    try:
        result, _ = await run_in_threadpool(
            repository.accept_runtime_evidence_upload,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            intent_id=str(intent["id"]),
            receipt_id=str(uuid4()),
            job_id=str(uuid4()),
            storage_observed_bytes=observed["size_bytes"],
            storage_observed_digest=observed["sha256"],
            otlp_attempt_id=attempt_id,
            otlp_generation=generation,
            otlp_projection=_otlp_projection_summary(projection),
        )
    except (RuntimeError, ValueError):
        return _otlp_error(503, "receiver_unavailable", retry_after=1)
    await _dispatch_normalization_job(request, repository, result)
    return _otlp_success(
        receipt_id=result.get("receipt_id"),
        job_id=result.get("job_id"),
        replayed=False,
    )


async def _otlp_body(request: Request) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            parsed_length = int(content_length)
        except ValueError:
            raise _OtlpRequestFailure(400, "invalid_request_binding") from None
        if parsed_length < 0:
            raise _OtlpRequestFailure(400, "invalid_request_binding")
        if parsed_length > MAX_OTLP_REQUEST_BYTES:
            raise _OtlpRequestFailure(413, "request_too_large")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_OTLP_REQUEST_BYTES:
            raise _OtlpRequestFailure(413, "request_too_large")
        raw.extend(chunk)
    return bytes(raw)


def _validate_otlp_envelope(request: Request) -> None:
    if request.query_params:
        raise _OtlpRequestFailure(400, "invalid_request_binding")
    if request.headers.get("content-type", "") != OTLP_CONTENT_TYPE:
        raise _OtlpRequestFailure(415, "unsupported_media_type")
    if request.headers.get("content-encoding", "identity") != "identity":
        raise _OtlpRequestFailure(415, "unsupported_media_type")
    if request.headers.get("x-denali-schema-version", "") != "1":
        raise _OtlpRequestFailure(400, "invalid_request_binding")


def _otlp_sequence(request: Request) -> tuple[int, int]:
    start_value = request.headers.get("x-denali-sequence-start", "")
    end_value = request.headers.get("x-denali-sequence-end", "")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", start_value) or not re.fullmatch(
        r"[1-9][0-9]{0,18}", end_value
    ):
        raise _OtlpRequestFailure(400, "invalid_request_binding")
    start = int(start_value)
    end = int(end_value)
    if not 1 <= start == end <= 9_223_372_036_854_775_806:
        raise _OtlpRequestFailure(400, "invalid_request_binding")
    return start, end


def _otlp_projection_summary(projection: Any) -> dict[str, Any]:
    summary = projection.summary
    return {
        "profile_schema": summary.profile_schema,
        "signal": summary.signal,
        "record_count": summary.record_count,
        "resource_group_count": summary.resource_group_count,
        "scope_group_count": summary.scope_group_count,
        "otel_genai_record_count": summary.otel_genai_record_count,
        "openinference_record_count": summary.openinference_record_count,
        "redacted_attribute_count": summary.redacted_attribute_count,
        "redacted_families": list(summary.redacted_families),
        "unmapped_attribute_count": summary.unmapped_attribute_count,
        "upstream_dropped_attributes_count": summary.upstream_dropped_attributes_count,
        "upstream_dropped_events_count": summary.upstream_dropped_events_count,
        "upstream_dropped_links_count": summary.upstream_dropped_links_count,
    }


def _otlp_success(
    *,
    receipt_id: Any | None = None,
    job_id: Any | None = None,
    replayed: bool,
) -> Response:
    headers = {
        "Cache-Control": "no-store",
        "X-Denali-Replayed": "true" if replayed else "false",
    }
    if receipt_id is not None:
        headers["X-Denali-Receipt-Id"] = str(receipt_id)
    if job_id is not None:
        headers["X-Denali-Job-Id"] = str(job_id)
    return Response(content=b"", media_type=OTLP_CONTENT_TYPE, headers=headers)


def _otlp_rejection(code: str) -> JSONResponse:
    status = 400
    retry_after = None
    if code in {"capacity_exceeded", "rate_limited"}:
        status, retry_after = 429, 60
    elif code == "request_too_large":
        status = 413
    elif code == "attempt_expired":
        status = 409
    return _otlp_error(status, code, retry_after=retry_after)


def _otlp_error(
    status_code: int, code: str, *, retry_after: int | None = None
) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return JSONResponse(status_code=status_code, content={"code": code}, headers=headers)


async def _control_body(request: Request, model: type[_StrictModel]) -> tuple[bytes, Any]:
    if request.query_params:
        raise HTTPException(status_code=422, detail="unsupported query parameter")
    if request.headers.get("content-type", "") != "application/json":
        raise HTTPException(status_code=415, detail="application/json is required")
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_CONTROL_BODY_BYTES:
                raise HTTPException(status_code=413, detail="runtime evidence request is too large")
        except ValueError as error:
            raise HTTPException(status_code=400, detail="invalid content length") from error
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_CONTROL_BODY_BYTES:
            raise HTTPException(status_code=413, detail="runtime evidence request is too large")
        raw.extend(chunk)
    request._body = bytes(raw)
    try:
        value = json.loads(raw)
        parsed = model.model_validate(value)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError):
        raise HTTPException(status_code=422, detail="invalid runtime evidence request") from None
    return bytes(raw), parsed


async def _authenticate_sensor(
    request: Request,
    repository: RuntimeEvidenceRepository,
    raw_body: bytes,
    binding: CanonicalBinding,
    *,
    rotation_id: str | None = None,
    rotation_fingerprint: str | None = None,
) -> tuple[SensorAuthorization, dict[str, Any]]:
    auth, context, claimed_body_digest = await _authenticate_sensor_headers(
        request,
        repository,
        binding,
        rotation_id=rotation_id,
        rotation_fingerprint=rotation_fingerprint,
    )
    if claimed_body_digest != hashlib.sha256(raw_body).hexdigest():
        await _record_auth_failure(repository, auth, "body_digest_mismatch")
        raise _SensorAuthFailure
    consumed = await _consume_verified_sensor_nonce(
        repository,
        auth,
        rotation_id=rotation_id,
        rotation_fingerprint=rotation_fingerprint,
    )
    if consumed is None:
        await _record_auth_failure(repository, auth, "nonce_replay_or_window")
        raise _SensorAuthFailure
    return auth, context


async def _authenticate_sensor_headers(
    request: Request,
    repository: RuntimeEvidenceRepository,
    binding: CanonicalBinding,
    *,
    rotation_id: str | None = None,
    rotation_fingerprint: str | None = None,
) -> tuple[SensorAuthorization, dict[str, Any], str]:
    """Verify signed headers before a public endpoint reads the bounded request body."""

    auth = _parse_sensor_authorization(request.headers.get("authorization", ""))
    if auth is None:
        raise _SensorAuthFailure
    claimed_body_digest = request.headers.get("x-denali-content-sha256", "")
    if _SHA256_RE.fullmatch(claimed_body_digest) is None:
        raise _SensorAuthFailure
    if rotation_id is not None and rotation_fingerprint is not None:
        context = await run_in_threadpool(
            repository.runtime_sensor_rotation_auth_context,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            rotation_id=rotation_id,
            new_public_key_fingerprint=rotation_fingerprint,
        )
    else:
        context = await run_in_threadpool(
            repository.runtime_sensor_auth_context, auth.sensor_id, auth.key_id
        )
    if context is None:
        raise _SensorAuthFailure
    message = canonical_sensor_request(
        method=request.method,
        path=request.url.path,
        authorization=auth,
        environment=str(context["environment"]),
        body_sha256=claimed_body_digest,
        binding=(
            CanonicalBinding(
                source_contract=str(context["source_contract"]),
                schema_version=binding.schema_version,
                sequence_start=binding.sequence_start,
                sequence_end=binding.sequence_end,
                content_type=binding.content_type,
                object_sha256=binding.object_sha256,
            )
            if binding.source_contract == "-"
            else binding
        ),
    )
    try:
        Ed25519PublicKey.from_public_bytes(bytes(context["public_key"])).verify(
            auth.signature, message
        )
    except (InvalidSignature, ValueError):
        raise _SensorAuthFailure from None
    now = datetime.now(UTC)
    if (
        auth.signed_at < now - timedelta(seconds=SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS)
        or auth.signed_at > now + timedelta(seconds=SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS)
        or auth.expires_at <= now
        or auth.expires_at > auth.signed_at + timedelta(seconds=SENSOR_AUTH_MAX_TTL_SECONDS)
    ):
        await _record_auth_failure(repository, auth, "timestamp_window")
        raise _SensorAuthFailure
    return auth, context, claimed_body_digest


async def _consume_verified_sensor_nonce(
    repository: RuntimeEvidenceRepository,
    auth: SensorAuthorization,
    *,
    rotation_id: str | None = None,
    rotation_fingerprint: str | None = None,
) -> dict[str, Any] | None:
    nonce_digest = hashlib.sha256(auth.nonce.encode("ascii")).hexdigest()
    if rotation_id is not None and rotation_fingerprint is not None:
        return await run_in_threadpool(
            repository.consume_runtime_sensor_rotation_nonce,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            rotation_id=rotation_id,
            new_public_key_fingerprint=rotation_fingerprint,
            nonce_digest=nonce_digest,
            signed_at=auth.signed_at,
            expires_at=auth.expires_at,
        )
    return await run_in_threadpool(
        repository.consume_runtime_sensor_nonce,
        sensor_id=auth.sensor_id,
        key_id=auth.key_id,
        nonce_digest=nonce_digest,
        signed_at=auth.signed_at,
        expires_at=auth.expires_at,
    )


class _SensorAuthFailure(Exception):
    pass


def install_runtime_evidence_exception_handler(app: FastAPI) -> None:
    @app.exception_handler(_SensorAuthFailure)
    async def sensor_auth_failure_handler(
        request: Request, error: _SensorAuthFailure
    ) -> JSONResponse:
        del request, error
        return _sensor_auth_failure("Denali-Sensor-V1")


def _parse_sensor_authorization(value: str) -> SensorAuthorization | None:
    match = _AUTH_RE.fullmatch(value)
    if match is None:
        return None
    sensor_id, key_id, signed_at, expires_at, nonce, signature = match.groups()
    try:
        if str(UUID(sensor_id)) != sensor_id or str(UUID(key_id)) != key_id:
            return None
        nonce_bytes = b64url_decode(nonce)
        signature_bytes = b64url_decode(signature)
        if len(nonce_bytes) != 32 or len(signature_bytes) != 64:
            return None
        return SensorAuthorization(
            sensor_id=sensor_id,
            key_id=key_id,
            signed_at=datetime.fromtimestamp(int(signed_at), UTC),
            expires_at=datetime.fromtimestamp(int(expires_at), UTC),
            nonce=nonce,
            signature=signature_bytes,
        )
    except (OverflowError, ValueError):
        return None


def _enrollment_token_digest(request: Request) -> str:
    match = _ENROLLMENT_AUTH_RE.fullmatch(request.headers.get("authorization", ""))
    if match is None:
        raise _SensorAuthFailure
    token = match.group(1)
    try:
        if len(b64url_decode(token)) != 32:
            raise _SensorAuthFailure
    except ValueError:
        raise _SensorAuthFailure from None
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _human_context(request: Request) -> tuple[RuntimeEvidenceRepository, str]:
    repository = _repository(request)
    if request.app.state.auth_mode == "clerk":
        tenant_id = getattr(request.state, "denali_tenant_id", None)
        if tenant_id is None:
            raise HTTPException(status_code=401, detail="authentication required")
        return repository, str(tenant_id)
    return repository, str(request.app.state.tenant_id)


def _repository(request: Request) -> RuntimeEvidenceRepository:
    repository = request.app.state.repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Denali storage is not configured")
    return repository


def _object_store(request: Request) -> RuntimeEvidenceObjectStore:
    store = request.app.state.runtime_evidence_store
    if store is None:
        raise HTTPException(status_code=503, detail="runtime evidence storage is unavailable")
    return store


async def _dispatch_normalization_job(
    request: Request,
    repository: RuntimeEvidenceRepository,
    result: dict[str, Any],
) -> None:
    dispatcher = getattr(request.app.state, "runtime_evidence_dispatcher", None)
    job_id = result.get("job_id")
    if dispatcher is None or job_id is None:
        return
    try:
        call_id = await run_in_threadpool(dispatcher, str(job_id))
        if call_id:
            await run_in_threadpool(
                repository.set_runtime_evidence_job_call_id,
                str(job_id),
                str(call_id),
                attempt_count=int(result.get("job_attempt_count", 0)),
            )
    except Exception as error:
        logger.error(
            "runtime evidence normalization dispatch deferred (%s)",
            type(error).__name__,
            extra={
                "job_id": str(job_id),
                "receipt_id": str(result.get("receipt_id", "")),
                "sensor_id": str(result.get("sensor_id", "")),
            },
            exc_info=False,
        )


async def _dispatch_cleanup_job(request: Request, job_id: str) -> None:
    dispatcher = getattr(request.app.state, "runtime_evidence_cleanup_dispatcher", None)
    if dispatcher is None:
        return
    try:
        await run_in_threadpool(dispatcher, job_id)
    except Exception as error:
        logger.error(
            "runtime evidence cleanup dispatch deferred (%s)",
            type(error).__name__,
            extra={"job_id": job_id},
            exc_info=False,
        )


def runtime_evidence_store_from_environment() -> RuntimeEvidenceObjectStore | None:
    bucket = os.environ.get("DENALI_RUNTIME_EVIDENCE_BUCKET", "").strip()
    return S3RuntimeEvidenceObjectStore(bucket) if bucket else None


async def _record_auth_failure(
    repository: RuntimeEvidenceRepository, auth: SensorAuthorization, error_code: str
) -> None:
    await run_in_threadpool(
        repository.record_runtime_sensor_auth_failure,
        sensor_id=auth.sensor_id,
        key_id=auth.key_id,
        error_code=error_code,
    )


async def _binding_failure(
    repository: RuntimeEvidenceRepository, auth: SensorAuthorization
) -> JSONResponse:
    # The authenticated key exists, so recording this bounded code creates no identity oracle.
    await run_in_threadpool(
        repository.record_runtime_sensor_auth_failure,
        sensor_id=auth.sensor_id,
        key_id=auth.key_id,
        error_code="request_binding_mismatch",
    )
    return _sensor_auth_failure("Denali-Sensor-V1")


def _completion_matches(intent: dict[str, Any], body: UploadCompletionBody) -> bool:
    return (
        intent["source_contract"] == body.source_contract
        and intent["requested_schema_version"] == body.schema_version
        and intent["content_type"] == body.content_type
        and int(intent["expected_bytes"]) == body.expected_bytes
        and intent["batch_digest"] == body.batch_digest
        and int(intent["sequence_start"]) == body.sequence_start
        and int(intent["sequence_end"]) == body.sequence_end
        and intent["source_observed_started_at"] == body.observed_started_at
        and intent["source_observed_ended_at"] == body.observed_ended_at
    )


def _sensor_projection(row: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "display_name",
        "environment",
        "source_contract",
        "workload_asset_id",
        "expected_cadence_seconds",
        "epoch",
        "lifecycle_state",
        "created_at",
        "updated_at",
        "schema_rejection_count",
        "last_schema_rejection_at",
        "last_unsupported_schema_version",
        "auth_failure_count",
        "last_auth_failure_at",
        "last_auth_failure_code",
        "key_version",
        "public_key_fingerprint",
        "highest_contiguous_sequence",
        "highest_accepted_sequence",
        "accepted_count",
        "duplicate_count",
        "contradiction_count",
        "loss_count",
        "last_accepted_at",
        "last_normalized_at",
    )
    return {key: row.get(key) for key in keys}


def _rotation_projection(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "rotation_id": result["rotation_id"],
        "key_id": result["id"],
        "key_version": result["key_version"],
        "algorithm": result["algorithm"],
        "public_key_fingerprint": result["public_key_fingerprint"],
        "state": result["state"],
        "replayed": bool(result["replayed"]),
    }


def _sensor_auth_failure(scheme: str) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"code": "sensor_auth_failed"},
        headers={"WWW-Authenticate": scheme, "Cache-Control": "no-store"},
    )


def _runtime_sensor_capacity_error() -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"code": "runtime_sensor_capacity_exceeded"},
        headers={"Cache-Control": "no-store", "Retry-After": "60"},
    )


def _sensor_conflict(detail: str) -> JSONResponse:
    del detail
    return _json_response(409, {"code": "runtime_evidence_conflict"})


def _json_response(status_code: int, value: Any) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=jsonable_encoder(value, exclude_none=True),
        headers={"Cache-Control": "no-store"},
    )


def _decode_public_key(value: str) -> bytes:
    try:
        decoded = b64url_decode(value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail="invalid runtime sensor public key") from error
    if len(decoded) != 32:
        raise HTTPException(status_code=422, detail="invalid runtime sensor public key")
    return decoded




def _validate_object_key(object_key: str) -> None:
    if _OBJECT_KEY_RE.fullmatch(object_key) is None:
        raise ValueError("runtime evidence object key is invalid")
    parts = object_key.split("/")
    if str(UUID(parts[2])) != parts[2] or str(UUID(parts[3])) != parts[3]:
        raise ValueError("runtime evidence object key is invalid")
    if str(UUID(parts[5].removesuffix(".zip"))) != parts[5].removesuffix(".zip"):
        raise ValueError("runtime evidence object key is invalid")


def _default_s3_client() -> Any:
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        config=Config(
            connect_timeout=RUNTIME_EVIDENCE_S3_CONNECT_TIMEOUT_SECONDS,
            read_timeout=RUNTIME_EVIDENCE_S3_READ_TIMEOUT_SECONDS,
            retries={
                "mode": "standard",
                "total_max_attempts": RUNTIME_EVIDENCE_S3_TOTAL_MAX_ATTEMPTS,
            },
        ),
    )
