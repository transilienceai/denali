from __future__ import annotations

import base64
import hashlib
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request
from fastapi.testclient import TestClient
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.common.v1.common_pb2 import AnyValue
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from denali.api.app import create_app
from denali.api.auth import AuthContext, AuthenticationError
from denali.api.runtime_evidence import (
    CanonicalBinding,
    SensorAuthorization,
    canonical_sensor_request,
)
from denali.otlp_genai_profile import OTEL_GENAI_SCHEMA_URL
from denali.runtime_evidence_protocol import RuntimeEvidenceCapacityError

SENSOR_ID = "11111111-1111-4111-8111-111111111111"
KEY_ID = "22222222-2222-4222-8222-222222222222"
TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


class RuntimeRepository:
    def __init__(self, *, source_contract: str = "runtime_sensor") -> None:
        self.source_contract = source_contract
        self.nonces: set[str] = set()
        self.auth_failures: list[str] = []
        self.intents: dict[str, dict[str, Any]] = {}
        self.accepted: dict[str, dict[str, Any]] = {}
        self.enrollments: dict[str, dict[str, Any]] = {}
        self.seen_tenants: list[str] = []
        self.call_ids: list[tuple[str, str, int]] = []
        self.otlp_attempts: dict[str, dict[str, Any]] = {}
        self.otlp_wire_count = 0
        self.otlp_wire_bytes = 0
        self.otlp_rate_limit = 120
        self.capacity_on_create = False
        self.capacity_on_consume = False

    def resolve_tenant(self, organization_id: str) -> str:
        assert organization_id == "org_alpha"
        return TENANT_ID

    def list_runtime_sensors(self, tenant_id: str) -> list[dict[str, Any]]:
        self.seen_tenants.append(tenant_id)
        return [
            {
                "id": SENSOR_ID,
                "display_name": "Eiger runtime sensor",
                "environment": "denali-prod",
                "source_contract": self.source_contract,
                "workload_asset_id": None,
                "expected_cadence_seconds": 60,
                "epoch": 1,
                "lifecycle_state": "active",
                "active_key_id": KEY_ID,
                "key_version": 1,
                "public_key_fingerprint": hashlib.sha256(PUBLIC_KEY).hexdigest(),
            }
        ]

    def runtime_sensor_health_snapshot(self, tenant_id: str) -> dict[str, Any]:
        return {"sensors": self.list_runtime_sensors(tenant_id), "enrollments": []}

    def create_runtime_sensor_enrollment(
        self, tenant_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        if self.capacity_on_create:
            raise RuntimeEvidenceCapacityError("runtime sensor capacity exceeded")
        self.enrollments[kwargs["token_digest"]] = dict(kwargs)
        return {
            "id": kwargs["enrollment_id"],
            "display_name": kwargs["display_name"],
            "environment": kwargs["environment"],
            "source_contract": kwargs["source_contract"],
            "workload_asset_id": kwargs["workload_asset_id"],
            "expected_cadence_seconds": kwargs["expected_cadence_seconds"],
            "state": "pending",
            "expires_at": kwargs["expires_at"],
        }

    def revoke_runtime_sensor_enrollment(self, tenant_id: str, enrollment_id: str) -> bool:
        self.seen_tenants.append(tenant_id)
        return any(row["enrollment_id"] == enrollment_id for row in self.enrollments.values())

    def consume_runtime_sensor_enrollment(self, **kwargs: Any) -> dict[str, Any] | None:
        if self.capacity_on_consume:
            raise RuntimeEvidenceCapacityError("runtime sensor capacity exceeded")
        enrollment = self.enrollments.pop(kwargs["token_digest"], None)
        if enrollment is None:
            return None
        return {
            "id": kwargs["sensor_id"],
            "key_id": kwargs["key_id"],
            "key_version": 1,
            "public_key_fingerprint": hashlib.sha256(kwargs["public_key"]).hexdigest(),
            "environment": enrollment["environment"],
            "source_contract": enrollment["source_contract"],
            "epoch": 1,
            "expected_cadence_seconds": enrollment["expected_cadence_seconds"],
        }

    def runtime_sensor_auth_context(
        self, sensor_id: str, key_id: str
    ) -> dict[str, Any] | None:
        if (sensor_id, key_id) != (SENSOR_ID, KEY_ID):
            return None
        return self._context()

    def runtime_sensor_rotation_auth_context(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.runtime_sensor_auth_context(kwargs["sensor_id"], kwargs["key_id"])

    def consume_runtime_sensor_nonce(self, **kwargs: Any) -> dict[str, Any] | None:
        if kwargs["nonce_digest"] in self.nonces:
            return None
        self.nonces.add(kwargs["nonce_digest"])
        return self.runtime_sensor_auth_context(kwargs["sensor_id"], kwargs["key_id"])

    def consume_runtime_sensor_rotation_nonce(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.consume_runtime_sensor_nonce(**kwargs)

    def record_runtime_sensor_auth_failure(self, **kwargs: Any) -> bool:
        if (kwargs["sensor_id"], kwargs["key_id"]) != (SENSOR_ID, KEY_ID):
            return False
        self.auth_failures.append(kwargs["error_code"])
        return True

    def create_runtime_evidence_upload_intent(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        existing = next(
            (
                value
                for value in self.intents.values()
                if value["batch_digest"] == kwargs["batch_digest"]
            ),
            None,
        )
        if existing is not None:
            return existing, False
        intent = {
            "id": kwargs["intent_id"],
            "state": "staging",
            "source_contract": kwargs["source_contract"],
            "requested_schema_version": kwargs["requested_schema_version"],
            "resolved_schema_version": "1",
            "content_type": kwargs["content_type"],
            "object_key": (
                f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/"
                f"{kwargs['intent_id']}.zip"
            ),
            "expected_bytes": kwargs["expected_bytes"],
            "batch_digest": kwargs["batch_digest"],
            "sequence_start": kwargs["sequence_start"],
            "sequence_end": kwargs["sequence_end"],
            "source_observed_started_at": kwargs["source_observed_started_at"],
            "source_observed_ended_at": kwargs["source_observed_ended_at"],
            "expires_at": kwargs["expires_at"],
            "storage_observed_bytes": None,
            "storage_observed_digest": None,
        }
        self.intents[intent["id"]] = intent
        return intent, True

    def runtime_evidence_upload_context(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.intents.get(kwargs["intent_id"])

    def accept_runtime_evidence_upload(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        intent = self.intents[kwargs["intent_id"]]
        if intent["state"] == "accepted":
            return self.accepted[kwargs["intent_id"]], False
        intent["state"] = "accepted"
        intent["storage_observed_bytes"] = kwargs["storage_observed_bytes"]
        intent["storage_observed_digest"] = kwargs["storage_observed_digest"]
        result = {
            "state": "accepted",
            "receipt_id": kwargs["receipt_id"],
            "job_id": kwargs["job_id"],
            "job_state": "queued",
            "job_attempt_count": 0,
            "duplicate": False,
            "sensor_id": SENSOR_ID,
        }
        self.accepted[kwargs["intent_id"]] = result
        if kwargs.get("otlp_attempt_id") is not None:
            attempt = self.otlp_attempts[kwargs["otlp_attempt_id"]]
            attempt["state"] = "accepted"
            attempt["receipt_id"] = kwargs["receipt_id"]
            attempt["job_id"] = kwargs["job_id"]
        return result, True

    def begin_runtime_otlp_ingress_attempt(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        existing = self.otlp_attempts.get(kwargs["request_digest"])
        if existing is not None:
            return existing, False
        attempt = {
            "id": kwargs["attempt_id"],
            "state": "projecting",
            "generation": 1,
            "expires_at": kwargs["expires_at"],
            "request_digest": kwargs["request_digest"],
            "signal": kwargs["signal"],
            "cleanup_job_ids": [],
        }
        self.otlp_attempts[kwargs["request_digest"]] = attempt
        self.otlp_attempts[kwargs["attempt_id"]] = attempt
        return attempt, True

    def admit_runtime_otlp_request(self, **kwargs: Any) -> dict[str, Any]:
        context = self.runtime_sensor_auth_context(kwargs["sensor_id"], kwargs["key_id"])
        if (
            context is None
            or context["source_contract"] != "otlp_genai"
            or kwargs["verified_public_key_fingerprint"]
            != context["public_key_fingerprint"]
            or kwargs["verified_environment"] != context["environment"]
            or kwargs["verified_sensor_epoch"] != context["epoch"]
            or kwargs["nonce_digest"] in self.nonces
        ):
            return {"state": "authentication_failed"}
        if self.otlp_wire_count >= self.otlp_rate_limit:
            return {"state": "rate_limited"}
        self.nonces.add(kwargs["nonce_digest"])
        self.otlp_wire_count += 1
        self.otlp_wire_bytes += kwargs["request_bytes"]
        return {"state": "admitted"}

    def discard_runtime_otlp_ingress_attempt(self, **kwargs: Any) -> bool:
        attempt = self.otlp_attempts.pop(kwargs["attempt_id"], None)
        if attempt is None:
            return False
        self.otlp_attempts.pop(attempt["request_digest"], None)
        return True

    def stage_runtime_otlp_projection(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        attempt = self.otlp_attempts[kwargs["attempt_id"]]
        intent = {
            "id": kwargs["intent_id"],
            "state": "staging",
            "source_contract": "otlp_genai",
            "requested_schema_version": "1",
            "resolved_schema_version": "1",
            "content_type": "application/zip",
            "object_key": (
                f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/"
                f"{kwargs['intent_id']}.zip"
            ),
            "expected_bytes": kwargs["expected_bytes"],
            "batch_digest": kwargs["batch_digest"],
            "sequence_start": 1,
            "sequence_end": 1,
            "source_observed_started_at": kwargs["source_observed_started_at"],
            "source_observed_ended_at": kwargs["source_observed_ended_at"],
            "expires_at": kwargs["expires_at"],
            "storage_observed_bytes": None,
            "storage_observed_digest": None,
        }
        self.intents[intent["id"]] = intent
        attempt["state"] = "staged"
        attempt["upload_intent_id"] = intent["id"]
        return intent, True

    def reject_runtime_otlp_ingress_attempt(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        attempt = self.otlp_attempts[kwargs["attempt_id"]]
        attempt["state"] = "rejected"
        attempt["rejection_code"] = kwargs["rejection_code"]
        return attempt, True

    def record_runtime_evidence_loss(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        return {"id": kwargs["receipt_id"], "sensor_epoch": 1}, True

    def set_runtime_evidence_job_call_id(
        self, job_id: str, call_id: str, *, attempt_count: int
    ) -> bool:
        self.call_ids.append((job_id, call_id, attempt_count))
        return True

    def rotate_runtime_sensor_key(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "rotation_id": kwargs["rotation_id"],
            "id": kwargs["new_key_id"],
            "key_version": 2,
            "algorithm": "ed25519",
            "public_key_fingerprint": hashlib.sha256(kwargs["public_key"]).hexdigest(),
            "state": "active",
            "replayed": False,
        }

    def disable_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        return {"sensor_id": sensor_id, "state": "disabled"}

    def teardown_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        return {"sensor_id": sensor_id, "state": "deleted"}

    def _context(self) -> dict[str, Any]:
        return {
            "sensor_id": SENSOR_ID,
            "tenant_id": TENANT_ID,
            "environment": "denali-prod",
            "source_contract": self.source_contract,
            "epoch": 1,
            "key_id": KEY_ID,
            "key_version": 1,
            "algorithm": "ed25519",
            "public_key": PUBLIC_KEY,
            "public_key_fingerprint": hashlib.sha256(PUBLIC_KEY).hexdigest(),
        }


class RuntimeStore:
    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []
        self.inspected: list[dict[str, Any]] = []
        self.projected: list[dict[str, Any]] = []

    def create_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.created.append(kwargs)
        return {
            "url": "https://private-upload.example/presigned",
            "headers": {
                "Content-Type": kwargs["content_type"],
                "Content-Length": str(kwargs["size_bytes"]),
                "x-amz-checksum-sha256": "checksum",
            },
        }

    def inspect_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.inspected.append(kwargs)
        created = self.created[-1]
        return {"size_bytes": created["size_bytes"], "sha256": created["sha256_hex"]}

    def put_projection(self, **kwargs: Any) -> dict[str, Any]:
        self.projected.append(kwargs)
        return {
            "size_bytes": len(kwargs["body"]),
            "sha256": kwargs["sha256_hex"],
        }

    def delete_object(self, object_key: str) -> None:
        del object_key


class HeaderAuthenticator:
    calls = 0

    def authenticate(self, request: Request) -> AuthContext:
        self.calls += 1
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token == "admin":
            return AuthContext("user_admin", "org_alpha", "admin")
        if token == "member":
            return AuthContext("user_member", "org_alpha", "member")
        raise AuthenticationError("invalid session")


def _raw_upload_body(*, contract: str = "runtime_sensor") -> bytes:
    return json.dumps(
        {
            "source_contract": contract,
            "schema_version": "1",
            "content_type": "application/zip",
            "expected_bytes": 2048,
            "batch_digest": hashlib.sha256(b"archive").hexdigest(),
            "sequence_start": 1,
            "sequence_end": 2,
            "observed_started_at": "2026-12-19T18:00:00Z",
            "observed_ended_at": "2026-12-19T18:00:02Z",
        },
        separators=(",", ":"),
    ).encode()


def _signed_headers(
    path: str,
    body: bytes,
    binding: CanonicalBinding,
    *,
    nonce_byte: int = 7,
    signed_at: datetime | None = None,
) -> dict[str, str]:
    signed_at = signed_at or datetime.now(UTC)
    expires_at = signed_at + timedelta(minutes=5)
    nonce = _b64url(bytes([nonce_byte]) * 32)
    body_digest = hashlib.sha256(body).hexdigest()
    unsigned = SensorAuthorization(
        SENSOR_ID,
        KEY_ID,
        signed_at.replace(microsecond=0),
        expires_at.replace(microsecond=0),
        nonce,
        b"",
    )
    message = canonical_sensor_request(
        method="POST",
        path=path,
        authorization=unsigned,
        environment="denali-prod",
        body_sha256=body_digest,
        binding=binding,
    )
    signature = _b64url(PRIVATE_KEY.sign(message))
    authorization = (
        f"Denali-Sensor-V1 {SENSOR_ID}.{KEY_ID}."
        f"{int(unsigned.signed_at.timestamp())}.{int(unsigned.expires_at.timestamp())}."
        f"{nonce}.{signature}"
    )
    return {
        "Authorization": authorization,
        "Content-Type": "application/json",
        "X-Denali-Content-SHA256": body_digest,
    }


def _upload_headers(
    body: bytes, *, nonce_byte: int = 7, signed_at: datetime | None = None
) -> dict[str, str]:
    fields = json.loads(body)
    return _signed_headers(
        "/v1/runtime-evidence/uploads",
        body,
        CanonicalBinding(
            source_contract=fields["source_contract"],
            schema_version=fields["schema_version"],
            sequence_start=str(fields["sequence_start"]),
            sequence_end=str(fields["sequence_end"]),
            object_sha256=fields["batch_digest"],
        ),
        nonce_byte=nonce_byte,
        signed_at=signed_at,
    )


def _otlp_trace_body() -> bytes:
    request = ExportTraceServiceRequest()
    resource_group = request.resource_spans.add()
    service = resource_group.resource.attributes.add(key="service.name")
    service.value.string_value = "eiger-agent"
    scope_group = resource_group.scope_spans.add(schema_url=OTEL_GENAI_SCHEMA_URL)
    scope_group.scope.name = "denali-eiger"
    span = scope_group.spans.add(
        trace_id=bytes.fromhex("11" * 16),
        span_id=bytes.fromhex("22" * 8),
        name="private-prompt-title-must-not-persist",
        kind=Span.SPAN_KIND_CLIENT,
        start_time_unix_nano=1_800_000_000_000_000_000,
        end_time_unix_nano=1_800_000_000_001_000_000,
    )
    span.status.code = Status.STATUS_CODE_OK
    operation = span.attributes.add(key="gen_ai.operation.name")
    operation.value.string_value = "chat"
    model = span.attributes.add(key="gen_ai.request.model")
    model.value.string_value = "claude-4"
    prompt = span.attributes.add(key="gen_ai.input.messages")
    prompt.value.CopyFrom(AnyValue(string_value="secret-prompt-must-not-persist"))
    return request.SerializeToString()


def _otlp_headers(
    path: str, body: bytes, *, nonce_byte: int, sequence: int = 1
) -> dict[str, str]:
    headers = _signed_headers(
        path,
        body,
        CanonicalBinding(
            source_contract="otlp_genai",
            schema_version="1",
            sequence_start=str(sequence),
            sequence_end=str(sequence),
            content_type="application/x-protobuf",
        ),
        nonce_byte=nonce_byte,
    )
    headers.update(
        {
            "Content-Type": "application/x-protobuf",
            "X-Denali-Schema-Version": "1",
            "X-Denali-Sequence-Start": str(sequence),
            "X-Denali-Sequence-End": str(sequence),
        }
    )
    return headers


def _client(
    repository: RuntimeRepository,
    store: RuntimeStore | None,
    *,
    auth_mode: str = "local",
    authenticator: HeaderAuthenticator | None = None,
    runtime_evidence_dispatcher: Any = None,
    runtime_evidence_cleanup_dispatcher: Any = None,
) -> TestClient:
    return TestClient(
        create_app(
            repository=repository,  # type: ignore[arg-type]
            runtime_evidence_store=store,
            auth_mode=auth_mode,  # type: ignore[arg-type]
            authenticator=authenticator,
            runtime_evidence_dispatcher=runtime_evidence_dispatcher,
            runtime_evidence_cleanup_dispatcher=runtime_evidence_cleanup_dispatcher,
            tenant_id=TENANT_ID,
            migrate_on_start=False,
        )
    )


def test_canonical_sensor_request_has_a_stable_exact_envelope() -> None:
    authorization = SensorAuthorization(
        SENSOR_ID,
        KEY_ID,
        datetime.fromtimestamp(1_800_000_000, UTC),
        datetime.fromtimestamp(1_800_000_300, UTC),
        _b64url(bytes(range(32))),
        b"",
    )
    binding = CanonicalBinding(
        "runtime_sensor", "1", "9", "12", hashlib.sha256(b"object").hexdigest()
    )
    message = canonical_sensor_request(
        method="POST",
        path="/v1/runtime-evidence/uploads",
        authorization=authorization,
        environment="denali-prod",
        body_sha256=hashlib.sha256(b"body").hexdigest(),
        binding=binding,
    )
    assert message.decode() == (
        "DENALI-SENSOR-REQUEST-V1\n"
        "method=POST\n"
        "path=/v1/runtime-evidence/uploads\n"
        f"sensor_id={SENSOR_ID}\n"
        f"key_id={KEY_ID}\n"
        "environment=denali-prod\n"
        "signed_at=1800000000\n"
        "expires_at=1800000300\n"
        f"nonce={_b64url(bytes(range(32)))}\n"
        "source_contract=runtime_sensor\n"
        "schema_version=1\n"
        "sequence_start=9\n"
        "sequence_end=12\n"
        "content_type=application/json\n"
        f"body_sha256={hashlib.sha256(b'body').hexdigest()}\n"
        f"object_sha256={hashlib.sha256(b'object').hexdigest()}\n"
    )
    assert PRIVATE_KEY.sign(message).hex() == (
        "8c49925126ed85b4365d06ff802148c45b3e0578eb0993d154f41d1846b3bd6d"
        "5a27d13b96b8f9fad72a5abfff0ae2544d6c225cdf7d5b646890b966dc0ba907"
    )


def test_signed_otlp_trace_is_projected_privately_and_replayed_exactly_once() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    with _client(repository, store) as client:
        accepted = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=40),
        )
        replayed = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=41),
        )

    assert accepted.status_code == 200
    assert accepted.content == b""
    assert accepted.headers["content-type"] == "application/x-protobuf"
    assert accepted.headers["x-denali-replayed"] == "false"
    assert accepted.headers["x-denali-receipt-id"]
    assert accepted.headers["x-denali-job-id"]
    assert replayed.status_code == 200
    assert replayed.headers["x-denali-replayed"] == "true"
    assert replayed.headers["x-denali-receipt-id"] == accepted.headers[
        "x-denali-receipt-id"
    ]
    assert len(store.projected) == 1
    assert repository.otlp_wire_count == 2
    assert repository.otlp_wire_bytes == len(body) * 2
    persisted = store.projected[0]["body"]
    assert b"secret-prompt-must-not-persist" not in persisted
    assert b"private-prompt-title-must-not-persist" not in persisted
    assert store.created == []


def test_otlp_same_nonce_replay_is_rejected_without_a_second_wire_charge() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    headers = _otlp_headers(path, body, nonce_byte=39)
    with _client(repository, store) as client:
        accepted = client.post(path, content=body, headers=headers)
        replayed = client.post(path, content=body, headers=headers)

    assert accepted.status_code == 200
    assert replayed.status_code == 401
    assert replayed.json() == {"code": "sensor_auth_failed"}
    assert repository.otlp_wire_count == 1
    assert len(repository.nonces) == 1
    assert len(store.projected) == 1


def test_otlp_invalid_signature_is_not_admitted_or_rate_accounted() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    headers = _otlp_headers(path, body, nonce_byte=38)
    prefix, encoded_signature = headers["Authorization"].rsplit(".", 1)
    signature = bytearray(base64.urlsafe_b64decode(encoded_signature + "=="))
    signature[0] ^= 1
    headers["Authorization"] = f"{prefix}.{_b64url(bytes(signature))}"

    with _client(repository, store) as client:
        response = client.post(path, content=body, headers=headers)

    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
    assert repository.otlp_wire_count == 0
    assert repository.nonces == set()
    assert store.projected == []


def test_otlp_over_limit_request_is_not_charged_or_added_to_nonce_storage() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    repository.otlp_rate_limit = 1
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    with _client(repository, store) as client:
        accepted = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=36),
        )
        limited = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=37),
        )

    assert accepted.status_code == 200
    assert limited.status_code == 429
    assert limited.json() == {"code": "rate_limited"}
    assert repository.otlp_wire_count == 1
    assert len(repository.nonces) == 1
    assert len(store.projected) == 1


def test_otlp_empty_and_invalid_requests_create_no_evidence_object() -> None:
    path = "/v1/runtime-evidence/otlp/v1/traces"
    empty_repository = RuntimeRepository(source_contract="otlp_genai")
    empty_store = RuntimeStore()
    with _client(empty_repository, empty_store) as client:
        empty = client.post(
            path,
            content=b"",
            headers=_otlp_headers(path, b"", nonce_byte=42),
        )
    assert empty.status_code == 200
    assert empty.content == b""
    assert empty_repository.otlp_attempts == {}
    assert empty_repository.otlp_wire_count == 1
    assert empty_repository.otlp_wire_bytes == 0
    assert empty_store.projected == []

    invalid_repository = RuntimeRepository(source_contract="otlp_genai")
    invalid_store = RuntimeStore()
    invalid_body = b"\x80"
    with _client(invalid_repository, invalid_store) as client:
        invalid = client.post(
            path,
            content=invalid_body,
            headers=_otlp_headers(path, invalid_body, nonce_byte=43),
        )
        invalid_replay = client.post(
            path,
            content=invalid_body,
            headers=_otlp_headers(path, invalid_body, nonce_byte=45),
        )
    assert invalid.status_code == 400
    assert invalid.json() == {"code": "invalid_payload"}
    assert invalid_replay.status_code == 400
    assert invalid_replay.json() == {"code": "invalid_payload"}
    assert len({id(value) for value in invalid_repository.otlp_attempts.values()}) == 1
    assert invalid_repository.otlp_wire_count == 2
    assert invalid_repository.otlp_wire_bytes == len(invalid_body) * 2
    assert invalid_store.projected == []


def test_otlp_missing_private_store_still_commits_wire_admission() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    with _client(repository, None) as client:
        response = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=44),
        )
    assert response.status_code == 503
    assert response.json() == {"code": "runtime_evidence_storage_unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["retry-after"] == "1"
    assert repository.otlp_attempts == {}
    assert repository.otlp_wire_count == 1
    assert repository.otlp_wire_bytes == len(body)


def test_otlp_admission_storage_failure_returns_a_bounded_retryable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"

    def fail_admission(**_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("database detail must not cross the receiver boundary")

    monkeypatch.setattr(repository, "admit_runtime_otlp_request", fail_admission)
    with _client(repository, store) as client:
        response = client.post(
            path,
            content=body,
            headers=_otlp_headers(path, body, nonce_byte=46),
        )

    assert response.status_code == 503
    assert response.json() == {"code": "receiver_unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["retry-after"] == "1"
    assert repository.otlp_attempts == {}
    assert store.projected == []


@pytest.mark.parametrize(
    ("mutation", "status_code", "code"),
    [
        ("query", 400, "invalid_request_binding"),
        ("media_type", 415, "unsupported_media_type"),
        ("encoding", 415, "unsupported_media_type"),
        ("schema", 400, "invalid_request_binding"),
        ("sequence", 400, "invalid_request_binding"),
        ("size", 413, "request_too_large"),
    ],
)
def test_otlp_wire_contract_rejects_unbounded_or_ambiguous_requests_before_admission(
    mutation: str,
    status_code: int,
    code: str,
) -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    request_path = f"{path}?tenant_id={TENANT_ID}" if mutation == "query" else path
    headers = _otlp_headers(path, body, nonce_byte=50)
    if mutation == "media_type":
        headers["Content-Type"] = "application/json"
    elif mutation == "encoding":
        headers["Content-Encoding"] = "gzip"
    elif mutation == "schema":
        headers["X-Denali-Schema-Version"] = "2"
    elif mutation == "sequence":
        headers["X-Denali-Sequence-Start"] = "0"
    elif mutation == "size":
        headers["Content-Length"] = str(4 * 1024 * 1024 + 1)

    with _client(repository, store) as client:
        response = client.post(request_path, content=body, headers=headers)
    assert response.status_code == status_code
    assert response.json() == {"code": code}
    assert response.headers["cache-control"] == "no-store"
    assert repository.otlp_attempts == {}
    assert repository.otlp_wire_count == 0
    assert store.projected == []


@pytest.mark.parametrize("sequence", ["+1", "01", " 1", "1 "])
def test_otlp_sequence_requires_exact_canonical_decimal(sequence: str) -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    headers = _otlp_headers(path, body, nonce_byte=51)
    headers["X-Denali-Sequence-Start"] = sequence
    headers["X-Denali-Sequence-End"] = sequence

    with _client(repository, store) as client:
        response = client.post(path, content=body, headers=headers)

    assert response.status_code == 400
    assert response.json() == {"code": "invalid_request_binding"}
    assert repository.otlp_wire_count == 0
    assert repository.nonces == set()


def test_otlp_missing_authentication_is_rejected_before_oversized_body_metadata() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    body = _otlp_trace_body()
    path = "/v1/runtime-evidence/otlp/v1/traces"
    headers = _otlp_headers(path, body, nonce_byte=52)
    headers.pop("Authorization")
    headers["Content-Length"] = str(4 * 1024 * 1024 + 1)

    with _client(repository, store) as client:
        response = client.post(path, content=body, headers=headers)

    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
    assert repository.otlp_wire_count == 0
    assert repository.nonces == set()
    assert store.projected == []


def test_signed_upload_and_completion_are_private_idempotent_and_no_store() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    with _client(repository, store) as client:
        initiated = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=_upload_headers(body)
        )
        assert initiated.status_code == 201
        assert initiated.headers["cache-control"] == "no-store"
        value = initiated.json()
        assert "object_key" not in value
        assert value["upload_url"] == "https://private-upload.example/presigned"
        assert store.created[0]["size_bytes"] == 2048
        intent_id = value["intent_id"]

        completion_path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        completion_headers = _signed_headers(
            completion_path,
            body,
            CanonicalBinding(
                source_contract="runtime_sensor",
                schema_version="1",
                sequence_start="1",
                sequence_end="2",
                object_sha256=hashlib.sha256(b"archive").hexdigest(),
            ),
            nonce_byte=8,
        )
        completed = client.post(completion_path, content=body, headers=completion_headers)
        assert completed.status_code == 202
        assert completed.json()["job_state"] == "queued"
        assert completed.json()["replayed"] is False

        replay_headers = _signed_headers(
            completion_path,
            body,
            CanonicalBinding(
                source_contract="runtime_sensor",
                schema_version="1",
                sequence_start="1",
                sequence_end="2",
                object_sha256=hashlib.sha256(b"archive").hexdigest(),
            ),
            nonce_byte=9,
        )
        replayed = client.post(completion_path, content=body, headers=replay_headers)
        assert replayed.status_code == 200
        assert replayed.json()["replayed"] is True
        assert replayed.json()["receipt_id"] == completed.json()["receipt_id"]
        assert len(store.inspected) == 1


def test_agent_beacon_uses_signed_archive_transport_and_rejects_contract_mismatch() -> None:
    repository = RuntimeRepository(source_contract="agent_beacon")
    store = RuntimeStore()
    body = _raw_upload_body(contract="agent_beacon")
    with _client(repository, store) as client:
        initiated = client.post(
            "/v1/runtime-evidence/uploads",
            content=body,
            headers=_upload_headers(body),
        )
        assert initiated.status_code == 201
        assert initiated.json()["resolved_schema_version"] == "1"
        [intent] = repository.intents.values()
        assert intent["source_contract"] == "agent_beacon"

        mismatched = _raw_upload_body(contract="runtime_sensor")
        rejected = client.post(
            "/v1/runtime-evidence/uploads",
            content=mismatched,
            headers=_upload_headers(mismatched, nonce_byte=71),
        )

    assert rejected.status_code == 401
    assert rejected.json() == {"code": "sensor_auth_failed"}
    assert len(repository.intents) == 1


def test_durable_acceptance_dispatches_only_the_job_identifier() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    dispatched: list[str] = []
    body = _raw_upload_body()

    def dispatch(job_id: str) -> str:
        dispatched.append(job_id)
        return "modal-call-1"

    with _client(
        repository,
        store,
        runtime_evidence_dispatcher=dispatch,
    ) as client:
        initiated = client.post(
            "/v1/runtime-evidence/uploads",
            content=body,
            headers=_upload_headers(body, nonce_byte=30),
        )
        intent_id = initiated.json()["intent_id"]
        path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        fields = json.loads(body)
        completed = client.post(
            path,
            content=body,
            headers=_signed_headers(
                path,
                body,
                CanonicalBinding(
                    source_contract="runtime_sensor",
                    schema_version="1",
                    sequence_start="1",
                    sequence_end="2",
                    object_sha256=fields["batch_digest"],
                ),
                nonce_byte=31,
            ),
        )

    assert completed.status_code == 202
    assert dispatched == [completed.json()["job_id"]]
    assert repository.call_ids == [
        (completed.json()["job_id"], "modal-call-1", 0)
    ]


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        ("body_digest", "body_digest_mismatch"),
        ("signature", None),
        ("contract", "request_binding_mismatch"),
        ("expired", "timestamp_window"),
    ],
)
def test_sensor_auth_mutations_fail_generically_without_identity_oracles(
    mutation: str, expected_code: str | None
) -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(
        body,
        signed_at=(datetime.now(UTC) - timedelta(minutes=20) if mutation == "expired" else None),
    )
    request_body = body
    if mutation == "body_digest":
        request_body = body + b" "
    elif mutation == "signature":
        prefix, encoded_signature = headers["Authorization"].rsplit(".", 1)
        signature = bytearray(base64.urlsafe_b64decode(encoded_signature + "=="))
        signature[0] ^= 1
        headers["Authorization"] = f"{prefix}.{_b64url(bytes(signature))}"
    elif mutation == "contract":
        request_body = _raw_upload_body(contract="openshell")
        headers = _upload_headers(request_body)
    with _client(repository, store) as client:
        response = client.post(
            "/v1/runtime-evidence/uploads", content=request_body, headers=headers
        )
    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["www-authenticate"] == "Denali-Sensor-V1"
    if expected_code is None:
        assert repository.auth_failures == []
    else:
        assert repository.auth_failures[-1] == expected_code
    assert store.created == []


def test_nonce_replay_is_rejected_after_one_successful_transition() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(body)
    with _client(repository, store) as client:
        assert client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        ).status_code == 201
        replay = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        )
    assert replay.status_code == 401
    assert repository.auth_failures[-1] == "nonce_replay_or_window"


def test_human_routes_preserve_clerk_role_and_server_resolved_tenant() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    authenticator = HeaderAuthenticator()
    with _client(
        repository, store, auth_mode="clerk", authenticator=authenticator
    ) as client:
        assert client.get("/v1/runtime-evidence/sensors").status_code == 401
        assert client.get("/v1/runtime-evidence/health").status_code == 401
        member_read = client.get(
            "/v1/runtime-evidence/sensors", headers={"Authorization": "Bearer member"}
        )
        assert member_read.status_code == 200
        assert member_read.json()["items"][0]["id"] == SENSOR_ID
        assert "active_key_id" not in member_read.json()["items"][0]
        member_health = client.get(
            "/v1/runtime-evidence/health", headers={"Authorization": "Bearer member"}
        )
        assert member_health.status_code == 200
        assert member_health.headers["cache-control"] == "no-store"
        assert member_health.json()["summary"]["silent"] == 1
        assert member_health.json()["items"][0]["coverage_state"] == "unknown"
        assert member_health.json()["items"][0]["otlp"]["applicable"] is False
        assert "normalization_coverage_state" not in (
            member_health.json()["items"][0]["pipeline"]
        )
        denied = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer member"},
            json={
                "display_name": "Eiger",
                "source_contract": "agent_beacon",
                "expected_cadence_seconds": 60,
            },
        )
        assert denied.status_code == 403
        invalid = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
                "tenant_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            },
        )
        assert invalid.status_code == 422
        assert "bbbbbbbb" not in invalid.text
        beacon_created = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger Agent Beacon",
                "source_contract": "agent_beacon",
                "expected_cadence_seconds": 60,
            },
        )
        assert beacon_created.status_code == 201
        assert beacon_created.headers["cache-control"] == "no-store"
        assert beacon_created.json()["source_contract"] == "agent_beacon"
        assert "tenant_id" not in beacon_created.json()
        otlp_created = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger OTLP",
                "source_contract": "otlp_genai",
                "expected_cadence_seconds": 60,
            },
        )
        assert otlp_created.status_code == 201
        assert otlp_created.json()["source_contract"] == "otlp_genai"
        created = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
            },
        )
        assert created.status_code == 201
        assert created.headers["cache-control"] == "no-store"
        assert len(base64.urlsafe_b64decode(created.json()["enrollment_token"] + "=")) == 32
    assert set(repository.seen_tenants) == {TENANT_ID}


def test_sensor_capacity_errors_are_fixed_bounded_and_preserve_enrollment() -> None:
    repository = RuntimeRepository(source_contract="otlp_genai")
    repository.capacity_on_create = True
    store = RuntimeStore()
    authenticator = HeaderAuthenticator()
    with _client(
        repository, store, auth_mode="clerk", authenticator=authenticator
    ) as client:
        create = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger capacity proof",
                "source_contract": "otlp_genai",
                "expected_cadence_seconds": 60,
            },
        )
    assert create.status_code == 429
    assert create.json() == {"code": "runtime_sensor_capacity_exceeded"}
    assert create.headers["cache-control"] == "no-store"
    assert create.headers["retry-after"] == "60"
    assert repository.enrollments == {}

    token = _b64url(bytes(range(32)))
    token_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    repository.enrollments[token_digest] = {"sentinel": True}
    repository.capacity_on_consume = True
    with _client(repository, store) as client:
        consume = client.post(
            "/v1/runtime-evidence/sensors/enroll",
            headers={"Authorization": f"Denali-Enrollment-V1 {token}"},
            json={"public_key": _b64url(PUBLIC_KEY)},
        )
    assert consume.status_code == 429
    assert consume.json() == {"code": "runtime_sensor_capacity_exceeded"}
    assert consume.headers["cache-control"] == "no-store"
    assert consume.headers["retry-after"] == "60"
    assert repository.enrollments[token_digest] == {"sentinel": True}


def test_sensor_route_bypasses_clerk_only_for_exact_machine_path() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    authenticator = HeaderAuthenticator()
    body = _raw_upload_body()
    with _client(
        repository, store, auth_mode="clerk", authenticator=authenticator
    ) as client:
        before = authenticator.calls
        sensor = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=_upload_headers(body)
        )
        assert sensor.status_code == 201
        assert authenticator.calls == before
        repository.source_contract = "otlp_genai"
        otlp_body = _otlp_trace_body()
        otlp_path = "/v1/runtime-evidence/otlp/v1/traces"
        otlp = client.post(
            otlp_path,
            content=otlp_body,
            headers=_otlp_headers(otlp_path, otlp_body, nonce_byte=60),
        )
        assert otlp.status_code == 200
        assert authenticator.calls == before
        assert client.get("/v1/runtime-evidence/uploads").status_code == 401
        assert client.post("/v1/runtime-evidence/uploads/unreviewed").status_code == 401
        assert client.post("/v1/runtime-evidence/otlp/v1/unreviewed").status_code == 401


def test_s3_adapter_binds_checksum_length_type_encryption_cache_and_download(
    tmp_path: Path,
) -> None:
    from denali.api.runtime_evidence import (
        RuntimeEvidenceObjectIntegrityError,
        S3RuntimeEvidenceObjectStore,
    )

    class S3:
        generated: dict[str, Any] | None = None
        put: dict[str, Any] | None = None
        body = b"a" * 1024
        digest = hashlib.sha256(body).hexdigest()

        def generate_presigned_url(self, operation: str, **kwargs: Any) -> str:
            assert operation == "put_object"
            self.generated = kwargs
            return "https://s3.example/presigned"

        def head_object(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["ChecksumMode"] == "ENABLED"
            return {
                "ContentLength": len(self.body),
                "ContentType": "application/zip",
                "CacheControl": "no-store",
                "ServerSideEncryption": "AES256",
                "ChecksumSHA256": base64.b64encode(bytes.fromhex(self.digest)).decode(),
            }

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            self.put = kwargs
            self.body = kwargs["Body"]
            self.digest = hashlib.sha256(self.body).hexdigest()
            return {"ChecksumSHA256": kwargs["ChecksumSHA256"]}

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["ChecksumMode"] == "ENABLED"
            return {"Body": io.BytesIO(self.body)}

    client = S3()
    store = S3RuntimeEvidenceObjectStore("private-runtime-evidence", s3_client=client)
    object_key = f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/{uuid4()}.zip"
    upload = store.create_upload(
        object_key=object_key,
        content_type="application/zip",
        size_bytes=1024,
        sha256_hex=client.digest,
        expires_in_seconds=300,
    )
    params = client.generated["Params"]  # type: ignore[index]
    assert params["Key"] == object_key
    assert params["ContentLength"] == 1024
    assert params["ServerSideEncryption"] == "AES256"
    assert params["CacheControl"] == "no-store"
    assert upload["headers"]["Content-Length"] == "1024"
    assert store.inspect_upload(
        object_key=object_key, content_type="application/zip"
    ) == {"size_bytes": 1024, "sha256": client.digest}
    projected = b"sanitized-projection"
    projection_digest = hashlib.sha256(projected).hexdigest()
    assert store.put_projection(
        object_key=object_key,
        body=projected,
        sha256_hex=projection_digest,
    ) == {"size_bytes": len(projected), "sha256": projection_digest}
    assert client.put is not None
    assert client.put["ContentType"] == "application/zip"
    assert client.put["CacheControl"] == "no-store"
    assert client.put["ServerSideEncryption"] == "AES256"
    destination = tmp_path / "evidence.zip"
    store.download_object(
        object_key=object_key,
        destination=destination,
        expected_bytes=len(projected),
        expected_sha256=projection_digest,
    )
    assert destination.read_bytes() == client.body

    client.body = b"b" * 1024
    mismatched = tmp_path / "mismatched.zip"
    with pytest.raises(RuntimeEvidenceObjectIntegrityError):
        store.download_object(
            object_key=object_key,
            destination=mismatched,
            expected_bytes=len(projected),
            expected_sha256=projection_digest,
        )
    assert not mismatched.exists()


def test_s3_cleanup_verifies_absence_and_rejects_a_surviving_object() -> None:
    from botocore.exceptions import ClientError

    from denali.api.runtime_evidence import (
        RuntimeEvidenceObjectIntegrityError,
        S3RuntimeEvidenceObjectStore,
    )

    object_key = f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/{uuid4()}.zip"

    class S3:
        def __init__(self, *, survives: bool):
            self.survives = survives
            self.deleted: list[dict[str, Any]] = []

        def delete_object(self, **kwargs: Any) -> None:
            self.deleted.append(kwargs)

        def head_object(self, **kwargs: Any) -> dict[str, Any]:
            if self.survives:
                return {"ContentLength": 1}
            raise ClientError(
                {"Error": {"Code": "404", "Message": "absent"}},
                "HeadObject",
            )

    absent_client = S3(survives=False)
    S3RuntimeEvidenceObjectStore(
        "private-runtime-evidence",
        s3_client=absent_client,
    ).delete_object(object_key)
    assert absent_client.deleted == [
        {"Bucket": "private-runtime-evidence", "Key": object_key}
    ]

    with pytest.raises(
        RuntimeEvidenceObjectIntegrityError,
        match="still exists after deletion",
    ):
        S3RuntimeEvidenceObjectStore(
            "private-runtime-evidence",
            s3_client=S3(survives=True),
        ).delete_object(object_key)


def test_default_s3_client_has_a_single_bounded_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    from denali.api.runtime_evidence import _default_s3_client

    captured: dict[str, Any] = {}

    def client(service: str, **kwargs: Any) -> object:
        captured["service"] = service
        captured.update(kwargs)
        return object()

    monkeypatch.setattr("boto3.client", client)
    _default_s3_client()
    config = captured["config"]
    assert captured["service"] == "s3"
    assert config.connect_timeout == 5
    assert config.read_timeout == 30
    assert config.retries["mode"] == "standard"
    assert config.retries["total_max_attempts"] == 1


def test_protocol_rejects_noncanonical_uuid_and_base64url() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(body)
    headers["Authorization"] = headers["Authorization"].replace(
        SENSOR_ID, str(UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")).upper()
    )
    with _client(repository, store) as client:
        response = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        )
    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
