"""Durable reference transport for the hosted runtime evidence sensor protocol.

This module owns only sender-side identity, a bounded local spool, signed control
requests, checksum-bound uploads, retries, and explicit loss receipts. Source
normalization stays in the existing connector-specific packages.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from denali.runtime_evidence_protocol import (
    RUNTIME_EVIDENCE_LOSS_REASONS,
    CanonicalBinding,
    SensorAuthorization,
    b64url_decode,
    b64url_encode,
    canonical_sensor_request,
)

STATE_VERSION = 1
IDENTITY_VERSION = 1
SOURCE_CONTRACTS = frozenset(
    {"agent_beacon", "openshell", "runtime_sensor", "otlp_genai"}
)
ARCHIVE_SOURCE_CONTRACTS = frozenset(
    {"agent_beacon", "openshell", "runtime_sensor"}
)
MAX_PENDING_LOSS_RANGES = 1_024
MAX_CHECKPOINT_BYTES = 4 * 1024 * 1024
MAX_CONTROL_RESPONSE_BYTES = 256 * 1024
DEFAULT_CONTROL_TIMEOUT_SECONDS = 15.0
DEFAULT_UPLOAD_TIMEOUT_SECONDS = 120.0
MAX_FLUSH_ITEMS = 10_000
MAX_CONCURRENT_PREPARATIONS = 8
PREPARATION_TTL_SECONDS = 3_600

_SAFE_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_UPLOAD_HEADERS = frozenset(
    {
        "Content-Type",
        "Content-Length",
        "Cache-Control",
        "x-amz-server-side-encryption",
        "x-amz-checksum-sha256",
    }
)
_RETRYABLE_CONTROL_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})
_RETRYABLE_UPLOAD_STATUSES = _RETRYABLE_CONTROL_STATUSES | {403}


class RuntimeEvidenceSenderError(RuntimeError):
    """A bounded sender failure that never includes source content or credentials."""


class SenderStateError(RuntimeEvidenceSenderError):
    """Local sender identity or checkpoint state is invalid."""


class SenderTransportError(RuntimeEvidenceSenderError):
    """One remote transition failed without echoing the remote response body."""

    def __init__(self, code: str, *, retryable: bool):
        if _SAFE_ERROR_CODE.fullmatch(code) is None:
            code = "sender_transport_failed"
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class SenderIdentity:
    api_origin: str
    sensor_id: str
    key_id: str
    environment: str
    source_contract: str
    sensor_epoch: int
    expected_cadence_seconds: int
    public_key_fingerprint: str


@dataclass(frozen=True, slots=True)
class PreparedEvidenceArchive:
    path: Path
    sha256: str
    size_bytes: int
    observed_started_at: datetime
    observed_ended_at: datetime


@dataclass(frozen=True, slots=True)
class EnqueueResult:
    state: str
    sequence_start: int
    sequence_end: int
    batch_digest: str | None = None


@dataclass(frozen=True, slots=True)
class FlushResult:
    sent_evidence: int
    sent_losses: int
    remaining_evidence: int
    remaining_losses: int
    blocked: bool
    retry_at: datetime | None
    error_code: str | None


def canonical_json(value: Any) -> bytes:
    """Serialize a control body once so its signed digest matches its HTTP bytes."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def normalize_api_origin(value: str) -> str:
    """Return a safe origin with no userinfo, query, fragment, or path."""

    candidate = value.strip().rstrip("/")
    parsed = urlsplit(candidate)
    if (
        not candidate
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or not parsed.hostname
    ):
        raise SenderStateError("runtime evidence API origin is invalid")
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme != "https" and not (local and parsed.scheme == "http"):
        raise SenderStateError("runtime evidence API origin must use HTTPS")
    return candidate


class SenderStateStore:
    """Private, atomic, process-serialized sender identity and spool state."""

    def __init__(self, root: Path):
        self.root = root.expanduser().absolute()
        self.identity_path = self.root / "identity.json"
        self.key_path = self.root / "sensor.key"
        self.pending_key_path = self.root / "pending-enrollment.key"
        self.checkpoint_path = self.root / "checkpoint.json"
        self.lock_path = self.root / "sender.lock"
        self.archives_path = self.root / "archives"
        self.preparing_path = self.root / "preparing"

    def prepare(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.root, directory=True)
        self.archives_path.mkdir(mode=0o700, exist_ok=True)
        _require_private_path(self.archives_path, directory=True)
        self.preparing_path.mkdir(mode=0o700, exist_ok=True)
        _require_private_path(self.preparing_path, directory=True)

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self.prepare()
        descriptor = os.open(
            self.lock_path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def begin_enrollment(self) -> Ed25519PrivateKey:
        """Create or reuse a private pending key without retaining the one-time token."""

        with self.locked():
            if self.identity_path.exists() or self.key_path.exists():
                raise SenderStateError("runtime evidence sender is already enrolled")
            if self.pending_key_path.exists():
                raw = _read_private_file(self.pending_key_path, expected_bytes=32)
                return Ed25519PrivateKey.from_private_bytes(raw)
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            _atomic_write(self.pending_key_path, raw, mode=0o600)
            return key

    def finish_enrollment(self, identity: SenderIdentity) -> None:
        with self.locked():
            if self.identity_path.exists():
                if _parse_identity(_read_json_file(self.identity_path)) != identity:
                    raise SenderStateError("runtime evidence sender enrollment differs")
                self._repair_enrollment_files(identity)
                return
            if self.key_path.exists():
                raise SenderStateError("runtime evidence sender enrollment is incomplete")
            raw_key = _read_private_file(self.pending_key_path, expected_bytes=32)
            key = Ed25519PrivateKey.from_private_bytes(raw_key)
            actual_fingerprint = hashlib.sha256(
                key.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).hexdigest()
            if actual_fingerprint != identity.public_key_fingerprint:
                raise SenderStateError("runtime evidence enrollment key fingerprint differs")
            _atomic_write(
                self.identity_path,
                canonical_json(_identity_dict(identity)),
                mode=0o600,
            )
            _atomic_write(
                self.checkpoint_path,
                canonical_json(_new_checkpoint(identity)),
                mode=0o600,
            )
            os.replace(self.pending_key_path, self.key_path)
            os.chmod(self.key_path, 0o600)
            _fsync_directory(self.root)

    def load_identity(self) -> tuple[SenderIdentity, Ed25519PrivateKey]:
        self.prepare()
        identity = _parse_identity(_read_json_file(self.identity_path))
        if not self.key_path.exists() and self.pending_key_path.exists():
            os.replace(self.pending_key_path, self.key_path)
            os.chmod(self.key_path, 0o600)
            _fsync_directory(self.root)
        raw_key = _read_private_file(self.key_path, expected_bytes=32)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_key)
        fingerprint = hashlib.sha256(
            private_key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ).hexdigest()
        if fingerprint != identity.public_key_fingerprint:
            raise SenderStateError("runtime evidence sender key fingerprint differs")
        return identity, private_key

    def load_checkpoint(self, identity: SenderIdentity) -> dict[str, Any]:
        if not self.checkpoint_path.exists():
            if any(self.archives_path.iterdir()):
                raise SenderStateError("runtime evidence sender checkpoint is unavailable")
            self.save_checkpoint(_new_checkpoint(identity), identity)
        checkpoint = _read_json_file(self.checkpoint_path)
        _validate_checkpoint(checkpoint, identity)
        return checkpoint

    def save_checkpoint(self, checkpoint: dict[str, Any], identity: SenderIdentity) -> None:
        _validate_checkpoint(checkpoint, identity)
        raw = canonical_json(checkpoint)
        if len(raw) > MAX_CHECKPOINT_BYTES:
            raise SenderStateError("runtime evidence sender checkpoint exceeds its bound")
        _atomic_write(self.checkpoint_path, raw, mode=0o600)

    def staging_path(self) -> Path:
        with self.locked():
            now = datetime.now(UTC).timestamp()
            active = []
            for path in self.preparing_path.iterdir():
                if path.is_symlink() or not path.is_file():
                    raise SenderStateError(
                        "runtime evidence preparation area contains an unsupported entry"
                    )
                if now - path.stat().st_mtime >= PREPARATION_TTL_SECONDS:
                    path.unlink()
                else:
                    active.append(path)
            if len(active) >= MAX_CONCURRENT_PREPARATIONS:
                raise SenderStateError("runtime evidence preparation area is full")
            path = self.preparing_path / f"prepare-{secrets.token_hex(16)}.zip"
            descriptor = os.open(
                path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.close(descriptor)
            _fsync_directory(self.preparing_path)
            return path

    def _repair_enrollment_files(self, identity: SenderIdentity) -> None:
        if not self.key_path.exists() and self.pending_key_path.exists():
            os.replace(self.pending_key_path, self.key_path)
            os.chmod(self.key_path, 0o600)
        raw_key = _read_private_file(self.key_path, expected_bytes=32)
        key = Ed25519PrivateKey.from_private_bytes(raw_key)
        fingerprint = hashlib.sha256(
            key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ).hexdigest()
        if fingerprint != identity.public_key_fingerprint:
            raise SenderStateError("runtime evidence enrollment key fingerprint differs")
        if not self.checkpoint_path.exists():
            if any(self.archives_path.iterdir()):
                raise SenderStateError("runtime evidence sender checkpoint is unavailable")
            self.save_checkpoint(_new_checkpoint(identity), identity)
        self.pending_key_path.unlink(missing_ok=True)
        _fsync_directory(self.root)


class RuntimeEvidenceSensorClient:
    """Strict client for enrollment, evidence delivery, and loss receipts."""

    def __init__(
        self,
        identity: SenderIdentity,
        private_key: Ed25519PrivateKey,
        *,
        client: httpx.Client | None = None,
        now: Any | None = None,
    ):
        if identity.source_contract not in ARCHIVE_SOURCE_CONTRACTS:
            raise SenderStateError("runtime evidence archive sender contract is invalid")
        self.identity = identity
        self.private_key = private_key
        self._now = now or (lambda: datetime.now(UTC))
        self._client = client or httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(DEFAULT_CONTROL_TIMEOUT_SECONDS),
        )
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> RuntimeEvidenceSensorClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def send_archive(self, item: dict[str, Any], archive: Path) -> str:
        body_value = {
            "source_contract": self.identity.source_contract,
            "schema_version": "1",
            "content_type": "application/zip",
            "expected_bytes": item["size_bytes"],
            "batch_digest": item["batch_digest"],
            "sequence_start": item["sequence_start"],
            "sequence_end": item["sequence_end"],
            "observed_started_at": item["observed_started_at"],
            "observed_ended_at": item["observed_ended_at"],
        }
        binding = CanonicalBinding(
            source_contract=self.identity.source_contract,
            schema_version="1",
            sequence_start=str(item["sequence_start"]),
            sequence_end=str(item["sequence_end"]),
            object_sha256=item["batch_digest"],
        )
        response = self._signed_post("/v1/runtime-evidence/uploads", body_value, binding)
        value = _response_json(response)
        if response.status_code == 200 and value.get("state") == "accepted":
            return _required_response_id(value, "receipt_id")
        if response.status_code not in {200, 201} or value.get("state") != "staging":
            raise _control_failure(response, value)
        intent_id = _required_response_id(value, "intent_id")
        upload_url = _validate_upload_url(value.get("upload_url"))
        required_headers = _validate_upload_headers(
            value.get("required_headers"),
            size_bytes=item["size_bytes"],
            digest=item["batch_digest"],
        )
        try:
            with archive.open("rb") as stream:
                upload = self._client.put(
                    upload_url,
                    headers=required_headers,
                    content=stream,
                    timeout=httpx.Timeout(DEFAULT_UPLOAD_TIMEOUT_SECONDS),
                )
        except (OSError, httpx.HTTPError) as error:
            raise SenderTransportError("runtime_evidence_upload_failed", retryable=True) from error
        if not 200 <= upload.status_code < 300:
            raise SenderTransportError(
                "runtime_evidence_upload_failed",
                retryable=upload.status_code in _RETRYABLE_UPLOAD_STATUSES,
            )
        complete_path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        completed = self._signed_post(complete_path, body_value, binding)
        completed_value = _response_json(completed)
        if completed.status_code not in {200, 202} or completed_value.get("state") != "accepted":
            raise _control_failure(completed, completed_value)
        return _required_response_id(completed_value, "receipt_id")

    def send_loss(self, item: dict[str, Any]) -> str:
        body_value = {
            "source_contract": self.identity.source_contract,
            "schema_version": "1",
            "sequence_start": item["sequence_start"],
            "sequence_end": item["sequence_end"],
            "loss_reason": item["loss_reason"],
        }
        binding = CanonicalBinding(
            source_contract=self.identity.source_contract,
            schema_version="1",
            sequence_start=str(item["sequence_start"]),
            sequence_end=str(item["sequence_end"]),
        )
        response = self._signed_post("/v1/runtime-evidence/losses", body_value, binding)
        value = _response_json(response)
        if response.status_code not in {200, 201} or value.get("state") != "recorded":
            raise _control_failure(response, value)
        return _required_response_id(value, "receipt_id")

    def _signed_post(
        self,
        path: str,
        body_value: dict[str, Any],
        binding: CanonicalBinding,
    ) -> httpx.Response:
        body = canonical_json(body_value)
        body_sha256 = hashlib.sha256(body).hexdigest()
        signed_at = self._now().astimezone(UTC).replace(microsecond=0)
        expires_at = signed_at + timedelta(minutes=5)
        nonce = b64url_encode(secrets.token_bytes(32))
        unsigned = SensorAuthorization(
            sensor_id=self.identity.sensor_id,
            key_id=self.identity.key_id,
            signed_at=signed_at,
            expires_at=expires_at,
            nonce=nonce,
            signature=b"",
        )
        message = canonical_sensor_request(
            method="POST",
            path=path,
            authorization=unsigned,
            environment=self.identity.environment,
            body_sha256=body_sha256,
            binding=binding,
        )
        signature = b64url_encode(self.private_key.sign(message))
        authorization = (
            "Denali-Sensor-V1 "
            f"{self.identity.sensor_id}.{self.identity.key_id}."
            f"{int(signed_at.timestamp())}.{int(expires_at.timestamp())}.{nonce}.{signature}"
        )
        try:
            response = self._client.post(
                self.identity.api_origin + "/api" + path,
                headers={
                    "Authorization": authorization,
                    "Content-Type": "application/json",
                    "X-Denali-Content-SHA256": body_sha256,
                    "Cache-Control": "no-store",
                },
                content=body,
            )
        except httpx.HTTPError as error:
            raise SenderTransportError(
                "runtime_evidence_control_unavailable", retryable=True
            ) from error
        if len(response.content) > MAX_CONTROL_RESPONSE_BYTES:
            raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
        return response


def enroll_sender(
    store: SenderStateStore,
    *,
    api_origin: str,
    enrollment_token: str,
    source_contract: str,
    client: httpx.Client | None = None,
) -> SenderIdentity:
    """Consume a one-time enrollment token without persisting or returning it."""

    origin = normalize_api_origin(api_origin)
    if source_contract not in SOURCE_CONTRACTS:
        raise SenderStateError("runtime evidence source contract is invalid")
    try:
        if len(b64url_decode(enrollment_token)) != 32:
            raise ValueError
    except ValueError as error:
        raise SenderStateError("runtime evidence enrollment token is invalid") from error
    private_key = store.begin_enrollment()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    owns_client = client is None
    http = client or httpx.Client(
        follow_redirects=False,
        timeout=httpx.Timeout(DEFAULT_CONTROL_TIMEOUT_SECONDS),
    )
    try:
        response = http.post(
            origin + "/api/v1/runtime-evidence/sensors/enroll",
            headers={
                "Authorization": f"Denali-Enrollment-V1 {enrollment_token}",
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
            },
            content=canonical_json({"public_key": b64url_encode(public_key)}),
        )
    except httpx.HTTPError as error:
        raise SenderTransportError(
            "runtime_evidence_enrollment_unavailable", retryable=True
        ) from error
    finally:
        if owns_client:
            http.close()
    value = _response_json(response)
    if response.status_code != 201:
        raise _control_failure(response, value)
    if value.get("source_contract") != source_contract:
        raise SenderStateError("runtime evidence enrollment contract differs")
    identity = _parse_identity(
        {
            "version": IDENTITY_VERSION,
            "api_origin": origin,
            "sensor_id": value.get("sensor_id"),
            "key_id": value.get("key_id"),
            "environment": value.get("environment"),
            "source_contract": value.get("source_contract"),
            "sensor_epoch": value.get("sensor_epoch"),
            "expected_cadence_seconds": value.get("expected_cadence_seconds"),
            "public_key_fingerprint": value.get("public_key_fingerprint"),
        }
    )
    expected_fingerprint = hashlib.sha256(public_key).hexdigest()
    if identity.public_key_fingerprint != expected_fingerprint:
        raise SenderStateError("runtime evidence enrollment fingerprint differs")
    store.finish_enrollment(identity)
    return identity


class RuntimeEvidenceSpool:
    """A bounded, sequence-preserving local queue with durable loss accounting."""

    def __init__(
        self,
        store: SenderStateStore,
        *,
        max_batches: int = 128,
        max_bytes: int = 512 * 1024 * 1024,
    ):
        if not 1 <= max_batches <= 100_000:
            raise SenderStateError("runtime evidence batch buffer bound is invalid")
        if not 1 <= max_bytes <= 100 * 1024 * 1024 * 1024:
            raise SenderStateError("runtime evidence byte buffer bound is invalid")
        self.store = store
        self.max_batches = max_batches
        self.max_bytes = max_bytes

    @staticmethod
    def _require_archive_identity(identity: SenderIdentity) -> None:
        if identity.source_contract not in ARCHIVE_SOURCE_CONTRACTS:
            raise SenderStateError("runtime evidence archive sender contract is invalid")

    def enqueue(self, prepared: PreparedEvidenceArchive) -> EnqueueResult:
        if prepared.path.parent.resolve() != self.store.preparing_path.resolve():
            raise SenderStateError("prepared runtime evidence archive is outside the spool")
        if _SHA256.fullmatch(prepared.sha256) is None:
            raise SenderStateError("prepared runtime evidence digest is invalid")
        if prepared.size_bytes <= 0 or prepared.observed_ended_at < prepared.observed_started_at:
            raise SenderStateError("prepared runtime evidence metadata is invalid")
        with self.store.locked():
            identity, _private_key = self.store.load_identity()
            self._require_archive_identity(identity)
            checkpoint = self.store.load_checkpoint(identity)
            sequence = checkpoint["next_sequence"]
            checkpoint["next_sequence"] += 1
            current_bytes = sum(item["size_bytes"] for item in checkpoint["queue"])
            if (
                len(checkpoint["queue"]) >= self.max_batches
                or current_bytes + prepared.size_bytes > self.max_bytes
            ):
                _append_loss(
                    checkpoint,
                    sequence_start=sequence,
                    sequence_end=sequence,
                    loss_reason="buffer_overflow",
                )
                self.store.save_checkpoint(checkpoint, identity)
                prepared.path.unlink(missing_ok=True)
                return EnqueueResult("loss_recorded", sequence, sequence)
            archive_name = f"{sequence:020d}-{prepared.sha256}.zip"
            final_path = self.store.archives_path / archive_name
            if final_path.exists():
                raise SenderStateError("runtime evidence archive name already exists")
            os.replace(prepared.path, final_path)
            os.chmod(final_path, 0o600)
            _fsync_directory(self.store.archives_path)
            checkpoint["queue"].append(
                {
                    "sequence_start": sequence,
                    "sequence_end": sequence,
                    "archive_name": archive_name,
                    "batch_digest": prepared.sha256,
                    "size_bytes": prepared.size_bytes,
                    "observed_started_at": _format_time(prepared.observed_started_at),
                    "observed_ended_at": _format_time(prepared.observed_ended_at),
                    "attempts": 0,
                    "next_attempt_at": None,
                    "last_error": None,
                    "blocked": False,
                }
            )
            self.store.save_checkpoint(checkpoint, identity)
            return EnqueueResult("queued", sequence, sequence, prepared.sha256)

    def record_loss(
        self, *, sequence_start: int, sequence_end: int, loss_reason: str
    ) -> EnqueueResult:
        """Record a source-owned loss interval without manufacturing sequence allocation."""

        with self.store.locked():
            identity, _private_key = self.store.load_identity()
            self._require_archive_identity(identity)
            checkpoint = self.store.load_checkpoint(identity)
            if sequence_start != checkpoint["next_sequence"] or sequence_end < sequence_start:
                raise SenderStateError("runtime evidence loss interval is not the next sequence")
            checkpoint["next_sequence"] = sequence_end + 1
            _append_loss(
                checkpoint,
                sequence_start=sequence_start,
                sequence_end=sequence_end,
                loss_reason=loss_reason,
            )
            self.store.save_checkpoint(checkpoint, identity)
            return EnqueueResult("loss_recorded", sequence_start, sequence_end)

    def flush(
        self,
        *,
        max_items: int = 128,
        client: httpx.Client | None = None,
        now: datetime | None = None,
    ) -> FlushResult:
        if not 1 <= max_items <= MAX_FLUSH_ITEMS:
            raise SenderStateError("runtime evidence flush item bound is invalid")
        sent_evidence = 0
        sent_losses = 0
        error_code: str | None = None
        blocked = False
        retry_at: datetime | None = None
        current_time = (now or datetime.now(UTC)).astimezone(UTC)
        with self.store.locked():
            identity, private_key = self.store.load_identity()
            self._require_archive_identity(identity)
            checkpoint = self.store.load_checkpoint(identity)
            self._remove_orphan_archives(checkpoint)
            sensor = RuntimeEvidenceSensorClient(
                identity,
                private_key,
                client=client,
                now=lambda: current_time,
            )
            try:
                for _position in range(max_items):
                    event = _next_event(checkpoint)
                    if event is None:
                        break
                    kind, item = event
                    if item["blocked"]:
                        blocked = True
                        error_code = item["last_error"]
                        break
                    due_at = _optional_time(item["next_attempt_at"])
                    if due_at is not None and due_at > current_time:
                        retry_at = due_at
                        break
                    if kind == "evidence":
                        archive = self.store.archives_path / item["archive_name"]
                        if not _archive_matches(archive, item):
                            archive.unlink(missing_ok=True)
                            checkpoint["queue"].remove(item)
                            _append_loss(
                                checkpoint,
                                sequence_start=item["sequence_start"],
                                sequence_end=item["sequence_end"],
                                loss_reason="local_storage_unavailable",
                            )
                            self.store.save_checkpoint(checkpoint, identity)
                            continue
                    try:
                        if kind == "evidence":
                            sensor.send_archive(item, archive)
                            checkpoint["queue"].remove(item)
                            checkpoint["highest_acknowledged_sequence"] = max(
                                checkpoint["highest_acknowledged_sequence"],
                                item["sequence_end"],
                            )
                            self.store.save_checkpoint(checkpoint, identity)
                            archive.unlink(missing_ok=True)
                            sent_evidence += 1
                        else:
                            sensor.send_loss(item)
                            checkpoint["losses"].remove(item)
                            checkpoint["highest_acknowledged_sequence"] = max(
                                checkpoint["highest_acknowledged_sequence"],
                                item["sequence_end"],
                            )
                            self.store.save_checkpoint(checkpoint, identity)
                            sent_losses += 1
                    except SenderTransportError as error:
                        item["attempts"] += 1
                        item["last_error"] = error.code
                        item["blocked"] = not error.retryable
                        if error.retryable:
                            retry_at = current_time + _retry_delay(
                                item["attempts"], item["sequence_start"]
                            )
                            item["next_attempt_at"] = _format_time(retry_at)
                        else:
                            item["next_attempt_at"] = None
                            blocked = True
                        error_code = error.code
                        self.store.save_checkpoint(checkpoint, identity)
                        break
            finally:
                sensor.close()
            remaining_evidence = len(checkpoint["queue"])
            remaining_losses = len(checkpoint["losses"])
        return FlushResult(
            sent_evidence=sent_evidence,
            sent_losses=sent_losses,
            remaining_evidence=remaining_evidence,
            remaining_losses=remaining_losses,
            blocked=blocked,
            retry_at=retry_at,
            error_code=error_code,
        )

    def status(self) -> dict[str, Any]:
        with self.store.locked():
            identity, _private_key = self.store.load_identity()
            self._require_archive_identity(identity)
            checkpoint = self.store.load_checkpoint(identity)
            return {
                "sensor_id": identity.sensor_id,
                "environment": identity.environment,
                "source_contract": identity.source_contract,
                "sensor_epoch": identity.sensor_epoch,
                "next_sequence": checkpoint["next_sequence"],
                "highest_acknowledged_sequence": checkpoint[
                    "highest_acknowledged_sequence"
                ],
                "queued_evidence": len(checkpoint["queue"]),
                "queued_bytes": sum(item["size_bytes"] for item in checkpoint["queue"]),
                "pending_loss_ranges": len(checkpoint["losses"]),
                "blocked_items": sum(
                    bool(item["blocked"])
                    for item in (*checkpoint["queue"], *checkpoint["losses"])
                ),
            }

    def _remove_orphan_archives(self, checkpoint: dict[str, Any]) -> None:
        referenced = {item["archive_name"] for item in checkpoint["queue"]}
        for path in self.store.archives_path.iterdir():
            if path.name in referenced:
                continue
            if path.is_symlink() or not path.is_file():
                raise SenderStateError("runtime evidence spool contains an unsupported entry")
            path.unlink()
        _fsync_directory(self.store.archives_path)


def _identity_dict(identity: SenderIdentity) -> dict[str, Any]:
    return {
        "version": IDENTITY_VERSION,
        "api_origin": identity.api_origin,
        "sensor_id": identity.sensor_id,
        "key_id": identity.key_id,
        "environment": identity.environment,
        "source_contract": identity.source_contract,
        "sensor_epoch": identity.sensor_epoch,
        "expected_cadence_seconds": identity.expected_cadence_seconds,
        "public_key_fingerprint": identity.public_key_fingerprint,
    }


def _parse_identity(value: Any) -> SenderIdentity:
    expected = {
        "version",
        "api_origin",
        "sensor_id",
        "key_id",
        "environment",
        "source_contract",
        "sensor_epoch",
        "expected_cadence_seconds",
        "public_key_fingerprint",
    }
    if not isinstance(value, dict) or set(value) != expected or value.get("version") != 1:
        raise SenderStateError("runtime evidence sender identity is invalid")
    try:
        sensor_id = str(UUID(str(value["sensor_id"])))
        key_id = str(UUID(str(value["key_id"])))
    except ValueError as error:
        raise SenderStateError("runtime evidence sender identity is invalid") from error
    environment = value.get("environment")
    contract = value.get("source_contract")
    fingerprint = value.get("public_key_fingerprint")
    if (
        sensor_id != value["sensor_id"]
        or key_id != value["key_id"]
        or not isinstance(environment, str)
        or not 1 <= len(environment) <= 128
        or "\r" in environment
        or "\n" in environment
        or contract not in SOURCE_CONTRACTS
        or type(value.get("sensor_epoch")) is not int
        or value["sensor_epoch"] < 1
        or type(value.get("expected_cadence_seconds")) is not int
        or not 10 <= value["expected_cadence_seconds"] <= 86_400
        or not isinstance(fingerprint, str)
        or _SHA256.fullmatch(fingerprint) is None
    ):
        raise SenderStateError("runtime evidence sender identity is invalid")
    return SenderIdentity(
        api_origin=normalize_api_origin(str(value["api_origin"])),
        sensor_id=sensor_id,
        key_id=key_id,
        environment=environment,
        source_contract=contract,
        sensor_epoch=value["sensor_epoch"],
        expected_cadence_seconds=value["expected_cadence_seconds"],
        public_key_fingerprint=fingerprint,
    )


def _new_checkpoint(identity: SenderIdentity) -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "source_contract": identity.source_contract,
        "sensor_epoch": identity.sensor_epoch,
        "next_sequence": 1,
        "highest_acknowledged_sequence": 0,
        "queue": [],
        "losses": [],
    }


def _validate_checkpoint(value: Any, identity: SenderIdentity) -> None:
    fields = {
        "version",
        "source_contract",
        "sensor_epoch",
        "next_sequence",
        "highest_acknowledged_sequence",
        "queue",
        "losses",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value.get("version") != STATE_VERSION
        or value.get("source_contract") != identity.source_contract
        or value.get("sensor_epoch") != identity.sensor_epoch
        or type(value.get("next_sequence")) is not int
        or value["next_sequence"] < 1
        or type(value.get("highest_acknowledged_sequence")) is not int
        or not 0 <= value["highest_acknowledged_sequence"] < value["next_sequence"]
        or not isinstance(value.get("queue"), list)
        or not isinstance(value.get("losses"), list)
        or len(value["losses"]) > MAX_PENDING_LOSS_RANGES
    ):
        raise SenderStateError("runtime evidence sender checkpoint is invalid")
    intervals: list[tuple[int, int]] = []
    for item in value["queue"]:
        _validate_queue_item(item, value["next_sequence"])
        intervals.append((item["sequence_start"], item["sequence_end"]))
    for item in value["losses"]:
        _validate_loss_item(item, value["next_sequence"])
        intervals.append((item["sequence_start"], item["sequence_end"]))
    ordered = sorted(intervals)
    if any(left[1] >= right[0] for left, right in zip(ordered, ordered[1:], strict=False)):
        raise SenderStateError("runtime evidence sender checkpoint intervals overlap")


def _validate_retry_fields(item: dict[str, Any]) -> None:
    if (
        type(item.get("attempts")) is not int
        or item["attempts"] < 0
        or item.get("last_error") is not None
        and (
            not isinstance(item["last_error"], str)
            or _SAFE_ERROR_CODE.fullmatch(item["last_error"]) is None
        )
        or type(item.get("blocked")) is not bool
    ):
        raise SenderStateError("runtime evidence sender retry state is invalid")
    _optional_time(item.get("next_attempt_at"))


def _validate_queue_item(item: Any, next_sequence: int) -> None:
    fields = {
        "sequence_start",
        "sequence_end",
        "archive_name",
        "batch_digest",
        "size_bytes",
        "observed_started_at",
        "observed_ended_at",
        "attempts",
        "next_attempt_at",
        "last_error",
        "blocked",
    }
    if not isinstance(item, dict) or set(item) != fields:
        raise SenderStateError("runtime evidence sender queue item is invalid")
    start = item.get("sequence_start")
    end = item.get("sequence_end")
    digest = item.get("batch_digest")
    name = item.get("archive_name")
    if (
        type(start) is not int
        or type(end) is not int
        or not 1 <= start <= end < next_sequence
        or start != end
        or not isinstance(digest, str)
        or _SHA256.fullmatch(digest) is None
        or name != f"{start:020d}-{digest}.zip"
        or type(item.get("size_bytes")) is not int
        or item["size_bytes"] < 1
    ):
        raise SenderStateError("runtime evidence sender queue item is invalid")
    started = _required_time(item.get("observed_started_at"))
    ended = _required_time(item.get("observed_ended_at"))
    if ended < started:
        raise SenderStateError("runtime evidence sender observation interval is invalid")
    _validate_retry_fields(item)


def _validate_loss_item(item: Any, next_sequence: int) -> None:
    fields = {
        "sequence_start",
        "sequence_end",
        "loss_reason",
        "attempts",
        "next_attempt_at",
        "last_error",
        "blocked",
    }
    if not isinstance(item, dict) or set(item) != fields:
        raise SenderStateError("runtime evidence sender loss item is invalid")
    start = item.get("sequence_start")
    end = item.get("sequence_end")
    if (
        type(start) is not int
        or type(end) is not int
        or not 1 <= start <= end < next_sequence
        or item.get("loss_reason") not in RUNTIME_EVIDENCE_LOSS_REASONS
    ):
        raise SenderStateError("runtime evidence sender loss item is invalid")
    _validate_retry_fields(item)


def _append_loss(
    checkpoint: dict[str, Any],
    *,
    sequence_start: int,
    sequence_end: int,
    loss_reason: str,
) -> None:
    if loss_reason not in RUNTIME_EVIDENCE_LOSS_REASONS:
        raise SenderStateError("runtime evidence loss reason is invalid")
    losses = checkpoint["losses"]
    if (
        losses
        and losses[-1]["loss_reason"] == loss_reason
        and losses[-1]["sequence_end"] + 1 == sequence_start
        and losses[-1]["attempts"] == 0
    ):
        losses[-1]["sequence_end"] = sequence_end
        return
    if len(losses) >= MAX_PENDING_LOSS_RANGES:
        raise SenderStateError("runtime evidence sender loss ledger is full")
    losses.append(
        {
            "sequence_start": sequence_start,
            "sequence_end": sequence_end,
            "loss_reason": loss_reason,
            "attempts": 0,
            "next_attempt_at": None,
            "last_error": None,
            "blocked": False,
        }
    )


def _next_event(checkpoint: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    choices = [
        *(('evidence', item) for item in checkpoint["queue"]),
        *(('loss', item) for item in checkpoint["losses"]),
    ]
    return min(choices, key=lambda value: value[1]["sequence_start"]) if choices else None


def _retry_delay(attempts: int, sequence_start: int) -> timedelta:
    base = min(300, 2 ** min(attempts, 8))
    jitter_milliseconds = int(
        hashlib.sha256(f"{sequence_start}:{attempts}".encode()).hexdigest()[:4], 16
    ) % 1_000
    return timedelta(seconds=base, milliseconds=jitter_milliseconds)


def _archive_matches(path: Path, item: dict[str, Any]) -> bool:
    try:
        _require_private_path(path, directory=False)
        if path.stat().st_size != item["size_bytes"]:
            return False
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest() == item["batch_digest"]
    except (OSError, SenderStateError):
        return False


def _response_json(response: httpx.Response) -> dict[str, Any]:
    if len(response.content) > MAX_CONTROL_RESPONSE_BYTES:
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    try:
        value = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False) from error
    if not isinstance(value, dict):
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    return value


def _control_failure(response: httpx.Response, value: dict[str, Any]) -> SenderTransportError:
    raw_code = value.get("code")
    code = (
        raw_code
        if isinstance(raw_code, str) and _SAFE_ERROR_CODE.fullmatch(raw_code)
        else f"runtime_evidence_http_{response.status_code}"
    )
    return SenderTransportError(
        code,
        retryable=response.status_code in _RETRYABLE_CONTROL_STATUSES,
    )


def _required_response_id(value: dict[str, Any], field: str) -> str:
    raw = value.get(field)
    try:
        parsed = str(UUID(str(raw)))
    except ValueError as error:
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False) from error
    if parsed != raw:
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    return parsed


def _validate_upload_url(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 16_384:
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    parsed = urlsplit(value)
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (parsed.scheme != "https" and not (local and parsed.scheme == "http"))
    ):
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    return value


def _validate_upload_headers(value: Any, *, size_bytes: int, digest: str) -> dict[str, str]:
    expected_checksum = base64.b64encode(bytes.fromhex(digest)).decode("ascii")
    if (
        not isinstance(value, dict)
        or set(value) != _REQUIRED_UPLOAD_HEADERS
        or any(not isinstance(key, str) or not isinstance(item, str) for key, item in value.items())
        or value.get("Content-Type") != "application/zip"
        or value.get("Content-Length") != str(size_bytes)
        or value.get("Cache-Control") != "no-store"
        or value.get("x-amz-server-side-encryption") != "AES256"
        or value.get("x-amz-checksum-sha256") != expected_checksum
    ):
        raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
    return dict(value)


def _read_json_file(path: Path) -> Any:
    raw = _read_private_file(path, maximum_bytes=MAX_CHECKPOINT_BYTES)
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SenderStateError("runtime evidence sender state is invalid") from error


def _read_private_file(
    path: Path,
    *,
    expected_bytes: int | None = None,
    maximum_bytes: int | None = None,
) -> bytes:
    _require_private_path(path, directory=False)
    try:
        size = path.stat().st_size
        if expected_bytes is not None and size != expected_bytes:
            raise SenderStateError("runtime evidence sender private file has an invalid size")
        if maximum_bytes is not None and size > maximum_bytes:
            raise SenderStateError("runtime evidence sender state exceeds its bound")
        return path.read_bytes()
    except OSError as error:
        raise SenderStateError("runtime evidence sender state is unavailable") from error


def _require_private_path(path: Path, *, directory: bool) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise SenderStateError("runtime evidence sender state is unavailable") from error
    if stat.S_ISLNK(details.st_mode):
        raise SenderStateError("runtime evidence sender state may not use symlinks")
    if directory and not stat.S_ISDIR(details.st_mode):
        raise SenderStateError("runtime evidence sender state directory is invalid")
    if not directory and not stat.S_ISREG(details.st_mode):
        raise SenderStateError("runtime evidence sender state file is invalid")
    if details.st_mode & 0o077:
        raise SenderStateError("runtime evidence sender state permissions are too broad")


def _atomic_write(path: Path, raw: bytes, *, mode: int) -> None:
    temporary = path.parent / f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor = os.open(
        temporary,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
        _fsync_directory(path.parent)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _required_time(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise SenderStateError("runtime evidence sender timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise SenderStateError("runtime evidence sender timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise SenderStateError("runtime evidence sender timestamp lacks a timezone")
    return parsed.astimezone(UTC)


def _optional_time(value: Any) -> datetime | None:
    return None if value is None else _required_time(value)


def _format_time(value: datetime) -> str:
    if value.tzinfo is None:
        raise SenderStateError("runtime evidence sender timestamp lacks a timezone")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
