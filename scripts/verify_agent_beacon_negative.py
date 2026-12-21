#!/usr/bin/env python3
"""Run a one-shot development-only negative matrix for Agent Beacon uploads.

The verifier loads one already-enrolled disposable Agent Beacon sensor and uses
only Denali's fixed signed intent, presigned upload, and signed completion
routes.  It cannot select a tenant, target production, or accept an arbitrary
archive, URL, header, path, sequence, source contract, or payload.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import stat
import sys
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from denali.agent_beacon_profile import (
    AGENT_BEACON_EVENTS_NAME,
    AGENT_BEACON_MANIFEST_NAME,
)
from denali.agent_beacon_sender import (
    AgentBeaconSenderError,
    prepare_agent_beacon_archive,
)
from denali.runtime_evidence_protocol import (
    CanonicalBinding,
    SensorAuthorization,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_evidence_sender import (
    PreparedEvidenceArchive,
    SenderIdentity,
    SenderStateError,
    SenderStateStore,
    _required_response_id,
    _validate_upload_headers,
    _validate_upload_url,
    canonical_json,
    normalize_api_origin,
)

ACKNOWLEDGEMENT = "DEDICATED-AGENT-BEACON-NEGATIVE-SENSOR"
DEVELOPMENT_WEB_ORIGIN = "https://denali-dev.transilience.cloud"
INITIATE_PATH = "/v1/runtime-evidence/uploads"
HOSTILE_MEMBER = "prompt.txt"
HOSTILE_CANARY = b"DENALI_AGENT_BEACON_NEGATIVE_NON_ECHO_V1"
ONE_SHOT_MARKER = ".agent-beacon-negative-verifier-used"
MAX_HOSTILE_ARCHIVE_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 16 * 1024
SEQUENCE = 1

_PRODUCTION_MARKERS = frozenset({"production", "denali-prod", "denali-production"})
_DEPLOYMENT_ENVIRONMENT_KEYS = (
    "DENALI_DEPLOYMENT_ENVIRONMENT",
    "DENALI_DEPLOYMENT_APP",
    "DENALI_MODAL_APP_NAME",
    "MODAL_ENVIRONMENT",
    "VERCEL_ENV",
)
_SAFE_ERROR_CODES = frozenset(
    {
        "runtime_evidence_conflict",
        "runtime_evidence_upload_unavailable",
        "sensor_auth_failed",
    }
)
_JOB_STATES = frozenset({"queued", "running", "succeeded", "failed"})


class AgentBeaconNegativeVerifierError(RuntimeError):
    """A bounded failure containing no remote, signing, upload, or archive material."""

    def __init__(self, code: str, *, case: str | None = None):
        super().__init__(code)
        self.code = code
        self.case = case


class AgentBeaconNegativeVerifierRunError(AgentBeaconNegativeVerifierError):
    """A verifier failure paired with already-redacted partial evidence."""

    def __init__(
        self, error: AgentBeaconNegativeVerifierError, evidence: dict[str, Any]
    ):
        super().__init__(error.code, case=error.case)
        self.evidence = evidence


@dataclass(frozen=True, slots=True)
class HostileArchive:
    path: Path
    sha256: str
    size_bytes: int
    observed_started_at: datetime
    observed_ended_at: datetime


@dataclass(frozen=True, slots=True)
class CaseResult:
    name: str
    expected_statuses: tuple[int, ...]
    observed_statuses: tuple[int, ...]
    outcome: str


@dataclass(frozen=True, slots=True)
class _SignedRequest:
    path: str
    body: bytes
    headers: dict[str, str]


def _target_class(identity: SenderIdentity, values: Mapping[str, str]) -> str:
    if identity.source_contract != "agent_beacon":
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_contract_refused"
        )
    try:
        if (
            str(UUID(identity.sensor_id)) != identity.sensor_id
            or str(UUID(identity.key_id)) != identity.key_id
            or normalize_api_origin(identity.api_origin) != identity.api_origin
        ):
            raise ValueError
    except (ValueError, RuntimeError) as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_identity_refused"
        ) from error
    for key in _DEPLOYMENT_ENVIRONMENT_KEYS:
        if values.get(key, "").strip().lower() in _PRODUCTION_MARKERS:
            raise AgentBeaconNegativeVerifierError(
                "agent_beacon_negative_verifier_production_refused"
            )
    parsed = urlsplit(identity.api_origin)
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if local and parsed.scheme == "http" and identity.environment in {
        "denali-dev",
        "development",
        "local",
    }:
        return "local"
    if (
        identity.api_origin == DEVELOPMENT_WEB_ORIGIN
        and identity.environment == "denali-dev"
    ):
        return "development"
    raise AgentBeaconNegativeVerifierError(
        "agent_beacon_negative_verifier_target_refused"
    )


def _require_unused_state(store: SenderStateStore, identity: SenderIdentity) -> None:
    checkpoint = store.load_checkpoint(identity)
    expected = {
        "version": 1,
        "source_contract": "agent_beacon",
        "sensor_epoch": identity.sensor_epoch,
        "next_sequence": 1,
        "highest_acknowledged_sequence": 0,
        "queue": [],
        "losses": [],
    }
    if checkpoint != expected or any(store.archives_path.iterdir()) or any(
        store.preparing_path.iterdir()
    ):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_state_refused"
        )


def _create_one_shot_marker(store: SenderStateStore) -> None:
    path = store.root / ONE_SHOT_MARKER
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_already_used"
        ) from error
    try:
        os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        os.write(descriptor, b"used\n")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(store.root)


def _synthetic_event() -> dict[str, Any]:
    return {
        "timestamp": "2026-12-19T18:00:01Z",
        "sequence": 1,
        "vendor": "beacon",
        "product": "endpoint-agent",
        "schema_version": "1.0",
        "event": {
            "id": "eiger-negative-beacon-event-1",
            "kind": "agent_runtime",
            "action": "mcp.tool_invoked",
            "category": "tool",
            "fidelity": "observed",
        },
        "severity": "high",
        "endpoint": {"os": "linux", "agent_version": "1.3.61"},
        "harness": {
            "name": "claude_code",
            "version": "2.1.0",
            "collection_method": "hook",
        },
        "tool": {"name": "crm.lookup"},
        "mcp": {
            "server": "salesforce",
            "tool": "crm.lookup",
            "method": {"name": "tools/call"},
            "protocol": {"version": "2025-06-18"},
        },
        "server": {"address": "api.salesforce.com", "port": 443},
        "policy": {
            "id": "eiger-negative-policy-1",
            "decision": "denied",
            "enforcement": "enforce",
        },
    }


def build_hostile_archive(store: SenderStateStore) -> HostileArchive:
    """Build the sole fixed hostile archive without accepting source input."""

    store.prepare()
    source_path = store.root / ".agent-beacon-negative-source.jsonl"
    descriptor = -1
    prepared: PreparedEvidenceArchive | None = None
    try:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(source_path, flags, 0o600)
        os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        raw = canonical_json(_synthetic_event()) + b"\n"
        os.write(descriptor, raw)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        projected = prepare_agent_beacon_archive(source_path, store)
        prepared = projected.archive
        info = zipfile.ZipInfo(HOSTILE_MEMBER, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o600 << 16
        with zipfile.ZipFile(
            prepared.path,
            mode="a",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
            allowZip64=False,
        ) as archive:
            archive.writestr(info, HOSTILE_CANARY)
        os.chmod(prepared.path, 0o600)
        with zipfile.ZipFile(prepared.path, mode="r") as archive:
            names = archive.namelist()
        if names != [AGENT_BEACON_MANIFEST_NAME, AGENT_BEACON_EVENTS_NAME, HOSTILE_MEMBER]:
            raise AgentBeaconNegativeVerifierError(
                "agent_beacon_negative_verifier_archive_refused"
            )
        raw = _read_private_archive(prepared.path)
        size = len(raw)
        digest = hashlib.sha256(raw).hexdigest()
        return HostileArchive(
            path=prepared.path,
            sha256=digest,
            size_bytes=size,
            observed_started_at=prepared.observed_started_at,
            observed_ended_at=prepared.observed_ended_at,
        )
    except AgentBeaconNegativeVerifierError:
        if prepared is not None:
            prepared.path.unlink(missing_ok=True)
        raise
    except (AgentBeaconSenderError, OSError, ValueError, zipfile.BadZipFile) as error:
        if prepared is not None:
            prepared.path.unlink(missing_ok=True)
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_archive_refused"
        ) from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        source_path.unlink(missing_ok=True)
        _fsync_directory(store.root)


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _upload_body(
    archive: HostileArchive, *, source_contract: str = "agent_beacon"
) -> dict[str, Any]:
    return {
        "source_contract": source_contract,
        "schema_version": "1",
        "content_type": "application/zip",
        "expected_bytes": archive.size_bytes,
        "batch_digest": archive.sha256,
        "sequence_start": SEQUENCE,
        "sequence_end": SEQUENCE,
        "observed_started_at": _format_time(archive.observed_started_at),
        "observed_ended_at": _format_time(archive.observed_ended_at),
    }


def _binding(value: Mapping[str, Any]) -> CanonicalBinding:
    return CanonicalBinding(
        source_contract=str(value["source_contract"]),
        schema_version=str(value["schema_version"]),
        sequence_start=str(value["sequence_start"]),
        sequence_end=str(value["sequence_end"]),
        object_sha256=str(value["batch_digest"]),
    )


def _signed_request(
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    path: str,
    body_value: Mapping[str, Any],
    binding: CanonicalBinding,
    now: datetime,
    nonce: bytes,
    canonical_environment: str | None = None,
    claimed_body_sha256: str | None = None,
    transmitted_body: bytes | None = None,
    tamper_signature: bool = False,
    expired: bool = False,
) -> _SignedRequest:
    if len(nonce) != 32:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_nonce_failed"
        )
    body = canonical_json(dict(body_value))
    sent_body = body if transmitted_body is None else transmitted_body
    body_sha256 = claimed_body_sha256 or hashlib.sha256(body).hexdigest()
    signed_at = now.astimezone(UTC).replace(microsecond=0)
    if expired:
        signed_at -= timedelta(minutes=10)
    expires_at = signed_at + timedelta(minutes=5)
    encoded_nonce = b64url_encode(nonce)
    unsigned = SensorAuthorization(
        sensor_id=identity.sensor_id,
        key_id=identity.key_id,
        signed_at=signed_at,
        expires_at=expires_at,
        nonce=encoded_nonce,
        signature=b"",
    )
    message = canonical_sensor_request(
        method="POST",
        path=path,
        authorization=unsigned,
        environment=canonical_environment or identity.environment,
        body_sha256=body_sha256,
        binding=binding,
    )
    signature = bytearray(private_key.sign(message))
    if tamper_signature:
        signature[0] ^= 1
    authorization = (
        "Denali-Sensor-V1 "
        f"{identity.sensor_id}.{identity.key_id}."
        f"{int(signed_at.timestamp())}.{int(expires_at.timestamp())}."
        f"{encoded_nonce}.{b64url_encode(bytes(signature))}"
    )
    return _SignedRequest(
        path=path,
        body=sent_body,
        headers={
            "Authorization": authorization,
            "Cache-Control": "no-store",
            "Content-Type": "application/json",
            "X-Denali-Content-SHA256": body_sha256,
        },
    )


def _response_json(response: httpx.Response) -> dict[str, Any]:
    if len(response.content) > MAX_RESPONSE_BYTES or HOSTILE_CANARY in response.content:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        )
    try:
        value = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        ) from error
    if not isinstance(value, dict):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        )
    return value


def _require_api_response(response: httpx.Response, status: int) -> dict[str, Any]:
    if response.status_code != status or response.headers.get("cache-control") != "no-store":
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )
    return _response_json(response)


def _require_error(response: httpx.Response, status: int, code: str) -> None:
    value = _require_api_response(response, status)
    if set(value) != {"code"} or value.get("code") != code or code not in _SAFE_ERROR_CODES:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )
    if {"x-denali-receipt-id", "x-denali-job-id"}.intersection(response.headers):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )


def _parse_initiation(
    response: httpx.Response, archive: HostileArchive
) -> tuple[str, str, dict[str, str]]:
    value = _require_api_response(response, 201)
    if set(value) != {
        "state",
        "intent_id",
        "expires_at",
        "upload_url",
        "required_headers",
        "replayed",
    } or value.get("state") != "staging" or value.get("replayed") is not False:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )
    try:
        intent_id = _required_response_id(value, "intent_id")
        upload_url = _validate_upload_url(value.get("upload_url"))
        headers = _validate_upload_headers(
            value.get("required_headers"),
            size_bytes=archive.size_bytes,
            digest=archive.sha256,
        )
        expires_at = datetime.fromisoformat(str(value["expires_at"]).replace("Z", "+00:00"))
    except (ValueError, RuntimeError) as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        ) from error
    if expires_at.tzinfo is None:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        )
    return intent_id, upload_url, headers


def _parse_completion(
    response: httpx.Response,
    *,
    status: int,
    replayed: bool,
    job_states: frozenset[str],
    expected_ids: tuple[str, str] | None = None,
) -> tuple[str, str]:
    value = _require_api_response(response, status)
    if set(value) != {
        "state",
        "receipt_id",
        "job_id",
        "job_state",
        "duplicate",
        "replayed",
    }:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )
    try:
        receipt_id = _required_response_id(value, "receipt_id")
        job_id = _required_response_id(value, "job_id")
    except RuntimeError as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_response_refused"
        ) from error
    if (
        value.get("state") != "accepted"
        or value.get("job_state") not in job_states
        or value.get("duplicate") is not False
        or value.get("replayed") is not replayed
        or expected_ids is not None
        and (receipt_id, job_id) != expected_ids
    ):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )
    return receipt_id, job_id


def _read_private_archive(
    path: Path,
    *,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
) -> bytes:
    try:
        details = path.lstat()
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_mode & 0o077
            or not 1 <= details.st_size <= MAX_HOSTILE_ARCHIVE_BYTES
            or expected_size is not None
            and details.st_size != expected_size
        ):
            raise ValueError
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (details.st_dev, details.st_ino)
                or opened.st_mode & 0o077
                or opened.st_size != details.st_size
            ):
                raise ValueError
            raw = stream.read(MAX_HOSTILE_ARCHIVE_BYTES + 1)
        if (
            len(raw) != details.st_size
            or expected_sha256 is not None
            and hashlib.sha256(raw).hexdigest() != expected_sha256
        ):
            raise ValueError
        return raw
    except (OSError, ValueError) as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_archive_refused"
        ) from error


def _read_hostile_archive(archive: HostileArchive) -> bytes:
    return _read_private_archive(
        archive.path,
        expected_size=archive.size_bytes,
        expected_sha256=archive.sha256,
    )


def _evidence(
    identity: SenderIdentity,
    target_class: str,
    observed_at: datetime,
    results: list[CaseResult],
    *,
    passed: bool,
    receipt_id: str | None,
    job_id: str | None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "version": 1,
        "run_id": str(uuid4()),
        "observed_at": observed_at.isoformat().replace("+00:00", "Z"),
        "target_class": target_class,
        "environment": identity.environment,
        "source_contract": identity.source_contract,
        "sensor_id": identity.sensor_id,
        "sensor_epoch": identity.sensor_epoch,
        "verification_scope": "development_receiver_transport",
        "worker_observed": False,
        "cleanup_observed": False,
        "passed": passed,
        "cases": [asdict(result) for result in results],
        "acceptance_claim": "none",
    }
    if receipt_id is not None and job_id is not None:
        value["receipt_id"] = receipt_id
        value["job_id"] = job_id
    return value


def run_verifier(
    store: SenderStateStore,
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    expected_sensor_id: str,
    acknowledgement: str,
    client: httpx.Client,
    values: Mapping[str, str] | None = None,
    now: datetime | None = None,
    nonce_factory: Callable[[], bytes] | None = None,
) -> dict[str, Any]:
    """Run the closed matrix and return only redacted operator evidence."""

    target_class = _target_class(identity, os.environ if values is None else values)
    if expected_sensor_id != identity.sensor_id:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_sensor_refused"
        )
    if acknowledgement != ACKNOWLEDGEMENT:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_acknowledgement_required"
        )
    _require_unused_state(store, identity)
    _create_one_shot_marker(store)
    observed_at = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    next_nonce = nonce_factory or (lambda: secrets.token_bytes(32))
    results: list[CaseResult] = []
    receipt_id: str | None = None
    job_id: str | None = None
    archive: HostileArchive | None = None

    def perform(
        name: str,
        expected_statuses: tuple[int, ...],
        operation: Callable[[], httpx.Response],
        validator: Callable[[httpx.Response], Any],
    ) -> Any:
        statuses: list[int] = []
        try:
            response = operation()
            statuses.append(response.status_code)
            value = validator(response)
        except (httpx.HTTPError, OSError) as error:
            results.append(CaseResult(name, expected_statuses, tuple(statuses), "transport_failed"))
            failure = AgentBeaconNegativeVerifierError(
                "agent_beacon_negative_verifier_transport_failed", case=name
            )
            raise AgentBeaconNegativeVerifierRunError(
                failure,
                _evidence(
                    identity,
                    target_class,
                    observed_at,
                    results,
                    passed=False,
                    receipt_id=receipt_id,
                    job_id=job_id,
                ),
            ) from error
        except AgentBeaconNegativeVerifierError as error:
            results.append(CaseResult(name, expected_statuses, tuple(statuses), "failed"))
            failure = AgentBeaconNegativeVerifierError(error.code, case=name)
            raise AgentBeaconNegativeVerifierRunError(
                failure,
                _evidence(
                    identity,
                    target_class,
                    observed_at,
                    results,
                    passed=False,
                    receipt_id=receipt_id,
                    job_id=job_id,
                ),
            ) from error
        results.append(CaseResult(name, expected_statuses, tuple(statuses), "passed"))
        return value

    def post(request: _SignedRequest) -> httpx.Response:
        return client.post(
            identity.api_origin + "/api" + request.path,
            headers=request.headers,
            content=request.body,
        )

    try:
        archive = build_hostile_archive(store)
        valid_body = _upload_body(archive)
        valid_binding = _binding(valid_body)

        tampered = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
            tamper_signature=True,
        )
        perform(
            "tampered_initiation_signature",
            (401,),
            lambda: post(tampered),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        expired = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
            expired=True,
        )
        perform(
            "expired_initiation_signature",
            (401,),
            lambda: post(expired),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        wrong_environment = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
            canonical_environment="denali-negative-mismatch",
        )
        perform(
            "wrong_environment_binding",
            (401,),
            lambda: post(wrong_environment),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        wrong_source_body = _upload_body(archive, source_contract="runtime_sensor")
        wrong_source = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=wrong_source_body,
            binding=_binding(wrong_source_body),
            now=observed_at,
            nonce=next_nonce(),
        )
        perform(
            "wrong_source_binding",
            (401,),
            lambda: post(wrong_source),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        canonical_body = canonical_json(valid_body)
        digest_mismatch = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
            claimed_body_sha256=hashlib.sha256(canonical_body).hexdigest(),
            transmitted_body=canonical_body + b" ",
        )
        perform(
            "initiation_body_digest_mismatch",
            (401,),
            lambda: post(digest_mismatch),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        valid_initiation = _signed_request(
            identity,
            private_key,
            path=INITIATE_PATH,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
        )
        intent_id, upload_url, required_headers = perform(
            "valid_initiation",
            (201,),
            lambda: post(valid_initiation),
            lambda response: _parse_initiation(response, archive),
        )
        perform(
            "same_nonce_initiation_replay",
            (401,),
            lambda: post(valid_initiation),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        completion_path = f"{INITIATE_PATH}/{intent_id}/complete"
        completion_before_upload = _signed_request(
            identity,
            private_key,
            path=completion_path,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
        )
        perform(
            "completion_before_upload",
            (409,),
            lambda: post(completion_before_upload),
            lambda response: _require_error(
                response, 409, "runtime_evidence_upload_unavailable"
            ),
        )

        archive_bytes = _read_hostile_archive(archive)
        perform(
            "hostile_archive_upload",
            (200, 201, 204),
            lambda: client.put(
                upload_url,
                headers=required_headers,
                content=archive_bytes,
                timeout=httpx.Timeout(120.0),
            ),
            _require_upload_success,
        )

        altered_body = dict(valid_body)
        altered_body["observed_ended_at"] = "2026-12-19T18:00:02.000000Z"
        altered_completion = _signed_request(
            identity,
            private_key,
            path=completion_path,
            body_value=altered_body,
            binding=_binding(altered_body),
            now=observed_at,
            nonce=next_nonce(),
        )
        perform(
            "altered_completion_body",
            (409,),
            lambda: post(altered_completion),
            lambda response: _require_error(response, 409, "runtime_evidence_conflict"),
        )

        valid_completion = _signed_request(
            identity,
            private_key,
            path=completion_path,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
        )
        receipt_id, job_id = perform(
            "valid_completion",
            (202,),
            lambda: post(valid_completion),
            lambda response: _parse_completion(
                response,
                status=202,
                replayed=False,
                job_states=frozenset({"queued"}),
            ),
        )
        perform(
            "same_nonce_completion_replay",
            (401,),
            lambda: post(valid_completion),
            lambda response: _require_error(response, 401, "sensor_auth_failed"),
        )

        fresh_completion = _signed_request(
            identity,
            private_key,
            path=completion_path,
            body_value=valid_body,
            binding=valid_binding,
            now=observed_at,
            nonce=next_nonce(),
        )
        perform(
            "fresh_nonce_completion_replay",
            (200,),
            lambda: post(fresh_completion),
            lambda response: _parse_completion(
                response,
                status=200,
                replayed=True,
                job_states=_JOB_STATES,
                expected_ids=(receipt_id, job_id),
            ),
        )
        return _evidence(
            identity,
            target_class,
            observed_at,
            results,
            passed=True,
            receipt_id=receipt_id,
            job_id=job_id,
        )
    finally:
        if archive is not None:
            archive.path.unlink(missing_ok=True)
            _fsync_directory(store.preparing_path)


def _require_upload_success(response: httpx.Response) -> None:
    if (
        len(response.content) > MAX_RESPONSE_BYTES
        or HOSTILE_CANARY in response.content
        or response.status_code not in {200, 201, 204}
    ):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_case_failed"
        )


def _private_parent(path: Path, state_root: Path) -> tuple[Path, Path]:
    root = state_root.expanduser().absolute()
    candidate = path.expanduser().absolute()
    try:
        root_resolved = root.resolve(strict=True)
        parent_resolved = candidate.parent.resolve(strict=True)
        details = candidate.parent.lstat()
    except OSError as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_evidence_parent_refused"
        ) from error
    if (
        parent_resolved != root_resolved
        or stat.S_ISLNK(details.st_mode)
        or not stat.S_ISDIR(details.st_mode)
        or details.st_mode & 0o077
    ):
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_evidence_parent_refused"
        )
    return candidate, candidate.parent


def write_evidence(path: Path, evidence: Mapping[str, Any], *, state_root: Path) -> None:
    """Create one owner-only redacted file beneath the private sender state."""

    candidate, parent = _private_parent(path, state_root)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(candidate, flags, 0o600)
    except OSError as error:
        raise AgentBeaconNegativeVerifierError(
            "agent_beacon_negative_verifier_evidence_file_refused"
        ) from error
    try:
        os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        raw = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii") + b"\n"
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    _fsync_directory(parent)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--expected-sensor-id", required=True)
    parser.add_argument("--evidence-out", type=Path, required=True)
    parser.add_argument("--acknowledge", required=True, metavar=ACKNOWLEDGEMENT)
    return parser


def main(arguments: list[str] | None = None) -> int:
    options = _parser().parse_args(arguments)
    store = SenderStateStore(options.state_dir)
    try:
        if options.evidence_out.expanduser().absolute().exists():
            raise AgentBeaconNegativeVerifierError(
                "agent_beacon_negative_verifier_evidence_file_refused"
            )
        _private_parent(options.evidence_out, store.root)
        identity, private_key = store.load_identity()
        with httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(15.0),
        ) as client:
            try:
                evidence = run_verifier(
                    store,
                    identity,
                    private_key,
                    expected_sensor_id=options.expected_sensor_id,
                    acknowledgement=options.acknowledge,
                    client=client,
                )
            except AgentBeaconNegativeVerifierRunError as error:
                write_evidence(
                    options.evidence_out,
                    error.evidence,
                    state_root=store.root,
                )
                raise
        write_evidence(options.evidence_out, evidence, state_root=store.root)
    except AgentBeaconNegativeVerifierError as error:
        label = error.case or "preflight"
        print(f"{label}: {error.code}", file=sys.stderr)
        return 2
    except (OSError, SenderStateError, AgentBeaconSenderError):
        print(
            "preflight: agent_beacon_negative_verifier_state_refused",
            file=sys.stderr,
        )
        return 2
    print("agent_beacon_negative_verifier_passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
