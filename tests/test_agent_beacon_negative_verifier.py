from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from test_runtime_evidence_api import (
    KEY_ID,
    PRIVATE_KEY,
    PUBLIC_KEY,
    SENSOR_ID,
    RuntimeRepository,
    _client,
)
from test_runtime_evidence_workers import MemoryObjectStore, MemoryRepository

from denali.api.runtime_evidence_worker import (
    run_durable_runtime_evidence_cleanup_job,
    run_durable_runtime_evidence_job,
)
from denali.runtime_evidence_sender import (
    SenderIdentity,
    SenderStateStore,
)

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "agent_beacon_negative_verifier_under_test",
    ROOT / "scripts/verify_agent_beacon_negative.py",
)
assert SPEC and SPEC.loader
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)


def _identity(
    *,
    api_origin: str = "http://localhost:8000",
    environment: str = "denali-dev",
    source_contract: str = "agent_beacon",
) -> SenderIdentity:
    return SenderIdentity(
        api_origin=api_origin,
        sensor_id=SENSOR_ID,
        key_id=KEY_ID,
        environment=environment,
        source_contract=source_contract,
        sensor_epoch=1,
        expected_cadence_seconds=60,
        public_key_fingerprint=hashlib.sha256(PUBLIC_KEY).hexdigest(),
    )


def _enrolled_store(tmp_path: Path, identity: SenderIdentity | None = None) -> SenderStateStore:
    selected = identity or _identity()
    store = SenderStateStore(tmp_path / "agent-beacon-negative-state")
    store.prepare()
    raw_key = PRIVATE_KEY.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    store.pending_key_path.write_bytes(raw_key)
    store.pending_key_path.chmod(0o600)
    store.finish_enrollment(selected)
    return store


class DevelopmentRuntimeRepository(RuntimeRepository):
    def _context(self) -> dict[str, Any]:
        value = super()._context()
        value["environment"] = "denali-dev"
        return value


class StrictRuntimeStore:
    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []
        self.uploaded: bytes | None = None

    def create_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.created.append(kwargs)
        checksum = base64.b64encode(bytes.fromhex(kwargs["sha256_hex"])).decode("ascii")
        return {
            "url": "https://private-upload.example/presigned",
            "headers": {
                "Content-Type": kwargs["content_type"],
                "Content-Length": str(kwargs["size_bytes"]),
                "Cache-Control": "no-store",
                "x-amz-server-side-encryption": "AES256",
                "x-amz-checksum-sha256": checksum,
            },
        }

    def inspect_upload(self, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        if self.uploaded is None or not self.created:
            raise RuntimeError("object is not available")
        created = self.created[-1]
        assert len(self.uploaded) == created["size_bytes"]
        assert hashlib.sha256(self.uploaded).hexdigest() == created["sha256_hex"]
        return {
            "size_bytes": len(self.uploaded),
            "sha256": hashlib.sha256(self.uploaded).hexdigest(),
        }


def _transport(api: Any, store: StrictRuntimeStore) -> httpx.MockTransport:
    def forward(request: httpx.Request) -> httpx.Response:
        if request.url.host == "private-upload.example":
            assert request.method == "PUT"
            assert len(store.created) == 1
            created = store.created[0]
            expected_checksum = base64.b64encode(
                bytes.fromhex(created["sha256_hex"])
            ).decode("ascii")
            assert request.headers["content-type"] == "application/zip"
            assert request.headers["content-length"] == str(created["size_bytes"])
            assert request.headers["cache-control"] == "no-store"
            assert request.headers["x-amz-server-side-encryption"] == "AES256"
            assert request.headers["x-amz-checksum-sha256"] == expected_checksum
            store.uploaded = request.content
            return httpx.Response(200, request=request, content=b"")
        path = request.url.path.removeprefix("/api")
        response = api.request(
            request.method,
            path,
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            response.status_code,
            request=request,
            headers=dict(response.headers),
            content=response.content,
        )

    return httpx.MockTransport(forward)


def test_fixed_negative_matrix_reaches_real_receiver_without_echo(
    tmp_path: Path,
) -> None:
    identity = _identity()
    sender_store = _enrolled_store(tmp_path, identity)
    repository = DevelopmentRuntimeRepository(source_contract="agent_beacon")
    object_store = StrictRuntimeStore()
    nonce_values = iter(bytes([value]) * 32 for value in range(1, 32))

    with _client(repository, object_store) as api, httpx.Client(
        transport=_transport(api, object_store),
        follow_redirects=False,
        timeout=httpx.Timeout(15.0),
    ) as client:
        evidence = verifier.run_verifier(
            sender_store,
            identity,
            PRIVATE_KEY,
            expected_sensor_id=SENSOR_ID,
            acknowledgement=verifier.ACKNOWLEDGEMENT,
            client=client,
            values={},
            now=datetime.now(UTC),
            nonce_factory=lambda: next(nonce_values),
        )

    assert evidence["passed"] is True
    assert evidence["target_class"] == "local"
    assert evidence["verification_scope"] == "development_receiver_transport"
    assert evidence["worker_observed"] is False
    assert evidence["cleanup_observed"] is False
    assert evidence["acceptance_claim"] == "none"
    assert [case["name"] for case in evidence["cases"]] == [
        "tampered_initiation_signature",
        "expired_initiation_signature",
        "wrong_environment_binding",
        "wrong_source_binding",
        "initiation_body_digest_mismatch",
        "valid_initiation",
        "same_nonce_initiation_replay",
        "completion_before_upload",
        "hostile_archive_upload",
        "altered_completion_body",
        "valid_completion",
        "same_nonce_completion_replay",
        "fresh_nonce_completion_replay",
    ]
    assert all(case["outcome"] == "passed" for case in evidence["cases"])
    assert len(repository.intents) == len(repository.accepted) == 1
    assert len(object_store.created) == 1
    assert object_store.uploaded is not None
    with zipfile.ZipFile(io.BytesIO(object_store.uploaded)) as archive:
        assert archive.read(verifier.HOSTILE_MEMBER) == verifier.HOSTILE_CANARY
    serialized = json.dumps(evidence)
    assert verifier.HOSTILE_CANARY.decode("ascii") not in serialized
    for prohibited in (
        "Authorization",
        "Denali-Sensor-V1",
        '"signature":',
        '"nonce":',
        "private_key",
        "presigned",
        "required_headers",
        "prompt.txt",
    ):
        assert prohibited not in serialized
    assert (sender_store.root / verifier.ONE_SHOT_MARKER).read_text() == "used\n"
    assert list(sender_store.preparing_path.iterdir()) == []


def test_fixed_hostile_archive_is_terminal_privacy_failure_and_cleanup(
    tmp_path: Path,
) -> None:
    store = SenderStateStore(tmp_path / "archive-state")
    archive = verifier.build_hostile_archive(store)
    body = archive.path.read_bytes()
    archive.path.unlink()
    repository = MemoryRepository(body, source_contract="agent_beacon")
    repository.job["source_observed_started_at"] = archive.observed_started_at
    repository.job["source_observed_ended_at"] = archive.observed_ended_at
    object_store = MemoryObjectStore(body)

    assert run_durable_runtime_evidence_job(
        repository,
        object_store,
        "job-1",
        max_attempts=1,
    ) is None
    assert repository.job["state"] == "failed"
    assert repository.failures == [("privacy_boundary_violation", False)]
    assert repository.inventory == repository.activities == repository.findings == []
    assert repository.cleanup["state"] == "queued"

    run_durable_runtime_evidence_cleanup_job(repository, object_store, "cleanup-1")
    assert object_store.deleted == [repository.job["object_key"]]
    assert repository.cleanup["state"] == "succeeded"


@pytest.mark.parametrize(
    ("identity", "values", "code"),
    [
        (
            _identity(
                api_origin="https://denali.transilience.cloud",
                environment="denali-prod",
            ),
            {},
            "agent_beacon_negative_verifier_target_refused",
        ),
        (
            _identity(
                api_origin="https://denali-dev.transilience.cloud",
                environment="eiger-isolated",
            ),
            {},
            "agent_beacon_negative_verifier_target_refused",
        ),
        (
            _identity(),
            {"DENALI_DEPLOYMENT_ENVIRONMENT": "production"},
            "agent_beacon_negative_verifier_production_refused",
        ),
        (
            _identity(source_contract="runtime_sensor"),
            {},
            "agent_beacon_negative_verifier_contract_refused",
        ),
        (
            _identity(api_origin="http://user:password@localhost:8000"),
            {},
            "agent_beacon_negative_verifier_identity_refused",
        ),
    ],
)
def test_preflight_refuses_unsafe_target_before_network(
    tmp_path: Path,
    identity: SenderIdentity,
    values: dict[str, str],
    code: str,
) -> None:
    requests: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500, request=request)

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        with pytest.raises(verifier.AgentBeaconNegativeVerifierError, match=code):
            verifier.run_verifier(
                _enrolled_store(tmp_path),
                identity,
                PRIVATE_KEY,
                expected_sensor_id=SENSOR_ID,
                acknowledgement=verifier.ACKNOWLEDGEMENT,
                client=client,
                values=values,
            )
    assert requests == []


@pytest.mark.parametrize(
    ("expected_sensor_id", "acknowledgement", "code"),
    [
        (
            "33333333-3333-4333-8333-333333333333",
            verifier.ACKNOWLEDGEMENT,
            "agent_beacon_negative_verifier_sensor_refused",
        ),
        (
            SENSOR_ID,
            "not-the-required-phrase",
            "agent_beacon_negative_verifier_acknowledgement_required",
        ),
    ],
)
def test_preflight_requires_exact_sensor_and_acknowledgement(
    tmp_path: Path,
    expected_sensor_id: str,
    acknowledgement: str,
    code: str,
) -> None:
    requests: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500, request=request)

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        with pytest.raises(verifier.AgentBeaconNegativeVerifierError, match=code):
            verifier.run_verifier(
                _enrolled_store(tmp_path),
                _identity(),
                PRIVATE_KEY,
                expected_sensor_id=expected_sensor_id,
                acknowledgement=acknowledgement,
                client=client,
                values={},
            )
    assert requests == []


@pytest.mark.parametrize("dirty", ["checkpoint", "archive", "preparing", "marker"])
def test_preflight_requires_a_new_dedicated_state_before_network(
    tmp_path: Path,
    dirty: str,
) -> None:
    store = _enrolled_store(tmp_path)
    if dirty == "checkpoint":
        checkpoint = store.load_checkpoint(_identity())
        checkpoint["next_sequence"] = 2
        checkpoint["highest_acknowledged_sequence"] = 1
        store.save_checkpoint(checkpoint, _identity())
        expected = "agent_beacon_negative_verifier_state_refused"
    elif dirty == "archive":
        (store.archives_path / "queued.zip").write_bytes(b"queued")
        expected = "agent_beacon_negative_verifier_state_refused"
    elif dirty == "preparing":
        (store.preparing_path / "preparing.zip").write_bytes(b"preparing")
        expected = "agent_beacon_negative_verifier_state_refused"
    else:
        (store.root / verifier.ONE_SHOT_MARKER).write_text("used\n")
        os.chmod(store.root / verifier.ONE_SHOT_MARKER, 0o600)
        expected = "agent_beacon_negative_verifier_already_used"
    requests: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500, request=request)

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        with pytest.raises(verifier.AgentBeaconNegativeVerifierError, match=expected):
            verifier.run_verifier(
                store,
                _identity(),
                PRIVATE_KEY,
                expected_sensor_id=SENSOR_ID,
                acknowledgement=verifier.ACKNOWLEDGEMENT,
                client=client,
                values={},
            )
    assert requests == []


def test_owner_only_evidence_is_beneath_state_and_never_overwritten(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path)
    evidence_path = store.root / "negative-evidence.json"
    evidence = {
        "version": 1,
        "passed": False,
        "cases": [{"name": "safe_case", "outcome": "failed"}],
    }
    verifier.write_evidence(evidence_path, evidence, state_root=store.root)

    assert stat.S_IMODE(evidence_path.stat().st_mode) == 0o600
    assert json.loads(evidence_path.read_text()) == evidence
    with pytest.raises(
        verifier.AgentBeaconNegativeVerifierError,
        match="agent_beacon_negative_verifier_evidence_file_refused",
    ):
        verifier.write_evidence(evidence_path, evidence, state_root=store.root)
    with pytest.raises(
        verifier.AgentBeaconNegativeVerifierError,
        match="agent_beacon_negative_verifier_evidence_parent_refused",
    ):
        verifier.write_evidence(
            tmp_path / "outside.json",
            evidence,
            state_root=store.root,
        )
    nested = store.root / "nested"
    nested.mkdir(mode=0o700)
    with pytest.raises(
        verifier.AgentBeaconNegativeVerifierError,
        match="agent_beacon_negative_verifier_evidence_parent_refused",
    ):
        verifier.write_evidence(
            nested / "nested.json",
            evidence,
            state_root=store.root,
        )


@pytest.mark.parametrize("status", [202, 206, 299])
def test_upload_accepts_only_the_fixed_success_statuses(status: int) -> None:
    response = httpx.Response(status, content=b"")
    with pytest.raises(
        verifier.AgentBeaconNegativeVerifierError,
        match="agent_beacon_negative_verifier_case_failed",
    ):
        verifier._require_upload_success(response)


def test_first_discrepancy_stops_with_redacted_partial_evidence(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path)
    requests: list[httpx.Request] = []

    def invalid_success(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            request=request,
            headers={"Cache-Control": "no-store"},
            json={"unexpected": verifier.HOSTILE_CANARY.decode("ascii")},
        )

    with httpx.Client(transport=httpx.MockTransport(invalid_success)) as client:
        with pytest.raises(verifier.AgentBeaconNegativeVerifierRunError) as caught:
            verifier.run_verifier(
                store,
                _identity(),
                PRIVATE_KEY,
                expected_sensor_id=SENSOR_ID,
                acknowledgement=verifier.ACKNOWLEDGEMENT,
                client=client,
                values={},
            )

    assert len(requests) == 1
    assert caught.value.case == "tampered_initiation_signature"
    assert caught.value.evidence["passed"] is False
    assert caught.value.evidence["cases"] == [
        {
            "name": "tampered_initiation_signature",
            "expected_statuses": (401,),
            "observed_statuses": (200,),
            "outcome": "failed",
        }
    ]
    serialized = json.dumps(caught.value.evidence)
    assert verifier.HOSTILE_CANARY.decode("ascii") not in serialized
    assert "Denali-Sensor-V1" not in serialized
    assert (store.root / verifier.ONE_SHOT_MARKER).exists()
    assert list(store.preparing_path.iterdir()) == []


def test_cli_missing_private_state_fails_with_one_bounded_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing-state"
    result = verifier.main(
        [
            "--state-dir",
            str(missing),
            "--expected-sensor-id",
            SENSOR_ID,
            "--evidence-out",
            str(missing / "evidence.json"),
            "--acknowledge",
            verifier.ACKNOWLEDGEMENT,
        ]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert captured.out == ""
    assert captured.err.startswith("preflight: agent_beacon_negative_verifier_")
    assert not (missing / "evidence.json").exists()
