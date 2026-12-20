from __future__ import annotations

import hashlib
import io
import json
import stat
import struct
import zipfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
    ExportLogsServiceRequest,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from denali.agent_beacon_sender import prepare_agent_beacon_archive
from denali.api import runtime_evidence_worker as worker_module
from denali.api.runtime_evidence import RuntimeEvidenceObjectIntegrityError
from denali.api.runtime_evidence_worker import (
    extract_runtime_evidence_archive,
    reconcile_and_dispatch_runtime_evidence,
    run_durable_runtime_evidence_cleanup_job,
    run_durable_runtime_evidence_evaluation_job,
    run_durable_runtime_evidence_job,
)
from denali.otlp_genai_bundle import build_otlp_genai_projection_bundle
from denali.otlp_genai_decoder import decode_and_project_otlp_protobuf
from denali.otlp_genai_profile import OTEL_GENAI_SCHEMA_URL
from denali.runtime_evidence_sender import SenderStateStore
from denali.store.repository import (
    RuntimeEvidenceClaimLost,
    RuntimeEvidenceObservationConflict,
    RuntimeEvidenceProvenanceMismatch,
)

TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SENSOR_ID = "11111111-1111-4111-8111-111111111111"
KEY_ID = "22222222-2222-4222-8222-222222222222"
RECEIPT_ID = "33333333-3333-4333-8333-333333333333"


def _runtime_sensor_archive(
    *,
    extra: dict[str, bytes] | None = None,
    started_at: str = "2026-12-19T18:00:00Z",
    ended_at: str = "2026-12-19T18:00:05Z",
    loss_signals: list[str] | None = None,
    workload_natural_key: str | None = None,
    canary: str | None = None,
    metadata_uid: str = "network-1",
    event_action: str = "allowed",
    sensor_uid: str = "sensor-eiger-01",
) -> bytes:
    manifest = {
        "schema_version": 1,
        "sensor": {
            "uid": sensor_uid,
            "name": canary or "Eiger runtime sensor",
            "type": "hybrid",
            "product_name": canary,
            "product_version": canary,
        },
        "capture": {
            "source": canary or "tetragon",
            "started_at": started_at,
            "ended_at": ended_at,
            "complete": True,
            "loss_signals": loss_signals or [],
            "planes": ["network"],
        },
        "events": "events.jsonl",
        "workload_bindings": (
            [
                {
                    "selector": {"container_uid": "eiger-container"},
                    "asset": {
                        "kind": "ai_workload",
                        "natural_key": workload_natural_key,
                    },
                }
            ]
            if workload_natural_key is not None
            else []
        ),
    }
    event = {
        "class_uid": 4001,
        "time_dt": "2026-12-19T18:00:01Z",
        "metadata": {
            "uid": metadata_uid,
            "version": "1.5.0",
            "product": {"name": canary, "version": canary} if canary else {},
        },
        "container": {"uid": "eiger-container"},
        "actor": {"process": {"uid": "exec-1", "name": "/usr/bin/python3", "pid": 17}},
        "dst_endpoint": {"domain": "api.openai.com", "port": 443},
        "protocol_name": "tcp",
        "action": event_action,
        "class_name": canary,
        "activity_name": canary,
        "status_detail": canary,
        "http_request": {
            "headers": [{"name": "authorization", "value": "must-not-persist"}],
            "url": {"query_string": "token=must-not-persist"},
        },
    }
    files = {
        "manifest.json": json.dumps(manifest).encode(),
        "events.jsonl": (json.dumps(event) + "\n").encode(),
        **(extra or {}),
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in files.items():
            archive.writestr(name, body)
    return output.getvalue()


def _agent_beacon_archive(
    tmp_path: Path,
    *,
    timestamp: str = "2026-12-19T18:00:01Z",
    canary: str = "CANARY_AGENT_BEACON_CONTENT_MUST_NOT_PERSIST",
) -> tuple[bytes, datetime, datetime]:
    source = tmp_path / "agent-beacon.jsonl"
    source.write_text(
        json.dumps(
            {
                "timestamp": timestamp,
                "sequence": 1,
                "vendor": "beacon",
                "product": "endpoint-agent",
                "schema_version": "1.0",
                "event": {
                    "id": "eiger-beacon-event-1",
                    "kind": "agent_runtime",
                    "action": "mcp.tool_invoked",
                    "category": "tool",
                    "fidelity": "observed",
                },
                "severity": "high",
                "endpoint": {
                    "hostname": canary,
                    "os": "linux",
                    "agent_version": "1.3.61",
                },
                "user": {"name": canary},
                "harness": {
                    "name": "claude_code",
                    "version": "2.1.0",
                    "collection_method": "hook",
                },
                "session": {"id": "eiger-private-session", "working_directory": canary},
                "tool": {"name": "crm.lookup", "arguments": {"secret": canary}},
                "mcp": {
                    "server": "salesforce",
                    "tool": "crm.lookup",
                    "method": {"name": "tools/call"},
                    "resource": {"uri": canary},
                },
                "server": {"address": "api.salesforce.com", "port": 443},
                "approval": {"required": True, "decision": "denied", "reason": canary},
                "command": {"command": canary, "output": canary, "exit_code": 1},
                "file": {"path": canary, "diff": canary, "operation": "read"},
                "prompt": {"text": canary},
                "message": canary,
                "raw": {"secret": canary},
                "gen_ai": {
                    "provider": {"name": "anthropic"},
                    "request": {"model": "claude-sonnet-4"},
                    "input": {"messages": [{"content": canary}]},
                    "output": {"messages": [{"content": canary}]},
                    "tool": {"call": {"arguments": {"secret": canary}, "result": canary}},
                },
                "unknown_private_field": canary,
            }
        )
        + "\n"
    )
    prepared = prepare_agent_beacon_archive(
        source,
        SenderStateStore(tmp_path / "agent-beacon-state"),
    )
    return (
        prepared.archive.path.read_bytes(),
        prepared.archive.observed_started_at,
        prepared.archive.observed_ended_at,
    )


def _rewrite_archive_member(
    body: bytes,
    member_name: str,
    transform: Any,
) -> bytes:
    source = io.BytesIO(body)
    output = io.BytesIO()
    with zipfile.ZipFile(source) as current, zipfile.ZipFile(
        output, "w", allowZip64=False
    ) as rewritten:
        for member in current.infolist():
            payload = current.read(member)
            rewritten.writestr(
                member,
                transform(payload) if member.filename == member_name else payload,
            )
    return output.getvalue()


def _otlp_archive() -> bytes:
    started = datetime(2026, 12, 19, 18, 0, tzinfo=UTC)
    ended = datetime(2026, 12, 19, 18, 0, 5, tzinfo=UTC)
    request = ExportTraceServiceRequest()
    resource = request.resource_spans.add()
    service = resource.resource.attributes.add(key="service.name")
    service.value.string_value = "eiger-agent"
    scope = resource.scope_spans.add(schema_url=OTEL_GENAI_SCHEMA_URL)
    scope.scope.name = "eiger-otel"
    span = scope.spans.add(
        trace_id=bytes.fromhex("11" * 16),
        span_id=bytes.fromhex("22" * 8),
        name="private span name",
        kind=Span.SPAN_KIND_CLIENT,
        start_time_unix_nano=int(started.timestamp()) * 1_000_000_000,
        end_time_unix_nano=int(ended.timestamp()) * 1_000_000_000,
    )
    span.status.code = Status.STATUS_CODE_OK
    model = span.attributes.add(key="gen_ai.request.model")
    model.value.string_value = "claude-4"
    content = span.attributes.add(key="gen_ai.input.messages")
    content.value.string_value = "CANARY_SECRET_DO_NOT_PERSIST"
    projected = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="traces"
    )
    return build_otlp_genai_projection_bundle(projected).body


def _otlp_log_archive() -> bytes:
    started = datetime(2026, 12, 19, 18, 0, tzinfo=UTC)
    observed = datetime(2026, 12, 19, 18, 0, 5, tzinfo=UTC)
    request = ExportLogsServiceRequest()
    resource = request.resource_logs.add()
    service = resource.resource.attributes.add(key="service.name")
    service.value.string_value = "eiger-agent"
    scope = resource.scope_logs.add(schema_url=OTEL_GENAI_SCHEMA_URL)
    scope.scope.name = "eiger-otel"
    record = scope.log_records.add(
        time_unix_nano=int(started.timestamp()) * 1_000_000_000,
        observed_time_unix_nano=int(observed.timestamp()) * 1_000_000_000,
        severity_number=9,
        trace_id=bytes.fromhex("11" * 16),
        span_id=bytes.fromhex("22" * 8),
    )
    model = record.attributes.add(key="gen_ai.request.model")
    model.value.string_value = "claude-4"
    record.body.string_value = "CANARY_SECRET_DO_NOT_PERSIST"
    projected = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="logs"
    )
    return build_otlp_genai_projection_bundle(projected).body


def _openshell_archive(
    *,
    started_at: str = "2026-12-19T18:00:00Z",
    ended_at: str = "2026-12-19T18:00:05Z",
    loss_signals: list[str] | None = None,
    canary: str | None = None,
    finding_uid: str = "openshell.policy.denied",
    finding_status: str = "New",
) -> bytes:
    policy = b"""version: 1
network_policies:
  example:
    endpoints:
      - host: example.net
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
    binaries:
      - path: /usr/bin/curl
"""
    events = [
        {
            "category_uid": 4,
            "category_name": "Network Activity",
            "class_uid": 4001,
            "class_name": canary or "Network Activity",
            "activity_id": 1,
            "activity_name": canary or "Open",
            "action": "Denied",
            "status": canary or "Failure",
            "status_detail": canary,
            "severity_id": 1,
            "severity": "Informational",
            "time": 1_795_000_000_000,
            "container": {"uid": "sandbox-eiger", "name": "eiger-agent"},
            "dst_endpoint": {"domain": "example.net", "port": 443},
            "actor": {"process": {"name": "/usr/bin/curl", "pid": 42}},
            "metadata": {
                "uid": "openshell-network-1",
                "version": "1.8.0",
                "product": {
                    "name": "OpenShell",
                    "vendor_name": "NVIDIA",
                    "version": "1.0.0",
                },
            },
        },
        {
            "category_uid": 2,
            "category_name": "Findings",
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "severity_id": 4,
            "severity": "High",
            "status": finding_status,
            "time": 1_795_000_000_001,
            "container": {"uid": "sandbox-eiger", "name": "eiger-agent"},
            "finding_info": {
                "uid": finding_uid,
                "title": canary or "OpenShell denied a prohibited destination",
                "desc": canary,
            },
            "risk_details": canary,
            "remediation": {"desc": canary, "references": [canary]} if canary else {},
            "metadata": {
                "uid": "openshell-finding-1",
                "event_code": "openshell.policy.denied",
                "version": "1.8.0",
                "product": {
                    "name": "OpenShell",
                    "vendor_name": "NVIDIA",
                    "version": "1.0.0",
                },
            },
        },
    ]
    prover = {
        "schema_version": 1,
        "prover_version": "1.0.0",
        "check": "boundary",
        "coverage": {
            "domains": ["filesystem", "network_l4", "network_rest", "process", "landlock"]
        },
        "result": "within_boundary",
        "exit_code": 0,
        "inputs": {
            "candidate": "effective-policy.yaml",
            "boundary": "boundary-policy.yaml",
        },
        "counterexample": None,
        "reason_code": None,
    }
    manifest = {
        "schema_version": 1,
        "gateway_uid": "gateway-eiger",
        "sandbox_uid": "sandbox-eiger",
        "sandbox_name": "eiger-agent",
        "policy_revision": "eiger-v1",
        "capture": {
            "source": "sandbox_jsonl",
            "started_at": started_at,
            "ended_at": ended_at,
            "complete": True,
            "loss_signals": loss_signals or [],
        },
        "required_prover_domains": [
            "filesystem",
            "network_l4",
            "network_rest",
            "process",
            "landlock",
        ],
        "artifacts": {
            "ocsf": "events.jsonl",
            "declared_policy": "declared-policy.yaml",
            "effective_policy": "effective-policy.yaml",
            "boundary_policy": "boundary-policy.yaml",
            "prover": "prover.json",
        },
    }
    files = {
        "manifest.json": json.dumps(manifest).encode(),
        "events.jsonl": ("\n".join(json.dumps(event) for event in events) + "\n").encode(),
        "declared-policy.yaml": policy,
        "effective-policy.yaml": policy,
        "boundary-policy.yaml": policy,
        "prover.json": json.dumps(prover).encode(),
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in files.items():
            archive.writestr(name, body)
    return output.getvalue()


class MemoryObjectStore:
    def __init__(
        self,
        body: bytes,
        *,
        failures: int = 0,
        delete_failures: int = 0,
        integrity_failure: bool = False,
    ):
        self.body = body
        self.failures = failures
        self.delete_failures = delete_failures
        self.integrity_failure = integrity_failure
        self.deleted: list[str] = []

    def download_object(
        self,
        *,
        object_key: str,
        destination: Path,
        expected_bytes: int,
        expected_sha256: str,
    ) -> None:
        assert object_key.endswith(".zip")
        if self.failures:
            self.failures -= 1
            raise TimeoutError("private storage detail")
        if self.integrity_failure:
            raise RuntimeEvidenceObjectIntegrityError("private integrity detail")
        assert expected_bytes == len(self.body)
        assert expected_sha256 == hashlib.sha256(self.body).hexdigest()
        destination.write_bytes(self.body)

    def delete_object(self, object_key: str) -> None:
        if self.delete_failures:
            self.delete_failures -= 1
            raise TimeoutError("private delete detail")
        self.deleted.append(object_key)


class MemoryRepository:
    def __init__(
        self,
        body: bytes,
        *,
        source_contract: str = "runtime_sensor",
        workload_natural_key: str | None = None,
        sensor_id: str = SENSOR_ID,
    ):
        now = datetime(2026, 12, 19, 18, 0, 10, tzinfo=UTC)
        self.job: dict[str, Any] = {
            "id": "job-1",
            "tenant_id": TENANT_ID,
            "receipt_id": RECEIPT_ID,
            "sensor_id": sensor_id,
            "key_id": KEY_ID,
            "sensor_epoch": 1,
            "key_version": 2,
            "source_contract": source_contract,
            "requested_schema_version": "1",
            "resolved_schema_version": "1",
            "batch_digest": hashlib.sha256(body).hexdigest(),
            "byte_count": len(body),
            "sequence_start": 1,
            "sequence_end": 1,
            "source_observed_started_at": datetime(2026, 12, 19, 18, 0, tzinfo=UTC),
            "source_observed_ended_at": datetime(2026, 12, 19, 18, 0, 5, tzinfo=UTC),
            "server_received_at": now,
            "object_key": (
                f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/"
                "44444444-4444-4444-8444-444444444444.zip"
            ),
            "state": "queued",
            "attempt_count": 0,
            "sensor_display_name": "Eiger runtime sensor",
            "workload_asset_id": (
                "55555555-5555-4555-8555-555555555555"
                if workload_natural_key is not None
                else None
            ),
            "workload_asset_kind": (
                "ai_workload" if workload_natural_key is not None else None
            ),
            "workload_asset_natural_key": workload_natural_key,
        }
        self.cleanup = {
            "id": "cleanup-1",
            "tenant_id": TENANT_ID,
            "state": "absent",
            "generation": 1,
            "attempt_count": 0,
            "object_key": self.job["object_key"],
        }
        self.inventory: list[Any] = []
        self.activities: list[Any] = []
        self.findings: list[Any] = []
        self.failures: list[tuple[str, bool]] = []
        self.result: dict[str, Any] | None = None
        self.evaluation_due: list[str] = []
        self.behavior_due: list[str] = []
        self.evaluation_call_id: tuple[str, str] | None = None
        self.behavior_call_id: tuple[str, str] | None = None
        self.otlp_attempts_purged = 2
        self.sensor_nonces_purged = 3
        self.sensor_rate_windows_purged = 4

    def claim_runtime_evidence_job(self, job_id: str, *, lease_seconds: int):
        assert job_id == "job-1"
        assert lease_seconds > 0
        if self.job["state"] != "queued":
            return None
        self.job["state"] = "running"
        self.job["attempt_count"] += 1
        return dict(self.job)

    def for_runtime_evidence_claim(self, job_id: str, attempt_count: int):
        assert job_id == "job-1"
        assert attempt_count == self.job["attempt_count"]
        return self

    def ingest(self, tenant_id: str, batch: Any) -> dict[str, int]:
        assert tenant_id == TENANT_ID
        self.inventory.append(batch)
        return {"assets": len(batch.assets)}

    def ingest_activity(self, tenant_id: str, batch: Any) -> dict[str, int]:
        assert tenant_id == TENANT_ID
        self.activities.append(batch)
        return {"activities": len(batch.activities)}

    def ingest_findings(self, tenant_id: str, batch: Any) -> dict[str, int]:
        assert tenant_id == TENANT_ID
        self.findings.append(batch)
        return {"findings": len(batch.findings)}

    def publish_runtime_evidence_job(
        self,
        job_id: str,
        tenant_id: str,
        *,
        attempt_count: int,
        inventory: Any,
        activity: Any,
        findings: Any,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        assert job_id == "job-1"
        assert tenant_id == TENANT_ID
        assert attempt_count == self.job["attempt_count"]
        self.inventory.append(inventory)
        self.activities.append(activity)
        if findings is not None:
            self.findings.append(findings)
        self.job["state"] = "succeeded"
        self.result = result
        self.cleanup["state"] = "queued"
        return {"state": "succeeded", "cleanup_job_id": "cleanup-1", "result": result}

    def complete_runtime_evidence_job(
        self, job_id: str, result: dict[str, Any], *, attempt_count: int
    ) -> dict[str, Any]:
        assert job_id == "job-1"
        assert attempt_count == self.job["attempt_count"]
        self.job["state"] = "succeeded"
        self.result = result
        self.cleanup["state"] = "queued"
        return {"state": "succeeded", "cleanup_job_id": "cleanup-1"}

    def record_runtime_evidence_job_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ) -> bool:
        assert job_id == "job-1"
        assert attempt_count == self.job["attempt_count"]
        self.failures.append((error_code, retryable))
        retry = retryable and attempt_count < 5
        self.job["state"] = "queued" if retry else "failed"
        if not retry:
            self.cleanup["state"] = "queued"
        return retry

    def claim_runtime_evidence_cleanup_job(self, job_id: str, *, lease_seconds: int):
        assert job_id == "cleanup-1"
        assert lease_seconds > 0
        if self.cleanup["state"] != "queued":
            return None
        self.cleanup["state"] = "running"
        self.cleanup["attempt_count"] += 1
        return dict(self.cleanup)

    def complete_runtime_evidence_cleanup_job(
        self, job_id: str, *, generation: int, attempt_count: int
    ) -> str:
        assert job_id == "cleanup-1"
        assert generation == self.cleanup["generation"]
        assert attempt_count == self.cleanup["attempt_count"]
        self.cleanup["state"] = "succeeded"
        self.cleanup["object_key"] = None
        return "succeeded"

    def record_runtime_evidence_cleanup_failure(
        self,
        job_id: str,
        *,
        generation: int,
        attempt_count: int,
        error_code: str,
    ) -> bool:
        assert job_id == "cleanup-1"
        assert generation == 1
        assert attempt_count == self.cleanup["attempt_count"]
        assert error_code == "object_delete_failed"
        retry = attempt_count < 5
        self.cleanup["state"] = "queued" if retry else "failed"
        return retry

    def reconcile_runtime_evidence_jobs(self, *, limit: int):
        assert limit > 0
        return []

    def reconcile_runtime_evidence_evaluation_jobs(self, *, limit: int):
        assert limit > 0
        return []

    def reconcile_runtime_behavior_jobs(self, *, limit: int):
        assert limit > 0
        return []

    def reconcile_runtime_evidence_cleanup_jobs(self, *, limit: int):
        assert limit > 0
        return []

    def expire_runtime_evidence_uploads(self, *, limit: int):
        assert limit > 0
        return []

    def purge_runtime_otlp_ingress_attempts(self, *, limit: int):
        assert limit == 10_000
        return self.otlp_attempts_purged

    def purge_runtime_sensor_nonces(self, *, limit: int):
        assert limit == 10_000
        return self.sensor_nonces_purged

    def purge_runtime_sensor_rate_windows(self, *, retention_hours: int, limit: int):
        assert retention_hours == 24
        assert limit == 10_000
        return self.sensor_rate_windows_purged

    def list_due_runtime_evidence_jobs(self, *, limit: int):
        assert limit > 0
        return ["job-1"] if self.job["state"] == "queued" else []

    def list_due_runtime_evidence_evaluation_jobs(self, *, limit: int):
        assert limit > 0
        return list(self.evaluation_due)

    def materialize_pending_runtime_behavior_jobs(self, *, limit: int):
        assert limit > 0
        return []

    def list_due_runtime_behavior_jobs(self, *, limit: int):
        assert limit > 0
        return list(self.behavior_due)

    def set_runtime_evidence_evaluation_call_id(self, job_id: str, call_id: str):
        self.evaluation_call_id = (job_id, call_id)
        return True

    def set_runtime_behavior_call_id(self, job_id: str, call_id: str):
        self.behavior_call_id = (job_id, call_id)
        return True

    def list_due_runtime_evidence_cleanup_jobs(self, *, limit: int):
        assert limit > 0
        return ["cleanup-1"] if self.cleanup["state"] == "queued" else []


class MemoryEvaluationRepository:
    def __init__(self, *, failures: int = 0, max_attempts: int = 5):
        self.state = "queued"
        self.failures = failures
        self.max_attempts = max_attempts
        self.attempt_count = 0
        self.completed = 0
        self.failure_codes: list[str] = []
        self.reasoner_states: list[bool] = []

    def claim_runtime_evidence_evaluation_job(self, job_id: str, *, lease_seconds: int):
        assert job_id == "evaluation-1"
        assert lease_seconds > 1200
        if self.state != "queued" or self.attempt_count >= self.max_attempts:
            return None
        self.state = "running"
        self.attempt_count += 1
        return {
            "id": job_id,
            "tenant_id": TENANT_ID,
            "receipt_id": RECEIPT_ID,
            "attempt_count": self.attempt_count,
        }

    def publish_runtime_evidence_evaluation_job(
        self,
        job_id: str,
        *,
        attempt_count: int,
        behavior_reasoner_configured: bool,
    ):
        assert job_id == "evaluation-1"
        assert attempt_count == self.attempt_count
        self.reasoner_states.append(behavior_reasoner_configured)
        if self.failures:
            self.failures -= 1
            raise ConnectionError("simulated evaluation container replacement")
        self.state = "succeeded"
        self.completed += 1
        return {"id": job_id, "state": "succeeded"}

    def record_runtime_evidence_evaluation_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ):
        assert job_id == "evaluation-1"
        assert attempt_count == self.attempt_count
        self.failure_codes.append(error_code)
        if retryable and self.attempt_count < self.max_attempts:
            self.state = "queued"
            return True
        self.state = "failed"
        return False


def test_normalization_is_durable_deterministic_and_preserves_receipt_provenance() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)
    store = MemoryObjectStore(body)

    cleanup_id = run_durable_runtime_evidence_job(repository, store, "job-1")
    duplicate = run_durable_runtime_evidence_job(repository, store, "job-1")

    assert cleanup_id == "cleanup-1"
    assert duplicate is None
    assert len(repository.inventory) == len(repository.activities) == 1
    assert repository.findings == []
    assert repository.result == {
        "normalized_activities": 1,
        "normalized_assets": 1,
        "normalized_findings": 0,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "partial",
    }
    [activity] = repository.activities[0].activities
    assert activity.evidence.locator == (
        f"runtime-evidence://receipts/{RECEIPT_ID}/events.jsonl#line=1"
    )
    provenance = activity.evidence.payload["runtime_receipt"]
    assert provenance["batch_digest"] == hashlib.sha256(body).hexdigest()
    assert provenance["key_version"] == 2
    assert "must-not-persist" not in str(activity)
    assert repository.activities[0].connection_id == (
        f"runtime-evidence:{SENSOR_ID}:epoch:1"
    )
    assert store.deleted == []

    run_durable_runtime_evidence_cleanup_job(repository, store, "cleanup-1")
    assert store.deleted == [repository.job["object_key"]]
    assert repository.cleanup["state"] == "succeeded"


def test_otlp_projection_reuses_durable_normalization_and_privacy_boundaries() -> None:
    body = _otlp_archive()
    repository = MemoryRepository(body, source_contract="otlp_genai")

    cleanup_id = run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    )

    assert cleanup_id == "cleanup-1"
    assert repository.result == {
        "normalized_activities": 1,
        "normalized_assets": 0,
        "normalized_findings": 0,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "complete",
    }
    assert repository.inventory[0].assets == ()
    [activity] = repository.activities[0].activities
    assert activity.trace_uid == "11" * 16
    assert activity.span_uid == "22" * 8
    assert activity.attributes["gen_ai.request.model"] == "claude-4"
    assert activity.evidence.locator == (
        f"runtime-evidence://receipts/{RECEIPT_ID}/projection.json#item=1"
    )
    assert activity.evidence.payload["runtime_receipt"]["source_contract"] == (
        "otlp_genai"
    )
    assert "CANARY_SECRET_DO_NOT_PERSIST" not in repr(repository.inventory)
    assert "CANARY_SECRET_DO_NOT_PERSIST" not in repr(repository.activities)


def test_agent_beacon_projection_reuses_durable_receipts_and_excludes_content(
    tmp_path: Path,
) -> None:
    body, started, ended = _agent_beacon_archive(tmp_path)
    repository = MemoryRepository(body, source_contract="agent_beacon")
    repository.job["source_observed_started_at"] = started
    repository.job["source_observed_ended_at"] = ended

    cleanup_id = run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    )

    assert cleanup_id == "cleanup-1"
    assert repository.result == {
        "normalized_activities": 1,
        "normalized_assets": 1,
        "normalized_findings": 0,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "partial",
    }
    [asset] = repository.inventory[0].assets
    assert asset.asset.natural_key == f"runtime-sensor:{SENSOR_ID}"
    [activity] = repository.activities[0].activities
    assert activity.title == "Agent Beacon harness activity"
    assert activity.attributes["tool_name"] == "crm.lookup"
    assert activity.attributes["destination_domain"] == "api.salesforce.com"
    assert activity.evidence.locator == (
        f"runtime-evidence://receipts/{RECEIPT_ID}/events.jsonl#line=1"
    )
    assert activity.evidence.payload["runtime_receipt"]["source_contract"] == (
        "agent_beacon"
    )
    assert "CANARY_AGENT_BEACON_CONTENT_MUST_NOT_PERSIST" not in body.decode(
        "latin-1"
    )
    assert "CANARY_AGENT_BEACON_CONTENT_MUST_NOT_PERSIST" not in repr(
        repository.inventory
    )
    assert "CANARY_AGENT_BEACON_CONTENT_MUST_NOT_PERSIST" not in repr(
        repository.activities
    )


@pytest.mark.parametrize("tamper", ["event", "manifest"])
def test_agent_beacon_tampering_fails_before_any_publish(
    tmp_path: Path,
    tamper: str,
) -> None:
    body, started, ended = _agent_beacon_archive(tmp_path)

    def inject_event(payload: bytes) -> bytes:
        event = json.loads(payload)
        event["tool"]["arguments"] = {"secret": "CANARY_MUST_NOT_PERSIST"}
        return json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    def contradict_manifest(payload: bytes) -> bytes:
        manifest = json.loads(payload)
        manifest["summary"]["mapped_record_count"] = 2
        return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()

    body = _rewrite_archive_member(
        body,
        "events.jsonl" if tamper == "event" else "manifest.json",
        inject_event if tamper == "event" else contradict_manifest,
    )
    repository = MemoryRepository(body, source_contract="agent_beacon")
    repository.job["source_observed_started_at"] = started
    repository.job["source_observed_ended_at"] = ended

    assert run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    ) is None
    assert repository.failures == [("normalization_failed", False)]
    assert repository.inventory == repository.activities == repository.findings == []
    assert "CANARY_MUST_NOT_PERSIST" not in repr(repository.failures)


def test_agent_beacon_hosted_entity_attributes_use_a_closed_allowlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body, started, ended = _agent_beacon_archive(tmp_path)
    original_collect = worker_module._collect_evidence
    canary = "CANARY_UNREVIEWED_ENTITY_ATTRIBUTE"

    def collect_with_unreviewed_attribute(root: Path, job: dict[str, Any]):
        normalized = original_collect(root, job)
        activity = normalized.activity.activities[0]
        entities = tuple(
            replace(
                entity,
                attributes={**dict(entity.attributes), "unreviewed": canary},
            )
            for entity in activity.entities
        )
        return worker_module._NormalizedEvidence(
            normalized.inventory,
            replace(
                normalized.activity,
                activities=(replace(activity, entities=entities),),
            ),
            normalized.findings,
        )

    monkeypatch.setattr(worker_module, "_collect_evidence", collect_with_unreviewed_attribute)
    repository = MemoryRepository(body, source_contract="agent_beacon")
    repository.job["source_observed_started_at"] = started
    repository.job["source_observed_ended_at"] = ended

    assert run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    ) == "cleanup-1"
    assert canary not in repr(repository.activities)
    [activity] = repository.activities[0].activities
    assert all(
        set(entity.attributes)
        <= {"collection_method", "enrollment_binding", "resource_type"}
        for entity in activity.entities
    )


def test_otlp_log_projection_reuses_durable_normalization() -> None:
    body = _otlp_log_archive()
    repository = MemoryRepository(body, source_contract="otlp_genai")
    repository.job["source_observed_ended_at"] = repository.job[
        "source_observed_started_at"
    ]

    cleanup_id = run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    )

    assert cleanup_id == "cleanup-1"
    assert repository.result is not None
    assert repository.result["normalized_activities"] == 1
    assert repository.result["coverage_state"] == "complete"
    [activity] = repository.activities[0].activities
    assert activity.source_uid.startswith("runtime-event:")
    assert activity.evidence.payload["signal"] == "logs"
    assert activity.attributes["otlp_dropped_events_count"] == 0
    assert activity.attributes["otlp_dropped_links_count"] == 0
    assert "CANARY_SECRET_DO_NOT_PERSIST" not in repr(repository.activities)


def test_transient_object_failure_retries_without_leaking_source_detail() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)
    store = MemoryObjectStore(body, failures=1)

    run_durable_runtime_evidence_job(repository, store, "job-1")

    assert repository.job["attempt_count"] == 1
    assert repository.job["state"] == "queued"
    assert repository.cleanup["state"] == "absent"
    assert repository.failures == [("object_unavailable", True)]
    assert "private storage detail" not in repr(repository.failures)

    run_durable_runtime_evidence_job(repository, store, "job-1")
    assert repository.job["attempt_count"] == 2
    assert repository.job["state"] == "succeeded"


def test_openshell_contract_normalizes_inventory_activity_findings_and_provenance() -> None:
    body = _openshell_archive()
    repository = MemoryRepository(body, source_contract="openshell")

    cleanup_id = run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body),
        "job-1",
    )

    assert cleanup_id == "cleanup-1"
    assert repository.result is not None
    assert repository.result["normalized_assets"] == 5
    assert repository.result["normalized_activities"] == 1
    assert repository.result["normalized_findings"] == 1
    assert repository.result["coverage_state"] == "complete"
    [finding] = repository.findings[0].findings
    assert finding.evidence.locator == (
        f"runtime-evidence://receipts/{RECEIPT_ID}/events.jsonl#item=2"
    )
    assert finding.evidence.payload["runtime_receipt"]["source_contract"] == "openshell"


def test_authoritative_runtime_sensor_workload_binding_is_injected_and_conflicts_fail() -> None:
    expected = "workload:eiger"
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body, workload_natural_key=expected)

    assert run_durable_runtime_evidence_job(
        repository, MemoryObjectStore(body), "job-1"
    ) == "cleanup-1"
    [activity] = repository.activities[0].activities
    [workload] = [
        entity for entity in activity.entities if entity.role.value == "workload"
    ]
    assert workload.asset is not None
    assert workload.asset.natural_key == expected
    assert workload.attributes["enrollment_binding"] is True

    conflicting_body = _runtime_sensor_archive(workload_natural_key="workload:other")
    conflicting = MemoryRepository(
        conflicting_body,
        workload_natural_key=expected,
    )
    assert run_durable_runtime_evidence_job(
        conflicting, MemoryObjectStore(conflicting_body), "job-1"
    ) is None
    assert conflicting.failures == [("workload_binding_mismatch", False)]
    assert conflicting.inventory == conflicting.activities == []


def test_authoritative_openshell_workload_binding_must_match_derived_identity() -> None:
    body = _openshell_archive()
    derived = "openshell:gateway-eiger:sandbox:sandbox-eiger"
    matching = MemoryRepository(
        body,
        source_contract="openshell",
        workload_natural_key=derived,
    )
    assert run_durable_runtime_evidence_job(
        matching, MemoryObjectStore(body), "job-1"
    ) == "cleanup-1"

    conflicting = MemoryRepository(
        body,
        source_contract="openshell",
        workload_natural_key="workload:other",
    )
    assert run_durable_runtime_evidence_job(
        conflicting, MemoryObjectStore(body), "job-1"
    ) is None
    assert conflicting.failures == [("workload_binding_mismatch", False)]


@pytest.mark.parametrize("source_contract", ["runtime_sensor", "openshell"])
def test_signed_receipt_interval_must_match_bundle(source_contract: str) -> None:
    body = (
        _runtime_sensor_archive(started_at="2026-12-19T18:00:01Z")
        if source_contract == "runtime_sensor"
        else _openshell_archive(started_at="2026-12-19T18:00:01Z")
    )
    repository = MemoryRepository(body, source_contract=source_contract)

    assert run_durable_runtime_evidence_job(
        repository, MemoryObjectStore(body), "job-1"
    ) is None
    assert repository.failures == [("receipt_interval_mismatch", False)]
    assert repository.inventory == repository.activities == []


def test_hosted_profile_rejects_free_form_loss_and_drops_finding_free_text() -> None:
    rejected_body = _runtime_sensor_archive(loss_signals=["secret=canary"])
    rejected = MemoryRepository(rejected_body)
    assert run_durable_runtime_evidence_job(
        rejected, MemoryObjectStore(rejected_body), "job-1"
    ) is None
    assert rejected.failures == [("privacy_boundary_violation", False)]

    canary = "CANARY_SECRET_DO_NOT_PERSIST"
    sensor_body = _runtime_sensor_archive(canary=canary)
    sensor = MemoryRepository(sensor_body)
    assert run_durable_runtime_evidence_job(
        sensor, MemoryObjectStore(sensor_body), "job-1"
    ) == "cleanup-1"
    assert canary not in repr(sensor.inventory)
    assert canary not in repr(sensor.activities)

    body = _openshell_archive(canary=canary)
    repository = MemoryRepository(body, source_contract="openshell")
    assert run_durable_runtime_evidence_job(
        repository, MemoryObjectStore(body), "job-1"
    ) == "cleanup-1"
    assert canary not in repr(repository.inventory)
    assert canary not in repr(repository.activities)
    assert canary not in repr(repository.findings)


def test_hosted_activity_identity_is_stable_across_observation_changes() -> None:
    original = _runtime_sensor_archive(
        metadata_uid="stable-network-event",
        event_action="allowed",
    )
    repeated = _runtime_sensor_archive(
        metadata_uid="stable-network-event",
        event_action="allowed",
    )
    changed = _runtime_sensor_archive(
        metadata_uid="stable-network-event",
        event_action="denied",
    )

    records = []
    for body in (original, repeated, changed):
        repository = MemoryRepository(body)
        assert run_durable_runtime_evidence_job(
            repository, MemoryObjectStore(body), "job-1"
        ) == "cleanup-1"
        records.append(repository.activities[0].activities[0])

    expected_uid = "runtime-event:" + hashlib.sha256(
        b"stable-network-event"
    ).hexdigest()
    assert [record.source_uid for record in records] == [expected_uid] * 3
    assert records[0].evidence.payload["record_sha256"] == records[1].evidence.payload[
        "record_sha256"
    ]
    assert records[0].evidence.payload["record_sha256"] != records[2].evidence.payload[
        "record_sha256"
    ]


def test_runtime_sensor_identity_is_server_bound_and_sender_uid_is_not_persisted() -> None:
    sender_uid = "CANARY_SENDER_CONTROLLED_SENSOR_UID"
    body = _runtime_sensor_archive(sensor_uid=sender_uid)
    first_sensor_id = "11111111-1111-4111-8111-111111111111"
    second_sensor_id = "66666666-6666-4666-8666-666666666666"
    repositories = []

    for sensor_id in (first_sensor_id, second_sensor_id):
        repository = MemoryRepository(body, sensor_id=sensor_id)
        assert run_durable_runtime_evidence_job(
            repository, MemoryObjectStore(body), "job-1"
        ) == "cleanup-1"
        repositories.append(repository)

    first_asset = repositories[0].inventory[0].assets[0]
    second_asset = repositories[1].inventory[0].assets[0]
    assert first_asset.asset.natural_key == f"runtime-sensor:{first_sensor_id}"
    assert second_asset.asset.natural_key == f"runtime-sensor:{second_sensor_id}"
    assert first_asset.asset != second_asset.asset
    assert repositories[0].inventory[0].scope_key == first_asset.asset.natural_key
    assert repositories[1].inventory[0].scope_key == second_asset.asset.natural_key
    for repository in repositories:
        assert sender_uid not in repr(repository.inventory)
        assert sender_uid not in repr(repository.activities)


def test_hosted_finding_identity_is_stable_across_lifecycle_changes() -> None:
    opened = _openshell_archive(
        finding_uid="stable-policy-finding",
        finding_status="New",
    )
    resolved = _openshell_archive(
        finding_uid="stable-policy-finding",
        finding_status="Resolved",
    )

    records = []
    for body in (opened, resolved):
        repository = MemoryRepository(body, source_contract="openshell")
        assert run_durable_runtime_evidence_job(
            repository, MemoryObjectStore(body), "job-1"
        ) == "cleanup-1"
        records.append(repository.findings[0].findings[0])

    expected_uid = "runtime-finding:" + hashlib.sha256(
        b"stable-policy-finding"
    ).hexdigest()
    assert [record.source_uid for record in records] == [expected_uid] * 2
    assert records[0].state.value == "open"
    assert records[1].state.value == "resolved"
    assert records[0].evidence.payload["record_sha256"] != records[1].evidence.payload[
        "record_sha256"
    ]


def test_object_integrity_mismatch_is_terminal_and_not_availability() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)

    assert run_durable_runtime_evidence_job(
        repository,
        MemoryObjectStore(body, integrity_failure=True),
        "job-1",
    ) is None
    assert repository.failures == [("object_integrity_mismatch", False)]
    assert repository.cleanup["state"] == "queued"


def test_cleanup_attempts_are_spaced_across_invocations() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)
    repository.cleanup["state"] = "queued"
    store = MemoryObjectStore(body, delete_failures=2)

    run_durable_runtime_evidence_cleanup_job(repository, store, "cleanup-1")
    assert repository.cleanup["attempt_count"] == 1
    assert repository.cleanup["state"] == "queued"
    run_durable_runtime_evidence_cleanup_job(repository, store, "cleanup-1")
    assert repository.cleanup["attempt_count"] == 2
    assert repository.cleanup["state"] == "queued"
    run_durable_runtime_evidence_cleanup_job(repository, store, "cleanup-1")
    assert repository.cleanup["attempt_count"] == 3
    assert repository.cleanup["state"] == "succeeded"


def test_reconciler_recovers_api_replacement_with_identifier_only_dispatch() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)
    repository.cleanup["state"] = "queued"
    repository.evaluation_due = ["evaluation-1"]
    repository.behavior_due = ["behavior-1"]
    normalization: list[str] = []
    cleanup: list[str] = []
    evaluations: list[str] = []
    behavior: list[str] = []

    result = reconcile_and_dispatch_runtime_evidence(
        repository,
        lambda job_id: normalization.append(job_id) or "normalization-call",
        lambda job_id: evaluations.append(job_id) or "evaluation-call",
        lambda job_id: behavior.append(job_id) or "behavior-call",
        lambda job_id: cleanup.append(job_id) or "cleanup-call",
    )

    assert normalization == ["job-1"]
    assert cleanup == ["cleanup-1"]
    assert evaluations == ["evaluation-1"]
    assert behavior == ["behavior-1"]
    assert repository.evaluation_call_id == ("evaluation-1", "evaluation-call")
    assert repository.behavior_call_id == ("behavior-1", "behavior-call")
    assert result == {
        "normalization_dispatched": 1,
        "evaluation_dispatched": 1,
        "behavior_dispatched": 1,
        "cleanup_dispatched": 1,
        "normalization_reconciled": 0,
        "evaluation_reconciled": 0,
        "behavior_reconciled": 0,
        "behavior_materialized": 0,
        "cleanup_reconciled": 0,
        "uploads_expired": 0,
        "sensor_nonces_purged": 3,
        "sensor_rate_windows_purged": 4,
        "otlp_attempts_purged": 2,
        "dispatch_failed": 0,
    }


def test_evaluation_worker_retries_across_invocations_without_duplicate_completion() -> None:
    repository = MemoryEvaluationRepository(failures=1)

    run_durable_runtime_evidence_evaluation_job(
        repository, "evaluation-1", behavior_reasoner_configured=True
    )
    assert repository.state == "queued"
    assert repository.attempt_count == 1
    assert repository.completed == 0
    assert repository.failure_codes == ["worker_unavailable"]

    run_durable_runtime_evidence_evaluation_job(
        repository, "evaluation-1", behavior_reasoner_configured=True
    )
    run_durable_runtime_evidence_evaluation_job(
        repository, "evaluation-1", behavior_reasoner_configured=True
    )
    assert repository.state == "succeeded"
    assert repository.attempt_count == 2
    assert repository.completed == 1
    assert repository.reasoner_states == [True, True]


def test_evaluation_worker_terminalizes_only_after_durable_attempt_limit() -> None:
    repository = MemoryEvaluationRepository(failures=3, max_attempts=2)

    run_durable_runtime_evidence_evaluation_job(
        repository, "evaluation-1", behavior_reasoner_configured=False
    )
    assert repository.state == "queued"
    run_durable_runtime_evidence_evaluation_job(
        repository, "evaluation-1", behavior_reasoner_configured=False
    )
    assert repository.state == "failed"
    assert repository.attempt_count == 2
    assert repository.failure_codes == ["worker_unavailable", "worker_unavailable"]


def test_undeclared_file_is_terminal_privacy_failure_and_cleanup_is_durable() -> None:
    body = _runtime_sensor_archive(extra={"prompt.txt": b"sensitive content"})
    repository = MemoryRepository(body)
    store = MemoryObjectStore(body)

    assert run_durable_runtime_evidence_job(repository, store, "job-1") is None

    assert repository.job["attempt_count"] == 1
    assert repository.job["state"] == "failed"
    assert repository.failures == [("privacy_boundary_violation", False)]
    assert repository.inventory == repository.activities == []
    run_durable_runtime_evidence_cleanup_job(repository, store, "cleanup-1")
    assert store.deleted == [repository.job["object_key"]]


def test_stale_worker_cannot_record_failure_or_complete_newer_attempt() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)
    store = MemoryObjectStore(body)

    def stale_publish(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeEvidenceClaimLost("newer attempt owns the job")

    repository.publish_runtime_evidence_job = stale_publish  # type: ignore[method-assign]

    assert run_durable_runtime_evidence_job(repository, store, "job-1") is None
    assert repository.job["state"] == "running"
    assert repository.failures == []
    assert repository.result is None


def test_divergent_source_uid_is_a_terminal_integrity_failure() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)

    def conflict(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeEvidenceObservationConflict("private divergent detail")

    repository.publish_runtime_evidence_job = conflict  # type: ignore[method-assign]
    assert run_durable_runtime_evidence_job(
        repository, MemoryObjectStore(body), "job-1"
    ) is None
    assert repository.failures == [("source_uid_conflict", False)]
    assert repository.cleanup["state"] == "queued"


def test_receipt_provenance_mismatch_is_a_terminal_integrity_failure() -> None:
    body = _runtime_sensor_archive()
    repository = MemoryRepository(body)

    def mismatch(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeEvidenceProvenanceMismatch("private mismatch detail")

    repository.publish_runtime_evidence_job = mismatch  # type: ignore[method-assign]
    assert run_durable_runtime_evidence_job(
        repository, MemoryObjectStore(body), "job-1"
    ) is None
    assert repository.failures == [("receipt_provenance_mismatch", False)]
    assert repository.cleanup["state"] == "queued"


@pytest.mark.parametrize("name", ["../escape", "/absolute", "nested\\escape"])
def test_archive_rejects_path_escape(tmp_path: Path, name: str) -> None:
    archive_path = tmp_path / "malicious.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(name, b"bad")
    with pytest.raises(ValueError, match="archive path"):
        extract_runtime_evidence_archive(archive_path, tmp_path / "output")


def test_archive_rejects_links_casefold_duplicates_and_expansion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    link_archive = tmp_path / "link.zip"
    link = zipfile.ZipInfo("manifest.json")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(link_archive, "w") as archive:
        archive.writestr(link, b"target")
    with pytest.raises(ValueError, match="links and special"):
        extract_runtime_evidence_archive(link_archive, tmp_path / "link-output")

    duplicate_archive = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(duplicate_archive, "w") as archive:
        archive.writestr("Manifest.json", b"{}")
        archive.writestr("manifest.json", b"{}")
    with pytest.raises(ValueError, match="duplicate path"):
        extract_runtime_evidence_archive(duplicate_archive, tmp_path / "duplicate-output")

    expanded_archive = tmp_path / "expanded.zip"
    with zipfile.ZipFile(expanded_archive, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", b"1234")
    monkeypatch.setattr(worker_module, "MAX_EXPANDED_ARCHIVE_BYTES", 3)
    with pytest.raises(ValueError, match="expanded limit"):
        extract_runtime_evidence_archive(expanded_archive, tmp_path / "expanded-output")


@pytest.mark.parametrize(
    ("field_offset", "value", "message"),
    [
        (8, 10_001, "multi-disk"),
        (10, 10_001, "member count"),
        (12, 20 * 1024 * 1024, "central directory is too large"),
    ],
)
def test_archive_preflight_rejects_hostile_central_directory_before_zipfile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field_offset: int,
    value: int,
    message: str,
) -> None:
    archive_path = tmp_path / f"preflight-{field_offset}.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("manifest.json", b"{}")
    body = bytearray(archive_path.read_bytes())
    eocd = body.rfind(b"PK\x05\x06")
    assert eocd >= 0
    if field_offset in {8, 10}:
        struct.pack_into("<H", body, eocd + field_offset, value)
        if field_offset == 10:
            struct.pack_into("<H", body, eocd + 8, value)
    else:
        struct.pack_into("<L", body, eocd + field_offset, value)
    archive_path.write_bytes(body)

    def forbidden_zipfile(*_args: Any, **_kwargs: Any):
        raise AssertionError("ZipFile must not parse an unbounded central directory")

    monkeypatch.setattr(worker_module.zipfile, "ZipFile", forbidden_zipfile)
    with pytest.raises(ValueError, match=message):
        extract_runtime_evidence_archive(archive_path, tmp_path / "output")
