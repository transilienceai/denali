from __future__ import annotations

import hashlib
import json
import os
import tomllib
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from denali import agent_beacon_sender as sender_module
from denali.agent_beacon_profile import (
    AGENT_BEACON_EVENTS_NAME,
    AGENT_BEACON_MANIFEST_NAME,
    AgentBeaconProfileError,
    validate_agent_beacon_projection,
)
from denali.agent_beacon_sender import (
    AgentBeaconSenderError,
    _require_agent_beacon_identity,
    build_parser,
    prepare_agent_beacon_archive,
)
from denali.connectors.agent_beacon import AgentBeaconConnector
from denali.domain import ActivityCategory, ActivityEntityRole, ActivityOutcome, CoverageState
from denali.runtime_evidence_sender import SenderIdentity, SenderStateError, SenderStateStore

SECRET = "CANARY_SECRET_MUST_NOT_LEAVE_SOURCE"
PRIVATE_PATH = "/Users/alice/customer/.env"
PRIVATE_COMMAND = "curl -H 'Authorization: Bearer private-token' https://evil.invalid"


def _event(**updates: object) -> dict[str, object]:
    value: dict[str, object] = {
        "timestamp": "2026-12-19T18:00:01.123456789Z",
        "sequence": 7,
        "vendor": "beacon",
        "product": "endpoint-agent",
        "schema_version": "1.0",
        "event": {
            "id": "event-customer-1",
            "kind": "agent_runtime",
            "action": "mcp.tool_invoked",
            "category": "tool",
            "fidelity": "observed",
        },
        "severity": "high",
        "endpoint": {
            "hostname": "alice-laptop",
            "os": "darwin",
            "agent_version": "1.3.61",
        },
        "user": {"name": "alice", "uid": "501"},
        "harness": {
            "name": "claude_code",
            "version": "2.1.0",
            "executable_path": "/usr/local/bin/claude",
            "collection_method": "hook",
        },
        "origin": "local",
        "session": {"id": "session-private-1", "working_directory": PRIVATE_PATH},
        "action": {"id": "tool-call-private-1", "kind": "tool_call"},
        "tool": {"name": "crm.lookup", "command": PRIVATE_COMMAND},
        "mcp": {
            "server": "salesforce",
            "tool": "crm.lookup",
            "method": {"name": "tools/call"},
            "protocol": {"version": "2025-06-18"},
            "resource": {"uri": "customer://private"},
        },
        "network": {"transport": "tcp", "private": SECRET},
        "rpc": {"method": "private", "payload": SECRET},
        "server": {"address": "api.salesforce.com", "port": 443},
        "approval": {"required": True, "decision": "denied", "reason": SECRET},
        "policy": {
            "id": "customer-policy-1",
            "name": "sales-boundary",
            "decision": "denied",
            "enforcement": "enforce",
            "reason": SECRET,
        },
        "command": {
            "command": PRIVATE_COMMAND,
            "output": SECRET,
            "exit_code": 1,
            "duration_ms": 27,
        },
        "file": {
            "path": PRIVATE_PATH,
            "operation": "read",
            "language": "dotenv",
            "diff": SECRET,
            "diff_hash": "a" * 64,
            "diff_bytes": 123,
        },
        "prompt": {"id": "prompt-private", "text": SECRET},
        "message": SECRET,
        "raw": {"private": SECRET},
        "gen_ai": {
            "provider": {"name": "anthropic"},
            "request": {"model": "claude-sonnet-4", "stop_sequences": [SECRET]},
            "response": {"model": "claude-sonnet-4"},
            "usage": {"input_tokens": 120, "output_tokens": 42, "cost_usd": 0.04},
            "input": {"messages": [{"content": SECRET}]},
            "output": {"messages": [{"content": SECRET}]},
            "tool": {"call": {"arguments": {"secret": SECRET}, "result": SECRET}},
        },
        "unknown_private_field": SECRET,
    }
    value.update(updates)
    return value


def _write_jsonl(path: Path, events: list[dict[str, object]]) -> Path:
    path.write_text("".join(json.dumps(event) + "\n" for event in events))
    return path


def _extract(archive: Path, destination: Path) -> tuple[dict, list[dict], bytes]:
    destination.mkdir()
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(destination)
    raw = archive.read_bytes()
    manifest = json.loads((destination / AGENT_BEACON_MANIFEST_NAME).read_text())
    events = [
        json.loads(line)
        for line in (destination / AGENT_BEACON_EVENTS_NAME).read_text().splitlines()
    ]
    return manifest, events, raw


def test_sender_excludes_content_and_preserves_explicit_mapping_provenance(
    tmp_path: Path,
) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    manifest, events, raw = _extract(prepared.archive.path, tmp_path / "projected")

    assert prepared.source_record_count == prepared.mapped_record_count == 1
    assert prepared.content_field_count >= 10
    assert prepared.unknown_field_count == 1
    assert manifest["upstream"] == {
        "project": "Asymptote-Labs/agent-beacon",
        "vendor": "beacon",
        "product": "endpoint-agent",
        "schema_versions": ["1.0"],
        "agent_versions": ["1.3.61"],
        "harness_versions": ["2.1.0"],
    }
    assert manifest["summary"]["known_unmapped_fields"] == [
        "message",
        "network",
        "prompt",
        "raw",
        "rpc",
        "user",
    ]
    [event] = events
    assert event["event"]["action"] == "mcp.tool_invoked"
    assert event["event"]["fidelity"] == "observed"
    assert event["tool"] == {"name": "crm.lookup"}
    assert event["mcp"] == {
        "method": "tools/call",
        "protocol_version": "2025-06-18",
        "server": "salesforce",
        "tool": "crm.lookup",
    }
    assert event["content"]["included"] is False
    assert event["content"]["redacted"] is True
    assert event["mapping"]["unknown_field_count"] == 1
    for private_value in (
        SECRET,
        PRIVATE_PATH,
        PRIVATE_COMMAND,
        b"alice-laptop".decode(),
        "customer://private",
    ):
        assert private_value.encode() not in raw


def test_connector_maps_harness_decisions_tools_and_destination_without_content(
    tmp_path: Path,
) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    _manifest, _events, _raw = _extract(prepared.archive.path, tmp_path / "projected")

    evidence = AgentBeaconConnector().collect(tmp_path / "projected")

    assert evidence.activity.coverage[0].state is CoverageState.PARTIAL
    [activity] = evidence.activity.activities
    assert activity.category is ActivityCategory.TOOL_INVOCATION
    assert activity.outcome is ActivityOutcome.FAILURE
    assert activity.provider == "agent_beacon"
    assert activity.attributes["event_action"] == "mcp.tool_invoked"
    assert activity.attributes["tool_name"] == "crm.lookup"
    assert activity.attributes["destination_domain"] == "api.salesforce.com"
    assert activity.attributes["approval_decision"] == "denied"
    [tool] = [entity for entity in activity.entities if entity.role is ActivityEntityRole.TOOL]
    assert tool.external_uid == "crm.lookup"
    assert SECRET not in repr(evidence)
    assert PRIVATE_PATH not in repr(evidence)
    assert PRIVATE_COMMAND not in repr(evidence)


def test_repeat_and_unsupported_records_are_explicit_not_mapped(tmp_path: Path) -> None:
    repeated = _event()
    repeated["event"] = {**repeated["event"], "repeat": True}  # type: ignore[arg-type]
    unsupported = _event()
    unsupported["event"] = {
        **unsupported["event"],  # type: ignore[arg-type]
        "action": "inventory.refreshed",
    }
    source = _write_jsonl(tmp_path / "beacon.jsonl", [repeated, unsupported, _event()])

    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    manifest, events, _raw = _extract(prepared.archive.path, tmp_path / "projected")

    assert prepared.source_record_count == 3
    assert prepared.mapped_record_count == 1
    assert prepared.skipped_record_count == 2
    assert manifest["summary"]["skipped_by_reason"]["repeat"] == 1
    assert manifest["summary"]["skipped_by_reason"]["unsupported_action"] == 1
    assert len(events) == 1
    evidence = AgentBeaconConnector().collect(tmp_path / "projected")
    assert len(evidence.activity.activities) == 1


def test_sender_rejects_all_unsupported_and_duplicate_json_keys(tmp_path: Path) -> None:
    unsupported = _event(schema_version="9.0")
    source = _write_jsonl(tmp_path / "unsupported.jsonl", [unsupported])
    with pytest.raises(AgentBeaconSenderError, match="no supported harness events"):
        prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state-a"))

    duplicate = tmp_path / "duplicate.jsonl"
    duplicate.write_text(
        '{"timestamp":"2026-12-19T18:00:00Z","timestamp":"2026-12-19T18:00:01Z"}\n'
    )
    with pytest.raises(AgentBeaconSenderError, match="duplicate JSON key"):
        prepare_agent_beacon_archive(duplicate, SenderStateStore(tmp_path / "state-b"))


def test_worker_projection_validator_rejects_nested_arbitrary_content(tmp_path: Path) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    _manifest, events, _raw = _extract(prepared.archive.path, tmp_path / "projected")
    [projected] = events
    projected["tool"]["arguments"] = {"secret": SECRET}

    with pytest.raises(AgentBeaconProfileError, match="projected tool is invalid"):
        validate_agent_beacon_projection(projected)


def test_worker_rejects_unsupported_action_and_inconsistent_manifest_claims(
    tmp_path: Path,
) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    manifest, events, _raw = _extract(prepared.archive.path, tmp_path / "projected")
    [projected] = events

    projected["event"]["action"] = "private.customer_secret"
    with pytest.raises(AgentBeaconProfileError, match="unsupported"):
        validate_agent_beacon_projection(projected)

    manifest["summary"]["content_field_count"] = 0
    (tmp_path / "projected" / AGENT_BEACON_MANIFEST_NAME).write_text(
        json.dumps(manifest)
    )
    with pytest.raises(ValueError, match="summary differs"):
        AgentBeaconConnector().collect(tmp_path / "projected")


def test_archive_is_deterministic_and_cli_contract_is_packaged(tmp_path: Path) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    store = SenderStateStore(tmp_path / "state")

    first = prepare_agent_beacon_archive(source, store)
    second = prepare_agent_beacon_archive(source, store)

    assert first.archive.sha256 == second.archive.sha256
    assert first.archive.path.read_bytes() == second.archive.path.read_bytes()
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert project["project"]["scripts"]["denali-agent-beacon-sender"] == (
        "denali.agent_beacon_sender:main"
    )
    parsed = build_parser().parse_args(
        [
            "--state-dir",
            "/var/lib/denali/agent-beacon-sender",
            "enqueue",
            "/var/lib/beacon/runtime.jsonl",
            "--incomplete",
            "--loss-reason",
            "telemetry_interrupted",
        ]
    )
    assert parsed.command == "enqueue"
    assert parsed.source == Path("/var/lib/beacon/runtime.jsonl")
    assert parsed.incomplete is True
    assert parsed.loss_reason == ["telemetry_interrupted"]


def test_cli_rejects_a_different_source_identity(tmp_path: Path) -> None:
    store = SenderStateStore(tmp_path / "state")
    key = store.begin_enrollment()
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    store.finish_enrollment(
        SenderIdentity(
            api_origin="https://denali.example",
            sensor_id="11111111-1111-4111-8111-111111111111",
            key_id="22222222-2222-4222-8222-222222222222",
            environment="denali-prod",
            source_contract="runtime_sensor",
            sensor_epoch=1,
            expected_cadence_seconds=60,
            public_key_fingerprint=hashlib.sha256(public_key).hexdigest(),
        )
    )

    with pytest.raises(SenderStateError, match="source contract differs"):
        _require_agent_beacon_identity(store)


def test_private_material_in_retained_metadata_is_redacted_and_marks_partial(
    tmp_path: Path,
) -> None:
    credential = "ghp_" + "A" * 32
    event = _event()
    event["event"] = {
        **event["event"],  # type: ignore[arg-type]
        "category": credential,
        "fidelity": credential,
    }
    event["severity"] = credential
    event["origin"] = credential
    event["endpoint"] = {"os": credential, "agent_version": credential}
    event["tool"] = {"name": credential}
    event["model"] = credential
    event["harness"] = {
        "name": credential,
        "version": credential,
        "profile": credential,
        "compat_source": credential,
        "collection_method": credential,
    }
    event["run"] = {
        "provider": credential,
        "workflow": credential,
        "job": credential,
        "event_name": credential,
        "run_attempt": credential,
        "run_id": credential,
        "commit": credential,
    }
    event["action"] = {"id": credential, "replay_of": credential, "kind": credential}
    event["mcp"] = {
        "server": credential,
        "tool": credential,
        "method": {"name": credential},
        "protocol": {"version": credential},
    }
    event["approval"] = {"required": True, "decision": credential}
    event["policy"] = {"id": credential, "name": credential, "decision": credential}
    event["file"] = {
        "operation": credential,
        "language": credential,
        "diff_hash": credential,
    }
    event["server"] = {"address": credential, "port": 443}
    event["session"] = {"id": credential}
    event["trace"] = {
        "id": credential,
        "span_id": credential,
        "parent_span_id": credential,
    }
    event["gen_ai"] = {
        "provider": {"name": credential},
        "request": {"model": credential},
        "response": {"model": credential},
    }
    source = _write_jsonl(tmp_path / "beacon.jsonl", [event])

    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    _manifest, [projected], raw = _extract(prepared.archive.path, tmp_path / "projected")

    assert credential.encode() not in raw
    assert "tool" not in projected
    assert "model" not in projected
    assert "harness" not in projected
    assert projected["mapping"]["redacted_metadata_count"] >= 20
    evidence = AgentBeaconConnector().collect(tmp_path / "projected")
    assert evidence.activity.coverage[0].state is CoverageState.PARTIAL


def test_invocation_without_completion_or_decision_has_unknown_outcome(
    tmp_path: Path,
) -> None:
    event = _event()
    event["approval"] = {}
    event["policy"] = {}
    event["command"] = {}
    source = _write_jsonl(tmp_path / "beacon.jsonl", [event])
    prepared = prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))
    _manifest, _events, _raw = _extract(prepared.archive.path, tmp_path / "projected")

    evidence = AgentBeaconConnector().collect(tmp_path / "projected")

    [activity] = evidence.activity.activities
    assert activity.outcome is ActivityOutcome.UNKNOWN


def test_source_symlink_and_path_swap_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    symlink = tmp_path / "beacon-link.jsonl"
    symlink.symlink_to(source)
    with pytest.raises(AgentBeaconSenderError, match="regular file"):
        prepare_agent_beacon_archive(symlink, SenderStateStore(tmp_path / "state-a"))

    replacement = _write_jsonl(tmp_path / "replacement.jsonl", [_event(sequence=8)])
    original_open = os.open
    swapped = False

    def swap_before_open(path: os.PathLike[str] | str, flags: int, *args: object) -> int:
        nonlocal swapped
        if Path(path) == source and not swapped:
            swapped = True
            source.rename(tmp_path / "original.jsonl")
            replacement.rename(source)
        return original_open(path, flags, *args)

    monkeypatch.setattr(os, "open", swap_before_open)
    with pytest.raises(AgentBeaconSenderError, match="identity changed"):
        prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state-b"))


def test_source_mutation_during_read_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _write_jsonl(tmp_path / "beacon.jsonl", [_event()])
    original_fstat = os.fstat
    calls = 0

    def mutate_before_final_stat(descriptor: int) -> os.stat_result:
        nonlocal calls
        calls += 1
        if calls == 2:
            with source.open("ab") as stream:
                stream.write(b"\n")
        return original_fstat(descriptor)

    monkeypatch.setattr(os, "fstat", mutate_before_final_stat)
    with pytest.raises(AgentBeaconSenderError, match="changed during read"):
        prepare_agent_beacon_archive(source, SenderStateStore(tmp_path / "state"))


def test_source_byte_line_and_record_limits_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    one = _write_jsonl(tmp_path / "one.jsonl", [_event()])
    monkeypatch.setattr(sender_module, "MAX_AGENT_BEACON_SOURCE_BYTES", one.stat().st_size - 1)
    with pytest.raises(AgentBeaconSenderError, match="source size is invalid"):
        prepare_agent_beacon_archive(one, SenderStateStore(tmp_path / "state-a"))

    monkeypatch.setattr(sender_module, "MAX_AGENT_BEACON_SOURCE_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(sender_module, "MAX_AGENT_BEACON_LINE_BYTES", 64)
    with pytest.raises(AgentBeaconSenderError, match="line exceeds"):
        prepare_agent_beacon_archive(one, SenderStateStore(tmp_path / "state-b"))

    two = _write_jsonl(tmp_path / "two.jsonl", [_event(), _event(sequence=8)])
    monkeypatch.setattr(sender_module, "MAX_AGENT_BEACON_LINE_BYTES", 512 * 1024)
    monkeypatch.setattr(sender_module, "MAX_AGENT_BEACON_RECORDS", 1)
    with pytest.raises(AgentBeaconSenderError, match="record bound exceeded"):
        prepare_agent_beacon_archive(two, SenderStateStore(tmp_path / "state-c"))
