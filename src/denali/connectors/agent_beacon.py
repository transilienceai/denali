"""Normalize Denali's metadata-only Agent Beacon projection."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from denali.agent_beacon_profile import (
    AGENT_BEACON_BUNDLE_SCHEMA_VERSION,
    AGENT_BEACON_EVENTS_NAME,
    AGENT_BEACON_KNOWN_UNMAPPED_FIELDS,
    AGENT_BEACON_MANIFEST_NAME,
    AGENT_BEACON_PRODUCT,
    AGENT_BEACON_PROFILE,
    AGENT_BEACON_UPSTREAM_SCHEMA_VERSION,
    AGENT_BEACON_VENDOR,
    MAX_AGENT_BEACON_PROJECTED_LINE_BYTES,
    MAX_AGENT_BEACON_RECORDS,
    AgentBeaconProfileError,
    canonical_agent_beacon_record,
    is_agent_beacon_safe_token,
    validate_agent_beacon_projection,
)
from denali.domain import (
    ActivityBatch,
    ActivityCategory,
    ActivityCorrelation,
    ActivityEntity,
    ActivityEntityRole,
    ActivityOutcome,
    ActivityRecord,
    AssertionType,
    AssetAssertion,
    AssetKind,
    AssetRef,
    ConnectorCapabilities,
    Coverage,
    CoverageState,
    Evidence,
    InventoryBatch,
)
from denali.runtime_evidence_protocol import RUNTIME_EVIDENCE_LOSS_REASONS

CONNECTOR_ID = "denali.agent_beacon"
CAPABILITIES = ConnectorCapabilities(inventory=True, activity=True)
INVENTORY_PLANE = "agent_beacon_identity"
ACTIVITY_PLANE = "agent_beacon_activity"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_PROJECTED_EVENTS_BYTES = 64 * 1024 * 1024
_CAPTURE_SOURCE = "agent-beacon-jsonl"
_UPSTREAM_PROJECT = "Asymptote-Labs/agent-beacon"
_SUMMARY_KEYS = frozenset(
    {
        "content_field_count",
        "known_unmapped_fields",
        "mapped_record_count",
        "redacted_metadata_count",
        "skipped_by_reason",
        "skipped_record_count",
        "source_record_count",
        "unknown_field_count",
    }
)
_SKIP_REASONS = frozenset(
    {
        "repeat",
        "unsupported_action",
        "unsupported_event_kind",
        "unsupported_product",
        "unsupported_schema",
    }
)


class AgentBeaconImportError(ValueError):
    """A bounded normalization failure without source value reflection."""


@dataclass(frozen=True, slots=True)
class AgentBeaconEvidence:
    inventory: InventoryBatch
    activity: ActivityBatch


@dataclass(frozen=True, slots=True)
class _LoadedBundle:
    manifest: dict[str, Any]
    manifest_sha256: str
    events_sha256: str
    events_path: Path
    events: tuple[dict[str, Any], ...]


class AgentBeaconConnector:
    connector_id = CONNECTOR_ID
    capabilities = CAPABILITIES

    def collect(
        self,
        bundle_path: Path,
        *,
        connection_id: str | None = None,
        run_id: str | None = None,
    ) -> AgentBeaconEvidence:
        loaded = load_bundle(bundle_path)
        collected_at = datetime.now(UTC)
        connection = connection_id or "agent-beacon:unbound"
        identity = run_id or f"agent-beacon-{loaded.events_sha256[:20]}"
        scope = connection
        summary = loaded.manifest["summary"]
        capture = loaded.manifest["capture"]
        upstream = loaded.manifest["upstream"]
        coverage_state = _coverage_state(capture, summary, loaded.events)
        coverage_detail = (
            "Agent Beacon metadata-only harness events. Prompts, responses, command lines, "
            "tool arguments/results, file paths, local identities and arbitrary fields are "
            "excluded before transport."
        )
        if coverage_state is CoverageState.PARTIAL:
            coverage_detail += " Source loss, unsupported records or unmapped fields are present."

        sensor_ref = AssetRef(AssetKind.RUNTIME_SENSOR, f"agent-beacon:{loaded.events_sha256}")
        inventory = InventoryBatch(
            connector_id=f"{CONNECTOR_ID}.inventory",
            connection_id=connection,
            run_id=identity,
            scope_key=scope,
            collected_at=collected_at,
            coverage=(Coverage(INVENTORY_PLANE, coverage_state, scope, coverage_detail),),
            assets=(
                AssetAssertion(
                    asset=sensor_ref,
                    coverage_plane=INVENTORY_PLANE,
                    display_name="Agent Beacon runtime sensor",
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence(
                        source_type="agent_beacon_manifest",
                        locator=(bundle_path / AGENT_BEACON_MANIFEST_NAME).resolve().as_uri(),
                        observed_at=collected_at,
                        payload={
                            "manifest_sha256": loaded.manifest_sha256,
                            "profile_schema": AGENT_BEACON_PROFILE,
                            "schema_version": AGENT_BEACON_BUNDLE_SCHEMA_VERSION,
                        },
                    ),
                    attributes={
                        "content_policy": "metadata_only",
                        "upstream_project": upstream["project"],
                        "upstream_schema_versions": upstream["schema_versions"],
                        "upstream_agent_versions": upstream["agent_versions"],
                        "upstream_harness_versions": upstream["harness_versions"],
                        "mapped_record_count": summary["mapped_record_count"],
                        "skipped_record_count": summary["skipped_record_count"],
                        "unknown_field_count": summary["unknown_field_count"],
                        "content_field_count": summary["content_field_count"],
                    },
                ),
            ),
        )
        activities = tuple(
            _activity(
                record,
                index=index,
                source=loaded.events_path,
                file_sha256=loaded.events_sha256,
                sensor_ref=sensor_ref,
                observed_at=collected_at,
            )
            for index, record in enumerate(loaded.events, start=1)
        )
        activity = ActivityBatch(
            connector_id=f"{CONNECTOR_ID}.activity",
            connection_id=connection,
            run_id=identity,
            scope_key=scope,
            collected_at=collected_at,
            coverage=(Coverage(ACTIVITY_PLANE, coverage_state, scope, coverage_detail),),
            activities=activities,
        )
        return AgentBeaconEvidence(inventory=inventory, activity=activity)


def load_bundle(path: Path) -> _LoadedBundle:
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as error:
        raise AgentBeaconImportError("cannot read Agent Beacon bundle") from error
    if not root.is_dir():
        raise AgentBeaconImportError("Agent Beacon bundle path must be a directory")
    manifest_path = root / AGENT_BEACON_MANIFEST_NAME
    events_path = root / AGENT_BEACON_EVENTS_NAME
    manifest_raw = _read(manifest_path, MAX_MANIFEST_BYTES)
    events_raw = _read(events_path, MAX_PROJECTED_EVENTS_BYTES)
    manifest = _strict_json_object(manifest_raw, "manifest")
    _validate_manifest(manifest)
    events = _events(events_raw)
    if len(events) != manifest["summary"]["mapped_record_count"]:
        raise AgentBeaconImportError("Agent Beacon projection count is inconsistent")
    _validate_manifest_event_summary(manifest, events)
    event_times = tuple(_timestamp(event["timestamp"]) for event in events)
    capture = manifest["capture"]
    if min(event_times) != _timestamp(capture["started_at"]) or max(
        event_times
    ) != _timestamp(capture["ended_at"]):
        raise AgentBeaconImportError("Agent Beacon capture interval differs from its events")
    return _LoadedBundle(
        manifest=manifest,
        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
        events_sha256=hashlib.sha256(events_raw).hexdigest(),
        events_path=events_path,
        events=events,
    )


def _validate_manifest_event_summary(
    manifest: dict[str, Any], events: tuple[dict[str, Any], ...]
) -> None:
    """Prove sender summary and version claims from the retained projections."""

    summary = manifest["summary"]
    mappings = [event["mapping"] for event in events]
    expected_fields = sorted(
        {
            field
            for mapping in mappings
            for field in mapping["known_unmapped_fields"]
        }
    )
    for key in (
        "content_field_count",
        "redacted_metadata_count",
        "unknown_field_count",
    ):
        if summary[key] != sum(mapping[key] for mapping in mappings):
            raise AgentBeaconImportError("Agent Beacon projection summary differs from its events")
    if summary["known_unmapped_fields"] != expected_fields:
        raise AgentBeaconImportError("Agent Beacon unmapped summary differs from its events")

    upstream = manifest["upstream"]
    expected_agent_versions = sorted(
        {
            event["endpoint"]["agent_version"]
            for event in events
            if isinstance(event.get("endpoint"), dict)
            and isinstance(event["endpoint"].get("agent_version"), str)
        }
    )
    expected_harness_versions = sorted(
        {
            event["harness"]["version"]
            for event in events
            if isinstance(event.get("harness"), dict)
            and isinstance(event["harness"].get("version"), str)
        }
    )
    if (
        upstream["agent_versions"] != expected_agent_versions
        or upstream["harness_versions"] != expected_harness_versions
    ):
        raise AgentBeaconImportError("Agent Beacon upstream versions differ from its events")


def _validate_manifest(value: dict[str, Any]) -> None:
    if set(value) != {
        "capture",
        "events",
        "profile_schema",
        "schema_version",
        "summary",
        "upstream",
    }:
        raise AgentBeaconImportError("Agent Beacon manifest fields are invalid")
    if (
        value.get("schema_version") != AGENT_BEACON_BUNDLE_SCHEMA_VERSION
        or value.get("profile_schema") != AGENT_BEACON_PROFILE
        or value.get("events") != AGENT_BEACON_EVENTS_NAME
    ):
        raise AgentBeaconImportError("Agent Beacon manifest contract is unsupported")
    capture = value.get("capture")
    if not isinstance(capture, dict) or set(capture) != {
        "complete",
        "ended_at",
        "loss_signals",
        "source",
        "started_at",
    }:
        raise AgentBeaconImportError("Agent Beacon capture metadata is invalid")
    if capture.get("source") != _CAPTURE_SOURCE or type(capture.get("complete")) is not bool:
        raise AgentBeaconImportError("Agent Beacon capture contract is invalid")
    started = _timestamp(capture.get("started_at"))
    ended = _timestamp(capture.get("ended_at"))
    if ended < started:
        raise AgentBeaconImportError("Agent Beacon capture interval is invalid")
    losses = capture.get("loss_signals")
    if (
        not isinstance(losses, list)
        or losses != sorted(set(losses))
        or len(losses) > 20
        or any(item not in RUNTIME_EVIDENCE_LOSS_REASONS for item in losses)
    ):
        raise AgentBeaconImportError("Agent Beacon loss signals are invalid")
    upstream = value.get("upstream")
    if not isinstance(upstream, dict) or set(upstream) != {
        "agent_versions",
        "harness_versions",
        "product",
        "project",
        "schema_versions",
        "vendor",
    }:
        raise AgentBeaconImportError("Agent Beacon upstream provenance is invalid")
    if (
        upstream.get("project") != _UPSTREAM_PROJECT
        or upstream.get("vendor") != AGENT_BEACON_VENDOR
        or upstream.get("product") != AGENT_BEACON_PRODUCT
        or upstream.get("schema_versions") != [AGENT_BEACON_UPSTREAM_SCHEMA_VERSION]
    ):
        raise AgentBeaconImportError("Agent Beacon upstream contract is unsupported")
    for key in ("agent_versions", "harness_versions"):
        versions = upstream.get(key)
        if (
            not isinstance(versions, list)
            or versions != sorted(set(versions))
            or len(versions) > 1_000
            or any(
                not is_agent_beacon_safe_token(item, maximum=128)
                for item in versions
            )
        ):
            raise AgentBeaconImportError("Agent Beacon upstream versions are invalid")
    summary = value.get("summary")
    if not isinstance(summary, dict) or set(summary) != _SUMMARY_KEYS:
        raise AgentBeaconImportError("Agent Beacon projection summary is invalid")
    for key in (
        "content_field_count",
        "mapped_record_count",
        "redacted_metadata_count",
        "skipped_record_count",
        "source_record_count",
        "unknown_field_count",
    ):
        _count(summary, key)
    if (
        not 1 <= summary["source_record_count"] <= MAX_AGENT_BEACON_RECORDS
        or not 1 <= summary["mapped_record_count"] <= summary["source_record_count"]
        or summary["mapped_record_count"] + summary["skipped_record_count"]
        != summary["source_record_count"]
    ):
        raise AgentBeaconImportError("Agent Beacon projection counts are inconsistent")
    skipped = summary.get("skipped_by_reason")
    if not isinstance(skipped, dict) or set(skipped) != _SKIP_REASONS:
        raise AgentBeaconImportError("Agent Beacon skip summary is invalid")
    if any(type(count) is not int or count < 0 for count in skipped.values()) or sum(
        skipped.values()
    ) != summary["skipped_record_count"]:
        raise AgentBeaconImportError("Agent Beacon skip counts are inconsistent")
    fields = summary.get("known_unmapped_fields")
    if (
        not isinstance(fields, list)
        or fields != sorted(set(fields))
        or not set(fields).issubset(AGENT_BEACON_KNOWN_UNMAPPED_FIELDS)
    ):
        raise AgentBeaconImportError("Agent Beacon unmapped field summary is invalid")


def _events(raw: bytes) -> tuple[dict[str, Any], ...]:
    output: list[dict[str, Any]] = []
    for raw_line in raw.splitlines():
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_AGENT_BEACON_PROJECTED_LINE_BYTES:
            raise AgentBeaconImportError("Agent Beacon projected line exceeds its bound")
        value = _strict_json_object(raw_line, "event")
        try:
            validate_agent_beacon_projection(value)
        except AgentBeaconProfileError as error:
            raise AgentBeaconImportError(str(error)) from error
        if canonical_agent_beacon_record(value) != raw_line:
            raise AgentBeaconImportError("Agent Beacon projected event is not canonical")
        output.append(value)
        if len(output) > MAX_AGENT_BEACON_RECORDS:
            raise AgentBeaconImportError("Agent Beacon projected record bound exceeded")
    if not output:
        raise AgentBeaconImportError("Agent Beacon projection is empty")
    return tuple(output)


def _activity(
    record: dict[str, Any],
    *,
    index: int,
    source: Path,
    file_sha256: str,
    sensor_ref: AssetRef,
    observed_at: datetime,
) -> ActivityRecord:
    event = record["event"]
    action = event["action"]
    record_raw = canonical_agent_beacon_record(record)
    record_sha256 = hashlib.sha256(record_raw).hexdigest()
    source_identity = event.get("id_sha256") or f"{record_sha256}:{index}"
    harness = record.get("harness") if isinstance(record.get("harness"), dict) else {}
    tool = record.get("tool") if isinstance(record.get("tool"), dict) else {}
    mcp = record.get("mcp") if isinstance(record.get("mcp"), dict) else {}
    approval = record.get("approval") if isinstance(record.get("approval"), dict) else {}
    policy = record.get("policy") if isinstance(record.get("policy"), dict) else {}
    command = record.get("command") if isinstance(record.get("command"), dict) else {}
    file_info = record.get("file") if isinstance(record.get("file"), dict) else {}
    server = record.get("server") if isinstance(record.get("server"), dict) else {}
    gen_ai = record.get("gen_ai") if isinstance(record.get("gen_ai"), dict) else {}
    mapping = record["mapping"]
    model = record.get("model") or gen_ai.get("response_model") or gen_ai.get("request_model")
    tool_name = mcp.get("tool") or tool.get("name")
    entities = [
        ActivityEntity(
            role=ActivityEntityRole.RESOURCE,
            external_uid=sensor_ref.natural_key,
            display_name="Agent Beacon runtime sensor",
            asset=sensor_ref,
            correlation=ActivityCorrelation.EXACT_IDENTIFIER,
            confidence=1.0,
            attributes={"resource_type": "runtime_sensor"},
        )
    ]
    harness_name = harness.get("name")
    if isinstance(harness_name, str):
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.AGENT,
                external_uid=f"agent-beacon-harness:{harness_name}",
                display_name=harness_name,
                attributes={"collection_method": harness.get("collection_method")},
            )
        )
    if isinstance(model, str):
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.MODEL,
                external_uid=f"agent-beacon-model:{model}",
                display_name=model,
            )
        )
    if isinstance(tool_name, str):
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.TOOL,
                external_uid=tool_name,
                display_name=tool_name,
            )
        )
    destination = server.get("address")
    if isinstance(destination, str):
        port = server.get("port")
        external_uid = f"{destination}:{port}" if isinstance(port, int) else destination
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.RESOURCE,
                external_uid=external_uid,
                display_name=external_uid,
                attributes={"resource_type": "network_destination"},
            )
        )
    attributes = {
        "event_action": action,
        "event_category": event.get("category"),
        "event_fidelity": event.get("fidelity"),
        "severity": record.get("severity"),
        "origin": record.get("origin"),
        "collection_method": harness.get("collection_method"),
        "harness_name": harness_name,
        "harness_version": harness.get("version"),
        "tool_name": tool_name,
        "mcp_server": mcp.get("server"),
        "mcp_method": mcp.get("method"),
        "approval_required": approval.get("required"),
        "approval_decision": approval.get("decision"),
        "policy_decision": policy.get("decision"),
        "policy_enforcement": policy.get("enforcement"),
        "command_exit_code": command.get("exit_code"),
        "file_operation": file_info.get("operation"),
        "file_language": file_info.get("language"),
        "file_diff_sha256": file_info.get("diff_sha256"),
        "file_diff_bytes": file_info.get("diff_bytes"),
        "model_name": model,
        "model_provider": gen_ai.get("provider"),
        "input_tokens": _usage(gen_ai, "input_tokens"),
        "output_tokens": _usage(gen_ai, "output_tokens"),
        "destination_domain": destination,
        "destination_port": server.get("port"),
        "beacon_known_unmapped_fields": mapping["known_unmapped_fields"],
        "beacon_unknown_field_count": mapping["unknown_field_count"],
        "beacon_content_field_count": mapping["content_field_count"],
        "beacon_redacted_metadata_count": mapping["redacted_metadata_count"],
    }
    trace = record.get("trace") if isinstance(record.get("trace"), dict) else {}
    occurred_at = _timestamp(record["timestamp"])
    duration = command.get("duration_ms")
    return ActivityRecord(
        source_uid=f"agent-beacon:{source_identity}",
        category=_category(action),
        activity_name=f"agent_beacon.{action}",
        title=f"Agent Beacon {action.replace('.', ' ')}",
        occurred_at=occurred_at,
        observed_at=observed_at,
        outcome=_outcome(action, approval, policy, command),
        provider="agent_beacon",
        session_uid=record.get("session_id_sha256"),
        trace_uid=trace.get("id_sha256"),
        span_uid=trace.get("span_id_sha256"),
        parent_span_uid=trace.get("parent_span_id_sha256"),
        duration_ms=float(duration) if type(duration) is int else None,
        telemetry_convention=f"agent_beacon/{AGENT_BEACON_UPSTREAM_SCHEMA_VERSION}",
        content_policy="redacted" if record["content"]["redacted"] else "metadata_only",
        entities=tuple(entities),
        evidence=Evidence(
            source_type="agent_beacon_projection",
            locator=source.as_uri() + f"#line={index}",
            observed_at=observed_at,
            payload={
                "record_sha256": record_sha256,
                "file_sha256": file_sha256,
                "profile_schema": AGENT_BEACON_PROFILE,
                "upstream_schema_version": AGENT_BEACON_UPSTREAM_SCHEMA_VERSION,
            },
        ),
        attributes={key: value for key, value in attributes.items() if value is not None},
    )


def _coverage_state(
    capture: dict[str, Any],
    summary: dict[str, Any],
    events: tuple[dict[str, Any], ...],
) -> CoverageState:
    skipped = summary["skipped_by_reason"]
    unsupported = sum(count for reason, count in skipped.items() if reason != "repeat")
    if (
        not capture["complete"]
        or capture["loss_signals"]
        or unsupported
        or summary["unknown_field_count"]
        or summary["known_unmapped_fields"]
        or summary["redacted_metadata_count"]
        or any(event["event"].get("fidelity") != "observed" for event in events)
    ):
        return CoverageState.PARTIAL
    return CoverageState.COMPLETE


def _category(action: str) -> ActivityCategory:
    family = action.partition(".")[0]
    if family in {"model", "gateway"}:
        return ActivityCategory.MODEL_INVOCATION
    if family in {"agent", "context", "prompt", "session", "subagent"}:
        return ActivityCategory.AGENT_INVOCATION
    if family in {"approval", "policy"}:
        return ActivityCategory.ADMIN_CHANGE
    if family == "file":
        return ActivityCategory.DATA_ACCESS
    if family in {"command", "mcp", "tool"}:
        return ActivityCategory.TOOL_INVOCATION
    return ActivityCategory.OTHER


def _outcome(
    action: str,
    approval: dict[str, Any],
    policy: dict[str, Any],
    command: dict[str, Any],
) -> ActivityOutcome:
    decisions = {approval.get("decision"), policy.get("decision")}
    if decisions & {"deny", "denied", "reject", "rejected"} or action.endswith(
        (".denied", ".failed", ".rejected", ".error")
    ):
        return ActivityOutcome.FAILURE
    exit_code = command.get("exit_code")
    if type(exit_code) is int:
        return ActivityOutcome.SUCCESS if exit_code == 0 else ActivityOutcome.FAILURE
    if decisions & {"allow", "allowed", "approve", "approved", "grant", "granted"}:
        return ActivityOutcome.SUCCESS
    if action.endswith((".allowed", ".completed", ".executed", ".granted")):
        return ActivityOutcome.SUCCESS
    return ActivityOutcome.UNKNOWN


def _usage(value: dict[str, Any], key: str) -> int | None:
    usage = value.get("usage")
    return usage.get(key) if isinstance(usage, dict) and type(usage.get(key)) is int else None


def _read(path: Path, maximum: int) -> bytes:
    try:
        if not path.is_file() or not 1 <= path.stat().st_size <= maximum:
            raise AgentBeaconImportError("Agent Beacon artifact size is invalid")
        return path.read_bytes()
    except OSError as error:
        raise AgentBeaconImportError("cannot read Agent Beacon artifact") from error


def _strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise AgentBeaconImportError(f"Agent Beacon {label} has a duplicate key")
            output[key] = value
        return output

    def reject_constant(_value: str) -> None:
        raise AgentBeaconImportError(f"Agent Beacon {label} has a non-finite number")

    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AgentBeaconImportError(f"Agent Beacon {label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise AgentBeaconImportError(f"Agent Beacon {label} must be an object")
    return value


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise AgentBeaconImportError("Agent Beacon timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise AgentBeaconImportError("Agent Beacon timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise AgentBeaconImportError("Agent Beacon timestamp lacks a timezone")
    return parsed.astimezone(UTC)


def _count(value: dict[str, Any], key: str) -> int:
    count = value.get(key)
    if type(count) is not int or not 0 <= count <= 100_000_000:
        raise AgentBeaconImportError("Agent Beacon projection count is invalid")
    return count
