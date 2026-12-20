"""Closed metadata projection for Agent Beacon unified telemetry.

Beacon remains the collector.  Denali accepts a reviewed subset of its public
``1.0`` JSONL schema and deliberately does not copy arbitrary source fields.
The projection is safe to archive and validate again inside the hosted worker.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

AGENT_BEACON_PROFILE = "denali.agent_beacon.metadata.v1"
AGENT_BEACON_BUNDLE_SCHEMA_VERSION = 1
AGENT_BEACON_UPSTREAM_SCHEMA_VERSION = "1.0"
AGENT_BEACON_VENDOR = "beacon"
AGENT_BEACON_PRODUCT = "endpoint-agent"
AGENT_BEACON_EVENTS_NAME = "events.jsonl"
AGENT_BEACON_MANIFEST_NAME = "manifest.json"
MAX_AGENT_BEACON_RECORDS = 100_000
MAX_AGENT_BEACON_SOURCE_BYTES = 64 * 1024 * 1024
MAX_AGENT_BEACON_LINE_BYTES = 512 * 1024
MAX_AGENT_BEACON_PROJECTED_LINE_BYTES = 32 * 1024

_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@+\-]{0,255}$")
_CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$"),
    re.compile(r"^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$"),
    re.compile(r"^sk[-_][A-Za-z0-9_-]{16,}$", re.IGNORECASE),
    re.compile(r"^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}$", re.IGNORECASE),
    re.compile(r"^AIza[0-9A-Za-z_-]{35}$"),
    re.compile(r"^xox[a-z]-[A-Za-z0-9-]{16,}$", re.IGNORECASE),
    re.compile(r"^npm_[A-Za-z0-9]{20,}$", re.IGNORECASE),
    re.compile(r"^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}$"),
    re.compile(r"^bearer[:._-][A-Za-z0-9._~+/=-]{12,}$", re.IGNORECASE),
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){1,5}$")
_SUPPORTED_ACTION_PREFIXES = frozenset(
    {
        "agent",
        "approval",
        "command",
        "context",
        "file",
        "gateway",
        "mcp",
        "model",
        "policy",
        "prompt",
        "session",
        "subagent",
        "tool",
    }
)
_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_ORIGINS = frozenset({"local", "cloud", "ci"})
_FIDELITIES = frozenset({"observed", "inferred"})
_COLLECTION_METHODS = frozenset({"hook", "plugin", "otlp", "poll", "gateway", "proxy"})
_ACTION_KINDS = frozenset({"prompt", "tool_call", "approval", "model_request", "reply"})
_DECISIONS = frozenset(
    {
        "allow",
        "allowed",
        "approve",
        "approved",
        "deny",
        "denied",
        "grant",
        "granted",
        "reject",
        "rejected",
        "request",
        "requested",
        "unknown",
    }
)
_ENFORCEMENT = frozenset({"audit", "enforce", "monitor", "none", "unknown"})
_FILE_OPERATIONS = frozenset(
    {"append", "create", "delete", "modify", "move", "read", "rename", "write"}
)
_CONTENT_FIELDS = frozenset(
    {
        "message",
        "raw",
        "prompt",
        "system_context",
    }
)
_KNOWN_TOP_LEVEL_FIELDS = frozenset(
    {
        "action",
        "approval",
        "branch",
        "client",
        "command",
        "content",
        "destination",
        "endpoint",
        "error",
        "event",
        "field_truncated",
        "file",
        "gen_ai",
        "handoff",
        "harness",
        "health",
        "jsonrpc",
        "mcp",
        "meeting",
        "message",
        "model",
        "network",
        "origin",
        "policy",
        "product",
        "prompt",
        "raw",
        "repository",
        "rpc",
        "run",
        "schema_version",
        "sequence",
        "server",
        "session",
        "severity",
        "share",
        "system_context",
        "timestamp",
        "tool",
        "trace",
        "user",
        "user_agent",
        "vcs",
        "vendor",
    }
)
_MAPPED_TOP_LEVEL_FIELDS = frozenset(
    {
        "action",
        "approval",
        "command",
        "content",
        "endpoint",
        "event",
        "field_truncated",
        "file",
        "gen_ai",
        "harness",
        "mcp",
        "model",
        "origin",
        "policy",
        "product",
        "run",
        "schema_version",
        "sequence",
        "server",
        "session",
        "severity",
        "timestamp",
        "tool",
        "trace",
        "vendor",
    }
)
AGENT_BEACON_KNOWN_UNMAPPED_FIELDS = frozenset(
    _KNOWN_TOP_LEVEL_FIELDS - _MAPPED_TOP_LEVEL_FIELDS
)
_PROJECTED_KEYS = frozenset(
    {
        "action",
        "approval",
        "command",
        "content",
        "endpoint",
        "event",
        "file",
        "gen_ai",
        "harness",
        "mapping",
        "mcp",
        "model",
        "origin",
        "policy",
        "run",
        "schema_version",
        "sequence",
        "server",
        "session_id_sha256",
        "severity",
        "timestamp",
        "tool",
        "trace",
        "vendor",
        "product",
    }
)


class AgentBeaconProfileError(ValueError):
    """A bounded projection error that never reflects source content."""


@dataclass(frozen=True, slots=True)
class AgentBeaconProjection:
    record: dict[str, Any] | None
    known_unmapped_fields: tuple[str, ...]
    unknown_field_count: int
    content_field_count: int
    redacted_metadata_count: int
    skip_reason: str | None = None


def project_agent_beacon_event(value: object) -> AgentBeaconProjection:
    """Project one public Beacon event without retaining arbitrary values."""

    if not isinstance(value, dict):
        raise AgentBeaconProfileError("Agent Beacon event must be an object")
    known_unmapped = tuple(
        sorted((set(value) & _KNOWN_TOP_LEVEL_FIELDS) - _MAPPED_TOP_LEVEL_FIELDS)
    )
    unknown_count = len(set(value) - _KNOWN_TOP_LEVEL_FIELDS)
    content_count = sum(field in value for field in _CONTENT_FIELDS)
    content_count += _nested_content_field_count(value.get("gen_ai"))
    content_count += _nested_content_field_count(
        value.get("tool"),
        keys={"arguments", "command", "description", "path", "result"},
    )
    content_count += _nested_content_field_count(value.get("command"), keys={"command", "output"})
    content_count += _nested_content_field_count(value.get("file"), keys={"path", "diff"})
    content_count += _nested_content_field_count(value.get("approval"), keys={"reason"})
    content_count += _nested_content_field_count(value.get("policy"), keys={"reason"})
    content_count += _nested_content_field_count(
        value.get("session"), keys={"working_directory"}
    )
    content_count += _nested_content_field_count(value.get("mcp"), keys={"resource"})

    if value.get("vendor") != AGENT_BEACON_VENDOR or value.get("product") != AGENT_BEACON_PRODUCT:
        return _skipped(known_unmapped, unknown_count, content_count, "unsupported_product")
    if value.get("schema_version") != AGENT_BEACON_UPSTREAM_SCHEMA_VERSION:
        return _skipped(known_unmapped, unknown_count, content_count, "unsupported_schema")
    event = value.get("event")
    if not isinstance(event, dict) or event.get("kind") != "agent_runtime":
        return _skipped(known_unmapped, unknown_count, content_count, "unsupported_event_kind")
    if event.get("repeat") is True:
        return _skipped(known_unmapped, unknown_count, content_count, "repeat")
    action = event.get("action")
    if (
        not isinstance(action, str)
        or _ACTION.fullmatch(action) is None
        or action.partition(".")[0] not in _SUPPORTED_ACTION_PREFIXES
    ):
        return _skipped(known_unmapped, unknown_count, content_count, "unsupported_action")

    timestamp = _timestamp(value.get("timestamp"))
    redacted = _metadata_redaction_count(value)
    projected: dict[str, Any] = {
        "vendor": AGENT_BEACON_VENDOR,
        "product": AGENT_BEACON_PRODUCT,
        "schema_version": AGENT_BEACON_UPSTREAM_SCHEMA_VERSION,
        "timestamp": timestamp,
        "event": {
            "action": action,
            **_optional_enum("category", event.get("category"), _safe_category),
            **_optional_enum("fidelity", event.get("fidelity"), _FIDELITIES),
        },
        "severity": _enum(value.get("severity"), _SEVERITIES, default="info"),
        "content": {
            "retention": "metadata",
            "included": False,
            "redacted": bool(content_count or _content_redacted(value.get("content"))),
            "truncated": bool(value.get("field_truncated") is True),
        },
    }
    sequence = value.get("sequence")
    if type(sequence) is int and 1 <= sequence <= 9_223_372_036_854_775_806:
        projected["sequence"] = sequence

    source_event_id = event.get("id")
    if _valid_identifier(source_event_id, 2_048):
        projected["event"]["id_sha256"] = _digest(source_event_id, 2_048)

    for key, block in (
        ("endpoint", _endpoint(value.get("endpoint"))),
        ("harness", _harness(value.get("harness"))),
        ("run", _run(value.get("run"))),
        ("action", _action_identity(value.get("action"))),
        ("tool", _tool(value.get("tool"))),
        ("mcp", _mcp(value.get("mcp"))),
        ("approval", _approval(value.get("approval"))),
        ("policy", _policy(value.get("policy"))),
        ("command", _command(value.get("command"))),
        ("file", _file(value.get("file"))),
        ("server", _server(value.get("server"))),
        ("trace", _trace(value.get("trace"))),
        ("gen_ai", _gen_ai(value.get("gen_ai"))),
    ):
        if block:
            projected[key] = block

    origin = _enum(value.get("origin"), _ORIGINS)
    if origin:
        projected["origin"] = origin
    model = _token(value.get("model"))
    if model:
        projected["model"] = model
    session = value.get("session")
    if isinstance(session, dict) and _valid_identifier(session.get("id"), 2_048):
        projected["session_id_sha256"] = _digest(session["id"], 2_048)

    projected["mapping"] = {
        "profile": AGENT_BEACON_PROFILE,
        "known_unmapped_fields": list(known_unmapped),
        "unknown_field_count": unknown_count,
        "content_field_count": content_count,
        "redacted_metadata_count": redacted,
    }
    validate_agent_beacon_projection(projected)
    return AgentBeaconProjection(
        record=projected,
        known_unmapped_fields=known_unmapped,
        unknown_field_count=unknown_count,
        content_field_count=content_count,
        redacted_metadata_count=redacted,
    )


def validate_agent_beacon_projection(value: object) -> dict[str, Any]:
    """Validate a sender projection again at the worker boundary."""

    if not isinstance(value, dict) or set(value) - _PROJECTED_KEYS:
        raise AgentBeaconProfileError("Agent Beacon projection fields are invalid")
    if (
        value.get("vendor") != AGENT_BEACON_VENDOR
        or value.get("product") != AGENT_BEACON_PRODUCT
        or value.get("schema_version") != AGENT_BEACON_UPSTREAM_SCHEMA_VERSION
    ):
        raise AgentBeaconProfileError("Agent Beacon projection provenance is invalid")
    _timestamp(value.get("timestamp"))
    event = value.get("event")
    if (
        not isinstance(event, dict)
        or set(event) - {"action", "category", "fidelity", "id_sha256"}
        or not isinstance(event.get("action"), str)
    ):
        raise AgentBeaconProfileError("Agent Beacon projected event is invalid")
    if _ACTION.fullmatch(event["action"]) is None:
        raise AgentBeaconProfileError("Agent Beacon projected action is invalid")
    if event["action"].partition(".")[0] not in _SUPPORTED_ACTION_PREFIXES:
        raise AgentBeaconProfileError("Agent Beacon projected action is unsupported")
    if "category" in event and _safe_category(event["category"]) != event["category"]:
        raise AgentBeaconProfileError("Agent Beacon projected category is invalid")
    if "fidelity" in event and event["fidelity"] not in _FIDELITIES:
        raise AgentBeaconProfileError("Agent Beacon projected fidelity is invalid")
    if "id_sha256" in event:
        _require_sha256(event["id_sha256"], "event identity")
    mapping = value.get("mapping")
    if not isinstance(mapping, dict) or set(mapping) != {
        "content_field_count",
        "known_unmapped_fields",
        "profile",
        "redacted_metadata_count",
        "unknown_field_count",
    }:
        raise AgentBeaconProfileError("Agent Beacon mapping provenance is invalid")
    if mapping.get("profile") != AGENT_BEACON_PROFILE:
        raise AgentBeaconProfileError("Agent Beacon mapping profile is invalid")
    fields = mapping.get("known_unmapped_fields")
    if (
        not isinstance(fields, list)
        or fields != sorted(set(fields))
        or any(field not in _KNOWN_TOP_LEVEL_FIELDS - _MAPPED_TOP_LEVEL_FIELDS for field in fields)
    ):
        raise AgentBeaconProfileError("Agent Beacon unmapped fields are invalid")
    for key in ("content_field_count", "redacted_metadata_count", "unknown_field_count"):
        count = mapping.get(key)
        if type(count) is not int or not 0 <= count <= 1_000_000:
            raise AgentBeaconProfileError("Agent Beacon mapping count is invalid")
    content = value.get("content")
    if (
        not isinstance(content, dict)
        or set(content) != {"included", "redacted", "retention", "truncated"}
        or content.get("retention") != "metadata"
        or content.get("included") is not False
        or type(content.get("redacted")) is not bool
        or type(content.get("truncated")) is not bool
    ):
        raise AgentBeaconProfileError("Agent Beacon content boundary is invalid")
    if value.get("severity") not in _SEVERITIES:
        raise AgentBeaconProfileError("Agent Beacon severity is invalid")
    if "origin" in value and value["origin"] not in _ORIGINS:
        raise AgentBeaconProfileError("Agent Beacon origin is invalid")
    if "sequence" in value and (
        type(value["sequence"]) is not int
        or not 1 <= value["sequence"] <= 9_223_372_036_854_775_806
    ):
        raise AgentBeaconProfileError("Agent Beacon sequence is invalid")
    if "model" in value and _token(value["model"]) != value["model"]:
        raise AgentBeaconProfileError("Agent Beacon model is invalid")
    if "session_id_sha256" in value:
        _require_sha256(value["session_id_sha256"], "session identity")
    _validate_token_block(value, "endpoint", {"agent_version": 128, "os": 64})
    _validate_token_block(
        value,
        "harness",
        {
            "collection_method": 16,
            "compat_source": 128,
            "name": 256,
            "profile": 128,
            "version": 128,
        },
        enums={"collection_method": _COLLECTION_METHODS},
    )
    _validate_run(value.get("run"))
    _validate_action_identity(value.get("action"))
    _validate_token_block(value, "tool", {"name": 256})
    _validate_token_block(
        value,
        "mcp",
        {"method": 256, "protocol_version": 64, "server": 256, "tool": 256},
    )
    _validate_approval(value.get("approval"))
    _validate_policy(value.get("policy"))
    _validate_command(value.get("command"))
    _validate_file(value.get("file"))
    _validate_server(value.get("server"))
    _validate_trace(value.get("trace"))
    _validate_gen_ai(value.get("gen_ai"))
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    if len(encoded) > MAX_AGENT_BEACON_PROJECTED_LINE_BYTES:
        raise AgentBeaconProfileError("Agent Beacon projected event exceeds its bound")
    return value


def canonical_agent_beacon_record(value: dict[str, Any]) -> bytes:
    validate_agent_beacon_projection(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def is_agent_beacon_safe_token(value: object, *, maximum: int = 256) -> bool:
    """Return whether a public provenance value fits the closed token grammar."""

    return _token(value, maximum=maximum) == value


def _skipped(
    fields: tuple[str, ...], unknown: int, content: int, reason: str
) -> AgentBeaconProjection:
    return AgentBeaconProjection(None, fields, unknown, content, 0, reason)


def _nested_content_field_count(value: object, *, keys: set[str] | None = None) -> int:
    if not isinstance(value, dict):
        return 0
    if keys is not None:
        return sum(key in value for key in keys)
    content_keys = {
        "arguments",
        "arguments_text",
        "description",
        "definitions",
        "documents",
        "explanation",
        "input",
        "messages",
        "output",
        "query_text",
        "result",
        "result_text",
        "stop_sequences",
        "system_instructions",
        "system_instructions_text",
    }
    count = 0
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key in content_keys:
                    count += 1
                if isinstance(child, (dict, list)):
                    stack.append(child)
        elif isinstance(item, list):
            stack.extend(child for child in item if isinstance(child, (dict, list)))
    return count


def _timestamp(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise AgentBeaconProfileError("Agent Beacon timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise AgentBeaconProfileError("Agent Beacon timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise AgentBeaconProfileError("Agent Beacon timestamp lacks a timezone")
    return parsed.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _digest(value: str, maximum: int) -> str:
    encoded = value.encode("utf-8")
    if not encoded or len(encoded) > maximum:
        raise AgentBeaconProfileError("Agent Beacon identifier is invalid")
    return hashlib.sha256(encoded).hexdigest()


def _valid_identifier(value: object, maximum: int) -> bool:
    return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= maximum


def _metadata_redaction_count(value: dict[str, Any]) -> int:
    """Count present mapped metadata that the closed projection cannot retain."""

    count = 0

    def block(name: str, allowed: set[str]) -> dict[str, Any]:
        nonlocal count
        candidate = value.get(name)
        if not isinstance(candidate, dict):
            if candidate is not None:
                count += 1
            return {}
        count += len(set(candidate) - allowed)
        return candidate

    def invalid(candidate: dict[str, Any], key: str, predicate: Any) -> None:
        nonlocal count
        if key in candidate and not predicate(candidate[key]):
            count += 1

    event = block("event", {"action", "category", "fidelity", "id", "kind", "repeat"})
    invalid(event, "id", lambda item: item is None or _valid_identifier(item, 2_048))
    invalid(event, "category", lambda item: item is None or _safe_category(item) is not None)
    invalid(event, "fidelity", lambda item: item is None or item in _FIDELITIES)
    if "severity" in value and value["severity"] not in _SEVERITIES:
        count += 1
    sequence = value.get("sequence")
    if sequence is not None and not (
        type(sequence) is int and 1 <= sequence <= 9_223_372_036_854_775_806
    ):
        count += 1
    if "origin" in value and value["origin"] not in _ORIGINS:
        count += 1
    if "model" in value and _token(value["model"]) is None:
        count += 1

    endpoint = block("endpoint", {"agent_version", "hostname", "os"})
    if endpoint.get("hostname") not in (None, ""):
        count += 1
    invalid(endpoint, "os", lambda item: item is None or _token(item, maximum=64) is not None)
    invalid(
        endpoint,
        "agent_version",
        lambda item: item is None or _token(item, maximum=128) is not None,
    )

    harness = block(
        "harness",
        {"collection_method", "compat_source", "name", "profile", "version"},
    )
    for key, maximum in (
        ("name", 256),
        ("version", 128),
        ("profile", 128),
        ("compat_source", 128),
    ):
        invalid(
            harness,
            key,
            lambda item, bound=maximum: item is None
            or _token(item, maximum=bound) is not None,
        )
    invalid(
        harness,
        "collection_method",
        lambda item: item is None or item in _COLLECTION_METHODS,
    )

    run = block(
        "run",
        {
            "commit",
            "ephemeral",
            "event_name",
            "job",
            "provider",
            "run_attempt",
            "run_id",
            "workflow",
        },
    )
    for key in ("event_name", "job", "provider", "workflow"):
        invalid(run, key, lambda item: item is None or _token(item) is not None)
    invalid(
        run,
        "run_attempt",
        lambda item: item is None or _token(item, maximum=64) is not None,
    )
    for key in ("commit", "run_id"):
        invalid(run, key, lambda item: item is None or _valid_identifier(item, 2_048))
    invalid(run, "ephemeral", lambda item: item is None or type(item) is bool)

    action = block("action", {"id", "kind", "replay_of"})
    invalid(action, "kind", lambda item: item is None or item in _ACTION_KINDS)
    for key in ("id", "replay_of"):
        invalid(action, key, lambda item: item is None or _valid_identifier(item, 2_048))

    tool = block("tool", {"arguments", "command", "description", "name", "path", "result"})
    invalid(tool, "name", lambda item: item is None or _token(item) is not None)

    mcp = block("mcp", {"method", "protocol", "resource", "server", "tool"})
    for key in ("server", "tool"):
        invalid(mcp, key, lambda item: item is None or _token(item) is not None)
    method = mcp.get("method")
    if isinstance(method, dict):
        count += len(set(method) - {"name"})
        invalid(method, "name", lambda item: item is None or _token(item) is not None)
    elif method is not None:
        count += 1
    protocol = mcp.get("protocol")
    if isinstance(protocol, dict):
        count += len(set(protocol) - {"version"})
        invalid(
            protocol,
            "version",
            lambda item: item is None or _token(item, maximum=64) is not None,
        )
    elif protocol is not None:
        count += 1

    approval = block("approval", {"decision", "reason", "required"})
    invalid(approval, "required", lambda item: item is None or type(item) is bool)
    invalid(approval, "decision", lambda item: item is None or item in _DECISIONS)

    policy = block("policy", {"decision", "enforcement", "id", "name", "reason"})
    invalid(policy, "id", lambda item: item is None or _valid_identifier(item, 2_048))
    invalid(policy, "name", lambda item: item is None or _token(item) is not None)
    invalid(policy, "decision", lambda item: item is None or item in _DECISIONS)
    invalid(policy, "enforcement", lambda item: item is None or item in _ENFORCEMENT)

    command = block("command", {"command", "duration_ms", "exit_code", "output"})
    invalid(
        command,
        "exit_code",
        lambda item: item is None
        or (type(item) is int and -2_147_483_648 <= item <= 2_147_483_647),
    )
    invalid(
        command,
        "duration_ms",
        lambda item: item is None or (type(item) is int and 0 <= item <= 86_400_000),
    )

    file_info = block("file", {"diff", "diff_bytes", "diff_hash", "language", "operation", "path"})
    invalid(file_info, "operation", lambda item: item is None or item in _FILE_OPERATIONS)
    invalid(
        file_info,
        "language",
        lambda item: item is None or _token(item, maximum=64) is not None,
    )
    invalid(
        file_info,
        "diff_hash",
        lambda item: item is None
        or (isinstance(item, str) and _SHA256.fullmatch(item) is not None),
    )
    invalid(
        file_info,
        "diff_bytes",
        lambda item: item is None or (type(item) is int and 0 <= item <= 1_000_000_000),
    )

    server = block("server", {"address", "port"})
    invalid(
        server,
        "address",
        lambda item: item is None
        or (isinstance(item, str) and _network_address(item) is not None),
    )
    invalid(
        server,
        "port",
        lambda item: item is None or (type(item) is int and 1 <= item <= 65_535),
    )

    session = block("session", {"id", "working_directory"})
    invalid(session, "id", lambda item: item is None or _valid_identifier(item, 2_048))
    trace = block("trace", {"id", "parent_span_id", "span_id"})
    for key in ("id", "parent_span_id", "span_id"):
        invalid(trace, key, lambda item: item is None or _valid_identifier(item, 2_048))

    gen_ai = block(
        "gen_ai",
        {
            "agent",
            "evaluation",
            "input",
            "output",
            "provider",
            "request",
            "response",
            "retrieval",
            "system_instructions",
            "system_instructions_text",
            "tool",
            "usage",
        },
    )
    for block_name in ("provider", "request", "response", "usage"):
        item = gen_ai.get(block_name)
        if item is not None and not isinstance(item, dict):
            count += 1
    provider = gen_ai.get("provider") if isinstance(gen_ai.get("provider"), dict) else {}
    count += len(set(provider) - {"name"})
    invalid(provider, "name", lambda item: item is None or _token(item) is not None)
    for name in ("request", "response"):
        model_block = gen_ai.get(name) if isinstance(gen_ai.get(name), dict) else {}
        count += len(set(model_block) - {"model", "stop_sequences"})
        invalid(model_block, "model", lambda item: item is None or _token(item) is not None)
    usage = gen_ai.get("usage") if isinstance(gen_ai.get("usage"), dict) else {}
    count += len(set(usage) - {"cost_usd", "input_tokens", "output_tokens"})
    for key in ("input_tokens", "output_tokens"):
        invalid(
            usage,
            key,
            lambda item: item is None
            or (type(item) is int and 0 <= item <= 10_000_000_000),
        )
    invalid(
        usage,
        "cost_usd",
        lambda item: item is None
        or (type(item) in {int, float} and 0 <= float(item) <= 1_000_000),
    )
    return count


def _token(value: object, *, maximum: int = 256) -> str | None:
    if not isinstance(value, str) or len(value.encode("utf-8")) > maximum:
        return None
    if _SAFE_TOKEN.fullmatch(value) is None:
        return None
    if any(pattern.fullmatch(value) for pattern in _CREDENTIAL_VALUE_PATTERNS):
        return None
    return value


def _enum(value: object, allowed: frozenset[str], *, default: str | None = None) -> str | None:
    return value if isinstance(value, str) and value in allowed else default


def _optional_enum(key: str, value: object, allowed: Any) -> dict[str, str]:
    if callable(allowed):
        resolved = allowed(value)
    else:
        resolved = _enum(value, allowed)
    return {key: resolved} if resolved else {}


def _safe_category(value: object) -> str | None:
    return _token(value, maximum=64)


def _content_redacted(value: object) -> bool:
    return isinstance(value, dict) and any(
        value.get(key) is True for key in ("included", "redacted", "truncated")
    )


def _endpoint(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return _compact(
        {
            "os": _token(value.get("os"), maximum=64),
            "agent_version": _token(value.get("agent_version"), maximum=128),
        }
    )


def _harness(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return _compact(
        {
            "name": _token(value.get("name")),
            "version": _token(value.get("version"), maximum=128),
            "profile": _token(value.get("profile"), maximum=128),
            "compat_source": _token(value.get("compat_source"), maximum=128),
            "collection_method": _enum(value.get("collection_method"), _COLLECTION_METHODS),
        }
    )


def _run(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output = _compact(
        {
            "provider": _token(value.get("provider")),
            "workflow": _token(value.get("workflow")),
            "job": _token(value.get("job")),
            "event_name": _token(value.get("event_name")),
            "run_attempt": _token(value.get("run_attempt"), maximum=64),
        }
    )
    for source, target in (("run_id", "run_id_sha256"), ("commit", "commit_sha256")):
        raw = value.get(source)
        if _valid_identifier(raw, 2_048):
            output[target] = _digest(raw, 2_048)
    if type(value.get("ephemeral")) is bool:
        output["ephemeral"] = value["ephemeral"]
    return output


def _action_identity(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output = {"kind": value["kind"]} if value.get("kind") in _ACTION_KINDS else {}
    if _valid_identifier(value.get("id"), 2_048):
        output["id_sha256"] = _digest(value["id"], 2_048)
    if _valid_identifier(value.get("replay_of"), 2_048):
        output["replay_of_sha256"] = _digest(value["replay_of"], 2_048)
    return output


def _tool(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return _compact({"name": _token(value.get("name"))})


def _mcp(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    method = value.get("method") if isinstance(value.get("method"), dict) else {}
    protocol = value.get("protocol") if isinstance(value.get("protocol"), dict) else {}
    return _compact(
        {
            "server": _token(value.get("server")),
            "tool": _token(value.get("tool")),
            "method": _token(method.get("name")),
            "protocol_version": _token(protocol.get("version"), maximum=64),
        }
    )


def _approval(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output: dict[str, Any] = {}
    if type(value.get("required")) is bool:
        output["required"] = value["required"]
    decision = _enum(value.get("decision"), _DECISIONS)
    if decision:
        output["decision"] = decision
    return output


def _policy(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output = _compact(
        {
            "name": _token(value.get("name")),
            "decision": _enum(value.get("decision"), _DECISIONS),
            "enforcement": _enum(value.get("enforcement"), _ENFORCEMENT),
        }
    )
    if _valid_identifier(value.get("id"), 2_048):
        output["id_sha256"] = _digest(value["id"], 2_048)
    return output


def _command(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output: dict[str, Any] = {}
    exit_code = value.get("exit_code")
    if type(exit_code) is int and -2_147_483_648 <= exit_code <= 2_147_483_647:
        output["exit_code"] = exit_code
    duration = value.get("duration_ms")
    if type(duration) is int and 0 <= duration <= 86_400_000:
        output["duration_ms"] = duration
    return output


def _file(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output = _compact(
        {
            "operation": _enum(value.get("operation"), _FILE_OPERATIONS),
            "language": _token(value.get("language"), maximum=64),
        }
    )
    digest = value.get("diff_hash")
    if isinstance(digest, str) and _SHA256.fullmatch(digest):
        output["diff_sha256"] = digest
    size = value.get("diff_bytes")
    if type(size) is int and 0 <= size <= 1_000_000_000:
        output["diff_bytes"] = size
    return output


def _server(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output: dict[str, Any] = {}
    address = value.get("address")
    if isinstance(address, str):
        safe_address = _network_address(address)
        if safe_address:
            output["address"] = safe_address
    port = value.get("port")
    if type(port) is int and 1 <= port <= 65_535:
        output["port"] = port
    return output


def _network_address(value: str) -> str | None:
    candidate = value.strip().lower().rstrip(".")
    if not candidate or len(candidate) > 253:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    labels = candidate.split(".")
    if len(labels) < 2 or any(
        not label
        or len(label) > 63
        or label[0] == "-"
        or label[-1] == "-"
        or re.fullmatch(r"[a-z0-9-]+", label) is None
        for label in labels
    ):
        return None
    return candidate


def _trace(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output: dict[str, Any] = {}
    for source, target in (
        ("id", "id_sha256"),
        ("span_id", "span_id_sha256"),
        ("parent_span_id", "parent_span_id_sha256"),
    ):
        raw = value.get(source)
        if _valid_identifier(raw, 2_048):
            output[target] = _digest(raw, 2_048)
    return output


def _gen_ai(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    provider = value.get("provider") if isinstance(value.get("provider"), dict) else {}
    request = value.get("request") if isinstance(value.get("request"), dict) else {}
    response = value.get("response") if isinstance(value.get("response"), dict) else {}
    usage = value.get("usage") if isinstance(value.get("usage"), dict) else {}
    output: dict[str, Any] = _compact(
        {
            "provider": _token(provider.get("name")),
            "request_model": _token(request.get("model")),
            "response_model": _token(response.get("model")),
        }
    )
    safe_usage: dict[str, int | float] = {}
    for key in ("input_tokens", "output_tokens"):
        count = usage.get(key)
        if type(count) is int and 0 <= count <= 10_000_000_000:
            safe_usage[key] = count
    cost = usage.get("cost_usd")
    if type(cost) in {int, float} and 0 <= float(cost) <= 1_000_000:
        safe_usage["cost_usd"] = float(cost)
    if safe_usage:
        output["usage"] = safe_usage
    return output


def _compact(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item is not None}


def _require_sha256(value: object, label: str) -> None:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise AgentBeaconProfileError(f"Agent Beacon projected {label} is invalid")


def _validate_token_block(
    root: dict[str, Any],
    key: str,
    fields: dict[str, int],
    *,
    enums: dict[str, frozenset[str]] | None = None,
) -> None:
    value = root.get(key)
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - set(fields):
        raise AgentBeaconProfileError(f"Agent Beacon projected {key} is invalid")
    for field, maximum in fields.items():
        if field not in value:
            continue
        allowed = (enums or {}).get(field)
        if allowed is not None:
            if value[field] not in allowed:
                raise AgentBeaconProfileError(f"Agent Beacon projected {key} is invalid")
        elif _token(value[field], maximum=maximum) != value[field]:
            raise AgentBeaconProfileError(f"Agent Beacon projected {key} is invalid")


def _validate_run(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "commit_sha256",
        "ephemeral",
        "event_name",
        "job",
        "provider",
        "run_attempt",
        "run_id_sha256",
        "workflow",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected run is invalid")
    for key in ("commit_sha256", "run_id_sha256"):
        if key in value:
            _require_sha256(value[key], "run identity")
    if "ephemeral" in value and type(value["ephemeral"]) is not bool:
        raise AgentBeaconProfileError("Agent Beacon projected run is invalid")
    for key in ("event_name", "job", "provider", "workflow"):
        if key in value and _token(value[key]) != value[key]:
            raise AgentBeaconProfileError("Agent Beacon projected run is invalid")
    if "run_attempt" in value and _token(value["run_attempt"], maximum=64) != value["run_attempt"]:
        raise AgentBeaconProfileError("Agent Beacon projected run is invalid")


def _validate_action_identity(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "id_sha256",
        "kind",
        "replay_of_sha256",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected action identity is invalid")
    if "kind" in value and value["kind"] not in _ACTION_KINDS:
        raise AgentBeaconProfileError("Agent Beacon projected action identity is invalid")
    for key in ("id_sha256", "replay_of_sha256"):
        if key in value:
            _require_sha256(value[key], "action identity")


def _validate_approval(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {"decision", "required"}:
        raise AgentBeaconProfileError("Agent Beacon projected approval is invalid")
    if "required" in value and type(value["required"]) is not bool:
        raise AgentBeaconProfileError("Agent Beacon projected approval is invalid")
    if "decision" in value and value["decision"] not in _DECISIONS:
        raise AgentBeaconProfileError("Agent Beacon projected approval is invalid")


def _validate_policy(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "decision",
        "enforcement",
        "id_sha256",
        "name",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected policy is invalid")
    if "decision" in value and value["decision"] not in _DECISIONS:
        raise AgentBeaconProfileError("Agent Beacon projected policy is invalid")
    if "enforcement" in value and value["enforcement"] not in _ENFORCEMENT:
        raise AgentBeaconProfileError("Agent Beacon projected policy is invalid")
    if "id_sha256" in value:
        _require_sha256(value["id_sha256"], "policy identity")
    if "name" in value and _token(value["name"]) != value["name"]:
        raise AgentBeaconProfileError("Agent Beacon projected policy is invalid")


def _validate_command(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {"duration_ms", "exit_code"}:
        raise AgentBeaconProfileError("Agent Beacon projected command is invalid")
    if "exit_code" in value and (
        type(value["exit_code"]) is not int
        or not -2_147_483_648 <= value["exit_code"] <= 2_147_483_647
    ):
        raise AgentBeaconProfileError("Agent Beacon projected command is invalid")
    if "duration_ms" in value and (
        type(value["duration_ms"]) is not int
        or not 0 <= value["duration_ms"] <= 86_400_000
    ):
        raise AgentBeaconProfileError("Agent Beacon projected command is invalid")


def _validate_file(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "diff_bytes",
        "diff_sha256",
        "language",
        "operation",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected file metadata is invalid")
    if "operation" in value and value["operation"] not in _FILE_OPERATIONS:
        raise AgentBeaconProfileError("Agent Beacon projected file metadata is invalid")
    if "language" in value and _token(value["language"], maximum=64) != value["language"]:
        raise AgentBeaconProfileError("Agent Beacon projected file metadata is invalid")
    if "diff_sha256" in value:
        _require_sha256(value["diff_sha256"], "file digest")
    if "diff_bytes" in value and (
        type(value["diff_bytes"]) is not int or not 0 <= value["diff_bytes"] <= 1_000_000_000
    ):
        raise AgentBeaconProfileError("Agent Beacon projected file metadata is invalid")


def _validate_server(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {"address", "port"}:
        raise AgentBeaconProfileError("Agent Beacon projected server is invalid")
    if "address" in value and (
        not isinstance(value["address"], str)
        or _network_address(value["address"]) != value["address"]
    ):
        raise AgentBeaconProfileError("Agent Beacon projected server is invalid")
    if "port" in value and (
        type(value["port"]) is not int or not 1 <= value["port"] <= 65_535
    ):
        raise AgentBeaconProfileError("Agent Beacon projected server is invalid")


def _validate_trace(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "id_sha256",
        "parent_span_id_sha256",
        "span_id_sha256",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected trace is invalid")
    for digest in value.values():
        _require_sha256(digest, "trace identity")


def _validate_gen_ai(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or not value or set(value) - {
        "provider",
        "request_model",
        "response_model",
        "usage",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected GenAI metadata is invalid")
    for key in ("provider", "request_model", "response_model"):
        if key in value and _token(value[key]) != value[key]:
            raise AgentBeaconProfileError("Agent Beacon projected GenAI metadata is invalid")
    usage = value.get("usage")
    if usage is None:
        return
    if not isinstance(usage, dict) or not usage or set(usage) - {
        "cost_usd",
        "input_tokens",
        "output_tokens",
    }:
        raise AgentBeaconProfileError("Agent Beacon projected usage is invalid")
    for key in ("input_tokens", "output_tokens"):
        if key in usage and (
            type(usage[key]) is not int or not 0 <= usage[key] <= 10_000_000_000
        ):
            raise AgentBeaconProfileError("Agent Beacon projected usage is invalid")
    if "cost_usd" in usage and (
        type(usage["cost_usd"]) not in {int, float}
        or not 0 <= float(usage["cost_usd"]) <= 1_000_000
    ):
        raise AgentBeaconProfileError("Agent Beacon projected usage is invalid")
