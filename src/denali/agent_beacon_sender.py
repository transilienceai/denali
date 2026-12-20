"""Privacy-bounded Agent Beacon JSONL sender for hosted Denali evidence."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import stat
import sys
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from denali.agent_beacon_profile import (
    AGENT_BEACON_BUNDLE_SCHEMA_VERSION,
    AGENT_BEACON_EVENTS_NAME,
    AGENT_BEACON_MANIFEST_NAME,
    AGENT_BEACON_PRODUCT,
    AGENT_BEACON_PROFILE,
    AGENT_BEACON_UPSTREAM_SCHEMA_VERSION,
    AGENT_BEACON_VENDOR,
    MAX_AGENT_BEACON_LINE_BYTES,
    MAX_AGENT_BEACON_RECORDS,
    MAX_AGENT_BEACON_SOURCE_BYTES,
    AgentBeaconProfileError,
    canonical_agent_beacon_record,
    project_agent_beacon_event,
)
from denali.runtime_evidence_protocol import RUNTIME_EVIDENCE_LOSS_REASONS
from denali.runtime_evidence_sender import (
    PreparedEvidenceArchive,
    RuntimeEvidenceSenderError,
    RuntimeEvidenceSpool,
    SenderStateError,
    SenderStateStore,
    canonical_json,
    enroll_sender,
)

MAX_HOSTED_AGENT_BEACON_ARCHIVE_BYTES = 262_144_000
_CAPTURE_SOURCE = "agent-beacon-jsonl"
_UPSTREAM_PROJECT = "Asymptote-Labs/agent-beacon"
_SKIP_REASONS = (
    "repeat",
    "unsupported_action",
    "unsupported_event_kind",
    "unsupported_product",
    "unsupported_schema",
)


class AgentBeaconSenderError(RuntimeEvidenceSenderError):
    """A bounded sender failure that never reflects source event content."""


@dataclass(frozen=True, slots=True)
class PreparedAgentBeaconArchive:
    archive: PreparedEvidenceArchive
    source_record_count: int
    mapped_record_count: int
    skipped_record_count: int
    content_field_count: int
    unknown_field_count: int


def prepare_agent_beacon_archive(
    source_path: Path,
    store: SenderStateStore,
    *,
    capture_complete: bool = True,
    loss_signals: tuple[str, ...] = (),
) -> PreparedAgentBeaconArchive:
    """Project one Beacon JSONL file and create a deterministic safe archive."""

    source, expected_metadata = _source_file(source_path)
    normalized_losses = _loss_signals(loss_signals, capture_complete=capture_complete)
    records: list[dict[str, Any]] = []
    timestamps: list[datetime] = []
    agent_versions: set[str] = set()
    harness_versions: set[str] = set()
    known_unmapped_fields: set[str] = set()
    skipped = {reason: 0 for reason in _SKIP_REASONS}
    source_count = 0
    content_count = 0
    unknown_count = 0
    redacted_metadata_count = 0
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(source, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened_metadata = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened_metadata.st_mode)
                or (opened_metadata.st_dev, opened_metadata.st_ino)
                != (expected_metadata.st_dev, expected_metadata.st_ino)
                or not 1 <= opened_metadata.st_size <= MAX_AGENT_BEACON_SOURCE_BYTES
            ):
                raise AgentBeaconSenderError("Agent Beacon source identity changed before read")
            bytes_read = 0
            for raw in stream:
                bytes_read += len(raw)
                if bytes_read > MAX_AGENT_BEACON_SOURCE_BYTES:
                    raise AgentBeaconSenderError("Agent Beacon source byte bound exceeded")
                if not raw.strip():
                    continue
                source_count += 1
                if source_count > MAX_AGENT_BEACON_RECORDS:
                    raise AgentBeaconSenderError("Agent Beacon source record bound exceeded")
                if len(raw) > MAX_AGENT_BEACON_LINE_BYTES:
                    raise AgentBeaconSenderError("Agent Beacon source line exceeds its byte bound")
                value = _strict_json_object(raw)
                try:
                    projection = project_agent_beacon_event(value)
                except AgentBeaconProfileError as error:
                    raise AgentBeaconSenderError(str(error)) from error
                if projection.record is None:
                    if projection.skip_reason not in skipped:
                        raise AgentBeaconSenderError(
                            "Agent Beacon projection skip reason is invalid"
                        )
                    skipped[str(projection.skip_reason)] += 1
                    continue
                record = projection.record
                known_unmapped_fields.update(projection.known_unmapped_fields)
                content_count += projection.content_field_count
                unknown_count += projection.unknown_field_count
                redacted_metadata_count += projection.redacted_metadata_count
                records.append(record)
                timestamps.append(_parse_time(record["timestamp"]))
                endpoint = record.get("endpoint")
                if isinstance(endpoint, dict) and isinstance(endpoint.get("agent_version"), str):
                    agent_versions.add(endpoint["agent_version"])
                harness = record.get("harness")
                if isinstance(harness, dict) and isinstance(harness.get("version"), str):
                    harness_versions.add(harness["version"])
            final_metadata = os.fstat(stream.fileno())
            if (
                final_metadata.st_size != opened_metadata.st_size
                or final_metadata.st_mtime_ns != opened_metadata.st_mtime_ns
                or bytes_read != opened_metadata.st_size
            ):
                raise AgentBeaconSenderError("Agent Beacon source changed during read")
    except AgentBeaconSenderError:
        raise
    except OSError as error:
        raise AgentBeaconSenderError("cannot read Agent Beacon JSONL source") from error

    if not source_count:
        raise AgentBeaconSenderError("Agent Beacon JSONL source is empty")
    if not records:
        raise AgentBeaconSenderError("Agent Beacon source has no supported harness events")
    started = min(timestamps)
    ended = max(timestamps)
    skipped_count = sum(skipped.values())
    manifest = {
        "schema_version": AGENT_BEACON_BUNDLE_SCHEMA_VERSION,
        "profile_schema": AGENT_BEACON_PROFILE,
        "capture": {
            "source": _CAPTURE_SOURCE,
            "started_at": _format_time(started),
            "ended_at": _format_time(ended),
            "complete": capture_complete,
            "loss_signals": list(normalized_losses),
        },
        "upstream": {
            "project": _UPSTREAM_PROJECT,
            "vendor": AGENT_BEACON_VENDOR,
            "product": AGENT_BEACON_PRODUCT,
            "schema_versions": [AGENT_BEACON_UPSTREAM_SCHEMA_VERSION],
            "agent_versions": sorted(agent_versions),
            "harness_versions": sorted(harness_versions),
        },
        "summary": {
            "source_record_count": source_count,
            "mapped_record_count": len(records),
            "skipped_record_count": skipped_count,
            "skipped_by_reason": skipped,
            "known_unmapped_fields": sorted(known_unmapped_fields),
            "unknown_field_count": unknown_count,
            "content_field_count": content_count,
            "redacted_metadata_count": redacted_metadata_count,
        },
        "events": AGENT_BEACON_EVENTS_NAME,
    }
    output = store.staging_path()
    try:
        with zipfile.ZipFile(
            output,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
            allowZip64=False,
        ) as archive:
            _write_member(archive, AGENT_BEACON_MANIFEST_NAME, canonical_json(manifest))
            event_bytes = b"".join(
                canonical_agent_beacon_record(record) + b"\n" for record in records
            )
            _write_member(archive, AGENT_BEACON_EVENTS_NAME, event_bytes)
        os.chmod(output, 0o600)
        size = output.stat().st_size
        if not 1 <= size <= MAX_HOSTED_AGENT_BEACON_ARCHIVE_BYTES:
            raise AgentBeaconSenderError("Agent Beacon archive exceeds its compressed bound")
        archive = PreparedEvidenceArchive(
            path=output,
            sha256=_file_sha256(output),
            size_bytes=size,
            observed_started_at=started,
            observed_ended_at=ended,
        )
        return PreparedAgentBeaconArchive(
            archive=archive,
            source_record_count=source_count,
            mapped_record_count=len(records),
            skipped_record_count=skipped_count,
            content_field_count=content_count,
            unknown_field_count=unknown_count,
        )
    except RuntimeEvidenceSenderError:
        output.unlink(missing_ok=True)
        raise
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        output.unlink(missing_ok=True)
        raise AgentBeaconSenderError("cannot prepare Agent Beacon archive") from error


def _source_file(path: Path) -> tuple[Path, os.stat_result]:
    try:
        source = Path(os.path.abspath(path.expanduser()))
        metadata = source.lstat()
    except OSError as error:
        raise AgentBeaconSenderError("Agent Beacon JSONL source is unavailable") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise AgentBeaconSenderError("Agent Beacon source must be a regular file")
    if not 1 <= metadata.st_size <= MAX_AGENT_BEACON_SOURCE_BYTES:
        raise AgentBeaconSenderError("Agent Beacon source size is invalid")
    return source, metadata


def _strict_json_object(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise AgentBeaconSenderError("Agent Beacon source has a duplicate JSON key")
            output[key] = value
        return output

    def reject_constant(_value: str) -> None:
        raise AgentBeaconSenderError("Agent Beacon source has a non-finite number")

    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AgentBeaconSenderError("Agent Beacon source line is not strict JSON") from error
    if not isinstance(value, dict):
        raise AgentBeaconSenderError("Agent Beacon source line must be an object")
    return value


def _loss_signals(values: tuple[str, ...], *, capture_complete: bool) -> tuple[str, ...]:
    if len(values) > 20 or any(value not in RUNTIME_EVIDENCE_LOSS_REASONS for value in values):
        raise AgentBeaconSenderError("Agent Beacon loss signals are invalid")
    output = set(values)
    if not capture_complete:
        output.add("telemetry_interrupted")
    return tuple(sorted(output))


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise AgentBeaconSenderError("Agent Beacon timestamp lacks a timezone")
    return parsed.astimezone(UTC)


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _member_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    return info


def _write_member(archive: zipfile.ZipFile, name: str, body: bytes) -> None:
    archive.writestr(_member_info(name), body)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _state_store(value: str | None) -> SenderStateStore:
    raw = value or os.environ.get("DENALI_RUNTIME_SENDER_STATE_DIR")
    if not raw:
        raise SenderStateError("--state-dir or DENALI_RUNTIME_SENDER_STATE_DIR is required")
    return SenderStateStore(Path(raw))


def _require_agent_beacon_identity(store: SenderStateStore) -> None:
    identity, _private_key = store.load_identity()
    if identity.source_contract != "agent_beacon":
        raise SenderStateError("runtime evidence sender source contract differs")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Send bounded metadata-only Agent Beacon JSONL to Denali"
    )
    parser.add_argument("--state-dir", help="private sender identity and bounded spool directory")
    commands = parser.add_subparsers(dest="command", required=True)

    enroll = commands.add_parser("enroll", help="consume a one-time Denali enrollment token")
    enroll.add_argument("--origin", required=True, help="Denali same-origin HTTPS origin")

    enqueue = commands.add_parser("enqueue", help="project and queue one Beacon JSONL file")
    enqueue.add_argument("source", type=Path)
    enqueue.add_argument("--incomplete", action="store_true")
    enqueue.add_argument(
        "--loss-reason", action="append", default=[], choices=sorted(RUNTIME_EVIDENCE_LOSS_REASONS)
    )
    enqueue.add_argument("--max-buffer-batches", type=int, default=128)
    enqueue.add_argument("--max-buffer-bytes", type=int, default=512 * 1024 * 1024)

    loss = commands.add_parser("record-loss", help="durably record missing source sequences")
    loss.add_argument("--count", type=int, required=True)
    loss.add_argument("--reason", required=True, choices=sorted(RUNTIME_EVIDENCE_LOSS_REASONS))

    flush = commands.add_parser("flush", help="send due evidence and loss receipts")
    flush.add_argument("--max-items", type=int, default=128)
    commands.add_parser("status", help="show metadata-only local spool health")
    return parser


def cli(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = _state_store(args.state_dir)
    if args.command == "enroll":
        token = getpass.getpass("One-time Denali enrollment token: ").strip()
        try:
            identity = enroll_sender(
                store,
                api_origin=args.origin,
                enrollment_token=token,
                source_contract="agent_beacon",
            )
        finally:
            token = ""
        print(
            json.dumps(
                {
                    "state": "enrolled",
                    "sensor_id": identity.sensor_id,
                    "environment": identity.environment,
                    "source_contract": identity.source_contract,
                },
                sort_keys=True,
            )
        )
        return 0

    _require_agent_beacon_identity(store)
    spool = RuntimeEvidenceSpool(
        store,
        max_batches=getattr(args, "max_buffer_batches", 128),
        max_bytes=getattr(args, "max_buffer_bytes", 512 * 1024 * 1024),
    )
    if args.command == "enqueue":
        prepared = prepare_agent_beacon_archive(
            args.source,
            store,
            capture_complete=not args.incomplete,
            loss_signals=tuple(args.loss_reason),
        )
        result = spool.enqueue(prepared.archive)
        output = asdict(result)
        output.update(
            {
                "source_record_count": prepared.source_record_count,
                "mapped_record_count": prepared.mapped_record_count,
                "skipped_record_count": prepared.skipped_record_count,
                "content_field_count": prepared.content_field_count,
                "unknown_field_count": prepared.unknown_field_count,
            }
        )
        print(json.dumps(output, sort_keys=True))
        return 0 if result.state == "queued" else 2
    if args.command == "record-loss":
        if not 1 <= args.count <= 1_000_000:
            raise SenderStateError("runtime evidence loss count is invalid")
        status = spool.status()
        start = status["next_sequence"]
        result = spool.record_loss(
            sequence_start=start,
            sequence_end=start + args.count - 1,
            loss_reason=args.reason,
        )
        print(json.dumps(asdict(result), sort_keys=True))
        return 0
    if args.command == "flush":
        result = spool.flush(max_items=args.max_items)
        safe = {
            "sent_evidence": result.sent_evidence,
            "sent_losses": result.sent_losses,
            "remaining_evidence": result.remaining_evidence,
            "remaining_losses": result.remaining_losses,
            "blocked": result.blocked,
            "retry_at": _format_time(result.retry_at) if result.retry_at else None,
            "error_code": result.error_code,
        }
        print(json.dumps(safe, sort_keys=True))
        return 2 if result.blocked else 75 if result.error_code else 0
    if args.command == "status":
        print(json.dumps(spool.status(), sort_keys=True))
        return 0
    raise SenderStateError("runtime evidence sender command is invalid")


def main() -> None:
    try:
        raise SystemExit(cli())
    except RuntimeEvidenceSenderError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from error
    except (EOFError, OSError) as error:
        print("Agent Beacon sender local operation failed", file=sys.stderr)
        raise SystemExit(2) from error


if __name__ == "__main__":
    main()
