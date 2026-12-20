"""Truthful source and pipeline health projections for hosted runtime sensors."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

_TAMPER_CODES = {
    "body_digest_mismatch",
    "request_binding_mismatch",
}
_PENDING_PIPELINE_STATES = {
    "normalization_queued",
    "normalizing",
    "evaluation_queued",
    "evaluating",
    "evaluation_missing",
    "normalization_missing",
    "normalization_coverage_unknown",
    "otlp_projection_missing",
    "behavior_queued",
    "reasoning",
}
_FAILED_PIPELINE_STATES = {
    "normalization_failed",
    "evaluation_failed",
    "behavior_failed",
}
_OTLP_REDACTED_FAMILIES = frozenset(
    {
        "arbitrary_metadata",
        "document_content",
        "embedding_content",
        "evaluation_content",
        "event_name",
        "invocation_parameters",
        "log_body",
        "message_content",
        "model_input",
        "model_output",
        "multimodal_content",
        "prompt_content",
        "prompt_templates",
        "retrieval_documents",
        "retrieval_queries",
        "severity_text",
        "span_name",
        "status_message",
        "system_instructions",
        "tool_arguments",
        "tool_definitions",
        "tool_descriptions",
        "tool_results",
    }
)


def build_runtime_sensor_health(
    snapshot: dict[str, Any], *, as_of: datetime | None = None
) -> dict[str, Any]:
    """Project bounded repository facts without treating silence as safety."""

    observed_at = as_of or datetime.now(UTC)
    if observed_at.tzinfo is None:
        raise ValueError("runtime sensor health time must include a timezone")
    sensor_rows = snapshot.get("sensors")
    enrollment_rows = snapshot.get("enrollments")
    if not isinstance(sensor_rows, list) or not isinstance(enrollment_rows, list):
        raise ValueError("runtime sensor health snapshot is invalid")
    sensors_truncated = snapshot.get("sensors_truncated", False)
    enrollments_truncated = snapshot.get("enrollments_truncated", False)
    if type(sensors_truncated) is not bool or type(enrollments_truncated) is not bool:
        raise ValueError("runtime sensor health truncation state is invalid")

    items = [_sensor_health(row, as_of=observed_at) for row in sensor_rows]
    enrollments = [
        _enrollment_health(row, as_of=observed_at) for row in enrollment_rows
    ]
    pending = sum(item["state"] == "pending" for item in enrollments)
    active = sum(item["lifecycle_state"] == "active" for item in items)
    coverage_counts = {
        state: sum(item["coverage_state"] == state for item in items)
        for state in ("complete", "partial", "unknown", "not_supported", "failed")
    }
    return {
        "as_of": observed_at,
        "summary": {
            "expected": active + pending,
            "enrolled": len(items),
            "pending_enrollment": pending,
            "reporting": sum(item["reporting_state"] == "fresh" for item in items),
            "fresh": sum(item["reporting_state"] == "fresh" for item in items),
            "stale": sum(item["reporting_state"] == "stale" for item in items),
            "silent": sum(item["reporting_state"] == "silent" for item in items),
            "disabled": sum(item["lifecycle_state"] == "disabled" for item in items),
            "deleted": sum(item["lifecycle_state"] == "deleted" for item in items),
            "source_degraded": sum(
                item["source_health_state"] in {"degraded", "unsupported"}
                for item in items
            ),
            "pipeline_incomplete": sum(
                item["lifecycle_state"] == "active"
                and item["pipeline"]["state"] != "complete"
                for item in items
            ),
            "truncated": sensors_truncated or enrollments_truncated,
            "coverage": coverage_counts,
        },
        "items": items,
        "pending_enrollments": enrollments,
        "truncated": {
            "sensors": sensors_truncated,
            "pending_enrollments": enrollments_truncated,
        },
    }


def _sensor_health(row: object, *, as_of: datetime) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise ValueError("runtime sensor health row is invalid")
    lifecycle = _closed_text(row, "lifecycle_state", {"active", "disabled", "deleted"})
    source_contract = _closed_text(
        row,
        "source_contract",
        {"agent_beacon", "openshell", "otlp_genai", "runtime_sensor"},
    )
    cadence = _bounded_int(row, "expected_cadence_seconds", minimum=10, maximum=86_400)
    last_accepted = _timestamp(row, "last_accepted_at")
    freshness_seconds = max(300, cadence * 2)
    freshness_deadline = (
        last_accepted + timedelta(seconds=freshness_seconds)
        if last_accepted is not None
        else None
    )
    if lifecycle == "deleted":
        reporting_state = "deleted"
    elif lifecycle == "disabled":
        reporting_state = "disabled"
    elif last_accepted is None:
        reporting_state = "silent"
    elif as_of <= freshness_deadline:
        reporting_state = "fresh"
    else:
        reporting_state = "stale"

    last_schema_rejection = _timestamp(row, "last_schema_rejection_at")
    schema_is_current = _newer_than(last_schema_rejection, last_accepted)
    schema_state = "unsupported" if schema_is_current else "supported"
    last_otlp_rejection = _timestamp(row, "last_otlp_rejection_at")
    last_otlp_rejection_code = _closed_optional_text(
        row.get("last_otlp_rejection_code"),
        {
            "attempt_expired",
            "capacity_exceeded",
            "invalid_payload",
            "profile_rejected",
            "rate_limited",
            "request_too_large",
            "unsupported_scope_schema",
            "unsupported_signal",
        },
        field="last_otlp_rejection_code",
    )
    otlp_rejection_is_current = _newer_than(last_otlp_rejection, last_accepted)
    otlp_unsupported = otlp_rejection_is_current and last_otlp_rejection_code in {
        "unsupported_scope_schema",
        "unsupported_signal",
    }
    last_auth_failure = _timestamp(row, "last_auth_failure_at")
    auth_is_current = _newer_than(last_auth_failure, last_accepted)
    auth_state = "informational" if auth_is_current else "healthy"
    last_auth_code = _optional_text(row.get("last_auth_failure_code"))
    tamper_suspected = auth_is_current and last_auth_code in _TAMPER_CODES

    unresolved_gaps = _count(row, "unresolved_gap_count")
    last_loss = _timestamp(row, "last_loss_at")
    last_contradiction = _timestamp(row, "last_contradiction_at")
    last_clock_skew = _timestamp(row, "last_clock_skew_at")
    latest_evidence_accepted = _timestamp(row, "latest_evidence_accepted_at")
    current_loss = _newer_than(last_loss, last_accepted)
    current_contradiction = _newer_than(last_contradiction, last_accepted)
    current_clock_skew = _newer_than(last_clock_skew, latest_evidence_accepted)
    continuity_state = (
        "incomplete"
        if unresolved_gaps or current_loss or current_contradiction or current_clock_skew
        else "complete"
    )

    pipeline = _pipeline_health(
        row, as_of=as_of, latest_evidence_accepted=latest_evidence_accepted
    )
    reasons: list[str] = []
    if lifecycle != "active":
        reasons.append(f"sensor_{lifecycle}")
    if reporting_state == "silent":
        reasons.append("never_reported")
    elif reporting_state == "stale":
        reasons.append("reporting_stale")
    if unresolved_gaps:
        reasons.append("unresolved_sequence_gap")
    if current_loss:
        reasons.append("loss_reported")
    if current_contradiction:
        reasons.append("sequence_contradiction")
    if current_clock_skew:
        reasons.append("source_clock_skew")
    if schema_is_current:
        reasons.append("unsupported_schema")
    if otlp_rejection_is_current:
        reasons.append(last_otlp_rejection_code or "otlp_request_rejected")
    if pipeline["state"] != "complete":
        reasons.append(pipeline["state"])
    behavior_state = pipeline["behavior_state"]
    if behavior_state in {
        "unsupported",
        "unavailable",
        "inconclusive",
        "abstained",
        "failed",
    }:
        reasons.append(f"reasoner_{behavior_state}")

    source_degraded = any(
        (
            unresolved_gaps,
            current_loss,
            current_contradiction,
            current_clock_skew,
            otlp_rejection_is_current,
        )
    )
    if lifecycle == "deleted":
        source_health_state = "deleted"
    elif lifecycle == "disabled":
        source_health_state = "disabled"
    elif schema_is_current or otlp_unsupported:
        source_health_state = "unsupported"
    elif reporting_state == "silent":
        source_health_state = "silent"
    elif reporting_state == "stale":
        source_health_state = "stale"
    elif source_degraded:
        source_health_state = "degraded"
    else:
        source_health_state = "healthy"

    if pipeline["state"] in _FAILED_PIPELINE_STATES:
        coverage_state = "failed"
    elif (
        schema_is_current
        or otlp_unsupported
        or pipeline["state"] == "normalization_unsupported"
    ):
        coverage_state = "not_supported"
    elif lifecycle != "active" or reporting_state != "fresh":
        coverage_state = "unknown"
    elif pipeline["state"] in _PENDING_PIPELINE_STATES or pipeline["state"] == "no_evidence":
        coverage_state = "unknown"
    elif source_degraded or pipeline["state"] == "partial":
        coverage_state = "partial"
    else:
        coverage_state = "complete"

    return {
        "id": str(row["id"]),
        "display_name": str(row["display_name"]),
        "environment": str(row["environment"]),
        "source_contract": source_contract,
        "workload_asset_id": (
            str(row["workload_asset_id"])
            if row.get("workload_asset_id") is not None
            else None
        ),
        "epoch": _bounded_int(row, "epoch", minimum=1, maximum=2_147_483_647),
        "lifecycle_state": lifecycle,
        "expected": lifecycle == "active",
        "enrolled": True,
        "expected_cadence_seconds": cadence,
        "freshness_window_seconds": freshness_seconds,
        "freshness_deadline_at": freshness_deadline,
        "reporting_state": reporting_state,
        "source_health_state": source_health_state,
        "coverage_state": coverage_state,
        "coverage_reasons": list(dict.fromkeys(reasons)),
        "last_initiated_at": _timestamp(row, "last_initiated_at"),
        "last_accepted_at": last_accepted,
        "last_normalized_at": _timestamp(row, "last_normalized_at"),
        "continuity": {
            "state": continuity_state,
            "highest_contiguous_sequence": _count(row, "highest_contiguous_sequence"),
            "highest_accepted_sequence": _count(row, "highest_accepted_sequence"),
            "unresolved_gap_count": unresolved_gaps,
            "unresolved_sequence_count": _count(row, "unresolved_sequence_count"),
            "accepted_count": _count(row, "accepted_count"),
            "duplicate_count": _count(row, "duplicate_count"),
            "contradiction_count": _count(row, "contradiction_count"),
            "loss_count": _count(row, "loss_count"),
            "clock_skew_count": _count(row, "clock_skew_count"),
            "last_loss_at": last_loss,
            "last_duplicate_at": _timestamp(row, "last_duplicate_at"),
            "last_contradiction_at": last_contradiction,
            "last_clock_skew_at": last_clock_skew,
        },
        "schema": {
            "state": schema_state,
            "requested_version": _optional_text(row.get("requested_schema_version")),
            "resolved_version": _optional_text(row.get("resolved_schema_version")),
            "rejection_count": _count(row, "schema_rejection_count"),
            "last_rejection_at": last_schema_rejection,
            "last_unsupported_version": _optional_text(
                row.get("last_unsupported_schema_version")
            ),
        },
        "otlp": {
            "applicable": source_contract == "otlp_genai",
            "projection_present": row.get("otlp_projection_receipt_id") is not None,
            "rejection_count": _count(row, "otlp_rejection_count"),
            "last_rejection_at": last_otlp_rejection,
            "last_rejection_code": last_otlp_rejection_code,
            "profile_schema": _closed_optional_text(
                row.get("otlp_profile_schema"),
                {"denali.otlp_genai.metadata.v1"},
                field="otlp_profile_schema",
            ),
            "signal": _closed_optional_text(
                row.get("otlp_signal"),
                {"logs", "traces"},
                field="otlp_signal",
            ),
            "record_count": _optional_count(row, "otlp_record_count"),
            "redacted_attribute_count": _optional_count(
                row, "otlp_redacted_attribute_count"
            ),
            "redacted_families": _bounded_text_list(
                row.get("otlp_redacted_families")
            ),
            "unmapped_attribute_count": _optional_count(
                row, "otlp_unmapped_attribute_count"
            ),
            "upstream_dropped_attributes_count": _optional_count(
                row, "otlp_upstream_dropped_attributes_count"
            ),
            "upstream_dropped_events_count": _optional_count(
                row, "otlp_upstream_dropped_events_count"
            ),
            "upstream_dropped_links_count": _optional_count(
                row, "otlp_upstream_dropped_links_count"
            ),
        },
        "authentication": {
            "state": auth_state,
            "failure_count": _count(row, "auth_failure_count"),
            "last_failure_at": last_auth_failure,
            "last_failure_code": last_auth_code,
            "tamper_suspected": tamper_suspected,
        },
        "pipeline": pipeline,
    }


def _pipeline_health(
    row: dict[str, Any],
    *,
    as_of: datetime,
    latest_evidence_accepted: datetime | None,
) -> dict[str, Any]:
    receipt_id = row.get("latest_receipt_id")
    normalization_state = _optional_text(row.get("normalization_state"))
    evaluation_state = _optional_text(row.get("evaluation_state"))
    evaluation_coverage = _closed_optional_text(
        row.get("evaluation_coverage_state"),
        {"complete", "failed", "not_supported", "partial", "unknown"},
        field="evaluation_coverage_state",
    )
    normalization_coverage = _closed_optional_text(
        row.get("normalization_coverage_state"),
        {"complete", "failed", "partial", "unknown", "unsupported"},
        field="normalization_coverage_state",
    )
    behavior_state = _optional_text(row.get("behavior_state")) or "not_requested"
    source_contract = _closed_text(
        row,
        "source_contract",
        {"agent_beacon", "openshell", "otlp_genai", "runtime_sensor"},
    )
    if receipt_id is None:
        state = "no_evidence"
    elif source_contract == "otlp_genai" and row.get("otlp_projection_receipt_id") is None:
        state = "otlp_projection_missing"
    elif normalization_state is None:
        state = "normalization_missing"
    elif normalization_state == "queued":
        state = "normalization_queued"
    elif normalization_state == "running":
        state = "normalizing"
    elif normalization_state == "failed":
        state = "normalization_failed"
    elif evaluation_state is None:
        state = "evaluation_missing"
    elif evaluation_state == "queued":
        state = "evaluation_queued"
    elif evaluation_state == "running":
        state = "evaluating"
    elif evaluation_state == "failed":
        state = "evaluation_failed"
    elif normalization_coverage == "failed":
        state = "normalization_failed"
    elif normalization_coverage == "unsupported":
        state = "normalization_unsupported"
    elif evaluation_state == "succeeded" and normalization_coverage is None:
        state = "normalization_coverage_unknown"
    elif evaluation_state == "succeeded" and behavior_state in {"pending", "queued"}:
        state = "behavior_queued"
    elif evaluation_state == "succeeded" and behavior_state == "running":
        state = "reasoning"
    elif evaluation_state == "succeeded" and behavior_state == "failed":
        state = "behavior_failed"
    elif (
        evaluation_state == "succeeded"
        and evaluation_coverage == "complete"
        and normalization_coverage == "complete"
        and behavior_state == "complete"
    ):
        state = "complete"
    else:
        state = "partial"

    normalization_completed = _timestamp(row, "normalization_completed_at")
    evaluation_completed = _timestamp(row, "evaluation_completed_at")
    return {
        "state": state,
        "latest_receipt_id": str(receipt_id) if receipt_id is not None else None,
        "latest_evidence_accepted_at": latest_evidence_accepted,
        "normalization_job_id": (
            str(row["normalization_job_id"])
            if row.get("normalization_job_id") is not None
            else None
        ),
        "normalization_state": normalization_state,
        "normalization_error_code": _optional_text(
            row.get("normalization_error_code")
        ),
        "normalization_coverage_state": normalization_coverage,
        "normalization_completed_at": normalization_completed,
        "normalization_lag_seconds": _lag_seconds(
            latest_evidence_accepted, normalization_completed, as_of
        ),
        "evaluation_job_id": (
            str(row["evaluation_job_id"])
            if row.get("evaluation_job_id") is not None
            else None
        ),
        "evaluation_state": evaluation_state,
        "evaluation_coverage_state": evaluation_coverage,
        "evaluation_error_code": _optional_text(row.get("evaluation_error_code")),
        "evaluation_completed_at": evaluation_completed,
        "evaluation_lag_seconds": _lag_seconds(
            latest_evidence_accepted, evaluation_completed, as_of
        ),
        "behavior_state": behavior_state,
        "source_observed_started_at": _timestamp(row, "source_observed_started_at"),
        "source_observed_ended_at": _timestamp(row, "source_observed_ended_at"),
    }


def _enrollment_health(row: object, *, as_of: datetime) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise ValueError("runtime sensor enrollment health row is invalid")
    expires_at = _timestamp(row, "expires_at")
    if expires_at is None:
        raise ValueError("runtime sensor enrollment expiry is missing")
    pending = expires_at > as_of
    return {
        "id": str(row["id"]),
        "display_name": str(row["display_name"]),
        "environment": str(row["environment"]),
        "source_contract": _closed_text(
            row,
            "source_contract",
            {"agent_beacon", "openshell", "otlp_genai", "runtime_sensor"},
        ),
        "workload_asset_id": (
            str(row["workload_asset_id"])
            if row.get("workload_asset_id") is not None
            else None
        ),
        "expected_cadence_seconds": _bounded_int(
            row, "expected_cadence_seconds", minimum=10, maximum=86_400
        ),
        "state": "pending" if pending else "expired",
        "expected": pending,
        "enrolled": False,
        "created_at": _timestamp(row, "created_at"),
        "expires_at": expires_at,
    }


def _newer_than(value: datetime | None, baseline: datetime | None) -> bool:
    # PostgreSQL now() is transaction-scoped, so a receipt and the integrity event
    # derived in that same transaction legitimately share an exact timestamp.
    return value is not None and (baseline is None or value >= baseline)


def _lag_seconds(
    started_at: datetime | None, completed_at: datetime | None, as_of: datetime
) -> int | None:
    if started_at is None:
        return None
    endpoint = completed_at or as_of
    return max(0, int((endpoint - started_at).total_seconds()))


def _timestamp(row: dict[str, Any], key: str) -> datetime | None:
    value = row.get(key)
    if value is None:
        return None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError(f"runtime sensor {key} must include a timezone")
    return value


def _count(row: dict[str, Any], key: str) -> int:
    value = row.get(key)
    if value is None:
        return 0
    if type(value) is not int or value < 0:
        raise ValueError(f"runtime sensor {key} is invalid")
    return value


def _optional_count(row: dict[str, Any], key: str) -> int | None:
    value = row.get(key)
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError(f"runtime sensor {key} is invalid")
    return value


def _bounded_int(
    row: dict[str, Any], key: str, *, minimum: int, maximum: int
) -> int:
    value = row.get(key)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"runtime sensor {key} is invalid")
    return value


def _closed_text(row: dict[str, Any], key: str, allowed: set[str]) -> str:
    value = row.get(key)
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"runtime sensor {key} is invalid")
    return value


def _optional_text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _closed_optional_text(
    value: object, allowed: set[str], *, field: str
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"runtime sensor {field} is invalid")
    return value


def _bounded_text_list(value: object) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) > 32:
        raise ValueError("runtime sensor OTLP redacted families are invalid")
    if (
        any(
            not isinstance(item, str) or item not in _OTLP_REDACTED_FAMILIES
            for item in value
        )
        or len(set(value)) != len(value)
    ):
        raise ValueError("runtime sensor OTLP redacted families are invalid")
    return list(value)
