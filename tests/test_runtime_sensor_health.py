from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from denali.runtime_sensor_health import build_runtime_sensor_health

NOW = datetime(2026, 12, 20, 1, 0, tzinfo=UTC)


def _row(**overrides):
    accepted = NOW - timedelta(seconds=30)
    row = {
        "id": "11111111-1111-4111-8111-111111111111",
        "display_name": "Eiger runtime sensor",
        "environment": "denali-dev",
        "source_contract": "runtime_sensor",
        "workload_asset_id": None,
        "expected_cadence_seconds": 60,
        "epoch": 1,
        "lifecycle_state": "active",
        "schema_rejection_count": 0,
        "last_schema_rejection_at": None,
        "last_unsupported_schema_version": None,
        "otlp_rejection_count": 0,
        "last_otlp_rejection_at": None,
        "last_otlp_rejection_code": None,
        "auth_failure_count": 0,
        "last_auth_failure_at": None,
        "last_auth_failure_code": None,
        "highest_contiguous_sequence": 3,
        "highest_accepted_sequence": 3,
        "accepted_count": 1,
        "duplicate_count": 0,
        "contradiction_count": 0,
        "loss_count": 0,
        "last_accepted_at": accepted,
        "last_normalized_at": accepted + timedelta(seconds=2),
        "last_initiated_at": accepted - timedelta(seconds=1),
        "latest_receipt_id": "22222222-2222-4222-8222-222222222222",
        "latest_evidence_accepted_at": accepted,
        "requested_schema_version": "1",
        "resolved_schema_version": "1",
        "source_observed_started_at": accepted - timedelta(seconds=3),
        "source_observed_ended_at": accepted - timedelta(seconds=1),
        "normalization_job_id": "33333333-3333-4333-8333-333333333333",
        "normalization_state": "succeeded",
        "normalization_error_code": None,
        "normalization_coverage_state": "complete",
        "normalization_completed_at": accepted + timedelta(seconds=2),
        "evaluation_job_id": "44444444-4444-4444-8444-444444444444",
        "evaluation_state": "succeeded",
        "evaluation_coverage_state": "complete",
        "behavior_state": "complete",
        "evaluation_error_code": None,
        "evaluation_completed_at": accepted + timedelta(seconds=4),
        "unresolved_gap_count": 0,
        "unresolved_sequence_count": 0,
        "clock_skew_count": 0,
        "last_clock_skew_at": None,
        "last_loss_at": None,
        "last_duplicate_at": None,
        "last_contradiction_at": None,
        "otlp_projection_receipt_id": None,
        "otlp_profile_schema": None,
        "otlp_signal": None,
        "otlp_record_count": None,
        "otlp_redacted_attribute_count": None,
        "otlp_redacted_families": None,
        "otlp_unmapped_attribute_count": None,
        "otlp_upstream_dropped_attributes_count": None,
        "otlp_upstream_dropped_events_count": None,
        "otlp_upstream_dropped_links_count": None,
    }
    row.update(overrides)
    return row


def test_complete_health_keeps_source_pipeline_and_coverage_separate() -> None:
    result = build_runtime_sensor_health(
        {"sensors": [_row()], "enrollments": []}, as_of=NOW
    )

    item = result["items"][0]
    assert item["reporting_state"] == "fresh"
    assert item["source_health_state"] == "healthy"
    assert item["pipeline"]["state"] == "complete"
    assert item["coverage_state"] == "complete"
    assert item["coverage_reasons"] == []
    assert item["pipeline"]["normalization_lag_seconds"] == 2
    assert item["pipeline"]["evaluation_lag_seconds"] == 4
    assert result["summary"]["coverage"]["complete"] == 1
    assert item["otlp"]["applicable"] is False
    assert item["otlp"]["projection_present"] is False
    assert item["otlp"]["record_count"] is None


def test_agent_beacon_uses_common_health_contract_without_otlp_projection() -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    source_contract="agent_beacon",
                    display_name="Eiger Agent Beacon adapter",
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_contract"] == "agent_beacon"
    assert item["reporting_state"] == "fresh"
    assert item["source_health_state"] == "healthy"
    assert item["coverage_state"] == "complete"
    assert item["otlp"]["applicable"] is False
    assert item["otlp"]["projection_present"] is False


def test_reasoner_gap_does_not_relabel_a_fresh_source_as_unhealthy() -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    behavior_state="unsupported",
                    evaluation_coverage_state="complete",
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_health_state"] == "healthy"
    assert item["pipeline"]["state"] == "partial"
    assert item["coverage_state"] == "partial"
    assert "reasoner_unsupported" in item["coverage_reasons"]


@pytest.mark.parametrize(
    ("behavior_state", "pipeline_state", "coverage_state"),
    [
        ("queued", "behavior_queued", "unknown"),
        ("running", "reasoning", "unknown"),
        ("failed", "behavior_failed", "failed"),
    ],
)
def test_behavior_execution_state_preserves_pending_and_terminal_failure(
    behavior_state: str, pipeline_state: str, coverage_state: str
) -> None:
    result = build_runtime_sensor_health(
        {"sensors": [_row(behavior_state=behavior_state)], "enrollments": []},
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_health_state"] == "healthy"
    assert item["pipeline"]["state"] == pipeline_state
    assert item["coverage_state"] == coverage_state


def test_silence_unsupported_schema_and_tamper_are_never_complete() -> None:
    failure_at = NOW - timedelta(seconds=5)
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    last_accepted_at=None,
                    last_normalized_at=None,
                    latest_receipt_id=None,
                    latest_evidence_accepted_at=None,
                    normalization_job_id=None,
                    normalization_state=None,
                    evaluation_job_id=None,
                    evaluation_state=None,
                    evaluation_coverage_state=None,
                    behavior_state=None,
                    schema_rejection_count=1,
                    last_schema_rejection_at=failure_at,
                    last_unsupported_schema_version="2",
                    auth_failure_count=2,
                    last_auth_failure_at=failure_at,
                    last_auth_failure_code="body_digest_mismatch",
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["reporting_state"] == "silent"
    assert item["source_health_state"] == "unsupported"
    assert item["coverage_state"] == "not_supported"
    assert item["authentication"]["tamper_suspected"] is True
    assert set(item["coverage_reasons"]) >= {
        "never_reported",
        "unsupported_schema",
        "no_evidence",
    }
    assert item["authentication"]["state"] == "informational"


@pytest.mark.parametrize(
    ("code", "tamper_suspected"),
    [
        ("invalid_signature", False),
        ("body_digest_mismatch", True),
        ("request_binding_mismatch", True),
        ("timestamp_window", False),
        ("nonce_replay_or_window", False),
    ],
)
def test_rejected_ingress_is_informational_not_a_coverage_conclusion(
    code: str, tamper_suspected: bool
) -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    auth_failure_count=7,
                    last_auth_failure_at=NOW - timedelta(seconds=5),
                    last_auth_failure_code=code,
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["authentication"] == {
        "state": "informational",
        "failure_count": 7,
        "last_failure_at": NOW - timedelta(seconds=5),
        "last_failure_code": code,
        "tamper_suspected": tamper_suspected,
    }
    assert item["source_health_state"] == "healthy"
    assert item["coverage_state"] == "complete"
    assert item["coverage_reasons"] == []
    assert result["summary"]["source_degraded"] == 0


def test_unresolved_gap_and_current_clock_skew_degrade_fresh_reporting() -> None:
    accepted = NOW - timedelta(seconds=30)
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    last_accepted_at=accepted,
                    unresolved_gap_count=2,
                    unresolved_sequence_count=7,
                    clock_skew_count=1,
                    last_clock_skew_at=accepted,
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["reporting_state"] == "fresh"
    assert item["source_health_state"] == "degraded"
    assert item["coverage_state"] == "partial"
    assert item["continuity"]["state"] == "incomplete"
    assert item["continuity"]["unresolved_sequence_count"] == 7


def test_expected_pending_enrollment_is_not_reported_as_enrolled() -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [],
            "enrollments": [
                {
                    "id": "55555555-5555-4555-8555-555555555555",
                    "display_name": "Expected OpenShell sender",
                    "environment": "denali-dev",
                    "source_contract": "openshell",
                    "workload_asset_id": None,
                    "expected_cadence_seconds": 300,
                    "created_at": NOW - timedelta(minutes=1),
                    "expires_at": NOW + timedelta(minutes=5),
                }
            ],
        },
        as_of=NOW,
    )

    enrollment = result["pending_enrollments"][0]
    assert enrollment["expected"] is True
    assert enrollment["enrolled"] is False
    assert result["summary"]["expected"] == 1
    assert result["summary"]["enrolled"] == 0
    assert result["summary"]["reporting"] == 0


def test_projection_rejects_naive_health_time() -> None:
    with pytest.raises(ValueError, match="timezone"):
        build_runtime_sensor_health(
            {"sensors": [], "enrollments": []},
            as_of=datetime(2026, 12, 20, 1, 0),
        )


def test_truncation_is_explicitly_incomplete() -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [],
            "enrollments": [],
            "sensors_truncated": True,
            "enrollments_truncated": False,
        },
        as_of=NOW,
    )

    assert result["summary"]["truncated"] is True
    assert result["truncated"] == {
        "sensors": True,
        "pending_enrollments": False,
    }


def test_complete_otlp_projection_exposes_bounded_privacy_and_loss_metadata() -> None:
    receipt_id = "22222222-2222-4222-8222-222222222222"
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    source_contract="otlp_genai",
                    otlp_projection_receipt_id=receipt_id,
                    otlp_profile_schema="denali.otlp_genai.metadata.v1",
                    otlp_signal="traces",
                    otlp_record_count=3,
                    otlp_redacted_attribute_count=5,
                    otlp_redacted_families=["model_input", "span_name"],
                    otlp_unmapped_attribute_count=0,
                    otlp_upstream_dropped_attributes_count=0,
                    otlp_upstream_dropped_events_count=0,
                    otlp_upstream_dropped_links_count=0,
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["coverage_state"] == "complete"
    assert item["otlp"] == {
        "applicable": True,
        "projection_present": True,
        "rejection_count": 0,
        "last_rejection_at": None,
        "last_rejection_code": None,
        "profile_schema": "denali.otlp_genai.metadata.v1",
        "signal": "traces",
        "record_count": 3,
        "redacted_attribute_count": 5,
        "redacted_families": ["model_input", "span_name"],
        "unmapped_attribute_count": 0,
        "upstream_dropped_attributes_count": 0,
        "upstream_dropped_events_count": 0,
        "upstream_dropped_links_count": 0,
    }


@pytest.mark.parametrize(
    "code", ["unsupported_scope_schema", "unsupported_signal"]
)
def test_current_unsupported_otlp_contract_is_not_supported(code: str) -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    source_contract="otlp_genai",
                    otlp_rejection_count=1,
                    last_otlp_rejection_at=NOW - timedelta(seconds=5),
                    last_otlp_rejection_code=code,
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_health_state"] == "unsupported"
    assert item["coverage_state"] == "not_supported"
    assert code in item["coverage_reasons"]


@pytest.mark.parametrize(
    "code",
    ["invalid_payload", "profile_rejected", "rate_limited", "request_too_large"],
)
def test_current_operational_otlp_rejection_degrades_without_claiming_unsupported(
    code: str,
) -> None:
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    source_contract="otlp_genai",
                    otlp_projection_receipt_id="22222222-2222-4222-8222-222222222222",
                    otlp_rejection_count=2,
                    last_otlp_rejection_at=NOW - timedelta(seconds=5),
                    last_otlp_rejection_code=code,
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_health_state"] == "degraded"
    assert item["coverage_state"] == "partial"


def test_later_success_makes_prior_otlp_rejection_historical() -> None:
    accepted = NOW - timedelta(seconds=30)
    result = build_runtime_sensor_health(
        {
            "sensors": [
                _row(
                    source_contract="otlp_genai",
                    otlp_projection_receipt_id="22222222-2222-4222-8222-222222222222",
                    last_accepted_at=accepted,
                    latest_evidence_accepted_at=accepted,
                    otlp_rejection_count=1,
                    last_otlp_rejection_at=accepted - timedelta(seconds=1),
                    last_otlp_rejection_code="invalid_payload",
                )
            ],
            "enrollments": [],
        },
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["source_health_state"] == "healthy"
    assert item["coverage_state"] == "complete"
    assert item["otlp"]["rejection_count"] == 1


def test_missing_otlp_projection_is_unknown_not_zero_record_coverage() -> None:
    result = build_runtime_sensor_health(
        {"sensors": [_row(source_contract="otlp_genai")], "enrollments": []},
        as_of=NOW,
    )

    item = result["items"][0]
    assert item["pipeline"]["state"] == "otlp_projection_missing"
    assert item["coverage_state"] == "unknown"
    assert "otlp_projection_missing" in item["coverage_reasons"]
    assert item["otlp"]["record_count"] is None


def test_missing_and_unsupported_normalization_coverage_remain_distinct() -> None:
    missing = build_runtime_sensor_health(
        {
            "sensors": [_row(normalization_coverage_state=None)],
            "enrollments": [],
        },
        as_of=NOW,
    )["items"][0]
    unsupported = build_runtime_sensor_health(
        {
            "sensors": [_row(normalization_coverage_state="unsupported")],
            "enrollments": [],
        },
        as_of=NOW,
    )["items"][0]

    assert missing["pipeline"]["state"] == "normalization_coverage_unknown"
    assert missing["coverage_state"] == "unknown"
    assert unsupported["pipeline"]["state"] == "normalization_unsupported"
    assert unsupported["coverage_state"] == "not_supported"


@pytest.mark.parametrize(
    "families",
    [
        ["unknown_family"],
        ["model_input", "model_input"],
        ["model_input"] * 33,
        "model_input",
        [1],
    ],
)
def test_otlp_redaction_family_projection_fails_closed(families: object) -> None:
    with pytest.raises(ValueError, match="redacted families"):
        build_runtime_sensor_health(
            {
                "sensors": [
                    _row(
                        source_contract="otlp_genai",
                        otlp_projection_receipt_id=(
                            "22222222-2222-4222-8222-222222222222"
                        ),
                        otlp_redacted_families=families,
                    )
                ],
                "enrollments": [],
            },
            as_of=NOW,
        )
