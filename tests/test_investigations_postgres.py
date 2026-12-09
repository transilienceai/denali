"""PostgreSQL proof for tenant-scoped, auditable investigation casework."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import psycopg
import pytest

from denali.investigations import InvestigationConflictError
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


def insert_detection(dsn: str, tenant_id: str, *, title: str, severity: str) -> str:
    detection_id = str(uuid.uuid4())
    observed_at = datetime.now(UTC)
    with psycopg.connect(dsn) as connection:
        connection.execute(
            """
            INSERT INTO runtime_detection
              (id, tenant_id, correlation_key, rule_uid, title, description, risk,
               investigation_guidance, severity, state, confidence, first_seen_at,
               last_seen_at, last_changed_at, last_evaluated_at)
            VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s, %s,
                    'open', 0.91, %s, %s, %s, %s)
            """,
            (
                detection_id,
                tenant_id,
                f"investigation-test:{uuid.uuid4()}",
                "DENALI-RUNTIME-TEST-001",
                title,
                "Exact observed activity requires analyst triage.",
                "The observed path may exceed the approved boundary.",
                "Validate identity, policy, and chronological evidence.",
                severity,
                observed_at,
                observed_at,
                observed_at,
                observed_at,
            ),
        )
    return detection_id


def test_investigation_casework_is_tenant_scoped_versioned_and_append_only() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = str(uuid.uuid4())
    other_tenant_id = str(uuid.uuid4())
    primary_id = insert_detection(
        DSN, tenant_id, title="New credentialed destination", severity="high"
    )
    supporting_id = insert_detection(
        DSN, tenant_id, title="Telemetry contradiction", severity="critical"
    )
    other_detection_id = insert_detection(
        DSN, other_tenant_id, title="Other tenant detection", severity="high"
    )

    created = repository.create_investigation(
        tenant_id,
        primary_id,
        title=None,
        summary="Triage the exact execution path.",
        priority=None,
        created_by="user_creator",
        assign_to_self=True,
    )
    assert created is not None
    investigation_id = str(created["id"])
    assert created["title"] == "New credentialed destination"
    assert created["priority"] == "high"
    assert created["owner_user_id"] == "user_creator"
    assert created["version"] == 1
    assert "tenant_id" not in created
    assert str(created["primary_detection"]["id"]) == primary_id
    assert created["events"][0]["event_type"] == "created"
    assert "Triage the exact execution path." not in str(created["events"])
    assert (
        repository.create_investigation(
            tenant_id,
            other_detection_id,
            title=None,
            summary="",
            priority=None,
            created_by="user_creator",
            assign_to_self=True,
        )
        is None
    )
    with pytest.raises(InvestigationConflictError, match="already has an active"):
        repository.create_investigation(
            tenant_id,
            primary_id,
            title="Duplicate active case",
            summary="",
            priority="critical",
            created_by="user_creator",
            assign_to_self=True,
        )

    updated = repository.update_investigation(
        tenant_id,
        investigation_id,
        expected_version=1,
        actor_user_id="user_analyst",
        changes={"status": "in_progress", "priority": "critical", "owner_user_id": None},
    )
    assert updated is not None
    assert updated["version"] == 2
    assert updated["owner_user_id"] is None
    assert [event["event_type"] for event in updated["events"]] == [
        "created",
        "status_changed",
        "priority_changed",
        "owner_changed",
    ]
    with pytest.raises(InvestigationConflictError, match="reload"):
        repository.update_investigation(
            tenant_id,
            investigation_id,
            expected_version=1,
            actor_user_id="user_stale",
            changes={"status": "monitoring"},
        )

    linked = repository.link_investigation_detection(
        tenant_id,
        investigation_id,
        supporting_id,
        expected_version=2,
        actor_user_id="user_analyst",
    )
    assert linked is not None
    assert linked["version"] == 3
    assert linked["detection_count"] == 2
    assert str(linked["supporting_detections"][0]["id"]) == supporting_id
    assert linked["events"][-1]["event_type"] == "detection_linked"
    with pytest.raises(ValueError, match="not found"):
        repository.link_investigation_detection(
            tenant_id,
            investigation_id,
            other_detection_id,
            expected_version=3,
            actor_user_id="user_analyst",
        )

    assert repository.get_investigation(other_tenant_id, investigation_id) is None
    assert repository.list_investigations(tenant_id)[0]["detection_count"] == 2
    assert str(
        repository.list_investigations(tenant_id, primary_detection_id=primary_id)[0]["id"]
    ) == investigation_id
    assert repository.list_investigations(
        tenant_id, primary_detection_id=other_detection_id
    ) == []
    assert repository.list_investigations(
        other_tenant_id, primary_detection_id=primary_id
    ) == []
    assert repository.list_investigations(other_tenant_id) == []
    assert repository.investigation_summary(tenant_id) == {
        "total": 1,
        "by_status": {"in_progress": 1},
        "active_by_priority": {"critical": 1},
        "unassigned_active": 1,
    }

    event_id = linked["events"][0]["id"]
    with psycopg.connect(DSN) as connection:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            connection.execute(
                "UPDATE runtime_investigation_event SET details = '{}'::jsonb WHERE id = %s",
                (event_id,),
            )
        connection.rollback()

    closed = repository.update_investigation(
        tenant_id,
        investigation_id,
        expected_version=3,
        actor_user_id="user_analyst",
        changes={"status": "closed"},
    )
    assert closed is not None
    assert closed["closed_at"] is not None
    replacement = repository.create_investigation(
        tenant_id,
        primary_id,
        title="Follow-up after closure",
        summary="New evidence justifies a separate case.",
        priority="high",
        created_by="user_creator",
        assign_to_self=False,
    )
    assert replacement is not None
    assert replacement["id"] != investigation_id
