import os
import uuid
from datetime import UTC, datetime

import pytest

from denali.demo_attack_replay import (
    build_anna_attack_bundle,
    ingest_anna_attack_stage,
)
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


def test_staged_replay_opens_five_real_evidence_linked_detections(tmp_path) -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant = str(uuid.uuid4())
    scenario = "anna-postgres-replay"
    expected = {
        "baseline": 0,
        "pressure": 0,
        "escape": 5,
    }
    for index, stage in enumerate(("baseline", "pressure", "escape")):
        bundle = build_anna_attack_bundle(
            tmp_path / stage,
            stage=stage,
            scenario_id=scenario,
            started_at=datetime(2026, 12, 9, 18, index, tzinfo=UTC),
        )
        result = ingest_anna_attack_stage(repository, tenant, bundle)
        open_shell_confirmed = sum(
            item["confirmed_detections"]
            for item in result["evaluation"]["evaluations"]
            if item["rule_uid"]
            in {
                "DENALI-RUNTIME-OPENSHELL-BOUNDARY-001",
                "DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001",
                "DENALI-RUNTIME-DENIAL-PATH-001",
                "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001",
                "DENALI-RUNTIME-POLICY-MISMATCH-001",
            }
        )
        assert open_shell_confirmed == expected[stage]

    rows = repository.list_runtime_detections(tenant)
    assert len(rows) == 5
    assert {row["severity"] for row in rows} == {"critical", "high"}
    assert all("[SIMULATED]" in row["title"] or row["rule_uid"] in {
        "DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001",
        "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001",
    } for row in rows)
