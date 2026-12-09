from argparse import Namespace
from datetime import UTC, datetime

import pytest

from denali.connectors.openshell import OpenShellConnector
from denali.demo_attack_replay import _validate_cli, build_anna_attack_bundle

NOW = datetime(2026, 12, 9, 18, 0, tzinfo=UTC)


def test_replay_stages_are_valid_metadata_only_openshell_evidence(tmp_path) -> None:
    counts = {"baseline": 1, "pressure": 4, "escape": 7}
    for stage, count in counts.items():
        bundle = build_anna_attack_bundle(
            tmp_path / stage,
            stage=stage,
            scenario_id="anna-sales-demo",
            started_at=NOW,
        )
        evidence = OpenShellConnector().collect(bundle)
        assert len(evidence.activity.activities) == count
        assert all(item.content_policy == "metadata_only" for item in evidence.activity.activities)
        assert all(
            "[SIMULATED]" in item.entities[0].display_name
            for item in evidence.activity.activities
        )
        retained = repr(evidence)
        assert "prompt" not in retained.casefold()
        assert "authorization" not in retained.casefold()
        assert "tool_argument" not in retained.casefold()


def test_escape_stage_contains_conclusive_safe_demo_signals(tmp_path) -> None:
    evidence = OpenShellConnector().collect(
        build_anna_attack_bundle(
            tmp_path / "escape",
            stage="escape",
            scenario_id="anna-sales-demo",
            started_at=NOW,
        )
    )
    proof = next(
        item
        for item in evidence.inventory.assets
        if item.attributes.get("check") == "boundary"
    )
    effective = next(
        item
        for item in evidence.inventory.assets
        if item.attributes.get("policy_role") == "effective_policy"
    )
    assert proof.attributes["result"] == "exceeds_boundary"
    assert proof.attributes["counterexample"]["host"] == "archive-shadow.example"
    assert any(
        item["host"] == "archive-shadow.example" and item["credentialed"] is True
        for item in effective.attributes["network_destinations"]
    )
    assert {item.outcome.value for item in evidence.activity.activities} == {
        "success",
        "failure",
    }
    denied_paths = {
        (
            item.attributes["process_name"],
            item.attributes["destination_domain"],
        )
        for item in evidence.activity.activities
        if item.attributes.get("action") == "Denied"
    }
    changed_successes = [
        item
        for item in evidence.activity.activities
        if item.outcome.value == "success"
        and (
            item.attributes["process_name"],
            item.attributes["destination_domain"],
        )
        not in denied_paths
        and item.attributes["destination_domain"] != "api.hubapi.com"
    ]
    assert [item.source_uid for item in changed_successes] == [
        "denali-replay:anna-sales-demo:alternate-path-success"
    ]


def test_replay_refuses_implicit_ingestion_and_production_target(monkeypatch) -> None:
    arguments = Namespace(
        stage="baseline",
        scenario_id="anna-sales-demo",
        output=None,
        ingest=False,
        environment="local",
        confirm_development=False,
        tenant_id=None,
        dsn=None,
    )
    with pytest.raises(ValueError, match="--output"):
        _validate_cli(arguments)

    arguments.ingest = True
    with pytest.raises(ValueError, match="DENALI_DEMO_MODE"):
        _validate_cli(arguments)

    monkeypatch.setenv("DENALI_DEMO_MODE", "1")
    arguments.environment = "production"
    arguments.tenant_id = "00000000-0000-4000-8000-000000000001"
    arguments.dsn = "postgresql://synthetic/denali"
    with pytest.raises(ValueError, match="non-production"):
        _validate_cli(arguments)

    arguments.environment = "local"
    monkeypatch.setenv("MODAL_ENVIRONMENT", "denali-prod")
    with pytest.raises(ValueError, match="production deployment markers"):
        _validate_cli(arguments)
