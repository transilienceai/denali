"""Private diagnostics reuse trusted identity without jobs, writes or source collection."""

from __future__ import annotations

import copy
import inspect
import json
import subprocess
from types import SimpleNamespace
from uuid import uuid4

import psycopg
import pytest
from test_deployment_execution import JOB, load_graph
from test_deployment_readiness import database, values  # noqa: F401

from denali import deployment_diagnostics as diagnostics
from denali.deployment_readiness import (
    database_identity_from_environment,
    handoff_snapshot_from_environment,
)
from denali.store.repository import PostgresInventoryRepository


def github_target():
    return {
        "id": JOB,
        "provider": "github",
        "credential_type": "github_app",
        "declared_scopes": [
            "github.repository_metadata",
            "github.repository_contents",
            "github.actions_workflows",
        ],
        "credential_reference": {"installation_id": 123},
        "lifecycle_state": "active",
        "configuration": {
            "repositories": [
                {"id": index, "full_name": f"owner/repo-{index}"} for index in range(1, 114)
            ]
        },
        "coverage_plan": [],
    }


def test_stateless_github_uses_one_saved_repo_metadata_and_never_changes_pinned_original():
    target = github_target()
    before = copy.deepcopy(target)

    class Validator:
        def validate(self, current):
            assert len(current["configuration"]["repositories"]) == 1
            assert (
                current["configuration"]["repositories"][0]
                == before["configuration"]["repositories"][0]
            )
            assert current["declared_scopes"] == ["github.repository_metadata"]
            return {
                "credential_state": "passed",
                "started_at": "must-not-return",
                "summary": "SECRET",
                "results": [
                    {"state": "passed", "detail": "SECRET-SOURCE", "repository": "private"}
                ],
            }

    result = diagnostics.probe_target(target, adapters={"github": Validator()})
    assert result["state"] == "passed" and result["counts"]["passed"] == 1
    assert target == before
    assert "SECRET" not in repr(result) and "private" not in repr(result)
    assert "must-not-return" not in repr(result)


@pytest.mark.parametrize("provider,key", [("gcp", "projects"), ("azure", "subscriptions")])
def test_cloud_probe_stays_inside_one_exact_saved_target_and_first_existing_scope(provider, key):
    target = {
        "provider": provider,
        "declared_scopes": ["existing-scope", "other"],
        "configuration": {key: [{"id": "first-approved"}, {"id": "second-approved"}]},
        "coverage_plan": [{"plane": "declared"}, {"plane": "second"}],
    }
    original = copy.deepcopy(target)
    narrowed = diagnostics.narrowed_probe_target(target)
    assert narrowed["configuration"][key] == [{"id": "first-approved"}]
    assert narrowed["declared_scopes"] == ["existing-scope"]
    assert target == original


def test_bounded_probe_uses_existing_worker_identity_env_without_credential_argv(monkeypatch):
    monkeypatch.setenv("MODAL_IDENTITY_TOKEN", "PRIVATE-OIDC")
    response = {
        "provider": "github",
        "plane": "bounded_saved_scope_read",
        "stage": "provider_read",
        "state": "passed",
        "counts": {"passed": 1},
        "scope": "one_selected_target_and_first_declared_scope",
    }

    def run(command, **kwargs):
        assert command[-1] == JOB and "PRIVATE-OIDC" not in repr(command)
        assert kwargs["env"]["MODAL_IDENTITY_TOKEN"] == "PRIVATE-OIDC"
        assert kwargs["timeout"] == 20 and kwargs["capture_output"]
        return SimpleNamespace(returncode=0, stdout=json.dumps(response), stderr="PRIVATE-ERROR")

    assert diagnostics.bounded_provider_probe(JOB, run=run) == response


def test_timeout_is_unknown_and_never_retried_or_reported_as_healthy():
    calls = []

    def run(*args, **kwargs):
        calls.append(1)
        raise subprocess.TimeoutExpired("PRIVATE-COMMAND", timeout=20, stderr="PRIVATE-SECRET")

    value = diagnostics.bounded_provider_probe(JOB, run=run)
    assert value == {"stage": "deadline", "state": "unknown", "counts": {}}
    assert calls == [1] and "PRIVATE" not in repr(value)


@pytest.mark.parametrize(
    "poison",
    [
        {"detail": "PRIVATE-SECRET"},
        {"plane": "PRIVATE-SOURCE"},
        {"scope": "PRIVATE-TOKEN"},
        {"counts": {"passed": "PRIVATE-SECRET"}},
        {"provider": "PRIVATE-CUSTOMER"},
    ],
)
def test_child_payload_cannot_smuggle_secrets_through_diagnostic_metadata(poison):
    value = {
        "provider": "github",
        "plane": "bounded_saved_scope_read",
        "stage": "provider_read",
        "state": "failed",
        "counts": {"failed": 1},
        **poison,
    }
    result = diagnostics.bounded_provider_probe(
        JOB,
        run=lambda *a, **k: SimpleNamespace(
            returncode=0, stdout=json.dumps(value), stderr="PRIVATE-ERROR"
        ),
    )
    assert result["state"] == "unknown" and "PRIVATE" not in repr(result)


def test_invalid_identifier_cannot_query_any_tenant_or_launch_a_process():
    assert (
        diagnostics.bounded_provider_probe(
            "org_untrusted", run=lambda *a, **k: pytest.fail("child")
        )["stage"]
        == "binding"
    )


def test_standby_diagnostic_branch_never_claims_or_dispatches_and_uses_existing_subject(
    monkeypatch,
):
    from denali.deployment_execution import DeploymentExecution

    graph = load_graph(monkeypatch, "standby")
    monkeypatch.setattr(DeploymentExecution, "verify_database", lambda *a, **k: None)
    globals_ = graph["validation_worker"].__globals__
    globals_["_configure_aws_oidc"] = globals_["_configure_gcp_oidc"] = lambda: None
    monkeypatch.setattr(
        diagnostics,
        "bounded_provider_probe",
        lambda identifier: {"provider": "github", "state": "passed", "counts": {"passed": 1}},
    )
    monkeypatch.setattr(
        "denali.store.repository.PostgresInventoryRepository",
        lambda *a, **k: pytest.fail("worker claimed or wrote a job"),
    )
    assert graph["validation_worker"](JOB, read_only_diagnostic=True)["state"] == "passed"
    assert graph["validation_worker"](JOB) is None
    assert (
        inspect.signature(graph["validation_worker"]).parameters["read_only_diagnostic"].default
        is False
    )
    assert not any(
        name.startswith("migration_provider") and "probe_manifest" not in name for name in graph
    )


def test_canary_does_not_allow_even_private_provider_probes(monkeypatch):
    graph = load_graph(monkeypatch, "canary")
    monkeypatch.setattr(diagnostics, "bounded_provider_probe", lambda *a: pytest.fail("provider"))
    assert graph["validation_worker"](JOB, read_only_diagnostic=True) == {
        "stage": "configuration",
        "state": "unknown",
        "counts": {},
    }


def test_diagnostic_target_load_and_validation_leave_all_stored_rows_original(
    database,  # noqa: F811
):
    repo = PostgresInventoryRepository(database)
    tenant = repo.resolve_tenant("org_alpha")
    connection_id = str(uuid4())
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO provider_connection "
            "(id,tenant_id,provider,display_name,credential_type,"
            "credential_reference,declared_scopes) "
            "VALUES (%s,%s,'github','synthetic','github_app','{}','[]')",
            (connection_id, tenant),
        )
    environment = values(database)
    environment["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = database_identity_from_environment(
        environment
    )["database_fingerprint"]
    before = handoff_snapshot_from_environment(environment)
    loaded = diagnostics.load_target(connection_id, values=environment)
    assert str(loaded["id"]) == connection_id

    class Validator:
        def validate(self, _target):
            return {
                "credential_state": "failed",
                "results": [{"state": "failed", "detail": "PRIVATE"}],
            }

    loaded["declared_scopes"] = ["github.repository_metadata"]
    loaded["configuration"] = {"repositories": [{"id": 1}]}
    assert diagnostics.probe_target(loaded, adapters={"github": Validator()})["state"] == "failed"
    after = handoff_snapshot_from_environment(environment)
    assert before["evidence_fingerprints"] == after["evidence_fingerprints"]
    assert before["jobs"] == after["jobs"]
    assert before["connections"] == after["connections"]


def test_collection_diagnostic_accepts_operator_ids_only_and_never_claims_a_job(monkeypatch):
    from denali.deployment_execution import DeploymentExecution

    graph = load_graph(monkeypatch, "standby")
    monkeypatch.setattr(DeploymentExecution, "verify_database", lambda *a, **k: None)
    globals_ = graph["collection_worker"].__globals__
    globals_["_configure_aws_oidc"] = globals_["_configure_gcp_oidc"] = lambda: None
    calls = []
    monkeypatch.setattr(
        diagnostics,
        "bounded_provider_probe",
        lambda identifier: (
            calls.append(identifier)
            or {"provider": "aws", "state": "passed", "counts": {"passed": 1}}
        ),
    )
    assert (
        graph["collection_worker"]("operator:aws", read_only_diagnostic=True)["state"] == "passed"
    )
    assert graph["collection_worker"](JOB, read_only_diagnostic=True)["state"] == "unknown"
    assert graph["collection_worker"](JOB) is None
    assert calls == ["operator:aws"]
