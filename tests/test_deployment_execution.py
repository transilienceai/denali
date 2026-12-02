"""A staged Modal graph cannot become another job producer during migration."""

from __future__ import annotations

import runpy
import sys
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_github_collection_worker import Collector as ResumableCollector
from test_github_collection_worker import Repository as ResumableRepository
from test_hosted_auth import HeaderAuthenticator

from denali.api.app import create_app
from denali.api.collection import run_durable_collection_job
from denali.deployment_execution import DeploymentExecution, DeploymentExecutionDeferred

ROOT = Path(__file__).parents[1]
JOB = "11111111-1111-4111-8111-111111111111"


def load_graph(monkeypatch, mode, *, publisher="false"):
    class Image:
        def __getattr__(self, _name):
            return lambda *_args, **_kwargs: self

    class App:
        def __init__(self, name):
            self.name = name

        def function(self, **options):
            def decorate(function):
                function.local = function
                function.options = options
                function.spawn = lambda *_args: pytest.fail("unexpected worker spawn")
                return function
            return decorate

    monkeypatch.setitem(sys.modules, "modal", SimpleNamespace(
        Image=SimpleNamespace(debian_slim=lambda **_kwargs: Image()),
        App=App, Secret=SimpleNamespace(
            from_name=lambda *args, **_kwargs: args,
            from_dict=lambda value: deepcopy(value),
        ),
        Period=lambda **kwargs: kwargs,
        asgi_app=lambda **_kwargs: lambda function: function,
    ))
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", mode)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", publisher)
    return runpy.run_path(str(ROOT / "modal_app.py"))


@pytest.mark.parametrize("key,value", [
    ("DENALI_DEPLOYMENT_EXECUTION_MODE", "Active"),
    ("DENALI_DEPLOYMENT_EXECUTION_MODE", ""),
    ("DENALI_DEPLOYMENT_WORKSPACE", "other-workspace"),
    ("DENALI_DEPLOYMENT_ENVIRONMENT", "production"),
    ("DENALI_DEPLOYMENT_APP", "unreviewed-app"),
    ("DENALI_DEPLOYMENT_REVISION", "not-a-revision"),
])
def test_unknown_execution_identity_fails_closed_without_echoing_values(key, value):
    with pytest.raises(ValueError) as error:
        DeploymentExecution.from_environment({key: value})
    assert value not in str(error.value) if value else True


def test_explicit_execution_identity_rejects_actual_modal_environment_mismatch():
    with pytest.raises(ValueError, match="app and environment differ"):
        DeploymentExecution.from_environment({
            "DENALI_DEPLOYMENT_APP": "denali-production",
            "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-prod",
            "MODAL_ENVIRONMENT": "denali-dev",
        })


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("mode", ["active", "draining", "standby", "canary"])
@pytest.mark.parametrize("app,environment", [
    ("denali-production", "denali-prod"), ("denali-dev", "denali-dev"),
])
def test_graph_identity_is_identical_on_remote_reimport(
    monkeypatch, mode, app, environment, shared,
):
    monkeypatch.setenv("DENALI_MODAL_APP_NAME", app)
    monkeypatch.setenv("DENALI_MODAL_SECRET_NAME", "test-core")
    monkeypatch.setenv("DENALI_MODAL_PROVIDER_SECRET_NAME", "test-provider")
    monkeypatch.setenv("DENALI_DEPLOYMENT_WORKSPACE", "transilience-dev")
    monkeypatch.setenv("DENALI_DEPLOYMENT_DATABASE_FINGERPRINT", "b" * 64)
    monkeypatch.setenv("DENALI_DEPLOYMENT_REVISION", "a" * 40)
    monkeypatch.delenv("MODAL_ENVIRONMENT", raising=False)
    monkeypatch.delenv("MODAL_IS_REMOTE", raising=False)
    monkeypatch.delenv("DENALI_PLATFORM_CONNECTIONS_ORIGIN", raising=False)
    monkeypatch.delenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", raising=False)
    if shared:
        origin = (
            "https://transilience-transilience-platform-prod--transilience-pl-8a9ce7.modal.run"
            if environment == "denali-prod" else
            "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run"
        )
        monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", origin)
    local = load_graph(monkeypatch, mode, publisher="true")
    for name, value in local["shared_connections_config"].items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("DENALI_MODAL_APP_NAME")
    monkeypatch.delenv("DENALI_MODAL_SECRET_NAME")
    monkeypatch.delenv("DENALI_MODAL_PROVIDER_SECRET_NAME")
    monkeypatch.setenv("MODAL_ENVIRONMENT", environment)
    monkeypatch.setenv("MODAL_IS_REMOTE", "1")
    monkeypatch.delenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", raising=False)
    remote = load_graph(monkeypatch, mode, publisher="true")
    assert local["shared_connections_config"] == remote["shared_connections_config"]
    assert local["APP_NAME"] == remote["APP_NAME"] == app
    assert local["app"].name == remote["app"].name == app
    assert local["SECRET_NAME"] == remote["SECRET_NAME"] == "test-core"
    assert local["PROVIDER_SECRET_NAME"] == remote["PROVIDER_SECRET_NAME"] == "test-provider"
    for name, function in local.items():
        if callable(function) and isinstance(getattr(function, "options", None), dict):
            assert function.options["secrets"] == remote[name].options["secrets"]
    assert remote["execution"].public_identity() == {
        "workspace": "transilience-dev", "environment": environment, "app": app,
        "execution_mode": mode, "revision": "a" * 40,
    }
    assert ("native_connection_settings_tick" in remote) == (mode == "active")
    for name in (
        "resume_github_source_collections", "schedule_aws_agent_runtime_collection",
        "schedule_azure_agent_runtime_collection",
    ):
        assert (remote[name].options["schedule"] is not None) == (mode == "active")


@pytest.mark.parametrize("mode", ["standby", "canary"])
def test_standby_manual_and_duplicate_workers_never_claim_or_initialize_providers(
    monkeypatch, mode,
):
    graph = load_graph(monkeypatch, mode)
    import denali.store.repository as store

    monkeypatch.setattr(store, "PostgresInventoryRepository", lambda *_args: pytest.fail(
        "standby must never initialize persistence for worker execution",
    ))
    for _delivery in range(2):
        for name in (
            "validation_worker", "collection_worker", "vulnerability_import_worker",
            "resource_write_worker",
        ):
            assert graph[name](JOB) is None
        for name in (
            "_dispatch_validation", "_dispatch_collection", "_dispatch_vulnerability_import",
            "_dispatch_resource_write",
        ):
            assert graph[name](JOB) is None
    graph["_queue_collection"](object(), "tenant", JOB, "github_source")
    graph["_queue_primary_collection"]("tenant", JOB, "aws")
    graph["_after_collection_succeeded"]("tenant", JOB, "aws_deployments", {})


@pytest.mark.parametrize("mode", ["standby", "draining", "canary"])
def test_nonactive_crons_and_operator_producers_do_not_enter_repository(monkeypatch, mode):
    graph = load_graph(monkeypatch, mode, publisher="true")
    for name in (
        "resume_github_source_collections", "schedule_aws_agent_runtime_collection",
        "schedule_azure_agent_runtime_collection",
    ):
        assert graph[name]() == {"eligible": 0, "queued": 0, "failed": 0}
    for name, arguments in (
        ("native_connection_settings_manifest", ["org_synthetic"]),
        ("preflight_native_connection_settings", ["org_synthetic"]),
        ("verify_native_connection_settings_lookup", ["org_synthetic"]),
        ("publish_native_connection_settings", ["org_synthetic"]),
        ("sync_shared_aws_connections", ["org_synthetic"]),
        ("refresh_active_connections", []), ("active_connection_status", []),
        ("collect_shasta_pilot_workspace", []), ("diagnose_shasta_pilot_workspace", []),
    ):
        with pytest.raises(DeploymentExecutionDeferred):
            graph[name](*arguments)
    with pytest.raises(DeploymentExecutionDeferred):
        graph["migrate_database"]()
    with pytest.raises(DeploymentExecutionDeferred):
        graph["database_status"]()


def source_preparation_values():
    from denali.deployment_readiness import database_identity_from_environment

    values = {
        "DENALI_DSN": "postgresql://reader:synthetic@ep-dev-pooler.ap-south-1.aws.neon.tech/denali_dev",
        "DENALI_MIGRATION_DSN": (
            "postgresql://owner:synthetic@ep-dev.ap-south-1.aws.neon.tech/denali_dev"
        ),
        "CLERK_SECRET_KEY": "sk_test_synthetic",
        "DENALI_DEPLOYMENT_WORKSPACE": "transilience",
        "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-dev",
        "DENALI_DEPLOYMENT_APP": "denali-dev",
        "DENALI_DEPLOYMENT_EXECUTION_MODE": "standby",
        "DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA": "true",
    }
    values["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = database_identity_from_environment(values)[
        "database_fingerprint"
    ]
    return values


def test_only_pinned_legacy_dev_standby_can_prepare_its_same_logical_database(monkeypatch):
    import denali.store.db as database

    values = source_preparation_values()
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    graph = load_graph(monkeypatch, "standby")
    calls = []
    monkeypatch.setattr(database, "migrate", calls.append)
    graph["migrate_database"]()
    assert calls == [values["DENALI_MIGRATION_DSN"]]


@pytest.mark.parametrize("changed", ["migration_host", "migration_database", "clerk", "pin"])
def test_schema_preparation_rejects_cross_database_binding_before_any_database_call(
    monkeypatch, changed,
):
    import psycopg

    values = source_preparation_values()
    if changed == "migration_host":
        values["DENALI_MIGRATION_DSN"] = values["DENALI_MIGRATION_DSN"].replace(
            "ep-dev.", "ep-prod.",
        )
    elif changed == "migration_database":
        values["DENALI_MIGRATION_DSN"] = values["DENALI_MIGRATION_DSN"].replace(
            "denali_dev", "prod",
        )
    elif changed == "clerk":
        values["CLERK_SECRET_KEY"] = "sk_live_synthetic"
    else:
        values["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = "0" * 64
    monkeypatch.setattr(psycopg, "connect", lambda *_args, **_kwargs: pytest.fail("DB connected"))
    with pytest.raises(DeploymentExecutionDeferred):
        DeploymentExecution.from_environment(values).require_schema_preparation(values)


@pytest.mark.parametrize("changed", ["workspace", "environment", "mode"])
def test_schema_preparation_selector_is_rejected_outside_legacy_dev_standby(changed):
    values = source_preparation_values()
    if changed == "workspace":
        values["DENALI_DEPLOYMENT_WORKSPACE"] = "transilience-dev"
    elif changed == "environment":
        values["DENALI_DEPLOYMENT_ENVIRONMENT"] = "denali-prod"
        values["DENALI_DEPLOYMENT_APP"] = "denali-production"
    else:
        values["DENALI_DEPLOYMENT_EXECUTION_MODE"] = "active"
    with pytest.raises(ValueError, match="schema preparation"):
        DeploymentExecution.from_environment(values)


def test_draining_keeps_github_children_queued_and_finishes_other_finite_children(monkeypatch):
    graph = load_graph(monkeypatch, "draining")
    jobs, calls = {}, []

    class Repository:
        def create_connection_collection_job(self, _tenant, _connection, *, collection_kind):
            created = collection_kind not in jobs
            jobs.setdefault(
                collection_kind, {"id": JOB, "state": "queued", "kind": collection_kind},
            )
            return jobs[collection_kind], created

        def set_connection_collection_call_id(self, job_id, call_id):
            calls.append((job_id, call_id))

        def fail_connection_collection_job(self, *_args):
            pytest.fail("intentional drain must never mark a durable obligation failed")

    dispatched = []
    graph["_queue_collection"].__globals__["collection_worker"] = SimpleNamespace(
        spawn=lambda job_id: dispatched.append(job_id) or SimpleNamespace(object_id="call"),
    )
    repository = Repository()
    for _delivery in range(2):
        graph["_queue_collection"](repository, "tenant", JOB, "github_source")
        graph["_queue_collection"](repository, "tenant", JOB, "azure_repos_source")
    assert set(jobs) == {"github_source", "azure_repos_source"}
    assert jobs["github_source"]["state"] == "queued"
    assert dispatched == [JOB]
    assert calls == [(JOB, "call")]


def test_draining_finishes_an_existing_validation_and_queues_its_finite_child_once(monkeypatch):
    from test_validation_jobs import JobRepository, PassingValidator

    import denali.store.repository as store

    graph = load_graph(monkeypatch, "draining")
    children, dispatched = [], []

    class Repository(JobRepository):
        def get_connection_validation_target(self, tenant_id, connection_id):
            return {"id": connection_id, "provider": "entra", "lifecycle_state": "active"}

        def create_connection_collection_job(self, tenant_id, connection_id, *, collection_kind):
            children.append((tenant_id, connection_id, collection_kind))
            return {"id": JOB}, True

        def set_connection_collection_call_id(self, job_id, call_id):
            assert job_id == JOB and call_id == "call"

    repository = Repository()
    monkeypatch.setattr(store, "PostgresInventoryRepository", lambda _dsn: repository)
    monkeypatch.setenv("DENALI_DSN", "synthetic-dsn")
    values = graph["validation_worker"].__globals__
    values["_validators"] = lambda: {"entra": PassingValidator()}
    values["_configure_aws_oidc"] = values["_configure_gcp_oidc"] = lambda: None
    values["collection_worker"] = SimpleNamespace(
        spawn=lambda job_id: dispatched.append(job_id) or SimpleNamespace(object_id="call"),
    )
    graph["validation_worker"](JOB)
    graph["validation_worker"](JOB)
    assert repository.completed is True and repository.failure is None
    assert children == [("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", JOB, "entra_ai")]
    assert dispatched == [JOB]


@pytest.mark.parametrize("kind,allowed", [
    ("github_source", False), ("azure_repos_source", True), (None, False),
    ("unreviewed_collection", False),
])
def test_draining_collection_kind_lookup_is_exact_readonly_and_does_not_change_lease(
    monkeypatch, kind, allowed,
):
    import psycopg

    statements = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def execute(self, sql, params=None):
            statements.append((sql, params))
            return SimpleNamespace(fetchone=lambda: (kind,) if kind else None)

        def rollback(self):
            statements.append(("ROLLBACK", None))

    def connect(dsn, **kwargs):
        assert dsn == "synthetic-dsn" and kwargs == {"connect_timeout": 8}
        return Connection()

    monkeypatch.setattr(psycopg, "connect", connect)
    execution = DeploymentExecution(mode="draining")
    assert execution.allows_collection(JOB, "synthetic-dsn") is allowed
    assert statements[0][0] == "SET TRANSACTION READ ONLY"
    assert statements[-1][0] == "ROLLBACK"
    assert statements[-2] == (
        "SELECT collection_kind FROM connection_collection_job WHERE id = %s::uuid", (JOB,),
    )
    assert all("UPDATE" not in sql and "INSERT" not in sql for sql, _params in statements)


def test_drain_lookup_failure_is_sanitized_and_does_not_turn_into_an_active_claim(monkeypatch):
    import psycopg

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("synthetic-private-dsn-material")

    monkeypatch.setattr(psycopg, "connect", unavailable)
    with pytest.raises(DeploymentExecutionDeferred, match="readiness is unavailable") as error:
        DeploymentExecution(mode="draining").allows_collection(JOB, "synthetic-dsn")
    assert "synthetic-private-dsn-material" not in str(error.value)


def test_every_non_github_collection_kind_has_an_explicit_drain_disposition():
    from denali.api.collection import COLLECTION_KINDS_BY_PROVIDER
    from denali.deployment_execution import _DRAINABLE_COLLECTION_KINDS

    supported = set().union(*COLLECTION_KINDS_BY_PROVIDER.values())
    assert _DRAINABLE_COLLECTION_KINDS == supported - {"github_source"}


def test_github_slice_defers_without_new_spawn_and_preserves_checkpoint_during_drain(monkeypatch):
    graph = load_graph(monkeypatch, "draining")
    # The mode fence observes the existing job kind without claiming it.
    monkeypatch.setattr(DeploymentExecution, "allows_collection", lambda *_args: False)
    repository = ResumableRepository()
    run_durable_collection_job(
        repository, {"github_source": ResumableCollector()}, JOB,
        dispatch_continuation=graph["_dispatch_collection"],
    )
    assert repository.job["state"] == "queued"
    assert repository.job["checkpoint"] == {"done": 1}
    assert repository.job["retry_count"] == 0
    assert repository.errors == []


@pytest.mark.parametrize("mode", ["draining", "standby"])
def test_inactive_api_refuses_stateful_gets_and_writes_before_tenant_or_callback_state(
    monkeypatch, mode,
):
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", mode)

    class UntouchedRepository:
        def resolve_tenant(self, *_args):
            pytest.fail("inactive API resolved or created a tenant")

        def __getattr__(self, _name):
            pytest.fail("inactive API entered a database operation")

    app = create_app(
        repository=UntouchedRepository(), auth_mode="clerk", authenticator=HeaderAuthenticator(),
        migrate_on_start=False,
    )
    with TestClient(app) as client:
        assert client.get("/healthz").json()["deployment"]["execution_mode"] == mode
        assert client.get("/openapi.json").status_code == 200
        anonymous = client.get("/v1/context")
        assert anonymous.status_code == 401
        assert anonymous.headers["www-authenticate"] == "Bearer"
        for path in (
            "/v1/context", "/v1/connections", "/v1/connections/entra/setup/callback?state=unused",
            "/v1/connections/github/setup/callback?state=unused",
            "/v1/connections/onboarding/return",
            "/internal/v1/capabilities/connections",
        ):
            denied = client.get(path, headers={"Authorization": "Bearer alpha-admin"})
            assert denied.status_code == 503, path
            assert denied.headers["cache-control"] == "no-store"
        for path in ("/v1/connections", f"/v1/connections/{JOB}/validate"):
            assert client.post(path, headers={
                "Authorization": "Bearer alpha-admin",
            }, json={}).status_code == 503


def test_local_compose_ignores_hosted_standby_and_keeps_existing_health_contract(monkeypatch):
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", "standby")
    app = create_app(repository=object(), auth_mode="local", migrate_on_start=False)
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ready", "version": "0.1.0"}
        assert client.get("/v1/context").status_code == 200
