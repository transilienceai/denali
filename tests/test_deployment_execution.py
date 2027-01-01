"""Source deployment modes preserve API, provider and durable-worker fences."""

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

        def cls(self, **options):
            def decorate(value):
                value.options = options
                return value
            return decorate

    monkeypatch.setitem(sys.modules, "modal", SimpleNamespace(
        Image=SimpleNamespace(
            debian_slim=lambda **_kwargs: Image(),
            from_registry=lambda *_args, **_kwargs: Image(),
        ),
        App=App, Secret=SimpleNamespace(
            from_name=lambda *args, **_kwargs: args,
            from_dict=lambda value: deepcopy(value),
        ),
        Volume=SimpleNamespace(from_name=lambda *args, **_kwargs: args),
        Period=lambda **kwargs: kwargs,
        asgi_app=lambda **_kwargs: lambda function: function,
        concurrent=lambda **_kwargs: lambda function: function,
        enter=lambda **_kwargs: lambda function: function,
        method=lambda **_kwargs: lambda function: function,
        web_server=lambda **_kwargs: lambda function: function,
    ))
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", mode)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", publisher)
    return runpy.run_path(str(ROOT / "modal_app.py"))


@pytest.mark.parametrize("key,value", [
    ("DENALI_DEPLOYMENT_EXECUTION_MODE", "Active"),
    ("DENALI_DEPLOYMENT_EXECUTION_MODE", ""),
    ("DENALI_DEPLOYMENT_WORKSPACE", "other-workspace"),
    ("DENALI_DEPLOYMENT_WORKSPACE", "transilience"),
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
            "behavioral_runtime_worker",
            "runtime_evidence_worker", "runtime_evidence_evaluation_worker",
            "runtime_evidence_cleanup_worker",
            "resource_write_worker",
        ):
            assert graph[name](JOB) is None
        for name in (
            "_dispatch_validation", "_dispatch_collection", "_dispatch_vulnerability_import",
            "_dispatch_behavioral_runtime",
            "_dispatch_runtime_evidence", "_dispatch_runtime_evidence_evaluation",
            "_dispatch_runtime_evidence_cleanup",
            "_dispatch_resource_write",
        ):
            assert graph[name](JOB) is None
    graph["_queue_collection"](object(), "tenant", JOB, "github_source")
    graph["_queue_primary_collection"]("tenant", JOB, "aws")
    graph["_after_collection_succeeded"]("tenant", JOB, "aws_deployments", {})


def test_successful_runtime_collection_dispatches_one_internal_behavior_job(monkeypatch):
    monkeypatch.setenv("DENALI_DSN", "postgresql://synthetic")
    graph = load_graph(monkeypatch, "active")
    import denali.store.repository as store

    calls = []

    class Repository:
        def evaluate_runtime_detections(self, tenant_id):
            calls.append(("detections", tenant_id))

        def evaluate_issues(self, tenant_id):
            calls.append(("issues", tenant_id))

        def create_runtime_behavior_job(self, tenant_id, *, window_hours, requested_by):
            calls.append(("create", tenant_id, window_hours, requested_by))
            return {"id": JOB}, True

        def set_runtime_behavior_call_id(self, job_id, call_id):
            calls.append(("dispatched", job_id, call_id))

        def fail_runtime_behavior_job(self, *_args):
            pytest.fail("configured worker dispatch should succeed")

    monkeypatch.setattr(store, "PostgresInventoryRepository", lambda _dsn: Repository())
    graph["_after_collection_succeeded"].__globals__["behavioral_runtime_worker"] = SimpleNamespace(
        spawn=lambda job_id: SimpleNamespace(object_id=f"call:{job_id}")
    )

    graph["_after_collection_succeeded"]("tenant", "connection", "aws_agent_runtime", {})

    assert calls == [
        ("detections", "tenant"),
        ("issues", "tenant"),
        ("create", "tenant", 24, "system:runtime-collection"),
        ("dispatched", JOB, f"call:{JOB}"),
    ]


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


@pytest.mark.parametrize("mode", ["active", "draining", "standby", "canary"])
def test_canceled_destination_cannot_build_any_runtime_graph(monkeypatch, mode):
    monkeypatch.setenv("DENALI_DEPLOYMENT_WORKSPACE", "transilience")
    with pytest.raises(ValueError, match="workspace is invalid"):
        load_graph(monkeypatch, mode)


def test_migration_only_remote_operations_are_absent_but_source_identity_is_preserved(monkeypatch):
    import inspect

    import psycopg

    monkeypatch.setenv("DENALI_DSN", "postgresql://reader:private@host.example/database")
    monkeypatch.setenv("CLERK_SECRET_KEY", "sk_test_synthetic")
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connected"))
    graph = load_graph(monkeypatch, "standby")
    retained = {
        "migration_execution_identity", "migration_database_identity", "migration_runtime_safety",
        "migration_readiness_snapshot",
    }
    assert {name for name in graph if name.startswith("migration_")} == retained
    identity = graph["migration_execution_identity"]()
    database = graph["migration_database_identity"]()
    safety = graph["migration_runtime_safety"]()
    assert identity["workspace"] == "transilience-dev"
    assert identity["execution_mode"] == "standby"
    assert database["deployment"] == safety["identity"] == identity
    assert database["database_fingerprint"] == safety["database_fingerprint"]
    assert safety["protocol"] == 1 and safety["runtime_fences"] is True
    assert safety["schema_preparation"] is False
    assert "private" not in repr(database) and "host.example" not in repr(database)
    for name in ("validation_worker", "collection_worker"):
        assert list(inspect.signature(graph[name]).parameters) == ["job_id"]
        with pytest.raises(TypeError, match="read_only_diagnostic"):
            graph[name](JOB, read_only_diagnostic=True)
    assert not inspect.signature(graph["diagnose_shasta_pilot_workspace"]).parameters
    with pytest.raises(TypeError, match="read_only_diagnostic"):
        graph["diagnose_shasta_pilot_workspace"](read_only_diagnostic=True)


def pinned_runtime_values():
    from denali.deployment_readiness import database_identity_from_environment

    values = {
        "DENALI_DSN": "postgresql://reader:private-correct@host.example/database",
        "CLERK_SECRET_KEY": "sk_live_synthetic",
        "DENALI_DEPLOYMENT_WORKSPACE": "transilience-dev",
        "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-prod",
        "DENALI_DEPLOYMENT_APP": "denali-production",
        "MODAL_ENVIRONMENT": "denali-prod",
    }
    values["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = database_identity_from_environment(values)[
        "database_fingerprint"
    ]
    return values


@pytest.mark.parametrize("dsn_matches", [True, False])
def test_hosted_api_honors_source_database_pin_before_any_database_access(monkeypatch, dsn_matches):
    import psycopg

    values = pinned_runtime_values()
    if not dsn_matches:
        values["DENALI_DSN"] = "postgresql://reader:private-wrong@different.example/database"
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connected"))
    arguments = {
        "auth_mode": "clerk", "authenticator": HeaderAuthenticator(),
        "repository": object(), "migrate_on_start": False,
    }
    if dsn_matches:
        assert create_app(**arguments).state is not None
    else:
        with pytest.raises(DeploymentExecutionDeferred, match="identity is unverified") as error:
            create_app(**arguments)
        assert "private" not in str(error.value) and "different.example" not in str(error.value)


@pytest.mark.parametrize("name,arguments", [
    ("validation_worker", [JOB]), ("collection_worker", [JOB]),
    ("vulnerability_import_worker", [JOB]), ("behavioral_runtime_worker", [JOB]),
    ("runtime_evidence_worker", [JOB]),
    ("runtime_evidence_evaluation_worker", [JOB]),
    ("runtime_evidence_cleanup_worker", [JOB]),
    ("resource_write_worker", [JOB]),
    ("resume_github_source_collections", []), ("schedule_aws_agent_runtime_collection", []),
    ("schedule_azure_agent_runtime_collection", []), ("native_connection_settings_tick", []),
    ("migration_runtime_safety", []), ("api", []),
    ("reconcile_runtime_evidence", []),
])
def test_wrong_source_database_cannot_initialize_provider_claim_or_produce_jobs(
    monkeypatch, name, arguments,
):
    import psycopg

    values = pinned_runtime_values()
    values["DENALI_DSN"] = "postgresql://reader:private-wrong@different.example/database"
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    graph = load_graph(monkeypatch, "active", publisher="true")
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connected"))
    globals_ = graph[name].__globals__
    globals_["_configure_aws_oidc"] = globals_["_configure_gcp_oidc"] = (
        lambda: pytest.fail("provider initialized")
    )
    with pytest.raises(DeploymentExecutionDeferred, match="identity is unverified"):
        graph[name](*arguments)


def test_correct_source_database_pin_preserves_normal_durable_worker_dispatch(monkeypatch):
    import denali.api.validation as validation
    import denali.store.repository as store

    values = pinned_runtime_values()
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    graph = load_graph(monkeypatch, "active")
    globals_ = graph["validation_worker"].__globals__
    globals_["_configure_aws_oidc"] = globals_["_configure_gcp_oidc"] = lambda: None
    globals_["_validators"] = lambda: {"synthetic": "unchanged"}
    repository = object()
    calls = []
    monkeypatch.setattr(store, "PostgresInventoryRepository", lambda dsn: repository)
    monkeypatch.setattr(validation, "run_durable_validation_job", lambda *args, **kwargs: (
        calls.append((args, kwargs))
    ))
    assert graph["validation_worker"](JOB) is None
    assert calls[0][0] == (repository, {"synthetic": "unchanged"}, JOB)
    assert calls[0][1]["on_healthy"] is graph["_queue_primary_collection"]


def test_legacy_unpinned_execution_does_not_require_database_or_clerk_configuration(monkeypatch):
    import psycopg

    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connected"))
    execution = DeploymentExecution()
    execution.verify_database({})
    with pytest.raises(DeploymentExecutionDeferred, match="identity is unverified"):
        execution.verify_database({}, required=True)



def schema_preparation_values():
    from denali.deployment_readiness import database_identity_from_environment

    values = {
        "DENALI_DSN": "postgresql://reader:runtime-private@ep-dev-pooler.ap-south-1.aws.neon.tech/dev",
        "DENALI_MIGRATION_DSN": (
            "postgresql://owner:migration-private@ep-dev.ap-south-1.aws.neon.tech/dev"
        ),
        "CLERK_SECRET_KEY": "sk_test_synthetic",
        "DENALI_DEPLOYMENT_WORKSPACE": "transilience-dev",
        "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-dev",
        "DENALI_DEPLOYMENT_APP": "denali-dev",
        "DENALI_DEPLOYMENT_EXECUTION_MODE": "active",
    }
    values["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = database_identity_from_environment(values)[
        "database_fingerprint"
    ]
    return values


def test_active_schema_migration_accepts_same_neon_pooled_and_direct_binding(monkeypatch):
    import psycopg

    import denali.store.db as database

    values = schema_preparation_values()
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("DB connected"))
    graph = load_graph(monkeypatch, "active")
    calls = []
    monkeypatch.setattr(database, "migrate", calls.append)
    graph["migrate_database"]()
    assert calls == [values["DENALI_MIGRATION_DSN"]]


@pytest.mark.parametrize("changed", ["host", "dbname", "port", "pin"])
def test_schema_migration_refuses_other_direct_binding_before_migration(monkeypatch, changed):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    import denali.store.db as database

    values = schema_preparation_values()
    if changed == "pin":
        values["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = "0" * 64
    else:
        config = conninfo_to_dict(values["DENALI_MIGRATION_DSN"])
        config[changed] = {
            "host": "ep-other.ap-south-1.aws.neon.tech", "dbname": "other", "port": "6432",
        }[changed]
        values["DENALI_MIGRATION_DSN"] = make_conninfo(**config)
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    graph = load_graph(monkeypatch, "active")
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("DB connected"))
    monkeypatch.setattr(database, "migrate", lambda *a: pytest.fail("migration called"))
    with pytest.raises(DeploymentExecutionDeferred) as error:
        graph["migrate_database"]()
    assert "private" not in str(error.value) and "ep-other" not in str(error.value)


@pytest.mark.parametrize("mode", ["active", "standby", "draining", "canary"])
def test_one_off_source_schema_preparation_selector_is_retired(mode):
    values = schema_preparation_values()
    values.update(
        DENALI_DEPLOYMENT_EXECUTION_MODE=mode, DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA="true",
    )
    with pytest.raises(ValueError, match="schema preparation is retired"):
        DeploymentExecution.from_environment(values)


@pytest.mark.parametrize("mode", ["standby", "draining", "canary"])
def test_nonactive_schema_mutation_has_no_legacy_exception(monkeypatch, mode):
    import psycopg

    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("DB connected"))
    # Even an old in-process selector cannot resurrect the retired deployment path.
    execution = DeploymentExecution(mode=mode, prepare_source_schema=True)
    with pytest.raises(DeploymentExecutionDeferred, match="schema mutation is deferred"):
        execution.require_schema_preparation({})



@pytest.mark.parametrize("field,value", [
    ("host", "ep-other.ap-south-1.aws.neon.tech"), ("dbname", "other_database"),
])
def test_database_status_refuses_other_direct_database_before_connect(monkeypatch, field, value):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    values = schema_preparation_values()
    config = conninfo_to_dict(values["DENALI_MIGRATION_DSN"])
    config[field] = value
    values["DENALI_MIGRATION_DSN"] = make_conninfo(**config)
    for key, item in values.items():
        monkeypatch.setenv(key, item)
    graph = load_graph(monkeypatch, "active")
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("DB connected"))
    with pytest.raises(DeploymentExecutionDeferred, match="binding is unverified"):
        graph["database_status"]()


def test_database_status_reads_paired_direct_database_with_distinct_role(monkeypatch, capsys):
    import psycopg

    values = schema_preparation_values()
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    graph = load_graph(monkeypatch, "active")
    calls = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def execute(self, statement):
            calls.append(statement)
            if statement == "SELECT current_database()":
                return SimpleNamespace(fetchone=lambda: ("dev",))
            assert statement == "SELECT version FROM schema_migration ORDER BY version"
            return SimpleNamespace(fetchall=lambda: [("029_github_collection_continuations.sql",)])

    def connect(dsn):
        assert dsn == values["DENALI_MIGRATION_DSN"]
        return Connection()

    monkeypatch.setattr(psycopg, "connect", connect)
    assert graph["database_status"]() is None
    assert len(calls) == 2
    assert capsys.readouterr().out == (
        "database=dev migrations=1 latest=029_github_collection_continuations.sql\n"
    )
