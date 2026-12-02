"""Canary admission is narrow and PostgreSQL rejects writes even on an allowed GET."""

from __future__ import annotations

from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from test_deployment_execution import JOB, load_graph
from test_deployment_readiness import database, values  # noqa: F401
from test_hosted_auth import HeaderAuthenticator

from denali.api.app import create_app
from denali.deployment_execution import (
    DeploymentExecutionDeferred,
    canary_read_allowed,
)
from denali.store.repository import PostgresInventoryRepository


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/v1/connections"),
        ("DELETE", "/v1/connections/" + JOB),
        ("GET", "/v1/connections/onboarding/callback"),
        ("GET", "/v1/connections/github/setup/callback"),
        ("GET", "/v1/connections/onboarding"),
        ("GET", "/v1/shared/connections/github"),
        ("GET", "/internal/v1/capabilities/assets"),
        ("GET", "/v1/inventory/new-unsafe-route"),
        ("GET", "/v1/runtime/sessions/session/export"),
    ],
)
def test_canary_never_implicitly_allows_setup_callbacks_or_unknown_gets(method, path):
    assert not canary_read_allowed(method, path)


def test_canary_graph_cannot_schedule_claim_dispatch_or_prepare_schema(monkeypatch):
    graph = load_graph(monkeypatch, "canary", publisher="true")
    execution = graph["execution"]
    assert not execution.is_active and not execution.allows_existing_jobs
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connection"))
    assert not execution.allows_collection(JOB, "synthetic")
    with pytest.raises(DeploymentExecutionDeferred):
        execution.require_schema_preparation({})
    for name, function in graph.items():
        if callable(function) and hasattr(function, "options"):
            assert function.options.get("schedule") is None, name
    assert graph["validation_worker"].local(JOB) is None
    assert graph["collection_worker"].local(JOB) is None
    graph["_queue_primary_collection"](JOB, JOB, "github")
    graph["_queue_collection"](object(), JOB, JOB, "github_source")
    graph["_after_collection_succeeded"](JOB, JOB, "aws_deployments", {})
    assert graph["_dispatch_collection"](JOB) is None
    assert graph["_dispatch_validation"](JOB) is None
    assert graph["_dispatch_vulnerability_import"](JOB) is None


def canary_app(monkeypatch, dsn, **kwargs):
    for key, value in values(dsn).items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", "canary")
    return create_app(
        auth_mode="clerk",
        authenticator=HeaderAuthenticator(),
        migrate_on_start=True,
        **kwargs,
    )


def test_canary_enforces_database_read_only_for_misclassified_get(
    monkeypatch,
    database,  # noqa: F811
):
    repository = PostgresInventoryRepository(database)
    tenant = repository.resolve_tenant("org_alpha")
    with psycopg.connect(database) as connection:
        before = connection.execute(
            "SELECT last_seen_at FROM denali_tenant WHERE id=%s", (tenant,)
        ).fetchone()[0]
    app = canary_app(monkeypatch, database, repository=repository)
    monkeypatch.setattr("denali.api.app.migrate", lambda *a: pytest.fail("startup migration"))
    monkeypatch.setattr(repository, "resolve_tenant", lambda *a: pytest.fail("tenant upsert"))

    # An accidentally mutating implementation behind an explicitly allowed GET
    # must still be unable to alter PostgreSQL, even with a write-capable role.
    def bad_summary(self, current_tenant):
        with self._connect() as connection:
            connection.execute(
                "UPDATE denali_tenant SET last_seen_at=now() WHERE id=%s", (current_tenant,)
            )
        return {"total": 0}

    monkeypatch.setattr(PostgresInventoryRepository, "summary", bad_summary)
    with TestClient(app) as client:
        response = client.get(
            "/v1/inventory/summary", headers={"Authorization": "Bearer alpha-admin"}
        )
        assert response.status_code == 503
        assert response.json() == {"detail": "read-only deployment refused a state change"}
        assert response.headers["cache-control"] == "no-store"
        assert client.get("/v1/context").status_code == 401
        response = client.get("/v1/context", headers={"Authorization": "Bearer beta-admin"})
        assert response.status_code == 404
        for method, path in [
            ("get", "/v1/connections/onboarding/callback?state=secret"),
            ("post", "/v1/connections"),
        ]:
            assert getattr(client, method)(path).status_code in {401, 503}
    with psycopg.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM denali_tenant").fetchone()[0] == 1
        assert (
            connection.execute(
                "SELECT last_seen_at FROM denali_tenant WHERE id=%s", (tenant,)
            ).fetchone()[0]
            == before
        )


def test_canary_status_get_preserves_expired_lease_and_original_job_timestamps(
    monkeypatch,
    database,  # noqa: F811
):
    repo = PostgresInventoryRepository(database)
    tenant = repo.resolve_tenant("org_alpha")
    connection_id = str(uuid4())
    job_id = str(uuid4())
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO provider_connection "
            "(id,tenant_id,provider,display_name,credential_type,"
            "credential_reference,declared_scopes) "
            "VALUES (%s,%s,'github','synthetic','github_app','{}','[]')",
            (connection_id, tenant),
        )
        connection.execute(
            "INSERT INTO connection_validation_job "
            "(id,tenant_id,connection_id,state,created_at,lease_expires_at) "
            "VALUES (%s,%s,%s,'running',now()-interval '1 day',now()-interval '1 hour')",
            (job_id, tenant, connection_id),
        )
        original = connection.execute(
            "SELECT to_jsonb(job) FROM connection_validation_job job WHERE id=%s", (job_id,)
        ).fetchone()[0]
    read_only = repo.as_read_only()
    assert read_only.connection_validation_status(tenant, connection_id)["state"] == "running"
    assert read_only.for_collection_claim(job_id, 1)._read_only
    with psycopg.connect(database) as connection:
        assert (
            connection.execute(
                "SELECT to_jsonb(job) FROM connection_validation_job job WHERE id=%s", (job_id,)
            ).fetchone()[0]
            == original
        )


def test_injected_memory_repository_cannot_bypass_canary_read_only(monkeypatch):
    app = canary_app(monkeypatch, "postgresql://unused/synthetic", repository=object())
    with pytest.raises(ValueError, match="read-only PostgreSQL"):
        with TestClient(app):
            pass


def test_full_handoff_fingerprints_detect_same_count_row_changes(database):  # noqa: F811
    from denali.deployment_readiness import (
        database_identity_from_environment,
        handoff_snapshot_from_environment,
    )

    repo = PostgresInventoryRepository(database)
    tenant = repo.resolve_tenant("org_alpha")
    environment = values(database)
    environment["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = database_identity_from_environment(
        environment
    )["database_fingerprint"]
    before = handoff_snapshot_from_environment(environment)
    with psycopg.connect(database) as connection:
        connection.execute("UPDATE denali_tenant SET last_seen_at=now() WHERE id=%s", (tenant,))
    after = handoff_snapshot_from_environment(environment)
    assert before["evidence_counts"] == after["evidence_counts"]
    assert before["evidence_fingerprints"]["denali_tenant"]["count"] == 1
    assert (
        before["evidence_fingerprints"]["denali_tenant"]["rows_sha256"]
        != (after["evidence_fingerprints"]["denali_tenant"]["rows_sha256"])
    )
    assert "org_alpha" not in str(before)


def test_full_handoff_missing_pin_fails_before_any_connection(monkeypatch):
    from denali.deployment_execution import DeploymentExecutionDeferred
    from denali.deployment_readiness import handoff_snapshot_from_environment

    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("database connection"))
    with pytest.raises(DeploymentExecutionDeferred, match="identity is unverified"):
        handoff_snapshot_from_environment(values("postgresql://reader:private@host/database"))


def test_database_native_digest_handles_production_sized_table(database):  # noqa: F811
    from denali.deployment_readiness import table_fingerprints

    with psycopg.connect(database) as connection:
        connection.execute("CREATE TABLE migration_budget_fixture (id integer, payload text)")
        connection.execute(
            "INSERT INTO migration_budget_fixture SELECT n, 'synthetic-'||n "
            "FROM generate_series(1,160000) n"
        )
    with psycopg.connect(database) as connection:
        connection.read_only = True
        connection.execute("SET LOCAL statement_timeout='8000ms'")
        result = table_fingerprints(connection, ["migration_budget_fixture"])
        assert result["migration_budget_fixture"]["count"] == 160000
        assert len(result["migration_budget_fixture"]["rows_sha256"]) == 64


def test_hosted_standby_startup_never_migrates_even_if_constructor_default_requests_it(monkeypatch):
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", "standby")
    monkeypatch.setenv("DENALI_DSN", "postgresql://unused/synthetic")
    monkeypatch.setattr(
        "denali.api.app.migrate", lambda *a: pytest.fail("hosted startup migration")
    )
    monkeypatch.setattr("denali.api.app.PostgresInventoryRepository", lambda *a, **k: object())
    app = create_app(auth_mode="clerk", authenticator=HeaderAuthenticator())
    with TestClient(app) as client:
        assert client.get("/healthz").json()["deployment"]["execution_mode"] == "standby"


def test_canary_uses_existing_server_resolved_tenants_and_preserves_real_clerk_role(
    monkeypatch,
    database,  # noqa: F811
):
    repo = PostgresInventoryRepository(database)
    alpha = repo.resolve_tenant("org_alpha")
    beta = repo.resolve_tenant("org_beta")
    with TestClient(canary_app(monkeypatch, database, repository=repo)) as client:
        for token, tenant, role in (
            ("alpha-admin", alpha, "admin"),
            ("alpha-member", alpha, "member"),
            ("beta-admin", beta, "admin"),
        ):
            response = client.get(
                "/v1/context",
                params={"tenant_id": beta},
                headers={"Authorization": "Bearer " + token, "X-Denali-Tenant": beta},
            )
            assert response.status_code == 200
            assert response.json()["tenant_id"] == tenant
            assert response.json()["role"] == role
            assert response.json()["can_write"] is False
