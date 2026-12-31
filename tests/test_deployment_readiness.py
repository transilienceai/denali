"""Source operational preservation evidence, with disposable PostgreSQL."""

from __future__ import annotations

import copy
import json
import os
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from denali import deployment_readiness as readiness
from denali.store.db import migrate


@pytest.fixture
def database():
    base = os.environ.get("DENALI_TEST_DSN")
    if not base:
        pytest.skip("disposable PostgreSQL is required")
    name = "denali_migration_" + uuid4().hex
    with psycopg.connect(base, autocommit=True) as connection:
        connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    dsn = make_conninfo(base, dbname=name)
    try:
        migrate(dsn)
        yield dsn
    finally:
        with psycopg.connect(base, autocommit=True) as connection:
            connection.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                sql.Identifier(name)
            ))


def values(dsn):
    return {
        "DENALI_DSN": dsn, "CLERK_SECRET_KEY": "sk_test_synthetic-only",
        "CLERK_JWT_KEY": "synthetic-public-verifier",
        "DENALI_DEPLOYMENT_WORKSPACE": "transilience-dev",
        "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-dev",
        "DENALI_DEPLOYMENT_APP": "denali-dev",
        "DENALI_DEPLOYMENT_EXECUTION_MODE": "standby",
        "DENALI_DEPLOYMENT_REVISION": "a" * 40,
        "DENALI_MODAL_AWS_ROLE_ARN": "synthetic-operator-identity",
    }


def test_database_exception_cannot_disclose_credentials(monkeypatch):
    def denied(*args, **kwargs):
        raise psycopg.OperationalError("password=DO-NOT-RETURN dsn=PRIVATE")

    monkeypatch.setattr(readiness.psycopg, "connect", denied)
    with pytest.raises(readiness.ReadinessFailure) as error:
        readiness.snapshot_from_environment(values("postgresql://user:PRIVATE@host/database"))
    assert str(error.value) == "bounded migration database snapshot failed"
    assert "PRIVATE" not in str(error.value)
    assert "DO-NOT-RETURN" not in str(error.value)


def test_missing_database_configuration_fails_before_connect(monkeypatch):
    monkeypatch.setattr(readiness.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(readiness.ReadinessFailure, match="configuration is unavailable"):
        readiness.snapshot_from_environment({})


def test_pure_database_identity_never_connects_or_returns_credentials(monkeypatch):
    monkeypatch.setattr(readiness.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    first = readiness.database_identity_from_environment(values(
        "postgresql://reader:private-before@ep-synthetic-pooler.example/denali-dev"
    ))
    second = readiness.database_identity_from_environment(values(
        "host=ep-synthetic-pooler.example dbname=denali-dev user=reader password=private-after"
    ))
    assert first == second
    assert first.keys() == {"database_fingerprint", "clerk_environment"}
    assert first["clerk_environment"] == "development"
    assert "private" not in json.dumps(first)
    assert "example" not in json.dumps(first)


def test_malformed_database_identity_has_fixed_diagnostic(monkeypatch):
    monkeypatch.setattr(readiness.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(readiness.ReadinessFailure, match="configuration is invalid") as error:
        readiness.database_identity_from_environment(values("PRIVATE MALFORMED DSN"))
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("key", [
    "database_fingerprint", "schema_versions", "tenant_count", "tenant_mapping_sha256",
    "connections", "evidence_counts", "jobs", "resource_writes", "clerk_environment",
    "clerk_verifier_sha256", "provider_identity_sha256",
])
def test_comparison_detects_each_stable_identity_and_data_change(key):
    before = {name: {"retained": 1} for name in readiness.INVARIANT_KEYS}
    after = copy.deepcopy(before)
    after[key] = {"retained": 2}
    assert readiness.compare_snapshots(before, after) == [key]


def test_comparison_accepts_different_runtime_and_snapshot_time_only():
    before = {key: "synthetic" for key in readiness.INVARIANT_KEYS}
    before.update(sampled_at="before", deployment={"workspace": "transilience-dev"})
    after = {**before, "sampled_at": "after", "deployment": {
        "workspace": "transilience-dev", "revision": "b" * 40,
    }}
    assert readiness.compare_snapshots(before, after) == []


def test_empty_or_incomplete_snapshot_cannot_prove_data_parity():
    assert readiness.compare_snapshots({}, {}) == list(readiness.INVARIANT_KEYS)


@pytest.mark.parametrize("pin", ["", "0" * 64])
def test_canceled_destination_snapshot_is_rejected_before_connect(monkeypatch, pin):
    monkeypatch.setattr(readiness.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    candidate = values("postgresql://user@host/denali-dev")
    candidate.update(DENALI_DEPLOYMENT_WORKSPACE="transilience",
                     DENALI_DEPLOYMENT_DATABASE_FINGERPRINT=pin)
    with pytest.raises(readiness.ReadinessFailure, match="workspace is unavailable"):
        readiness.snapshot_from_environment(candidate)


def test_snapshot_is_repeatable_read_only_and_preserves_all_rows(database):
    tenant, connection_id, job = uuid4(), uuid4(), uuid4()
    private_marker = "NEVER-RETURN-CONNECTION-SETTINGS"
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO denali_tenant(id, clerk_organization_id) VALUES (%s, %s)",
            (tenant, "org_MigrationFixture"),
        )
        connection.execute(
            "INSERT INTO provider_connection(id, tenant_id, provider, display_name, "
            "credential_type, credential_reference, configuration) "
            "VALUES (%s, %s, 'github', %s, 'github_app_installation', %s::jsonb, %s::jsonb)",
            (connection_id, tenant, private_marker, '{"installation_id":123}',
             '{"repositories":[{"id":17}]}'),
        )
        connection.execute(
            "INSERT INTO connection_collection_job(id, tenant_id, connection_id, "
            "collection_kind, checkpoint, result, available_at) "
            "VALUES (%s,%s,%s,'github_source',%s::jsonb,%s::jsonb,now()+interval '1 hour')",
            (job, tenant, connection_id, json.dumps({"never_return": private_marker}),
             json.dumps({"cursor": private_marker})),
        )
    first = readiness.snapshot_from_environment(values(database))
    second = readiness.snapshot_from_environment(values(database))
    assert readiness.compare_snapshots(first, second) == []
    assert first["read_only"] is True
    assert first["drain"] == {
        "ready": True, "blockers": [], "running": 0, "queued_non_github": 0,
    }
    assert first["connections"]["count"] == 1
    assert "collection_coverage" in first["evidence_counts"]
    assert first["jobs"]["collection"][0]["id"] == str(job)
    assert "checkpoint" not in first["jobs"]["collection"][0]
    assert "result" not in first["jobs"]["collection"][0]
    assert private_marker not in json.dumps(first)
    with psycopg.connect(database) as connection:
        readiness.snapshot(connection, database_fingerprint="synthetic")
        assert connection.execute("SHOW transaction_isolation").fetchone()[0] == "repeatable read"
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            connection.execute("DELETE FROM provider_connection")
        connection.rollback()
    with psycopg.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM provider_connection").fetchone()[0] == 1
        retained = connection.execute(
            "SELECT available_at, checkpoint, attempt_count, continuation_count "
            "FROM connection_collection_job WHERE id=%s", (job,)
        ).fetchone()
        assert retained[1] == {"never_return": private_marker}
        assert retained[2:] == (0, 0)


def test_running_and_non_github_queued_jobs_block_handoff(database):
    tenant, connection_id = uuid4(), uuid4()
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO denali_tenant(id, clerk_organization_id) VALUES (%s,'org_DrainFixture')",
            (tenant,),
        )
        connection.execute(
            "INSERT INTO provider_connection(id, tenant_id, provider, display_name, "
            "credential_type, credential_reference) VALUES (%s,%s,'aws','fixture','role','{}')",
            (connection_id, tenant),
        )
        connection.execute(
            "INSERT INTO connection_validation_job(tenant_id,connection_id,state,lease_expires_at) "
            "VALUES (%s,%s,'running',now()-interval '1 hour')", (tenant, connection_id),
        )
        connection.execute(
            "INSERT INTO connection_collection_job(tenant_id,connection_id,collection_kind) "
            "VALUES (%s,%s,'aws_deployments')", (tenant, connection_id),
        )
    result = readiness.snapshot_from_environment(values(database))
    assert result["drain"]["ready"] is False
    assert result["drain"]["blockers"] == ["running_durable_jobs", "queued_non_github_jobs"]
    # Expired leases are reported, never cleaned up by a migration observation.
    with psycopg.connect(database) as connection:
        assert connection.execute("SELECT state FROM connection_validation_job").fetchone()[0] \
            == "running"


@pytest.mark.parametrize("budget,limit", [
    ("MAX_TENANT_TABLES", 1), ("MAX_SCHEMA_VERSIONS", 1), ("MAX_TENANTS", 0),
])
def test_schema_and_metadata_budgets_fail_closed(database, monkeypatch, budget, limit):
    with psycopg.connect(database) as connection:
        connection.execute(
            "INSERT INTO denali_tenant(id, clerk_organization_id) VALUES (%s,'org_BudgetFixture')",
            (uuid4(),),
        )
    monkeypatch.setattr(readiness, budget, limit)
    with pytest.raises(readiness.ReadinessFailure, match="metadata exceeds"):
        readiness.snapshot_from_environment(values(database))


def test_fingerprint_uses_database_identity_without_password(database):
    original = values(database)
    changed = {**original, "DENALI_DSN": make_conninfo(database, password="synthetic-unused")}
    assert readiness.snapshot_from_environment(original)["database_fingerprint"] \
        == readiness.database_identity_from_environment(changed)["database_fingerprint"]
    other_verifier = {**original, "CLERK_JWT_KEY": "different-public-verifier"}
    assert readiness.compare_snapshots(
        readiness.snapshot_from_environment(original),
        readiness.snapshot_from_environment(other_verifier),
    ) == ["clerk_verifier_sha256"]
    assert conninfo_to_dict(database)["dbname"].startswith("denali_migration_")


@pytest.mark.parametrize("field,value", [
    ("host", "different.example"), ("port", "6432"),
    ("dbname", "different_database"), ("user", "different_role"),
])
def test_database_identity_pins_host_port_database_and_role_without_connecting(
    monkeypatch, field, value,
):
    from psycopg.conninfo import conninfo_to_dict

    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    original = values("postgresql://reader:private@host.example/database")
    config = conninfo_to_dict(original["DENALI_DSN"])
    config[field] = value
    changed = {**original, "DENALI_DSN": make_conninfo(**config)}
    assert readiness.database_identity_from_environment(original)["database_fingerprint"] != (
        readiness.database_identity_from_environment(changed)["database_fingerprint"]
    )



def test_source_operational_snapshot_rejects_mismatched_database_pin_before_connect(monkeypatch):
    monkeypatch.setattr(readiness.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    candidate = values("postgresql://reader:private@host/database")
    candidate["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = "0" * 64
    with pytest.raises(readiness.ReadinessFailure, match="differs from the approved source"):
        readiness.snapshot_from_environment(candidate)
