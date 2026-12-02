"""Synthetic exact-target maintenance; no hosted credentials or providers."""

from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from test_deployment_readiness import database as database

from denali import deployment_job_maintenance as maintenance
from denali.deployment_readiness import database_identity_from_environment, table_fingerprints

SHA = "a" * 40
FP = "b" * 64


def pin():
    return {"workspace": "transilience", "environment": "denali-prod",
            "app": "denali-production", "revision": SHA, "database_fingerprint": FP}


def manifest():
    return {"version": 1, "source": pin(), "items": [{
        "id": str(uuid4()), "tenant_id": str(uuid4()), "connection_id": str(uuid4()),
        "collection_kind": "aws_agent_runtime", "attempt_count": 2,
        "lease_expires_at": "2020-01-01T00:00:00+00:00", "preserved_sha256": "c" * 64,
    }]}


def values(dsn):
    result = {
        "DENALI_DSN": dsn, "CLERK_SECRET_KEY": "sk_live_SYNTHETIC",
        "DENALI_DEPLOYMENT_WORKSPACE": "transilience",
        "DENALI_DEPLOYMENT_ENVIRONMENT": "denali-prod",
        "DENALI_DEPLOYMENT_APP": "denali-production",
        "DENALI_DEPLOYMENT_REVISION": SHA,
        "DENALI_DEPLOYMENT_EXECUTION_MODE": "draining",
    }
    result["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] = (
        database_identity_from_environment(result)["database_fingerprint"]
    )
    return result


def real_pin(config):
    return {**pin(), "database_fingerprint": config["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"]}


@pytest.mark.parametrize("field,value", [
    ("id", "other-tenant"), ("tenant_id", "org_not_a_uuid"),
    ("connection_id", "not-a-uuid"), ("collection_kind", "github_source"),
    ("attempt_count", 0), ("attempt_count", True), ("preserved_sha256", "PRIVATE"),
    ("lease_expires_at", "2020-01-01"), ("lease_expires_at", "PRIVATE"),
    ("lease_expires_at", "2020-01-01T01:00:00+01:00"),
])
def test_invalid_manifest_is_fixed_and_never_connects(monkeypatch, field, value):
    candidate = manifest()
    candidate["items"][0][field] = value
    monkeypatch.setattr(maintenance.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(maintenance.MaintenanceFailure) as error:
        maintenance.expire_runtime_manifest(candidate, pin(), {})
    assert str(error.value) == "expired runtime manifest is invalid"


def test_manifest_is_canonical_bounded_unique_and_never_aliases_input():
    candidate = manifest()
    checked = maintenance.validate_manifest(candidate, pin())
    assert checked == candidate and checked is not candidate
    for mutate in (
        lambda value: value.update(unknown="PRIVATE"),
        lambda value: value.update(version=True),
        lambda value: value["source"].update(workspace="unrelated"),
        lambda value: value["items"].append(copy.deepcopy(value["items"][0])),
        lambda value: value.update(items=[value["items"][0]] * 21),
        lambda value: value["items"][0].update(unknown="PRIVATE"),
    ):
        changed = copy.deepcopy(candidate)
        mutate(changed)
        with pytest.raises(maintenance.MaintenanceFailure, match="manifest is invalid"):
            maintenance.validate_manifest(changed, pin())


@pytest.mark.parametrize("override", [
    {"DENALI_DEPLOYMENT_EXECUTION_MODE": mode} for mode in ("active", "standby", "canary")
] + [
    {"DENALI_DEPLOYMENT_WORKSPACE": "transilience-dev"},
    {"DENALI_DEPLOYMENT_REVISION": "d" * 40},
    {"DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": "e" * 64},
    {"DENALI_DEPLOYMENT_ENVIRONMENT": "denali-dev", "DENALI_DEPLOYMENT_APP": "denali-dev"},
])
def test_non_source_non_draining_or_wrong_pin_refused_before_connect(monkeypatch, override):
    baseline = values("postgresql://reader:PRIVATE@synthetic/denali")
    config, expected = {**baseline, **override}, real_pin(baseline)
    candidate = {**manifest(), "source": expected}
    monkeypatch.setattr(maintenance.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(maintenance.MaintenanceFailure, match="source identity differs"):
        maintenance.expire_runtime_manifest(candidate, expected, config)


def test_changed_dsn_and_raw_database_error_never_disclose_values(monkeypatch):
    config = values("postgresql://reader:PRIVATE@synthetic/denali")
    expected = real_pin(config)
    candidate = {**manifest(), "source": expected}
    changed = {**config, "DENALI_DSN": "postgresql://reader:OTHER@different/denali"}
    monkeypatch.setattr(maintenance.psycopg, "connect", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(maintenance.MaintenanceFailure, match="source identity differs"):
        maintenance.expire_runtime_manifest(candidate, expected, changed)

    def failure(*a, **k):
        raise psycopg.OperationalError("password=PRIVATE provider=SECRET")

    monkeypatch.setattr(maintenance.psycopg, "connect", failure)
    for operation, args in (
        (maintenance.expired_runtime_manifest, (expected, config)),
        (maintenance.expire_runtime_manifest, (candidate, expected, config)),
        (maintenance.reconcile_runtime_manifest, (candidate, expected, config)),
    ):
        with pytest.raises(maintenance.MaintenanceFailure) as error:
            operation(*args)
        assert not any(secret in str(error.value) for secret in ("PRIVATE", "SECRET"))


def insert_job(dsn, *, kind="aws_agent_runtime", state="running", provider="aws",
               lease="2 hours", attempts=2):
    tenant, connection_id, job_id = uuid4(), uuid4(), uuid4()
    with psycopg.connect(dsn) as connection:
        connection.execute("INSERT INTO denali_tenant(id,clerk_organization_id) VALUES (%s,%s)",
                           (tenant, "org_" + tenant.hex))
        connection.execute(
            "INSERT INTO provider_connection(id,tenant_id,provider,display_name,credential_type,"
            "credential_reference,configuration) "
            "VALUES (%s,%s,%s,'retained','role','{}',%s::jsonb)",
            (connection_id, tenant, provider, json.dumps({"private": "DO-NOT-RETURN\nVALUE"})),
        )
        connection.execute(
            """INSERT INTO connection_collection_job(id,tenant_id,connection_id,collection_kind,
            state,attempt_count,lease_expires_at,started_at,result,checkpoint,modal_call_id)
            VALUES (%s,%s,%s,%s,%s,%s,now()-%s::interval,now()-interval '3 hours',
                %s::jsonb,%s::jsonb,'fc-retained')""",
            (job_id, tenant, connection_id, kind, state, attempts, lease,
             json.dumps({"cursor": "DO-NOT-RETURN", "count": 17}),
             json.dumps({"retained": "DO-NOT-RETURN\ncheckpoint"})),
        )
    return str(job_id)


def dump(dsn, table="connection_collection_job"):
    with psycopg.connect(dsn) as connection:
        return {str(row[0]): row[1] for row in connection.execute(
            sql.SQL("SELECT id,to_jsonb(row) FROM {} row ORDER BY id").format(sql.Identifier(table))
        ).fetchall()}


def retained_fingerprints(dsn):
    with psycopg.connect(dsn) as connection:
        tables = [row[0] for row in connection.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' "
            "AND tablename <> 'connection_collection_job' ORDER BY tablename"
        )]
        return table_fingerprints(connection, tables)


def seed_retained_evidence(dsn, job_id):
    with psycopg.connect(dsn) as connection:
        tenant, connection_id = connection.execute(
            "SELECT tenant_id,connection_id FROM connection_collection_job WHERE id=%s", (job_id,)
        ).fetchone()
        connection.execute(
            """INSERT INTO asset(tenant_id,kind,natural_key,first_seen_at,
                last_seen_at,last_changed_at)
                VALUES (%s,'ai_agent','synthetic-retained-agent',now()-interval '30 days',
                    now()-interval '20 days',now()-interval '20 days')""", (tenant,),
        )
        connection.execute(
            """INSERT INTO collection_run(tenant_id,connector_id,connection_id,run_id,scope_key,
                collected_at) VALUES (%s,'fixture',%s,'retained','fixture',
                now()-interval '20 days')""",
            (tenant, str(connection_id)),
        )
        connection.execute(
            """INSERT INTO collection_coverage(tenant_id,connector_id,connection_id,run_id,plane,
                scope,state,detail,collected_at) VALUES (%s,'fixture',%s,'retained','runtime',
                'fixture','partial','retained historical gap',now()-interval '20 days')""",
            (tenant, str(connection_id)),
        )


def test_only_eligible_server_scopes_selected_and_exact_four_fields_change(database):
    eligible = insert_job(database)
    insert_job(database, kind="github_source", provider="github")
    insert_job(database, kind="aws_deployments")
    insert_job(database, state="queued")
    insert_job(database, lease="-1 hour")
    insert_job(database, lease="1 second")
    insert_job(database, attempts=0)
    insert_job(database, provider="github")
    null_lease = insert_job(database)
    with psycopg.connect(database) as connection:
        connection.execute("UPDATE connection_collection_job SET lease_expires_at=NULL WHERE id=%s",
                           (null_lease,))
    config = values(database)
    expected = real_pin(config)
    seed_retained_evidence(database, eligible)
    before, connections = dump(database), dump(database, "provider_connection")
    evidence = retained_fingerprints(database)
    candidate = maintenance.expired_runtime_manifest(expected, config)
    assert [item["id"] for item in candidate["items"]] == [eligible]
    assert "DO-NOT-RETURN" not in json.dumps(candidate)
    assert dump(database) == before
    receipt = maintenance.reconcile_runtime_manifest(candidate, expected, config)
    assert receipt["state"] == "unchanged"
    maintenance.expire_runtime_manifest(candidate, expected, config)
    after = dump(database)
    assert connections == dump(database, "provider_connection")
    assert retained_fingerprints(database) == evidence
    for job_id, original in before.items():
        changed = {key for key in original if original[key] != after[job_id][key]}
        assert changed == ({"state", "completed_at", "lease_expires_at", "error_summary"}
                           if job_id == eligible else set())
    assert maintenance.reconcile_runtime_manifest(candidate, expected, config)["state"] == "expired"
    assert maintenance.expired_runtime_manifest(expected, config)["items"] == []


@pytest.mark.parametrize("change", ["attempt", "lease", "checkpoint", "result", "state",
                                    "tenant", "connection"])
def test_changed_or_forged_claim_is_refused_atomically_without_other_mutations(database, change):
    first, second = insert_job(database), insert_job(database)
    config = values(database)
    expected = real_pin(config)
    candidate = maintenance.expired_runtime_manifest(expected, config)
    item = next(row for row in candidate["items"] if row["id"] == second)
    if change in {"tenant", "connection"}:
        item["tenant_id" if change == "tenant" else "connection_id"] = str(uuid4())
    else:
        assignment = {
            "attempt": "attempt_count=attempt_count+1",
            "lease": "lease_expires_at=now()+interval '1 hour'",
            "checkpoint": "checkpoint='{}'", "result": "result='{}'",
            "state": "state='succeeded'",
        }[change]
        with psycopg.connect(database) as connection:
            connection.execute(f"UPDATE connection_collection_job SET {assignment} WHERE id=%s",
                               (second,))
    before = dump(database)
    with pytest.raises(maintenance.MaintenanceFailure, match="claim changed"):
        maintenance.expire_runtime_manifest(candidate, expected, config)
    assert dump(database) == before
    assert dump(database)[first]["state"] == "running"


def test_manifest_overflow_rejected_and_no_rows_changed(database):
    for _ in range(21):
        insert_job(database)
    config = values(database)
    before = dump(database)
    with pytest.raises(maintenance.MaintenanceFailure, match="manifest is invalid"):
        maintenance.expired_runtime_manifest(real_pin(config), config)
    assert dump(database) == before


def test_duplicate_operators_cannot_reapply_or_refresh_terminal_timestamps(database):
    insert_job(database)
    config = values(database)
    expected = real_pin(config)
    candidate = maintenance.expired_runtime_manifest(expected, config)

    def run():
        try:
            maintenance.expire_runtime_manifest(candidate, expected, config)
            return "expired"
        except maintenance.MaintenanceFailure:
            return "refused"

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(lambda _: run(), range(2))) == ["expired", "refused"]
    before = dump(database)
    with pytest.raises(maintenance.MaintenanceFailure, match="claim changed"):
        maintenance.expire_runtime_manifest(candidate, expected, config)
    assert dump(database) == before
    assert maintenance.reconcile_runtime_manifest(candidate, expected, config)["state"] == "expired"


def test_reconciliation_detects_changes_and_never_writes(database):
    job = insert_job(database)
    config = values(database)
    expected = real_pin(config)
    candidate = maintenance.expired_runtime_manifest(expected, config)
    maintenance.expire_runtime_manifest(candidate, expected, config)
    with psycopg.connect(database) as connection:
        connection.execute("UPDATE connection_collection_job SET result='{}' WHERE id=%s", (job,))
    before = dump(database)
    receipt = maintenance.reconcile_runtime_manifest(candidate, expected, config)
    assert receipt["state"] == "conflict"
    assert dump(database) == before


def test_worker_claim_race_cannot_reclaim_a_terminalized_job(database):
    from denali.store.repository import PostgresInventoryRepository

    job = insert_job(database)
    config = values(database)
    expected = real_pin(config)
    candidate = maintenance.expired_runtime_manifest(expected, config)
    repository = PostgresInventoryRepository(database)

    def expire():
        try:
            maintenance.expire_runtime_manifest(candidate, expected, config)
            return "expired"
        except maintenance.MaintenanceFailure:
            return "refused"

    with ThreadPoolExecutor(max_workers=2) as executor:
        expiry = executor.submit(expire)
        claim = executor.submit(repository.claim_connection_collection_job,
                                job, lease_seconds=2700)
        expired, claimed = expiry.result(), claim.result()
    row = dump(database)[job]
    if claimed is None:
        assert expired == "expired" and row["state"] == "failed"
    else:
        assert expired == "refused" and row["state"] == "running"
        assert row["attempt_count"] == 3


def test_expiry_uses_hard_timeout_plus_grace_not_soft_deadline():
    from denali.worker_limits import COLLECTION_WORKER_TIMEOUT_SECONDS, WORKER_LEASE_GRACE_SECONDS

    assert maintenance.HARD_EXPIRY_SECONDS == (
        COLLECTION_WORKER_TIMEOUT_SECONDS + WORKER_LEASE_GRACE_SECONDS
    ) == 2700
    assert datetime.fromisoformat(manifest()["items"][0]["lease_expires_at"]).tzinfo == UTC
