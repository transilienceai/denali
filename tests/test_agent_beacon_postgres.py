"""PostgreSQL compatibility proofs for Agent Beacon runtime evidence."""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")

MIGRATION_040 = "040_agent_beacon_runtime_evidence.sql"
V2_CONSTRAINTS = {
    "runtime_sensor_enrollment_source_contract_v2_check",
    "runtime_sensor_source_contract_v2_check",
    "runtime_evidence_upload_source_contract_v2_check",
    "runtime_evidence_upload_schema_v2_check",
    "runtime_evidence_upload_transport_kind_check",
    "runtime_evidence_receipt_source_contract_v2_check",
    "runtime_evidence_receipt_schema_v2_check",
}
V3_CONSTRAINTS = {
    "runtime_sensor_enrollment_source_contract_v3_check",
    "runtime_sensor_source_contract_v3_check",
    "runtime_evidence_upload_source_contract_v3_check",
    "runtime_evidence_upload_schema_v3_check",
    "runtime_evidence_upload_transport_kind_v2_check",
    "runtime_evidence_receipt_source_contract_v3_check",
    "runtime_evidence_receipt_schema_v3_check",
}


def _isolated_database(
    prefix: str, *, stop_before: str | None = None
) -> Generator[str, None, None]:
    if not DSN:
        pytest.skip("DENALI_TEST_DSN is not set")
    database_name = f"{prefix}_{uuid.uuid4().hex}"
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database_name)))
    dsn = make_conninfo(DSN, dbname=database_name)
    try:
        if stop_before is None:
            migrate(dsn)
        else:
            migration_dir = files("denali.store").joinpath("migrations")
            with psycopg.connect(dsn) as connection:
                connection.execute(
                    """
                    CREATE TABLE schema_migration (
                        version text PRIMARY KEY,
                        applied_at timestamptz NOT NULL DEFAULT now()
                    )
                    """
                )
                for item in sorted(migration_dir.iterdir(), key=lambda path: path.name):
                    if not item.name.endswith(".sql") or item.name >= stop_before:
                        continue
                    connection.execute(item.read_text())
                    connection.execute(
                        "INSERT INTO schema_migration (version) VALUES (%s)",
                        (item.name,),
                    )
        yield dsn
    finally:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(database_name))
            )


@pytest.fixture(scope="module")
def agent_beacon_database() -> Generator[str, None, None]:
    yield from _isolated_database("denali_beacon")


@pytest.fixture
def pre_agent_beacon_database() -> Generator[str, None, None]:
    yield from _isolated_database("denali_beacon_upgrade", stop_before=MIGRATION_040)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _compact_sql(value: str) -> str:
    return " ".join(value.split())


def _enroll_sensor(
    repository: PostgresInventoryRepository,
    tenant_id: str,
    *,
    source_contract: str,
) -> dict[str, str]:
    unique = uuid.uuid4().hex
    enrollment_id = str(uuid.uuid4())
    sensor_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    token_digest = _digest(f"enrollment:{unique}")
    enrollment = repository.create_runtime_sensor_enrollment(
        tenant_id,
        enrollment_id=enrollment_id,
        token_digest=token_digest,
        display_name=f"Agent Beacon {source_contract} {unique[:8]}",
        environment="denali-dev",
        source_contract=source_contract,
        expected_cadence_seconds=60,
        created_by="user_admin",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
    )
    assert "tenant_id" not in enrollment
    assert "token_digest" not in enrollment
    consumed = repository.consume_runtime_sensor_enrollment(
        token_digest=token_digest,
        sensor_id=sensor_id,
        key_id=key_id,
        public_key=hashlib.sha256(f"public:{unique}".encode()).digest(),
    )
    assert consumed is not None
    assert str(consumed["tenant_id"]) == tenant_id
    assert consumed["source_contract"] == source_contract
    return {
        "tenant_id": tenant_id,
        "enrollment_id": enrollment_id,
        "sensor_id": sensor_id,
        "key_id": key_id,
        "source_contract": source_contract,
    }


def _reserve_upload(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence: int,
    batch_digest: str | None = None,
) -> tuple[dict[str, object], str]:
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    digest = batch_digest or _digest(f"batch:{label}")
    intent, created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(uuid.uuid4()),
        source_contract=identity["source_contract"],
        requested_schema_version="1",
        content_type="application/zip",
        expected_bytes=2048,
        batch_digest=digest,
        sequence_start=sequence,
        sequence_end=sequence,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=1),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert created is True
    return intent, digest


def _reserve_and_accept(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence: int,
    batch_digest: str | None = None,
) -> dict[str, object]:
    intent, digest = _reserve_upload(
        repository,
        identity,
        label=label,
        sequence=sequence,
        batch_digest=batch_digest,
    )
    receipt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    accepted, created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(intent["id"]),
        receipt_id=receipt_id,
        job_id=job_id,
        storage_observed_bytes=2048,
        storage_observed_digest=digest,
    )
    assert created is True
    assert str(accepted["receipt_id"]) == receipt_id
    assert str(accepted["job_id"]) == job_id
    return {
        "intent_id": str(intent["id"]),
        "receipt_id": receipt_id,
        "job_id": job_id,
        "digest": digest,
        "accepted": accepted,
    }


def _insert_upload(
    dsn: str,
    identity: dict[str, str],
    *,
    source_contract: str,
    requested_schema_version: str,
    resolved_schema_version: str,
    transport_kind: str,
    batch_digest: str | None = None,
    sensor_epoch: int = 1,
) -> str:
    intent_id = str(uuid.uuid4())
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    object_key = (
        f"runtime-evidence/v1/{identity['tenant_id']}/{identity['sensor_id']}/"
        f"{sensor_epoch}/{intent_id}.zip"
    )
    with psycopg.connect(dsn) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, transport_kind,
               content_type, object_key, expected_bytes, batch_digest,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s,
               %s, %s, %s, 'application/zip', %s, 2048, %s,
               1, 1, %s, %s, now() + interval '10 minutes')
            """,
            (
                intent_id,
                identity["tenant_id"],
                identity["sensor_id"],
                identity["key_id"],
                sensor_epoch,
                source_contract,
                requested_schema_version,
                resolved_schema_version,
                transport_kind,
                object_key,
                batch_digest or _digest(f"raw-upload:{intent_id}"),
                observed_at,
                observed_at,
            ),
        )
    return intent_id


def _insert_receipt(
    dsn: str,
    identity: dict[str, str],
    *,
    upload_intent_id: str,
    batch_digest: str,
    source_contract: str = "agent_beacon",
    requested_schema_version: str = "1",
    resolved_schema_version: str = "1",
    sensor_epoch: int = 1,
) -> str:
    receipt_id = str(uuid.uuid4())
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    with psycopg.connect(dsn) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_receipt
              (id, tenant_id, sensor_id, key_id, upload_intent_id, sensor_epoch,
               receipt_kind, source_contract, requested_schema_version,
               resolved_schema_version, batch_digest, byte_count,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
               'evidence', %s, %s, %s, %s, 2048, 1, 1, %s, %s)
            """,
            (
                receipt_id,
                identity["tenant_id"],
                identity["sensor_id"],
                identity["key_id"],
                upload_intent_id,
                sensor_epoch,
                source_contract,
                requested_schema_version,
                resolved_schema_version,
                batch_digest,
                observed_at,
                observed_at,
            ),
        )
    return receipt_id


def _index_metadata(dsn: str, index_name: str) -> tuple[bool, bool, bool, list[str], str]:
    with psycopg.connect(dsn) as connection:
        row = connection.execute(
            """
            SELECT index_row.indisunique, index_row.indisvalid, index_row.indisready,
                   ARRAY(
                     SELECT attribute.attname
                     FROM unnest(index_row.indkey) WITH ORDINALITY
                          AS indexed(attnum, position)
                     JOIN pg_attribute attribute
                       ON attribute.attrelid = index_row.indrelid
                      AND attribute.attnum = indexed.attnum
                     ORDER BY indexed.position
                   ),
                   pg_get_expr(index_row.indpred, index_row.indrelid)
            FROM pg_index index_row
            JOIN pg_class index_class ON index_class.oid = index_row.indexrelid
            WHERE index_class.relname = %s
            """,
            (index_name,),
        ).fetchone()
    assert row is not None
    return bool(row[0]), bool(row[1]), bool(row[2]), list(row[3]), _compact_sql(row[4])


def test_migration_040_preserves_populated_039_runtime_evidence(
    pre_agent_beacon_database: str,
) -> None:
    repository = PostgresInventoryRepository(pre_agent_beacon_database)
    tenant_id = repository.resolve_tenant(f"org_BeaconUpgrade{uuid.uuid4().hex}")
    runtime_identity = _enroll_sensor(repository, tenant_id, source_contract="runtime_sensor")
    accepted = _reserve_and_accept(
        repository,
        runtime_identity,
        label="pre-040-accepted",
        sequence=1,
    )
    openshell_identity = _enroll_sensor(repository, tenant_id, source_contract="openshell")
    staged, _ = _reserve_upload(
        repository,
        openshell_identity,
        label="pre-040-staged",
        sequence=1,
    )

    migrate(pre_agent_beacon_database)

    with psycopg.connect(pre_agent_beacon_database) as connection:
        survived = connection.execute(
            """
            SELECT
              (SELECT state FROM runtime_evidence_upload_intent WHERE id = %s::uuid),
              (SELECT source_contract FROM runtime_evidence_receipt WHERE id = %s::uuid),
              (SELECT state FROM runtime_evidence_normalization_job WHERE id = %s::uuid),
              (SELECT state FROM runtime_evidence_upload_intent WHERE id = %s::uuid),
              (SELECT count(*) FROM schema_migration WHERE version = %s)
            """,
            (
                accepted["intent_id"],
                accepted["receipt_id"],
                accepted["job_id"],
                str(staged["id"]),
                MIGRATION_040,
            ),
        ).fetchone()
    assert survived == ("accepted", "runtime_sensor", "queued", "staging", 1)

    beacon_identity = _enroll_sensor(repository, tenant_id, source_contract="agent_beacon")
    context = repository.runtime_sensor_auth_context(
        beacon_identity["sensor_id"], beacon_identity["key_id"]
    )
    assert context is not None and context["source_contract"] == "agent_beacon"


def test_migration_040_installs_exact_validated_constraints_and_indexes(
    agent_beacon_database: str,
) -> None:
    source_definition = _compact_sql(
        """
        CHECK ((source_contract = ANY (ARRAY['agent_beacon'::text,
          'openshell'::text, 'runtime_sensor'::text, 'otlp_genai'::text])))
        """
    )
    schema_definition = _compact_sql(
        """
        CHECK (((requested_schema_version = '1'::text)
          AND (resolved_schema_version = '1'::text)
          AND (source_contract = ANY (ARRAY['agent_beacon'::text,
            'openshell'::text, 'runtime_sensor'::text, 'otlp_genai'::text]))))
        """
    )
    transport_definition = _compact_sql(
        """
        CHECK ((((source_contract = ANY (ARRAY['agent_beacon'::text,
          'openshell'::text, 'runtime_sensor'::text]))
          AND (transport_kind = 'client_presigned'::text))
          OR ((source_contract = 'otlp_genai'::text)
          AND (transport_kind = 'server_projection'::text))))
        """
    )
    expected = {
        "runtime_sensor_enrollment_source_contract_v3_check": (
            "runtime_sensor_enrollment",
            source_definition,
        ),
        "runtime_sensor_source_contract_v3_check": ("runtime_sensor", source_definition),
        "runtime_evidence_upload_source_contract_v3_check": (
            "runtime_evidence_upload_intent",
            source_definition,
        ),
        "runtime_evidence_upload_schema_v3_check": (
            "runtime_evidence_upload_intent",
            schema_definition,
        ),
        "runtime_evidence_upload_transport_kind_v2_check": (
            "runtime_evidence_upload_intent",
            transport_definition,
        ),
        "runtime_evidence_receipt_source_contract_v3_check": (
            "runtime_evidence_receipt",
            source_definition,
        ),
        "runtime_evidence_receipt_schema_v3_check": (
            "runtime_evidence_receipt",
            schema_definition,
        ),
    }
    with psycopg.connect(agent_beacon_database) as connection:
        rows = connection.execute(
            """
            SELECT constraint_row.conname,
                   constraint_row.conrelid::regclass::text,
                   constraint_row.convalidated,
                   pg_get_constraintdef(constraint_row.oid)
            FROM pg_constraint constraint_row
            WHERE constraint_row.conname::text = ANY(%s::text[])
            """,
            (list(V2_CONSTRAINTS | V3_CONSTRAINTS),),
        ).fetchall()
    actual = {
        name: (relation, validated, _compact_sql(definition))
        for name, relation, validated, definition in rows
    }
    assert set(actual) == V3_CONSTRAINTS
    assert actual == {
        name: (relation, True, definition) for name, (relation, definition) in expected.items()
    }

    upload_index = _index_metadata(
        agent_beacon_database, "runtime_evidence_upload_legacy_active_digest_idx"
    )
    receipt_index = _index_metadata(
        agent_beacon_database, "runtime_evidence_receipt_legacy_digest_idx"
    )
    assert upload_index[:4] == (
        True,
        True,
        True,
        ["tenant_id", "sensor_id", "sensor_epoch", "batch_digest"],
    )
    assert receipt_index[:4] == upload_index[:4]
    legacy_sources = (
        "(source_contract = ANY (ARRAY['agent_beacon'::text, 'openshell'::text, "
        "'runtime_sensor'::text]))"
    )
    assert upload_index[4] == _compact_sql(f"((state = 'staging'::text) AND {legacy_sources})")
    assert receipt_index[4] == _compact_sql(
        f"((receipt_kind = 'evidence'::text) AND {legacy_sources})"
    )


def test_agent_beacon_schema_and_transport_constraints_reject_every_wrong_pair(
    agent_beacon_database: str,
) -> None:
    repository = PostgresInventoryRepository(agent_beacon_database)
    tenant_id = repository.resolve_tenant(f"org_BeaconMatrix{uuid.uuid4().hex}")
    identities = {
        source: _enroll_sensor(repository, tenant_id, source_contract=source)
        for source in ("agent_beacon", "openshell", "runtime_sensor", "otlp_genai")
    }
    for source, transport in (
        ("agent_beacon", "client_presigned"),
        ("openshell", "client_presigned"),
        ("runtime_sensor", "client_presigned"),
        ("otlp_genai", "server_projection"),
    ):
        _insert_upload(
            agent_beacon_database,
            identities[source],
            source_contract=source,
            requested_schema_version="1",
            resolved_schema_version="1",
            transport_kind=transport,
        )

    for source, requested, resolved, transport in (
        ("agent_beacon", "2", "1", "client_presigned"),
        ("agent_beacon", "1", "2", "client_presigned"),
        ("agent_beacon", "1", "1", "server_projection"),
        ("otlp_genai", "1", "1", "client_presigned"),
        ("unknown", "1", "1", "client_presigned"),
    ):
        with pytest.raises(psycopg.errors.CheckViolation):
            _insert_upload(
                agent_beacon_database,
                identities["agent_beacon" if source == "unknown" else source],
                source_contract=source,
                requested_schema_version=requested,
                resolved_schema_version=resolved,
                transport_kind=transport,
            )

    receipt_upload = _insert_upload(
        agent_beacon_database,
        identities["agent_beacon"],
        source_contract="agent_beacon",
        requested_schema_version="1",
        resolved_schema_version="1",
        transport_kind="client_presigned",
    )
    with pytest.raises(psycopg.errors.CheckViolation):
        _insert_receipt(
            agent_beacon_database,
            identities["agent_beacon"],
            upload_intent_id=receipt_upload,
            batch_digest=_digest("invalid-receipt-schema"),
            requested_schema_version="2",
        )


def test_agent_beacon_digest_uniqueness_has_exact_source_state_and_epoch_boundaries(
    agent_beacon_database: str,
) -> None:
    repository = PostgresInventoryRepository(agent_beacon_database)
    tenant_id = repository.resolve_tenant(f"org_BeaconDigest{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id, source_contract="agent_beacon")
    digest = _digest(f"beacon-digest:{uuid.uuid4().hex}")
    canonical = _reserve_and_accept(
        repository,
        identity,
        label="canonical",
        sequence=1,
        batch_digest=digest,
    )

    replay_upload = _insert_upload(
        agent_beacon_database,
        identity,
        source_contract="agent_beacon",
        requested_schema_version="1",
        resolved_schema_version="1",
        transport_kind="client_presigned",
        batch_digest=digest,
    )
    with pytest.raises(psycopg.errors.UniqueViolation):
        _insert_upload(
            agent_beacon_database,
            identity,
            source_contract="agent_beacon",
            requested_schema_version="1",
            resolved_schema_version="1",
            transport_kind="client_presigned",
            batch_digest=digest,
        )
    with pytest.raises(psycopg.errors.UniqueViolation):
        _insert_receipt(
            agent_beacon_database,
            identity,
            upload_intent_id=replay_upload,
            batch_digest=digest,
        )

    other_sensor = _enroll_sensor(repository, tenant_id, source_contract="agent_beacon")
    _insert_upload(
        agent_beacon_database,
        other_sensor,
        source_contract="agent_beacon",
        requested_schema_version="1",
        resolved_schema_version="1",
        transport_kind="client_presigned",
        batch_digest=digest,
    )
    other_tenant_id = repository.resolve_tenant(f"org_BeaconDigestOther{uuid.uuid4().hex}")
    other_tenant_sensor = _enroll_sensor(
        repository, other_tenant_id, source_contract="agent_beacon"
    )
    other_tenant_upload = _insert_upload(
        agent_beacon_database,
        other_tenant_sensor,
        source_contract="agent_beacon",
        requested_schema_version="1",
        resolved_schema_version="1",
        transport_kind="client_presigned",
        batch_digest=digest,
    )
    epoch_two_upload = _insert_upload(
        agent_beacon_database,
        identity,
        source_contract="agent_beacon",
        requested_schema_version="1",
        resolved_schema_version="1",
        transport_kind="client_presigned",
        batch_digest=digest,
        sensor_epoch=2,
    )
    epoch_two_receipt = _insert_receipt(
        agent_beacon_database,
        identity,
        upload_intent_id=epoch_two_upload,
        batch_digest=digest,
        sensor_epoch=2,
    )

    otlp_identity = _enroll_sensor(repository, tenant_id, source_contract="otlp_genai")
    otlp_digest = _digest(f"otlp-projection:{uuid.uuid4().hex}")
    for _ in range(2):
        _insert_upload(
            agent_beacon_database,
            otlp_identity,
            source_contract="otlp_genai",
            requested_schema_version="1",
            resolved_schema_version="1",
            transport_kind="server_projection",
            batch_digest=otlp_digest,
        )

    with psycopg.connect(agent_beacon_database) as connection:
        boundaries = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_evidence_receipt
               WHERE id = ANY(%s::uuid[])),
              (SELECT count(*) FROM runtime_evidence_upload_intent
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
                 AND sensor_epoch = 1 AND batch_digest = %s),
              (SELECT count(*) FROM runtime_evidence_upload_intent
               WHERE tenant_id = %s::uuid AND id = %s::uuid
                 AND batch_digest = %s),
              (SELECT upload.sensor_epoch
               FROM runtime_evidence_upload_intent upload
               JOIN runtime_evidence_receipt receipt
                 ON receipt.tenant_id = upload.tenant_id
                AND receipt.sensor_id = upload.sensor_id
                AND receipt.key_id = upload.key_id
                AND receipt.sensor_epoch = upload.sensor_epoch
                AND receipt.upload_intent_id = upload.id
               JOIN runtime_sensor_key sensor_key
                 ON sensor_key.tenant_id = upload.tenant_id
                AND sensor_key.sensor_id = upload.sensor_id
                AND sensor_key.id = upload.key_id
               WHERE upload.id = %s::uuid AND receipt.id = %s::uuid),
              (SELECT receipt.sensor_epoch
               FROM runtime_evidence_receipt receipt
               WHERE receipt.id = %s::uuid),
              (SELECT upload.key_id = receipt.key_id
                      AND sensor_key.id IS NOT NULL
               FROM runtime_evidence_upload_intent upload
               JOIN runtime_evidence_receipt receipt
                 ON receipt.tenant_id = upload.tenant_id
                AND receipt.sensor_id = upload.sensor_id
                AND receipt.key_id = upload.key_id
                AND receipt.sensor_epoch = upload.sensor_epoch
                AND receipt.upload_intent_id = upload.id
               JOIN runtime_sensor_key sensor_key
                 ON sensor_key.tenant_id = upload.tenant_id
                AND sensor_key.sensor_id = upload.sensor_id
                AND sensor_key.id = upload.key_id
               WHERE upload.id = %s::uuid AND receipt.id = %s::uuid)
            """,
            (
                [canonical["receipt_id"], epoch_two_receipt],
                tenant_id,
                otlp_identity["sensor_id"],
                otlp_digest,
                other_tenant_id,
                other_tenant_upload,
                digest,
                epoch_two_upload,
                epoch_two_receipt,
                epoch_two_receipt,
                epoch_two_upload,
                epoch_two_receipt,
            ),
        ).fetchone()
    assert boundaries[:3] == (2, 2, 1)
    assert boundaries[3:] == (2, 2, True)


def test_migration_040_rolls_back_atomically_when_expected_index_is_missing(
    pre_agent_beacon_database: str,
) -> None:
    with psycopg.connect(pre_agent_beacon_database) as connection:
        connection.execute("DROP INDEX runtime_evidence_receipt_legacy_digest_idx")

    with pytest.raises(psycopg.errors.UndefinedObject):
        migrate(pre_agent_beacon_database)

    with psycopg.connect(pre_agent_beacon_database) as connection:
        constraints = {
            row[0]
            for row in connection.execute(
                "SELECT conname FROM pg_constraint WHERE conname::text = ANY(%s::text[])",
                (list(V2_CONSTRAINTS | V3_CONSTRAINTS),),
            ).fetchall()
        }
        migration_count = connection.execute(
            "SELECT count(*) FROM schema_migration WHERE version = %s",
            (MIGRATION_040,),
        ).fetchone()[0]
    assert constraints == V2_CONSTRAINTS
    assert migration_count == 0
    upload_index = _index_metadata(
        pre_agent_beacon_database, "runtime_evidence_upload_legacy_active_digest_idx"
    )
    assert "agent_beacon" not in upload_index[4]
    assert "openshell" in upload_index[4] and "runtime_sensor" in upload_index[4]

    with psycopg.connect(pre_agent_beacon_database) as connection:
        connection.execute(
            """
            CREATE UNIQUE INDEX runtime_evidence_receipt_legacy_digest_idx
                ON runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, batch_digest)
                WHERE receipt_kind = 'evidence'
                  AND source_contract IN ('openshell', 'runtime_sensor')
            """
        )
    migrate(pre_agent_beacon_database)
    with psycopg.connect(pre_agent_beacon_database) as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM schema_migration WHERE version = %s",
                (MIGRATION_040,),
            ).fetchone()[0]
            == 1
        )
    assert (
        "agent_beacon"
        in _index_metadata(
            pre_agent_beacon_database, "runtime_evidence_upload_legacy_active_digest_idx"
        )[4]
    )


def test_agent_beacon_enrollment_receipt_and_job_lifecycle_is_tenant_scoped(
    agent_beacon_database: str,
) -> None:
    repository = PostgresInventoryRepository(agent_beacon_database)
    tenant_id = repository.resolve_tenant(f"org_BeaconLifecycle{uuid.uuid4().hex}")
    other_tenant_id = repository.resolve_tenant(f"org_BeaconLifecycleOther{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id, source_contract="agent_beacon")
    other_identity = _enroll_sensor(repository, other_tenant_id, source_contract="agent_beacon")
    assert len(repository.list_runtime_sensors(tenant_id)) == 1
    assert len(repository.list_runtime_sensors(other_tenant_id)) == 1

    accepted = _reserve_and_accept(
        repository,
        identity,
        label="tenant-lifecycle",
        sequence=1,
    )
    assert accepted["accepted"]["source_contract"] == "agent_beacon"
    with pytest.raises(ValueError, match="upload is unavailable"):
        repository.accept_runtime_evidence_upload(
            sensor_id=other_identity["sensor_id"],
            key_id=other_identity["key_id"],
            intent_id=accepted["intent_id"],
            receipt_id=str(uuid.uuid4()),
            job_id=str(uuid.uuid4()),
            storage_observed_bytes=2048,
            storage_observed_digest=str(accepted["digest"]),
        )

    assert repository.runtime_evidence_job_status(other_tenant_id, accepted["job_id"]) is None
    assert repository.list_runtime_evidence_receipts(other_tenant_id, identity["sensor_id"]) == []
    receipts = repository.list_runtime_evidence_receipts(tenant_id, identity["sensor_id"])
    assert len(receipts) == 1
    assert str(receipts[0]["id"]) == accepted["receipt_id"]
    assert receipts[0]["source_contract"] == "agent_beacon"

    claim = repository.claim_runtime_evidence_job(accepted["job_id"], lease_seconds=60)
    assert claim is not None
    assert str(claim["tenant_id"]) == tenant_id
    assert claim["source_contract"] == "agent_beacon"
    assert claim["transport_kind"] == "client_presigned"
    completed = repository.complete_runtime_evidence_job(
        accepted["job_id"],
        {
            "normalized_assets": 1,
            "normalized_activities": 2,
            "normalized_findings": 0,
            "coverage_state": "partial",
        },
        attempt_count=int(claim["attempt_count"]),
    )
    assert completed["state"] == "succeeded"
    status = repository.runtime_evidence_job_status(tenant_id, accepted["job_id"])
    assert status is not None
    assert status["state"] == "succeeded"
    assert status["source_contract"] == "agent_beacon"
    assert status["result"]["normalized_activities"] == 2
    assert repository.runtime_evidence_job_status(other_tenant_id, accepted["job_id"]) is None
