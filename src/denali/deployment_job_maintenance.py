"""Exact, private maintenance of hard-expired AWS runtime leases during a handoff.

The protected controller must first fence producers and prove all source inputs
are zero. The advisory lock below serializes maintenance, not ordinary workers.
Read-only readiness snapshots never call this module's mutation.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from denali.deployment_execution import DeploymentExecution
from denali.worker_limits import (
    COLLECTION_WORKER_TIMEOUT_SECONDS,
    WORKER_LEASE_GRACE_SECONDS,
)

MAX_EXPIRED_RUNTIME_JOBS = 20
# Additional conservatism for historical jobs that may have had shorter leases.
HARD_EXPIRY_SECONDS = COLLECTION_WORKER_TIMEOUT_SECONDS + WORKER_LEASE_GRACE_SECONDS
EXPIRY_SUMMARY = "Collection worker lease expired."
PIN_KEYS = {"workspace", "environment", "app", "revision", "database_fingerprint"}
ITEM_KEYS = {
    "id", "tenant_id", "connection_id", "collection_kind", "attempt_count",
    "lease_expires_at", "preserved_sha256",
}
PRESERVED_HASH = """encode(sha256(convert_to((to_jsonb(job) -
    ARRAY['state','completed_at','lease_expires_at','error_summary'])::text,
    'UTF8')), 'hex')"""
PROJECTION = f"""job.id, job.tenant_id, job.connection_id, job.collection_kind,
    job.attempt_count, job.lease_expires_at, {PRESERVED_HASH} AS preserved_sha256"""


class MaintenanceFailure(RuntimeError):
    """Only fixed diagnostics may cross the private operator boundary."""


def _uuid(value):
    return isinstance(value, str) and str(UUID(value)) == value


def validate_manifest(manifest, pin):
    """Validate canonical, bounded metadata before any network or mutation."""
    try:
        if (
            not isinstance(pin, dict) or set(pin) != PIN_KEYS
            or pin["workspace"] not in {"transilience", "transilience-dev"}
            or (pin["environment"], pin["app"]) not in {
                ("denali-dev", "denali-dev"), ("denali-prod", "denali-production"),
            }
            or re.fullmatch(r"[0-9a-f]{40}", pin["revision"]) is None
            or re.fullmatch(r"[0-9a-f]{64}", pin["database_fingerprint"]) is None
            or not isinstance(manifest, dict)
            or set(manifest) != {"version", "source", "items"}
            or type(manifest["version"]) is not int or manifest["version"] != 1
            or manifest["source"] != pin
            or not isinstance(manifest["items"], list)
            or len(manifest["items"]) > MAX_EXPIRED_RUNTIME_JOBS
        ):
            raise ValueError
        identifiers = []
        for item in manifest["items"]:
            if (
                not isinstance(item, dict) or set(item) != ITEM_KEYS
                or not all(_uuid(item[key]) for key in ("id", "tenant_id", "connection_id"))
                or item["collection_kind"] != "aws_agent_runtime"
                or type(item["attempt_count"]) is not int or item["attempt_count"] < 1
                or re.fullmatch(r"[0-9a-f]{64}", item["preserved_sha256"]) is None
            ):
                raise ValueError
            parsed = datetime.fromisoformat(item["lease_expires_at"])
            if (parsed.tzinfo is None
                    or parsed.astimezone(UTC).isoformat() != item["lease_expires_at"]):
                raise ValueError
            identifiers.append(item["id"])
        if identifiers != sorted(set(identifiers)):
            raise ValueError
        return json.loads(json.dumps(manifest))
    except Exception:
        raise MaintenanceFailure("expired runtime manifest is invalid") from None


def _guard(pin, values, modes):
    validate_manifest({"version": 1, "source": pin, "items": []}, pin)
    try:
        execution = DeploymentExecution.from_environment(values)
        identity = execution.public_identity()
        identity.pop("execution_mode")
        if identity != {key: pin[key] for key in identity} or execution.mode not in modes:
            raise ValueError
        if execution.database_fingerprint != pin["database_fingerprint"]:
            raise ValueError
        execution.verify_database(values, required=True)
    except Exception:
        raise MaintenanceFailure("expired runtime source identity differs") from None


def _prepare(connection, *, read_only=False):
    if read_only:
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    connection.execute("SET LOCAL statement_timeout = '8000ms'")
    connection.execute("SET LOCAL lock_timeout = '1500ms'")
    connection.execute("SET LOCAL TIME ZONE 'UTC'")


def _item(row):
    return {
        key: row[key].astimezone(UTC).isoformat() if key == "lease_expires_at" and row[key]
        else str(row[key]) if key in {"id", "tenant_id", "connection_id"} else row[key]
        for key in ITEM_KEYS
    }


def expired_runtime_manifest(pin, values=None):
    """Server-derived identifiers and confidential row hashes; no expiry or providers."""
    values = os.environ if values is None else values
    _guard(pin, values, {"active", "standby", "draining"})
    try:
        with psycopg.connect(values["DENALI_DSN"], connect_timeout=3,
                              row_factory=dict_row) as connection:
            _prepare(connection, read_only=True)
            rows = connection.execute(
                f"""SELECT {PROJECTION}
                    FROM connection_collection_job job
                    JOIN provider_connection provider ON provider.tenant_id = job.tenant_id
                        AND provider.id = job.connection_id
                    WHERE provider.provider = 'aws' AND job.collection_kind = 'aws_agent_runtime'
                        AND job.state = 'running' AND job.attempt_count >= 1
                        AND job.lease_expires_at < now() - make_interval(secs => %s)
                    ORDER BY job.id LIMIT %s""",
                (HARD_EXPIRY_SECONDS, MAX_EXPIRED_RUNTIME_JOBS + 1),
            ).fetchall()
            manifest = {"version": 1, "source": pin, "items": [_item(row) for row in rows]}
            connection.rollback()
        return validate_manifest(manifest, pin)
    except MaintenanceFailure:
        raise
    except Exception:
        raise MaintenanceFailure("expired runtime manifest read failed") from None


def _locked_row(connection, item):
    # Match the existing provider-before-job lock order. Tenant/connection pairs
    # come from the server manifest and are rejoined, never from browser state.
    provider = connection.execute(
        "SELECT id FROM provider_connection WHERE tenant_id=%s::uuid AND id=%s::uuid "
        "AND provider='aws' FOR UPDATE", (item["tenant_id"], item["connection_id"]),
    ).fetchone()
    if provider is None:
        raise MaintenanceFailure("expired runtime claim changed")
    return connection.execute(
        f"""SELECT {PROJECTION}, job.state, job.completed_at, job.error_summary,
            job.lease_expires_at < now() - make_interval(secs => %s) AS hard_expired
            FROM connection_collection_job job
            WHERE job.id=%s::uuid AND job.tenant_id=%s::uuid AND job.connection_id=%s::uuid
            FOR UPDATE""",
        (HARD_EXPIRY_SECONDS, item["id"], item["tenant_id"], item["connection_id"]),
    ).fetchone()


def expire_runtime_manifest(manifest, pin, values=None):
    """One all-or-nothing exact CAS; caller must reconcile an ambiguous response."""
    values = os.environ if values is None else values
    manifest = validate_manifest(manifest, pin)
    _guard(pin, values, {"draining"})
    try:
        with psycopg.connect(values["DENALI_DSN"], connect_timeout=3,
                              row_factory=dict_row) as connection:
            _prepare(connection)
            connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                               ("denali-migration-runtime-expiry:" + pin["database_fingerprint"],))
            # Global stable provider lock order prevents crossing connection locks
            # when independent maintenance callers happen to present different sets.
            items = sorted(manifest["items"], key=lambda row: (row["tenant_id"],
                           row["connection_id"], row["id"]))
            for item in items:
                row = _locked_row(connection, item)
                if (row is None or row["state"] != "running" or row["hard_expired"] is not True
                        or _item(row) != item):
                    raise MaintenanceFailure("expired runtime claim changed")
                changed = connection.execute(
                    """UPDATE connection_collection_job
                        SET state='failed', completed_at=now(), lease_expires_at=NULL,
                            error_summary=%s
                        WHERE id=%s::uuid AND tenant_id=%s::uuid AND connection_id=%s::uuid
                            AND collection_kind='aws_agent_runtime' AND state='running'
                            AND attempt_count=%s AND lease_expires_at=%s::timestamptz
                        RETURNING id""",
                    (EXPIRY_SUMMARY, item["id"], item["tenant_id"], item["connection_id"],
                     item["attempt_count"], item["lease_expires_at"]),
                ).fetchone()
                if changed is None:
                    raise MaintenanceFailure("expired runtime claim changed")
        return {"version": 1, "source": pin,
                "expired_ids": [row["id"] for row in manifest["items"]]}
    except MaintenanceFailure:
        raise
    except Exception:
        raise MaintenanceFailure("expired runtime maintenance is unconfirmed") from None


def reconcile_runtime_manifest(manifest, pin, values=None):
    """Read exact rows after every attempt; never reapply, retry, claim or dispatch."""
    values = os.environ if values is None else values
    manifest = validate_manifest(manifest, pin)
    _guard(pin, values, {"draining"})
    states = []
    try:
        with psycopg.connect(values["DENALI_DSN"], connect_timeout=3,
                              row_factory=dict_row) as connection:
            _prepare(connection, read_only=True)
            for item in manifest["items"]:
                row = connection.execute(
                    f"""SELECT {PROJECTION}, job.state, job.completed_at, job.error_summary
                        FROM connection_collection_job job JOIN provider_connection provider
                        ON provider.tenant_id=job.tenant_id AND provider.id=job.connection_id
                        WHERE job.id=%s::uuid AND job.tenant_id=%s::uuid
                            AND job.connection_id=%s::uuid AND provider.provider='aws'""",
                    (item["id"], item["tenant_id"], item["connection_id"]),
                ).fetchone()
                if row is None or row["preserved_sha256"] != item["preserved_sha256"]:
                    states.append("conflict")
                elif (row["state"] == "failed" and row["completed_at"] is not None
                      and row["lease_expires_at"] is None
                      and row["error_summary"] == EXPIRY_SUMMARY):
                    states.append("expired")
                elif row["state"] == "running" and _item(row) == item:
                    states.append("unchanged")
                else:
                    states.append("conflict")
            connection.rollback()
    except Exception:
        raise MaintenanceFailure("expired runtime reconciliation is unavailable") from None
    state = "expired" if all(value == "expired" for value in states) else (
        "unchanged" if all(value == "unchanged" for value in states) else "conflict"
    )
    return {"version": 1, "source": pin, "state": state,
            "ids": [row["id"] for row in manifest["items"]]}
