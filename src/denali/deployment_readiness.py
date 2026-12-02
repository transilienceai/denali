"""Private operator metadata for a strictly nonoverlapping Modal workspace handoff.

This module never invokes providers, expires leases or returns saved settings.
Snapshots are comparable evidence, not authority to activate a deployment.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Mapping
from typing import Any

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

MAX_CONNECTIONS = 10000
MAX_TENANTS = 10000
MAX_SCHEMA_VERSIONS = 200
MAX_ACTIVE_JOBS = 1000
MAX_TENANT_TABLES = 128
IDENTITY_KEYS = (
    "DENALI_MODAL_AWS_ROLE_ARN", "DENALI_AWS_PRINCIPAL_ARN",
    "DENALI_AWS_ONBOARDING_BUCKET", "DENALI_AZURE_ONBOARDING_BUCKET",
    "DENALI_GCP_ONBOARDING_BUCKET", "DENALI_EVIDENCE_BUCKET",
    "DENALI_AZURE_CLIENT_ID", "DENALI_ENTRA_CLIENT_ID", "DENALI_GITHUB_APP_ID",
    "DENALI_GCP_OPERATOR_PROJECT_ID", "DENALI_GCP_WORKLOAD_IDENTITY_PROVIDER",
    "DENALI_GCP_RUNTIME_SERVICE_ACCOUNT", "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
    "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT", "DENALI_PLATFORM_CONNECTIONS_ORIGIN",
    "DENALI_GOOGLE_WORKSPACE_SERVICE_ACCOUNT", "DENALI_GOOGLE_WORKSPACE_CLIENT_ID",
    "DENALI_GITHUB_CLIENT_ID", "DENALI_GITHUB_APP_SLUG", "DENALI_GITHUB_CALLBACK_URL",
    "DENALI_ENTRA_CALLBACK_URL", "DENALI_AZURE_REPOS_CALLBACK_URL", "DENALI_WEB_URL",
    "DENALI_CORS_ORIGINS", "CLERK_AUTHORIZED_PARTIES",
)
INVARIANT_KEYS = (
    "database_fingerprint", "schema_versions", "tenant_count", "tenant_mapping_sha256",
    "connections", "evidence_counts", "jobs", "resource_writes", "clerk_environment",
    "clerk_verifier_sha256", "provider_identity_sha256",
)


class ReadinessFailure(RuntimeError):
    """Only fixed, credential-free diagnostics may cross the operator boundary."""


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(encoded).hexdigest()


def _exists(connection: Any, table: str) -> bool:
    return connection.execute("SELECT to_regclass(%s)", (f"public.{table}",)).fetchone()[0] \
        is not None


def _jobs(connection: Any, table: str, *, collections: bool = False) -> list[dict]:
    if not _exists(connection, table):
        raise ReadinessFailure("required migration job table is absent")
    columns = "id, tenant_id, state, created_at, lease_expires_at"
    if collections:
        columns += ", connection_id, collection_kind, available_at, checkpoint, result"
    query = sql.SQL("SELECT {} FROM {} WHERE state IN ('queued', 'running') "
                    "ORDER BY id LIMIT %s").format(sql.SQL(columns), sql.Identifier(table))
    cursor = connection.execute(query, (MAX_ACTIVE_JOBS + 1,))
    names = [item.name for item in cursor.description]
    rows = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
    if len(rows) > MAX_ACTIVE_JOBS:
        raise ReadinessFailure("active job metadata exceeds the migration budget")
    for row in rows:
        if collections:
            row["checkpoint_sha256"] = _digest(row.pop("checkpoint"))
            row["result_sha256"] = _digest(row.pop("result"))
        for key, value in row.items():
            if value is not None and not isinstance(value, (str, int, float, bool)):
                row[key] = str(value)
    return rows


def snapshot(connection: Any, *, database_fingerprint: str) -> dict:
    """Read one repeatable, read-only snapshot. The caller owns connection cleanup."""
    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    connection.execute("SET LOCAL statement_timeout = '8000ms'")
    connection.execute("SET LOCAL lock_timeout = '1500ms'")
    if connection.execute("SHOW transaction_read_only").fetchone()[0] != "on":
        raise ReadinessFailure("migration snapshot did not establish read-only mode")
    sampled_at = connection.execute("SELECT transaction_timestamp()").fetchone()[0]
    versions = [row[0] for row in connection.execute(
        "SELECT version FROM schema_migration ORDER BY version LIMIT %s",
        (MAX_SCHEMA_VERSIONS + 1,),
    ).fetchall()]
    if len(versions) > MAX_SCHEMA_VERSIONS:
        raise ReadinessFailure("schema metadata exceeds the migration budget")
    if "029_github_collection_continuations.sql" not in versions:
        raise ReadinessFailure("reviewed migration schema baseline is not installed")
    tenants = connection.execute(
        "SELECT id, clerk_organization_id, created_at FROM denali_tenant ORDER BY id LIMIT %s",
        (MAX_TENANTS + 1,),
    ).fetchall()
    if len(tenants) > MAX_TENANTS:
        raise ReadinessFailure("tenant mapping metadata exceeds the migration budget")
    cursor = connection.execute(
        "SELECT id, tenant_id, provider, display_name, lifecycle_state, credential_type, "
        "credential_reference, declared_scopes, coverage_plan, configuration, created_at "
        "FROM provider_connection ORDER BY tenant_id, id LIMIT %s", (MAX_CONNECTIONS + 1,)
    )
    connections = cursor.fetchall()
    if len(connections) > MAX_CONNECTIONS:
        raise ReadinessFailure("saved connection metadata exceeds the migration budget")
    tables = [row[0] for row in connection.execute(
        "SELECT table_name FROM information_schema.columns "
        "WHERE table_schema = 'public' AND column_name = 'tenant_id' "
        "ORDER BY table_name LIMIT %s", (MAX_TENANT_TABLES + 1,)
    ).fetchall()]
    if len(tables) > MAX_TENANT_TABLES:
        raise ReadinessFailure("tenant table metadata exceeds the migration budget")
    evidence_counts = {
        table: connection.execute(
            sql.SQL("SELECT count(*) FROM public.{}").format(sql.Identifier(table))
        ).fetchone()[0]
        for table in tables
    }
    validation = _jobs(connection, "connection_validation_job")
    collection = _jobs(connection, "connection_collection_job", collections=True)
    imports = _jobs(connection, "vulnerability_import_job")
    writes = []
    if _exists(connection, "resource_write_request"):
        writes = connection.execute(
            "SELECT id, state FROM resource_write_request "
            "WHERE state IN ('approved', 'running', 'needs_manual_resolution') "
            "ORDER BY id LIMIT %s", (MAX_ACTIVE_JOBS + 1,)
        ).fetchall()
        if len(writes) > MAX_ACTIVE_JOBS:
            raise ReadinessFailure("resource write metadata exceeds the migration budget")
    running = [row for row in validation + collection + imports if row["state"] == "running"]
    queued_non_github = [row for row in validation + collection + imports
                         if row["state"] == "queued"
                         and row.get("collection_kind") != "github_source"]
    blockers = []
    if running:
        blockers.append("running_durable_jobs")
    if queued_non_github:
        blockers.append("queued_non_github_jobs")
    if writes:
        blockers.append("approved_or_uncertain_resource_writes")
    return {
        "version": 1,
        "sampled_at": str(sampled_at),
        "read_only": True,
        "database_fingerprint": database_fingerprint,
        "schema_versions": versions,
        "tenant_count": len(tenants),
        "tenant_mapping_sha256": _digest(tenants),
        "connections": {
            "count": len(connections), "configuration_sha256": _digest(connections),
            "provider_counts": dict(sorted(Counter(row[2] for row in connections).items())),
        },
        "evidence_counts": evidence_counts,
        "jobs": {"validation": validation, "collection": collection, "imports": imports},
        "resource_writes": [{"id": str(row[0]), "state": row[1]} for row in writes],
        "drain": {"ready": not blockers, "blockers": blockers,
                  "running": len(running), "queued_non_github": len(queued_non_github)},
    }



def table_fingerprints(connection, tables):
    """Hash canonical rows inside PostgreSQL, returning only counts and SHA256.

    Each row becomes one fixed-width hash. Sorting those hashes and hashing the
    concatenation preserves duplicates and every stored timestamp without a PK
    assumption. Raw rows never leave PostgreSQL. Core sha256 requires no extension.
    """
    import time

    deadline = time.monotonic() + 18
    result = {}
    for table in tables:
        if time.monotonic() >= deadline:
            raise ReadinessFailure("full evidence fingerprint exceeded its bounded budget")
        row = connection.execute(sql.SQL(
            "SELECT count(*), encode(sha256(COALESCE("
            "string_agg(row_hash, ''::bytea ORDER BY row_hash), ''::bytea)), 'hex') "
            "FROM (SELECT sha256(convert_to(to_jsonb(row)::text, 'UTF8')) AS row_hash "
            "FROM public.{} row) hashed"
        ).format(sql.Identifier(table))).fetchone()
        result[table] = {"count": row[0], "rows_sha256": row[1]}
    if time.monotonic() >= deadline:
        raise ReadinessFailure("full evidence fingerprint exceeded its bounded budget")
    return result


def handoff_snapshot_from_environment(values=None):
    """One bounded evidence snapshot; caller separately requires drain.ready for activation."""
    values = os.environ if values is None else values
    identity = database_identity_from_environment(values)
    from denali.deployment_execution import DeploymentExecution

    execution = DeploymentExecution.from_environment(values)
    execution.verify_database(values, required=True)
    try:
        with psycopg.connect(values["DENALI_DSN"], connect_timeout=3) as connection:
            result = snapshot(connection, database_fingerprint=identity["database_fingerprint"])
            tables = sorted(set(result["evidence_counts"]) | {
                "denali_tenant", "schema_migration",
            })
            result["evidence_fingerprints"] = table_fingerprints(connection, tables)
            connection.rollback()
    except ReadinessFailure:
        raise
    except Exception:
        raise ReadinessFailure("bounded full migration evidence snapshot failed") from None
    result.update(
        deployment=execution.public_identity(),
        clerk_environment=identity["clerk_environment"],
        clerk_verifier_sha256=_digest({
            "public_key": values.get("CLERK_JWT_KEY", ""),
            "issuer": values.get("CLERK_ISSUER", ""),
        }),
        provider_identity_sha256=_digest({key: values.get(key, "") for key in IDENTITY_KEYS}),
    )
    return result

def database_identity_from_environment(values: Mapping[str, str] | None = None) -> dict[str, str]:
    """Fingerprint configured database identity without connecting or returning a DSN."""
    values = os.environ if values is None else values
    dsn = values.get("DENALI_DSN", "")
    if not dsn:
        raise ReadinessFailure("migration database configuration is unavailable")
    try:
        parsed = conninfo_to_dict(dsn)
        if not parsed.get("host") or not parsed.get("dbname"):
            raise ValueError
        database_fingerprint = _digest({
            "host": parsed["host"], "port": str(parsed.get("port", "5432")),
            "database": parsed["dbname"], "role": parsed.get("user", ""),
        })
    except Exception:
        raise ReadinessFailure("migration database configuration is invalid") from None
    key = values.get("CLERK_SECRET_KEY", "")
    return {
        "database_fingerprint": database_fingerprint,
        "clerk_environment": (
            "production" if key.startswith("sk_live_") else
            "development" if key.startswith("sk_test_") else "unknown"
        ),
    }


def snapshot_from_environment(values: Mapping[str, str] | None = None) -> dict:
    values = os.environ if values is None else values
    identity = database_identity_from_environment(values)
    database_fingerprint = identity["database_fingerprint"]
    if values.get("DENALI_DEPLOYMENT_WORKSPACE") == "transilience-dev":
        expected = values.get("DENALI_DEPLOYMENT_DATABASE_FINGERPRINT", "")
        if not expected or expected != database_fingerprint:
            raise ReadinessFailure("migration database differs from the approved source")
    try:
        dsn = values["DENALI_DSN"]
        with psycopg.connect(dsn, connect_timeout=8) as connection:
            result = snapshot(connection, database_fingerprint=database_fingerprint)
            connection.rollback()
    except ReadinessFailure:
        raise
    except Exception:
        raise ReadinessFailure("bounded migration database snapshot failed") from None
    result["deployment"] = {
        "workspace": values.get("DENALI_DEPLOYMENT_WORKSPACE", "transilience"),
        "environment": values.get("DENALI_DEPLOYMENT_ENVIRONMENT", ""),
        "app": values.get("DENALI_DEPLOYMENT_APP", ""),
        "execution_mode": values.get("DENALI_DEPLOYMENT_EXECUTION_MODE", "active"),
        "revision": values.get("DENALI_DEPLOYMENT_REVISION", ""),
    }
    result["clerk_environment"] = identity["clerk_environment"]
    result["clerk_verifier_sha256"] = _digest({
        "public_key": values.get("CLERK_JWT_KEY", ""),
        "issuer": values.get("CLERK_ISSUER", ""),
    })
    result["provider_identity_sha256"] = _digest({key: values.get(key, "")
                                                 for key in IDENTITY_KEYS})
    return result


def compare_snapshots(before: Mapping, after: Mapping) -> list[str]:
    """Compare stable migration invariants. No findings or source bytes are returned."""
    changed = []
    for key in INVARIANT_KEYS:
        if key not in before or key not in after or before[key] != after[key]:
            changed.append(key)
    return changed
