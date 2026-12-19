"""Transactional Postgres repository for canonical inventory assertions."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row

from denali.detections import (
    evaluate_aws_risky_action_sequence,
    evaluate_aws_unapproved_tool_invocation,
    evaluate_aws_undeclared_model_invocation,
    evaluate_denials_followed_by_alternate_path,
    evaluate_effective_policy_exceeds_boundary,
    evaluate_new_credentialed_destination,
    evaluate_prover_authority_gap,
    evaluate_repeated_failed_ai_signins,
    evaluate_runtime_policy_mismatch,
    evaluate_telemetry_interruption_or_contradiction,
    evaluate_unreviewed_ai_consent,
    evaluate_unreviewed_model_invocation,
)
from denali.domain import (
    ActivityBatch,
    AssetAssertion,
    AssetRef,
    CorrelationAsset,
    CorrelationFinding,
    CorrelationRelationship,
    CorrelationRuntimeDetection,
    CorrelationSnapshot,
    CoverageState,
    DetectionActivity,
    DetectionActivityEntity,
    DetectionAsset,
    DetectionSnapshot,
    FindingAssertion,
    FindingBatch,
    FindingSeverity,
    InventoryBatch,
    IssueCandidate,
    IssueEvaluation,
    RelationshipAssertion,
    RuntimeDetectionCandidate,
    RuntimeDetectionEvaluation,
    VulnerabilityAssertion,
    VulnerabilityBatch,
)
from denali.investigations import (
    MAX_INVESTIGATION_EVENTS,
    MAX_SUPPORTING_DETECTIONS,
    InvestigationConflictError,
    default_priority,
)
from denali.issues import (
    aggregate_issue_evaluation_state,
    evaluate_agent_sensitive_write,
    evaluate_deployed_bedrock_governance_gap,
    evaluate_unreviewed_ai_consent_then_use,
)

_ASSERTION_RANK_SQL = """
CASE aa.assertion_type
  WHEN 'externally_verified' THEN 4
  WHEN 'observed' THEN 3
  WHEN 'declared' THEN 2
  WHEN 'inferred' THEN 1
  ELSE 0
END
"""

_TENANT_EVIDENCE_LOCK_NAMESPACE = "denali-tenant-evidence"
_MAX_DETECTION_ACTIVITIES = 50_000
_MAX_DETECTION_ASSETS = 100_000
_MAX_COLLECTION_CHECKPOINT_BYTES = 2_000_000
_RUNTIME_RESPONSE_TARGET_KINDS = {
    "disable_agent_runtime": "ai_agent",
    "revoke_tool_access": "ai_tool",
    "block_model": "ai_model",
    "rotate_execution_identity": "identity",
}


class GatewayConnectionJobCooldown(Exception):
    """A fresh gateway job is too soon after the previous completed action."""


def _github_incomplete_retry_seed(
    tenant_id: str, target: dict[str, Any], previous: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Retain historical complete results without changing the saved connection.

    Called under the provider row lock. The full installation/scope/repository
    identity must still match; client-provided repository lists are never used.
    Affected repositories have no retained pin, so the retry reads their current
    default revision. Retained results are explicitly historical, not fresh reads.
    """
    from copy import deepcopy

    from denali.connectors.github_repository import (
        _validated_checkpoint,
        github_collection_boundary_hash,
    )

    if not previous:
        raise ValueError("no compatible collection checkpoint")
    selected = target.get("configuration", {}).get("repositories", [])
    try:
        saved = _validated_checkpoint(
            previous, github_collection_boundary_hash(tenant_id, target), selected
        )
    except (ValueError, RuntimeError) as error:
        raise ValueError("no compatible collection checkpoint") from error
    retained = {
        key: deepcopy(value) for key, value in saved["repositories"].items()
        if value.get("result", {}).get("state") == "complete"
    }
    if len(retained) == len(selected):
        raise ValueError("no incomplete repositories")
    retained_ids = sorted(int(key) for key in retained)
    checkpoint = {
        "boundary_hash": saved["boundary_hash"],
        "repository_count": len(selected),
        "repositories": retained,
        "retained_repository_ids": retained_ids,
    }
    result = {
        "connection_id": str(target["id"]), "state": "running",
        "repository_count": len(selected), "selected_repository_count": len(selected),
        "completed_repository_count": len(retained),
        "repositories": [value["result"] for value in retained.values()],
        "failed_count": 0, "partial_count": 0,
        "retained_repository_count": len(retained),
        "retry_repository_count": len(selected) - len(retained),
        "refreshed_repository_count": 0,
    }
    return checkpoint, result


def _collection_checkpoint_json(value: dict[str, Any]) -> str:
    if not isinstance(value, dict):
        raise ValueError("collection checkpoint must be an object")
    try:
        encoded = json.dumps(value, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError):
        raise ValueError("collection checkpoint must contain JSON metadata") from None
    if len(encoded.encode()) > _MAX_COLLECTION_CHECKPOINT_BYTES:
        raise ValueError("collection checkpoint metadata exceeds its safety limit")
    return encoded


def _collection_delay(delay_seconds: int) -> None:
    if type(delay_seconds) is not int or not 0 <= delay_seconds <= 86_400:
        raise ValueError("invalid collection continuation delay")


def _collection_progress(active: dict[str, Any] | None) -> dict[str, Any] | None:
    """Expose only aggregate counters, never the private resumable checkpoint."""

    if active is None or not isinstance(active.get("result"), dict):
        return None
    result = active["result"]
    progress: dict[str, Any] = {"state": "running"}
    if active.get("id") is not None:
        progress["job_id"] = str(active["id"])
    for key in (
        "repository_count",
        "completed_repository_count",
        "failed_count",
        "partial_count",
        "github_requests",
        "github_request_limit",
        "retained_repository_count",
        "retry_repository_count",
        "refreshed_repository_count",
    ):
        value = result.get(key)
        if type(value) is int and 0 <= value <= 50_000_000:
            progress[key] = value
    delay = max(0, math.ceil((active["available_at"] - datetime.now(UTC)).total_seconds()))
    progress.update(
        resume_pending=active["state"] == "queued",
        retry_after_seconds=delay,
        updated_at=active["updated_at"].isoformat(),
        continuation_count=active["continuation_count"],
    )
    return progress


def _activity_session_key(batch: ActivityBatch, activity: Any) -> str | None:
    """Create a non-secret stable key scoped to one provider connection and session."""

    runtime_uid = activity.session_uid or activity.trace_uid
    if runtime_uid is None:
        return None
    value = "\x1f".join(
        (
            batch.connector_id,
            batch.connection_id,
            activity.provider,
            activity.region or "",
            runtime_uid,
        )
    )
    return hashlib.sha256(value.encode()).hexdigest()


def _lock_tenant_evidence_mutation(connection: psycopg.Connection[Any], tenant_id: str) -> None:
    """Serialize one tenant's evidence writes within the caller's transaction."""

    connection.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"{_TENANT_EVIDENCE_LOCK_NAMESPACE}:{tenant_id}",),
    )


def _connection_response(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    credential_type = result.pop("credential_type")
    internal_reference = result.pop("credential_reference")
    credential_reference: dict[str, Any] = {"type": credential_type}
    if credential_type == "aws_assume_role":
        credential_reference["role_arn"] = internal_reference["role_arn"]
    elif credential_type in {
        "platform_shared_aws",
        "platform_shared_gcp",
        "platform_shared_github",
        "platform_shared_google_workspace",
        "platform_shared_azure",
        "platform_shared_entra",
        "platform_shared_azure_repos",
    }:
        credential_reference["platform_connection_id"] = internal_reference[
            "platform_connection_id"
        ]
        if credential_type == "platform_shared_github":
            credential_reference["installation_id"] = internal_reference["installation_id"]
    elif credential_type == "azure_multitenant_app":
        credential_reference["client_id"] = internal_reference["client_id"]
        if internal_reference.get("service_principal_id"):
            credential_reference["service_principal_id"] = internal_reference[
                "service_principal_id"
            ]
    elif credential_type == "entra_multitenant_app":
        credential_reference["client_id"] = internal_reference["client_id"]
    elif credential_type == "gcp_service_account":
        credential_reference["principal_email"] = internal_reference["principal_email"]
        if internal_reference.get("principal_unique_id"):
            credential_reference["principal_unique_id"] = internal_reference["principal_unique_id"]
    elif credential_type == "github_app_installation":
        credential_reference["app_id"] = internal_reference["app_id"]
        credential_reference["app_slug"] = internal_reference["app_slug"]
        if internal_reference.get("installation_id"):
            credential_reference["installation_id"] = internal_reference["installation_id"]
    elif credential_type == "azure_repos_service_principal":
        credential_reference["client_id"] = internal_reference["client_id"]
    elif credential_type == "google_workspace_domain_wide_delegation":
        credential_reference["service_account"] = internal_reference["service_account"]
        credential_reference["oauth_client_id"] = internal_reference["oauth_client_id"]
    result["credential_reference"] = credential_reference
    return result


def _deployment_identity_from_attributes(
    attributes: dict[str, Any], *, display_name: str
) -> dict[str, Any] | None:
    """Normalize provider inventory into the shared deployment identity record."""

    provider = attributes.get("provider")
    service = attributes.get("service")
    runtime_kind = attributes.get("runtime_kind")
    raw_identifiers = attributes.get("deployment_identifiers")

    # Preserve eligibility for AWS observations written before the shared identity
    # contract existed. New provider collectors must emit the explicit fields above.
    if provider == "aws" and service in {"lambda", "ecs"} and not isinstance(raw_identifiers, dict):
        logical_id = attributes.get("logical_id")
        if not isinstance(logical_id, str) or not logical_id:
            return None
        if service == "lambda":
            runtime_kind = "serverless_function"
            raw_identifiers = {
                "cloudformation_logical_id": [logical_id],
                "function_name": [display_name],
            }
        else:
            runtime_kind = "container_task"
            raw_identifiers = {
                "cloudformation_logical_id": [logical_id],
                "container_name": attributes.get("container_names", []),
            }

    if (
        not isinstance(provider, str)
        or not provider
        or not isinstance(runtime_kind, str)
        or not runtime_kind
        or not isinstance(raw_identifiers, dict)
    ):
        return None

    identifiers: list[dict[str, str]] = []
    for name, raw_values in raw_identifiers.items():
        if not isinstance(name, str) or not name:
            return None
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        if not values:
            return None
        for value in values:
            if not isinstance(value, str) or not value:
                return None
            identifiers.append({"name": name, "value": value, "comparison": "exact"})
    if not identifiers:
        return None
    return {
        "provider": provider,
        "runtime_kind": runtime_kind,
        "identifiers": identifiers,
    }


class PostgresInventoryRepository:
    def __init__(self, dsn: str, *, read_only: bool = False):
        self._dsn = dsn
        self._read_only = read_only
        self._collection_claim: tuple[str, int] | None = None

    def as_read_only(self) -> PostgresInventoryRepository:
        """Independent connection policy for the canary API, never a worker repository."""
        return PostgresInventoryRepository(self._dsn, read_only=True)

    def _connect(self, **kwargs) -> psycopg.Connection[Any]:
        if self._read_only:
            kwargs.setdefault("connect_timeout", 5)
        connection = psycopg.connect(self._dsn, **kwargs)
        if self._read_only:
            # Psycopg emits BEGIN READ ONLY for every transaction. Do not put
            # startup options in the Neon pooled DSN, or rely on a route's name.
            try:
                connection.read_only = True
                connection.execute("SET LOCAL statement_timeout = '10000ms'")
                connection.execute("SET LOCAL lock_timeout = '1500ms'")
            except Exception:
                connection.close()
                raise
        return connection

    def for_collection_claim(self, job_id: str, attempt_count: int) -> PostgresInventoryRepository:
        """Fence GitHub evidence transactions to one live durable worker generation."""

        if type(attempt_count) is not int or attempt_count < 1:
            raise ValueError("invalid collection claim generation")
        scoped = PostgresInventoryRepository(self._dsn, read_only=self._read_only)
        scoped._collection_claim = (job_id, attempt_count)
        return scoped

    def _assert_collection_claim(
        self, connection: psycopg.Connection[Any], tenant_id: str, connection_id: str
    ) -> None:
        if self._collection_claim is None:
            return
        job_id, generation = self._collection_claim
        # Match queue/disable lock order: provider first, then job. Holding both
        # locks through ingestion prevents a stale worker from committing writes.
        provider = connection.execute(
            """
            SELECT id FROM provider_connection
            WHERE tenant_id = %s::uuid AND id = %s::uuid
              AND provider = 'github' AND lifecycle_state = 'active'
            FOR SHARE
            """,
            (tenant_id, connection_id),
        ).fetchone()
        current = (
            None
            if provider is None
            else connection.execute(
                """
            SELECT id FROM connection_collection_job
            WHERE id = %s::uuid AND tenant_id = %s::uuid AND connection_id = %s::uuid
              AND collection_kind = 'github_source' AND state = 'running'
              AND attempt_count = %s AND lease_expires_at > now()
              AND created_at > now() - interval '48 hours'
            FOR UPDATE
            """,
                (job_id, tenant_id, connection_id, generation),
            ).fetchone()
        )
        if current is None:
            raise RuntimeError("collection worker claim is no longer current")

    def claim_gateway_connection_action(
        self,
        tenant_id: str,
        *,
        idempotency_key: str,
        request_hash: str,
        actor: str,
        action_kind: str,
        connection_id: str | None,
    ) -> tuple[bool, dict[str, Any]]:
        """Reserve before side effects; crash/timeout never permits duplicate execution."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                inserted = connection.execute(
                    """
                    INSERT INTO gateway_connection_action
                        (tenant_id, idempotency_key, request_hash, actor_user_id,
                         action_kind, connection_id)
                    VALUES (%s::uuid, %s, %s, %s, %s, %s::uuid)
                    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                    RETURNING connection_id, state, status_code
                    """,
                    (tenant_id, idempotency_key, request_hash, actor, action_kind, connection_id),
                ).fetchone()
                if inserted is not None:
                    return True, dict(inserted)
                previous = connection.execute(
                    """
                    SELECT request_hash, actor_user_id, action_kind,
                           connection_id, state, status_code
                    FROM gateway_connection_action
                    WHERE tenant_id = %s::uuid AND idempotency_key = %s
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if previous is None or (
                    previous["request_hash"] != request_hash
                    or previous["actor_user_id"] != actor
                    or previous["action_kind"] != action_kind
                ):
                    raise ValueError("idempotency key was already used for another action")
                return False, dict(previous)

    def finish_gateway_connection_action(
        self,
        tenant_id: str,
        *,
        idempotency_key: str,
        request_hash: str,
        connection_id: str | None,
        status_code: int,
    ) -> None:
        """Persist identifiers and outcome only; never the action input or response."""

        with self._connect() as connection:
            connection.execute(
                """
                UPDATE gateway_connection_action
                SET state = %s, status_code = %s,
                    connection_id = COALESCE(%s::uuid, connection_id), completed_at = now()
                WHERE tenant_id = %s::uuid AND idempotency_key = %s
                  AND request_hash = %s AND state = 'claimed'
                """,
                (
                    "completed" if status_code < 400 else "failed",
                    status_code,
                    connection_id,
                    tenant_id,
                    idempotency_key,
                    request_hash,
                ),
            )

    def resolve_tenant(self, clerk_organization_id: str) -> str:
        """Return the stable Denali UUID for an authenticated Clerk organization."""

        with self._connect() as connection:
            row = connection.execute(
                """
                INSERT INTO denali_tenant (clerk_organization_id)
                VALUES (%s)
                ON CONFLICT (clerk_organization_id) DO UPDATE
                SET last_seen_at = now()
                RETURNING id
                """,
                (clerk_organization_id,),
            ).fetchone()
        assert row is not None
        return str(row[0])

    def lookup_tenant(self, clerk_organization_id: str) -> str | None:
        """Read an existing mapping without creating a tenant for machine traffic."""

        with self._connect() as connection:
            row = connection.execute(
                "SELECT id FROM denali_tenant WHERE clerk_organization_id = %s",
                (clerk_organization_id,),
            ).fetchone()
        return str(row[0]) if row is not None else None

    def ingest(self, tenant_id: str, batch: InventoryBatch) -> dict[str, int]:
        """Persist a batch atomically and reconcile only completely covered planes."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                self._assert_collection_claim(connection, tenant_id, batch.connection_id)
                _lock_tenant_evidence_mutation(connection, tenant_id)
                self._insert_run(connection, tenant_id, batch)
                asset_ids: dict[AssetRef, str] = {}
                for assertion in batch.assets:
                    asset_id = self._ensure_asset(
                        connection,
                        tenant_id,
                        assertion.asset,
                        batch.collected_at,
                    )
                    asset_ids[assertion.asset] = asset_id
                    self._upsert_asset_assertion(connection, tenant_id, batch, asset_id, assertion)

                for assertion in batch.relationships:
                    source_id = asset_ids.get(assertion.source)
                    if source_id is None:
                        source_id = self._ensure_asset(
                            connection, tenant_id, assertion.source, batch.collected_at
                        )
                        asset_ids[assertion.source] = source_id
                    target_id = asset_ids.get(assertion.target)
                    if target_id is None:
                        target_id = self._ensure_asset(
                            connection, tenant_id, assertion.target, batch.collected_at
                        )
                        asset_ids[assertion.target] = target_id
                    principal_id = self._optional_asset(
                        connection, tenant_id, assertion.principal_ref, batch.collected_at
                    )
                    agent_id = self._optional_asset(
                        connection, tenant_id, assertion.agent_ref, batch.collected_at
                    )
                    self._upsert_relationship(
                        connection,
                        tenant_id,
                        batch,
                        assertion,
                        source_id,
                        target_id,
                        principal_id,
                        agent_id,
                    )

                withdrawn_assets = 0
                withdrawn_relationships = 0
                for coverage in batch.coverage:
                    if coverage.state is not CoverageState.COMPLETE:
                        continue
                    withdrawn_assets += self._withdraw_missing_assets(
                        connection, tenant_id, batch, coverage.plane
                    )
                    withdrawn_relationships += self._withdraw_missing_relationships(
                        connection, tenant_id, batch, coverage.plane
                    )

                self._refresh_asset_lifecycle(connection, tenant_id)
                self._refresh_vulnerability_asset_links(connection, tenant_id)
                self._refresh_activity_entity_asset_links(connection, tenant_id)

        return {
            "assets": len(batch.assets),
            "relationships": len(batch.relationships),
            "withdrawn_assets": withdrawn_assets,
            "withdrawn_relationships": withdrawn_relationships,
        }

    def ingest_findings(self, tenant_id: str, batch: FindingBatch) -> dict[str, int]:
        """Persist finding observations without manufacturing inventory assets."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                self._assert_collection_claim(connection, tenant_id, batch.connection_id)
                _lock_tenant_evidence_mutation(connection, tenant_id)
                self._insert_run(connection, tenant_id, batch)
                persisted_findings = 0
                for finding in batch.findings:
                    if finding.evaluation_result.value == "pass" and not self._finding_exists(
                        connection, tenant_id, batch, finding
                    ):
                        continue
                    finding_id = self._upsert_finding(
                        connection,
                        tenant_id,
                        batch,
                        finding,
                    )
                    persisted_findings += 1
                    self._replace_finding_resources(
                        connection,
                        tenant_id,
                        finding_id,
                        finding,
                    )
                    self._replace_finding_compliance(
                        connection,
                        tenant_id,
                        finding_id,
                        finding,
                    )
                    self._insert_finding_observation(
                        connection,
                        tenant_id,
                        finding_id,
                        batch,
                        finding,
                    )

                resolved_missing = 0
                if batch.may_resolve_missing:
                    result = connection.execute(
                        """
                        UPDATE finding
                        SET state = 'resolved',
                            evaluation_result = 'unknown',
                            resolution_reason = 'absent_from_authoritative_snapshot',
                            last_changed_at = %s
                        WHERE tenant_id = %s::uuid
                          AND connector_id = %s
                          AND connection_id = %s
                          AND scope_key = %s
                          AND last_observed_run_id <> %s
                          AND state IN ('open', 'unknown')
                        """,
                        (
                            batch.collected_at,
                            tenant_id,
                            batch.connector_id,
                            batch.connection_id,
                            batch.scope_key,
                            batch.run_id,
                        ),
                    )
                    resolved_missing = result.rowcount

        return {"findings": persisted_findings, "resolved_missing": resolved_missing}

    def ingest_vulnerabilities(self, tenant_id: str, batch: VulnerabilityBatch) -> dict[str, int]:
        """Persist scanner observations without manufacturing referenced inventory."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                _lock_tenant_evidence_mutation(connection, tenant_id)
                self._insert_run(connection, tenant_id, batch)
                if batch.scan_subject is not None:
                    self._upsert_vulnerability_scan(connection, tenant_id, batch)
                canonical_ids: set[str] = set()
                for observation in batch.vulnerabilities:
                    vulnerability_id = self._upsert_vulnerability(
                        connection, tenant_id, batch, observation
                    )
                    canonical_ids.add(vulnerability_id)
                    self._upsert_vulnerability_observation(
                        connection,
                        tenant_id,
                        vulnerability_id,
                        batch,
                        observation,
                    )

                resolved_missing = 0
                if batch.may_resolve_missing:
                    result = connection.execute(
                        """
                        UPDATE vulnerability_observation
                        SET withdrawn_at = %s
                        WHERE tenant_id = %s::uuid
                          AND connector_id = %s
                          AND connection_id = %s
                          AND scope_key = %s
                          AND last_observed_run_id <> %s
                          AND withdrawn_at IS NULL
                        """,
                        (
                            batch.collected_at,
                            tenant_id,
                            batch.connector_id,
                            batch.connection_id,
                            batch.scope_key,
                            batch.run_id,
                        ),
                    )
                    resolved_missing = result.rowcount

                self._refresh_vulnerability_asset_links(connection, tenant_id)
                self._refresh_vulnerability_states(connection, tenant_id, batch.collected_at)

        return {
            "observations": len(batch.vulnerabilities),
            "vulnerabilities": len(canonical_ids),
            "resolved_missing": resolved_missing,
        }

    def ingest_activity(self, tenant_id: str, batch: ActivityBatch) -> dict[str, int]:
        """Append immutable activity observations and link only existing inventory."""

        inserted = 0
        linked_entities = 0
        unresolved_entities = 0
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                _lock_tenant_evidence_mutation(connection, tenant_id)
                self._insert_run(connection, tenant_id, batch)
                for activity in batch.activities:
                    row = connection.execute(
                        """
                        INSERT INTO activity_event
                          (tenant_id, connector_id, connection_id, run_id, scope_key,
                           source_uid, category, activity_name, title, outcome, provider,
                           account_uid, region, occurred_at, source_observed_at,
                           session_uid, trace_uid, session_key, span_uid, parent_span_uid,
                           completed_at, duration_ms, telemetry_convention, content_policy,
                           evidence, attributes)
                        VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                                %s::jsonb, %s::jsonb)
                        ON CONFLICT (tenant_id, connector_id, connection_id, source_uid)
                        DO NOTHING
                        RETURNING id
                        """,
                        (
                            tenant_id,
                            batch.connector_id,
                            batch.connection_id,
                            batch.run_id,
                            batch.scope_key,
                            activity.source_uid,
                            activity.category.value,
                            activity.activity_name,
                            activity.title,
                            activity.outcome.value,
                            activity.provider,
                            activity.account_uid,
                            activity.region,
                            activity.occurred_at,
                            activity.observed_at,
                            activity.session_uid,
                            activity.trace_uid,
                            _activity_session_key(batch, activity),
                            activity.span_uid,
                            activity.parent_span_uid,
                            activity.completed_at,
                            activity.duration_ms,
                            activity.telemetry_convention,
                            activity.content_policy,
                            json.dumps(_evidence_json(activity.evidence)),
                            json.dumps(dict(activity.attributes)),
                        ),
                    ).fetchone()
                    if row is None:
                        continue
                    inserted += 1
                    activity_id = str(row["id"])
                    for position, entity in enumerate(activity.entities):
                        entity_row = connection.execute(
                            """
                            INSERT INTO activity_entity
                              (tenant_id, activity_id, position, role, external_uid,
                               display_name, asset_kind, asset_natural_key, asset_id,
                               correlation, confidence, attributes)
                            VALUES (
                              %s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s,
                              (SELECT id FROM asset
                               WHERE tenant_id = %s::uuid AND kind = %s
                                 AND natural_key = %s),
                              %s, %s, %s::jsonb
                            )
                            RETURNING asset_id
                            """,
                            (
                                tenant_id,
                                activity_id,
                                position,
                                entity.role.value,
                                entity.external_uid,
                                entity.display_name,
                                entity.asset.kind.value if entity.asset else None,
                                entity.asset.natural_key if entity.asset else None,
                                tenant_id,
                                entity.asset.kind.value if entity.asset else None,
                                entity.asset.natural_key if entity.asset else None,
                                entity.correlation.value,
                                entity.confidence,
                                json.dumps(dict(entity.attributes)),
                            ),
                        ).fetchone()
                        if entity_row["asset_id"] is None:
                            unresolved_entities += 1
                        else:
                            linked_entities += 1
        return {
            "activities": inserted,
            "duplicates": len(batch.activities) - inserted,
            "linked_entities": linked_entities,
            "unresolved_entities": unresolved_entities,
        }

    def list_activity(
        self,
        tenant_id: str,
        *,
        category: str | None = None,
        outcome: str | None = None,
        asset_id: str | None = None,
        include_fixtures: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT event.*,
                       actor.external_uid AS actor_uid,
                       actor.display_name AS actor_name,
                       actor.asset_id AS actor_asset_id,
                       (SELECT count(*) FROM activity_entity entity
                        WHERE entity.tenant_id = event.tenant_id
                          AND entity.activity_id = event.id) AS entity_count,
                       (SELECT count(*) FROM activity_entity entity
                        WHERE entity.tenant_id = event.tenant_id
                          AND entity.activity_id = event.id
                          AND entity.asset_id IS NOT NULL) AS correlated_entity_count
                FROM activity_event event
                LEFT JOIN LATERAL (
                    SELECT entity.external_uid, entity.display_name, entity.asset_id
                    FROM activity_entity entity
                    WHERE entity.tenant_id = event.tenant_id
                      AND entity.activity_id = event.id AND entity.role = 'actor'
                    ORDER BY entity.position LIMIT 1
                ) actor ON true
                WHERE event.tenant_id = %s::uuid
                  AND (%s::boolean OR event.attributes->>'fixture' IS DISTINCT FROM 'true')
                  AND (%s::text IS NULL OR event.category = %s::text)
                  AND (%s::text IS NULL OR event.outcome = %s::text)
                  AND (
                    %s::uuid IS NULL OR EXISTS (
                      SELECT 1
                      FROM activity_entity related
                      WHERE related.tenant_id = event.tenant_id
                        AND related.activity_id = event.id
                        AND related.asset_id = %s::uuid
                    )
                  )
                ORDER BY event.occurred_at DESC, event.id
                LIMIT %s OFFSET %s
                """,
                (
                    tenant_id,
                    include_fixtures,
                    category,
                    category,
                    outcome,
                    outcome,
                    asset_id,
                    asset_id,
                    limit,
                    offset,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_activity(self, tenant_id: str, activity_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            event = connection.execute(
                "SELECT * FROM activity_event WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant_id, activity_id),
            ).fetchone()
            if event is None:
                return None
            entities = connection.execute(
                """
                SELECT entity.*, asset.lifecycle_state, asset.governance_status,
                       view.display_name AS asset_display_name
                FROM activity_entity entity
                LEFT JOIN asset ON asset.tenant_id = entity.tenant_id
                               AND asset.id = entity.asset_id
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = entity.tenant_id
                      AND assertion.asset_id = entity.asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) view ON true
                WHERE entity.tenant_id = %s::uuid AND entity.activity_id = %s::uuid
                ORDER BY entity.position
                """,
                (tenant_id, activity_id),
            ).fetchall()
        result = dict(event)
        result["entities"] = [dict(row) for row in entities]
        return result

    def activity_summary(self, tenant_id: str, *, include_fixtures: bool = False) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            totals = connection.execute(
                """
                SELECT count(*) AS total,
                       count(*) FILTER (
                         WHERE occurred_at >= now() - interval '24 hours'
                       ) AS last_24h,
                       count(DISTINCT provider) AS providers,
                       count(*) FILTER (WHERE outcome = 'failure') AS failures,
                       (
                         SELECT count(*)
                         FROM activity_event fixture
                         WHERE fixture.tenant_id = %s::uuid
                           AND fixture.attributes->>'fixture' = 'true'
                       ) AS fixture_total
                FROM activity_event
                WHERE tenant_id = %s::uuid
                  AND (%s::boolean OR attributes->>'fixture' IS DISTINCT FROM 'true')
                """,
                (tenant_id, tenant_id, include_fixtures),
            ).fetchone()
            by_category = connection.execute(
                """
                SELECT category, count(*) AS count
                FROM activity_event
                WHERE tenant_id = %s::uuid
                  AND (%s::boolean OR attributes->>'fixture' IS DISTINCT FROM 'true')
                GROUP BY category ORDER BY category
                """,
                (tenant_id, include_fixtures),
            ).fetchall()
        return {
            **dict(totals),
            "by_category": {row["category"]: row["count"] for row in by_category},
        }

    def list_runtime_sessions(
        self,
        tenant_id: str,
        *,
        provider: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return bounded runtime-session summaries derived from immutable activity."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                self._runtime_session_summary_sql(
                    """
                    event.tenant_id = %s::uuid
                    AND event.session_key IS NOT NULL
                    AND event.attributes->>'fixture' IS DISTINCT FROM 'true'
                    AND (%s::text IS NULL OR event.provider = %s::text)
                    """
                )
                + """
                ORDER BY started_at DESC, session_key
                LIMIT %s OFFSET %s
                """,
                (
                    tenant_id,
                    provider,
                    provider,
                    tenant_id,
                    tenant_id,
                    tenant_id,
                    outcome,
                    outcome,
                    limit,
                    offset,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_runtime_session(
        self, tenant_id: str, session_key: str, *, activity_limit: int = 2_000
    ) -> dict[str, Any] | None:
        """Return an ordered, parent-linked session investigation for one tenant."""

        with self._connect(row_factory=dict_row) as connection:
            session = connection.execute(
                self._runtime_session_summary_sql(
                    "event.tenant_id = %s::uuid AND event.session_key = %s"
                ),
                (
                    tenant_id,
                    session_key,
                    tenant_id,
                    tenant_id,
                    tenant_id,
                    None,
                    None,
                ),
            ).fetchone()
            if session is None:
                return None
            activities = connection.execute(
                """
                SELECT event.*
                FROM activity_event event
                WHERE event.tenant_id = %s::uuid AND event.session_key = %s
                ORDER BY event.occurred_at, event.completed_at NULLS LAST,
                         event.trace_uid, event.span_uid, event.id
                LIMIT %s
                """,
                (tenant_id, session_key, activity_limit),
            ).fetchall()
            activity_ids = [str(row["id"]) for row in activities]
            entities = connection.execute(
                """
                SELECT entity.*, asset.lifecycle_state, asset.governance_status,
                       view.display_name AS asset_display_name
                FROM activity_entity entity
                JOIN activity_event event
                  ON event.tenant_id = entity.tenant_id AND event.id = entity.activity_id
                LEFT JOIN asset ON asset.tenant_id = entity.tenant_id
                               AND asset.id = entity.asset_id
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = entity.tenant_id
                      AND assertion.asset_id = entity.asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) view ON true
                WHERE entity.tenant_id = %s::uuid
                  AND event.session_key = %s
                  AND entity.activity_id = ANY(%s::uuid[])
                ORDER BY event.occurred_at, entity.activity_id, entity.position
                """,
                (tenant_id, session_key, activity_ids),
            ).fetchall()
            detections = connection.execute(
                """
                SELECT DISTINCT detection.id, detection.rule_uid, detection.title,
                       detection.severity, detection.state, detection.confidence,
                       detection.first_seen_at, detection.last_seen_at
                FROM runtime_detection detection
                JOIN runtime_detection_activity link
                  ON link.tenant_id = detection.tenant_id
                 AND link.detection_id = detection.id
                JOIN activity_event event
                  ON event.tenant_id = link.tenant_id AND event.id = link.activity_id
                WHERE detection.tenant_id = %s::uuid AND event.session_key = %s
                ORDER BY detection.last_seen_at DESC, detection.id
                LIMIT 500
                """,
                (tenant_id, session_key),
            ).fetchall()
            coverage = connection.execute(
                """
                SELECT DISTINCT ON (coverage.connector_id, coverage.connection_id,
                                    coverage.plane, coverage.scope)
                       coverage.connector_id, coverage.connection_id, coverage.run_id,
                       coverage.plane, coverage.state, coverage.scope, coverage.detail,
                       coverage.collected_at
                FROM collection_coverage coverage
                WHERE coverage.tenant_id = %s::uuid
                  AND coverage.connection_id = %s
                  AND coverage.plane IN (
                      'aws_agent_runtime_activity',
                      'azure_foundry_agent_runtime_activity'
                  )
                ORDER BY coverage.connector_id, coverage.connection_id,
                         coverage.plane, coverage.scope, coverage.collected_at DESC
                """,
                (tenant_id, session["connection_id"]),
            ).fetchall()

        entities_by_activity: dict[str, list[dict[str, Any]]] = {}
        for entity in entities:
            entities_by_activity.setdefault(str(entity["activity_id"]), []).append(dict(entity))
        activity_items = []
        for activity in activities:
            item = dict(activity)
            item["entities"] = entities_by_activity.get(str(activity["id"]), [])
            activity_items.append(item)
        result = dict(session)
        result["activities"] = activity_items
        result["detections"] = [dict(row) for row in detections]
        result["coverage"] = [dict(row) for row in coverage]
        result["truncated"] = int(session["activity_count"]) > len(activity_ids)
        return result

    @staticmethod
    def _runtime_session_summary_sql(where: str) -> str:
        return f"""
            WITH scoped AS (
                SELECT event.*
                FROM activity_event event
                WHERE {where}
            ), grouped AS (
                SELECT event.session_key, event.provider, event.connection_id,
                       min(event.session_uid) AS session_uid,
                       min(event.account_uid) AS account_uid,
                       min(event.region) AS region,
                       min(event.occurred_at) AS started_at,
                       max(COALESCE(event.completed_at, event.occurred_at)) AS completed_at,
                       max(event.ingested_at) AS last_ingested_at,
                       count(*) AS activity_count,
                       count(DISTINCT event.trace_uid) AS trace_count,
                       count(*) FILTER (WHERE event.category = 'agent_invocation')
                           AS agent_invocation_count,
                       count(*) FILTER (WHERE event.category = 'model_invocation')
                           AS model_invocation_count,
                       count(*) FILTER (WHERE event.category = 'tool_invocation')
                           AS tool_invocation_count,
                       count(*) FILTER (WHERE event.category = 'retrieval')
                           AS retrieval_count,
                       count(*) FILTER (WHERE event.outcome = 'failure') AS failure_count,
                       count(*) FILTER (WHERE event.outcome = 'success') AS success_count,
                       sum(event.duration_ms) AS total_duration_ms,
                       bool_and(event.content_policy = 'metadata_only') AS metadata_only
                FROM scoped event
                GROUP BY event.session_key, event.provider, event.connection_id
            )
            SELECT grouped.*,
                   CASE WHEN grouped.failure_count > 0 THEN 'failure'
                        WHEN grouped.success_count = grouped.activity_count THEN 'success'
                        ELSE 'unknown' END AS outcome,
                   (SELECT count(DISTINCT entity.asset_id)
                    FROM activity_entity entity
                    JOIN scoped event ON event.tenant_id = entity.tenant_id
                                     AND event.id = entity.activity_id
                    WHERE entity.tenant_id = %s::uuid
                      AND event.session_key = grouped.session_key
                      AND entity.asset_id IS NOT NULL) AS correlated_entity_count,
                   (SELECT count(DISTINCT link.detection_id)
                    FROM runtime_detection_activity link
                    JOIN scoped event ON event.tenant_id = link.tenant_id
                                     AND event.id = link.activity_id
                    WHERE link.tenant_id = %s::uuid
                      AND event.session_key = grouped.session_key) AS detection_count,
                   (SELECT array_agg(DISTINCT COALESCE(view.display_name, entity.display_name)
                                     ORDER BY COALESCE(view.display_name, entity.display_name))
                    FROM activity_entity entity
                    JOIN scoped event ON event.tenant_id = entity.tenant_id
                                     AND event.id = entity.activity_id
                    LEFT JOIN LATERAL (
                        SELECT assertion.display_name
                        FROM asset_assertion assertion
                        WHERE assertion.tenant_id = entity.tenant_id
                          AND assertion.asset_id = entity.asset_id
                          AND assertion.withdrawn_at IS NULL
                        ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                        LIMIT 1
                    ) view ON true
                    WHERE entity.tenant_id = %s::uuid
                      AND event.session_key = grouped.session_key
                      AND entity.role = 'agent') AS agent_names
            FROM grouped
            WHERE (%s::text IS NULL OR
                   CASE WHEN grouped.failure_count > 0 THEN 'failure'
                        WHEN grouped.success_count = grouped.activity_count THEN 'success'
                        ELSE 'unknown' END = %s::text)
        """

    def evaluate_runtime_detections(self, tenant_id: str) -> dict[str, Any]:
        """Evaluate explainable detections without mutating their source observations."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                _lock_tenant_evidence_mutation(connection, tenant_id)
                snapshot = self._load_detection_snapshot(connection, tenant_id)
                sign_in_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    ("entra_ai_signins", "entra_ai_application_inventory"),
                )
                consent_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    ("entra_ai_directory_audits", "entra_ai_application_inventory"),
                )
                model_activity_coverage = self._detection_any_coverage_state(
                    connection,
                    tenant_id,
                    (
                        "vertex_cloud_audit_activity",
                        "aws_agent_runtime_activity",
                        "azure_foundry_agent_runtime_activity",
                    ),
                )
                aws_runtime_coverage = self._detection_coverage_state(
                    connection, tenant_id, ("aws_agent_runtime_activity",)
                )
                aws_model_drift_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    ("aws_agent_runtime_activity", "aws_agentcore_runtime_inventory"),
                )
                aws_tool_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    (
                        "aws_agent_runtime_activity",
                        "aws_agentcore_runtime_inventory",
                        "aws_agentcore_gateway_target_inventory",
                    ),
                )
                openshell_prover_coverage = self._detection_coverage_state(
                    connection, tenant_id, ("openshell_policy_prover",)
                )
                openshell_policy_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    ("openshell_declared_policy", "openshell_effective_policy"),
                )
                openshell_access_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    (
                        "openshell_ocsf_network",
                        "openshell_ocsf_http",
                        "openshell_ocsf_ssh",
                    ),
                )
                openshell_telemetry_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    (
                        "openshell_runtime_identity",
                        "openshell_ocsf_base",
                        "openshell_ocsf_process",
                        "openshell_ocsf_network",
                        "openshell_ocsf_http",
                        "openshell_ocsf_ssh",
                        "openshell_ocsf_policy_config",
                        "openshell_ocsf_lifecycle",
                    ),
                )
                openshell_mismatch_coverage = self._detection_coverage_state(
                    connection,
                    tenant_id,
                    (
                        "openshell_effective_policy",
                        "openshell_ocsf_network",
                        "openshell_ocsf_http",
                        "openshell_ocsf_ssh",
                    ),
                )
                if snapshot.truncated:
                    sign_in_coverage = self._partial_if_complete(sign_in_coverage)
                    consent_coverage = self._partial_if_complete(consent_coverage)
                    model_activity_coverage = self._partial_if_complete(model_activity_coverage)
                    aws_runtime_coverage = self._partial_if_complete(aws_runtime_coverage)
                    aws_model_drift_coverage = self._partial_if_complete(aws_model_drift_coverage)
                    aws_tool_coverage = self._partial_if_complete(aws_tool_coverage)
                    openshell_prover_coverage = self._partial_if_complete(
                        openshell_prover_coverage
                    )
                    openshell_policy_coverage = self._partial_if_complete(
                        openshell_policy_coverage
                    )
                    openshell_access_coverage = self._partial_if_complete(
                        openshell_access_coverage
                    )
                    openshell_telemetry_coverage = self._partial_if_complete(
                        openshell_telemetry_coverage
                    )
                    openshell_mismatch_coverage = self._partial_if_complete(
                        openshell_mismatch_coverage
                    )
                evaluations = (
                    evaluate_repeated_failed_ai_signins(snapshot, coverage_state=sign_in_coverage),
                    evaluate_unreviewed_ai_consent(snapshot, coverage_state=consent_coverage),
                    evaluate_unreviewed_model_invocation(
                        snapshot, coverage_state=model_activity_coverage
                    ),
                    evaluate_aws_undeclared_model_invocation(
                        snapshot, coverage_state=aws_model_drift_coverage
                    ),
                    evaluate_aws_unapproved_tool_invocation(
                        snapshot, coverage_state=aws_tool_coverage
                    ),
                    evaluate_aws_risky_action_sequence(
                        snapshot, coverage_state=aws_runtime_coverage
                    ),
                    evaluate_effective_policy_exceeds_boundary(
                        snapshot, coverage_state=openshell_prover_coverage
                    ),
                    evaluate_prover_authority_gap(
                        snapshot, coverage_state=openshell_prover_coverage
                    ),
                    evaluate_new_credentialed_destination(
                        snapshot, coverage_state=openshell_policy_coverage
                    ),
                    evaluate_denials_followed_by_alternate_path(
                        snapshot, coverage_state=openshell_access_coverage
                    ),
                    evaluate_telemetry_interruption_or_contradiction(
                        snapshot, coverage_state=openshell_telemetry_coverage
                    ),
                    evaluate_runtime_policy_mismatch(
                        snapshot, coverage_state=openshell_mismatch_coverage
                    ),
                )
                if snapshot.truncated:
                    evaluations = tuple(
                        replace(
                            evaluation,
                            detail=(
                                "The bounded detection snapshot reached its safety limit; "
                                "rule coverage is partial."
                                + (f" {evaluation.detail}" if evaluation.detail else "")
                            ),
                        )
                        for evaluation in evaluations
                    )
                for evaluation in evaluations:
                    active_keys: set[str] = set()
                    for candidate in evaluation.candidates:
                        detection_id = self._upsert_runtime_detection(
                            connection, tenant_id, candidate, evaluation
                        )
                        active_keys.add(candidate.correlation_key)
                        self._replace_runtime_detection_evidence(
                            connection, tenant_id, detection_id, candidate
                        )

                    # Event-backed detections remain open until an explicit analyst or
                    # remediation disposition exists. A rolling window expiring is not
                    # evidence that the observed behavior was remediated.
                    connection.execute(
                        """
                        UPDATE runtime_detection
                        SET last_evaluated_at = %s
                        WHERE tenant_id = %s::uuid AND rule_uid = %s
                          AND NOT (correlation_key = ANY(%s::text[]))
                        """,
                        (
                            evaluation.evaluated_at,
                            tenant_id,
                            evaluation.rule_uid,
                            list(active_keys),
                        ),
                    )
                    connection.execute(
                        """
                        INSERT INTO runtime_detection_rule_evaluation
                          (tenant_id, rule_uid, state, confirmed_detections,
                           incomplete_candidates, detail, evaluated_at)
                        VALUES (%s::uuid, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, rule_uid)
                        DO UPDATE SET state = EXCLUDED.state,
                                      confirmed_detections = EXCLUDED.confirmed_detections,
                                      incomplete_candidates = EXCLUDED.incomplete_candidates,
                                      detail = EXCLUDED.detail,
                                      evaluated_at = EXCLUDED.evaluated_at
                        """,
                        (
                            tenant_id,
                            evaluation.rule_uid,
                            evaluation.state.value,
                            len(evaluation.candidates),
                            evaluation.incomplete_candidates,
                            evaluation.detail,
                            evaluation.evaluated_at,
                        ),
                    )
        return {
            "confirmed_detections": sum(len(item.candidates) for item in evaluations),
            "evaluations": [
                {
                    "rule_uid": item.rule_uid,
                    "state": item.state.value,
                    "confirmed_detections": len(item.candidates),
                    "incomplete_candidates": item.incomplete_candidates,
                    "detail": item.detail,
                }
                for item in evaluations
            ],
        }

    def list_runtime_detections(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT detection.*,
                       (SELECT count(*) FROM runtime_detection_activity link
                        WHERE link.tenant_id = detection.tenant_id
                          AND link.detection_id = detection.id) AS activity_count,
                       (SELECT count(*) FROM runtime_detection_asset link
                        WHERE link.tenant_id = detection.tenant_id
                          AND link.detection_id = detection.id) AS asset_count
                FROM runtime_detection detection
                WHERE detection.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR detection.state = %s::text)
                  AND (%s::text IS NULL OR detection.severity = %s::text)
                ORDER BY
                  CASE detection.state WHEN 'open' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END,
                  CASE detection.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2 WHEN 'low' THEN 3
                    WHEN 'informational' THEN 4 ELSE 5 END,
                  detection.last_seen_at DESC, detection.correlation_key
                LIMIT %s OFFSET %s
                """,
                (tenant_id, state, state, severity, severity, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def investigation_summary(self, tenant_id: str) -> dict[str, Any]:
        """Return case-workload counts without changing detection semantics."""

        with self._connect(row_factory=dict_row) as connection:
            by_status = connection.execute(
                """
                SELECT status, count(*) AS count
                FROM runtime_investigation
                WHERE tenant_id = %s::uuid
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()
            active_by_priority = connection.execute(
                """
                SELECT priority, count(*) AS count
                FROM runtime_investigation
                WHERE tenant_id = %s::uuid AND status <> 'closed'
                GROUP BY priority
                """,
                (tenant_id,),
            ).fetchall()
            unassigned = connection.execute(
                """
                SELECT count(*) AS count
                FROM runtime_investigation
                WHERE tenant_id = %s::uuid AND status <> 'closed'
                  AND owner_user_id IS NULL
                """,
                (tenant_id,),
            ).fetchone()
        statuses = {str(row["status"]): int(row["count"]) for row in by_status}
        return {
            "total": sum(statuses.values()),
            "by_status": statuses,
            "active_by_priority": {
                str(row["priority"]): int(row["count"]) for row in active_by_priority
            },
            "unassigned_active": int(unassigned["count"]) if unassigned else 0,
        }

    def list_investigations(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        priority: str | None = None,
        primary_detection_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List tenant case records with a bounded primary-detection projection."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT investigation.id, investigation.primary_detection_id,
                       investigation.title, investigation.summary,
                       investigation.status, investigation.priority,
                       investigation.created_by, investigation.owner_user_id,
                       investigation.version, investigation.created_at,
                       investigation.updated_at, investigation.closed_at,
                       detection.rule_uid AS primary_detection_rule_uid,
                       detection.title AS primary_detection_title,
                       detection.severity AS primary_detection_severity,
                       detection.state AS primary_detection_state,
                       detection.confidence AS primary_detection_confidence,
                       1 + (SELECT count(*)
                            FROM runtime_investigation_detection linked
                            WHERE linked.tenant_id = investigation.tenant_id
                              AND linked.investigation_id = investigation.id)
                           AS detection_count,
                       (SELECT count(*)
                        FROM runtime_investigation_event event
                        WHERE event.tenant_id = investigation.tenant_id
                          AND event.investigation_id = investigation.id) AS event_count
                FROM runtime_investigation investigation
                JOIN runtime_detection detection
                  ON detection.tenant_id = investigation.tenant_id
                 AND detection.id = investigation.primary_detection_id
                WHERE investigation.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR investigation.status = %s::text)
                  AND (%s::text IS NULL OR investigation.priority = %s::text)
                  AND (%s::uuid IS NULL OR investigation.primary_detection_id = %s::uuid)
                ORDER BY
                  CASE investigation.status
                    WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1
                    WHEN 'monitoring' THEN 2 ELSE 3 END,
                  CASE investigation.priority
                    WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2 ELSE 3 END,
                  investigation.updated_at DESC, investigation.id
                LIMIT %s OFFSET %s
                """,
                (
                    tenant_id,
                    status,
                    status,
                    priority,
                    priority,
                    primary_detection_id,
                    primary_detection_id,
                    limit,
                    offset,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_investigation(self, tenant_id: str, investigation_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            return self._investigation_detail(connection, tenant_id, investigation_id)

    def create_investigation(
        self,
        tenant_id: str,
        detection_id: str,
        *,
        title: str | None,
        summary: str,
        priority: str | None,
        created_by: str,
        assign_to_self: bool,
    ) -> dict[str, Any] | None:
        """Create one active primary case for an exact tenant-owned detection."""

        try:
            with self._connect(row_factory=dict_row) as connection:
                with connection.transaction():
                    detection = connection.execute(
                        """
                        SELECT title, severity
                        FROM runtime_detection
                        WHERE tenant_id = %s::uuid AND id = %s::uuid
                        """,
                        (tenant_id, detection_id),
                    ).fetchone()
                    if detection is None:
                        return None
                    case_title = (title or str(detection["title"])).strip()[:180]
                    if not case_title:
                        raise ValueError("investigation title must contain text")
                    case_priority = priority or default_priority(detection["severity"])
                    owner_user_id = created_by if assign_to_self else None
                    row = connection.execute(
                        """
                        INSERT INTO runtime_investigation
                          (tenant_id, primary_detection_id, title, summary, priority,
                           created_by, owner_user_id)
                        VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            tenant_id,
                            detection_id,
                            case_title,
                            summary,
                            case_priority,
                            created_by,
                            owner_user_id,
                        ),
                    ).fetchone()
                    assert row is not None
                    self._insert_investigation_event(
                        connection,
                        tenant_id,
                        str(row["id"]),
                        event_type="created",
                        actor_user_id=created_by,
                        details={
                            "primary_detection_id": detection_id,
                            "status": "open",
                            "priority": case_priority,
                            "owner_user_id": owner_user_id,
                        },
                    )
                    return self._investigation_detail(connection, tenant_id, str(row["id"]))
        except psycopg.errors.UniqueViolation as error:
            raise InvestigationConflictError(
                "this detection already has an active investigation"
            ) from error

    def update_investigation(
        self,
        tenant_id: str,
        investigation_id: str,
        *,
        expected_version: int,
        actor_user_id: str,
        changes: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update case state under optimistic concurrency and append audit events."""

        allowed = {"title", "summary", "status", "priority", "owner_user_id"}
        if not changes or not set(changes).issubset(allowed):
            raise ValueError("investigation update has no supported changes")
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                current = connection.execute(
                    """
                    SELECT * FROM runtime_investigation
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    FOR UPDATE
                    """,
                    (tenant_id, investigation_id),
                ).fetchone()
                if current is None:
                    return None
                if int(current["version"]) != expected_version:
                    raise InvestigationConflictError(
                        "investigation changed; reload before updating"
                    )
                next_values = {field: changes.get(field, current[field]) for field in allowed}
                changed = sorted(field for field in allowed if next_values[field] != current[field])
                if not changed:
                    return self._investigation_detail(connection, tenant_id, investigation_id)
                try:
                    connection.execute(
                        """
                        UPDATE runtime_investigation
                        SET title = %s, summary = %s, status = %s, priority = %s,
                            owner_user_id = %s, version = version + 1,
                            updated_at = now(),
                            closed_at = CASE
                              WHEN %s = 'closed' THEN COALESCE(closed_at, now())
                              ELSE NULL END
                        WHERE tenant_id = %s::uuid AND id = %s::uuid
                        """,
                        (
                            next_values["title"],
                            next_values["summary"],
                            next_values["status"],
                            next_values["priority"],
                            next_values["owner_user_id"],
                            next_values["status"],
                            tenant_id,
                            investigation_id,
                        ),
                    )
                except psycopg.errors.UniqueViolation as error:
                    raise InvestigationConflictError(
                        "this detection already has another active investigation"
                    ) from error
                if "status" in changed:
                    self._insert_investigation_event(
                        connection,
                        tenant_id,
                        investigation_id,
                        event_type="status_changed",
                        actor_user_id=actor_user_id,
                        details={"from": current["status"], "to": next_values["status"]},
                    )
                if "priority" in changed:
                    self._insert_investigation_event(
                        connection,
                        tenant_id,
                        investigation_id,
                        event_type="priority_changed",
                        actor_user_id=actor_user_id,
                        details={
                            "from": current["priority"],
                            "to": next_values["priority"],
                        },
                    )
                if "owner_user_id" in changed:
                    self._insert_investigation_event(
                        connection,
                        tenant_id,
                        investigation_id,
                        event_type="owner_changed",
                        actor_user_id=actor_user_id,
                        details={
                            "from": current["owner_user_id"],
                            "to": next_values["owner_user_id"],
                        },
                    )
                content_fields = [field for field in ("title", "summary") if field in changed]
                if content_fields:
                    self._insert_investigation_event(
                        connection,
                        tenant_id,
                        investigation_id,
                        event_type="case_content_updated",
                        actor_user_id=actor_user_id,
                        details={"fields": content_fields},
                    )
                return self._investigation_detail(connection, tenant_id, investigation_id)

    def link_investigation_detection(
        self,
        tenant_id: str,
        investigation_id: str,
        detection_id: str,
        *,
        expected_version: int,
        actor_user_id: str,
    ) -> dict[str, Any] | None:
        """Add one exact supporting detection to a case under a bounded scope."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                investigation = connection.execute(
                    """
                    SELECT primary_detection_id, version
                    FROM runtime_investigation
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    FOR UPDATE
                    """,
                    (tenant_id, investigation_id),
                ).fetchone()
                if investigation is None:
                    return None
                if int(investigation["version"]) != expected_version:
                    raise InvestigationConflictError(
                        "investigation changed; reload before updating"
                    )
                if str(investigation["primary_detection_id"]) == detection_id:
                    raise InvestigationConflictError(
                        "the primary detection is already part of this investigation"
                    )
                detection = connection.execute(
                    """
                    SELECT 1 FROM runtime_detection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (tenant_id, detection_id),
                ).fetchone()
                if detection is None:
                    raise ValueError("supporting detection not found")
                existing = connection.execute(
                    """
                    SELECT 1 FROM runtime_investigation_detection
                    WHERE tenant_id = %s::uuid AND investigation_id = %s::uuid
                      AND detection_id = %s::uuid
                    """,
                    (tenant_id, investigation_id, detection_id),
                ).fetchone()
                if existing is not None:
                    return self._investigation_detail(connection, tenant_id, investigation_id)
                count = connection.execute(
                    """
                    SELECT count(*) AS count FROM runtime_investigation_detection
                    WHERE tenant_id = %s::uuid AND investigation_id = %s::uuid
                    """,
                    (tenant_id, investigation_id),
                ).fetchone()
                if count and int(count["count"]) >= MAX_SUPPORTING_DETECTIONS:
                    raise InvestigationConflictError(
                        "investigation supporting-detection limit reached"
                    )
                connection.execute(
                    """
                    INSERT INTO runtime_investigation_detection
                      (tenant_id, investigation_id, detection_id, linked_by)
                    VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                    """,
                    (tenant_id, investigation_id, detection_id, actor_user_id),
                )
                connection.execute(
                    """
                    UPDATE runtime_investigation
                    SET version = version + 1, updated_at = now()
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (tenant_id, investigation_id),
                )
                self._insert_investigation_event(
                    connection,
                    tenant_id,
                    investigation_id,
                    event_type="detection_linked",
                    actor_user_id=actor_user_id,
                    details={"detection_id": detection_id, "role": "supporting"},
                )
                return self._investigation_detail(connection, tenant_id, investigation_id)

    @staticmethod
    def _insert_investigation_event(
        connection,
        tenant_id: str,
        investigation_id: str,
        *,
        event_type: str,
        actor_user_id: str,
        details: dict[str, Any],
    ) -> None:
        connection.execute(
            """
            INSERT INTO runtime_investigation_event
              (tenant_id, investigation_id, event_type, actor_user_id, details)
            VALUES (%s::uuid, %s::uuid, %s, %s, %s::jsonb)
            """,
            (
                tenant_id,
                investigation_id,
                event_type,
                actor_user_id,
                json.dumps(details, allow_nan=False, separators=(",", ":")),
            ),
        )

    @staticmethod
    def _investigation_detail(
        connection, tenant_id: str, investigation_id: str
    ) -> dict[str, Any] | None:
        investigation = connection.execute(
            """
            SELECT * FROM runtime_investigation
            WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, investigation_id),
        ).fetchone()
        if investigation is None:
            return None
        primary = connection.execute(
            """
            SELECT id, rule_uid, title, description, risk, investigation_guidance,
                   severity, state, confidence, first_seen_at, last_seen_at,
                   'primary'::text AS role
            FROM runtime_detection
            WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, investigation["primary_detection_id"]),
        ).fetchone()
        supporting = connection.execute(
            """
            SELECT detection.id, detection.rule_uid, detection.title,
                   detection.description, detection.risk,
                   detection.investigation_guidance, detection.severity,
                   detection.state, detection.confidence, detection.first_seen_at,
                   detection.last_seen_at, 'supporting'::text AS role,
                   linked.linked_by, linked.linked_at
            FROM runtime_investigation_detection linked
            JOIN runtime_detection detection
              ON detection.tenant_id = linked.tenant_id
             AND detection.id = linked.detection_id
            WHERE linked.tenant_id = %s::uuid
              AND linked.investigation_id = %s::uuid
            ORDER BY linked.linked_at, detection.id
            """,
            (tenant_id, investigation_id),
        ).fetchall()
        recent_events = connection.execute(
            """
            SELECT id, event_type, actor_user_id, details, created_at
            FROM runtime_investigation_event
            WHERE tenant_id = %s::uuid AND investigation_id = %s::uuid
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            (tenant_id, investigation_id, MAX_INVESTIGATION_EVENTS + 1),
        ).fetchall()
        truncated = len(recent_events) > MAX_INVESTIGATION_EVENTS
        recent_events = recent_events[:MAX_INVESTIGATION_EVENTS]
        result = dict(investigation)
        result.pop("tenant_id", None)
        result["primary_detection"] = None if primary is None else dict(primary)
        result["supporting_detections"] = [dict(row) for row in supporting]
        result["events"] = [dict(row) for row in reversed(recent_events)]
        result["events_truncated"] = truncated
        result["detection_count"] = 1 + len(supporting)
        return result

    def get_runtime_detection(self, tenant_id: str, detection_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            detection = connection.execute(
                """
                SELECT * FROM runtime_detection
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, detection_id),
            ).fetchone()
            if detection is None:
                return None
            activities = connection.execute(
                """
                SELECT event.*, link.role
                FROM runtime_detection_activity link
                JOIN activity_event event
                  ON event.tenant_id = link.tenant_id AND event.id = link.activity_id
                WHERE link.tenant_id = %s::uuid AND link.detection_id = %s::uuid
                ORDER BY event.occurred_at, event.id
                """,
                (tenant_id, detection_id),
            ).fetchall()
            assets = connection.execute(
                f"""
                SELECT asset.id, asset.kind, asset.natural_key, asset.governance_status,
                       asset.lifecycle_state, link.role, winner.display_name,
                       winner.assertion_type, winner.confidence, winner.attributes,
                       winner.evidence
                FROM runtime_detection_asset link
                JOIN asset ON asset.tenant_id = link.tenant_id AND asset.id = link.asset_id
                LEFT JOIN LATERAL (
                    SELECT aa.display_name, aa.assertion_type,
                           aa.confidence, aa.attributes, aa.evidence
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = asset.tenant_id
                      AND aa.asset_id = asset.id
                    ORDER BY (aa.withdrawn_at IS NULL) DESC,
                             {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC
                    LIMIT 1
                ) winner ON true
                WHERE link.tenant_id = %s::uuid AND link.detection_id = %s::uuid
                ORDER BY link.role, asset.natural_key
                """,
                (tenant_id, detection_id),
            ).fetchall()
            responses = connection.execute(
                """
                SELECT response.id, response.detection_id, response.target_asset_id,
                       response.action_type, response.justification, response.state,
                       response.execution_mode, response.requested_by, response.reviewed_by,
                       response.review_note, response.requested_at, response.reviewed_at,
                       target.kind AS target_kind,
                       target.natural_key AS target_natural_key,
                       target_view.display_name AS target_name
                FROM runtime_response_request response
                LEFT JOIN asset target
                  ON target.tenant_id = response.tenant_id
                 AND target.id = response.target_asset_id
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = target.tenant_id
                      AND assertion.asset_id = target.id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) target_view ON true
                WHERE response.tenant_id = %s::uuid
                  AND response.detection_id = %s::uuid
                ORDER BY response.requested_at DESC, response.id
                """,
                (tenant_id, detection_id),
            ).fetchall()
        result = dict(detection)
        result["activities"] = [dict(row) for row in activities]
        result["assets"] = [dict(row) for row in assets]
        result["responses"] = [dict(row) for row in responses]
        return result

    def create_runtime_response_request(
        self,
        tenant_id: str,
        detection_id: str,
        *,
        action_type: str,
        target_asset_id: str | None,
        justification: str,
        requested_by: str,
    ) -> dict[str, Any] | None:
        """Record a manual response proposal bound to exact detection evidence."""

        with self._connect(row_factory=dict_row) as connection:
            detection = connection.execute(
                """
                SELECT 1 FROM runtime_detection
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, detection_id),
            ).fetchone()
            if detection is None:
                return None
            expected_kind = _RUNTIME_RESPONSE_TARGET_KINDS.get(action_type)
            if action_type != "preserve_and_investigate" and expected_kind is None:
                return None
            if expected_kind is not None and target_asset_id is None:
                return None
            if target_asset_id is not None:
                target = connection.execute(
                    """
                    SELECT target.kind
                    FROM runtime_detection_asset linked
                    JOIN asset target
                      ON target.tenant_id = linked.tenant_id
                     AND target.id = linked.asset_id
                    WHERE linked.tenant_id = %s::uuid
                      AND linked.detection_id = %s::uuid
                      AND linked.asset_id = %s::uuid
                    LIMIT 1
                    """,
                    (tenant_id, detection_id, target_asset_id),
                ).fetchone()
                if target is None or (expected_kind and target["kind"] != expected_kind):
                    return None
            try:
                row = connection.execute(
                    """
                    INSERT INTO runtime_response_request
                      (tenant_id, detection_id, target_asset_id, action_type,
                       justification, requested_by)
                    VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s)
                    RETURNING *
                    """,
                    (
                        tenant_id,
                        detection_id,
                        target_asset_id,
                        action_type,
                        justification,
                        requested_by,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as error:
                raise ValueError("an equivalent response is already awaiting approval") from error
            return None if row is None else self._runtime_response_result(connection, row)

    def review_runtime_response_request(
        self,
        tenant_id: str,
        detection_id: str,
        response_id: str,
        *,
        decision: str,
        review_note: str | None,
        reviewed_by: str,
    ) -> dict[str, Any] | None:
        """Capture an independent approval decision without executing provider changes."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                UPDATE runtime_response_request
                SET state = %s, reviewed_by = %s, review_note = %s, reviewed_at = now()
                WHERE tenant_id = %s::uuid AND detection_id = %s::uuid
                  AND id = %s::uuid AND state = 'awaiting_approval'
                  AND requested_by <> %s
                RETURNING *
                """,
                (
                    decision,
                    reviewed_by,
                    review_note,
                    tenant_id,
                    detection_id,
                    response_id,
                    reviewed_by,
                ),
            ).fetchone()
            return None if row is None else self._runtime_response_result(connection, row)

    def _gateway_runtime_response_once(
        self,
        tenant_id: str,
        detection_id: str,
        *,
        actor: str,
        idempotency_key: str,
        action_kind: str,
        response_id: str | None,
        request_fields: list[Any],
        apply: Callable[[psycopg.Connection[Any]], dict[str, Any] | None],
    ) -> dict[str, Any] | None:
        request_hash = hashlib.sha256(
            json.dumps(
                [actor, action_kind, detection_id, response_id, *request_fields],
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"denali-gateway-response:{tenant_id}:{idempotency_key}",),
                )
                previous = connection.execute(
                    """
                    SELECT request_hash, result FROM gateway_runtime_response_action
                    WHERE tenant_id = %s::uuid AND idempotency_key = %s
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if previous is not None:
                    if previous["request_hash"] != request_hash:
                        raise ValueError("idempotency key was already used for another action")
                    return dict(previous["result"])
                result = apply(connection)
                if result is None:
                    return None
                encoded = json.loads(json.dumps(result, default=str))
                connection.execute(
                    """
                    INSERT INTO gateway_runtime_response_action
                        (tenant_id, idempotency_key, request_hash, actor_user_id,
                         action_kind, detection_id, response_id, result)
                    VALUES (%s::uuid, %s, %s, %s, %s, %s::uuid, %s::uuid, %s::jsonb)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        request_hash,
                        actor,
                        action_kind,
                        detection_id,
                        response_id or encoded["id"],
                        json.dumps(encoded),
                    ),
                )
                return encoded

    def create_runtime_response_request_idempotent(
        self,
        tenant_id: str,
        detection_id: str,
        *,
        action_type: str,
        target_asset_id: str | None,
        justification: str,
        requested_by: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        """Atomically record one manual proposal, with no provider execution."""

        def apply(connection: psycopg.Connection[Any]) -> dict[str, Any] | None:
            detection = connection.execute(
                "SELECT 1 FROM runtime_detection WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant_id, detection_id),
            ).fetchone()
            if detection is None:
                return None
            expected_kind = _RUNTIME_RESPONSE_TARGET_KINDS.get(action_type)
            if action_type != "preserve_and_investigate" and expected_kind is None:
                return None
            if expected_kind is not None and target_asset_id is None:
                return None
            if target_asset_id is not None:
                target = connection.execute(
                    """
                    SELECT target.kind
                    FROM runtime_detection_asset linked
                    JOIN asset target ON target.tenant_id = linked.tenant_id
                                     AND target.id = linked.asset_id
                    WHERE linked.tenant_id = %s::uuid
                      AND linked.detection_id = %s::uuid
                      AND linked.asset_id = %s::uuid
                    LIMIT 1
                    """,
                    (tenant_id, detection_id, target_asset_id),
                ).fetchone()
                if target is None or (expected_kind and target["kind"] != expected_kind):
                    return None
            try:
                row = connection.execute(
                    """
                    INSERT INTO runtime_response_request
                      (tenant_id, detection_id, target_asset_id, action_type,
                       justification, requested_by)
                    VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s)
                    RETURNING *
                    """,
                    (
                        tenant_id,
                        detection_id,
                        target_asset_id,
                        action_type,
                        justification,
                        requested_by,
                    ),
                ).fetchone()
            except psycopg.errors.UniqueViolation as error:
                raise ValueError("an equivalent response is already awaiting approval") from error
            return None if row is None else self._runtime_response_result(connection, row)

        return self._gateway_runtime_response_once(
            tenant_id,
            detection_id,
            actor=requested_by,
            idempotency_key=idempotency_key,
            action_kind="request",
            response_id=None,
            request_fields=[action_type, target_asset_id, justification],
            apply=apply,
        )

    def review_runtime_response_request_idempotent(
        self,
        tenant_id: str,
        detection_id: str,
        response_id: str,
        *,
        decision: str,
        review_note: str | None,
        reviewed_by: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        """Atomically record an independent decision, without provider mutation."""

        def apply(connection: psycopg.Connection[Any]) -> dict[str, Any] | None:
            row = connection.execute(
                """
                UPDATE runtime_response_request
                SET state = %s, reviewed_by = %s, review_note = %s, reviewed_at = now()
                WHERE tenant_id = %s::uuid AND detection_id = %s::uuid
                  AND id = %s::uuid AND state = 'awaiting_approval'
                  AND requested_by <> %s
                RETURNING *
                """,
                (
                    decision,
                    reviewed_by,
                    review_note,
                    tenant_id,
                    detection_id,
                    response_id,
                    reviewed_by,
                ),
            ).fetchone()
            return None if row is None else self._runtime_response_result(connection, row)

        return self._gateway_runtime_response_once(
            tenant_id,
            detection_id,
            actor=reviewed_by,
            idempotency_key=idempotency_key,
            action_kind="review",
            response_id=response_id,
            request_fields=[decision, review_note],
            apply=apply,
        )

    @staticmethod
    def _runtime_response_result(connection, row: dict[str, Any]) -> dict[str, Any]:
        """Return one response without tenant internals and with a consistent target view."""

        result = dict(row)
        tenant_id = result.pop("tenant_id", None)
        result.update(
            {
                "target_kind": None,
                "target_natural_key": None,
                "target_name": None,
            }
        )
        if result.get("target_asset_id") is None or tenant_id is None:
            return result
        target = connection.execute(
            """
            SELECT asset.kind, asset.natural_key, view.display_name
            FROM asset
            LEFT JOIN LATERAL (
                SELECT assertion.display_name
                FROM asset_assertion assertion
                WHERE assertion.tenant_id = asset.tenant_id
                  AND assertion.asset_id = asset.id
                  AND assertion.withdrawn_at IS NULL
                ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                LIMIT 1
            ) view ON true
            WHERE asset.tenant_id = %s::uuid AND asset.id = %s::uuid
            """,
            (tenant_id, result["target_asset_id"]),
        ).fetchone()
        if target is not None:
            result.update(
                {
                    "target_kind": target["kind"],
                    "target_natural_key": target["natural_key"],
                    "target_name": target["display_name"],
                }
            )
        return result

    def runtime_detection_summary(self, tenant_id: str) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            by_state = connection.execute(
                """
                SELECT state, count(*) AS count FROM runtime_detection
                WHERE tenant_id = %s::uuid GROUP BY state ORDER BY state
                """,
                (tenant_id,),
            ).fetchall()
            open_by_severity = connection.execute(
                """
                SELECT severity, count(*) AS count FROM runtime_detection
                WHERE tenant_id = %s::uuid AND state = 'open'
                GROUP BY severity ORDER BY severity
                """,
                (tenant_id,),
            ).fetchall()
        return {
            "total": sum(row["count"] for row in by_state),
            "by_state": {row["state"]: row["count"] for row in by_state},
            "open_by_severity": {row["severity"]: row["count"] for row in open_by_severity},
        }

    def latest_runtime_detection_evaluations(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT rule_uid, state, confirmed_detections, incomplete_candidates,
                       detail, evaluated_at
                FROM runtime_detection_rule_evaluation
                WHERE tenant_id = %s::uuid ORDER BY rule_uid
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _upsert_vulnerability_scan(connection, tenant_id: str, batch: VulnerabilityBatch) -> None:
        subject = batch.scan_subject
        if subject is None:
            return
        connection.execute(
            """
            INSERT INTO vulnerability_scan
              (tenant_id, connector_id, connection_id, run_id,
               target_kind, target_natural_key, target_asset_id,
               artifact_kind, artifact_locator, artifact_digest,
               source_observed_at, evidence)
            VALUES (
              %s::uuid, %s, %s, %s, %s, %s,
              (SELECT id FROM asset
               WHERE tenant_id = %s::uuid AND kind = %s AND natural_key = %s),
              %s, %s, %s, %s, %s::jsonb
            )
            ON CONFLICT (tenant_id, connector_id, connection_id, run_id)
            DO UPDATE SET target_kind = EXCLUDED.target_kind,
                          target_natural_key = EXCLUDED.target_natural_key,
                          target_asset_id = EXCLUDED.target_asset_id,
                          artifact_kind = EXCLUDED.artifact_kind,
                          artifact_locator = EXCLUDED.artifact_locator,
                          artifact_digest = EXCLUDED.artifact_digest,
                          source_observed_at = EXCLUDED.source_observed_at,
                          evidence = EXCLUDED.evidence
            """,
            (
                tenant_id,
                batch.connector_id,
                batch.connection_id,
                batch.run_id,
                subject.target.kind.value,
                subject.target.natural_key,
                tenant_id,
                subject.target.kind.value,
                subject.target.natural_key,
                subject.artifact_kind,
                subject.artifact_locator,
                subject.artifact_digest,
                subject.evidence.observed_at,
                json.dumps(_evidence_json(subject.evidence)),
            ),
        )

    def list_vulnerabilities(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT v.*, winner.aliases, winner.title, winner.description,
                       winner.severity, winner.cvss_score, winner.cvss_vector,
                       winner.fix_state, winner.fixed_versions, winner.exploit_state,
                       winner.match_method, winner.match_confidence,
                       winner.database_version, winner.database_built_at,
                       winner.connector_id AS scanner,
                       winner.connection_id AS scanner_connection,
                       component_view.display_name AS component_name,
                       component_view.attributes AS component_attributes,
                       target_view.display_name AS target_name,
                       (v.component_asset_id IS NOT NULL) AS component_correlated,
                       (v.target_asset_id IS NOT NULL) AS target_correlated,
                       (SELECT count(*) FROM vulnerability_observation source_count
                        WHERE source_count.tenant_id = v.tenant_id
                          AND source_count.vulnerability_id = v.id
                          AND source_count.withdrawn_at IS NULL) AS source_count
                FROM vulnerability v
                JOIN LATERAL (
                    SELECT observation.*
                    FROM vulnerability_observation observation
                    WHERE observation.tenant_id = v.tenant_id
                      AND observation.vulnerability_id = v.id
                    ORDER BY observation.withdrawn_at NULLS FIRST,
                             observation.match_confidence DESC,
                             observation.last_seen_at DESC,
                             observation.connector_id,
                             observation.connection_id
                    LIMIT 1
                ) winner ON true
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name, assertion.attributes
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = v.tenant_id
                      AND assertion.asset_id = v.component_asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) component_view ON true
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = v.tenant_id
                      AND assertion.asset_id = v.target_asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) target_view ON true
                WHERE v.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR v.state = %s::text)
                  AND (%s::text IS NULL OR winner.severity = %s::text)
                ORDER BY
                  CASE v.state WHEN 'open' THEN 0 WHEN 'unknown' THEN 1
                               WHEN 'suppressed' THEN 2 ELSE 3 END,
                  CASE winner.exploit_state WHEN 'known_exploited' THEN 0
                       WHEN 'public_exploit' THEN 1 ELSE 2 END,
                  CASE winner.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                       WHEN 'medium' THEN 2 WHEN 'low' THEN 3
                       WHEN 'informational' THEN 4 ELSE 5 END,
                  v.last_seen_at DESC, v.vulnerability_id
                LIMIT %s OFFSET %s
                """,
                (tenant_id, state, state, severity, severity, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_vulnerability(self, tenant_id: str, vulnerability_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            vulnerability = connection.execute(
                """
                SELECT v.*,
                       component_view.display_name AS component_name,
                       component_view.attributes AS component_attributes,
                       target_view.display_name AS target_name
                FROM vulnerability v
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name, assertion.attributes
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = v.tenant_id
                      AND assertion.asset_id = v.component_asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) component_view ON true
                LEFT JOIN LATERAL (
                    SELECT assertion.display_name
                    FROM asset_assertion assertion
                    WHERE assertion.tenant_id = v.tenant_id
                      AND assertion.asset_id = v.target_asset_id
                      AND assertion.withdrawn_at IS NULL
                    ORDER BY assertion.confidence DESC, assertion.last_seen_at DESC
                    LIMIT 1
                ) target_view ON true
                WHERE v.tenant_id = %s::uuid AND v.id = %s::uuid
                """,
                (tenant_id, vulnerability_id),
            ).fetchone()
            if vulnerability is None:
                return None
            observations = connection.execute(
                """
                SELECT connector_id, connection_id, source_uid, scope_key, aliases,
                       title, description, severity, state, cvss_score, cvss_vector,
                       fix_state, fixed_versions, exploit_state, match_method,
                       match_confidence, database_version, database_built_at,
                       source_observed_at, evidence, attributes, first_seen_at,
                       last_seen_at, last_observed_run_id, withdrawn_at
                FROM vulnerability_observation
                WHERE tenant_id = %s::uuid AND vulnerability_id = %s::uuid
                ORDER BY withdrawn_at NULLS FIRST, last_seen_at DESC,
                         connector_id, connection_id
                """,
                (tenant_id, vulnerability_id),
            ).fetchall()
        result = dict(vulnerability)
        result["component"] = {
            "kind": result.pop("component_kind"),
            "natural_key": result.pop("component_natural_key"),
            "asset_id": result.pop("component_asset_id"),
            "display_name": result.pop("component_name"),
            "attributes": result.pop("component_attributes"),
        }
        result["target"] = {
            "kind": result.pop("target_kind"),
            "natural_key": result.pop("target_natural_key"),
            "asset_id": result.pop("target_asset_id"),
            "display_name": result.pop("target_name"),
        }
        result["observations"] = [dict(row) for row in observations]
        return result

    def vulnerability_summary(self, tenant_id: str) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT v.state, winner.severity, winner.fix_state,
                       winner.exploit_state, count(*) AS count
                FROM vulnerability v
                JOIN LATERAL (
                    SELECT severity, fix_state, exploit_state
                    FROM vulnerability_observation observation
                    WHERE observation.tenant_id = v.tenant_id
                      AND observation.vulnerability_id = v.id
                    ORDER BY observation.withdrawn_at NULLS FIRST,
                             observation.match_confidence DESC,
                             observation.last_seen_at DESC
                    LIMIT 1
                ) winner ON true
                WHERE v.tenant_id = %s::uuid
                GROUP BY v.state, winner.severity, winner.fix_state,
                         winner.exploit_state
                """,
                (tenant_id,),
            ).fetchall()
            open_vulnerability_ids = connection.execute(
                """
                SELECT count(DISTINCT vulnerability_id) AS count
                FROM vulnerability
                WHERE tenant_id = %s::uuid AND state = 'open'
                """,
                (tenant_id,),
            ).fetchone()["count"]
        by_state: dict[str, int] = {}
        open_by_severity: dict[str, int] = {}
        open_by_fix_state: dict[str, int] = {}
        open_by_exploit_state: dict[str, int] = {}
        for row in rows:
            by_state[row["state"]] = by_state.get(row["state"], 0) + row["count"]
            if row["state"] == "open":
                open_by_severity[row["severity"]] = (
                    open_by_severity.get(row["severity"], 0) + row["count"]
                )
                open_by_fix_state[row["fix_state"]] = (
                    open_by_fix_state.get(row["fix_state"], 0) + row["count"]
                )
                open_by_exploit_state[row["exploit_state"]] = (
                    open_by_exploit_state.get(row["exploit_state"], 0) + row["count"]
                )
        return {
            "total": sum(by_state.values()),
            "by_state": by_state,
            "open_vulnerability_ids": open_vulnerability_ids,
            "open_by_severity": open_by_severity,
            "open_by_fix_state": open_by_fix_state,
            "open_by_exploit_state": open_by_exploit_state,
        }

    def list_findings(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT f.*,
                       (SELECT count(*) FROM finding_resource fr
                        WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id)
                           AS resource_count
                FROM finding f
                WHERE f.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR f.state = %s::text)
                  AND (%s::text IS NULL OR f.severity = %s::text)
                ORDER BY
                  CASE f.state WHEN 'open' THEN 0 WHEN 'unknown' THEN 1
                               WHEN 'suppressed' THEN 2 ELSE 3 END,
                  CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                  WHEN 'medium' THEN 2 WHEN 'low' THEN 3
                                  WHEN 'informational' THEN 4 ELSE 5 END,
                  f.last_seen_at DESC, f.source_uid
                LIMIT %s OFFSET %s
                """,
                (tenant_id, state, state, severity, severity, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_finding(self, tenant_id: str, finding_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            finding = connection.execute(
                "SELECT * FROM finding WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant_id, finding_id),
            ).fetchone()
            if finding is None:
                return None
            resources = connection.execute(
                """
                SELECT resource_uid AS uid, resource_name AS name,
                       resource_type, provider, account_uid, region
                FROM finding_resource
                WHERE tenant_id = %s::uuid AND finding_id = %s::uuid
                ORDER BY resource_uid
                """,
                (tenant_id, finding_id),
            ).fetchall()
            compliance = connection.execute(
                """
                SELECT framework, control
                FROM finding_compliance
                WHERE tenant_id = %s::uuid AND finding_id = %s::uuid
                ORDER BY framework, control
                """,
                (tenant_id, finding_id),
            ).fetchall()
            observations = connection.execute(
                """
                SELECT run_id, scope_key, collected_at, source_observed_at,
                       severity, state, evaluation_result, evidence, attributes,
                       affected_resources, compliance
                FROM finding_observation
                WHERE tenant_id = %s::uuid AND finding_id = %s::uuid
                ORDER BY collected_at DESC
                LIMIT 50
                """,
                (tenant_id, finding_id),
            ).fetchall()
        result = dict(finding)
        result["resources"] = [dict(row) for row in resources]
        grouped: dict[str, list[str]] = {}
        for row in compliance:
            grouped.setdefault(row["framework"], []).append(row["control"])
        result["compliance"] = grouped
        result["observations"] = [dict(row) for row in observations]
        return result

    def finding_summary(self, tenant_id: str) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            by_state = connection.execute(
                """
                SELECT state, count(*) AS count
                FROM finding WHERE tenant_id = %s::uuid
                GROUP BY state ORDER BY state
                """,
                (tenant_id,),
            ).fetchall()
            open_by_severity = connection.execute(
                """
                SELECT severity, count(*) AS count
                FROM finding WHERE tenant_id = %s::uuid AND state = 'open'
                GROUP BY severity ORDER BY severity
                """,
                (tenant_id,),
            ).fetchall()
        return {
            "total": sum(row["count"] for row in by_state),
            "by_state": {row["state"]: row["count"] for row in by_state},
            "open_by_severity": {row["severity"]: row["count"] for row in open_by_severity},
        }

    def evaluate_issues(self, tenant_id: str) -> dict[str, Any]:
        """Recompute deterministic issues from currently active evidence."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                _lock_tenant_evidence_mutation(connection, tenant_id)
                snapshot = self._load_correlation_snapshot(connection, tenant_id)
                detection_snapshot = self._load_detection_snapshot(connection, tenant_id)
                runtime_detections = self._load_correlation_runtime_detections(
                    connection, tenant_id
                )
                evaluations = (
                    evaluate_agent_sensitive_write(snapshot),
                    evaluate_deployed_bedrock_governance_gap(snapshot),
                    evaluate_unreviewed_ai_consent_then_use(
                        runtime_detections,
                        detection_snapshot.activities,
                        snapshot.assets,
                        coverage_state=self._cross_signal_issue_coverage_state(
                            connection, tenant_id
                        ),
                    ),
                )
                for evaluation in evaluations:
                    active_keys: set[str] = set()
                    for candidate in evaluation.candidates:
                        issue_id = self._upsert_issue(connection, tenant_id, candidate, evaluation)
                        active_keys.add(candidate.correlation_key)
                        self._replace_issue_components(connection, tenant_id, issue_id, candidate)

                    existing = connection.execute(
                        """
                        SELECT id, correlation_key
                        FROM issue
                        WHERE tenant_id = %s::uuid AND rule_uid = %s AND state <> 'resolved'
                        """,
                        (tenant_id, evaluation.rule_uid),
                    ).fetchall()
                    missing = [row for row in existing if row["correlation_key"] not in active_keys]
                    for row in missing:
                        contributors = connection.execute(
                            """
                            SELECT
                              (SELECT bool_and(
                                  f.state = 'open' AND f.evaluation_result = 'fail')
                               FROM issue_finding link
                               JOIN finding f
                                 ON f.id = link.finding_id
                                AND f.tenant_id = link.tenant_id
                               WHERE link.tenant_id = %s::uuid
                                 AND link.issue_id = %s::uuid) AS findings_open,
                              (SELECT bool_and(d.state = 'open')
                               FROM issue_detection link
                               JOIN runtime_detection d
                                 ON d.id = link.detection_id
                                AND d.tenant_id = link.tenant_id
                               WHERE link.tenant_id = %s::uuid
                                 AND link.issue_id = %s::uuid) AS detections_open
                            """,
                            (tenant_id, row["id"], tenant_id, row["id"]),
                        ).fetchone()
                        current_contributor = bool(
                            contributors["findings_open"] or contributors["detections_open"]
                        )
                        if current_contributor and evaluation.state is not CoverageState.COMPLETE:
                            state = "unknown"
                            reason = "correlation_incomplete"
                        elif contributors["findings_open"] is False:
                            state = "resolved"
                            reason = "contributing_finding_inactive"
                        elif contributors["detections_open"] is False:
                            state = "resolved"
                            reason = "contributing_detection_inactive"
                        else:
                            state = "resolved"
                            reason = "correlation_no_longer_confirmed"
                        connection.execute(
                            """
                            UPDATE issue
                            SET state = %s, resolution_reason = %s,
                                last_changed_at = CASE WHEN state <> %s
                                    THEN %s ELSE last_changed_at END,
                                last_evaluated_at = %s
                            WHERE tenant_id = %s::uuid AND id = %s::uuid
                            """,
                            (
                                state,
                                reason,
                                state,
                                evaluation.evaluated_at,
                                evaluation.evaluated_at,
                                tenant_id,
                                row["id"],
                            ),
                        )

                    connection.execute(
                        """
                        INSERT INTO issue_rule_evaluation
                          (tenant_id, rule_uid, state, confirmed_issues,
                           incomplete_candidates, ambiguous_resource_references,
                           detail, evaluated_at)
                        VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, rule_uid)
                        DO UPDATE SET state = EXCLUDED.state,
                                      confirmed_issues = EXCLUDED.confirmed_issues,
                                      incomplete_candidates = EXCLUDED.incomplete_candidates,
                                      ambiguous_resource_references =
                                          EXCLUDED.ambiguous_resource_references,
                                      detail = EXCLUDED.detail,
                                      evaluated_at = EXCLUDED.evaluated_at
                        """,
                        (
                            tenant_id,
                            evaluation.rule_uid,
                            evaluation.state.value,
                            len(evaluation.candidates),
                            evaluation.incomplete_candidates,
                            evaluation.ambiguous_resource_references,
                            evaluation.detail,
                            evaluation.evaluated_at,
                        ),
                    )
        aggregate_state = aggregate_issue_evaluation_state(evaluations)
        return {
            "confirmed_issues": sum(len(item.candidates) for item in evaluations),
            "evaluation_state": aggregate_state.value,
            "incomplete_candidates": sum(item.incomplete_candidates for item in evaluations),
            "ambiguous_resource_references": sum(
                item.ambiguous_resource_references for item in evaluations
            ),
        }

    def list_issues(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT i.*,
                       (SELECT count(*) FROM issue_finding f
                        WHERE f.tenant_id = i.tenant_id AND f.issue_id = i.id)
                           AS finding_count,
                       (SELECT count(*) FROM issue_path_node n
                        WHERE n.tenant_id = i.tenant_id AND n.issue_id = i.id)
                           AS asset_count,
                       (SELECT count(*) FROM issue_detection d
                        WHERE d.tenant_id = i.tenant_id AND d.issue_id = i.id)
                           AS detection_count,
                       (SELECT count(*) FROM issue_activity a
                        WHERE a.tenant_id = i.tenant_id AND a.issue_id = i.id)
                           AS activity_count
                FROM issue i
                WHERE i.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR i.state = %s::text)
                  AND (%s::text IS NULL OR i.severity = %s::text)
                ORDER BY
                  CASE i.state WHEN 'open' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END,
                  CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                  WHEN 'medium' THEN 2 WHEN 'low' THEN 3
                                  WHEN 'informational' THEN 4 ELSE 5 END,
                  i.last_seen_at DESC, i.correlation_key
                LIMIT %s OFFSET %s
                """,
                (tenant_id, state, state, severity, severity, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_issue(self, tenant_id: str, issue_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            issue = connection.execute(
                "SELECT * FROM issue WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant_id, issue_id),
            ).fetchone()
            if issue is None:
                return None
            findings = connection.execute(
                """
                SELECT f.id, f.rule_uid, f.title, f.severity, f.state, f.evidence,
                       link.role
                FROM issue_finding link
                JOIN finding f ON f.id = link.finding_id AND f.tenant_id = link.tenant_id
                WHERE link.tenant_id = %s::uuid AND link.issue_id = %s::uuid
                ORDER BY link.role, f.rule_uid
                """,
                (tenant_id, issue_id),
            ).fetchall()
            nodes = connection.execute(
                f"""
                SELECT n.position, n.role, a.id, a.kind, a.natural_key,
                       winner.display_name, winner.assertion_type, winner.confidence,
                       winner.evidence
                FROM issue_path_node n
                JOIN asset a ON a.id = n.asset_id AND a.tenant_id = n.tenant_id
                LEFT JOIN LATERAL (
                    SELECT aa.display_name, aa.assertion_type, aa.confidence, aa.evidence
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                    ORDER BY (aa.withdrawn_at IS NULL) DESC,
                             {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC
                    LIMIT 1
                ) winner ON true
                WHERE n.tenant_id = %s::uuid AND n.issue_id = %s::uuid
                ORDER BY n.position
                """,
                (tenant_id, issue_id),
            ).fetchall()
            edges = connection.execute(
                """
                SELECT e.position, r.id, r.kind, r.category, r.assertion_type,
                       r.confidence, r.evidence, r.withdrawn_at,
                       r.source_asset_id AS source_id, r.target_asset_id AS target_id
                FROM issue_path_edge e
                JOIN relationship_assertion r
                  ON r.id = e.relationship_id AND r.tenant_id = e.tenant_id
                WHERE e.tenant_id = %s::uuid AND e.issue_id = %s::uuid
                ORDER BY e.position
                """,
                (tenant_id, issue_id),
            ).fetchall()
            detections = connection.execute(
                """
                SELECT d.id, d.rule_uid, d.title, d.description, d.risk,
                       d.investigation_guidance, d.severity, d.state, d.confidence,
                       d.attributes, d.first_seen_at, d.last_seen_at, link.role
                FROM issue_detection link
                JOIN runtime_detection d
                  ON d.id = link.detection_id AND d.tenant_id = link.tenant_id
                WHERE link.tenant_id = %s::uuid AND link.issue_id = %s::uuid
                ORDER BY link.role, d.last_seen_at, d.id
                """,
                (tenant_id, issue_id),
            ).fetchall()
            activities = connection.execute(
                """
                SELECT event.id, event.category, event.outcome, event.activity_name,
                       event.title, event.provider, event.occurred_at, event.evidence,
                       event.attributes, link.role, actors.actors
                FROM issue_activity link
                JOIN activity_event event
                  ON event.id = link.activity_id AND event.tenant_id = link.tenant_id
                LEFT JOIN LATERAL (
                  SELECT array_agg(jsonb_build_object(
                           'external_uid', entity.external_uid,
                           'display_name', entity.display_name,
                           'asset_id', entity.asset_id,
                           'correlation', entity.correlation,
                           'confidence', entity.confidence)
                         ORDER BY entity.position) AS actors
                  FROM activity_entity entity
                  WHERE entity.tenant_id = event.tenant_id
                    AND entity.activity_id = event.id
                    AND entity.role = 'actor'
                ) actors ON true
                WHERE link.tenant_id = %s::uuid AND link.issue_id = %s::uuid
                ORDER BY event.occurred_at, event.id
                """,
                (tenant_id, issue_id),
            ).fetchall()
        result = dict(issue)
        result["findings"] = [dict(row) for row in findings]
        result["path_nodes"] = [dict(row) for row in nodes]
        result["path_edges"] = [dict(row) for row in edges]
        result["detections"] = [dict(row) for row in detections]
        result["activities"] = [dict(row) for row in activities]
        return result

    def issue_summary(self, tenant_id: str) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            by_state = connection.execute(
                """
                SELECT state, count(*) AS count FROM issue
                WHERE tenant_id = %s::uuid GROUP BY state ORDER BY state
                """,
                (tenant_id,),
            ).fetchall()
            open_by_severity = connection.execute(
                """
                SELECT severity, count(*) AS count FROM issue
                WHERE tenant_id = %s::uuid AND state = 'open'
                GROUP BY severity ORDER BY severity
                """,
                (tenant_id,),
            ).fetchall()
        return {
            "total": sum(row["count"] for row in by_state),
            "by_state": {row["state"]: row["count"] for row in by_state},
            "open_by_severity": {row["severity"]: row["count"] for row in open_by_severity},
        }

    def latest_issue_evaluations(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT rule_uid, state, confirmed_issues, incomplete_candidates,
                       ambiguous_resource_references, detail, evaluated_at
                FROM issue_rule_evaluation
                WHERE tenant_id = %s::uuid ORDER BY rule_uid
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def deployment_targets(self, tenant_id: str) -> list[dict[str, Any]]:
        """Return active, independently asserted workloads eligible for IaC correlation."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                f"""
                SELECT a.natural_key, winner.display_name, winner.attributes,
                       winner.evidence->>'locator' AS evidence_locator,
                       winner.evidence->'payload' AS evidence_payload
                FROM asset a
                JOIN LATERAL (
                    SELECT aa.display_name, aa.attributes, aa.evidence
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                      AND aa.withdrawn_at IS NULL
                      AND aa.assertion_type IN ('observed', 'externally_verified')
                    ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC,
                             aa.connector_id, aa.connection_id
                    LIMIT 1
                ) winner ON true
                WHERE a.tenant_id = %s::uuid AND a.kind = 'ai_workload'
                  AND a.lifecycle_state = 'active'
                ORDER BY a.natural_key
                """,
                (tenant_id,),
            ).fetchall()
        targets: list[dict[str, Any]] = []
        for row in rows:
            attributes = dict(row["attributes"] or {})
            evidence_payload = dict(row["evidence_payload"] or {})
            if "container_names" not in attributes and isinstance(
                evidence_payload.get("container_names"), list
            ):
                attributes["container_names"] = evidence_payload["container_names"]
            identity = _deployment_identity_from_attributes(
                attributes,
                display_name=str(row["display_name"]),
            )
            service = attributes.get("service")
            if identity is None or not isinstance(service, str) or not service:
                continue
            targets.append(
                {
                    "natural_key": row["natural_key"],
                    "display_name": row["display_name"],
                    "service": service,
                    "identity": identity,
                    "evidence_locator": row["evidence_locator"],
                    "evidence_payload": evidence_payload,
                }
            )
        return targets

    def code_to_cloud_deployments(
        self, tenant_id: str, *, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Return proven repository-to-workload links and their runtime context."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                f"""
                SELECT deployment.id, deployment.assertion_type, deployment.confidence,
                       deployment.attributes, deployment.evidence,
                       workload.id AS workload_id, workload.natural_key AS workload_natural_key,
                       workload_view.display_name AS workload_name,
                       workload_view.attributes AS workload_attributes,
                       repository.id AS repository_id,
                       repository.natural_key AS repository_natural_key,
                       repository_view.display_name AS repository_name,
                       agent.item AS agent,
                       COALESCE(tools.items, '[]'::jsonb) AS tools,
                       COALESCE(models.items, '[]'::jsonb) AS models,
                       identity.item AS identity,
                       COALESCE(code_findings.items, '[]'::jsonb) AS code_findings,
                       vulnerability_coverage.item AS vulnerability_coverage,
                       COALESCE(artifact_vulnerability_summary.total, 0)
                           AS artifact_vulnerability_count,
                       COALESCE(artifact_vulnerability_summary.vulnerability_ids, 0)
                           AS artifact_vulnerability_id_count,
                       COALESCE(artifact_vulnerabilities.items, '[]'::jsonb)
                           AS artifact_vulnerabilities
                FROM relationship_assertion deployment
                JOIN asset workload ON workload.id = deployment.source_asset_id
                  AND workload.tenant_id = deployment.tenant_id
                JOIN asset repository ON repository.id = deployment.target_asset_id
                  AND repository.tenant_id = deployment.tenant_id
                JOIN LATERAL (
                    SELECT aa.display_name, aa.attributes
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = workload.tenant_id AND aa.asset_id = workload.id
                      AND aa.withdrawn_at IS NULL
                      AND aa.attributes ? 'service'
                      AND (
                        aa.attributes ? 'deployment_identifiers'
                        OR aa.attributes ? 'logical_id'
                      )
                    ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                ) workload_view ON true
                JOIN LATERAL (
                    SELECT aa.display_name
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = repository.tenant_id AND aa.asset_id = repository.id
                      AND aa.withdrawn_at IS NULL
                    ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                ) repository_view ON true
                LEFT JOIN LATERAL (
                    SELECT source.id AS agent_id,
                           jsonb_build_object(
                               'id', source.id, 'natural_key', source.natural_key,
                               'display_name', source_view.display_name,
                               'assertion_type', rel.assertion_type,
                               'confidence', rel.confidence
                           ) AS item
                    FROM relationship_assertion rel
                    JOIN asset source ON source.id = rel.source_asset_id
                      AND source.tenant_id = rel.tenant_id
                    JOIN LATERAL (
                        SELECT aa.display_name
                        FROM asset_assertion aa
                        WHERE aa.tenant_id = source.tenant_id
                          AND aa.asset_id = source.id
                          AND aa.withdrawn_at IS NULL
                        ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                    ) source_view ON true
                    WHERE rel.tenant_id = deployment.tenant_id
                      AND rel.target_asset_id = repository.id
                      AND rel.kind = 'defined_in'
                      AND rel.withdrawn_at IS NULL
                      AND source.kind = 'ai_agent'
                    ORDER BY rel.confidence DESC LIMIT 1
                ) agent ON true
                LEFT JOIN LATERAL (
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', tool.id,
                        'natural_key', tool.natural_key,
                        'display_name', tool_view.display_name,
                        'assertion_type', tool_rel.assertion_type,
                        'confidence', tool_rel.confidence,
                        'provider', tool_view.attributes->>'provider',
                        'operation', tool_view.attributes->>'operation',
                        'execution_status', CASE WHEN EXISTS (
                            SELECT 1
                            FROM activity_entity observed_tool
                            JOIN activity_event observed_event
                              ON observed_event.tenant_id = observed_tool.tenant_id
                             AND observed_event.id = observed_tool.activity_id
                            WHERE observed_tool.tenant_id = tool.tenant_id
                              AND observed_tool.asset_id = tool.id
                              AND observed_tool.role = 'tool'
                              AND observed_event.category = 'tool_invocation'
                              AND observed_event.outcome = 'success'
                        ) THEN 'observed' ELSE COALESCE(
                            tool_view.attributes->>'execution_status', 'not_observed'
                        ) END,
                        'actions', COALESCE(actions.items, '[]'::jsonb)
                    ) ORDER BY tool_view.display_name) AS items
                    FROM relationship_assertion tool_rel
                    JOIN asset tool ON tool.id = tool_rel.target_asset_id
                      AND tool.tenant_id = tool_rel.tenant_id
                    JOIN LATERAL (
                        SELECT aa.display_name, aa.attributes
                        FROM asset_assertion aa
                        WHERE aa.tenant_id = tool.tenant_id AND aa.asset_id = tool.id
                          AND aa.withdrawn_at IS NULL
                        ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                    ) tool_view ON true
                    LEFT JOIN LATERAL (
                        SELECT jsonb_agg(jsonb_build_object(
                            'relationship_id', action_rel.id,
                            'kind', action_rel.kind,
                            'assertion_type', action_rel.assertion_type,
                            'confidence', action_rel.confidence,
                            'operation', action_rel.attributes->>'operation',
                            'target_id', target.id,
                            'target_kind', target.kind,
                            'target_natural_key', target.natural_key,
                            'target_name', target_view.display_name,
                            'execution_status', CASE WHEN EXISTS (
                                SELECT 1
                                FROM activity_entity observed_tool
                                JOIN activity_entity observed_target
                                  ON observed_target.tenant_id = observed_tool.tenant_id
                                 AND observed_target.activity_id = observed_tool.activity_id
                                JOIN activity_event observed_event
                                  ON observed_event.tenant_id = observed_tool.tenant_id
                                 AND observed_event.id = observed_tool.activity_id
                                WHERE observed_tool.tenant_id = tool.tenant_id
                                  AND observed_tool.asset_id = tool.id
                                  AND observed_tool.role = 'tool'
                                  AND observed_target.asset_id = target.id
                                  AND observed_target.role = 'resource'
                                  AND observed_event.category = 'tool_invocation'
                                  AND observed_event.outcome = 'success'
                            ) THEN 'observed' ELSE COALESCE(
                                action_rel.attributes->>'execution_status', 'not_observed'
                            ) END
                        ) ORDER BY action_rel.kind, target_view.display_name) AS items
                        FROM relationship_assertion action_rel
                        JOIN asset target ON target.id = action_rel.target_asset_id
                          AND target.tenant_id = action_rel.tenant_id
                        JOIN LATERAL (
                            SELECT aa.display_name
                            FROM asset_assertion aa
                            WHERE aa.tenant_id = target.tenant_id
                              AND aa.asset_id = target.id
                              AND aa.withdrawn_at IS NULL
                            ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                        ) target_view ON true
                        WHERE action_rel.tenant_id = deployment.tenant_id
                          AND action_rel.source_asset_id = tool.id
                          AND action_rel.kind IN ('can_read', 'can_write', 'can_invoke')
                          AND action_rel.withdrawn_at IS NULL
                    ) actions ON true
                    WHERE tool_rel.tenant_id = deployment.tenant_id
                      AND tool_rel.source_asset_id = agent.agent_id
                      AND tool_rel.kind = 'can_invoke'
                      AND tool_rel.withdrawn_at IS NULL
                      AND tool.kind = 'ai_tool'
                ) tools ON true
                LEFT JOIN LATERAL (
                    SELECT jsonb_agg(selected.item ORDER BY
                        selected.source_rank, selected.display_name) AS items
                    FROM (
                        SELECT DISTINCT ON (model.id)
                            jsonb_build_object(
                                'id', model.id, 'natural_key', model.natural_key,
                                'display_name', model_view.display_name,
                                'assertion_type', rel.assertion_type,
                                'confidence', rel.confidence,
                                'relationship_source', CASE
                                    WHEN rel.source_asset_id = workload.id
                                        THEN 'workload'
                                    ELSE 'agent'
                                END
                            ) AS item,
                            CASE WHEN rel.source_asset_id = workload.id THEN 0 ELSE 1 END
                                AS source_rank,
                            model_view.display_name
                        FROM relationship_assertion rel
                        JOIN asset model ON model.id = rel.target_asset_id
                          AND model.tenant_id = rel.tenant_id
                        JOIN LATERAL (
                            SELECT aa.display_name FROM asset_assertion aa
                            WHERE aa.tenant_id = model.tenant_id
                              AND aa.asset_id = model.id
                              AND aa.withdrawn_at IS NULL
                            ORDER BY {_ASSERTION_RANK_SQL} DESC,
                                     aa.last_seen_at DESC LIMIT 1
                        ) model_view ON true
                        WHERE rel.tenant_id = deployment.tenant_id
                          AND rel.source_asset_id IN (workload.id, agent.agent_id)
                          AND rel.kind = 'uses'
                          AND rel.withdrawn_at IS NULL
                          AND model.kind = 'ai_model'
                        ORDER BY model.id,
                            CASE WHEN rel.source_asset_id = workload.id THEN 0 ELSE 1 END,
                            rel.confidence DESC
                    ) selected
                ) models ON true
                LEFT JOIN LATERAL (
                    SELECT jsonb_build_object(
                        'id', principal.id, 'natural_key', principal.natural_key,
                        'display_name', principal_view.display_name,
                        'assertion_type', rel.assertion_type,
                        'confidence', rel.confidence
                    ) AS item
                    FROM relationship_assertion rel
                    JOIN asset principal ON principal.id = rel.target_asset_id
                      AND principal.tenant_id = rel.tenant_id
                    JOIN LATERAL (
                        SELECT aa.display_name FROM asset_assertion aa
                        WHERE aa.tenant_id = principal.tenant_id AND aa.asset_id = principal.id
                          AND aa.withdrawn_at IS NULL
                        ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC LIMIT 1
                    ) principal_view ON true
                    WHERE rel.tenant_id = deployment.tenant_id
                      AND rel.source_asset_id = workload.id AND rel.kind = 'runs_as'
                      AND rel.withdrawn_at IS NULL AND principal.kind = 'identity'
                    ORDER BY rel.confidence DESC LIMIT 1
                ) identity ON true
                LEFT JOIN LATERAL (
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', finding.id, 'title', finding.title,
                        'severity', finding.severity, 'rule_uid', finding.rule_uid,
                        'source_path', finding.attributes->>'source_path',
                        'source_line', finding.attributes->>'source_line',
                        'applicability', CASE
                            WHEN COALESCE(
                                deployment.attributes->'reachable_source_paths', '[]'::jsonb
                            ) ? (finding.attributes->>'source_path')
                            THEN 'artifact_included'
                            ELSE 'repository_only'
                        END,
                        'import_chain', deployment.attributes->'artifact_import_chains'
                            ->(finding.attributes->>'source_path')
                    ) ORDER BY
                        CASE
                            WHEN COALESCE(
                                deployment.attributes->'reachable_source_paths', '[]'::jsonb
                            ) ? (finding.attributes->>'source_path') THEN 0 ELSE 1
                        END,
                        finding.severity DESC, finding.title) AS items
                    FROM finding
                    WHERE finding.tenant_id = deployment.tenant_id
                      AND finding.state = 'open' AND finding.evaluation_result = 'fail'
                      AND finding.attributes->>'repository' = repository.natural_key
                ) code_findings ON true
                LEFT JOIN LATERAL (
                    SELECT scan.run_id AS scan_run_id,
                           CASE
                             WHEN workload_view.attributes->'deployment_artifact'
                                    IS NULL THEN 'not_evaluated'
                             WHEN scan.artifact_kind =
                                    workload_view.attributes->'deployment_artifact'->>'kind'
                              AND scan.artifact_locator = CASE
                                WHEN scan.artifact_kind = 'container_image'
                                  THEN workload_view.attributes
                                    ->'deployment_artifact'->>'image'
                                WHEN scan.artifact_kind = 's3_object'
                                  THEN concat(
                                    's3://',
                                    workload_view.attributes
                                      ->'deployment_artifact'->>'bucket', '/',
                                    workload_view.attributes
                                      ->'deployment_artifact'->>'key'
                                  )
                                ELSE NULL
                              END THEN 'matched'
                             WHEN scan.artifact_kind =
                                    workload_view.attributes->'deployment_artifact'->>'kind'
                              AND scan.artifact_digest IS NOT NULL
                              AND scan.artifact_digest =
                                    workload_view.attributes
                                      ->'deployment_artifact'->>'code_sha256'
                               THEN 'matched'
                             ELSE 'not_matched'
                           END AS artifact_identity_status,
                           jsonb_build_object(
                        'state', coverage.state,
                        'detail', coverage.detail,
                        'connector_id', coverage.connector_id,
                        'connection_id', coverage.connection_id,
                        'run_id', coverage.run_id,
                        'collected_at', coverage.collected_at,
                        'artifact_kind', scan.artifact_kind,
                        'artifact_locator', scan.artifact_locator,
                        'artifact_digest', scan.artifact_digest,
                        'artifact_identity_status', CASE
                          WHEN workload_view.attributes->'deployment_artifact'
                                 IS NULL THEN 'not_evaluated'
                          WHEN scan.artifact_kind =
                                 workload_view.attributes->'deployment_artifact'->>'kind'
                           AND scan.artifact_locator = CASE
                             WHEN scan.artifact_kind = 'container_image'
                               THEN workload_view.attributes
                                 ->'deployment_artifact'->>'image'
                             WHEN scan.artifact_kind = 's3_object'
                               THEN concat(
                                 's3://',
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'bucket', '/',
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'key'
                               )
                             ELSE NULL
                           END THEN 'matched'
                          WHEN scan.artifact_kind =
                                 workload_view.attributes->'deployment_artifact'->>'kind'
                           AND scan.artifact_digest IS NOT NULL
                           AND scan.artifact_digest =
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'code_sha256'
                            THEN 'matched'
                          ELSE 'not_matched'
                        END,
                        'artifact_identity_method', CASE
                          WHEN scan.artifact_kind =
                                 workload_view.attributes->'deployment_artifact'->>'kind'
                           AND scan.artifact_locator = CASE
                             WHEN scan.artifact_kind = 'container_image'
                               THEN workload_view.attributes
                                 ->'deployment_artifact'->>'image'
                             WHEN scan.artifact_kind = 's3_object'
                               THEN concat(
                                 's3://',
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'bucket', '/',
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'key'
                               )
                             ELSE NULL
                           END THEN 'exact_locator'
                          WHEN scan.artifact_kind =
                                 workload_view.attributes->'deployment_artifact'->>'kind'
                           AND scan.artifact_digest IS NOT NULL
                           AND scan.artifact_digest =
                                 workload_view.attributes
                                   ->'deployment_artifact'->>'code_sha256'
                            THEN 'exact_digest'
                          ELSE NULL
                        END
                    ) AS item
                    FROM vulnerability_scan scan
                    JOIN collection_coverage coverage
                      ON coverage.tenant_id = scan.tenant_id
                     AND coverage.connector_id = scan.connector_id
                     AND coverage.connection_id = scan.connection_id
                     AND coverage.run_id = scan.run_id
                     AND coverage.plane = 'vulnerabilities'
                    WHERE scan.tenant_id = deployment.tenant_id
                      AND scan.target_kind = workload.kind
                      AND scan.target_natural_key = workload.natural_key
                    ORDER BY coverage.collected_at DESC, coverage.connector_id,
                             coverage.connection_id
                    LIMIT 1
                ) vulnerability_coverage ON true
                LEFT JOIN LATERAL (
                    SELECT count(DISTINCT vulnerability.id) AS total,
                           count(DISTINCT vulnerability.vulnerability_id)
                               AS vulnerability_ids
                    FROM vulnerability
                    JOIN vulnerability_observation observation
                      ON observation.tenant_id = vulnerability.tenant_id
                     AND observation.vulnerability_id = vulnerability.id
                     AND observation.withdrawn_at IS NULL
                     AND observation.last_observed_run_id =
                           vulnerability_coverage.scan_run_id
                    WHERE vulnerability.tenant_id = deployment.tenant_id
                      AND vulnerability.target_asset_id = workload.id
                      AND vulnerability.state = 'open'
                      AND vulnerability_coverage.artifact_identity_status = 'matched'
                ) artifact_vulnerability_summary ON true
                LEFT JOIN LATERAL (
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', vulnerability.id,
                        'vulnerability_id', vulnerability.vulnerability_id,
                        'title', winner.title,
                        'severity', winner.severity,
                        'state', vulnerability.state,
                        'cvss_score', winner.cvss_score,
                        'fix_state', winner.fix_state,
                        'fixed_versions', winner.fixed_versions,
                        'exploit_state', winner.exploit_state,
                        'match_method', winner.match_method,
                        'match_confidence', winner.match_confidence,
                        'scanner', winner.connector_id,
                        'source_count', (
                            SELECT count(*)
                            FROM vulnerability_observation source_count
                            WHERE source_count.tenant_id = vulnerability.tenant_id
                              AND source_count.vulnerability_id = vulnerability.id
                              AND source_count.withdrawn_at IS NULL
                        ),
                        'component_id', component.id,
                        'component_name', component_view.display_name,
                        'component_purl',
                            component_view.attributes->'component'->>'purl'
                    ) ORDER BY
                        CASE winner.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                            WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                        vulnerability.vulnerability_id,
                        component_view.display_name) AS items
                    FROM vulnerability
                    JOIN LATERAL (
                        SELECT observation.*
                        FROM vulnerability_observation observation
                        WHERE observation.tenant_id = vulnerability.tenant_id
                          AND observation.vulnerability_id = vulnerability.id
                          AND observation.withdrawn_at IS NULL
                          AND observation.last_observed_run_id =
                                vulnerability_coverage.scan_run_id
                        ORDER BY observation.match_confidence DESC,
                                 observation.last_seen_at DESC,
                                 observation.connector_id,
                                 observation.connection_id
                        LIMIT 1
                    ) winner ON true
                    LEFT JOIN asset component
                      ON component.id = vulnerability.component_asset_id
                     AND component.tenant_id = vulnerability.tenant_id
                    LEFT JOIN LATERAL (
                        SELECT aa.display_name, aa.attributes
                        FROM asset_assertion aa
                        WHERE aa.tenant_id = component.tenant_id
                          AND aa.asset_id = component.id
                          AND aa.withdrawn_at IS NULL
                        ORDER BY {_ASSERTION_RANK_SQL} DESC,
                                 aa.last_seen_at DESC
                        LIMIT 1
                    ) component_view ON true
                    WHERE vulnerability.tenant_id = deployment.tenant_id
                      AND vulnerability.target_asset_id = workload.id
                      AND vulnerability.state = 'open'
                      AND vulnerability_coverage.artifact_identity_status = 'matched'
                      AND vulnerability.id IN (
                        SELECT candidate.id
                        FROM vulnerability candidate
                        JOIN vulnerability_observation candidate_observation
                          ON candidate_observation.tenant_id = candidate.tenant_id
                         AND candidate_observation.vulnerability_id = candidate.id
                         AND candidate_observation.withdrawn_at IS NULL
                         AND candidate_observation.last_observed_run_id =
                               vulnerability_coverage.scan_run_id
                        WHERE candidate.tenant_id = deployment.tenant_id
                          AND candidate.target_asset_id = workload.id
                          AND candidate.state = 'open'
                        ORDER BY CASE candidate_observation.severity
                            WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                            WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                            candidate.vulnerability_id,
                            candidate.component_natural_key
                        LIMIT 25
                      )
                ) artifact_vulnerabilities ON true
                WHERE deployment.tenant_id = %s::uuid
                  AND deployment.kind = 'deployed_by' AND deployment.withdrawn_at IS NULL
                  AND workload.kind = 'ai_workload' AND repository.kind = 'code_repository'
                  AND workload.lifecycle_state = 'active'
                  AND repository.lifecycle_state = 'active'
                ORDER BY repository_view.display_name, workload_view.display_name,
                         deployment.id
                LIMIT %s OFFSET %s
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def code_to_cloud_observations(
        self, tenant_id: str, *, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Return latest source-collection and correlation disposition per repository."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                WITH latest_source AS (
                  SELECT DISTINCT ON (connection_id, scope)
                         connection_id, scope, state, detail, run_id, collected_at
                  FROM collection_coverage
                  WHERE tenant_id = %s::uuid
                    AND connector_id = 'denali.github_repository'
                    AND plane = 'github_source_collection'
                  ORDER BY connection_id, scope, collected_at DESC
                ), latest_analysis AS (
                  SELECT DISTINCT ON (connection_id, scope)
                         connection_id, scope, state, detail, run_id, collected_at
                  FROM collection_coverage
                  WHERE tenant_id = %s::uuid
                    AND connector_id = 'denali.code_to_cloud'
                    AND plane = 'code_to_cloud_deployments'
                  ORDER BY connection_id, scope, collected_at DESC
                ), combined AS (
                  SELECT COALESCE(source.connection_id, analysis.connection_id) AS connection_id,
                         COALESCE(source.scope, analysis.scope) AS scope,
                         source.state AS source_state, source.detail AS source_detail,
                         source.run_id AS source_run_id,
                         source.collected_at AS source_collected_at,
                         analysis.state AS analysis_state,
                         analysis.detail AS analysis_detail,
                         analysis.run_id AS analysis_run_id,
                         analysis.collected_at AS analysis_collected_at
                  FROM latest_source source
                  FULL OUTER JOIN latest_analysis analysis
                    ON analysis.connection_id = source.connection_id
                   AND analysis.scope = source.scope
                )
                SELECT combined.*,
                       substring(combined.scope from 12) AS repository_natural_key,
                       asset.id AS repository_id,
                       assertion.display_name AS repository_name,
                       assertion.attributes->'correlation_summary' AS correlation_summary,
                       COALESCE(
                         assertion.attributes->'correlation_candidates', '[]'::jsonb
                       ) AS correlation_candidates,
                       assertion.evidence AS evidence
                FROM combined
                LEFT JOIN asset
                  ON asset.tenant_id = %s::uuid
                 AND asset.kind = 'code_repository'
                 AND asset.natural_key = substring(combined.scope from 12)
                LEFT JOIN asset_assertion assertion
                  ON assertion.tenant_id = asset.tenant_id
                 AND assertion.asset_id = asset.id
                 AND assertion.connector_id = 'denali.code_to_cloud'
                 AND assertion.connection_id = combined.connection_id
                 AND assertion.scope_key = combined.scope
                 AND assertion.coverage_plane = 'code_to_cloud_inventory'
                 AND assertion.last_observed_run_id = combined.analysis_run_id
                 AND assertion.withdrawn_at IS NULL
                ORDER BY GREATEST(
                           combined.source_collected_at,
                           combined.analysis_collected_at
                         ) DESC NULLS LAST,
                         repository_natural_key, combined.connection_id, combined.scope
                LIMIT %s OFFSET %s
                """,
                (tenant_id, tenant_id, tenant_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_connection_validation_job(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        wait_for_credentials: bool,
        wait_for_healthy: bool,
    ) -> tuple[dict[str, Any], bool]:
        """Create one durable active validation job per tenant and connection."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                target = connection.execute(
                    """
                    SELECT lifecycle_state FROM provider_connection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid FOR UPDATE
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
                if target is None or target["lifecycle_state"] != "active":
                    raise ValueError("connection is no longer active")
                connection.execute(
                    """
                    UPDATE connection_validation_job
                    SET state = 'failed', completed_at = now(),
                        lease_expires_at = NULL,
                        error_summary = CASE
                          WHEN state = 'queued' THEN 'Validation dispatch timed out.'
                          ELSE 'Validation worker lease expired.'
                        END
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND (
                        (state = 'running' AND lease_expires_at < now())
                        OR (state = 'queued' AND created_at < now() - interval '30 minutes')
                      )
                    """,
                    (tenant_id, connection_id),
                )
                row = connection.execute(
                    """
                    INSERT INTO connection_validation_job
                      (tenant_id, connection_id, wait_for_credentials, wait_for_healthy)
                    VALUES (%s::uuid, %s::uuid, %s, %s)
                    ON CONFLICT (tenant_id, connection_id)
                      WHERE state IN ('queued', 'running')
                    DO NOTHING
                    RETURNING *
                    """,
                    (
                        tenant_id,
                        connection_id,
                        wait_for_credentials,
                        wait_for_healthy,
                    ),
                ).fetchone()
                if row is not None:
                    return dict(row), True
                active = connection.execute(
                    """
                    SELECT * FROM connection_validation_job
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND state IN ('queued', 'running')
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
        if active is None:
            raise RuntimeError("unable to create or find the connection validation job")
        return dict(active), False

    def create_gateway_connection_job_idempotent(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        job_type: str,
        collection_kind: str | None,
        actor: str,
        idempotency_key: str,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically audit and queue at most one job for a confirmed gateway action.

        The returned boolean requests dispatch for a queued job without a Modal
        call ID, including recovery after an API crash. Duplicate deliveries are
        safe under the durable worker claim. Receipts remain immutable.
        """

        if job_type not in {"validation", "collection"} or (
            (job_type == "validation") != (collection_kind is None)
        ):
            raise ValueError("unsupported connection job action")
        table = (
            "connection_validation_job" if job_type == "validation" else "connection_collection_job"
        )
        request_hash = hashlib.sha256(
            json.dumps(
                [actor, connection_id, job_type, collection_kind],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"denali-gateway-connection-key:{tenant_id}:{idempotency_key}",),
                )
                previous = connection.execute(
                    """
                    SELECT request_hash, result FROM gateway_connection_job_action
                    WHERE tenant_id = %s::uuid AND idempotency_key = %s
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if previous is not None:
                    if previous["request_hash"] != request_hash:
                        raise ValueError("idempotency key was already used for another action")
                    result = dict(previous["result"])
                    job = connection.execute(
                        f"""
                        SELECT state, modal_call_id FROM {table}
                        WHERE tenant_id = %s::uuid AND id = %s::uuid
                        """,
                        (tenant_id, result["job_id"]),
                    ).fetchone()
                    if job is None:
                        raise ValueError("connection job is unavailable")
                    if job["state"] == "failed":
                        raise ValueError(
                            "connection job failed; retry with a new key after cooldown"
                        )
                    return result, job["state"] == "queued" and not job["modal_call_id"]
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (
                        f"denali-gateway-connection-target:{tenant_id}:"
                        f"{connection_id}:{job_type}:{collection_kind or ''}",
                    ),
                )
                target = connection.execute(
                    """
                    SELECT lifecycle_state FROM provider_connection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid FOR UPDATE
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
                if target is None or target["lifecycle_state"] != "active":
                    raise ValueError("connection is no longer active")
                recent_count = connection.execute(
                    """
                    SELECT count(*) AS total FROM gateway_connection_job_action
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND job_type = %s AND collection_kind IS NOT DISTINCT FROM %s
                      AND created_at > now() - interval '5 minutes'
                    """,
                    (tenant_id, connection_id, job_type, collection_kind),
                ).fetchone()["total"]
                if recent_count >= 10:
                    raise GatewayConnectionJobCooldown()
                kind_filter = "" if collection_kind is None else "AND collection_kind = %s"
                job_params: tuple[Any, ...] = (
                    (tenant_id, connection_id)
                    if collection_kind is None
                    else (tenant_id, connection_id, collection_kind)
                )
                if collection_kind != "github_source":
                    connection.execute(
                        f"""
                        UPDATE {table}
                        SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                            error_summary = CASE WHEN state = 'queued'
                              THEN 'Job dispatch timed out.' ELSE 'Worker lease expired.' END
                        WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                          {kind_filter}
                          AND ((state = 'running' AND lease_expires_at < now())
                            OR (state = 'queued' AND created_at < now() - interval '30 minutes'))
                        """,
                        job_params,
                    )
                active = connection.execute(
                    f"""
                    SELECT id, state, modal_call_id FROM {table}
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      {kind_filter} AND state IN ('queued', 'running')
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    job_params,
                ).fetchone()
                created = False
                if active is None:
                    # A finished scan cannot be restarted with a fresh key in a
                    # tight loop. Existing browser/scheduled jobs are unaffected.
                    recent = connection.execute(
                        """
                        SELECT 1 FROM gateway_connection_job_action
                        WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                          AND job_type = %s AND collection_kind IS NOT DISTINCT FROM %s
                          AND created_at > now() - interval '5 minutes'
                        LIMIT 1
                        """,
                        (tenant_id, connection_id, job_type, collection_kind),
                    ).fetchone()
                    if recent is not None:
                        raise GatewayConnectionJobCooldown()
                    if job_type == "validation":
                        active = connection.execute(
                            """
                            INSERT INTO connection_validation_job
                              (tenant_id, connection_id, wait_for_credentials, wait_for_healthy)
                            VALUES (%s::uuid, %s::uuid, false, false)
                            ON CONFLICT (tenant_id, connection_id)
                              WHERE state IN ('queued', 'running') DO NOTHING
                            RETURNING id, state, modal_call_id
                            """,
                            (tenant_id, connection_id),
                        ).fetchone()
                    else:
                        active = connection.execute(
                            """
                            INSERT INTO connection_collection_job
                              (tenant_id, connection_id, collection_kind)
                            VALUES (%s::uuid, %s::uuid, %s)
                            ON CONFLICT (tenant_id, connection_id, collection_kind)
                              WHERE state IN ('queued', 'running') DO NOTHING
                            RETURNING id, state, modal_call_id
                            """,
                            (tenant_id, connection_id, collection_kind),
                        ).fetchone()
                    created = active is not None
                    if active is None:
                        active = connection.execute(
                            f"""
                            SELECT id, state, modal_call_id FROM {table}
                            WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                              {kind_filter} AND state IN ('queued', 'running')
                            ORDER BY created_at DESC LIMIT 1
                            """,
                            job_params,
                        ).fetchone()
                if active is None:
                    raise RuntimeError("unable to create or find the connection job")
                result: dict[str, Any] = {
                    "status": "started" if created else "already_running",
                    "connection_id": connection_id,
                    "job_id": str(active["id"]),
                    "job_type": job_type,
                }
                if collection_kind is not None:
                    result["collection_kind"] = collection_kind
                connection.execute(
                    """
                    INSERT INTO gateway_connection_job_action
                      (tenant_id, idempotency_key, request_hash, actor_user_id,
                       connection_id, job_type, collection_kind, job_id, result)
                    VALUES (%s::uuid, %s, %s, %s, %s::uuid, %s, %s, %s::uuid, %s::jsonb)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        request_hash,
                        actor,
                        connection_id,
                        job_type,
                        collection_kind,
                        str(active["id"]),
                        json.dumps(result),
                    ),
                )
                return result, active["state"] == "queued" and not active["modal_call_id"]

    def claim_connection_validation_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                UPDATE connection_validation_job
                SET state = 'running', started_at = COALESCE(started_at, now()),
                    attempt_count = attempt_count + 1,
                    lease_expires_at = now() + make_interval(secs => %s)
                WHERE id = %s::uuid
                  AND (
                    state = 'queued'
                    OR (state = 'running' AND lease_expires_at < now())
                  )
                RETURNING *
                """,
                (lease_seconds, job_id),
            ).fetchone()
        return None if row is None else dict(row)

    def set_connection_validation_call_id(self, job_id: str, call_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_validation_job SET modal_call_id = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (call_id, job_id),
            )

    def complete_connection_validation_job(self, job_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_validation_job
                SET state = 'succeeded', completed_at = now(), lease_expires_at = NULL,
                    error_summary = NULL
                WHERE id = %s::uuid AND state = 'running'
                """,
                (job_id,),
            )

    def fail_connection_validation_job(self, job_id: str, summary: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_validation_job
                SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                    error_summary = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (summary[:500], job_id),
            )

    def connection_job_status(
        self, tenant_id: str, connection_id: str, job_id: str, *, job_type: str
    ) -> dict[str, Any] | None:
        """Read one durable job's identity/state; never its call ID, errors or result."""
        if job_type == "validation":
            query = """
                SELECT id AS job_id, connection_id, 'validation' AS job_type,
                       NULL::text AS collection_kind, state, attempt_count,
                       created_at, started_at, completed_at,
                       CASE WHEN state = 'failed' THEN 'job_failed' END AS error_code
                FROM connection_validation_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid AND id = %s::uuid
                """
        elif job_type == "collection":
            query = """
                SELECT id AS job_id, connection_id, 'collection' AS job_type,
                       collection_kind, state, attempt_count,
                       created_at, started_at, completed_at,
                       CASE WHEN state = 'failed' THEN 'job_failed' END AS error_code
                FROM connection_collection_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid AND id = %s::uuid
                """
        else:
            raise ValueError("unsupported connection job type")
        with self._connect(row_factory=dict_row) as connection:
            return connection.execute(query, (tenant_id, connection_id, job_id)).fetchone()

    def connection_validation_job_state(self, tenant_id: str, connection_id: str) -> str:
        return str(self.connection_validation_status(tenant_id, connection_id)["state"])

    def connection_validation_status(self, tenant_id: str, connection_id: str) -> dict[str, Any]:
        """Return active and latest terminal validation-job state without validation data."""

        with self._connect(row_factory=dict_row) as connection:
            if not self._read_only:
                connection.execute(
                    """
                    UPDATE connection_validation_job
                    SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                        error_summary = CASE
                          WHEN state = 'queued' THEN 'Validation dispatch timed out.'
                          ELSE 'Validation worker lease expired.'
                        END
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND (
                        (state = 'running' AND lease_expires_at < now())
                        OR (state = 'queued' AND created_at < now() - interval '30 minutes')
                      )
                    """,
                    (tenant_id, connection_id),
                )
            active = connection.execute(
                """
                SELECT 1 FROM connection_validation_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND state IN ('queued', 'running')
                ORDER BY created_at DESC LIMIT 1
                """,
                (tenant_id, connection_id),
            ).fetchone()
            latest = connection.execute(
                """
                SELECT state, completed_at
                FROM connection_validation_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND state IN ('succeeded', 'failed')
                ORDER BY completed_at DESC, created_at DESC LIMIT 1
                """,
                (tenant_id, connection_id),
            ).fetchone()
        last_result: dict[str, str] | None = None
        if latest is not None:
            last_result = {"state": str(latest["state"])}
            if latest["completed_at"]:
                last_result["completed_at"] = latest["completed_at"].isoformat()
        return {
            "state": "running" if active is not None else "idle",
            "last_result": last_result,
        }

    def create_connection_collection_job(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        collection_kind: str,
        retry_incomplete: bool = False,
        retry_of: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Create one durable active collection job for a connection and collection kind."""

        if type(retry_incomplete) is not bool or (
            retry_incomplete and collection_kind != "github_source"
        ):
            raise ValueError("incomplete retry is available only for GitHub source collection")
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                target = connection.execute(
                    """
                    SELECT * FROM provider_connection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid FOR UPDATE
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
                if target is None or target["lifecycle_state"] != "active":
                    raise ValueError("connection is no longer active")
                checkpoint: dict[str, Any] = {}
                initial_result: dict[str, Any] = {}
                if retry_incomplete:
                    active = connection.execute(
                        """SELECT * FROM connection_collection_job
                           WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                             AND collection_kind = 'github_source'
                             AND state IN ('queued', 'running') LIMIT 1""",
                        (tenant_id, connection_id),
                    ).fetchone()
                    if active is not None:
                        return dict(active), False
                    previous = connection.execute(
                        """SELECT id, checkpoint FROM connection_collection_job
                           WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                             AND collection_kind = 'github_source'
                             AND state IN ('succeeded', 'failed')
                           ORDER BY created_at DESC, id DESC LIMIT 1""",
                        (tenant_id, connection_id),
                    ).fetchone()
                    if previous is None or str(previous["id"]) != retry_of:
                        raise ValueError("retry result is no longer current")
                    checkpoint, initial_result = _github_incomplete_retry_seed(
                        tenant_id, dict(target), previous["checkpoint"]
                    )
                connection.execute(
                    """
                    UPDATE connection_collection_job
                    SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                        error_summary = CASE
                          WHEN state = 'queued' THEN 'Collection dispatch timed out.'
                          ELSE 'Collection worker lease expired.'
                        END
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND collection_kind = %s
                      AND collection_kind <> 'github_source'
                      AND (
                        (state = 'running' AND lease_expires_at < now())
                        OR (state = 'queued' AND created_at < now() - interval '30 minutes')
                      )
                    """,
                    (tenant_id, connection_id, collection_kind),
                )
                row = connection.execute(
                    """
                    INSERT INTO connection_collection_job
                      (tenant_id, connection_id, collection_kind, checkpoint, result)
                    VALUES (%s::uuid, %s::uuid, %s, %s::jsonb, %s::jsonb)
                    ON CONFLICT (tenant_id, connection_id, collection_kind)
                      WHERE state IN ('queued', 'running')
                    DO NOTHING
                    RETURNING *
                    """,
                    (tenant_id, connection_id, collection_kind,
                     _collection_checkpoint_json(checkpoint),
                     _collection_checkpoint_json(initial_result)),
                ).fetchone()
                if row is not None:
                    return dict(row), True
                active = connection.execute(
                    """
                    SELECT * FROM connection_collection_job
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND collection_kind = %s AND state IN ('queued', 'running')
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (tenant_id, connection_id, collection_kind),
                ).fetchone()
        if active is None:
            raise RuntimeError("unable to create or find the connection collection job")
        return dict(active), False

    def list_due_aws_agent_runtime_connections(
        self, *, interval_minutes: int = 5, limit: int = 200
    ) -> list[dict[str, str]]:
        """Return bounded identifier-only AWS runtime targets due for durable collection."""

        if not 1 <= interval_minutes <= 60:
            raise ValueError("runtime collection interval must be between 1 and 60 minutes")
        if not 1 <= limit <= 500:
            raise ValueError("runtime collection target limit must be between 1 and 500")
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT provider.tenant_id, provider.id AS connection_id
                FROM provider_connection provider
                WHERE provider.provider = 'aws'
                  AND provider.lifecycle_state = 'active'
                  AND provider.health_state = 'healthy'
                  AND provider.declared_scopes ? 'aws.agent_runtime_activity'
                  AND NOT EXISTS (
                      SELECT 1 FROM connection_collection_job active
                      WHERE active.tenant_id = provider.tenant_id
                        AND active.connection_id = provider.id
                        AND active.collection_kind = 'aws_agent_runtime'
                        AND active.state IN ('queued', 'running')
                  )
                  AND COALESCE((
                      SELECT max(previous.created_at)
                      FROM connection_collection_job previous
                      WHERE previous.tenant_id = provider.tenant_id
                        AND previous.connection_id = provider.id
                        AND previous.collection_kind = 'aws_agent_runtime'
                  ), '-infinity'::timestamptz) <
                      now() - make_interval(mins => %s)
                ORDER BY provider.tenant_id, provider.id
                LIMIT %s
                """,
                (interval_minutes, limit + 1),
            ).fetchall()
        if len(rows) > limit:
            raise RuntimeError("runtime collection target boundary exceeds the configured limit")
        return [
            {
                "tenant_id": str(row["tenant_id"]),
                "connection_id": str(row["connection_id"]),
            }
            for row in rows
        ]

    def latest_aws_agent_runtime_cursor(
        self, tenant_id: str, connection_id: str
    ) -> datetime | None:
        """Return the last window end that is safe to advance for one tenant connection."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT max((result->>'window_end')::timestamptz) AS cursor
                FROM connection_collection_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND collection_kind = 'aws_agent_runtime'
                  AND state = 'succeeded'
                  AND result->>'cursor_advance_safe' = 'true'
                  AND result ? 'window_end'
                """,
                (tenant_id, connection_id),
            ).fetchone()
        return row["cursor"] if row is not None else None

    def list_due_azure_agent_runtime_connections(
        self, *, interval_minutes: int = 5, limit: int = 200
    ) -> list[dict[str, str]]:
        """Return bounded identifier-only Azure runtime targets due for collection."""

        if not 1 <= interval_minutes <= 60:
            raise ValueError("runtime collection interval must be between 1 and 60 minutes")
        if not 1 <= limit <= 500:
            raise ValueError("runtime collection target limit must be between 1 and 500")
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT provider.tenant_id, provider.id AS connection_id
                FROM provider_connection provider
                WHERE provider.provider = 'azure'
                  AND provider.lifecycle_state = 'active'
                  AND provider.health_state = 'healthy'
                  AND provider.declared_scopes ? 'azure.agent_runtime_activity'
                  AND NOT EXISTS (
                      SELECT 1 FROM connection_collection_job active
                      WHERE active.tenant_id = provider.tenant_id
                        AND active.connection_id = provider.id
                        AND active.collection_kind = 'azure_agent_runtime'
                        AND active.state IN ('queued', 'running')
                  )
                  AND COALESCE((
                      SELECT max(previous.created_at)
                      FROM connection_collection_job previous
                      WHERE previous.tenant_id = provider.tenant_id
                        AND previous.connection_id = provider.id
                        AND previous.collection_kind = 'azure_agent_runtime'
                  ), '-infinity'::timestamptz) <
                      now() - make_interval(mins => %s)
                ORDER BY provider.tenant_id, provider.id
                LIMIT %s
                """,
                (interval_minutes, limit + 1),
            ).fetchall()
        if len(rows) > limit:
            raise RuntimeError("runtime collection target boundary exceeds the configured limit")
        return [
            {
                "tenant_id": str(row["tenant_id"]),
                "connection_id": str(row["connection_id"]),
            }
            for row in rows
        ]

    def latest_azure_agent_runtime_cursor(
        self, tenant_id: str, connection_id: str
    ) -> datetime | None:
        """Return the last Azure runtime window end that is safe to advance."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT max((result->>'window_end')::timestamptz) AS cursor
                FROM connection_collection_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND collection_kind = 'azure_agent_runtime'
                  AND state = 'succeeded'
                  AND result->>'cursor_advance_safe' = 'true'
                  AND result ? 'window_end'
                """,
                (tenant_id, connection_id),
            ).fetchone()
        return row["cursor"] if row is not None else None

    def claim_connection_collection_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None:
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 86_400:
            raise ValueError("invalid collection worker lease")
        with self._connect(row_factory=dict_row) as connection:
            # The provider lock precedes the job lock, as in evidence writes and
            # disable. Other providers retain their established claim behavior.
            provider = connection.execute(
                """
                SELECT provider.id, provider.provider, provider.lifecycle_state, job.collection_kind
                FROM provider_connection provider
                JOIN connection_collection_job job
                  ON job.tenant_id = provider.tenant_id AND job.connection_id = provider.id
                WHERE job.id = %s::uuid
                FOR SHARE OF provider
                """,
                (job_id,),
            ).fetchone()
            if provider is None:
                return None
            if provider["collection_kind"] == "github_source" and provider["provider"] != "github":
                connection.execute(
                    """
                    UPDATE connection_collection_job
                    SET state = 'failed', completed_at = now(), updated_at = now(),
                        lease_expires_at = NULL,
                        error_summary =
                          'Collection kind does not belong to the connection provider.'
                    WHERE id = %s::uuid AND collection_kind = 'github_source'
                      AND state IN ('queued', 'running')
                    """,
                    (job_id,),
                )
                return None
            connection.execute(
                """
                UPDATE connection_collection_job
                SET state = 'failed', completed_at = now(), updated_at = now(),
                    lease_expires_at = NULL,
                    error_summary = 'GitHub collection exceeded its resumable run window.'
                WHERE id = %s::uuid AND collection_kind = 'github_source'
                  AND state IN ('queued', 'running')
                  AND created_at <= now() - interval '48 hours'
                """,
                (job_id,),
            )
            if provider["lifecycle_state"] != "active":
                connection.execute(
                    """
                    UPDATE connection_collection_job
                    SET state = 'failed', completed_at = now(), updated_at = now(),
                        lease_expires_at = NULL,
                        error_summary = 'Connection is unavailable for collection.'
                    WHERE id = %s::uuid AND collection_kind = 'github_source'
                      AND state IN ('queued', 'running')
                    """,
                    (job_id,),
                )
            connection.execute(
                """
                UPDATE connection_collection_job
                SET state = 'failed', completed_at = now(), updated_at = now(),
                    lease_expires_at = NULL, retry_count = retry_count + 1,
                    error_summary = 'Collection worker lease repeatedly expired.'
                WHERE id = %s::uuid AND collection_kind = 'github_source'
                  AND state = 'running' AND lease_expires_at < now() AND retry_count >= 2
                """,
                (job_id,),
            )
            row = connection.execute(
                """
                UPDATE connection_collection_job
                SET state = 'running', started_at = COALESCE(started_at, now()),
                    attempt_count = attempt_count + 1,
                    retry_count = retry_count + CASE
                      WHEN collection_kind = 'github_source' AND state = 'running' THEN 1
                      ELSE 0 END,
                    updated_at = now(),
                    lease_expires_at = now() + make_interval(secs => %s)
                WHERE id = %s::uuid
                  AND available_at <= now()
                  AND (collection_kind <> 'github_source' OR %s)
                  AND (
                    state = 'queued'
                    OR (state = 'running' AND lease_expires_at < now())
                  )
                RETURNING *
                """,
                (lease_seconds, job_id, provider["lifecycle_state"] == "active"),
            ).fetchone()
        return None if row is None else dict(row)

    def collection_job_is_current(self, job_id: str, attempt_count: int) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT 1 FROM connection_collection_job job
                JOIN provider_connection provider
                  ON provider.tenant_id = job.tenant_id AND provider.id = job.connection_id
                WHERE job.id = %s::uuid AND job.attempt_count = %s
                  AND job.collection_kind = 'github_source' AND job.state = 'running'
                  AND job.lease_expires_at > now()
                  AND job.created_at > now() - interval '48 hours'
                  AND provider.provider = 'github' AND provider.lifecycle_state = 'active'
                """,
                (job_id, attempt_count),
            ).fetchone()
        return row is not None

    def _update_resumable_collection(
        self, job_id: str, attempt_count: int, assignments: str, params: tuple[Any, ...]
    ) -> dict[str, Any] | None:
        if type(attempt_count) is not int or attempt_count < 1:
            raise ValueError("invalid collection claim generation")
        with self._connect(row_factory=dict_row) as connection:
            provider = connection.execute(
                """
                SELECT provider.id FROM provider_connection provider
                JOIN connection_collection_job job
                  ON provider.tenant_id = job.tenant_id AND provider.id = job.connection_id
                WHERE job.id = %s::uuid AND provider.provider = 'github'
                  AND provider.lifecycle_state = 'active'
                FOR SHARE OF provider
                """,
                (job_id,),
            ).fetchone()
            if provider is None:
                return None
            return connection.execute(
                f"""
                UPDATE connection_collection_job
                SET {assignments}, updated_at = now()
                WHERE id = %s::uuid AND collection_kind = 'github_source'
                  AND state = 'running' AND attempt_count = %s AND lease_expires_at > now()
                  AND created_at > now() - interval '48 hours'
                RETURNING state
                """,
                (*params, job_id, attempt_count),
            ).fetchone()

    def save_collection_checkpoint(
        self, job_id: str, attempt_count: int, checkpoint: dict[str, Any]
    ) -> bool:
        encoded = _collection_checkpoint_json(checkpoint)
        repositories = checkpoint.get("repositories")
        completed = [
            value["result"]
            for value in (repositories.values() if isinstance(repositories, dict) else ())
            if isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and value["result"].get("state") in {"complete", "partial", "failed"}
        ]
        return (
            self._update_resumable_collection(
                job_id,
                attempt_count,
                """checkpoint = %s::jsonb,
               retry_count = CASE WHEN %s >
                 COALESCE((result->>'completed_repository_count')::int, 0)
                 THEN 0 ELSE retry_count END,
               result = COALESCE(result, '{}'::jsonb) || jsonb_build_object(
                 'state', 'running', 'completed_repository_count', %s::int,
                 'failed_count', %s::int, 'partial_count', %s::int,
                 'repository_count', (
                   SELECT CASE WHEN jsonb_typeof(configuration->'repositories') = 'array'
                     THEN jsonb_array_length(configuration->'repositories') ELSE 0 END
                   FROM provider_connection
                   WHERE tenant_id = connection_collection_job.tenant_id
                     AND id = connection_collection_job.connection_id))""",
                (
                    encoded,
                    len(completed),
                    len(completed),
                    sum(item.get("state") == "failed" for item in completed),
                    sum(item.get("state") == "partial" for item in completed),
                ),
            )
            is not None
        )

    def defer_connection_collection_job(
        self,
        job_id: str,
        attempt_count: int,
        checkpoint: dict[str, Any],
        result: dict[str, Any],
        delay_seconds: int = 0,
    ) -> bool:
        _collection_delay(delay_seconds)
        return (
            self._update_resumable_collection(
                job_id,
                attempt_count,
                """checkpoint = %s::jsonb, result = %s::jsonb, state = 'queued',
               continuation_count = continuation_count + 1,
               available_at = now() + make_interval(secs => %s),
               lease_expires_at = NULL, modal_call_id = NULL, error_summary = NULL""",
                (
                    _collection_checkpoint_json(checkpoint),
                    _collection_checkpoint_json(result),
                    delay_seconds,
                ),
            )
            is not None
        )

    def complete_resumable_collection_job(
        self, job_id: str, attempt_count: int, result: dict[str, Any]
    ) -> bool:
        return (
            self._update_resumable_collection(
                job_id,
                attempt_count,
                """state = 'succeeded', result = %s::jsonb, completed_at = now(),
               lease_expires_at = NULL, error_summary = NULL""",
                (_collection_checkpoint_json(result),),
            )
            is not None
        )

    def retry_resumable_collection_job(
        self,
        job_id: str,
        attempt_count: int,
        summary: str,
        *,
        max_attempts: int = 3,
        delay_seconds: int = 30,
    ) -> bool:
        if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
            raise ValueError("collection attempts must be between 1 and 5")
        _collection_delay(delay_seconds)
        row = self._update_resumable_collection(
            job_id,
            attempt_count,
            """retry_count = retry_count + 1,
               state = CASE WHEN retry_count + 1 < %s THEN 'queued' ELSE 'failed' END,
               completed_at = CASE WHEN retry_count + 1 < %s THEN NULL ELSE now() END,
               available_at = now() + make_interval(secs => %s),
               lease_expires_at = NULL, modal_call_id = NULL, error_summary = %s""",
            (max_attempts, max_attempts, delay_seconds, summary[:500]),
        )
        return row is not None and row["state"] == "queued"

    def list_due_github_collection_jobs(self, *, limit: int = 100) -> list[str]:
        """Identifier-only recovery for lost dispatches and expired worker leases."""

        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("collection recovery limit must be between 1 and 500")
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_collection_job job
                SET state = 'failed', completed_at = now(), updated_at = now(),
                    lease_expires_at = NULL,
                    error_summary = CASE WHEN job.created_at <= now() - interval '48 hours'
                      THEN 'GitHub collection exceeded its resumable run window.'
                      ELSE 'Connection is unavailable for collection.' END
                WHERE job.id IN (
                  SELECT candidate.id FROM connection_collection_job candidate
                  JOIN provider_connection provider
                    ON provider.tenant_id = candidate.tenant_id
                    AND provider.id = candidate.connection_id
                  WHERE candidate.collection_kind = 'github_source'
                    AND candidate.state IN ('queued', 'running')
                    AND (provider.lifecycle_state <> 'active' OR provider.provider <> 'github'
                      OR candidate.created_at <= now() - interval '48 hours')
                  ORDER BY candidate.updated_at, candidate.id LIMIT %s
                ) AND job.state IN ('queued', 'running')
                """,
                (limit,),
            )
            rows = connection.execute(
                """
                SELECT job.id FROM connection_collection_job job
                JOIN provider_connection provider
                  ON provider.tenant_id = job.tenant_id AND provider.id = job.connection_id
                WHERE job.collection_kind = 'github_source' AND available_at <= now()
                  AND job.created_at > now() - interval '48 hours'
                  AND provider.provider = 'github' AND provider.lifecycle_state = 'active'
                  AND (job.state = 'queued'
                    OR (job.state = 'running' AND job.lease_expires_at < now()))
                ORDER BY job.available_at, job.updated_at, job.id LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [str(row[0]) for row in rows]

    def set_connection_collection_call_id(self, job_id: str, call_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_collection_job SET modal_call_id = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (call_id, job_id),
            )

    def fail_connection_collection_job(self, job_id: str, summary: str) -> None:
        """Record a terminal failure before or after a collection worker claims the job."""

        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_collection_job
                SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                    error_summary = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (summary[:500], job_id),
            )

    def complete_connection_collection_job(self, job_id: str, result: dict[str, Any]) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_collection_job
                SET state = 'succeeded', result = %s::jsonb, completed_at = now(),
                    lease_expires_at = NULL, error_summary = NULL
                WHERE id = %s::uuid AND state = 'running'
                """,
                (json.dumps(result), job_id),
            )

    def record_connection_collection_failure(
        self, job_id: str, summary: str, *, max_attempts: int
    ) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE connection_collection_job
                SET state = CASE WHEN attempt_count < %s THEN 'queued' ELSE 'failed' END,
                    completed_at = CASE WHEN attempt_count < %s THEN NULL ELSE now() END,
                    lease_expires_at = NULL,
                    error_summary = %s
                WHERE id = %s::uuid AND state = 'running'
                RETURNING state
                """,
                (max_attempts, max_attempts, summary[:500], job_id),
            ).fetchone()
        return row is not None and row[0] == "queued"

    def connection_collection_status(
        self, tenant_id: str, connection_id: str, *, collection_kind: str
    ) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            if not self._read_only:
                connection.execute(
                    """
                    UPDATE connection_collection_job
                    SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                        error_summary = CASE
                          WHEN state = 'queued' THEN 'Collection dispatch timed out.'
                          ELSE 'Collection worker lease expired.'
                        END
                    WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                      AND collection_kind = %s
                      AND collection_kind <> 'github_source'
                      AND (
                        (state = 'running' AND lease_expires_at < now())
                        OR (state = 'queued' AND created_at < now() - interval '30 minutes')
                      )
                    """,
                    (tenant_id, connection_id, collection_kind),
                )
            active = connection.execute(
                """
                SELECT id, result, available_at, updated_at, continuation_count, state
                FROM connection_collection_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND collection_kind = %s AND state IN ('queued', 'running')
                LIMIT 1
                """,
                (tenant_id, connection_id, collection_kind),
            ).fetchone()
            latest = connection.execute(
                """
                SELECT id, state, result, error_summary, completed_at
                FROM connection_collection_job
                WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                  AND collection_kind = %s AND state IN ('succeeded', 'failed')
                ORDER BY created_at DESC LIMIT 1
                """,
                (tenant_id, connection_id, collection_kind),
            ).fetchone()
        last_result: dict[str, Any] | None = None
        if latest is not None:
            last_result = dict(latest["result"] or {})
            if collection_kind == "github_source":
                last_result["job_id"] = str(latest["id"])
            last_result.setdefault("state", "failed" if latest["state"] == "failed" else "complete")
            if collection_kind == "github_source" and latest["state"] == "failed":
                last_result["state"] = "failed"
                last_result["resume_pending"] = False
            if latest["error_summary"]:
                last_result["detail"] = latest["error_summary"]
            if latest["completed_at"]:
                last_result.setdefault("completed_at", latest["completed_at"].isoformat())
                if collection_kind == "github_source" and latest["state"] == "failed":
                    last_result["completed_at"] = latest["completed_at"].isoformat()
        progress = _collection_progress(active) if collection_kind == "github_source" else None
        return {
            "state": "running" if active is not None else "idle",
            "last_result": last_result,
            "progress": progress,
        }

    def create_vulnerability_import_job(
        self,
        tenant_id: str,
        *,
        job_id: str,
        target_asset_id: str,
        syft_object_key: str,
        grype_object_key: str,
        authoritative: bool,
    ) -> dict[str, Any]:
        """Queue one active scanner import for an existing tenant workload."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                row = self._create_vulnerability_import_job(
                    connection,
                    tenant_id,
                    job_id=job_id,
                    target_asset_id=target_asset_id,
                    syft_object_key=syft_object_key,
                    grype_object_key=grype_object_key,
                    authoritative=authoritative,
                )
        if row is None:
            raise ValueError("target workload is unavailable or already has an active import")
        return dict(row)

    @staticmethod
    def _create_vulnerability_import_job(
        connection: psycopg.Connection[Any],
        tenant_id: str,
        *,
        job_id: str,
        target_asset_id: str,
        syft_object_key: str,
        grype_object_key: str,
        authoritative: bool,
    ) -> dict[str, Any] | None:
        connection.execute(
            """
            UPDATE vulnerability_import_job
            SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                error_summary = CASE
                  WHEN state = 'queued' THEN 'Import dispatch timed out.'
                  ELSE 'Import worker lease expired.'
                END
            WHERE tenant_id = %s::uuid AND target_asset_id = %s::uuid
              AND (
                (state = 'running' AND lease_expires_at < now())
                OR (state = 'queued' AND created_at < now() - interval '30 minutes')
              )
            """,
            (tenant_id, target_asset_id),
        )
        return connection.execute(
            """
            INSERT INTO vulnerability_import_job
              (id, tenant_id, target_asset_id, authoritative, syft_object_key, grype_object_key)
            SELECT %s::uuid, %s::uuid, asset.id, %s, %s, %s
            FROM asset
            WHERE asset.tenant_id = %s::uuid AND asset.id = %s::uuid
              AND asset.kind = 'ai_workload' AND asset.lifecycle_state = 'active'
            ON CONFLICT (tenant_id, target_asset_id)
              WHERE state IN ('staging', 'queued', 'running')
            DO NOTHING
            RETURNING id, state, created_at, modal_call_id
            """,
            (
                job_id,
                tenant_id,
                authoritative,
                syft_object_key,
                grype_object_key,
                tenant_id,
                target_asset_id,
            ),
        ).fetchone()

    @staticmethod
    def _gateway_vulnerability_import_action(
        connection: psycopg.Connection[Any],
        tenant_id: str,
        *,
        idempotency_key: str,
        request_hash: str,
    ) -> dict[str, Any] | None:
        row = connection.execute(
            """
            SELECT action.request_hash, job.id, job.state, job.modal_call_id
            FROM gateway_vulnerability_import_action action
            JOIN vulnerability_import_job job
              ON job.tenant_id = action.tenant_id AND job.id = action.job_id
            WHERE action.tenant_id = %s::uuid AND action.idempotency_key = %s
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        if row["request_hash"] != request_hash:
            raise ValueError("idempotency key was already used for another action")
        return {name: row[name] for name in ("id", "state", "modal_call_id")}

    def gateway_vulnerability_import_action(
        self,
        tenant_id: str,
        *,
        idempotency_key: str,
        request_hash: str,
    ) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            return self._gateway_vulnerability_import_action(
                connection,
                tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )

    def create_vulnerability_import_job_idempotent(
        self,
        tenant_id: str,
        *,
        job_id: str,
        target_asset_id: str,
        syft_object_key: str,
        grype_object_key: str,
        authoritative: bool,
        actor: str,
        idempotency_key: str,
        request_hash: str,
    ) -> tuple[dict[str, Any], bool]:
        """Commit the native durable job and gateway audit in one transaction."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"denali-gateway-import:{tenant_id}:{idempotency_key}",),
                )
                previous = self._gateway_vulnerability_import_action(
                    connection,
                    tenant_id,
                    idempotency_key=idempotency_key,
                    request_hash=request_hash,
                )
                if previous is not None:
                    return previous, False
                job = self._create_vulnerability_import_job(
                    connection,
                    tenant_id,
                    job_id=job_id,
                    target_asset_id=target_asset_id,
                    syft_object_key=syft_object_key,
                    grype_object_key=grype_object_key,
                    authoritative=authoritative,
                )
                if job is None:
                    raise ValueError(
                        "target workload is unavailable or already has an active import"
                    )
                connection.execute(
                    """
                    INSERT INTO gateway_vulnerability_import_action
                      (tenant_id, idempotency_key, request_hash, actor_user_id, job_id)
                    VALUES (%s::uuid, %s, %s, %s, %s::uuid)
                    """,
                    (tenant_id, idempotency_key, request_hash, actor, job_id),
                )
                return dict(job), True

    def github_ci_repository_context(
        self,
        connection_id: str,
        *,
        repository_id: int,
        repository_full_name: str,
    ) -> dict[str, Any] | None:
        """Resolve a CI identity through one healthy GitHub connection and selected repository."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT c.tenant_id, c.id AS connection_id,
                       selected.repository_id, selected.repository_full_name,
                       selected.repository_owner_id, selected.default_branch
                FROM provider_connection c
                CROSS JOIN LATERAL (
                    SELECT (repository->>'id')::bigint AS repository_id,
                           repository->>'full_name' AS repository_full_name,
                           (repository->>'owner_id')::bigint AS repository_owner_id,
                           repository->>'default_branch' AS default_branch
                    FROM jsonb_array_elements(c.configuration->'repositories') repository
                    WHERE repository->>'id' ~ '^[0-9]+$'
                      AND repository->>'owner_id' ~ '^[0-9]+$'
                      AND (repository->>'id')::bigint = %s
                      AND lower(repository->>'full_name') = lower(%s)
                    LIMIT 1
                ) selected
                WHERE c.id = %s::uuid AND c.provider = 'github'
                  AND c.lifecycle_state = 'active' AND c.health_state = 'healthy'
                """,
                (repository_id, repository_full_name, connection_id),
            ).fetchone()
        return None if row is None else dict(row)

    def resolve_workload_by_image_digest(self, tenant_id: str, image_digest: str) -> dict[str, Any]:
        """Resolve one independently observed workload from an immutable image digest."""

        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT a.id, a.natural_key, aa.display_name
                FROM asset a
                JOIN asset_assertion aa
                  ON aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                WHERE a.tenant_id = %s::uuid AND a.kind = 'ai_workload'
                  AND a.lifecycle_state = 'active'
                  AND aa.lifecycle_state = 'active' AND aa.withdrawn_at IS NULL
                  AND aa.assertion_type = 'observed' AND aa.confidence = 1.0
                  AND aa.connector_id IN (
                    'denali.aws_deployments',
                    'denali.gcp_deployments',
                    'denali.azure_deployments'
                  )
                  AND aa.attributes->'image_digests' ? %s
                ORDER BY a.id
                LIMIT 2
                """,
                (tenant_id, image_digest),
            ).fetchall()
        if not rows:
            raise ValueError(
                "No active cloud-observed workload has this exact image digest. "
                "Run provider collection after deployment and retry."
            )
        if len(rows) != 1:
            raise ValueError(
                "More than one active cloud-observed workload has this image digest. "
                "Denali will not guess which deployment the scan describes."
            )
        return dict(rows[0])

    def create_github_vulnerability_import_upload(
        self,
        tenant_id: str,
        *,
        job_id: str,
        target_asset_id: str,
        source_connection_id: str,
        source_repository_id: int,
        source_run_id: int,
        source_run_attempt: int,
        source_workflow_sha: str,
        source_image_digest: str,
        syft_object_key: str,
        grype_object_key: str,
        expected_syft_bytes: int,
        expected_grype_bytes: int,
        expected_syft_sha256: str,
        expected_grype_sha256: str,
        staging_expires_at: datetime,
        authoritative: bool,
    ) -> tuple[dict[str, Any], bool]:
        """Create an idempotent short-lived upload reservation for a trusted workflow run."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    """
                    UPDATE vulnerability_import_job
                    SET state = 'failed', completed_at = now(),
                        error_summary = 'Evidence upload expired.'
                    WHERE tenant_id = %s::uuid AND state = 'staging'
                      AND staging_expires_at < now()
                    """,
                    (tenant_id,),
                )
                existing = connection.execute(
                    """
                    SELECT id, state, target_asset_id, syft_object_key, grype_object_key,
                           expected_syft_bytes, expected_grype_bytes,
                           expected_syft_sha256, expected_grype_sha256,
                           staging_expires_at
                    FROM vulnerability_import_job
                    WHERE tenant_id = %s::uuid AND source_type = 'github_actions'
                      AND source_connection_id = %s::uuid
                      AND source_repository_id = %s AND source_run_id = %s
                      AND source_run_attempt = %s AND source_image_digest = %s
                    FOR UPDATE
                    """,
                    (
                        tenant_id,
                        source_connection_id,
                        source_repository_id,
                        source_run_id,
                        source_run_attempt,
                        source_image_digest,
                    ),
                ).fetchone()
                if existing is not None:
                    return dict(existing), True
                try:
                    row = connection.execute(
                        """
                        INSERT INTO vulnerability_import_job (
                          id, tenant_id, target_asset_id, state, authoritative,
                          syft_object_key, grype_object_key, source_type,
                          source_connection_id, source_repository_id, source_run_id,
                          source_run_attempt, source_workflow_sha, source_image_digest,
                          expected_syft_bytes, expected_grype_bytes,
                          expected_syft_sha256, expected_grype_sha256, staging_expires_at
                        ) VALUES (
                          %s::uuid, %s::uuid, %s::uuid, 'staging', %s,
                          %s, %s, 'github_actions', %s::uuid, %s, %s, %s, %s, %s,
                          %s, %s, %s, %s, %s
                        )
                        RETURNING id, state, target_asset_id, syft_object_key, grype_object_key,
                                  expected_syft_bytes, expected_grype_bytes,
                                  expected_syft_sha256, expected_grype_sha256,
                                  staging_expires_at
                        """,
                        (
                            job_id,
                            tenant_id,
                            target_asset_id,
                            authoritative,
                            syft_object_key,
                            grype_object_key,
                            source_connection_id,
                            source_repository_id,
                            source_run_id,
                            source_run_attempt,
                            source_workflow_sha,
                            source_image_digest,
                            expected_syft_bytes,
                            expected_grype_bytes,
                            expected_syft_sha256,
                            expected_grype_sha256,
                            staging_expires_at,
                        ),
                    ).fetchone()
                except psycopg.errors.UniqueViolation as error:
                    raise ValueError(
                        "the workload already has an active evidence import"
                    ) from error
        if row is None:
            raise RuntimeError("evidence upload reservation was not created")
        return dict(row), False

    def queue_github_vulnerability_import_job(
        self,
        tenant_id: str,
        *,
        job_id: str,
        source_connection_id: str,
        source_repository_id: int,
        source_run_id: int,
        source_run_attempt: int,
        source_workflow_sha: str,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically move a verified staged upload into the durable worker queue."""

        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                row = connection.execute(
                    """
                    SELECT id, state, target_asset_id, staging_expires_at,
                           syft_object_key, grype_object_key,
                           expected_syft_bytes, expected_grype_bytes,
                           expected_syft_sha256, expected_grype_sha256
                    FROM vulnerability_import_job
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                      AND source_type = 'github_actions'
                      AND source_connection_id = %s::uuid
                      AND source_repository_id = %s AND source_run_id = %s
                      AND source_run_attempt = %s AND source_workflow_sha = %s
                    FOR UPDATE
                    """,
                    (
                        tenant_id,
                        job_id,
                        source_connection_id,
                        source_repository_id,
                        source_run_id,
                        source_run_attempt,
                        source_workflow_sha,
                    ),
                ).fetchone()
                if row is None:
                    raise ValueError("evidence upload reservation was not found")
                if row["state"] in {"queued", "running", "succeeded"}:
                    return dict(row), False
                if row["state"] != "staging":
                    raise ValueError("evidence upload reservation is no longer active")
                if row["staging_expires_at"] <= datetime.now(UTC):
                    connection.execute(
                        """
                        UPDATE vulnerability_import_job
                        SET state = 'failed', completed_at = now(),
                            error_summary = 'Evidence upload expired.'
                        WHERE id = %s::uuid AND state = 'staging'
                        """,
                        (job_id,),
                    )
                    raise ValueError("evidence upload reservation has expired")
                queued = connection.execute(
                    """
                    UPDATE vulnerability_import_job SET state = 'queued'
                    WHERE id = %s::uuid AND state = 'staging'
                    RETURNING id, state, target_asset_id
                    """,
                    (job_id,),
                ).fetchone()
        if queued is None:
            raise RuntimeError("evidence upload could not be queued")
        return dict(queued), True

    def github_vulnerability_import_upload(
        self,
        tenant_id: str,
        *,
        job_id: str,
        source_connection_id: str,
        source_repository_id: int,
        source_run_id: int,
        source_run_attempt: int,
        source_workflow_sha: str,
    ) -> dict[str, Any] | None:
        """Return a claim-scoped upload reservation without exposing it to another run."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, state, target_asset_id, staging_expires_at,
                       syft_object_key, grype_object_key,
                       expected_syft_bytes, expected_grype_bytes,
                       expected_syft_sha256, expected_grype_sha256,
                       attempt_count, result, error_summary,
                       created_at, started_at, completed_at
                FROM vulnerability_import_job
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND source_type = 'github_actions'
                  AND source_connection_id = %s::uuid
                  AND source_repository_id = %s AND source_run_id = %s
                  AND source_run_attempt = %s AND source_workflow_sha = %s
                """,
                (
                    tenant_id,
                    job_id,
                    source_connection_id,
                    source_repository_id,
                    source_run_id,
                    source_run_attempt,
                    source_workflow_sha,
                ),
            ).fetchone()
        return None if row is None else dict(row)

    def claim_vulnerability_import_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                UPDATE vulnerability_import_job
                SET state = 'running', started_at = COALESCE(started_at, now()),
                    attempt_count = attempt_count + 1,
                    lease_expires_at = now() + make_interval(secs => %s)
                WHERE id = %s::uuid
                  AND (
                    state = 'queued'
                    OR (state = 'running' AND lease_expires_at < now())
                  )
                RETURNING *
                """,
                (lease_seconds, job_id),
            ).fetchone()
        return None if row is None else dict(row)

    def set_vulnerability_import_call_id(self, job_id: str, call_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE vulnerability_import_job SET modal_call_id = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (call_id, job_id),
            )

    def fail_vulnerability_import_job(self, job_id: str, summary: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE vulnerability_import_job
                SET state = 'failed', completed_at = now(), lease_expires_at = NULL,
                    error_summary = %s
                WHERE id = %s::uuid AND state IN ('queued', 'running')
                """,
                (summary[:500], job_id),
            )

    def complete_vulnerability_import_job(self, job_id: str, result: dict[str, Any]) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE vulnerability_import_job
                SET state = 'succeeded', result = %s::jsonb, completed_at = now(),
                    lease_expires_at = NULL, error_summary = NULL,
                    syft_object_key = '', grype_object_key = ''
                WHERE id = %s::uuid AND state = 'running'
                """,
                (json.dumps(result), job_id),
            )

    def record_vulnerability_import_failure(
        self, job_id: str, summary: str, *, max_attempts: int
    ) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE vulnerability_import_job
                SET state = CASE WHEN attempt_count < %s THEN 'queued' ELSE 'failed' END,
                    completed_at = CASE WHEN attempt_count < %s THEN NULL ELSE now() END,
                    lease_expires_at = NULL,
                    error_summary = %s,
                    syft_object_key = CASE WHEN attempt_count < %s THEN syft_object_key ELSE '' END,
                    grype_object_key = CASE
                      WHEN attempt_count < %s THEN grype_object_key ELSE ''
                    END
                WHERE id = %s::uuid AND state = 'running'
                RETURNING state
                """,
                (max_attempts, max_attempts, summary[:500], max_attempts, max_attempts, job_id),
            ).fetchone()
        return row is not None and row[0] == "queued"

    def vulnerability_import_status(self, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        """Return a tenant-scoped job status without exposing object-storage identifiers."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, target_asset_id, state, attempt_count, result,
                       error_summary, created_at, started_at, completed_at
                FROM vulnerability_import_job
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, job_id),
            ).fetchone()
        return None if row is None else dict(row)

    def create_connection(
        self,
        tenant_id: str,
        *,
        connection_id: str,
        provider: str,
        display_name: str,
        credential_type: str,
        credential_reference: dict[str, Any],
        declared_scopes: list[str],
        coverage_plan: list[dict[str, Any]],
        configuration: dict[str, Any],
    ) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO provider_connection
                      (id, tenant_id, provider, display_name, credential_type,
                       credential_reference, declared_scopes, coverage_plan, configuration)
                    VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s::jsonb, %s::jsonb,
                            %s::jsonb, %s::jsonb)
                    """,
                    (
                        connection_id,
                        tenant_id,
                        provider,
                        display_name,
                        credential_type,
                        json.dumps(credential_reference),
                        json.dumps(declared_scopes),
                        json.dumps(coverage_plan),
                        json.dumps(configuration),
                    ),
                )
            except psycopg.errors.UniqueViolation as error:
                raise ValueError("connection display name already exists") from error
        created = self.get_connection(tenant_id, connection_id)
        if created is None:
            raise RuntimeError("created connection was not found")
        return created

    def begin_connection_onboarding(
        self,
        tenant_id: str,
        *,
        request_id: str,
        return_state_sha256: str,
        connection_id: str | None = None,
        provider: str = "github",
        platform_connection_id: str | None = None,
    ) -> dict[str, Any]:
        """Relaunch one tenant-owned receipt; only the latest one-time state works."""

        if provider not in {"github", "azure_repos"}:
            raise ValueError("unsupported repository onboarding provider")

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                INSERT INTO connection_onboarding_workflow
                  (tenant_id, request_id, connection_id, platform_connection_id,
                   provider, management_source,
                   stage, status, return_state_sha256, expires_at)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 'platform',
                        'external_authorization', 'in_progress', %s,
                        now() + interval '30 minutes')
                ON CONFLICT (tenant_id, provider, request_id) DO UPDATE
                SET return_state_sha256 = EXCLUDED.return_state_sha256,
                    expires_at = EXCLUDED.expires_at, consumed_at = NULL,
                    stage = 'external_authorization', status = 'in_progress',
                    error_code = NULL, updated_at = now()
                WHERE connection_onboarding_workflow.connection_id
                      IS NOT DISTINCT FROM EXCLUDED.connection_id
                  AND connection_onboarding_workflow.platform_connection_id
                      IS NOT DISTINCT FROM EXCLUDED.platform_connection_id
                RETURNING *
                """,
                (
                    tenant_id,
                    request_id,
                    connection_id,
                    platform_connection_id,
                    provider,
                    return_state_sha256,
                ),
            ).fetchone()
        if row is None:
            raise ValueError("onboarding request belongs to another connection")
        return dict(row)

    def fail_connection_onboarding(
        self, tenant_id: str, workflow_id: str, *, return_state_sha256: str
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE connection_onboarding_workflow
                SET stage = 'attention_required', status = 'failed',
                    error_code = 'setup_unavailable', consumed_at = now(), updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid AND consumed_at IS NULL
                  AND return_state_sha256 = %s
                """,
                (tenant_id, workflow_id, return_state_sha256),
            )

    def consume_connection_onboarding_return(
        self, return_state_sha256: str, *, succeeded: bool
    ) -> dict[str, Any] | None:
        """The verified capability resolves the original tenant, never browser state."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                UPDATE connection_onboarding_workflow
                SET consumed_at = now(), updated_at = now(),
                    stage = CASE WHEN %s THEN 'select_repositories' ELSE 'attention_required' END,
                    status = CASE WHEN %s THEN 'returned' ELSE 'failed' END,
                    error_code = CASE WHEN %s THEN NULL ELSE 'authorization_failed' END
                WHERE return_state_sha256 = %s AND consumed_at IS NULL
                  AND expires_at > now() AND status = 'in_progress'
                RETURNING id
                """,
                (succeeded, succeeded, succeeded, return_state_sha256),
            ).fetchone()
        return None if row is None else dict(row)

    def get_connection_onboarding(self, tenant_id: str, workflow_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, provider, management_source, connection_id,
                       platform_connection_id, stage, status,
                       expires_at, created_at, updated_at, error_code
                FROM connection_onboarding_workflow
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, workflow_id),
            ).fetchone()
        return None if row is None else dict(row)

    def list_connection_onboarding(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT id, provider, management_source, connection_id,
                       platform_connection_id, stage, status,
                       expires_at, created_at, updated_at, error_code
                FROM connection_onboarding_workflow
                WHERE tenant_id = %s::uuid AND created_at > now() - interval '7 days'
                ORDER BY created_at DESC, id LIMIT 20
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_connections(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT c.id, c.provider, c.display_name, c.lifecycle_state, c.health_state,
                       c.credential_type, c.credential_reference,
                       c.declared_scopes, c.coverage_plan, c.configuration,
                       c.created_at, c.updated_at, c.last_validated_at,
                       latest.validation AS last_validation
                FROM provider_connection c
                LEFT JOIN LATERAL (
                    SELECT jsonb_build_object(
                        'id', v.id,
                        'started_at', v.started_at,
                        'completed_at', v.completed_at,
                        'health_state', v.health_state,
                        'credential_state', v.credential_state,
                        'account_id_observed', v.account_id_observed,
                        'results', v.results,
                        'summary', v.summary
                    ) AS validation
                    FROM connection_validation v
                    WHERE v.tenant_id = c.tenant_id AND v.connection_id = c.id
                    ORDER BY v.completed_at DESC
                    LIMIT 1
                ) latest ON true
                WHERE c.tenant_id = %s::uuid
                ORDER BY c.lifecycle_state, c.display_name, c.id
                """,
                (tenant_id,),
            ).fetchall()
        return [_connection_response(row) for row in rows]

    def list_connection_summaries(
        self, tenant_id: str, *, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return a bounded, tenant-scoped view with no setup or credential data."""

        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError("invalid connection summary page")
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT id, provider, display_name, lifecycle_state, health_state,
                       declared_scopes, created_at, updated_at, last_validated_at
                FROM provider_connection
                WHERE tenant_id = %s::uuid
                ORDER BY id
                LIMIT %s OFFSET %s
                """,
                (tenant_id, limit + 1, offset),
            ).fetchall()
        return [dict(row) for row in rows[:limit]], len(rows) > limit

    def get_connection_summary(self, tenant_id: str, connection_id: str) -> dict[str, Any] | None:
        """Select only the non-sensitive connection fields exposed to capabilities."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, provider, display_name, lifecycle_state, health_state,
                       declared_scopes, created_at, updated_at, last_validated_at
                FROM provider_connection
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, connection_id),
            ).fetchone()
        return None if row is None else dict(row)

    def list_healthy_connection_ids(
        self, tenant_id: str, *, provider: str, limit: int = 50
    ) -> list[str]:
        """Return a bounded tenant-scoped dependency target set for worker orchestration."""

        if not 1 <= limit <= 100:
            raise ValueError("connection dependency limit must be between 1 and 100")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id
                FROM provider_connection
                WHERE tenant_id = %s::uuid AND provider = %s
                  AND lifecycle_state = 'active' AND health_state = 'healthy'
                ORDER BY id
                LIMIT %s
                """,
                (tenant_id, provider, limit + 1),
            ).fetchall()
        if len(rows) > limit:
            raise RuntimeError("connection dependency boundary exceeds the configured limit")
        return [str(row[0]) for row in rows]

    def list_active_connection_refs(self, *, limit: int = 100) -> list[dict[str, str]]:
        """Return a bounded, identifier-only set for operator maintenance functions."""

        if not 1 <= limit <= 500:
            raise ValueError("connection maintenance limit must be between 1 and 500")
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT tenant_id, id AS connection_id, provider, health_state
                FROM provider_connection
                WHERE lifecycle_state = 'active'
                ORDER BY tenant_id, id
                LIMIT %s
                """,
                (limit + 1,),
            ).fetchall()
        if len(rows) > limit:
            raise RuntimeError("active connection set exceeds the maintenance limit")
        return [
            {
                "tenant_id": str(row["tenant_id"]),
                "connection_id": str(row["connection_id"]),
                "provider": str(row["provider"]),
                "health_state": str(row["health_state"]),
            }
            for row in rows
        ]

    def get_connection(self, tenant_id: str, connection_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT c.id, c.provider, c.display_name, c.lifecycle_state, c.health_state,
                       c.credential_type, c.credential_reference,
                       c.declared_scopes, c.coverage_plan, c.configuration,
                       c.created_at, c.updated_at, c.last_validated_at,
                       latest.validation AS last_validation
                FROM provider_connection c
                LEFT JOIN LATERAL (
                    SELECT jsonb_build_object(
                        'id', v.id,
                        'started_at', v.started_at,
                        'completed_at', v.completed_at,
                        'health_state', v.health_state,
                        'credential_state', v.credential_state,
                        'account_id_observed', v.account_id_observed,
                        'results', v.results,
                        'summary', v.summary
                    ) AS validation
                    FROM connection_validation v
                    WHERE v.tenant_id = c.tenant_id AND v.connection_id = c.id
                    ORDER BY v.completed_at DESC
                    LIMIT 1
                ) latest ON true
                WHERE c.tenant_id = %s::uuid AND c.id = %s::uuid
                """,
                (tenant_id, connection_id),
            ).fetchone()
        return None if row is None else _connection_response(row)

    def get_connection_validation_target(
        self, tenant_id: str, connection_id: str
    ) -> dict[str, Any] | None:
        """Return internal validation material; callers must never serialize this row."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT c.id, c.provider, c.display_name, c.lifecycle_state,
                       c.credential_type, c.credential_reference, c.declared_scopes,
                       c.coverage_plan, c.configuration,
                       tenant.clerk_organization_id
                FROM provider_connection AS c
                LEFT JOIN denali_tenant AS tenant ON tenant.id = c.tenant_id
                WHERE c.tenant_id = %s::uuid AND c.id = %s::uuid
                """,
                (tenant_id, connection_id),
            ).fetchone()
        if row is None:
            return None
        # The scoped database read is closed before any optional Clerk lookup.
        # Native identifiers may move to Clerk; lifecycle, scopes and jobs do not.
        from denali.integrations.native_connection_settings import (
            resolve_native_connection_settings,
        )

        return resolve_native_connection_settings(tenant_id, dict(row))

    def _publish_native_identifier_write(self, tenant_id: str, connection_id: str) -> None:
        from denali.integrations.native_connection_settings_publisher import (
            publish_after_native_identifier_write,
        )

        publish_after_native_identifier_write(tenant_id, connection_id, self._dsn)

    def record_connection_validation(
        self,
        tenant_id: str,
        connection_id: str,
        validation: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                exists = connection.execute(
                    """
                    SELECT 1 FROM provider_connection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    FOR UPDATE
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
                if exists is None:
                    return None
                connection.execute(
                    """
                    INSERT INTO connection_validation
                      (tenant_id, connection_id, started_at, completed_at, health_state,
                       credential_state, account_id_observed, results, summary)
                    VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s::jsonb, %s)
                    """,
                    (
                        tenant_id,
                        connection_id,
                        validation["started_at"],
                        validation["completed_at"],
                        validation["health_state"],
                        validation["credential_state"],
                        validation.get("account_id_observed"),
                        json.dumps(validation["results"]),
                        validation["summary"],
                    ),
                )
                connection.execute(
                    """
                    UPDATE provider_connection
                    SET health_state = %s, last_validated_at = %s, updated_at = %s
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (
                        validation["health_state"],
                        validation["completed_at"],
                        validation["completed_at"],
                        tenant_id,
                        connection_id,
                    ),
                )
        return self.get_connection(tenant_id, connection_id)

    def record_connection_launch(
        self,
        tenant_id: str,
        connection_id: str,
        launch: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Record launch intent without retaining the S3 URL, object key, or external ID."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET configuration = jsonb_set(
                        configuration,
                        '{onboarding}',
                        %s::jsonb,
                        true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                RETURNING id
                """,
                (json.dumps(launch), tenant_id, connection_id),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_connection_setup_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        setup_token_sha256: str,
    ) -> dict[str, Any] | None:
        """Record Azure setup and only the hash of its one-time capability."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = jsonb_set(
                        credential_reference - 'consent_state_sha256',
                        '{setup_token_sha256}',
                        to_jsonb(%s::text),
                        true
                    ),
                    configuration = jsonb_set(
                        configuration,
                        '{onboarding}',
                        %s::jsonb,
                        true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'azure' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (
                    setup_token_sha256,
                    json.dumps(launch),
                    tenant_id,
                    connection_id,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def complete_azure_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_setup_token_sha256: str,
        service_principal_id: str,
        subscriptions: list[dict[str, str]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Bind the selected subscriptions and consume the setup completion capability."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = jsonb_set(
                        credential_reference - 'setup_token_sha256',
                        '{service_principal_id}',
                        to_jsonb(%s::text),
                        true
                    ),
                    configuration = jsonb_set(
                        jsonb_set(
                            configuration,
                            '{subscriptions}',
                            %s::jsonb,
                            true
                        ),
                        '{onboarding,completed_at}',
                        to_jsonb(%s::text),
                        true
                    ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'azure' AND lifecycle_state = 'active'
                  AND credential_reference->>'setup_token_sha256' = %s
                RETURNING id
                """,
                (
                    service_principal_id,
                    json.dumps(subscriptions),
                    completed_at.isoformat(),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                    expected_setup_token_sha256,
                ),
            ).fetchone()
        if row is not None:
            self._publish_native_identifier_write(tenant_id, connection_id)
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_entra_consent_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        state_sha256: str,
    ) -> dict[str, Any] | None:
        """Record only the hash and expiry for one tenant-admin consent launch."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = jsonb_set(
                        credential_reference,
                        '{consent_state_sha256}',
                        to_jsonb(%s::text),
                        true
                    ),
                    configuration = jsonb_set(
                        configuration, '{onboarding}', %s::jsonb, true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'entra' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (state_sha256, json.dumps(launch), tenant_id, connection_id),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def fail_entra_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        failed_at: datetime,
    ) -> bool:
        """Consume a rejected or failed consent state without persisting provider error text."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = credential_reference - 'consent_state_sha256',
                    configuration = jsonb_set(
                        jsonb_set(configuration, '{onboarding,status}', '"failed"'::jsonb, true),
                        '{onboarding,failed_at}', to_jsonb(%s::text), true
                    ),
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'entra' AND lifecycle_state = 'active'
                  AND credential_reference->>'consent_state_sha256' = %s
                RETURNING id
                """,
                (
                    failed_at.isoformat(),
                    failed_at,
                    tenant_id,
                    connection_id,
                    expected_state_sha256,
                ),
            ).fetchone()
        return row is not None

    def complete_entra_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        entra_tenant_id: str,
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Bind the verified Entra tenant and atomically consume one-time consent state."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = credential_reference - 'consent_state_sha256',
                    configuration = jsonb_set(
                        jsonb_set(
                            jsonb_set(
                                configuration,
                                '{tenant_id}', to_jsonb(%s::text), true
                            ),
                            '{onboarding,status}', '"completed"'::jsonb, true
                        ),
                        '{onboarding,completed_at}', to_jsonb(%s::text), true
                    ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'entra' AND lifecycle_state = 'active'
                  AND configuration->>'tenant_id' = %s
                  AND credential_reference->>'consent_state_sha256' = %s
                RETURNING id
                """,
                (
                    entra_tenant_id,
                    completed_at.isoformat(),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                    entra_tenant_id,
                    expected_state_sha256,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def complete_google_workspace_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Record admin authorization intent; validation proves delegation independently."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET configuration = jsonb_set(
                        jsonb_set(
                            configuration,
                            '{onboarding,status}', '"completed"'::jsonb, true
                        ),
                        '{onboarding,completed_at}', to_jsonb(%s::text), true
                    ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'google_workspace' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (
                    completed_at.isoformat(),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_gcp_connection_setup_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        setup_token_sha256: str,
    ) -> dict[str, Any] | None:
        """Record a GCP setup artifact and only the completion-token hash."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = jsonb_set(
                        credential_reference,
                        '{setup_token_sha256}',
                        to_jsonb(%s::text),
                        true
                    ),
                    configuration = jsonb_set(
                        configuration,
                        '{onboarding}',
                        %s::jsonb,
                        true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'gcp' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (
                    setup_token_sha256,
                    json.dumps(launch),
                    tenant_id,
                    connection_id,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def complete_gcp_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_setup_token_sha256: str,
        projects: list[dict[str, str]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Bind selected GCP projects and consume the setup completion capability."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = credential_reference - 'setup_token_sha256',
                    configuration = jsonb_set(
                        jsonb_set(
                            configuration,
                            '{projects}',
                            %s::jsonb,
                            true
                        ),
                        '{onboarding,completed_at}',
                        to_jsonb(%s::text),
                        true
                    ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'gcp' AND lifecycle_state = 'active'
                  AND credential_reference->>'setup_token_sha256' = %s
                RETURNING id
                """,
                (
                    json.dumps(projects),
                    completed_at.isoformat(),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                    expected_setup_token_sha256,
                ),
            ).fetchone()
        if row is not None:
            self._publish_native_identifier_write(tenant_id, connection_id)
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_github_install_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        state_sha256: str,
    ) -> dict[str, Any] | None:
        """Record only the hash of the one-time GitHub installation state."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference = jsonb_set(
                        credential_reference,
                        '{install_state_sha256}',
                        to_jsonb(%s::text),
                        true
                    ),
                    configuration = jsonb_set(
                        configuration, '{onboarding}', %s::jsonb, true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'github' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (state_sha256, json.dumps(launch), tenant_id, connection_id),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_github_install_return(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_install_state_sha256: str,
        installation_id: int,
        oauth: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Consume install state and stage short-lived OAuth/PKCE verifier state."""

        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference =
                      jsonb_set(
                        jsonb_set(
                          jsonb_set(
                            credential_reference - 'install_state_sha256',
                            '{installation_id}', to_jsonb(%s::bigint), true
                          ),
                          '{oauth_state_sha256}', to_jsonb(%s::text), true
                        ),
                        '{pkce_verifier}', to_jsonb(%s::text), true
                      ),
                    configuration = jsonb_set(
                      jsonb_set(
                        configuration,
                        '{onboarding,installation_id}', to_jsonb(%s::bigint), true
                      ),
                      '{onboarding,oauth_expires_at}', to_jsonb(%s::text), true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'github' AND lifecycle_state = 'active'
                  AND credential_reference->>'install_state_sha256' = %s
                RETURNING id
                """,
                (
                    installation_id,
                    oauth["state_sha256"],
                    oauth["pkce_verifier"],
                    installation_id,
                    oauth["expires_at"],
                    tenant_id,
                    connection_id,
                    expected_install_state_sha256,
                ),
            ).fetchone()
        if row is not None:
            self._publish_native_identifier_write(tenant_id, connection_id)
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def complete_github_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_oauth_state_sha256: str,
        installation: dict[str, Any],
        installer: dict[str, Any],
        repositories: list[dict[str, Any]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Bind verified installation repositories and discard transient user auth state."""

        configuration_patch = {
            "account_id": installation["account_id"],
            "account_login": installation["account_login"],
            "account_type": installation["account_type"],
            "installation_repository_selection": installation["repository_selection"],
            "repositories": repositories,
            "installer": installer,
        }
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference =
                      credential_reference - 'oauth_state_sha256' - 'pkce_verifier',
                    configuration =
                      jsonb_set(
                        configuration || %s::jsonb,
                        '{onboarding,completed_at}', to_jsonb(%s::text), true
                      ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'github' AND lifecycle_state = 'active'
                  AND credential_reference->>'oauth_state_sha256' = %s
                RETURNING id
                """,
                (
                    json.dumps(configuration_patch),
                    completed_at.isoformat(),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                    expected_oauth_state_sha256,
                ),
            ).fetchone()
        if row is not None:
            self._publish_native_identifier_write(tenant_id, connection_id)
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def record_azure_repos_oauth_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        oauth: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Replace any stale Azure Repos setup state with one bounded OAuth launch."""

        onboarding = {
            "method": "azure_repos_entra_oauth",
            "status": "authorizing",
            "created_at": oauth["created_at"],
            "oauth_expires_at": oauth["expires_at"],
        }
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference =
                      jsonb_set(
                        jsonb_set(
                          credential_reference - 'oauth_state_sha256' - 'pkce_verifier',
                          '{oauth_state_sha256}', to_jsonb(%s::text), true
                        ),
                        '{pkce_verifier}', to_jsonb(%s::text), true
                      ),
                    configuration =
                      jsonb_set(
                        configuration - 'repository_candidates' - 'selection_expires_at',
                        '{onboarding}', %s::jsonb, true
                      ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'azure_repos' AND lifecycle_state = 'active'
                RETURNING id
                """,
                (
                    oauth["state_sha256"],
                    oauth["pkce_verifier"],
                    json.dumps(onboarding),
                    tenant_id,
                    connection_id,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def stage_azure_repos_repository_selection(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        repositories: list[dict[str, Any]],
        authorized_at: datetime,
        expires_at: datetime,
    ) -> dict[str, Any] | None:
        """Consume OAuth state, discard PKCE material, and stage bounded public metadata."""

        onboarding = {
            "method": "azure_repos_entra_oauth",
            "status": "selection_pending",
            "authorized_at": authorized_at.isoformat(),
            "selection_expires_at": expires_at.isoformat(),
        }
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET credential_reference =
                      credential_reference - 'oauth_state_sha256' - 'pkce_verifier',
                    configuration =
                      jsonb_set(
                        jsonb_set(configuration, '{repository_candidates}', %s::jsonb, true),
                        '{onboarding}', %s::jsonb, true
                      ),
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'azure_repos' AND lifecycle_state = 'active'
                  AND credential_reference->>'oauth_state_sha256' = %s
                RETURNING id
                """,
                (
                    json.dumps(repositories),
                    json.dumps(onboarding),
                    authorized_at,
                    tenant_id,
                    connection_id,
                    expected_state_sha256,
                ),
            ).fetchone()
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def complete_azure_repos_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        repositories: list[dict[str, Any]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None:
        """Persist exact app-verified repository UUIDs and clear candidate metadata."""

        onboarding = {
            "method": "azure_repos_entra_oauth",
            "status": "completed",
            "completed_at": completed_at.isoformat(),
        }
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE provider_connection
                SET configuration =
                      jsonb_set(
                        jsonb_set(
                          configuration - 'repository_candidates',
                          '{repositories}', %s::jsonb, true
                        ),
                        '{onboarding}', %s::jsonb, true
                      ),
                    coverage_plan = %s::jsonb,
                    health_state = 'unknown',
                    updated_at = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                  AND provider = 'azure_repos' AND lifecycle_state = 'active'
                  AND configuration->'onboarding'->>'status' = 'selection_pending'
                RETURNING id
                """,
                (
                    json.dumps(repositories),
                    json.dumps(onboarding),
                    json.dumps(coverage_plan),
                    completed_at,
                    tenant_id,
                    connection_id,
                ),
            ).fetchone()
        if row is not None:
            self._publish_native_identifier_write(tenant_id, connection_id)
        return None if row is None else self.get_connection(tenant_id, connection_id)

    def disable_connection(self, tenant_id: str, connection_id: str) -> dict[str, Any] | None:
        """Serialize disable with every durable queue using the connection row lock."""

        with self._connect() as connection:
            with connection.transaction():
                target = connection.execute(
                    """
                    SELECT id FROM provider_connection
                    WHERE tenant_id = %s::uuid AND id = %s::uuid FOR UPDATE
                    """,
                    (tenant_id, connection_id),
                ).fetchone()
                if target is None:
                    return None
                # A separate statement after acquiring the lock sees a queue
                # transaction that committed while disable waited for its lock.
                busy = connection.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM connection_validation_job
                        WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                          AND state IN ('queued', 'running')
                    ) OR EXISTS (
                        SELECT 1 FROM connection_collection_job
                        WHERE tenant_id = %s::uuid AND connection_id = %s::uuid
                          AND state IN ('queued', 'running')
                    )
                    """,
                    (tenant_id, connection_id, tenant_id, connection_id),
                ).fetchone()
                if busy is not None and busy[0]:
                    return None
                connection.execute(
                    """
                    UPDATE provider_connection
                    SET lifecycle_state = 'disabled', health_state = 'disabled', updated_at = now()
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (tenant_id, connection_id),
                )
        return self.get_connection(tenant_id, connection_id)

    def delete_connection(self, tenant_id: str, connection_id: str) -> str:
        """Delete only disabled configuration; collected evidence remains untouched."""

        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT lifecycle_state FROM provider_connection
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                FOR UPDATE
                """,
                (tenant_id, connection_id),
            ).fetchone()
            if row is None:
                return "not_found"
            if row["lifecycle_state"] != "disabled":
                return "active"
            connection.execute(
                """
                DELETE FROM provider_connection
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (tenant_id, connection_id),
            )
        return "deleted"

    def list_assets(
        self,
        tenant_id: str,
        *,
        kind: str | None = None,
        kinds: tuple[str, ...] | None = None,
        lifecycle: str = "active",
        governance: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        query = f"""
        SELECT a.id, a.kind, a.natural_key, a.governance_status, a.lifecycle_state,
               a.owner, a.first_seen_at, a.last_seen_at, a.last_changed_at,
               winner.display_name, winner.attributes, winner.assertion_type,
               winner.confidence, winner.connector_id, winner.connection_id
        FROM asset a
        LEFT JOIN LATERAL (
            SELECT aa.display_name, aa.attributes, aa.assertion_type, aa.confidence,
                   aa.connector_id, aa.connection_id
            FROM asset_assertion aa
            WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
              AND aa.withdrawn_at IS NULL
            ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC,
                     aa.connector_id, aa.connection_id
            LIMIT 1
        ) winner ON true
        WHERE a.tenant_id = %s::uuid
          AND (%s::text IS NULL OR a.kind = %s::text)
          AND (%s::text[] IS NULL OR a.kind = ANY(%s::text[]))
          AND (%s::text IS NULL OR a.lifecycle_state = %s::text)
          AND (%s::text IS NULL OR a.governance_status = %s::text)
          AND (
            %s::text IS NULL
            OR POSITION(
              lower(%s::text)
              IN lower(concat_ws(
                ' ', winner.display_name, a.natural_key, a.kind,
                winner.attributes #>> '{{component,ecosystem}}',
                winner.attributes #>> '{{component,purl}}',
                winner.attributes #>> '{{component,target,natural_key}}'
              ))
            ) > 0
          )
        ORDER BY COALESCE(winner.display_name, a.natural_key), a.kind, a.natural_key
        LIMIT %s OFFSET %s
        """
        lifecycle_filter = lifecycle or None
        kinds_filter = list(kinds) if kinds else None
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                query,
                (
                    tenant_id,
                    kind,
                    kind,
                    kinds_filter,
                    kinds_filter,
                    lifecycle_filter,
                    lifecycle_filter,
                    governance,
                    governance,
                    search,
                    search,
                    limit,
                    offset,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def count_assets(
        self,
        tenant_id: str,
        *,
        kind: str | None = None,
        kinds: tuple[str, ...] | None = None,
        lifecycle: str = "active",
        governance: str | None = None,
        search: str | None = None,
    ) -> int:
        lifecycle_filter = lifecycle or None
        kinds_filter = list(kinds) if kinds else None
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                f"""
                SELECT count(*) AS count
                FROM asset a
                LEFT JOIN LATERAL (
                    SELECT aa.display_name, aa.attributes
                    FROM asset_assertion aa
                    WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                      AND aa.withdrawn_at IS NULL
                    ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC,
                             aa.connector_id, aa.connection_id
                    LIMIT 1
                ) winner ON true
                WHERE a.tenant_id = %s::uuid
                  AND (%s::text IS NULL OR a.kind = %s::text)
                  AND (%s::text[] IS NULL OR a.kind = ANY(%s::text[]))
                  AND (%s::text IS NULL OR a.lifecycle_state = %s::text)
                  AND (%s::text IS NULL OR a.governance_status = %s::text)
                  AND (
                    %s::text IS NULL
                    OR POSITION(
                      lower(%s::text)
                      IN lower(concat_ws(
                        ' ', winner.display_name, a.natural_key, a.kind,
                        winner.attributes #>> '{{component,ecosystem}}',
                        winner.attributes #>> '{{component,purl}}',
                        winner.attributes #>> '{{component,target,natural_key}}'
                      ))
                    ) > 0
                  )
                """,
                (
                    tenant_id,
                    kind,
                    kind,
                    kinds_filter,
                    kinds_filter,
                    lifecycle_filter,
                    lifecycle_filter,
                    governance,
                    governance,
                    search,
                    search,
                ),
            ).fetchone()
        return int(row["count"])

    def get_asset(self, tenant_id: str, asset_id: str) -> dict[str, Any] | None:
        with self._connect(row_factory=dict_row) as connection:
            asset = connection.execute(
                "SELECT * FROM asset WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant_id, asset_id),
            ).fetchone()
            if asset is None:
                return None
            assertions = connection.execute(
                """
                SELECT connector_id, connection_id, scope_key, coverage_plane,
                       assertion_type, confidence, display_name, attributes, evidence,
                       lifecycle_state, first_seen_at, last_seen_at, withdrawn_at
                FROM asset_assertion
                WHERE tenant_id = %s::uuid AND asset_id = %s::uuid
                ORDER BY withdrawn_at NULLS FIRST, last_seen_at DESC
                """,
                (tenant_id, asset_id),
            ).fetchall()
            relationships = connection.execute(
                """
                SELECT r.id, r.kind, r.category, r.assertion_type, r.confidence,
                       r.attributes, r.evidence, r.withdrawn_at,
                       s.id AS source_id, s.kind AS source_kind,
                       s.natural_key AS source_natural_key,
                       t.id AS target_id, t.kind AS target_kind,
                       t.natural_key AS target_natural_key
                FROM relationship_assertion r
                JOIN asset s ON s.tenant_id = r.tenant_id AND s.id = r.source_asset_id
                JOIN asset t ON t.tenant_id = r.tenant_id AND t.id = r.target_asset_id
                WHERE r.tenant_id = %s::uuid
                  AND (r.source_asset_id = %s::uuid OR r.target_asset_id = %s::uuid)
                ORDER BY r.withdrawn_at NULLS FIRST, r.kind, s.natural_key, t.natural_key
                """,
                (tenant_id, asset_id, asset_id),
            ).fetchall()
        result = dict(asset)
        result["assertions"] = [dict(row) for row in assertions]
        result["relationships"] = [dict(row) for row in relationships]
        return result

    def summary(self, tenant_id: str) -> dict[str, Any]:
        with self._connect(row_factory=dict_row) as connection:
            by_kind = connection.execute(
                """
                SELECT kind, count(*) AS count
                FROM asset
                WHERE tenant_id = %s::uuid AND lifecycle_state = 'active'
                GROUP BY kind ORDER BY kind
                """,
                (tenant_id,),
            ).fetchall()
            governance = connection.execute(
                """
                SELECT governance_status, count(*) AS count
                FROM asset
                WHERE tenant_id = %s::uuid AND lifecycle_state = 'active'
                GROUP BY governance_status ORDER BY governance_status
                """,
                (tenant_id,),
            ).fetchall()
        return {
            "total": sum(row["count"] for row in by_kind),
            "by_kind": {row["kind"]: row["count"] for row in by_kind},
            "by_governance": {row["governance_status"]: row["count"] for row in governance},
        }

    def latest_coverage(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect(row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT ON (connector_id, connection_id, plane, scope)
                       connector_id, connection_id, plane, scope, state, detail,
                       run_id, collected_at
                FROM collection_coverage
                WHERE tenant_id = %s::uuid
                ORDER BY connector_id, connection_id, plane, scope, collected_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_governance(
        self,
        tenant_id: str,
        asset_id: str,
        *,
        status: str,
        owner: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any] | None:
        if status not in {"approved", "unreviewed", "unwanted"}:
            raise ValueError("unsupported governance status")
        with self._connect(row_factory=dict_row) as connection:
            row = connection.execute(
                """
                UPDATE asset
                SET governance_status = %s, owner = %s, notes = %s
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                RETURNING id, governance_status, owner, notes
                """,
                (status, owner, notes, tenant_id, asset_id),
            ).fetchone()
        return None if row is None else dict(row)

    def set_governance_idempotent(
        self,
        tenant_id: str,
        asset_id: str,
        *,
        status: str,
        owner: str | None,
        notes: str | None,
        actor: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        """Apply one tenant-scoped gateway action and record its immutable audit result."""

        if status not in {"approved", "unreviewed", "unwanted"}:
            raise ValueError("unsupported governance status")
        request_hash = hashlib.sha256(
            json.dumps(
                [actor, asset_id, status, owner, notes],
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        with self._connect(row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"denali-gateway-governance:{tenant_id}:{idempotency_key}",),
                )
                previous = connection.execute(
                    """
                    SELECT request_hash, result FROM gateway_governance_action
                    WHERE tenant_id = %s::uuid AND idempotency_key = %s
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if previous is not None:
                    if previous["request_hash"] != request_hash:
                        raise ValueError("idempotency key was already used for another action")
                    return dict(previous["result"])
                row = connection.execute(
                    """
                    UPDATE asset SET governance_status = %s, owner = %s, notes = %s
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    RETURNING id, governance_status, owner, notes
                    """,
                    (status, owner, notes, tenant_id, asset_id),
                ).fetchone()
                if row is None:
                    return None
                result = json.loads(json.dumps(dict(row), default=str))
                connection.execute(
                    """
                    INSERT INTO gateway_governance_action
                        (tenant_id, idempotency_key, request_hash, actor_user_id, asset_id, result)
                    VALUES (%s::uuid, %s, %s, %s, %s::uuid, %s::jsonb)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        request_hash,
                        actor,
                        asset_id,
                        json.dumps(result),
                    ),
                )
                return result

    @staticmethod
    def _detection_coverage_state(
        connection, tenant_id: str, planes: tuple[str, ...]
    ) -> CoverageState:
        rows = connection.execute(
            """
            WITH latest AS (
              SELECT DISTINCT ON (connector_id, connection_id, plane, scope)
                     plane, state
              FROM collection_coverage
              WHERE tenant_id = %s::uuid AND plane = ANY(%s::text[])
              ORDER BY connector_id, connection_id, plane, scope, collected_at DESC
            )
            SELECT plane, array_agg(state ORDER BY state) AS states
            FROM latest GROUP BY plane
            """,
            (tenant_id, list(planes)),
        ).fetchall()
        states_by_plane = {row["plane"]: set(row["states"]) for row in rows}
        if any(plane not in states_by_plane for plane in planes):
            return CoverageState.UNKNOWN
        states = set().union(*(states_by_plane[plane] for plane in planes))
        if states == {CoverageState.COMPLETE.value}:
            return CoverageState.COMPLETE
        if states and states <= {CoverageState.FAILED.value}:
            return CoverageState.FAILED
        if states and states <= {CoverageState.NOT_SUPPORTED.value}:
            return CoverageState.NOT_SUPPORTED
        if CoverageState.FAILED.value in states or CoverageState.PARTIAL.value in states:
            return CoverageState.PARTIAL
        return CoverageState.UNKNOWN

    @staticmethod
    def _detection_any_coverage_state(
        connection, tenant_id: str, planes: tuple[str, ...]
    ) -> CoverageState:
        """Aggregate alternative telemetry planes without requiring every provider."""

        row = connection.execute(
            """
            WITH latest AS (
              SELECT DISTINCT ON (connector_id, connection_id, plane, scope)
                     state
              FROM collection_coverage
              WHERE tenant_id = %s::uuid AND plane = ANY(%s::text[])
              ORDER BY connector_id, connection_id, plane, scope, collected_at DESC
            )
            SELECT array_agg(state ORDER BY state) AS states FROM latest
            """,
            (tenant_id, list(planes)),
        ).fetchone()
        states = set(row["states"] or []) if row is not None else set()
        if states == {CoverageState.COMPLETE.value}:
            return CoverageState.COMPLETE
        if states and states <= {CoverageState.FAILED.value}:
            return CoverageState.FAILED
        if states and states <= {CoverageState.NOT_SUPPORTED.value}:
            return CoverageState.NOT_SUPPORTED
        if CoverageState.FAILED.value in states or CoverageState.PARTIAL.value in states:
            return CoverageState.PARTIAL
        return CoverageState.UNKNOWN

    @staticmethod
    def _partial_if_complete(state: CoverageState) -> CoverageState:
        return CoverageState.PARTIAL if state is CoverageState.COMPLETE else state

    @classmethod
    def _cross_signal_issue_coverage_state(cls, connection, tenant_id: str) -> CoverageState:
        """Combine sign-in collection coverage with consent-rule evaluation coverage."""

        sign_in_state = cls._detection_coverage_state(connection, tenant_id, ("entra_ai_signins",))
        row = connection.execute(
            """
            SELECT state
            FROM runtime_detection_rule_evaluation
            WHERE tenant_id = %s::uuid
              AND rule_uid = 'DENALI-RUNTIME-ENTRA-CONSENT-001'
            """,
            (tenant_id,),
        ).fetchone()
        consent_state = CoverageState.UNKNOWN if row is None else CoverageState(row["state"])
        states = {sign_in_state, consent_state}
        if states == {CoverageState.COMPLETE}:
            return CoverageState.COMPLETE
        if states == {CoverageState.FAILED}:
            return CoverageState.FAILED
        if states == {CoverageState.NOT_SUPPORTED}:
            return CoverageState.NOT_SUPPORTED
        if CoverageState.FAILED in states or CoverageState.PARTIAL in states:
            return CoverageState.PARTIAL
        return CoverageState.UNKNOWN

    @staticmethod
    def _load_correlation_runtime_detections(
        connection, tenant_id: str
    ) -> tuple[CorrelationRuntimeDetection, ...]:
        rows = connection.execute(
            """
            SELECT id, rule_uid, title, severity, state, confidence,
                   first_seen_at, last_seen_at, attributes
            FROM runtime_detection
            WHERE tenant_id = %s::uuid
            ORDER BY last_seen_at, id
            """,
            (tenant_id,),
        ).fetchall()
        activity_rows = connection.execute(
            """
            SELECT link.detection_id, link.activity_id
            FROM runtime_detection_activity link
            JOIN runtime_detection detection
              ON detection.tenant_id = link.tenant_id AND detection.id = link.detection_id
            JOIN activity_event event
              ON event.tenant_id = link.tenant_id AND event.id = link.activity_id
            WHERE link.tenant_id = %s::uuid
            ORDER BY link.detection_id, link.activity_id
            """,
            (tenant_id,),
        ).fetchall()
        asset_rows = connection.execute(
            """
            SELECT link.detection_id, link.asset_id
            FROM runtime_detection_asset link
            JOIN runtime_detection detection
              ON detection.tenant_id = link.tenant_id AND detection.id = link.detection_id
            JOIN asset ON asset.tenant_id = link.tenant_id AND asset.id = link.asset_id
            WHERE link.tenant_id = %s::uuid
            ORDER BY link.detection_id, link.asset_id
            """,
            (tenant_id,),
        ).fetchall()
        activity_ids: dict[str, list[str]] = {}
        for row in activity_rows:
            activity_ids.setdefault(str(row["detection_id"]), []).append(str(row["activity_id"]))
        asset_ids: dict[str, list[str]] = {}
        for row in asset_rows:
            asset_ids.setdefault(str(row["detection_id"]), []).append(str(row["asset_id"]))
        return tuple(
            CorrelationRuntimeDetection(
                id=str(row["id"]),
                rule_uid=row["rule_uid"],
                title=row["title"],
                severity=FindingSeverity(row["severity"]),
                state=row["state"],
                confidence=row["confidence"],
                first_seen_at=row["first_seen_at"],
                last_seen_at=row["last_seen_at"],
                activity_ids=tuple(activity_ids.get(str(row["id"]), ())),
                asset_ids=tuple(asset_ids.get(str(row["id"]), ())),
                attributes=dict(row["attributes"]),
            )
            for row in rows
        )

    @staticmethod
    def _load_detection_snapshot(connection, tenant_id: str) -> DetectionSnapshot:
        asset_rows = connection.execute(
            f"""
            SELECT asset.id, asset.kind, asset.natural_key, asset.governance_status,
                   asset.lifecycle_state, winner.display_name,
                   winner.attributes || jsonb_build_object(
                       '_denali_declared', EXISTS (
                           SELECT 1 FROM asset_assertion declared
                           WHERE declared.tenant_id = asset.tenant_id
                             AND declared.asset_id = asset.id
                             AND declared.assertion_type = 'declared'
                             AND declared.withdrawn_at IS NULL
                       )
                   ) AS attributes
            FROM asset
            JOIN LATERAL (
                SELECT aa.display_name, aa.attributes
                FROM asset_assertion aa
                WHERE aa.tenant_id = asset.tenant_id
                  AND aa.asset_id = asset.id
                  AND aa.withdrawn_at IS NULL
                ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC,
                         aa.connector_id, aa.connection_id
                LIMIT 1
            ) winner ON true
            WHERE asset.tenant_id = %s::uuid AND asset.lifecycle_state = 'active'
            ORDER BY asset.id
            LIMIT %s
            """,
            (tenant_id, _MAX_DETECTION_ASSETS + 1),
        ).fetchall()
        activity_rows = connection.execute(
            """
            SELECT id, category, outcome, title, occurred_at, provider,
                   connection_id, session_key, session_uid, trace_uid,
                   span_uid, parent_span_uid,
                   attributes, evidence
            FROM activity_event
            WHERE tenant_id = %s::uuid
              AND category IN (
                  'ai_app_sign_in', 'admin_change', 'agent_invocation',
                  'model_invocation', 'tool_invocation', 'retrieval',
                  'data_access', 'other'
              )
              AND attributes->>'fixture' IS DISTINCT FROM 'true'
            ORDER BY occurred_at DESC, id DESC
            LIMIT %s
            """,
            (tenant_id, _MAX_DETECTION_ACTIVITIES + 1),
        ).fetchall()
        assets_truncated = len(asset_rows) > _MAX_DETECTION_ASSETS
        activities_truncated = len(activity_rows) > _MAX_DETECTION_ACTIVITIES
        asset_rows = asset_rows[:_MAX_DETECTION_ASSETS]
        activity_rows = list(reversed(activity_rows[:_MAX_DETECTION_ACTIVITIES]))
        activity_ids = [str(row["id"]) for row in activity_rows]
        entity_rows = connection.execute(
            """
            SELECT entity.activity_id, entity.role, entity.external_uid,
                   entity.display_name, entity.asset_id
            FROM activity_entity entity
            JOIN activity_event event
              ON event.tenant_id = entity.tenant_id AND event.id = entity.activity_id
            WHERE entity.tenant_id = %s::uuid
              AND event.category IN (
                  'ai_app_sign_in', 'admin_change', 'agent_invocation',
                  'model_invocation', 'tool_invocation', 'retrieval',
                  'data_access', 'other'
              )
              AND event.attributes->>'fixture' IS DISTINCT FROM 'true'
              AND entity.activity_id = ANY(%s::uuid[])
            ORDER BY entity.activity_id, entity.position
            """,
            (tenant_id, activity_ids),
        ).fetchall()
        entities: dict[str, list[DetectionActivityEntity]] = {}
        for row in entity_rows:
            entities.setdefault(str(row["activity_id"]), []).append(
                DetectionActivityEntity(
                    role=row["role"],
                    external_uid=row["external_uid"],
                    display_name=row["display_name"],
                    asset_id=str(row["asset_id"]) if row["asset_id"] else None,
                )
            )
        return DetectionSnapshot(
            activities=tuple(
                DetectionActivity(
                    id=str(row["id"]),
                    category=row["category"],
                    outcome=row["outcome"],
                    title=row["title"],
                    occurred_at=row["occurred_at"],
                    provider=row["provider"],
                    connection_id=row["connection_id"],
                    session_key=row["session_key"],
                    session_uid=row["session_uid"],
                    trace_uid=row["trace_uid"],
                    span_uid=row["span_uid"],
                    parent_span_uid=row["parent_span_uid"],
                    attributes=dict(row["attributes"]),
                    evidence=dict(row["evidence"]),
                    entities=tuple(entities.get(str(row["id"]), ())),
                )
                for row in activity_rows
            ),
            assets=tuple(
                DetectionAsset(
                    id=str(row["id"]),
                    kind=row["kind"],
                    natural_key=row["natural_key"],
                    display_name=row["display_name"],
                    governance_status=row["governance_status"],
                    lifecycle_state=row["lifecycle_state"],
                    attributes=dict(row["attributes"]),
                )
                for row in asset_rows
            ),
            truncated=assets_truncated or activities_truncated,
        )

    @staticmethod
    def _upsert_runtime_detection(
        connection,
        tenant_id: str,
        candidate: RuntimeDetectionCandidate,
        evaluation: RuntimeDetectionEvaluation,
    ) -> str:
        row = connection.execute(
            """
            INSERT INTO runtime_detection
              (tenant_id, correlation_key, rule_uid, title, description, risk,
               investigation_guidance, severity, state, confidence, attributes,
               resolution_reason, first_seen_at, last_seen_at, last_changed_at,
               last_evaluated_at)
            VALUES
              (%s::uuid, %s, %s, %s, %s, %s, %s, %s, 'open', %s, %s::jsonb,
               NULL, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, correlation_key)
            DO UPDATE SET
              last_changed_at = CASE WHEN
                (runtime_detection.rule_uid, runtime_detection.title,
                 runtime_detection.description, runtime_detection.risk,
                 runtime_detection.investigation_guidance, runtime_detection.severity,
                 runtime_detection.state, runtime_detection.confidence,
                 runtime_detection.attributes)
                IS DISTINCT FROM
                (EXCLUDED.rule_uid, EXCLUDED.title, EXCLUDED.description, EXCLUDED.risk,
                 EXCLUDED.investigation_guidance, EXCLUDED.severity, EXCLUDED.state,
                 EXCLUDED.confidence, EXCLUDED.attributes)
                THEN EXCLUDED.last_seen_at ELSE runtime_detection.last_changed_at END,
              rule_uid = EXCLUDED.rule_uid,
              title = EXCLUDED.title,
              description = EXCLUDED.description,
              risk = EXCLUDED.risk,
              investigation_guidance = EXCLUDED.investigation_guidance,
              severity = EXCLUDED.severity,
              state = 'open',
              confidence = EXCLUDED.confidence,
              attributes = EXCLUDED.attributes,
              resolution_reason = NULL,
              first_seen_at = LEAST(runtime_detection.first_seen_at, EXCLUDED.first_seen_at),
              last_seen_at = GREATEST(runtime_detection.last_seen_at, EXCLUDED.last_seen_at),
              last_evaluated_at = EXCLUDED.last_evaluated_at
            RETURNING id
            """,
            (
                tenant_id,
                candidate.correlation_key,
                candidate.rule_uid,
                candidate.title,
                candidate.description,
                candidate.risk,
                candidate.investigation_guidance,
                candidate.severity.value,
                candidate.confidence,
                json.dumps(dict(candidate.attributes)),
                candidate.first_seen_at,
                candidate.last_seen_at,
                evaluation.evaluated_at,
                evaluation.evaluated_at,
            ),
        ).fetchone()
        return str(row["id"])

    @staticmethod
    def _replace_runtime_detection_evidence(
        connection,
        tenant_id: str,
        detection_id: str,
        candidate: RuntimeDetectionCandidate,
    ) -> None:
        connection.execute(
            """
            DELETE FROM runtime_detection_activity
            WHERE tenant_id = %s::uuid AND detection_id = %s::uuid
            """,
            (tenant_id, detection_id),
        )
        connection.execute(
            """
            DELETE FROM runtime_detection_asset
            WHERE tenant_id = %s::uuid AND detection_id = %s::uuid
            """,
            (tenant_id, detection_id),
        )
        for activity in candidate.activities:
            connection.execute(
                """
                INSERT INTO runtime_detection_activity
                  (tenant_id, detection_id, activity_id, role)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                """,
                (tenant_id, detection_id, activity.activity_id, activity.role),
            )
        for asset in candidate.assets:
            connection.execute(
                """
                INSERT INTO runtime_detection_asset
                  (tenant_id, detection_id, asset_id, role)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                """,
                (tenant_id, detection_id, asset.asset_id, asset.role),
            )

    @staticmethod
    def _load_correlation_snapshot(connection, tenant_id: str) -> CorrelationSnapshot:
        asset_rows = connection.execute(
            f"""
            SELECT a.id, a.kind, a.natural_key, a.governance_status,
                   a.lifecycle_state, winner.display_name,
                   winner.assertion_type, winner.confidence, winner.attributes
            FROM asset a
            JOIN LATERAL (
                SELECT aa.display_name, aa.assertion_type, aa.confidence, aa.attributes
                FROM asset_assertion aa
                WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                  AND aa.withdrawn_at IS NULL
                ORDER BY {_ASSERTION_RANK_SQL} DESC, aa.last_seen_at DESC,
                         aa.connector_id, aa.connection_id
                LIMIT 1
            ) winner ON true
            WHERE a.tenant_id = %s::uuid AND a.lifecycle_state = 'active'
            """,
            (tenant_id,),
        ).fetchall()
        relationship_rows = connection.execute(
            """
            SELECT r.id, r.source_asset_id, r.target_asset_id, r.kind, r.category,
                   r.assertion_type, r.confidence, r.attributes
            FROM relationship_assertion r
            JOIN asset source ON source.tenant_id = r.tenant_id AND source.id = r.source_asset_id
            JOIN asset target ON target.tenant_id = r.tenant_id AND target.id = r.target_asset_id
            WHERE r.tenant_id = %s::uuid AND r.withdrawn_at IS NULL
              AND source.lifecycle_state = 'active' AND target.lifecycle_state = 'active'
            """,
            (tenant_id,),
        ).fetchall()
        finding_rows = connection.execute(
            """
            SELECT id, source_uid, rule_uid, title, severity, state,
                   evaluation_result, attributes
            FROM finding
            WHERE tenant_id = %s::uuid
            """,
            (tenant_id,),
        ).fetchall()
        resource_rows = connection.execute(
            """
            SELECT finding_id, resource_uid
            FROM finding_resource
            WHERE tenant_id = %s::uuid ORDER BY finding_id, resource_uid
            """,
            (tenant_id,),
        ).fetchall()
        resources: dict[str, list[str]] = {}
        for row in resource_rows:
            resources.setdefault(str(row["finding_id"]), []).append(row["resource_uid"])
        return CorrelationSnapshot(
            assets=tuple(
                CorrelationAsset(
                    id=str(row["id"]),
                    kind=row["kind"],
                    natural_key=row["natural_key"],
                    display_name=row["display_name"],
                    assertion_type=row["assertion_type"],
                    confidence=row["confidence"],
                    attributes={
                        **dict(row["attributes"]),
                        "governance_status": row["governance_status"],
                        "lifecycle_state": row["lifecycle_state"],
                    },
                )
                for row in asset_rows
            ),
            relationships=tuple(
                CorrelationRelationship(
                    id=str(row["id"]),
                    source_id=str(row["source_asset_id"]),
                    target_id=str(row["target_asset_id"]),
                    kind=row["kind"],
                    category=row["category"],
                    assertion_type=row["assertion_type"],
                    confidence=row["confidence"],
                    attributes=dict(row["attributes"]),
                )
                for row in relationship_rows
            ),
            findings=tuple(
                CorrelationFinding(
                    id=str(row["id"]),
                    source_uid=row["source_uid"],
                    rule_uid=row["rule_uid"],
                    title=row["title"],
                    severity=FindingSeverity(row["severity"]),
                    state=row["state"],
                    evaluation_result=row["evaluation_result"],
                    resource_uids=tuple(resources.get(str(row["id"]), ())),
                    attributes=dict(row["attributes"]),
                )
                for row in finding_rows
            ),
        )

    @staticmethod
    def _upsert_issue(
        connection,
        tenant_id: str,
        candidate: IssueCandidate,
        evaluation: IssueEvaluation,
    ) -> str:
        row = connection.execute(
            """
            INSERT INTO issue
              (tenant_id, correlation_key, rule_uid, title, description, risk,
               remediation, severity, state, confidence, attributes, resolution_reason,
               first_seen_at, last_seen_at, last_changed_at, last_evaluated_at)
            VALUES
              (%s::uuid, %s, %s, %s, %s, %s, %s, %s, 'open', %s, %s::jsonb, NULL,
               %s, %s, %s, %s)
            ON CONFLICT (tenant_id, correlation_key)
            DO UPDATE SET
              last_changed_at = CASE WHEN
                (issue.rule_uid, issue.title, issue.description, issue.risk,
                 issue.remediation, issue.severity, issue.state, issue.confidence,
                 issue.attributes)
                IS DISTINCT FROM
                (EXCLUDED.rule_uid, EXCLUDED.title, EXCLUDED.description, EXCLUDED.risk,
                 EXCLUDED.remediation, EXCLUDED.severity, EXCLUDED.state,
                 EXCLUDED.confidence, EXCLUDED.attributes)
                THEN EXCLUDED.last_seen_at ELSE issue.last_changed_at END,
              rule_uid = EXCLUDED.rule_uid,
              title = EXCLUDED.title,
              description = EXCLUDED.description,
              risk = EXCLUDED.risk,
              remediation = EXCLUDED.remediation,
              severity = EXCLUDED.severity,
              state = 'open',
              confidence = EXCLUDED.confidence,
              attributes = EXCLUDED.attributes,
              resolution_reason = NULL,
              last_seen_at = EXCLUDED.last_seen_at,
              last_evaluated_at = EXCLUDED.last_evaluated_at
            RETURNING id
            """,
            (
                tenant_id,
                candidate.correlation_key,
                candidate.rule_uid,
                candidate.title,
                candidate.description,
                candidate.risk,
                candidate.remediation,
                candidate.severity.value,
                candidate.confidence,
                json.dumps(dict(candidate.attributes)),
                evaluation.evaluated_at,
                evaluation.evaluated_at,
                evaluation.evaluated_at,
                evaluation.evaluated_at,
            ),
        ).fetchone()
        return str(row["id"])

    @staticmethod
    def _replace_issue_components(
        connection,
        tenant_id: str,
        issue_id: str,
        candidate: IssueCandidate,
    ) -> None:
        connection.execute(
            "DELETE FROM issue_finding WHERE tenant_id = %s::uuid AND issue_id = %s::uuid",
            (tenant_id, issue_id),
        )
        connection.execute(
            "DELETE FROM issue_path_edge WHERE tenant_id = %s::uuid AND issue_id = %s::uuid",
            (tenant_id, issue_id),
        )
        connection.execute(
            "DELETE FROM issue_path_node WHERE tenant_id = %s::uuid AND issue_id = %s::uuid",
            (tenant_id, issue_id),
        )
        connection.execute(
            "DELETE FROM issue_detection WHERE tenant_id = %s::uuid AND issue_id = %s::uuid",
            (tenant_id, issue_id),
        )
        connection.execute(
            "DELETE FROM issue_activity WHERE tenant_id = %s::uuid AND issue_id = %s::uuid",
            (tenant_id, issue_id),
        )
        for finding in candidate.findings:
            connection.execute(
                """
                INSERT INTO issue_finding (tenant_id, issue_id, finding_id, role)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                """,
                (tenant_id, issue_id, finding.finding_id, finding.role),
            )
        for node in candidate.path_nodes:
            connection.execute(
                """
                INSERT INTO issue_path_node (tenant_id, issue_id, position, asset_id, role)
                VALUES (%s::uuid, %s::uuid, %s, %s::uuid, %s)
                """,
                (tenant_id, issue_id, node.position, node.asset_id, node.role),
            )
        for edge in candidate.path_edges:
            connection.execute(
                """
                INSERT INTO issue_path_edge
                  (tenant_id, issue_id, position, relationship_id)
                VALUES (%s::uuid, %s::uuid, %s, %s::uuid)
                """,
                (tenant_id, issue_id, edge.position, edge.relationship_id),
            )
        for detection in candidate.detections:
            connection.execute(
                """
                INSERT INTO issue_detection (tenant_id, issue_id, detection_id, role)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                """,
                (tenant_id, issue_id, detection.detection_id, detection.role),
            )
        for activity in candidate.activities:
            connection.execute(
                """
                INSERT INTO issue_activity (tenant_id, issue_id, activity_id, role)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s)
                """,
                (tenant_id, issue_id, activity.activity_id, activity.role),
            )

    @staticmethod
    def _finding_exists(
        connection,
        tenant_id: str,
        batch: FindingBatch,
        finding: FindingAssertion,
    ) -> bool:
        return (
            connection.execute(
                """
                SELECT 1 FROM finding
                WHERE tenant_id = %s::uuid AND connector_id = %s
                  AND connection_id = %s AND source_uid = %s
                """,
                (
                    tenant_id,
                    batch.connector_id,
                    batch.connection_id,
                    finding.source_uid,
                ),
            ).fetchone()
            is not None
        )

    @staticmethod
    def _upsert_finding(
        connection,
        tenant_id: str,
        batch: FindingBatch,
        finding: FindingAssertion,
    ) -> str:
        evidence = _evidence_json(finding.evidence)
        resolution_reason = "source_status" if finding.state.value == "resolved" else None
        row = connection.execute(
            """
            INSERT INTO finding
              (tenant_id, connector_id, connection_id, scope_key, source_uid, rule_uid,
               title, description, risk, remediation, remediation_references, severity,
               state, evaluation_result, class_uid, class_name, source_observed_at,
               evidence, attributes, resolution_reason, first_seen_at, last_seen_at,
               last_changed_at, last_observed_run_id)
            VALUES
              (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s,
               %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, connector_id, connection_id, source_uid)
            DO UPDATE SET
              last_changed_at = CASE WHEN
                (finding.scope_key, finding.rule_uid, finding.title, finding.description,
                 finding.risk, finding.remediation, finding.remediation_references,
                 finding.severity, finding.state, finding.evaluation_result,
                 finding.class_uid, finding.class_name, finding.attributes)
                IS DISTINCT FROM
                (EXCLUDED.scope_key, EXCLUDED.rule_uid, EXCLUDED.title,
                 EXCLUDED.description, EXCLUDED.risk, EXCLUDED.remediation,
                 EXCLUDED.remediation_references, EXCLUDED.severity, EXCLUDED.state,
                 EXCLUDED.evaluation_result, EXCLUDED.class_uid, EXCLUDED.class_name,
                 EXCLUDED.attributes)
                THEN EXCLUDED.last_seen_at ELSE finding.last_changed_at END,
              scope_key = EXCLUDED.scope_key,
              rule_uid = EXCLUDED.rule_uid,
              title = EXCLUDED.title,
              description = EXCLUDED.description,
              risk = EXCLUDED.risk,
              remediation = EXCLUDED.remediation,
              remediation_references = EXCLUDED.remediation_references,
              severity = EXCLUDED.severity,
              state = EXCLUDED.state,
              evaluation_result = EXCLUDED.evaluation_result,
              class_uid = EXCLUDED.class_uid,
              class_name = EXCLUDED.class_name,
              source_observed_at = EXCLUDED.source_observed_at,
              evidence = EXCLUDED.evidence,
              attributes = EXCLUDED.attributes,
              resolution_reason = EXCLUDED.resolution_reason,
              last_seen_at = EXCLUDED.last_seen_at,
              last_observed_run_id = EXCLUDED.last_observed_run_id
            RETURNING id
            """,
            (
                tenant_id,
                batch.connector_id,
                batch.connection_id,
                batch.scope_key,
                finding.source_uid,
                finding.rule_uid,
                finding.title,
                finding.description,
                finding.risk,
                finding.remediation,
                json.dumps(finding.remediation_references),
                finding.severity.value,
                finding.state.value,
                finding.evaluation_result.value,
                finding.class_uid,
                finding.class_name,
                finding.observed_at,
                json.dumps(evidence),
                json.dumps(dict(finding.attributes)),
                resolution_reason,
                batch.collected_at,
                batch.collected_at,
                batch.collected_at,
                batch.run_id,
            ),
        ).fetchone()
        return str(row["id"])

    @staticmethod
    def _replace_finding_resources(
        connection,
        tenant_id: str,
        finding_id: str,
        finding: FindingAssertion,
    ) -> None:
        connection.execute(
            "DELETE FROM finding_resource WHERE tenant_id = %s::uuid AND finding_id = %s::uuid",
            (tenant_id, finding_id),
        )
        for resource in finding.affected_resources:
            connection.execute(
                """
                INSERT INTO finding_resource
                  (tenant_id, finding_id, resource_uid, resource_name, resource_type,
                   provider, account_uid, region)
                VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    finding_id,
                    resource.uid,
                    resource.name,
                    resource.resource_type,
                    resource.provider,
                    resource.account_uid,
                    resource.region,
                ),
            )

    @staticmethod
    def _replace_finding_compliance(
        connection,
        tenant_id: str,
        finding_id: str,
        finding: FindingAssertion,
    ) -> None:
        connection.execute(
            "DELETE FROM finding_compliance WHERE tenant_id = %s::uuid AND finding_id = %s::uuid",
            (tenant_id, finding_id),
        )
        for framework, controls in finding.compliance.items():
            for control in controls:
                connection.execute(
                    """
                    INSERT INTO finding_compliance
                      (tenant_id, finding_id, framework, control)
                    VALUES (%s::uuid, %s::uuid, %s, %s)
                    """,
                    (tenant_id, finding_id, framework, control),
                )

    @staticmethod
    def _insert_finding_observation(
        connection,
        tenant_id: str,
        finding_id: str,
        batch: FindingBatch,
        finding: FindingAssertion,
    ) -> None:
        resources = [
            {
                "uid": resource.uid,
                "name": resource.name,
                "resource_type": resource.resource_type,
                "provider": resource.provider,
                "account_uid": resource.account_uid,
                "region": resource.region,
            }
            for resource in finding.affected_resources
        ]
        connection.execute(
            """
            INSERT INTO finding_observation
              (tenant_id, finding_id, connector_id, connection_id, run_id, scope_key,
               collected_at, source_observed_at, severity, state, evaluation_result,
               evidence, attributes, affected_resources, compliance)
            VALUES
              (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s,
               %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb)
            ON CONFLICT
              (tenant_id, finding_id, connector_id, connection_id, run_id)
            DO UPDATE SET
              collected_at = EXCLUDED.collected_at,
              source_observed_at = EXCLUDED.source_observed_at,
              severity = EXCLUDED.severity,
              state = EXCLUDED.state,
              evaluation_result = EXCLUDED.evaluation_result,
              evidence = EXCLUDED.evidence,
              attributes = EXCLUDED.attributes,
              affected_resources = EXCLUDED.affected_resources,
              compliance = EXCLUDED.compliance
            """,
            (
                tenant_id,
                finding_id,
                batch.connector_id,
                batch.connection_id,
                batch.run_id,
                batch.scope_key,
                batch.collected_at,
                finding.observed_at,
                finding.severity.value,
                finding.state.value,
                finding.evaluation_result.value,
                json.dumps(_evidence_json(finding.evidence)),
                json.dumps(dict(finding.attributes)),
                json.dumps(resources),
                json.dumps(dict(finding.compliance)),
            ),
        )

    @staticmethod
    def _upsert_vulnerability(
        connection,
        tenant_id: str,
        batch: VulnerabilityBatch,
        observation: VulnerabilityAssertion,
    ) -> str:
        row = connection.execute(
            """
            INSERT INTO vulnerability
              (tenant_id, canonical_key, vulnerability_id,
               component_kind, component_natural_key, component_asset_id,
               target_kind, target_natural_key, target_asset_id,
               state, resolution_reason, first_seen_at, last_seen_at, last_changed_at)
            VALUES
              (%s::uuid, %s, %s, %s, %s,
               (SELECT id FROM asset WHERE tenant_id = %s::uuid AND kind = %s
                AND natural_key = %s),
               %s, %s,
               (SELECT id FROM asset WHERE tenant_id = %s::uuid AND kind = %s
                AND natural_key = %s),
               %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, canonical_key)
            DO UPDATE SET
              component_asset_id = COALESCE(
                  vulnerability.component_asset_id, EXCLUDED.component_asset_id),
              target_asset_id = COALESCE(
                  vulnerability.target_asset_id, EXCLUDED.target_asset_id),
              last_seen_at = GREATEST(vulnerability.last_seen_at, EXCLUDED.last_seen_at)
            RETURNING id
            """,
            (
                tenant_id,
                observation.canonical_key,
                observation.vulnerability_id,
                observation.component.kind.value,
                observation.component.natural_key,
                tenant_id,
                observation.component.kind.value,
                observation.component.natural_key,
                observation.target.kind.value,
                observation.target.natural_key,
                tenant_id,
                observation.target.kind.value,
                observation.target.natural_key,
                observation.state.value,
                "source_status" if observation.state.value == "resolved" else None,
                batch.collected_at,
                batch.collected_at,
                batch.collected_at,
            ),
        ).fetchone()
        return str(row["id"])

    @staticmethod
    def _upsert_vulnerability_observation(
        connection,
        tenant_id: str,
        vulnerability_id: str,
        batch: VulnerabilityBatch,
        observation: VulnerabilityAssertion,
    ) -> None:
        connection.execute(
            """
            INSERT INTO vulnerability_observation
              (tenant_id, vulnerability_id, connector_id, connection_id, source_uid,
               scope_key, aliases, title, description, severity, state, cvss_score,
               cvss_vector, fix_state, fixed_versions, exploit_state, match_method,
               match_confidence, database_version, database_built_at, source_observed_at,
               evidence, attributes, first_seen_at, last_seen_at, last_observed_run_id,
               withdrawn_at)
            VALUES
              (%s::uuid, %s::uuid, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s,
               %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb,
               %s::jsonb, %s, %s, %s, NULL)
            ON CONFLICT (tenant_id, connector_id, connection_id, source_uid)
            DO UPDATE SET
              vulnerability_id = EXCLUDED.vulnerability_id,
              scope_key = EXCLUDED.scope_key,
              aliases = EXCLUDED.aliases,
              title = EXCLUDED.title,
              description = EXCLUDED.description,
              severity = EXCLUDED.severity,
              state = EXCLUDED.state,
              cvss_score = EXCLUDED.cvss_score,
              cvss_vector = EXCLUDED.cvss_vector,
              fix_state = EXCLUDED.fix_state,
              fixed_versions = EXCLUDED.fixed_versions,
              exploit_state = EXCLUDED.exploit_state,
              match_method = EXCLUDED.match_method,
              match_confidence = EXCLUDED.match_confidence,
              database_version = EXCLUDED.database_version,
              database_built_at = EXCLUDED.database_built_at,
              source_observed_at = EXCLUDED.source_observed_at,
              evidence = EXCLUDED.evidence,
              attributes = EXCLUDED.attributes,
              last_seen_at = EXCLUDED.last_seen_at,
              last_observed_run_id = EXCLUDED.last_observed_run_id,
              withdrawn_at = NULL
            """,
            (
                tenant_id,
                vulnerability_id,
                batch.connector_id,
                batch.connection_id,
                observation.source_uid,
                batch.scope_key,
                json.dumps(list(observation.aliases)),
                observation.title,
                observation.description,
                observation.severity.value,
                observation.state.value,
                observation.cvss_score,
                observation.cvss_vector,
                observation.fix_state.value,
                json.dumps(list(observation.fixed_versions)),
                observation.exploit_state.value,
                observation.match_method.value,
                observation.match_confidence,
                observation.database_version,
                observation.database_built_at,
                observation.observed_at,
                json.dumps(_evidence_json(observation.evidence)),
                json.dumps(dict(observation.attributes)),
                batch.collected_at,
                batch.collected_at,
                batch.run_id,
            ),
        )

    @staticmethod
    def _refresh_activity_entity_asset_links(connection, tenant_id: str) -> None:
        """Complete exact entity links after inventory establishes the asset.

        Runtime evidence remains immutable and never creates inventory.  This update
        only fills a previously empty foreign key when the same tenant later observes
        the provider-native kind and natural key through an inventory connector.
        """

        connection.execute(
            """
            UPDATE activity_entity entity
            SET asset_id = asset.id
            FROM asset
            WHERE entity.tenant_id = %s::uuid
              AND entity.asset_id IS NULL
              AND entity.asset_kind IS NOT NULL
              AND entity.asset_natural_key IS NOT NULL
              AND asset.tenant_id = entity.tenant_id
              AND asset.kind = entity.asset_kind
              AND asset.natural_key = entity.asset_natural_key
            """,
            (tenant_id,),
        )

    @staticmethod
    def _refresh_vulnerability_asset_links(connection, tenant_id: str) -> None:
        connection.execute(
            """
            UPDATE vulnerability v
            SET component_asset_id = component.id
            FROM asset component
            WHERE v.tenant_id = %s::uuid
              AND component.tenant_id = v.tenant_id
              AND component.kind = v.component_kind
              AND component.natural_key = v.component_natural_key
              AND v.component_asset_id IS DISTINCT FROM component.id
            """,
            (tenant_id,),
        )
        connection.execute(
            """
            WITH candidates AS (
                SELECT v.id AS vulnerability_id,
                       min(component.id::text)::uuid AS component_id
                FROM vulnerability v
                JOIN vulnerability_observation observation
                  ON observation.tenant_id = v.tenant_id
                 AND observation.vulnerability_id = v.id
                 AND observation.withdrawn_at IS NULL
                JOIN asset_assertion assertion
                  ON assertion.tenant_id = v.tenant_id
                 AND assertion.withdrawn_at IS NULL
                 AND assertion.attributes->'syft'->'artifact_ids'
                       ? (observation.evidence->'payload'->>'artifact_id')
                 AND assertion.attributes->'component'->'target'->>'kind'
                       = v.target_kind
                 AND assertion.attributes->'component'->'target'->>'natural_key'
                       = v.target_natural_key
                 AND (
                       NOT (observation.attributes ? 'component')
                       OR (
                           assertion.attributes->'component'->>'name'
                               = observation.attributes->'component'->>'name'
                           AND assertion.attributes->'component'->>'version'
                               IS NOT DISTINCT FROM
                               observation.attributes->'component'->>'version'
                           AND assertion.attributes->'component'->>'package_type'
                               = observation.attributes->'component'->>'package_type'
                       )
                 )
                JOIN asset component
                  ON component.tenant_id = assertion.tenant_id
                 AND component.id = assertion.asset_id
                 AND component.kind = 'software_component'
                WHERE v.tenant_id = %s::uuid
                  AND v.component_asset_id IS NULL
                  AND observation.evidence->'payload'->>'artifact_id' IS NOT NULL
                GROUP BY v.id
                HAVING count(DISTINCT component.id) = 1
            )
            UPDATE vulnerability v
            SET component_asset_id = candidates.component_id
            FROM candidates
            WHERE v.tenant_id = %s::uuid
              AND v.id = candidates.vulnerability_id
              AND v.component_asset_id IS NULL
            """,
            (tenant_id, tenant_id),
        )
        connection.execute(
            """
            UPDATE vulnerability_scan scan
            SET target_asset_id = target.id
            FROM asset target
            WHERE scan.tenant_id = %s::uuid
              AND target.tenant_id = scan.tenant_id
              AND target.kind = scan.target_kind
              AND target.natural_key = scan.target_natural_key
              AND scan.target_asset_id IS DISTINCT FROM target.id
            """,
            (tenant_id,),
        )
        connection.execute(
            """
            UPDATE vulnerability v
            SET target_asset_id = target.id
            FROM asset target
            WHERE v.tenant_id = %s::uuid
              AND target.tenant_id = v.tenant_id
              AND target.kind = v.target_kind
              AND target.natural_key = v.target_natural_key
              AND v.target_asset_id IS DISTINCT FROM target.id
            """,
            (tenant_id,),
        )

    @staticmethod
    def _refresh_vulnerability_states(connection, tenant_id: str, changed_at: datetime) -> None:
        connection.execute(
            """
            WITH current_state AS (
                SELECT v.id,
                       CASE
                         WHEN count(o.source_uid) = 0 THEN 'resolved'
                         WHEN bool_or(o.state = 'open') THEN 'open'
                         WHEN bool_or(o.state = 'unknown') THEN 'unknown'
                         WHEN bool_or(o.state = 'suppressed') THEN 'suppressed'
                         ELSE 'resolved'
                       END AS state,
                       CASE
                         WHEN count(o.source_uid) = 0
                           THEN 'absent_from_authoritative_snapshot'
                         WHEN bool_and(o.state = 'resolved') THEN 'source_status'
                         ELSE NULL
                       END AS resolution_reason,
                       COALESCE(max(o.last_seen_at), v.last_seen_at) AS last_seen_at
                FROM vulnerability v
                LEFT JOIN vulnerability_observation o
                  ON o.tenant_id = v.tenant_id
                 AND o.vulnerability_id = v.id
                 AND o.withdrawn_at IS NULL
                WHERE v.tenant_id = %s::uuid
                GROUP BY v.id
            )
            UPDATE vulnerability v
            SET state = current_state.state,
                resolution_reason = current_state.resolution_reason,
                last_seen_at = current_state.last_seen_at,
                last_changed_at = CASE
                    WHEN v.state IS DISTINCT FROM current_state.state
                      OR v.resolution_reason IS DISTINCT FROM current_state.resolution_reason
                    THEN %s ELSE v.last_changed_at END
            FROM current_state
            WHERE v.id = current_state.id
            """,
            (tenant_id, changed_at),
        )

    @staticmethod
    def _insert_run(
        connection,
        tenant_id: str,
        batch: InventoryBatch | FindingBatch | VulnerabilityBatch | ActivityBatch,
    ) -> None:
        connection.execute(
            """
            INSERT INTO collection_run
              (tenant_id, connector_id, connection_id, run_id, scope_key, collected_at)
            VALUES (%s::uuid, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, connector_id, connection_id, run_id) DO NOTHING
            """,
            (
                tenant_id,
                batch.connector_id,
                batch.connection_id,
                batch.run_id,
                batch.scope_key,
                batch.collected_at,
            ),
        )
        for coverage in batch.coverage:
            connection.execute(
                """
                INSERT INTO collection_coverage
                  (tenant_id, connector_id, connection_id, run_id, plane, scope, state,
                   detail, collected_at)
                VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, connector_id, connection_id, run_id, plane, scope)
                DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail,
                              collected_at = EXCLUDED.collected_at
                """,
                (
                    tenant_id,
                    batch.connector_id,
                    batch.connection_id,
                    batch.run_id,
                    coverage.plane,
                    coverage.scope,
                    coverage.state.value,
                    coverage.detail,
                    batch.collected_at,
                ),
            )

    @staticmethod
    def _ensure_asset(connection, tenant_id: str, ref: AssetRef, seen_at: datetime) -> str:
        row = connection.execute(
            """
            INSERT INTO asset
              (tenant_id, kind, natural_key, first_seen_at, last_seen_at, last_changed_at)
            VALUES (%s::uuid, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, kind, natural_key)
            DO UPDATE SET last_seen_at = GREATEST(asset.last_seen_at, EXCLUDED.last_seen_at)
            RETURNING id
            """,
            (tenant_id, ref.kind.value, ref.natural_key, seen_at, seen_at, seen_at),
        ).fetchone()
        return str(row["id"])

    def _optional_asset(
        self, connection, tenant_id: str, ref: AssetRef | None, seen_at: datetime
    ) -> str | None:
        return None if ref is None else self._ensure_asset(connection, tenant_id, ref, seen_at)

    @staticmethod
    def _upsert_asset_assertion(
        connection,
        tenant_id: str,
        batch: InventoryBatch,
        asset_id: str,
        assertion: AssetAssertion,
    ) -> None:
        evidence = _evidence_json(assertion.evidence)
        connection.execute(
            """
            INSERT INTO asset_assertion
              (tenant_id, asset_id, connector_id, connection_id, scope_key,
               coverage_plane, assertion_type, confidence, display_name, attributes,
               evidence, lifecycle_state, first_seen_at, last_seen_at,
               last_observed_run_id, withdrawn_at)
            VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s, %s, %s::jsonb,
                    %s::jsonb, %s, %s, %s, %s, NULL)
            ON CONFLICT
              (tenant_id, asset_id, connector_id, connection_id, scope_key,
               coverage_plane, assertion_type)
            DO UPDATE SET confidence = EXCLUDED.confidence,
                          display_name = EXCLUDED.display_name,
                          attributes = EXCLUDED.attributes,
                          evidence = EXCLUDED.evidence,
                          lifecycle_state = EXCLUDED.lifecycle_state,
                          last_seen_at = EXCLUDED.last_seen_at,
                          last_observed_run_id = EXCLUDED.last_observed_run_id,
                          withdrawn_at = NULL
            """,
            (
                tenant_id,
                asset_id,
                batch.connector_id,
                batch.connection_id,
                batch.scope_key,
                assertion.coverage_plane,
                assertion.assertion_type.value,
                assertion.confidence,
                assertion.display_name,
                json.dumps(dict(assertion.attributes)),
                json.dumps(evidence),
                assertion.lifecycle.value,
                batch.collected_at,
                batch.collected_at,
                batch.run_id,
            ),
        )

    @staticmethod
    def _upsert_relationship(
        connection,
        tenant_id: str,
        batch: InventoryBatch,
        assertion: RelationshipAssertion,
        source_id: str,
        target_id: str,
        principal_id: str | None,
        agent_id: str | None,
    ) -> None:
        connection.execute(
            """
            INSERT INTO relationship_assertion
              (tenant_id, source_asset_id, target_asset_id, kind, category,
               connector_id, connection_id, scope_key, coverage_plane, assertion_type,
               confidence, attributes, evidence, principal_asset_id, agent_asset_id,
               first_seen_at, last_seen_at, last_observed_run_id, withdrawn_at)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s::jsonb, %s::uuid, %s::uuid, %s, %s, %s, NULL)
            ON CONFLICT
              (tenant_id, source_asset_id, target_asset_id, kind, connector_id,
               connection_id, scope_key, coverage_plane, assertion_type)
            DO UPDATE SET confidence = EXCLUDED.confidence,
                          attributes = EXCLUDED.attributes,
                          evidence = EXCLUDED.evidence,
                          principal_asset_id = EXCLUDED.principal_asset_id,
                          agent_asset_id = EXCLUDED.agent_asset_id,
                          last_seen_at = EXCLUDED.last_seen_at,
                          last_observed_run_id = EXCLUDED.last_observed_run_id,
                          withdrawn_at = NULL
            """,
            (
                tenant_id,
                source_id,
                target_id,
                assertion.kind.value,
                assertion.category.value,
                batch.connector_id,
                batch.connection_id,
                batch.scope_key,
                assertion.coverage_plane,
                assertion.assertion_type.value,
                assertion.confidence,
                json.dumps(dict(assertion.attributes)),
                json.dumps(_evidence_json(assertion.evidence)),
                principal_id,
                agent_id,
                batch.collected_at,
                batch.collected_at,
                batch.run_id,
            ),
        )

    @staticmethod
    def _withdraw_missing_assets(
        connection, tenant_id: str, batch: InventoryBatch, plane: str
    ) -> int:
        result = connection.execute(
            """
            UPDATE asset_assertion
            SET withdrawn_at = %s, lifecycle_state = 'withdrawn'
            WHERE tenant_id = %s::uuid AND connector_id = %s AND connection_id = %s
              AND scope_key = %s AND coverage_plane = %s AND withdrawn_at IS NULL
              AND last_observed_run_id <> %s
            """,
            (
                batch.collected_at,
                tenant_id,
                batch.connector_id,
                batch.connection_id,
                batch.scope_key,
                plane,
                batch.run_id,
            ),
        )
        return result.rowcount

    @staticmethod
    def _withdraw_missing_relationships(
        connection, tenant_id: str, batch: InventoryBatch, plane: str
    ) -> int:
        result = connection.execute(
            """
            UPDATE relationship_assertion
            SET withdrawn_at = %s
            WHERE tenant_id = %s::uuid AND connector_id = %s AND connection_id = %s
              AND scope_key = %s AND coverage_plane = %s AND withdrawn_at IS NULL
              AND last_observed_run_id <> %s
            """,
            (
                batch.collected_at,
                tenant_id,
                batch.connector_id,
                batch.connection_id,
                batch.scope_key,
                plane,
                batch.run_id,
            ),
        )
        return result.rowcount

    @staticmethod
    def _refresh_asset_lifecycle(connection, tenant_id: str) -> None:
        connection.execute(
            """
            UPDATE asset a
            SET lifecycle_state = CASE WHEN
                EXISTS (
                    SELECT 1 FROM asset_assertion aa
                    WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id
                      AND aa.withdrawn_at IS NULL
                ) OR EXISTS (
                    SELECT 1 FROM relationship_assertion ra
                    WHERE ra.tenant_id = a.tenant_id
                      AND (ra.source_asset_id = a.id OR ra.target_asset_id = a.id)
                      AND ra.withdrawn_at IS NULL
                ) THEN 'active' ELSE 'withdrawn' END
            WHERE a.tenant_id = %s::uuid
            """,
            (tenant_id,),
        )


def _evidence_json(evidence) -> dict[str, Any]:
    return {
        "source_type": evidence.source_type,
        "locator": evidence.locator,
        "observed_at": evidence.observed_at.isoformat(),
        "payload": dict(evidence.payload),
    }
