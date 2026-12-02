"""Stateless bounded provider probes using an existing trusted worker identity.

No job is claimed or created, no credential/state is persisted, and no collection
runs. Probe targets are loaded from durable server-owned identifiers. The child
process inherits the invoking validation_worker OIDC identity and is killed at
its deadline; a timeout is an unknown probe, never a healthy badge.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from copy import deepcopy
from uuid import UUID

import psycopg

from denali.deployment_execution import DeploymentExecution
from denali.store.repository import PostgresInventoryRepository

PROVIDERS = frozenset({"aws", "azure", "entra", "gcp", "github", "azure_repos", "google_workspace"})
STATES = frozenset({"passed", "failed", "unknown", "not_applicable"})
STAGES = frozenset({"binding", "credential", "provider_read", "deadline", "configuration"})
OPERATORS = frozenset({"operator:aws", "operator:gcp_default", "operator:gcp_native"})


def validation_adapters():
    from denali.api.app import (
        _azure_repos_client_from_environment,
        _entra_consent_client_from_environment,
        _github_app_from_environment,
        _google_workspace_operator_from_environment,
    )
    from denali.connections import (
        AwsConnectionValidator,
        AzureConnectionValidator,
        AzureReposConnectionValidator,
        EntraConnectionValidator,
        GcpConnectionValidator,
        GitHubConnectionValidator,
        GoogleWorkspaceConnectionValidator,
    )
    from denali.integrations.shared_azure_repos import AzureReposValidatorRouter
    from denali.integrations.shared_connections_client import SharedConnectionsClient
    from denali.integrations.shared_github import GitHubValidatorRouter
    from denali.integrations.shared_google_workspace import WorkspaceValidatorRouter
    from denali.integrations.shared_microsoft import MicrosoftValidatorRouter

    github_app = _github_app_from_environment()
    platform = SharedConnectionsClient.from_environment()
    github_validator = GitHubConnectionValidator(github_app) if github_app else None
    azure_repos_client = _azure_repos_client_from_environment()
    entra_client = _entra_consent_client_from_environment()
    workspace_operator = _google_workspace_operator_from_environment()
    return {
        "aws": AwsConnectionValidator(),
        "azure": MicrosoftValidatorRouter("azure", AzureConnectionValidator(), platform),
        "entra": MicrosoftValidatorRouter(
            "entra", EntraConnectionValidator(entra_client) if entra_client else None, platform
        )
        if entra_client or platform
        else None,
        "gcp": GcpConnectionValidator(),
        "github": GitHubValidatorRouter(github_validator, platform)
        if platform
        else github_validator,
        "azure_repos": (
            AzureReposValidatorRouter(
                AzureReposConnectionValidator(azure_repos_client) if azure_repos_client else None,
                platform,
            )
            if platform
            else AzureReposConnectionValidator(azure_repos_client)
            if azure_repos_client
            else None
        ),
        "google_workspace": (
            WorkspaceValidatorRouter(
                GoogleWorkspaceConnectionValidator(workspace_operator)
                if workspace_operator
                else None,
                platform,
            )
            if platform
            else GoogleWorkspaceConnectionValidator(workspace_operator)
            if workspace_operator
            else None
        ),
    }


def provider_probe_manifest(values=None):
    values = os.environ if values is None else values
    execution = DeploymentExecution.from_environment(values)
    execution.verify_database(values, required=True)
    with psycopg.connect(values["DENALI_DSN"], connect_timeout=3) as connection:
        connection.read_only = True
        connection.execute("SET LOCAL statement_timeout = '5000ms'")
        rows = connection.execute(
            "SELECT id, provider FROM provider_connection WHERE lifecycle_state='active' "
            "ORDER BY id LIMIT 65"
        ).fetchall()
        connection.rollback()
    if len(rows) > 64 or any(row[1] not in PROVIDERS for row in rows):
        raise ValueError("provider probe manifest exceeds its reviewed boundary")
    return {"version": 1, "items": [{"id": str(row[0]), "provider": row[1]} for row in rows]}


def load_target(identifier, *, values=None):
    """An existing job UUID, or exact connection UUID, never a caller-supplied tenant."""
    values = os.environ if values is None else values
    identifier = str(UUID(identifier))
    execution = DeploymentExecution.from_environment(values)
    execution.verify_database(values, required=True)
    with psycopg.connect(values["DENALI_DSN"], connect_timeout=3) as connection:
        connection.read_only = True
        connection.execute("SET LOCAL statement_timeout = '5000ms'")
        rows = connection.execute(
            "SELECT tenant_id, id FROM provider_connection WHERE id=%s::uuid "
            "UNION SELECT tenant_id, connection_id FROM connection_validation_job "
            "WHERE id=%s::uuid "
            "UNION SELECT tenant_id, connection_id FROM connection_collection_job "
            "WHERE id=%s::uuid",
            (identifier, identifier, identifier),
        ).fetchall()
        connection.rollback()
    if len(rows) != 1:
        raise ValueError("exact durable provider binding is unavailable")
    repo = PostgresInventoryRepository(values["DENALI_DSN"], read_only=True)
    target = repo.get_connection_validation_target(str(rows[0][0]), str(rows[0][1]))
    if (
        target is None
        or target["lifecycle_state"] != "active"
        or target["provider"] not in PROVIDERS
    ):
        raise ValueError("exact durable provider binding is unavailable")
    return target


def narrowed_probe_target(target):
    """Narrow an in-memory probe; saved grants, scopes and immutable pins never change."""
    result = deepcopy(target)
    configuration = result["configuration"]
    provider = result["provider"]
    if provider == "github":
        if "github.repository_metadata" not in result["declared_scopes"]:
            raise ValueError("metadata is outside the saved GitHub scopes")
        configuration["repositories"] = configuration.get("repositories", [])[:1]
        result["declared_scopes"] = ["github.repository_metadata"]
    elif provider == "azure_repos":
        from denali.connections.azure_repos import AZURE_REPOS_SCOPE_METADATA

        if AZURE_REPOS_SCOPE_METADATA not in result["declared_scopes"]:
            raise ValueError("metadata is outside the saved repository scopes")
        configuration["repositories"] = configuration.get("repositories", [])[:1]
        result["declared_scopes"] = [AZURE_REPOS_SCOPE_METADATA]
    elif provider == "aws":
        result["declared_scopes"] = result["declared_scopes"][:1]
        if configuration.get("coverage_mode") != "selected-resource":
            region = (
                configuration.get("regions")
                or [configuration.get("deployment_region") or "us-east-1"]
            )[0]
            configuration["regions"] = [region]
            configuration["coverage_mode"] = "selected"
    elif provider in {"azure", "gcp"}:
        key = "subscriptions" if provider == "azure" else "projects"
        configuration[key] = configuration.get(key, [])[:1]
        result["declared_scopes"] = result["declared_scopes"][:1]
        result["coverage_plan"] = result["coverage_plan"][:1]
    else:
        result["coverage_plan"] = result["coverage_plan"][:1]
    return result


def probe_target(target, *, adapters=None):
    provider = target["provider"]
    adapters = validation_adapters() if adapters is None else adapters
    validator = adapters.get(provider)
    if validator is None:
        return {"provider": provider, "stage": "configuration", "state": "unknown", "counts": {}}
    # Shared exact-repository identity is checked against the ORIGINAL immutable
    # selection. Only the subsequent validator request is narrowed to one repo.
    if target.get("credential_type") == "platform_shared_github":
        from denali.connections.github import GitHubConnectionValidator
        from denali.integrations.shared_github import SharedGitHubAppClient

        validator = GitHubConnectionValidator(SharedGitHubAppClient(validator._platform, target))
    elif target.get("credential_type") == "platform_shared_azure_repos":
        from denali.connections.azure_repos import AzureReposConnectionValidator
        from denali.integrations.shared_azure_repos import SharedAzureReposClient

        validator = AzureReposConnectionValidator(
            SharedAzureReposClient(validator._platform, target)
        )
    validation = validator.validate(narrowed_probe_target(target))
    results = validation.get("results")
    if not isinstance(results, list) or len(results) > 64:
        raise ValueError("provider returned unsupported diagnostic metadata")
    counts = Counter(
        row.get("state") if row.get("state") in STATES else "unknown" for row in results
    )
    credential = validation.get("credential_state") == "passed"
    state = (
        "passed"
        if credential and results and not (counts["failed"] or counts["unknown"])
        else ("failed" if not credential or counts["failed"] else "unknown")
    )
    # Deliberately omit validation timestamps, observed identities, raw details,
    # account/repository names, returned provider payloads and exception strings.
    return {
        "provider": provider,
        "plane": "bounded_saved_scope_read",
        "stage": "provider_read" if credential else "credential",
        "state": state,
        "counts": {key: counts[key] for key in sorted(STATES)},
        "scope": "one_selected_target_and_first_declared_scope",
    }


def bounded_shasta_probe(*, run=None):
    return _bounded_probe("--shasta", run=run)


def bounded_provider_probe(identifier, *, run=None):
    try:
        if identifier not in OPERATORS and str(UUID(identifier)) != identifier:
            raise ValueError
    except Exception:
        return {"stage": "binding", "state": "unknown", "counts": {}}
    return _bounded_probe(identifier, run=run)


def _bounded_probe(identifier, *, run=None):
    try:
        completed = (run or subprocess.run)(
            [sys.executable, "-m", "denali.deployment_diagnostics", identifier],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )
        if completed.returncode or len(completed.stdout.encode()) > 65536:
            raise ValueError
        value = json.loads(completed.stdout)
        allowed = {"provider", "plane", "stage", "state", "counts", "scope"}
        if (
            not isinstance(value, dict)
            or set(value) - allowed
            or value.get("provider") not in PROVIDERS | {"shasta_workspace"}
            or value.get("stage") not in STAGES
            or value.get("state") not in STATES
        ):
            raise ValueError
        if value.get("plane") not in {
            None,
            "bounded_saved_scope_read",
            "directory_users_metadata",
            "operator_federation",
        } or value.get("scope") not in {None, "one_selected_target_and_first_declared_scope"}:
            raise ValueError
        counts = value.get("counts", {})
        if not isinstance(counts, dict) or any(
            key not in STATES or type(count) is not int or not 0 <= count <= 64
            for key, count in counts.items()
        ):
            raise ValueError
        return value
    except subprocess.TimeoutExpired:
        return {"stage": "deadline", "state": "unknown", "counts": {}}
    except Exception:
        return {"stage": "provider_read", "state": "unknown", "counts": {}}


def operator_probe(identifier):
    provider = "aws" if identifier == "operator:aws" else "gcp"
    try:
        if provider == "aws":
            import boto3

            boto3.Session().client("sts").get_caller_identity()
        else:
            from google.auth.transport.requests import Request

            if identifier == "operator:gcp_native":
                from denali.connections.gcp_credentials import native_gcp_source_credentials

                credential = native_gcp_source_credentials()
            else:
                from google.auth import default

                credential, _ = default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            credential.refresh(Request())
        state = "passed"
    except Exception:
        state = "failed"
    return {
        "provider": provider,
        "plane": "operator_federation",
        "stage": "credential",
        "state": state,
        "counts": {state: 1},
    }


def main():
    try:
        if sys.argv[1] in OPERATORS:
            value = operator_probe(sys.argv[1])
        elif sys.argv[1] == "--shasta":
            from denali.bridges.shasta_workspace import diagnose_pilot_workspace

            result = diagnose_pilot_workspace(probe_index=0)
            statuses = result.get("http_statuses", {})
            passed = bool(statuses) and all(
                type(code) is int and 200 <= code < 300 for code in statuses.values()
            )
            value = {
                "provider": "shasta_workspace",
                "plane": "directory_users_metadata",
                "stage": "provider_read",
                "state": "passed" if passed else "failed",
                "counts": {"passed": 1 if passed else 0, "failed": 0 if passed else 1},
            }
        else:
            target = load_target(sys.argv[1])
            value = probe_target(target)
        print(json.dumps(value, separators=(",", ":")))
        return 0
    except Exception:
        # Child stderr/output is captured and never forwarded by the parent.
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
