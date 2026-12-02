"""Modal deployment for Denali's API, migrations, and durable provider workers."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import modal

from denali.deployment_execution import DeploymentExecution
from denali.native_connection_settings_config import native_enrollment
from denali.worker_limits import (
    COLLECTION_WORKER_TIMEOUT_SECONDS,
    VALIDATION_WORKER_TIMEOUT_SECONDS,
    VULNERABILITY_IMPORT_WORKER_TIMEOUT_SECONDS,
)

APP_NAME = os.environ.get("DENALI_MODAL_APP_NAME", os.environ.get(
    "DENALI_DEPLOYMENT_APP",
    "denali-dev" if os.environ.get("MODAL_ENVIRONMENT") == "denali-dev" else "denali-production",
))
SECRET_NAME = os.environ.get("DENALI_MODAL_SECRET_NAME", os.environ.get(
    "DENALI_DEPLOYMENT_CORE_SECRET", "denali-dev" if APP_NAME == "denali-dev" else "custom-secret",
))
PROVIDER_SECRET_NAME = os.environ.get("DENALI_MODAL_PROVIDER_SECRET_NAME", os.environ.get(
    "DENALI_DEPLOYMENT_PROVIDER_SECRET", "denali-github-provider",
))
SHASTA_BRIDGE_SECRET_NAME = "shasta-denali-bridge"
execution = DeploymentExecution.from_environment(os.environ, app_name=APP_NAME)
if execution.app != APP_NAME:
    raise ValueError("deployment graph app differs from its pinned identity")

# This public deployment selector is copied into every function's runtime
# environment. Container imports do not inherit the deploy shell's variables.
shared_jira_reads_flag = os.environ.get("DENALI_ENABLE_SHARED_JIRA_READS", "false")
if shared_jira_reads_flag not in {"true", "false"}:
    raise ValueError("DENALI_ENABLE_SHARED_JIRA_READS must be true or false")
native_settings_publish_flag = os.environ.get(
    "DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", "false",
)
if native_settings_publish_flag not in {"true", "false"}:
    raise ValueError("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED must be true or false")
native_settings_source = os.environ.get("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", "database")
if native_settings_source not in {"database", "clerk"}:
    raise ValueError("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE must be database or clerk")
if native_settings_source == "clerk":
    if native_settings_publish_flag != "true":
        raise ValueError("native Clerk lookup requires enabled publication")
    if os.environ.get("MODAL_ENVIRONMENT", "") not in {"", "denali-prod", "denali-dev"}:
        raise ValueError("native Clerk lookup requires a recognized Modal environment")
    native_enrollment(os.environ)
native_settings_environment = {
    "denali-prod": "production", "denali-dev": "development",
}.get(os.environ.get("MODAL_ENVIRONMENT", ""))
if native_settings_environment is None:
    # Deploy-shell app names are absent during remote module re-import. The
    # actual Modal environment must take precedence when rebuilding this graph.
    native_settings_environment = (
        "production" if APP_NAME == "denali-production" else "development"
    )

image = (
    modal.Image.debian_slim(python_version="3.12")
    .add_local_file("pyproject.toml", remote_path="/opt/denali/pyproject.toml", copy=True)
    .add_local_file("README.md", remote_path="/opt/denali/README.md", copy=True)
    .add_local_dir("src", remote_path="/opt/denali/src", copy=True)
    .run_commands("pip install '/opt/denali[api,aws,azure,gcp,github,hosted]'")
)
# Modal re-imports this module inside each container without deploy-shell variables.
# Keep every function's dependency graph identical locally and remotely. Workers
# also import the API module, so they need this public origin alongside the
# machine key in the core Modal Secret even though only the API calls it.
shared_connections_origin = os.environ.get("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN")
if shared_connections_origin is None and os.environ.get("MODAL_IS_REMOTE") == "1":
    shared_connections_origin = os.environ.get("DENALI_PLATFORM_CONNECTIONS_ORIGIN")
shared_connections_allowed_org_ids = os.environ.get("DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS")
shared_connections_config = {
    **execution.runtime_configuration(),
    "DENALI_DEPLOYMENT_CORE_SECRET": SECRET_NAME,
    "DENALI_DEPLOYMENT_PROVIDER_SECRET": PROVIDER_SECRET_NAME,
    # Empty is intentional: Modal omits None, which could leave a stale core
    # origin active remotely and change the conditional proxy Secret graph.
    "DENALI_PLATFORM_CONNECTIONS_ORIGIN": shared_connections_origin or "",
    "DENALI_ENABLE_SHARED_JIRA_READS": shared_jira_reads_flag,
    "DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED": native_settings_publish_flag,
    # Always pin the validated source, including its database default. A core
    # Secret cannot silently select Clerk only during remote module re-import.
    "DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE": native_settings_source,
    "DENALI_NATIVE_CONNECTION_SETTINGS_ENVIRONMENT": native_settings_environment,
}
for native_setting_name in (
    "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CLERK_ORG_IDS",
    "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS",
):
    native_setting_value = os.environ.get(native_setting_name)
    if native_setting_value:
        # Source Clerk requires explicit deploy-time pins above, so the gate and
        # runtime always see the same validated enrollment. Source database can
        # retain dormant core enrollment when deploy-time org/ID pins are empty.
        shared_connections_config[native_setting_name] = native_setting_value
workspace_flag = os.environ.get("DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED", "false")
if workspace_flag not in {"true", "false"}:
    raise ValueError("DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED must be true or false")
shared_connections_config["DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED"] = workspace_flag
if shared_connections_allowed_org_ids:
    # Dev already carries its allowlist in the core Modal Secret. Do not shadow
    # that value with an empty deployment variable.
    shared_connections_config["DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS"] = (
        shared_connections_allowed_org_ids
    )
runtime_secrets = [
    modal.Secret.from_name(SECRET_NAME),
    modal.Secret.from_name(PROVIDER_SECRET_NAME),
    modal.Secret.from_dict(shared_connections_config),
]
if shared_connections_origin:
    runtime_secrets.append(modal.Secret.from_name(
        "denali-platform-modal-proxy",
        required_keys=["DENALI_PLATFORM_MODAL_PROXY_KEY", "DENALI_PLATFORM_MODAL_PROXY_SECRET"],
    ))
shared_connections_secrets = runtime_secrets
shasta_bridge_secrets = [
    *runtime_secrets,
    modal.Secret.from_name(SHASTA_BRIDGE_SECRET_NAME),
]
app = modal.App(APP_NAME)
logger = logging.getLogger(__name__)


def _region_options() -> dict[str, str]:
    region = os.environ.get("DENALI_MODAL_REGION", "").strip()
    return {"region": region} if region else {}


@app.function(image=image, secrets=runtime_secrets, timeout=60, retries=0, **_region_options())
def native_connection_settings_manifest(expected_clerk_org_id: str) -> dict:
    """Unscheduled operator-only IDs; no provider calls or connection references."""

    execution.require_active()
    execution.verify_database(os.environ)
    from denali.integrations.native_connection_settings_publisher import native_settings_manifest

    return native_settings_manifest(expected_clerk_org_id)


@app.function(image=image, secrets=runtime_secrets, timeout=60, retries=0, **_region_options())
def preflight_native_connection_settings(expected_clerk_org_id: str) -> dict:
    """Read-only DB/Clerk capacity and binding check, never a metadata write."""

    execution.require_active()
    execution.verify_database(os.environ)
    from denali.integrations.native_connection_settings_publisher import (
        prepare_or_publish_native_settings,
    )

    return prepare_or_publish_native_settings(expected_clerk_org_id, publish=False)


@app.function(image=image, secrets=runtime_secrets, timeout=60, retries=0, **_region_options())
def publish_native_connection_settings(expected_clerk_org_id: str) -> dict:
    """Explicit manifest-scoped publication; disabled unless separately enabled."""

    execution.require_active()
    execution.verify_database(os.environ)
    from denali.integrations.native_connection_settings_publisher import (
        prepare_or_publish_native_settings,
    )

    return prepare_or_publish_native_settings(expected_clerk_org_id, publish=True)


@app.function(image=image, secrets=runtime_secrets, timeout=120, retries=0, **_region_options())
def verify_native_connection_settings_lookup(expected_clerk_org_id: str) -> dict:
    """Exercise the real native lookup without creating a job or calling a provider."""

    execution.require_active()
    execution.verify_database(os.environ)
    from denali.integrations.native_connection_settings_publisher import (
        verify_native_settings_lookup,
    )

    return verify_native_settings_lookup(expected_clerk_org_id)


if native_settings_publish_flag == "true" and execution.is_active:
    @app.function(
        image=image, secrets=runtime_secrets, schedule=modal.Period(seconds=60),
        timeout=60, retries=0, **_region_options(),
    )
    def native_connection_settings_tick() -> dict:
        """Refresh the one explicit native six-ID manifest, without running collection."""
        execution.require_active()
        from denali.integrations.native_connection_settings_publisher import (
            NativePublisherConfig,
            prepare_or_publish_native_settings,
        )

        try:
            config = NativePublisherConfig.from_environment()
            if config is None:
                return {"enabled": False, "publication_acknowledged": False}
            receipt = prepare_or_publish_native_settings(
                config.organization_id, publish=True, config=config,
            )
        except Exception as error:
            # A timed-out PATCH may have committed; never claim zero writes.
            logger.error("native connection settings publication unconfirmed (%s)",
                         type(error).__name__, exc_info=False)
            raise RuntimeError("native connection settings publication unconfirmed") from None
        if receipt.get("partial"):
            logger.error("native connection settings publication partial after acknowledgement",
                         extra={key: receipt[key] for key in (
                             "published_connection_count", "missing_connection_count",
                             "invalid_connection_count", "budget_omitted_connection_count",
                         )})
            raise RuntimeError(
                "native connection settings publication partial after acknowledgement"
            )
        return receipt


@app.function(image=image, secrets=shared_connections_secrets, **_region_options())
def sync_shared_aws_connections(clerk_org_id: str) -> dict[str, int]:
    """Operator-triggered pilot; no change to Denali's AWS execution path."""

    execution.require_active()
    execution.verify_database(os.environ)

    from denali.integrations.shared_connections import publish_aws_snapshot

    return publish_aws_snapshot(clerk_org_id)


def _configure_aws_oidc() -> None:
    """Expose Modal's short-lived identity token through boto's standard provider chain."""

    role_arn = os.environ.get("DENALI_MODAL_AWS_ROLE_ARN")
    identity_token = os.environ.get("MODAL_IDENTITY_TOKEN")
    if not role_arn or not identity_token:
        return
    token_path = Path("/tmp/denali-modal-identity-token")
    token_path.write_text(identity_token, encoding="utf-8")
    os.environ["AWS_ROLE_ARN"] = role_arn
    os.environ["AWS_WEB_IDENTITY_TOKEN_FILE"] = str(token_path)
    os.environ.setdefault("AWS_ROLE_SESSION_NAME", "denali-modal")


def _configure_gcp_oidc() -> None:
    """Expose Modal's short-lived identity token through Google ADC."""

    from denali.hosted import configure_gcp_external_account

    configure_gcp_external_account()


def _validators():
    from denali.deployment_diagnostics import validation_adapters

    return validation_adapters()


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=VALIDATION_WORKER_TIMEOUT_SECONDS,
    retries=0,
    **_region_options(),
)
def validation_worker(job_id: str, read_only_diagnostic: bool = False) -> dict | None:
    if type(read_only_diagnostic) is not bool:
        raise ValueError("diagnostic selector must be literal boolean")
    if read_only_diagnostic:
        if execution.mode not in {"active", "standby"}:
            return {"stage": "configuration", "state": "unknown", "counts": {}}
        # Private SDK-only diagnostic, under this EXISTING trusted OIDC subject.
        # Normal dispatch still supplies only its durable job UUID.
        execution.verify_database(os.environ, required=True)
        _configure_aws_oidc()
        _configure_gcp_oidc()
        from denali.deployment_diagnostics import bounded_provider_probe

        return bounded_provider_probe(job_id)
    if not execution.allows_existing_jobs:
        return
    execution.verify_database(os.environ)
    from denali.api.validation import run_durable_validation_job
    from denali.store.repository import PostgresInventoryRepository

    _configure_aws_oidc()
    _configure_gcp_oidc()
    dsn = os.environ["DENALI_DSN"]
    run_durable_validation_job(
        PostgresInventoryRepository(dsn),
        _validators(),
        job_id,
        timeout_seconds=int(os.environ.get("DENALI_AWS_ONBOARDING_VALIDATION_SECONDS", "900")),
        retry_seconds=int(os.environ.get("DENALI_AWS_ONBOARDING_RETRY_SECONDS", "10")),
        on_healthy=_queue_primary_collection,
    )


def _dispatch_validation(job_id: str) -> str | None:
    if not execution.allows_existing_jobs:
        return None
    call = validation_worker.spawn(job_id)
    return call.object_id


_PRIMARY_COLLECTION_KINDS = {
    "aws": "aws_deployments",
    "azure": "azure_deployments",
    "entra": "entra_ai",
    "gcp": "gcp_deployments",
    "github": "github_source",
    "azure_repos": "azure_repos_source",
    "google_workspace": "google_workspace_ai",
}


def _queue_collection(repository, tenant_id: str, connection_id: str, kind: str) -> None:
    if not execution.allows_existing_jobs:
        return
    job, created = repository.create_connection_collection_job(
        tenant_id, connection_id, collection_kind=kind
    )
    if not created:
        return
    if execution.mode == "draining" and kind == "github_source":
        return
    job_id = str(job["id"])
    try:
        call = collection_worker.spawn(job_id)
        repository.set_connection_collection_call_id(job_id, call.object_id)
    except Exception as error:
        if kind == "github_source":
            logger.warning(
                "GitHub automatic collection dispatch is unconfirmed (%s)",
                type(error).__name__,
                extra={"tenant_id": tenant_id, "connection_id": connection_id,
                       "job_id": job_id, "error_type": type(error).__name__},
            )
            return
        repository.fail_connection_collection_job(
            job_id, "Unable to dispatch automatic collection worker."
        )
        raise


def _queue_primary_collection(tenant_id: str, connection_id: str, provider: str) -> None:
    if not execution.allows_existing_jobs:
        return
    from denali.store.repository import PostgresInventoryRepository

    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    if provider == "aws":
        from denali.connections import AWS_SCOPE_AGENT_RUNTIME_ACTIVITY

        connection = repository.get_connection_validation_target(tenant_id, connection_id)
        if connection is None:
            raise RuntimeError("validated AWS connection is unavailable")
        scopes = set(connection.get("declared_scopes", []))
        if scopes - {AWS_SCOPE_AGENT_RUNTIME_ACTIVITY}:
            _queue_collection(repository, tenant_id, connection_id, "aws_deployments")
        if AWS_SCOPE_AGENT_RUNTIME_ACTIVITY in scopes:
            _queue_collection(repository, tenant_id, connection_id, "aws_agent_runtime")
        return
    if provider == "azure":
        from denali.connections import AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY

        connection = repository.get_connection_validation_target(tenant_id, connection_id)
        if connection is None:
            raise RuntimeError("validated Azure connection is unavailable")
        scopes = set(connection.get("declared_scopes", []))
        if scopes - {AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY}:
            _queue_collection(repository, tenant_id, connection_id, "azure_deployments")
        if AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY in scopes:
            _queue_collection(repository, tenant_id, connection_id, "azure_agent_runtime")
        return
    kind = _PRIMARY_COLLECTION_KINDS.get(provider)
    if kind is None:
        raise RuntimeError("validated provider has no collection workflow")
    _queue_collection(repository, tenant_id, connection_id, kind)


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=COLLECTION_WORKER_TIMEOUT_SECONDS,
    retries=0,
    **_region_options(),
)
def collection_worker(job_id: str, read_only_diagnostic: bool = False) -> dict | None:
    if type(read_only_diagnostic) is not bool:
        raise ValueError("diagnostic selector must be literal boolean")
    if read_only_diagnostic:
        from denali.deployment_diagnostics import OPERATORS, bounded_provider_probe

        if execution.mode not in {"active", "standby"} or job_id not in OPERATORS:
            return {"stage": "configuration", "state": "unknown", "counts": {}}
        execution.verify_database(os.environ, required=True)
        _configure_aws_oidc()
        _configure_gcp_oidc()
        return bounded_provider_probe(job_id)
    if not execution.allows_collection(job_id, os.environ.get("DENALI_DSN", "")):
        return
    execution.verify_database(os.environ)
    from denali.api.app import (
        _azure_repos_client_from_environment,
        _entra_consent_client_from_environment,
        _github_app_from_environment,
        _google_workspace_operator_from_environment,
    )
    from denali.api.collection import run_durable_collection_job
    from denali.connectors.aws_agent_runtime_activity import (
        AwsConnectionAgentRuntimeCollector,
    )
    from denali.connectors.aws_deployments import AwsConnectionDeploymentCollector
    from denali.connectors.azure_agent_runtime_activity import (
        AzureConnectionAgentRuntimeCollector,
    )
    from denali.connectors.azure_deployments import AzureConnectionDeploymentCollector
    from denali.connectors.azure_repos_repository import AzureReposRepositoryCollector
    from denali.connectors.entra_connection import EntraConnectionCollector
    from denali.connectors.gcp_deployments import GcpConnectionDeploymentCollector
    from denali.connectors.github_repository import GitHubRepositoryCollector
    from denali.connectors.google_workspace import GoogleWorkspaceConnectionCollector
    from denali.integrations.shared_azure_repos import AzureReposCollectorRouter
    from denali.integrations.shared_azure_runtime import AzureRuntimeCollectorRouter
    from denali.integrations.shared_connections_client import SharedConnectionsClient
    from denali.integrations.shared_github import GitHubCollectorRouter
    from denali.integrations.shared_google_workspace import WorkspaceCollectorRouter
    from denali.integrations.shared_microsoft import MicrosoftCollectorRouter
    from denali.store.repository import PostgresInventoryRepository

    _configure_aws_oidc()
    _configure_gcp_oidc()
    entra_client = _entra_consent_client_from_environment()
    github_app = _github_app_from_environment()
    platform = SharedConnectionsClient.from_environment()
    github_collector = GitHubRepositoryCollector(github_app) if github_app else None
    azure_repos_client = _azure_repos_client_from_environment()
    workspace_operator = _google_workspace_operator_from_environment()
    run_durable_collection_job(
        PostgresInventoryRepository(os.environ["DENALI_DSN"]),
        {
            "aws_deployments": AwsConnectionDeploymentCollector(),
            "aws_agent_runtime": AwsConnectionAgentRuntimeCollector(),
            "azure_deployments": MicrosoftCollectorRouter(
                "azure", AzureConnectionDeploymentCollector(), platform
            ),
            "azure_agent_runtime": AzureRuntimeCollectorRouter(
                AzureConnectionAgentRuntimeCollector(), platform
            ),
            "entra_ai": MicrosoftCollectorRouter(
                "entra", EntraConnectionCollector(entra_client) if entra_client else None, platform
            )
            if entra_client or platform
            else None,
            "gcp_deployments": GcpConnectionDeploymentCollector(),
            "github_source": (
                GitHubCollectorRouter(github_collector, platform) if platform else github_collector
            ),
            "azure_repos_source": (
                AzureReposCollectorRouter(
                    AzureReposRepositoryCollector(azure_repos_client)
                    if azure_repos_client
                    else None,
                    platform,
                )
                if platform
                else AzureReposRepositoryCollector(azure_repos_client)
                if azure_repos_client
                else None
            ),
            "google_workspace_ai": (
                WorkspaceCollectorRouter(
                    GoogleWorkspaceConnectionCollector(workspace_operator)
                    if workspace_operator
                    else None,
                    platform,
                )
                if platform
                else GoogleWorkspaceConnectionCollector(workspace_operator)
                if workspace_operator
                else None
            ),
        },
        job_id,
        on_succeeded=_after_collection_succeeded,
        dispatch_continuation=_dispatch_collection,
    )


def _after_collection_succeeded(
    tenant_id: str,
    connection_id: str,
    collection_kind: str,
    _result: dict[str, object],
) -> None:
    """Refresh dependent source correlation and tenant-wide derived conclusions."""
    if not execution.allows_existing_jobs:
        return

    from denali.store.repository import PostgresInventoryRepository

    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    if collection_kind in {"aws_deployments", "azure_deployments", "gcp_deployments"}:
        for provider, collection_kind in (
            ("github", "github_source"),
            ("azure_repos", "azure_repos_source"),
        ):
            for source_connection_id in repository.list_healthy_connection_ids(
                tenant_id, provider=provider
            ):
                _queue_collection(repository, tenant_id, source_connection_id, collection_kind)
    repository.evaluate_runtime_detections(tenant_id)
    repository.evaluate_issues(tenant_id)


def _dispatch_collection(job_id: str) -> str | None:
    if not execution.allows_collection(job_id, os.environ.get("DENALI_DSN", "")):
        return None
    call = collection_worker.spawn(job_id)
    return call.object_id


@app.function(
    image=image,
    secrets=runtime_secrets,
    schedule=modal.Period(minutes=1) if execution.is_active else None,
    timeout=300,
    retries=0,
    **_region_options(),
)
def resume_github_source_collections() -> dict[str, int]:
    """Recover committed continuations; never perform provider reads in a scheduler."""

    if not execution.is_active:
        return {"eligible": 0, "queued": 0, "failed": 0}

    from denali.api.collection import queue_due_github_collection_jobs
    from denali.store.repository import PostgresInventoryRepository

    return queue_due_github_collection_jobs(
        PostgresInventoryRepository(os.environ["DENALI_DSN"]),
        _dispatch_collection,
        limit=100,
    )


@app.function(
    image=image,
    secrets=runtime_secrets,
    schedule=modal.Period(minutes=5) if execution.is_active else None,
    timeout=300,
    retries=0,
    **_region_options(),
)
def schedule_aws_agent_runtime_collection() -> dict[str, int]:
    """Queue restart-safe AgentCore telemetry jobs; never collect in the scheduler."""

    if not execution.is_active:
        return {"eligible": 0, "queued": 0, "failed": 0}

    from denali.api.collection import queue_due_aws_agent_runtime_collections
    from denali.store.repository import PostgresInventoryRepository

    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    return queue_due_aws_agent_runtime_collections(
        repository,
        lambda tenant_id, connection_id: _queue_collection(
            repository, tenant_id, connection_id, "aws_agent_runtime"
        ),
        interval_minutes=5,
        limit=200,
    )


@app.function(
    image=image,
    secrets=runtime_secrets,
    schedule=modal.Period(minutes=5) if execution.is_active else None,
    timeout=300,
    retries=0,
    **_region_options(),
)
def schedule_azure_agent_runtime_collection() -> dict[str, int]:
    """Queue restart-safe Foundry telemetry jobs; never collect in the scheduler."""

    if not execution.is_active:
        return {"eligible": 0, "queued": 0, "failed": 0}

    from denali.api.collection import queue_due_azure_agent_runtime_collections
    from denali.store.repository import PostgresInventoryRepository

    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    return queue_due_azure_agent_runtime_collections(
        repository,
        lambda tenant_id, connection_id: _queue_collection(
            repository, tenant_id, connection_id, "azure_agent_runtime"
        ),
        interval_minutes=5,
        limit=200,
    )


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=VULNERABILITY_IMPORT_WORKER_TIMEOUT_SECONDS,
    retries=0,
    **_region_options(),
)
def vulnerability_import_worker(job_id: str) -> None:
    if not execution.allows_existing_jobs:
        return
    execution.verify_database(os.environ)
    from denali.api.evidence_import import (
        S3EvidenceReportStore,
        run_durable_vulnerability_import_job,
    )
    from denali.store.repository import PostgresInventoryRepository

    _configure_aws_oidc()
    run_durable_vulnerability_import_job(
        PostgresInventoryRepository(os.environ["DENALI_DSN"]),
        S3EvidenceReportStore(
            os.environ.get("DENALI_EVIDENCE_BUCKET") or os.environ["DENALI_AWS_ONBOARDING_BUCKET"]
        ),
        job_id,
    )


def _dispatch_vulnerability_import(job_id: str) -> str | None:
    if not execution.allows_existing_jobs:
        return None
    call = vulnerability_import_worker.spawn(job_id)
    return call.object_id


@app.function(image=image, secrets=runtime_secrets, timeout=900, retries=0, **_region_options())
def resource_write_worker(request_id: str) -> None:
    """Execute one approved durable ID; default-off, no API-container state."""
    if not execution.is_active:
        return
    execution.verify_database(os.environ)
    from denali.api.gateway_auth import ClerkMembershipChecker
    from denali.resource_writes.service import RemediationService
    from denali.store.repository import PostgresInventoryRepository

    service = RemediationService.from_environment(
        PostgresInventoryRepository(os.environ.get("DENALI_DSN", "")),
        ClerkMembershipChecker(os.environ.get("CLERK_SECRET_KEY", "")),
    )
    if service is not None:
        service.execute(request_id)


def _dispatch_resource_write(request_id: str) -> str | None:
    if not execution.is_active:
        return None
    return resource_write_worker.spawn(request_id).object_id


@app.function(
    image=image,
    secrets=shared_connections_secrets,
    min_containers=1,
    scaledown_window=600,
    timeout=300,
    **_region_options(),
)
@modal.asgi_app(requires_proxy_auth=True)
def api():
    from denali.api.app import create_app

    _configure_aws_oidc()
    _configure_gcp_oidc()
    return create_app(
        auth_mode="clerk",
        validation_dispatcher=_dispatch_validation,
        collection_dispatcher=_dispatch_collection,
        vulnerability_import_dispatcher=_dispatch_vulnerability_import,
        resource_write_dispatcher=_dispatch_resource_write,
        migrate_on_start=False,
    )


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=300,
    **_region_options(),
)
def refresh_active_connections(limit: int = 100) -> dict[str, int]:
    """Durably refresh every bounded active connection after an operator-approved release."""

    execution.require_active()
    execution.verify_database(os.environ)

    from denali.api.maintenance import dispatch_active_connection_refresh
    from denali.store.repository import PostgresInventoryRepository

    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    summary = dispatch_active_connection_refresh(
        repository,
        lambda job_id: validation_worker.spawn(job_id).object_id,
        limit=limit,
    )
    print(" ".join(f"{key}={value}" for key, value in summary.items()))
    if summary["failed"]:
        raise RuntimeError("one or more validation workers could not be dispatched")
    return summary


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=120,
    **_region_options(),
)
def active_connection_status(limit: int = 100) -> list[dict[str, str]]:
    """Print identifier-only validation and collection state for release acceptance."""

    execution.require_active()
    execution.verify_database(os.environ)

    from denali.store.repository import PostgresInventoryRepository

    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    repository = PostgresInventoryRepository(os.environ["DENALI_DSN"])
    rows = repository.list_active_connection_refs(limit=limit)
    statuses: list[dict[str, str]] = []
    for row in rows:
        tenant_id = str(row["tenant_id"])
        connection_id = str(row["connection_id"])
        provider = str(row["provider"])
        validation = repository.connection_validation_status(tenant_id, connection_id)
        collection_kind = _PRIMARY_COLLECTION_KINDS[provider]
        collection = repository.connection_collection_status(
            tenant_id, connection_id, collection_kind=collection_kind
        )
        last_result = collection["last_result"] or {}
        status = {
            "tenant_id": tenant_id,
            "connection_id": connection_id,
            "provider": provider,
            "health": str(row["health_state"]),
            "validation": str(validation["state"]),
            "last_validation": str((validation["last_result"] or {}).get("state", "none")),
            "collection": str(collection["state"]),
            "last_collection": str(last_result.get("state", "none")),
        }
        statuses.append(status)
        print(" ".join(f"{key}={value}" for key, value in status.items()))
    return statuses


@app.function(
    image=image,
    secrets=shasta_bridge_secrets,
    timeout=2400,
    retries=0,
    **_region_options(),
)
def collect_shasta_pilot_workspace() -> dict[str, object]:
    """Run the opt-in, operator-bound Shasta Workspace pilot from Denali's WIF identity."""

    execution.require_active()
    execution.verify_database(os.environ)

    from denali.bridges.shasta_workspace import collect_pilot_workspace

    _configure_gcp_oidc()
    receipt = collect_pilot_workspace()
    print(
        "shasta_workspace_snapshot "
        f"source_id={receipt['source_id']} snapshot_id={receipt['snapshot_id']} "
        f"replayed={receipt['replayed']} body_sha256={receipt['body_sha256']}"
    )
    return receipt


@app.function(
    image=image,
    secrets=shasta_bridge_secrets,
    timeout=240,
    retries=0,
    **_region_options(),
)
def diagnose_shasta_pilot_workspace(read_only_diagnostic: bool = False) -> dict[str, object]:
    """Return only the failing Workspace authorization stage and HTTP statuses."""

    if type(read_only_diagnostic) is not bool:
        raise ValueError("diagnostic selector must be literal boolean")
    if read_only_diagnostic:
        if execution.mode not in {"active", "standby"}:
            return {"stage": "configuration", "state": "unknown", "counts": {}}
        execution.verify_database(os.environ, required=True)
        _configure_gcp_oidc()
        from denali.deployment_diagnostics import bounded_shasta_probe

        return bounded_shasta_probe()
    execution.require_active()
    execution.verify_database(os.environ)

    from denali.bridges.shasta_workspace import diagnose_pilot_workspace

    _configure_gcp_oidc()
    return diagnose_pilot_workspace()


@app.function(
    image=image, secrets=runtime_secrets, timeout=20, retries=0, **_region_options(),
)
def migration_execution_identity() -> dict[str, str]:
    """Return only graph identity, without touching a pre-migration database."""
    return execution.public_identity()


@app.function(
    image=image, secrets=runtime_secrets, timeout=20, retries=0, **_region_options(),
)
def migration_database_identity() -> dict:
    """Pure source configuration identity; no database connection or source data."""
    from denali.deployment_readiness import database_identity_from_environment

    return {**database_identity_from_environment(), "deployment": execution.public_identity()}



@app.function(
    image=image, secrets=runtime_secrets, timeout=20, retries=0, **_region_options(),
)
def migration_runtime_safety() -> dict:
    """No-network proof that this reviewed graph carries the nonexecuting fences."""
    from denali.deployment_readiness import database_identity_from_environment

    execution.verify_database(os.environ, required=execution.workspace == "transilience-dev")
    return {
        "protocol": 1, "identity": execution.public_identity(),
        **database_identity_from_environment(),
        "schema_preparation": execution.prepare_source_schema,
        "runtime_fences": True,
    }


@app.function(
    image=image, secrets=runtime_secrets, timeout=60, retries=0, **_region_options(),
)
def migration_readiness_snapshot() -> dict:
    """Read-only deployment/job metadata, with no cleanup, provider calls or dispatch."""
    from denali.deployment_readiness import snapshot_from_environment

    return snapshot_from_environment()


@app.function(
    image=image, secrets=runtime_secrets, timeout=25, retries=0, **_region_options(),
)
def migration_provider_probe_manifest() -> dict:
    """Read exact active connection IDs only; no providers, tenant creation or jobs."""
    execution.verify_database(os.environ, required=True)
    from denali.deployment_diagnostics import provider_probe_manifest

    return provider_probe_manifest()


@app.function(
    image=image, secrets=runtime_secrets, timeout=25, retries=0, **_region_options(),
)
def migration_handoff_snapshot() -> dict:
    """Bounded full evidence fingerprints; no leases, callbacks or provider calls."""
    from denali.deployment_readiness import handoff_snapshot_from_environment

    return handoff_snapshot_from_environment()


@app.function(
    image=image, secrets=runtime_secrets, timeout=25, retries=0, **_region_options(),
)
def migration_expired_runtime_manifest(source_pin: dict) -> dict:
    """Private read-only discovery; no jobs are expired, retried or dispatched."""
    from denali.deployment_job_maintenance import expired_runtime_manifest

    return expired_runtime_manifest(source_pin)


@app.function(
    image=image, secrets=runtime_secrets, timeout=25, retries=0, **_region_options(),
)
def migration_expire_runtime_jobs(manifest: dict, source_pin: dict) -> dict:
    """Protected controller only, after source draining and zero-input proof."""
    from denali.deployment_job_maintenance import expire_runtime_manifest

    return expire_runtime_manifest(manifest, source_pin)


@app.function(
    image=image, secrets=runtime_secrets, timeout=25, retries=0, **_region_options(),
)
def migration_reconcile_runtime_jobs(manifest: dict, source_pin: dict) -> dict:
    """Read exact prior claim metadata after a confirmed or ambiguous expiry."""
    from denali.deployment_job_maintenance import reconcile_runtime_manifest

    return reconcile_runtime_manifest(manifest, source_pin)


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=600,
    **_region_options(),
)
def migrate_database() -> None:
    execution.require_schema_preparation(os.environ)
    from denali.store.db import migrate

    dsn = os.environ.get("DENALI_MIGRATION_DSN") or os.environ["DENALI_DSN"]
    migrate(dsn)


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=60,
    **_region_options(),
)
def database_status() -> None:
    """Print non-sensitive migration state for deployment verification."""

    execution.require_active()
    execution.verify_database(os.environ)

    import psycopg

    dsn = os.environ.get("DENALI_MIGRATION_DSN") or os.environ["DENALI_DSN"]
    with psycopg.connect(dsn) as connection:
        database_name = connection.execute("SELECT current_database()").fetchone()[0]
        rows = connection.execute(
            "SELECT version FROM schema_migration ORDER BY version"
        ).fetchall()
    latest = rows[-1][0] if rows else "none"
    print(f"database={database_name} migrations={len(rows)} latest={latest}")


@app.function(
    image=image,
    secrets=runtime_secrets,
    timeout=60,
    **_region_options(),
)
def configuration_status(required_groups: str = "core") -> None:
    """Print presence-only configuration and fail when required groups are incomplete."""

    from denali.hosted_configuration import configuration_report, require_configuration

    report = configuration_report(os.environ)
    for group, missing in report.items():
        state = "ready" if not missing else "incomplete"
        missing_text = ",".join(missing) if missing else "none"
        print(f"group={group} state={state} missing={missing_text}")
    required = tuple(group.strip() for group in required_groups.split(",") if group.strip())
    if not required:
        raise ValueError("at least one configuration group is required")
    require_configuration(report, required)
