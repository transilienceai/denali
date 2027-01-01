"""Inventory-first Denali API."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from time import monotonic, sleep
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import urlencode, urlsplit
from uuid import UUID, uuid4

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from denali.api.access_requests import ACCESS_REQUEST_PATH, register_access_request_routes
from denali.api.auth import (
    AuthContext,
    AuthenticationError,
    AuthorizationError,
    ClerkAuthenticator,
    RequestAuthenticator,
)
from denali.api.capabilities import GATEWAY_COLLECTION_KINDS, read_route
from denali.api.clerk_admin import (
    ClerkAdminError,
    ClerkBackendOrganizationAdmin,
    ClerkOrganizationAdmin,
)
from denali.api.collection import COLLECTION_KINDS_BY_PROVIDER, run_durable_collection_job
from denali.api.connection_capabilities import connection_summary, setup_summary, shared_summary
from denali.api.connection_catalog import (
    connection_presentation,
    platform_statuses,
    provider_catalog,
)
from denali.api.connection_workflows import new_return_state, state_digest, workflow_projection
from denali.api.evidence_import import (
    MAX_REPORT_BYTES,
    EvidenceReportStore,
    S3EvidenceReportStore,
    encode_report,
    validate_report_pair,
)
from denali.api.gateway_auth import (
    ClerkGatewayVerifier,
    ClerkMembershipChecker,
    GatewayVerifier,
    MembershipChecker,
)
from denali.api.github_oidc import (
    GitHubActionsIdentity,
    GitHubActionsTokenVerifier,
    GitHubOidcAuthenticationError,
    GitHubOidcVerifier,
)
from denali.api.runtime_evidence import (
    RuntimeEvidenceObjectStore,
    install_runtime_evidence_exception_handler,
    register_runtime_evidence_routes,
    runtime_evidence_store_from_environment,
)
from denali.api.shared_azure_repos import register_shared_azure_repos_routes
from denali.api.validation import run_durable_validation_job
from denali.api.workspace_creators import ClerkWorkspaceCreatorCheck, WorkspaceCreatorCheck
from denali.behavioral_runtime import (
    DEFAULT_MODEL,
    DEFAULT_MODEL_REVISION,
    POLICY_VERSION,
    configured_policy_reasoner,
)
from denali.connections import (
    AWS_COVERAGE_AUTOMATIC,
    AWS_COVERAGE_SELECTED,
    AWS_SCOPE_AGENT_RUNTIME_ACTIVITY,
    AWS_SCOPE_BEDROCK_AGENTS,
    AWS_SCOPES,
    AZURE_CLOUD_PUBLIC,
    AZURE_DEFAULT_SCOPES,
    AZURE_REPOS_SCOPE_CONTENTS,
    AZURE_REPOS_SCOPES,
    AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY,
    AZURE_SCOPES,
    ENTRA_SCOPES,
    GCP_SCOPES,
    GITHUB_SCOPE_REPOSITORY_CONTENTS,
    GITHUB_SCOPES,
    GOOGLE_WORKSPACE_SCOPES,
    AwsCloudFormationLauncher,
    AwsConnectionValidator,
    AzureConnectionValidator,
    AzureReposClient,
    AzureReposConnectionValidator,
    AzureSetupScriptLauncher,
    EntraAdminConsentClient,
    EntraConnectionValidator,
    GcpConnectionPrincipalProvisioner,
    GcpConnectionValidator,
    GcpSetupScriptLauncher,
    GitHubAppClient,
    GitHubConnectionValidator,
    GoogleWorkspaceConnectionValidator,
    GoogleWorkspaceOperator,
    aws_connection_coverage_plan,
    azure_coverage_plan,
    azure_repos_coverage_plan,
    entra_coverage_plan,
    gcp_coverage_plan,
    github_coverage_plan,
    google_workspace_coverage_plan,
    valid_azure_devops_organization,
)
from denali.connections.aws import render_cloudformation
from denali.connections.gcp import valid_gcp_project_id
from denali.connections.gcp_credentials import (
    NATIVE_GCP_CREDENTIAL_PROFILE,
    NATIVE_GCP_PROVIDER_ENV,
    NATIVE_GCP_RUNTIME_ENV,
)
from denali.connections.github import valid_github_login
from denali.connectors.aws_agent_runtime_activity import AwsConnectionAgentRuntimeCollector
from denali.connectors.aws_deployments import AwsConnectionDeploymentCollector
from denali.connectors.azure_agent_runtime_activity import (
    AzureConnectionAgentRuntimeCollector,
)
from denali.connectors.azure_deployments import AzureConnectionDeploymentCollector
from denali.connectors.azure_repos_repository import AzureReposRepositoryCollector
from denali.connectors.container_images import normalize_image_digest
from denali.connectors.entra_connection import EntraConnectionCollector
from denali.connectors.gcp_deployments import GcpConnectionDeploymentCollector
from denali.connectors.github_repository import GitHubRepositoryCollector
from denali.connectors.google_workspace import GoogleWorkspaceConnectionCollector
from denali.deployment_execution import DeploymentExecution, canary_read_allowed
from denali.domain import ActivityBatch, FindingBatch, InventoryBatch
from denali.domain.inventory import ASSET_CATEGORY_KINDS, InventoryCategory
from denali.integrations import shared_jira
from denali.integrations.shared_aws_probe import probe_shared_bedrock_agents
from denali.integrations.shared_aws_session import shared_aws_selected_resource_enabled
from denali.integrations.shared_azure_repos import (
    AzureReposCollectorRouter,
    AzureReposValidatorRouter,
    shared_azure_repos_enabled,
)
from denali.integrations.shared_azure_runtime import AzureRuntimeCollectorRouter
from denali.integrations.shared_connections_client import (
    SharedConnectionsClient,
    SharedConnectionsError,
)
from denali.integrations.shared_gcp import selected_projects, shared_gcp_enabled
from denali.integrations.shared_github import (
    GitHubCollectorRouter,
    GitHubValidatorRouter,
    SharedGitHubAppClient,
    normalize_shared_repositories,
    safe_install_url,
    same_github_authorization_boundary,
    shared_github_binding_id,
    shared_github_enabled,
)
from denali.integrations.shared_google_workspace import (
    CREDENTIAL_TYPE as SHARED_WORKSPACE_CREDENTIAL_TYPE,
)
from denali.integrations.shared_google_workspace import (
    PIN_FIELDS as WORKSPACE_PIN_FIELDS,
)
from denali.integrations.shared_google_workspace import (
    ROOT as WORKSPACE_BROKER_ROOT,
)
from denali.integrations.shared_google_workspace import (
    WorkspaceCollectorRouter,
    WorkspaceValidatorRouter,
    full_bundle,
    require_ready,
    shared_google_workspace_enabled,
    workspace_projection,
)
from denali.integrations.shared_microsoft import (
    SHARED_AZURE_SCOPES,
    MicrosoftCollectorRouter,
    MicrosoftValidatorRouter,
    selected_subscriptions,
    shared_microsoft_enabled,
)
from denali.investigations import InvestigationConflictError
from denali.resource_writes.api import INTERNAL_PATH as RESOURCE_ACTION_PATH
from denali.resource_writes.api import register_remediation_routes
from denali.resource_writes.service import RemediationService
from denali.resource_writes.templates import PURPOSES as RESOURCE_PURPOSES
from denali.store.db import migrate
from denali.store.repository import GatewayConnectionJobCooldown, PostgresInventoryRepository

logger = logging.getLogger(__name__)

DEFAULT_LOCAL_TENANT = "00000000-0000-4000-8000-000000000001"
MAX_GATEWAY_IMPORT_BYTES = 2 * 1024 * 1024
MAX_GATEWAY_EXPORT_BYTES = 2 * 1024 * 1024


class InventoryReader(Protocol):
    def ingest(self, tenant_id: str, batch: InventoryBatch) -> dict[str, int]: ...

    def ingest_activity(self, tenant_id: str, batch: ActivityBatch) -> dict[str, int]: ...

    def ingest_findings(self, tenant_id: str, batch: FindingBatch) -> dict[str, int]: ...

    def resolve_tenant(self, clerk_organization_id: str) -> str: ...

    def existing_tenant(self, clerk_organization_id: str) -> str | None: ...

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
    ) -> dict[str, Any]: ...

    def list_connections(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def list_connection_summaries(
        self, tenant_id: str, *, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], bool]: ...

    def get_connection_summary(
        self, tenant_id: str, connection_id: str
    ) -> dict[str, Any] | None: ...

    def list_healthy_connection_ids(
        self, tenant_id: str, *, provider: str, limit: int = 50
    ) -> list[str]: ...

    def get_connection(self, tenant_id: str, connection_id: str) -> dict[str, Any] | None: ...

    def get_connection_validation_target(
        self, tenant_id: str, connection_id: str
    ) -> dict[str, Any] | None: ...

    def record_connection_validation(
        self, tenant_id: str, connection_id: str, validation: dict[str, Any]
    ) -> dict[str, Any] | None: ...

    def create_connection_validation_job(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        wait_for_credentials: bool,
        wait_for_healthy: bool,
    ) -> tuple[dict[str, Any], bool]: ...

    def create_gateway_connection_job_idempotent(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        job_type: str,
        collection_kind: str | None,
        actor: str,
        idempotency_key: str,
    ) -> tuple[dict[str, Any], bool]: ...

    def connection_validation_job_state(self, tenant_id: str, connection_id: str) -> str: ...

    def connection_job_status(
        self, tenant_id: str, connection_id: str, job_id: str, *, job_type: str
    ) -> dict[str, Any] | None: ...

    def create_connection_collection_job(
        self, tenant_id: str, connection_id: str, *, collection_kind: str
    ) -> tuple[dict[str, Any], bool]: ...

    def set_connection_collection_call_id(self, job_id: str, call_id: str) -> None: ...

    def fail_connection_collection_job(self, job_id: str, summary: str) -> None: ...

    def record_connection_collection_failure(
        self, job_id: str, summary: str, *, max_attempts: int
    ) -> bool: ...

    def connection_collection_status(
        self, tenant_id: str, connection_id: str, *, collection_kind: str
    ) -> dict[str, Any]: ...

    def record_connection_launch(
        self, tenant_id: str, connection_id: str, launch: dict[str, Any]
    ) -> dict[str, Any] | None: ...

    def record_connection_setup_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        setup_token_sha256: str,
    ) -> dict[str, Any] | None: ...

    def record_gcp_connection_setup_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        setup_token_sha256: str,
    ) -> dict[str, Any] | None: ...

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
    ) -> dict[str, Any] | None: ...

    def complete_gcp_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_setup_token_sha256: str,
        projects: list[dict[str, str]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None: ...

    def record_entra_consent_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        state_sha256: str,
    ) -> dict[str, Any] | None: ...

    def fail_entra_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        failed_at: datetime,
    ) -> bool: ...

    def complete_entra_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        entra_tenant_id: str,
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None: ...

    def complete_google_workspace_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None: ...

    def record_github_install_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        launch: dict[str, Any],
        state_sha256: str,
    ) -> dict[str, Any] | None: ...

    def record_github_install_return(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_install_state_sha256: str,
        installation_id: int,
        oauth: dict[str, Any],
    ) -> dict[str, Any] | None: ...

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
    ) -> dict[str, Any] | None: ...

    def record_azure_repos_oauth_launch(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        oauth: dict[str, Any],
    ) -> dict[str, Any] | None: ...

    def stage_azure_repos_repository_selection(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        expected_state_sha256: str,
        repositories: list[dict[str, Any]],
        authorized_at: datetime,
        expires_at: datetime,
    ) -> dict[str, Any] | None: ...

    def complete_azure_repos_connection_setup(
        self,
        tenant_id: str,
        connection_id: str,
        *,
        repositories: list[dict[str, Any]],
        coverage_plan: list[dict[str, Any]],
        completed_at: datetime,
    ) -> dict[str, Any] | None: ...

    def disable_connection(self, tenant_id: str, connection_id: str) -> dict[str, Any] | None: ...

    def delete_connection(self, tenant_id: str, connection_id: str) -> str: ...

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
    ) -> list[dict[str, Any]]: ...

    def count_assets(
        self,
        tenant_id: str,
        *,
        kind: str | None = None,
        kinds: tuple[str, ...] | None = None,
        lifecycle: str = "active",
        governance: str | None = None,
        search: str | None = None,
    ) -> int: ...

    def get_asset(self, tenant_id: str, asset_id: str) -> dict[str, Any] | None: ...

    def summary(self, tenant_id: str) -> dict[str, Any]: ...

    def latest_coverage(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def list_findings(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_finding(self, tenant_id: str, finding_id: str) -> dict[str, Any] | None: ...

    def finding_summary(self, tenant_id: str) -> dict[str, Any]: ...

    def list_vulnerabilities(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_vulnerability(self, tenant_id: str, vulnerability_id: str) -> dict[str, Any] | None: ...

    def vulnerability_summary(self, tenant_id: str) -> dict[str, Any]: ...

    def create_vulnerability_import_job(
        self,
        tenant_id: str,
        *,
        job_id: str,
        target_asset_id: str,
        syft_object_key: str,
        grype_object_key: str,
        authoritative: bool,
    ) -> dict[str, Any]: ...

    def set_vulnerability_import_call_id(self, job_id: str, call_id: str) -> None: ...

    def fail_vulnerability_import_job(self, job_id: str, summary: str) -> None: ...

    def vulnerability_import_status(self, tenant_id: str, job_id: str) -> dict[str, Any] | None: ...

    def github_ci_repository_context(
        self, connection_id: str, *, repository_id: int, repository_full_name: str
    ) -> dict[str, Any] | None: ...

    def resolve_workload_by_image_digest(
        self, tenant_id: str, image_digest: str
    ) -> dict[str, Any]: ...

    def create_github_vulnerability_import_upload(
        self, tenant_id: str, **values: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def github_vulnerability_import_upload(
        self, tenant_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def queue_github_vulnerability_import_job(
        self, tenant_id: str, **values: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def list_issues(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_issue(self, tenant_id: str, issue_id: str) -> dict[str, Any] | None: ...

    def issue_summary(self, tenant_id: str) -> dict[str, Any]: ...

    def latest_issue_evaluations(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def code_to_cloud_deployments(
        self, tenant_id: str, *, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]: ...

    def code_to_cloud_observations(
        self, tenant_id: str, *, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]: ...

    def deployment_targets(self, tenant_id: str) -> list[dict[str, Any]]: ...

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
    ) -> list[dict[str, Any]]: ...

    def get_activity(self, tenant_id: str, activity_id: str) -> dict[str, Any] | None: ...

    def activity_summary(
        self, tenant_id: str, *, include_fixtures: bool = False
    ) -> dict[str, Any]: ...

    def list_runtime_sessions(
        self,
        tenant_id: str,
        *,
        provider: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_runtime_session(
        self, tenant_id: str, session_key: str, *, activity_limit: int = 2_000
    ) -> dict[str, Any] | None: ...

    def list_runtime_detections(
        self,
        tenant_id: str,
        *,
        state: str | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_runtime_detection(self, tenant_id: str, detection_id: str) -> dict[str, Any] | None: ...

    def investigation_summary(self, tenant_id: str) -> dict[str, Any]: ...

    def list_investigations(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        priority: str | None = None,
        primary_detection_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def get_investigation(self, tenant_id: str, investigation_id: str) -> dict[str, Any] | None: ...

    def create_investigation(
        self, tenant_id: str, detection_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def update_investigation(
        self, tenant_id: str, investigation_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def link_investigation_detection(
        self, tenant_id: str, investigation_id: str, detection_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def create_runtime_response_request(
        self, tenant_id: str, detection_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def review_runtime_response_request(
        self, tenant_id: str, detection_id: str, response_id: str, **values: Any
    ) -> dict[str, Any] | None: ...

    def runtime_detection_summary(self, tenant_id: str) -> dict[str, Any]: ...

    def latest_runtime_detection_evaluations(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def create_runtime_behavior_job(
        self, tenant_id: str, *, window_hours: int, requested_by: str
    ) -> tuple[dict[str, Any], bool]: ...

    def set_runtime_behavior_call_id(self, job_id: str, call_id: str) -> None: ...

    def fail_runtime_behavior_job(self, job_id: str, summary: str) -> None: ...

    def runtime_behavior_job_status(self, tenant_id: str, job_id: str) -> dict[str, Any] | None: ...

    def latest_runtime_behavior_job(self, tenant_id: str) -> dict[str, Any] | None: ...

    def list_runtime_behavior_evaluations(
        self, tenant_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]: ...

    def set_governance(
        self,
        tenant_id: str,
        asset_id: str,
        *,
        status: str,
        owner: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any] | None: ...


class GovernanceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(pattern="^(approved|unreviewed|unwanted)$")
    owner: str | None = Field(default=None, max_length=256)
    notes: str | None = Field(default=None, max_length=4000)


class BehavioralRuntimeEvaluationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_hours: int = Field(default=24, ge=1, le=168)


GatewayCollectionKind = Literal[
    "aws_deployments",
    "aws_agent_runtime",
    "azure_deployments",
    "azure_agent_runtime",
    "gcp_deployments",
    "entra_ai",
    "github_source",
    "azure_repos_source",
    "google_workspace_ai",
]


class GatewayValidateJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: Literal[True]

    @field_validator("confirm", mode="before")
    @classmethod
    def require_explicit_confirmation(cls, value: Any) -> Any:
        if value is not True:
            raise ValueError("confirm must be true")
        return value


class GatewayCollectJob(GatewayValidateJob):
    collection_kind: GatewayCollectionKind


class GitHubCollectionRequest(BaseModel):
    """Browser recovery of one current result; never a repository selection."""

    model_config = ConfigDict(extra="forbid")
    retry_of: UUID


class RuntimeResponseCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_type: Literal[
        "preserve_and_investigate",
        "disable_agent_runtime",
        "revoke_tool_access",
        "block_model",
        "rotate_execution_identity",
    ]
    target_asset_id: UUID | None = None
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def require_action_target(self) -> RuntimeResponseCreate:
        if self.action_type != "preserve_and_investigate" and self.target_asset_id is None:
            raise ValueError("the selected response requires an exact evidence-linked target")
        return self


class RuntimeResponseReview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    review_note: str | None = Field(default=None, max_length=2000)


InvestigationStatus = Literal["open", "in_progress", "monitoring", "closed"]
InvestigationPriority = Literal["critical", "high", "medium", "low"]


class InvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection_id: UUID
    title: str | None = Field(default=None, min_length=1, max_length=180)
    summary: str = Field(default="", max_length=4000)
    priority: InvestigationPriority | None = None
    assign_to_self: StrictBool = True

    @field_validator("title", mode="after")
    @classmethod
    def clean_optional_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("title must contain non-whitespace text")
        return cleaned

    @field_validator("summary", mode="after")
    @classmethod
    def clean_summary(cls, value: str) -> str:
        return value.strip()


class InvestigationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=1, max_length=180)
    summary: str | None = Field(default=None, max_length=4000)
    status: InvestigationStatus | None = None
    priority: InvestigationPriority | None = None
    assign_to_self: StrictBool | None = None

    @field_validator("title", mode="after")
    @classmethod
    def clean_optional_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("title must contain non-whitespace text")
        return cleaned

    @field_validator("summary", mode="after")
    @classmethod
    def clean_optional_summary(cls, value: str | None) -> str | None:
        return None if value is None else value.strip()

    @model_validator(mode="after")
    def require_change(self) -> InvestigationUpdate:
        changed_fields = self.model_fields_set - {"expected_version"}
        if not changed_fields:
            raise ValueError("at least one investigation change is required")
        if any(getattr(self, field) is None for field in changed_fields):
            raise ValueError("investigation changes cannot be null")
        return self


class InvestigationDetectionLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection_id: UUID
    expected_version: int = Field(ge=1)


class VulnerabilityImportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_asset_id: UUID
    syft_report: dict[str, Any]
    grype_report: dict[str, Any]
    authoritative: bool = True


class GatewayVulnerabilityImportCreate(VulnerabilityImportCreate):
    authoritative: StrictBool = True
    expected_org_id: str = Field(pattern=r"^org_[A-Za-z0-9]+$", max_length=128)
    confirmed: Literal[True]

    @field_validator("confirmed", mode="before")
    @classmethod
    def require_explicit_confirmation(cls, value: Any) -> Any:
        if value is not True:
            raise ValueError("confirmed must be true")
        return value


class EvidenceReportDeclaration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    size_bytes: int = Field(ge=1, le=MAX_REPORT_BYTES)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class GitHubVulnerabilityImportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    image_digest: str = Field(pattern=r"^sha256:[0-9a-fA-F]{64}$")
    syft: EvidenceReportDeclaration
    grype: EvidenceReportDeclaration
    authoritative: bool = True


class AwsSelectedResource(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    kind: Literal["lambda_zip"]
    function_arn: str = Field(min_length=1, max_length=300)
    execution_role_arn: str = Field(min_length=1, max_length=300)
    expected_model_id: str = Field(min_length=1, max_length=300)


class AwsConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["aws"] = "aws"
    display_name: str = Field(min_length=1, max_length=120)
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    partition: Literal["aws", "aws-us-gov", "aws-cn"] = "aws"
    deployment_region: str = "us-east-1"
    coverage_mode: Literal["automatic", "selected", "selected-resource"] = AWS_COVERAGE_AUTOMATIC
    selected_resource: AwsSelectedResource | None = None
    regions: list[str] = Field(default_factory=list, max_length=40)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(AWS_SCOPES), min_length=1, max_length=len(AWS_SCOPES)
    )
    role_name: str = Field(
        default="DenaliSecurityAuditRole",
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9+=,.@_-]+$",
    )

    @model_validator(mode="after")
    def exact_resource_boundary(self):
        from denali.connections.aws_selected_resource import (
            AWS_COVERAGE_RESOURCE,
            connection_selection,
        )

        if self.selected_resource is not None or self.coverage_mode == AWS_COVERAGE_RESOURCE:
            reader_role = f"arn:{self.partition}:iam::{self.account_id}:role/{self.role_name}"
            selected = self.selected_resource.model_dump() if self.selected_resource else None
            connection_selection(
                {
                    "provider": "aws",
                    "credential_type": "aws_assume_role",
                    "declared_scopes": self.declared_scopes,
                    "credential_reference": {"role_arn": reader_role},
                    "configuration": {
                        "account_id": self.account_id,
                        "partition": self.partition,
                        "coverage_mode": self.coverage_mode,
                        "regions": self.regions,
                        "deployment_region": self.deployment_region,
                        "role_name": self.role_name,
                        "selected_resource": selected,
                    },
                }
            )
        return self


class SharedAwsConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: str = Field(pattern=r"^[0-9]{12}$")
    partition: Literal["aws", "aws-us-gov", "aws-cn"] = "aws"
    role_name: Literal["TransilienceSecurityAuditRole"] = "TransilienceSecurityAuditRole"
    deployment_region: str = "us-east-1"
    coverage_mode: Literal["automatic", "selected", "selected-resource"] = AWS_COVERAGE_AUTOMATIC
    selected_resource: AwsSelectedResource | None = None
    regions: list[str] = Field(default_factory=list, max_length=40)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(AWS_SCOPES), min_length=1, max_length=len(AWS_SCOPES)
    )

    @model_validator(mode="after")
    def selected_resource_boundary(self) -> SharedAwsConnectionCreate:
        if self.coverage_mode == "selected-resource" or self.selected_resource is not None:
            from denali.connections.aws_selected_resource import parse_selection

            selection = parse_selection(
                self.selected_resource.model_dump() if self.selected_resource else None
            )
            if (
                self.coverage_mode != "selected-resource"
                or self.declared_scopes != ["aws.code_to_cloud"]
                or self.regions != [selection.region]
                or self.deployment_region != selection.region
                or self.account_id != selection.account_id
                or self.partition != selection.partition
            ):
                raise ValueError(
                    "selected-resource setup requires its exact account, Region and scope"
                )
        return self


class SharedAwsReadProbeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    region: str = Field(min_length=5, max_length=32, pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$")


class SharedAwsUseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    region: str | None = Field(
        default=None, min_length=5, max_length=32, pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$"
    )
    coverage_mode: Literal["automatic", "selected", "selected-resource"] = AWS_COVERAGE_SELECTED
    selected_resource: AwsSelectedResource | None = None
    regions: list[Annotated[str, Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$")]] = Field(
        default_factory=list, max_length=40
    )
    deployment_region: str | None = Field(
        default=None, min_length=5, max_length=32, pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$"
    )
    declared_scopes: list[str] = Field(
        default_factory=lambda: [AWS_SCOPE_BEDROCK_AGENTS],
        min_length=1,
        max_length=len(AWS_SCOPES),
    )

    @model_validator(mode="after")
    def selected_boundary(self) -> SharedAwsUseInput:
        if self.coverage_mode == "selected-resource" or self.selected_resource is not None:
            from denali.connections.aws_selected_resource import parse_selection

            selection = parse_selection(
                self.selected_resource.model_dump() if self.selected_resource else None
            )
            if (
                self.coverage_mode != "selected-resource"
                or self.declared_scopes != ["aws.code_to_cloud"]
                or self.region is not None
                or self.regions != [selection.region]
                or self.deployment_region not in {None, selection.region}
            ):
                raise ValueError("selected-resource attachment requires exact Region and scope")
            self.deployment_region = selection.region
            return self
        if self.region is not None:
            if (
                self.regions
                or self.coverage_mode != AWS_COVERAGE_SELECTED
                or self.deployment_region not in {None, self.region}
            ):
                raise ValueError("legacy Region cannot be combined with another coverage boundary")
            self.regions = [self.region]
            self.deployment_region = self.region
        if len(set(self.regions)) != len(self.regions):
            raise ValueError("shared AWS Regions must be unique")
        if self.coverage_mode == AWS_COVERAGE_SELECTED:
            if not self.regions:
                raise ValueError("selected coverage requires Regions")
            self.deployment_region = self.deployment_region or self.regions[0]
            if self.deployment_region not in self.regions:
                raise ValueError("deployment Region must be selected")
        else:
            if self.regions:
                raise ValueError("automatic coverage discovers enabled Regions")
            self.deployment_region = self.deployment_region or "us-east-1"
        if not set(self.declared_scopes) <= set(AWS_SCOPES) or len(
            set(self.declared_scopes)
        ) != len(self.declared_scopes):
            raise ValueError("invalid shared AWS scopes")
        return self


class SharedGitHubUseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    declared_scopes: list[str] = Field(
        default_factory=lambda: list(GITHUB_SCOPES), min_length=1, max_length=len(GITHUB_SCOPES)
    )
    repository_ids: list[Annotated[int, Field(strict=True, gt=0)]] | None = Field(
        default=None, min_length=1, max_length=500
    )

    @model_validator(mode="after")
    def valid_scopes(self) -> SharedGitHubUseInput:
        if (
            len(set(self.declared_scopes)) != len(self.declared_scopes)
            or not set(self.declared_scopes) <= set(GITHUB_SCOPES)
            or "github.repository_metadata" not in self.declared_scopes
        ):
            raise ValueError("invalid shared GitHub scopes")
        if self.repository_ids is not None and len(set(self.repository_ids)) != len(
            self.repository_ids
        ):
            raise ValueError("shared GitHub repository IDs are duplicated")
        return self


class SharedGitHubSetupInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID = Field(default_factory=uuid4)
    connection_id: UUID | None = None
    platform_connection_id: UUID | None = None


class SharedGcpProject(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    number: str = Field(pattern=r"^[0-9]{6,20}$")


class SharedGcpUseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    declared_scopes: list[str] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def check_scopes(self):
        if len(set(self.declared_scopes)) != len(self.declared_scopes) or not set(
            self.declared_scopes
        ) <= set(GCP_SCOPES):
            raise ValueError("invalid shared Google Cloud scopes")
        return self


class SharedGcpCreate(SharedGcpUseInput):
    request_id: UUID
    display_name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 _.()-]+$")
    projects: list[SharedGcpProject] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def check_projects(self):
        selected_projects([project.model_dump() for project in self.projects])
        if not self.display_name.strip():
            raise ValueError("display_name must not be blank")
        self.display_name = self.display_name.strip()
        self.projects.sort(key=lambda project: project.id)
        self.declared_scopes.sort()
        return self


class SharedGcpDelete(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmation_name: str = Field(min_length=1, max_length=100)


class SharedWorkspaceSetup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: UUID
    request_id: UUID
    declared_scopes: list[str] = Field(default_factory=lambda: list(GOOGLE_WORKSPACE_SCOPES))

    @model_validator(mode="after")
    def fixed_bundle(self):
        if not full_bundle(self.declared_scopes):
            raise ValueError("Workspace requires the fixed two-plane bundle")
        return self


class SharedWorkspaceAttach(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SharedMicrosoftUseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    declared_scopes: list[str] = Field(min_length=1, max_length=5)

    @model_validator(mode="after")
    def check_scopes(self):
        scopes = set(self.declared_scopes)
        if len(scopes) != len(self.declared_scopes) or not (
            scopes <= set(SHARED_AZURE_SCOPES) or scopes == set(ENTRA_SCOPES)
        ):
            raise ValueError("invalid shared Microsoft scopes")
        self.declared_scopes.sort()
        return self


class SharedMicrosoftSubscription(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    name: str | None = Field(default=None, min_length=1, max_length=100)


class SharedMicrosoftCreate(SharedMicrosoftUseInput):
    request_id: UUID
    display_name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 _.()-]+$")
    tenant_id: UUID
    subscriptions: list[SharedMicrosoftSubscription] | None = Field(
        default=None, min_length=1, max_length=8
    )

    @model_validator(mode="after")
    def check_plan(self):
        if not self.display_name.strip():
            raise ValueError("display_name must not be blank")
        self.display_name = self.display_name.strip()
        if self.subscriptions is not None:
            selected_subscriptions(
                [item.model_dump(mode="json", exclude_none=True) for item in self.subscriptions]
            )
            self.subscriptions.sort(key=lambda item: str(item.id))
        return self


class AzureConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["azure"] = "azure"
    display_name: str = Field(min_length=1, max_length=120)
    tenant_id: UUID
    cloud: Literal["AzureCloud"] = AZURE_CLOUD_PUBLIC
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(AZURE_DEFAULT_SCOPES),
        min_length=1,
        max_length=len(AZURE_SCOPES),
    )


class AzureSetupCompletion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    completion_code: str = Field(min_length=16, max_length=32768)


class EntraConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["entra"] = "entra"
    display_name: str = Field(min_length=1, max_length=120)
    tenant_id: UUID
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(ENTRA_SCOPES), min_length=1, max_length=len(ENTRA_SCOPES)
    )


class GcpConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["gcp"] = "gcp"
    display_name: str = Field(min_length=1, max_length=120)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(GCP_SCOPES), min_length=1, max_length=len(GCP_SCOPES)
    )


class GcpSetupCompletion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    completion_code: str = Field(min_length=16, max_length=32768)


class GitHubConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["github"] = "github"
    display_name: str = Field(min_length=1, max_length=120)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(GITHUB_SCOPES),
        min_length=1,
        max_length=len(GITHUB_SCOPES),
    )


class AzureReposConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["azure_repos"] = "azure_repos"
    display_name: str = Field(min_length=1, max_length=120)
    tenant_id: UUID
    organization: str = Field(min_length=1, max_length=50)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(AZURE_REPOS_SCOPES),
        min_length=1,
        max_length=len(AZURE_REPOS_SCOPES),
    )


class AzureReposSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository_ids: list[UUID] = Field(min_length=1, max_length=500)


class GoogleWorkspaceConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["google_workspace"] = "google_workspace"
    display_name: str = Field(min_length=1, max_length=120)
    admin_email: str = Field(min_length=3, max_length=320)
    declared_scopes: list[str] = Field(
        default_factory=lambda: list(GOOGLE_WORKSPACE_SCOPES),
        min_length=1,
        max_length=len(GOOGLE_WORKSPACE_SCOPES),
    )


OrganizationRole = Literal["org:member", "org:admin"]


class BulkOrganizationInvite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    emails: list[str] = Field(min_length=1, max_length=50)
    role: OrganizationRole = "org:member"


class OrganizationUserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: str
    first_name: str | None = Field(default=None, max_length=100)
    last_name: str | None = Field(default=None, max_length=100)
    role: OrganizationRole = "org:member"


ConnectionCreate = Annotated[
    AwsConnectionCreate
    | AzureConnectionCreate
    | EntraConnectionCreate
    | GcpConnectionCreate
    | GitHubConnectionCreate
    | AzureReposConnectionCreate
    | GoogleWorkspaceConnectionCreate,
    Field(discriminator="provider"),
]


class GatewayConnectionGuard(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_org_id: str = Field(min_length=5, max_length=128, pattern=r"^org_[A-Za-z0-9]+$")
    confirmed: Literal[True]

    @model_validator(mode="before")
    @classmethod
    def require_explicit_confirmation(cls, value):
        if not isinstance(value, dict) or value.get("confirmed") is not True:
            raise ValueError("explicit confirmation is required")
        return value


class GatewayConnectionCreate(GatewayConnectionGuard):
    action: Literal["create"]
    connection: ConnectionCreate


class GatewayConnectionSetupLaunch(GatewayConnectionGuard):
    action: Literal["setup-launch"]
    connection_id: UUID
    provider: Literal["aws", "azure", "entra", "gcp", "github", "azure_repos"]


class GatewayConnectionSetupComplete(GatewayConnectionGuard):
    action: Literal["setup-complete"]
    connection_id: UUID
    provider: Literal["azure", "gcp", "google_workspace", "azure_repos"]
    completion_code: str | None = Field(default=None, min_length=16, max_length=32768)
    repository_ids: list[UUID] | None = Field(default=None, min_length=1, max_length=500)

    @model_validator(mode="after")
    def require_provider_completion(self):
        if self.provider in {"azure", "gcp"}:
            if self.completion_code is None or self.repository_ids is not None:
                raise ValueError("this provider requires only a completion_code")
        elif self.provider == "azure_repos":
            if self.repository_ids is None or self.completion_code is not None:
                raise ValueError("Azure Repos requires only repository_ids")
        elif self.completion_code is not None or self.repository_ids is not None:
            raise ValueError("Workspace completion accepts no provider payload")
        return self


class GatewayConnectionDisable(GatewayConnectionGuard):
    action: Literal["disable", "delete"]
    connection_id: UUID
    confirmation_name: str = Field(min_length=1, max_length=120)


class GatewaySharedConnectionCreate(GatewayConnectionGuard):
    action: Literal["shared-create"]
    connection: SharedAwsConnectionCreate


class GatewaySharedConnectionAttach(GatewayConnectionGuard):
    action: Literal["shared-attach"]
    connection_id: UUID
    region: str = Field(min_length=5, max_length=32, pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$")
    declared_scopes: list[str] = Field(min_length=1, max_length=len(AWS_SCOPES))


class GatewaySharedConnectionControl(GatewayConnectionGuard):
    action: Literal["shared-disable", "shared-validate", "shared-probe"]
    connection_id: UUID
    confirmation_account_id: str = Field(pattern=r"^[0-9]{12}$")
    region: str | None = Field(
        default=None, min_length=5, max_length=32, pattern=r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$"
    )

    @model_validator(mode="after")
    def require_probe_region(self):
        if (self.action == "shared-probe") != (self.region is not None):
            raise ValueError("only shared-probe requires a region")
        return self


GatewayConnectionAction = Annotated[
    GatewayConnectionCreate
    | GatewayConnectionSetupLaunch
    | GatewayConnectionSetupComplete
    | GatewayConnectionDisable
    | GatewaySharedConnectionCreate
    | GatewaySharedConnectionAttach
    | GatewaySharedConnectionControl,
    Field(discriminator="action"),
]


def create_app(
    *,
    repository: InventoryReader | None = None,
    connection_validator: AwsConnectionValidator | None = None,
    azure_connection_validator: AzureConnectionValidator | None = None,
    entra_connection_validator: EntraConnectionValidator | None = None,
    gcp_connection_validator: GcpConnectionValidator | None = None,
    google_workspace_connection_validator: GoogleWorkspaceConnectionValidator | None = None,
    cloudformation_launcher: AwsCloudFormationLauncher | None = None,
    azure_setup_launcher: AzureSetupScriptLauncher | None = None,
    entra_consent_client: EntraAdminConsentClient | None = None,
    google_workspace_operator: GoogleWorkspaceOperator | None = None,
    gcp_principal_provisioner: GcpConnectionPrincipalProvisioner | None = None,
    gcp_setup_launcher: GcpSetupScriptLauncher | None = None,
    azure_deployment_collector: AzureConnectionDeploymentCollector | None = None,
    azure_agent_runtime_collector: AzureConnectionAgentRuntimeCollector | None = None,
    aws_deployment_collector: AwsConnectionDeploymentCollector | None = None,
    aws_agent_runtime_collector: AwsConnectionAgentRuntimeCollector | None = None,
    gcp_deployment_collector: GcpConnectionDeploymentCollector | None = None,
    github_app_client: GitHubAppClient | None = None,
    github_connection_validator: GitHubConnectionValidator | None = None,
    github_repository_collector: GitHubRepositoryCollector | None = None,
    azure_repos_client: AzureReposClient | None = None,
    azure_repos_connection_validator: AzureReposConnectionValidator | None = None,
    azure_repos_repository_collector: AzureReposRepositoryCollector | None = None,
    entra_connection_collector: EntraConnectionCollector | None = None,
    google_workspace_connection_collector: GoogleWorkspaceConnectionCollector | None = None,
    onboarding_validation_timeout_seconds: int | None = None,
    onboarding_validation_retry_seconds: int | None = None,
    tenant_id: str | None = None,
    auth_mode: Literal["local", "clerk"] | None = None,
    authenticator: RequestAuthenticator | None = None,
    results_gateway_verifier: GatewayVerifier | None = None,
    gateway_membership_checker: MembershipChecker | None = None,
    clerk_organization_admin: ClerkOrganizationAdmin | None = None,
    workspace_creator_check: WorkspaceCreatorCheck | None = None,
    validation_dispatcher: Callable[[str], str | None] | None = None,
    collection_dispatcher: Callable[[str], str | None] | None = None,
    vulnerability_import_dispatcher: Callable[[str], str | None] | None = None,
    behavioral_runtime_dispatcher: Callable[[str], str | None] | None = None,
    behavior_reasoner_configured: bool | None = None,
    evidence_report_store: EvidenceReportStore | None = None,
    runtime_evidence_store: RuntimeEvidenceObjectStore | None = None,
    runtime_evidence_dispatcher: Callable[[str], str | None] | None = None,
    runtime_evidence_cleanup_dispatcher: Callable[[str], str | None] | None = None,
    github_actions_token_verifier: GitHubActionsTokenVerifier | None = None,
    shared_connections_client: SharedConnectionsClient | None = None,
    resource_write_service: RemediationService | None = None,
    resource_write_dispatcher: Callable[[str], str | None] | None = None,
    migrate_on_start: bool = True,
) -> FastAPI:
    configured_dsn = os.environ.get("DENALI_DSN")
    configured_tenant = tenant_id or os.environ.get("DENALI_TENANT_ID", DEFAULT_LOCAL_TENANT)
    configured_auth_mode = auth_mode or os.environ.get("DENALI_AUTH_MODE", "local")
    if configured_auth_mode not in {"local", "clerk"}:
        raise ValueError("DENALI_AUTH_MODE must be 'local' or 'clerk'")
    configured_execution = (
        DeploymentExecution.from_environment(os.environ)
        if configured_auth_mode == "clerk" else DeploymentExecution()
    )
    if configured_auth_mode == "clerk":
        configured_execution.verify_database(os.environ)
    configured_authenticator = authenticator or (
        ClerkAuthenticator.from_environment() if configured_auth_mode == "clerk" else None
    )
    configured_results_gateway_verifier = results_gateway_verifier
    if configured_results_gateway_verifier is None and configured_auth_mode == "clerk":
        gateway_machine_id = os.environ.get("DENALI_RESULTS_GATEWAY_MACHINE_ID", "")
        receiver_machine_id = os.environ.get("DENALI_RESULTS_RECEIVER_MACHINE_ID", "")
        if gateway_machine_id or receiver_machine_id:
            configured_results_gateway_verifier = ClerkGatewayVerifier(
                os.environ.get("DENALI_PLATFORM_MACHINE_SECRET_KEY", ""),
                gateway_machine_id,
                receiver_machine_id,
            )
    configured_gateway_membership_checker = gateway_membership_checker
    if (
        configured_gateway_membership_checker is None
        and configured_results_gateway_verifier is not None
        and os.environ.get("CLERK_SECRET_KEY")
    ):
        configured_gateway_membership_checker = ClerkMembershipChecker(
            os.environ["CLERK_SECRET_KEY"]
        )
    configured_clerk_organization_admin = clerk_organization_admin
    if (
        configured_clerk_organization_admin is None
        and configured_auth_mode == "clerk"
        and os.environ.get("CLERK_SECRET_KEY")
    ):
        configured_clerk_organization_admin = ClerkBackendOrganizationAdmin.from_environment()
    configured_workspace_creator_check = workspace_creator_check
    if configured_workspace_creator_check is None and configured_auth_mode == "clerk":
        # Missing only where a test brings its own authenticator: Clerk's needs the same key.
        if secret_key := os.environ.get("CLERK_SECRET_KEY", "").strip():
            configured_workspace_creator_check = ClerkWorkspaceCreatorCheck(secret_key)
    configured_launcher = cloudformation_launcher or _cloudformation_launcher_from_environment()
    configured_azure_launcher = azure_setup_launcher or _azure_setup_launcher_from_environment()
    configured_entra_client = entra_consent_client or _entra_consent_client_from_environment()
    configured_workspace_operator = (
        google_workspace_operator or _google_workspace_operator_from_environment()
    )
    configured_gcp_provisioner = (
        gcp_principal_provisioner or _gcp_principal_provisioner_from_environment()
    )
    configured_gcp_launcher = gcp_setup_launcher or _gcp_setup_launcher_from_environment()
    configured_github_app = github_app_client or _github_app_from_environment()
    configured_azure_repos_client = azure_repos_client or _azure_repos_client_from_environment()
    configured_evidence_store = evidence_report_store or _evidence_store_from_environment()
    configured_runtime_evidence_store = (
        runtime_evidence_store or runtime_evidence_store_from_environment()
    )
    configured_shared_connections_client = (
        shared_connections_client or SharedConnectionsClient.from_environment()
    )
    configured_github_actions_verifier = github_actions_token_verifier
    if (
        configured_github_actions_verifier is None
        and configured_auth_mode == "clerk"
        and configured_evidence_store is not None
    ):
        configured_github_actions_verifier = GitHubOidcVerifier()
    onboarding_validation_timeout = (
        onboarding_validation_timeout_seconds
        if onboarding_validation_timeout_seconds is not None
        else _bounded_environment_integer(
            "DENALI_AWS_ONBOARDING_VALIDATION_SECONDS",
            default=900,
            minimum=60,
            maximum=1800,
        )
    )
    onboarding_validation_retry = (
        onboarding_validation_retry_seconds
        if onboarding_validation_retry_seconds is not None
        else _bounded_environment_integer(
            "DENALI_AWS_ONBOARDING_RETRY_SECONDS", default=10, minimum=2, maximum=60
        )
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        canary = configured_auth_mode == "clerk" and configured_execution.mode == "canary"
        if repository is not None:
            if canary:
                if not isinstance(repository, PostgresInventoryRepository):
                    raise ValueError("canary requires the read-only PostgreSQL repository")
                app.state.repository = repository.as_read_only()
            else:
                app.state.repository = repository
        elif configured_dsn:
            if migrate_on_start and configured_auth_mode == "local":
                migrate(configured_dsn)
            app.state.repository = PostgresInventoryRepository(configured_dsn, read_only=canary)
        else:
            app.state.repository = None
        app.state.deployment_execution = configured_execution
        app.state.tenant_id = configured_tenant
        app.state.auth_mode = configured_auth_mode
        app.state.authenticator = configured_authenticator
        app.state.results_gateway_verifier = configured_results_gateway_verifier
        app.state.gateway_membership_checker = configured_gateway_membership_checker
        app.state.resource_write_service = resource_write_service or (
            RemediationService.from_environment(
                app.state.repository, configured_gateway_membership_checker
            )
        )
        app.state.resource_write_dispatcher = resource_write_dispatcher
        app.state.clerk_organization_admin = configured_clerk_organization_admin
        app.state.workspace_creator_check = configured_workspace_creator_check
        app.state.validation_dispatcher = validation_dispatcher
        app.state.collection_dispatcher = collection_dispatcher
        app.state.vulnerability_import_dispatcher = vulnerability_import_dispatcher
        app.state.behavioral_runtime_dispatcher = behavioral_runtime_dispatcher
        if behavior_reasoner_configured is not None:
            app.state.behavior_reasoner_configured = (
                behavior_reasoner_configured and behavioral_runtime_dispatcher is not None
            )
        else:
            app.state.behavior_reasoner_configured = (
                behavioral_runtime_dispatcher is not None
                and configured_policy_reasoner() is not None
            )
        app.state.behavior_reasoner_model = (
            DEFAULT_MODEL
            if behavior_reasoner_configured is True
            else os.environ.get("DENALI_BEHAVIOR_REASONER_MODEL", DEFAULT_MODEL)
        )
        app.state.behavior_reasoner_revision = (
            DEFAULT_MODEL_REVISION
            if behavior_reasoner_configured is True
            else os.environ.get("DENALI_BEHAVIOR_REASONER_REVISION", DEFAULT_MODEL_REVISION)
        )
        app.state.evidence_report_store = configured_evidence_store
        app.state.runtime_evidence_store = configured_runtime_evidence_store
        app.state.runtime_evidence_dispatcher = runtime_evidence_dispatcher
        app.state.runtime_evidence_cleanup_dispatcher = runtime_evidence_cleanup_dispatcher
        app.state.shared_connections_client = configured_shared_connections_client
        app.state.github_actions_token_verifier = configured_github_actions_verifier
        app.state.connection_validator = connection_validator or AwsConnectionValidator()
        app.state.azure_connection_validator = MicrosoftValidatorRouter(
            "azure",
            azure_connection_validator or AzureConnectionValidator(),
            configured_shared_connections_client,
        )
        native_entra_validator = entra_connection_validator or (
            EntraConnectionValidator(configured_entra_client) if configured_entra_client else None
        )
        app.state.entra_connection_validator = (
            MicrosoftValidatorRouter(
                "entra", native_entra_validator, configured_shared_connections_client
            )
            if native_entra_validator or configured_shared_connections_client
            else None
        )
        app.state.google_workspace_connection_validator = google_workspace_connection_validator or (
            GoogleWorkspaceConnectionValidator(configured_workspace_operator)
            if configured_workspace_operator is not None
            else None
        )
        app.state.gcp_connection_validator = gcp_connection_validator or GcpConnectionValidator()
        app.state.cloudformation_launcher = configured_launcher
        app.state.azure_setup_launcher = configured_azure_launcher
        app.state.entra_consent_client = configured_entra_client
        app.state.google_workspace_operator = configured_workspace_operator
        app.state.gcp_principal_provisioner = configured_gcp_provisioner
        app.state.gcp_setup_launcher = configured_gcp_launcher
        app.state.azure_deployment_collector = MicrosoftCollectorRouter(
            "azure",
            azure_deployment_collector or AzureConnectionDeploymentCollector(),
            configured_shared_connections_client,
        )
        app.state.azure_agent_runtime_collector = AzureRuntimeCollectorRouter(
            azure_agent_runtime_collector or AzureConnectionAgentRuntimeCollector(),
            configured_shared_connections_client,
        )
        app.state.aws_deployment_collector = (
            aws_deployment_collector or AwsConnectionDeploymentCollector()
        )
        app.state.aws_agent_runtime_collector = (
            aws_agent_runtime_collector or AwsConnectionAgentRuntimeCollector()
        )
        app.state.gcp_deployment_collector = (
            gcp_deployment_collector or GcpConnectionDeploymentCollector()
        )
        app.state.github_app_client = configured_github_app
        legacy_github_validator = github_connection_validator or (
            GitHubConnectionValidator(configured_github_app)
            if configured_github_app is not None
            else None
        )
        legacy_github_collector = github_repository_collector or (
            GitHubRepositoryCollector(configured_github_app)
            if configured_github_app is not None
            else None
        )
        app.state.github_connection_validator = (
            GitHubValidatorRouter(legacy_github_validator, configured_shared_connections_client)
            if configured_shared_connections_client is not None
            else legacy_github_validator
        )
        app.state.github_repository_collector = (
            GitHubCollectorRouter(legacy_github_collector, configured_shared_connections_client)
            if configured_shared_connections_client is not None
            else legacy_github_collector
        )
        app.state.azure_repos_client = configured_azure_repos_client
        native_azure_repos_validator = azure_repos_connection_validator or (
            AzureReposConnectionValidator(configured_azure_repos_client)
            if configured_azure_repos_client is not None
            else None
        )
        native_azure_repos_collector = azure_repos_repository_collector or (
            AzureReposRepositoryCollector(configured_azure_repos_client)
            if configured_azure_repos_client is not None
            else None
        )
        app.state.azure_repos_connection_validator = (
            AzureReposValidatorRouter(
                native_azure_repos_validator, configured_shared_connections_client
            )
            if configured_shared_connections_client
            else native_azure_repos_validator
        )
        app.state.azure_repos_repository_collector = (
            AzureReposCollectorRouter(
                native_azure_repos_collector, configured_shared_connections_client
            )
            if configured_shared_connections_client
            else native_azure_repos_collector
        )
        native_entra_collector = entra_connection_collector or (
            EntraConnectionCollector(configured_entra_client) if configured_entra_client else None
        )
        app.state.entra_connection_collector = (
            MicrosoftCollectorRouter(
                "entra", native_entra_collector, configured_shared_connections_client
            )
            if native_entra_collector or configured_shared_connections_client
            else None
        )
        app.state.google_workspace_connection_collector = google_workspace_connection_collector or (
            GoogleWorkspaceConnectionCollector(configured_workspace_operator)
            if configured_workspace_operator is not None
            else None
        )
        if configured_shared_connections_client is not None:
            app.state.google_workspace_connection_validator = WorkspaceValidatorRouter(
                app.state.google_workspace_connection_validator,
                configured_shared_connections_client,
            )
            app.state.google_workspace_connection_collector = WorkspaceCollectorRouter(
                app.state.google_workspace_connection_collector,
                configured_shared_connections_client,
            )
        app.state.onboarding_validation_timeout = onboarding_validation_timeout
        app.state.onboarding_validation_retry = onboarding_validation_retry
        app.state.active_connection_validations = set()
        app.state.connection_validation_lock = Lock()
        app.state.active_github_collections = set()
        app.state.github_collection_results = {}
        app.state.github_collection_lock = Lock()
        app.state.active_gcp_deployment_collections = set()
        app.state.gcp_deployment_collection_results = {}
        app.state.gcp_deployment_collection_lock = Lock()
        app.state.active_azure_deployment_collections = set()
        app.state.azure_deployment_collection_results = {}
        app.state.azure_deployment_collection_lock = Lock()
        app.state.active_aws_deployment_collections = set()
        app.state.aws_deployment_collection_results = {}
        app.state.aws_deployment_collection_lock = Lock()
        yield

    app = FastAPI(
        title="Denali API",
        description="Open-source AI security inventory and evidence API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-Denali-Content-SHA256",
            "X-Denali-Schema-Version",
            "X-Denali-Sequence-Start",
            "X-Denali-Sequence-End",
        ],
    )
    install_runtime_evidence_exception_handler(app)

    from denali.integrations.native_connection_settings import NativeConnectionSettingsUnavailable

    @app.exception_handler(NativeConnectionSettingsUnavailable)
    async def native_connection_settings_unavailable(
        request: Request, error: NativeConnectionSettingsUnavailable,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503, content={"detail": "native connection settings unavailable"},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_without_capability_material(
        request: Request, error: RequestValidationError
    ):
        if any(
            request.url.path == prefix or request.url.path.startswith(prefix + "/")
            for prefix in (
                "/v1/shared/connections/gcp",
                "/v1/shared/connections/aws",
                "/v1/shared/connections/github",
                "/v1/shared/connections/google-workspace",
                "/v1/shared/connections/azure",
                "/v1/shared/connections/entra",
                "/v1/shared/connections/azure-repos",
                "/v1/connections/onboarding",
            )
        ):
            # Rejected JSON/URL values can contain accidental customer credentials.
            # Keyless onboarding never accepts or reflects that material.
            return JSONResponse(
                status_code=422, content={"detail": "invalid shared connection request"}
            )
        if request.url.path == "/internal/v1/capabilities/connections/actions":
            return JSONResponse(status_code=422, content={"detail": "invalid connection action"})
        if request.url.path == "/internal/v1/capabilities/vulnerabilities/imports":
            # FastAPI's default errors include the rejected input. Reports and
            # accidental credentials must never be reflected into tool results.
            return JSONResponse(status_code=422, content={"detail": "invalid evidence import"})
        if request.url.path == RESOURCE_ACTION_PATH or request.url.path.startswith(
            "/v1/resource-writes/"
        ):
            return JSONResponse(status_code=422, content={"detail": "invalid resource action"})
        if request.url.path == "/v1/runtime-evidence" or request.url.path.startswith(
            "/v1/runtime-evidence/"
        ):
            return JSONResponse(
                status_code=422,
                content={"detail": "invalid runtime evidence request"},
                headers={"Cache-Control": "no-store"},
            )
        return await request_validation_exception_handler(request, error)

    from psycopg.errors import ReadOnlySqlTransaction

    @app.exception_handler(ReadOnlySqlTransaction)
    async def canary_read_only_failure(request: Request, error: ReadOnlySqlTransaction):
        return JSONResponse(
            status_code=503, content={"detail": "read-only deployment refused a state change"},
            headers={"Cache-Control": "no-store"},
        )

    @app.middleware("http")
    async def authenticate_request_context(request: Request, call_next: Callable[..., Any]):
        original_path = request.scope["path"]
        if configured_auth_mode == "clerk" and not configured_execution.is_active and not (
            configured_execution.mode == "canary"
            and canary_read_allowed(request.method, original_path)
        ):
            safe_metadata = request.method in {"GET", "HEAD"} and original_path in {
                "/healthz", "/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json",
            }
            if safe_metadata:
                return await call_next(request)
            # Keep Clerk's unauthenticated boundary without resolving a tenant.
            # Callbacks/CI and internal protocols must stop before consuming
            # one-time state, reading a body or entering their own handlers.
            if not original_path.startswith("/internal/") and not _is_public_request(request):
                verifier = request.app.state.authenticator
                if verifier is None:
                    return JSONResponse(
                        status_code=503, content={"detail": "authentication unavailable"},
                        headers={"Cache-Control": "no-store"},
                    )
                try:
                    await run_in_threadpool(verifier.authenticate, request)
                except AuthenticationError as error:
                    return JSONResponse(
                        status_code=401, content={"detail": str(error)},
                        headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                    )
                except AuthorizationError as error:
                    return JSONResponse(
                        status_code=403, content={"detail": str(error)},
                        headers={"Cache-Control": "no-store"},
                    )
            return JSONResponse(
                status_code=503, content={"detail": "deployment is not accepting application work"},
                headers={"Cache-Control": "no-store", "Retry-After": "30"},
            )
        legacy_read = request.method == "GET" and original_path in {
            "/internal/v1/results/summary",
            "/internal/v1/results/findings",
            "/internal/v1/results/coverage",
        }
        capability_read = request.method == "GET" and original_path.startswith(
            "/internal/v1/capabilities/"
        )
        capability_write = (
            (
                request.method == "POST"
                and original_path
                in {
                    "/internal/v1/capabilities/vulnerabilities/imports",
                    "/internal/v1/capabilities/connections/actions",
                    RESOURCE_ACTION_PATH,
                }
            )
            or (
                request.method == "PATCH"
                and re.fullmatch(
                    r"/internal/v1/capabilities/assets/[^/]{1,128}/governance",
                    original_path,
                )
                is not None
            )
            or (
                request.method == "POST"
                and re.fullmatch(
                    r"/internal/v1/capabilities/detections/[^/]{1,128}/responses",
                    original_path,
                )
                is not None
            )
            or (
                request.method == "PATCH"
                and re.fullmatch(
                    r"/internal/v1/capabilities/detections/[^/]{1,128}/responses/[^/]{1,128}",
                    original_path,
                )
                is not None
            )
            or (
                request.method == "POST"
                and re.fullmatch(
                    r"/internal/v1/capabilities/connections/[^/]{1,128}/(?:validate|collect)",
                    original_path,
                )
                is not None
            )
        )
        if original_path.startswith("/internal/v1/") and not (
            legacy_read or capability_read or capability_write
        ):
            return JSONResponse(status_code=404, content={"detail": "not found"})
        if legacy_read or capability_read or capability_write:
            verifier = request.app.state.results_gateway_verifier
            if request.app.state.auth_mode != "clerk" or verifier is None:
                return JSONResponse(status_code=404, content={"detail": "not found"})
            authorization = request.headers.get("authorization", "")
            token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
            purpose = "denali:write" if capability_write else "results:read"
            if original_path == RESOURCE_ACTION_PATH:
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 65536:
                        return JSONResponse(
                            status_code=413, content={"detail": "resource action too large"}
                        )
                    body.extend(chunk)
                request._body = bytes(body)
                try:
                    fields = json.loads(body)
                    purpose = RESOURCE_PURPOSES[fields["resource_action"]]
                except (ValueError, UnicodeDecodeError, KeyError, TypeError):
                    return JSONResponse(
                        status_code=422, content={"detail": "invalid resource action"}
                    )
                request.state.resource_write_purpose = purpose
            if original_path == "/internal/v1/capabilities/connections/actions":
                # The action discriminant selects a required purpose, not authority.
                # The machine verifier still authenticates that exact purpose below.
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 65536:
                        return JSONResponse(
                            status_code=413, content={"detail": "action is too large"}
                        )
                    body.extend(chunk)
                request._body = bytes(body)
                try:
                    action_fields = json.loads(body)
                except (ValueError, UnicodeDecodeError):
                    return JSONResponse(
                        status_code=422, content={"detail": "invalid connection action"}
                    )
                if not isinstance(action_fields, dict):
                    return JSONResponse(
                        status_code=422, content={"detail": "invalid connection action"}
                    )
                if action_fields.get("action") in {"disable", "delete", "shared-disable"}:
                    purpose = "denali:connections:destructive"
            principal = await run_in_threadpool(verifier.verify, token, purpose=purpose)
            if principal is None:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "invalid gateway token"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
            checker = request.app.state.gateway_membership_checker
            if checker is None:
                return JSONResponse(
                    status_code=503, content={"detail": "membership lookup unavailable"}
                )
            try:
                role = await run_in_threadpool(
                    checker.role, principal.organization_id, principal.user_id
                )
            except Exception:
                return JSONResponse(
                    status_code=503, content={"detail": "membership lookup unavailable"}
                )
            if role not in {"admin", "member"} or (capability_write and role != "admin"):
                return JSONResponse(status_code=403, content={"detail": "forbidden"})
            repo = request.app.state.repository
            lookup_tenant = getattr(repo, "lookup_tenant", None)
            if lookup_tenant is None:
                return JSONResponse(
                    status_code=503, content={"detail": "tenant lookup unavailable"}
                )
            tenant_id = await run_in_threadpool(lookup_tenant, principal.organization_id)
            if tenant_id is None:
                return JSONResponse(status_code=404, content={"detail": "not found"})
            request.state.denali_auth = AuthContext(
                principal.user_id, principal.organization_id, role
            )
            request.state.denali_tenant_id = tenant_id
            if original_path == "/internal/v1/capabilities/vulnerabilities/imports":
                if request.query_params:
                    return JSONResponse(
                        status_code=422, content={"detail": "unsupported query parameter"}
                    )
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > MAX_GATEWAY_IMPORT_BYTES:
                        return JSONResponse(
                            status_code=413,
                            content={"detail": "evidence import exceeds gateway limit"},
                        )
                    body.extend(chunk)
                request._body = bytes(body)
            if capability_read:
                operation = original_path.removeprefix("/internal/v1/capabilities/")
                if operation.startswith("shared-jira-") and not shared_jira.shared_jira_enabled():
                    return JSONResponse(status_code=404, content={"detail": "not found"})
                try:
                    path, query = read_route(operation, request.query_params)
                except HTTPException as error:
                    return JSONResponse(
                        status_code=error.status_code, content={"detail": error.detail}
                    )
                request.scope["path"] = path
                request.scope["raw_path"] = path.encode()
                request.scope["query_string"] = query
                request.state.denali_capability = operation
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            return response
        if request.app.state.auth_mode == "local" or _is_public_request(request):
            response = await call_next(request)
            if original_path == "/v1/runtime-evidence" or original_path.startswith(
                "/v1/runtime-evidence/"
            ):
                response.headers["Cache-Control"] = "no-store"
            return response
        authenticator = request.app.state.authenticator
        if authenticator is None:
            return JSONResponse(status_code=503, content={"detail": "authentication unavailable"})
        try:
            identity = await run_in_threadpool(authenticator.authenticate, request)
        except AuthenticationError as error:
            return JSONResponse(
                status_code=401,
                content={"detail": str(error)},
                headers={"WWW-Authenticate": "Bearer"},
            )
        except AuthorizationError as error:
            return JSONResponse(status_code=403, content={"detail": str(error)})

        repo = request.app.state.repository
        if repo is None:
            return JSONResponse(
                status_code=503, content={"detail": "Denali storage is not configured"}
            )
        resolve_tenant = getattr(
            repo, "lookup_tenant" if configured_execution.mode == "canary" else "resolve_tenant",
            None,
        )
        if resolve_tenant is None:
            return JSONResponse(
                status_code=503, content={"detail": "tenant mapping is not configured"}
            )
        creator_check = request.app.state.workspace_creator_check
        if creator_check is not None and configured_execution.mode != "canary":
            try:
                tenant_id = await run_in_threadpool(
                    _enter_workspace, repo, creator_check, identity
                )
            except AuthorizationError as error:
                return JSONResponse(
                    status_code=403, content={"detail": str(error)},
                    headers={"Cache-Control": "no-store"},
                )
            except _WorkspaceCheckUnavailable:
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Denali couldn't check this workspace. Try again shortly."},
                    headers={"Cache-Control": "no-store"},
                )
        else:
            tenant_id = await run_in_threadpool(resolve_tenant, identity.organization_id)
        if tenant_id is None:
            return JSONResponse(
                status_code=404, content={"detail": "workspace is not provisioned"},
                headers={"Cache-Control": "no-store"},
            )
        request.state.denali_auth = identity
        request.state.denali_tenant_id = tenant_id
        if _requires_admin(request) and not identity.can_write:
            return JSONResponse(
                status_code=403,
                content={"detail": "organization admin role is required"},
            )
        response = await call_next(request)
        if original_path == "/v1/runtime-evidence" or original_path.startswith(
            "/v1/runtime-evidence/"
        ):
            response.headers["Cache-Control"] = "no-store"
        logger.info(
            "authenticated API request",
            extra={
                "tenant_id": tenant_id,
                "connection_id": request.path_params.get("connection_id"),
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
            },
        )
        return response

    def queue_validation(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
        *,
        wait_for_credentials: bool,
        wait_for_healthy: bool = False,
    ) -> dict[str, str]:
        connection_id = str(target["id"])
        validators = {
            "aws": request.app.state.connection_validator,
            "azure": request.app.state.azure_connection_validator,
            "entra": request.app.state.entra_connection_validator,
            "gcp": request.app.state.gcp_connection_validator,
            "github": request.app.state.github_connection_validator,
            "azure_repos": request.app.state.azure_repos_connection_validator,
            "google_workspace": request.app.state.google_workspace_connection_validator,
        }
        validator = validators[target["provider"]]
        if validator is None:
            raise HTTPException(status_code=503, detail="connection validator is not configured")
        retry_seconds = request.app.state.onboarding_validation_retry
        timeout_seconds = request.app.state.onboarding_validation_timeout

        create_job = getattr(repo, "create_connection_validation_job", None)
        if create_job is not None:
            try:
                job, created = create_job(
                    current_tenant,
                    connection_id,
                    wait_for_credentials=wait_for_credentials,
                    wait_for_healthy=wait_for_healthy,
                )
            except ValueError:
                raise HTTPException(
                    status_code=409, detail="connection is no longer active"
                ) from None
            if not created:
                return {"status": "already_running", "connection_id": connection_id}
            job_id = str(job["id"])
            dispatcher = request.app.state.validation_dispatcher
            if dispatcher is not None:
                try:
                    call_id = dispatcher(job_id)
                    if call_id:
                        repo.set_connection_validation_call_id(job_id, call_id)  # type: ignore[attr-defined]
                except Exception as error:
                    repo.fail_connection_validation_job(  # type: ignore[attr-defined]
                        job_id, "Unable to dispatch validation worker."
                    )
                    raise HTTPException(
                        status_code=503, detail="Unable to dispatch connection validation"
                    ) from error
            else:
                background_tasks.add_task(
                    run_durable_validation_job,
                    repo,
                    validators,
                    job_id,
                    timeout_seconds=timeout_seconds,
                    retry_seconds=retry_seconds,
                )
            return {"status": "started", "connection_id": connection_id}

        # Injected in-memory repositories used by local contract tests retain the
        # legacy runner; production Postgres always takes the durable path above.
        connection_key = (current_tenant, connection_id)
        validation_lock = request.app.state.connection_validation_lock
        active_validations = request.app.state.active_connection_validations
        with validation_lock:
            if connection_key in active_validations:
                return {"status": "already_running", "connection_id": connection_id}
            active_validations.add(connection_key)

        def run_validation() -> None:
            deadline = monotonic() + timeout_seconds
            try:
                while True:
                    validation = validator.validate(target)
                    credentials_pending = (
                        wait_for_credentials and validation["credential_state"] != "passed"
                    )
                    from denali.connections.aws_selected_resource import selected_validation_passed

                    coverage_pending = (
                        wait_for_healthy
                        and validation["health_state"] != "healthy"
                        and not selected_validation_passed(target, validation)
                    )
                    if not (credentials_pending or coverage_pending) or monotonic() >= deadline:
                        repo.record_connection_validation(current_tenant, connection_id, validation)
                        return
                    sleep(min(retry_seconds, max(0, deadline - monotonic())))
            finally:
                with validation_lock:
                    active_validations.discard(connection_key)

        background_tasks.add_task(run_validation)
        return {"status": "started", "connection_id": connection_id}

    def queue_durable_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
        *,
        collection_kind: str,
        collector: Any,
        unavailable_detail: str,
        dispatch_failure_detail: str,
        retry_of: str | None = None,
    ) -> dict[str, str] | None:
        connection_id = str(target["id"])
        if collector is None:
            raise HTTPException(status_code=503, detail=unavailable_detail)
        create_job = getattr(repo, "create_connection_collection_job", None)
        if create_job is None:
            return None
        try:
            job, created = create_job(
                current_tenant,
                connection_id,
                collection_kind=collection_kind,
                **({"retry_incomplete": True, "retry_of": retry_of} if retry_of else {}),
            )
        except ValueError:
            if retry_of:
                raise HTTPException(
                    status_code=409,
                    detail="No compatible incomplete result is current. "
                    "Refresh status or collect all repositories.",
                ) from None
            raise HTTPException(status_code=409, detail="connection is no longer active") from None
        if not created:
            return {"status": "already_running", "connection_id": connection_id}
        job_id = str(job["id"])
        dispatcher = request.app.state.collection_dispatcher
        if dispatcher is not None:
            try:
                call_id = dispatcher(job_id)
                if call_id:
                    repo.set_connection_collection_call_id(job_id, call_id)
            except Exception as error:
                if collection_kind == "github_source":
                    # Dispatch may have succeeded before its acknowledgement or
                    # call-ID write failed. Preserve the durable job for the
                    # GitHub reconciler rather than failing a live worker.
                    logger.warning(
                        "GitHub initial collection dispatch is unconfirmed (%s)",
                        type(error).__name__,
                        extra={"tenant_id": current_tenant, "connection_id": connection_id,
                               "job_id": job_id, "error_type": type(error).__name__},
                    )
                    return {"status": "started", "connection_id": connection_id}
                fail_job = getattr(repo, "fail_connection_collection_job", None)
                if fail_job is not None:
                    fail_job(job_id, "Unable to dispatch collection worker.")
                else:
                    repo.record_connection_collection_failure(
                        job_id,
                        "Unable to dispatch collection worker.",
                        max_attempts=1,
                    )
                raise HTTPException(status_code=503, detail=dispatch_failure_detail) from error
        else:
            background_tasks.add_task(
                run_durable_collection_job,
                repo,
                {collection_kind: collector},
                job_id,
                # Local Compose has no Modal continuation reconciler. Retain
                # its bounded single-run collector; hosted uses the dispatcher.
                resumable_github=False,
            )
        return {"status": "started", "connection_id": connection_id}

    def queue_entra_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="entra_ai",
            collector=request.app.state.entra_connection_collector,
            unavailable_detail="Microsoft Entra collection is not configured",
            dispatch_failure_detail="Unable to dispatch Microsoft Entra collection",
        )
        if result is None:
            raise HTTPException(status_code=503, detail="durable collection storage is unavailable")
        return result

    def queue_google_workspace_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="google_workspace_ai",
            collector=request.app.state.google_workspace_connection_collector,
            unavailable_detail="Google Workspace collection is not configured",
            dispatch_failure_detail="Unable to dispatch Google Workspace collection",
        )
        if result is None:
            raise HTTPException(status_code=503, detail="durable collection storage is unavailable")
        return result

    def queue_github_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
        *,
        retry_of: str | None = None,
    ) -> dict[str, str]:
        connection_id = str(target["id"])
        connection_key = (current_tenant, connection_id)
        collector = request.app.state.github_repository_collector
        durable_result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="github_source",
            collector=collector,
            unavailable_detail="GitHub source collection is not configured",
            dispatch_failure_detail="Unable to dispatch GitHub source collection",
            retry_of=retry_of,
        )
        if durable_result is not None:
            return durable_result
        collection_lock = request.app.state.github_collection_lock
        active_collections = request.app.state.active_github_collections
        with collection_lock:
            if connection_key in active_collections:
                return {"status": "already_running", "connection_id": connection_id}
            active_collections.add(connection_key)

        def run_collection() -> None:
            try:
                result = collector.collect(
                    tenant_id=current_tenant,
                    connection=target,
                    repository=repo,
                )
            except Exception:
                result = {
                    "connection_id": connection_id,
                    "state": "failed",
                    "completed_at": datetime.now(UTC).isoformat(),
                    "repositories": [],
                    "repository_count": 0,
                    "failed_count": 0,
                    "partial_count": 0,
                    "detail": "source_collection_failed",
                }
            finally:
                with collection_lock:
                    request.app.state.github_collection_results[connection_key] = result
                    active_collections.discard(connection_key)

        background_tasks.add_task(run_collection)
        return {"status": "started", "connection_id": connection_id}

    def queue_azure_repos_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="azure_repos_source",
            collector=request.app.state.azure_repos_repository_collector,
            unavailable_detail="Azure Repos source collection is not configured",
            dispatch_failure_detail="Unable to dispatch Azure Repos source collection",
        )
        if result is None:
            raise HTTPException(status_code=503, detail="durable collection storage is unavailable")
        return result

    def queue_gcp_deployment_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        connection_id = str(target["id"])
        connection_key = (current_tenant, connection_id)
        collector = request.app.state.gcp_deployment_collector
        durable_result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="gcp_deployments",
            collector=collector,
            unavailable_detail="Google Cloud deployment collection is not configured",
            dispatch_failure_detail="Unable to dispatch Google Cloud deployment collection",
        )
        if durable_result is not None:
            return durable_result
        collection_lock = request.app.state.gcp_deployment_collection_lock
        active_collections = request.app.state.active_gcp_deployment_collections
        with collection_lock:
            if connection_key in active_collections:
                return {"status": "already_running", "connection_id": connection_id}
            active_collections.add(connection_key)

        def run_collection() -> None:
            try:
                result = collector.collect(
                    tenant_id=current_tenant,
                    connection=target,
                    repository=repo,
                )
            except Exception:
                result = {
                    "connection_id": connection_id,
                    "state": "failed",
                    "completed_at": datetime.now(UTC).isoformat(),
                    "project_count": 0,
                    "failed_count": 0,
                    "partial_count": 0,
                    "projects": [],
                    "detail": "gcp_deployment_collection_failed",
                }
            finally:
                with collection_lock:
                    request.app.state.gcp_deployment_collection_results[connection_key] = result
                    active_collections.discard(connection_key)

        background_tasks.add_task(run_collection)
        return {"status": "started", "connection_id": connection_id}

    def queue_aws_deployment_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        connection_id = str(target["id"])
        connection_key = (current_tenant, connection_id)
        collector = request.app.state.aws_deployment_collector
        durable_result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="aws_deployments",
            collector=collector,
            unavailable_detail="AWS deployment collection is not configured",
            dispatch_failure_detail="Unable to dispatch AWS deployment collection",
        )
        if durable_result is not None:
            return durable_result
        collection_lock = request.app.state.aws_deployment_collection_lock
        active_collections = request.app.state.active_aws_deployment_collections
        with collection_lock:
            if connection_key in active_collections:
                return {"status": "already_running", "connection_id": connection_id}
            active_collections.add(connection_key)

        def run_collection() -> None:
            try:
                result = collector.collect(
                    tenant_id=current_tenant,
                    connection=target,
                    repository=repo,
                )
            except Exception:
                result = {
                    "connection_id": connection_id,
                    "state": "failed",
                    "completed_at": datetime.now(UTC).isoformat(),
                    "region_count": 0,
                    "failed_count": 0,
                    "partial_count": 0,
                    "regions": [],
                    "detail": "aws_deployment_collection_failed",
                }
            finally:
                with collection_lock:
                    request.app.state.aws_deployment_collection_results[connection_key] = result
                    active_collections.discard(connection_key)

        background_tasks.add_task(run_collection)
        return {"status": "started", "connection_id": connection_id}

    def queue_aws_agent_runtime_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="aws_agent_runtime",
            collector=request.app.state.aws_agent_runtime_collector,
            unavailable_detail="AWS AgentCore runtime collection is not configured",
            dispatch_failure_detail="Unable to dispatch AWS AgentCore runtime collection",
        )
        if result is None:
            raise HTTPException(
                status_code=503,
                detail="durable AWS AgentCore runtime collection storage is unavailable",
            )
        return result

    def queue_azure_agent_runtime_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="azure_agent_runtime",
            collector=request.app.state.azure_agent_runtime_collector,
            unavailable_detail="Azure Foundry runtime collection is not configured",
            dispatch_failure_detail="Unable to dispatch Azure Foundry runtime collection",
        )
        if result is None:
            raise HTTPException(
                status_code=503,
                detail="durable Azure Foundry runtime collection storage is unavailable",
            )
        return result

    def queue_azure_deployment_collection(
        request: Request,
        background_tasks: BackgroundTasks,
        repo: InventoryReader,
        current_tenant: str,
        target: dict[str, Any],
    ) -> dict[str, str]:
        connection_id = str(target["id"])
        connection_key = (current_tenant, connection_id)
        collector = request.app.state.azure_deployment_collector
        durable_result = queue_durable_collection(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            collection_kind="azure_deployments",
            collector=collector,
            unavailable_detail="Azure deployment collection is not configured",
            dispatch_failure_detail="Unable to dispatch Azure deployment collection",
        )
        if durable_result is not None:
            return durable_result
        collection_lock = request.app.state.azure_deployment_collection_lock
        active_collections = request.app.state.active_azure_deployment_collections
        with collection_lock:
            if connection_key in active_collections:
                return {"status": "already_running", "connection_id": connection_id}
            active_collections.add(connection_key)

        def run_collection() -> None:
            try:
                result = collector.collect(
                    tenant_id=current_tenant,
                    connection=target,
                    repository=repo,
                )
            except Exception:
                result = {
                    "connection_id": connection_id,
                    "state": "failed",
                    "completed_at": datetime.now(UTC).isoformat(),
                    "subscription_count": 0,
                    "failed_count": 0,
                    "partial_count": 0,
                    "subscriptions": [],
                    "detail": "azure_deployment_collection_failed",
                }
            finally:
                with collection_lock:
                    request.app.state.azure_deployment_collection_results[connection_key] = result
                    active_collections.discard(connection_key)

        background_tasks.add_task(run_collection)
        return {"status": "started", "connection_id": connection_id}

    @app.get("/", include_in_schema=False)
    def web_application() -> RedirectResponse:
        return RedirectResponse(os.environ.get("DENALI_WEB_URL", "http://127.0.0.1:3080"))

    @app.get("/healthz")
    def health(request: Request) -> dict[str, Any]:
        state = "ready" if request.app.state.repository is not None else "storage_unconfigured"
        result: dict[str, Any] = {"status": state, "version": app.version}
        if configured_auth_mode == "clerk":
            result["deployment"] = configured_execution.public_identity()
        return result

    @app.get("/v1/context")
    def request_context(request: Request) -> dict[str, Any]:
        _, tenant_id = _context(request)
        if request.app.state.auth_mode == "local":
            return {
                "tenant_id": tenant_id,
                "organization_id": None,
                "role": "admin",
                "can_write": True,
            }
        identity: AuthContext = request.state.denali_auth
        return {
            "tenant_id": tenant_id,
            "organization_id": identity.organization_id,
            "role": identity.role,
            "can_write": identity.can_write and configured_execution.mode != "canary",
        }

    @app.post("/v1/profile/organization/invitations/bulk")
    def invite_organization_members(
        request: Request, invitation: BulkOrganizationInvite
    ) -> dict[str, Any]:
        _context(request)
        identity, clerk_admin = _clerk_admin_context(request)
        emails = _normalized_emails(invitation.emails)
        redirect_url = _clerk_invitation_redirect_url()
        results: list[dict[str, Any]] = []
        for email in emails:
            try:
                invitation_id = clerk_admin.invite_member(
                    organization_id=identity.organization_id,
                    inviter_user_id=identity.user_id,
                    email=email,
                    role=invitation.role,
                    redirect_url=redirect_url,
                )
                results.append({"email": email, "status": "sent", "invitation_id": invitation_id})
            except ClerkAdminError:
                results.append(
                    {
                        "email": email,
                        "status": "failed",
                        "error": "Clerk rejected this invitation",
                    }
                )
        sent = sum(result["status"] == "sent" for result in results)
        return {"sent": sent, "failed": len(results) - sent, "results": results}

    @app.post("/v1/profile/organization/users", status_code=201)
    def create_organization_user(
        request: Request, account: OrganizationUserCreate
    ) -> dict[str, str]:
        _context(request)
        identity, clerk_admin = _clerk_admin_context(request)
        email = _normalized_emails([account.email])[0]
        if not 8 <= len(account.password) <= 128:
            raise HTTPException(
                status_code=422, detail="password must contain between 8 and 128 characters"
            )
        first_name = _optional_clean_text(account.first_name)
        last_name = _optional_clean_text(account.last_name)
        try:
            user_id = clerk_admin.create_user_and_membership(
                organization_id=identity.organization_id,
                email=email,
                password=account.password,
                first_name=first_name,
                last_name=last_name,
                role=account.role,
            )
        except ClerkAdminError as error:
            details = {
                "user_rejected": (
                    "Clerk could not create the user; check whether the account already exists "
                    "and whether the password meets the Clerk instance policy"
                ),
                "membership_rejected": "Clerk could not add the new user to this organization",
            }
            raise HTTPException(
                status_code=502,
                detail=details.get(str(error), "Clerk user provisioning failed"),
            ) from error
        return {"user_id": user_id, "email": email, "role": account.role}

    @app.get("/v1/connections/catalog")
    def connection_provider_catalog(request: Request, response: Response) -> dict[str, Any]:
        _context(request)
        state = request.app.state
        client = state.shared_connections_client
        identity = getattr(request.state, "denali_auth", None)
        reason = (
            "hosting_required"
            if state.auth_mode != "clerk"
            else "bridge_not_configured"
            if client is None
            else "organization_not_admitted"
            if not client.allows_org(identity.organization_id)
            else None
        )
        response.headers["Cache-Control"] = "no-store"
        return provider_catalog(
            native_available={
                "aws": state.connection_validator is not None,
                "azure": state.azure_connection_validator is not None,
                "entra": state.entra_consent_client is not None,
                "gcp": state.gcp_setup_launcher is not None,
                "github": state.github_app_client is not None,
                "google_workspace": state.google_workspace_operator is not None,
                "azure_repos": state.azure_repos_client is not None,
            },
            shared_enabled={
                "aws": True,
                "github": shared_github_enabled(),
                "gcp": shared_gcp_enabled(),
                "azure": shared_microsoft_enabled("azure"),
                "entra": shared_microsoft_enabled("entra"),
                "google_workspace": shared_google_workspace_enabled(),
                "azure_repos": shared_azure_repos_enabled(),
            },
            bridge_reason=reason,
        )

    @app.get("/v1/connections/onboarding")
    def list_connection_onboarding(request: Request, response: Response) -> dict[str, Any]:
        repo, tenant = _context(request)
        response.headers["Cache-Control"] = "no-store"
        return {
            "items": [workflow_projection(row) for row in repo.list_connection_onboarding(tenant)]
        }

    @app.get("/v1/connections/onboarding/callback")
    def connection_onboarding_callback(request: Request) -> RedirectResponse:
        # This receipt restores navigation only. Platform/provider readiness must
        # still be rechecked through authenticated inventory and exact selection.
        params = request.query_params
        if set(params) != {"state", "status"} or any(
            len(params.getlist(key)) != 1 for key in params
        ):
            raise HTTPException(status_code=400, detail="invalid onboarding return")
        if params["status"] not in {"succeeded", "failed"}:
            raise HTTPException(status_code=400, detail="invalid onboarding return")
        try:
            digest = state_digest(params["state"])
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid onboarding return") from None
        repo = request.app.state.repository
        if repo is None:
            raise HTTPException(status_code=503, detail="onboarding is unavailable")
        workflow = repo.consume_connection_onboarding_return(
            digest, succeeded=params["status"] == "succeeded"
        )
        if workflow is None:
            raise HTTPException(
                status_code=400, detail="onboarding return is expired or already used"
            )
        return RedirectResponse(
            f"/connections?onboarding={workflow['id']}",
            status_code=303,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    @app.get("/v1/connections/onboarding/{workflow_id}")
    def connection_onboarding_detail(
        request: Request, response: Response, workflow_id: UUID
    ) -> dict[str, Any]:
        repo, tenant = _context(request)
        row = repo.get_connection_onboarding(tenant, str(workflow_id))
        if row is None:
            raise HTTPException(status_code=404, detail="onboarding workflow not found")
        response.headers["Cache-Control"] = "no-store"
        return workflow_projection(row)

    def _present_connections(request: Request, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        identity = getattr(request.state, "denali_auth", None)
        # The canary proves saved data and rendering without consuming setup
        # state, refreshing external credentials or calling the shared broker.
        statuses = {} if configured_execution.mode == "canary" else platform_statuses(
            rows,
            client=request.app.state.shared_connections_client,
            org=identity.organization_id if identity is not None else None,
            enabled={
                "aws": True,
                "github": shared_github_enabled(),
                "gcp": shared_gcp_enabled(),
                "azure": shared_microsoft_enabled("azure"),
                "entra": shared_microsoft_enabled("entra"),
                "google_workspace": shared_google_workspace_enabled(),
                "azure_repos": shared_azure_repos_enabled(),
            },
        )
        return [
            connection_presentation(
                row,
                can_write=(identity.can_write if identity is not None else True)
                and configured_execution.mode != "canary",
                platform=statuses.get(
                    str((row.get("credential_reference") or {}).get("platform_connection_id"))
                ),
            )
            for row in rows
        ]

    @app.get("/v1/connections")
    def list_connections(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        rows = repo.list_connections(current_tenant)
        return {
            "items": _present_connections(
                request, [_with_validation_state(request, current_tenant, row) for row in rows]
            )
        }

    @app.get("/v1/connection-summaries")
    def list_connection_summaries(
        request: Request,
        response: Response,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100000),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        items, has_more = repo.list_connection_summaries(current_tenant, limit=limit, offset=offset)
        response.headers["Cache-Control"] = "no-store"
        return {"items": items, "limit": limit, "offset": offset, "has_more": has_more}

    @app.get("/v1/connection-summaries/{connection_id}")
    def connection_summary_detail(
        request: Request, response: Response, connection_id: UUID
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_connection_summary(current_tenant, str(connection_id))
        if row is None:
            raise HTTPException(status_code=404, detail="connection not found")
        response.headers["Cache-Control"] = "no-store"
        return row

    def _shared_connections_context(request: Request) -> tuple[SharedConnectionsClient, str]:
        _context(request)
        if request.app.state.auth_mode != "clerk":
            raise HTTPException(status_code=503, detail="shared connections require Clerk hosting")
        client = request.app.state.shared_connections_client
        if client is None:
            raise HTTPException(status_code=503, detail="shared connections are not configured")
        clerk_org_id = request.state.denali_auth.organization_id
        if not client.allows_org(clerk_org_id):
            raise HTTPException(status_code=404, detail="shared connections are not available")
        return client, clerk_org_id

    def _shared_request(
        request: Request,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        expect_text: bool = False,
        max_response_bytes: int | None = None,
    ) -> dict[str, Any] | str:
        client, clerk_org_id = _shared_connections_context(request)
        try:
            options = (
                {"max_response_bytes": max_response_bytes} if max_response_bytes is not None else {}
            )
            return client.request(
                method,
                path,
                clerk_org_id=clerk_org_id,
                payload=payload,
                expect_text=expect_text,
                **options,
            )
        except SharedConnectionsError as error:
            status_code = error.status_code
            # A missing upstream list route is a broken configured bridge, not an
            # invitation to silently fall back to Denali-managed AWS onboarding.
            if path in {"/v1/connections", "/internal/v1/connections/gcp"} and status_code == 404:
                status_code = 502
            raise HTTPException(
                status_code=status_code,
                detail="shared connections request failed",
            ) from error

    def _shared_jira_request(
        request: Request, method: str, path: str, *, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if not shared_jira.shared_jira_enabled():
            raise HTTPException(status_code=404, detail="not found")
        result = _shared_request(
            request, method, path, payload=payload, max_response_bytes=1_100_000
        )
        if not isinstance(result, dict):
            raise HTTPException(status_code=502, detail="shared Jira response invalid")
        return result

    def _shared_jira_status(request: Request, connection_id: UUID) -> dict[str, Any]:
        value = _shared_jira_request(
            request, "GET", f"/internal/v1/connections/jira/{connection_id}/status"
        )
        try:
            return shared_jira.connection(value, expected_id=connection_id)
        except ValueError as error:
            raise HTTPException(status_code=502, detail="shared Jira response invalid") from error

    @app.get("/internal/v1/shared/jira/connections")
    def shared_jira_connections(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100000),
    ) -> dict[str, Any]:
        value = _shared_jira_request(request, "GET", "/internal/v1/connections/jira")
        try:
            return shared_jira.connections(value, limit=limit, offset=offset)
        except ValueError as error:
            raise HTTPException(status_code=502, detail="shared Jira response invalid") from error

    @app.get("/internal/v1/shared/jira/connections/{connection_id}/status")
    def shared_jira_status(request: Request, connection_id: UUID) -> dict[str, Any]:
        return _shared_jira_status(request, connection_id)

    def _shared_jira_metadata(
        request: Request,
        connection_id: UUID,
        *,
        operation: str,
        project_id: int | None,
        limit: int = 20,
        cursor: str | None = None,
        issue_id: str | None = None,
    ) -> dict[str, Any]:
        status = _shared_jira_status(request, connection_id)
        try:
            selected = shared_jira.selected_projects(
                status,
                scope="jira.projects" if operation == "projects" else "jira.issues",
                project_id=project_id,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail="shared Jira read unavailable") from error
        arguments: dict[str, Any] = (
            {"limit": limit} if operation != "issue_detail" else {"issue_id": issue_id}
        )
        if operation == "issues":
            arguments["project_id"] = project_id
        payload: dict[str, Any] = {
            "project_ids": selected,
            "operation": operation,
            "arguments": arguments,
        }
        if cursor is not None:
            payload["cursor"] = cursor
        value = _shared_jira_request(
            request,
            "POST",
            f"/internal/v1/connections/jira/{connection_id}/read",
            payload=payload,
        )
        try:
            return shared_jira.read_result(
                value, operation=operation, selected=selected, limit=limit, issue_id=issue_id
            )
        except ValueError as error:
            raise HTTPException(status_code=502, detail="shared Jira response invalid") from error

    @app.get("/internal/v1/shared/jira/connections/{connection_id}/projects")
    def shared_jira_projects(
        request: Request,
        connection_id: UUID,
        limit: int = Query(default=20, ge=1, le=50),
        cursor: str | None = Query(default=None, max_length=8192),
    ) -> dict[str, Any]:
        return _shared_jira_metadata(
            request,
            connection_id,
            operation="projects",
            project_id=None,
            limit=limit,
            cursor=cursor,
        )

    @app.get("/internal/v1/shared/jira/connections/{connection_id}/issues")
    def shared_jira_issues(
        request: Request,
        connection_id: UUID,
        project_id: int = Query(ge=1, lt=2**63),
        limit: int = Query(default=20, ge=1, le=50),
        cursor: str | None = Query(default=None, max_length=8192),
    ) -> dict[str, Any]:
        return _shared_jira_metadata(
            request,
            connection_id,
            operation="issues",
            project_id=project_id,
            limit=limit,
            cursor=cursor,
        )

    @app.get("/internal/v1/shared/jira/connections/{connection_id}/issue-detail")
    def shared_jira_issue_detail(
        request: Request,
        connection_id: UUID,
        project_id: int = Query(ge=1, lt=2**63),
        issue_id: str = Query(min_length=1, max_length=54),
    ) -> dict[str, Any]:
        return _shared_jira_metadata(
            request,
            connection_id,
            operation="issue_detail",
            project_id=project_id,
            issue_id=issue_id,
        )

    @app.get("/v1/shared/connections")
    def list_shared_connections(request: Request, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return _shared_request(request, "GET", "/v1/connections")  # type: ignore[return-value]

    @app.post("/v1/shared/connections/aws", status_code=201)
    def create_shared_aws_connection(
        request: Request, payload: SharedAwsConnectionCreate
    ) -> dict[str, Any]:
        selected = payload.coverage_mode == "selected-resource"
        if selected and not shared_aws_selected_resource_enabled():
            raise HTTPException(
                status_code=404, detail="shared selected-resource AWS is not enabled"
            )
        return _shared_request(
            request,
            "POST",
            "/internal/v1/connections/aws",
            payload={
                "external_account_id": payload.account_id,
                **payload.model_dump(
                    exclude={"account_id", "role_name"} if selected else {"account_id"},
                    exclude_none=True,
                ),
            },
        )  # type: ignore[return-value]

    @app.get("/v1/shared/connections/aws/{connection_id}/cloudformation.yaml")
    def shared_aws_cloudformation(request: Request, connection_id: UUID) -> PlainTextResponse:
        template = _shared_request(
            request,
            "GET",
            f"/internal/v1/connections/aws/{connection_id}/cloudformation.yaml",
            expect_text=True,
        )
        return PlainTextResponse(
            str(template), media_type="application/yaml", headers={"Cache-Control": "no-store"}
        )

    @app.post("/v1/shared/connections/aws/{connection_id}/validate", status_code=202)
    def validate_shared_aws_connection(request: Request, connection_id: UUID) -> dict[str, Any]:
        return _shared_request(
            request, "POST", f"/internal/v1/connections/aws/{connection_id}/validate"
        )  # type: ignore[return-value]

    @app.get("/v1/shared/connections/aws/{connection_id}/validation")
    def shared_aws_validation_status(request: Request, connection_id: UUID) -> dict[str, Any]:
        return _shared_request(
            request, "GET", f"/internal/v1/connections/aws/{connection_id}/validation"
        )  # type: ignore[return-value]

    @app.post("/v1/shared/connections/aws/{connection_id}/probe")
    def probe_shared_aws_connection(
        request: Request,
        connection_id: UUID,
        payload: SharedAwsReadProbeInput,
        response: Response,
    ) -> dict[str, Any]:
        leased = _shared_request(
            request,
            "POST",
            f"/internal/v1/connections/aws/{connection_id}/credentials",
            payload={"scopes": ["aws.bedrock_agents"], "region": payload.region},
        )
        if not isinstance(leased, dict):
            raise HTTPException(status_code=502, detail="shared AWS lease failed")
        try:
            result = probe_shared_bedrock_agents(leased, payload.region)
        except Exception as error:  # noqa: BLE001 - never expose AWS errors or temporary keys.
            raise HTTPException(status_code=502, detail="shared AWS read failed") from error
        response.headers["Cache-Control"] = "no-store"
        return result

    @app.post("/v1/shared/connections/aws/{connection_id}/use-in-denali", status_code=201)
    def use_shared_aws_in_denali(
        request: Request, connection_id: UUID, payload: SharedAwsUseInput
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        selected = payload.coverage_mode == "selected-resource"
        if selected and not shared_aws_selected_resource_enabled():
            raise HTTPException(
                status_code=404, detail="shared selected-resource AWS is not enabled"
            )
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="shared connection list is invalid")
        shared = next(
            (
                item
                for item in listing["items"]
                if isinstance(item, dict) and item.get("id") == str(connection_id)
            ),
            None,
        )
        if shared is None or shared.get("connection_kind") != "shared_aws":
            raise HTTPException(status_code=404, detail="shared AWS connection not found")
        if shared.get("availability") != "ready":
            raise HTTPException(status_code=409, detail="shared AWS connection is not ready")
        scopes = list(dict.fromkeys(payload.declared_scopes))
        if len(scopes) != len(payload.declared_scopes) or not set(scopes) <= set(AWS_SCOPES):
            raise HTTPException(status_code=422, detail="invalid shared AWS scopes")
        if not set(scopes) <= set(shared.get("validated_scopes") or []):
            raise HTTPException(status_code=403, detail="shared AWS scopes are not entitled")
        partition = shared.get("partition")
        account_id = shared.get("external_account_id")
        if (
            partition not in {"aws", "aws-us-gov", "aws-cn"}
            or not isinstance(account_id, str)
            or not re.fullmatch(r"[0-9]{12}", account_id)
        ):
            raise HTTPException(status_code=502, detail="shared AWS boundary is invalid")
        if not _valid_aws_region(payload.deployment_region, partition=partition) or any(
            not _valid_aws_region(region, partition=partition) for region in payload.regions
        ):
            raise HTTPException(status_code=422, detail="invalid shared AWS Region boundary")
        selected_resource = (
            payload.selected_resource.model_dump() if payload.selected_resource else None
        )
        if selected != (shared.get("coverage_mode") == "selected-resource"):
            raise HTTPException(status_code=409, detail="shared AWS coverage mode differs")
        reference = {"platform_connection_id": str(connection_id)}
        configuration = {
            "account_id": account_id,
            "partition": partition,
            "deployment_region": payload.deployment_region,
            "coverage_mode": payload.coverage_mode,
            "regions": payload.regions,
            "role_name": "TransilienceSecurityAuditRole",
            "stack_scopes": [],
        }
        if selected:
            from denali.connections.aws_selected_resource import connection_selection

            if shared.get("selected_resource") != selected_resource:
                raise HTTPException(
                    status_code=409, detail="shared selected-resource boundary differs"
                )
            role_arn, role_name = shared.get("role_arn"), shared.get("role_name")
            if not isinstance(role_arn, str) or not isinstance(role_name, str):
                raise HTTPException(
                    status_code=502, detail="shared selected-resource role is invalid"
                )
            reference["role_arn"] = role_arn
            configuration.update(role_name=role_name, selected_resource=selected_resource)
            try:
                connection_selection(
                    {
                        "id": str(connection_id),
                        "provider": "aws",
                        "credential_type": "platform_shared_aws",
                        "credential_reference": reference,
                        "configuration": configuration,
                        "declared_scopes": scopes,
                        "clerk_organization_id": request.state.denali_auth.organization_id,
                    }
                )
            except ValueError:
                raise HTTPException(
                    status_code=502, detail="shared selected-resource role binding is invalid"
                ) from None
        existing = repo.get_connection(current_tenant, str(connection_id))
        if existing is not None:
            if existing.get("credential_reference", {}).get("type") != "platform_shared_aws":
                raise HTTPException(status_code=409, detail="connection ID is already in use")
            if (
                existing.get("lifecycle_state") != "active"
                or existing.get("configuration", {}).get("regions") != payload.regions
                or existing.get("configuration", {}).get("coverage_mode", AWS_COVERAGE_SELECTED)
                != payload.coverage_mode
                or existing.get("configuration", {}).get(
                    "deployment_region", payload.deployment_region
                )
                != payload.deployment_region
                or existing.get("configuration", {}).get("selected_resource") != selected_resource
                or selected
                and existing.get("configuration", {}).get("role_name") != configuration["role_name"]
                or set(existing.get("declared_scopes") or []) != set(scopes)
            ):
                raise HTTPException(
                    status_code=409, detail="existing Denali connection has different settings"
                )
            return _with_validation_state(request, current_tenant, existing)

        # The broker independently checks current org, app, scope, and Region. The
        # short-lived lease is discarded here; workers obtain their own leases.
        for region in payload.regions or [payload.deployment_region]:
            leased = _shared_request(
                request,
                "POST",
                f"/internal/v1/connections/aws/{connection_id}/credentials",
                payload={
                    "scopes": [scopes[0]],
                    "region": region,
                    **({"selected_resource": selected_resource} if selected else {}),
                },
            )
            if not isinstance(leased, dict) or any(
                not isinstance(leased.get(key), str) or not leased[key]
                for key in ("access_key_id", "secret_access_key", "session_token")
            ):
                raise HTTPException(status_code=502, detail="shared AWS lease failed")
            if selected and (
                leased.get("selected_resource") != selected_resource
                or leased.get("role_arn") != reference["role_arn"]
            ):
                raise HTTPException(
                    status_code=502, detail="shared selected-resource lease binding changed"
                )
        if selected:
            from denali.connections.aws_selected_resource import (
                parse_selection,
                selected_coverage_plan,
            )

            coverage_plan = selected_coverage_plan(parse_selection(selected_resource))
        else:
            coverage_plan = aws_connection_coverage_plan(
                scopes,
                payload.regions
                if payload.coverage_mode == AWS_COVERAGE_SELECTED
                else ["all-enabled"],
                deployment_region=payload.deployment_region,
                coverage_mode=payload.coverage_mode,
            )
        try:
            created = repo.create_connection(
                current_tenant,
                connection_id=str(connection_id),
                provider="aws",
                display_name=f"Shared AWS {account_id} {str(connection_id)[:8]}",
                credential_type="platform_shared_aws",
                credential_reference=reference,
                declared_scopes=scopes,
                coverage_plan=coverage_plan,
                configuration=configuration,
            )
        except ValueError as error:
            # A concurrent attach may win the connection-ID insert. Preserve
            # idempotency only when the winning row has the same boundaries.
            existing = repo.get_connection(current_tenant, str(connection_id))
            if (
                existing is not None
                and existing.get("credential_reference", {}).get("type") == "platform_shared_aws"
                and existing.get("lifecycle_state") == "active"
                and existing.get("configuration", {}).get("regions") == payload.regions
                and existing.get("configuration", {}).get("coverage_mode", AWS_COVERAGE_SELECTED)
                == payload.coverage_mode
                and existing.get("configuration", {}).get(
                    "deployment_region", payload.deployment_region
                )
                == payload.deployment_region
                and existing.get("configuration", {}).get("selected_resource") == selected_resource
                and (
                    not selected
                    or existing.get("configuration", {}).get("role_name")
                    == configuration["role_name"]
                )
                and set(existing.get("declared_scopes") or []) == set(scopes)
            ):
                return _with_validation_state(request, current_tenant, existing)
            raise HTTPException(status_code=409, detail=str(error)) from error
        return _with_validation_state(request, current_tenant, created)

    @app.post("/v1/shared/connections/aws/{connection_id}/disable")
    def disable_shared_aws_connection(request: Request, connection_id: UUID) -> dict[str, Any]:
        return _shared_request(
            request, "POST", f"/internal/v1/connections/aws/{connection_id}/disable"
        )  # type: ignore[return-value]

    def _shared_github_context(request: Request) -> tuple[SharedConnectionsClient, str]:
        if not shared_github_enabled():
            raise HTTPException(status_code=404, detail="shared GitHub is not enabled")
        return _shared_connections_context(request)

    @app.get("/v1/shared/connections/github")
    def list_shared_github(request: Request, response: Response) -> dict[str, Any]:
        _shared_github_context(request)
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="shared GitHub list is invalid")
        items = []
        fields = {
            "id",
            "provider",
            "connection_kind",
            "account_id",
            "account_login",
            "installation_id",
            "repository_selection",
            "repository_count",
            "availability",
            "validated_scopes",
            "last_validated_at",
        }
        for item in listing["items"]:
            if not isinstance(item, dict) or item.get("connection_kind") != "shared_github":
                continue
            try:
                UUID(item["id"])
                if (
                    item.get("provider") != "github"
                    or type(item.get("account_id")) is not int
                    or item["account_id"] <= 0
                    or type(item.get("installation_id")) is not int
                    or item["installation_id"] <= 0
                    or not isinstance(item.get("account_login"), str)
                    or not valid_github_login(item["account_login"])
                    or type(item.get("repository_count")) is not int
                    or not 1 <= item["repository_count"] <= 500
                    or item.get("repository_selection") not in {"all", "selected"}
                    or item.get("availability") not in {"ready", "disabled", "needs_scope_grant"}
                    or not isinstance(item.get("validated_scopes"), list)
                    or any(
                        not isinstance(scope, str) or scope not in GITHUB_SCOPES
                        for scope in item["validated_scopes"]
                    )
                ):
                    raise ValueError("invalid boundary")
            except (KeyError, TypeError, ValueError, AttributeError) as error:
                raise HTTPException(
                    status_code=502, detail="shared GitHub boundary is invalid"
                ) from error
            items.append({key: item[key] for key in fields if key in item})
        response.headers["Cache-Control"] = "no-store"
        return {"items": items}

    def _shared_github_selection(
        request: Request, connection_id: UUID
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        shared = next(
            (
                item
                for item in list_shared_github(request, Response())["items"]
                if item["id"] == str(connection_id)
            ),
            None,
        )
        if shared is None:
            raise HTTPException(status_code=404, detail="shared GitHub connection not found")
        if shared["availability"] != "ready":
            raise HTTPException(status_code=409, detail="shared GitHub connection is not ready")
        payload = _shared_request(
            request, "GET", f"/internal/v1/connections/github/{connection_id}/repositories"
        )
        try:
            repositories = normalize_shared_repositories(
                payload, expected_count=shared["repository_count"]
            )
            if any(
                repo["owner_id"] != shared["account_id"]
                or repo["owner_login"].lower() != shared["account_login"].lower()
                for repo in repositories
            ):
                raise ValueError("invalid owner")
        except (RuntimeError, ValueError) as error:
            raise HTTPException(
                status_code=502, detail="shared GitHub repository boundary is invalid"
            ) from error
        return shared, repositories

    @app.get("/v1/shared/connections/github/{connection_id}/repositories")
    def shared_github_repositories(
        request: Request, response: Response, connection_id: UUID
    ) -> dict[str, Any]:
        _shared_github_context(request)
        _, repositories = _shared_github_selection(request, connection_id)
        response.headers["Cache-Control"] = "no-store"
        return {"items": repositories}

    @app.post("/v1/shared/connections/github/setup", status_code=201)
    def start_shared_github_setup(
        request: Request, response: Response, payload: SharedGitHubSetupInput | None = None
    ) -> dict[str, str]:
        platform, _ = _shared_github_context(request)
        repo, tenant = _context(request)
        payload = payload or SharedGitHubSetupInput()
        platform_connection_id = payload.platform_connection_id
        if payload.connection_id is not None:
            source = repo.get_connection(tenant, str(payload.connection_id))
            if (
                source is None
                or source.get("provider") != "github"
                or source.get("credential_reference", {}).get("type") != "platform_shared_github"
            ):
                raise HTTPException(status_code=404, detail="shared GitHub connection not found")
            try:
                saved_platform_id = UUID(source["credential_reference"]["platform_connection_id"])
            except (KeyError, TypeError, ValueError, AttributeError):
                raise HTTPException(
                    status_code=409, detail="shared GitHub reference is invalid"
                ) from None
            if platform_connection_id is not None and platform_connection_id != saved_platform_id:
                raise HTTPException(
                    status_code=409, detail="shared GitHub reference does not match"
                )
            platform_connection_id = saved_platform_id
        return_state, digest = new_return_state()
        try:
            workflow = repo.begin_connection_onboarding(
                tenant,
                request_id=str(payload.request_id),
                return_state_sha256=digest,
                connection_id=str(payload.connection_id) if payload.connection_id else None,
                platform_connection_id=str(platform_connection_id)
                if platform_connection_id
                else None,
            )
        except ValueError:
            raise HTTPException(
                status_code=409, detail="onboarding request has different settings"
            ) from None
        try:
            result = _shared_request(
                request,
                "POST",
                "/internal/v1/connections/github/setup",
                payload={
                    "return_state": return_state,
                    **(
                        {"existing_connection_id": str(platform_connection_id)}
                        if platform_connection_id
                        else {}
                    ),
                },
            )
            install_url = safe_install_url(
                result.get("authorize_url" if platform_connection_id else "install_url")
                if isinstance(result, dict)
                else None,
                existing_installation=platform_connection_id is not None,
                broker_origin=platform.origin if platform_connection_id else None,
            )
        except (ValueError, HTTPException) as error:
            repo.fail_connection_onboarding(tenant, str(workflow["id"]), return_state_sha256=digest)
            raise HTTPException(
                status_code=502, detail="shared GitHub setup is unavailable"
            ) from error
        response.headers["Cache-Control"] = "no-store"
        return {"install_url": install_url, "workflow_id": str(workflow["id"])}

    @app.post("/v1/shared/connections/github/{connection_id}/use-in-denali", status_code=201)
    def use_shared_github_in_denali(
        request: Request, connection_id: UUID, payload: SharedGitHubUseInput
    ) -> dict[str, Any]:
        client, org = _shared_github_context(request)
        repo, tenant = _context(request)
        shared, repositories = _shared_github_selection(request, connection_id)
        scopes = payload.declared_scopes
        if not set(scopes) <= set(shared["validated_scopes"]):
            raise HTTPException(status_code=403, detail="shared GitHub scopes are not entitled")
        local_connection_id = str(connection_id)
        coverage_mode = "exact-installation-repositories"
        if payload.repository_ids is not None:
            selected_ids = set(payload.repository_ids)
            if not selected_ids <= {item["id"] for item in repositories}:
                raise HTTPException(
                    status_code=409, detail="selected GitHub repositories are unavailable"
                )
            repositories = [item for item in repositories if item["id"] in selected_ids]
            coverage_mode = "exact-selected-repositories"
            local_connection_id = shared_github_binding_id(
                org, str(connection_id), payload.repository_ids, scopes
            )
        configuration = {
            "coverage_mode": coverage_mode,
            "account_id": shared["account_id"],
            "account_login": shared["account_login"],
            "installation_repository_selection": shared["repository_selection"],
            "repositories": repositories,
            "onboarding": {"method": "platform_shared_github"},
        }
        reference = {
            "platform_connection_id": str(connection_id),
            "installation_id": shared["installation_id"],
        }

        def matches(row: dict[str, Any]) -> bool:
            return (
                row.get("lifecycle_state") == "active"
                and row.get("credential_reference", {}).get("type") == "platform_shared_github"
                and all(
                    row["credential_reference"].get(key) == value
                    for key, value in reference.items()
                )
                and set(row.get("declared_scopes") or []) == set(scopes)
                and same_github_authorization_boundary(
                    row.get("configuration") or {}, configuration
                )
            )

        existing = repo.get_connection(tenant, local_connection_id)
        if existing is not None:
            if not matches(existing):
                raise HTTPException(status_code=409, detail="existing Denali connection differs")
            return _with_validation_state(request, tenant, existing)
        target = {
            "id": local_connection_id,
            "provider": "github",
            "lifecycle_state": "active",
            "credential_type": "platform_shared_github",
            "credential_reference": reference,
            "declared_scopes": scopes,
            "configuration": configuration,
            "clerk_organization_id": org,
        }
        try:
            # Verify the live installation and exact repository-bound token. No
            # App private key or token is persisted or sent to the browser.
            SharedGitHubAppClient(client, target).get_installation(shared["installation_id"])
        except Exception as error:
            raise HTTPException(
                status_code=502, detail="shared GitHub live verification failed"
            ) from error
        try:
            created = repo.create_connection(
                tenant,
                connection_id=local_connection_id,
                provider="github",
                display_name=f"Shared GitHub {shared['account_login']} {local_connection_id[:8]}",
                credential_type="platform_shared_github",
                credential_reference=reference,
                declared_scopes=scopes,
                coverage_plan=[
                    {**plane, "coverage_mode": coverage_mode}
                    for plane in github_coverage_plan(scopes, repositories)
                ],
                configuration=configuration,
            )
        except ValueError as error:
            existing = repo.get_connection(tenant, local_connection_id)
            if existing is None or not matches(existing):
                raise HTTPException(
                    status_code=409, detail="shared GitHub attachment conflicted"
                ) from error
            created = existing
        return _with_validation_state(request, tenant, created)

    @app.post("/v1/shared/connections/github/{connection_id}/disable")
    def disable_shared_github_connection(request: Request, connection_id: UUID) -> dict[str, str]:
        _shared_github_context(request)
        result = _shared_request(
            request, "POST", f"/internal/v1/connections/github/{connection_id}/disable"
        )
        if not isinstance(result, dict) or result.get("status") != "disabled":
            raise HTTPException(status_code=502, detail="shared GitHub disable failed")
        return {"status": "disabled"}

    def _shared_gcp_context(request: Request) -> None:
        if not shared_gcp_enabled():
            raise HTTPException(status_code=404, detail="shared Google Cloud is not enabled")
        _shared_connections_context(request)

    def _gcp_projection(result: Any, fields: set[str]) -> dict[str, Any]:
        if not isinstance(result, dict):
            raise HTTPException(status_code=502, detail="shared Google Cloud response is invalid")
        # Browser adapters expose status/reference metadata, never credential internals.
        return {key: value for key, value in result.items() if key in fields}

    @app.get("/v1/shared/connections/gcp")
    def list_shared_gcp(request: Request, response: Response) -> dict[str, Any]:
        _shared_gcp_context(request)
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="shared Google Cloud list is invalid")
        response.headers["Cache-Control"] = "no-store"
        fields = {
            "id",
            "provider",
            "connection_kind",
            "display_name",
            "projects",
            "setup_state",
            "health_state",
            "availability",
            "validated_scopes",
            "last_validated_at",
        }
        items = []
        for item in listing["items"]:
            if (
                not isinstance(item, dict)
                or item.get("connection_kind") != "shared_gcp"
                or item.get("provider") != "gcp"
            ):
                continue
            projected = _gcp_projection(item, fields)
            try:
                projected["projects"] = [
                    {"id": project["id"], "number": project["number"]}
                    for project in selected_projects(item.get("projects"))
                ]
            except ValueError as error:
                raise HTTPException(
                    status_code=502, detail="shared Google Cloud boundary is invalid"
                ) from error
            items.append(projected)
        return {"items": items}

    @app.post("/v1/shared/connections/gcp", status_code=202)
    def create_shared_gcp(request: Request, payload: SharedGcpCreate) -> dict[str, Any]:
        _shared_gcp_context(request)
        result = _shared_request(
            request,
            "POST",
            "/internal/v1/connections/gcp",
            payload=payload.model_dump(mode="json"),
        )
        return _gcp_projection(result, {"id", "job_id", "state"})

    @app.get("/v1/shared/connections/gcp/{connection_id}/validation")
    def shared_gcp_status(
        request: Request, response: Response, connection_id: UUID
    ) -> dict[str, Any]:
        _shared_gcp_context(request)
        response.headers["Cache-Control"] = "no-store"
        result = _shared_request(
            request, "GET", f"/internal/v1/connections/gcp/{connection_id}/validation"
        )
        return _gcp_projection(
            result,
            {
                "setup_state",
                "health_state",
                "credential_state",
                "last_validated_at",
                "job_id",
                "job_kind",
                "job_state",
                "error_code",
                "retry_available",
            },
        )

    @app.get("/v1/shared/connections/gcp/{connection_id}/setup.sh")
    def shared_gcp_script(request: Request, connection_id: UUID) -> PlainTextResponse:
        _shared_gcp_context(request)
        script = _shared_request(
            request,
            "GET",
            f"/internal/v1/connections/gcp/{connection_id}/setup.sh",
            expect_text=True,
        )
        if not isinstance(script, str) or len(script) > 128_000:
            raise HTTPException(status_code=502, detail="shared Google Cloud script is invalid")
        return PlainTextResponse(script, headers={"Cache-Control": "no-store"})

    @app.post("/v1/shared/connections/gcp/{connection_id}/validate", status_code=202)
    def validate_shared_gcp(request: Request, connection_id: UUID) -> dict[str, Any]:
        _shared_gcp_context(request)
        result = _shared_request(
            request, "POST", f"/internal/v1/connections/gcp/{connection_id}/validate"
        )
        return _gcp_projection(result, {"id", "job_id", "state"})

    @app.post("/v1/shared/connections/gcp/{connection_id}/use-in-denali", status_code=201)
    def use_shared_gcp(
        request: Request, connection_id: UUID, payload: SharedGcpUseInput
    ) -> dict[str, Any]:
        _shared_gcp_context(request)
        repo, tenant_id = _context(request)
        shared = next(
            (
                item
                for item in list_shared_gcp(request, Response())["items"]
                if item.get("id") == str(connection_id)
            ),
            None,
        )
        if shared is None:
            raise HTTPException(status_code=404, detail="shared Google Cloud connection not found")
        if shared.get("availability") != "ready":
            raise HTTPException(
                status_code=409, detail="shared Google Cloud connection is not ready"
            )
        if not set(payload.declared_scopes) <= set(shared.get("validated_scopes") or []):
            raise HTTPException(
                status_code=403, detail="shared Google Cloud scopes are not entitled"
            )
        try:
            projects = selected_projects(shared.get("projects"))
        except ValueError as error:
            raise HTTPException(
                status_code=502, detail="shared Google Cloud boundary is invalid"
            ) from error
        reference = {"platform_connection_id": str(connection_id)}
        configuration = {"coverage_mode": "selected-projects", "projects": projects}
        existing = repo.get_connection(tenant_id, str(connection_id))

        def matches(row: dict[str, Any] | None) -> bool:
            return bool(
                row
                and row.get("provider") == "gcp"
                and row.get("credential_reference", {}).get("type") == "platform_shared_gcp"
                and row.get("lifecycle_state") == "active"
                and row.get("configuration") == configuration
                and set(row.get("declared_scopes") or []) == set(payload.declared_scopes)
            )

        if existing is not None:
            if not matches(existing):
                raise HTTPException(
                    status_code=409, detail="connection ID or settings are already in use"
                )
            return _with_validation_state(request, tenant_id, existing)
        try:
            row = repo.create_connection(
                tenant_id,
                connection_id=str(connection_id),
                provider="gcp",
                display_name=f"Shared GCP {str(connection_id)[:8]}",
                credential_type="platform_shared_gcp",
                credential_reference=reference,
                declared_scopes=payload.declared_scopes,
                coverage_plan=gcp_coverage_plan(payload.declared_scopes, projects),
                configuration=configuration,
            )
        except ValueError as error:
            row = repo.get_connection(tenant_id, str(connection_id))
            if not matches(row):
                raise HTTPException(
                    status_code=409, detail="connection settings conflict"
                ) from error
        return _with_validation_state(request, tenant_id, row)

    @app.post("/v1/shared/connections/gcp/{connection_id}/disable")
    def disable_shared_gcp(request: Request, connection_id: UUID) -> dict[str, Any]:
        _shared_gcp_context(request)
        result = _shared_request(
            request, "POST", f"/internal/v1/connections/gcp/{connection_id}/disable"
        )
        return _gcp_projection(result, {"status"})

    @app.delete("/v1/shared/connections/gcp/{connection_id}")
    def delete_shared_gcp(
        request: Request, connection_id: UUID, payload: SharedGcpDelete
    ) -> dict[str, Any]:
        _shared_gcp_context(request)
        shared = next(
            (
                row
                for row in list_shared_gcp(request, Response())["items"]
                if row.get("id") == str(connection_id)
            ),
            None,
        )
        if shared is None:
            raise HTTPException(status_code=404, detail="shared Google Cloud connection not found")
        if shared.get("availability") != "disabled":
            raise HTTPException(status_code=409, detail="disable the shared connection first")
        if payload.confirmation_name != shared.get("display_name"):
            raise HTTPException(
                status_code=409, detail="shared connection name confirmation failed"
            )
        result = _shared_request(request, "DELETE", f"/internal/v1/connections/gcp/{connection_id}")
        return _gcp_projection(result, {"status"})

    def _workspace_request(
        request: Request, method: str, suffix: str, payload: dict[str, Any] | None = None
    ) -> Any:
        if not shared_google_workspace_enabled():
            raise HTTPException(status_code=404, detail="shared Workspace is not enabled")
        client, org = _shared_connections_context(request)
        try:
            return client.request(
                method,
                f"{WORKSPACE_BROKER_ROOT}{suffix}",
                clerk_org_id=org,
                payload=payload,
                max_response_bytes=128_000,
            )
        except SharedConnectionsError as error:
            raise HTTPException(
                status_code=error.status_code, detail="shared Workspace request failed"
            ) from error

    def _workspace_safe(request: Request, value: Any, *, connection: bool = True) -> dict[str, Any]:
        _, org = _shared_connections_context(request)
        try:
            return workspace_projection(value, org=org, connection=connection)
        except (KeyError, ValueError, TypeError) as error:
            raise HTTPException(
                status_code=502, detail="shared Workspace response is invalid"
            ) from error

    def _workspace_actor(request: Request) -> str:
        if not shared_google_workspace_enabled():
            raise HTTPException(status_code=404, detail="shared Workspace is not enabled")
        _shared_connections_context(request)
        return request.state.denali_auth.user_id

    @app.get("/v1/shared/connections/google-workspace/config")
    def shared_workspace_config(request: Request, response: Response) -> dict[str, Any]:
        result = _workspace_request(request, "GET", "/config")
        response.headers["Cache-Control"] = "no-store"
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("items"), list)
            or len(result["items"]) > 100
        ):
            raise HTTPException(status_code=502, detail="shared Workspace config is invalid")
        from denali.connections.google_workspace import GOOGLE_WORKSPACE_AUDIT_SCOPE

        if (
            type(result.get("enabled")) is not bool
            or not full_bundle(result.get("declared_scopes"))
            or result.get("authorization_scope") != GOOGLE_WORKSPACE_AUDIT_SCOPE
            or result.get("setup_method") != "domain_wide_delegation"
        ):
            raise HTTPException(status_code=502, detail="shared Workspace config is invalid")
        return {
            "enabled": result["enabled"],
            "items": [_workspace_safe(request, item, connection=False) for item in result["items"]],
            "declared_scopes": list(GOOGLE_WORKSPACE_SCOPES),
            "authorization_scope": GOOGLE_WORKSPACE_AUDIT_SCOPE,
            "setup_method": "domain_wide_delegation",
        }

    @app.get("/v1/shared/connections/google-workspace/inventory")
    def shared_workspace_inventory(request: Request, response: Response) -> dict[str, Any]:
        result = _workspace_request(request, "GET", "")
        response.headers["Cache-Control"] = "no-store"
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("items"), list)
            or len(result["items"]) > 100
        ):
            raise HTTPException(status_code=502, detail="shared Workspace inventory is invalid")
        return {"items": [_workspace_safe(request, item) for item in result["items"]]}

    @app.post("/v1/shared/connections/google-workspace/setup", status_code=201)
    def shared_workspace_setup(request: Request, payload: SharedWorkspaceSetup) -> dict[str, Any]:
        result = _workspace_request(
            request,
            "POST",
            "/setup",
            {
                **payload.model_dump(mode="json"),
                "initiating_user_id": _workspace_actor(request),
            },
        )
        return _workspace_safe(request, result)

    @app.get("/v1/shared/connections/google-workspace/{connection_id}/status")
    def shared_workspace_status(
        request: Request, response: Response, connection_id: UUID
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        result = _workspace_safe(
            request, _workspace_request(request, "GET", f"/{connection_id}/status")
        )
        if result.get("id") != str(connection_id):
            raise HTTPException(status_code=502, detail="shared Workspace identity is invalid")
        return result

    @app.post("/v1/shared/connections/google-workspace/{connection_id}/validate")
    def shared_workspace_validate(request: Request, connection_id: UUID) -> dict[str, Any]:
        return _workspace_safe(
            request,
            _workspace_request(
                request,
                "POST",
                f"/{connection_id}/validate",
                {
                    "initiating_user_id": _workspace_actor(request),
                },
            ),
        )

    @app.post(
        "/v1/shared/connections/google-workspace/{connection_id}/use-in-denali", status_code=201
    )
    def use_shared_workspace(
        request: Request, connection_id: UUID, payload: SharedWorkspaceAttach
    ) -> dict[str, Any]:
        repo, tenant = _context(request)
        client, org = _shared_connections_context(request)
        shared = shared_workspace_status(request, Response(), connection_id)
        try:
            require_ready(shared)
        except ValueError as error:
            raise HTTPException(
                status_code=409, detail="validate both Workspace planes before attachment"
            ) from error
        configuration = {
            "domain": shared["domain"],
            "customer_id": shared["customer_id"],
            "admin_email": shared["admin_email"],
            "coverage_mode": "domain-wide-delegation",
            "platform_binding": {key: shared[key] for key in WORKSPACE_PIN_FIELDS},
            "onboarding": {
                "method": "platform_shared_google_workspace",
                "status": "completed",
                "completed_at": shared["last_validated_at"],
            },
        }
        target = {
            "id": str(connection_id),
            "provider": "google_workspace",
            "clerk_organization_id": org,
            "lifecycle_state": "active",
            "credential_type": SHARED_WORKSPACE_CREDENTIAL_TYPE,
            "credential_reference": {"platform_connection_id": str(connection_id)},
            "declared_scopes": list(GOOGLE_WORKSPACE_SCOPES),
            "configuration": configuration,
            "coverage_plan": google_workspace_coverage_plan(
                list(GOOGLE_WORKSPACE_SCOPES),
                domain=shared["domain"],
                admin_email=shared["admin_email"],
            ),
        }
        try:
            proof = WorkspaceValidatorRouter(None, client).validate(target)
        except Exception as error:
            raise HTTPException(
                status_code=502, detail="shared Workspace access is unavailable"
            ) from error
        if proof["health_state"] != "healthy" or proof["credential_state"] != "passed":
            raise HTTPException(
                status_code=409, detail="shared Workspace live access did not validate"
            )
        existing = repo.get_connection(tenant, str(connection_id))

        def matches(row: dict[str, Any] | None) -> bool:
            return bool(
                row
                and row.get("provider") == "google_workspace"
                and row.get("credential_reference", {}).get("type")
                == SHARED_WORKSPACE_CREDENTIAL_TYPE
                and row.get("credential_reference", {}).get("platform_connection_id")
                == str(connection_id)
                and row.get("lifecycle_state") == "active"
                and row.get("configuration", {}).get("platform_binding")
                == configuration["platform_binding"]
                and all(
                    row.get("configuration", {}).get(key) == configuration[key]
                    for key in ("domain", "customer_id", "admin_email", "coverage_mode")
                )
                and row.get("coverage_plan") == target["coverage_plan"]
                and full_bundle(row.get("declared_scopes"))
            )

        if existing is not None:
            if not matches(existing):
                raise HTTPException(
                    status_code=409, detail="connection identity or settings are already in use"
                )
            return _with_validation_state(request, tenant, existing)
        try:
            row = repo.create_connection(
                tenant,
                connection_id=str(connection_id),
                provider="google_workspace",
                display_name=f"Shared Workspace {str(connection_id)[:8]}",
                credential_type=SHARED_WORKSPACE_CREDENTIAL_TYPE,
                credential_reference=target["credential_reference"],
                declared_scopes=target["declared_scopes"],
                coverage_plan=target["coverage_plan"],
                configuration=configuration,
            )
        except ValueError as error:
            row = repo.get_connection(tenant, str(connection_id))
            if not matches(row):
                raise HTTPException(
                    status_code=409, detail="shared Workspace attachment conflicts"
                ) from error
        return _with_validation_state(request, tenant, row)

    def _shared_microsoft_context(request: Request, provider: str) -> None:
        if not shared_microsoft_enabled(provider):
            raise HTTPException(status_code=404, detail="shared Microsoft provider is not enabled")
        _shared_connections_context(request)

    def _microsoft_projection(result: Any, fields: set[str]) -> dict[str, Any]:
        if not isinstance(result, dict):
            raise HTTPException(status_code=502, detail="shared Microsoft response is invalid")
        return {key: value for key, value in result.items() if key in fields}

    def _microsoft_scopes(provider: str, scopes: list[str]) -> None:
        valid = (
            set(scopes) <= set(SHARED_AZURE_SCOPES)
            if provider == "azure"
            else set(scopes) == set(ENTRA_SCOPES)
        )
        if not valid:
            raise HTTPException(status_code=422, detail="shared Microsoft scopes are invalid")

    # Register concrete provider paths before the generic Microsoft routes.
    # FastAPI does not retry routing after a Literal path validation failure.
    register_shared_azure_repos_routes(
        app,
        context=_context,
        shared_context=_shared_connections_context,
        shared_request=_shared_request,
        present=_with_validation_state,
    )

    @app.get("/v1/shared/connections/{provider}/config")
    def shared_microsoft_config(
        request: Request, response: Response, provider: Literal["azure", "entra"]
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        response.headers["Cache-Control"] = "no-store"
        result = _shared_request(request, "GET", f"/internal/v1/connections/{provider}/config")
        return _microsoft_projection(
            result,
            {
                "provider",
                "application_client_id",
                "client_id",
                "scopes",
                "consent_permissions",
                "consent_bundle",
                "access_mode",
                "admission_required",
                "enabled",
            },
        )

    @app.get("/v1/shared/connections/{provider}")
    def list_shared_microsoft(
        request: Request, response: Response, provider: Literal["azure", "entra"]
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="shared Microsoft list is invalid")
        response.headers["Cache-Control"] = "no-store"
        items = []
        for item in listing["items"]:
            if (
                not isinstance(item, dict)
                or item.get("connection_kind") != f"shared_{provider}"
                or item.get("provider") != provider
            ):
                continue
            projected = _microsoft_projection(
                item,
                {
                    "id",
                    "provider",
                    "connection_kind",
                    "display_name",
                    "tenant_id",
                    "application_client_id",
                    "subscriptions",
                    "setup_state",
                    "health_state",
                    "availability",
                    "validated_scopes",
                    "last_validated_at",
                },
            )
            try:
                projected["id"] = str(UUID(str(item["id"])))
                projected["tenant_id"] = str(UUID(str(item["tenant_id"])))
                if provider == "azure":
                    projected["subscriptions"] = selected_subscriptions(item.get("subscriptions"))
            except (KeyError, TypeError, ValueError) as error:
                raise HTTPException(
                    status_code=502, detail="shared Microsoft boundary is invalid"
                ) from error
            items.append(projected)
        return {"items": items}

    @app.post("/v1/shared/connections/{provider}", status_code=201)
    def create_shared_microsoft(
        request: Request, provider: Literal["azure", "entra"], payload: SharedMicrosoftCreate
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        _microsoft_scopes(provider, payload.declared_scopes)
        if (provider == "azure") != (payload.subscriptions is not None):
            raise HTTPException(
                status_code=422, detail="shared Microsoft subscription selection is invalid"
            )
        result = _shared_request(
            request,
            "POST",
            f"/internal/v1/connections/{provider}",
            payload=payload.model_dump(mode="json", exclude_none=True),
        )
        return _microsoft_projection(
            result, {"id", "state", "setup_state", "application_client_id"}
        )

    @app.get("/v1/shared/connections/{provider}/{connection_id}/validation")
    def shared_microsoft_status(
        request: Request,
        response: Response,
        provider: Literal["azure", "entra"],
        connection_id: UUID,
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        response.headers["Cache-Control"] = "no-store"
        result = _shared_request(
            request, "GET", f"/internal/v1/connections/{provider}/{connection_id}/validation"
        )
        return _microsoft_projection(
            result,
            {
                "setup_state",
                "health_state",
                "credential_state",
                "last_validated_at",
                "job_id",
                "job_kind",
                "job_state",
                "state",
                "error_code",
                "retry_available",
                "validated_scopes",
            },
        )

    @app.get("/v1/shared/connections/{provider}/{connection_id}/setup")
    @app.post("/v1/shared/connections/{provider}/{connection_id}/setup")
    def shared_microsoft_setup(
        request: Request,
        response: Response,
        provider: Literal["azure", "entra"],
        connection_id: UUID,
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        # GET also issues/rotates one-time state upstream, so it is an admin handoff.
        if not request.state.denali_auth.can_write:
            raise HTTPException(status_code=403, detail="organization admin role is required")
        response.headers["Cache-Control"] = "no-store"
        result = _shared_request(
            request,
            request.method,
            f"/internal/v1/connections/{provider}/{connection_id}/setup",
            payload={} if request.method == "POST" else None,
        )
        return _microsoft_projection(
            result,
            {
                "consent_url",
                *({"callback_url"} if provider == "azure" else set()),
                "expires_at",
                "expires_in",
                "consent_permissions",
                "setup_state",
                "application_client_id",
                "tenant_id",
                "subscriptions",
                "reader_role_definition_id",
            },
        )

    @app.get("/v1/shared/connections/azure/{connection_id}/setup.sh")
    def shared_azure_script(request: Request, connection_id: UUID) -> PlainTextResponse:
        _shared_microsoft_context(request, "azure")
        script = _shared_request(
            request,
            "GET",
            f"/internal/v1/connections/azure/{connection_id}/setup.sh",
            expect_text=True,
        )
        if not isinstance(script, str) or len(script) > 128_000:
            raise HTTPException(status_code=502, detail="shared Azure script is invalid")
        return PlainTextResponse(script, headers={"Cache-Control": "no-store"})

    @app.post("/v1/shared/connections/{provider}/{connection_id}/validate", status_code=202)
    def validate_shared_microsoft(
        request: Request, provider: Literal["azure", "entra"], connection_id: UUID
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        result = _shared_request(
            request, "POST", f"/internal/v1/connections/{provider}/{connection_id}/validate"
        )
        return _microsoft_projection(
            result, {"id", "job_id", "state", "health_state", "setup_state"}
        )

    @app.post("/v1/shared/connections/{provider}/{connection_id}/use-in-denali", status_code=201)
    def use_shared_microsoft(
        request: Request,
        provider: Literal["azure", "entra"],
        connection_id: UUID,
        payload: SharedMicrosoftUseInput,
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        _microsoft_scopes(provider, payload.declared_scopes)
        repo, tenant_id = _context(request)
        shared = next(
            (
                item
                for item in list_shared_microsoft(request, Response(), provider)["items"]
                if item["id"] == str(connection_id)
            ),
            None,
        )
        if shared is None:
            raise HTTPException(status_code=404, detail="shared Microsoft connection not found")
        if shared.get("availability") != "ready" or shared.get("health_state") != "healthy":
            raise HTTPException(status_code=409, detail="shared Microsoft connection is not ready")
        if not set(payload.declared_scopes) <= set(shared.get("validated_scopes") or []):
            raise HTTPException(status_code=403, detail="shared Microsoft scopes are not entitled")
        configuration = {
            "tenant_id": shared["tenant_id"],
            "coverage_mode": "selected-subscriptions"
            if provider == "azure"
            else "tenant-wide-admin-consent",
        }
        if provider == "azure":
            configuration.update(cloud=AZURE_CLOUD_PUBLIC, subscriptions=shared["subscriptions"])
            coverage = azure_coverage_plan(payload.declared_scopes, shared["subscriptions"])
        else:
            coverage = entra_coverage_plan(payload.declared_scopes, shared["tenant_id"])
        reference = {"platform_connection_id": str(connection_id)}

        def matches(row: dict[str, Any] | None) -> bool:
            return bool(
                row
                and row.get("provider") == provider
                and row.get("credential_reference", {}).get("type") == f"platform_shared_{provider}"
                and row.get("lifecycle_state") == "active"
                and row.get("configuration") == configuration
                and set(row.get("declared_scopes") or []) == set(payload.declared_scopes)
            )

        existing = repo.get_connection(tenant_id, str(connection_id))
        if existing is not None:
            if not matches(existing):
                raise HTTPException(
                    status_code=409, detail="connection ID or settings are already in use"
                )
            return _with_validation_state(request, tenant_id, existing)
        try:
            row = repo.create_connection(
                tenant_id,
                connection_id=str(connection_id),
                provider=provider,
                display_name=shared.get("display_name")
                or f"Shared {provider} {str(connection_id)[:8]}",
                credential_type=f"platform_shared_{provider}",
                credential_reference=reference,
                declared_scopes=payload.declared_scopes,
                coverage_plan=coverage,
                configuration=configuration,
            )
        except ValueError as error:
            row = repo.get_connection(tenant_id, str(connection_id))
            if not matches(row):
                raise HTTPException(
                    status_code=409, detail="connection settings conflict"
                ) from error
        return _with_validation_state(request, tenant_id, row)

    @app.post("/v1/shared/connections/{provider}/{connection_id}/disable")
    def disable_shared_microsoft(
        request: Request, provider: Literal["azure", "entra"], connection_id: UUID
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        result = _shared_request(
            request, "POST", f"/internal/v1/connections/{provider}/{connection_id}/disable"
        )
        return _microsoft_projection(result, {"status"})

    @app.delete("/v1/shared/connections/{provider}/{connection_id}")
    def delete_shared_microsoft(
        request: Request,
        provider: Literal["azure", "entra"],
        connection_id: UUID,
        payload: SharedGcpDelete,
    ) -> dict[str, Any]:
        _shared_microsoft_context(request, provider)
        # A revoked cloud-target admission deliberately hides data/list access.
        # Cleanup still delegates to Platform's exact app/org/creator boundary,
        # which atomically requires disabled lifecycle and matching typed name.
        # Do not preflight through an admission-gated list and strand revocation.
        result = _shared_request(
            request,
            "POST",
            f"/internal/v1/connections/{provider}/{connection_id}/delete",
            payload=payload.model_dump(),
        )
        return _microsoft_projection(result, {"status"})

    @app.post("/v1/connections", status_code=201)
    def create_connection(request: Request, connection: ConnectionCreate) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        connection_id = str(getattr(request.state, "gateway_connection_id", None) or uuid4())
        display_name = connection.display_name.strip()
        if not display_name:
            raise HTTPException(status_code=422, detail="display_name must not be blank")
        if isinstance(connection, AzureConnectionCreate):
            launcher = request.app.state.azure_setup_launcher
            if launcher is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Azure onboarding is not configured; set DENALI_AZURE_CLIENT_ID, "
                        "and DENALI_AZURE_ONBOARDING_BUCKET"
                    ),
                )
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in AZURE_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported Azure scope: {', '.join(unsupported_scopes)}",
                )
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="azure",
                    display_name=display_name,
                    credential_type="azure_multitenant_app",
                    credential_reference={"client_id": launcher.client_id},
                    declared_scopes=scopes,
                    coverage_plan=[],
                    configuration={
                        "tenant_id": str(connection.tenant_id),
                        "cloud": connection.cloud,
                        "coverage_mode": "selected-subscriptions",
                        "subscriptions": [],
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if isinstance(connection, EntraConnectionCreate):
            consent_client = request.app.state.entra_consent_client
            if consent_client is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Microsoft Entra onboarding is not configured; set the Entra client "
                        "credentials and callback URL"
                    ),
                )
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in ENTRA_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported Microsoft Entra scope: {', '.join(unsupported_scopes)}",
                )
            if set(scopes) != set(ENTRA_SCOPES):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "Microsoft Entra onboarding currently requires the complete disclosed "
                        "AI application evidence bundle"
                    ),
                )
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="entra",
                    display_name=display_name,
                    credential_type="entra_multitenant_app",
                    credential_reference={"client_id": consent_client.client_id},
                    declared_scopes=scopes,
                    coverage_plan=[],
                    configuration={
                        "tenant_id": str(connection.tenant_id),
                        "coverage_mode": "tenant-wide-admin-consent",
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if isinstance(connection, GoogleWorkspaceConnectionCreate):
            operator = request.app.state.google_workspace_operator
            if operator is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Google Workspace onboarding is not configured; set the Workspace "
                        "service account and OAuth client ID"
                    ),
                )
            admin_email = _normalized_emails([connection.admin_email])[0]
            domain = admin_email.rsplit("@", 1)[1]
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in GOOGLE_WORKSPACE_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported Google Workspace scope: {', '.join(unsupported_scopes)}",
                )
            if set(scopes) != set(GOOGLE_WORKSPACE_SCOPES):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "Google Workspace onboarding currently requires the complete disclosed "
                        "read-only audit bundle"
                    ),
                )
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="google_workspace",
                    display_name=display_name,
                    credential_type="google_workspace_domain_wide_delegation",
                    credential_reference={
                        "service_account": operator.service_account,
                        "oauth_client_id": operator.oauth_client_id,
                    },
                    declared_scopes=scopes,
                    coverage_plan=google_workspace_coverage_plan(
                        scopes, domain=domain, admin_email=admin_email
                    ),
                    configuration={
                        "admin_email": admin_email,
                        "domain": domain,
                        "coverage_mode": "domain-wide-delegation",
                        "onboarding": {
                            "method": "google_workspace_domain_wide_delegation",
                            "status": "pending",
                        },
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if isinstance(connection, GcpConnectionCreate):
            launcher = request.app.state.gcp_setup_launcher
            provisioner = request.app.state.gcp_principal_provisioner
            if launcher is None or provisioner is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Google Cloud onboarding is not configured; set "
                        "DENALI_GCP_OPERATOR_PROJECT_ID and "
                        "DENALI_GCP_ONBOARDING_BUCKET"
                    ),
                )
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in GCP_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported Google Cloud scope: {', '.join(unsupported_scopes)}",
                )
            try:
                principal = provisioner.create_principal(
                    connection_id=connection_id,
                    display_name=display_name,
                )
            except Exception as error:
                raise HTTPException(
                    status_code=502,
                    detail="Unable to create the keyless Google Cloud connection principal",
                ) from error
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="gcp",
                    display_name=display_name,
                    credential_type="gcp_service_account",
                    credential_reference={
                        **principal,
                        "operator_project_id": provisioner.operator_project_id,
                    },
                    declared_scopes=scopes,
                    coverage_plan=[],
                    configuration={
                        "coverage_mode": "selected-projects",
                        "projects": [],
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if isinstance(connection, GitHubConnectionCreate):
            github_app = request.app.state.github_app_client
            if github_app is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "GitHub onboarding is not configured; set the GitHub App ID, "
                        "client credentials, slug, callback URL, and private-key file"
                    ),
                )
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in GITHUB_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported GitHub scope: {', '.join(unsupported_scopes)}",
                )
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="github",
                    display_name=display_name,
                    credential_type="github_app_installation",
                    credential_reference={
                        "app_id": github_app.app_id,
                        "app_slug": github_app.app_slug,
                    },
                    declared_scopes=scopes,
                    coverage_plan=[],
                    configuration={
                        "coverage_mode": "exact-installation-repositories",
                        "repositories": [],
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if isinstance(connection, AzureReposConnectionCreate):
            azure_repos = request.app.state.azure_repos_client
            if azure_repos is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Azure Repos onboarding is not configured; set the Azure client "
                        "credentials and Azure Repos callback URL"
                    ),
                )
            organization = connection.organization.strip()
            if not valid_azure_devops_organization(organization):
                raise HTTPException(status_code=422, detail="Azure DevOps organization is invalid")
            scopes = list(dict.fromkeys(connection.declared_scopes))
            unsupported_scopes = [scope for scope in scopes if scope not in AZURE_REPOS_SCOPES]
            if unsupported_scopes:
                raise HTTPException(
                    status_code=422,
                    detail=f"unsupported Azure Repos scope: {', '.join(unsupported_scopes)}",
                )
            try:
                created = repo.create_connection(
                    current_tenant,
                    connection_id=connection_id,
                    provider="azure_repos",
                    display_name=display_name,
                    credential_type="azure_repos_service_principal",
                    credential_reference={"client_id": azure_repos.client_id},
                    declared_scopes=scopes,
                    coverage_plan=[],
                    configuration={
                        "tenant_id": str(connection.tenant_id),
                        "organization": organization,
                        "coverage_mode": "exact-azure-repositories",
                        "repositories": [],
                        "onboarding": {
                            "method": "azure_repos_entra_oauth",
                            "status": "pending",
                        },
                    },
                )
                return _with_validation_state(request, current_tenant, created)
            except ValueError as error:
                raise HTTPException(status_code=409, detail=str(error)) from error

        if not _valid_aws_region(connection.deployment_region, partition=connection.partition):
            raise HTTPException(
                status_code=422,
                detail=f"unsupported AWS deployment region format: {connection.deployment_region}",
            )
        regions = list(dict.fromkeys(connection.regions))
        invalid_regions = [
            region
            for region in regions
            if not _valid_aws_region(region, partition=connection.partition)
        ]
        if invalid_regions:
            raise HTTPException(
                status_code=422,
                detail=f"unsupported AWS region format: {', '.join(invalid_regions)}",
            )
        if connection.coverage_mode == AWS_COVERAGE_SELECTED and not regions:
            raise HTTPException(
                status_code=422,
                detail="selected region coverage requires at least one region",
            )
        scopes = list(dict.fromkeys(connection.declared_scopes))
        unsupported_scopes = [scope for scope in scopes if scope not in AWS_SCOPES]
        if unsupported_scopes:
            raise HTTPException(
                status_code=422,
                detail=f"unsupported AWS scope: {', '.join(unsupported_scopes)}",
            )
        external_id = f"denali-{current_tenant}-{connection_id}"
        role_arn = (
            f"arn:{connection.partition}:iam::{connection.account_id}:role/{connection.role_name}"
        )
        from denali.connections.aws_selected_resource import parse_selection, selected_coverage_plan

        selected_resource = (
            connection.selected_resource.model_dump() if connection.selected_resource else None
        )
        coverage_plan = (
            selected_coverage_plan(parse_selection(selected_resource))
            if selected_resource
            else aws_connection_coverage_plan(
                scopes,
                regions if connection.coverage_mode == AWS_COVERAGE_SELECTED else ["all-enabled"],
                deployment_region=connection.deployment_region,
                coverage_mode=connection.coverage_mode,
            )
        )
        try:
            created = repo.create_connection(
                current_tenant,
                connection_id=connection_id,
                provider="aws",
                display_name=display_name,
                credential_type="aws_assume_role",
                credential_reference={"role_arn": role_arn, "external_id": external_id},
                declared_scopes=scopes,
                coverage_plan=coverage_plan,
                configuration={
                    "account_id": connection.account_id,
                    "partition": connection.partition,
                    "deployment_region": connection.deployment_region,
                    "coverage_mode": connection.coverage_mode,
                    "regions": (
                        regions if connection.coverage_mode != AWS_COVERAGE_AUTOMATIC else []
                    ),
                    "role_name": connection.role_name,
                    "stack_scopes": [],
                    **({"selected_resource": selected_resource} if selected_resource else {}),
                },
            )
            return _with_validation_state(request, current_tenant, created)
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    def read_connection_job(
        request: Request, response: Response, connection_id: UUID, job_id: UUID, *, job_type: str
    ) -> dict[str, Any]:
        if request.query_params or any(
            request.path_params[name] != str(value)
            for name, value in (("connection_id", connection_id), ("job_id", job_id))
        ):
            raise HTTPException(status_code=422, detail="canonical job identifiers required")
        repo, current_tenant = _context(request)
        row = repo.connection_job_status(
            current_tenant, str(connection_id), str(job_id), job_type=job_type
        )
        if row is None:
            raise HTTPException(status_code=404, detail="connection job not found")
        response.headers["Cache-Control"] = "no-store"
        return {
            key: row[key]
            for key in (
                "job_id",
                "connection_id",
                "job_type",
                "collection_kind",
                "state",
                "attempt_count",
                "created_at",
                "started_at",
                "completed_at",
                "error_code",
            )
        }

    @app.get("/v1/connections/{connection_id}/validation-jobs/{job_id}")
    def connection_validation_job_status(
        request: Request, response: Response, connection_id: UUID, job_id: UUID
    ) -> dict[str, Any]:
        return read_connection_job(request, response, connection_id, job_id, job_type="validation")

    @app.get("/v1/connections/{connection_id}/collection-jobs/{job_id}")
    def connection_collection_job_status(
        request: Request, response: Response, connection_id: UUID, job_id: UUID
    ) -> dict[str, Any]:
        return read_connection_job(request, response, connection_id, job_id, job_type="collection")

    @app.get("/v1/connections/{connection_id}")
    def connection_detail(request: Request, connection_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_connection(current_tenant, str(connection_id))
        if row is None:
            raise HTTPException(status_code=404, detail="connection not found")
        return _present_connections(
            request, [_with_validation_state(request, current_tenant, row)]
        )[0]

    @app.get("/v1/connections/{connection_id}/aws/cloudformation.yaml")
    def aws_connection_cloudformation(request: Request, connection_id: UUID) -> PlainTextResponse:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "aws":
            raise HTTPException(status_code=404, detail="AWS connection not found")
        if target.get("credential_type") == "platform_shared_aws":
            raise HTTPException(status_code=409, detail="role setup is managed by the platform")
        template = render_cloudformation(target)
        filename = f"denali-aws-{connection_id}.yaml"
        return PlainTextResponse(
            template,
            media_type="application/yaml",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.post("/v1/connections/{connection_id}/aws/cloudformation/launch", status_code=201)
    def launch_aws_cloudformation(
        request: Request,
        response: Response,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "aws":
            raise HTTPException(status_code=404, detail="AWS connection not found")
        if target.get("credential_type") == "platform_shared_aws":
            raise HTTPException(status_code=409, detail="role setup is managed by the platform")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        launcher = request.app.state.cloudformation_launcher
        if launcher is None:
            raise HTTPException(
                status_code=503,
                detail=(
                    "AWS console launch is not configured; use Download template or configure "
                    "DENALI_AWS_ONBOARDING_BUCKET and DENALI_AWS_PRINCIPAL_ARN"
                ),
            )
        try:
            launch = launcher.create_launch(
                tenant_id=current_tenant,
                connection_id=str(connection_id),
                connection=target,
            )
        except Exception as error:
            raise HTTPException(
                status_code=502, detail="Unable to prepare the AWS CloudFormation launch"
            ) from error

        recorded = repo.record_connection_launch(
            current_tenant,
            str(connection_id),
            {
                "method": "cloudformation_quick_create",
                "template_version": launch["template_version"],
                "template_sha256": launch["template_sha256"],
                "principal_arn": launch["principal_arn"],
                "published_at": launch["published_at"].isoformat(),
                "url_expires_at": launch["expires_at"].isoformat(),
            },
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during launch")
        validation = queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            wait_for_credentials=True,
        )
        response.headers["Cache-Control"] = "no-store"
        return {
            "launch_url": launch["launch_url"],
            "stack_name": launch["stack_name"],
            "stack_region": launch["stack_region"],
            "template_version": launch["template_version"],
            "template_sha256": launch["template_sha256"],
            "expires_at": launch["expires_at"],
            "validation_status": validation["status"],
        }

    @app.post("/v1/connections/{connection_id}/azure/setup/launch", status_code=201)
    def launch_azure_setup(
        request: Request,
        response: Response,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure":
            raise HTTPException(status_code=404, detail="Azure connection not found")
        if target.get("credential_type") == "platform_shared_azure":
            raise HTTPException(status_code=409, detail="shared Azure setup belongs to Platform")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        launcher = request.app.state.azure_setup_launcher
        if launcher is None:
            raise HTTPException(
                status_code=503,
                detail="Azure Cloud Shell onboarding is not configured",
            )
        try:
            launch = launcher.create_launch(
                tenant_id=current_tenant,
                connection_id=str(connection_id),
                connection=target,
            )
        except Exception as error:
            raise HTTPException(
                status_code=502, detail="Unable to prepare the Azure setup script"
            ) from error

        recorded = repo.record_connection_setup_launch(
            current_tenant,
            str(connection_id),
            launch={
                "method": "azure_cloud_shell",
                "script_version": launch["script_version"],
                "script_sha256": launch["script_sha256"],
                "client_id": launch["client_id"],
                "published_at": launch["published_at"].isoformat(),
                "url_expires_at": launch["expires_at"].isoformat(),
                "identity_mode": "cloud_shell_service_principal",
            },
            setup_token_sha256=launch["callback_token_sha256"],
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during launch")
        response.headers["Cache-Control"] = "no-store"
        return {
            "cloud_shell_url": launch["cloud_shell_url"],
            "script_url": launch["script_url"],
            "setup_command": launch["setup_command"],
            "script_version": launch["script_version"],
            "script_sha256": launch["script_sha256"],
            "expires_at": launch["expires_at"],
            "identity_prepared_in_script": True,
        }

    @app.post("/v1/connections/{connection_id}/azure/setup/complete", status_code=202)
    def complete_azure_setup(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
        completion: AzureSetupCompletion,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure":
            raise HTTPException(status_code=404, detail="Azure connection not found")
        if target.get("credential_type") == "platform_shared_azure":
            raise HTTPException(status_code=409, detail="shared Azure setup belongs to Platform")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be completed")
        payload = _decode_azure_completion_code(completion.completion_code)
        expected_token_hash = target["credential_reference"].get("setup_token_sha256")
        presented_token = payload.get("token")
        token_matches = (
            bool(expected_token_hash)
            and isinstance(presented_token, str)
            and hmac.compare_digest(
                expected_token_hash, hashlib.sha256(presented_token.encode()).hexdigest()
            )
        )
        if not token_matches:
            raise HTTPException(status_code=409, detail="Azure setup completion code is invalid")
        onboarding = target["configuration"].get("onboarding", {})
        try:
            expires_at = datetime.fromisoformat(onboarding["url_expires_at"])
        except (KeyError, TypeError, ValueError) as error:
            raise HTTPException(
                status_code=409, detail="Azure setup launch is not current"
            ) from error
        if datetime.now(UTC) > expires_at:
            raise HTTPException(status_code=409, detail="Azure setup completion code has expired")
        if (
            str(payload.get("tenant_id", "")).lower()
            != target["configuration"]["tenant_id"].lower()
        ):
            raise HTTPException(status_code=409, detail="Azure tenant does not match the plan")
        service_principal_id = str(payload.get("service_principal_id", ""))
        if not _valid_uuid_text(service_principal_id):
            raise HTTPException(status_code=422, detail="Azure service principal ID is invalid")
        subscriptions = _azure_subscriptions_from_completion(payload)
        launcher = request.app.state.azure_setup_launcher
        if launcher is None:
            raise HTTPException(status_code=503, detail="Azure onboarding is not configured")
        try:
            launcher.verify_tenant_identity(target["configuration"]["tenant_id"])
        except Exception as error:
            raise HTTPException(
                status_code=409,
                detail="Denali could not verify its enterprise application in the Azure tenant",
            ) from error
        completed_at = datetime.now(UTC)
        updated = repo.complete_azure_connection_setup(
            current_tenant,
            str(connection_id),
            expected_setup_token_sha256=expected_token_hash,
            service_principal_id=service_principal_id,
            subscriptions=subscriptions,
            coverage_plan=azure_coverage_plan(target["declared_scopes"], subscriptions),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        validation_target = repo.get_connection_validation_target(
            current_tenant, str(connection_id)
        )
        if validation_target is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        return queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=True,
            wait_for_healthy=True,
        )

    @app.post("/v1/connections/{connection_id}/entra/setup/launch", status_code=201)
    def launch_entra_setup(
        request: Request,
        response: Response,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "entra":
            raise HTTPException(status_code=404, detail="Microsoft Entra connection not found")
        if target.get("credential_type") == "platform_shared_entra":
            raise HTTPException(status_code=409, detail="shared Entra consent belongs to Platform")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        consent_client = request.app.state.entra_consent_client
        if consent_client is None:
            raise HTTPException(
                status_code=503, detail="Microsoft Entra onboarding is not configured"
            )
        launch = consent_client.create_launch(
            denali_tenant_id=current_tenant,
            connection_id=str(connection_id),
            entra_tenant_id=target["configuration"]["tenant_id"],
        )
        recorded = repo.record_entra_consent_launch(
            current_tenant,
            str(connection_id),
            launch={
                "method": "entra_admin_consent",
                "created_at": launch["created_at"].isoformat(),
                "consent_expires_at": launch["expires_at"].isoformat(),
            },
            state_sha256=launch["state_sha256"],
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        response.headers["Cache-Control"] = "no-store"
        return {"consent_url": launch["consent_url"], "expires_at": launch["expires_at"]}

    @app.get("/v1/connections/entra/setup/callback", include_in_schema=False)
    def entra_setup_callback(
        request: Request,
        background_tasks: BackgroundTasks,
        state: str = Query(min_length=32, max_length=1024),
        tenant: str | None = Query(default=None, max_length=64),
        admin_consent: str | None = Query(default=None, max_length=16),
        error: str | None = Query(default=None, max_length=128),
    ) -> RedirectResponse:
        state_tenant, connection_id = _entra_state_context(state)
        repo, current_tenant = _context_for_tenant(request, state_tenant)
        target = repo.get_connection_validation_target(current_tenant, connection_id)
        if target is None or target["provider"] != "entra":
            raise HTTPException(status_code=404, detail="Microsoft Entra connection not found")
        expected_hash = target["credential_reference"].get("consent_state_sha256")
        if not expected_hash or not hmac.compare_digest(expected_hash, _sha256_text(state)):
            raise HTTPException(status_code=409, detail="Microsoft Entra setup state is invalid")
        _require_current_setup_expiry(
            target,
            key="consent_expires_at",
            detail="Microsoft Entra consent launch has expired",
            current_detail="Microsoft Entra consent launch is not current",
        )
        consent_client = request.app.state.entra_consent_client
        if consent_client is None:
            raise HTTPException(
                status_code=503, detail="Microsoft Entra onboarding is not configured"
            )
        expected_entra_tenant = str(target["configuration"]["tenant_id"])
        try:
            returned_tenant = str(UUID(tenant or ""))
        except ValueError:
            returned_tenant = ""
        reason = None
        if error:
            reason = (
                "access_denied" if error.casefold() == "access_denied" else "microsoft_rejected"
            )
        elif returned_tenant and returned_tenant != expected_entra_tenant:
            reason = "tenant_mismatch"
        elif admin_consent is not None and admin_consent.casefold() != "true":
            reason = "consent_not_granted"
        if reason is None:
            try:
                consent_client.graph_client(expected_entra_tenant)
            except Exception:
                reason = "application_token_unavailable"
        if reason is not None:
            consumed = repo.fail_entra_connection_setup(
                current_tenant,
                connection_id,
                expected_state_sha256=expected_hash,
                failed_at=datetime.now(UTC),
            )
            if not consumed:
                raise HTTPException(status_code=409, detail="connection changed during setup")
            failure_query = urlencode(
                {
                    "entra_setup": "failed",
                    "connection_id": connection_id,
                    "reason": reason,
                }
            )
            return RedirectResponse(
                f"{consent_client.web_url}/?{failure_query}",
                status_code=303,
            )

        completed_at = datetime.now(UTC)
        updated = repo.complete_entra_connection_setup(
            current_tenant,
            connection_id,
            expected_state_sha256=expected_hash,
            entra_tenant_id=expected_entra_tenant,
            coverage_plan=entra_coverage_plan(target["declared_scopes"], expected_entra_tenant),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        validation_target = repo.get_connection_validation_target(current_tenant, connection_id)
        if validation_target is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=False,
        )
        return RedirectResponse(
            f"{consent_client.web_url}/?"
            f"{urlencode({'entra_setup': 'succeeded', 'connection_id': connection_id})}",
            status_code=303,
        )

    @app.post("/v1/connections/{connection_id}/gcp/setup/launch", status_code=201)
    def launch_gcp_setup(
        request: Request,
        response: Response,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "gcp":
            raise HTTPException(status_code=404, detail="Google Cloud connection not found")
        if target.get("credential_type") == "platform_shared_gcp":
            raise HTTPException(
                status_code=409, detail="shared Google Cloud setup belongs to Platform"
            )
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        launcher = request.app.state.gcp_setup_launcher
        if launcher is None:
            raise HTTPException(
                status_code=503,
                detail="Google Cloud Shell onboarding is not configured",
            )
        try:
            launch = launcher.create_launch(
                tenant_id=current_tenant,
                connection_id=str(connection_id),
                connection=target,
            )
        except Exception as error:
            raise HTTPException(
                status_code=502, detail="Unable to prepare the Google Cloud setup script"
            ) from error

        recorded = repo.record_gcp_connection_setup_launch(
            current_tenant,
            str(connection_id),
            launch={
                "method": "gcp_cloud_shell",
                "script_version": launch["script_version"],
                "script_sha256": launch["script_sha256"],
                "principal_email": launch["principal_email"],
                "published_at": launch["published_at"].isoformat(),
                "url_expires_at": launch["expires_at"].isoformat(),
            },
            setup_token_sha256=launch["completion_token_sha256"],
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during launch")
        response.headers["Cache-Control"] = "no-store"
        return {
            "cloud_shell_url": launch["cloud_shell_url"],
            "script_url": launch["script_url"],
            "setup_command": launch["setup_command"],
            "script_version": launch["script_version"],
            "script_sha256": launch["script_sha256"],
            "principal_email": launch["principal_email"],
            "expires_at": launch["expires_at"],
        }

    @app.post("/v1/connections/{connection_id}/gcp/setup/complete", status_code=202)
    def complete_gcp_setup(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
        completion: GcpSetupCompletion,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "gcp":
            raise HTTPException(status_code=404, detail="Google Cloud connection not found")
        if target.get("credential_type") == "platform_shared_gcp":
            raise HTTPException(
                status_code=409, detail="shared Google Cloud setup belongs to Platform"
            )
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be completed")
        payload = _decode_gcp_completion_code(completion.completion_code)
        expected_token_hash = target["credential_reference"].get("setup_token_sha256")
        presented_token = payload.get("token")
        token_matches = (
            bool(expected_token_hash)
            and isinstance(presented_token, str)
            and hmac.compare_digest(
                expected_token_hash, hashlib.sha256(presented_token.encode()).hexdigest()
            )
        )
        if not token_matches:
            raise HTTPException(
                status_code=409, detail="Google Cloud setup completion code is invalid"
            )
        onboarding = target["configuration"].get("onboarding", {})
        try:
            expires_at = datetime.fromisoformat(onboarding["url_expires_at"])
        except (KeyError, TypeError, ValueError) as error:
            raise HTTPException(
                status_code=409, detail="Google Cloud setup launch is not current"
            ) from error
        if datetime.now(UTC) > expires_at:
            raise HTTPException(
                status_code=409, detail="Google Cloud setup completion code has expired"
            )
        if payload.get("principal_email") != target["credential_reference"]["principal_email"]:
            raise HTTPException(
                status_code=409, detail="Google Cloud principal does not match the plan"
            )
        projects = _gcp_projects_from_completion(payload)
        completed_at = datetime.now(UTC)
        updated = repo.complete_gcp_connection_setup(
            current_tenant,
            str(connection_id),
            expected_setup_token_sha256=expected_token_hash,
            projects=projects,
            coverage_plan=gcp_coverage_plan(target["declared_scopes"], projects),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        validation_target = repo.get_connection_validation_target(
            current_tenant, str(connection_id)
        )
        if validation_target is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        return queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=True,
            wait_for_healthy=True,
        )

    @app.post("/v1/connections/{connection_id}/github/setup/launch", status_code=201)
    def launch_github_setup(
        request: Request,
        response: Response,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if (
            target is None
            or target["provider"] != "github"
            or target.get("credential_type") == "platform_shared_github"
        ):
            raise HTTPException(status_code=404, detail="GitHub connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        github_app = request.app.state.github_app_client
        if github_app is None:
            raise HTTPException(status_code=503, detail="GitHub App onboarding is not configured")
        launch = github_app.create_install_launch(
            tenant_id=current_tenant,
            connection_id=str(connection_id),
        )
        recorded = repo.record_github_install_launch(
            current_tenant,
            str(connection_id),
            launch={
                "method": "github_app_installation",
                "app_id": github_app.app_id,
                "app_slug": github_app.app_slug,
                "created_at": launch["created_at"].isoformat(),
                "install_expires_at": launch["expires_at"].isoformat(),
            },
            state_sha256=launch["state_sha256"],
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during launch")
        response.headers["Cache-Control"] = "no-store"
        return {
            "install_url": launch["install_url"],
            "app_slug": github_app.app_slug,
            "expires_at": launch["expires_at"],
        }

    @app.get("/v1/connections/github/setup/callback", include_in_schema=False)
    def github_install_callback(
        request: Request,
        state: str = Query(min_length=32, max_length=1024),
        installation_id: int = Query(gt=0),
    ) -> RedirectResponse:
        state_tenant, connection_id = _github_state_context(state)
        repo, current_tenant = _context_for_tenant(request, state_tenant)
        target = repo.get_connection_validation_target(current_tenant, connection_id)
        if (
            target is None
            or target["provider"] != "github"
            or target.get("credential_type") == "platform_shared_github"
        ):
            raise HTTPException(status_code=404, detail="GitHub connection not found")
        expected_hash = target["credential_reference"].get("install_state_sha256")
        if not expected_hash or not hmac.compare_digest(expected_hash, _sha256_text(state)):
            raise HTTPException(status_code=409, detail="GitHub setup state is invalid")
        _require_current_setup_expiry(
            target,
            key="install_expires_at",
            detail="GitHub installation launch has expired",
        )
        github_app = request.app.state.github_app_client
        if github_app is None:
            raise HTTPException(status_code=503, detail="GitHub App onboarding is not configured")
        oauth = github_app.create_oauth_launch(
            tenant_id=current_tenant,
            connection_id=connection_id,
        )
        recorded = repo.record_github_install_return(
            current_tenant,
            connection_id,
            expected_install_state_sha256=expected_hash,
            installation_id=installation_id,
            oauth={
                "state_sha256": oauth["state_sha256"],
                "pkce_verifier": oauth["pkce_verifier"],
                "created_at": oauth["created_at"].isoformat(),
                "expires_at": oauth["expires_at"].isoformat(),
            },
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="GitHub connection changed during setup")
        return RedirectResponse(oauth["authorize_url"], status_code=303)

    @app.get("/v1/connections/github/oauth/callback", include_in_schema=False)
    def github_oauth_callback(
        request: Request,
        background_tasks: BackgroundTasks,
        state: str = Query(min_length=32, max_length=1024),
        code: str = Query(min_length=8, max_length=1024),
    ) -> RedirectResponse:
        state_tenant, connection_id = _github_state_context(state)
        repo, current_tenant = _context_for_tenant(request, state_tenant)
        target = repo.get_connection_validation_target(current_tenant, connection_id)
        if (
            target is None
            or target["provider"] != "github"
            or target.get("credential_type") == "platform_shared_github"
        ):
            raise HTTPException(status_code=404, detail="GitHub connection not found")
        expected_hash = target["credential_reference"].get("oauth_state_sha256")
        if not expected_hash or not hmac.compare_digest(expected_hash, _sha256_text(state)):
            raise HTTPException(status_code=409, detail="GitHub OAuth state is invalid")
        _require_current_setup_expiry(
            target,
            key="oauth_expires_at",
            detail="GitHub installer verification has expired",
        )
        github_app = request.app.state.github_app_client
        if github_app is None:
            raise HTTPException(status_code=503, detail="GitHub App onboarding is not configured")
        try:
            user_token = github_app.exchange_user_code(
                code=code,
                pkce_verifier=target["credential_reference"]["pkce_verifier"],
            )
            verified = github_app.verify_user_installation(
                installation_id=target["credential_reference"]["installation_id"],
                user_token=user_token,
            )
        except Exception:
            failure_query = urlencode(
                {
                    "github_setup": "failed",
                    "connection_id": connection_id,
                    "detail": "GitHub could not verify the installer and App installation",
                }
            )
            return RedirectResponse(
                f"{github_app.web_url}/?{failure_query}",
                status_code=303,
            )
        installation = verified["installation"]
        repositories = verified["repositories"]
        completed_at = datetime.now(UTC)
        updated = repo.complete_github_connection_setup(
            current_tenant,
            connection_id,
            expected_oauth_state_sha256=expected_hash,
            installation=installation,
            installer=verified["installer"],
            repositories=repositories,
            coverage_plan=github_coverage_plan(target["declared_scopes"], repositories),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="GitHub connection changed during setup")
        validation_target = repo.get_connection_validation_target(current_tenant, connection_id)
        if validation_target is None:
            raise HTTPException(status_code=409, detail="GitHub connection changed during setup")
        queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=False,
        )
        return RedirectResponse(
            f"{github_app.web_url}/?"
            f"{urlencode({'github_setup': 'succeeded', 'connection_id': connection_id})}",
            status_code=303,
        )

    @app.post(
        "/v1/connections/{connection_id}/google-workspace/setup/complete",
        status_code=202,
    )
    def complete_google_workspace_setup(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "google_workspace":
            raise HTTPException(status_code=404, detail="Google Workspace connection not found")
        if target.get("credential_type") == SHARED_WORKSPACE_CREDENTIAL_TYPE:
            raise HTTPException(
                status_code=409, detail="shared Workspace authorization belongs to Platform"
            )
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be set up")
        if request.app.state.google_workspace_operator is None:
            raise HTTPException(
                status_code=503, detail="Google Workspace onboarding is not configured"
            )
        completed_at = datetime.now(UTC)
        updated = repo.complete_google_workspace_connection_setup(
            current_tenant,
            str(connection_id),
            coverage_plan=google_workspace_coverage_plan(
                target["declared_scopes"],
                domain=str(target["configuration"]["domain"]),
                admin_email=str(target["configuration"]["admin_email"]),
            ),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        validation_target = repo.get_connection_validation_target(
            current_tenant, str(connection_id)
        )
        if validation_target is None:
            raise HTTPException(status_code=409, detail="connection changed during setup")
        return queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=False,
        )

    @app.post("/v1/connections/{connection_id}/azure-repos/setup/launch", status_code=201)
    def launch_azure_repos_setup(
        request: Request,
        response: Response,
        connection_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure_repos":
            raise HTTPException(status_code=404, detail="Azure Repos connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be launched")
        client = request.app.state.azure_repos_client
        if client is None:
            raise HTTPException(status_code=503, detail="Azure Repos onboarding is not configured")
        launch = client.create_oauth_launch(
            denali_tenant_id=current_tenant,
            connection_id=str(connection_id),
            entra_tenant_id=target["configuration"]["tenant_id"],
        )
        recorded = repo.record_azure_repos_oauth_launch(
            current_tenant,
            str(connection_id),
            oauth={
                "state_sha256": launch["state_sha256"],
                "pkce_verifier": launch["pkce_verifier"],
                "created_at": launch["created_at"].isoformat(),
                "expires_at": launch["expires_at"].isoformat(),
            },
        )
        if recorded is None:
            raise HTTPException(status_code=409, detail="connection changed during launch")
        response.headers["Cache-Control"] = "no-store"
        return {"authorize_url": launch["authorize_url"], "expires_at": launch["expires_at"]}

    @app.get("/v1/connections/azure-repos/oauth/callback", include_in_schema=False)
    def azure_repos_oauth_callback(
        request: Request,
        state: str = Query(min_length=32, max_length=1024),
        code: str | None = Query(default=None, min_length=8, max_length=4096),
        error: str | None = Query(default=None, min_length=1, max_length=200),
    ) -> RedirectResponse:
        state_tenant, connection_id = _github_state_context(state)
        repo, current_tenant = _context_for_tenant(request, state_tenant)
        target = repo.get_connection_validation_target(current_tenant, connection_id)
        if target is None or target["provider"] != "azure_repos":
            raise HTTPException(status_code=404, detail="Azure Repos connection not found")
        expected_hash = target["credential_reference"].get("oauth_state_sha256")
        if not expected_hash or not hmac.compare_digest(expected_hash, _sha256_text(state)):
            raise HTTPException(status_code=409, detail="Azure Repos OAuth state is invalid")
        _require_current_setup_expiry(
            target,
            key="oauth_expires_at",
            detail="Azure Repos authorization has expired",
        )
        client = request.app.state.azure_repos_client
        if client is None:
            raise HTTPException(status_code=503, detail="Azure Repos onboarding is not configured")
        if error or code is None:
            return RedirectResponse(
                f"{client.web_url}/?"
                f"{urlencode({'azure_repos_setup': 'failed', 'connection_id': connection_id})}",
                status_code=303,
            )
        try:
            user_token = client.exchange_user_code(
                tenant_id=target["configuration"]["tenant_id"],
                code=code,
                pkce_verifier=target["credential_reference"]["pkce_verifier"],
            )
            repositories = client.list_repositories(
                organization=target["configuration"]["organization"],
                token=user_token,
            )
            authorized_at = datetime.now(UTC)
            expires_at = authorized_at + timedelta(minutes=30)
            updated = repo.stage_azure_repos_repository_selection(
                current_tenant,
                connection_id,
                expected_state_sha256=expected_hash,
                repositories=repositories,
                authorized_at=authorized_at,
                expires_at=expires_at,
            )
            if updated is None:
                raise RuntimeError("connection changed during authorization")
        except Exception:
            return RedirectResponse(
                f"{client.web_url}/?"
                f"{urlencode({'azure_repos_setup': 'failed', 'connection_id': connection_id})}",
                status_code=303,
            )
        return RedirectResponse(
            f"{client.web_url}/?"
            f"{urlencode({'azure_repos_setup': 'select', 'connection_id': connection_id})}",
            status_code=303,
        )

    @app.post(
        "/v1/connections/{connection_id}/azure-repos/setup/complete",
        status_code=202,
    )
    def complete_azure_repos_setup(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
        selection: AzureReposSelection,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure_repos":
            raise HTTPException(status_code=404, detail="Azure Repos connection not found")
        _require_current_setup_expiry(
            target,
            key="selection_expires_at",
            detail="Azure Repos repository selection has expired; authorize again",
        )
        candidates = target["configuration"].get("repository_candidates", [])
        candidate_by_id = {str(item.get("id")): item for item in candidates}
        selected_ids = list(dict.fromkeys(str(value) for value in selection.repository_ids))
        if any(repository_id not in candidate_by_id for repository_id in selected_ids):
            raise HTTPException(
                status_code=409,
                detail="repository selection is outside the authorized Azure DevOps boundary",
            )
        client = request.app.state.azure_repos_client
        if client is None:
            raise HTTPException(status_code=503, detail="Azure Repos onboarding is not configured")
        try:
            app_token = client.application_token(target["configuration"]["tenant_id"])
            app_repositories = client.list_repositories(
                organization=target["configuration"]["organization"], token=app_token
            )
        except Exception as error:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Denali's service principal cannot read this Azure DevOps organization. "
                    "Add the enterprise application as a Basic user and grant repository "
                    "read access."
                ),
            ) from error
        app_by_id = {item["id"]: item for item in app_repositories}
        repositories = []
        for repository_id in selected_ids:
            candidate = candidate_by_id[repository_id]
            app_repository = app_by_id.get(repository_id)
            if app_repository is None or any(
                candidate.get(key) != app_repository.get(key)
                for key in ("id", "project_id", "name", "project_name")
            ):
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Denali's service principal cannot independently verify every selected "
                        "repository. Review Azure DevOps project and repository permissions."
                    ),
                )
            repositories.append(app_repository)
        completed_at = datetime.now(UTC)
        updated = repo.complete_azure_repos_connection_setup(
            current_tenant,
            str(connection_id),
            repositories=repositories,
            coverage_plan=azure_repos_coverage_plan(
                target["declared_scopes"],
                organization=target["configuration"]["organization"],
                repositories=repositories,
            ),
            completed_at=completed_at,
        )
        if updated is None:
            raise HTTPException(
                status_code=409, detail="Azure Repos connection changed during setup"
            )
        validation_target = repo.get_connection_validation_target(
            current_tenant, str(connection_id)
        )
        if validation_target is None:
            raise HTTPException(
                status_code=409, detail="Azure Repos connection changed during setup"
            )
        return queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            validation_target,
            wait_for_credentials=False,
        )

    @app.post("/v1/connections/{connection_id}/validate", status_code=202)
    def validate_connection(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        connection_key = (current_tenant, str(connection_id))
        target = repo.get_connection_validation_target(current_tenant, connection_key[1])
        if target is None:
            raise HTTPException(status_code=404, detail="connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot be validated")
        if target["provider"] not in {
            "aws",
            "azure",
            "entra",
            "gcp",
            "github",
            "azure_repos",
            "google_workspace",
        }:
            raise HTTPException(status_code=422, detail="connection provider is not supported")
        if target["provider"] == "azure" and not target["configuration"].get("subscriptions"):
            raise HTTPException(
                status_code=409,
                detail="complete Azure subscription selection before validation",
            )
        if target["provider"] == "gcp" and not target["configuration"].get("projects"):
            raise HTTPException(
                status_code=409,
                detail="complete Google Cloud project selection before validation",
            )
        if target["provider"] == "github" and not target["configuration"].get("repositories"):
            raise HTTPException(
                status_code=409,
                detail="complete GitHub App installation before validation",
            )
        if target["provider"] == "azure_repos" and not target["configuration"].get("repositories"):
            raise HTTPException(
                status_code=409,
                detail="complete Azure Repos repository selection before validation",
            )
        if (
            target["provider"] == "entra"
            and target.get("credential_type") != "platform_shared_entra"
            and not target["configuration"].get("onboarding", {}).get("completed_at")
        ):
            raise HTTPException(
                status_code=409,
                detail="complete Microsoft Entra admin consent before validation",
            )
        if target["provider"] == "google_workspace" and not target["configuration"].get(
            "onboarding", {}
        ).get("completed_at"):
            raise HTTPException(
                status_code=409,
                detail="complete Google Workspace domain-wide authorization before validation",
            )
        return queue_validation(
            request,
            background_tasks,
            repo,
            current_tenant,
            target,
            wait_for_credentials=False,
        )

    @app.post("/v1/connections/{connection_id}/entra/collect", status_code=202)
    def collect_entra_evidence(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "entra":
            raise HTTPException(status_code=404, detail="Microsoft Entra connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if target.get("credential_type") != "platform_shared_entra" and not target[
            "configuration"
        ].get("onboarding", {}).get("completed_at"):
            raise HTTPException(
                status_code=409,
                detail="complete Microsoft Entra admin consent before collection",
            )
        return queue_entra_collection(request, background_tasks, repo, current_tenant, target)

    @app.post("/v1/connections/{connection_id}/google-workspace/collect", status_code=202)
    def collect_google_workspace_evidence(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "google_workspace":
            raise HTTPException(status_code=404, detail="Google Workspace connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if not target["configuration"].get("onboarding", {}).get("completed_at"):
            raise HTTPException(
                status_code=409,
                detail="complete Google Workspace domain-wide authorization before collection",
            )
        return queue_google_workspace_collection(
            request, background_tasks, repo, current_tenant, target
        )

    @app.post("/v1/connections/{connection_id}/github/collect", status_code=202)
    def collect_github_repository_source(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
        payload: GitHubCollectionRequest | None = None,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "github":
            raise HTTPException(status_code=404, detail="GitHub connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if not target["configuration"].get("repositories"):
            raise HTTPException(
                status_code=409,
                detail="complete GitHub App installation before collecting source",
            )
        retry_of = str(payload.retry_of) if payload and payload.retry_of else None
        if retry_of and (
            request.app.state.collection_dispatcher is None
            or not callable(getattr(repo, "create_connection_collection_job", None))
        ):
            raise HTTPException(
                status_code=409, detail="Targeted retries require hosted durable collection"
            )
        return queue_github_collection(
            request, background_tasks, repo, current_tenant, target, retry_of=retry_of
        )

    @app.post("/v1/connections/{connection_id}/azure-repos/collect", status_code=202)
    def collect_azure_repos_source(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure_repos":
            raise HTTPException(status_code=404, detail="Azure Repos connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if not target["configuration"].get("repositories"):
            raise HTTPException(
                status_code=409,
                detail="complete Azure Repos repository selection before collecting source",
            )
        return queue_azure_repos_collection(request, background_tasks, repo, current_tenant, target)

    @app.post(
        "/v1/connections/{connection_id}/aws/collect-deployments",
        status_code=202,
    )
    def collect_aws_deployments(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "aws":
            raise HTTPException(status_code=404, detail="AWS connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        scopes = set(target.get("declared_scopes", []))
        queued: list[dict[str, str]] = []
        deployment_scopes = set(AWS_SCOPES) - {AWS_SCOPE_AGENT_RUNTIME_ACTIVITY}
        if scopes & deployment_scopes:
            queued.append(
                queue_aws_deployment_collection(
                    request, background_tasks, repo, current_tenant, target
                )
            )
        if AWS_SCOPE_AGENT_RUNTIME_ACTIVITY in scopes:
            queued.append(
                queue_aws_agent_runtime_collection(
                    request, background_tasks, repo, current_tenant, target
                )
            )
        if not queued:
            raise HTTPException(status_code=409, detail="AWS connection has no collection scope")
        status = (
            "already_running"
            if all(item["status"] == "already_running" for item in queued)
            else "started"
        )
        return {"status": status, "connection_id": str(connection_id)}

    @app.post(
        "/v1/connections/{connection_id}/azure/collect-deployments",
        status_code=202,
    )
    def collect_azure_deployments(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "azure":
            raise HTTPException(status_code=404, detail="Azure connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if not target["configuration"].get("subscriptions"):
            raise HTTPException(
                status_code=409,
                detail="complete Azure subscription selection before collecting deployments",
            )
        scopes = set(target.get("declared_scopes", []))
        queued: list[dict[str, str]] = []
        if scopes - {AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY}:
            queued.append(
                queue_azure_deployment_collection(
                    request, background_tasks, repo, current_tenant, target
                )
            )
        if AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY in scopes:
            queued.append(
                queue_azure_agent_runtime_collection(
                    request, background_tasks, repo, current_tenant, target
                )
            )
        if not queued:
            raise HTTPException(status_code=409, detail="Azure connection has no collection scope")
        status = (
            "already_running"
            if all(item["status"] == "already_running" for item in queued)
            else "started"
        )
        return {"status": status, "connection_id": str(connection_id)}

    @app.post(
        "/v1/connections/{connection_id}/gcp/collect-deployments",
        status_code=202,
    )
    def collect_gcp_deployments(
        request: Request,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None or target["provider"] != "gcp":
            raise HTTPException(status_code=404, detail="Google Cloud connection not found")
        if target["lifecycle_state"] != "active":
            raise HTTPException(status_code=409, detail="disabled connections cannot collect")
        if not target["configuration"].get("projects"):
            raise HTTPException(
                status_code=409,
                detail="complete Google Cloud project selection before collecting deployments",
            )
        return queue_gcp_deployment_collection(
            request, background_tasks, repo, current_tenant, target
        )

    @app.post("/v1/connections/{connection_id}/disable")
    def disable_connection(request: Request, connection_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        connection_key = (current_tenant, str(connection_id))
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None:
            raise HTTPException(status_code=404, detail="connection not found")
        if _connection_validation_state(request, *connection_key) == "running":
            raise HTTPException(
                status_code=409,
                detail="wait for the active validation to finish before disabling",
            )
        collection_kinds_by_provider = {
            "aws": (
                ("aws_deployments", "AWS evidence"),
                ("aws_agent_runtime", "AWS runtime"),
            ),
            "azure": (
                ("azure_deployments", "Azure deployment"),
                ("azure_agent_runtime", "Azure runtime"),
            ),
            "entra": (("entra_ai", "evidence"),),
            "gcp": (("gcp_deployments", "GCP deployment"),),
            "github": (("github_source", "source"),),
            "azure_repos": (("azure_repos_source", "source"),),
            "google_workspace": (("google_workspace_ai", "evidence"),),
        }
        collection_status = getattr(repo, "connection_collection_status", None)
        durable_collections = collection_kinds_by_provider.get(str(target["provider"]), ())
        if collection_status is not None:
            for collection_kind, collection_label in durable_collections:
                if (
                    collection_status(
                        current_tenant,
                        str(connection_id),
                        collection_kind=collection_kind,
                    )["state"]
                    == "running"
                ):
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            f"wait for the active {collection_label} collection to finish "
                            "before disabling"
                        ),
                    )
        with request.app.state.github_collection_lock:
            if connection_key in request.app.state.active_github_collections:
                raise HTTPException(
                    status_code=409,
                    detail="wait for the active source collection to finish before disabling",
                )
        with request.app.state.gcp_deployment_collection_lock:
            if connection_key in request.app.state.active_gcp_deployment_collections:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "wait for the active GCP deployment collection to finish before disabling"
                    ),
                )
        with request.app.state.azure_deployment_collection_lock:
            if connection_key in request.app.state.active_azure_deployment_collections:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "wait for the active Azure deployment collection to finish before disabling"
                    ),
                )
        with request.app.state.aws_deployment_collection_lock:
            if connection_key in request.app.state.active_aws_deployment_collections:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "wait for the active AWS deployment collection to finish before disabling"
                    ),
                )
        row = repo.disable_connection(current_tenant, str(connection_id))
        if row is None:
            raise HTTPException(status_code=409, detail="connection changed before disable")
        return _with_validation_state(request, current_tenant, row)

    @app.delete("/v1/connections/{connection_id}", status_code=204)
    def delete_connection(
        request: Request,
        connection_id: UUID,
        confirm: str = Query(min_length=1, max_length=120),
    ) -> Response:
        repo, current_tenant = _context(request)
        row = repo.get_connection(current_tenant, str(connection_id))
        if row is None:
            raise HTTPException(status_code=404, detail="connection not found")
        if confirm != row["display_name"]:
            raise HTTPException(status_code=409, detail="confirmation name does not match")
        result = repo.delete_connection(current_tenant, str(connection_id))
        if result == "active":
            raise HTTPException(status_code=409, detail="disable the connection before deleting it")
        if result == "not_found":
            raise HTTPException(status_code=404, detail="connection not found")
        return Response(status_code=204)

    @app.get("/v1/connection-setup-summaries/{connection_id}")
    def connection_setup_summary(request: Request, connection_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        # Existing public serialization removes internal setup state and PKCE.
        row = repo.get_connection(current_tenant, str(connection_id))
        if row is None:
            raise HTTPException(status_code=404, detail="connection not found")
        return setup_summary(row)

    def bounded_setup_template(template: PlainTextResponse) -> dict[str, Any]:
        if len(template.body) > 131072:
            raise HTTPException(
                status_code=502, detail="setup template exceeds the capability limit"
            )
        return {"media_type": "application/yaml", "template": template.body.decode()}

    @app.get("/v1/connection-setup-templates/aws/{connection_id}")
    def capability_aws_template(request: Request, connection_id: UUID) -> dict[str, Any]:
        return bounded_setup_template(aws_connection_cloudformation(request, connection_id))

    def shared_aws_boundary(request: Request, connection_id: UUID) -> dict[str, Any]:
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="invalid shared connection list")
        shared = next(
            (
                item
                for item in listing["items"]
                if isinstance(item, dict)
                and item.get("id") == str(connection_id)
                and item.get("connection_kind") == "shared_aws"
            ),
            None,
        )
        if shared is None:
            raise HTTPException(status_code=404, detail="shared AWS connection not found")
        return shared

    @app.get("/v1/shared/connection-summaries")
    def shared_connection_summaries(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100000),
    ) -> dict[str, Any]:
        listing = _shared_request(request, "GET", "/v1/connections")
        if not isinstance(listing, dict) or not isinstance(listing.get("items"), list):
            raise HTTPException(status_code=502, detail="invalid shared connection list")
        rows = sorted(
            (shared_summary(item) for item in listing["items"] if isinstance(item, dict)),
            key=lambda item: str(item.get("id", "")),
        )
        return {
            "items": rows[offset : offset + limit],
            "limit": limit,
            "offset": offset,
            "has_more": len(rows) > offset + limit,
        }

    @app.get("/v1/shared/connection-summaries/aws/{connection_id}")
    def shared_aws_summary(request: Request, connection_id: UUID) -> dict[str, Any]:
        shared = shared_aws_boundary(request, connection_id)
        status = shared_aws_validation_status(request, connection_id)
        return {
            "connection": shared_summary(shared),
            "validation": {
                key: status[key]
                for key in (
                    "health_state",
                    "credential_state",
                    "last_validated_at",
                    "job_id",
                    "job_state",
                    "job_error_code",
                )
                if key in status
            },
        }

    @app.get("/v1/shared/connection-setup-templates/aws/{connection_id}")
    def capability_shared_aws_template(request: Request, connection_id: UUID) -> dict[str, Any]:
        shared_aws_boundary(request, connection_id)
        return bounded_setup_template(shared_aws_cloudformation(request, connection_id))

    @app.post("/internal/v1/capabilities/connections/actions")
    def gateway_connection_action(
        request: Request,
        background_tasks: BackgroundTasks,
        action: GatewayConnectionAction,
    ) -> JSONResponse:
        repo, current_tenant = _context(request)
        if action.expected_org_id != request.state.denali_auth.organization_id:
            raise HTTPException(status_code=409, detail="active organization changed")
        if request.query_params:
            raise HTTPException(status_code=422, detail="query parameters are not accepted")
        key = _gateway_idempotency_key(request)
        claim = getattr(repo, "claim_gateway_connection_action", None)
        finish = getattr(repo, "finish_gateway_connection_action", None)
        if claim is None or finish is None:
            raise HTTPException(status_code=503, detail="connection action ledger unavailable")
        request_hash = hashlib.sha256(action.model_dump_json().encode()).hexdigest()
        connection_id = (
            str(uuid4())
            if action.action == "create"
            else str(action.connection_id)
            if hasattr(action, "connection_id")
            else None
        )
        try:
            fresh, previous = claim(
                current_tenant,
                idempotency_key=key,
                request_hash=request_hash,
                actor=request.state.denali_auth.user_id,
                action_kind=action.action,
                connection_id=connection_id,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if not fresh:
            if previous["state"] != "completed":
                raise HTTPException(
                    status_code=409,
                    detail="action is pending or failed; inspect its target before retrying",
                )
            return JSONResponse(
                content=jsonable_encoder(
                    {
                        "action": action.action,
                        "connection_id": previous["connection_id"],
                        "status": "completed",
                        "replayed": True,
                        "previous_status_code": previous["status_code"],
                    }
                )
            )

        output: dict[str, Any] = {
            "action": action.action,
            "connection_id": connection_id,
            "status": "completed",
            "replayed": False,
        }
        status_code = 200
        try:
            if isinstance(action, GatewayConnectionCreate):
                request.state.gateway_connection_id = connection_id
                row = create_connection(request, action.connection)
                output["connection"] = connection_summary(row)
                status_code = 201
            elif isinstance(action, (GatewayConnectionSetupLaunch, GatewayConnectionSetupComplete)):
                target = repo.get_connection_validation_target(current_tenant, connection_id)
                if target is None or target["provider"] != action.provider:
                    raise HTTPException(status_code=404, detail="provider connection not found")
                if target["lifecycle_state"] != "active":
                    raise HTTPException(
                        status_code=409, detail="disabled connections cannot be set up"
                    )
                if (
                    action.action == "setup-complete" or action.provider == "aws"
                ) and request.app.state.validation_dispatcher is None:
                    raise HTTPException(
                        status_code=503, detail="durable validation dispatcher unavailable"
                    )
                identifier = UUID(connection_id)
                if isinstance(action, GatewayConnectionSetupLaunch):
                    response = Response()
                    if action.provider == "aws":
                        result = launch_aws_cloudformation(
                            request, response, background_tasks, identifier
                        )
                    else:
                        handler = {
                            "azure": launch_azure_setup,
                            "entra": launch_entra_setup,
                            "gcp": launch_gcp_setup,
                            "github": launch_github_setup,
                            "azure_repos": launch_azure_repos_setup,
                        }[action.provider]
                        result = handler(request, response, identifier)
                    output["setup"] = {
                        key: result[key]
                        for key in (
                            "launch_url",
                            "stack_name",
                            "stack_region",
                            "template_version",
                            "template_sha256",
                            "expires_at",
                            "validation_status",
                            "cloud_shell_url",
                            "script_url",
                            "setup_command",
                            "script_version",
                            "script_sha256",
                            "principal_email",
                            "identity_prepared_in_script",
                            "consent_url",
                            "install_url",
                            "app_slug",
                            "authorize_url",
                        )
                        if key in result
                    }
                    status_code = 201
                else:
                    if action.provider == "azure":
                        result = complete_azure_setup(
                            request,
                            background_tasks,
                            identifier,
                            AzureSetupCompletion(completion_code=action.completion_code),
                        )
                    elif action.provider == "gcp":
                        result = complete_gcp_setup(
                            request,
                            background_tasks,
                            identifier,
                            GcpSetupCompletion(completion_code=action.completion_code),
                        )
                    elif action.provider == "azure_repos":
                        result = complete_azure_repos_setup(
                            request,
                            background_tasks,
                            identifier,
                            AzureReposSelection(repository_ids=action.repository_ids),
                        )
                    else:
                        result = complete_google_workspace_setup(
                            request, background_tasks, identifier
                        )
                    output["job"] = {
                        key: result[key] for key in ("status", "connection_id") if key in result
                    }
                    status_code = 202
            elif isinstance(action, GatewayConnectionDisable):
                row = repo.get_connection(current_tenant, connection_id)
                if row is None:
                    raise HTTPException(status_code=404, detail="connection not found")
                if action.confirmation_name != row["display_name"]:
                    raise HTTPException(status_code=409, detail="confirmation name does not match")
                if action.action == "disable":
                    output["connection"] = connection_summary(
                        disable_connection(request, UUID(connection_id))
                    )
                else:
                    delete_connection(
                        request, UUID(connection_id), confirm=action.confirmation_name
                    )
            elif isinstance(action, GatewaySharedConnectionCreate):
                row = create_shared_aws_connection(request, action.connection)
                connection_id = str(UUID(row["id"]))
                output.update(connection_id=connection_id, connection=shared_summary(row))
                status_code = 201
            elif isinstance(action, GatewaySharedConnectionAttach):
                row = use_shared_aws_in_denali(
                    request,
                    UUID(connection_id),
                    SharedAwsUseInput(region=action.region, declared_scopes=action.declared_scopes),
                )
                output["connection"] = connection_summary(row)
                status_code = 201
            elif isinstance(action, GatewaySharedConnectionControl):
                shared = shared_aws_boundary(request, UUID(connection_id))
                if action.confirmation_account_id != shared.get("external_account_id"):
                    raise HTTPException(
                        status_code=409, detail="confirmation account does not match"
                    )
                if action.action == "shared-disable":
                    disable_shared_aws_connection(request, UUID(connection_id))
                elif action.action == "shared-validate":
                    result = validate_shared_aws_connection(request, UUID(connection_id))
                    output["job"] = {
                        key: result[key] for key in ("job_id", "state") if key in result
                    }
                    status_code = 202
                else:
                    result = probe_shared_aws_connection(
                        request,
                        UUID(connection_id),
                        SharedAwsReadProbeInput(region=action.region),
                        Response(),
                    )
                    output["probe"] = {
                        key: result[key]
                        for key in ("scope", "region", "read_state", "sample_count")
                        if key in result
                    }
        except HTTPException as error:
            finish(
                current_tenant,
                idempotency_key=key,
                request_hash=request_hash,
                connection_id=connection_id,
                status_code=error.status_code,
            )
            raise
        except Exception as error:
            finish(
                current_tenant,
                idempotency_key=key,
                request_hash=request_hash,
                connection_id=connection_id,
                status_code=502,
            )
            raise HTTPException(status_code=502, detail="connection action failed") from error
        finish(
            current_tenant,
            idempotency_key=key,
            request_hash=request_hash,
            connection_id=connection_id,
            status_code=status_code,
        )
        return JSONResponse(status_code=status_code, content=jsonable_encoder(output))

    @app.get("/v1/inventory/summary")
    def inventory_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.summary(current_tenant)

    @app.get("/internal/v1/results/summary")
    def gateway_results_summary(request: Request, response: Response) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        response.headers["Cache-Control"] = "no-store"
        return {
            "inventory": repo.summary(current_tenant),
            "findings": repo.finding_summary(current_tenant),
            "issues": repo.issue_summary(current_tenant),
        }

    @app.get("/internal/v1/results/findings")
    def gateway_results_findings(
        request: Request,
        response: Response,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        response.headers["Cache-Control"] = "no-store"
        return {
            "items": repo.list_findings(
                current_tenant, state=None, severity=None, limit=limit, offset=offset
            ),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/internal/v1/results/coverage")
    def gateway_results_coverage(request: Request, response: Response) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        rows = repo.latest_coverage(current_tenant)
        response.headers["Cache-Control"] = "no-store"
        return {"items": rows[:100], "total": len(rows), "truncated": len(rows) > 100}

    @app.get("/v1/inventory/assets")
    def list_assets(
        request: Request,
        kind: str | None = None,
        category: Literal["all", "ai", "supporting", "components"] = "all",
        lifecycle: str = Query(default="active", pattern="^(active|withdrawn|unknown|all)$"),
        governance: str = Query(default="all", pattern="^(approved|unreviewed|unwanted|all)$"),
        q: str | None = Query(default=None, max_length=200),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        kinds = None
        if category != "all":
            kinds = tuple(item.value for item in ASSET_CATEGORY_KINDS[InventoryCategory(category)])
        lifecycle_filter = "" if lifecycle == "all" else lifecycle
        governance_filter = None if governance == "all" else governance
        search = q.strip() if q and q.strip() else None
        rows = repo.list_assets(
            current_tenant,
            kind=kind,
            kinds=kinds,
            lifecycle=lifecycle_filter,
            governance=governance_filter,
            search=search,
            limit=limit,
            offset=offset,
        )
        total = repo.count_assets(
            current_tenant,
            kind=kind,
            kinds=kinds,
            lifecycle=lifecycle_filter,
            governance=governance_filter,
            search=search,
        )
        return {
            "items": rows,
            "total": total,
            "limit": limit,
            "offset": offset,
            "category": category,
        }

    @app.get("/v1/inventory/assets/{asset_id}")
    def asset_detail(request: Request, asset_id: str) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_asset(current_tenant, asset_id)
        if row is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return row

    @app.patch("/v1/inventory/assets/{asset_id}/governance")
    def update_governance(
        request: Request, asset_id: str, update: GovernanceUpdate
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.set_governance(
            current_tenant,
            asset_id,
            status=update.status,
            owner=update.owner,
            notes=update.notes,
        )
        if row is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return row

    @app.patch("/internal/v1/capabilities/assets/{asset_id}/governance")
    def gateway_update_governance(
        request: Request,
        asset_id: UUID,
        update: GovernanceUpdate,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        key = _gateway_idempotency_key(request)
        mutate_once = getattr(repo, "set_governance_idempotent", None)
        if mutate_once is None:
            raise HTTPException(status_code=503, detail="idempotent governance unavailable")
        try:
            row = mutate_once(
                current_tenant,
                str(asset_id),
                status=update.status,
                owner=update.owner,
                notes=update.notes,
                actor=request.state.denali_auth.user_id,
                idempotency_key=key,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return row

    @app.post("/internal/v1/capabilities/detections/{detection_id}/responses", status_code=201)
    def gateway_create_runtime_response(
        request: Request,
        detection_id: UUID,
        proposal: RuntimeResponseCreate,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        create_once = getattr(repo, "create_runtime_response_request_idempotent", None)
        if create_once is None:
            raise HTTPException(status_code=503, detail="idempotent response storage unavailable")
        key = _gateway_idempotency_key(request)
        try:
            row = create_once(
                current_tenant,
                str(detection_id),
                action_type=proposal.action_type,
                target_asset_id=str(proposal.target_asset_id) if proposal.target_asset_id else None,
                justification=proposal.justification.strip(),
                requested_by=request.state.denali_auth.user_id,
                idempotency_key=key,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(status_code=404, detail="detection or response target not found")
        return row

    @app.patch("/internal/v1/capabilities/detections/{detection_id}/responses/{response_id}")
    def gateway_review_runtime_response(
        request: Request,
        detection_id: UUID,
        response_id: UUID,
        review: RuntimeResponseReview,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        review_once = getattr(repo, "review_runtime_response_request_idempotent", None)
        if review_once is None:
            raise HTTPException(status_code=503, detail="idempotent response storage unavailable")
        key = _gateway_idempotency_key(request)
        try:
            row = review_once(
                current_tenant,
                str(detection_id),
                str(response_id),
                decision=review.decision,
                review_note=review.review_note,
                reviewed_by=request.state.denali_auth.user_id,
                idempotency_key=key,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(
                status_code=409,
                detail="response unavailable, already reviewed, or requester cannot self-approve",
            )
        return row

    def queue_gateway_connection_job(
        request: Request,
        connection_id: UUID,
        *,
        job_type: str,
        collection_kind: str | None = None,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        key = _gateway_idempotency_key(request)
        target = repo.get_connection_validation_target(current_tenant, str(connection_id))
        if target is None:
            raise HTTPException(status_code=404, detail="connection not found")
        _require_gateway_connection_job_ready(target, collection_kind=collection_kind)
        if job_type == "validation":
            validator = _gateway_validators(request).get(str(target["provider"]))
            dispatcher = request.app.state.validation_dispatcher
            unavailable = "connection validation is not configured"
        else:
            validator = _gateway_collectors(request).get(str(collection_kind))
            dispatcher = request.app.state.collection_dispatcher
            unavailable = "connection collection is not configured"
        if validator is None or dispatcher is None:
            raise HTTPException(status_code=503, detail=unavailable)
        reserve = getattr(repo, "create_gateway_connection_job_idempotent", None)
        if reserve is None:
            raise HTTPException(status_code=503, detail="durable connection jobs unavailable")
        try:
            result, dispatch_needed = reserve(
                current_tenant,
                str(connection_id),
                job_type=job_type,
                collection_kind=collection_kind,
                actor=request.state.denali_auth.user_id,
                idempotency_key=key,
            )
        except GatewayConnectionJobCooldown as error:
            raise HTTPException(
                status_code=429,
                detail="connection job recently requested; retry after five minutes",
                headers={"Retry-After": "300"},
            ) from error
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if dispatch_needed:
            job_id = result["job_id"]
            try:
                call_id = dispatcher(job_id)
                if call_id:
                    if job_type == "validation":
                        repo.set_connection_validation_call_id(job_id, call_id)
                    else:
                        repo.set_connection_collection_call_id(job_id, call_id)
            except Exception as error:
                if job_type == "collection" and collection_kind == "github_source":
                    logger.warning(
                        "GitHub gateway collection dispatch is unconfirmed (%s)",
                        type(error).__name__,
                        extra={"tenant_id": current_tenant,
                               "connection_id": str(connection_id), "job_id": job_id,
                               "error_type": type(error).__name__},
                    )
                    return result
                if job_type == "validation":
                    repo.fail_connection_validation_job(
                        job_id, "Unable to dispatch validation worker."
                    )
                else:
                    repo.fail_connection_collection_job(
                        job_id, "Unable to dispatch collection worker."
                    )
                raise HTTPException(
                    status_code=503, detail="Unable to dispatch connection job"
                ) from error
        return result

    @app.post("/internal/v1/capabilities/connections/{connection_id}/validate", status_code=202)
    def gateway_validate_connection(
        request: Request,
        connection_id: UUID,
        confirmation: GatewayValidateJob,
    ) -> dict[str, Any]:
        return queue_gateway_connection_job(request, connection_id, job_type="validation")

    @app.post("/internal/v1/capabilities/connections/{connection_id}/collect", status_code=202)
    def gateway_collect_connection(
        request: Request,
        connection_id: UUID,
        confirmation: GatewayCollectJob,
    ) -> dict[str, Any]:
        return queue_gateway_connection_job(
            request,
            connection_id,
            job_type="collection",
            collection_kind=confirmation.collection_kind,
        )

    @app.get("/v1/sources/coverage")
    def source_coverage(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {"items": repo.latest_coverage(current_tenant)}

    @app.get("/v1/findings/summary")
    def finding_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.finding_summary(current_tenant)

    @app.get("/v1/findings")
    def list_findings(
        request: Request,
        state: str | None = Query(
            default=None,
            pattern="^(open|resolved|suppressed|unknown)$",
        ),
        severity: str | None = Query(
            default=None,
            pattern="^(unknown|informational|low|medium|high|critical)$",
        ),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        rows = repo.list_findings(
            current_tenant,
            state=state,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return {"items": rows, "limit": limit, "offset": offset}

    @app.get("/v1/findings/{finding_id}")
    def finding_detail(request: Request, finding_id: str) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_finding(current_tenant, finding_id)
        if row is None:
            raise HTTPException(status_code=404, detail="finding not found")
        return row

    @app.get("/v1/vulnerabilities/summary")
    def vulnerability_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.vulnerability_summary(current_tenant)

    @app.post("/v1/ci/github/{connection_id}/vulnerability-imports", status_code=201)
    def create_github_vulnerability_import(
        request: Request,
        response: Response,
        background_tasks: BackgroundTasks,
        connection_id: UUID,
        imported: GitHubVulnerabilityImportCreate,
    ) -> dict[str, Any]:
        repo, current_tenant, identity = _github_ci_context(request, str(connection_id))
        response.headers["Cache-Control"] = "no-store"
        report_store = request.app.state.evidence_report_store
        dispatcher = request.app.state.vulnerability_import_dispatcher
        if report_store is None or dispatcher is None:
            raise HTTPException(
                status_code=503,
                detail="automatic vulnerability evidence import is not configured",
            )
        try:
            image_digest = normalize_image_digest(imported.image_digest)
            target = repo.resolve_workload_by_image_digest(current_tenant, image_digest)
        except ValueError as error:
            if str(error).startswith("No active cloud-observed workload"):
                for provider, collection_kind, collector in (
                    ("aws", "aws_deployments", request.app.state.aws_deployment_collector),
                    ("gcp", "gcp_deployments", request.app.state.gcp_deployment_collector),
                    (
                        "azure",
                        "azure_deployments",
                        request.app.state.azure_deployment_collector,
                    ),
                ):
                    for provider_connection_id in repo.list_healthy_connection_ids(
                        current_tenant,
                        provider=provider,
                        limit=20,
                    ):
                        provider_connection = repo.get_connection_validation_target(
                            current_tenant, provider_connection_id
                        )
                        if provider_connection is not None:
                            queue_durable_collection(
                                request,
                                background_tasks,
                                repo,
                                current_tenant,
                                provider_connection,
                                collection_kind=collection_kind,
                                collector=collector,
                                unavailable_detail="deployment collection is unavailable",
                                dispatch_failure_detail=(
                                    "deployment collection could not be refreshed"
                                ),
                            )
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "The deployed image is not visible yet. Denali started a fresh cloud "
                        "collection; retry this request shortly."
                    ),
                    headers={"Retry-After": "20"},
                ) from error
            raise HTTPException(status_code=409, detail=str(error)) from error

        job_id = str(uuid4())
        object_keys = report_store.staged_object_keys(
            tenant_id=current_tenant,
            job_id=job_id,
        )
        expires_at = datetime.now(UTC) + timedelta(minutes=10)
        try:
            job, reused = repo.create_github_vulnerability_import_upload(
                current_tenant,
                job_id=job_id,
                target_asset_id=str(target["id"]),
                source_connection_id=str(connection_id),
                source_repository_id=identity.repository_id,
                source_run_id=identity.run_id,
                source_run_attempt=identity.run_attempt,
                source_workflow_sha=identity.workflow_sha,
                source_image_digest=image_digest,
                syft_object_key=object_keys["syft"],
                grype_object_key=object_keys["grype"],
                expected_syft_bytes=imported.syft.size_bytes,
                expected_grype_bytes=imported.grype.size_bytes,
                expected_syft_sha256=imported.syft.sha256,
                expected_grype_sha256=imported.grype.sha256,
                staging_expires_at=expires_at,
                authoritative=imported.authoritative,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

        if reused:
            expected = (
                ("target_asset_id", str(target["id"])),
                ("expected_syft_bytes", imported.syft.size_bytes),
                ("expected_grype_bytes", imported.grype.size_bytes),
                ("expected_syft_sha256", imported.syft.sha256),
                ("expected_grype_sha256", imported.grype.sha256),
            )
            if any(str(job.get(name)) != str(value) for name, value in expected):
                raise HTTPException(
                    status_code=409,
                    detail="this workflow attempt already declared different evidence",
                )
            if job["state"] != "staging":
                if job["state"] in {"queued", "running", "succeeded"}:
                    return {"id": str(job["id"]), "state": str(job["state"]), "uploads": {}}
                raise HTTPException(
                    status_code=409,
                    detail="this workflow attempt can no longer upload evidence",
                )
            expires_at = job["staging_expires_at"]
            object_keys = {
                "syft": str(job["syft_object_key"]),
                "grype": str(job["grype_object_key"]),
            }

        lifetime = max(60, min(600, int((expires_at - datetime.now(UTC)).total_seconds())))
        uploads = {
            "syft": report_store.create_upload(
                object_key=object_keys["syft"],
                sha256_hex=imported.syft.sha256,
                expires_in_seconds=lifetime,
            ),
            "grype": report_store.create_upload(
                object_key=object_keys["grype"],
                sha256_hex=imported.grype.sha256,
                expires_in_seconds=lifetime,
            ),
        }
        logger.info(
            "GitHub Actions vulnerability evidence upload reserved",
            extra={
                "tenant_id": current_tenant,
                "connection_id": str(connection_id),
                "job_id": str(job["id"]),
                "repository_id": identity.repository_id,
                "run_id": identity.run_id,
            },
        )
        return {
            "id": str(job["id"]),
            "state": str(job["state"]),
            "expires_at": expires_at.isoformat(),
            "uploads": uploads,
        }

    @app.post(
        "/v1/ci/github/{connection_id}/vulnerability-imports/{job_id}/complete",
        status_code=202,
    )
    def complete_github_vulnerability_import(
        request: Request,
        connection_id: UUID,
        job_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant, identity = _github_ci_context(request, str(connection_id))
        report_store = request.app.state.evidence_report_store
        dispatcher = request.app.state.vulnerability_import_dispatcher
        if report_store is None or dispatcher is None:
            raise HTTPException(
                status_code=503,
                detail="automatic vulnerability evidence import is not configured",
            )
        source = {
            "source_connection_id": str(connection_id),
            "source_repository_id": identity.repository_id,
            "source_run_id": identity.run_id,
            "source_run_attempt": identity.run_attempt,
            "source_workflow_sha": identity.workflow_sha,
        }
        job = repo.github_vulnerability_import_upload(
            current_tenant,
            job_id=str(job_id),
            **source,
        )
        if job is None:
            raise HTTPException(status_code=404, detail="evidence upload reservation not found")
        if job["state"] in {"queued", "running", "succeeded"}:
            return {"id": str(job["id"]), "state": str(job["state"])}
        if job["state"] != "staging":
            raise HTTPException(status_code=409, detail="evidence upload reservation is inactive")
        try:
            report_store.verify_upload(
                object_key=str(job["syft_object_key"]),
                size_bytes=int(job["expected_syft_bytes"]),
                sha256_hex=str(job["expected_syft_sha256"]),
            )
            report_store.verify_upload(
                object_key=str(job["grype_object_key"]),
                size_bytes=int(job["expected_grype_bytes"]),
                sha256_hex=str(job["expected_grype_sha256"]),
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except Exception as error:
            raise HTTPException(
                status_code=409,
                detail="both evidence reports must finish uploading before completion",
            ) from error
        try:
            queued, should_dispatch = repo.queue_github_vulnerability_import_job(
                current_tenant,
                job_id=str(job_id),
                **source,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if should_dispatch:
            try:
                call_id = dispatcher(str(job_id))
                if call_id:
                    repo.set_vulnerability_import_call_id(str(job_id), call_id)
            except Exception as error:
                repo.fail_vulnerability_import_job(
                    str(job_id), "Unable to dispatch evidence import worker."
                )
                report_store.delete_documents(
                    (str(job["syft_object_key"]), str(job["grype_object_key"]))
                )
                raise HTTPException(
                    status_code=503, detail="evidence import worker unavailable"
                ) from error
        return {"id": str(queued["id"]), "state": str(queued["state"])}

    @app.get("/v1/ci/github/{connection_id}/vulnerability-imports/{job_id}")
    def github_vulnerability_import_status(
        request: Request,
        connection_id: UUID,
        job_id: UUID,
    ) -> dict[str, Any]:
        repo, current_tenant, identity = _github_ci_context(request, str(connection_id))
        job = repo.github_vulnerability_import_upload(
            current_tenant,
            job_id=str(job_id),
            source_connection_id=str(connection_id),
            source_repository_id=identity.repository_id,
            source_run_id=identity.run_id,
            source_run_attempt=identity.run_attempt,
            source_workflow_sha=identity.workflow_sha,
        )
        if job is None:
            raise HTTPException(status_code=404, detail="vulnerability import not found")
        return {
            "id": str(job["id"]),
            "target_asset_id": str(job["target_asset_id"]),
            "state": str(job["state"]),
            "attempt_count": int(job.get("attempt_count") or 0),
            "result": job.get("result"),
            "error_summary": job.get("error_summary"),
            "created_at": job.get("created_at"),
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
        }

    @app.post("/v1/vulnerabilities/imports", status_code=202)
    def create_vulnerability_import(
        request: Request, imported: VulnerabilityImportCreate
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        report_store = request.app.state.evidence_report_store
        dispatcher = request.app.state.vulnerability_import_dispatcher
        if report_store is None or dispatcher is None:
            raise HTTPException(
                status_code=503,
                detail="hosted vulnerability evidence import is not configured",
            )
        target_asset_id = str(imported.target_asset_id)
        asset = repo.get_asset(current_tenant, target_asset_id)
        if (
            asset is None
            or asset.get("kind") != "ai_workload"
            or asset.get("lifecycle_state") != "active"
        ):
            raise HTTPException(status_code=404, detail="active AI workload not found")
        try:
            validate_report_pair(imported.syft_report, imported.grype_report)
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        try:
            documents = {
                "syft": encode_report(imported.syft_report),
                "grype": encode_report(imported.grype_report),
            }
        except ValueError as error:
            raise HTTPException(status_code=413, detail=str(error)) from error
        job_id = str(uuid4())
        try:
            object_keys = report_store.put_documents(
                tenant_id=current_tenant,
                job_id=job_id,
                documents=documents,
            )
        except Exception as error:
            logger.warning(
                "vulnerability evidence staging failed",
                extra={
                    "tenant_id": current_tenant,
                    "job_id": job_id,
                    "target_asset_id": target_asset_id,
                    "error_type": type(error).__name__,
                },
            )
            raise HTTPException(
                status_code=502, detail="evidence reports could not be staged"
            ) from error
        try:
            job = repo.create_vulnerability_import_job(
                current_tenant,
                job_id=job_id,
                target_asset_id=target_asset_id,
                syft_object_key=object_keys["syft"],
                grype_object_key=object_keys["grype"],
                authoritative=imported.authoritative,
            )
        except ValueError as error:
            report_store.delete_documents(tuple(object_keys.values()))
            raise HTTPException(status_code=409, detail=str(error)) from error
        try:
            call_id = dispatcher(job_id)
            if call_id:
                repo.set_vulnerability_import_call_id(job_id, call_id)
        except Exception as error:
            repo.fail_vulnerability_import_job(job_id, "Unable to dispatch evidence import worker.")
            report_store.delete_documents(tuple(object_keys.values()))
            raise HTTPException(
                status_code=503, detail="evidence import worker unavailable"
            ) from error
        return {"id": str(job["id"]), "state": str(job["state"])}

    @app.post("/internal/v1/capabilities/vulnerabilities/imports", status_code=202)
    def gateway_create_vulnerability_import(
        request: Request, imported: GatewayVulnerabilityImportCreate
    ) -> dict[str, str]:
        repo, current_tenant = _context(request)
        identity: AuthContext = request.state.denali_auth
        if imported.expected_org_id != identity.organization_id:
            raise HTTPException(status_code=409, detail="active organization changed")
        key = _gateway_idempotency_key(request)
        lookup = getattr(repo, "gateway_vulnerability_import_action", None)
        create_once = getattr(repo, "create_vulnerability_import_job_idempotent", None)
        if lookup is None or create_once is None:
            raise HTTPException(status_code=503, detail="idempotent evidence import unavailable")
        report_store = request.app.state.evidence_report_store
        dispatcher = request.app.state.vulnerability_import_dispatcher
        if report_store is None or dispatcher is None:
            raise HTTPException(
                status_code=503, detail="hosted vulnerability evidence import is not configured"
            )
        target_asset_id = str(imported.target_asset_id)
        try:
            validate_report_pair(imported.syft_report, imported.grype_report)
            documents = {
                "syft": encode_report(imported.syft_report),
                "grype": encode_report(imported.grype_report),
            }
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        request_hash = hashlib.sha256(
            json.dumps(
                [
                    identity.user_id,
                    target_asset_id,
                    imported.authoritative,
                    imported.syft_report,
                    imported.grype_report,
                ],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        try:
            job = lookup(current_tenant, idempotency_key=key, request_hash=request_hash)
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if job is None:
            asset = repo.get_asset(current_tenant, target_asset_id)
            if (
                asset is None
                or asset.get("kind") != "ai_workload"
                or asset.get("lifecycle_state") != "active"
            ):
                raise HTTPException(status_code=404, detail="active AI workload not found")
            job_id = str(uuid4())
            try:
                object_keys = report_store.put_documents(
                    tenant_id=current_tenant, job_id=job_id, documents=documents
                )
            except Exception as error:
                raise HTTPException(
                    status_code=502, detail="evidence reports could not be staged"
                ) from error
            try:
                job, created = create_once(
                    current_tenant,
                    job_id=job_id,
                    target_asset_id=target_asset_id,
                    syft_object_key=object_keys["syft"],
                    grype_object_key=object_keys["grype"],
                    authoritative=imported.authoritative,
                    actor=identity.user_id,
                    idempotency_key=key,
                    request_hash=request_hash,
                )
            except ValueError as error:
                report_store.delete_documents(tuple(object_keys.values()))
                raise HTTPException(status_code=409, detail=str(error)) from error
            except Exception as error:
                # A lost commit acknowledgement may have committed the job. Retain
                # its evidence and let the same-key replay resolve durable state.
                raise HTTPException(
                    status_code=503, detail="evidence import storage unavailable"
                ) from error
            if not created:
                # Concurrent retries stage into distinct random-job prefixes. Only
                # the winning transaction's private objects belong to the job.
                report_store.delete_documents(tuple(object_keys.values()))
        if job["state"] == "queued" and not job.get("modal_call_id"):
            # A replay repairs an API-container exit after the durable commit but
            # before dispatch. Duplicate spawns are safe: the worker claims one lease.
            try:
                call_id = dispatcher(str(job["id"]))
                if call_id:
                    repo.set_vulnerability_import_call_id(str(job["id"]), call_id)
            except Exception as error:
                # Keep the durable queued job and its documents for a safe retry.
                raise HTTPException(
                    status_code=503, detail="evidence import worker unavailable"
                ) from error
        return {"id": str(job["id"]), "state": str(job["state"])}

    @app.get("/v1/vulnerabilities/imports/{job_id}")
    def vulnerability_import_status(request: Request, job_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        job = repo.vulnerability_import_status(current_tenant, str(job_id))
        if job is None:
            raise HTTPException(status_code=404, detail="vulnerability import not found")
        return job

    @app.get("/v1/vulnerabilities")
    def list_vulnerabilities(
        request: Request,
        state: str | None = Query(
            default=None,
            pattern="^(open|resolved|suppressed|unknown)$",
        ),
        severity: str | None = Query(
            default=None,
            pattern="^(unknown|informational|low|medium|high|critical)$",
        ),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        rows = repo.list_vulnerabilities(
            current_tenant,
            state=state,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return {"items": rows, "limit": limit, "offset": offset}

    @app.get("/v1/vulnerabilities/{vulnerability_id}")
    def vulnerability_detail(request: Request, vulnerability_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_vulnerability(current_tenant, str(vulnerability_id))
        if row is None:
            raise HTTPException(status_code=404, detail="vulnerability not found")
        return row

    @app.get("/v1/issues/summary")
    def issue_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.issue_summary(current_tenant)

    @app.get("/v1/issues")
    def list_issues(
        request: Request,
        state: str | None = Query(default=None, pattern="^(open|resolved|unknown)$"),
        severity: str | None = Query(
            default=None,
            pattern="^(unknown|informational|low|medium|high|critical)$",
        ),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        rows = repo.list_issues(
            current_tenant,
            state=state,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return {"items": rows, "limit": limit, "offset": offset}

    @app.get("/v1/issues/evaluations")
    def issue_evaluations(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {"items": repo.latest_issue_evaluations(current_tenant)}

    @app.get("/v1/issues/{issue_id}")
    def issue_detail(request: Request, issue_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_issue(current_tenant, str(issue_id))
        if row is None:
            raise HTTPException(status_code=404, detail="issue not found")
        return row

    @app.get("/v1/code-to-cloud/deployments")
    def code_to_cloud_deployments(
        request: Request,
        limit: int | None = Query(default=None, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.code_to_cloud_deployments(current_tenant, limit=limit, offset=offset),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/v1/code-to-cloud/observations")
    def code_to_cloud_observations(
        request: Request,
        limit: int | None = Query(default=None, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.code_to_cloud_observations(current_tenant, limit=limit, offset=offset),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/v1/activity/summary")
    def activity_summary(
        request: Request,
        include_fixtures: bool = Query(default=False),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.activity_summary(current_tenant, include_fixtures=include_fixtures)

    @app.get("/v1/runtime/sessions")
    def list_runtime_sessions(
        request: Request,
        provider: str | None = Query(default=None, max_length=64),
        outcome: str | None = Query(default=None, pattern="^(success|failure|unknown)$"),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.list_runtime_sessions(
                current_tenant,
                provider=provider,
                outcome=outcome,
                limit=limit,
                offset=offset,
            ),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/v1/runtime/sessions/{session_key}")
    def runtime_session_detail(
        request: Request,
        session_key: str = ApiPath(pattern="^[0-9a-f]{64}$"),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_runtime_session(current_tenant, session_key)
        if row is None:
            raise HTTPException(status_code=404, detail="runtime session not found")
        return row

    @app.get("/v1/runtime/sessions/{session_key}/export")
    def export_runtime_session(
        request: Request,
        session_key: str = ApiPath(pattern="^[0-9a-f]{64}$"),
    ) -> JSONResponse:
        repo, current_tenant = _context(request)
        gateway_export = (
            getattr(request.state, "denali_capability", None) == "runtime-session-export"
        )
        row = (
            repo.get_runtime_session(current_tenant, session_key, activity_limit=100)
            if gateway_export
            else repo.get_runtime_session(current_tenant, session_key)
        )
        if row is None:
            raise HTTPException(status_code=404, detail="runtime session not found")
        aws_compatible = row.get("provider") == "aws_agentcore"
        payload = {
            "schema_version": (
                "denali.aws_agent_session.v1" if aws_compatible else "denali.agent_session.v1"
            ),
            "exported_at": datetime.now(UTC),
            "content_policy": "metadata_only",
            "session": row,
        }
        response = JSONResponse(
            content=jsonable_encoder(payload),
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": (
                    f'attachment; filename="denali-'
                    f"{'aws' if aws_compatible else 'agent'}-session-"
                    f'{session_key[:12]}.json"'
                ),
            },
        )
        if gateway_export and len(response.body) > MAX_GATEWAY_EXPORT_BYTES:
            raise HTTPException(
                status_code=413, detail="runtime session export exceeds gateway limit"
            )
        return response

    @app.get("/v1/activity")
    def list_activity(
        request: Request,
        category: str | None = Query(
            default=None,
            pattern="^(model_invocation|agent_invocation|retrieval|tool_invocation|ai_app_sign_in|admin_change|data_access|other)$",
        ),
        outcome: str | None = Query(default=None, pattern="^(success|failure|unknown)$"),
        asset_id: Annotated[UUID | None, Query()] = None,
        include_fixtures: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.list_activity(
                current_tenant,
                category=category,
                outcome=outcome,
                asset_id=str(asset_id) if asset_id is not None else None,
                include_fixtures=include_fixtures,
                limit=limit,
                offset=offset,
            ),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/v1/activity/{activity_id}")
    def activity_detail(request: Request, activity_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_activity(current_tenant, str(activity_id))
        if row is None:
            raise HTTPException(status_code=404, detail="activity not found")
        return row

    @app.get("/v1/investigations/summary")
    def investigation_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.investigation_summary(current_tenant)

    @app.get("/v1/investigations")
    def list_investigations(
        request: Request,
        status: InvestigationStatus | None = None,
        priority: InvestigationPriority | None = None,
        primary_detection_id: UUID | None = None,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.list_investigations(
                current_tenant,
                status=status,
                priority=priority,
                primary_detection_id=(
                    str(primary_detection_id) if primary_detection_id is not None else None
                ),
                limit=limit,
                offset=offset,
            ),
            "limit": limit,
            "offset": offset,
        }

    @app.post("/v1/investigations", status_code=201)
    def create_investigation(request: Request, case: InvestigationCreate) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-admin"
        )
        try:
            row = repo.create_investigation(
                current_tenant,
                str(case.detection_id),
                title=case.title,
                summary=case.summary,
                priority=case.priority,
                created_by=actor,
                assign_to_self=case.assign_to_self,
            )
        except InvestigationConflictError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(status_code=404, detail="runtime detection not found")
        return row

    @app.get("/v1/investigations/{investigation_id}")
    def investigation_detail(request: Request, investigation_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_investigation(current_tenant, str(investigation_id))
        if row is None:
            raise HTTPException(status_code=404, detail="investigation not found")
        return row

    @app.patch("/v1/investigations/{investigation_id}")
    def update_investigation(
        request: Request,
        investigation_id: UUID,
        update: InvestigationUpdate,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-admin"
        )
        changes = update.model_dump(exclude_unset=True)
        expected_version = int(changes.pop("expected_version"))
        if "assign_to_self" in changes:
            changes["owner_user_id"] = actor if changes.pop("assign_to_self") else None
        try:
            row = repo.update_investigation(
                current_tenant,
                str(investigation_id),
                expected_version=expected_version,
                actor_user_id=actor,
                changes=changes,
            )
        except InvestigationConflictError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(status_code=404, detail="investigation not found")
        return row

    @app.post("/v1/investigations/{investigation_id}/detections")
    def link_investigation_detection(
        request: Request,
        investigation_id: UUID,
        link: InvestigationDetectionLink,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-admin"
        )
        try:
            row = repo.link_investigation_detection(
                current_tenant,
                str(investigation_id),
                str(link.detection_id),
                expected_version=link.expected_version,
                actor_user_id=actor,
            )
        except InvestigationConflictError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        if row is None:
            raise HTTPException(status_code=404, detail="investigation not found")
        return row

    @app.get("/v1/detections/summary")
    def runtime_detection_summary(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return repo.runtime_detection_summary(current_tenant)

    @app.get("/v1/detections")
    def list_runtime_detections(
        request: Request,
        state: str | None = Query(default=None, pattern="^(open|resolved|unknown)$"),
        severity: str | None = Query(
            default=None,
            pattern="^(unknown|informational|low|medium|high|critical)$",
        ),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.list_runtime_detections(
                current_tenant,
                state=state,
                severity=severity,
                limit=limit,
                offset=offset,
            ),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/v1/detections/evaluations")
    def runtime_detection_evaluations(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {"items": repo.latest_runtime_detection_evaluations(current_tenant)}

    @app.get("/v1/detections/behavior/status")
    def runtime_behavior_status(request: Request) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "configured": bool(request.app.state.behavior_reasoner_configured),
            "model": request.app.state.behavior_reasoner_model,
            "model_revision": request.app.state.behavior_reasoner_revision,
            "policy_version": POLICY_VERSION,
            "privacy_mode": "metadata_only",
            "autonomous_response_allowed": False,
            "latest_job": repo.latest_runtime_behavior_job(current_tenant),
        }

    @app.get("/v1/detections/behavior/evaluations")
    def runtime_behavior_evaluations(
        request: Request, limit: int = Query(default=100, ge=1, le=500)
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        return {
            "items": repo.list_runtime_behavior_evaluations(current_tenant, limit=limit),
            "limit": limit,
        }

    @app.post("/v1/detections/behavior/evaluations", status_code=202)
    def create_runtime_behavior_evaluation(
        request: Request, evaluation: BehavioralRuntimeEvaluationCreate
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        dispatcher = request.app.state.behavioral_runtime_dispatcher
        if dispatcher is None or not request.app.state.behavior_reasoner_configured:
            raise HTTPException(
                status_code=503,
                detail="behavioral policy reasoning is not configured",
            )
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-admin"
        )
        job, created = repo.create_runtime_behavior_job(
            current_tenant,
            window_hours=evaluation.window_hours,
            requested_by=actor,
        )
        if created:
            job_id = str(job["id"])
            try:
                call_id = dispatcher(job_id)
                if call_id:
                    repo.set_runtime_behavior_call_id(job_id, call_id)
            except Exception:
                logger.error(
                    "behavioral runtime dispatch deferred",
                    extra={"job_id": job_id},
                    exc_info=False,
                )
        return {
            "id": str(job["id"]),
            "state": str(job["state"]),
            "created": created,
        }

    @app.get("/v1/detections/behavior/evaluations/{job_id}")
    def runtime_behavior_job_status(request: Request, job_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.runtime_behavior_job_status(current_tenant, str(job_id))
        if row is None:
            raise HTTPException(status_code=404, detail="behavioral evaluation not found")
        return row

    @app.post("/v1/detections/{detection_id}/responses", status_code=201)
    def create_runtime_response(
        request: Request,
        detection_id: UUID,
        response: RuntimeResponseCreate,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-admin"
        )
        try:
            row = repo.create_runtime_response_request(
                current_tenant,
                str(detection_id),
                action_type=response.action_type,
                target_asset_id=(
                    str(response.target_asset_id) if response.target_asset_id else None
                ),
                justification=response.justification.strip(),
                requested_by=actor,
            )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if row is None:
            raise HTTPException(
                status_code=404,
                detail="runtime detection or linked response target not found",
            )
        return row

    @app.patch("/v1/detections/{detection_id}/responses/{response_id}")
    def review_runtime_response(
        request: Request,
        detection_id: UUID,
        response_id: UUID,
        review: RuntimeResponseReview,
    ) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        actor = (
            request.state.denali_auth.user_id
            if request.app.state.auth_mode == "clerk"
            else "local-reviewer"
        )
        row = repo.review_runtime_response_request(
            current_tenant,
            str(detection_id),
            str(response_id),
            decision=review.decision,
            review_note=review.review_note,
            reviewed_by=actor,
        )
        if row is None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "response is unavailable, already reviewed, or requires a different "
                    "organization administrator"
                ),
            )
        return row

    @app.get("/v1/detections/{detection_id}")
    def runtime_detection_detail(request: Request, detection_id: UUID) -> dict[str, Any]:
        repo, current_tenant = _context(request)
        row = repo.get_runtime_detection(current_tenant, str(detection_id))
        if row is None:
            raise HTTPException(status_code=404, detail="runtime detection not found")
        return row

    register_runtime_evidence_routes(app)
    register_remediation_routes(app)
    register_access_request_routes(app)
    return app


def _context(request: Request) -> tuple[InventoryReader, str]:
    repository = request.app.state.repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Denali storage is not configured")
    if request.app.state.auth_mode == "clerk":
        tenant_id = getattr(request.state, "denali_tenant_id", None)
        if tenant_id is None:
            raise HTTPException(status_code=401, detail="authentication required")
        return repository, str(tenant_id)
    return repository, request.app.state.tenant_id


def _gateway_idempotency_key(request: Request) -> str:
    key = request.headers.get("Idempotency-Key", "")
    if re.fullmatch(r"[A-Za-z0-9_-]{8,128}", key) is None:
        raise HTTPException(status_code=422, detail="valid Idempotency-Key is required")
    return key


def _gateway_validators(request: Request) -> dict[str, Any]:
    state = request.app.state
    return {
        "aws": state.connection_validator,
        "azure": state.azure_connection_validator,
        "entra": state.entra_connection_validator,
        "gcp": state.gcp_connection_validator,
        "github": state.github_connection_validator,
        "azure_repos": state.azure_repos_connection_validator,
        "google_workspace": state.google_workspace_connection_validator,
    }


def _gateway_collectors(request: Request) -> dict[str, Any]:
    state = request.app.state
    return {
        "aws_deployments": state.aws_deployment_collector,
        "aws_agent_runtime": state.aws_agent_runtime_collector,
        "azure_deployments": state.azure_deployment_collector,
        "azure_agent_runtime": state.azure_agent_runtime_collector,
        "gcp_deployments": state.gcp_deployment_collector,
        "entra_ai": state.entra_connection_collector,
        "github_source": state.github_repository_collector,
        "azure_repos_source": state.azure_repos_repository_collector,
        "google_workspace_ai": state.google_workspace_connection_collector,
    }


def _require_gateway_connection_job_ready(
    target: dict[str, Any], *, collection_kind: str | None
) -> None:
    """Apply the browser's setup checks and narrow a collection to one declared plane."""

    provider = str(target["provider"])
    configuration = target.get("configuration") or {}
    scopes = set(target.get("declared_scopes") or [])
    if target["lifecycle_state"] != "active":
        raise HTTPException(status_code=409, detail="disabled connections cannot start jobs")
    if provider not in COLLECTION_KINDS_BY_PROVIDER:
        raise HTTPException(status_code=422, detail="connection provider is not supported")
    if collection_kind is not None and collection_kind not in GATEWAY_COLLECTION_KINDS:
        raise HTTPException(status_code=422, detail="collection kind is not supported")
    if (
        collection_kind is not None
        and collection_kind not in COLLECTION_KINDS_BY_PROVIDER[provider]
    ):
        raise HTTPException(status_code=422, detail="collection kind does not match provider")
    if provider == "azure" and not configuration.get("subscriptions"):
        raise HTTPException(status_code=409, detail="complete Azure subscription selection first")
    if provider == "gcp" and not configuration.get("projects"):
        raise HTTPException(status_code=409, detail="complete Google Cloud project selection first")
    if provider in {"github", "azure_repos"} and not configuration.get("repositories"):
        raise HTTPException(status_code=409, detail="complete repository selection first")
    if (
        provider in {"entra", "google_workspace"}
        and target.get("credential_type") != "platform_shared_entra"
        and not configuration.get("onboarding", {}).get("completed_at")
    ):
        raise HTTPException(status_code=409, detail="complete provider authorization first")
    if collection_kind is None:
        return
    eligible_scopes = {
        "aws_deployments": set(AWS_SCOPES) - {AWS_SCOPE_AGENT_RUNTIME_ACTIVITY},
        "aws_agent_runtime": {AWS_SCOPE_AGENT_RUNTIME_ACTIVITY},
        "azure_deployments": set(AZURE_SCOPES) - {AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY},
        "azure_agent_runtime": {AZURE_SCOPE_AGENT_RUNTIME_ACTIVITY},
        "gcp_deployments": set(GCP_SCOPES),
        "entra_ai": set(ENTRA_SCOPES),
        "github_source": {GITHUB_SCOPE_REPOSITORY_CONTENTS},
        "azure_repos_source": {AZURE_REPOS_SCOPE_CONTENTS},
        "google_workspace_ai": set(GOOGLE_WORKSPACE_SCOPES),
    }[collection_kind]
    if not scopes & eligible_scopes:
        raise HTTPException(status_code=409, detail="connection has no selected collection scope")


class _WorkspaceCheckUnavailable(RuntimeError):
    """Clerk did not say who is asking, so nothing may be opened."""


def _enter_workspace(
    repo: InventoryReader, creator_check: WorkspaceCreatorCheck, identity: AuthContext
) -> str:
    """Open the organization's tenant. Only the team may do that for the first time."""
    tenant_id = repo.existing_tenant(identity.organization_id)
    if tenant_id is not None:
        return tenant_id
    try:
        allowed = creator_check.may_create(identity.user_id)
    except Exception as error:
        logger.warning(
            "workspace creator check failed", extra={"error_type": type(error).__name__}
        )
        raise _WorkspaceCheckUnavailable from None
    if not allowed:
        raise AuthorizationError(
            "This workspace isn't open in Denali. Choose another workspace, or ask the "
            "Transilience team to open this one."
        )
    return repo.resolve_tenant(identity.organization_id)


def _clerk_admin_context(
    request: Request,
) -> tuple[AuthContext, ClerkOrganizationAdmin]:
    if request.app.state.auth_mode != "clerk":
        raise HTTPException(
            status_code=503, detail="Clerk organization administration is unavailable"
        )
    identity: AuthContext = request.state.denali_auth
    clerk_admin = request.app.state.clerk_organization_admin
    if clerk_admin is None:
        raise HTTPException(
            status_code=503, detail="Clerk organization administration is unavailable"
        )
    return identity, clerk_admin


def _clerk_invitation_redirect_url() -> str:
    """Use the server-owned Denali origin, never the caller's Host or Origin header."""
    configured = os.environ.get("DENALI_WEB_URL", "").strip().rstrip("/")
    try:
        url = urlsplit(configured)
        hostname, port = url.hostname, url.port
    except ValueError:
        raise HTTPException(
            status_code=503, detail="Denali invitation URL is not configured"
        ) from None
    local_http = url.scheme == "http" and hostname in {"localhost", "127.0.0.1"}
    if (
        not configured
        or (url.scheme != "https" and not local_http)
        or hostname is None
        or port == 0
        or url.username is not None
        or url.password is not None
        or url.path
        or url.query
        or url.fragment
    ):
        raise HTTPException(status_code=503, detail="Denali invitation URL is not configured")
    return configured


def _normalized_emails(values: list[str]) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in values:
        email = raw.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 320:
            raise HTTPException(status_code=422, detail="every email must be a valid address")
        if email not in seen:
            normalized.append(email)
            seen.add(email)
    return normalized


def _optional_clean_text(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _context_for_tenant(request: Request, tenant_id: str) -> tuple[InventoryReader, str]:
    repository = request.app.state.repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Denali storage is not configured")
    try:
        normalized = str(UUID(tenant_id))
    except ValueError as error:
        raise HTTPException(status_code=409, detail="provider setup state is invalid") from error
    return repository, normalized


def _with_validation_state(request: Request, tenant_id: str, row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    identity = getattr(request.state, "denali_auth", None)
    can_write = (identity.can_write if identity is not None else True) and (
        request.app.state.deployment_execution.mode != "canary"
    )
    connection_key = (tenant_id, str(result["id"]))
    result["validation_state"] = _connection_validation_state(request, tenant_id, str(result["id"]))
    result["source_collection_state"] = "idle"
    result["last_source_collection"] = None
    result["source_collection_progress"] = None
    result["evidence_collection_state"] = "idle"
    result["last_evidence_collection"] = None
    result["deployment_collection_state"] = "idle"
    result["last_deployment_collection"] = None
    result["runtime_collection_state"] = "idle"
    result["last_runtime_collection"] = None

    collection_kind_by_provider = {
        "aws": ("aws_deployments", "deployment"),
        "azure": ("azure_deployments", "deployment"),
        "entra": ("entra_ai", "evidence"),
        "gcp": ("gcp_deployments", "deployment"),
        "github": ("github_source", "source"),
        "azure_repos": ("azure_repos_source", "source"),
        "google_workspace": ("google_workspace_ai", "evidence"),
    }
    collection_status = getattr(request.app.state.repository, "connection_collection_status", None)
    durable_collection = collection_kind_by_provider.get(str(result["provider"]))
    if collection_status is not None and durable_collection is not None:
        collection_kind, field_prefix = durable_collection
        status = collection_status(
            tenant_id,
            str(result["id"]),
            collection_kind=collection_kind,
        )
        result[f"{field_prefix}_collection_state"] = status["state"]
        result[f"last_{field_prefix}_collection"] = status["last_result"]
        if field_prefix == "source":
            result["source_collection_progress"] = status.get("progress")
        runtime_kind = {
            "aws": ("aws.agent_runtime_activity", "aws_agent_runtime"),
            "azure": ("azure.agent_runtime_activity", "azure_agent_runtime"),
        }.get(str(result["provider"]))
        if runtime_kind and runtime_kind[0] in result.get("declared_scopes", []):
            runtime_status = collection_status(
                tenant_id,
                str(result["id"]),
                collection_kind=runtime_kind[1],
            )
            result["runtime_collection_state"] = runtime_status["state"]
            result["last_runtime_collection"] = runtime_status["last_result"]
        result["setup_capabilities"] = _connection_setup_capabilities(request, result)
        return connection_presentation(result, can_write=can_write)

    # Injected in-memory repositories used by local contract tests retain the
    # process-local status path. Hosted PostgreSQL always returns above.
    with request.app.state.github_collection_lock:
        collecting = connection_key in request.app.state.active_github_collections
        collection_result = request.app.state.github_collection_results.get(connection_key)
    if result["provider"] == "github":
        result["source_collection_state"] = "running" if collecting else "idle"
        result["last_source_collection"] = collection_result
    with request.app.state.gcp_deployment_collection_lock:
        gcp_collecting = connection_key in request.app.state.active_gcp_deployment_collections
        gcp_collection_result = request.app.state.gcp_deployment_collection_results.get(
            connection_key
        )
    if result["provider"] == "gcp":
        result["deployment_collection_state"] = "running" if gcp_collecting else "idle"
        result["last_deployment_collection"] = gcp_collection_result
    with request.app.state.azure_deployment_collection_lock:
        azure_collecting = connection_key in request.app.state.active_azure_deployment_collections
        azure_collection_result = request.app.state.azure_deployment_collection_results.get(
            connection_key
        )
    if result["provider"] == "azure":
        result["deployment_collection_state"] = "running" if azure_collecting else "idle"
        result["last_deployment_collection"] = azure_collection_result
    with request.app.state.aws_deployment_collection_lock:
        aws_collecting = connection_key in request.app.state.active_aws_deployment_collections
        aws_collection_result = request.app.state.aws_deployment_collection_results.get(
            connection_key
        )
    if result["provider"] == "aws":
        result["deployment_collection_state"] = "running" if aws_collecting else "idle"
        result["last_deployment_collection"] = aws_collection_result
    result["setup_capabilities"] = _connection_setup_capabilities(request, result)
    return connection_presentation(result, can_write=can_write)


def _connection_setup_capabilities(request: Request, result: dict[str, Any]) -> dict[str, bool]:
    return {
        "cloudformation_quick_create": (
            result["provider"] == "aws"
            and request.app.state.cloudformation_launcher is not None
            and result.get("credential_reference", {}).get("type") != "platform_shared_aws"
        ),
        "azure_cloud_shell": (
            result["provider"] == "azure"
            and result.get("credential_reference", {}).get("type") != "platform_shared_azure"
            and request.app.state.azure_setup_launcher is not None
        ),
        "gcp_cloud_shell": (
            result["provider"] == "gcp"
            and result.get("credential_reference", {}).get("type") != "platform_shared_gcp"
            and request.app.state.gcp_setup_launcher is not None
        ),
        "github_app": (
            result["provider"] == "github"
            and result.get("credential_reference", {}).get("type") != "platform_shared_github"
            and request.app.state.github_app_client is not None
        ),
        "azure_repos_oauth": (
            result["provider"] == "azure_repos"
            and request.app.state.azure_repos_client is not None
            and result.get("credential_reference", {}).get("type") != "platform_shared_azure_repos"
        ),
        "entra_admin_consent": (
            result["provider"] == "entra"
            and result.get("credential_reference", {}).get("type") != "platform_shared_entra"
            and request.app.state.entra_consent_client is not None
        ),
        "google_workspace_admin_authorization": (
            result["provider"] == "google_workspace"
            and result.get("credential_reference", {}).get("type")
            != SHARED_WORKSPACE_CREDENTIAL_TYPE
            and request.app.state.google_workspace_operator is not None
        ),
    }


def _connection_validation_state(request: Request, tenant_id: str, connection_id: str) -> str:
    repository = request.app.state.repository
    durable_state = getattr(repository, "connection_validation_job_state", None)
    if durable_state is not None:
        return str(durable_state(tenant_id, connection_id))
    connection_key = (tenant_id, connection_id)
    with request.app.state.connection_validation_lock:
        running = connection_key in request.app.state.active_connection_validations
    return "running" if running else "idle"


def _is_public_request(request: Request) -> bool:
    if request.method == "OPTIONS":
        return True
    if request.url.path in {
        "/",
        "/healthz",
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
        "/v1/connections/github/setup/callback",
        "/v1/connections/github/oauth/callback",
        "/v1/connections/azure-repos/oauth/callback",
        "/v1/connections/entra/setup/callback",
        "/v1/connections/onboarding/callback",
    }:
        return True
    if re.fullmatch(
        r"/v1/ci/github/[0-9a-fA-F-]{36}/vulnerability-imports"
        r"(?:/[0-9a-fA-F-]{36}(?:/complete)?)?",
        request.url.path,
    ):
        return True
    if request.method == "POST" and (
        request.url.path == ACCESS_REQUEST_PATH
        or request.url.path == "/v1/runtime-evidence/sensors/enroll"
        or request.url.path == "/v1/runtime-evidence/uploads"
        or request.url.path == "/v1/runtime-evidence/losses"
        or request.url.path == "/v1/runtime-evidence/otlp/v1/traces"
        or request.url.path == "/v1/runtime-evidence/otlp/v1/logs"
        or re.fullmatch(
            r"/v1/runtime-evidence/uploads/[0-9a-fA-F-]{36}/complete",
            request.url.path,
        )
        is not None
        or re.fullmatch(
            r"/v1/runtime-evidence/sensors/[0-9a-fA-F-]{36}/key-rotations",
            request.url.path,
        )
        is not None
    ):
        return True
    return False


def _github_ci_context(
    request: Request, connection_id: str
) -> tuple[InventoryReader, str, GitHubActionsIdentity]:
    repository = request.app.state.repository
    verifier = request.app.state.github_actions_token_verifier
    if repository is None:
        raise HTTPException(status_code=503, detail="Denali storage is not configured")
    if verifier is None:
        raise HTTPException(status_code=503, detail="GitHub Actions authentication unavailable")
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if separator != " " or scheme.casefold() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=401,
            detail="GitHub Actions identity token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    audience = _github_ci_audience(connection_id)
    try:
        identity = verifier.verify(token.strip(), audience=audience)
    except GitHubOidcAuthenticationError as error:
        raise HTTPException(
            status_code=401,
            detail=str(error),
            headers={"WWW-Authenticate": "Bearer"},
        ) from error
    context = repository.github_ci_repository_context(
        connection_id,
        repository_id=identity.repository_id,
        repository_full_name=identity.repository,
    )
    if context is None or int(context["repository_owner_id"]) != identity.repository_owner_id:
        raise HTTPException(
            status_code=403,
            detail="workflow repository is not selected on this GitHub connection",
        )
    default_branch = str(context.get("default_branch") or "")
    expected_ref = f"refs/heads/{default_branch}"
    expected_workflow_prefix = f"{identity.repository}/.github/workflows/"
    if (
        not default_branch
        or identity.ref != expected_ref
        or not identity.workflow_ref.startswith(expected_workflow_prefix)
        or not identity.workflow_ref.endswith(f"@{expected_ref}")
    ):
        raise HTTPException(
            status_code=403,
            detail="vulnerability evidence must come from a workflow on the default branch",
        )
    return repository, str(context["tenant_id"]), identity


def _github_ci_audience(connection_id: str) -> str:
    web_url = os.environ.get("DENALI_WEB_URL", "http://127.0.0.1:3080").rstrip("/")
    return f"{web_url}/api/v1/ci/github/{connection_id}"


def _requires_admin(request: Request) -> bool:
    return request.url.path.startswith("/v1/") and request.method in {
        "POST",
        "PATCH",
        "PUT",
        "DELETE",
    }


def _cloudformation_launcher_from_environment() -> AwsCloudFormationLauncher | None:
    bucket_name = os.environ.get("DENALI_AWS_ONBOARDING_BUCKET")
    principal_arn = os.environ.get("DENALI_AWS_PRINCIPAL_ARN")
    if not bucket_name or not principal_arn:
        return None
    expires_in_seconds = _bounded_environment_integer(
        "DENALI_AWS_ONBOARDING_URL_SECONDS", default=3600, minimum=300, maximum=3600
    )
    return AwsCloudFormationLauncher(
        bucket_name=bucket_name,
        principal_arn=principal_arn,
        expires_in_seconds=expires_in_seconds,
    )


def _evidence_store_from_environment() -> EvidenceReportStore | None:
    bucket_name = os.environ.get("DENALI_EVIDENCE_BUCKET") or os.environ.get(
        "DENALI_AWS_ONBOARDING_BUCKET"
    )
    if not bucket_name:
        return None
    return S3EvidenceReportStore(bucket_name)


def _azure_setup_launcher_from_environment() -> AzureSetupScriptLauncher | None:
    bucket_name = os.environ.get("DENALI_AZURE_ONBOARDING_BUCKET")
    client_id = os.environ.get("DENALI_AZURE_CLIENT_ID")
    if not bucket_name or not client_id:
        return None
    expires_in_seconds = _bounded_environment_integer(
        "DENALI_AZURE_ONBOARDING_URL_SECONDS",
        default=3600,
        minimum=300,
        maximum=3600,
    )
    return AzureSetupScriptLauncher(
        bucket_name=bucket_name,
        client_id=client_id,
        expires_in_seconds=expires_in_seconds,
    )


def _entra_consent_client_from_environment() -> EntraAdminConsentClient | None:
    client_id = os.environ.get("DENALI_ENTRA_CLIENT_ID", "").strip()
    client_secret = os.environ.get("DENALI_ENTRA_CLIENT_SECRET", "").strip()
    web_url = os.environ.get("DENALI_WEB_URL", "http://127.0.0.1:3080").rstrip("/")
    callback_url = os.environ.get("DENALI_ENTRA_CALLBACK_URL", "").strip() or (
        f"{web_url}/api/v1/connections/entra/setup/callback"
    )
    if not client_id and not client_secret:
        return None
    if not client_id or not client_secret:
        raise ValueError("Microsoft Entra client credentials are incomplete")
    return EntraAdminConsentClient(
        client_id=client_id,
        client_secret=client_secret,
        callback_url=callback_url,
        web_url=web_url,
        setup_seconds=_bounded_environment_integer(
            "DENALI_ENTRA_ONBOARDING_SECONDS", default=1800, minimum=300, maximum=3600
        ),
    )


def _google_workspace_operator_from_environment() -> GoogleWorkspaceOperator | None:
    service_account = os.environ.get("DENALI_GOOGLE_WORKSPACE_SERVICE_ACCOUNT", "").strip()
    oauth_client_id = os.environ.get("DENALI_GOOGLE_WORKSPACE_CLIENT_ID", "").strip()
    if not service_account and not oauth_client_id:
        return None
    if not service_account or not oauth_client_id:
        raise ValueError("Google Workspace operator configuration is incomplete")
    return GoogleWorkspaceOperator(
        service_account=service_account,
        oauth_client_id=oauth_client_id,
    )


def _gcp_setup_launcher_from_environment() -> GcpSetupScriptLauncher | None:
    bucket_name = os.environ.get("DENALI_GCP_ONBOARDING_BUCKET")
    if not bucket_name:
        return None
    expires_in_seconds = _bounded_environment_integer(
        "DENALI_GCP_ONBOARDING_URL_SECONDS",
        default=3600,
        minimum=300,
        maximum=3600,
    )
    return GcpSetupScriptLauncher(
        bucket_name=bucket_name,
        expires_in_seconds=expires_in_seconds,
    )


def _gcp_principal_provisioner_from_environment() -> GcpConnectionPrincipalProvisioner | None:
    operator_project_id = os.environ.get("DENALI_GCP_OPERATOR_PROJECT_ID")
    if not operator_project_id:
        return None
    # Defer pair validation to new provisioning. An invalid optional native pair
    # must not prevent unrelated Workspace or legacy GCP requests from starting.
    profile = (
        NATIVE_GCP_CREDENTIAL_PROFILE
        if any(
            os.environ.get(key, "").strip()
            for key in (NATIVE_GCP_PROVIDER_ENV, NATIVE_GCP_RUNTIME_ENV)
        )
        else None
    )
    return GcpConnectionPrincipalProvisioner(
        operator_project_id=operator_project_id,
        operator_credential_profile=profile,
    )


def _github_app_from_environment() -> GitHubAppClient | None:
    app_id = os.environ.get("DENALI_GITHUB_APP_ID")
    client_id = os.environ.get("DENALI_GITHUB_CLIENT_ID")
    client_secret = os.environ.get("DENALI_GITHUB_CLIENT_SECRET")
    app_slug = os.environ.get("DENALI_GITHUB_APP_SLUG")
    private_key_value = os.environ.get("DENALI_GITHUB_PRIVATE_KEY")
    private_key_file = os.environ.get("DENALI_GITHUB_PRIVATE_KEY_FILE")
    callback_url = os.environ.get(
        "DENALI_GITHUB_CALLBACK_URL",
        "http://127.0.0.1:8088/v1/connections/github/oauth/callback",
    )
    web_url = os.environ.get("DENALI_WEB_URL", "http://127.0.0.1:3080")
    if not all((app_id, client_id, client_secret, app_slug)) or not (
        private_key_value or private_key_file
    ):
        return None
    if not str(app_id).isdigit():
        raise ValueError("DENALI_GITHUB_APP_ID must be a positive integer")
    private_key = (
        str(private_key_value).replace("\\n", "\n")
        if private_key_value
        else Path(str(private_key_file)).read_text(encoding="utf-8")
    )
    return GitHubAppClient(
        app_id=int(str(app_id)),
        client_id=str(client_id),
        client_secret=str(client_secret),
        private_key=private_key,
        app_slug=str(app_slug),
        callback_url=callback_url,
        web_url=web_url,
    )


def _azure_repos_client_from_environment() -> AzureReposClient | None:
    client_id = os.environ.get("DENALI_AZURE_CLIENT_ID", "").strip()
    client_secret = os.environ.get("DENALI_AZURE_CLIENT_SECRET", "").strip()
    web_url = os.environ.get("DENALI_WEB_URL", "http://127.0.0.1:3080").rstrip("/")
    callback_url = os.environ.get("DENALI_AZURE_REPOS_CALLBACK_URL", "").strip() or (
        f"{web_url}/api/v1/connections/azure-repos/oauth/callback"
    )
    if not client_id and not client_secret:
        return None
    if not client_id or not client_secret:
        raise ValueError("Azure Repos client credentials are incomplete")
    return AzureReposClient(
        client_id=client_id,
        client_secret=client_secret,
        callback_url=callback_url,
        web_url=web_url,
        setup_seconds=_bounded_environment_integer(
            "DENALI_AZURE_REPOS_ONBOARDING_SECONDS",
            default=1800,
            minimum=300,
            maximum=3600,
        ),
    )


def _decode_azure_completion_code(value: str) -> dict[str, Any]:
    encoded = value.strip()
    if encoded.startswith("DENALI_SETUP_COMPLETE="):
        encoded = encoded.split("=", 1)[1].strip()
    try:
        padding = "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(encoded + padding))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HTTPException(
            status_code=422, detail="Azure setup completion code is malformed"
        ) from error
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Azure setup completion code is malformed")
    return payload


def _decode_gcp_completion_code(value: str) -> dict[str, Any]:
    encoded = value.strip()
    if encoded.startswith("DENALI_GCP_SETUP_COMPLETE="):
        encoded = encoded.split("=", 1)[1].strip()
    try:
        padding = "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(encoded + padding))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HTTPException(
            status_code=422, detail="Google Cloud setup completion code is malformed"
        ) from error
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=422, detail="Google Cloud setup completion code is malformed"
        )
    return payload


def _azure_subscriptions_from_completion(payload: dict[str, Any]) -> list[dict[str, str]]:
    raw_subscriptions = payload.get("subscriptions")
    if not isinstance(raw_subscriptions, list) or not 1 <= len(raw_subscriptions) <= 200:
        raise HTTPException(status_code=422, detail="select between 1 and 200 subscriptions")
    subscriptions: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_subscriptions:
        if not isinstance(item, dict):
            raise HTTPException(status_code=422, detail="Azure subscription selection is invalid")
        subscription_id = str(item.get("id", ""))
        name = str(item.get("name", "")).strip()
        normalized_id = subscription_id.lower()
        if not _valid_uuid_text(subscription_id) or not name or len(name) > 256:
            raise HTTPException(status_code=422, detail="Azure subscription selection is invalid")
        if normalized_id not in seen:
            seen.add(normalized_id)
            subscriptions.append({"id": subscription_id, "name": name})
    return subscriptions


def _gcp_projects_from_completion(payload: dict[str, Any]) -> list[dict[str, str]]:
    raw_projects = payload.get("projects")
    if not isinstance(raw_projects, list) or not 1 <= len(raw_projects) <= 200:
        raise HTTPException(status_code=422, detail="select between 1 and 200 projects")
    projects: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_projects:
        if not isinstance(item, dict):
            raise HTTPException(status_code=422, detail="Google Cloud project selection is invalid")
        project_id = str(item.get("id", ""))
        name = str(item.get("name", "")).strip()
        project_number = str(item.get("number", ""))
        if (
            not valid_gcp_project_id(project_id)
            or not name
            or len(name) > 256
            or not project_number.isdigit()
            or not 6 <= len(project_number) <= 30
        ):
            raise HTTPException(status_code=422, detail="Google Cloud project selection is invalid")
        if project_id not in seen:
            seen.add(project_id)
            projects.append({"id": project_id, "name": name, "number": project_number})
    return projects


def _valid_uuid_text(value: str) -> bool:
    try:
        UUID(value)
    except ValueError:
        return False
    return True


def _github_state_context(value: str) -> tuple[str, str]:
    try:
        tenant_id, connection_id, token = value.split(".", 2)
        UUID(tenant_id)
        UUID(connection_id)
    except (ValueError, AttributeError) as error:
        raise HTTPException(status_code=409, detail="GitHub setup state is invalid") from error
    if len(token) < 32:
        raise HTTPException(status_code=409, detail="GitHub setup state is invalid")
    return tenant_id, connection_id


def _entra_state_context(value: str) -> tuple[str, str]:
    try:
        tenant_id, connection_id, token = value.split(".", 2)
        UUID(tenant_id)
        UUID(connection_id)
    except (ValueError, AttributeError) as error:
        raise HTTPException(
            status_code=409, detail="Microsoft Entra setup state is invalid"
        ) from error
    if len(token) < 32:
        raise HTTPException(status_code=409, detail="Microsoft Entra setup state is invalid")
    return tenant_id, connection_id


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _require_current_setup_expiry(
    target: dict[str, Any],
    *,
    key: str,
    detail: str,
    current_detail: str = "GitHub setup launch is not current",
) -> None:
    try:
        expires_at = datetime.fromisoformat(target["configuration"]["onboarding"][key])
    except (KeyError, TypeError, ValueError) as error:
        raise HTTPException(status_code=409, detail=current_detail) from error
    if datetime.now(UTC) > expires_at:
        raise HTTPException(status_code=409, detail=detail)


def _bounded_environment_integer(name: str, *, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return min(maximum, max(minimum, value))


def _cors_origins() -> list[str]:
    raw = os.environ.get("DENALI_CORS_ORIGINS", "http://localhost:5173")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _valid_aws_region(region: str, *, partition: str) -> bool:
    patterns = {
        "aws": (
            r"^(af|ap|ca|eu|il|me|mx|sa|us)-"
            r"(central|east|northeast|north|northwest|south|southeast|southwest|west)-[0-9]+$"
        ),
        "aws-us-gov": r"^us-gov-(east|west)-[0-9]+$",
        "aws-cn": r"^cn-(north|northwest)-[0-9]+$",
    }
    return bool(re.fullmatch(patterns[partition], region))


app = create_app()
