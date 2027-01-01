"""Postgres contract tests.

Set ``DENALI_TEST_DSN`` to run them. The local Compose DSN uses port 55450; a skip
is expected in the dependency-free unit target and is not accepted in the DB gate.
"""

from __future__ import annotations

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from denali.connections import (
    AWS_SCOPE_BEDROCK_AGENTS,
    AZURE_REPOS_SCOPES,
    AZURE_SCOPES,
    ENTRA_SCOPES,
    GCP_SCOPES,
    GITHUB_SCOPES,
    GOOGLE_WORKSPACE_SCOPES,
    aws_coverage_plan,
    azure_coverage_plan,
    azure_repos_coverage_plan,
    entra_coverage_plan,
    gcp_coverage_plan,
    github_coverage_plan,
    google_workspace_coverage_plan,
)
from denali.connectors.code_to_cloud import CodeToCloudConnector, DeploymentTarget
from denali.connectors.demo import demo_batch, demo_findings_batch
from denali.connectors.repository_posture import RepositoryPostureConnector
from denali.detections import (
    AWS_RISKY_SEQUENCE_RULE_UID,
    AWS_UNAPPROVED_TOOL_RULE_UID,
    AWS_UNDECLARED_MODEL_RULE_UID,
    ENTRA_CONSENT_RULE_UID,
    ENTRA_FAILURE_RULE_UID,
    OPENSHELL_BOUNDARY_RULE_UID,
    OPENSHELL_CREDENTIAL_DESTINATION_RULE_UID,
    OPENSHELL_PROVER_AUTHORITY_RULE_UID,
    RUNTIME_DENIAL_PATH_RULE_UID,
    RUNTIME_POLICY_MISMATCH_RULE_UID,
    RUNTIME_TELEMETRY_INTEGRITY_RULE_UID,
    UNREVIEWED_MODEL_RULE_UID,
)
from denali.domain import (
    ActivityBatch,
    ActivityCategory,
    ActivityCorrelation,
    ActivityEntity,
    ActivityEntityRole,
    ActivityOutcome,
    ActivityRecord,
    AffectedResource,
    AssertionType,
    AssetAssertion,
    AssetKind,
    AssetRef,
    ComponentIdentity,
    ComponentScope,
    Coverage,
    CoverageState,
    EvaluationResult,
    Evidence,
    ExploitState,
    FindingAssertion,
    FindingBatch,
    FindingSeverity,
    FindingState,
    InventoryBatch,
    RelationshipAssertion,
    RelationshipKind,
    SoftwareComponentAssertion,
    VulnerabilityAssertion,
    VulnerabilityBatch,
    VulnerabilityFixState,
    VulnerabilityMatchMethod,
    VulnerabilityScanSubject,
)
from denali.integrations.shared_github import shared_github_binding_id
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


def assertion(key: str, observed_at: datetime) -> AssetAssertion:
    return AssetAssertion(
        asset=AssetRef(AssetKind.AI_AGENT, key),
        coverage_plane="agents",
        display_name=key,
        assertion_type=AssertionType.EXTERNALLY_VERIFIED,
        confidence=1.0,
        evidence=Evidence("fixture", f"fixture://{key}", observed_at),
    )


def inventory_batch(
    *, run_id: str, state: CoverageState, assets: tuple[AssetAssertion, ...], at: datetime
) -> InventoryBatch:
    return InventoryBatch(
        connector_id="fixture",
        connection_id="fixture-connection",
        run_id=run_id,
        scope_key="fixture-scope",
        collected_at=at,
        coverage=(Coverage("agents", state, "fixture-scope"),),
        assets=assets,
    )


def finding_assertion(
    observed_at: datetime,
    *,
    state: FindingState = FindingState.OPEN,
    result: EvaluationResult = EvaluationResult.FAIL,
) -> FindingAssertion:
    return FindingAssertion(
        source_uid="prowler-finding-1",
        rule_uid="bedrock_guardrail_prompt_attack",
        title="Guardrail prompt attack filter is not enabled",
        description="The attached guardrail does not enable the expected filter.",
        risk="Prompt manipulation may change model behavior.",
        remediation="Enable the prompt attack filter.",
        remediation_references=("https://docs.aws.amazon.com/bedrock/",),
        severity=FindingSeverity.HIGH,
        state=state,
        evaluation_result=result,
        class_uid=2004,
        class_name="Detection Finding",
        observed_at=observed_at,
        evidence=Evidence("ocsf_finding", "file:///report#item=0", observed_at),
        affected_resources=(
            AffectedResource(
                uid="arn:aws:bedrock:us-east-1:123456789012:guardrail/gr-1",
                name="customer-safety",
                resource_type="AwsBedrockGuardrail",
                provider="aws",
                account_uid="123456789012",
                region="us-east-1",
            ),
        ),
        compliance={"OWASP-LLM": ("LLM01",)},
    )


def findings_batch(
    *,
    run_id: str,
    at: datetime,
    state: CoverageState,
    findings: tuple[FindingAssertion, ...],
    authoritative: bool = False,
) -> FindingBatch:
    return FindingBatch(
        connector_id="denali.ocsf_findings",
        connection_id="prowler-aws-test",
        run_id=run_id,
        scope_key="provider=aws,account=123456789012",
        collected_at=at,
        coverage=(
            Coverage(
                "ocsf_findings",
                state,
                "provider=aws,account=123456789012",
            ),
        ),
        findings=findings,
        authoritative=authoritative,
    )


def component_assertion(observed_at: datetime) -> SoftwareComponentAssertion:
    return SoftwareComponentAssertion(
        identity=ComponentIdentity(
            target=AssetRef(AssetKind.AI_WORKLOAD, "fixture-workload"),
            name="ray",
            version="2.3.1",
            ecosystem="python",
            package_type="python",
            purl="pkg:pypi/ray@2.3.1",
            location="/usr/local/lib/python3.11/site-packages/ray",
        ),
        coverage_plane="software_components",
        scope=ComponentScope.INSTALLED,
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("syft", "file:///syft.json#artifact=ray", observed_at),
    )


def vulnerability_batch(
    *,
    connector_id: str,
    run_id: str,
    observed_at: datetime,
    vulnerabilities: tuple[VulnerabilityAssertion, ...],
    state: CoverageState = CoverageState.COMPLETE,
    authoritative: bool = False,
) -> VulnerabilityBatch:
    return VulnerabilityBatch(
        connector_id=connector_id,
        connection_id=f"{connector_id}-local",
        run_id=run_id,
        scope_key="fixture-workload",
        collected_at=observed_at,
        coverage=(Coverage("vulnerabilities", state, "fixture-workload"),),
        vulnerabilities=vulnerabilities,
        authoritative=authoritative,
    )


def vulnerability_assertion(
    observed_at: datetime, *, source_uid: str, source: str
) -> VulnerabilityAssertion:
    component = component_assertion(observed_at)
    return VulnerabilityAssertion(
        source_uid=source_uid,
        vulnerability_id="CVE-2023-6020",
        aliases=("GHSA-fixture",),
        component=component.identity.asset_ref,
        target=component.identity.target,
        title="Ray local file inclusion",
        description="A vulnerable Ray version is installed.",
        severity=FindingSeverity.CRITICAL,
        state=FindingState.OPEN,
        observed_at=observed_at,
        evidence=Evidence(source, f"file:///{source}.json#match=0", observed_at),
        match_method=VulnerabilityMatchMethod.EXACT_DIRECT,
        match_confidence=1.0,
        cvss_score=7.5,
        fix_state=VulnerabilityFixState.FIXED,
        fixed_versions=("2.8.1",),
        exploit_state=ExploitState.PUBLIC_EXPLOIT,
    )


def software_inventory_batch(observed_at: datetime, *, run_id: str) -> InventoryBatch:
    component = component_assertion(observed_at)
    target = AssetAssertion(
        asset=component.identity.target,
        coverage_plane="software_components",
        display_name="Fixture AI workload",
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("syft", "fixture://workload", observed_at),
    )
    return InventoryBatch(
        connector_id="denali.syft",
        connection_id="syft-local",
        run_id=run_id,
        scope_key="fixture-workload",
        collected_at=observed_at,
        coverage=(Coverage("software_components", CoverageState.COMPLETE, "fixture-workload"),),
        assets=(target, component.asset_assertion()),
        relationships=(component.containment_assertion(),),
    )


def cloud_observed_workload_batch(observed_at: datetime, *, image_digest: str) -> InventoryBatch:
    workload = AssetAssertion(
        asset=AssetRef(AssetKind.AI_WORKLOAD, "arn:aws:lambda:us-east-1:123:function:anna"),
        coverage_plane="aws_lambda_deployment_inventory",
        display_name="Anna",
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("aws_control_plane", "aws://lambda/anna", observed_at),
        attributes={"provider": "aws", "image_digests": [image_digest]},
    )
    return InventoryBatch(
        connector_id="denali.aws_deployments",
        connection_id="aws-fixture",
        run_id=f"aws-fixture-{uuid.uuid4()}",
        scope_key="aws:123456789012:us-east-1",
        collected_at=observed_at,
        coverage=(
            Coverage(
                "aws_lambda_deployment_inventory",
                CoverageState.COMPLETE,
                "aws:123456789012:us-east-1",
            ),
        ),
        assets=(workload,),
    )


@pytest.fixture
def repository():
    assert DSN
    migrate(DSN)
    tenant = str(uuid.uuid4())
    return tenant, PostgresInventoryRepository(DSN)


def test_clerk_organization_mapping_is_stable_and_isolated(repository) -> None:
    _, repo = repository

    first = repo.resolve_tenant("org_DenaliPilotA")
    assert repo.resolve_tenant("org_DenaliPilotA") == first
    assert repo.resolve_tenant("org_DenaliPilotB") != first


def test_looking_for_an_existing_tenant_notes_the_visit_but_never_creates_one(repository) -> None:
    _, repo = repository
    organization = f"org_Existing{uuid.uuid4().hex}"

    assert repo.existing_tenant(organization) is None
    assert repo.lookup_tenant(organization) is None

    tenant = repo.resolve_tenant(organization)
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(
            "UPDATE denali_tenant SET last_seen_at = '2026-01-01' WHERE id = %s", (tenant,)
        )
        assert repo.existing_tenant(organization) == tenant
        seen = connection.execute(
            "SELECT last_seen_at > '2026-06-01' FROM denali_tenant WHERE id = %s", (tenant,)
        ).fetchone()
    assert seen == (True,)


def test_shared_aws_worker_target_uses_server_resolved_org(repository) -> None:
    _, repo = repository
    clerk_org_id = f"org_SharedAws{uuid.uuid4().hex}"
    tenant = repo.resolve_tenant(clerk_org_id)
    other_tenant = repo.resolve_tenant(f"org_SharedAwsOther{uuid.uuid4().hex}")
    connection_id = str(uuid.uuid4())
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="aws",
        display_name=f"Shared AWS {connection_id[:8]}",
        credential_type="platform_shared_aws",
        credential_reference={"platform_connection_id": connection_id},
        declared_scopes=[AWS_SCOPE_BEDROCK_AGENTS],
        coverage_plan=aws_coverage_plan([AWS_SCOPE_BEDROCK_AGENTS], ["us-east-1"]),
        configuration={
            "account_id": "123456789012",
            "partition": "aws",
            "coverage_mode": "selected",
            "regions": ["us-east-1"],
        },
    )
    assert created["credential_reference"] == {
        "type": "platform_shared_aws",
        "platform_connection_id": connection_id,
    }
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert target["clerk_organization_id"] == clerk_org_id
    assert repo.get_connection_validation_target(other_tenant, connection_id) is None


def test_shared_github_reference_jobs_are_durable_without_provider_secrets(repository):
    _, repo = repository
    marker = uuid.uuid4().hex
    org = f"org_SharedGitHub{marker}"
    tenant, other = repo.resolve_tenant(org), repo.resolve_tenant(f"org_OtherGitHub{marker}")
    connection_id = str(uuid.uuid4())
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="github",
        display_name="Shared GitHub QA",
        credential_type="platform_shared_github",
        credential_reference={
            "platform_connection_id": connection_id,
            "installation_id": 99,
            "token": "synthetic-private-value",
        },
        declared_scopes=["github.repository_metadata", "github.repository_contents"],
        coverage_plan=[],
        configuration={
            "coverage_mode": "exact-installation-repositories",
            "account_id": 7,
            "repositories": [],
        },
    )
    assert created["credential_reference"] == {
        "type": "platform_shared_github",
        "platform_connection_id": connection_id,
        "installation_id": 99,
    }
    assert "synthetic-private-value" not in str(created)
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert (
        target["clerk_organization_id"] == org
        and target["credential_type"] == "platform_shared_github"
    )
    assert repo.get_connection(other, connection_id) is None
    assert repo.get_connection_validation_target(other, connection_id) is None
    job, new = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="github_source"
    )
    duplicate, repeated = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="github_source"
    )
    assert new and not repeated and job["id"] == duplicate["id"]
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(other, connection_id, collection_kind="github_source")
    restarted = PostgresInventoryRepository(DSN)
    claimed = restarted.claim_connection_collection_job(str(job["id"]), lease_seconds=60)
    assert (
        claimed["tenant_id"] == uuid.UUID(tenant) and claimed["collection_kind"] == "github_source"
    )
    result = {
        "state": "complete",
        "completed_at": datetime.now(UTC).isoformat(),
        "repositories": [],
    }
    restarted.complete_connection_collection_job(str(job["id"]), result)
    assert (
        repo.connection_collection_status(tenant, connection_id, collection_kind="github_source")[
            "last_result"
        ]
        == {**result, "job_id": str(job["id"])}
    )


def test_shared_github_subset_binding_jobs_and_local_lifecycle_are_independent(repository):
    _, repo = repository
    marker = uuid.uuid4().hex
    org = f"org_GithubSubset{marker}"
    tenant = repo.resolve_tenant(org)
    other = repo.resolve_tenant(f"org_GithubSubsetOther{marker}")
    platform_id = str(uuid.uuid4())
    scopes = ["github.repository_metadata", "github.repository_contents"]
    local_id = shared_github_binding_id(org, platform_id, [43], scopes)
    assert local_id != platform_id
    reference = {"platform_connection_id": platform_id, "installation_id": 99}
    configurations = {
        platform_id: {
            "coverage_mode": "exact-installation-repositories",
            "account_id": 7,
            "account_login": "transilienceai",
            "repositories": [{"id": 42, "full_name": "transilienceai/existing"}],
        },
        local_id: {
            "coverage_mode": "exact-selected-repositories",
            "account_id": 7,
            "account_login": "transilienceai",
            "repositories": [{"id": 43, "full_name": "transilienceai/isolated-qa"}],
        },
    }
    for connection_id, configuration in configurations.items():
        repo.create_connection(
            tenant,
            connection_id=connection_id,
            provider="github",
            display_name=f"Shared GitHub {connection_id[:8]}",
            credential_type="platform_shared_github",
            credential_reference=reference,
            declared_scopes=scopes,
            coverage_plan=[],
            configuration=configuration,
        )
    legacy_snapshot = repo.get_connection(tenant, platform_id)
    restarted = PostgresInventoryRepository(DSN)
    target = restarted.get_connection_validation_target(tenant, local_id)
    assert target["clerk_organization_id"] == org
    assert str(target["id"]) == local_id
    assert target["credential_reference"] == reference
    assert target["configuration"] == configurations[local_id]
    assert restarted.get_connection_validation_target(other, local_id) is None
    legacy_job, legacy_new = repo.create_connection_collection_job(
        tenant, platform_id, collection_kind="github_source"
    )
    subset_job, subset_new = repo.create_connection_collection_job(
        tenant, local_id, collection_kind="github_source"
    )
    assert legacy_new and subset_new and subset_job["id"] != legacy_job["id"]
    duplicate, repeated = restarted.create_connection_collection_job(
        tenant, local_id, collection_kind="github_source"
    )
    assert not repeated and duplicate["id"] == subset_job["id"]
    with pytest.raises(ValueError, match="no longer active"):
        restarted.create_connection_collection_job(other, local_id, collection_kind="github_source")
    assert repo.disable_connection(tenant, local_id) is None  # queued job fences local disable
    claimed = restarted.claim_connection_collection_job(str(subset_job["id"]), lease_seconds=60)
    assert claimed["connection_id"] == uuid.UUID(local_id)
    result = {
        "state": "complete",
        "repositories": [],
        "completed_at": datetime.now(UTC).isoformat(),
    }
    restarted.complete_connection_collection_job(str(subset_job["id"]), result)
    assert (
        repo.connection_collection_status(tenant, local_id, collection_kind="github_source")[
            "last_result"
        ]
        == {**result, "job_id": str(subset_job["id"])}
    )
    assert repo.disable_connection(other, local_id) is None
    assert repo.delete_connection(other, local_id) == "not_found"
    assert repo.delete_connection(tenant, local_id) == "active"
    assert repo.disable_connection(tenant, local_id)["lifecycle_state"] == "disabled"
    assert repo.delete_connection(tenant, local_id) == "deleted"
    assert repo.get_connection(tenant, local_id) is None
    assert repo.get_connection(tenant, platform_id) == legacy_snapshot
    assert (
        repo.connection_collection_status(tenant, platform_id, collection_kind="github_source")[
            "state"
        ]
        == "running"
    )
    surviving = restarted.claim_connection_collection_job(str(legacy_job["id"]), lease_seconds=60)
    assert surviving["connection_id"] == uuid.UUID(platform_id)


def test_shared_gcp_reference_jobs_and_worker_target_are_durable_and_tenant_bound(repository):
    _, repo = repository
    marker = uuid.uuid4().hex
    org = f"org_SharedGcp{marker}"
    tenant = repo.resolve_tenant(org)
    other = repo.resolve_tenant(f"org_SharedGcpOther{marker}")
    connection_id = str(uuid.uuid4())
    projects = [{"id": "shared-ai-project", "number": "123456789012", "name": "shared-ai-project"}]
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="gcp",
        display_name="Shared GCP contract",
        credential_type="platform_shared_gcp",
        credential_reference={"platform_connection_id": connection_id},
        declared_scopes=["gcp.code_to_cloud"],
        coverage_plan=gcp_coverage_plan(["gcp.code_to_cloud"], projects),
        configuration={"coverage_mode": "selected-projects", "projects": projects},
    )
    assert created["credential_reference"] == {
        "type": "platform_shared_gcp",
        "platform_connection_id": connection_id,
    }
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target["clerk_organization_id"] == org
    assert target["credential_type"] == "platform_shared_gcp"
    assert "principal_email" not in target["credential_reference"]
    assert repo.get_connection_validation_target(other, connection_id) is None
    assert repo.get_connection(other, connection_id) is None
    job, new = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="gcp_deployments"
    )
    duplicate, duplicate_new = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="gcp_deployments"
    )
    assert new and not duplicate_new and job["id"] == duplicate["id"]
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(
            other, connection_id, collection_kind="gcp_deployments"
        )
    restarted = PostgresInventoryRepository(DSN)
    claimed = restarted.claim_connection_collection_job(str(job["id"]), lease_seconds=60)
    assert claimed["tenant_id"] == uuid.UUID(tenant)
    assert claimed["collection_kind"] == "gcp_deployments"
    result = {"state": "complete", "completed_at": datetime.now(UTC).isoformat(), "projects": []}
    restarted.complete_connection_collection_job(str(job["id"]), result)
    assert (
        repo.connection_collection_status(tenant, connection_id, collection_kind="gcp_deployments")[
            "last_result"
        ]
        == result
    )
    repo.disable_connection(tenant, connection_id)
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(
            tenant, connection_id, collection_kind="gcp_deployments"
        )


@pytest.mark.parametrize(
    "provider,collection_kind", [("azure", "azure_deployments"), ("entra", "entra_ai")]
)
def test_shared_microsoft_reference_jobs_survive_restart_and_reject_foreign_tenant(
    repository, provider, collection_kind
):
    from denali.integrations.shared_microsoft import SHARED_AZURE_SCOPES

    _, repo = repository
    marker = uuid.uuid4().hex
    org = f"org_SharedMicrosoft{marker}"
    tenant = repo.resolve_tenant(org)
    other = repo.resolve_tenant(f"org_SharedMicrosoftOther{marker}")
    connection_id = str(uuid.uuid4())
    microsoft_tenant = str(uuid.uuid4())
    scopes = list(SHARED_AZURE_SCOPES if provider == "azure" else ENTRA_SCOPES)
    subscriptions = [{"id": str(uuid.uuid4()), "name": "Selected subscription"}]
    coverage = (
        azure_coverage_plan(scopes, subscriptions)
        if provider == "azure"
        else entra_coverage_plan(scopes, microsoft_tenant)
    )
    configuration = {
        "tenant_id": microsoft_tenant,
        "coverage_mode": "selected-subscriptions"
        if provider == "azure"
        else "tenant-wide-admin-consent",
    }
    if provider == "azure":
        configuration["subscriptions"] = subscriptions
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider=provider,
        display_name=f"Shared {provider} contract",
        credential_type=f"platform_shared_{provider}",
        credential_reference={"platform_connection_id": connection_id},
        declared_scopes=scopes,
        coverage_plan=coverage,
        configuration=configuration,
    )
    assert created["credential_reference"] == {
        "type": f"platform_shared_{provider}",
        "platform_connection_id": connection_id,
    }
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target["clerk_organization_id"] == org
    assert target["credential_reference"] == {"platform_connection_id": connection_id}
    assert repo.get_connection(other, connection_id) is None
    assert repo.get_connection_validation_target(other, connection_id) is None
    assert repo.disable_connection(other, connection_id) is None
    validation, new = repo.create_connection_validation_job(
        tenant, connection_id, wait_for_credentials=False, wait_for_healthy=False
    )
    repeated_validation, repeated_new = repo.create_connection_validation_job(
        tenant, connection_id, wait_for_credentials=False, wait_for_healthy=False
    )
    assert new and not repeated_new and repeated_validation["id"] == validation["id"]
    repo.fail_connection_validation_job(str(validation["id"]), "Offline test terminal state.")
    job, new = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind=collection_kind
    )
    duplicate, duplicate_new = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind=collection_kind
    )
    assert new and not duplicate_new and job["id"] == duplicate["id"]
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(other, connection_id, collection_kind=collection_kind)
    restarted = PostgresInventoryRepository(DSN)
    claimed = restarted.claim_connection_collection_job(str(job["id"]), lease_seconds=60)
    assert claimed["tenant_id"] == uuid.UUID(tenant)
    assert claimed["collection_kind"] == collection_kind
    restarted.complete_connection_collection_job(str(job["id"]), {"state": "complete"})
    retained = repo.connection_collection_status(
        tenant, connection_id, collection_kind=collection_kind
    )["last_result"]
    assert retained["state"] == "complete" and retained["completed_at"]
    repo.disable_connection(tenant, connection_id)
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(
            tenant, connection_id, collection_kind=collection_kind
        )


@pytest.mark.parametrize("provider", ["azure", "entra"])
def test_shared_microsoft_attachment_allows_durable_browser_and_gateway_jobs(
    repository, provider, monkeypatch
):
    from fastapi.testclient import TestClient
    from test_shared_gcp_api import Authenticator
    from test_shared_microsoft_api import AUTH, MEMBER, Broker, payload

    from denali.api.app import _require_gateway_connection_job_ready, create_app

    monkeypatch.setenv(f"DENALI_PLATFORM_{provider.upper()}_ENABLED", "true")
    _, repo = repository
    broker = Broker(provider)
    connection_id = str(uuid.uuid4())
    broker.listing[0]["id"] = connection_id
    broker.listing[0]["display_name"] = f"Shared Microsoft {connection_id[:8]}"
    dispatched = []
    application = create_app(
        repository=repo,
        auth_mode="clerk",
        authenticator=Authenticator(),
        shared_connections_client=broker,
        migrate_on_start=False,
        validation_dispatcher=lambda job: dispatched.append(("validation", job)),
        collection_dispatcher=lambda job: dispatched.append(("collection", job)),
    )
    kind = "azure_deployments" if provider == "azure" else "entra_ai"
    collect_suffix = "azure/collect-deployments" if provider == "azure" else "entra/collect"
    collect_path = f"/v1/connections/{connection_id}/{collect_suffix}"
    with TestClient(application) as test:
        attached = test.post(
            f"/v1/shared/connections/{provider}/{connection_id}/use-in-denali",
            headers=AUTH,
            json={"declared_scopes": payload(provider)["declared_scopes"]},
        )
        assert attached.status_code == 201
        local_tenant = repo.resolve_tenant("org_alpha")
        target = repo.get_connection_validation_target(local_tenant, connection_id)
        assert "onboarding" not in target["configuration"]
        _require_gateway_connection_job_ready(target, collection_kind=None)
        _require_gateway_connection_job_ready(target, collection_kind=kind)
        assert (
            test.post(f"/v1/connections/{connection_id}/validate", headers=AUTH).status_code == 202
        )
        assert test.post(collect_path, headers=AUTH).status_code == 202
        authorized_dispatches = list(dispatched)
        assert test.post(collect_path, headers=MEMBER).status_code == 403
        assert (
            test.post(collect_path, headers={"Authorization": "Bearer beta-admin"}).status_code
            == 404
        )
        assert test.get(f"/v1/connections/{connection_id}", headers=MEMBER).status_code == 200
        assert dispatched == authorized_dispatches
    expected_collection_kinds = (
        {"azure_deployments", "azure_agent_runtime"} if provider == "azure" else {"entra_ai"}
    )
    assert [kind for kind, _job in dispatched] == ["validation"] + ["collection"] * len(
        expected_collection_kinds
    )
    assert len({job for _kind, job in dispatched}) == len(dispatched)
    with psycopg.connect(DSN) as db:
        rows = db.execute(
            """SELECT collection_kind FROM connection_collection_job
               WHERE tenant_id = %s AND connection_id = %s""",
            (local_tenant, connection_id),
        ).fetchall()
    assert {row[0] for row in rows} == expected_collection_kinds
    # A newly constructed repository sees the queued jobs from the same tenant.
    restarted = PostgresInventoryRepository(DSN)
    assert restarted.connection_validation_job_state(local_tenant, connection_id) == "running"
    assert (
        restarted.connection_collection_status(local_tenant, connection_id, collection_kind=kind)[
            "state"
        ]
        == "running"
    )


def test_gateway_governance_action_is_audited_once_and_tenant_scoped(repository) -> None:
    _, repo = repository
    marker = uuid.uuid4().hex
    alpha = repo.resolve_tenant(f"org_GatewayAlpha{marker}")
    beta = repo.resolve_tenant(f"org_GatewayBeta{marker}")
    assert repo.lookup_tenant(f"org_GatewayAlpha{marker}") == alpha
    assert repo.lookup_tenant(f"org_GatewayMissing{marker}") is None
    repo.ingest(alpha, demo_batch(datetime.now(UTC)))
    asset = str(repo.list_assets(alpha)[0]["id"])
    key = f"action-{marker}"
    values = {
        "status": "approved",
        "owner": "security",
        "notes": "reviewed",
        "actor": "user_GatewayAdmin",
        "idempotency_key": key,
    }
    assert repo.set_governance_idempotent(beta, asset, **values) is None
    first = repo.set_governance_idempotent(alpha, asset, **values)
    assert first is not None and first["governance_status"] == "approved"
    assert repo.set_governance_idempotent(alpha, asset, **values) == first
    with pytest.raises(ValueError, match="idempotency key"):
        repo.set_governance_idempotent(alpha, asset, **{**values, "status": "unwanted"})
    with psycopg.connect(DSN) as connection:
        audit = connection.execute(
            """
            SELECT actor_user_id, count(*) FROM gateway_governance_action
            WHERE tenant_id = %s::uuid AND idempotency_key = %s
            GROUP BY actor_user_id
            """,
            (alpha, key),
        ).fetchone()
    assert audit == ("user_GatewayAdmin", 1)


def test_github_ci_import_resolves_tenant_repository_and_exact_observed_digest(
    repository,
) -> None:
    tenant, repo = repository
    other_tenant = repo.resolve_tenant(f"org_GitHubCiOther{uuid.uuid4().hex}")
    now = datetime.now(UTC)
    image_digest = f"sha256:{'a' * 64}"
    repo.ingest(tenant, cloud_observed_workload_batch(now, image_digest=image_digest))
    target = repo.resolve_workload_by_image_digest(tenant, image_digest)
    connection_id = str(uuid.uuid4())
    repository_id = 12345
    owner_id = 67890
    repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="github",
        display_name="GitHub CI fixture",
        credential_type="github_app_installation",
        credential_reference={"installation_id": 42, "app_id": 7, "app_slug": "denali"},
        declared_scopes=list(GITHUB_SCOPES),
        coverage_plan=[],
        configuration={
            "repositories": [
                {
                    "id": repository_id,
                    "full_name": "example/anna",
                    "owner_id": owner_id,
                    "default_branch": "main",
                }
            ]
        },
    )
    repo.record_connection_validation(
        tenant,
        connection_id,
        {
            "started_at": now,
            "completed_at": now,
            "health_state": "healthy",
            "credential_state": "passed",
            "account_id_observed": "42",
            "results": [],
            "summary": "Fixture validation passed.",
        },
    )

    context = repo.github_ci_repository_context(
        connection_id,
        repository_id=repository_id,
        repository_full_name="EXAMPLE/ANNA",
    )
    assert context is not None
    assert str(context["tenant_id"]) == tenant
    assert context["repository_owner_id"] == owner_id
    assert context["default_branch"] == "main"
    assert (
        repo.github_ci_repository_context(
            connection_id,
            repository_id=99999,
            repository_full_name="example/anna",
        )
        is None
    )
    with pytest.raises(ValueError, match="No active cloud-observed workload"):
        repo.resolve_workload_by_image_digest(other_tenant, image_digest)

    job_id = str(uuid.uuid4())
    values = {
        "job_id": job_id,
        "target_asset_id": str(target["id"]),
        "source_connection_id": connection_id,
        "source_repository_id": repository_id,
        "source_run_id": 111,
        "source_run_attempt": 1,
        "source_workflow_sha": "b" * 40,
        "source_image_digest": image_digest,
        "syft_object_key": f"private/{job_id}/syft.json",
        "grype_object_key": f"private/{job_id}/grype.json",
        "expected_syft_bytes": 100,
        "expected_grype_bytes": 200,
        "expected_syft_sha256": "c" * 64,
        "expected_grype_sha256": "d" * 64,
        "staging_expires_at": now + timedelta(minutes=10),
        "authoritative": True,
    }
    staged, reused = repo.create_github_vulnerability_import_upload(tenant, **values)
    duplicate, duplicate_reused = repo.create_github_vulnerability_import_upload(
        tenant,
        **{**values, "job_id": str(uuid.uuid4())},
    )
    assert staged["state"] == "staging"
    assert reused is False
    assert duplicate["id"] == staged["id"]
    assert duplicate_reused is True
    source = {
        "source_connection_id": connection_id,
        "source_repository_id": repository_id,
        "source_run_id": 111,
        "source_run_attempt": 1,
        "source_workflow_sha": "b" * 40,
    }
    assert (
        repo.github_vulnerability_import_upload(
            other_tenant,
            job_id=job_id,
            **source,
        )
        is None
    )
    queued, should_dispatch = repo.queue_github_vulnerability_import_job(
        tenant,
        job_id=job_id,
        **source,
    )
    duplicate_queue, duplicate_dispatch = repo.queue_github_vulnerability_import_job(
        tenant,
        job_id=job_id,
        **source,
    )
    assert queued["state"] == "queued"
    assert should_dispatch is True
    assert duplicate_queue["state"] == "queued"
    assert duplicate_dispatch is False
    claimed = repo.claim_vulnerability_import_job(job_id, lease_seconds=60)
    assert claimed is not None
    assert claimed["source_image_digest"] == image_digest
    repo.fail_vulnerability_import_job(job_id, "fixture cleanup")

    expired_job_id = str(uuid.uuid4())
    expired, expired_reused = repo.create_github_vulnerability_import_upload(
        tenant,
        **{
            **values,
            "job_id": expired_job_id,
            "source_run_attempt": 2,
            "staging_expires_at": now - timedelta(seconds=1),
        },
    )
    assert expired["state"] == "staging"
    assert expired_reused is False
    with pytest.raises(ValueError, match="expired"):
        repo.queue_github_vulnerability_import_job(
            tenant,
            job_id=expired_job_id,
            **{**source, "source_run_attempt": 2},
        )

    second = cloud_observed_workload_batch(now, image_digest=image_digest)
    second_workload = replace(
        second.assets[0],
        asset=AssetRef(AssetKind.AI_WORKLOAD, "arn:aws:lambda:us-east-1:123:function:anna-copy"),
        display_name="Anna copy",
    )
    repo.ingest(
        tenant,
        replace(
            second,
            connection_id="aws-fixture-copy",
            run_id=f"aws-copy-{uuid.uuid4()}",
            scope_key="aws:123456789012:us-west-2",
            coverage=(
                Coverage(
                    "aws_lambda_deployment_inventory",
                    CoverageState.COMPLETE,
                    "aws:123456789012:us-west-2",
                ),
            ),
            assets=(second_workload,),
        ),
    )
    with pytest.raises(ValueError, match="More than one active cloud-observed workload"):
        repo.resolve_workload_by_image_digest(tenant, image_digest)


def test_tenant_evidence_mutations_are_serialized_without_blocking_other_tenants(
    repository,
) -> None:
    tenant, repo = repository
    other_tenant = repo.resolve_tenant(f"org_ConcurrentEvidence{uuid.uuid4().hex}")
    lock_key = f"denali-tenant-evidence:{tenant}"
    assert DSN

    with psycopg.connect(DSN) as blocker:
        blocker.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (lock_key,),
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            blocked = pool.submit(repo.ingest, tenant, demo_batch(datetime.now(UTC)))
            independent = pool.submit(repo.ingest, other_tenant, demo_batch(datetime.now(UTC)))
            try:
                with pytest.raises(FutureTimeoutError):
                    blocked.result(timeout=0.1)
                assert independent.result(timeout=5)["assets"] > 0
            finally:
                blocker.commit()
            assert blocked.result(timeout=5)["assets"] > 0


def test_clerk_tenants_cannot_cross_read_or_mutate_evidence_and_jobs(repository) -> None:
    _, repo = repository
    run_key = uuid.uuid4().hex
    alpha = repo.resolve_tenant(f"org_IsolationAlpha{run_key}")
    beta = repo.resolve_tenant(f"org_IsolationBeta{run_key}")
    now = datetime.now(UTC)
    repo.ingest(alpha, demo_batch(now))
    repo.ingest_findings(alpha, demo_findings_batch(now))

    alpha_asset = repo.list_assets(alpha)[0]
    alpha_finding = repo.list_findings(alpha)[0]
    assert repo.list_assets(beta) == []
    assert repo.get_asset(beta, str(alpha_asset["id"])) is None
    assert repo.list_findings(beta) == []
    assert repo.get_finding(beta, str(alpha_finding["id"])) is None
    assert (
        repo.set_governance(
            beta,
            str(alpha_asset["id"]),
            status="approved",
        )
        is None
    )

    connection_id = str(uuid.uuid4())
    repo.create_connection(
        alpha,
        connection_id=connection_id,
        provider="aws",
        display_name="Tenant isolation connection",
        credential_type="aws_assume_role",
        credential_reference={
            "role_arn": "arn:aws:iam::123456789012:role/DenaliSecurityAuditRole",
            "external_id": "denali-tenant-isolation-fixture",
        },
        declared_scopes=[],
        coverage_plan=[],
        configuration={"account_id": "123456789012", "regions": []},
    )
    job, created = repo.create_connection_validation_job(
        alpha,
        connection_id,
        wait_for_credentials=False,
        wait_for_healthy=False,
    )
    assert created is True
    assert repo.list_connections(beta) == []
    repo.record_connection_validation(
        alpha,
        connection_id,
        {
            "started_at": now,
            "completed_at": now,
            "health_state": "healthy",
            "credential_state": "passed",
            "account_id_observed": "123456789012",
            "results": [],
            "summary": "Fixture validation passed.",
        },
    )
    assert repo.list_healthy_connection_ids(alpha, provider="aws") == [connection_id]
    assert repo.list_healthy_connection_ids(beta, provider="aws") == []
    maintenance_refs = repo.list_active_connection_refs(limit=500)
    assert {
        "tenant_id": alpha,
        "connection_id": connection_id,
        "provider": "aws",
        "health_state": "healthy",
    } in maintenance_refs
    assert all(
        set(reference) == {"tenant_id", "connection_id", "provider", "health_state"}
        for reference in maintenance_refs
    )
    with pytest.raises(ValueError, match="maintenance limit"):
        repo.list_active_connection_refs(limit=0)
    assert repo.get_connection(beta, connection_id) is None
    assert repo.connection_validation_job_state(beta, connection_id) == "idle"
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_validation_job(
            beta,
            connection_id,
            wait_for_credentials=False,
            wait_for_healthy=False,
        )
    repo.fail_connection_validation_job(str(job["id"]), "fixture cleanup")


def test_connection_validation_jobs_are_deduplicated_and_expire(repository) -> None:
    tenant, repo = repository
    connection_id = str(uuid.uuid4())
    repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="aws",
        display_name="Durable validation fixture",
        credential_type="aws_assume_role",
        credential_reference={
            "role_arn": "arn:aws:iam::123456789012:role/DenaliSecurityAuditRole",
            "external_id": "denali-durable-validation-fixture",
        },
        declared_scopes=[],
        coverage_plan=[],
        configuration={"account_id": "123456789012", "regions": []},
    )

    job, created = repo.create_connection_validation_job(
        tenant,
        connection_id,
        wait_for_credentials=False,
        wait_for_healthy=False,
    )
    duplicate, duplicate_created = repo.create_connection_validation_job(
        tenant,
        connection_id,
        wait_for_credentials=False,
        wait_for_healthy=False,
    )
    assert created is True
    assert duplicate_created is False
    assert duplicate["id"] == job["id"]
    assert repo.connection_validation_job_state(tenant, connection_id) == "running"
    assert repo.connection_validation_status(tenant, connection_id) == {
        "state": "running",
        "last_result": None,
    }

    claimed = repo.claim_connection_validation_job(str(job["id"]), lease_seconds=60)
    assert claimed is not None
    assert claimed["attempt_count"] == 1
    assert repo.claim_connection_validation_job(str(job["id"]), lease_seconds=60) is None
    repo.complete_connection_validation_job(str(job["id"]))
    assert repo.connection_validation_job_state(tenant, connection_id) == "idle"
    completed_status = repo.connection_validation_status(tenant, connection_id)
    assert completed_status["state"] == "idle"
    assert completed_status["last_result"]["state"] == "succeeded"
    assert completed_status["last_result"]["completed_at"]

    stale, stale_created = repo.create_connection_validation_job(
        tenant,
        connection_id,
        wait_for_credentials=False,
        wait_for_healthy=False,
    )
    assert stale_created is True
    assert DSN
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE connection_validation_job
            SET created_at = now() - interval '31 minutes'
            WHERE id = %s::uuid
            """,
            (str(stale["id"]),),
        )
    assert repo.connection_validation_job_state(tenant, connection_id) == "idle"
    with psycopg.connect(DSN) as connection:
        state, error_summary = connection.execute(
            "SELECT state, error_summary FROM connection_validation_job WHERE id = %s::uuid",
            (str(stale["id"]),),
        ).fetchone()
    assert state == "failed"
    assert error_summary == "Validation dispatch timed out."
    assert (
        repo.connection_validation_status(tenant, connection_id)["last_result"]["state"] == "failed"
    )


def test_google_workspace_setup_and_collection_job_are_tenant_bound_and_durable(
    repository,
) -> None:
    tenant, repo = repository
    other_tenant = str(uuid.uuid4())
    connection_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    plan = google_workspace_coverage_plan(
        list(GOOGLE_WORKSPACE_SCOPES),
        domain="example.com",
        admin_email="admin@example.com",
    )
    repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="google_workspace",
        display_name="Workspace fixture",
        credential_type="google_workspace_domain_wide_delegation",
        credential_reference={
            "service_account": "workspace@project.iam.gserviceaccount.com",
            "oauth_client_id": "123456789",
        },
        declared_scopes=list(GOOGLE_WORKSPACE_SCOPES),
        coverage_plan=plan,
        configuration={
            "domain": "example.com",
            "admin_email": "admin@example.com",
            "onboarding": {
                "method": "google_workspace_domain_wide_delegation",
                "status": "pending",
            },
        },
    )

    assert (
        repo.complete_google_workspace_connection_setup(
            other_tenant,
            connection_id,
            coverage_plan=plan,
            completed_at=now,
        )
        is None
    )
    completed = repo.complete_google_workspace_connection_setup(
        tenant,
        connection_id,
        coverage_plan=plan,
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["onboarding"]["status"] == "completed"
    assert completed["credential_reference"] == {
        "type": "google_workspace_domain_wide_delegation",
        "service_account": "workspace@project.iam.gserviceaccount.com",
        "oauth_client_id": "123456789",
    }

    job, created = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="google_workspace_ai"
    )
    assert created is True
    assert job["collection_kind"] == "google_workspace_ai"
    assert (
        repo.connection_collection_status(
            other_tenant,
            connection_id,
            collection_kind="google_workspace_ai",
        )["state"]
        == "idle"
    )


def test_entra_consent_state_and_collection_jobs_are_tenant_bound_and_durable(
    repository,
) -> None:
    tenant, repo = repository
    other_tenant = str(uuid.uuid4())
    connection_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    entra_tenant_id = str(uuid.uuid4())
    state_sha256 = "d" * 64
    now = datetime.now(UTC)
    repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="entra",
        display_name="Durable Entra fixture",
        credential_type="entra_multitenant_app",
        credential_reference={"client_id": client_id},
        declared_scopes=list(ENTRA_SCOPES),
        coverage_plan=[],
        configuration={
            "tenant_id": entra_tenant_id,
            "coverage_mode": "tenant-wide-admin-consent",
        },
    )

    launched = repo.record_entra_consent_launch(
        tenant,
        connection_id,
        launch={
            "method": "entra_admin_consent",
            "created_at": now.isoformat(),
            "consent_expires_at": (now + timedelta(minutes=30)).isoformat(),
        },
        state_sha256=state_sha256,
    )
    assert launched is not None
    assert "consent_state_sha256" not in str(launched)
    assert (
        repo.complete_entra_connection_setup(
            other_tenant,
            connection_id,
            expected_state_sha256=state_sha256,
            entra_tenant_id=entra_tenant_id,
            coverage_plan=entra_coverage_plan(list(ENTRA_SCOPES), entra_tenant_id),
            completed_at=now,
        )
        is None
    )
    completed = repo.complete_entra_connection_setup(
        tenant,
        connection_id,
        expected_state_sha256=state_sha256,
        entra_tenant_id=entra_tenant_id,
        coverage_plan=entra_coverage_plan(list(ENTRA_SCOPES), entra_tenant_id),
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["onboarding"]["status"] == "completed"
    assert "consent_state_sha256" not in str(completed)
    assert (
        repo.complete_entra_connection_setup(
            tenant,
            connection_id,
            expected_state_sha256=state_sha256,
            entra_tenant_id=entra_tenant_id,
            coverage_plan=[],
            completed_at=now,
        )
        is None
    )

    job, created = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="entra_ai"
    )
    duplicate, duplicate_created = repo.create_connection_collection_job(
        tenant, connection_id, collection_kind="entra_ai"
    )
    assert created is True
    assert duplicate_created is False
    assert duplicate["id"] == job["id"]
    with pytest.raises(ValueError, match="no longer active"):
        repo.create_connection_collection_job(
            other_tenant, connection_id, collection_kind="entra_ai"
        )

    claimed = repo.claim_connection_collection_job(str(job["id"]), lease_seconds=60)
    assert claimed is not None
    assert claimed["attempt_count"] == 1
    assert repo.claim_connection_collection_job(str(job["id"]), lease_seconds=60) is None
    assert repo.record_connection_collection_failure(
        str(job["id"]), "sanitized fixture failure", max_attempts=2
    )
    reclaimed = repo.claim_connection_collection_job(str(job["id"]), lease_seconds=60)
    assert reclaimed is not None
    assert reclaimed["attempt_count"] == 2
    repo.complete_connection_collection_job(
        str(job["id"]),
        {"state": "complete", "completed_at": now.isoformat()},
    )
    status = repo.connection_collection_status(tenant, connection_id, collection_kind="entra_ai")
    assert status["state"] == "idle"
    assert status["last_result"]["state"] == "complete"

    for collection_kind in (
        "aws_deployments",
        "azure_deployments",
        "gcp_deployments",
        "github_source",
        "azure_repos_source",
    ):
        provider_job, provider_created = repo.create_connection_collection_job(
            tenant,
            connection_id,
            collection_kind=collection_kind,
        )
        assert provider_created is True
        assert provider_job["collection_kind"] == collection_kind
        repo.fail_connection_collection_job(str(provider_job["id"]), "fixture dispatch failure")
        provider_status = repo.connection_collection_status(
            tenant,
            connection_id,
            collection_kind=collection_kind,
        )
        assert provider_status["last_result"]["state"] == "failed"
        assert provider_status["last_result"]["detail"] == "fixture dispatch failure"


def test_connection_lifecycle_retains_collected_evidence(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    connection_id = str(uuid.uuid4())
    role_arn = "arn:aws:iam::123456789012:role/DenaliSecurityAuditRole"
    plan = aws_coverage_plan([AWS_SCOPE_BEDROCK_AGENTS], ["us-east-1"])

    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="aws",
        display_name="Fixture AWS",
        credential_type="aws_assume_role",
        credential_reference={"role_arn": role_arn, "external_id": "denali-private-fixture"},
        declared_scopes=[AWS_SCOPE_BEDROCK_AGENTS],
        coverage_plan=plan,
        configuration={
            "account_id": "123456789012",
            "partition": "aws",
            "regions": ["us-east-1"],
            "role_name": "DenaliSecurityAuditRole",
            "stack_scopes": [],
        },
    )

    assert created["health_state"] == "unknown"
    assert created["credential_reference"] == {
        "type": "aws_assume_role",
        "role_arn": role_arn,
    }
    assert "external_id" not in str(created)
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert target["credential_reference"]["external_id"] == "denali-private-fixture"

    launched = repo.record_connection_launch(
        tenant,
        connection_id,
        {
            "method": "cloudformation_quick_create",
            "template_version": "denali-aws-readonly-role-v1",
            "template_sha256": "a" * 64,
            "principal_arn": "arn:aws:iam::999999999999:role/DenaliRuntime",
            "published_at": now.isoformat(),
            "url_expires_at": now.isoformat(),
        },
    )
    assert launched is not None
    assert launched["configuration"]["onboarding"]["template_sha256"] == "a" * 64
    assert "external_id" not in str(launched)

    validated = repo.record_connection_validation(
        tenant,
        connection_id,
        {
            "started_at": now,
            "completed_at": now,
            "health_state": "partial",
            "credential_state": "passed",
            "account_id_observed": "123456789012",
            "results": [
                {
                    "scope": AWS_SCOPE_BEDROCK_AGENTS,
                    "plane": "bedrock_agents",
                    "label": "Bedrock Agents Classic inventory",
                    "region": "us-east-1",
                    "state": "failed",
                    "detail": "Validation call failed (AccessDeniedException).",
                }
            ],
            "summary": "Credentials validated; 1 declared collection plane(s) failed.",
        },
    )
    assert validated is not None
    assert validated["health_state"] == "partial"
    assert validated["last_validation"]["results"][0]["state"] == "failed"

    observed = assertion("connection-evidence-agent", now)
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="fixture",
            connection_id=connection_id,
            run_id="connection-evidence-run",
            scope_key="fixture-scope",
            collected_at=now,
            coverage=(Coverage("agents", CoverageState.COMPLETE, "fixture-scope"),),
            assets=(observed,),
        ),
    )

    assert repo.delete_connection(tenant, connection_id) == "active"
    disabled = repo.disable_connection(tenant, connection_id)
    assert disabled is not None
    assert disabled["health_state"] == "disabled"
    assert repo.delete_connection(tenant, connection_id) == "deleted"
    assert repo.get_connection(tenant, connection_id) is None
    assert repo.summary(tenant)["total"] == 1


def test_azure_setup_completion_consumes_token_and_binds_selected_subscriptions(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    connection_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    service_principal_id = str(uuid.uuid4())
    setup_token_sha256 = "b" * 64
    subscriptions = [
        {"id": str(uuid.uuid4()), "name": "Production"},
        {"id": str(uuid.uuid4()), "name": "AI Lab"},
    ]
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="azure",
        display_name="Fixture Azure",
        credential_type="azure_multitenant_app",
        credential_reference={"client_id": client_id},
        declared_scopes=list(AZURE_SCOPES),
        coverage_plan=[],
        configuration={
            "tenant_id": str(uuid.uuid4()),
            "cloud": "AzureCloud",
            "coverage_mode": "selected-subscriptions",
            "subscriptions": [],
        },
    )
    assert created["credential_reference"] == {
        "type": "azure_multitenant_app",
        "client_id": client_id,
    }

    launched = repo.record_connection_setup_launch(
        tenant,
        connection_id,
        launch={
            "method": "azure_cloud_shell",
            "script_version": "denali-azure-subscription-reader-v3",
            "script_sha256": "c" * 64,
            "client_id": client_id,
            "published_at": now.isoformat(),
            "url_expires_at": (now + timedelta(hours=1)).isoformat(),
            "identity_mode": "cloud_shell_service_principal",
        },
        setup_token_sha256=setup_token_sha256,
    )
    assert launched is not None
    assert "setup_token" not in str(launched)
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert target["credential_reference"]["setup_token_sha256"] == setup_token_sha256
    assert "consent_state_sha256" not in target["credential_reference"]
    assert target["configuration"]["onboarding"]["identity_mode"] == (
        "cloud_shell_service_principal"
    )

    plan = azure_coverage_plan(list(AZURE_SCOPES), subscriptions)
    completed = repo.complete_azure_connection_setup(
        tenant,
        connection_id,
        expected_setup_token_sha256=setup_token_sha256,
        service_principal_id=service_principal_id,
        subscriptions=subscriptions,
        coverage_plan=plan,
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["subscriptions"] == subscriptions
    assert completed["credential_reference"]["service_principal_id"] == service_principal_id
    assert len(completed["coverage_plan"]) == 20
    completed_target = repo.get_connection_validation_target(tenant, connection_id)
    assert completed_target is not None
    assert "setup_token_sha256" not in completed_target["credential_reference"]

    replay = repo.complete_azure_connection_setup(
        tenant,
        connection_id,
        expected_setup_token_sha256=setup_token_sha256,
        service_principal_id=service_principal_id,
        subscriptions=subscriptions,
        coverage_plan=plan,
        completed_at=now,
    )
    assert replay is None


def test_gcp_setup_completion_consumes_token_and_binds_selected_projects(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    connection_id = str(uuid.uuid4())
    principal_email = "denali-audit@denali-operator.iam.gserviceaccount.com"
    setup_token_sha256 = "d" * 64
    projects = [
        {"id": "production-ai-12345", "name": "Production", "number": "123456789012"},
        {"id": "ai-lab-67890", "name": "AI Lab", "number": "210987654321"},
    ]
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="gcp",
        display_name="Fixture GCP",
        credential_type="gcp_service_account",
        credential_reference={"principal_email": principal_email},
        declared_scopes=list(GCP_SCOPES),
        coverage_plan=[],
        configuration={"coverage_mode": "selected-projects", "projects": []},
    )
    assert created["credential_reference"] == {
        "type": "gcp_service_account",
        "principal_email": principal_email,
    }

    launched = repo.record_gcp_connection_setup_launch(
        tenant,
        connection_id,
        launch={
            "method": "gcp_cloud_shell",
            "script_version": "denali-gcp-project-reader-v1",
            "script_sha256": "e" * 64,
            "principal_email": principal_email,
            "published_at": now.isoformat(),
            "url_expires_at": (now + timedelta(hours=1)).isoformat(),
        },
        setup_token_sha256=setup_token_sha256,
    )
    assert launched is not None
    assert "setup_token" not in str(launched)
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert target["credential_reference"]["setup_token_sha256"] == setup_token_sha256

    plan = gcp_coverage_plan(list(GCP_SCOPES), projects)
    completed = repo.complete_gcp_connection_setup(
        tenant,
        connection_id,
        expected_setup_token_sha256=setup_token_sha256,
        projects=projects,
        coverage_plan=plan,
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["projects"] == projects
    assert len(completed["coverage_plan"]) == 12
    completed_target = repo.get_connection_validation_target(tenant, connection_id)
    assert completed_target is not None
    assert "setup_token_sha256" not in completed_target["credential_reference"]

    replay = repo.complete_gcp_connection_setup(
        tenant,
        connection_id,
        expected_setup_token_sha256=setup_token_sha256,
        projects=projects,
        coverage_plan=plan,
        completed_at=now,
    )
    assert replay is None


def test_github_setup_consumes_transient_state_and_binds_exact_repositories(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    connection_id = str(uuid.uuid4())
    install_state_sha256 = "a" * 64
    oauth_state_sha256 = "b" * 64
    repositories = [
        {
            "id": 101,
            "node_id": "R_fixture_one",
            "name": "service-one",
            "full_name": "example/service-one",
            "owner_id": 44,
            "owner_login": "example",
            "private": True,
            "archived": False,
            "default_branch": "main",
        }
    ]
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="github",
        display_name="Fixture GitHub",
        credential_type="github_app_installation",
        credential_reference={"app_id": 12345, "app_slug": "denali-fixture"},
        declared_scopes=list(GITHUB_SCOPES),
        coverage_plan=[],
        configuration={
            "coverage_mode": "exact-installation-repositories",
            "repositories": [],
        },
    )
    assert created["credential_reference"] == {
        "type": "github_app_installation",
        "app_id": 12345,
        "app_slug": "denali-fixture",
    }

    launched = repo.record_github_install_launch(
        tenant,
        connection_id,
        launch={
            "method": "github_app_installation",
            "app_id": 12345,
            "app_slug": "denali-fixture",
            "created_at": now.isoformat(),
            "install_expires_at": (now + timedelta(minutes=30)).isoformat(),
        },
        state_sha256=install_state_sha256,
    )
    assert launched is not None
    assert "install_state" not in str(launched)

    returned = repo.record_github_install_return(
        tenant,
        connection_id,
        expected_install_state_sha256=install_state_sha256,
        installation_id=24680,
        oauth={
            "state_sha256": oauth_state_sha256,
            "pkce_verifier": "transient-pkce-verifier",
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=30)).isoformat(),
        },
    )
    assert returned is not None
    assert returned["credential_reference"]["installation_id"] == 24680
    assert "pkce" not in str(returned)

    plan = github_coverage_plan(list(GITHUB_SCOPES), repositories)
    completed = repo.complete_github_connection_setup(
        tenant,
        connection_id,
        expected_oauth_state_sha256=oauth_state_sha256,
        installation={
            "account_id": 44,
            "account_login": "example",
            "account_type": "Organization",
            "repository_selection": "selected",
        },
        installer={"id": 55, "login": "installer"},
        repositories=repositories,
        coverage_plan=plan,
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["repositories"] == repositories
    assert completed["configuration"]["account_id"] == 44
    assert completed["configuration"]["onboarding"]["completed_at"] == now.isoformat()
    assert len(completed["coverage_plan"]) == len(GITHUB_SCOPES)
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert "install_state_sha256" not in target["credential_reference"]
    assert "oauth_state_sha256" not in target["credential_reference"]
    assert "pkce_verifier" not in target["credential_reference"]

    replay = repo.complete_github_connection_setup(
        tenant,
        connection_id,
        expected_oauth_state_sha256=oauth_state_sha256,
        installation={
            "account_id": 44,
            "account_login": "example",
            "account_type": "Organization",
            "repository_selection": "selected",
        },
        installer={"id": 55, "login": "installer"},
        repositories=repositories,
        coverage_plan=plan,
        completed_at=now,
    )
    assert replay is None


def test_azure_repos_setup_consumes_oauth_state_and_binds_exact_repositories(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    connection_id = str(uuid.uuid4())
    state_sha256 = "c" * 64
    repositories = [
        {
            "id": str(uuid.uuid4()),
            "name": "service-one",
            "full_name": "Platform/service-one",
            "project_id": str(uuid.uuid4()),
            "project_name": "Platform",
            "default_branch": "refs/heads/main",
            "remote_url": "https://dev.azure.com/example/Platform/_git/service-one",
        }
    ]
    created = repo.create_connection(
        tenant,
        connection_id=connection_id,
        provider="azure_repos",
        display_name="Fixture Azure Repos",
        credential_type="azure_repos_service_principal",
        credential_reference={"client_id": str(uuid.uuid4())},
        declared_scopes=list(AZURE_REPOS_SCOPES),
        coverage_plan=[],
        configuration={
            "tenant_id": str(uuid.uuid4()),
            "organization": "example",
            "coverage_mode": "exact-azure-repositories",
            "repositories": [],
            "onboarding": {"method": "azure_repos_entra_oauth", "status": "pending"},
        },
    )
    assert created["credential_reference"]["type"] == "azure_repos_service_principal"
    launched = repo.record_azure_repos_oauth_launch(
        tenant,
        connection_id,
        oauth={
            "state_sha256": state_sha256,
            "pkce_verifier": "transient-pkce-verifier",
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=30)).isoformat(),
        },
    )
    assert launched is not None
    assert "pkce" not in str(launched)
    cross_tenant = repo.stage_azure_repos_repository_selection(
        str(uuid.uuid4()),
        connection_id,
        expected_state_sha256=state_sha256,
        repositories=repositories,
        authorized_at=now,
        expires_at=now + timedelta(minutes=30),
    )
    assert cross_tenant is None
    staged = repo.stage_azure_repos_repository_selection(
        tenant,
        connection_id,
        expected_state_sha256=state_sha256,
        repositories=repositories,
        authorized_at=now,
        expires_at=now + timedelta(minutes=30),
    )
    assert staged is not None
    assert staged["configuration"]["repository_candidates"] == repositories
    target = repo.get_connection_validation_target(tenant, connection_id)
    assert target is not None
    assert "oauth_state_sha256" not in target["credential_reference"]
    assert "pkce_verifier" not in target["credential_reference"]
    replay = repo.stage_azure_repos_repository_selection(
        tenant,
        connection_id,
        expected_state_sha256=state_sha256,
        repositories=repositories,
        authorized_at=now,
        expires_at=now + timedelta(minutes=30),
    )
    assert replay is None
    plan = azure_repos_coverage_plan(
        list(AZURE_REPOS_SCOPES), organization="example", repositories=repositories
    )
    completed = repo.complete_azure_repos_connection_setup(
        tenant,
        connection_id,
        repositories=repositories,
        coverage_plan=plan,
        completed_at=now,
    )
    assert completed is not None
    assert completed["configuration"]["repositories"] == repositories
    assert "repository_candidates" not in completed["configuration"]
    assert len(completed["coverage_plan"]) == len(AZURE_REPOS_SCOPES)


def test_inventory_resolves_prior_exact_activity_reference_within_tenant(repository) -> None:
    tenant, repo = repository
    other_tenant = repo.resolve_tenant(f"org_DeferredIdentityOther{uuid.uuid4().hex}")
    now = datetime.now(UTC)
    agent = AssetRef(
        AssetKind.AI_AGENT,
        f"arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/{uuid.uuid4().hex}",
    )
    activity = ActivityRecord(
        source_uid=f"deferred-link-{uuid.uuid4().hex}",
        category=ActivityCategory.AGENT_INVOCATION,
        activity_name="aws.agentcore.invoke_agent",
        title="Invoke agent before inventory",
        occurred_at=now,
        observed_at=now,
        outcome=ActivityOutcome.SUCCESS,
        provider="aws_agentcore",
        entities=(
            ActivityEntity(
                role=ActivityEntityRole.AGENT,
                external_uid=agent.natural_key,
                display_name="Deferred agent",
                asset=agent,
                correlation=ActivityCorrelation.EXACT_IDENTIFIER,
                confidence=1.0,
            ),
        ),
        evidence=Evidence("fixture", "fixture://deferred-link", now),
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="fixture.runtime",
            connection_id="fixture-runtime",
            run_id="activity-before-inventory",
            scope_key="fixture-runtime-scope",
            collected_at=now,
            coverage=(
                Coverage("runtime", CoverageState.COMPLETE, "fixture-runtime-scope"),
            ),
            activities=(activity,),
        ),
    )
    [before] = repo.list_activity(tenant)
    assert before["correlated_entity_count"] == 0

    observed = AssetAssertion(
        asset=agent,
        coverage_plane="agents",
        display_name="Deferred agent",
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("fixture", "fixture://inventory", now + timedelta(seconds=1)),
    )
    repo.ingest(
        other_tenant,
        inventory_batch(
            run_id="other-tenant-inventory",
            state=CoverageState.COMPLETE,
            assets=(observed,),
            at=now + timedelta(seconds=1),
        ),
    )
    [after_other_tenant] = repo.list_activity(tenant)
    assert after_other_tenant["correlated_entity_count"] == 0

    repo.ingest(
        tenant,
        inventory_batch(
            run_id="same-tenant-inventory",
            state=CoverageState.COMPLETE,
            assets=(observed,),
            at=now + timedelta(seconds=2),
        ),
    )
    [after_same_tenant] = repo.list_activity(tenant)
    assert after_same_tenant["correlated_entity_count"] == 1
    [asset] = repo.list_assets(tenant)
    [linked_activity] = repo.list_activity(tenant, asset_id=str(asset["id"]))
    assert linked_activity["source_uid"] == activity.source_uid


def test_activity_can_be_filtered_by_correlated_asset(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    first = AssetRef(AssetKind.AI_APPLICATION, "entra:tenant:application:first")
    second = AssetRef(AssetKind.AI_APPLICATION, "entra:tenant:application:second")
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="fixture",
            connection_id="fixture-connection",
            run_id="activity-assets",
            scope_key="fixture-scope",
            collected_at=now,
            coverage=(Coverage("applications", CoverageState.COMPLETE, "fixture-scope"),),
            assets=(
                AssetAssertion(
                    asset=first,
                    coverage_plane="applications",
                    display_name="First AI app",
                    assertion_type=AssertionType.EXTERNALLY_VERIFIED,
                    confidence=1.0,
                    evidence=Evidence("fixture", "fixture://first", now),
                ),
                AssetAssertion(
                    asset=second,
                    coverage_plane="applications",
                    display_name="Second AI app",
                    assertion_type=AssertionType.EXTERNALLY_VERIFIED,
                    confidence=1.0,
                    evidence=Evidence("fixture", "fixture://second", now),
                ),
            ),
        ),
    )
    activities = tuple(
        ActivityRecord(
            source_uid=f"sign-in-{index}",
            category=ActivityCategory.AI_APP_SIGN_IN,
            activity_name="entra.auditLogs.signIns",
            title=f"User signed in to {label}",
            occurred_at=now + timedelta(seconds=index),
            observed_at=now,
            outcome=ActivityOutcome.SUCCESS,
            provider="Microsoft Entra",
            evidence=Evidence("fixture", f"fixture://sign-in-{index}", now),
            entities=(
                ActivityEntity(
                    role=ActivityEntityRole.APPLICATION,
                    external_uid=asset.natural_key,
                    display_name=label,
                    asset=asset,
                    correlation=ActivityCorrelation.EXACT_IDENTIFIER,
                    confidence=1.0,
                ),
            ),
        )
        for index, (asset, label) in enumerate(((first, "First AI app"), (second, "Second AI app")))
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="fixture.activity",
            connection_id="fixture-activity",
            run_id="activity-run",
            scope_key="fixture-scope",
            collected_at=now,
            coverage=(Coverage("activity", CoverageState.COMPLETE, "fixture-scope"),),
            activities=activities,
        ),
    )

    first_id = next(
        row["id"] for row in repo.list_assets(tenant) if row["natural_key"] == first.natural_key
    )
    rows = repo.list_activity(tenant, asset_id=str(first_id))

    assert [row["source_uid"] for row in rows] == ["sign-in-0"]

    fixture_activity = replace(
        activities[0],
        source_uid="transparent-fixture-sign-in",
        attributes={"fixture": True},
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="denali.demo",
            connection_id="local-demo-runtime",
            run_id="transparent-fixture-run",
            scope_key="runtime-preview",
            collected_at=now,
            coverage=(Coverage("activity", CoverageState.COMPLETE, "runtime-preview"),),
            activities=(fixture_activity,),
        ),
    )

    assert {row["source_uid"] for row in repo.list_activity(tenant)} == {
        "sign-in-0",
        "sign-in-1",
    }
    assert {row["source_uid"] for row in repo.list_activity(tenant, include_fixtures=True)} == {
        "sign-in-0",
        "sign-in-1",
        "transparent-fixture-sign-in",
    }
    assert repo.activity_summary(tenant) == {
        "total": 2,
        "last_24h": 2,
        "providers": 1,
        "failures": 0,
        "fixture_total": 1,
        "by_category": {"ai_app_sign_in": 2},
    }
    assert repo.activity_summary(tenant, include_fixtures=True)["total"] == 3


def test_runtime_detections_are_evidence_linked_and_idempotent(repository) -> None:
    _, repo = repository
    tenant = repo.resolve_tenant(f"org_RuntimeGateway{uuid.uuid4().hex}")
    now = datetime.now(UTC)
    application = AssetRef(
        AssetKind.AI_APPLICATION,
        "entra:tenant:application:fireflies",
    )
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="denali.entra_ai",
            connection_id="entra:tenant",
            run_id="entra-inventory",
            scope_key="entra:tenant:enterprise-applications",
            collected_at=now,
            coverage=(
                Coverage(
                    "entra_ai_application_inventory",
                    CoverageState.COMPLETE,
                    "entra:tenant:enterprise-applications",
                ),
            ),
            assets=(
                AssetAssertion(
                    asset=application,
                    coverage_plane="entra_ai_application_inventory",
                    display_name="Fireflies.ai",
                    assertion_type=AssertionType.EXTERNALLY_VERIFIED,
                    confidence=1.0,
                    evidence=Evidence("microsoft_graph", "graph://servicePrincipals/1", now),
                    attributes={"delegated_scopes": ["User.Read", "Mail.ReadWrite"]},
                ),
            ),
        ),
    )

    actor = ActivityEntity(
        role=ActivityEntityRole.ACTOR,
        external_uid="analyst@example.com",
        display_name="analyst@example.com",
    )
    app_entity = ActivityEntity(
        role=ActivityEntityRole.APPLICATION,
        external_uid=application.natural_key,
        display_name="Fireflies.ai",
        asset=application,
        correlation=ActivityCorrelation.EXACT_IDENTIFIER,
        confidence=1.0,
    )
    failures = tuple(
        ActivityRecord(
            source_uid=f"failed-sign-in-{index}",
            category=ActivityCategory.AI_APP_SIGN_IN,
            activity_name="entra.auditLogs.signIns",
            title="Fireflies.ai sign-in failed",
            occurred_at=now + timedelta(hours=index),
            observed_at=now,
            outcome=ActivityOutcome.FAILURE,
            provider="Microsoft Entra",
            evidence=Evidence("microsoft_graph_signin", f"graph://signIns/{index}", now),
            entities=(actor, app_entity),
        )
        for index in range(3)
    )
    consent = tuple(
        ActivityRecord(
            source_uid=f"consent-change-{index}",
            category=ActivityCategory.ADMIN_CHANGE,
            activity_name="entra.auditLogs.directoryAudits",
            title="Consent changed for Fireflies.ai",
            occurred_at=now + timedelta(hours=4, seconds=index),
            observed_at=now,
            outcome=ActivityOutcome.SUCCESS,
            provider="Microsoft Entra",
            evidence=Evidence(
                "microsoft_graph_directory_audit",
                f"graph://directoryAudits/{index}",
                now,
            ),
            trace_uid="consent-correlation-1",
            entities=(actor, app_entity),
            attributes={"activity_operation": "Add delegated permission grant"},
        )
        for index in range(2)
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="denali.entra_ai",
            connection_id="entra:tenant",
            run_id="entra-activity",
            scope_key="entra:tenant:activity",
            collected_at=now,
            coverage=(
                Coverage("entra_ai_signins", CoverageState.COMPLETE, "entra:tenant:signins"),
                Coverage(
                    "entra_ai_directory_audits",
                    CoverageState.COMPLETE,
                    "entra:tenant:directory-audits",
                ),
            ),
            activities=failures + consent,
        ),
    )

    first = repo.evaluate_runtime_detections(tenant)
    rows = repo.list_runtime_detections(tenant)
    assert first["confirmed_detections"] == 2
    assert len(rows) == 2
    assert {row["severity"] for row in rows} == {"medium", "high"}
    assert {row["activity_count"] for row in rows} == {2, 3}
    assert {row["asset_count"] for row in rows} == {1}

    consent_row = next(row for row in rows if row["severity"] == "high")
    detail = repo.get_runtime_detection(tenant, str(consent_row["id"]))
    assert detail is not None
    assert len(detail["activities"]) == 2
    assert detail["attributes"]["high_impact_scopes"] == ["Mail.ReadWrite"]
    assert detail["assets"][0]["natural_key"] == application.natural_key

    detection_id = str(consent_row["id"])
    proposal_values = {
        "action_type": "preserve_and_investigate",
        "target_asset_id": None,
        "justification": "Investigate exact observed consent evidence",
        "requested_by": "user_GatewayRequester",
        "idempotency_key": "proposal-fixture-01",
    }
    proposal = repo.create_runtime_response_request_idempotent(
        tenant, detection_id, **proposal_values
    )
    assert proposal is not None and proposal["state"] == "awaiting_approval"
    assert (
        repo.create_runtime_response_request_idempotent(tenant, detection_id, **proposal_values)
        == proposal
    )
    with pytest.raises(ValueError, match="idempotency key"):
        repo.create_runtime_response_request_idempotent(
            tenant,
            detection_id,
            **{**proposal_values, "justification": "Different action"},
        )
    response_id = str(proposal["id"])
    review_values = {
        "decision": "approved",
        "review_note": "Evidence independently verified",
        "reviewed_by": "user_GatewayReviewer",
        "idempotency_key": "review-fixture-01",
    }
    assert (
        repo.review_runtime_response_request_idempotent(
            tenant,
            detection_id,
            response_id,
            **{**review_values, "reviewed_by": proposal_values["requested_by"]},
        )
        is None
    )
    review = repo.review_runtime_response_request_idempotent(
        tenant, detection_id, response_id, **review_values
    )
    assert review is not None and review["state"] == "approved"
    assert (
        repo.review_runtime_response_request_idempotent(
            tenant, detection_id, response_id, **review_values
        )
        == review
    )
    assert (
        repo.review_runtime_response_request_idempotent(
            str(uuid.uuid4()),
            detection_id,
            response_id,
            **{**review_values, "idempotency_key": "cross-tenant-01"},
        )
        is None
    )
    with psycopg.connect(DSN) as connection:
        audit_count = connection.execute(
            "SELECT count(*) FROM gateway_runtime_response_action WHERE tenant_id = %s::uuid",
            (tenant,),
        ).fetchone()[0]
    assert audit_count == 2

    second = repo.evaluate_runtime_detections(tenant)
    assert second["confirmed_detections"] == 2
    assert [row["id"] for row in repo.list_runtime_detections(tenant)] == [
        row["id"] for row in rows
    ]
    assert repo.runtime_detection_summary(tenant) == {
        "total": 2,
        "by_state": {"open": 2},
        "open_by_severity": {"high": 1, "medium": 1},
    }
    evaluations = repo.latest_runtime_detection_evaluations(tenant)
    evaluations_by_rule = {row["rule_uid"]: row for row in evaluations}
    assert {
        rule_uid: (row["state"], row["confirmed_detections"])
        for rule_uid, row in evaluations_by_rule.items()
    } == {
        ENTRA_FAILURE_RULE_UID: ("complete", 1),
        ENTRA_CONSENT_RULE_UID: ("complete", 1),
        UNREVIEWED_MODEL_RULE_UID: ("unknown", 0),
        AWS_UNDECLARED_MODEL_RULE_UID: ("unknown", 0),
        AWS_UNAPPROVED_TOOL_RULE_UID: ("unknown", 0),
        AWS_RISKY_SEQUENCE_RULE_UID: ("unknown", 0),
        OPENSHELL_BOUNDARY_RULE_UID: ("unknown", 0),
        OPENSHELL_PROVER_AUTHORITY_RULE_UID: ("unknown", 0),
        OPENSHELL_CREDENTIAL_DESTINATION_RULE_UID: ("unknown", 0),
        RUNTIME_DENIAL_PATH_RULE_UID: ("unknown", 0),
        RUNTIME_TELEMETRY_INTEGRITY_RULE_UID: ("unknown", 0),
        RUNTIME_POLICY_MISMATCH_RULE_UID: ("unknown", 0),
    }


def test_openshell_runtime_policy_mismatch_persists_exact_activity_and_assets(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    scope = "openshell:gateway-1:sandbox:sandbox-1"
    workload = AssetRef(AssetKind.AI_WORKLOAD, scope)
    effective = AssetRef(AssetKind.AI_GUARDRAIL, f"{scope}:effective_policy")
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="denali.openshell.policy",
            connection_id="openshell:gateway-1",
            run_id="openshell-policy-run",
            scope_key="gateway=gateway-1,sandbox=sandbox-1",
            collected_at=now,
            coverage=(
                Coverage("openshell_runtime_identity", CoverageState.COMPLETE, scope),
                Coverage("openshell_effective_policy", CoverageState.COMPLETE, scope),
            ),
            assets=(
                AssetAssertion(
                    asset=workload,
                    coverage_plane="openshell_runtime_identity",
                    display_name="Review agent",
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence("openshell_manifest", "fixture://manifest", now),
                    attributes={
                        "provider": "nvidia_openshell",
                        "capture_complete": True,
                        "loss_signals": [],
                    },
                ),
                AssetAssertion(
                    asset=effective,
                    coverage_plane="openshell_effective_policy",
                    display_name="Review agent effective policy",
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence("openshell_policy", "fixture://effective", now),
                    attributes={
                        "provider": "nvidia_openshell",
                        "policy_role": "effective_policy",
                        "policy_sha256": "effective-digest",
                        "network_binaries": ["/usr/bin/curl"],
                        "network_destinations": [
                            {
                                "host": "api.github.com",
                                "port": 443,
                                "ports": [],
                                "protocol": "rest",
                                "enforcement": "enforce",
                                "access": "read-only",
                                "methods": [],
                                "credentialed": False,
                            }
                        ],
                    },
                ),
            ),
        ),
    )
    event = ActivityRecord(
        source_uid="openshell-event-1",
        category=ActivityCategory.DATA_ACCESS,
        activity_name="openshell.ocsf.4002.3",
        title="OpenShell HTTP Activity: Get",
        occurred_at=now,
        observed_at=now,
        outcome=ActivityOutcome.SUCCESS,
        provider="nvidia_openshell",
        session_uid="sandbox-1",
        evidence=Evidence("openshell_ocsf_jsonl", "fixture://events#line=1", now),
        entities=(
            ActivityEntity(
                role=ActivityEntityRole.WORKLOAD,
                external_uid="sandbox-1",
                display_name="Review agent",
                asset=workload,
                correlation=ActivityCorrelation.EXACT_IDENTIFIER,
                confidence=1.0,
            ),
        ),
        attributes={
            "action": "Allowed",
            "status": "Success",
            "disposition": "Allowed",
            "destination_domain": "uploads.example.net",
            "destination_port": 443,
            "process_name": "/usr/bin/curl",
            "http_method": "GET",
        },
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="denali.openshell.ocsf_activity",
            connection_id="openshell:gateway-1",
            run_id="openshell-activity-run",
            scope_key="gateway=gateway-1,sandbox=sandbox-1",
            collected_at=now,
            coverage=tuple(
                Coverage(plane, CoverageState.COMPLETE, scope)
                for plane in (
                    "openshell_ocsf_base",
                    "openshell_ocsf_process",
                    "openshell_ocsf_network",
                    "openshell_ocsf_http",
                    "openshell_ocsf_ssh",
                    "openshell_ocsf_policy_config",
                    "openshell_ocsf_lifecycle",
                )
            ),
            activities=(event,),
        ),
    )

    result = repo.evaluate_runtime_detections(tenant)
    rows = repo.list_runtime_detections(tenant)

    assert result["confirmed_detections"] == 1
    assert rows[0]["rule_uid"] == RUNTIME_POLICY_MISMATCH_RULE_UID
    assert rows[0]["activity_count"] == 1
    assert rows[0]["asset_count"] == 2
    detail = repo.get_runtime_detection(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert detail["activities"][0]["source_uid"] == "openshell-event-1"
    assert {asset["natural_key"] for asset in detail["assets"]} == {
        workload.natural_key,
        effective.natural_key,
    }


def test_consent_then_use_issue_persists_exact_detection_and_activity_evidence(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    application = AssetRef(
        AssetKind.AI_APPLICATION,
        "entra:tenant:application:claude-for-office",
    )
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="denali.entra_ai",
            connection_id="entra:tenant",
            run_id="entra-issue-inventory",
            scope_key="entra:tenant:enterprise-applications",
            collected_at=now,
            coverage=(
                Coverage(
                    "entra_ai_application_inventory",
                    CoverageState.COMPLETE,
                    "entra:tenant:enterprise-applications",
                ),
            ),
            assets=(
                AssetAssertion(
                    asset=application,
                    coverage_plane="entra_ai_application_inventory",
                    display_name="Claude for Office",
                    assertion_type=AssertionType.EXTERNALLY_VERIFIED,
                    confidence=1.0,
                    evidence=Evidence(
                        "microsoft_graph",
                        "graph://servicePrincipals/claude-for-office",
                        now,
                    ),
                    attributes={"delegated_scopes": ["Mail.ReadWrite"]},
                ),
            ),
        ),
    )

    application_entity = ActivityEntity(
        role=ActivityEntityRole.APPLICATION,
        external_uid=application.natural_key,
        display_name="Claude for Office",
        asset=application,
        correlation=ActivityCorrelation.EXACT_IDENTIFIER,
        confidence=1.0,
    )
    consent_actor = ActivityEntity(
        role=ActivityEntityRole.ACTOR,
        external_uid="admin@example.com",
        display_name="admin@example.com",
    )
    use_actor = ActivityEntity(
        role=ActivityEntityRole.ACTOR,
        external_uid="user@example.com",
        display_name="user@example.com",
    )
    consent = ActivityRecord(
        source_uid="claude-consent-change",
        category=ActivityCategory.ADMIN_CHANGE,
        activity_name="entra.auditLogs.directoryAudits",
        title="Consent changed for Claude for Office",
        occurred_at=now,
        observed_at=now,
        outcome=ActivityOutcome.SUCCESS,
        provider="Microsoft Entra",
        evidence=Evidence(
            "microsoft_graph_directory_audit",
            "graph://directoryAudits/claude-consent",
            now,
        ),
        trace_uid="claude-consent-correlation",
        entities=(consent_actor, application_entity),
        attributes={"activity_operation": "Add delegated permission grant"},
    )
    later_sign_in = ActivityRecord(
        source_uid="claude-sign-in-after-consent",
        category=ActivityCategory.AI_APP_SIGN_IN,
        activity_name="entra.auditLogs.signIns",
        title="Claude for Office sign-in succeeded",
        occurred_at=now + timedelta(hours=1),
        observed_at=now + timedelta(hours=1),
        outcome=ActivityOutcome.SUCCESS,
        provider="Microsoft Entra",
        evidence=Evidence(
            "microsoft_graph_signin",
            "graph://signIns/claude-after-consent",
            now + timedelta(hours=1),
        ),
        entities=(use_actor, application_entity),
    )
    repo.ingest_activity(
        tenant,
        ActivityBatch(
            connector_id="denali.entra_ai",
            connection_id="entra:tenant",
            run_id="entra-issue-activity",
            scope_key="entra:tenant:activity",
            collected_at=now + timedelta(hours=1),
            coverage=(
                Coverage("entra_ai_signins", CoverageState.COMPLETE, "entra:tenant:signins"),
                Coverage(
                    "entra_ai_directory_audits",
                    CoverageState.COMPLETE,
                    "entra:tenant:directory-audits",
                ),
            ),
            activities=(consent, later_sign_in),
        ),
    )

    assert repo.evaluate_runtime_detections(tenant)["confirmed_detections"] == 1
    result = repo.evaluate_issues(tenant)
    assert result["confirmed_issues"] == 1

    rows = repo.list_issues(tenant)
    assert len(rows) == 1
    assert rows[0]["rule_uid"] == "DENALI-ISSUE-SHADOW-AI-CONSENT-USE-001"
    assert rows[0]["detection_count"] == 1
    assert rows[0]["activity_count"] == 1
    assert rows[0]["asset_count"] == 1
    assert rows[0]["finding_count"] == 0

    detail = repo.get_issue(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert detail["path_edges"] == []
    assert detail["detections"][0]["role"] == "high_impact_consent"
    assert detail["activities"][0]["role"] == "subsequent_successful_sign_in"
    assert detail["activities"][0]["actors"][0]["display_name"] == "user@example.com"
    assert detail["attributes"]["high_impact_scopes"] == ["Mail.ReadWrite"]


def test_deployment_targets_accept_provider_neutral_identity(repository, tmp_path: Path) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    workload = AssetRef(
        AssetKind.AI_WORKLOAD,
        "//run.googleapis.com/projects/denali-test/locations/us-central1/services/denali-ai",
    )
    evidence = Evidence(
        "gcp_control_plane",
        "gcp://run/denali-test/us-central1/denali-ai",
        now,
    )
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="fixture.gcp_run",
            connection_id="gcp:denali-test",
            run_id="gcp-run",
            scope_key="gcp:denali-test:us-central1",
            collected_at=now,
            coverage=(
                Coverage(
                    "gcp_run_inventory",
                    CoverageState.COMPLETE,
                    "gcp:denali-test:us-central1",
                ),
            ),
            assets=(
                AssetAssertion(
                    asset=workload,
                    coverage_plane="gcp_run_inventory",
                    display_name="denali-ai",
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=evidence,
                    attributes={
                        "provider": "gcp",
                        "service": "cloud_run",
                        "runtime_kind": "container_service",
                        "deployment_identifiers": {
                            "project": ["denali-test"],
                            "project_number": ["123456789012"],
                            "location": ["us-central1"],
                            "service_name": ["denali-ai"],
                        },
                    },
                ),
            ),
        ),
    )

    [target] = repo.deployment_targets(tenant)
    assert target["natural_key"] == workload.natural_key
    assert target["identity"] == {
        "provider": "gcp",
        "runtime_kind": "container_service",
        "identifiers": [
            {"name": "project", "value": "denali-test", "comparison": "exact"},
            {"name": "location", "value": "us-central1", "comparison": "exact"},
            {"name": "service_name", "value": "denali-ai", "comparison": "exact"},
            {
                "name": "project_number",
                "value": "123456789012",
                "comparison": "exact",
            },
        ],
    }

    (tmp_path / "service.yaml").write_text(
        """
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: denali-ai
  namespace: '123456789012'
  labels:
    cloud.googleapis.com/location: us-central1
"""
    )
    targets = tuple(DeploymentTarget.from_record(item) for item in repo.deployment_targets(tenant))
    correlated = CodeToCloudConnector(
        tmp_path,
        targets=targets,
        repository_name="github.com/example/denali-gcp",
    ).collect()
    repo.ingest(tenant, correlated)

    [deployment] = repo.code_to_cloud_deployments(tenant)
    assert repo.code_to_cloud_deployments(tenant, limit=1) == [deployment]
    assert repo.code_to_cloud_deployments(tenant, limit=1, offset=1) == []
    assert deployment["repository_natural_key"] == "github.com/example/denali-gcp"
    assert deployment["workload_natural_key"] == workload.natural_key
    assert deployment["workload_attributes"]["provider"] == "gcp"
    assert deployment["evidence"]["payload"]["match_basis"] == [
        "literal_gcp_project_number",
        "literal_gcp_location",
        "literal_cloud_run_service_name",
    ]


def test_code_to_cloud_query_preserves_proven_runtime_context(repository, tmp_path: Path) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    workload = AssetRef(
        AssetKind.AI_WORKLOAD,
        "arn:aws:lambda:ap-south-1:123456789012:function:anna-agent",
    )
    model = AssetRef(AssetKind.AI_MODEL, "aws:bedrock:model:claude")
    identity = AssetRef(
        AssetKind.IDENTITY,
        "arn:aws:iam::123456789012:role/anna-agent-role",
    )
    evidence = Evidence("aws_control_plane", "aws://fixture/anna-agent", now)
    observed = InventoryBatch(
        connector_id="denali.aws_stack",
        connection_id="aws:123456789012",
        run_id="aws-run",
        scope_key="aws:123456789012:stack:Anna",
        collected_at=now,
        coverage=(
            Coverage("aws_stack_inventory", CoverageState.COMPLETE, "stack:Anna"),
            Coverage("aws_stack_relationships", CoverageState.COMPLETE, "stack:Anna"),
        ),
        assets=(
            AssetAssertion(
                asset=workload,
                coverage_plane="aws_stack_inventory",
                display_name="anna-agent",
                assertion_type=AssertionType.OBSERVED,
                confidence=1.0,
                evidence=evidence,
                attributes={
                    "provider": "aws",
                    "service": "lambda",
                    "runtime_kind": "serverless_function",
                    "logical_id": "AgentFnC1FD126F",
                    "deployment_identifiers": {
                        "cloudformation_logical_id": ["AgentFnC1FD126F"],
                        "function_name": ["anna-agent"],
                    },
                    "account_id": "123456789012",
                    "region": "ap-south-1",
                    "deployment_artifact": {
                        "kind": "container_image",
                        "image": "registry.example/anna@sha256:fixture",
                    },
                },
            ),
            AssetAssertion(
                asset=model,
                coverage_plane="aws_stack_inventory",
                display_name="Claude",
                assertion_type=AssertionType.OBSERVED,
                confidence=1.0,
                evidence=evidence,
            ),
            AssetAssertion(
                asset=identity,
                coverage_plane="aws_stack_inventory",
                display_name="anna-agent-role",
                assertion_type=AssertionType.OBSERVED,
                confidence=1.0,
                evidence=evidence,
            ),
        ),
        relationships=(
            RelationshipAssertion(
                source=workload,
                target=model,
                coverage_plane="aws_stack_relationships",
                kind=RelationshipKind.USES,
                assertion_type=AssertionType.OBSERVED,
                confidence=1.0,
                evidence=evidence,
            ),
            RelationshipAssertion(
                source=workload,
                target=identity,
                coverage_plane="aws_stack_relationships",
                kind=RelationshipKind.RUNS_AS,
                assertion_type=AssertionType.OBSERVED,
                confidence=1.0,
                evidence=evidence,
            ),
        ),
    )
    repo.ingest(tenant, observed)
    targets = tuple(DeploymentTarget.from_record(item) for item in repo.deployment_targets(tenant))
    assert [item.natural_key for item in targets] == [workload.natural_key]

    (tmp_path / "stack.ts").write_text(
        """
new nodejs.NodejsFunction(this, 'AgentFn', {
  functionName: 'anna-agent',
  entry: 'src/handler.ts',
});
"""
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "handler.ts").write_text(
        "import { ConverseCommand } from '@aws-sdk/client-bedrock-runtime';\n"
        "new ConverseCommand({ modelId: 'model' });\n"
    )
    (tmp_path / "src" / "other.ts").write_text(
        "import { InvokeModelCommand } from '@aws-sdk/client-bedrock-runtime';\n"
        "new InvokeModelCommand({ modelId: 'other' });\n"
    )
    posture = RepositoryPostureConnector(
        tmp_path,
        repository_name="github.com/example/anna",
    ).collect()
    repo.ingest_findings(tenant, posture)
    correlated = CodeToCloudConnector(
        tmp_path,
        targets=targets,
        repository_name="github.com/example/anna",
    ).collect()
    repo.ingest(tenant, correlated)

    observations = repo.code_to_cloud_observations(tenant)
    assert len(observations) == 1
    assert repo.code_to_cloud_observations(tenant, limit=1) == observations
    assert repo.code_to_cloud_observations(tenant, limit=1, offset=1) == []
    assert observations[0]["repository_natural_key"] == "github.com/example/anna"
    assert observations[0]["source_state"] is None
    assert observations[0]["analysis_state"] == "complete"
    assert observations[0]["correlation_summary"] == {
        "declarations": 1,
        "proven": 1,
        "ambiguous": 0,
        "unmatched": 0,
        "targets_evaluated": 1,
    }
    assert observations[0]["correlation_candidates"][0]["status"] == "proven"

    scan_time = now + timedelta(minutes=1)
    component = SoftwareComponentAssertion(
        identity=ComponentIdentity(
            target=workload,
            name="boto3",
            version="1.34.0",
            ecosystem="python",
            package_type="python",
            purl="pkg:pypi/boto3@1.34.0",
            location="/var/task/boto3",
        ),
        coverage_plane="software_components",
        scope=ComponentScope.INSTALLED,
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("syft", "file:///anna.syft.json#artifact=0", scan_time),
    )
    scan_scope = workload.canonical_key
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="denali.syft",
            connection_id=f"syft:{scan_scope}",
            run_id="syft-anna-1",
            scope_key=scan_scope,
            collected_at=scan_time,
            coverage=(Coverage("software_components", CoverageState.COMPLETE, scan_scope),),
            assets=(component.asset_assertion(),),
            relationships=(component.containment_assertion(),),
        ),
    )
    vulnerability = VulnerabilityAssertion(
        source_uid="grype:CVE-2026-0001:boto3",
        vulnerability_id="CVE-2026-0001",
        component=component.identity.asset_ref,
        target=workload,
        title="Fixture boto3 vulnerability",
        severity=FindingSeverity.HIGH,
        state=FindingState.OPEN,
        observed_at=scan_time,
        evidence=Evidence("grype", "file:///anna.grype.json#match=0", scan_time),
        match_method=VulnerabilityMatchMethod.EXACT_DIRECT,
        match_confidence=1.0,
        cvss_score=8.1,
        fix_state=VulnerabilityFixState.FIXED,
        fixed_versions=("1.34.1",),
    )
    repo.ingest_vulnerabilities(
        tenant,
        VulnerabilityBatch(
            connector_id="denali.grype",
            connection_id=f"grype:{scan_scope}",
            run_id="grype-anna-1",
            scope_key=scan_scope,
            collected_at=scan_time,
            coverage=(Coverage("vulnerabilities", CoverageState.COMPLETE, scan_scope),),
            vulnerabilities=(vulnerability,),
            scan_subject=VulnerabilityScanSubject(
                target=workload,
                artifact_kind="container_image",
                artifact_locator="registry.example/anna@sha256:fixture",
                evidence=Evidence(
                    "grype_scan_subject",
                    "file:///anna.grype.json#source",
                    scan_time,
                ),
            ),
            authoritative=True,
        ),
    )

    deployments = repo.code_to_cloud_deployments(tenant)

    assert len(deployments) == 1
    assert deployments[0]["repository_natural_key"] == "github.com/example/anna"
    assert deployments[0]["workload_natural_key"] == workload.natural_key
    assert deployments[0]["models"][0]["natural_key"] == model.natural_key
    assert deployments[0]["identity"]["natural_key"] == identity.natural_key
    assert [item["applicability"] for item in deployments[0]["code_findings"]] == [
        "artifact_included",
        "repository_only",
    ]
    included = deployments[0]["code_findings"][0]
    assert included["source_path"] == "src/handler.ts"
    assert included["import_chain"] == ["src/handler.ts"]
    assert deployments[0]["vulnerability_coverage"]["state"] == "complete"
    assert deployments[0]["vulnerability_coverage"]["artifact_identity_status"] == "matched"
    assert deployments[0]["vulnerability_coverage"]["artifact_identity_method"] == "exact_locator"
    assert deployments[0]["artifact_vulnerability_count"] == 1
    assert deployments[0]["artifact_vulnerability_id_count"] == 1
    assert len(deployments[0]["artifact_vulnerabilities"]) == 1
    artifact_vulnerability = deployments[0]["artifact_vulnerabilities"][0]
    assert artifact_vulnerability["vulnerability_id"] == "CVE-2026-0001"
    assert artifact_vulnerability["component_name"] == "boto3 1.34.0"
    assert artifact_vulnerability["component_purl"] == "pkg:pypi/boto3@1.34.0"
    assert artifact_vulnerability["source_count"] == 1

    mismatch_time = scan_time + timedelta(minutes=1)
    repo.ingest_vulnerabilities(
        tenant,
        VulnerabilityBatch(
            connector_id="denali.grype",
            connection_id=f"grype:{scan_scope}",
            run_id="grype-anna-mismatched",
            scope_key=scan_scope,
            collected_at=mismatch_time,
            coverage=(Coverage("vulnerabilities", CoverageState.PARTIAL, scan_scope),),
            vulnerabilities=(
                replace(
                    vulnerability,
                    observed_at=mismatch_time,
                    evidence=Evidence(
                        "grype",
                        "file:///other.grype.json#match=0",
                        mismatch_time,
                    ),
                ),
            ),
            scan_subject=VulnerabilityScanSubject(
                target=workload,
                artifact_kind="container_image",
                artifact_locator="registry.example/other@sha256:not-deployed",
                evidence=Evidence(
                    "grype_scan_subject",
                    "file:///other.grype.json#source",
                    mismatch_time,
                ),
            ),
        ),
    )

    mismatched = repo.code_to_cloud_deployments(tenant)[0]
    assert mismatched["vulnerability_coverage"]["state"] == "partial"
    assert mismatched["vulnerability_coverage"]["artifact_identity_status"] == "not_matched"
    assert mismatched["artifact_vulnerability_count"] == 0
    assert mismatched["artifact_vulnerability_id_count"] == 0
    assert mismatched["artifact_vulnerabilities"] == []


def test_complete_empty_snapshot_withdraws_but_partial_does_not(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    first = assertion("agent-one", now)
    repo.ingest(
        tenant,
        inventory_batch(run_id="run-1", state=CoverageState.COMPLETE, assets=(first,), at=now),
    )

    partial = repo.ingest(
        tenant,
        inventory_batch(
            run_id="run-2",
            state=CoverageState.PARTIAL,
            assets=(),
            at=now + timedelta(minutes=1),
        ),
    )
    assert partial["withdrawn_assets"] == 0
    assert repo.summary(tenant)["total"] == 1

    complete = repo.ingest(
        tenant,
        inventory_batch(
            run_id="run-3",
            state=CoverageState.COMPLETE,
            assets=(),
            at=now + timedelta(minutes=2),
        ),
    )
    assert complete["withdrawn_assets"] == 1
    assert repo.summary(tenant)["total"] == 0


def test_asset_listing_filters_and_counts_inventory_categories(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    assets = (
        assertion("anna-agent", now),
        AssetAssertion(
            asset=AssetRef(AssetKind.CODE_REPOSITORY, "repo:eiger"),
            coverage_plane="agents",
            display_name="Eiger repository",
            assertion_type=AssertionType.DECLARED,
            confidence=1.0,
            evidence=Evidence("fixture", "fixture://repo/eiger", now),
        ),
        AssetAssertion(
            asset=AssetRef(AssetKind.SOFTWARE_COMPONENT, "component:boto3"),
            coverage_plane="agents",
            display_name="boto3 1.34.0",
            assertion_type=AssertionType.OBSERVED,
            confidence=1.0,
            evidence=Evidence("fixture", "fixture://component/boto3", now),
        ),
    )
    repo.ingest(
        tenant,
        inventory_batch(
            run_id="categorized-assets",
            state=CoverageState.COMPLETE,
            assets=assets,
            at=now,
        ),
    )

    ai_rows = repo.list_assets(tenant, kinds=("ai_agent",))
    assert [row["natural_key"] for row in ai_rows] == ["anna-agent"]
    assert repo.count_assets(tenant, kinds=("ai_agent",)) == 1
    assert repo.count_assets(tenant, kinds=("software_component",), search="BOTO3") == 1
    assert repo.count_assets(tenant, kinds=("software_component",), search="missing") == 0
    assert repo.count_assets(tenant, governance="unreviewed") == 3


def test_one_source_cannot_withdraw_another_sources_asset(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    shared = assertion("shared-agent", now)
    repo.ingest(
        tenant,
        inventory_batch(
            run_id="fixture-run", state=CoverageState.COMPLETE, assets=(shared,), at=now
        ),
    )
    second_source = InventoryBatch(
        connector_id="other-source",
        connection_id="other-connection",
        run_id="other-run",
        scope_key="fixture-scope",
        collected_at=now,
        coverage=(Coverage("agents", CoverageState.COMPLETE, "fixture-scope"),),
        assets=(shared,),
    )
    repo.ingest(tenant, second_source)

    repo.ingest(
        tenant,
        inventory_batch(
            run_id="fixture-empty",
            state=CoverageState.COMPLETE,
            assets=(),
            at=now + timedelta(minutes=1),
        ),
    )
    assert repo.summary(tenant)["total"] == 1
    detail = repo.get_asset(tenant, str(repo.list_assets(tenant)[0]["id"]))
    assert detail is not None
    active = [row for row in detail["assertions"] if row["withdrawn_at"] is None]
    assert {row["connector_id"] for row in active} == {"other-source"}


def test_findings_do_not_mint_assets_and_partial_absence_does_not_resolve(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    finding = finding_assertion(now)
    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-1",
            at=now,
            state=CoverageState.COMPLETE,
            findings=(finding,),
        ),
    )

    assert repo.summary(tenant)["total"] == 0
    rows = repo.list_findings(tenant)
    assert len(rows) == 1
    assert rows[0]["state"] == "open"
    detail = repo.get_finding(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert detail["resources"][0]["uid"].endswith("guardrail/gr-1")
    assert detail["compliance"] == {"OWASP-LLM": ["LLM01"]}

    result = repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-partial",
            at=now + timedelta(minutes=1),
            state=CoverageState.PARTIAL,
            findings=(),
            authoritative=True,
        ),
    )
    assert result["resolved_missing"] == 0
    assert repo.list_findings(tenant)[0]["state"] == "open"


def test_authoritative_absence_and_explicit_pass_resolve_findings(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-open",
            at=now,
            state=CoverageState.COMPLETE,
            findings=(finding_assertion(now),),
        ),
    )

    absent = repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-empty",
            at=now + timedelta(minutes=1),
            state=CoverageState.COMPLETE,
            findings=(),
            authoritative=True,
        ),
    )
    assert absent["resolved_missing"] == 1
    assert repo.list_findings(tenant)[0]["resolution_reason"] == (
        "absent_from_authoritative_snapshot"
    )

    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-reopen",
            at=now + timedelta(minutes=2),
            state=CoverageState.COMPLETE,
            findings=(finding_assertion(now + timedelta(minutes=2)),),
        ),
    )
    passed = finding_assertion(
        now + timedelta(minutes=3),
        state=FindingState.RESOLVED,
        result=EvaluationResult.PASS,
    )
    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="finding-run-pass",
            at=now + timedelta(minutes=3),
            state=CoverageState.COMPLETE,
            findings=(passed,),
        ),
    )
    rows = repo.list_findings(tenant)
    assert rows[0]["state"] == "resolved"
    assert rows[0]["resolution_reason"] == "source_status"
    detail = repo.get_finding(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert len(detail["observations"]) == 3


def test_pass_without_a_prior_failure_does_not_create_finding_noise(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    passed = finding_assertion(
        now,
        state=FindingState.RESOLVED,
        result=EvaluationResult.PASS,
    )

    result = repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="pass-only-run",
            at=now,
            state=CoverageState.COMPLETE,
            findings=(passed,),
        ),
    )

    assert result == {"findings": 0, "resolved_missing": 0}


def test_vulnerability_sources_deduplicate_and_resolve_independently(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    repo.ingest(tenant, software_inventory_batch(now, run_id="syft-run-1"))

    grype = vulnerability_assertion(now, source_uid="grype:CVE-2023-6020:ray", source="grype")
    repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.grype",
            run_id="grype-run-1",
            observed_at=now,
            vulnerabilities=(grype,),
        ),
    )
    later = now + timedelta(minutes=1)
    trivy = replace(
        grype,
        source_uid="trivy:CVE-2023-6020:ray",
        observed_at=later,
        evidence=Evidence("trivy", "file:///trivy.json#match=0", later),
        match_method=VulnerabilityMatchMethod.ECOSYSTEM,
        match_confidence=0.95,
    )
    repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.trivy",
            run_id="trivy-run-1",
            observed_at=later,
            vulnerabilities=(trivy,),
        ),
    )

    rows = repo.list_vulnerabilities(tenant)
    assert len(rows) == 1
    assert rows[0]["source_count"] == 2
    assert rows[0]["component_correlated"] is True
    assert rows[0]["target_correlated"] is True
    detail = repo.get_vulnerability(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert {row["connector_id"] for row in detail["observations"]} == {
        "denali.grype",
        "denali.trivy",
    }

    grype_empty_at = later + timedelta(minutes=1)
    repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.grype",
            run_id="grype-run-2",
            observed_at=grype_empty_at,
            vulnerabilities=(),
            authoritative=True,
        ),
    )
    assert repo.list_vulnerabilities(tenant)[0]["state"] == "open"
    assert repo.list_vulnerabilities(tenant)[0]["source_count"] == 1

    trivy_empty_at = grype_empty_at + timedelta(minutes=1)
    result = repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.trivy",
            run_id="trivy-run-2",
            observed_at=trivy_empty_at,
            vulnerabilities=(),
            authoritative=True,
        ),
    )
    assert result["resolved_missing"] == 1
    assert repo.list_vulnerabilities(tenant)[0]["state"] == "resolved"


def test_vulnerability_references_correlate_when_inventory_arrives_later(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    item = vulnerability_assertion(now, source_uid="grype:CVE-2023-6020:ray", source="grype")
    repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.grype",
            run_id="grype-first",
            observed_at=now,
            vulnerabilities=(item,),
        ),
    )
    before = repo.list_vulnerabilities(tenant)[0]
    assert before["component_correlated"] is False
    assert before["target_correlated"] is False

    repo.ingest(
        tenant,
        software_inventory_batch(now + timedelta(minutes=1), run_id="syft-later"),
    )
    after = repo.list_vulnerabilities(tenant)[0]
    assert after["component_correlated"] is True
    assert after["target_correlated"] is True
    assert repo.finding_summary(tenant)["total"] == 0


def test_vulnerability_component_correlates_across_bounded_purl_qualifier_drift(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    target = AssetRef(AssetKind.AI_WORKLOAD, "fixture-debian-workload")
    syft_component = SoftwareComponentAssertion(
        identity=ComponentIdentity(
            target=target,
            name="perl-base",
            version="5.36.0-7+deb12u3",
            ecosystem="deb",
            package_type="deb",
            purl=(
                "pkg:deb/debian/perl-base@5.36.0-7%2Bdeb12u3"
                "?arch=amd64&distro=debian-12&upstream=perl"
            ),
            location="/var/lib/dpkg/status",
        ),
        coverage_plane="software_components",
        scope=ComponentScope.INSTALLED,
        assertion_type=AssertionType.OBSERVED,
        confidence=1.0,
        evidence=Evidence("syft", "file:///syft.json#artifact=perl-base", now),
        attributes={"syft": {"artifact_ids": ["artifact-perl-base"]}},
    )
    repo.ingest(
        tenant,
        InventoryBatch(
            connector_id="denali.syft",
            connection_id="syft-debian",
            run_id="syft-debian-1",
            scope_key=target.canonical_key,
            collected_at=now,
            coverage=(
                Coverage(
                    "software_components",
                    CoverageState.COMPLETE,
                    target.canonical_key,
                ),
            ),
            assets=(syft_component.asset_assertion(),),
            relationships=(syft_component.containment_assertion(),),
        ),
    )

    grype_identity = ComponentIdentity(
        target=target,
        name="perl-base",
        version="5.36.0-7+deb12u3",
        ecosystem="deb",
        package_type="deb",
        purl=(
            "pkg:deb/debian/perl-base@5.36.0-7%2Bdeb12u3"
            "?arch=amd64&distro=debian-12.15&upstream=perl"
        ),
        location="/var/lib/dpkg/status",
    )
    vulnerability = VulnerabilityAssertion(
        source_uid="grype:CVE-2026-12087:perl-base",
        vulnerability_id="CVE-2026-12087",
        component=grype_identity.asset_ref,
        target=target,
        title="Perl Socket out-of-bounds heap read",
        severity=FindingSeverity.CRITICAL,
        state=FindingState.OPEN,
        observed_at=now,
        evidence=Evidence(
            "grype_json",
            "file:///grype.json#match=0",
            now,
            payload={
                "artifact_id": "artifact-perl-base",
                "location": "/var/lib/dpkg/status",
            },
        ),
        match_method=VulnerabilityMatchMethod.EXACT_INDIRECT,
        match_confidence=0.95,
        attributes={
            "component": {
                "artifact_id": "artifact-perl-base",
                "name": "perl-base",
                "version": "5.36.0-7+deb12u3",
                "ecosystem": "deb",
                "package_type": "deb",
                "purl": grype_identity.purl,
                "location": "/var/lib/dpkg/status",
            }
        },
    )
    repo.ingest_vulnerabilities(
        tenant,
        vulnerability_batch(
            connector_id="denali.grype",
            run_id="grype-debian-1",
            observed_at=now,
            vulnerabilities=(vulnerability,),
        ),
    )

    row = repo.list_vulnerabilities(tenant)[0]
    assert row["component_correlated"] is True
    assert row["component_name"] == "perl-base 5.36.0-7+deb12u3"
    assert row["component_natural_key"] == grype_identity.natural_key
    detail = repo.get_vulnerability(tenant, str(row["id"]))
    assert detail is not None
    component_asset = next(
        item
        for item in repo.list_assets(tenant, kind="software_component")
        if item["natural_key"] == syft_component.identity.natural_key
    )
    assert detail["component"]["asset_id"] == component_asset["id"]


def test_reobservation_time_does_not_look_like_a_semantic_finding_change(repository) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="stable-run-1",
            at=now,
            state=CoverageState.COMPLETE,
            findings=(finding_assertion(now),),
        ),
    )
    first_changed_at = repo.list_findings(tenant)[0]["last_changed_at"]

    later = now + timedelta(minutes=5)
    repo.ingest_findings(
        tenant,
        findings_batch(
            run_id="stable-run-2",
            at=later,
            state=CoverageState.COMPLETE,
            findings=(finding_assertion(later),),
        ),
    )

    assert repo.list_findings(tenant)[0]["last_changed_at"] == first_changed_at


def test_issue_projection_requires_graph_evidence_and_tracks_finding_resolution(
    repository,
) -> None:
    tenant, repo = repository
    now = datetime.now(UTC)
    repo.ingest(tenant, demo_batch(now))
    original_findings = demo_findings_batch(now)
    repo.ingest_findings(tenant, original_findings)

    result = repo.evaluate_issues(tenant)
    assert result == {
        "confirmed_issues": 1,
        "evaluation_state": "complete",
        "incomplete_candidates": 0,
        "ambiguous_resource_references": 0,
    }
    rows = repo.list_issues(tenant)
    assert len(rows) == 1
    assert rows[0]["finding_count"] == 2
    assert rows[0]["asset_count"] == 4
    detail = repo.get_issue(tenant, str(rows[0]["id"]))
    assert detail is not None
    assert [edge["kind"] for edge in detail["path_edges"]] == [
        "runs_as",
        "can_invoke",
        "can_write",
    ]
    assert all(edge["category"] == "capability" for edge in detail["path_edges"])

    later = now + timedelta(minutes=1)
    resolved_identity = replace(
        original_findings.findings[0],
        state=FindingState.RESOLVED,
        evaluation_result=EvaluationResult.PASS,
        observed_at=later,
        evidence=replace(original_findings.findings[0].evidence, observed_at=later),
    )
    updated = replace(
        demo_findings_batch(later),
        findings=(resolved_identity, *demo_findings_batch(later).findings[1:]),
    )
    repo.ingest_findings(tenant, updated)
    repo.evaluate_issues(tenant)

    resolved = repo.list_issues(tenant)[0]
    assert resolved["state"] == "resolved"
    assert resolved["resolution_reason"] == "contributing_finding_inactive"
