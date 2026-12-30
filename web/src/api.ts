import { sendAccessRequest } from "./accessRequest.ts";
import type {
  Asset,
  AssetDetail,
  AssetPage,
  AwsConnectionCreate,
  AwsSelectedResource,
  AwsCloudFormationLaunch,
  AzureConnectionCreate,
  AzureReposConnectionCreate,
  AzureReposSetupLaunch,
  AzureSetupLaunch,
  EntraConnectionCreate,
  EntraSetupLaunch,
  GcpConnectionCreate,
  GcpSetupLaunch,
  GitHubConnectionCreate,
  GitHubSetupLaunch,
  GoogleWorkspaceConnectionCreate,
  Connection,
  Coverage,
  CodeToCloudDeployment,
  CodeToCloudObservation,
  Finding,
  FindingDetail,
  FindingSummary,
  Issue,
  IssueDetail,
  IssueEvaluation,
  IssueSummary,
  RuntimeActivity,
  RuntimeActivityDetail,
  RuntimeActivitySummary,
  RuntimeSessionDetail,
  RuntimeSessionSummary,
  RuntimeDetection,
  RuntimeDetectionDetail,
  RuntimeDetectionEvaluation,
  RuntimeDetectionSummary,
  BehavioralRuntimeEvaluation,
  BehavioralRuntimeJob,
  BehavioralRuntimeStatus,
  RuntimeInvestigation,
  RuntimeInvestigationDetail,
  RuntimeInvestigationSummary,
  InvestigationPriority,
  InvestigationStatus,
  RuntimeResponseRequest,
  Summary,
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityImportJob,
  VulnerabilitySummary,
} from "./types";

const API_BASE = "/api";

export type DenaliContext = {
  tenant_id: string;
  organization_id: string | null;
  role: "admin" | "member";
  can_write: boolean;
};

export type ConnectionCatalogItem = {
  provider: Connection["provider"];
  label: string;
  onboarding_path: "shared" | "native" | "unavailable";
  shared_enabled: boolean;
  native_available: boolean;
  supported_scopes: string[];
  supported_coverage_modes?: string[];
  parity_gaps: string[];
  reason: string | null;
  reason_code: string | null;
};

export type ConnectionCatalog = { items: ConnectionCatalogItem[]; platform_only: boolean; platform_only_blockers: string[] };

export type ConnectionOnboardingWorkflow = {
  id: string;
  connection_id?: string | null;
  platform_connection_id?: string | null;
  provider: Connection["provider"];
  management_source: string;
  stage: string;
  status: string;
  expires_at: string;
  created_at: string;
  updated_at: string;
  error_code: string | null;
};

export type ConnectionJobStatus = {
  job_id: string;
  connection_id: string;
  job_type: "validation" | "collection";
  collection_kind: string | null;
  state: "queued" | "running" | "succeeded" | "failed";
  attempt_count: number;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error_code: "job_failed" | null;
};

export type OrganizationRole = "org:member" | "org:admin";

export type BulkInviteResult = {
  sent: number;
  failed: number;
  results: Array<{
    email: string;
    status: "sent" | "failed";
    invitation_id?: string;
    error?: string;
  }>;
};

export type CreatedOrganizationUser = {
  user_id: string;
  email: string;
  role: OrganizationRole;
};

export type RuntimeEvidenceSourceContract = "agent_beacon" | "openshell" | "otlp_genai" | "runtime_sensor";
export type RuntimeEvidenceEnrollmentSourceContract =
  | "agent_beacon"
  | "openshell"
  | "otlp_genai"
  | "runtime_sensor";

export type RuntimeEvidenceSensor = {
  id: string;
  display_name: string;
  environment: string;
  source_contract: RuntimeEvidenceSourceContract;
  workload_asset_id: string | null;
  expected_cadence_seconds: number;
  epoch: number;
  lifecycle_state: "active" | "disabled" | "deleted";
  key_version: number | null;
  public_key_fingerprint: string | null;
  auth_failure_count: number;
  schema_rejection_count: number;
  accepted_count: number;
  duplicate_count: number;
  contradiction_count: number;
  loss_count: number;
  last_accepted_at: string | null;
  last_normalized_at: string | null;
};

export type RuntimeSensorHealth = {
  as_of: string;
  summary: {
    expected: number;
    enrolled: number;
    pending_enrollment: number;
    reporting: number;
    fresh: number;
    stale: number;
    silent: number;
    disabled: number;
    deleted: number;
    source_degraded: number;
    pipeline_incomplete: number;
    truncated: boolean;
    coverage: Record<"complete" | "partial" | "unknown" | "not_supported" | "failed", number>;
  };
  items: RuntimeSensorHealthItem[];
  pending_enrollments: RuntimeSensorExpectedEnrollment[];
  truncated: {
    sensors: boolean;
    pending_enrollments: boolean;
  };
};

export type RuntimeSensorHealthItem = {
  id: string;
  display_name: string;
  environment: string;
  source_contract: RuntimeEvidenceSourceContract;
  workload_asset_id: string | null;
  epoch: number;
  lifecycle_state: "active" | "disabled" | "deleted";
  expected: boolean;
  enrolled: true;
  expected_cadence_seconds: number;
  freshness_window_seconds: number;
  freshness_deadline_at: string | null;
  reporting_state: "fresh" | "stale" | "silent" | "disabled" | "deleted";
  source_health_state: "healthy" | "degraded" | "unsupported" | "stale" | "silent" | "disabled" | "deleted";
  coverage_state: "complete" | "partial" | "unknown" | "not_supported" | "failed";
  coverage_reasons: string[];
  last_initiated_at: string | null;
  last_accepted_at: string | null;
  last_normalized_at: string | null;
  continuity: {
    state: "complete" | "incomplete";
    highest_contiguous_sequence: number;
    highest_accepted_sequence: number;
    unresolved_gap_count: number;
    unresolved_sequence_count: number;
    accepted_count: number;
    duplicate_count: number;
    contradiction_count: number;
    loss_count: number;
    clock_skew_count: number;
    last_loss_at: string | null;
    last_duplicate_at: string | null;
    last_contradiction_at: string | null;
    last_clock_skew_at: string | null;
  };
  schema: {
    state: "supported" | "unsupported";
    requested_version: string | null;
    resolved_version: string | null;
    rejection_count: number;
    last_rejection_at: string | null;
    last_unsupported_version: string | null;
  };
  otlp?: {
    applicable: boolean;
    projection_present: boolean;
    rejection_count: number;
    last_rejection_at?: string | null;
    last_rejection_code?: string | null;
    profile_schema?: "denali.otlp_genai.metadata.v1" | null;
    signal?: "traces" | "logs" | null;
    record_count?: number | null;
    redacted_attribute_count?: number | null;
    redacted_families?: string[] | null;
    unmapped_attribute_count?: number | null;
    upstream_dropped_attributes_count?: number | null;
    upstream_dropped_events_count?: number | null;
    upstream_dropped_links_count?: number | null;
  };
  authentication: {
    state: "healthy" | "informational" | "failed";
    failure_count: number;
    last_failure_at: string | null;
    last_failure_code: string | null;
    tamper_suspected: boolean;
  };
  pipeline: {
    state: "no_evidence" | "normalization_missing" | "normalization_queued" | "normalizing" | "normalization_failed" | "normalization_unsupported" | "normalization_coverage_unknown" | "otlp_projection_missing" | "evaluation_missing" | "evaluation_queued" | "evaluating" | "evaluation_failed" | "behavior_queued" | "reasoning" | "behavior_failed" | "partial" | "complete";
    latest_receipt_id: string | null;
    latest_evidence_accepted_at: string | null;
    normalization_job_id: string | null;
    normalization_state: string | null;
    normalization_error_code: string | null;
    normalization_coverage_state?: string | null;
    normalization_completed_at: string | null;
    normalization_lag_seconds: number | null;
    evaluation_job_id: string | null;
    evaluation_state: string | null;
    evaluation_coverage_state: string | null;
    evaluation_error_code: string | null;
    evaluation_completed_at: string | null;
    evaluation_lag_seconds: number | null;
    behavior_state: string;
    source_observed_started_at: string | null;
    source_observed_ended_at: string | null;
  };
};

export type RuntimeSensorExpectedEnrollment = {
  id: string;
  display_name: string;
  environment: string;
  source_contract: RuntimeEvidenceSourceContract;
  workload_asset_id: string | null;
  expected_cadence_seconds: number;
  state: "pending" | "expired";
  expected: boolean;
  enrolled: false;
  created_at: string;
  expires_at: string;
};

export type RuntimeSensorEnrollment = {
  id: string;
  display_name: string;
  environment: string;
  source_contract: RuntimeEvidenceEnrollmentSourceContract;
  workload_asset_id: string | null;
  expected_cadence_seconds: number;
  state: "pending";
  expires_at: string;
  enrollment_token: string;
};

export type RuntimeSensorKey = {
  rotation_id: string;
  key_id: string;
  key_version: number;
  algorithm: "ed25519";
  public_key_fingerprint: string;
  state: "active";
  replayed: boolean;
};

export type SharedAwsConnection = {
  id: string;
  connection_kind: "shared_aws" | "legacy_metadata";
  provider: "aws";
  partition: string;
  deployment_region?: string;
  coverage_mode?: "selected" | "automatic" | "selected-resource";
  selected_resource?: AwsSelectedResource;
  regions?: string[];
  external_account_id: string;
  availability: string;
  validated_scopes: string[];
  last_validated_at: string | null;
};

export type SharedAwsConfiguration = {
  coverage_mode: "selected" | "automatic" | "selected-resource";
  selected_resource?: AwsSelectedResource;
  regions: string[];
  deployment_region: string;
  declared_scopes: string[];
};

export type SharedAwsValidation = {
  job_state: string | null;
  health_state: string;
  credential_state: string;
  job_error_code: string | null;
  validation_summary: string | null;
};

export type SharedAwsProbe = {
  scope: "aws.bedrock_agents";
  region: string;
  read_state: "passed";
  sample_count: number;
};

export type SharedGitHubConnection = {
  id: string;
  connection_kind: "shared_github";
  provider: "github";
  account_id: number;
  account_login: string;
  installation_id: number;
  repository_selection: "all" | "selected";
  repository_count: number;
  availability: "ready" | "disabled" | "needs_scope_grant";
  validated_scopes: string[];
  last_validated_at?: string | null;
};

export type SharedGitHubRepository = {
  id: number; node_id: string; name: string; full_name: string;
  owner_id: number; owner_login: string; private: boolean; archived: boolean;
  default_branch: string | null;
};

export type SharedGcpConnection = {
  id: string;
  provider: "gcp";
  connection_kind: "shared_gcp";
  display_name: string;
  projects: Array<{ id: string; number: string }>;
  availability: string;
  validated_scopes: string[];
};

export type SharedGcpStatus = {
  job_state: string | null;
  setup_state: string;
  health_state: string;
  error_code: string | null;
  retry_available: boolean;
};

export type SharedGoogleWorkspaceTarget = {
  clerk_org_id: string;
  provider: "google_workspace";
  target_id: string;
  customer_id: string;
  domain: string;
  admin_email: string;
  service_account: string;
  oauth_client_id: string;
};

export type SharedGoogleWorkspaceConnection = SharedGoogleWorkspaceTarget & {
  id: string;
  binding_revision: number;
  declared_scopes: string[];
  validated_scopes: string[];
  lifecycle_state: string;
  setup_state: string;
  health_state: string;
  last_validated_at: string | null;
};

export type SharedGoogleWorkspaceStatus = SharedGoogleWorkspaceConnection & {
  job_id?: string | null;
  job_state?: string | null;
  error_code?: string | null;
  observed_customer_id?: string | null;
  validation_results?: Array<{
    scope: string;
    application_name: string;
    state: "passed" | "failed";
    customer_identity_observed: boolean;
  }>;
};

export type SharedMicrosoftProvider = "azure" | "entra";
export type SharedMicrosoftConnection = {
  id: string; provider: SharedMicrosoftProvider; connection_kind: "shared_azure" | "shared_entra";
  display_name: string; tenant_id: string; application_client_id?: string;
  subscriptions?: Array<{ id: string; name: string }>;
  availability: string; setup_state: string; health_state: string; validated_scopes: string[];
};
export type SharedMicrosoftStatus = {
  job_state?: string | null; state?: string; setup_state: string; health_state: string;
  error_code?: string | null; retry_available?: boolean;
};

export type SharedAzureReposTarget = {
  target_id: string; tenant_id: string; organization: string; application_client_id: string; display_name: string;
};
export type SharedAzureReposConnection = SharedAzureReposTarget & {
  id: string; provider: "azure_repos"; connection_kind: "shared_azure_repos";
  lifecycle_state: "active" | "disabled" | "deleted"; setup_state: string; health_state: string;
  declared_scopes: string[]; validated_scopes: string[]; availability: string; repository_count: number;
  authority_revision: number; last_validated_at: string | null;
  job_id?: string | null; job_state?: string | null; error_code?: string | null; retry_available?: boolean;
};

export type ResourceWriteAction = "github.guardrail_draft_pr" | "aws.tighten_bedrock_inline_policy";
export type ResourceWriteStatus = {
  id: string;
  preview_id: string;
  grant_id: string;
  action: ResourceWriteAction;
  state: "pending_review" | "approved" | "rejected" | "running" | "succeeded" | "failed" | "needs_manual_resolution";
  phase: "not_started" | "provider_attempted" | "finished";
  actor_user_id: string;
  reviewer_user_id: string | null;
  result: Record<string, unknown> | null;
  error_code: string | null;
};

type TokenProvider = () => Promise<string | null>;
let tokenProvider: TokenProvider = async () => null;
let requestGeneration = 0;
const pendingRequests = new Set<AbortController>();

export function configureApiTokenProvider(provider: TokenProvider) {
  requestGeneration += 1;
  for (const controller of pendingRequests) controller.abort();
  pendingRequests.clear();
  tokenProvider = provider;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const generation = requestGeneration;
  const provider = tokenProvider;
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (init?.signal?.aborted) controller.abort();
  init?.signal?.addEventListener("abort", abort, { once: true });
  pendingRequests.add(controller);
  const assertCurrent = () => {
    if (controller.signal.aborted || generation !== requestGeneration) throw new DOMException("Workspace changed", "AbortError");
  };
  try {
    const token = await provider();
    assertCurrent();
    const response = await fetch(`${API_BASE}${path}`, {
      ...init,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...init?.headers,
      },
    });
    assertCurrent();
    if (!response.ok) {
      const contentType = response.headers.get("content-type") ?? "";
      if (contentType.includes("application/json")) {
        const payload = await response.json() as { detail?: unknown };
        assertCurrent();
        if (typeof payload.detail === "string") throw new ApiError(payload.detail, response.status);
      }
      throw new ApiError(`Request failed (${response.status})`, response.status);
    }
    if (response.status === 204) return undefined as T;
    const result = await response.json() as T;
    assertCurrent();
    return result;
  } finally {
    pendingRequests.delete(controller);
    init?.signal?.removeEventListener("abort", abort);
  }
}

async function requestBlob(path: string): Promise<Blob> {
  const generation = requestGeneration;
  const provider = tokenProvider;
  const controller = new AbortController();
  pendingRequests.add(controller);
  try {
    const token = await provider();
    if (controller.signal.aborted || generation !== requestGeneration) throw new DOMException("Workspace changed", "AbortError");
    const response = await fetch(`${API_BASE}${path}`, {
      signal: controller.signal,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (controller.signal.aborted || generation !== requestGeneration) throw new DOMException("Workspace changed", "AbortError");
    if (!response.ok) throw new ApiError(`Request failed (${response.status})`, response.status);
    const result = await response.blob();
    if (controller.signal.aborted || generation !== requestGeneration) throw new DOMException("Workspace changed", "AbortError");
    return result;
  } finally { pendingRequests.delete(controller); }
}

export const api = {
  // The only call without a session: nobody is signed in when they ask for one.
  requestAccess: sendAccessRequest,
  // Same product-owned service as MCP/CLI; no gateway/provider credentials in the browser.
  previewResourceWrite: (input: {
    finding_id: string; grant_id: string; expected_organization_id: string;
  } & ({ resource_action: "github.guardrail_draft_pr"; parameters: { guardrail_id: string; guardrail_version: string } }
     | { resource_action: "aws.tighten_bedrock_inline_policy"; parameters: { model_arns: string[] } })) =>
    request<{ preview_id: string; preview_sha256: string; plan: Record<string, unknown>; diff: string; expires_at: string; provider_mutated: false }>(
      "/v1/resource-writes/previews", { method: "POST", body: JSON.stringify(input) }),
  requestResourceWrite: (input: {
    preview_id: string; preview_sha256: string; justification: string;
    expected_organization_id: string; confirm: true;
  }, idempotencyKey: string) => request<ResourceWriteStatus>("/v1/resource-writes/requests", {
    method: "POST", headers: { "Idempotency-Key": idempotencyKey }, body: JSON.stringify(input),
  }),
  reviewResourceWrite: (id: string, input: {
    decision: "approved" | "rejected"; review_note: string; expected_organization_id: string; confirm: true;
  }) => request<ResourceWriteStatus>(`/v1/resource-writes/requests/${encodeURIComponent(id)}/review`, {
    method: "POST", body: JSON.stringify(input),
  }),
  resourceWriteStatus: (id: string) =>
    request<ResourceWriteStatus>(`/v1/resource-writes/requests/${encodeURIComponent(id)}`),
  reconcileResourceWrite: (id: string, expectedOrganizationId: string) =>
    request<ResourceWriteStatus>(`/v1/resource-writes/requests/${encodeURIComponent(id)}/reconcile`, {
      method: "POST", body: JSON.stringify({ expected_organization_id: expectedOrganizationId }),
    }),
  sharedGithubConnections: () => request<{ items: SharedGitHubConnection[] }>("/v1/shared/connections/github"),
  sharedGithubRepositories: (id: string) => request<{ items: SharedGitHubRepository[] }>(`/v1/shared/connections/github/${encodeURIComponent(id)}/repositories`),
  startSharedGithubSetup: (input?: { request_id?: string; connection_id?: string; platform_connection_id?: string }) => request<{ install_url: string; workflow_id?: string }>("/v1/shared/connections/github/setup", { method: "POST", body: JSON.stringify(input ?? {}) }),
  useSharedGithubInDenali: (id: string, repositoryIds?: number[], declaredScopes?: string[]) => request<Connection>(`/v1/shared/connections/github/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify({ ...(repositoryIds === undefined ? {} : { repository_ids: repositoryIds }), ...(declaredScopes === undefined ? {} : { declared_scopes: declaredScopes }) }) }),
  disableSharedGithub: (id: string) => request<{ status: string }>(`/v1/shared/connections/github/${encodeURIComponent(id)}/disable`, { method: "POST" }),
  sharedAzureReposConfig: () => request<{ items: SharedAzureReposTarget[] }>("/v1/shared/connections/azure-repos/config"),
  sharedAzureReposConnections: () => request<{ items: SharedAzureReposConnection[] }>("/v1/shared/connections/azure-repos"),
  createSharedAzureRepos: (input: { target_id: string; request_id: string; declared_scopes: string[] }) => request<{ id: string }>("/v1/shared/connections/azure-repos/setup", { method: "POST", body: JSON.stringify(input) }),
  startSharedAzureReposSetup: (id: string, input: { request_id: string; connection_id?: string }) => request<{ authorize_url: string; workflow_id: string }>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/setup`, { method: "POST", body: JSON.stringify(input) }),
  sharedAzureReposStatus: (id: string) => request<SharedAzureReposConnection>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/status`),
  sharedAzureReposRepositories: (id: string) => request<{ items: Omit<import("./types").AzureReposRepositoryBoundary, "remote_url">[] }>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/repositories`),
  validateSharedAzureRepos: (id: string) => request<{ job_id: string; state: string }>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/validate`, { method: "POST", body: JSON.stringify({}) }),
  useSharedAzureRepos: (id: string, repositoryIds: string[], declaredScopes: string[]) => request<Connection>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify({ repository_ids: repositoryIds, declared_scopes: declaredScopes }) }),
  disableSharedAzureRepos: (id: string) => request<{ status: string }>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}/disable`, { method: "POST", body: JSON.stringify({}) }),
  deleteSharedAzureRepos: (id: string, confirmationName: string) => request<{ status: string }>(`/v1/shared/connections/azure-repos/${encodeURIComponent(id)}`, { method: "DELETE", body: JSON.stringify({ confirmation_name: confirmationName }) }),
  sharedGcpConnections: () => request<{ items: SharedGcpConnection[] }>("/v1/shared/connections/gcp"),
  createSharedGcp: (input: { request_id: string; display_name: string; projects: Array<{ id: string; number: string }>; declared_scopes: string[] }) =>
    request<{ id: string; job_id: string; state: string }>("/v1/shared/connections/gcp", { method: "POST", body: JSON.stringify(input) }),
  sharedGcpStatus: (id: string) => request<SharedGcpStatus>(`/v1/shared/connections/gcp/${encodeURIComponent(id)}/validation`),
  sharedGcpScript: (id: string) => requestBlob(`/v1/shared/connections/gcp/${encodeURIComponent(id)}/setup.sh`),
  validateSharedGcp: (id: string) => request<{ job_id: string; state: string }>(`/v1/shared/connections/gcp/${encodeURIComponent(id)}/validate`, { method: "POST" }),
  useSharedGcp: (id: string, declaredScopes: string[]) => request<Connection>(`/v1/shared/connections/gcp/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify({ declared_scopes: declaredScopes }) }),
  disableSharedGcp: (id: string) => request<{ status: string }>(`/v1/shared/connections/gcp/${encodeURIComponent(id)}/disable`, { method: "POST" }),
  deleteSharedGcp: (id: string, confirmationName: string) => request<{ status: string }>(`/v1/shared/connections/gcp/${encodeURIComponent(id)}`, { method: "DELETE", body: JSON.stringify({ confirmation_name: confirmationName }) }),
  sharedGoogleWorkspaceConfig: () => request<{ enabled: boolean; items: SharedGoogleWorkspaceTarget[]; declared_scopes: string[]; authorization_scope: string; setup_method: string }>("/v1/shared/connections/google-workspace/config"),
  sharedGoogleWorkspaceInventory: () => request<{ items: SharedGoogleWorkspaceConnection[] }>("/v1/shared/connections/google-workspace/inventory"),
  startSharedGoogleWorkspaceSetup: (input: { target_id: string; request_id: string; declared_scopes: string[] }) =>
    request<SharedGoogleWorkspaceConnection>("/v1/shared/connections/google-workspace/setup", { method: "POST", body: JSON.stringify(input) }),
  sharedGoogleWorkspaceStatus: (id: string) => request<SharedGoogleWorkspaceStatus>(`/v1/shared/connections/google-workspace/${encodeURIComponent(id)}/status`),
  validateSharedGoogleWorkspace: (id: string) => request<SharedGoogleWorkspaceStatus>(`/v1/shared/connections/google-workspace/${encodeURIComponent(id)}/validate`, { method: "POST" }),
  useSharedGoogleWorkspaceInDenali: (id: string) => request<Connection>(`/v1/shared/connections/google-workspace/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify({}) }),
  sharedMicrosoftConfig: (provider: SharedMicrosoftProvider) => request<{ application_client_id?: string }>(`/v1/shared/connections/${provider}/config`),
  sharedMicrosoftConnections: (provider: SharedMicrosoftProvider) => request<{ items: SharedMicrosoftConnection[] }>(`/v1/shared/connections/${provider}`),
  createSharedMicrosoft: (provider: SharedMicrosoftProvider, input: { request_id: string; display_name: string; tenant_id: string; declared_scopes: string[]; subscriptions?: Array<{ id: string; name?: string }> }) =>
    request<{ id: string; setup_state: string }>(`/v1/shared/connections/${provider}`, { method: "POST", body: JSON.stringify(input) }),
  sharedMicrosoftStatus: (provider: SharedMicrosoftProvider, id: string) => request<SharedMicrosoftStatus>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}/validation`),
  startSharedMicrosoftSetup: (provider: SharedMicrosoftProvider, id: string) => request<{ consent_url: string; expires_at?: string; callback_url?: string }>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}/setup`, { method: "POST" }),
  sharedAzureScript: (id: string) => requestBlob(`/v1/shared/connections/azure/${encodeURIComponent(id)}/setup.sh`),
  validateSharedMicrosoft: (provider: SharedMicrosoftProvider, id: string) => request<{ job_id?: string; state?: string }>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}/validate`, { method: "POST" }),
  useSharedMicrosoft: (provider: SharedMicrosoftProvider, id: string, declaredScopes: string[]) => request<Connection>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify({ declared_scopes: declaredScopes }) }),
  disableSharedMicrosoft: (provider: SharedMicrosoftProvider, id: string) => request<{ status: string }>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}/disable`, { method: "POST" }),
  deleteSharedMicrosoft: (provider: SharedMicrosoftProvider, id: string, confirmationName: string) => request<{ status: string }>(`/v1/shared/connections/${provider}/${encodeURIComponent(id)}`, { method: "DELETE", body: JSON.stringify({ confirmation_name: confirmationName }) }),
  context: (signal?: AbortSignal) => request<DenaliContext>("/v1/context", { signal }),
  deploymentHealth: (signal?: AbortSignal) => request<unknown>("/healthz", { signal }),
  inviteOrganizationMembers: (emails: string[], role: OrganizationRole) =>
    request<BulkInviteResult>("/v1/profile/organization/invitations/bulk", {
      method: "POST",
      body: JSON.stringify({ emails, role }),
    }),
  createOrganizationUser: (account: {
    email: string;
    password: string;
    first_name?: string;
    last_name?: string;
    role: OrganizationRole;
  }) =>
    request<CreatedOrganizationUser>("/v1/profile/organization/users", {
      method: "POST",
      body: JSON.stringify(account),
    }),
  connections: () => request<{ items: Connection[] }>("/v1/connections"),
  connectionCatalog: () => request<ConnectionCatalog>("/v1/connections/catalog"),
  onboardingWorkflows: () => request<{ items: ConnectionOnboardingWorkflow[] }>("/v1/connections/onboarding"),
  onboardingWorkflow: (id: string) => request<ConnectionOnboardingWorkflow>(`/v1/connections/onboarding/${encodeURIComponent(id)}`),
  sharedAwsConnections: () => request<{ items: SharedAwsConnection[] }>("/v1/shared/connections"),
  createSharedAwsConnection: (accountId: string, region: string) =>
    request<{ id: string; availability: string }>("/v1/shared/connections/aws", {
      method: "POST",
      body: JSON.stringify({
        account_id: accountId,
        partition: "aws",
        deployment_region: region,
        coverage_mode: "selected",
        regions: [region],
        declared_scopes: ["aws.bedrock_agents"],
      }),
    }),
  createSharedAwsConfiguration: (input: SharedAwsConfiguration & { account_id: string; partition: "aws" | "aws-us-gov" | "aws-cn" }) =>
    request<{ id: string; availability: string }>("/v1/shared/connections/aws", { method: "POST", body: JSON.stringify(input) }),
  sharedAwsTemplate: (id: string) =>
    requestBlob(`/v1/shared/connections/aws/${encodeURIComponent(id)}/cloudformation.yaml`),
  validateSharedAws: (id: string) =>
    request<{ job_id: string; state: string }>(
      `/v1/shared/connections/aws/${encodeURIComponent(id)}/validate`, { method: "POST" },
    ),
  sharedAwsValidation: (id: string) =>
    request<SharedAwsValidation>(
      `/v1/shared/connections/aws/${encodeURIComponent(id)}/validation`,
    ),
  probeSharedAws: (id: string, region: string) =>
    request<SharedAwsProbe>(`/v1/shared/connections/aws/${encodeURIComponent(id)}/probe`, {
      method: "POST",
      body: JSON.stringify({ region }),
    }),
  useSharedAwsInDenali: (id: string, region: string) =>
    request<Connection>(`/v1/shared/connections/aws/${encodeURIComponent(id)}/use-in-denali`, {
      method: "POST",
      body: JSON.stringify({ region, declared_scopes: ["aws.bedrock_agents"] }),
    }),
  useSharedAwsConfiguration: (id: string, input: SharedAwsConfiguration) =>
    request<Connection>(`/v1/shared/connections/aws/${encodeURIComponent(id)}/use-in-denali`, { method: "POST", body: JSON.stringify(input) }),
  disableSharedAws: (id: string) =>
    request<{ status: string }>(
      `/v1/shared/connections/aws/${encodeURIComponent(id)}/disable`, { method: "POST" },
    ),
  connection: (id: string) => request<Connection>(`/v1/connections/${id}`),
  connectionValidationJob: (connectionId: string, jobId: string) =>
    request<ConnectionJobStatus>(`/v1/connections/${connectionId}/validation-jobs/${jobId}`),
  connectionCollectionJob: (connectionId: string, jobId: string) =>
    request<ConnectionJobStatus>(`/v1/connections/${connectionId}/collection-jobs/${jobId}`),
  createConnection: (connection: AwsConnectionCreate | AzureConnectionCreate | AzureReposConnectionCreate | EntraConnectionCreate | GcpConnectionCreate | GitHubConnectionCreate | GoogleWorkspaceConnectionCreate) =>
    request<Connection>("/v1/connections", {
      method: "POST",
      body: JSON.stringify(connection),
    }),
  validateConnection: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/validate`,
      { method: "POST" },
    ),
  disableConnection: (id: string) =>
    request<Connection>(`/v1/connections/${id}/disable`, { method: "POST" }),
  deleteConnection: (id: string, confirmation: string) =>
    request<void>(
      `/v1/connections/${id}?confirm=${encodeURIComponent(confirmation)}`,
      { method: "DELETE" },
    ),
  cloudFormationTemplate: (id: string) =>
    requestBlob(`/v1/connections/${id}/aws/cloudformation.yaml`),
  launchCloudFormation: (id: string) =>
    request<AwsCloudFormationLaunch>(
      `/v1/connections/${id}/aws/cloudformation/launch`,
      { method: "POST" },
    ),
  launchAzureSetup: (id: string) =>
    request<AzureSetupLaunch>(
      `/v1/connections/${id}/azure/setup/launch`,
      { method: "POST" },
    ),
  completeAzureSetup: (id: string, completionCode: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/azure/setup/complete`,
      { method: "POST", body: JSON.stringify({ completion_code: completionCode }) },
    ),
  launchEntraSetup: (id: string) =>
    request<EntraSetupLaunch>(
      `/v1/connections/${id}/entra/setup/launch`,
      { method: "POST" },
    ),
  collectEntraEvidence: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/entra/collect`,
      { method: "POST" },
    ),
  completeGoogleWorkspaceSetup: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/google-workspace/setup/complete`,
      { method: "POST" },
    ),
  collectGoogleWorkspaceEvidence: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/google-workspace/collect`,
      { method: "POST" },
    ),
  launchGcpSetup: (id: string) =>
    request<GcpSetupLaunch>(
      `/v1/connections/${id}/gcp/setup/launch`,
      { method: "POST" },
    ),
  completeGcpSetup: (id: string, completionCode: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/gcp/setup/complete`,
      { method: "POST", body: JSON.stringify({ completion_code: completionCode }) },
    ),
  collectGcpDeployments: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/gcp/collect-deployments`,
      { method: "POST" },
    ),
  collectAzureDeployments: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/azure/collect-deployments`,
      { method: "POST" },
    ),
  collectAwsDeployments: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/aws/collect-deployments`,
      { method: "POST" },
    ),
  launchGitHubSetup: (id: string) =>
    request<GitHubSetupLaunch>(
      `/v1/connections/${id}/github/setup/launch`,
      { method: "POST" },
    ),
  launchAzureReposSetup: (id: string) =>
    request<AzureReposSetupLaunch>(
      `/v1/connections/${id}/azure-repos/setup/launch`,
      { method: "POST" },
    ),
  completeAzureReposSetup: (id: string, repositoryIds: string[]) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/azure-repos/setup/complete`,
      { method: "POST", body: JSON.stringify({ repository_ids: repositoryIds }) },
    ),
  collectAzureReposSource: (id: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/azure-repos/collect`,
      { method: "POST" },
    ),
  collectGitHubSource: (id: string, retryOf?: string) =>
    request<{ status: "started" | "already_running"; connection_id: string }>(
      `/v1/connections/${id}/github/collect`,
      { method: "POST", ...(retryOf ? { body: JSON.stringify({ retry_of: retryOf }) } : {}) },
    ),
  runtimeEvidenceSensors: () =>
    request<{ items: RuntimeEvidenceSensor[]; count: number }>(
      "/v1/runtime-evidence/sensors",
    ),
  runtimeEvidenceHealth: () =>
    request<RuntimeSensorHealth>("/v1/runtime-evidence/health"),
  createRuntimeSensorEnrollment: (input: {
    display_name: string;
    source_contract: RuntimeEvidenceEnrollmentSourceContract;
    expected_cadence_seconds: number;
    workload_asset_id?: string | null;
    expires_in_seconds?: number;
  }) => request<RuntimeSensorEnrollment>("/v1/runtime-evidence/enrollments", {
    method: "POST",
    body: JSON.stringify(input),
  }),
  revokeRuntimeSensorEnrollment: (id: string) =>
    request<void>(`/v1/runtime-evidence/enrollments/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  rotateRuntimeSensorKey: (sensorId: string, publicKey: string, idempotencyKey: string) =>
    request<RuntimeSensorKey>(
      `/v1/runtime-evidence/sensors/${encodeURIComponent(sensorId)}/keys`,
      {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: JSON.stringify({ public_key: publicKey }),
      },
    ),
  disableRuntimeSensor: (sensorId: string) =>
    request<{ sensor_id: string; state: "disabled" }>(
      `/v1/runtime-evidence/sensors/${encodeURIComponent(sensorId)}/disable`,
      { method: "POST" },
    ),
  deleteRuntimeSensor: (sensorId: string) =>
    request<{ sensor_id: string; state: "deleted" }>(
      `/v1/runtime-evidence/sensors/${encodeURIComponent(sensorId)}`,
      { method: "DELETE" },
    ),
  summary: () => request<Summary>("/v1/inventory/summary"),
  assets: (filters: {
    category?: "all" | "ai" | "supporting" | "components";
    kind?: string;
    governance?: "all" | "approved" | "unreviewed" | "unwanted";
    q?: string;
    limit?: number;
    offset?: number;
  } = {}) => {
    const query = new URLSearchParams();
    query.set("category", filters.category ?? "all");
    query.set("limit", String(filters.limit ?? 100));
    query.set("offset", String(filters.offset ?? 0));
    if (filters.kind) query.set("kind", filters.kind);
    if (filters.governance && filters.governance !== "all") query.set("governance", filters.governance);
    if (filters.q?.trim()) query.set("q", filters.q.trim());
    return request<AssetPage>(`/v1/inventory/assets?${query.toString()}`);
  },
  asset: (id: string) => request<AssetDetail>(`/v1/inventory/assets/${id}`),
  coverage: () => request<{ items: Coverage[] }>("/v1/sources/coverage"),
  findingSummary: () => request<FindingSummary>("/v1/findings/summary"),
  findings: () => request<{ items: Finding[] }>("/v1/findings?limit=500"),
  finding: (id: string) => request<FindingDetail>(`/v1/findings/${id}`),
  vulnerabilitySummary: () => request<VulnerabilitySummary>("/v1/vulnerabilities/summary"),
  vulnerabilities: () => request<{ items: Vulnerability[] }>("/v1/vulnerabilities?limit=500"),
  vulnerability: (id: string) =>
    request<VulnerabilityDetail>(`/v1/vulnerabilities/${id}`),
  createVulnerabilityImport: (input: {
    target_asset_id: string;
    syft_report: Record<string, unknown>;
    grype_report: Record<string, unknown>;
    authoritative: boolean;
  }) => request<{ id: string; state: VulnerabilityImportJob["state"] }>(
    "/v1/vulnerabilities/imports",
    { method: "POST", body: JSON.stringify(input) },
  ),
  vulnerabilityImport: (id: string) =>
    request<VulnerabilityImportJob>(`/v1/vulnerabilities/imports/${id}`),
  issueSummary: () => request<IssueSummary>("/v1/issues/summary"),
  issues: () => request<{ items: Issue[] }>("/v1/issues?limit=500"),
  issue: (id: string) => request<IssueDetail>(`/v1/issues/${id}`),
  issueEvaluations: () => request<{ items: IssueEvaluation[] }>("/v1/issues/evaluations"),
  codeToCloudDeployments: () =>
    request<{ items: CodeToCloudDeployment[] }>("/v1/code-to-cloud/deployments"),
  codeToCloudObservations: () =>
    request<{ items: CodeToCloudObservation[] }>("/v1/code-to-cloud/observations"),
  activitySummary: (includeFixtures = false) =>
    request<RuntimeActivitySummary>(
      `/v1/activity/summary?include_fixtures=${includeFixtures}`,
    ),
  activity: (includeFixtures = false) =>
    request<{ items: RuntimeActivity[] }>(
      `/v1/activity?limit=500&include_fixtures=${includeFixtures}`,
    ),
  activityForAsset: (assetId: string) =>
    request<{ items: RuntimeActivity[] }>(
      `/v1/activity?asset_id=${encodeURIComponent(assetId)}&limit=500`,
    ),
  activityDetail: (id: string) =>
    request<RuntimeActivityDetail>(`/v1/activity/${id}`),
  runtimeSessions: () =>
    request<{ items: RuntimeSessionSummary[] }>(
      "/v1/runtime/sessions?limit=200",
    ),
  runtimeSession: (sessionKey: string) =>
    request<RuntimeSessionDetail>(
      `/v1/runtime/sessions/${encodeURIComponent(sessionKey)}`,
    ),
  runtimeSessionExport: (sessionKey: string) =>
    requestBlob(`/v1/runtime/sessions/${encodeURIComponent(sessionKey)}/export`),
  investigationSummary: () =>
    request<RuntimeInvestigationSummary>("/v1/investigations/summary"),
  investigations: (filters: {
    status?: InvestigationStatus;
    priority?: InvestigationPriority;
    primaryDetectionId?: string;
    limit?: number;
    offset?: number;
  } = {}) => {
    const query = new URLSearchParams();
    query.set("limit", String(filters.limit ?? 100));
    query.set("offset", String(filters.offset ?? 0));
    if (filters.status) query.set("status", filters.status);
    if (filters.priority) query.set("priority", filters.priority);
    if (filters.primaryDetectionId) query.set("primary_detection_id", filters.primaryDetectionId);
    return request<{ items: RuntimeInvestigation[]; limit: number; offset: number }>(
      `/v1/investigations?${query.toString()}`,
    );
  },
  investigation: (id: string) =>
    request<RuntimeInvestigationDetail>(`/v1/investigations/${encodeURIComponent(id)}`),
  createInvestigation: (input: {
    detection_id: string;
    title?: string;
    summary?: string;
    priority?: InvestigationPriority;
    assign_to_self?: boolean;
  }) => request<RuntimeInvestigationDetail>("/v1/investigations", {
    method: "POST",
    body: JSON.stringify(input),
  }),
  updateInvestigation: (id: string, input: {
    expected_version: number;
    title?: string;
    summary?: string;
    status?: InvestigationStatus;
    priority?: InvestigationPriority;
    assign_to_self?: boolean;
  }) => request<RuntimeInvestigationDetail>(`/v1/investigations/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  }),
  linkInvestigationDetection: (
    id: string,
    detectionId: string,
    expectedVersion: number,
  ) => request<RuntimeInvestigationDetail>(
    `/v1/investigations/${encodeURIComponent(id)}/detections`,
    {
      method: "POST",
      body: JSON.stringify({ detection_id: detectionId, expected_version: expectedVersion }),
    },
  ),
  detectionSummary: () => request<RuntimeDetectionSummary>("/v1/detections/summary"),
  detections: () => request<{ items: RuntimeDetection[] }>("/v1/detections?limit=500"),
  detectionEvaluations: () =>
    request<{ items: RuntimeDetectionEvaluation[] }>("/v1/detections/evaluations"),
  behavioralRuntimeStatus: () =>
    request<BehavioralRuntimeStatus>("/v1/detections/behavior/status"),
  behavioralRuntimeEvaluations: () =>
    request<{ items: BehavioralRuntimeEvaluation[] }>(
      "/v1/detections/behavior/evaluations?limit=100",
    ),
  startBehavioralRuntimeEvaluation: (windowHours = 24) =>
    request<{ id: string; state: BehavioralRuntimeJob["state"]; created: boolean }>(
      "/v1/detections/behavior/evaluations",
      { method: "POST", body: JSON.stringify({ window_hours: windowHours }) },
    ),
  behavioralRuntimeJob: (id: string) =>
    request<BehavioralRuntimeJob>(
      `/v1/detections/behavior/evaluations/${encodeURIComponent(id)}`,
    ),
  detection: (id: string) =>
    request<RuntimeDetectionDetail>(`/v1/detections/${id}`),
  createRuntimeResponse: (
    detectionId: string,
    input: {
      action_type: RuntimeResponseRequest["action_type"];
      target_asset_id?: string | null;
      justification: string;
    },
  ) => request<RuntimeResponseRequest>(`/v1/detections/${detectionId}/responses`, {
    method: "POST",
    body: JSON.stringify(input),
  }),
  reviewRuntimeResponse: (
    detectionId: string,
    responseId: string,
    decision: "approved" | "rejected",
    reviewNote?: string,
  ) => request<RuntimeResponseRequest>(
    `/v1/detections/${detectionId}/responses/${responseId}`,
    { method: "PATCH", body: JSON.stringify({ decision, review_note: reviewNote }) },
  ),
  governance: (
    id: string,
    update: { status: Asset["governance_status"]; owner?: string | null; notes?: string | null },
  ) =>
    request<{ id: string; governance_status: string; owner: string | null; notes: string | null }>(
      `/v1/inventory/assets/${id}/governance`,
      { method: "PATCH", body: JSON.stringify(update) },
    ),
};
