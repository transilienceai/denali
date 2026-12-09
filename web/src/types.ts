export type Asset = {
  id: string;
  kind: string;
  natural_key: string;
  governance_status: "approved" | "unreviewed" | "unwanted";
  lifecycle_state: string;
  owner: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  display_name: string | null;
  attributes: Record<string, unknown> | null;
  assertion_type: string | null;
  confidence: number | null;
  connector_id: string | null;
  connection_id: string | null;
};

export type InventoryCategory = "all" | "ai" | "supporting" | "components";

export type AssetPage = {
  items: Asset[];
  total: number;
  limit: number;
  offset: number;
  category: InventoryCategory;
};

export type Evidence = {
  source_type: string;
  locator: string;
  observed_at: string;
  payload: Record<string, unknown>;
};

export type AssetAssertion = {
  connector_id: string;
  connection_id: string;
  scope_key: string;
  coverage_plane: string;
  assertion_type: string;
  confidence: number;
  display_name: string;
  attributes: Record<string, unknown>;
  evidence: Evidence;
  lifecycle_state: string;
  first_seen_at: string;
  last_seen_at: string;
  withdrawn_at: string | null;
};

export type Relationship = {
  id: string;
  kind: string;
  category: string;
  assertion_type: string;
  confidence: number;
  attributes: Record<string, unknown>;
  evidence: Evidence;
  withdrawn_at: string | null;
  source_id: string;
  source_kind: string;
  source_natural_key: string;
  target_id: string;
  target_kind: string;
  target_natural_key: string;
};

export type AssetDetail = Asset & {
  tenant_id: string;
  notes: string | null;
  assertions: AssetAssertion[];
  relationships: Relationship[];
};

export type Summary = {
  total: number;
  by_kind: Record<string, number>;
  by_governance: Record<string, number>;
};

export type Coverage = {
  connector_id: string;
  connection_id: string;
  plane: string;
  scope: string;
  state: "complete" | "partial" | "failed" | "not_supported" | "unknown";
  detail: string | null;
  run_id: string;
  collected_at: string;
};

export type ConnectionValidationResult = {
  scope: string;
  plane: string;
  label: string;
  region: string;
  state: "passed" | "failed" | "unknown" | "not_applicable";
  detail: string;
  coverage_mode?: "automatic" | "selected" | "selected-resource";
  observed_at?: string;
  discovered_regions?: string[];
  not_enabled_regions?: string[];
  excluded_enabled_regions?: string[];
  subscription_id?: string;
  subscription_name?: string;
  project_id?: string;
  project_name?: string;
  project_number?: string;
  repository_id?: number | string;
  repository_full_name?: string;
  tenant_id?: string;
  domain?: string;
};

export type ConnectionValidation = {
  id?: string;
  started_at: string;
  completed_at: string;
  health_state: "healthy" | "partial" | "unhealthy";
  credential_state: "passed" | "failed";
  account_id_observed: string | null;
  results: ConnectionValidationResult[];
  summary: string;
};

export type ConnectionCoveragePlan = {
  scope: string;
  plane: string;
  label: string;
  region: string;
  permissions: string[];
  validation_state: "not_validated";
  repository_id?: number | string;
  repository_node_id?: string;
  repository_full_name?: string;
  tenant_id?: string;
  domain?: string;
  admin_email?: string;
  application_name?: string;
};

export type EntraEvidenceCollection = {
  state: "complete" | "partial" | "failed";
  completed_at: string;
  lookback_hours?: number;
  matched_ai_applications?: number;
  activity_events?: number;
  coverage_complete?: number;
  coverage_partial?: number;
  coverage_failed?: number;
  detail?: string;
};

export type GitHubRepositoryBoundary = {
  id: number;
  node_id: string;
  name: string;
  full_name: string;
  owner_id: number;
  owner_login: string;
  private: boolean;
  archived: boolean;
  default_branch: string | null;
};

export type AzureReposRepositoryBoundary = {
  id: string;
  name: string;
  full_name: string;
  project_id: string;
  project_name: string;
  default_branch: string | null;
  remote_url: string | null;
};

export type ConnectionRepositoryBoundary = {
  id: number | string;
  name: string;
  full_name: string;
  node_id?: string;
  owner_id?: number;
  owner_login?: string;
  private?: boolean;
  archived?: boolean;
  project_id?: string;
  project_name?: string;
  default_branch: string | null;
  remote_url?: string | null;
};

export type Connection = {
  id: string;
  provider: "aws" | "azure" | "azure_repos" | "entra" | "gcp" | "github" | "google_workspace";
  display_name: string;
  lifecycle_state: "active" | "disabled";
  health_state: "unknown" | "healthy" | "partial" | "unhealthy" | "disabled";
  management_source?: "platform" | "denali";
  platform_availability?: "ready" | "disabled" | "needs_scope_grant" | "requires_shared_setup" | "unavailable" | "unknown" | "not_applicable";
  platform_status_freshness?: "current" | "unavailable" | "not_applicable";
  platform_last_checked_at?: string | null;
  platform_status_reason?: string | null;
  actions?: {
    validate: boolean;
    collect: boolean;
    disconnect: boolean;
    delete: boolean;
    manage_shared: boolean;
    review_scope: boolean;
  };
  validation_state?: "idle" | "running";
  source_collection_state?: "idle" | "running";
  source_collection_progress?: GitHubSourceCollectionProgress | null;
  last_source_collection?: GitHubSourceCollection | null;
  evidence_collection_state?: "idle" | "running";
  last_evidence_collection?: EntraEvidenceCollection | null;
  deployment_collection_state?: "idle" | "running";
  last_deployment_collection?: GcpDeploymentCollection | AzureDeploymentCollection | AwsDeploymentCollection | null;
  runtime_collection_state?: "idle" | "running";
  last_runtime_collection?: AgentRuntimeCollection | null;
  setup_capabilities: {
    cloudformation_quick_create: boolean;
    azure_cloud_shell: boolean;
    gcp_cloud_shell: boolean;
    github_app: boolean;
    azure_repos_oauth: boolean;
    entra_admin_consent: boolean;
    google_workspace_admin_authorization: boolean;
  };
  credential_reference:
    | {
        type: "aws_assume_role";
        role_arn: string;
      }
    | {
        type: "platform_shared_aws" | "platform_shared_gcp" | "platform_shared_google_workspace" | "platform_shared_azure" | "platform_shared_entra" | "platform_shared_azure_repos";
        platform_connection_id: string;
      }
    | {
        type: "azure_multitenant_app";
        client_id: string;
        service_principal_id?: string;
      }
    | {
        type: "entra_multitenant_app";
        client_id: string;
      }
    | {
        type: "gcp_service_account";
        principal_email: string;
        principal_unique_id?: string;
      }
    | {
        type: "platform_shared_github";
        platform_connection_id: string;
        installation_id: number;
      }
    | {
        type: "github_app_installation";
        app_id: number;
        app_slug: string;
        installation_id?: number;
      }
    | {
        type: "azure_repos_service_principal";
        client_id: string;
      }
    | {
        type: "google_workspace_domain_wide_delegation";
        service_account: string;
        oauth_client_id: string;
      };
  declared_scopes: string[];
  coverage_plan: ConnectionCoveragePlan[];
  configuration: {
    account_id?: string;
    partition?: "aws" | "aws-us-gov" | "aws-cn";
    deployment_region?: string;
    coverage_mode?: "automatic" | "selected" | "selected-resource" | "selected-subscriptions" | "selected-projects" | "exact-installation-repositories" | "exact-selected-repositories" | "exact-azure-repositories" | "tenant-wide-admin-consent" | "domain-wide-delegation";
    selected_resource?: AwsSelectedResource;
    regions?: string[];
    role_name?: string;
    stack_scopes?: string[];
    tenant_id?: string;
    admin_email?: string;
    domain?: string;
    customer_id?: string;
    platform_binding?: {
      target_id: string;
      customer_id: string;
      domain: string;
      admin_email: string;
      service_account: string;
      oauth_client_id: string;
      binding_revision: number;
    };
    cloud?: "AzureCloud";
    subscriptions?: Array<{ id: string; name: string }>;
    projects?: Array<{ id: string; name: string; number: string }>;
    account_login?: string;
    account_type?: string;
    installation_repository_selection?: "all" | "selected";
    repositories?: ConnectionRepositoryBoundary[];
    repository_candidates?: AzureReposRepositoryBoundary[];
    organization?: string;
    installer?: { id: number; login: string };
    onboarding?: {
      method: "cloudformation_quick_create" | "azure_cloud_shell" | "azure_repos_entra_oauth" | "entra_admin_consent" | "gcp_cloud_shell" | "github_app_installation" | "platform_shared_github" | "platform_shared_google_workspace" | "google_workspace_domain_wide_delegation";
      template_version?: string;
      template_sha256?: string;
      principal_arn?: string;
      script_version?: string;
      script_sha256?: string;
      client_id?: string;
      principal_email?: string;
      published_at?: string;
      url_expires_at?: string;
      created_at?: string;
      install_expires_at?: string;
      installation_id?: number;
      oauth_expires_at?: string;
      authorized_at?: string;
      selection_expires_at?: string;
      completed_at?: string;
      consent_expires_at?: string;
      consent_completed_at?: string;
      consent_failed_at?: string;
      identity_mode?: "cloud_shell_service_principal";
      status?: "pending" | "authorizing" | "selection_pending" | "completed" | "failed";
      failed_at?: string;
    };
  };
  created_at?: string;
  updated_at?: string;
  last_validated_at?: string | null;
  last_validation: ConnectionValidation | null;
};

export type GitHubSourceCollectionRepository = {
  repository_id: number | string;
  repository: string;
  state: "complete" | "partial" | "failed";
  detail?: string;
  revision?: string;
  files?: number;
  bytes?: number;
  correlation?: CodeToCloudCorrelationSummary;
};

export type GitHubSourceCollection = {
  job_id?: string;
  retained_repository_count?: number;
  retry_repository_count?: number;
  refreshed_repository_count?: number;
  connection_id: string;
  state: "complete" | "partial" | "failed";
  completed_at: string;
  repository_count: number;
  completed_repository_count?: number;
  failed_count: number;
  partial_count: number;
  repositories: GitHubSourceCollectionRepository[];
  detail?: string;
};

// Active durable progress is separate from the last terminal collection result.
// A saved checkpoint or provider cooldown never proves complete source coverage.
export type GitHubSourceCollectionProgress = {
  job_id?: string;
  retained_repository_count?: number;
  retry_repository_count?: number;
  refreshed_repository_count?: number;
  state: "running";
  repository_count: number;
  completed_repository_count: number;
  failed_count: number;
  partial_count: number;
  repositories?: GitHubSourceCollectionRepository[];
  resume_pending: boolean;
  retry_after_seconds: number;
  updated_at: string;
};

export type GcpDeploymentCollection = {
  connection_id: string;
  state: "complete" | "partial" | "failed";
  completed_at: string;
  project_count: number;
  failed_count: number;
  partial_count: number;
  projects: Array<{
    project_id: string;
    project_number?: string;
    state: "complete" | "partial" | "failed";
    assets?: number;
    ai_workloads?: number;
  }>;
  detail?: string;
};

export type AzureDeploymentCollection = {
  connection_id: string;
  state: "complete" | "partial" | "failed";
  completed_at: string;
  subscription_count: number;
  failed_count: number;
  partial_count: number;
  subscriptions: Array<{
    subscription_id: string;
    state: "complete" | "partial" | "failed";
    assets?: number;
    ai_workloads?: number;
  }>;
  detail?: string;
};

export type AwsDeploymentCollection = {
  connection_id: string;
  state: "complete" | "partial" | "failed";
  completed_at: string;
  region_count: number;
  failed_count: number;
  partial_count: number;
  coverage_mode?: "selected-resource";
  resource_coverage_state?: "complete" | "partial" | "failed";
  resource_count?: number;
  account_coverage?: "not_assessed";
  regions: Array<{
    region: string;
    state: "complete" | "partial" | "failed";
    assets?: number;
    ai_workloads?: number;
  }>;
  detail?: string;
};

export type AgentRuntimeCollection = {
  state: "complete" | "partial" | "failed";
  completed_at: string;
  regions?: number;
  activities?: number;
  duplicates?: number;
  linked_entities?: number;
  unresolved_entities?: number;
  partial_regions?: number;
  failed_regions?: number;
  subscriptions?: number;
  components?: number;
  partial_subscriptions?: number;
  failed_subscriptions?: number;
  window_start?: string;
  window_end?: string;
  content_policy?: "metadata_only";
  source_projection?: "server_side_allowlist";
  catchup_capped?: boolean;
  cursor_advance_safe?: boolean;
  detail?: string;
};

export type AwsAgentRuntimeCollection = AgentRuntimeCollection;

export type AwsCloudFormationLaunch = {
  launch_url: string;
  stack_name: string;
  stack_region: string;
  template_version: string;
  template_sha256: string;
  expires_at: string;
  validation_status: "started" | "already_running";
};

export type AwsSelectedResource = {
  kind: "lambda_zip";
  function_arn: string;
  execution_role_arn: string;
  expected_model_id: string;
};

export type AwsConnectionCreate = {
  provider: "aws";
  display_name: string;
  account_id: string;
  partition: "aws" | "aws-us-gov" | "aws-cn";
  deployment_region: string;
  coverage_mode: "automatic" | "selected" | "selected-resource";
  selected_resource?: AwsSelectedResource;
  regions: string[];
  declared_scopes: string[];
  role_name: string;
};

export type AzureConnectionCreate = {
  provider: "azure";
  display_name: string;
  tenant_id: string;
  cloud: "AzureCloud";
  declared_scopes: string[];
};

export type AzureSetupLaunch = {
  identity_prepared_in_script: boolean;
  cloud_shell_url: string;
  script_url: string;
  setup_command: string;
  script_version: string;
  script_sha256: string;
  expires_at: string;
};

export type EntraConnectionCreate = {
  provider: "entra";
  display_name: string;
  tenant_id: string;
  declared_scopes: string[];
};

export type GoogleWorkspaceConnectionCreate = {
  provider: "google_workspace";
  display_name: string;
  admin_email: string;
  declared_scopes: string[];
};

export type EntraSetupLaunch = {
  consent_url: string;
  expires_at: string;
};

export type GcpConnectionCreate = {
  provider: "gcp";
  display_name: string;
  declared_scopes: string[];
};

export type GcpSetupLaunch = {
  cloud_shell_url: string;
  script_url: string;
  setup_command: string;
  script_version: string;
  script_sha256: string;
  principal_email: string;
  expires_at: string;
};

export type GitHubConnectionCreate = {
  provider: "github";
  display_name: string;
  declared_scopes: string[];
};

export type GitHubSetupLaunch = {
  install_url: string;
  app_slug: string;
  expires_at: string;
};

export type AzureReposConnectionCreate = {
  provider: "azure_repos";
  display_name: string;
  tenant_id: string;
  organization: string;
  declared_scopes: string[];
};

export type AzureReposSetupLaunch = {
  authorize_url: string;
  expires_at: string;
};

export type FindingSeverity =
  | "unknown"
  | "informational"
  | "low"
  | "medium"
  | "high"
  | "critical";

export type FindingState = "open" | "resolved" | "suppressed" | "unknown";

export type Finding = {
  id: string;
  connector_id: string;
  connection_id: string;
  scope_key: string;
  source_uid: string;
  rule_uid: string;
  title: string;
  description: string | null;
  risk: string | null;
  remediation: string | null;
  remediation_references: string[];
  severity: FindingSeverity;
  state: FindingState;
  evaluation_result: string;
  class_uid: number;
  class_name: string;
  source_observed_at: string;
  evidence: Evidence;
  attributes: Record<string, unknown>;
  resolution_reason: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  last_observed_run_id: string;
  resource_count: number;
};

export type FindingResource = {
  uid: string;
  name: string | null;
  resource_type: string | null;
  provider: string | null;
  account_uid: string | null;
  region: string | null;
};

export type FindingObservation = {
  run_id: string;
  scope_key: string;
  collected_at: string;
  source_observed_at: string;
  severity: FindingSeverity;
  state: FindingState;
  evaluation_result: string;
  evidence: Evidence;
  attributes: Record<string, unknown>;
  affected_resources: FindingResource[];
  compliance: Record<string, string[]>;
};

export type FindingDetail = Finding & {
  resources: FindingResource[];
  compliance: Record<string, string[]>;
  observations: FindingObservation[];
};

export type FindingSummary = {
  total: number;
  by_state: Record<string, number>;
  open_by_severity: Record<string, number>;
};

export type IssueState = "open" | "resolved" | "unknown";

export type Issue = {
  id: string;
  correlation_key: string;
  rule_uid: string;
  title: string;
  description: string;
  risk: string;
  remediation: string;
  severity: FindingSeverity;
  state: IssueState;
  confidence: number;
  attributes: Record<string, unknown>;
  resolution_reason: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  last_evaluated_at: string;
  finding_count: number;
  detection_count: number;
  activity_count: number;
  asset_count: number;
};

export type IssueFinding = {
  id: string;
  rule_uid: string;
  title: string;
  severity: FindingSeverity;
  state: FindingState;
  evidence: Evidence;
  role: string;
};

export type IssuePathNode = {
  position: number;
  role: string;
  id: string;
  kind: string;
  natural_key: string;
  display_name: string;
  assertion_type: string;
  confidence: number;
  evidence: Evidence;
};

export type IssuePathEdge = {
  position: number;
  id: string;
  kind: string;
  category: string;
  assertion_type: string;
  confidence: number;
  evidence: Evidence;
  withdrawn_at: string | null;
  source_id: string;
  target_id: string;
};

export type IssueDetection = {
  id: string;
  rule_uid: string;
  title: string;
  description: string;
  risk: string;
  investigation_guidance: string;
  severity: FindingSeverity;
  state: string;
  confidence: number;
  attributes: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
  role: string;
};

export type IssueActivityActor = {
  external_uid: string;
  display_name: string | null;
  asset_id: string | null;
  correlation: string;
  confidence: number;
};

export type IssueActivity = {
  id: string;
  category: string;
  outcome: string;
  activity_name: string;
  title: string;
  provider: string;
  occurred_at: string;
  evidence: Evidence;
  attributes: Record<string, unknown>;
  role: string;
  actors: IssueActivityActor[];
};

export type IssueDetail = Issue & {
  findings: IssueFinding[];
  detections: IssueDetection[];
  activities: IssueActivity[];
  path_nodes: IssuePathNode[];
  path_edges: IssuePathEdge[];
};

export type IssueSummary = {
  total: number;
  by_state: Record<string, number>;
  open_by_severity: Record<string, number>;
};

export type IssueEvaluation = {
  rule_uid: string;
  state: Coverage["state"];
  confirmed_issues: number;
  incomplete_candidates: number;
  ambiguous_resource_references: number;
  detail: string | null;
  evaluated_at: string;
};

export type CodeToCloudContext = {
  id: string;
  natural_key: string;
  display_name: string;
  assertion_type: string;
  confidence: number;
};

export type CodeToCloudModel = CodeToCloudContext & {
  relationship_source: "workload" | "agent";
};

export type CodeToCloudAction = {
  relationship_id: string;
  kind: "can_read" | "can_write" | "can_invoke";
  assertion_type: string;
  confidence: number;
  operation: string | null;
  target_id: string;
  target_kind: string;
  target_natural_key: string;
  target_name: string;
  execution_status: string;
};

export type CodeToCloudTool = CodeToCloudContext & {
  provider: string | null;
  operation: string | null;
  execution_status: string;
  actions: CodeToCloudAction[];
};

export type CodeToCloudFinding = {
  id: string;
  title: string;
  severity: FindingSeverity;
  rule_uid: string;
  source_path: string | null;
  source_line: string | null;
  applicability: "artifact_included" | "repository_only";
  import_chain: string[] | null;
};

export type CodeToCloudVulnerabilityCoverage = {
  state: "complete" | "partial" | "failed" | "unknown";
  detail: string | null;
  connector_id: string;
  connection_id: string;
  run_id: string;
  collected_at: string;
  artifact_kind: string;
  artifact_locator: string;
  artifact_digest: string | null;
  artifact_identity_status: "matched" | "not_matched" | "not_evaluated";
  artifact_identity_method: "exact_locator" | "exact_digest" | null;
};

export type CodeToCloudVulnerability = {
  id: string;
  vulnerability_id: string;
  title: string | null;
  severity: FindingSeverity;
  state: FindingState;
  cvss_score: number | null;
  fix_state: "fixed" | "not_fixed" | "wont_fix" | "unknown";
  fixed_versions: string[];
  exploit_state: "known_exploited" | "public_exploit" | "no_known_exploit" | "unknown";
  match_method: string;
  match_confidence: number;
  scanner: string;
  source_count: number;
  component_id: string | null;
  component_name: string | null;
  component_purl: string | null;
};

export type CodeToCloudDeployment = {
  id: string;
  assertion_type: string;
  confidence: number;
  attributes: Record<string, unknown>;
  evidence: Evidence;
  workload_id: string;
  workload_natural_key: string;
  workload_name: string;
  workload_attributes: Record<string, unknown>;
  repository_id: string;
  repository_natural_key: string;
  repository_name: string;
  agent: CodeToCloudContext | null;
  tools: CodeToCloudTool[];
  models: CodeToCloudModel[];
  identity: CodeToCloudContext | null;
  code_findings: CodeToCloudFinding[];
  vulnerability_coverage: CodeToCloudVulnerabilityCoverage | null;
  artifact_vulnerability_count: number;
  artifact_vulnerability_id_count: number;
  artifact_vulnerabilities: CodeToCloudVulnerability[];
};

export type CodeToCloudCorrelationSummary = {
  declarations: number;
  proven: number;
  ambiguous: number;
  unmatched: number;
  targets_evaluated: number;
};

export type CodeToCloudCandidate = {
  status: "proven" | "ambiguous" | "unmatched";
  service: string;
  construct_id: string;
  deployment_identifier: string;
  resolution_state?: "literal" | "unknown" | "ambiguous";
  unresolved_fields?: string[];
  resolution_detail?: string;
  source_path: string;
  source_line: number;
  match_basis: string[];
  matched_workloads: string[];
  matched_workload_count: number;
};

export type CodeToCloudObservation = {
  connection_id: string;
  repository_id: string | null;
  repository_natural_key: string;
  repository_name: string | null;
  source_state: "complete" | "partial" | "failed" | null;
  source_detail: string | null;
  source_run_id: string | null;
  source_collected_at: string | null;
  analysis_state: "complete" | "partial" | "failed" | null;
  analysis_detail: string | null;
  analysis_run_id: string | null;
  analysis_collected_at: string | null;
  correlation_summary: CodeToCloudCorrelationSummary | null;
  correlation_candidates: CodeToCloudCandidate[];
  evidence: Evidence | null;
};

export type Vulnerability = {
  id: string;
  canonical_key: string;
  vulnerability_id: string;
  component_kind: string;
  component_natural_key: string;
  component_asset_id: string | null;
  target_kind: string;
  target_natural_key: string;
  target_asset_id: string | null;
  state: FindingState;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  aliases: string[];
  title: string | null;
  description: string | null;
  severity: FindingSeverity;
  cvss_score: number | null;
  cvss_vector: string | null;
  fix_state: "fixed" | "not_fixed" | "wont_fix" | "unknown";
  fixed_versions: string[];
  exploit_state: "known_exploited" | "public_exploit" | "no_known_exploit" | "unknown";
  match_method: string;
  match_confidence: number;
  database_version: string | null;
  database_built_at: string | null;
  scanner: string;
  scanner_connection: string;
  component_correlated: boolean;
  target_correlated: boolean;
  source_count: number;
  component_name: string | null;
  component_attributes: Record<string, unknown> | null;
  target_name: string | null;
};

export type VulnerabilityObservation = {
  connector_id: string;
  connection_id: string;
  source_uid: string;
  scope_key: string;
  aliases: string[];
  title: string | null;
  description: string | null;
  severity: FindingSeverity;
  state: FindingState;
  cvss_score: number | null;
  cvss_vector: string | null;
  fix_state: Vulnerability["fix_state"];
  fixed_versions: string[];
  exploit_state: Vulnerability["exploit_state"];
  match_method: string;
  match_confidence: number;
  database_version: string | null;
  database_built_at: string | null;
  source_observed_at: string;
  evidence: Evidence;
  attributes: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
  last_observed_run_id: string;
  withdrawn_at: string | null;
};

export type VulnerabilityDetail = {
  id: string;
  canonical_key: string;
  vulnerability_id: string;
  state: FindingState;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  resolution_reason: string | null;
  component: {
    kind: string;
    natural_key: string;
    asset_id: string | null;
    display_name: string | null;
    attributes: Record<string, unknown> | null;
  };
  target: {
    kind: string;
    natural_key: string;
    asset_id: string | null;
    display_name: string | null;
  };
  observations: VulnerabilityObservation[];
};

export type VulnerabilitySummary = {
  total: number;
  by_state: Record<string, number>;
  open_vulnerability_ids: number;
  open_by_severity: Record<string, number>;
  open_by_fix_state: Record<string, number>;
  open_by_exploit_state: Record<string, number>;
};

export type VulnerabilityImportJob = {
  id: string;
  target_asset_id: string;
  state: "queued" | "running" | "succeeded" | "failed";
  attempt_count: number;
  result: {
    state: "complete";
    component_count: number;
    vulnerability_observations: number;
    vulnerability_count: number;
    syft_coverage: string;
    grype_coverage: string;
  } | null;
  error_summary: string | null;
  created_at?: string;
  started_at?: string | null;
  completed_at?: string | null;
};

export type ActivityCategory =
  | "model_invocation"
  | "agent_invocation"
  | "retrieval"
  | "tool_invocation"
  | "ai_app_sign_in"
  | "admin_change"
  | "data_access"
  | "other";

export type RuntimeActivity = {
  id: string;
  connector_id: string;
  connection_id: string;
  run_id: string;
  scope_key: string;
  source_uid: string;
  category: ActivityCategory;
  activity_name: string;
  title: string;
  outcome: "success" | "failure" | "unknown";
  provider: string;
  account_uid: string | null;
  region: string | null;
  occurred_at: string;
  source_observed_at: string;
  session_uid: string | null;
  trace_uid: string | null;
  session_key: string | null;
  span_uid: string | null;
  parent_span_uid: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  telemetry_convention: string | null;
  content_policy: "metadata_only" | "redacted" | "explicit_content";
  evidence: Evidence;
  attributes: Record<string, unknown>;
  ingested_at: string;
  actor_uid: string | null;
  actor_name: string | null;
  actor_asset_id: string | null;
  entity_count: number;
  correlated_entity_count: number;
};

export type ActivityEntity = {
  position: number;
  role: "actor" | "agent" | "model" | "tool" | "workload" | "resource" | "application";
  external_uid: string;
  display_name: string | null;
  asset_kind: string | null;
  asset_natural_key: string | null;
  asset_id: string | null;
  correlation: "exact_identifier" | "explicit_context" | "unresolved";
  confidence: number;
  attributes: Record<string, unknown>;
  lifecycle_state: string | null;
  governance_status: Asset["governance_status"] | null;
  asset_display_name: string | null;
};

export type RuntimeActivityDetail = Omit<
  RuntimeActivity,
  "actor_uid" | "actor_name" | "actor_asset_id" | "entity_count" | "correlated_entity_count"
> & {
  entities: ActivityEntity[];
};

export type RuntimeActivitySummary = {
  total: number;
  last_24h: number;
  providers: number;
  failures: number;
  fixture_total: number;
  by_category: Partial<Record<ActivityCategory, number>>;
};

export type RuntimeSessionSummary = {
  session_key: string;
  provider: string;
  connection_id: string;
  session_uid: string | null;
  account_uid: string | null;
  region: string | null;
  started_at: string;
  completed_at: string;
  last_ingested_at: string;
  activity_count: number;
  trace_count: number;
  agent_invocation_count: number;
  model_invocation_count: number;
  tool_invocation_count: number;
  retrieval_count: number;
  failure_count: number;
  success_count: number;
  total_duration_ms: number | null;
  metadata_only: boolean;
  outcome: "success" | "failure" | "unknown";
  correlated_entity_count: number;
  detection_count: number;
  agent_names: string[] | null;
};

export type RuntimeSessionDetection = {
  id: string;
  rule_uid: string;
  title: string;
  severity: FindingSeverity;
  state: string;
  confidence: number;
  first_seen_at: string;
  last_seen_at: string;
};

export type RuntimeSessionDetail = RuntimeSessionSummary & {
  activities: RuntimeActivityDetail[];
  detections: RuntimeSessionDetection[];
  coverage: Coverage[];
  truncated: boolean;
};

export type InvestigationStatus = "open" | "in_progress" | "monitoring" | "closed";
export type InvestigationPriority = "critical" | "high" | "medium" | "low";

export type RuntimeInvestigation = {
  id: string;
  primary_detection_id: string;
  title: string;
  summary: string;
  status: InvestigationStatus;
  priority: InvestigationPriority;
  created_by: string;
  owner_user_id: string | null;
  version: number;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  primary_detection_rule_uid: string;
  primary_detection_title: string;
  primary_detection_severity: FindingSeverity;
  primary_detection_state: "open" | "resolved" | "unknown";
  primary_detection_confidence: number;
  detection_count: number;
  event_count: number;
};

export type InvestigationDetection = {
  id: string;
  rule_uid: string;
  title: string;
  description: string;
  risk: string;
  investigation_guidance: string;
  severity: FindingSeverity;
  state: "open" | "resolved" | "unknown";
  confidence: number;
  first_seen_at: string;
  last_seen_at: string;
  role: "primary" | "supporting";
  linked_by?: string;
  linked_at?: string;
};

export type InvestigationEvent = {
  id: number;
  event_type: "created" | "status_changed" | "priority_changed" | "owner_changed" | "case_content_updated" | "detection_linked";
  actor_user_id: string;
  details: Record<string, unknown>;
  created_at: string;
};

export type RuntimeInvestigationDetail = Omit<
  RuntimeInvestigation,
  "primary_detection_rule_uid" | "primary_detection_title" | "primary_detection_severity" |
  "primary_detection_state" | "primary_detection_confidence" | "event_count"
> & {
  primary_detection: InvestigationDetection;
  supporting_detections: InvestigationDetection[];
  events: InvestigationEvent[];
  events_truncated: boolean;
};

export type RuntimeInvestigationSummary = {
  total: number;
  by_status: Partial<Record<InvestigationStatus, number>>;
  active_by_priority: Partial<Record<InvestigationPriority, number>>;
  unassigned_active: number;
};

export type RuntimeDetection = {
  id: string;
  correlation_key: string;
  rule_uid: string;
  title: string;
  description: string;
  risk: string;
  investigation_guidance: string;
  severity: FindingSeverity;
  state: "open" | "resolved" | "unknown";
  confidence: number;
  attributes: Record<string, unknown>;
  resolution_reason: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string;
  last_evaluated_at: string;
  activity_count: number;
  asset_count: number;
};

export type RuntimeDetectionActivity = Omit<
  RuntimeActivity,
  "actor_uid" | "actor_name" | "actor_asset_id" | "entity_count" | "correlated_entity_count"
> & { role: string };

export type RuntimeDetectionAsset = {
  id: string;
  kind: string;
  natural_key: string;
  display_name: string;
  governance_status: Asset["governance_status"];
  lifecycle_state: string;
  role: string;
  assertion_type: string;
  confidence: number;
  attributes: Record<string, unknown>;
  evidence: Evidence;
};

export type RuntimeResponseRequest = {
  id: string;
  detection_id: string;
  target_asset_id: string | null;
  target_kind: string | null;
  target_natural_key: string | null;
  target_name: string | null;
  action_type: "preserve_and_investigate" | "disable_agent_runtime" | "revoke_tool_access" | "block_model" | "rotate_execution_identity";
  justification: string;
  state: "awaiting_approval" | "approved" | "rejected" | "cancelled";
  execution_mode: "manual";
  requested_by: string;
  reviewed_by: string | null;
  review_note: string | null;
  requested_at: string;
  reviewed_at: string | null;
};

export type RuntimeDetectionDetail = Omit<RuntimeDetection, "activity_count" | "asset_count"> & {
  activities: RuntimeDetectionActivity[];
  assets: RuntimeDetectionAsset[];
  responses: RuntimeResponseRequest[];
};

export type RuntimeDetectionSummary = {
  total: number;
  by_state: Record<string, number>;
  open_by_severity: Record<string, number>;
};

export type RuntimeDetectionEvaluation = {
  rule_uid: string;
  state: "complete" | "partial" | "failed" | "not_supported" | "unknown";
  confirmed_detections: number;
  incomplete_candidates: number;
  detail: string | null;
  evaluated_at: string;
};
