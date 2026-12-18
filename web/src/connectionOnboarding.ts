import type { Connection } from "./types";
import type { ConnectionCatalogItem } from "./api";
import { connectionCollectionStatus } from "./connectionCollections.ts";
import { accessVerified, getConnectionProgress, type ConnectionProgressStepState } from "./connectionProgress.ts";

type ConnectionProvider = Connection["provider"];

export type SharedAwsAvailability = "checking" | "enabled" | "not_enabled" | "error";

export function sharedAwsFailureState(cause: unknown): SharedAwsAvailability {
  // Only an explicit admission 404 means disabled. A 503 can be a broker outage.
  const status = cause instanceof Error && "status" in cause ? cause.status : null;
  return status === 404
    ? "not_enabled"
    : "error";
}

export function showNativeConnectionForm(
  provider: ConnectionProvider,
  showCreate: boolean,
  availability: SharedAwsAvailability,
  nativeRequested: boolean,
): boolean {
  if (!showCreate) return false;
  if (nativeRequested || provider !== "aws") return true;
  return availability === "not_enabled";
}

export function connectionOnboardingPath(
  item: ConnectionCatalogItem | undefined,
  nativeRequested: boolean,
): "shared" | "native" | "unavailable" {
  if (!item) return "unavailable";
  if (nativeRequested && item.native_available) return "native";
  if (item.onboarding_path === "shared" && item.shared_enabled) return "shared";
  if (item.onboarding_path === "native" && item.native_available) return "native";
  return "unavailable";
}

const COVERAGE_NOTES: Record<string, string> = {
  single_region_only: "Reusable AWS access covers one selected Region.",
  additional_aws_planes_require_native: "Additional AWS evidence planes use Denali setup.",
  selected_resource_coverage_requires_native: "Exact Lambda-only coverage currently uses Denali setup.",
  agent_runtime_activity_requires_native: "Foundry agent runtime activity uses Denali setup.",
  shared_activity_window_24_hours: "Activity collection covers up to 24 hours per run.",
  repository_changes_require_explicit_new_selection: "Review and explicitly save repository selection changes.",
  admitted_domain_binding_required: "Choose an approved Workspace domain.",
};

export function connectionCoverageNotes(item: ConnectionCatalogItem): string[] {
  return item.parity_gaps.flatMap((gap) => COVERAGE_NOTES[gap] ? [COVERAGE_NOTES[gap]] : []);
}

export function connectionActionAvailable(connection: Connection, action: "validate" | "collect") {
  if (connection.actions) return connection.actions[action];
  if (connection.lifecycle_state === "disabled") return false;
  if (connection.credential_reference.type.startsWith("platform_shared_") && connection.platform_availability && connection.platform_availability !== "ready") return false;
  return action === "validate" || connection.health_state === "healthy";
}

export type ConnectionJourneyPhase = "grant" | "verify" | "collect";

function journeySteps(grant: ConnectionProgressStepState, verify: ConnectionProgressStepState, collect: ConnectionProgressStepState) {
  return [
    { label: "Grant access", state: grant },
    { label: "Verify access", state: verify },
    { label: "Collect evidence", state: collect },
  ];
}

export function connectionJourney(connection?: Connection, phase: ConnectionJourneyPhase = "grant", busy: string | null = null) {
  if (!connection) {
    if (phase === "grant") return journeySteps("current", "pending", "pending");
    if (phase === "verify") return journeySteps("complete", "current", "pending");
    return journeySteps("complete", "complete", "current");
  }
  const platformUnavailable = connection.platform_availability !== undefined && !["ready", "not_applicable"].includes(connection.platform_availability);
  // The API retains the previous result while a new operation is in flight.
  const progress = getConnectionProgress(connection, busy);
  if (progress && !platformUnavailable) {
    const [grant, verify, collect] = progress.steps;
    return journeySteps(grant.state, verify.state, collect.state);
  }

  const verified = accessVerified(connection) && !platformUnavailable;
  const hasBoundary = connection.credential_reference.type.startsWith("platform_shared_") || connection.last_validation || verified;
  const grantRequired = connection.platform_availability && ["disabled", "needs_scope_grant", "requires_shared_setup"].includes(connection.platform_availability);
  const collection = connectionCollectionStatus(connection);
  return journeySteps(
    grantRequired ? "attention" : hasBoundary ? "complete" : "current",
    verified ? "complete" : platformUnavailable || connection.last_validation ? "attention" : hasBoundary ? "current" : "pending",
    collection.attention ? "attention" : collection.complete ? "complete" : collection.running || verified ? "current" : "pending",
  );
}
