import type { Connection } from "./types";
import { connectionCollectionStatus } from "./connectionCollections.ts";
import { githubSourceCollectionProgress } from "./githubSourceCollectionProgress.ts";

export type ConnectionProgressStepState = "complete" | "current" | "pending" | "attention";

export type ConnectionProgress = {
  phase: "preparing" | "validating" | "collecting";
  eyebrow: string;
  title: string;
  detail: string;
  steps: Array<{
    label: string;
    state: ConnectionProgressStepState;
  }>;
};

const PROVIDER_LABELS: Record<Connection["provider"], string> = {
  aws: "AWS",
  azure: "Azure",
  azure_repos: "Azure Repos",
  entra: "Microsoft Entra",
  gcp: "Google Cloud",
  github: "GitHub",
  google_workspace: "Google Workspace",
};

export function busyAction(connection: Connection, busy: string | null) {
  const suffix = `:${connection.id}`;
  return busy?.endsWith(suffix) ? busy.slice(0, -suffix.length) : null;
}

/** Exact-resource access can pass while account-wide coverage stays partial. */
export function accessVerified(connection: Connection) {
  if (connection.health_state === "healthy") return true;
  const validation = connection.last_validation;
  return connection.configuration?.coverage_mode === "selected-resource"
    && validation?.credential_state === "passed"
    && validation.results?.length === 2
    && validation.results.every((result) => result.state === "passed")
    && connection.actions?.collect === true;
}

export function getConnectionProgress(connection: Connection, busy: string | null): ConnectionProgress | null {
  const provider = PROVIDER_LABELS[connection.provider];
  const action = busyAction(connection, busy);
  const collecting = connectionCollectionStatus(connection).running || action?.startsWith("collect") === true;
  const validating = connection.validation_state === "running"
    || action === "validate"
    || action === "complete"
    || (connection.provider === "aws" && action === "launch");
  const preparing = action === "launch" && connection.provider !== "aws";
  const initialAwsOnboarding = connection.provider === "aws"
    && validating
    && connection.last_validation === null;

  if (validating) {
    if (initialAwsOnboarding) {
      return {
        phase: "validating",
        eyebrow: "AWS SETUP IN PROGRESS",
        title: "Waiting for the AWS role and validating access",
        detail: "CloudFormation must create this connection's IAM role before Denali can assume it. Denali retries every 10 seconds for up to 15 minutes, then validates the declared read-only access. You can safely leave and return. If AWS rolls the stack back, review the stack Events; Denali will show the final access failure when this window ends.",
        steps: [
          { label: "Deploy IAM role", state: "current" },
          { label: "Validate access", state: "pending" },
          { label: "Collect evidence", state: "pending" },
        ],
      };
    }
    return {
      phase: "validating",
      eyebrow: "VALIDATION IN PROGRESS",
      title: `${provider} access is being validated`,
      detail: "Denali is checking the declared read-only access in the background. This page refreshes automatically, and it is safe to leave and return. Healthy validation automatically continues to first evidence collection.",
      steps: [
        { label: "Access setup", state: "complete" },
        { label: "Validate access", state: "current" },
        { label: "Collect evidence", state: "pending" },
      ],
    };
  }

  if (collecting) {
    const validationState: ConnectionProgressStepState = accessVerified(connection) ? "complete" : "attention";
    const sourceProgress = githubSourceCollectionProgress(connection);
    return {
      phase: "collecting",
      eyebrow: "EVIDENCE COLLECTION IN PROGRESS",
      title: sourceProgress?.title ?? `${provider} evidence is being collected`,
      detail: sourceProgress ? `${sourceProgress.summary}. ${sourceProgress.detail}` : "Denali is reading the declared evidence planes in the background. This page refreshes automatically, and it is safe to leave and return.",
      steps: [
        { label: "Access setup", state: "complete" },
        { label: "Validate access", state: validationState },
        { label: "Collect evidence", state: "current" },
      ],
    };
  }

  if (preparing) {
    return {
      phase: "preparing",
      eyebrow: "PREPARING SECURE SETUP",
      title: `${provider} setup is being prepared`,
      detail: "Denali is creating the short-lived, reviewable setup instructions for this connection.",
      steps: [
        { label: "Access setup", state: "current" },
        { label: "Validate access", state: "pending" },
        { label: "Collect evidence", state: "pending" },
      ],
    };
  }

  return null;
}
