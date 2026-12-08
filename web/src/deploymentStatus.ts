export type DeploymentMode = "active" | "canary" | "draining" | "standby";

export type WorkspaceInitializationIssue = {
  title: string;
  message: string;
  maintenance: boolean;
};

export function deploymentModeFromHealth(health: unknown): DeploymentMode | null {
  if (!health || typeof health !== "object" || !("deployment" in health)) return null;
  const deployment = health.deployment;
  if (!deployment || typeof deployment !== "object" || !("execution_mode" in deployment)) return null;
  const mode = deployment.execution_mode;
  return mode === "active" || mode === "canary" || mode === "draining" || mode === "standby" ? mode : null;
}

export function workspaceInitializationIssue(cause: unknown): WorkspaceInitializationIssue {
  const message = cause instanceof Error ? cause.message : "Unable to authorize this workspace";
  const maintenance = cause instanceof Error && "status" in cause && cause.status === 503
    && message === "deployment is not accepting application work";
  return maintenance ? {
    title: "Workspace update in progress",
    message: "This workspace is temporarily unavailable while an update is completed. Try again shortly.",
    maintenance: true,
  } : { title: "Workspace unavailable", message, maintenance: false };
}
