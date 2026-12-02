import { Clock3 } from "lucide-react";
import type { DeploymentMode } from "./deploymentStatus";

export function WorkspaceUpdateNotice({ mode }: { mode: DeploymentMode | null }) {
  if (mode !== "canary") return null;
  return <section className="workspace-update-notice" role="status" aria-live="polite" aria-atomic="true">
    <Clock3 aria-hidden="true" />
    <div>
      <strong>Workspace temporarily read-only while an update is verified</strong>
      <p>You can review existing data. Changes and collection actions are paused during this check.</p>
    </div>
  </section>;
}
