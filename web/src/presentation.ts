import type {
  Coverage,
  RuntimeDetection,
  RuntimeDetectionEvaluation,
} from "./types";

const ENTRA_RULE_UIDS = new Set([
  "DENALI-RUNTIME-ENTRA-CONSENT-001",
  "DENALI-RUNTIME-ENTRA-FAILURES-001",
]);
const AWS_AGENT_RUNTIME_RULE_UIDS = new Set([
  "DENALI-RUNTIME-AWS-UNDECLARED-MODEL-001",
  "DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001",
  "DENALI-RUNTIME-AWS-RISKY-SEQUENCE-001",
]);
const OPENSHELL_RUNTIME_RULE_UIDS = new Set([
  "DENALI-RUNTIME-OPENSHELL-BOUNDARY-001",
  "DENALI-RUNTIME-OPENSHELL-PROVER-001",
  "DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001",
  "DENALI-RUNTIME-DENIAL-PATH-001",
  "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001",
  "DENALI-RUNTIME-POLICY-MISMATCH-001",
]);

export function applicableDetectionEvaluations(
  evaluations: RuntimeDetectionEvaluation[],
  detections: RuntimeDetection[],
  coverage: Coverage[],
): RuntimeDetectionEvaluation[] {
  const hasEntraEvidence = coverage.some((item) => item.connector_id === "denali.entra_ai");
  const hasAwsAgentRuntimeEvidence = coverage.some(
    (item) => item.plane === "aws_agent_runtime_activity",
  );
  const hasOpenShellEvidence = coverage.some((item) =>
    item.plane?.startsWith("openshell_"),
  );
  const observedRules = new Set(detections.map((item) => item.rule_uid));
  return evaluations.filter(
    (item) =>
      ((!ENTRA_RULE_UIDS.has(item.rule_uid) || hasEntraEvidence) &&
        (!AWS_AGENT_RUNTIME_RULE_UIDS.has(item.rule_uid) || hasAwsAgentRuntimeEvidence) &&
        (!OPENSHELL_RUNTIME_RULE_UIDS.has(item.rule_uid) || hasOpenShellEvidence)) ||
      observedRules.has(item.rule_uid),
  );
}

export function detectionEvaluationStateLabel(
  state: RuntimeDetectionEvaluation["state"],
): string {
  if (state === "complete") return "Evidence complete";
  if (state === "partial") return "Evidence partial";
  if (state === "failed") return "Source failed";
  if (state === "not_supported") return "Not supported";
  return "Evidence missing";
}

export function detectionEvaluationSummary(item: RuntimeDetectionEvaluation): string {
  const detections = item.confirmed_detections;
  const candidates = item.incomplete_candidates;
  const crossed = detections === 1
    ? "1 detection crossed this rule."
    : `${detections} detections crossed this rule.`;

  if (item.detail) {
    return `${crossed} ${item.detail}`;
  }
  if (item.state === "complete") {
    return detections === 0
      ? "No detections crossed this rule in the fully covered evidence."
      : `${crossed} No candidates lacked required evidence.`;
  }
  if (item.state === "partial") {
    const gap = candidates === 1
      ? "1 candidate lacked the required exact evidence."
      : candidates > 1
        ? `${candidates} candidates lacked the required exact evidence.`
        : "Some required source coverage was incomplete.";
    return `${crossed} ${gap} A clean result cannot be claimed.`;
  }
  if (item.state === "failed") {
    return `${crossed} A required source collection failed; a clean result cannot be claimed.`;
  }
  if (item.state === "not_supported") {
    return `${crossed} The required evidence source is not supported for this scope.`;
  }
  return `${crossed} Required source evidence is missing or not yet authoritative; a clean result cannot be claimed.`;
}

export function runtimeDetectionScope(item: RuntimeDetection): string | null {
  const attributes = item.attributes ?? {};
  const candidates: Array<[string, string]> = [
    ["Model identity", "model_natural_key"],
    ["Agent identity", "agent_natural_key"],
    ["Tool identity", "tool_natural_key"],
    ["Observed tool", "observed_tool_uid"],
    ["Actor identity", "actor_uid"],
    ["Correlation", "correlation_id"],
    ["Session", "session_uid_hash"],
  ];
  for (const [label, key] of candidates) {
    const value = attributes[key];
    if (typeof value === "string" && value.trim()) return `${label} · ${value}`;
  }
  return null;
}

export function inventoryEvidenceSummary(
  assertionType: string,
  relationshipCount: number,
): { headline: string; detail: string } {
  const linked = `linked to ${relationshipCount} part${relationshipCount === 1 ? "" : "s"} of the AI system`;
  if (assertionType === "externally_verified") {
    return {
      headline: `This resource is externally verified and ${linked}.`,
      detail: "Security conclusions remain separate from this inventory assertion.",
    };
  }
  if (assertionType === "observed") {
    return {
      headline: `This resource was directly observed and is ${linked}.`,
      detail: "Observation does not by itself establish approval or safety.",
    };
  }
  if (assertionType === "declared") {
    return {
      headline: `This resource is declared by source evidence and ${linked}.`,
      detail: "Source evidence does not establish deployment, runtime use, approval, or safety.",
    };
  }
  return {
    headline: `This resource is inferred from retained evidence and ${linked}.`,
    detail: "Review the evidence before treating this inference as deployed or active.",
  };
}
