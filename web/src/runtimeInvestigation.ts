import type {
  RuntimeDetectionDetail,
  RuntimeDetectionEvaluation,
} from "./types";

export type RuntimeInvestigationAuthority = {
  state: RuntimeDetectionEvaluation["state"];
  confirmed_detections: number;
  incomplete_candidates: number;
  detail: string | null;
  evaluated_at: string | null;
};

export type RuntimeInvestigationChronologyItem = {
  id: string;
  kind: "activity" | "detection" | "evaluation" | "response";
  occurred_at: string;
  title: string;
  detail: string;
  outcome: string;
  source_locator: string | null;
};

export type RuntimeInvestigationPacket = {
  schema: "denali.runtime-investigation.v1";
  exported_at: string;
  detection: {
    id: string;
    correlation_key: string;
    rule_uid: string;
    title: string;
    description: string;
    risk: string;
    investigation_guidance: string;
    severity: RuntimeDetectionDetail["severity"];
    state: RuntimeDetectionDetail["state"];
    confidence: number;
    first_seen_at: string;
    last_seen_at: string;
    last_changed_at: string;
    last_evaluated_at: string;
  };
  authority: RuntimeInvestigationAuthority;
  constraints: string[];
  activities: Array<{
    id: string;
    role: string;
    connector_id: string;
    connection_id: string;
    run_id: string;
    scope_key: string;
    source_uid: string;
    category: string;
    activity_name: string;
    title: string;
    outcome: string;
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
    content_policy: string;
    ingested_at: string;
    evidence: {
      source_type: string;
      locator: string;
      observed_at: string;
    };
  }>;
  assets: Array<{
    id: string;
    role: string;
    kind: string;
    natural_key: string;
    display_name: string;
    governance_status: string;
    lifecycle_state: string;
    assertion_type: string;
    confidence: number;
    evidence: {
      source_type: string;
      locator: string;
      observed_at: string;
    };
  }>;
  responses: Array<{
    id: string;
    action_type: string;
    target_asset_id: string | null;
    target_kind: string | null;
    target_natural_key: string | null;
    target_name: string | null;
    state: string;
    execution_mode: "manual";
    requested_at: string;
    reviewed_at: string | null;
  }>;
  chronology: RuntimeInvestigationChronologyItem[];
  response_boundary: {
    approval_required: true;
    execution_mode: "manual";
    automatic_provider_mutation: false;
  };
  redactions: string[];
};

export function runtimeInvestigationAuthority(
  evaluation: RuntimeDetectionEvaluation | null,
): RuntimeInvestigationAuthority {
  return evaluation
    ? {
        state: evaluation.state,
        confirmed_detections: evaluation.confirmed_detections,
        incomplete_candidates: evaluation.incomplete_candidates,
        detail: evaluation.detail,
        evaluated_at: evaluation.evaluated_at,
      }
    : {
        state: "unknown",
        confirmed_detections: 0,
        incomplete_candidates: 0,
        detail: "No rule evaluation record was available for this retained detection.",
        evaluated_at: null,
      };
}

export function runtimeInvestigationConstraints(
  detail: RuntimeDetectionDetail,
  evaluation: RuntimeDetectionEvaluation | null,
): string[] {
  const constraints: string[] = [];
  if (!evaluation) {
    constraints.push("Rule evaluation authority is unknown because no matching evaluation record is available.");
  } else if (evaluation.state !== "complete") {
    constraints.push(`Rule evaluation authority is ${evaluation.state}; do not interpret this detection as complete coverage.`);
  }
  if (evaluation && evaluation.incomplete_candidates > 0) {
    constraints.push(`${evaluation.incomplete_candidates} candidate${evaluation.incomplete_candidates === 1 ? " is" : "s are"} incomplete and excluded from confirmed detections.`);
  }
  if (detail.activities.length === 0) {
    constraints.push("No runtime activity is linked; the behavioral sequence cannot be independently reviewed here.");
  }
  if (detail.assets.length === 0) {
    constraints.push("No exact inventory asset is linked; affected identity remains unresolved.");
  }
  if (constraints.length === 0) {
    constraints.push("No known evaluation or identity gap is recorded; evidence still requires human interpretation.");
  }
  return constraints;
}

export function runtimeInvestigationChronology(
  detail: RuntimeDetectionDetail,
  evaluation: RuntimeDetectionEvaluation | null,
): RuntimeInvestigationChronologyItem[] {
  const items: RuntimeInvestigationChronologyItem[] = [
    {
      id: `detection:${detail.id}`,
      kind: "detection",
      occurred_at: detail.first_seen_at,
      title: "Detection first observed",
      detail: `${detail.rule_uid} crossed its configured threshold.`,
      outcome: detail.state,
      source_locator: null,
    },
    ...detail.activities.map((activity) => ({
      id: `activity:${activity.id}`,
      kind: "activity" as const,
      occurred_at: activity.occurred_at,
      title: activity.title,
      detail: `${activity.provider} ${activity.category} · ${activity.role}`,
      outcome: activity.outcome,
      source_locator: activity.evidence.locator,
    })),
    ...detail.responses.flatMap((response) => [
      {
        id: `response:${response.id}:requested`,
        kind: "response" as const,
        occurred_at: response.requested_at,
        title: "Manual response proposed",
        detail: `${response.action_type} · ${response.target_name ?? "detection-wide"}`,
        outcome: "awaiting_approval",
        source_locator: null,
      },
      ...(response.reviewed_at
        ? [{
            id: `response:${response.id}:reviewed`,
            kind: "response" as const,
            occurred_at: response.reviewed_at,
            title: "Response review recorded",
            detail: `${response.action_type} remains manual execution.`,
            outcome: response.state,
            source_locator: null,
          }]
        : []),
    ]),
    ...(evaluation
      ? [{
          id: `evaluation:${evaluation.rule_uid}`,
          kind: "evaluation" as const,
          occurred_at: evaluation.evaluated_at,
          title: "Rule authority evaluated",
          detail: `${evaluation.confirmed_detections} confirmed · ${evaluation.incomplete_candidates} incomplete candidates`,
          outcome: evaluation.state,
          source_locator: null,
        }]
      : []),
  ];
  return items.sort((left, right) => {
    const timeOrder = left.occurred_at.localeCompare(right.occurred_at);
    return timeOrder === 0 ? left.id.localeCompare(right.id) : timeOrder;
  });
}

export function buildRuntimeInvestigationPacket(
  detail: RuntimeDetectionDetail,
  evaluation: RuntimeDetectionEvaluation | null,
  exportedAt: string,
): RuntimeInvestigationPacket {
  return {
    schema: "denali.runtime-investigation.v1",
    exported_at: exportedAt,
    detection: {
      id: detail.id,
      correlation_key: detail.correlation_key,
      rule_uid: detail.rule_uid,
      title: detail.title,
      description: detail.description,
      risk: detail.risk,
      investigation_guidance: detail.investigation_guidance,
      severity: detail.severity,
      state: detail.state,
      confidence: detail.confidence,
      first_seen_at: detail.first_seen_at,
      last_seen_at: detail.last_seen_at,
      last_changed_at: detail.last_changed_at,
      last_evaluated_at: detail.last_evaluated_at,
    },
    authority: runtimeInvestigationAuthority(evaluation),
    constraints: runtimeInvestigationConstraints(detail, evaluation),
    activities: detail.activities.map((activity) => ({
      id: activity.id,
      role: activity.role,
      connector_id: activity.connector_id,
      connection_id: activity.connection_id,
      run_id: activity.run_id,
      scope_key: activity.scope_key,
      source_uid: activity.source_uid,
      category: activity.category,
      activity_name: activity.activity_name,
      title: activity.title,
      outcome: activity.outcome,
      provider: activity.provider,
      account_uid: activity.account_uid,
      region: activity.region,
      occurred_at: activity.occurred_at,
      source_observed_at: activity.source_observed_at,
      session_uid: activity.session_uid,
      trace_uid: activity.trace_uid,
      session_key: activity.session_key,
      span_uid: activity.span_uid,
      parent_span_uid: activity.parent_span_uid,
      completed_at: activity.completed_at,
      duration_ms: activity.duration_ms,
      telemetry_convention: activity.telemetry_convention,
      content_policy: activity.content_policy,
      ingested_at: activity.ingested_at,
      evidence: {
        source_type: activity.evidence.source_type,
        locator: activity.evidence.locator,
        observed_at: activity.evidence.observed_at,
      },
    })),
    assets: detail.assets.map((asset) => ({
      id: asset.id,
      role: asset.role,
      kind: asset.kind,
      natural_key: asset.natural_key,
      display_name: asset.display_name,
      governance_status: asset.governance_status,
      lifecycle_state: asset.lifecycle_state,
      assertion_type: asset.assertion_type,
      confidence: asset.confidence,
      evidence: {
        source_type: asset.evidence.source_type,
        locator: asset.evidence.locator,
        observed_at: asset.evidence.observed_at,
      },
    })),
    responses: detail.responses.map((response) => ({
      id: response.id,
      action_type: response.action_type,
      target_asset_id: response.target_asset_id,
      target_kind: response.target_kind,
      target_natural_key: response.target_natural_key,
      target_name: response.target_name,
      state: response.state,
      execution_mode: response.execution_mode,
      requested_at: response.requested_at,
      reviewed_at: response.reviewed_at,
    })),
    chronology: runtimeInvestigationChronology(detail, evaluation),
    response_boundary: {
      approval_required: true,
      execution_mode: "manual",
      automatic_provider_mutation: false,
    },
    redactions: [
      "raw evidence payloads",
      "source attributes",
      "response justification and review notes",
      "requesting and reviewing user identifiers",
    ],
  };
}
