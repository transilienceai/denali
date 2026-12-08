import assert from "node:assert/strict";
import test from "node:test";
import {
  buildRuntimeInvestigationPacket,
  runtimeInvestigationChronology,
  runtimeInvestigationConstraints,
} from "../src/runtimeInvestigation.ts";
import type {
  RuntimeDetectionDetail,
  RuntimeDetectionEvaluation,
} from "../src/types.ts";

const detail: RuntimeDetectionDetail = {
  id: "detection-1",
  correlation_key: "policy:agent-1",
  rule_uid: "DENALI-RUNTIME-POLICY-MISMATCH-001",
  title: "Runtime access conflicts with effective policy",
  description: "A runtime access was observed outside the effective policy.",
  risk: "The runtime may have authority beyond its approved boundary.",
  investigation_guidance: "Review the exact runtime event and policy assertion.",
  severity: "high",
  state: "open",
  confidence: 0.92,
  attributes: { private_source_note: "do-not-export-detection-attribute" },
  resolution_reason: null,
  first_seen_at: "2026-12-08T10:00:00Z",
  last_seen_at: "2026-12-08T10:05:00Z",
  last_changed_at: "2026-12-08T10:06:00Z",
  last_evaluated_at: "2026-12-08T10:07:00Z",
  activities: [{
    id: "activity-1",
    role: "trigger",
    connector_id: "denali.openshell",
    connection_id: "connection-1",
    run_id: "run-1",
    scope_key: "runtime:agent-1",
    source_uid: "event-1",
    category: "tool_invocation",
    activity_name: "network_access",
    title: "Credentialed destination accessed",
    outcome: "success",
    provider: "openshell",
    account_uid: "account-1",
    region: null,
    occurred_at: "2026-12-08T10:01:00Z",
    source_observed_at: "2026-12-08T10:01:01Z",
    session_uid: "session-1",
    trace_uid: "trace-1",
    session_key: "session-key-1",
    span_uid: "span-1",
    parent_span_uid: null,
    completed_at: "2026-12-08T10:01:02Z",
    duration_ms: 1000,
    telemetry_convention: "ocsf-1.4",
    content_policy: "metadata_only",
    evidence: {
      source_type: "openshell_ocsf",
      locator: "ocsf://run-1/event-1",
      observed_at: "2026-12-08T10:01:01Z",
      payload: { bearer_token: "do-not-export-raw-payload" },
    },
    attributes: { source_debug: "do-not-export-activity-attribute" },
    ingested_at: "2026-12-08T10:02:00Z",
  }],
  assets: [{
    id: "asset-1",
    kind: "ai_agent",
    natural_key: "openshell:agent:agent-1",
    display_name: "Payments agent",
    governance_status: "approved",
    lifecycle_state: "active",
    role: "actor",
    assertion_type: "externally_verified",
    confidence: 1,
    attributes: { source_debug: "do-not-export-asset-attribute" },
    evidence: {
      source_type: "openshell_policy",
      locator: "openshell://policy/agent-1/revision-7",
      observed_at: "2026-12-08T09:59:00Z",
      payload: { policy_document: "do-not-export-policy-payload" },
    },
  }],
  responses: [{
    id: "response-1",
    detection_id: "detection-1",
    target_asset_id: "asset-1",
    target_kind: "ai_agent",
    target_natural_key: "openshell:agent:agent-1",
    target_name: "Payments agent",
    action_type: "disable_agent_runtime",
    justification: "do-not-export-response-justification",
    state: "approved",
    execution_mode: "manual",
    requested_by: "do-not-export-requesting-user",
    reviewed_by: "do-not-export-reviewing-user",
    review_note: "do-not-export-review-note",
    requested_at: "2026-12-08T10:03:00Z",
    reviewed_at: "2026-12-08T10:04:00Z",
  }],
};

const evaluation: RuntimeDetectionEvaluation = {
  rule_uid: detail.rule_uid,
  state: "complete",
  confirmed_detections: 1,
  incomplete_candidates: 0,
  detail: "Required policy and runtime planes were evaluated.",
  evaluated_at: "2026-12-08T10:07:00Z",
};

test("investigation packet preserves exact provenance while excluding raw and actor material", () => {
  const packet = buildRuntimeInvestigationPacket(detail, evaluation, "2026-12-08T11:00:00Z");

  assert.equal(packet.schema, "denali.runtime-investigation.v1");
  assert.equal(packet.activities[0].source_uid, "event-1");
  assert.equal(packet.activities[0].evidence.locator, "ocsf://run-1/event-1");
  assert.equal(packet.activities[0].telemetry_convention, "ocsf-1.4");
  assert.equal(packet.activities[0].ingested_at, "2026-12-08T10:02:00Z");
  assert.equal(packet.assets[0].natural_key, "openshell:agent:agent-1");
  assert.equal(packet.assets[0].evidence.locator, "openshell://policy/agent-1/revision-7");
  assert.deepEqual(packet.response_boundary, {
    approval_required: true,
    execution_mode: "manual",
    automatic_provider_mutation: false,
  });

  const serialized = JSON.stringify(packet);
  for (const excluded of [
    "do-not-export-detection-attribute",
    "do-not-export-raw-payload",
    "do-not-export-activity-attribute",
    "do-not-export-asset-attribute",
    "do-not-export-policy-payload",
    "do-not-export-response-justification",
    "do-not-export-requesting-user",
    "do-not-export-reviewing-user",
    "do-not-export-review-note",
  ]) assert.doesNotMatch(serialized, new RegExp(excluded));
});

test("investigation constraints never convert missing coverage into assurance", () => {
  const constrained = runtimeInvestigationConstraints({
    ...detail,
    activities: [],
    assets: [],
  }, null);

  assert.equal(constrained.length, 3);
  assert.match(constrained[0], /authority is unknown/);
  assert.match(constrained[1], /No runtime activity/);
  assert.match(constrained[2], /identity remains unresolved/);

  const complete = runtimeInvestigationConstraints(detail, evaluation);
  assert.deepEqual(complete, ["No known evaluation or identity gap is recorded; evidence still requires human interpretation."]);
});

test("investigation chronology orders evidence and approval events without changing their meaning", () => {
  const chronology = runtimeInvestigationChronology(detail, evaluation);
  assert.deepEqual(chronology.map((item) => item.id), [
    "detection:detection-1",
    "activity:activity-1",
    "response:response-1:requested",
    "response:response-1:reviewed",
    `evaluation:${evaluation.rule_uid}`,
  ]);
  assert.equal(chronology[1].source_locator, "ocsf://run-1/event-1");
  assert.equal(chronology[3].outcome, "approved");
});
