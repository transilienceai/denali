import assert from "node:assert/strict";
import test from "node:test";
import {
  activeInvestigationForDetection,
  availableSupportingDetections,
  filterInvestigations,
  investigationEventPresentation,
} from "../src/investigationCasework.ts";
import type {
  InvestigationEvent,
  RuntimeDetection,
  RuntimeInvestigation,
  RuntimeInvestigationDetail,
} from "../src/types.ts";

const cases: RuntimeInvestigation[] = [
  {
    id: "case-1", primary_detection_id: "detection-1", title: "Credential path review",
    summary: "Review the alternate execution path.", status: "in_progress", priority: "high",
    created_by: "user-1", owner_user_id: "user-1", version: 2,
    created_at: "2026-12-08T10:00:00Z", updated_at: "2026-12-08T11:00:00Z", closed_at: null,
    primary_detection_rule_uid: "DENALI-RUNTIME-ACCESS-001", primary_detection_title: "Runtime access mismatch",
    primary_detection_severity: "high", primary_detection_state: "open", primary_detection_confidence: 0.9,
    detection_count: 2, event_count: 3,
  },
  {
    id: "case-2", primary_detection_id: "detection-2", title: "Telemetry review",
    summary: "", status: "open", priority: "medium", created_by: "user-2", owner_user_id: null,
    version: 1, created_at: "2026-12-08T09:00:00Z", updated_at: "2026-12-08T09:00:00Z", closed_at: null,
    primary_detection_rule_uid: "DENALI-RUNTIME-TELEMETRY-001", primary_detection_title: "Telemetry interrupted",
    primary_detection_severity: "medium", primary_detection_state: "open", primary_detection_confidence: 0.7,
    detection_count: 1, event_count: 1,
  },
];

test("case queue filters preserve triage, ownership, and searchable rule context", () => {
  assert.deepEqual(filterInvestigations(cases, {
    query: "access-001", status: "all", priority: "high", ownership: "assigned",
  }).map((item) => item.id), ["case-1"]);
  assert.deepEqual(filterInvestigations(cases, {
    query: "telemetry", status: "open", priority: "all", ownership: "unassigned",
  }).map((item) => item.id), ["case-2"]);
});

test("only active primary cases block duplicate case creation", () => {
  assert.equal(activeInvestigationForDetection(cases, "detection-1")?.id, "case-1");
  assert.equal(activeInvestigationForDetection([{ ...cases[0], status: "closed" }], "detection-1"), null);
});

test("supporting candidates exclude primary and already-linked detections", () => {
  const detection = (id: string): RuntimeDetection => ({
    id, correlation_key: id, rule_uid: `RULE-${id}`, title: id, description: "", risk: "",
    investigation_guidance: "", severity: "medium", state: "open", confidence: 0.8,
    attributes: {}, resolution_reason: null, first_seen_at: "2026-12-08T10:00:00Z",
    last_seen_at: "2026-12-08T10:00:00Z", last_changed_at: "2026-12-08T10:00:00Z",
    last_evaluated_at: "2026-12-08T10:00:00Z", activity_count: 1, asset_count: 1,
  });
  const detail = {
    ...cases[0], primary_detection: { ...detection("detection-1"), role: "primary" as const },
    supporting_detections: [{ ...detection("detection-2"), role: "supporting" as const }],
    events: [], events_truncated: false,
  } as RuntimeInvestigationDetail;
  assert.deepEqual(
    availableSupportingDetections([detection("detection-1"), detection("detection-2"), detection("detection-3")], detail).map((item) => item.id),
    ["detection-3"],
  );
});

test("history descriptions expose state changes without leaking user identifiers", () => {
  const event: InvestigationEvent = {
    id: 1, event_type: "owner_changed", actor_user_id: "user-sensitive",
    details: { from: null, to: "user-sensitive" }, created_at: "2026-12-08T10:00:00Z",
  };
  const presentation = investigationEventPresentation(event);
  assert.equal(presentation.title, "Ownership changed");
  assert.match(presentation.detail, /acting analyst/);
  assert.doesNotMatch(presentation.detail, /user-sensitive/);
});
