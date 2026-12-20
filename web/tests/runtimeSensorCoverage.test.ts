import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import type { RuntimeSensorCoverageView, runtimeSensorNeedsAttention } from "../src/RuntimeSensorCoverage.tsx";
import type { RuntimeSensorHealth, RuntimeSensorHealthItem } from "../src/api.ts";

let server: ViteDevServer;
let View: ComponentType<Parameters<typeof RuntimeSensorCoverageView>[0]>;
let needsAttention: typeof runtimeSensorNeedsAttention;

before(async () => {
  server = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)),
    configFile: false,
    envDir: false,
    appType: "custom",
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  const module = await server.ssrLoadModule("/src/RuntimeSensorCoverage.tsx");
  View = module.RuntimeSensorCoverageView;
  needsAttention = module.runtimeSensorNeedsAttention;
});

after(async () => { await server?.close(); });

function sensor(overrides: Partial<RuntimeSensorHealthItem> = {}): RuntimeSensorHealthItem {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    display_name: "Eiger runtime sensor",
    environment: "denali-dev",
    source_contract: "runtime_sensor",
    workload_asset_id: "asset:eiger",
    epoch: 1,
    lifecycle_state: "active",
    expected: true,
    enrolled: true,
    expected_cadence_seconds: 60,
    freshness_window_seconds: 300,
    freshness_deadline_at: "2026-12-20T01:05:00Z",
    reporting_state: "fresh",
    source_health_state: "healthy",
    coverage_state: "complete",
    coverage_reasons: [],
    last_initiated_at: "2026-12-20T00:59:29Z",
    last_accepted_at: "2026-12-20T00:59:30Z",
    last_normalized_at: "2026-12-20T00:59:32Z",
    continuity: {
      state: "complete",
      highest_contiguous_sequence: 3,
      highest_accepted_sequence: 3,
      unresolved_gap_count: 0,
      unresolved_sequence_count: 0,
      accepted_count: 3,
      duplicate_count: 0,
      contradiction_count: 0,
      loss_count: 0,
      clock_skew_count: 0,
      last_loss_at: null,
      last_duplicate_at: null,
      last_contradiction_at: null,
      last_clock_skew_at: null,
    },
    schema: {
      state: "supported",
      requested_version: "1",
      resolved_version: "1",
      rejection_count: 0,
      last_rejection_at: null,
      last_unsupported_version: null,
    },
    otlp: {
      applicable: false,
      projection_present: false,
      rejection_count: 0,
      last_rejection_at: null,
      last_rejection_code: null,
      profile_schema: null,
      signal: null,
      record_count: null,
      redacted_attribute_count: null,
      redacted_families: null,
      unmapped_attribute_count: null,
      upstream_dropped_attributes_count: null,
      upstream_dropped_events_count: null,
      upstream_dropped_links_count: null,
    },
    authentication: {
      state: "healthy",
      failure_count: 0,
      last_failure_at: null,
      last_failure_code: null,
      tamper_suspected: false,
    },
    pipeline: {
      state: "complete",
      latest_receipt_id: "22222222-2222-4222-8222-222222222222",
      latest_evidence_accepted_at: "2026-12-20T00:59:30Z",
      normalization_job_id: "33333333-3333-4333-8333-333333333333",
      normalization_state: "succeeded",
      normalization_error_code: null,
      normalization_coverage_state: "complete",
      normalization_completed_at: "2026-12-20T00:59:32Z",
      normalization_lag_seconds: 2,
      evaluation_job_id: "44444444-4444-4444-8444-444444444444",
      evaluation_state: "succeeded",
      evaluation_coverage_state: "complete",
      evaluation_error_code: null,
      evaluation_completed_at: "2026-12-20T00:59:34Z",
      evaluation_lag_seconds: 4,
      behavior_state: "complete",
      source_observed_started_at: "2026-12-20T00:59:25Z",
      source_observed_ended_at: "2026-12-20T00:59:29Z",
    },
    ...overrides,
  };
}

function snapshot(items: RuntimeSensorHealthItem[], overrides: Partial<RuntimeSensorHealth> = {}): RuntimeSensorHealth {
  const coverage = { complete: 0, partial: 0, unknown: 0, not_supported: 0, failed: 0 };
  for (const item of items) coverage[item.coverage_state] += 1;
  return {
    as_of: "2026-12-20T01:00:00Z",
    summary: {
      expected: items.filter((item) => item.expected).length,
      enrolled: items.length,
      pending_enrollment: 0,
      reporting: items.filter((item) => item.reporting_state === "fresh").length,
      fresh: items.filter((item) => item.reporting_state === "fresh").length,
      stale: items.filter((item) => item.reporting_state === "stale").length,
      silent: items.filter((item) => item.reporting_state === "silent").length,
      disabled: items.filter((item) => item.reporting_state === "disabled").length,
      deleted: items.filter((item) => item.reporting_state === "deleted").length,
      source_degraded: items.filter((item) => item.source_health_state !== "healthy").length,
      pipeline_incomplete: items.filter((item) => item.pipeline.state !== "complete").length,
      truncated: false,
      coverage,
    },
    items,
    pending_enrollments: [],
    truncated: { sensors: false, pending_enrollments: false },
    ...overrides,
  };
}

function render(health: RuntimeSensorHealth, canWrite = false) {
  const markup = renderToStaticMarkup(createElement(View, {
    health,
    canWrite,
    onStartEnrollment() {},
    onRevokeEnrollment() {},
    onDisableSensor() {},
    onDeleteSensor() {},
    onRetry() {},
    onViewDetections() {},
  }));
  const dom = new JSDOM(markup);
  return { markup, document: dom.window.document, close: () => dom.window.close() };
}

test("runtime coverage keeps reporting, source health, processing and coverage visibly separate", () => {
  const rendered = render(snapshot([sensor()]));
  try {
    const states = [...rendered.document.querySelectorAll(".runtime-sensor-state")].map((node) => node.textContent?.replace(/\s+/g, " ").trim());
    assert.deepEqual(states, [
      "ReportingFresh",
      "Source healthHealthy",
      "ProcessingComplete",
      "CoverageComplete",
    ]);
    assert.match(rendered.document.querySelector(".runtime-interpretation-boundary")?.textContent ?? "", /Reporting is not a safety verdict/);
    assert.match(rendered.markup, /does not prove that an agent is safe/);
    assert.match(rendered.markup, /Review rule coverage/);
    assert.equal(needsAttention(sensor()), false);
  } finally { rendered.close(); }
});

test("sampled signed ingress rejections remain informational for complete evidence", () => {
  const observed = sensor({
    authentication: {
      state: "informational",
      failure_count: 3,
      last_failure_at: "2026-12-20T00:59:58Z",
      last_failure_code: "body_digest_mismatch",
      tamper_suspected: true,
    },
  });
  const health = snapshot([observed]);
  const rendered = render(health);
  try {
    assert.equal(needsAttention(observed), false);
    assert.equal(health.summary.source_degraded, 0);
    assert.equal(health.summary.coverage.complete, 1);
    assert.match(rendered.markup, /Rejected ingress/);
    assert.match(rendered.markup, /3 sampled rejected requests/);
    assert.match(rendered.markup, /signed content mismatch observed/);
    assert.match(rendered.markup, /informational only/);
  } finally { rendered.close(); }
});

test("silence, unsupported schema, loss, contradiction and evaluation lag stay explicit", () => {
  const degraded = sensor({
    reporting_state: "silent",
    source_health_state: "unsupported",
    coverage_state: "not_supported",
    coverage_reasons: ["never_reported", "unsupported_schema", "no_evidence"],
    last_accepted_at: null,
    last_normalized_at: null,
    continuity: {
      ...sensor().continuity,
      state: "incomplete",
      unresolved_gap_count: 1,
      unresolved_sequence_count: 4,
      loss_count: 2,
      contradiction_count: 1,
      last_loss_at: "2026-12-20T00:58:00Z",
      last_contradiction_at: "2026-12-20T00:58:30Z",
    },
    schema: { ...sensor().schema, state: "unsupported", rejection_count: 3, last_unsupported_version: "2" },
    authentication: { ...sensor().authentication, state: "informational", failure_count: 1, tamper_suspected: true },
    pipeline: { ...sensor().pipeline, state: "no_evidence", evaluation_lag_seconds: 7, behavior_state: "unsupported" },
  });
  const rendered = render(snapshot([degraded]));
  try {
    const states = [...rendered.document.querySelectorAll(".runtime-sensor-state")].map((node) => node.textContent ?? "");
    assert.match(states[0]!, /ReportingSilent/);
    assert.match(states[1]!, /Source healthUnsupported/);
    assert.match(states[2]!, /ProcessingNo Evidence/);
    assert.match(states[3]!, /CoverageNot Supported/);
    const detail = rendered.document.querySelector(".runtime-sensor-evidence")?.textContent ?? "";
    assert.match(detail, /Explicit loss2/);
    assert.match(detail, /Contradictions1/);
    assert.match(detail, /Unsupported/);
    assert.match(detail, /signed content mismatch observed/);
    assert.match(detail, /Evaluation lag7s/);
    assert.equal(needsAttention(degraded), true);
  } finally { rendered.close(); }
});

test("expected but unenrolled sources and bounded snapshots cannot look complete", () => {
  const base = snapshot([]);
  const health: RuntimeSensorHealth = {
    ...base,
    summary: { ...base.summary, expected: 1, pending_enrollment: 1, truncated: true },
    pending_enrollments: [{
      id: "55555555-5555-4555-8555-555555555555",
      display_name: "Expected OpenShell sender",
      environment: "denali-dev",
      source_contract: "openshell",
      workload_asset_id: null,
      expected_cadence_seconds: 300,
      state: "pending",
      expected: true,
      enrolled: false,
      created_at: "2026-12-20T00:55:00Z",
      expires_at: "2026-12-20T01:05:00Z",
    }],
    truncated: { sensors: true, pending_enrollments: false },
  };
  const rendered = render(health);
  try {
    assert.match(rendered.markup, /Expected but not enrolled/);
    assert.match(rendered.markup, /cannot establish runtime coverage until enrollment completes/);
    assert.match(rendered.markup, /Partial inventory shown/);
    assert.match(rendered.markup, /must not be interpreted as complete estate coverage/);
  } finally { rendered.close(); }
});

test("an empty estate is labeled unknown rather than safe", () => {
  const rendered = render(snapshot([]));
  try {
    assert.match(rendered.markup, /No runtime evidence coverage is established/);
    assert.match(rendered.markup, /unknown coverage—not evidence that production is safe/);
    assert.doesNotMatch(rendered.document.querySelector(".runtime-sensor-empty.unknown")?.textContent ?? "", /complete|healthy/i);
  } finally { rendered.close(); }
});

test("member and administrator controls remain visibly separated", () => {
  const pending: RuntimeSensorHealth["pending_enrollments"][number] = {
    id: "55555555-5555-4555-8555-555555555555",
    display_name: "Pending Eiger OpenShell",
    environment: "denali-prod",
    source_contract: "openshell",
    workload_asset_id: null,
    expected_cadence_seconds: 60,
    state: "pending",
    expected: true,
    enrolled: false,
    created_at: "2026-12-20T00:55:00Z",
    expires_at: "2026-12-20T01:05:00Z",
  };
  const health = snapshot([sensor()], {
    pending_enrollments: [pending],
    summary: { ...snapshot([sensor()]).summary, expected: 2, pending_enrollment: 1 },
  });
  const member = render(health, false);
  const admin = render(health, true);
  try {
    assert.match(member.markup, /Read-only runtime evidence/);
    assert.doesNotMatch(member.markup, /Enroll sender|>Disable<|>Revoke</);
    assert.doesNotMatch(admin.markup, /Read-only runtime evidence/);
    assert.match(admin.markup, /Enroll sender/);
    assert.match(admin.markup, />Disable</);
    assert.match(admin.markup, />Revoke/);
  } finally {
    member.close();
    admin.close();
  }
});

test("OTLP metadata health remains explicit without embedding enrollment controls in health cards", () => {
  const otlp = sensor({
    source_contract: "otlp_genai",
    display_name: "Eiger OTLP metadata",
    otlp: {
      applicable: true,
      projection_present: true,
      rejection_count: 0,
      last_rejection_at: null,
      last_rejection_code: null,
      profile_schema: "denali.otlp_genai.metadata.v1",
      signal: "traces",
      record_count: 37,
      redacted_attribute_count: 9,
      redacted_families: ["model_input", "model_output"],
      unmapped_attribute_count: 2,
      upstream_dropped_attributes_count: 0,
      upstream_dropped_events_count: 0,
      upstream_dropped_links_count: 0,
    },
  });
  const rendered = render(snapshot([otlp]), true);
  try {
    assert.match(rendered.markup, /OTLP GenAI metadata/);
    assert.match(rendered.markup, /OTLP projection/);
    assert.match(rendered.markup, /37 traces/);
    assert.match(rendered.markup, /9 content attributes redacted/);
    assert.doesNotMatch(rendered.markup, /option value="otlp_genai"/);
  } finally { rendered.close(); }
});

test("Agent Beacon health remains readable as compatibility-only metadata", () => {
  const beacon = sensor({
    id: "66666666-6666-4666-8666-666666666666",
    source_contract: "agent_beacon",
    display_name: "Eiger Agent Beacon adapter",
  });
  const base = snapshot([beacon]);
  const health: RuntimeSensorHealth = {
    ...base,
    summary: { ...base.summary, expected: 2, pending_enrollment: 1 },
    pending_enrollments: [{
      id: "77777777-7777-4777-8777-777777777777",
      display_name: "Existing Agent Beacon expectation",
      environment: "denali-dev",
      source_contract: "agent_beacon",
      workload_asset_id: null,
      expected_cadence_seconds: 300,
      state: "pending",
      expected: true,
      enrolled: false,
      created_at: "2026-12-20T00:55:00Z",
      expires_at: "2026-12-20T01:05:00Z",
    }],
  };
  const rendered = render(health, true);
  try {
    const card = rendered.document.querySelector<HTMLElement>(".runtime-sensor-card");
    const heading = card?.querySelector("h4");
    assert.ok(card);
    assert.equal(card.getAttribute("aria-labelledby"), heading?.id);
    assert.equal(heading?.textContent, "Eiger Agent Beacon adapter");
    assert.match(card.textContent ?? "", /Agent Beacon harness metadata/);
    assert.match(card.textContent ?? "", /Existing sources only/);
    assert.match(card.textContent ?? "", /New enrollment and installation are not available/);
    assert.match(card.textContent ?? "", /Denali may retain harness, action, model, tool, decision, timing, status and destination metadata/);
    assert.match(card.textContent ?? "", /Prompts, responses, command lines, tool arguments\/results, file paths, local identities and arbitrary fields are excluded before transport/);
    assert.match(rendered.document.querySelector(".runtime-pending-enrollment")?.textContent ?? "", /Existing Agent Beacon expectationAgent Beacon/);
  } finally { rendered.close(); }
});

test("runtime coverage tolerates a pre-OTLP health response during rolling deploy", () => {
  const oldResponse = sensor({ otlp: undefined });
  const rendered = render(snapshot([oldResponse]));
  try {
    assert.match(rendered.markup, /Eiger runtime sensor/);
    const states = [...rendered.document.querySelectorAll(".runtime-sensor-state")]
      .map((node) => node.textContent?.replace(/\s+/g, " ").trim());
    assert.ok(states.includes("ProcessingComplete"));
    assert.doesNotMatch(rendered.markup, /OTLP projection/);
  } finally { rendered.close(); }
});
