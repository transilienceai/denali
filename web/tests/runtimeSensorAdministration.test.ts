import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement, type ComponentType } from "react";
import type { Root } from "react-dom/client";
import { createServer, type ViteDevServer } from "vite";
import type { RuntimeSensorCoverage } from "../src/RuntimeSensorCoverage.tsx";
import type { RuntimeSensorEnrollment, RuntimeSensorHealth, RuntimeSensorHealthItem } from "../src/api.ts";
import type { Asset } from "../src/types.ts";

let dom: JSDOM;
let server: ViteDevServer;
let createRoot: typeof import("react-dom/client").createRoot;
let Component: ComponentType<Parameters<typeof RuntimeSensorCoverage>[0]>;
let client: typeof import("../src/api.ts").api;
let container: HTMLElement;
let root: Root;
const globals = new Map<string, PropertyDescriptor | undefined>();

const emptyHealth: RuntimeSensorHealth = {
  as_of: "2026-12-20T01:00:00Z",
  summary: {
    expected: 0, enrolled: 0, pending_enrollment: 0, reporting: 0, fresh: 0,
    stale: 0, silent: 0, disabled: 0, deleted: 0, source_degraded: 0,
    pipeline_incomplete: 0, truncated: false,
    coverage: { complete: 0, partial: 0, unknown: 0, not_supported: 0, failed: 0 },
  },
  items: [], pending_enrollments: [],
  truncated: { sensors: false, pending_enrollments: false },
};

const workload: Asset = {
  id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  kind: "ai_workload",
  natural_key: "k8s:eiger:agent",
  governance_status: "approved",
  lifecycle_state: "active",
  owner: null,
  first_seen_at: "2026-12-20T00:00:00Z",
  last_seen_at: "2026-12-20T00:00:00Z",
  last_changed_at: "2026-12-20T00:00:00Z",
  display_name: "Eiger isolated agent",
  attributes: null,
  assertion_type: "observed",
  confidence: 1,
  connector_id: "eiger.acceptance",
  connection_id: null,
};

const created: RuntimeSensorEnrollment = {
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  display_name: "Eiger process sensor",
  environment: "denali-prod",
  source_contract: "runtime_sensor",
  workload_asset_id: workload.id,
  expected_cadence_seconds: 60,
  state: "pending",
  expires_at: "2026-12-20T01:15:00Z",
  enrollment_token: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
};

const createdOtlp: RuntimeSensorEnrollment = {
  ...created,
  display_name: "Eiger OTLP exporter",
  source_contract: "otlp_genai",
  enrollment_token: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
};

const unexpectedAgentBeaconEnrollment: RuntimeSensorEnrollment = {
  ...created,
  display_name: "Eiger Agent Beacon adapter",
  source_contract: "agent_beacon",
  enrollment_token: "ccccccccccccccccccccccccccccccccccccccccccc",
};

function sensor(id: string, lifecycle_state: RuntimeSensorHealthItem["lifecycle_state"]): RuntimeSensorHealthItem {
  const inactive = lifecycle_state !== "active";
  return {
    id,
    display_name: lifecycle_state === "active" ? "Eiger active sensor" : "Eiger disabled sensor",
    environment: "denali-prod",
    source_contract: "runtime_sensor",
    workload_asset_id: workload.id,
    epoch: 1,
    lifecycle_state,
    expected: !inactive,
    enrolled: true,
    expected_cadence_seconds: 60,
    freshness_window_seconds: 300,
    freshness_deadline_at: "2026-12-20T01:05:00Z",
    reporting_state: inactive ? "disabled" : "fresh",
    source_health_state: inactive ? "disabled" : "healthy",
    coverage_state: inactive ? "unknown" : "complete",
    coverage_reasons: inactive ? ["sensor_disabled"] : [],
    last_initiated_at: "2026-12-20T00:59:29Z",
    last_accepted_at: "2026-12-20T00:59:30Z",
    last_normalized_at: "2026-12-20T00:59:32Z",
    continuity: {
      state: "complete", highest_contiguous_sequence: 1, highest_accepted_sequence: 1,
      unresolved_gap_count: 0, unresolved_sequence_count: 0, accepted_count: 1,
      duplicate_count: 0, contradiction_count: 0, loss_count: 0, clock_skew_count: 0,
      last_loss_at: null, last_duplicate_at: null, last_contradiction_at: null, last_clock_skew_at: null,
    },
    schema: { state: "supported", requested_version: "1", resolved_version: "1", rejection_count: 0, last_rejection_at: null, last_unsupported_version: null },
    otlp: {
      applicable: false, projection_present: false, rejection_count: 0,
      last_rejection_at: null, last_rejection_code: null, profile_schema: null,
      signal: null, record_count: null, redacted_attribute_count: null,
      redacted_families: null, unmapped_attribute_count: null,
      upstream_dropped_attributes_count: null, upstream_dropped_events_count: null,
      upstream_dropped_links_count: null,
    },
    authentication: { state: "healthy", failure_count: 0, last_failure_at: null, last_failure_code: null, tamper_suspected: false },
    pipeline: {
      state: "complete", latest_receipt_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      latest_evidence_accepted_at: "2026-12-20T00:59:30Z",
      normalization_job_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", normalization_state: "succeeded",
      normalization_error_code: null, normalization_coverage_state: "complete",
      normalization_completed_at: "2026-12-20T00:59:32Z", normalization_lag_seconds: 2,
      evaluation_job_id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", evaluation_state: "succeeded",
      evaluation_coverage_state: "complete", evaluation_error_code: null,
      evaluation_completed_at: "2026-12-20T00:59:34Z", evaluation_lag_seconds: 4,
      behavior_state: "complete", source_observed_started_at: "2026-12-20T00:59:25Z",
      source_observed_ended_at: "2026-12-20T00:59:29Z",
    },
  };
}

before(async () => {
  dom = new JSDOM("<!doctype html><body></body>", { url: "https://denali.transilience.cloud/sources" });
  for (const [key, value] of Object.entries({
    window: dom.window,
    document: dom.window.document,
    navigator: dom.window.navigator,
    HTMLElement: dom.window.HTMLElement,
    HTMLInputElement: dom.window.HTMLInputElement,
    HTMLSelectElement: dom.window.HTMLSelectElement,
    IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    globals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  Object.defineProperty(dom.window.navigator, "clipboard", {
    configurable: true,
    value: { writeText: async () => undefined },
  });
  ({ createRoot } = await import("react-dom/client"));
  server = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false,
    appType: "custom", server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  Component = (await server.ssrLoadModule("/src/RuntimeSensorCoverage.tsx")).RuntimeSensorCoverage;
  client = (await server.ssrLoadModule("/src/api.ts")).api;
});

beforeEach(() => {
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

after(async () => {
  await server.close();
  dom.window.close();
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

async function settle() {
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
}

function button(label: string) {
  const match = [...container.querySelectorAll<HTMLButtonElement>("button")]
    .find((element) => element.textContent?.trim() === label);
  assert.ok(match, `Missing button: ${label}`);
  return match;
}

async function inputValue(element: HTMLInputElement, value: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value")!.set!.call(element, value);
    element.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
}

async function selectValue(element: HTMLSelectElement, value: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLSelectElement.prototype, "value")!.set!.call(element, value);
    element.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
  });
}

test("an administrator creates a tenant-implicit exact-workload enrollment and clears the one-time token", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalCreate = client.createRuntimeSensorEnrollment;
  const requests: Array<Record<string, unknown>> = [];
  client.runtimeEvidenceHealth = async () => emptyHealth;
  client.createRuntimeSensorEnrollment = async (input) => { requests.push(input); return created; };

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [workload] }));
      await settle();
    });
    await act(async () => button("Enroll sender").click());
    assert.match(container.textContent ?? "", /active Organization and hosted environment are resolved by the server/i);

    const name = container.querySelector<HTMLInputElement>('.runtime-enrollment-form input');
    const selects = container.querySelectorAll<HTMLSelectElement>('.runtime-enrollment-form select');
    assert.ok(name);
    assert.equal(selects.length, 3);
    await inputValue(name, " Eiger process sensor ");
    await selectValue(selects[2]!, workload.id);
    const form = container.querySelector<HTMLFormElement>(".runtime-enrollment-form");
    assert.ok(form);
    await act(async () => {
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await settle();
    });

    assert.deepEqual(requests, [{
      display_name: "Eiger process sensor",
      source_contract: "runtime_sensor",
      expected_cadence_seconds: 60,
      workload_asset_id: workload.id,
    }]);
    assert.match(container.textContent ?? "", /Copy the token once/);
    assert.equal(container.querySelector("[data-sensitive='true']")?.textContent, created.enrollment_token);
    assert.match(container.textContent ?? "", /denali-runtime-sensor-sender/);
    assert.doesNotMatch(container.querySelectorAll("code")[1]?.textContent ?? "", new RegExp(created.enrollment_token));

    await act(async () => button("Close").click());
    assert.equal(container.querySelector("[data-sensitive='true']"), null);
    assert.doesNotMatch(container.textContent ?? "", new RegExp(created.enrollment_token));
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.createRuntimeSensorEnrollment = originalCreate;
  }
});

test("an administrator can enroll the metadata-only OTLP sender without exposing its key", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalCreate = client.createRuntimeSensorEnrollment;
  const requests: Array<Record<string, unknown>> = [];
  client.runtimeEvidenceHealth = async () => emptyHealth;
  client.createRuntimeSensorEnrollment = async (input) => { requests.push(input); return createdOtlp; };

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [workload] }));
      await settle();
    });
    await act(async () => button("Enroll sender").click());

    const name = container.querySelector<HTMLInputElement>(".runtime-enrollment-form input");
    const selects = container.querySelectorAll<HTMLSelectElement>(".runtime-enrollment-form select");
    assert.ok(name);
    assert.match(selects[0]?.textContent ?? "", /OTLP GenAI · OpenTelemetry and OpenInference metadata/);
    assert.equal(selects[0]?.querySelector('option[value="agent_beacon"]'), null);
    await inputValue(name, "Eiger OTLP exporter");
    await selectValue(selects[0]!, "otlp_genai");
    assert.match(container.querySelector(".runtime-enrollment-privacy")?.textContent ?? "", /accepts only a closed metadata recipe/i);
    assert.match(container.querySelector(".runtime-enrollment-privacy")?.textContent ?? "", /Raw OTLP, prompts, responses/);

    const form = container.querySelector<HTMLFormElement>(".runtime-enrollment-form");
    assert.ok(form);
    await act(async () => {
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await settle();
    });

    assert.deepEqual(requests, [{
      display_name: "Eiger OTLP exporter",
      source_contract: "otlp_genai",
      expected_cadence_seconds: 60,
      workload_asset_id: null,
    }]);
    const commands = [
      ...container.querySelectorAll(".runtime-enrollment-result code:not([data-sensitive])"),
    ].map((item) => item.textContent ?? "");
    assert.ok(commands.includes("python -m pip install 'denali-ai-security[otlp-sender]'"));
    assert.ok(commands.includes("install -d -m 0700 /var/lib/denali/otlp-genai-sender"));
    const sender = commands.find((item) => item.startsWith("denali-otlp-genai-sender ")) ?? "";
    assert.match(sender, /denali-otlp-genai-sender --state-dir \/var\/lib\/denali\/otlp-genai-sender enroll/);
    const project = readFileSync(new URL("../../pyproject.toml", import.meta.url), "utf8");
    assert.match(project, /denali-otlp-genai-sender\s*=\s*"denali\.eiger_otlp_sender:main"/);
    assert.ok(commands.every((command) => !command.includes(createdOtlp.enrollment_token)));
    assert.match(container.textContent ?? "", /creates and retains its Ed25519 private key/i);
    assert.equal(container.querySelector("[data-sensitive='true']")?.textContent, createdOtlp.enrollment_token);
    for (const label of container.querySelectorAll<HTMLLabelElement>(".runtime-enrollment-result label")) {
      assert.equal(label.control?.tagName, "OUTPUT");
    }

    await act(async () => button("Close").click());
    assert.doesNotMatch(container.textContent ?? "", new RegExp(createdOtlp.enrollment_token));
    await act(async () => button("Enroll sender").click());
    assert.equal(container.querySelector("[data-sensitive='true']"), null);
    assert.ok(container.querySelector(".runtime-enrollment-form"));
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.createRuntimeSensorEnrollment = originalCreate;
  }
});

test("Agent Beacon cannot be selected or activated from sender enrollment", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalCreate = client.createRuntimeSensorEnrollment;
  const requests: Array<Record<string, unknown>> = [];
  client.runtimeEvidenceHealth = async () => emptyHealth;
  client.createRuntimeSensorEnrollment = async (input) => {
    requests.push(input);
    return unexpectedAgentBeaconEnrollment;
  };

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [] }));
      await settle();
    });
    await act(async () => button("Enroll sender").click());

    const contract = container.querySelector<HTMLSelectElement>(".runtime-enrollment-form select");
    const name = container.querySelector<HTMLInputElement>(".runtime-enrollment-form input");
    assert.ok(contract);
    assert.ok(name);
    assert.deepEqual([...contract.options].map((option) => option.value), [
      "runtime_sensor",
      "openshell",
      "otlp_genai",
    ]);
    assert.doesNotMatch(container.textContent ?? "", /Agent Beacon · agent harness metadata/);
    await inputValue(name, "Eiger runtime sensor");

    const form = container.querySelector<HTMLFormElement>(".runtime-enrollment-form");
    assert.ok(form);
    await act(async () => {
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await settle();
    });

    assert.deepEqual(requests, [{
      display_name: "Eiger runtime sensor",
      source_contract: "runtime_sensor",
      expected_cadence_seconds: 60,
      workload_asset_id: null,
    }]);
    assert.match(container.querySelector("[role='alert']")?.textContent ?? "", /Agent Beacon enrollment and installation are not available yet/);
    assert.equal(container.querySelector("[data-sensitive='true']"), null);
    assert.doesNotMatch(container.textContent ?? "", /denali-agent-beacon-sender|denali-ai-security\[sensor\]/);
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.createRuntimeSensorEnrollment = originalCreate;
  }
});

test("an enrollment token remains selectable when clipboard access fails", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalCreate = client.createRuntimeSensorEnrollment;
  const originalClipboard = Object.getOwnPropertyDescriptor(dom.window.navigator, "clipboard");
  client.runtimeEvidenceHealth = async () => emptyHealth;
  client.createRuntimeSensorEnrollment = async () => createdOtlp;
  Object.defineProperty(dom.window.navigator, "clipboard", {
    configurable: true,
    value: { writeText: async () => { throw new Error("clipboard denied"); } },
  });

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [] }));
      await settle();
    });
    await act(async () => button("Enroll sender").click());
    const name = container.querySelector<HTMLInputElement>(".runtime-enrollment-form input");
    assert.ok(name);
    await inputValue(name, "Eiger OTLP exporter");
    const select = container.querySelector<HTMLSelectElement>(".runtime-enrollment-form select");
    assert.ok(select);
    await selectValue(select, "otlp_genai");
    const form = container.querySelector<HTMLFormElement>(".runtime-enrollment-form");
    assert.ok(form);
    await act(async () => {
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await settle();
    });
    await act(async () => {
      button("Copy token").click();
      await settle();
    });
    assert.match(container.querySelector("[role='alert']")?.textContent ?? "", /Clipboard access failed/);
    assert.equal(container.querySelector("[data-sensitive='true']")?.textContent, createdOtlp.enrollment_token);
  } finally {
    if (originalClipboard) Object.defineProperty(dom.window.navigator, "clipboard", originalClipboard);
    else Reflect.deleteProperty(dom.window.navigator, "clipboard");
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.createRuntimeSensorEnrollment = originalCreate;
  }
});

test("enrollment exposes distinct pending and failure states while retaining the safe form", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalCreate = client.createRuntimeSensorEnrollment;
  let rejectCreate: ((reason?: unknown) => void) | undefined;
  client.runtimeEvidenceHealth = async () => emptyHealth;
  client.createRuntimeSensorEnrollment = () => new Promise((_resolve, reject) => { rejectCreate = reject; });

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [workload] }));
      await settle();
    });
    await act(async () => button("Enroll sender").click());
    const name = container.querySelector<HTMLInputElement>(".runtime-enrollment-form input");
    assert.ok(name);
    await inputValue(name, "Eiger OTLP exporter");
    const form = container.querySelector<HTMLFormElement>(".runtime-enrollment-form");
    assert.ok(form);
    await act(async () => {
      form.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await settle();
    });

    assert.equal(form.getAttribute("aria-busy"), "true");
    assert.equal(name.disabled, true);
    assert.equal([...form.querySelectorAll("select")].every((element) => element.disabled), true);
    assert.equal(button("Creating…").disabled, true);

    await act(async () => {
      rejectCreate?.(new Error("Enrollment service unavailable"));
      await settle();
    });
    assert.equal(form.getAttribute("aria-busy"), "false");
    assert.equal(name.disabled, false);
    assert.match(container.querySelector("[role='alert']")?.textContent ?? "", /Enrollment service unavailable/);
    assert.ok(container.querySelector(".runtime-enrollment-form"));
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.createRuntimeSensorEnrollment = originalCreate;
  }
});

test("a read-only member cannot render enrollment or lifecycle mutations", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  client.runtimeEvidenceHealth = async () => emptyHealth;
  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: false, assets: [workload] }));
      await settle();
    });
    assert.match(container.textContent ?? "", /Read-only runtime evidence/);
    assert.equal([...container.querySelectorAll("button")].some((element) => element.textContent?.includes("Enroll sender")), false);
    assert.equal(container.querySelector(".runtime-enrollment-form"), null);
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
  }
});

test("administrator lifecycle controls call only the existing scoped routes after confirmation", async () => {
  const originalHealth = client.runtimeEvidenceHealth;
  const originalRevoke = client.revokeRuntimeSensorEnrollment;
  const originalDisable = client.disableRuntimeSensor;
  const originalDelete = client.deleteRuntimeSensor;
  const originalConfirm = dom.window.confirm;
  const activeId = "11111111-1111-4111-8111-111111111111";
  const disabledId = "22222222-2222-4222-8222-222222222222";
  const pendingId = "33333333-3333-4333-8333-333333333333";
  const calls: string[] = [];
  const health: RuntimeSensorHealth = {
    ...emptyHealth,
    summary: { ...emptyHealth.summary, expected: 2, enrolled: 2, pending_enrollment: 1, reporting: 1, fresh: 1, disabled: 1, coverage: { ...emptyHealth.summary.coverage, complete: 1, unknown: 1 } },
    items: [sensor(activeId, "active"), sensor(disabledId, "disabled")],
    pending_enrollments: [{
      id: pendingId, display_name: "Eiger pending OpenShell", environment: "denali-prod",
      source_contract: "openshell", workload_asset_id: workload.id,
      expected_cadence_seconds: 60, state: "pending", expected: true, enrolled: false,
      created_at: "2026-12-20T00:55:00Z", expires_at: "2026-12-20T01:10:00Z",
    }],
  };
  client.runtimeEvidenceHealth = async () => health;
  client.revokeRuntimeSensorEnrollment = async (id) => { calls.push(`revoke:${id}`); };
  client.disableRuntimeSensor = async (id) => { calls.push(`disable:${id}`); return { sensor_id: id, state: "disabled" }; };
  client.deleteRuntimeSensor = async (id) => { calls.push(`delete:${id}`); return { sensor_id: id, state: "deleted" }; };
  dom.window.confirm = () => true;

  try {
    await act(async () => {
      root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {}, canWrite: true, assets: [workload] }));
      await settle();
    });
    await act(async () => { button("Revoke").click(); await settle(); });
    await act(async () => { button("Disable").click(); await settle(); });
    await act(async () => { button("Delete").click(); await settle(); });
    assert.deepEqual(calls, [`revoke:${pendingId}`, `disable:${activeId}`, `delete:${disabledId}`]);
  } finally {
    await act(async () => root.unmount());
    container.remove();
    client.runtimeEvidenceHealth = originalHealth;
    client.revokeRuntimeSensorEnrollment = originalRevoke;
    client.disableRuntimeSensor = originalDisable;
    client.deleteRuntimeSensor = originalDelete;
    dom.window.confirm = originalConfirm;
  }
});
