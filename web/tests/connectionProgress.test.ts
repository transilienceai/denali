import assert from "node:assert/strict";
import test from "node:test";

import { getConnectionProgress } from "../src/connectionProgress.ts";
import { connectionJourney } from "../src/connectionOnboarding.ts";
import type { Connection } from "../src/types.ts";

function connection(overrides: Partial<Connection> = {}): Connection {
  return {
    id: "connection-1",
    provider: "gcp",
    display_name: "Production Google Cloud",
    lifecycle_state: "active",
    health_state: "unknown",
    validation_state: "idle",
    deployment_collection_state: "idle",
    setup_capabilities: {
      cloudformation_quick_create: false,
      azure_cloud_shell: false,
      gcp_cloud_shell: true,
      github_app: false,
      entra_admin_consent: false,
      google_workspace_admin_authorization: false,
    },
    credential_reference: {
      type: "gcp_service_account",
      principal_email: "denali@example.iam.gserviceaccount.com",
    },
    declared_scopes: [],
    coverage_plan: [],
    configuration: {},
    created_at: "2026-09-09T00:00:00Z",
    updated_at: "2026-09-09T00:00:00Z",
    last_validated_at: null,
    last_validation: null,
    ...overrides,
  };
}

function journey(row: Connection, busy: string | null = null) {
  return connectionJourney(row, undefined, busy).map((step) => step.state);
}

test("journey follows active work instead of a previous validation or collection", () => {
  for (const state of ["complete", "partial"] as const) {
    const row = connection({
      health_state: "healthy",
      last_validation: { credential_state: "passed", results: [] } as Connection["last_validation"],
      last_deployment_collection: { state } as Connection["last_deployment_collection"],
    });
    assert.deepEqual(journey(row, "validate:connection-1"), ["complete", "current", "pending"]);
    assert.deepEqual(journey({ ...row, validation_state: "running" }), ["complete", "current", "pending"]);
    assert.deepEqual(journey(row, "collect-gcp:connection-1"), ["complete", "complete", "current"]);
    assert.deepEqual(journey(row, "launch:connection-1"), ["current", "pending", "pending"]);
    assert.deepEqual(journey(row, "validate:another"), ["complete", "complete", state === "complete" ? "complete" : "attention"]);
  }
});

test("an initial AWS job waits for IAM while a verified exact-resource collection retains its scoped success", () => {
  const row = connection({ provider: "aws", declared_scopes: ["aws.code_to_cloud"], configuration: { coverage_mode: "selected-resource" } });
  assert.deepEqual(journey(row, "launch:connection-1"), ["current", "pending", "pending"]);
  assert.deepEqual(journey({ ...row, validation_state: "running" }), ["current", "pending", "pending"]);
  const verified = {
    ...row, health_state: "partial", deployment_collection_state: "running",
    last_validation: { credential_state: "passed", results: [{ state: "passed" }, { state: "passed" }] },
    actions: { collect: true },
  } as Connection;
  assert.equal(getConnectionProgress(verified, null)?.steps[1].state, "complete");
  assert.deepEqual(journey(verified), ["complete", "complete", "current"]);
  assert.deepEqual(journey({ ...verified, actions: undefined }), ["complete", "attention", "current"]);
});

test("wizard collection phase follows the completed grant and verification", () => {
  assert.deepEqual(connectionJourney(undefined, "collect").map((step) => step.state), ["complete", "complete", "current"]);
});

test("shows validation immediately after setup completion is submitted", () => {
  const progress = getConnectionProgress(connection(), "complete:connection-1");

  assert.equal(progress?.phase, "validating");
  assert.equal(progress?.title, "Google Cloud access is being validated");
  assert.match(progress?.detail ?? "", /automatically continues to first evidence collection/);
  assert.deepEqual(progress?.steps.map((step) => step.state), ["complete", "current", "pending"]);
});

test("keeps validation visible when the durable backend job is running", () => {
  const progress = getConnectionProgress(connection({ validation_state: "running" }), null);

  assert.equal(progress?.phase, "validating");
});

test("shows collection and preserves a partial validation warning", () => {
  const progress = getConnectionProgress(connection({
    health_state: "partial",
    deployment_collection_state: "running",
  }), null);

  assert.equal(progress?.phase, "collecting");
  assert.deepEqual(progress?.steps.map((step) => step.state), ["complete", "attention", "current"]);
});

test("shows setup preparation only for the selected connection", () => {
  assert.equal(getConnectionProgress(connection(), "launch:another-connection"), null);

  const progress = getConnectionProgress(connection(), "launch:connection-1");
  assert.equal(progress?.phase, "preparing");
});

test("treats AWS launch as the start of setup validation", () => {
  const progress = getConnectionProgress(connection({
    provider: "aws",
    credential_reference: { type: "aws_assume_role", role_arn: "arn:aws:iam::123456789012:role/Denali" },
  }), "launch:connection-1");

  assert.equal(progress?.phase, "validating");
  assert.equal(progress?.title, "Waiting for the AWS role and validating access");
  assert.match(progress?.detail ?? "", /retries every 10 seconds for up to 15 minutes/);
  assert.match(progress?.detail ?? "", /review the stack Events/);
  assert.deepEqual(progress?.steps.map((step) => step.state), ["current", "pending", "pending"]);
});

test("restores the AWS onboarding wait from durable state after navigation", () => {
  const progress = getConnectionProgress(connection({
    provider: "aws",
    validation_state: "running",
    credential_reference: { type: "aws_assume_role", role_arn: "arn:aws:iam::123456789012:role/Denali" },
  }), null);

  assert.equal(progress?.title, "Waiting for the AWS role and validating access");
  assert.deepEqual(progress?.steps.map((step) => step.label), ["Deploy IAM role", "Validate access", "Collect evidence"]);
});
