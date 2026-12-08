import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import { ApiError } from "../src/api.ts";
import { deploymentModeFromHealth, workspaceInitializationIssue } from "../src/deploymentStatus.ts";
import type { WorkspaceUpdateNotice } from "../src/WorkspaceUpdateNotice.tsx";

let server: ViteDevServer;
let Notice: ComponentType<Parameters<typeof WorkspaceUpdateNotice>[0]>;

before(async () => {
  server = await createServer({ root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false, appType: "custom", server: { middlewareMode: true, ws: false, watch: null }, optimizeDeps: { noDiscovery: true } });
  Notice = (await server.ssrLoadModule("/src/WorkspaceUpdateNotice.tsx")).WorkspaceUpdateNotice;
});
after(async () => { await server?.close(); });

test("health presentation accepts only recognized server execution modes", () => {
  for (const mode of ["active", "canary", "draining", "standby"] as const) {
    assert.equal(deploymentModeFromHealth({ deployment: { execution_mode: mode } }), mode);
  }
  for (const health of [undefined, {}, { execution_mode: "canary" }, { deployment: { execution_mode: "unknown" } }]) {
    assert.equal(deploymentModeFromHealth(health), null);
  }
});

test("temporary read-only notice is announced without infrastructure identifiers", () => {
  const mode = deploymentModeFromHealth({ deployment: { execution_mode: "canary", workspace: "internal-workspace", app: "internal-app", revision: "private-revision" } });
  const html = renderToStaticMarkup(createElement(Notice, { mode }));
  assert.match(html, /role="status"/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /Workspace temporarily read-only while an update is verified/);
  assert.match(html, /Changes and collection actions are paused/);
  assert.doesNotMatch(html, /internal-workspace|internal-app|private-revision|Modal|canary/);
  for (const mode of [null, "active", "draining", "standby"] as const) {
    assert.equal(renderToStaticMarkup(createElement(Notice, { mode })), "");
  }
});

test("only the exact deployment fence becomes an update message, preserving other auth failures", () => {
  const issue = workspaceInitializationIssue(new ApiError("deployment is not accepting application work", 503));
  assert.equal(issue.title, "Workspace update in progress");
  assert.equal(issue.maintenance, true);
  assert.match(issue.message, /temporarily unavailable/);
  assert.doesNotMatch(issue.message, /empty|missing|organization|deployment/);
  for (const error of [new ApiError("Request failed (404)", 404), new ApiError("authentication unavailable", 503), new ApiError("tenant mapping is not configured", 503), new ApiError("invalid session", 401)]) {
    assert.deepEqual(workspaceInitializationIssue(error), { title: "Workspace unavailable", message: error.message, maintenance: false });
  }
});
