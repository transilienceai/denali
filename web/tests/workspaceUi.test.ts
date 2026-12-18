import assert from "node:assert/strict";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement, type ComponentProps } from "react";
import type { Root } from "react-dom/client";
import { createServer, type ViteDevServer } from "vite";
import { PAGE_PATHS, type Page } from "../src/navigation.ts";
import type { Coverage } from "../src/types.ts";

let dom: JSDOM;
let vite: ViteDevServer;
let createRoot: typeof import("react-dom/client").createRoot;
let LoadingState: typeof import("../src/LoadingState.tsx").LoadingState;
let LoadingStatus: typeof import("../src/LoadingState.tsx").LoadingStatus;
let WorkspaceShell: typeof import("../src/WorkspaceShell.tsx").WorkspaceShell;
let CollectionCoverage: typeof import("../src/CollectionCoverage.tsx").CollectionCoverage;
let container: HTMLDivElement;
let root: Root;
const globals = new Map<string, PropertyDescriptor | undefined>();

before(async () => {
  dom = new JSDOM("<!doctype html><body></body>", { url: "https://denali.test/" });
  dom.window.matchMedia = () => new dom.window.EventTarget() as MediaQueryList;
  for (const [key, value] of Object.entries({
    window: dom.window, document: dom.window.document, navigator: dom.window.navigator,
    HTMLElement: dom.window.HTMLElement, IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    globals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  ({ createRoot } = await import("react-dom/client"));
  vite = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)),
    configFile: false, envDir: false, appType: "custom",
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  ({ LoadingState, LoadingStatus } = await vite.ssrLoadModule("/src/LoadingState.tsx"));
  ({ WorkspaceShell } = await vite.ssrLoadModule("/src/WorkspaceShell.tsx"));
  ({ CollectionCoverage } = await vite.ssrLoadModule("/src/CollectionCoverage.tsx"));
});
beforeEach(() => {
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});
after(async () => {
  await vite?.close();
  dom.window.close();
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

async function renderShell(props: Partial<ComponentProps<typeof WorkspaceShell>>) {
  await act(async () => root.render(createElement(WorkspaceShell, {
    page: "dashboard", onNavigate() {}, onRefresh: async () => {}, loading: false,
    theme: "light", onToggleTheme() {}, children: "Page content", ...props,
  })));
}

function button(label: string) {
  const target = container.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`);
  assert.ok(target, `Missing button named ${label}`);
  return target;
}

test("compact navigation names each page and marks only the current destination", async () => {
  const visits: Page[] = [];
  const onNavigate = (page: Page) => visits.push(page);
  await renderShell({ onNavigate });
  await act(async () => button("Collapse sidebar").click());
  assert.equal(button("Expand sidebar").getAttribute("aria-expanded"), "false");
  const nav = container.querySelector('nav[aria-label="Primary navigation"]')!;
  const destinations = [...nav.querySelectorAll("button")];
  for (const target of destinations) {
    const name = target.getAttribute("aria-label");
    assert.ok(name);
    assert.equal(target.title, name);
    await act(async () => target.click());
    await renderShell({ page: visits.at(-1), onNavigate });
    assert.equal(container.querySelector("h1")?.textContent, name);
    const current = nav.querySelectorAll('[aria-current="page"]');
    assert.equal(current.length, 1);
    assert.equal(current[0], target);
  }
  assert.deepEqual(visits.sort(), Object.keys(PAGE_PATHS).sort());
});

test("the mobile menu isolates the page and restores focus on Escape", async () => {
  await renderShell({});
  const open = button("Open menu");
  const main = container.querySelector("main")!;
  await act(async () => open.click());
  assert.equal(open.getAttribute("aria-expanded"), "true");
  assert.equal(document.activeElement, button("Close menu"));
  assert.ok(main.hasAttribute("inert"));
  await act(async () => { window.dispatchEvent(new dom.window.KeyboardEvent("keydown", { key: "Escape" })); });
  assert.equal(open.getAttribute("aria-expanded"), "false");
  assert.equal(document.activeElement, open);
  assert.ok(!main.hasAttribute("inert"));
});

test("refresh is unavailable during initial loading and while a request is pending", async () => {
  const pending = Promise.withResolvers<void>();
  let calls = 0;
  const onRefresh = () => { calls++; return pending.promise; };
  await renderShell({ loading: true, onRefresh });
  const refresh = button("Refresh data");
  assert.ok(refresh.disabled);
  await renderShell({ loading: false, onRefresh });
  await act(async () => refresh.click());
  assert.equal(refresh.getAttribute("aria-busy"), "true");
  assert.ok(refresh.disabled);
  await act(async () => refresh.click());
  assert.equal(calls, 1);
  await act(async () => pending.resolve());
  assert.equal(refresh.getAttribute("aria-busy"), "false");
  assert.ok(!refresh.disabled);
});

async function renderCoverage(states: Coverage["state"][]) {
  const visits: Page[] = [];
  const coverage = states.map((state, index): Coverage => ({
    state, plane: `plane-${index}`, connector_id: "fixture", connection_id: "sample",
    scope: "test", detail: null, run_id: "run", collected_at: "2026-01-01T00:00:00Z",
  }));
  await act(async () => root.render(createElement(CollectionCoverage, {
    coverage, onViewSources: () => visits.push("sources"), onViewConnections: () => visits.push("connections"),
  })));
  const panel = container.querySelector('section[aria-label="Collection coverage"]')!;
  const action = panel.querySelector("button")!;
  return { panel, action, visits };
}

test("no coverage offers connections without suggesting a measured percentage", async () => {
  const { panel, action, visits } = await renderCoverage([]);
  assert.match(panel.textContent!, /No coverage data yet/);
  assert.doesNotMatch(panel.textContent!, /%/);
  assert.equal(action.textContent?.trim(), "Connections");
  await act(async () => action.click());
  assert.deepEqual(visits, ["connections"]);
});

test("the chart exposes every coverage state in text and links to sources", async () => {
  const { panel, action, visits } = await renderCoverage(["complete", "partial", "failed", "unknown", "not_supported", "complete"]);
  const counts = Object.fromEntries([...panel.querySelectorAll("dt")].map(term => [term.textContent, term.nextElementSibling?.textContent]));
  assert.deepEqual(counts, { Complete: "2", Partial: "1", Failed: "1", Unknown: "1", Unsupported: "1" });
  assert.match(panel.textContent!, /2 of 6 declared collection planes complete/);
  assert.equal(action.textContent?.trim(), "View sources");
  await act(async () => action.click());
  assert.deepEqual(visits, ["sources"]);
});

test("only fully collected coverage can display 100%", async () => {
  const { panel } = await renderCoverage([...Array<Coverage["state"]>(999).fill("complete"), "partial"]);
  assert.match(panel.textContent!, /99%/);
  const full = await renderCoverage(["complete"]);
  assert.match(full.panel.textContent!, /100%/);
  const failed = await renderCoverage(["failed"]);
  assert.match(failed.panel.textContent!, /0 of 1 declared collection plane complete/);
});

test("loading views announce the requested work without exposing placeholder rows or results", async () => {
  for (const layout of ["overview", "list", "connections", "table", "drawer"] as const) {
    const label = `Loading ${layout}…`;
    await act(async () => root.render(createElement(LoadingState, { layout, label })));
    const statuses = container.querySelectorAll('[role="status"]');
    assert.equal(statuses.length, 1);
    assert.equal(statuses[0]!.textContent, label);
    assert.equal(statuses[0]!.closest('[aria-hidden="true"]'), null);
    assert.equal(container.textContent, label);
    assert.ok(container.querySelector('.skeleton[aria-hidden="true"]'));
    assert.equal(container.querySelector('button, input, [role="row"], [role="progressbar"]'), null);
  }
  await act(async () => root.render("Data ready"));
  assert.equal(container.querySelector('[role="status"], .skeleton'), null);
});

test("an inline status can update its message without announcing a second loader", async () => {
  await act(async () => root.render(createElement(LoadingStatus, { label: "Loading workspaces…" })));
  const status = container.querySelector('[role="status"]');
  assert.ok(status);
  await act(async () => root.render(createElement(LoadingStatus, { label: "Checking access…", detail: "Reading permissions" })));
  assert.equal(container.querySelector('[role="status"]'), status);
  assert.match(status.textContent ?? "", /Checking access.*Reading permissions/);
  assert.ok(status.querySelector('svg[aria-hidden="true"]'));
});
