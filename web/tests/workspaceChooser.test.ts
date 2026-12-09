import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { act, createElement, type ComponentType } from "react";
import { JSDOM } from "jsdom";
import { createServer, type ViteDevServer } from "vite";
import type { createRoot as CreateRoot } from "react-dom/client";

type Choice = { id: string; name: string };
type ChoiceProps = {
  memberships: Choice[];
  invitations: Choice[];
  busyId: string | null;
  error: string | null;
  onSelect: (id: string) => void;
  onAccept: (id: string) => void;
};

let dom: JSDOM;
let server: ViteDevServer;
let ChoiceList: ComponentType<ChoiceProps>;
let createRoot: typeof CreateRoot;
const globals = new Map<string, PropertyDescriptor | undefined>();

before(async () => {
  dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "https://denali.test/" });
  for (const [key, value] of Object.entries({ window: dom.window, document: dom.window.document, navigator: dom.window.navigator, HTMLElement: dom.window.HTMLElement, IS_REACT_ACT_ENVIRONMENT: true })) {
    globals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  ({ createRoot } = await import("react-dom/client"));
  server = await createServer({ root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false, appType: "custom", server: { middlewareMode: true, ws: false, watch: null }, optimizeDeps: { noDiscovery: true } });
  ChoiceList = (await server.ssrLoadModule("/src/WorkspaceChooser.tsx")).WorkspaceChoiceList;
});

after(async () => {
  await server.close(); dom.window.close();
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

test("an invited member can join the named organization without a create-organization action", async () => {
  const target = document.createElement("div"); document.body.append(target);
  const root = createRoot(target);
  const accepted: string[] = [];
  await act(async () => root.render(createElement(ChoiceList, {
    memberships: [], invitations: [{ id: "inv_1", name: "Inviting organization" }], busyId: null, error: null,
    onSelect: () => assert.fail("No membership yet"), onAccept: (id) => accepted.push(id),
  })));
  assert.match(target.textContent ?? "", /Pending invitations/);
  assert.match(target.textContent ?? "", /Inviting organization/);
  assert.doesNotMatch(target.textContent ?? "", /Create organization|No workspaces/);
  await act(async () => target.querySelector("button")!.click());
  assert.deepEqual(accepted, ["inv_1"]);
  await act(async () => root.unmount()); target.remove();
});

test("workspace selection exposes membership and blocks duplicate actions while joining", async () => {
  const target = document.createElement("div"); document.body.append(target);
  const root = createRoot(target);
  const selected: string[] = [];
  await act(async () => root.render(createElement(ChoiceList, {
    memberships: [{ id: "org_1", name: "Existing workspace" }], invitations: [], busyId: null, error: null,
    onSelect: (id) => selected.push(id), onAccept: () => assert.fail("No invitation"),
  })));
  await act(async () => target.querySelector("button")!.click());
  assert.deepEqual(selected, ["org_1"]);
  await act(async () => root.render(createElement(ChoiceList, {
    memberships: [{ id: "org_1", name: "Existing workspace" }], invitations: [], busyId: "org_1", error: null,
    onSelect: (id) => selected.push(id), onAccept: () => assert.fail("No invitation"),
  })));
  assert.equal(target.querySelector("button")!.disabled, true);
  assert.match(target.textContent ?? "", /Opening…/);
  await act(async () => root.unmount()); target.remove();
});
