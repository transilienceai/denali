import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import type { ComponentType } from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import { mayCreateWorkspaces } from "../src/workspaceCreators.ts";
import type * as StandIn from "./fixtures/clerkSwitcherStandIn.tsx";

let server: ViteDevServer;
let Switcher: ComponentType;
let clerk: typeof StandIn;

before(async () => {
  const standIn = fileURLToPath(new URL("./fixtures/clerkSwitcherStandIn.tsx", import.meta.url));
  server = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false, appType: "custom",
    server: { middlewareMode: true, ws: false, watch: null }, optimizeDeps: { noDiscovery: true },
    resolve: { alias: { "@clerk/react": standIn } },
  });
  Switcher = (await server.ssrLoadModule("/src/WorkspaceSwitcher.tsx")).default;
  clerk = await server.ssrLoadModule(standIn) as typeof StandIn;
});

after(() => server.close());

function switcherFor(user: StandIn.User | null) {
  clerk.signedIn.user = user;
  renderToStaticMarkup(createElement(Switcher));
  return clerk.signedIn.props;
}

const person = (emailAddress: string, status = "verified"): StandIn.User =>
  ({ primaryEmailAddress: { emailAddress, verification: { status } } });
const createEntry = "organizationSwitcherPopoverActionButton__createOrganization";

test("only the two company domains see Create organization", () => {
  for (const email of ["person@transilience.ai", "Person@NetworkIntelligence.ai"]) {
    assert.equal(switcherFor(person(email)).appearance, undefined, email);
  }
  const others = [person("person@gmail.com"), person("person@transilience.ai", "unverified"), { primaryEmailAddress: null }, null];
  for (const user of others) {
    assert.deepEqual(switcherFor(user).appearance, { elements: { [createEntry]: { display: "none" } } });
  }
});

test("a new workspace opens in Denali, and Clerk's own invitation step is left out", () => {
  const props = switcherFor(person("person@transilience.ai"));
  assert.equal(props.afterCreateOrganizationUrl, "/");
  assert.equal(props.skipInvitationScreen, true);
  assert.equal(props.organizationProfileUrl, "/profile");
  assert.equal(props.hidePersonal, true);
});

test("neighbours of the company domains don't count", () => {
  for (const email of ["a@eviltransilience.ai", "a@mail.transilience.ai", "a@transilience.ai.example.com", "transilience.ai", "", undefined]) {
    assert.equal(mayCreateWorkspaces(email), false, String(email));
  }
});
