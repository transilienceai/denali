import assert from "node:assert/strict";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement, type ComponentType, type ReactNode } from "react";
import type { createRoot as CreateRoot, Root } from "react-dom/client";
import { createServer, type ViteDevServer } from "vite";
import { clerkError, fakeClerkClient } from "./fixtures/fakeClerkClient.ts";
import type * as StandIn from "./fixtures/clerkStandIn.tsx";

let dom: JSDOM;
let server: ViteDevServer;
let Gate: ComponentType<{ children: ReactNode }>;
let clerkStandIn: typeof StandIn;
let createRoot: typeof CreateRoot;
/** Addresses the page left for, by the way it went there. */
let left: [string, string?][] = [];
/** Waits of ten seconds and more. A test ends them itself. */
let longWaits: (() => void)[] = [];
const globals = new Map<string, PropertyDescriptor | undefined>();
const originalFetch = globalThis.fetch;
const originalWarn = console.warn;

before(async () => {
  dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "https://denali.example/", pretendToBeVisual: true });
  // jsdom has no animations. Without this React waits for the events of an old browser.
  Object.assign(dom.window, { AnimationEvent: dom.window.Event });
  // jsdom can't leave a page, so its window gets a `location` that only notes where to.
  const { location } = dom.window;
  const noted = {
    assign: (to: string) => { left.push(["assign", to]); }, replace: (to: string) => { left.push(["replace", to]); }, reload: () => { left.push(["reload"]); },
  };
  const watchedLocation = new Proxy(noted, { get: (own, key) => Reflect.get(own, key) ?? Reflect.get(location, key) });
  const watchedWindow = new Proxy(dom.window, {
    get(target, key) {
      if (key === "location") return watchedLocation;
      const value = Reflect.get(target, key);
      return typeof value === "function" && /^[a-z]/.test(String(key)) ? value.bind(target) : value;
    },
  });
  const wait = globalThis.setTimeout;
  const patientTimeout = ((run: () => void, ms = 0, ...rest: []) => {
    if (ms < 10_000) return wait(run, ms, ...rest);
    longWaits.push(run);
    return wait(() => {}, 0);
  }) as typeof setTimeout;
  for (const [key, value] of Object.entries({
    setTimeout: patientTimeout, window: watchedWindow, document: dom.window.document, navigator: dom.window.navigator,
    HTMLElement: dom.window.HTMLElement, IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    globals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  ({ createRoot } = await import("react-dom/client"));
  const standIn = fileURLToPath(new URL("./fixtures/clerkStandIn.tsx", import.meta.url));
  server = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false, appType: "custom",
    resolve: { alias: { "@clerk/react": standIn } },
    server: { middlewareMode: true, ws: false, watch: null }, optimizeDeps: { noDiscovery: true },
  });
  Gate = (await server.ssrLoadModule("/src/SignInGate.tsx")).default;
  clerkStandIn = await server.ssrLoadModule(standIn) as typeof StandIn;
});

after(async () => {
  await server.close();
  dom.window.close();
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

let page: HTMLElement;
let root: Root;
/** What the page wrote to the browser's console. */
let warnings: unknown[][];

beforeEach(() => {
  warnings = [];
  left = [];
  longWaits = [];
  console.warn = (...line) => { warnings.push(line); };
  globalThis.fetch = async (url) => assert.fail(`The test expected no request to ${String(url)}`);
});
afterEach(async () => {
  await act(async () => root.unmount());
  page.remove();
  console.warn = originalWarn;
  globalThis.fetch = originalFetch;
});

const settle = () => act(async () => { await new Promise((resolve) => { setTimeout(resolve, 0); }); });

type Clerk = Partial<typeof StandIn.clerk>;
/** Opens the page at an address, with Clerk in this state. */
async function open(address: string, clerk: Clerk, historyState: unknown = null) {
  dom.window.history.replaceState(historyState, "", address);
  clerkStandIn.changeClerk({ loaded: true, status: "ready", session: null, client: undefined, setActive: async () => {}, ...clerk });
  page = document.createElement("div");
  document.body.append(page);
  root = createRoot(page);
  await act(async () => root.render(createElement(Gate, null, createElement("p", null, "Denali itself"))));
  await settle();
}
const withClient = (...plan: Parameters<typeof fakeClerkClient>) => {
  const fake = fakeClerkClient(...plan);
  return { ...fake, clerk: { client: Object.assign(fake.client, { signedInSessions: [] }) } as Clerk };
};

const heading = () => page.querySelector(".signed-out-panel h1")?.textContent;
const text = () => page.querySelector(".signed-out-panel")?.textContent ?? "";
const alerts = () => [...page.querySelectorAll('[role="alert"]')].map((alert) => alert.textContent);
const address = () => dom.window.location.pathname + dom.window.location.search;
const field = (label: string) => {
  const found = [...page.querySelectorAll("label")].find((each) => each.textContent === label);
  return page.querySelector<HTMLInputElement>(`#${found?.htmlFor}`) ?? assert.fail(`No field ${label}`);
};
const button = (name: string) =>
  [...page.querySelectorAll<HTMLButtonElement>(".signed-out-panel button")].find((each) => each.textContent === name) ?? assert.fail(`No button ${name}`);
const press = async (name: string) => { await act(async () => button(name).click()); await settle(); };
async function type(label: string, value: string) {
  const input = field(label);
  await act(async () => {
    Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
  });
  await settle();
}
/** Does something that moves through the browser's history, which takes the browser a moment. */
const travel = async (move: () => void) => {
  await act(async () => {
    const arrived = new Promise((resolve) => { dom.window.addEventListener("popstate", resolve, { once: true }); });
    move();
    await arrived;
  });
  await settle();
};
const back = () => travel(() => dom.window.history.back());

const CODE_FACTOR = { strategy: "email_code", emailAddressId: "idn_1", safeIdentifier: "ada@acme.com" };
const KNOWN = { signIn: { status: "needs_first_factor", supportedFirstFactors: [CODE_FACTOR] } };
/** Clerk opens the session and says where to go, like the real one. */
const opensDenali = (opened: string[], currentTask?: { key: string }): Clerk["setActive"] => async ({ session, navigate }) => {
  opened.push(session);
  navigate({ session: { id: session, currentTask }, decorateUrl: (url) => url });
  if (!currentTask) clerkStandIn.changeClerk({ session: { id: session } });
};

// ---- Who sees what ----

test("someone who is signed in gets Denali and nothing of the sign-in page", async () => {
  await open("/issues", { session: { id: "sess_1" } });
  assert.equal(page.textContent, "Denali itself");
});

test("someone who is signed out gets our own page, and never Denali or Clerk's form", async () => {
  await open("/issues", withClient().clerk);
  assert.equal(heading(), "Sign in to Denali");
  assert.match(page.textContent!, /Know what your AI agents can do\./);
  assert.doesNotMatch(page.textContent!, /Denali itself|Clerk's own/);
  assert.equal(page.querySelectorAll("h1").length, 1);
  assert.equal(page.querySelectorAll("main").length, 1);
});

test("while Clerk is loading nobody sees Denali or a form, and without Clerk access can still be requested", async () => {
  await open("/", { loaded: false, status: "loading" });
  assert.match(page.textContent!, /^Loading Denali/);
  await act(async () => clerkStandIn.changeClerk({ status: "error" }));
  assert.equal(heading(), "Sign in to Denali");
  assert.deepEqual(alerts(), ["Sign-in didn't load. Check your connection and reload the page."]);
  assert.equal(page.querySelectorAll(".signed-out-panel input").length, 0);
  await press("Request access");
  assert.equal(heading(), "Request access");
});

test("a session that Clerk forgets for a moment doesn't flash the sign-in page", async () => {
  await open("/", { session: { id: "sess_1" } });
  await act(async () => clerkStandIn.changeClerk({ loaded: false, session: undefined }));
  assert.match(page.textContent!, /^Loading Denali/);
  await act(async () => clerkStandIn.changeClerk({ loaded: true, session: null, client: withClient().clerk.client }));
  assert.equal(heading(), "Sign in to Denali", "once Clerk says that the session is over");
});

// ---- Signing in ----

test("an email and a code open Denali at its own address", async () => {
  const opened: string[] = [];
  const { calls, clerk } = withClient({
    "signIn.create": KNOWN, "signIn.prepareFirstFactor": {}, "signIn.attemptFirstFactor": { signIn: { status: "complete", createdSessionId: "sess_2" } },
  });
  await open("/connections?provider=aws", { ...clerk, setActive: opensDenali(opened) });
  await type("Work email", " ada@acme.com ");
  await press("Continue");
  assert.equal(heading(), "Check your email");
  assert.equal(document.activeElement?.textContent, "Check your email", "screen readers hear the new step");
  assert.match(text(), /code sent to ada@acme\.com/);
  assert.equal(button("Send a new code").disabled, true);
  await type("Code", "123 456");
  assert.deepEqual(calls, [
    ["signIn.create", { identifier: "ada@acme.com" }],
    ["signIn.prepareFirstFactor", { strategy: "email_code", emailAddressId: "idn_1" }],
    ["signIn.attemptFirstFactor", { strategy: "email_code", code: "123456" }],
  ]);
  assert.deepEqual(opened, ["sess_2"]);
  assert.equal(page.textContent, "Denali itself");
  assert.equal(address(), "/");
});

test("a wrong code is explained at the field, and only Clerk's name for it is logged", async () => {
  const { clerk } = withClient({
    "signIn.create": KNOWN, "signIn.prepareFirstFactor": {}, "signIn.attemptFirstFactor": { refuse: clerkError("form_code_incorrect") },
  });
  await open("/", clerk);
  await type("Work email", "ada@acme.com");
  await press("Continue");
  await type("Code", "000000");
  assert.equal(heading(), "Check your email");
  assert.deepEqual(alerts(), ["That code isn't right. Check the email and try again."]);
  assert.equal(document.activeElement, field("Code"));
  assert.equal(field("Code").getAttribute("aria-invalid"), "true");
  assert.deepEqual(warnings, [["[sign-in]", "form_code_incorrect"]]);
});

test("an address that isn't one is caught before Clerk is asked", async () => {
  const { calls, clerk } = withClient();
  await open("/", clerk);
  await type("Work email", "ada");
  await press("Continue");
  assert.deepEqual(alerts(), ["Enter your work email, like you@yourcompany.com."]);
  assert.equal(document.activeElement, field("Work email"));
  assert.deepEqual(calls, []);
});

test("an unknown email leads to Request access with the email filled in, and Back returns", async () => {
  const { clerk } = withClient({ "signIn.create": { refuse: clerkError("form_identifier_not_found") } });
  await open("/", clerk);
  await type("Work email", "ada@acme.com");
  await press("Continue");
  assert.equal(heading(), "No account yet");
  await press("Request access");
  assert.equal(address(), "/request-access");
  assert.deepEqual([field("Work email").value, field("Company domain").value], ["ada@acme.com", "acme.com"]);
  await back();
  assert.equal(heading(), "Sign in to Denali");
  assert.equal(address(), "/");
  assert.equal(field("Work email").value, "ada@acme.com");
});

test("Google and Microsoft get Denali's own full addresses", async () => {
  for (const [name, strategy] of [["Continue with Google", "oauth_google"], ["Continue with Microsoft", "oauth_microsoft"]]) {
    const { calls, clerk } = withClient({ "signIn.authenticateWithRedirect": {} });
    await open("/", clerk);
    await press(name);
    assert.deepEqual(calls, [["signIn.authenticateWithRedirect", {
      strategy, redirectUrl: "https://denali.example/sign-in/sso-callback", redirectUrlComplete: "https://denali.example/",
    }]]);
    for (const each of ["Continue with Google", "Continue with Microsoft", "Continue"]) assert.equal(button(each).disabled, true, "the browser is leaving");
    if (strategy === "oauth_google") { await act(async () => root.unmount()); page.remove(); }
  }
});

test("someone Google knows and Denali doesn't is told so", async () => {
  const { clerk } = withClient(
    { "signUp.create": { refuse: clerkError("sign_up_mode_restricted", 403) } },
    { signIn: { firstFactorVerification: { status: "transferable", error: { code: "external_account_not_found" } } } },
  );
  await open("/sign-in/sso-callback", clerk);
  assert.equal(heading(), "No account yet");
  assert.equal(address(), "/", "a refresh must not use up the answer again");
});

test("a second press while Clerk is thinking does nothing", async () => {
  let answer!: () => void;
  const { calls, clerk } = withClient({ "signIn.create": () => new Promise((resolve) => { answer = () => resolve({ refuse: clerkError("form_identifier_not_found") }); }) });
  await open("/", clerk);
  await type("Work email", "ada@acme.com");
  await act(async () => { button("Continue").click(); button("Continue").click(); });
  assert.equal(calls.length, 1);
  // Moving on forgets the answer, so it can't move the page later.
  await press("Request access");
  await act(async () => answer());
  await settle();
  assert.equal(heading(), "Request access");
});

// ---- Coming back, and things that go wrong halfway ----

test("reloading while the code is on its way brings the code step back", async () => {
  const waiting = { ...KNOWN.signIn, identifier: "ada@acme.com", firstFactorVerification: { status: "unverified", strategy: "email_code", error: null } };
  const { calls, clerk } = withClient({ "signIn.attemptFirstFactor": { refuse: clerkError("form_code_incorrect") } }, { signIn: waiting });
  await open("/", clerk, { afterSignIn: "code" });
  assert.equal(heading(), "Check your email");
  assert.match(text(), /code sent to ada@acme\.com/);
  assert.equal(document.activeElement?.textContent, "Check your email");
  await type("Code", "123456");
  assert.equal(calls.length, 1, "the code step works, and no second code was sent");
});

test("someone who still has something to do goes on to that, and can't come back to a page that waits", async () => {
  const opened: string[] = [];
  const task = { key: "choose-organization" };
  await open("/", { ...withClient().clerk, session: { id: "sess_5", currentTask: task }, setActive: opensDenali(opened, task) });
  assert.deepEqual(opened, ["sess_5"]);
  assert.deepEqual(left, [["replace", "/sign-in/tasks/choose-organization"]]);
});

test("a page the browser kept as it was left doesn't wait forever", async () => {
  const show = () => act(async () => {
    const event = new dom.window.Event("pageshow");
    dom.window.dispatchEvent(Object.assign(event, { persisted: true }));
  });
  const task = { key: "choose-organization" };
  await open("/", { ...withClient().clerk, session: { id: "sess_5", currentTask: task }, setActive: opensDenali([], task) });
  assert.match(text(), /Signing you in/);
  left = [];
  await show();
  assert.deepEqual(left, [["reload"]]);
  await act(async () => root.unmount()); page.remove();

  await open("/", withClient({ "signIn.authenticateWithRedirect": {} }).clerk);
  await press("Continue with Google");
  assert.equal(button("Continue").disabled, true);
  left = [];
  await show();
  assert.deepEqual(left, []);
  assert.equal(button("Continue").disabled, false, "back from Google, another way can be chosen");
});

test("a session that couldn't be opened is opened by the next try, without a new code", async () => {
  const opened: string[] = [];
  let tries = 0;
  const { calls, clerk } = withClient({
    "signIn.create": KNOWN, "signIn.prepareFirstFactor": {}, "signIn.attemptFirstFactor": { signIn: { status: "complete", createdSessionId: "sess_6" } },
  });
  const setActive: Clerk["setActive"] = async (to) => {
    tries += 1;
    if (tries === 1) throw new Error("offline");
    return opensDenali(opened)!(to);
  };
  await open("/", { ...clerk, setActive });
  await type("Work email", "ada@acme.com");
  await press("Continue");
  await type("Code", "123456");
  assert.equal(heading(), "Check your email");
  assert.deepEqual(alerts(), ["Sign-in didn't work. Try again."]);
  await press("Sign in");
  assert.deepEqual(opened, ["sess_6"]);
  assert.equal(calls.filter(([name]) => name === "signIn.attemptFirstFactor").length, 1);
});

test("that session isn't opened for someone who then types another email", async () => {
  const { calls, clerk } = withClient({
    "signIn.create": [KNOWN, { refuse: clerkError("form_identifier_not_found") }], "signIn.prepareFirstFactor": {},
    "signIn.attemptFirstFactor": { signIn: { status: "complete", createdSessionId: "sess_7" } },
  });
  let tries = 0;
  await open("/", { ...clerk, setActive: async () => { tries += 1; throw new Error("offline"); } });
  await type("Work email", "ada@acme.com");
  await press("Continue");
  await type("Code", "123456");
  await travel(() => button("Change email").click());
  await type("Work email", "bob@acme.com");
  await press("Continue");
  assert.deepEqual(calls.at(-1), ["signIn.create", { identifier: "bob@acme.com" }]);
  assert.equal(heading(), "No account yet");
  assert.equal(tries, 1);
});

test("when Clerk never finishes opening a session, the page is loaded anew", async () => {
  await open("/", { ...withClient().clerk, session: { id: "sess_8", currentTask: { key: "x" } }, setActive: () => new Promise(() => {}) });
  assert.match(text(), /Signing you in/);
  assert.deepEqual(left, []);
  await act(async () => longWaits.forEach((end) => end()));
  await settle();
  assert.deepEqual(left, [["replace", "/"]]);
});

test("without any answer from Clerk the page goes on after ten seconds", async () => {
  await open("/", { loaded: false, status: "loading" });
  assert.match(page.textContent!, /^Loading Denali/);
  await act(async () => longWaits.forEach((end) => end()));
  assert.deepEqual(alerts(), ["Sign-in didn't load. Check your connection and reload the page."]);
  await press("Reload");
  assert.deepEqual(left, [["reload"]]);
});

test("a second factor goes on in Clerk's own component", async () => {
  const { clerk } = withClient({ "signIn.create": KNOWN, "signIn.prepareFirstFactor": {}, "signIn.attemptFirstFactor": { signIn: { status: "needs_second_factor" } } });
  await open("/", clerk);
  await type("Work email", "ada@acme.com");
  await press("Continue");
  await type("Code", "123456");
  assert.deepEqual(left, [["replace", "/sign-in/factor-two"]]);
});

test("a new code can be sent after the pause, and starts another", async () => {
  const { calls, clerk } = withClient({ "signIn.create": KNOWN, "signIn.prepareFirstFactor": [{}, {}] });
  await open("/", clerk);
  await type("Work email", "ada@acme.com");
  await press("Continue");
  assert.equal(button("Send a new code").disabled, true);
  await act(async () => longWaits.splice(0).forEach((end) => end()));
  assert.equal(button("Send a new code").disabled, false);
  await press("Send a new code");
  assert.equal(calls.filter(([name]) => name === "signIn.prepareFirstFactor").length, 2);
  assert.match(page.querySelector('[role="status"]')!.textContent!, /^New code sent\./);
  assert.equal(document.activeElement, field("Code"));
  assert.equal(button("Send a new code").disabled, true);
});

test("the second half of a double click doesn't press what the new step has in that place", async () => {
  await open("/", withClient().clerk);
  await act(async () => { button("Request access").dispatchEvent(new dom.window.MouseEvent("click", { bubbles: true, cancelable: true, detail: 2 })); });
  assert.equal(heading(), "Sign in to Denali");
  await act(async () => { button("Request access").dispatchEvent(new dom.window.MouseEvent("click", { bubbles: true, cancelable: true, detail: 1 })); });
  assert.equal(heading(), "Request access");
});

test("someone whose code is accepted late still gets in after moving on", async () => {
  const opened: string[] = [];
  let answer!: () => void;
  const { clerk } = withClient({
    "signIn.create": KNOWN, "signIn.prepareFirstFactor": {},
    "signIn.attemptFirstFactor": () => new Promise((resolve) => { answer = () => resolve({ signIn: { status: "complete", createdSessionId: "sess_9" } }); }),
  });
  await open("/", { ...clerk, setActive: opensDenali(opened) });
  await type("Work email", "ada@acme.com");
  await press("Continue");
  await type("Code", "123456");
  await back();
  assert.equal(heading(), "Sign in to Denali");
  await act(async () => answer());
  await settle();
  assert.deepEqual(opened, ["sess_9"]);
});

// ---- Invitations ----

test("an invitation signs a new person up and opens Denali, once", async () => {
  const opened: string[] = [];
  const { calls, clerk } = withClient({ "signUp.create": { signUp: { status: "complete", createdSessionId: "sess_3" } } });
  await open("/?__clerk_ticket=t.1&__clerk_status=sign_up", { ...clerk, setActive: opensDenali(opened) });
  assert.deepEqual(calls, [["signUp.create", { strategy: "ticket", ticket: "t.1" }]]);
  assert.deepEqual(opened, ["sess_3"]);
  assert.equal(page.textContent, "Denali itself");
  assert.equal(address(), "/", "the ticket is gone from the address");
});

test("a used invitation says so, and a passing failure can be tried again", async () => {
  const used = withClient({ "signUp.create": { refuse: clerkError("ticket_expired", 400) } });
  await open("/?__clerk_ticket=t.1&__clerk_status=sign_up", used.clerk);
  assert.equal(heading(), "This invitation link doesn't work");
  assert.equal(address(), "/");
  await act(async () => root.unmount()); page.remove();

  const opened: string[] = [];
  const flaky = withClient({ "signUp.create": [{ refuse: new Error("offline") }, { signUp: { status: "complete", createdSessionId: "sess_4" } }] });
  await open("/?__clerk_ticket=t.2&__clerk_status=sign_up", { ...flaky.clerk, setActive: opensDenali(opened) });
  assert.deepEqual(alerts(), ["Your invitation wasn't accepted yet. Try again."]);
  assert.deepEqual(warnings.at(-1), ["[sign-in]", "no answer"]);
  assert.equal(page.querySelectorAll("#clerk-captcha").length, 1);
  await press("Try again");
  assert.deepEqual(opened, ["sess_4"]);
});

test("an invitation stopped by the bot check says what to do about it", async () => {
  const { clerk } = withClient({ "signUp.create": { refuse: clerkError("captcha_unavailable", 400) } });
  await open("/?__clerk_ticket=t.3&__clerk_status=sign_up", clerk);
  assert.deepEqual(alerts(), ["The security check didn't finish. Turn off content blockers for this page and try again."]);
  assert.deepEqual(warnings, [["[sign-in]", "captcha_unavailable"]]);
  assert.equal(button("Try again").disabled, false);
});

test("a step our page doesn't have shows Clerk's own component in the same place", async () => {
  await open("/sign-in/factor-two", withClient().clerk);
  assert.equal(text(), "Clerk's own sign-in");
  await act(async () => root.unmount()); page.remove();
  await open("/sign-up/continue", withClient().clerk);
  assert.equal(text(), "Clerk's own sign-up");
});

// ---- Asking for access ----

const VALID = { email: "ada@acme.com", domain: "acme.com" };

test("a request sends the email and the domain, and shows what was sent", async () => {
  const sent: [string, unknown][] = [];
  globalThis.fetch = async (url, init) => { sent.push([String(url), JSON.parse(String(init!.body))]); return Response.json({ status: "sent", ...VALID }); };
  await open("/request-access", withClient().clerk);
  await type("Work email", "ada@acme.com");
  assert.equal(field("Company domain").value, "acme.com");
  assert.match(text(), /Filled in from your email/);
  await press("Send request");
  assert.deepEqual(sent, [["/api/v1/access-requests", VALID]]);
  assert.equal(heading(), "Request sent");
  assert.match(text(), /Invitation toada@acme\.comDomainacme\.com/);
});

test("Forward after a request shows that it was sent, not a form that looks unsent", async () => {
  globalThis.fetch = async () => Response.json({ status: "sent", ...VALID });
  await open("/", withClient().clerk);
  await press("Request access");
  await type("Work email", "ada@acme.com");
  await press("Send request");
  await back();
  assert.equal(heading(), "Sign in to Denali");
  await travel(() => dom.window.history.forward());
  assert.equal(heading(), "Request sent");
});

test("a visitor who asked too often is told when to come back", async () => {
  globalThis.fetch = async () => new Response("{}", { status: 429, headers: { "Retry-After": "720" } });
  await open("/request-access", withClient().clerk);
  await type("Work email", "ada@acme.com");
  await press("Send request");
  assert.deepEqual(alerts(), ["Too many requests from this network. Try again in about 12 minutes."]);
  assert.equal(heading(), "Request access");
});

test("a domain someone typed stays when the email changes", async () => {
  await open("/request-access", withClient().clerk);
  await type("Company domain", "acme.org");
  await type("Work email", "ada@acme.com");
  assert.equal(field("Company domain").value, "acme.org");
});

test("a refused field is marked, focused and explained; the rest stays filled in", async () => {
  globalThis.fetch = async () => Response.json({ detail: "invalid access request", errors: { email: "Use your work email, not a personal one." } }, { status: 422 });
  await open("/request-access", withClient().clerk);
  await type("Work email", "ada@gmail.com");
  await type("Company domain", "acme.com");
  await press("Send request");
  assert.deepEqual(alerts(), ["Use your work email, not a personal one."]);
  assert.equal(document.activeElement, field("Work email"));
  assert.equal(field("Company domain").value, "acme.com");
  await type("Work email", "ada@acme.com");
  assert.deepEqual(alerts(), [], "typing clears the message");
});

test("a request that may not have arrived is never called sent, and isn't repeated by itself", async () => {
  let requests = 0;
  globalThis.fetch = async () => { requests += 1; return Response.json({ detail: "access requests are unavailable" }, { status: 503 }); };
  await open("/request-access", withClient().clerk);
  await type("Work email", "ada@acme.com");
  await press("Send request");
  assert.equal(heading(), "Request access");
  assert.match(alerts()[0]!, /^Your request wasn't confirmed/);
  assert.equal(page.querySelector('a[href="mailto:support@transilience.ai"]')?.textContent, "support@transilience.ai");
  assert.equal(requests, 1);
  assert.equal(button("Try again").disabled, false);
  assert.equal(field("Work email").value, "ada@acme.com");
});

test("someone with an account can go from Request access to Sign in", async () => {
  await open("/request-access", withClient().clerk);
  await press("Sign in");
  assert.equal(heading(), "Sign in to Denali");
  assert.equal(address(), "/");
});

// ---- What Denali finds ----

const finds = () => [...page.querySelectorAll<HTMLElement>(".finds-list li")];
const icons = () => [...page.querySelectorAll<HTMLInputElement>(".finds-dock input")];
const shown = () => {
  const now = Number(page.querySelector<HTMLElement>(".finds")!.style.getPropertyValue("--now"));
  assert.deepEqual(icons().map(({ checked }) => checked), icons().map((_, index) => index === now), "the row says the same as the picture");
  return finds()[now].querySelector(".finds-name")!.textContent;
};
const roundIsOver = (element: Element) => act(async () => {
  element.dispatchEvent(new dom.window.Event("animationiteration", { bubbles: true }));
});

test("everything that Denali finds is there as text, with a picture and an icon", async () => {
  await open("/", withClient().clerk);
  assert.equal(finds().length, 12);
  assert.equal(icons().length, 12, "the styles count on twelve");
  for (const [index, find] of finds().entries()) {
    const [name, sentence] = [...find.querySelectorAll("p")].map((each) => each.textContent!);
    assert.ok(name && sentence.endsWith("."), name);
    assert.equal(find.querySelector("img")!.getAttribute("alt"), "", "the text beside it says it all");
    assert.equal(find.style.getPropertyValue("--turn"), String(index));
    const label = icons()[index].closest("label")!;
    assert.equal(label.style.getPropertyValue("--turn"), String(index), "the icon of the same one");
    for (const word of label.textContent!.split(/[\s\u00a0]/)) assert.ok(word.length <= 9, `"${word}" is too wide for its icon`);
  }
  assert.equal(new Set(finds().map((find) => find.querySelector("img")!.src)).size, 12);
});

test("the pictures take turns, and begin again after the last one", async () => {
  await open("/", withClient().clerk);
  assert.equal(shown(), "AI agents");
  const list = page.querySelector(".finds-list")!;
  await roundIsOver(finds()[0].querySelector("img")!);
  assert.equal(shown(), "AI agents", "a picture that floats has rounds of its own");
  const seen = [shown()];
  for (let turn = 0; turn < 12; turn += 1) {
    await roundIsOver(list);
    seen.push(shown());
  }
  assert.equal(new Set(seen).size, 12);
  assert.equal(seen.at(-1), "AI agents");
});

test("an icon shows its picture, and the form isn't touched", async () => {
  await open("/", withClient().clerk);
  await type("Work email", "ada@acme.com");
  await act(async () => icons()[6].click());
  assert.equal(shown(), "Missing guardrails");
  assert.equal(document.activeElement, icons()[6], "so that the arrow keys go on from here");
  assert.equal(heading(), "Sign in to Denali");
  assert.equal(field("Work email").value, "ada@acme.com");
});
