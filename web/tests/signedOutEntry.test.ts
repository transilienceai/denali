import assert from "node:assert/strict";
import { test } from "node:test";
import { signedOutEntry } from "../src/signedOutEntry.ts";

const entry = (address: string) => signedOutEntry(new URL(address, "https://denali.example") as unknown as Location);

test("any address of the app opens Sign in for someone who is signed out", () => {
  for (const address of ["/", "/connections?provider=aws", "/issues?drawer=issue&id=1", "/sign-in", "/sign-in/", "/sign-up", "/sign-in-help"]) {
    assert.deepEqual(entry(address), { kind: "sign-in" }, address);
  }
});

test("asking for access has an address of its own", () => {
  assert.deepEqual(entry("/request-access"), { kind: "request" });
  assert.deepEqual(entry("/request-access/?utm_source=website"), { kind: "request" });
});

test("an invitation opens wherever its link lands", () => {
  assert.deepEqual(entry("/?__clerk_ticket=t.1&__clerk_status=sign_up"), { kind: "invitation", invitation: { ticket: "t.1", status: "sign_up" } });
  assert.deepEqual(entry("/sign-in/factor-one?__clerk_ticket=t.1&__clerk_status=other"), { kind: "invitation", invitation: { ticket: "t.1", status: null } });
  assert.deepEqual(entry("/?__clerk_ticket=&__clerk_status=sign_up"), { kind: "sign-in" });
});

test("a step our page doesn't have is left to Clerk's own component", () => {
  assert.deepEqual(entry("/sign-in/sso-callback?x=1"), { kind: "returning" });
  assert.deepEqual(entry("/sign-in/factor-two"), { kind: "clerk", component: "sign-in" });
  assert.deepEqual(entry("/sign-in/tasks/choose-organization"), { kind: "clerk", component: "sign-in" });
  assert.deepEqual(entry("/sign-up/continue"), { kind: "clerk", component: "sign-up" });
});
