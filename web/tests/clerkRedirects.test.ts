import assert from "node:assert/strict";
import { test } from "node:test";
import { clerkForceRedirect } from "../src/clerkRedirects.ts";

test("ordinary sign-in stays on Denali even with an unrelated redirect query", () => {
  assert.equal(clerkForceRedirect(""), "/");
  assert.equal(clerkForceRedirect("?redirect_url=https%3A%2F%2Fkamet.example"), "/");
  assert.equal(clerkForceRedirect("?__clerk_ticket=&__clerk_status=sign_up"), "/");
});

test("Clerk invitation tickets are not overridden by a forced post-auth redirect", () => {
  assert.equal(clerkForceRedirect("?__clerk_ticket=one-time-ticket&__clerk_status=sign_up"), undefined);
  assert.equal(clerkForceRedirect("?__clerk_ticket=one-time-ticket&__clerk_status=sign_in"), undefined);
  assert.equal(clerkForceRedirect("?__clerk_status=complete"), "/");
});
