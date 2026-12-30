import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { DOMAIN_MESSAGE, EMAIL_MESSAGE, accessRequestErrors, domainFromEmail, emailAddress, sendAccessRequest } from "../src/accessRequest.ts";

const VALID = { email: "ada@acme.com", domain: "acme.com" };
const originalFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = originalFetch; });

function answering(answer: () => Response | Promise<Response>) {
  const calls: [string, RequestInit][] = [];
  globalThis.fetch = async (url, init) => { calls.push([String(url), init!]); return answer(); };
  return calls;
}

test("a request goes to Denali's own API as JSON, without a session", async () => {
  const calls = answering(() => Response.json({ status: "sent", ...VALID }));
  assert.deepEqual(await sendAccessRequest({ ...VALID, domain: "https://www.acme.com/" }), { kind: "sent", ...VALID });
  assert.equal(calls.length, 1);
  const [url, init] = calls[0];
  assert.deepEqual([url, init.method, init.body], ["/api/v1/access-requests", "POST", '{"email":"ada@acme.com","domain":"https://www.acme.com/"}']);
  assert.deepEqual(init.headers, { "Content-Type": "application/json" });
});

test("a refused field is explained with the API's words", async () => {
  answering(() => Response.json({ detail: "invalid access request", errors: { email: "Use your work email.", other: "x" } }, { status: 422 }));
  assert.deepEqual(await sendAccessRequest(VALID), { kind: "fields", errors: { email: "Use your work email." } });
});

test("a visitor who asked too often learns how long to wait", async () => {
  for (const [header, wait] of [["1799", "in about 30 minutes"], ["61", "in about 2 minutes"], ["5", "in about 1 minute"], ["soon", "later"]]) {
    answering(() => new Response("{}", { status: 429, headers: { "Retry-After": header } }));
    assert.deepEqual(await sendAccessRequest(VALID), { kind: "too-many", message: `Too many requests from this network. Try again ${wait}.` });
  }
});

test("anything unclear is never called sent, and is not tried again", async () => {
  for (const answer of [
    () => Response.json({ detail: "access request not confirmed" }, { status: 502 }),
    () => Response.json({ detail: "access requests are unavailable" }, { status: 503 }),
    () => Response.json({ status: "sent", ...VALID }, { status: 202 }),
    () => Response.json({ status: "ok" }),
    () => Response.json(null),
    () => Response.json({ detail: [{ loc: ["body"] }] }, { status: 422 }),
    () => new Response("<!doctype html>", { status: 200 }),
    () => new Response("", { status: 504 }),
    () => { throw new TypeError("Failed to fetch"); },
  ]) {
    const calls = answering(answer);
    assert.deepEqual(await sendAccessRequest(VALID), { kind: "not-confirmed" }, String(answer));
    assert.equal(calls.length, 1);
  }
});

test("only plain mistakes are caught before sending", () => {
  assert.equal(accessRequestErrors(VALID), null);
  assert.equal(accessRequestErrors({ email: "ada@gmail.com", domain: "https://www.acme.com/about" }), null, "the API decides");
  assert.deepEqual(accessRequestErrors({ email: "ada", domain: "acme" }), { email: EMAIL_MESSAGE, domain: DOMAIN_MESSAGE });
  assert.deepEqual(accessRequestErrors({ email: "ada@acme.com", domain: " " }), { domain: DOMAIN_MESSAGE });
});

test("the domain follows a complete email", () => {
  assert.equal(domainFromEmail(" Ada@ACME.com "), "acme.com");
  for (const typed of ["", "ada", "ada@", "ada@acme", "ada@acme.", "a@b@acme.com"]) assert.equal(domainFromEmail(typed), "", typed);
  assert.equal(emailAddress(" ada@acme.com\n"), "ada@acme.com");
});
