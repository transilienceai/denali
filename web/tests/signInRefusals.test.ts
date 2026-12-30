import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { refusalFor } from "../src/signInRefusals.ts";

/** The two shapes Clerk uses: a refused request, and the error kept on a sign-in attempt. */
const refusedRequest = (code: string, status = 422) => ({
  code: "api_response_error",
  status,
  errors: [{ code, message: "Clerk's wording", longMessage: "Clerk's longer wording" }],
});
const recorded = (code: string) => ({ code, message: "Clerk's wording" });

const GENERAL = "Sign-in didn't work. Try again.";
const SECURITY_CHECK = "The security check didn't finish. Turn off content blockers for this page and try again.";
const CANNOT = "This account can't sign in. Contact your administrator.";

describe("what a refusal from Clerk means on our page", () => {
  it("offers a request to anyone without an account", () => {
    for (const code of [
      "form_identifier_not_found", "invitation_account_not_exists", "sign_up_mode_restricted",
      "sign_up_restricted_waitlist", "not_allowed_access", "not_allowed_to_sign_up", "external_account_not_found",
    ]) {
      assert.deepEqual(refusalFor(refusedRequest(code)), { kind: "no-account" }, code);
      assert.deepEqual(refusalFor(recorded(code)), { kind: "no-account" }, code);
    }
  });

  it("opens Denali for someone who is already signed in", () => {
    for (const code of ["session_exists", "identifier_already_signed_in"]) {
      assert.deepEqual(refusalFor(refusedRequest(code, 400)), { kind: "already-signed-in" }, code);
      assert.deepEqual(refusalFor(recorded(code)), { kind: "already-signed-in" }, code);
    }
  });

  it("uses our words for the refusals we know", () => {
    for (const [code, text] of [
      ["oauth_access_denied", "Sign-in was cancelled. Try again or choose another way."],
      ["form_code_incorrect", "That code isn't right. Check the email and try again."],
      ["captcha_invalid", SECURITY_CHECK],
      ["captcha_unavailable", SECURITY_CHECK],
      ["user_locked", "This account is locked after too many tries. Try again later."],
      ["user_banned", CANNOT],
      ["user_deactivated", CANNOT],
    ]) {
      assert.deepEqual(refusalFor(refusedRequest(code)), { kind: "message", text, code });
      assert.deepEqual(refusalFor(recorded(code)), { kind: "message", text, code });
    }
  });

  it("asks for a minute's pause when Clerk is asked too often, unless it says something more exact", () => {
    const text = "Too many tries. Wait a minute and try again.";
    assert.deepEqual(refusalFor(refusedRequest("too_many_requests", 429)), { kind: "message", text, code: "too_many_requests" });
    assert.deepEqual(refusalFor({ status: 429, errors: [] }), { kind: "message", text, code: null });
    const locked = refusalFor(refusedRequest("user_locked", 429));
    assert.equal(locked.kind === "message" && locked.text.startsWith("This account is locked"), true);
  });

  it("never passes on Clerk's wording or an email", () => {
    const message = "Couldn't find ada@acme.com on this instance.";
    assert.deepEqual(
      refusalFor({ status: 422, errors: [{ code: "something_new", message, longMessage: message, meta: { emailAddresses: ["ada@acme.com"] } }] }),
      { kind: "message", text: GENERAL, code: "something_new" },
    );
    // Even a "code" is only passed on, and later logged, when it looks like one.
    assert.deepEqual(refusalFor({ code: "ada@acme.com" }), { kind: "message", text: GENERAL, code: null });
  });

  it("has an answer for anything else that can go wrong", () => {
    for (const error of [
      new Error("Network error at https://clerk.example/v1/client"), new TypeError("Failed to fetch"),
      null, undefined, "text", 7, {}, { errors: null }, { errors: [] }, { errors: [null] }, { errors: "x", code: 5 }, { status: 500, errors: [{}] },
    ]) assert.deepEqual(refusalFor(error), { kind: "message", text: GENERAL, code: null });
    // A code that is also a name every JavaScript object carries is still an unknown code.
    assert.deepEqual(refusalFor(recorded("constructor")), { kind: "message", text: GENERAL, code: "constructor" });
  });
});
