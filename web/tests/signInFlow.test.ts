import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import {
  acceptInvitation, awaitedCode, finishProvider, resendCode, startWithEmail, startWithProvider, submitCode, type ClerkClient,
} from "../src/signInFlow.ts";
import { clerkError, fakeClerkClient, type Answer, type SignInState, type SignUpState } from "./fixtures/fakeClerkClient.ts";

const GENERAL = "Sign-in didn't work. Try again.";
const message = (text: string, code: string | null = null) => ({ kind: "message", text, code });
const real = (fake: ReturnType<typeof fakeClerkClient>) => fake.client as unknown as ClerkClient;

const realNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
const browserSays = (onLine: boolean) => Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine } });
afterEach(() => { if (realNavigator) Object.defineProperty(globalThis, "navigator", realNavigator); });

const codeFactor = (address: string, emailAddressId = "idn_1") => ({ strategy: "email_code", emailAddressId, safeIdentifier: address });
const waitingForCode: Partial<SignInState> = { status: "needs_first_factor", supportedFirstFactors: [codeFactor("ada@acme.com")] };

describe("signing in with an email", () => {
  it("sends one code, to the address that was typed", async () => {
    const fake = fakeClerkClient({
      "signIn.create": { signIn: { status: "needs_first_factor", supportedFirstFactors: [
        { strategy: "oauth_google" }, codeFactor("old@acme.com", "idn_1"), codeFactor("ada@acme.com", "idn_2"),
      ] } },
      "signIn.prepareFirstFactor": { signIn: { firstFactorVerification: { status: "unverified", error: null } } },
    });
    assert.deepEqual(await startWithEmail(real(fake), "Ada@Acme.com"),
      { kind: "code-sent", email: "ada@acme.com", emailAddressId: "idn_2" });
    assert.deepEqual(fake.calls, [
      ["signIn.create", { identifier: "Ada@Acme.com" }],
      ["signIn.prepareFirstFactor", { strategy: "email_code", emailAddressId: "idn_2" }],
    ]);
  });

  it("leaves an account that can't use a code to Clerk's own step", async () => {
    const fake = fakeClerkClient({ "signIn.create": { signIn: { status: "needs_first_factor", supportedFirstFactors: [{ strategy: "password" }] } } });
    assert.deepEqual(await startWithEmail(real(fake), "ada@acme.com"), { kind: "clerk-step", path: "/sign-in/factor-one" });
    assert.equal(fake.calls.length, 1);
  });

  it("says when there is no account, and when the code couldn't be sent", async () => {
    const unknown = fakeClerkClient({ "signIn.create": { refuse: clerkError("form_identifier_not_found") } });
    assert.deepEqual(await startWithEmail(real(unknown), "ada@acme.com"), { kind: "no-account" });
    const tooOften = fakeClerkClient({ "signIn.create": { signIn: waitingForCode }, "signIn.prepareFirstFactor": { refuse: clerkError("too_many_requests", 429) } });
    assert.deepEqual(await startWithEmail(real(tooOften), "ada@acme.com"),
      message("Too many tries. Wait a minute and try again.", "too_many_requests"));
  });

  it("sends the code again when asked", async () => {
    const fake = fakeClerkClient({ "signIn.prepareFirstFactor": [{}, { refuse: clerkError("user_locked", 403) }] }, { signIn: waitingForCode });
    assert.equal(await resendCode(real(fake), "idn_1"), null);
    assert.deepEqual(fake.calls, [["signIn.prepareFirstFactor", { strategy: "email_code", emailAddressId: "idn_1" }]]);
    assert.deepEqual(await resendCode(real(fake), "idn_1"),
      message("This account is locked after too many tries. Try again later.", "user_locked"));
  });

  // Clerk decides for itself when a browser is offline, and then resolves a request that failed.
  it("never says a code was sent when Clerk had no answer, whatever the browser says", async () => {
    for (const onLine of [true, false]) {
      browserSays(onLine);
      const atStart = fakeClerkClient({ "signIn.create": "offline" });
      assert.deepEqual(await startWithEmail(real(atStart), "ada@acme.com"), message(GENERAL));
      const whileSending = fakeClerkClient({ "signIn.create": { signIn: waitingForCode }, "signIn.prepareFirstFactor": ["offline", {}, "offline"] });
      assert.deepEqual(await startWithEmail(real(whileSending), "ada@acme.com"), message(GENERAL));
      assert.equal(await resendCode(real(whileSending), "idn_1"), null);
      assert.deepEqual(await resendCode(real(whileSending), "idn_1"), message(GENERAL), "a second code");
    }
  });

  it("goes on once the code is sent, also in a browser that wrongly says it is offline", async () => {
    browserSays(false);
    const fake = fakeClerkClient({ "signIn.create": { signIn: waitingForCode }, "signIn.prepareFirstFactor": [{}, {}] });
    assert.deepEqual(await startWithEmail(real(fake), "ada@acme.com"), { kind: "code-sent", email: "ada@acme.com", emailAddressId: "idn_1" });
    assert.equal(await resendCode(real(fake), "idn_1"), null);
  });

  it("still knows the code Clerk waits for when the page is loaded again", () => {
    const open: Partial<SignInState> = {
      status: "needs_first_factor", identifier: "ada@acme.com",
      supportedFirstFactors: [{ strategy: "oauth_google" }, codeFactor("old@acme.com", "idn_1"), codeFactor("Ada@acme.com", "idn_2")],
      firstFactorVerification: { status: "unverified", strategy: "email_code", error: null },
    };
    const found = (state: Partial<SignInState>) => awaitedCode(real(fakeClerkClient({}, { signIn: state })));
    assert.deepEqual(found(open), { email: "Ada@acme.com", emailAddressId: "idn_2" });
    for (const [why, state] of [
      ["nobody asked for one", {}],
      ["it isn't sent yet", { ...open, firstFactorVerification: undefined }],
      ["it has expired", { ...open, firstFactorVerification: { status: "expired", strategy: "email_code", error: null } }],
      ["it had too many tries", { ...open, firstFactorVerification: { status: "failed", strategy: "email_code", error: null } }],
      ["the person is at Google", { ...open, firstFactorVerification: { status: "unverified", strategy: "oauth_google", error: null } }],
      ["it was used", { ...open, status: "complete" }],
    ] as [string, Partial<SignInState>][]) assert.equal(found(state), null, why);
  });
});

describe("checking the code", () => {
  const check = async (typed: string, answer: Answer) => {
    const fake = fakeClerkClient({ "signIn.attemptFirstFactor": answer }, { signIn: waitingForCode });
    return { result: await submitCode(real(fake), typed), calls: fake.calls };
  };

  it("understands a code pasted with spaces or a dash", async () => {
    for (const typed of ["123456", "123 456", "123-456", " 123456\n"]) {
      const { result, calls } = await check(typed, { signIn: { status: "complete", createdSessionId: "sess_1" } });
      assert.deepEqual(result, { kind: "signed-in", sessionId: "sess_1" });
      assert.deepEqual(calls, [["signIn.attemptFirstFactor", { strategy: "email_code", code: "123456" }]]);
    }
  });

  it("doesn't spend a try on a code that isn't complete", async () => {
    for (const typed of [" ", "123", "12345", "1234567"]) {
      const { result, calls } = await check(typed, {});
      assert.deepEqual(result, message("That code isn't right. Check the email and try again.", "form_code_incorrect"));
      assert.deepEqual(calls, []);
    }
  });

  it("says why a code was refused", async () => {
    const verification = (status: string) => ({ firstFactorVerification: { status, error: null } });
    const wrong = clerkError("form_code_incorrect");
    for (const [answer, text] of [
      [{ refuse: wrong, signIn: verification("unverified") }, "That code isn't right. Check the email and try again."],
      [{ refuse: wrong, signIn: verification("expired") }, "That code has expired. Send a new one."],
      [{ refuse: wrong, signIn: verification("failed") }, "Too many tries with this code. Send a new one."],
      [{ refuse: clerkError("verification_expired", 400) }, "That code has expired. Send a new one."],
      [{ refuse: clerkError("verification_failed", 400) }, "Too many tries with this code. Send a new one."],
      // A new code wouldn't help a locked account.
      [{ refuse: clerkError("user_locked", 403), signIn: verification("failed") }, "This account is locked after too many tries. Try again later."],
      [{ refuse: new Error("Network error") }, GENERAL],
    ] as [Answer, string][]) {
      const { result } = await check("123456", answer);
      assert.equal(result.kind === "message" && result.text, text);
    }
  });

  it("goes on to Clerk's own steps for anything our page doesn't have", async () => {
    assert.deepEqual((await check("123456", { signIn: { status: "needs_client_trust" } })).result, { kind: "clerk-step", path: "/sign-in/client-trust" });
    assert.deepEqual((await check("123456", { signIn: { status: "needs_protect_check" } })).result, { kind: "clerk-step", path: "/sign-in/protect-check" });
    assert.deepEqual((await check("123456", { signIn: { status: "needs_second_factor" } })).result, { kind: "clerk-step", path: "/sign-in/factor-two" });
    assert.deepEqual((await check("123456", { signIn: { status: "needs_new_password" } })).result, { kind: "clerk-step", path: "/sign-in/reset-password" });
  });

  it("stays on the code when nothing was answered", async () => {
    assert.deepEqual((await check("123456", "offline")).result, message(GENERAL));
  });
});

describe("continuing with Google or Microsoft", () => {
  // Clerk's server is shared with other products and has one of them as its home
  // address, so a path alone could end there.
  it("brings the person back to Denali", async () => {
    const fake = fakeClerkClient({ "signIn.authenticateWithRedirect": {} });
    assert.equal(await startWithProvider(real(fake), "oauth_google", "https://denali.example"), null);
    assert.deepEqual(fake.calls.map(([, params]) => params), [{
      strategy: "oauth_google",
      redirectUrl: "https://denali.example/sign-in/sso-callback",
      redirectUrlComplete: "https://denali.example/",
    }]);
  });

  it("says when it couldn't start", async () => {
    const fake = fakeClerkClient({ "signIn.authenticateWithRedirect": [{ refuse: clerkError("session_exists", 400) }, { refuse: new Error("Response: 0") }] });
    assert.deepEqual(await startWithProvider(real(fake), "oauth_google", "https://denali.example"), { kind: "already-signed-in" });
    assert.deepEqual(await startWithProvider(real(fake), "oauth_google", "https://denali.example"), message(GENERAL));
  });
});

describe("coming back from Google or Microsoft", () => {
  const verified = (status: string | null, code?: string, sessionId?: string) =>
    ({ status, error: code ? { code, ...(sessionId && { meta: { sessionId } }) } : null });
  const back = async (
    start: { signIn?: Partial<SignInState>; signUp?: Partial<SignUpState> },
    answers: Parameters<typeof fakeClerkClient>[0] = {},
  ) => {
    const fake = fakeClerkClient(answers, start);
    return { result: await finishProvider(real(fake)), calls: fake.calls };
  };
  const newcomer = { signIn: { status: "needs_identifier", firstFactorVerification: verified("transferable", "external_account_not_found") } };

  it("offers a request when Clerk refuses the hand-over to sign-up", async () => {
    const { result, calls } = await back(newcomer, { "signUp.create": { refuse: clerkError("sign_up_mode_restricted", 403) } });
    assert.deepEqual(result, { kind: "no-account" });
    assert.deepEqual(calls, [["signUp.create", { transfer: true }]]);
  });

  it("signs a newcomer in when Clerk accepts the hand-over", async () => {
    const { result } = await back(newcomer, { "signUp.create": { signUp: { status: "complete", createdSessionId: "sess_new" } } });
    assert.deepEqual(result, { kind: "signed-in", sessionId: "sess_new" });
  });

  it("names the step Clerk still needs from a newcomer", async () => {
    for (const [signUp, path] of [
      [{ missingFields: ["first_name"], unverifiedFields: ["email_address"] }, "/sign-up/continue"],
      [{ unverifiedFields: ["email_address"] }, "/sign-up/verify-email-address"],
      [{ unverifiedFields: ["phone_number"] }, "/sign-up/verify-phone-number"],
      [{ protectCheck: {} }, "/sign-up/protect-check"],
      [{}, "/sign-up/continue"],
    ] as [Partial<SignUpState>, string][]) {
      const { result } = await back(newcomer, { "signUp.create": { signUp: { status: "missing_requirements", ...signUp } } });
      assert.deepEqual(result, { kind: "clerk-step", path });
    }
  });

  it("reports a security check that couldn't run, instead of calling the person unknown", async () => {
    const { result } = await back(newcomer, { "signUp.create": { refuse: Object.assign(new Error(""), { code: "captcha_unavailable" }) } });
    assert.deepEqual(result, message("The security check didn't finish. Turn off content blockers for this page and try again.", "captcha_unavailable"));
  });

  it("reads everything else Clerk recorded, in the order Clerk's own page does", async () => {
    const cancelled = verified("failed", "oauth_access_denied");
    for (const [name, start, expected] of [
      ["signed in", { signIn: { status: "complete", createdSessionId: "sess_1" } }, { kind: "signed-in", sessionId: "sess_1" }],
      ["signed in, with an old error left over", { signIn: { status: "complete", createdSessionId: "sess_1", firstFactorVerification: cancelled } }, { kind: "signed-in", sessionId: "sess_1" }],
      ["locked", { signIn: { firstFactorVerification: verified("failed", "user_locked") } }, message("This account is locked after too many tries. Try again later.", "user_locked")],
      ["locked, with a code still possible", { signIn: { status: "needs_first_factor", firstFactorVerification: verified("failed", "user_locked") } }, message("This account is locked after too many tries. Try again later.", "user_locked")],
      ["locked during sign-up", { signUp: { verifications: { externalAccount: verified("failed", "user_locked") } } }, message("This account is locked after too many tries. Try again later.", "user_locked")],
      ["email not verified yet", { signIn: { status: "needs_first_factor", supportedFirstFactors: [codeFactor("ada@acme.com")] } }, { kind: "clerk-step", path: "/sign-in/factor-one" }],
      ["new password needed", { signIn: { status: "needs_new_password" } }, { kind: "clerk-step", path: "/sign-in/reset-password" }],
      ["sign-up finished", { signUp: { status: "complete", createdSessionId: "sess_2" } }, { kind: "signed-in", sessionId: "sess_2" }],
      ["second factor needed", { signIn: { status: "needs_second_factor" } }, { kind: "clerk-step", path: "/sign-in/factor-two" }],
      ["already signed in with that account", { signIn: { firstFactorVerification: verified("failed", "identifier_already_signed_in", "sess_3") } }, { kind: "signed-in", sessionId: "sess_3" }],
      ["the same, during sign-up", { signUp: { verifications: { externalAccount: verified("unverified", "identifier_already_signed_in", "sess_4") } } }, { kind: "signed-in", sessionId: "sess_4" }],
      ["cancelled at Google", { signIn: { status: "needs_identifier", firstFactorVerification: cancelled } }, message("Sign-in was cancelled. Try again or choose another way.", "oauth_access_denied")],
      ["cancelled, with an unfinished sign-up left over", { signIn: { firstFactorVerification: cancelled }, signUp: { status: "missing_requirements", verifications: { externalAccount: verified("verified") } } }, message("Sign-in was cancelled. Try again or choose another way.", "oauth_access_denied")],
      ["not allowed, recorded on the sign-up", { signUp: { verifications: { externalAccount: verified("failed", "not_allowed_access") } } }, { kind: "no-account" }],
      ["sign-up missing something", { signUp: { status: "missing_requirements", missingFields: ["last_name"], verifications: { externalAccount: verified("verified") } } }, { kind: "clerk-step", path: "/sign-up/continue" }],
      ["a refresh, with nothing to finish", {}, { kind: "start" }],
      ["a refresh, with an unrelated sign-up left over", { signUp: { status: "missing_requirements" } }, { kind: "start" }],
      ["finished, but without a session", { signIn: { status: "complete" } }, message(GENERAL)],
      ["left Google without answering", { signIn: { status: "needs_identifier", firstFactorVerification: verified("unverified") } }, { kind: "start" }],
    ] as [string, Parameters<typeof back>[0], unknown][]) {
      const { result, calls } = await back(start);
      assert.deepEqual(result, expected, name);
      assert.deepEqual(calls, [], name);
    }
  });

  it("signs in someone whose account turned out to exist", async () => {
    const { result, calls } = await back(
      { signUp: { verifications: { externalAccount: verified("transferable", "external_account_exists") } } },
      { "signIn.create": { signIn: { status: "complete", createdSessionId: "sess_5" } } },
    );
    assert.deepEqual(result, { kind: "signed-in", sessionId: "sess_5" });
    assert.deepEqual(calls, [["signIn.create", { transfer: true }]]);
  });

  it("doesn't invent an outcome when nothing was answered", async () => {
    assert.deepEqual((await back(newcomer, { "signUp.create": "offline" })).result, message(GENERAL));
  });
});

describe("opening an invitation", () => {
  const open = async (
    link: { status?: "sign_in" | "sign_up" | "complete" | null },
    answers: Parameters<typeof fakeClerkClient>[0] = {},
  ) => {
    const fake = fakeClerkClient(answers);
    const result = await acceptInvitation(real(fake), { ticket: "t.1", status: null, ...link });
    return { result, calls: fake.calls.map(([name]) => name), params: fake.calls.map(([, params]) => params) };
  };
  const accepted: Answer = { signUp: { status: "complete", createdSessionId: "sess_up" } };
  const welcomedBack: Answer = { signIn: { status: "complete", createdSessionId: "sess_in" } };
  const exists: Answer = { refuse: clerkError("form_identifier_exists") };

  it("creates an account for someone new", async () => {
    const { result, calls, params } = await open({ status: "sign_up" }, { "signUp.create": accepted });
    assert.deepEqual([result, calls, params], [
      { kind: "signed-in", sessionId: "sess_up" }, ["signUp.create"], [{ strategy: "ticket", ticket: "t.1" }],
    ]);
  });

  it("signs in someone who has an account", async () => {
    const { result, calls, params } = await open({ status: "sign_in" }, { "signIn.create": welcomedBack });
    assert.deepEqual([result, calls, params], [
      { kind: "signed-in", sessionId: "sess_in" }, ["signIn.create"], [{ strategy: "ticket", ticket: "t.1" }],
    ]);
  });

  it("just opens Denali when Clerk already finished", async () => {
    assert.deepEqual(await open({ status: "complete" }), { result: { kind: "already-signed-in" }, calls: [], params: [] });
  });

  it("works out what to do when the link doesn't say", async () => {
    assert.deepEqual((await open({}, { "signUp.create": accepted })).result, { kind: "signed-in", sessionId: "sess_up" });
    const known = await open({}, { "signUp.create": exists, "signIn.create": welcomedBack });
    assert.deepEqual([known.result, known.calls], [{ kind: "signed-in", sessionId: "sess_in" }, ["signUp.create", "signIn.create"]]);
  });

  it("says a link doesn't work only when Clerk refused it", async () => {
    for (const code of ["ticket_expired_code", "ticket_invalid_code", "invitation_already_accepted", "invitation_account_not_exists", "resource_not_found"]) {
      assert.deepEqual((await open({ status: "sign_up" }, { "signUp.create": { refuse: clerkError(code, 400) } })).result, { kind: "link-failed" }, code);
      assert.deepEqual((await open({ status: "sign_in" }, { "signIn.create": { refuse: clerkError(code, 400) } })).result, { kind: "link-failed" }, code);
    }
    const second = await open({}, { "signUp.create": exists, "signIn.create": { refuse: clerkError("ticket_invalid_code", 400) } });
    assert.deepEqual(second.result, { kind: "link-failed" });
  });

  it("never calls a working link broken, and says what to do first when we know", async () => {
    const busy = "Too many tries. Wait a minute and try again.";
    const check = "The security check didn't finish. Turn off content blockers for this page and try again.";
    const texts: Record<string, string> = { "asked too often": busy, "security check failed": check, "security check blocked": check };
    for (const [name, answer] of Object.entries<Answer>({
      "no network": { refuse: new Error("Network error at https://clerk.example/v1") },
      "offline": "offline",
      "Clerk is down": { refuse: clerkError("internal_clerk_error", 500) },
      "a gateway in between": { refuse: { status: 502, errors: [] } },
      "a page instead of an answer": { refuse: new SyntaxError("Unexpected token <") },
      "a refusal without a reason": { refuse: { status: 403, errors: [] } },
      "asked too often": { refuse: clerkError("too_many_requests", 429) },
      "too many sign-ups": { refuse: clerkError("signup_rate_limit_exceeded", 403) },
      "security check failed": { refuse: clerkError("captcha_invalid", 400) },
      "security check missing": { refuse: clerkError("captcha_missing_token", 400) },
      "security check blocked": { refuse: Object.assign(new Error(""), { code: "captcha_unavailable" }) },
    })) {
      const { result } = await open({ status: "sign_up" }, { "signUp.create": answer });
      assert.ok(result.kind === "try-again", name);
      assert.equal(result.text, texts[name] ?? null, name);
    }
  });

  it("says so when the trouble is the account or a session, not the link", async () => {
    assert.deepEqual((await open({ status: "sign_in" }, { "signIn.create": { refuse: clerkError("user_locked", 403) } })).result,
      message("This account is locked after too many tries. Try again later.", "user_locked"));
    for (const code of ["session_exists", "identifier_already_signed_in"]) {
      const { result, calls } = await open({}, { "signUp.create": { refuse: clerkError(code, 400) } });
      assert.deepEqual([result, calls], [{ kind: "already-signed-in" }, ["signUp.create"]], code);
    }
  });

  it("goes on to Clerk's own steps when an invitation needs more", async () => {
    assert.deepEqual((await open({ status: "sign_up" }, { "signUp.create": { signUp: { status: "missing_requirements", missingFields: ["password"] } } })).result,
      { kind: "clerk-step", path: "/sign-up/continue" });
    assert.deepEqual((await open({ status: "sign_in" }, { "signIn.create": { signIn: { status: "needs_second_factor" } } })).result,
      { kind: "clerk-step", path: "/sign-in/factor-two" });
  });
});
