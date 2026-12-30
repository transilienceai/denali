import type { useClerk } from "@clerk/react";
import { clerkErrorCode, clerkErrorStatus, isAccountRefusal, refusalFor, GENERAL, type Refusal } from "./signInRefusals.ts";
import { PROVIDER_RETURN_PATH, type Invitation } from "./signedOutEntry.ts";

/**
 * Clerk's browser client. Always read `signIn` and `signUp` from it: after
 * every answer, also a refusal, Clerk puts the new state on new objects.
 */
export type ClerkClient = Pick<NonNullable<ReturnType<typeof useClerk>["client"]>, "signIn" | "signUp">;

export type FlowResult =
  | { kind: "signed-in"; sessionId: string }
  | { kind: "code-sent"; email: string; emailAddressId: string }
  /** Clerk wants something our page has no step for; its own component is at this path. */
  | { kind: "clerk-step"; path: string }
  | Refusal;

export async function startWithEmail(client: ClerkClient, email: string): Promise<FlowResult> {
  try {
    const signIn = await client.signIn.create({ identifier: email });
    const factor = codeFactor(signIn, email);
    if (!factor) return signInResult(signIn);
    return await resendCode(client, factor.emailAddressId)
      ?? { kind: "code-sent", email: factor.safeIdentifier, emailAddressId: factor.emailAddressId };
  } catch (error) {
    return refusalFor(error);
  }
}

/** An account can have several addresses. The code goes to the one typed. */
function codeFactor({ supportedFirstFactors }: ClerkClient["signIn"], typed: string | null) {
  const codes = (supportedFirstFactors ?? []).filter((factor) => factor.strategy === "email_code");
  return codes.find(({ safeIdentifier }) => safeIdentifier.toLowerCase() === typed?.toLowerCase()) ?? codes[0];
}

export async function resendCode(client: ClerkClient, emailAddressId: string): Promise<Refusal | null> {
  const expiry = () => client.signIn.firstFactorVerification.expireAt;
  const before = expiry();
  try {
    await client.signIn.prepareFirstFactor({ strategy: "email_code", emailAddressId });
    // When Clerk takes the browser for offline, it resolves a request that failed as if it had
    // worked. Only an answer brings a new expiry, a new object even for the same time. The
    // browser's own `onLine` can't tell: behind some VPNs it is false while everything works.
    return expiry() === before ? refusalFor(null) : null;
  } catch (error) {
    return refusalFor(error);
  }
}

/** The code Clerk still waits for. A phone can drop the page while the person looks for it in their mail. */
export function awaitedCode({ signIn }: ClerkClient): { email: string; emailAddressId: string } | null {
  const { strategy, status } = signIn.firstFactorVerification;
  if (signIn.status !== "needs_first_factor" || strategy !== "email_code" || status !== "unverified") return null;
  const factor = codeFactor(signIn, signIn.identifier);
  return factor ? { email: factor.safeIdentifier, emailAddressId: factor.emailAddressId } : null;
}

export const CODE_LENGTH = 6;
const EXPIRED = "That code has expired. Send a new one.";
const EXHAUSTED = "Too many tries with this code. Send a new one.";
/** By Clerk's error code, or by the status it leaves on the attempt. */
const SPENT_CODE: ReadonlyMap<string | null, string> = new Map([
  ["verification_expired", EXPIRED],
  ["expired", EXPIRED],
  ["verification_failed", EXHAUSTED],
  ["failed", EXHAUSTED],
]);

export async function submitCode(client: ClerkClient, typed: string): Promise<FlowResult> {
  const code = typed.replace(/\D/g, "");
  if (code.length !== CODE_LENGTH) return refusalFor({ code: "form_code_incorrect" });
  try {
    const signIn = await client.signIn.attemptFirstFactor({ strategy: "email_code", code });
    return signIn.status === "needs_first_factor" ? refusalFor(null) : signInResult(signIn);
  } catch (error) {
    const refusal = refusalFor(error);
    if (refusal.kind !== "message" || isAccountRefusal(refusal)) return refusal;
    const text = SPENT_CODE.get(refusal.code) ?? SPENT_CODE.get(client.signIn.firstFactorVerification.status);
    return text ? { ...refusal, text } : refusal;
  }
}

/**
 * Sends the browser to Google or Microsoft. Returns only a refusal; null means
 * it is on its way. Clerk gets full addresses, because its server is shared
 * and could complete a bare path with another product's address.
 */
export async function startWithProvider(
  client: ClerkClient,
  strategy: "oauth_google" | "oauth_microsoft",
  origin: string,
): Promise<Refusal | null> {
  try {
    await client.signIn.authenticateWithRedirect({
      strategy,
      redirectUrl: origin + PROVIDER_RETURN_PATH,
      redirectUrlComplete: `${origin}/`,
    });
    return null;
  } catch (error) {
    return refusalFor(error);
  }
}

/**
 * Back from Google or Microsoft: works out what happened, in the order Clerk's
 * own callback uses. We do it here because Clerk's React package keeps a
 * refusal to itself, which would leave the visitor on an empty page.
 */
export async function finishProvider(client: ClerkClient): Promise<FlowResult | { kind: "start" }> {
  const { signIn, signUp } = client;
  const verification = signIn.firstFactorVerification;
  const { externalAccount } = signUp.verifications;
  const errors = [verification.error, externalAccount.error].filter((error) => error !== null);
  try {
    if (signIn.status === "complete") return signInResult(signIn);
    if (externalAccount.status === "transferable" && accountExists(externalAccount.error)) {
      return signInResult(await signIn.create({ transfer: true }));
    }
    const locked = errors.find(({ code }) => code === "user_locked");
    if (locked) return refusalFor(locked);
    if (signIn.status === "needs_first_factor" || signIn.status === "needs_new_password") return signInResult(signIn);
    // Clerk doesn't know this person. It decides whether they may sign up.
    if (verification.status === "transferable") return signUpResult(await signUp.create({ transfer: true }));
    if (signUp.status === "complete") return signUpResult(signUp);
    if (signIn.status === "needs_second_factor" || signIn.status === "needs_client_trust" || signIn.status === "needs_protect_check") return signInResult(signIn);
    const session = errors.find(({ code }) => code === "identifier_already_signed_in")?.meta?.sessionId;
    if (session) return { kind: "signed-in", sessionId: session };
    if (errors.length > 0) return refusalFor(errors[0]);
    if (signUp.status === "missing_requirements" && externalAccount.status === "verified") return signUpResult(signUp);
    return { kind: "start" };
  } catch (error) {
    return refusalFor(error);
  }
}

/** `try-again`: the link may still be good. The text says what to do first, when we know. */
type TryAgain = { kind: "try-again"; text: string | null; code: string | null };
export type InvitationResult = FlowResult | { kind: "link-failed" } | TryAgain;

const tryAgain = ({ text, code }: Extract<Refusal, { kind: "message" }>): TryAgain =>
  ({ kind: "try-again", text: text === GENERAL ? null : text, code });

export async function acceptInvitation(client: ClerkClient, invitation: Invitation): Promise<InvitationResult> {
  if (invitation.status === "complete") return { kind: "already-signed-in" };
  const ticket = { strategy: "ticket", ticket: invitation.ticket } as const;
  const answered = (result: FlowResult): InvitationResult => (result.kind === "message" ? tryAgain(result) : result);
  try {
    // Most invited people are new. For the others Clerk says that the account exists.
    if (invitation.status !== "sign_in") {
      try {
        return answered(signUpResult(await client.signUp.create(ticket)));
      } catch (error) {
        if (!accountExists(error)) throw error;
      }
    }
    return answered(signInResult(await client.signIn.create(ticket)));
  } catch (error) {
    return refusedInvitation(error);
  }
}

function refusedInvitation(error: unknown): InvitationResult {
  const refusal = refusalFor(error);
  if (isAccountRefusal(refusal) || refusal.kind === "already-signed-in") return refusal;
  const code = clerkErrorCode(error);
  // Only a plain "no" from Clerk may call the link broken. Everything else,
  // like the network, the security check or a busy server, can pass.
  const status = clerkErrorStatus(error) ?? 0;
  const refused = code !== null && status >= 400 && status < 500 && status !== 429 && !/captcha|rate_limit/.test(code);
  if (refused) return { kind: "link-failed" };
  return tryAgain(refusal.kind === "message" ? refusal : { kind: "message", text: GENERAL, code });
}

function accountExists(error: unknown): boolean {
  const code = clerkErrorCode(error) ?? "";
  return code.endsWith("_exists") && !code.endsWith("_not_exists") && code !== "session_exists";
}

const clerkStep = (path: string): FlowResult => ({ kind: "clerk-step", path });
const signedIn = (sessionId: string | null): FlowResult =>
  sessionId ? { kind: "signed-in", sessionId } : refusalFor(null);

function signInResult(signIn: ClerkClient["signIn"]): FlowResult {
  switch (signIn.status) {
    case "complete": return signedIn(signIn.createdSessionId);
    case "needs_first_factor": return clerkStep("/sign-in/factor-one");
    case "needs_second_factor": return clerkStep("/sign-in/factor-two");
    case "needs_client_trust": return clerkStep("/sign-in/client-trust");
    case "needs_protect_check": return clerkStep("/sign-in/protect-check");
    case "needs_new_password": return clerkStep("/sign-in/reset-password");
    default: return refusalFor(null); // Offline, Clerk's answer is empty.
  }
}

function signUpResult(signUp: ClerkClient["signUp"]): FlowResult {
  if (signUp.status === "complete") return signedIn(signUp.createdSessionId);
  if (signUp.status !== "missing_requirements") return refusalFor(null);
  if (signUp.protectCheck) return clerkStep("/sign-up/protect-check");
  if (signUp.missingFields.length === 0) {
    if (signUp.unverifiedFields.includes("email_address")) return clerkStep("/sign-up/verify-email-address");
    if (signUp.unverifiedFields.includes("phone_number")) return clerkStep("/sign-up/verify-phone-number");
  }
  return clerkStep("/sign-up/continue");
}
