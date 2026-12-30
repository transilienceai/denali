/** What our page does about a refusal. Clerk's own wording is never passed on. */
export type Refusal =
  | { kind: "no-account" }
  | { kind: "already-signed-in" }
  | { kind: "message"; text: string; code: string | null };

const NO_ACCOUNT: ReadonlySet<string> = new Set([
  "form_identifier_not_found",
  "invitation_account_not_exists",
  "sign_up_mode_restricted",
  "sign_up_restricted_waitlist",
  "not_allowed_access",
  "not_allowed_to_sign_up",
  "external_account_not_found",
]);
const ALREADY_SIGNED_IN: ReadonlySet<string> = new Set(["session_exists", "identifier_already_signed_in"]);

/** For everything we have no better words for. */
export const GENERAL = "Sign-in didn't work. Try again.";
const SECURITY_CHECK = "The security check didn't finish. Turn off content blockers for this page and try again.";
const CANNOT_SIGN_IN = "This account can't sign in. Contact your administrator.";
const TEXT: ReadonlyMap<string, string> = new Map([
  ["oauth_access_denied", "Sign-in was cancelled. Try again or choose another way."],
  ["form_code_incorrect", "That code isn't right. Check the email and try again."],
  ["captcha_invalid", SECURITY_CHECK],
  ["captcha_unavailable", SECURITY_CHECK],
  ["user_locked", "This account is locked after too many tries. Try again later."],
  ["user_banned", CANNOT_SIGN_IN],
  ["user_deactivated", CANNOT_SIGN_IN],
]);
const ACCOUNT: ReadonlySet<string | null> = new Set(["user_locked", "user_banned", "user_deactivated"]);

/**
 * Clerk's name for what went wrong. A refused request lists its reasons in
 * `errors`, and its own `code` then only says that a request was refused; the
 * error kept on a sign-in attempt is a bare `{ code }`. Only something shaped
 * like a code is returned, because callers write it to the browser console.
 */
export function clerkErrorCode(error: unknown): string | null {
  const { errors, code } = (error ?? {}) as { errors?: unknown; code?: unknown };
  const reason = Array.isArray(errors) ? (errors[0] as { code?: unknown } | null | undefined)?.code : code;
  return typeof reason === "string" && /^\w{1,80}$/.test(reason) ? reason : null;
}

/** The HTTP status of a request Clerk refused, or null when none was answered. */
export function clerkErrorStatus(error: unknown): number | null {
  const status = (error as { status?: unknown } | null | undefined)?.status;
  return typeof status === "number" ? status : null;
}

/** Whether the account itself is the trouble: a new code or a new link wouldn't help. */
export function isAccountRefusal(refusal: Refusal): boolean {
  return refusal.kind === "message" && ACCOUNT.has(refusal.code);
}

export function refusalFor(error: unknown): Refusal {
  const code = clerkErrorCode(error);
  if (code !== null && NO_ACCOUNT.has(code)) return { kind: "no-account" };
  if (code !== null && ALREADY_SIGNED_IN.has(code)) return { kind: "already-signed-in" };
  const text = (code !== null && TEXT.get(code))
    || (clerkErrorStatus(error) === 429 ? "Too many tries. Wait a minute and try again." : GENERAL);
  return { kind: "message", text, code };
}
