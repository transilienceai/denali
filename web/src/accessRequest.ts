export type AccessRequest = { email: string; domain: string };
export type AccessRequestErrors = Partial<Record<keyof AccessRequest, string>>;
export type AccessRequestResult =
  /** As Denali's API understood it, so a pasted web address comes back as its domain. */
  | ({ kind: "sent" } & AccessRequest)
  | { kind: "fields"; errors: AccessRequestErrors }
  | { kind: "too-many"; message: string }
  | { kind: "not-confirmed" };

// The API uses the same words. It also refuses personal addresses, with a message of its own.
export const EMAIL_MESSAGE = "Enter your work email, like you@yourcompany.com.";
export const DOMAIN_MESSAGE = "Enter your company's domain, like yourcompany.com.";

/** Longer than the API waits for the contact service, so its answer arrives first. */
const TIMEOUT_MS = 25_000;

/** An email address without the spaces around it, or null when it can't be one. The servers check it properly. */
export function emailAddress(typed: string): string | null {
  const email = typed.trim();
  return /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/.test(email) ? email : null;
}

/** The domain to suggest for an email. */
export function domainFromEmail(typed: string): string {
  return emailAddress(typed)?.split("@")[1].toLowerCase() ?? "";
}

/** What is plainly missing or malformed, before anything is sent. */
export function accessRequestErrors({ email, domain }: AccessRequest): AccessRequestErrors | null {
  const errors = {
    ...(!emailAddress(email) && { email: EMAIL_MESSAGE }),
    ...(!/[^\s.]\.[^\s.]/.test(domain) && { domain: DOMAIN_MESSAGE }),
  };
  return Object.keys(errors).length > 0 ? errors : null;
}

/**
 * Asks for access. Each try can post a message in Slack, so nothing here tries
 * again. Anything unclear is "not confirmed", because it may still have arrived.
 */
export async function sendAccessRequest(request: AccessRequest): Promise<AccessRequestResult> {
  try {
    // Not the signed-in client in `api.ts`: a visitor has no session to send.
    const response = await fetch("/api/v1/access-requests", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (response.status === 429) return { kind: "too-many", message: tooMany(Number(response.headers.get("Retry-After"))) };
    const answer = await response.json() as { status?: unknown; errors?: AccessRequestErrors } & Partial<AccessRequest>;
    if (response.status === 200 && answer.status === "sent" && answer.email && answer.domain) {
      return { kind: "sent", email: answer.email, domain: answer.domain };
    }
    const { email, domain } = (response.status === 422 && answer.errors) || {};
    if (email || domain) return { kind: "fields", errors: { ...(email && { email }), ...(domain && { domain }) } };
  } catch {
    // No connection, no answer in time, or an answer that isn't ours.
  }
  return { kind: "not-confirmed" };
}

function tooMany(seconds: number): string {
  const minutes = Math.ceil(seconds / 60);
  const wait = minutes > 0 ? `in about ${minutes} ${minutes === 1 ? "minute" : "minutes"}` : "later";
  return `Too many requests from this network. Try again ${wait}.`;
}
