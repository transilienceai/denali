/** An invitation link, as Clerk writes it. */
export type Invitation = {
  ticket: string;
  /** What Clerk says to do with the ticket; null when the link doesn't say. */
  status: "sign_in" | "sign_up" | "complete" | null;
};

export type SignedOutEntry =
  | { kind: "sign-in" | "returning" | "request" }
  | { kind: "invitation"; invitation: Invitation }
  | { kind: "clerk"; component: "sign-in" | "sign-up" };

export const REQUEST_ACCESS_PATH = "/request-access";
/** Google and Microsoft send people back here. */
export const PROVIDER_RETURN_PATH = "/sign-in/sso-callback";

const STATUSES = ["sign_in", "sign_up", "complete"] as const;

/** Which step an address opens for someone who is signed out. */
export function signedOutEntry({ pathname, search }: Pick<Location, "pathname" | "search">): SignedOutEntry {
  // Denali's invitations return to the home page, so the ticket counts and not the path.
  const query = new URLSearchParams(search);
  const ticket = query.get("__clerk_ticket");
  if (ticket) {
    const status = STATUSES.find((known) => known === query.get("__clerk_status")) ?? null;
    return { kind: "invitation", invitation: { ticket, status } };
  }
  const path = pathname.replace(/\/+$/, "");
  if (path === REQUEST_ACCESS_PATH) return { kind: "request" };
  if (path === PROVIDER_RETURN_PATH) return { kind: "returning" };
  // A password, a second factor and the like. Production never asks for one,
  // so our page has no step for it and shows Clerk's own.
  if (path.startsWith("/sign-in/")) return { kind: "clerk", component: "sign-in" };
  if (path.startsWith("/sign-up/")) return { kind: "clerk", component: "sign-up" };
  return { kind: "sign-in" };
}
