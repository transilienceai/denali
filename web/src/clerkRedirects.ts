export function clerkForceRedirect(search: string): "/" | undefined {
  // Invitation links carry a one-time ticket. A forced return would override
  // Clerk's invitation flow; ordinary sign-in must always return to Denali.
  const params = new URLSearchParams(search);
  const status = params.get("__clerk_status");
  return params.get("__clerk_ticket") && (status === "sign_in" || status === "sign_up" || status === "complete") ? undefined : "/";
}
