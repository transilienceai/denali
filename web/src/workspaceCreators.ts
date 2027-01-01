/**
 * Whose address gets "Create organization". This only hides the entry: the API refuses a new
 * workspace from anyone else, by the same list in src/denali/api/workspace_creators.py.
 */
export const WORKSPACE_CREATOR_DOMAINS = ["transilience.ai", "networkintelligence.ai"];

export function mayCreateWorkspaces(email: string | undefined): boolean {
  const at = email?.lastIndexOf("@") ?? -1;
  return at > 0 && WORKSPACE_CREATOR_DOMAINS.includes(email!.slice(at + 1).toLowerCase());
}
