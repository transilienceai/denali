/** Stands in for `@clerk/react` and notes what the workspace switcher hands to Clerk. */
export type User = { primaryEmailAddress: { emailAddress: string; verification: { status: string } } | null };

export const signedIn: { user: User | null; props: Record<string, unknown> } = { user: null, props: {} };

export const useUser = () => ({ isLoaded: true, user: signedIn.user });

export function OrganizationSwitcher(props: Record<string, unknown>) {
  signedIn.props = props;
  return null;
}
