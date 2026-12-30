/** Stands in for `@clerk/react` while the tests run the real signed-out page. */
import { useSyncExternalStore } from "react";

type Session = { id: string; currentTask?: { key: string } };
type Navigate = (to: { session: Session; decorateUrl: (url: string) => string }) => void;

const listeners = new Set<() => void>();
let changes = 0;

/** One object for the life of the page, like Clerk's: its values change under the hands of whoever holds it. */
export const clerk = {
  loaded: false,
  status: "loading",
  client: undefined as object | undefined,
  session: undefined as Session | null | undefined,
  setActive: async (_to: { session: string; navigate: Navigate }) => {},
};

export function changeClerk(next: Partial<typeof clerk>) {
  Object.assign(clerk, next);
  changes += 1;
  for (const listener of [...listeners]) listener();
}

export function useClerk() {
  const now = () => changes;
  useSyncExternalStore((listener) => { listeners.add(listener); return () => listeners.delete(listener); }, now, now);
  return clerk;
}

/** Like Clerk, a session with something left to do counts as signed out. */
export function useAuth() {
  const { loaded, session } = useClerk();
  return loaded ? { isLoaded: true, isSignedIn: Boolean(session && !session.currentTask) } : { isLoaded: false, isSignedIn: undefined };
}

export const SignIn = () => <p>Clerk&apos;s own sign-in</p>;
export const SignUp = () => <p>Clerk&apos;s own sign-up</p>;
