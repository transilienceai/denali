import { useAuth, useClerk } from "@clerk/react";
import { useEffect, useState, type ReactNode } from "react";
import { LoadingStatus } from "./LoadingState";
import SignedOutPage from "./SignedOutPage";

/** How long Clerk gets to load before the page goes on without it. */
const CLERK_LIMIT_MS = 10_000;

/** Denali for people who are signed in, and the signed-out page for everyone else. */
export default function SignInGate({ children }: { children: ReactNode }) {
  const { isLoaded, isSignedIn } = useAuth();
  const { status } = useClerk();
  /** Null until Clerk has answered once. Clerk forgets for a moment while it changes the session or organization. */
  const [signedOut, setSignedOut] = useState<boolean | null>(null);
  if (isLoaded && signedOut !== !isSignedIn) setSignedOut(!isSignedIn);

  const [late, setLate] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setLate(true), CLERK_LIMIT_MS);
    return () => clearTimeout(timer);
  }, []);

  if (isLoaded && isSignedIn) return children;
  const unavailable = signedOut === null && (late || status === "error");
  if (signedOut || unavailable) return <SignedOutPage unavailable={unavailable} />;
  return <div className="auth-shell"><div className="auth-status"><LoadingStatus label="Loading Denali…" /></div></div>;
}
