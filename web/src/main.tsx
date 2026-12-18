import {
  ClerkProvider,
  OrganizationSwitcher,
  Show,
  SignIn,
  UserButton,
  useAuth,
} from "@clerk/react";
import { Analytics } from "@vercel/analytics/react";
import posthog from "posthog-js";
import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { sanitizeAnalyticsEvent } from "./analytics";
import { api, configureApiTokenProvider, type DenaliContext } from "./api";
import { clerkForceRedirect } from "./clerkRedirects";
import { deploymentModeFromHealth, workspaceInitializationIssue, type DeploymentMode, type WorkspaceInitializationIssue } from "./deploymentStatus";
import ProfilePage from "./ProfilePage";
import WorkspaceChooser from "./WorkspaceChooser";
import { posthogConfig } from "./posthog";
import { LoadingStatus } from "./LoadingState";
import "./design-system.css";
import { initializeTheme } from "./theme";

const publishableKey = import.meta.env.VITE_CLERK_PUBLISHABLE_KEY?.trim();
const forceRedirect = clerkForceRedirect(window.location.search);
initializeTheme();

const projectToken = import.meta.env.VITE_POSTHOG_PROJECT_TOKEN?.trim();
if (projectToken) {
  try {
    posthog.init(projectToken, {
      ...posthogConfig,
      api_host: import.meta.env.VITE_POSTHOG_HOST?.trim() || "https://us.i.posthog.com",
    });
  } catch {
    // Optional analytics must not prevent Denali from becoming interactive.
    console.warn("Product analytics could not initialize.");
  }
}

function HostedDenali() {
  const { getToken, isLoaded, isSignedIn, orgId } = useAuth();
  const [context, setContext] = useState<DenaliContext | null>(null);
  const [error, setError] = useState<WorkspaceInitializationIssue | null>(null);
  const [deploymentMode, setDeploymentMode] = useState<DeploymentMode | null>(null);
  const [accessVersion, setAccessVersion] = useState(0);
  const refreshAccess = useCallback(() => setAccessVersion((value) => value + 1), []);

  useEffect(() => {
    configureApiTokenProvider(() => getToken());
    return () => configureApiTokenProvider(async () => null);
  }, [getToken, orgId]);

  useEffect(() => {
    setContext(null);
    setError(null);
    setDeploymentMode(null);
  }, [orgId]);

  useEffect(() => {
    setError(null);
    if (!isLoaded || !isSignedIn || !orgId) return;
    const controller = new AbortController();
    void api.context(controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        if (result.organization_id === orgId) setContext(result);
        else {
          setContext(null);
          setError(workspaceInitializationIssue(new Error("Workspace authorization changed. Select the organization again to continue.")));
        }
      })
      .catch((cause) => {
        if (!controller.signal.aborted) {
          setContext(null);
          setError(workspaceInitializationIssue(cause));
        }
      });
    // Reuse authorization and the existing Refresh action. There is no new
    // polling loop, and health metadata cannot grant application write access.
    void api.deploymentHealth(controller.signal)
      .then((health) => {
        if (!controller.signal.aborted) setDeploymentMode(deploymentModeFromHealth(health));
      })
      .catch(() => {
        if (!controller.signal.aborted) setDeploymentMode(null);
      });
    return () => controller.abort();
  }, [isLoaded, isSignedIn, orgId, accessVersion]);

  if (!isLoaded) return <div className="auth-shell"><div className="auth-status"><LoadingStatus label="Loading Denali…" /></div></div>;
  if (!orgId) return <WorkspaceChooser />;
  if (error) return <div className="auth-shell"><div className="auth-card" role={error.maintenance ? "status" : undefined}><h1>{error.title}</h1><p>{error.message}</p>{error.maintenance && <button className="primary-action" onClick={refreshAccess}>Try again</button>}<OrganizationSwitcher hidePersonal organizationProfileMode="navigation" organizationProfileUrl="/profile" /><UserButton userProfileMode="navigation" userProfileUrl="/profile" /></div></div>;
  if (!context || context.organization_id !== orgId) return <div className="auth-shell"><div className="auth-status"><LoadingStatus label="Authorizing workspace…" /></div></div>;

  return <App
    key={orgId}
    canWrite={context.can_write}
    deploymentMode={deploymentMode}
    onRefreshAccess={refreshAccess}
    accountControls={<>
      <div className="identity-control"><span>Workspace</span><OrganizationSwitcher hidePersonal organizationProfileMode="navigation" organizationProfileUrl="/profile" /></div>
      <div className="identity-control"><span>Account</span><UserButton userProfileMode="navigation" userProfileUrl="/profile" /></div>
    </>}
    profilePage={<ProfilePage />}
  />;
}

const application = publishableKey ? (
  <ClerkProvider
    publishableKey={publishableKey}
    signInUrl="/"
    signInForceRedirectUrl={forceRedirect}
    signUpForceRedirectUrl={forceRedirect}
    signInFallbackRedirectUrl="/"
    signUpFallbackRedirectUrl="/"
    appearance={{ variables: {
      colorPrimary: "#895bf7",
      colorForeground: "var(--color-role-text-content-heading)",
      colorMutedForeground: "var(--color-role-text-content-muted)",
      colorBackground: "var(--color-role-surface-container-default)",
      colorBorder: "var(--color-role-border-subtle)",
    } }}
  >
    <Show when="signed-out"><div className="auth-shell"><SignIn /></div></Show>
    <Show when="signed-in"><HostedDenali /></Show>
  </ClerkProvider>
) : <App canWrite />;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {application}
    <Analytics beforeSend={sanitizeAnalyticsEvent} />
  </StrictMode>,
);
