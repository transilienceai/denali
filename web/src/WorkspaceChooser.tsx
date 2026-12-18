import { UserButton, useOrganizationList } from "@clerk/react";
import { useEffect, useRef, useState } from "react";
import { LoadingStatus } from "./LoadingState";

type WorkspaceChoice = { id: string; name: string };

export function WorkspaceChoiceList({
  memberships,
  invitations,
  busyId,
  error,
  onSelect,
  onAccept,
}: {
  memberships: WorkspaceChoice[];
  invitations: WorkspaceChoice[];
  busyId: string | null;
  error: string | null;
  onSelect: (id: string) => void;
  onAccept: (id: string) => void;
}) {
  return <>
    {memberships.length > 0 && <div className="workspace-choice-group">
      <h2>Your workspaces</h2>
      {memberships.map((item) => <button className="workspace-choice" key={item.id} disabled={busyId !== null} onClick={() => onSelect(item.id)}>
        <span>{item.name}</span><strong>{busyId === item.id ? "Opening…" : "Open"}</strong>
      </button>)}
    </div>}
    {invitations.length > 0 && <div className="workspace-choice-group">
      <h2>Pending invitations</h2>
      {invitations.map((item) => <button className="workspace-choice" key={item.id} disabled={busyId !== null} onClick={() => onAccept(item.id)}>
        <span>{item.name}</span><strong>{busyId === item.id ? "Joining…" : "Join"}</strong>
      </button>)}
    </div>}
    {memberships.length === 0 && invitations.length === 0 && !error && <p className="workspace-empty">No workspaces are linked to this account. Ask your Denali administrator to invite this email address, then open the invitation link.</p>}
    {error && <p className="workspace-choice-error" role="alert">{error}</p>}
  </>;
}

export default function WorkspaceChooser() {
  const { isLoaded, setActive, userMemberships, userInvitations } = useOrganizationList({
    userMemberships: { infinite: true, pageSize: 50 },
    userInvitations: { status: "pending", infinite: true, pageSize: 50 },
  });
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const autoAttemptedId = useRef<string | null>(null);
  const memberships = userMemberships.data ?? [];
  const invitations = userInvitations.data ?? [];
  const soleMembershipId = memberships.length === 1 ? memberships[0].organization.id : null;

  useEffect(() => {
    if (!isLoaded || !setActive || userMemberships.isLoading || userInvitations.isLoading || busyId || invitations.length !== 0 || !soleMembershipId || autoAttemptedId.current === soleMembershipId) return;
    // A newly accepted invitation often creates the only membership without
    // making it active. Clerk still verifies membership when setting it active.
    autoAttemptedId.current = soleMembershipId;
    void setActive({ organization: soleMembershipId }).catch(() => setError("Could not open your workspace. Please try again."));
  }, [isLoaded, setActive, userMemberships.isLoading, userInvitations.isLoading, busyId, invitations.length, soleMembershipId]);

  async function select(id: string) {
    if (!setActive) return;
    setBusyId(id);
    setError(null);
    try {
      await setActive({ organization: id });
    } catch {
      setError("Could not open your workspace. Please try again.");
    } finally {
      setBusyId(null);
    }
  }

  async function accept(id: string) {
    const invitation = invitations.find((item) => item.id === id);
    if (!invitation || !setActive) return;
    setBusyId(id);
    setError(null);
    try {
      await invitation.accept();
      await Promise.all([userInvitations.revalidate(), userMemberships.revalidate()]);
      await setActive({ organization: invitation.publicOrganizationData.id });
    } catch {
      setError("Could not join this workspace. Check that the invitation is still valid, then try again.");
    } finally {
      setBusyId(null);
    }
  }

  const loading = !isLoaded || userMemberships.isLoading || userInvitations.isLoading;
  return <div className="auth-shell"><div className="auth-card workspace-chooser">
    <h1>Select a workspace</h1>
    <p>Choose an organization you belong to or accept an invitation.</p>
    {loading ? <LoadingStatus label="Loading workspaces…" /> : <WorkspaceChoiceList
      memberships={memberships.map((item) => ({ id: item.organization.id, name: item.organization.name }))}
      invitations={invitations.map((item) => ({ id: item.id, name: item.publicOrganizationData.name }))}
      busyId={busyId}
      error={error || (userMemberships.error || userInvitations.error ? "Could not load your workspaces. Refresh this page to try again." : null)}
      onSelect={(id) => { void select(id); }}
      onAccept={(id) => { void accept(id); }}
    />}
    {!loading && userMemberships.hasNextPage && <button className="workspace-more" onClick={() => userMemberships.fetchNext()}>Load more workspaces</button>}
    {!loading && userInvitations.hasNextPage && <button className="workspace-more" onClick={() => userInvitations.fetchNext()}>Load more invitations</button>}
    <div className="workspace-account"><span>Signed in with a different account?</span><UserButton userProfileMode="navigation" userProfileUrl="/profile" /></div>
  </div></div>;
}
