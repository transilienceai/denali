import { OrganizationSwitcher, useUser } from "@clerk/react";
import { mayCreateWorkspaces } from "./workspaceCreators";

const WITHOUT_CREATE = { elements: { organizationSwitcherPopoverActionButton__createOrganization: { display: "none" } } };

/**
 * Clerk's switcher, kept inside Denali. Clerk is shared with other Transilience products: left to
 * its defaults it opens another product after creating an organization, and the invitations it
 * offers to send at that point lead there too. Denali's own go out from the Members tab.
 */
export default function WorkspaceSwitcher() {
  const address = useUser().user?.primaryEmailAddress;
  const mayCreate = address?.verification.status === "verified" && mayCreateWorkspaces(address.emailAddress);
  return <OrganizationSwitcher
    hidePersonal
    organizationProfileMode="navigation"
    organizationProfileUrl="/profile"
    afterCreateOrganizationUrl="/"
    skipInvitationScreen
    appearance={mayCreate ? undefined : WITHOUT_CREATE}
  />;
}
