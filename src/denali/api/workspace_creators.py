"""Who may open a new workspace in Denali.

Clerk is shared with other Transilience products, so an Organization can exist there that nobody
meant for Denali, and its creator is an admin of it. Without this check the first request from
such an Organization would create a Denali tenant.
"""

from __future__ import annotations

from typing import Protocol

# The browser hides "Create organization" by the same list: web/src/workspaceCreators.ts.
WORKSPACE_CREATOR_DOMAINS = frozenset({"transilience.ai", "networkintelligence.ai"})


def is_creator_address(email: str) -> bool:
    name, at, domain = email.rpartition("@")
    return bool(name and at) and domain.lower() in WORKSPACE_CREATOR_DOMAINS


class WorkspaceCreatorCheck(Protocol):
    def may_create(self, user_id: str) -> bool: ...


class ClerkWorkspaceCreatorCheck:
    """Asks Clerk for the verified main address; the session token carries none."""

    def __init__(self, secret_key: str) -> None:
        from clerk_backend_api import Clerk

        self._clerk = Clerk(bearer_auth=secret_key)

    def may_create(self, user_id: str) -> bool:
        user = self._clerk.users.get(user_id=user_id, timeout_ms=5_000)
        return any(
            address.id == user.primary_email_address_id
            and address.verification is not None
            and address.verification.status == "verified"
            and is_creator_address(address.email_address)
            for address in user.email_addresses
            if address.id
        )
