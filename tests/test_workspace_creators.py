from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from denali.api.workspace_creators import (
    WORKSPACE_CREATOR_DOMAINS,
    ClerkWorkspaceCreatorCheck,
    is_creator_address,
)


def _check(user: Any) -> tuple[ClerkWorkspaceCreatorCheck, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []

    def get(**kwargs: Any) -> Any:
        calls.append(kwargs)
        return user

    check = object.__new__(ClerkWorkspaceCreatorCheck)
    check._clerk = SimpleNamespace(users=SimpleNamespace(get=get))
    return check, calls


def _address(identifier: str, email: str, status: str | None = "verified") -> SimpleNamespace:
    verification = None if status is None else SimpleNamespace(status=status)
    return SimpleNamespace(id=identifier, email_address=email, verification=verification)


def _user(*addresses: SimpleNamespace, primary: str | None = "idn_1") -> SimpleNamespace:
    return SimpleNamespace(primary_email_address_id=primary, email_addresses=list(addresses))


@pytest.mark.parametrize(
    ("email", "allowed"),
    [
        ("person@transilience.ai", True),
        ("Person@NetworkIntelligence.AI", True),
        ("person@gmail.com", False),
        # Neighbours of the real domains.
        ("person@transilience.ai.example.com", False),
        ("person@eviltransilience.ai", False),
        ("person@mail.transilience.ai", False),
        ("person@transilience.cloud", False),
        ('"x@transilience.ai"@example.com', False),
        ("transilience.ai", False),
        ("", False),
    ],
)
def test_only_the_two_company_domains_count(email: str, allowed: bool) -> None:
    assert is_creator_address(email) is allowed


def test_the_verified_main_address_decides() -> None:
    check, calls = _check(_user(_address("idn_1", "person@transilience.ai")))
    assert check.may_create("user_1") is True
    assert calls == [{"user_id": "user_1", "timeout_ms": 5_000}]


@pytest.mark.parametrize(
    "user",
    [
        _user(_address("idn_1", "person@transilience.ai", status="unverified")),
        _user(_address("idn_1", "person@transilience.ai", status=None)),
        _user(
            _address("idn_1", "person@gmail.com"),
            _address("idn_2", "person@transilience.ai"),
        ),
        _user(_address("idn_1", "person@transilience.ai"), primary=None),
        _user(),
    ],
)
def test_anything_less_is_refused(user: SimpleNamespace) -> None:
    check, _ = _check(user)
    assert check.may_create("user_1") is False


def test_the_browser_hides_the_entry_by_the_same_list() -> None:
    source = (Path(__file__).parents[1] / "web/src/workspaceCreators.ts").read_text()
    listed = re.search(r"WORKSPACE_CREATOR_DOMAINS = (\[[^\]]*\])", source)
    assert listed is not None
    assert set(json.loads(listed[1])) == WORKSPACE_CREATOR_DOMAINS
