"""Offline tests: no GitHub token is requested and no Vercel trust is changed."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import development_web_oidc as oidc  # noqa: E402

SHA = "a" * 40
NOW = 2000000000
VALUES = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_REPOSITORY": oidc.REPOSITORY,
    "GITHUB_REF": "refs/heads/dev",
    "GITHUB_WORKFLOW_REF": oidc.WORKFLOW_REF,
    "GITHUB_SHA": SHA,
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://vstoken.actions.githubusercontent.com/example/idtoken?api-version=2",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runner-never-print-this",
}


def claims():
    return {
        "iss": oidc.ISSUER,
        "aud": oidc.AUDIENCE,
        "repository": oidc.REPOSITORY,
        "repository_id": "1349257580",
        "repository_owner_id": "164570233",
        "ref": "refs/heads/dev",
        "environment": "denali-dev",
        "workflow_ref": oidc.WORKFLOW_REF,
        "sha": SHA,
        "iat": NOW,
        "nbf": NOW - 5,
        "exp": NOW + 300,
    }


def jwt(payload=None, header=None):
    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return ".".join(
        [
            encode(header or {"alg": "RS256", "typ": "JWT", "kid": "synthetic-key-id"}),
            encode(claims() if payload is None else payload),
            "synthetic_signature",
        ]
    )


@pytest.mark.parametrize(
    "host",
    [
        "vstoken.actions.githubusercontent.com",
        "pipelines.actions.githubusercontent.com",
        "example.service.actions.githubusercontent.com",
    ],
)
def test_runner_endpoint_keeps_fixed_audience_on_official_host_suffix(host):
    source, bearer = oidc.configuration(
        {
            **VALUES,
            "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{host}/opaque/path?api-version=2",
        },
        SHA,
    )
    assert urlsplit(source).hostname == host
    assert parse_qs(urlsplit(source).query) == {
        "api-version": ["2"],
        "audience": [oidc.AUDIENCE],
    }
    assert bearer == VALUES["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]


def test_runner_query_is_preserved_byte_for_byte_like_the_official_toolkit():
    source = VALUES["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&opaque=a%20b%2Bc%2f"
    prepared, _ = oidc.configuration({**VALUES, "ACTIONS_ID_TOKEN_REQUEST_URL": source}, SHA)
    assert prepared.startswith(source + "&audience=")
    assert parse_qs(urlsplit(prepared).query)["audience"] == [oidc.AUDIENCE]


@pytest.mark.parametrize(
    "source",
    [
        "",
        "http://vstoken.actions.githubusercontent.com/idtoken?api=2",
        "https://actions.githubusercontent.com/idtoken?api=2",
        "https://vstoken.actions.githubusercontent.com.attacker.example/idtoken?api=2",
        "https://evilactions.githubusercontent.com/idtoken?api=2",
        "https://vstoken.actions.githubusercontent.com:443/idtoken?api=2",
        "https://user@vstoken.actions.githubusercontent.com/idtoken?api=2",
        "https://vstoken.actions.githubusercontent.com/idtoken?api=2#fragment",
        "https://vstoken.actions.githubusercontent.com/idtoken",
        "https://vstoken.actions.githubusercontent.com?api=2",
        "https://vstoken.actions.githubusercontent.com/idtoken?audience=other",
        "https://vstoken.actions.githubusercontent.com/idtoken?AUDIENCE=other",
        "https://vstoken.actions.githubusercontent.com/idtoken?malformed",
        "https://vstoken.actions.githubusercontent.com/idtoken?api=2\r\nheader",
        "https://vstoken.actions.githubusercontent.com\\evil/idtoken?api=2",
        "https://vstoken.actions.githubusercontent.com./idtoken?api=2",
        "https://vstoken.actions.githubusercontent.com/idtoken?api=" + "x" * 4096,
        None,
    ],
)
def test_unreviewed_oidc_source_fails_before_any_network(monkeypatch, source):
    monkeypatch.setattr(
        oidc.http.client, "HTTPSConnection", lambda *_a, **_k: pytest.fail("network")
    )
    with pytest.raises(oidc.OIDCFailure, match="endpoint or credential is invalid"):
        oidc.obtain_token({**VALUES, "ACTIONS_ID_TOKEN_REQUEST_URL": source}, SHA)


@pytest.mark.parametrize(
    "name,value",
    [
        ("GITHUB_ACTIONS", "false"),
        ("GITHUB_REPOSITORY", "someone/denali"),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_REF", "refs/pull/1/merge"),
        ("GITHUB_WORKFLOW_REF", oidc.WORKFLOW_REF.replace("development", "production")),
        ("GITHUB_SHA", "b" * 40),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret\nheader"),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret with space"),
    ],
)
def test_wrong_runner_identity_or_credential_fails_closed(name, value):
    with pytest.raises(oidc.OIDCFailure):
        oidc.configuration({**VALUES, name: value}, SHA)


def test_exact_short_lived_claims_pass_without_claiming_local_signature_validation():
    token = jwt()
    assert oidc.validate_token(token, SHA, now=NOW) == token


def test_documented_github_token_with_ten_minute_nbf_backdate_is_accepted():
    # Exact timestamps from GitHub's OIDC overview example; claims stay synthetic.
    issued, not_before, expires = 1632493567, 1632492967, 1632493867
    token = jwt({**claims(), "iat": issued, "nbf": not_before, "exp": expires})
    assert oidc.validate_token(token, SHA, now=issued) == token


@pytest.mark.parametrize(
    "key,value",
    [
        ("iss", "https://other.example"),
        ("aud", "https://denali.transilience.cloud"),
        ("aud", [oidc.AUDIENCE]),
        ("repository", "someone/denali"),
        ("repository_id", "123"),
        ("repository_owner_id", "456"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        ("workflow_ref", oidc.WORKFLOW_REF.replace("@refs/heads/dev", "@refs/heads/main")),
        ("sha", "b" * 40),
        ("exp", NOW - 1),
        ("exp", NOW + 59),
        ("exp", NOW + 901),
        ("exp", str(NOW + 300)),
        ("iat", NOW - 121),
        ("iat", NOW + 31),
        ("iat", True),
        ("nbf", NOW + 31),
        ("nbf", NOW - 601),
        ("nbf", NOW + 1),
    ],
)
def test_claim_mismatch_or_expiry_never_reaches_web(key, value):
    with pytest.raises(oidc.OIDCFailure, match="claims are invalid or expired"):
        oidc.validate_token(jwt({**claims(), key: value}), SHA, now=NOW)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "a.b.c.d",
        "a.b.c\n",
        "a.b.c=",
        "a." + "x" * 16384 + ".c",
        None,
        jwt(header={"alg": "none", "typ": "JWT", "kid": "x"}),
        jwt(header={"alg": "HS256", "typ": "JWT", "kid": "x"}),
        jwt(header={"alg": "RS256", "typ": "JWT"}),
        jwt(payload=[]),
    ],
)
def test_malformed_token_is_rejected_without_echoing_material(token):
    with pytest.raises(oidc.OIDCFailure, match="claims are invalid or expired"):
        oidc.validate_token(token, SHA, now=NOW)


def fake_connection(
    monkeypatch, *, status=200, body=None, content_type="application/json", error=None
):
    recorded = {"requests": []}
    chunks = [json.dumps({"value": jwt()}).encode() if body is None else body, b""]

    class Response:
        def getheader(self, *_args):
            return content_type

        def read1(self, limit):
            chunk = chunks.pop(0)
            if len(chunk) > limit:
                chunks.insert(0, chunk[limit:])
            return chunk[:limit]

    class Connection:
        sock = SimpleNamespace(
            settimeout=lambda timeout: recorded.setdefault("timeouts", []).append(timeout)
        )

        def __init__(self, host, **kwargs):
            recorded.update(host=host, **kwargs)

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            recorded["requests"].append((args, kwargs))
            if error is not None:
                raise error

        def getresponse(self):
            return SimpleNamespace(
                status=status, getheader=Response().getheader, read1=Response().read1
            )

        def close(self):
            recorded["closed"] = True

    monkeypatch.setattr(oidc.http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(oidc.time, "time", lambda: NOW)
    return recorded


def test_token_request_is_bounded_no_redirect_and_never_uses_proxy_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker.invalid")
    recorded = fake_connection(monkeypatch)
    assert oidc.obtain_token(VALUES, SHA) == jwt()
    assert recorded["host"] == "vstoken.actions.githubusercontent.com"
    assert recorded["timeout"] == 10 and recorded["closed"] is True
    assert len(recorded["requests"]) == 1
    arguments, options = recorded["requests"][0]
    assert arguments[0] == "GET"
    assert parse_qs(urlsplit(arguments[1]).query)["audience"] == [oidc.AUDIENCE]
    assert options["headers"] == {
        "Accept": "application/json",
        "Authorization": "Bearer " + VALUES["ACTIONS_ID_TOKEN_REQUEST_TOKEN"],
    }
    assert all(0 < value <= 10 for value in recorded["timeouts"])


@pytest.mark.parametrize("status", [301, 302, 307, 401, 403, 429, 500])
def test_redirect_or_failure_never_follows_or_returns_a_token(monkeypatch, status):
    recorded = fake_connection(monkeypatch, status=status)
    with pytest.raises(oidc.OIDCFailure, match="did not return a token"):
        oidc.obtain_token(VALUES, SHA)
    assert len(recorded["requests"]) == 1 and recorded["closed"] is True


@pytest.mark.parametrize(
    "body,content_type",
    [
        (b"x" * 65537, "application/json"),
        (b"not json", "application/json"),
        (b"[]", "application/json"),
        (b"{}", "application/json"),
        (b'{"value":"a.b.c","value":"a.b.c"}', "application/json"),
        (b"{}", "text/html"),
    ],
)
def test_oversized_or_invalid_response_never_returns_a_token(monkeypatch, body, content_type):
    recorded = fake_connection(monkeypatch, body=body, content_type=content_type)
    with pytest.raises(oidc.OIDCFailure):
        oidc.obtain_token(VALUES, SHA)
    assert recorded["closed"] is True


def test_absolute_deadline_and_exception_redaction(monkeypatch):
    recorded = fake_connection(monkeypatch)
    ticks = iter([0, 1, 2, 11])
    monkeypatch.setattr(oidc.time, "monotonic", lambda: next(ticks))
    with pytest.raises(oidc.OIDCFailure, match="bounded budget"):
        oidc.obtain_token(VALUES, SHA)
    assert recorded["closed"] is True
    monkeypatch.undo()
    recorded = fake_connection(
        monkeypatch, error=RuntimeError(VALUES["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
    )
    with pytest.raises(oidc.OIDCFailure) as error:
        oidc.obtain_token(VALUES, SHA)
    assert VALUES["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] not in str(error.value)
    assert "RuntimeError" not in str(error.value) and recorded["closed"] is True
