"""Short-lived GitHub identity for the two protected development web probes.

The GitHub HTTPS response is the token source; Vercel verifies its signature.
Local claim checks constrain routing and release identity, not replace verification.
No token, runner request URL or upstream exception is printed or persisted.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import ssl
import time
from collections.abc import Mapping
from urllib.parse import parse_qsl, quote, urlsplit

AUDIENCE = "https://denali-dev.transilience.cloud"
HEADER = "x-vercel-trusted-oidc-idp-token"
ISSUER = "https://token.actions.githubusercontent.com"
REPOSITORY = "transilienceai/denali"
WORKFLOW_REF = REPOSITORY + "/.github/workflows/deploy-modal-development.yml@refs/heads/dev"
REQUEST_SECONDS = 10
RESPONSE_BYTES = 65536
TOKEN_BYTES = 16384


class OIDCFailure(Exception):
    """A fixed message that contains no authentication material."""


def configuration(values: Mapping[str, str], revision: str) -> tuple[str, str]:
    """Validate runner provenance and destination without requesting a token."""
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None or any(
        values.get(key) != expected
        for key, expected in {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REF": "refs/heads/dev",
            "GITHUB_WORKFLOW_REF": WORKFLOW_REF,
            "GITHUB_SHA": revision,
        }.items()
    ):
        raise OIDCFailure("development web OIDC requires the exact protected dev workflow")
    source = values.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    bearer = values.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    try:
        if not isinstance(source, str) or not re.fullmatch(r"[\x21-\x7e]{1,4096}", source):
            raise ValueError
        url = urlsplit(source)
        host = url.hostname or ""
        if (
            url.scheme != "https"
            or url.port is not None
            or url.username is not None
            or url.password is not None
            or url.fragment
            or "\\" in source
            or not re.fullmatch(
                r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.actions\.githubusercontent\.com", host
            )
            or not url.path.startswith("/")
            or not url.query
        ):
            raise ValueError
        parameters = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
        if any(key.casefold() == "audience" for key, _ in parameters):
            raise ValueError
        if not isinstance(bearer, str) or not re.fullmatch(r"[\x21-\x7e]{1,16384}", bearer):
            raise ValueError
    except (TypeError, ValueError):
        raise OIDCFailure("development web OIDC runner endpoint or credential is invalid") from None
    # Match the official toolkit: preserve the runner URL and append only aud.
    return source + "&audience=" + quote(AUDIENCE, safe=""), bearer


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def validate_token(token: object, revision: str, *, now: float | None = None) -> str:
    """Check authenticated-source token claims; Vercel checks the JWT signature."""
    try:
        if (
            not isinstance(token, str)
            or len(token) > TOKEN_BYTES
            or re.fullmatch(
                r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
                token,
            )
            is None
        ):
            raise ValueError
        encoded_header, encoded_claims, _signature = token.split(".")

        def decode(part):
            return json.loads(
                base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)), object_pairs_hook=_object
            )

        header, claims = decode(encoded_header), decode(encoded_claims)
        if (
            not isinstance(header, dict)
            or not isinstance(claims, dict)
            or (
                header.get("alg") != "RS256"
                or header.get("typ") != "JWT"
                or not isinstance(header.get("kid"), str)
                or not header["kid"]
            )
        ):
            raise ValueError
        expected = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "repository": REPOSITORY,
            "repository_id": "1349257580",
            "repository_owner_id": "164570233",
            "ref": "refs/heads/dev",
            "environment": "denali-dev",
            "workflow_ref": WORKFLOW_REF,
            "sha": revision,
        }
        if any(claims.get(key) != value for key, value in expected.items()):
            raise ValueError
        issued, expires, not_before = (claims.get(key) for key in ("iat", "exp", "nbf"))
        if any(type(value) is not int for value in (issued, expires, not_before)):
            raise ValueError
        current = time.time() if now is None else now
        if not (
            current - 120 <= issued <= current + 30
            and not_before <= current
            # GitHub documents a 10-minute nbf backdate; iat/exp remain short-lived.
            and issued - 600 <= not_before <= issued + 30
            and current + 60 <= expires <= current + 900
            and 60 <= expires - issued <= 900
        ):
            raise ValueError
    except (TypeError, ValueError, UnicodeError):
        raise OIDCFailure("development web OIDC token claims are invalid or expired") from None
    return token


def obtain_token(values: Mapping[str, str], revision: str) -> str:
    """One bounded, no-redirect HTTPS GET to the GitHub runner's OIDC endpoint."""
    source, bearer = configuration(values, revision)
    url = urlsplit(source)
    connection = http.client.HTTPSConnection(
        url.hostname,
        timeout=REQUEST_SECONDS,
        context=ssl.create_default_context(),
    )
    deadline = time.monotonic() + REQUEST_SECONDS
    try:
        connection.connect()
        transport = connection.sock

        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise TimeoutError
            if transport is not None:
                transport.settimeout(seconds)

        remaining()
        connection.request(
            "GET",
            url.path + "?" + url.query,
            headers={
                "Accept": "application/json",
                "Authorization": "Bearer " + bearer,
            },
        )
        remaining()
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise OIDCFailure("development web OIDC request did not return a token")
        chunks, size = [], 0
        while True:
            remaining()
            chunk = response.read1(min(65536, RESPONSE_BYTES + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > RESPONSE_BYTES:
                raise OIDCFailure("development web OIDC response exceeded its budget")
        body = json.loads(b"".join(chunks), object_pairs_hook=_object)
        if not isinstance(body, dict):
            raise ValueError
        return validate_token(body.get("value"), revision)
    except OIDCFailure:
        raise
    except Exception:
        raise OIDCFailure("development web OIDC request failed within its bounded budget") from None
    finally:
        connection.close()
