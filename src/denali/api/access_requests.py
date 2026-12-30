"""Visitors' requests for access, passed to the team's Slack.

The contact service that posts to Slack is shared with the Transilience website and
BrandMonitoring. Denali keeps no copy of a request and logs nothing about the visitor.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from time import monotonic
from typing import Any
from urllib.parse import urlsplit

import httpx
import idna
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from denali.api.email_providers import is_refused_email_host

logger = logging.getLogger(__name__)

ACCESS_REQUEST_PATH = "/v1/access-requests"
MAX_BODY_BYTES = 2048
DELIVERY_TIMEOUT_SECONDS = 15

EMAIL_MESSAGE = "Enter your work email, like you@yourcompany.com."
PERSONAL_EMAIL_MESSAGE = (
    "Use your work email. Personal and temporary addresses can't be reviewed."
)
DOMAIN_MESSAGE = "Enter your company's domain, like yourcompany.com."

# What a browser accepts in an email field.
_LOCAL_PART = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+", re.IGNORECASE | re.ASCII)
# At least two labels, and a last one that starts with a letter: never an IP address.
_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])"
)


@dataclass(frozen=True)
class AccessRequest:
    email: str
    domain: str


def _plain_host(typed: str) -> str | None:
    """The host in plain form: lower case, international letters encoded, no trailing dot."""
    try:
        # Python's own codec would turn straße.de into strasse.de, which someone else can own.
        host = idna.encode(typed.removesuffix("."), uts46=True).decode("ascii").lower()
    except UnicodeError:
        return None
    return host if len(host) <= 253 and _HOST.fullmatch(host) else None


def _work_email(value: object) -> tuple[str | None, str]:
    """The email in plain form, or None and what is wrong with it."""
    local, at, typed_host = (value.strip() if isinstance(value, str) else "").rpartition("@")
    host = _plain_host(typed_host)
    if not at or host is None or not _LOCAL_PART.fullmatch(local):
        return None, EMAIL_MESSAGE
    email = f"{local}@{host}"
    if len(email) > 254:
        return None, EMAIL_MESSAGE
    return (None, PERSONAL_EMAIL_MESSAGE) if is_refused_email_host(host) else (email, "")


def _company_domain(value: object) -> str | None:
    """`https://www.acme.com/about` becomes `acme.com`."""
    typed = value.strip() if isinstance(value, str) else ""
    try:
        host = _plain_host(urlsplit(typed if "://" in typed else f"//{typed}").hostname or "")
    except ValueError:
        return None
    bare = (host or "").removeprefix("www.")
    return bare if "." in bare else host


def parse_access_request(posted: object) -> AccessRequest | dict[str, str]:
    """The request, or what to tell the visitor about each field."""
    fields = posted if isinstance(posted, dict) else {}
    email, email_message = _work_email(fields.get("email"))
    domain = _company_domain(fields.get("domain"))
    if email and domain:
        return AccessRequest(email, domain)
    return {
        **({} if email else {"email": email_message}),
        **({} if domain else {"domain": DOMAIN_MESSAGE}),
    }


@dataclass
class AttemptLimiter:
    """Allows a number of attempts per key in any window.

    Kept in memory, so each API container counts for itself. An attempt is reserved before the
    work starts, so requests that arrive together cannot all slip under the limit. It is only used
    on the event loop, which runs `reserve` and `release` without interruption.
    """

    window_seconds: float
    # Enough for a busy half hour, and a bound on what a flood can make this process hold.
    max_keys: int = 10_000
    _attempts: dict[str, list[float]] = field(default_factory=dict)

    def reserve(self, key: str, limit: int, now: float) -> int | None:
        """Reserve an attempt. Returns None, or the seconds until there is room again."""
        recent = [at for at in self._attempts.pop(key, []) if now - at < self.window_seconds]
        wait = None
        if len(recent) >= limit:
            wait = max(1, math.ceil(recent[0] + self.window_seconds - now))
        else:
            recent.append(now)
        if len(self._attempts) >= self.max_keys:
            del self._attempts[next(iter(self._attempts))]
        # Added last, so the dictionary stays in order of last use.
        self._attempts[key] = recent
        return wait

    def release(self, key: str, reserved_at: float) -> None:
        """Give back an attempt that came to nothing."""
        attempts = self._attempts.get(key, [])
        if reserved_at in attempts:
            attempts.remove(reserved_at)


WINDOW_SECONDS = 30 * 60
ATTEMPTS_PER_ADDRESS = 3
# Everyone whose address didn't reach us shares one allowance, so it has to be larger.
ATTEMPTS_WITHOUT_ADDRESS = 30


def _visitor_address(request: Request) -> str:
    """The visitor's network address, as Vercel reports it.

    Vercel replaces whatever a visitor sends in this header, and Modal only accepts requests that
    carry Vercel's proxy token. Proxies behind Vercel add to the end.
    """
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    return forwarded or request.headers.get("x-real-ip", "").strip()


@dataclass(frozen=True)
class ContactService:
    url: str
    proxy_key: str = field(repr=False)
    proxy_secret: str = field(repr=False)


def _is_modal_address(address: str) -> bool:
    """The token opens the service, so it only ever goes to Modal, over HTTPS."""
    try:
        url = urlsplit(address)
        return (
            url.scheme == "https"
            and (url.hostname or "").endswith(".modal.run")
            and url.username is None
            and url.password is None
        )
    except ValueError:
        return False


def contact_service_from_environment(environment: Mapping[str, str]) -> ContactService | None:
    """The three settings, or None when one is missing or the address isn't Modal's."""
    url, key, secret = (
        environment.get(f"DENALI_CONTACT_SERVICE_{name}", "").strip()
        for name in ("URL", "PROXY_KEY", "PROXY_SECRET")
    )
    if not (url and key and secret and _is_modal_address(url)):
        return None
    return ContactService(url, key, secret)


def _http_client() -> httpx.AsyncClient:
    # A redirect would carry the token to wherever it points.
    return httpx.AsyncClient(follow_redirects=False)


async def deliver(service: ContactService, access: AccessRequest) -> tuple[bool, int | None]:
    """Whether the service confirmed the message, and the HTTP status it answered with.

    It answers 200 with status "success" only after Slack accepted the message. Anything else is
    not delivered, even though a message may still arrive after we stopped waiting.
    """
    web_url = os.environ.get("DENALI_WEB_URL", "").strip().rstrip("/")
    body = {
        "email": access.email,
        "company": access.domain,
        "message": "Access request for Denali" + (f"\nApp: {web_url}" if web_url else ""),
    }
    headers = {"Modal-Key": service.proxy_key, "Modal-Secret": service.proxy_secret}
    status = None
    try:
        async with asyncio.timeout(DELIVERY_TIMEOUT_SECONDS), _http_client() as client:
            response = await client.post(service.url, json=body, headers=headers, timeout=None)
            status = response.status_code
            answer = response.json()
    except (httpx.HTTPError, TimeoutError, ValueError):
        return False, status
    confirmed = isinstance(answer, dict) and answer.get("status") == "success"
    return status == 200 and confirmed, status


async def _posted_json(request: Request) -> tuple[Any, int | None]:
    """The posted JSON, or the status to refuse it with."""
    # Another website can only send JSON from a visitor's browser if CORS allows it.
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        return None, 415
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            return None, 413
    try:
        return json.loads(body), None
    except (ValueError, RecursionError):
        return None, None


def _answer(status: int, body: dict[str, Any], **headers: str) -> JSONResponse:
    return JSONResponse(
        body, status_code=status, headers={"Cache-Control": "no-store", **headers}
    )


def register_access_request_routes(app: FastAPI) -> None:
    limiter = AttemptLimiter(WINDOW_SECONDS)

    @app.post("/v1/access-requests")
    async def request_access(request: Request) -> JSONResponse:
        """Public: the visitor has no account yet."""
        posted, refused = await _posted_json(request)
        if refused is not None:
            return _answer(refused, {"detail": "invalid access request"})
        access = parse_access_request(posted)
        if not isinstance(access, AccessRequest):
            return _answer(422, {"detail": "invalid access request", "errors": access})

        service = contact_service_from_environment(os.environ)
        if service is None:
            logger.warning("access request refused: the contact service is not configured")
            return _answer(503, {"detail": "access requests are unavailable"})

        address = _visitor_address(request)
        limit = ATTEMPTS_PER_ADDRESS if address else ATTEMPTS_WITHOUT_ADDRESS
        now = monotonic()
        wait = limiter.reserve(address, limit, now)
        if wait is not None:
            logger.warning("access request refused: too many from one visitor address")
            return _answer(
                429, {"detail": "too many access requests"}, **{"Retry-After": str(wait)}
            )

        delivered, upstream_status = await deliver(service, access)
        if not delivered:
            limiter.release(address, now)
            logger.warning(
                "access request not confirmed by the contact service (status %s)", upstream_status
            )
            return _answer(502, {"detail": "access request not confirmed"})
        logger.info("access request sent")
        return _answer(200, {"status": "sent", "email": access.email, "domain": access.domain})
