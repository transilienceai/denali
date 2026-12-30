"""Visitors can ask for access without an account, and nothing about them is kept or logged."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from denali.api import access_requests
from denali.api.access_requests import (
    AccessRequest,
    AttemptLimiter,
    contact_service_from_environment,
    parse_access_request,
)
from denali.api.app import create_app
from denali.api.auth import AuthenticationError

PATH = "/v1/access-requests"
SETTINGS = {
    "DENALI_CONTACT_SERVICE_URL": "https://team--contact-us.us-east.modal.run/contact_us",
    "DENALI_CONTACT_SERVICE_PROXY_KEY": "wk-test",
    "DENALI_CONTACT_SERVICE_PROXY_SECRET": "ws-test",
}
VALID = {"email": "ada@acme.com", "domain": "acme.com"}
EMAIL = "Enter your work email, like you@yourcompany.com."
PERSONAL = "Use your work email. Personal and temporary addresses can't be reviewed."
DOMAIN = "Enter your company's domain, like yourcompany.com."


class NoSession:
    def authenticate(self, request):
        raise AuthenticationError("invalid session")


class UntouchedRepository:
    """A visitor has no tenant, so any use of the store is a mistake."""

    def __getattr__(self, name):
        raise AssertionError(f"an access request used the repository: {name}")


class ContactServiceStandIn:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.answer = lambda request: httpx.Response(200, json={"status": "success"})

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answer(request)
        return await answer if asyncio.iscoroutine(answer) else answer


@pytest.fixture
def service(monkeypatch):
    """No test here can reach the real contact service."""
    stand_in = ContactServiceStandIn()
    monkeypatch.setattr(
        access_requests,
        "_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(stand_in.handle)),
    )
    for name, value in SETTINGS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("DENALI_WEB_URL", "https://denali.example/")
    return stand_in


@pytest.fixture
def client(service):
    app = create_app(
        repository=UntouchedRepository(),
        auth_mode="clerk",
        authenticator=NoSession(),
        migrate_on_start=False,
    )
    with TestClient(app) as test_client:
        yield test_client


def post(client, body=VALID, visitor="203.0.113.1", **headers):
    content = body if isinstance(body, (str, bytes)) else json.dumps(body)
    return client.post(
        PATH,
        content=content,
        headers={"Content-Type": "application/json", "X-Forwarded-For": visitor, **headers},
    )


def test_a_visitor_without_a_session_sends_exactly_the_agreed_message(client, service):
    extra = {"name": "x", "message": "x", "company": "x", "app": "https://evil.example"}
    response = post(client, {**VALID, **extra})

    assert (response.status_code, response.json()) == (200, {"status": "sent", **VALID})
    assert response.headers["cache-control"] == "no-store"
    [sent] = service.requests
    assert (sent.method, str(sent.url)) == ("POST", SETTINGS["DENALI_CONTACT_SERVICE_URL"])
    assert (sent.headers["modal-key"], sent.headers["modal-secret"]) == ("wk-test", "ws-test")
    assert json.loads(sent.content) == {
        "email": "ada@acme.com",
        "company": "acme.com",
        "message": "Access request for Denali\nApp: https://denali.example",
    }


def test_only_sending_a_request_is_public(client):
    assert client.get(PATH).status_code == 401
    assert client.post(PATH + "/other", json=VALID).status_code == 401
    assert client.get("/v1/inventory/summary").status_code == 401


@pytest.mark.parametrize(
    ("body", "errors"),
    [
        ({}, {"email": EMAIL, "domain": DOMAIN}),
        ([], {"email": EMAIL, "domain": DOMAIN}),
        ("null", {"email": EMAIL, "domain": DOMAIN}),
        ("not json", {"email": EMAIL, "domain": DOMAIN}),
        (b"\xff\xfe", {"email": EMAIL, "domain": DOMAIN}),
        ("", {"email": EMAIL, "domain": DOMAIN}),
        ({**VALID, "domain": "acme"}, {"domain": DOMAIN}),
        ({**VALID, "domain": 7}, {"domain": DOMAIN}),
        ({**VALID, "email": "ada@gmail.com"}, {"email": PERSONAL}),
    ],
)
def test_a_mistake_is_answered_for_the_right_field_and_sends_nothing(
    client, service, body, errors
):
    response = post(client, body)
    assert response.status_code == 422
    assert response.json() == {"detail": "invalid access request", "errors": errors}
    assert service.requests == []


def test_a_large_body_and_a_form_from_another_site_are_refused(client, service):
    room = 2048 - len(json.dumps({**VALID, "padding": ""}))
    assert post(client, {**VALID, "padding": "a" * room}).status_code == 200
    assert post(client, {**VALID, "padding": "a" * (room + 1)}).status_code == 413
    for media_type in ("text/plain", "application/x-www-form-urlencoded", ""):
        assert post(client, **{"Content-Type": media_type}).status_code == 415
    assert len(service.requests) == 1


def test_another_site_gets_no_permission_to_send_json(client):
    response = client.options(
        PATH,
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize("missing", SETTINGS)
def test_nothing_is_sent_until_every_setting_is_there(client, service, monkeypatch, missing):
    monkeypatch.delenv(missing)
    response = post(client)
    assert response.status_code == 503
    assert response.json() == {"detail": "access requests are unavailable"}
    assert service.requests == []


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, json={"status": "error"}),
        httpx.Response(200, text="<html>success</html>"),
        httpx.Response(200, text=""),
        httpx.Response(200, json=None),
        httpx.Response(202, json={"status": "success"}),
        httpx.Response(401, text="modal-http: missing credentials"),
        httpx.Response(502, json={"status": "success"}),
        httpx.Response(303, headers={"Location": "https://elsewhere.example/"}),
    ],
)
def test_sent_is_never_said_without_confirmation(client, service, answer):
    service.answer = lambda request: answer
    response = post(client)
    assert response.status_code == 502
    assert response.json() == {"detail": "access request not confirmed"}
    assert len(service.requests) == 1, "neither a retry nor a redirect may repeat the request"


def test_the_real_client_never_follows_a_redirect_with_the_token():
    assert access_requests._http_client().follow_redirects is False


def test_international_domains_keep_their_own_letters():
    # The older encoding turns these into strasse.de and fass.de, which someone else can own.
    access = parse_access_request({"email": "ada@straße.de", "domain": "https://faß.de/"})
    assert access == AccessRequest("ada@xn--strae-oqa.de", "xn--fa-hia.de")


def test_a_silent_or_broken_service_is_not_confirmed(client, service, monkeypatch):
    monkeypatch.setattr(access_requests, "DELIVERY_TIMEOUT_SECONDS", 0.05)

    async def silent():
        await asyncio.sleep(5)

    def broken(request):
        raise httpx.ConnectError("connection refused for ada@acme.com")

    for answer in (lambda request: silent(), broken):
        service.answer = answer
        assert post(client).status_code == 502


def test_the_fourth_request_from_one_address_has_to_wait(client, service):
    for _ in range(3):
        assert post(client).status_code == 200
    # What a visitor claims comes after the address that Vercel adds, or is replaced by it.
    response = post(client, visitor="203.0.113.1, 198.51.100.7")
    assert response.status_code == 429
    assert 1790 < int(response.headers["retry-after"]) <= 1800
    assert len(service.requests) == 3
    assert post(client, visitor="203.0.113.2").status_code == 200


def test_requests_that_came_to_nothing_do_not_count(client, service):
    confirmed = service.answer
    service.answer = lambda request: httpx.Response(502)
    assert [post(client).status_code for _ in range(4)] == [502] * 4
    assert [post(client, {}).status_code for _ in range(4)] == [422] * 4
    service.answer = confirmed
    assert post(client).status_code == 200


def test_visitors_without_an_address_share_a_larger_allowance(client):
    statuses = [post(client, visitor="").status_code for _ in range(31)]
    assert statuses == [200] * 30 + [429]
    assert post(client, visitor="", **{"X-Real-IP": "203.0.113.9"}).status_code == 200


def test_nothing_about_the_visitor_or_the_token_is_logged(client, service, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    post(client)
    service.answer = lambda request: httpx.Response(502, text="ada@acme.com")
    post(client)
    monkeypatch.delenv("DENALI_CONTACT_SERVICE_URL")
    post(client)
    messages = [r.getMessage() for r in caplog.records if r.name == access_requests.__name__]
    assert messages == [
        "access request sent",
        "access request not confirmed by the contact service (status 502)",
        "access request refused: the contact service is not configured",
    ]
    for secret in ("ada", "acme", "203.0.113", "wk-test", "ws-test"):
        assert secret not in caplog.text


def test_a_deployment_on_standby_accepts_no_requests(service, monkeypatch):
    monkeypatch.setenv("DENALI_DEPLOYMENT_EXECUTION_MODE", "standby")
    app = create_app(
        repository=UntouchedRepository(),
        auth_mode="clerk",
        authenticator=NoSession(),
        migrate_on_start=False,
    )
    with TestClient(app) as standby:
        assert post(standby).status_code == 503
    assert service.requests == []


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        (" Ada.Lovelace+denali@ACME.com ", "Ada.Lovelace+denali@acme.com"),
        ("ada@eu.acme.co.uk", "ada@eu.acme.co.uk"),
        ("ada@bücher.de", "ada@xn--bcher-kva.de"),
        ("ada@acme.com.", "ada@acme.com"),
        ("ada", EMAIL),
        ("@acme.com", EMAIL),
        ("ada@acme", EMAIL),
        ("ada@10.0.0.1", EMAIL),
        ("ada@acme..com", EMAIL),
        ("ada@acme.com/x", EMAIL),
        ("ada@acme.com:80", EMAIL),
        ("ada lovelace@acme.com", EMAIL),
        ("<!channel>@acme.com", EMAIL),
        ("a" * 250 + "@acme.com", EMAIL),
        ("ada@mail.yahoo.com", PERSONAL),
        ("ada@mailinator.com", PERSONAL),
        ("ada@example.com", PERSONAL),
        ("ada@acme.test", PERSONAL),
        ("ada@notgmail.com", "ada@notgmail.com"),
    ],
)
def test_emails(email, expected):
    parsed = parse_access_request({"email": email, "domain": "acme.com"})
    found = parsed.email if isinstance(parsed, AccessRequest) else parsed["email"]
    assert found == expected


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("acme.com", "acme.com"),
        (" ACME.com ", "acme.com"),
        ("https://www.acme.com/about?x=1", "acme.com"),
        ("www.acme.com", "acme.com"),
        ("www.com", "www.com"),
        ("shop.acme.com", "shop.acme.com"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("acme", None),
        ("acme inc.", None),
        ("10.0.0.1", None),
        ("http://[broken", None),
        ("", None),
    ],
)
def test_domains(domain, expected):
    parsed = parse_access_request({"email": "ada@acme.com", "domain": domain})
    assert (parsed.domain if isinstance(parsed, AccessRequest) else None) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://contact.modal.run/contact_us",
        "https://modal.run.evil.example/contact_us",
        "https://evilmodal.run/contact_us",
        "https://evil.example/contact.modal.run",
        "https://someone:else@contact.modal.run/contact_us",
        "contact.modal.run/contact_us",
        "https://[broken",
        " ",
    ],
)
def test_the_token_goes_to_nobody_but_modal_over_https(url):
    settings = {**SETTINGS, "DENALI_CONTACT_SERVICE_URL": url}
    assert contact_service_from_environment(settings) is None


def test_settings_tolerate_stray_spaces_and_hide_the_token():
    service = contact_service_from_environment({k: f" {v}\n" for k, v in SETTINGS.items()})
    assert service is not None
    assert (service.proxy_key, service.proxy_secret) == ("wk-test", "ws-test")
    assert "test" not in repr(service)


def test_the_limit_frees_one_place_at_a_time():
    limiter = AttemptLimiter(1800)
    for minute in (0, 10, 20):
        assert limiter.reserve("a", 3, minute * 60) is None
    assert limiter.reserve("a", 3, 25 * 60) == 300
    assert limiter.reserve("a", 3, 1800) is None
    assert limiter.reserve("a", 3, 1800) == 600


def test_a_released_attempt_is_given_back_once():
    limiter = AttemptLimiter(1800)
    for now in (0, 1, 2):
        limiter.reserve("a", 3, now)
    limiter.release("a", 0)
    limiter.release("a", 0)
    assert limiter.reserve("a", 3, 3) is None
    assert limiter.reserve("a", 3, 3) is not None


def test_a_flood_of_addresses_cannot_grow_the_memory():
    limiter = AttemptLimiter(1800, max_keys=3)
    for key in ("first", "second", "third"):
        limiter.reserve(key, 1, 0)
    assert limiter.reserve("first", 1, 0) is not None, "asking again keeps an address in memory"
    limiter.reserve("fourth", 1, 0)
    assert limiter.reserve("first", 1, 0) is not None
    assert limiter.reserve("second", 1, 0) is None, "the one seen longest ago is let go"


def test_the_page_and_the_api_explain_a_mistake_in_the_same_words():
    page = (Path(__file__).resolve().parents[1] / "web/src/accessRequest.ts").read_text()
    for name in ("EMAIL_MESSAGE", "DOMAIN_MESSAGE"):
        assert f'export const {name} = "{getattr(access_requests, name)}";' in page
