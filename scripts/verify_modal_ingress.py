#!/usr/bin/env python3
"""Bounded release checks for Modal transport authentication and Clerk authorization.

Transport credentials are read only from the deploy environment, never arguments.
No upstream body, header, URL, or exception text is printed on a failed check.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import ssl
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from development_web_oidc import HEADER as DEVELOPMENT_OIDC_HEADER
from development_web_oidc import OIDCFailure, obtain_token
from development_web_oidc import configuration as oidc_configuration
from modal_deployment_targets import EXECUTION_MODES, WORKSPACES, deployment_target

REQUEST_TIMEOUT_SECONDS = 25
METADATA_LIMIT_BYTES = 65536
OPENAPI_LIMIT_BYTES = 4 * 1024 * 1024
READINESS_ATTEMPTS = 7
READINESS_DELAY_SECONDS = 5
READINESS_RETRY_STATUSES = frozenset({401, 404, 502, 503, 504})
DEVELOPMENT_AUTHENTICATION_HEADERS = frozenset({
    DEVELOPMENT_OIDC_HEADER, "x-vercel-protection-bypass",
})
DEVELOPMENT_WEB_PROBE_PATHS = frozenset({"/api/healthz", "/api/v1/context"})
ORIGINS = {
    environment: tuple(deployment_target(environment)[key] for key in (
        "modal_origin", "web_origin",
    )) for environment in ("production", "development")
}


class SmokeFailure(Exception):
    """A fixed, credential-free failure message suitable for release logs."""


@dataclass(frozen=True)
class Response:
    status: int
    content_type: str
    body: bytes
    authenticate: str = ""


def configuration(
    environment: str,
    modal_origin: str,
    web_origin: str,
    values: Mapping[str, str],
    *,
    workspace: str = "transilience",
) -> dict[str, str]:
    try:
        target = deployment_target(environment, workspace)
    except ValueError:
        raise SmokeFailure("unreviewed ingress origin or environment") from None
    if (target["modal_origin"], target["web_origin"]) != (modal_origin, web_origin):
        raise SmokeFailure("unreviewed ingress origin or environment")
    key = values.get(target["proxy_key_name"], "")
    secret = values.get(target["proxy_secret_name"], "")
    if not re.fullmatch(r"wk-[A-Za-z0-9_-]{1,256}", key) or not re.fullmatch(
        r"ws-[A-Za-z0-9_-]{1,256}", secret
    ):
        raise SmokeFailure("dedicated Modal API proxy credentials are missing or invalid")
    return {"Modal-Key": key, "Modal-Secret": secret}


def deployment_identity(
    environment: str, workspace: str, execution_mode: str, revision: str | None,
) -> dict[str, str]:
    if execution_mode not in EXECUTION_MODES:
        raise SmokeFailure("unreviewed deployment execution mode")
    if revision is None or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise SmokeFailure("expected deployment revision must be a full commit SHA")
    try:
        target = deployment_target(environment, workspace)
    except ValueError:
        raise SmokeFailure("unreviewed ingress origin or environment") from None
    return {
        "workspace": workspace,
        "environment": target["modal_environment"],
        "app": target["app"],
        "execution_mode": execution_mode,
        "revision": revision,
    }


def development_web_preflight(
    environment: str, execution_mode: str, web_origin: str, values: Mapping[str, str],
    revision: str | None,
) -> bool:
    """Require protected GitHub workflow identity only for active dev web probes."""
    if environment != "development" or execution_mode != "active":
        return False
    if web_origin != ORIGINS["development"][1]:
        raise SmokeFailure("unreviewed development web authentication origin")
    try:
        oidc_configuration(values, revision or "")
    except OIDCFailure as error:
        raise SmokeFailure(str(error)) from None
    return True


def get(
    origin: str, path: str, headers: Mapping[str, str], limit: int, *,
    timeout_seconds: float = REQUEST_TIMEOUT_SECONDS,
) -> Response:
    """GET one reviewed origin, with no redirects and one bounded request deadline."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) \
            or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise SmokeFailure("request timed out within its metadata deadline")
    if any(name.casefold() in DEVELOPMENT_AUTHENTICATION_HEADERS for name in headers) and (
        origin != ORIGINS["development"][1] or path not in DEVELOPMENT_WEB_PROBE_PATHS
    ):
        raise SmokeFailure("unreviewed development web authentication destination")
    timeout_seconds = min(timeout_seconds, REQUEST_TIMEOUT_SECONDS)
    hostname = urlsplit(origin).hostname
    connection = http.client.HTTPSConnection(
        hostname, timeout=timeout_seconds, context=ssl.create_default_context(),
    )
    deadline = time.monotonic() + timeout_seconds
    try:
        connection.connect()
        transport = connection.sock

        def remaining_timeout() -> None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if transport is not None:
                transport.settimeout(remaining)

        remaining_timeout()
        connection.request("GET", path, headers={"Accept": "application/json", **headers})
        remaining_timeout()
        response = connection.getresponse()
        chunks = []
        size = 0
        while True:
            remaining_timeout()
            chunk = response.read1(min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                raise SmokeFailure("response exceeded its metadata budget")
        return Response(
            response.status,
            response.getheader("Content-Type", "").split(";", 1)[0].strip().lower(),
            b"".join(chunks),
            response.getheader("WWW-Authenticate", ""),
        )
    except SmokeFailure:
        raise
    except TimeoutError:
        raise SmokeFailure("request timed out within its metadata deadline") from None
    except Exception:
        raise SmokeFailure("request failed before a verified response") from None
    finally:
        connection.close()


def _json(response: Response) -> dict:
    if response.content_type != "application/json":
        raise SmokeFailure("expected an application JSON response")
    try:
        value = json.loads(response.body)
    except (ValueError, UnicodeError):
        raise SmokeFailure("application JSON response was invalid") from None
    if not isinstance(value, dict):
        raise SmokeFailure("application JSON response was invalid")
    return value


def check(
    environment: str,
    modal_origin: str,
    web_origin: str,
    values: Mapping[str, str],
    *,
    workspace: str = "transilience",
    execution_mode: str = "active",
    expected_revision: str | None = None,
    include_development_routes: bool = False,
    request: Callable[[str, str, Mapping[str, str], int], Response] = get,
    pause: Callable[[float], None] = time.sleep,
    request_web_token: Callable[[Mapping[str, str], str], str] = obtain_token,
) -> list[str]:
    proxy_headers = configuration(
        environment, modal_origin, web_origin, values, workspace=workspace,
    )
    identity = deployment_identity(environment, workspace, execution_mode, expected_revision)
    needs_web_identity = development_web_preflight(
        environment, execution_mode, web_origin, values, expected_revision,
    )
    web_headers: dict[str, str] = {}
    if include_development_routes and environment != "development":
        raise SmokeFailure("development route check requires the development environment")
    probes = [
        ("anonymous direct health", modal_origin, "/healthz", {}, 401, "edge"),
        ("authenticated direct health", modal_origin, "/healthz", proxy_headers, 200, "health"),
        ("Clerk direct boundary", modal_origin, "/v1/context", proxy_headers, 401, "clerk"),
    ]
    if execution_mode == "active":
        probes.extend([
            ("same-origin health", web_origin, "/api/healthz", web_headers, 200, "health"),
            ("Clerk same-origin boundary", web_origin, "/api/v1/context",
             web_headers, 401, "clerk"),
        ])
    if include_development_routes:
        probes.append((
            "development shared route", modal_origin, "/openapi.json", proxy_headers,
            200, "openapi",
        ))
    results = []
    for label, origin, path, headers, expected_status, kind in probes:
        limit = OPENAPI_LIMIT_BYTES if kind == "openapi" else METADATA_LIMIT_BYTES
        try:
            if needs_web_identity and origin == web_origin and not web_headers:
                # Mint only after direct Modal checks, immediately before the two
                # fixed web probes. Retain the short-lived token in memory only.
                web_headers[DEVELOPMENT_OIDC_HEADER] = request_web_token(
                    values, identity["revision"],
                )
            for attempt in range(READINESS_ATTEMPTS):
                response = request(origin, path, headers, limit)
                awaiting_identity = False
                if kind == "health" and response.status == 200:
                    health = _json(response)
                    observed = health.get("deployment")
                    awaiting_identity = health.get("status") == "ready" and (
                        not isinstance(observed, dict) or any(
                            observed.get(key) != value for key, value in identity.items()
                        )
                    )
                if (
                    kind != "health" or (
                        response.status not in READINESS_RETRY_STATUSES and not awaiting_identity
                    )
                    or attempt == READINESS_ATTEMPTS - 1
                ):
                    break
                # Vercel and Modal publish independently. Wait for a bounded
                # HTTP readiness response; network errors/timeouts never retry.
                pause(READINESS_DELAY_SECONDS)
            if response.status != expected_status:
                raise SmokeFailure(f"expected HTTP {expected_status}, received {response.status}")
            if kind == "health" and _json(response).get("status") != "ready":
                raise SmokeFailure("application health is not ready")
            if kind == "health":
                observed = _json(response).get("deployment")
                if not isinstance(observed, dict) or any(
                    observed.get(key) != value for key, value in identity.items()
                ):
                    raise SmokeFailure("deployment identity does not match the reviewed target")
            if kind == "clerk":
                detail = _json(response).get("detail")
                if not isinstance(detail, str) or not detail or response.authenticate != "Bearer":
                    raise SmokeFailure("expected the application Clerk authorization boundary")
            if kind == "openapi" and "/v1/shared/connections" not in _json(response).get(
                "paths", {}
            ):
                raise SmokeFailure("shared-connections route is absent from deployed OpenAPI")
        except (SmokeFailure, OIDCFailure) as error:
            raise SmokeFailure(f"{label}: {error}") from None
        except Exception:
            raise SmokeFailure(f"{label}: request failed before a verified response") from None
        results.append(f"{label}: passed")
    if execution_mode != "active":
        results.append("direct staging checks only: public traffic acceptance was not performed")
    return results


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=tuple(ORIGINS), required=True)
    parser.add_argument("--workspace", choices=WORKSPACES, default="transilience")
    parser.add_argument("--execution-mode", choices=EXECUTION_MODES, default="active")
    parser.add_argument("--expected-revision")
    parser.add_argument("--modal-origin", required=True)
    parser.add_argument("--web-origin", required=True)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--include-development-routes", action="store_true")
    options = parser.parse_args(arguments)
    try:
        if options.preflight_only:
            configuration(
                options.environment, options.modal_origin, options.web_origin, os.environ,
                workspace=options.workspace,
            )
            development_web_preflight(
                options.environment, options.execution_mode, options.web_origin, os.environ,
                options.expected_revision,
            )
            if options.expected_revision is not None:
                deployment_identity(
                    options.environment, options.workspace, options.execution_mode,
                    options.expected_revision,
                )
            print("Modal ingress configuration ready.")
        else:
            for result in check(
                options.environment, options.modal_origin, options.web_origin, os.environ,
                workspace=options.workspace, execution_mode=options.execution_mode,
                expected_revision=options.expected_revision,
                include_development_routes=options.include_development_routes,
            ):
                print(result)
    except SmokeFailure as error:
        print(f"Ingress smoke check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
