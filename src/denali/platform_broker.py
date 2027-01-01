"""Deployment and runtime rules for Denali's outbound Platform transport.

Keep this module standard-library only. The protected deploy job imports it
before the application and SDK dependencies are installed in the image.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

SOURCE_ORIGINS = {
    "denali-dev": "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run",
    "denali-prod": "https://transilience-transilience-platform-prod--transilience-pl-8a9ce7.modal.run",
}
_GATEWAYS = {
    "denali-dev": "https://mcp-dev.transilience.cloud",
    "denali-prod": "https://mcp.transilience.cloud",
}
# This checks only the shape of a deployment selector. Before any request the
# exact endpoint must independently match the pin in the target proxy Secret.
_TARGET_PATTERNS = {
    "denali-dev": r"https://transilience-dev-transilience-platform-dev--transilience-",
    "denali-prod": r"https://transilience-dev-transilience-platform-prod--transilienc-",
}
_SUFFIX = r"[0-9a-f]{6}(?:\.us-east)?\.modal\.run"


@dataclass(frozen=True)
class BrokerRoute:
    environment: str
    target: bool

    @property
    def gateway(self) -> str:
        return _GATEWAYS[self.environment]

    @property
    def proxy_secret(self) -> str:
        return (
            "denali-platform-target-modal-proxy" if self.target else "denali-platform-modal-proxy"
        )

    @property
    def proxy_fields(self) -> list[str]:
        if self.target:
            return [
                "DENALI_PLATFORM_TARGET_MODAL_PROXY_KEY",
                "DENALI_PLATFORM_TARGET_MODAL_PROXY_SECRET",
                "DENALI_PLATFORM_TARGET_MODAL_PROXY_ORIGIN",
            ]
        return ["DENALI_PLATFORM_MODAL_PROXY_KEY", "DENALI_PLATFORM_MODAL_PROXY_SECRET"]


def deployment_route(origin: str, environment: str) -> BrokerRoute:
    if environment not in SOURCE_ORIGINS:
        raise ValueError("shared connections require a recognized Modal environment")
    if origin == SOURCE_ORIGINS[environment]:
        return BrokerRoute(environment, False)
    if re.fullmatch(_TARGET_PATTERNS[environment] + _SUFFIX, origin):
        return BrokerRoute(environment, True)
    raise ValueError("shared connections require a reviewed Platform origin for this environment")


def runtime_route(origin: str) -> BrokerRoute:
    environment = os.environ.get("MODAL_ENVIRONMENT", "")
    if not environment and os.environ.get("MODAL_IS_REMOTE") != "1":
        # Local clients may use the original two literal origins without Modal.
        for name, allowed in SOURCE_ORIGINS.items():
            if origin == allowed:
                return BrokerRoute(name, False)
        raise ValueError("shared connections require a reviewed Platform origin")
    route = deployment_route(origin, environment)
    selected = os.environ.get("DENALI_PLATFORM_CONNECTIONS_ORIGIN")
    if selected is not None and selected != origin:
        raise ValueError("shared connections origin differs from selected broker")
    if route.target and (
        selected != origin or os.environ.get("DENALI_PLATFORM_TARGET_MODAL_PROXY_ORIGIN") != origin
    ):
        raise ValueError("shared connections target proxy origin does not match deployment")
    return route


def proxy_pair(origin: str) -> tuple[str, str]:
    key, secret, *_ = runtime_route(origin).proxy_fields
    return os.environ.get(key, ""), os.environ.get(secret, "")


if __name__ == "__main__":
    try:
        deployment_route(
            os.environ["DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN"],
            os.environ["DENALI_DEPLOYMENT_ENVIRONMENT"],
        )
    except (KeyError, ValueError):
        raise SystemExit("Refusing shared connections outside the reviewed environment.") from None
