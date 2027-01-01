"""Offline migration checks. The target labels are synthetic, never deployment defaults."""

from __future__ import annotations

import runpy
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from test_deploy_modal_dev_script import _run as dev_deploy
from test_deploy_modal_prod_script import _run as prod_deploy

from denali.integrations import shared_connections_client as client
from denali.platform_broker import SOURCE_ORIGINS, deployment_route
from denali.resource_writes.providers import PlatformWriteLeases

ROOT = Path(__file__).parents[1]
DEV = "https://transilience-dev-transilience-platform-dev--transilience-abcdef.modal.run"
PROD = "https://transilience-dev-transilience-platform-prod--transilienc-123abc.us-east.modal.run"
PILOT = "org_3K8emWY2vMAQDvm9UaMlZBnrjVt"


def select_target(monkeypatch, environment, origin):
    for name, value in {
        "MODAL_ENVIRONMENT": environment,
        "MODAL_IS_REMOTE": "1",
        "DENALI_PLATFORM_CONNECTIONS_ORIGIN": origin,
        "DENALI_PLATFORM_MACHINE_SECRET_KEY": "synthetic-machine",
        "DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS": "org_Allowed",
        "DENALI_PLATFORM_RESOURCE_WRITE_RECEIVER_MACHINE_ID": "mch_Synthetic",
        "DENALI_PLATFORM_TARGET_MODAL_PROXY_ORIGIN": origin,
        "DENALI_PLATFORM_TARGET_MODAL_PROXY_KEY": "wk-target",
        "DENALI_PLATFORM_TARGET_MODAL_PROXY_SECRET": "ws-target",
        "DENALI_PLATFORM_MODAL_PROXY_KEY": "wk-source",
        "DENALI_PLATFORM_MODAL_PROXY_SECRET": "ws-source",
    }.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("environment,origin,gateway", [
    ("denali-dev", DEV, "https://mcp-dev.transilience.cloud"),
    ("denali-prod", PROD, "https://mcp.transilience.cloud"),
])
def test_selected_broker_and_callback_only_use_matching_pair(
    monkeypatch, environment, origin, gateway,
):
    select_target(monkeypatch, environment, origin)
    assert client.shared_callback_origins(origin) == frozenset({origin, gateway})
    with pytest.raises(ValueError):
        client.shared_callback_origins(SOURCE_ORIGINS[environment])
    with pytest.raises(ValueError):
        client.shared_modal_proxy_headers(origin, "wk-source", "ws-source")

    broker = client.SharedConnectionsClient.from_environment()
    leases = PlatformWriteLeases.from_environment()
    assert broker.origin == origin
    assert broker.allows_org("org_Allowed") and not broker.allows_org("org_Other")
    assert broker._modal_proxy_headers == leases._modal_proxy_headers == {
        "Modal-Key": "wk-target", "Modal-Secret": "ws-target",
    }
    # Rollback with the target bundle present must select the source pair.
    monkeypatch.setenv("DENALI_PLATFORM_CONNECTIONS_ORIGIN", SOURCE_ORIGINS[environment])
    assert client.SharedConnectionsClient.from_environment()._modal_proxy_headers == {
        "Modal-Key": "wk-source", "Modal-Secret": "ws-source",
    }
    with pytest.raises(ValueError):
        client.shared_callback_origins(origin)


@pytest.mark.parametrize("environment,origin", [
    ("denali-prod", DEV), ("denali-dev", PROD), ("denali-test", DEV), ("", PROD),
    ("denali-dev", SOURCE_ORIGINS["denali-prod"]),
    ("denali-prod", SOURCE_ORIGINS["denali-dev"]),
    ("denali-dev", DEV.replace("transilience-dev-", "wrong-", 1)),
    ("denali-dev", DEV.replace("--transilience-", "--other-")),
    ("denali-dev", DEV.replace("abcdef", "xxxxxx")),
    ("denali-dev", DEV.replace("https://", "http://")),
    ("denali-dev", DEV.replace("https://", "https://user@")),
    ("denali-dev", DEV.replace(".modal.run", ".us-east.evil.modal.run")),
    *[("denali-dev", DEV + x) for x in ("/", ":443", ".evil.test", "?k=v", "#frag", "\n")],
])
def test_independent_pin_cannot_override_route_policy(monkeypatch, environment, origin):
    select_target(monkeypatch, environment, origin)
    with pytest.raises(ValueError):
        deployment_route(origin, environment)
    with pytest.raises(ValueError):
        client.SharedConnectionsClient.from_environment()
    with pytest.raises(ValueError):
        PlatformWriteLeases.from_environment()


@pytest.mark.parametrize("field,value", [
    ("ORIGIN", ""),
    ("ORIGIN", DEV.replace("abcdef", "123456")),
    ("ORIGIN", PROD),
    ("KEY", ""),
    ("SECRET", ""),
    ("KEY", "not-credential"),
    ("SECRET", "ws-private-marker\n"),
])
def test_incomplete_target_never_falls_back_to_source(monkeypatch, field, value):
    select_target(monkeypatch, "denali-dev", DEV)
    monkeypatch.setenv("DENALI_PLATFORM_TARGET_MODAL_PROXY_" + field, value)
    monkeypatch.setattr(client, "Clerk", lambda **kw: pytest.fail("Clerk called"))
    monkeypatch.setattr("clerk_backend_api.Clerk", lambda **kw: pytest.fail("Clerk called"))
    for build in (client.SharedConnectionsClient.from_environment,
                  PlatformWriteLeases.from_environment):
        with pytest.raises(ValueError) as error:
            build()
        assert "private-marker" not in str(error.value)
        assert "wk-source" not in str(error.value)


def test_redirect_never_forwards_credentials_or_falls_back(monkeypatch):
    select_target(monkeypatch, "denali-dev", DEV)
    seen = []

    def request(req):
        seen.append(req)
        return httpx.Response(307, headers={"location": SOURCE_ORIGINS["denali-dev"]})

    def clerk(**kwargs):
        return SimpleNamespace(m2m=SimpleNamespace(
            create_token=lambda **kw: SimpleNamespace(token="synthetic"),
        ))

    base_client = httpx.Client
    monkeypatch.setattr(client, "Clerk", clerk)
    monkeypatch.setattr(client.httpx, "Client", lambda **kw: base_client(
        **kw, transport=httpx.MockTransport(request),
    ))
    broker = client.SharedConnectionsClient.from_environment()
    with pytest.raises(client.SharedConnectionsError) as failure:
        broker.request("GET", "/v1/connections", clerk_org_id="org_Allowed")
    assert failure.value.status_code == 502
    assert len(seen) == 1
    assert str(seen[0].url) == DEV + "/v1/connections?clerk_org_id=org_Allowed"
    assert seen[0].headers["Modal-Key"] == "wk-target"
    assert seen[0].headers["Modal-Secret"] == "ws-target"


@pytest.mark.parametrize("environment,origin", [("denali-dev", DEV), ("denali-prod", PROD)])
def test_modal_target_mount_matches_remote_graph_and_preflight(monkeypatch, environment, origin):
    monkeypatch.setenv("DENALI_MODAL_APP_NAME", (
        "denali-dev" if environment == "denali-dev" else "denali-production"
    ))
    monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", origin)
    monkeypatch.setenv("DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS", "org_Allowed")
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    assert len(local["runtime_secrets"]) == 4
    assert local["runtime_secrets"][-1].name == "denali-platform-target-modal-proxy"
    for key, value in local["shared_connections_config"].items():
        monkeypatch.setenv(key, value)
    select_target(monkeypatch, environment, origin)
    monkeypatch.delenv("DENALI_MODAL_APP_NAME")
    # Remote imports use the deployed selection even with a stale shell field.
    monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", SOURCE_ORIGINS[environment])
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert remote["shared_connections_config"] == local["shared_connections_config"]
    assert remote["runtime_secrets"][-1].name == "denali-platform-target-modal-proxy"
    monkeypatch.setenv("DENALI_PLATFORM_TARGET_MODAL_PROXY_ORIGIN", SOURCE_ORIGINS[environment])
    with pytest.raises(ValueError, match="target proxy origin"):
        remote["configuration_status"].local()


@pytest.mark.parametrize("origin,org,ok", [
    (PROD, PILOT, True), (SOURCE_ORIGINS["denali-prod"], PILOT, True),
    (DEV, PILOT, False), (PROD, "org_other", False), (PROD, "", False),
    (PROD + ".evil.example", PILOT, False),
])
def test_production_guard_keeps_the_exact_pilot(tmp_path, origin, org, ok):
    result = prod_deploy(
        tmp_path, "--confirm-production", DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN=origin,
        DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS=org,
    )
    assert result.returncode == (0 if ok else 2), result.stderr
    assert (tmp_path / "calls.log").exists() == ok


@pytest.mark.parametrize("origin,ok", [(DEV, True), (PROD, False), (DEV + "/", False)])
def test_development_guard_selects_only_the_development_broker(tmp_path, origin, ok):
    result = dev_deploy(tmp_path, DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN=origin)
    assert result.returncode == (0 if ok else 2), result.stderr
    assert (tmp_path / "calls.log").exists() == ok


def test_development_has_its_own_protected_selector():
    workflow = ROOT / ".github/workflows/deploy-modal-development.yml"
    config = yaml.safe_load(workflow.read_text())["jobs"]["deploy"]["env"]
    assert config["DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN"] == (
        "${{ vars.DENALI_DEVELOPMENT_SHARED_CONNECTIONS_ORIGIN }}"
    )


def test_development_probe_uses_the_same_target_pair(monkeypatch):
    monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", DEV)
    probe = runpy.run_path(str(ROOT / "scripts/verify_shared_aws_dev.py"))
    assert probe["route"].proxy_secret == "denali-platform-target-modal-proxy"
    monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", PROD)
    with pytest.raises(ValueError):
        runpy.run_path(str(ROOT / "scripts/verify_shared_aws_dev.py"))
