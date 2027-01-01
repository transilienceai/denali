from __future__ import annotations

import runpy
from pathlib import Path

import modal
import pytest
import yaml

ROOT = Path(__file__).parents[1]


def test_shared_proxy_secret_graph_matches_remote_reimport(monkeypatch):
    origin = "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run"
    monkeypatch.setenv("DENALI_MODAL_APP_NAME", "denali-dev")
    monkeypatch.setenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", origin)
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    assert len(local["runtime_secrets"]) == 4
    assert local["runtime_secrets"][-1].name == "denali-platform-modal-proxy"
    monkeypatch.delenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN")
    monkeypatch.setenv("DENALI_PLATFORM_CONNECTIONS_ORIGIN", origin)
    monkeypatch.setenv("MODAL_ENVIRONMENT", "denali-dev")
    monkeypatch.setenv("MODAL_IS_REMOTE", "1")
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert len(remote["runtime_secrets"]) == 4
    assert remote["runtime_secrets"][-1].name == "denali-platform-modal-proxy"


def test_dark_shared_origin_masks_stale_core_value_before_remote_reimport(monkeypatch):
    monkeypatch.delenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", raising=False)
    monkeypatch.delenv("DENALI_PLATFORM_CONNECTIONS_ORIGIN", raising=False)
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    assert local["shared_connections_config"]["DENALI_PLATFORM_CONNECTIONS_ORIGIN"] == ""
    monkeypatch.setenv(
        "DENALI_PLATFORM_CONNECTIONS_ORIGIN",
        "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run",
    )
    # Secret.from_dict omits None, but retains this explicit empty dark selector.
    for name, value in local["shared_connections_config"].items():
        if value is not None:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("MODAL_IS_REMOTE", "1")
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert len(local["runtime_secrets"]) == len(remote["runtime_secrets"]) == 3


def test_runtime_evidence_bucket_uses_existing_deploy_time_overlay(monkeypatch):
    bucket = "denali-runtime-evidence-331145994818-us-east-1"
    monkeypatch.setenv("DENALI_RUNTIME_EVIDENCE_BUCKET", bucket)
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    assert local["shared_connections_config"]["DENALI_RUNTIME_EVIDENCE_BUCKET"] == bucket
    assert len(local["runtime_secrets"]) == 3

    for name, value in local["shared_connections_config"].items():
        if value is not None:
            monkeypatch.setenv(name, value)
    monkeypatch.delenv("DENALI_MODAL_APP_NAME", raising=False)
    monkeypatch.setenv("MODAL_IS_REMOTE", "1")
    monkeypatch.setenv("MODAL_ENVIRONMENT", "denali-prod")
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert remote["shared_connections_config"] == local["shared_connections_config"]
    assert len(remote["runtime_secrets"]) == 3


def test_local_deployment_cannot_enable_shared_bridge_from_runtime_variable(monkeypatch):
    monkeypatch.delenv("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", raising=False)
    monkeypatch.delenv("MODAL_IS_REMOTE", raising=False)
    monkeypatch.setenv(
        "DENALI_PLATFORM_CONNECTIONS_ORIGIN",
        "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run",
    )
    module = runpy.run_path(str(ROOT / "modal_app.py"))
    assert module["shared_connections_origin"] is None
    assert len(module["runtime_secrets"]) == 3


def test_native_publisher_default_off_with_same_existing_secret_graph(monkeypatch):
    monkeypatch.delenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", raising=False)
    monkeypatch.setenv("DENALI_MODAL_SECRET_NAME", "test-core")
    monkeypatch.setenv("DENALI_MODAL_PROVIDER_SECRET_NAME", "test-provider")
    module = runpy.run_path(str(ROOT / "modal_app.py"))
    assert module["native_settings_publish_flag"] == "false"
    assert "native_connection_settings_tick" not in module
    assert len(module["runtime_secrets"]) == 3
    assert [secret.name for secret in module["runtime_secrets"][:2]] == [
        "test-core", "test-provider",
    ]
    for name in (
        "native_connection_settings_manifest", "preflight_native_connection_settings",
        "publish_native_connection_settings", "verify_native_connection_settings_lookup",
    ):
        assert name in module


def test_native_publication_requires_literal_flag_and_preserves_empty_core_pins(monkeypatch):
    monkeypatch.delenv("MODAL_ENVIRONMENT", raising=False)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("DENALI_MODAL_APP_NAME", "denali-dev")
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", "database")
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CLERK_ORG_IDS", "")
    module = runpy.run_path(str(ROOT / "modal_app.py"))
    assert "native_connection_settings_tick" in module
    values = module["shared_connections_config"]
    assert values["DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED"] == "true"
    assert values["DENALI_NATIVE_CONNECTION_SETTINGS_ENVIRONMENT"] == "development"
    assert values["DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE"] == "database"
    assert "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CLERK_ORG_IDS" not in values
    assert len(module["runtime_secrets"]) == 3


@pytest.mark.parametrize("app_name,modal_environment,expected", [
    ("denali-dev", "denali-dev", "development"),
    ("denali-production", "denali-prod", "production"),
])
@pytest.mark.parametrize("source", ["database", "clerk"])
def test_native_config_is_identical_on_remote_reimport_without_deploy_app_name(
    monkeypatch, app_name, modal_environment, expected, source,
):
    monkeypatch.setenv("DENALI_MODAL_APP_NAME", app_name)
    monkeypatch.delenv("MODAL_ENVIRONMENT", raising=False)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", source)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CLERK_ORG_IDS",
                       "org_NativeSynthetic")
    connection_ids = [f"{index:08d}-1111-4111-8111-111111111111" for index in range(1, 7)]
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS",
                       ",".join(connection_ids))
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    local_config = local["shared_connections_config"]
    assert local_config["DENALI_NATIVE_CONNECTION_SETTINGS_ENVIRONMENT"] == expected
    for name, value in local_config.items():
        if value is not None:
            monkeypatch.setenv(name, value)
    monkeypatch.delenv("DENALI_MODAL_APP_NAME")
    monkeypatch.setenv("MODAL_ENVIRONMENT", modal_environment)
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert remote["shared_connections_config"] == local_config
    assert "native_connection_settings_tick" in remote
    assert len(remote["runtime_secrets"]) == len(local["runtime_secrets"]) == 3


@pytest.mark.parametrize("flag", ["TRUE", "1", "yes", " false "])
def test_native_publisher_invalid_flag_fails_before_modal_resources(monkeypatch, flag):
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", flag)
    monkeypatch.setattr(modal.Image, "debian_slim", lambda **_kwargs: pytest.fail("image created"))
    with pytest.raises(ValueError, match="PUBLISH_ENABLED must be true or false"):
        runpy.run_path(str(ROOT / "modal_app.py"))


@pytest.mark.parametrize("failure", [
    "publisher-off", "short-manifest", "duplicate-manifest", "unknown-runtime",
])
def test_clerk_source_requires_publisher_and_valid_pins_before_modal_resources(
    monkeypatch, failure,
):
    from test_native_connection_settings import environment

    env = {**environment(), "DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED": "true"}
    if failure == "publisher-off":
        env["DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED"] = "false"
    elif failure == "short-manifest":
        env["DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS"] = ""
    elif failure == "unknown-runtime":
        env["MODAL_ENVIRONMENT"] = "unknown"
    else:
        env["DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS"] += (
            "," + env["DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS"].split(",")[0]
        )
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(modal.Image, "debian_slim", lambda **_kwargs: pytest.fail("image created"))
    with pytest.raises(ValueError):
        runpy.run_path(str(ROOT / "modal_app.py"))


def test_database_default_masks_core_only_clerk_selection_on_remote_import(monkeypatch):
    monkeypatch.delenv("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", raising=False)
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", "false")
    local = runpy.run_path(str(ROOT / "modal_app.py"))
    source = local["shared_connections_config"]["DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE"]
    assert source == "database"
    # Core values are overlaid by the deployment config before remote import.
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", "clerk")
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS", "malformed")
    for name, value in local["shared_connections_config"].items():
        if value is not None:
            monkeypatch.setenv(name, value)
    remote = runpy.run_path(str(ROOT / "modal_app.py"))
    assert remote["shared_connections_config"]["DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE"] == source
    assert "native_connection_settings_tick" not in remote


@pytest.mark.parametrize("partial", [False, True])
def test_native_tick_records_failed_runs_with_fixed_errors(monkeypatch, partial, caplog):
    from test_native_connection_settings_publisher import config

    from denali.integrations import native_connection_settings_publisher as publisher

    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE", "database")
    module = runpy.run_path(str(ROOT / "modal_app.py"))
    monkeypatch.setattr(publisher.NativePublisherConfig, "from_environment",
                        classmethod(lambda _cls: config(enabled=True)))

    def publish(*_args, **_options):
        if not partial:
            raise RuntimeError("private-provider-payload")
        return {"partial": True, "published_connection_count": 5,
                "missing_connection_count": 1, "invalid_connection_count": 0,
                "budget_omitted_connection_count": 0}

    monkeypatch.setattr(publisher, "prepare_or_publish_native_settings", publish)
    with pytest.raises(RuntimeError, match=("partial after acknowledgement" if partial
                                           else "publication unconfirmed")):
        module["native_connection_settings_tick"].local()
    assert "private-provider-payload" not in caplog.text
    assert "RuntimeError" in caplog.text if not partial else "partial" in caplog.text


@pytest.mark.parametrize("workflow", [
    "deploy-modal-production.yml", "deploy-modal-development.yml",
])
def test_protected_workflows_keep_native_schedule_default_off(workflow):
    source = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
    document = yaml.safe_load(source)
    deploy = document["jobs"]["deploy"]
    assert deploy["env"]["DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED"] == (
        "${{ vars.DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED || 'false' }}"
    )
    assert deploy["env"]["DENALI_RUNTIME_EVIDENCE_BUCKET"] == (
        "${{ vars.DENALI_RUNTIME_EVIDENCE_BUCKET }}"
    )
    assert "secrets.CLERK_SECRET_KEY" not in source
    assert "secrets.DENALI_NATIVE_CONNECTION_SETTINGS" not in source
