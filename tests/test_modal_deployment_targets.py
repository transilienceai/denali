"""Workspace identity must be independently verified before a release can mutate it."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "modal_deployment_targets", ROOT / "scripts" / "modal_deployment_targets.py",
)
assert SPEC and SPEC.loader
targets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(targets)


@pytest.mark.parametrize("environment,modal_environment,app", [
    ("production", "denali-prod", "denali-production"),
    ("development", "denali-dev", "denali-dev"),
])
def test_exact_tuple_preserves_application_environment_when_workspace_name_contains_dev(
    environment, modal_environment, app,
):
    old = targets.deployment_target(environment)
    new = targets.deployment_target(environment, "transilience-dev")
    for target in (old, new):
        assert target["modal_environment"] == modal_environment
        assert target["app"] == app
        assert target["web_origin"] == old["web_origin"]
        assert target["core_secret"] == old["core_secret"]
    assert new["modal_origin"] != old["modal_origin"]
    assert new["workspace_id"] != old["workspace_id"]
    assert new["proxy_key_name"] != old["proxy_key_name"]
    assert new["deployment_token_id_name"] != old["deployment_token_id_name"]


@pytest.mark.parametrize("environment,workspace", [
    ("production", "unknown"), ("development", ""), ("denali-prod", "transilience"),
    ("production", "https://attacker.example"),
])
def test_only_reviewed_workspace_and_environment_names_resolve(environment, workspace):
    with pytest.raises(ValueError, match="unreviewed"):
        targets.deployment_target(environment, workspace)


@pytest.mark.parametrize("workspace", targets.WORKSPACES)
def test_credential_preflight_captures_cli_output_and_pins_both_real_name_and_id(workspace):
    calls = []
    target = targets.deployment_target("production", workspace)

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout=(
            "Token: ak-sensitive-test\n"
            f"Workspace: {workspace} ({target['workspace_id']})\n"
        ))

    assert targets.verify_authenticated_workspace(workspace, values={}, run=run) == {
        "workspace": workspace, "workspace_id": target["workspace_id"],
    }
    assert calls[0][0] == ["modal", "token", "info", "--profile", workspace]
    assert calls[0][1]["timeout"] == 25
    assert calls[0][1]["capture_output"] is True


@pytest.mark.parametrize("output", [
    "Workspace: transilience (ac-wrong)\nToken: ak-sensitive-test\n",
    "Workspace: transilience-dev (ac-vKiTpKS3Ayivec1BO6d1j5)\n",
    "Workspace: transilience (ac-v1CZ9TWcqA7282i3kcFYa9)\nWorkspace: other (ac-other)\n",
    "unrecognized output ak-sensitive-test",
])
def test_wrong_or_unverifiable_authenticated_identity_fails_without_echoing_metadata(output):
    def run(*_args, **_kwargs):
        return SimpleNamespace(returncode=0, stdout=output)

    with pytest.raises(ValueError, match="authenticated Modal workspace") as error:
        targets.verify_authenticated_workspace("transilience", values={}, run=run)
    assert "ak-sensitive-test" not in str(error.value)


def test_service_user_token_ownership_and_timeout_fail_closed_without_profile_or_error_leak():
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        raise TimeoutError("as-sensitive-test")

    with pytest.raises(ValueError, match="authenticated Modal workspace") as error:
        targets.verify_authenticated_workspace(
            "transilience-dev", values={"GITHUB_ACTIONS": "true"}, run=run,
        )
    assert calls[0][0] == ["modal", "token", "info"]
    assert "as-sensitive-test" not in str(error.value)
