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
def test_exact_tuple_pins_source_workspace_and_environment(environment, modal_environment, app):
    target = targets.deployment_target(environment)
    assert target["workspace"] == "transilience-dev"
    assert target["modal_environment"] == modal_environment
    assert target["app"] == app
    assert target["proxy_key_name"] == "DENALI_MODAL_API_PROXY_KEY"
    assert target["deployment_token_id_name"] == "MODAL_TOKEN_ID"
    with pytest.raises(ValueError, match="unreviewed"):
        targets.deployment_target(environment, "transilience")


@pytest.mark.parametrize("environment,workspace", [
    ("production", "unknown"), ("development", ""), ("denali-prod", "transilience-dev"),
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
    "Workspace: transilience-dev (ac-wrong)\nToken: ak-sensitive-test\n",
    "Workspace: transilience (ac-v1CZ9TWcqA7282i3kcFYa9)\n",
    "Workspace: transilience-dev (ac-vKiTpKS3Ayivec1BO6d1j5)\nWorkspace: other (ac-other)\n",
    "unrecognized output ak-sensitive-test",
])
def test_wrong_or_unverifiable_authenticated_identity_fails_without_echoing_metadata(output):
    def run(*_args, **_kwargs):
        return SimpleNamespace(returncode=0, stdout=output)

    with pytest.raises(ValueError, match="authenticated Modal workspace") as error:
        targets.verify_authenticated_workspace("transilience-dev", values={}, run=run)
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


@pytest.mark.parametrize("code,output,error,expected", [
    (1, "", "Token not found", "Modal did not recognize the deployment token."),
    (1, "", "Token expired", "Modal identity command reported expiration."),
    (1, "", "network failure", "Modal identity command failed."),
    (0, "Workspace: other (ac-wrong)", "",
     "Modal workspace name or ID differs from the reviewed target."),
    (0, "unexpected", "", "Modal workspace identity output was missing or ambiguous."),
])
def test_actions_identity_failure_emits_only_a_fixed_diagnostic(
    capsys, code, output, error, expected,
):
    def run(*_args, **_kwargs):
        return SimpleNamespace(
            returncode=code, stdout=f"Token: sensitive-output\n{output}\n",
            stderr=f"{error}\nsensitive-error",
        )

    with pytest.raises(ValueError, match="authenticated Modal workspace"):
        targets.verify_authenticated_workspace(
            "transilience-dev", values={"GITHUB_ACTIONS": "true"}, run=run,
        )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == expected + "\n"
