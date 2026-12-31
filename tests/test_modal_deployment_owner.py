"""Releases prove the one fixed owner and need no other workspace's credentials."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location(
    "source_owner", ROOT / "scripts/prove_modal_deployment_owner.py"
)
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
SHA, FINGERPRINT = "a" * 40, "b" * 64
SECRET = "synthetic-sensitive-cli-metadata"
VALUES = {
    "GITHUB_ACTIONS": "true",
    "MODAL_TOKEN_ID": "ak-synthetic-source",
    "MODAL_TOKEN_SECRET": "as-synthetic-source",
    "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": FINGERPRINT,
}


class FakeRunner:
    def __init__(self, environment="production", mode="active"):
        self.calls, self.environment, self.reviewed = [], environment, True
        self.wrong_identity = False
        target = owner.deployment_target(environment)
        self.apps = [{"app_id": "ap-source", "description": target["app"]}]
        self.info = {
            "app_id": "ap-source",
            "description": target["app"],
            "lifecycle": {"state": "deployed", "version": 1},
        }
        self.safety = {
            "protocol": 1,
            "identity": {
                "workspace": "transilience-dev",
                "environment": target["modal_environment"],
                "app": target["app"],
                "execution_mode": mode,
                "revision": SHA,
            },
            "database_fingerprint": FINGERPRINT,
            "schema_preparation": False,
            "runtime_fences": True,
            "clerk_environment": environment,
        }
        self.history = [
            {"version": "v1", "tag": "dn-" + ("a" if mode == "active" else "s") + "-" + SHA}
        ]

    def __call__(self, command, **options):
        self.calls.append((command, options))
        if command[0] == "git":
            return subprocess.CompletedProcess(command, 0 if self.reviewed else 1, "", "")
        values = options["env"]
        assert not any(name.startswith("DENALI_TRANSILIENCE_DEV_") for name in values)
        assert "DENALI_MIGRATION_GITHUB_TOKEN" not in values
        assert "DENALI_MIGRATION_VERCEL_TOKEN" not in values
        if "--profile" in command:
            assert command[command.index("--profile") + 1] == "transilience-dev"
            assert "MODAL_TOKEN_ID" not in values
        elif values.get("GITHUB_ACTIONS") != "true" and command[0] == sys.executable:
            assert values["MODAL_PROFILE"] == "transilience-dev"
            assert "MODAL_TOKEN_ID" not in values
        else:
            assert values["MODAL_TOKEN_ID"] == VALUES["MODAL_TOKEN_ID"]
        target = owner.deployment_target(self.environment)
        if command[1:3] == ["token", "info"]:
            workspace = "transilience" if self.wrong_identity else "transilience-dev"
            text = f"Token: {SECRET}\nWorkspace: {workspace} ({target['workspace_id']})\n"
            return subprocess.CompletedProcess(command, 0, text, "")
        if command[0] == sys.executable:
            assert command[2] == owner.SAFETY_PROGRAM
            value = self.safety
        elif command[1:3] == ["app", "list"]:
            value = self.apps
        elif command[1:3] == ["app", "info"]:
            value = self.info
        else:
            assert command[1:3] == ["app", "history"]
            value = self.history
        return subprocess.CompletedProcess(command, 0, json.dumps(value), "")


@pytest.mark.parametrize(
    "environment,mode",
    [("production", "active"), ("development", "active"), ("development", "standby")],
)
def test_source_only_release_with_no_destination_or_admin_secrets(environment, mode):
    runner = FakeRunner(environment, mode)
    receipt = owner.prove_normal_deployment(
        environment, "transilience-dev", mode, VALUES, run=runner
    )
    assert receipt["workspace"] == "transilience-dev"
    assert receipt["current_revision"] == SHA
    assert receipt["current_mode"] == mode
    assert SECRET not in json.dumps(receipt)
    assert runner.calls[0][0] == ["modal", "token", "info"]
    assert runner.calls[-1][0] == ["git", "merge-base", "--is-ancestor", SHA, "HEAD"]
    assert all(options["timeout"] == 25 for _, options in runner.calls)
    assert not any(
        verb in str(command)
        for command, _ in runner.calls
        for verb in ("spawn", "migrate_database", "app stop", "app deploy")
    )


def test_local_source_profile_does_not_inherit_ambient_or_retired_credentials():
    runner = FakeRunner()
    values = {
        **VALUES,
        "GITHUB_ACTIONS": "false",
        "MODAL_PROFILE": "wrong",
        "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID": SECRET,
        "DENALI_MIGRATION_VERCEL_TOKEN": SECRET,
    }
    assert (
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", values, run=runner
        )["workspace"]
        == "transilience-dev"
    )
    assert runner.calls[0][0][-2:] == ["--profile", "transilience-dev"]


@pytest.mark.parametrize(
    "workspace,mode",
    [
        ("transilience", "active"),
        ("transilience", "standby"),
        ("transilience-dev", "canary"),
        ("transilience-dev", "draining"),
    ],
)
def test_retired_or_nonordinary_target_refused_before_authentication(workspace, mode):
    runner = FakeRunner()
    with pytest.raises(owner.DeploymentProofError):
        owner.prove_normal_deployment("production", workspace, mode, VALUES, run=runner)
    assert not runner.calls


@pytest.mark.parametrize("missing", ["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"])
def test_missing_source_credential_fails_before_any_metadata(missing):
    runner = FakeRunner()
    with pytest.raises(owner.DeploymentProofError, match="actual workspace"):
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", {**VALUES, missing: ""}, run=runner
        )
    assert not runner.calls


def test_wrong_real_workspace_never_reaches_app_metadata_or_leaks_output():
    runner = FakeRunner()
    runner.wrong_identity = True
    with pytest.raises(owner.DeploymentProofError, match="actual workspace") as error:
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=runner
        )
    assert len(runner.calls) == 1 and SECRET not in str(error.value)


@pytest.mark.parametrize(
    "change",
    [
        {"schema_preparation": True},
        {"runtime_fences": False},
        {"database_fingerprint": "c" * 64},
        {"protocol": 2},
        {"clerk_environment": "development"},
    ],
)
def test_runtime_pin_and_fences_are_verified(change):
    runner = FakeRunner()
    runner.safety.update(change)
    with pytest.raises(owner.DeploymentProofError, match="fence is unverified"):
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=runner
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("workspace", "transilience"),
        ("environment", "denali-dev"),
        ("app", "denali-dev"),
        ("revision", "unknown"),
    ],
)
def test_wrong_runtime_identity_refused(field, value):
    runner = FakeRunner()
    runner.safety["identity"][field] = value
    with pytest.raises(owner.DeploymentProofError, match="fence is unverified"):
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=runner
        )


@pytest.mark.parametrize("case", ["absent", "duplicate", "stopped", "mismatched-info"])
def test_unique_deployed_source_required(case):
    runner = FakeRunner()
    if case == "absent":
        runner.apps = []
    elif case == "duplicate":
        runner.apps *= 2
    elif case == "stopped":
        runner.info["lifecycle"]["state"] = "stopped"
    else:
        runner.info["description"] = "different-app"
    with pytest.raises(owner.DeploymentProofError):
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=runner
        )


FIRST = {**VALUES, "DENALI_FIRST_DEPLOYMENT_WORKSPACE": "transilience-dev"}


@pytest.mark.parametrize("case", ["absent", "only-stopped"])
@pytest.mark.parametrize(
    "environment,mode",
    [
        ("production", "active"),
        ("development", "active"),
        ("development", "standby"),
    ],
)
def test_first_deployment_into_an_empty_environment_needs_the_explicit_setting(
    environment,
    mode,
    case,
):
    def runner():
        fake = FakeRunner(environment, mode)
        if case == "absent":
            fake.apps = []
        else:
            fake.info["lifecycle"]["state"] = "stopped"
        return fake

    first = runner()
    receipt = owner.prove_normal_deployment(
        environment,
        "transilience-dev",
        mode,
        FIRST,
        run=first,
    )
    assert receipt["first_deployment"] is True
    assert receipt["current_revision"] is None and receipt["current_mode"] is None
    assert receipt["database_fingerprint"] == FINGERPRINT
    # The credential's real workspace is proven first, and no absent runtime is called.
    assert first.calls[0][0] == ["modal", "token", "info"]
    assert all(command[1:3] != ["app", "history"] for command, _ in first.calls)
    assert all(command[0] != sys.executable for command, _ in first.calls)
    for value in ("", "transilience", "true"):
        with pytest.raises(owner.DeploymentProofError, match="unique deployed application"):
            owner.prove_normal_deployment(
                environment,
                "transilience-dev",
                mode,
                {**FIRST, "DENALI_FIRST_DEPLOYMENT_WORKSPACE": value},
                run=runner(),
            )


def test_first_deployment_setting_never_relaxes_the_proof_of_a_deployed_application():
    receipt = owner.prove_normal_deployment(
        "production",
        "transilience-dev",
        "active",
        FIRST,
        run=FakeRunner(),
    )
    assert receipt["first_deployment"] is False and receipt["current_revision"] == SHA
    unreviewed = FakeRunner()
    unreviewed.reviewed = False
    duplicate = FakeRunner()
    duplicate.apps = [*duplicate.apps, {**duplicate.apps[0], "app_id": "ap-second"}]
    wrong = FakeRunner()
    wrong.wrong_identity = True
    for runner in (unreviewed, duplicate, wrong):
        with pytest.raises(owner.DeploymentProofError):
            owner.prove_normal_deployment(
                "production",
                "transilience-dev",
                "active",
                FIRST,
                run=runner,
            )
    with pytest.raises(owner.DeploymentProofError, match="database pin"):
        owner.prove_normal_deployment(
            "production",
            "transilience-dev",
            "active",
            {**FIRST, "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": ""},
            run=FakeRunner(),
        )


@pytest.mark.parametrize("case", ["not-reviewed", "wrong-history", "duplicate-version"])
def test_reviewed_runtime_revision_must_match_exact_current_history(case):
    runner = FakeRunner()
    if case == "not-reviewed":
        runner.reviewed = False
    elif case == "wrong-history":
        runner.history[0]["tag"] = "dn-a-" + "c" * 40
    else:
        runner.history *= 2
    with pytest.raises(owner.DeploymentProofError, match="not reviewed history"):
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=runner
        )


def test_metadata_timeout_is_fixed_and_never_retried():
    calls = []

    def timeout(*args, **kwargs):
        calls.append(args)
        raise TimeoutError(SECRET)

    with pytest.raises(owner.DeploymentProofError) as error:
        owner.prove_normal_deployment(
            "production", "transilience-dev", "active", VALUES, run=timeout
        )
    assert len(calls) == 1 and SECRET not in str(error.value)


def test_protected_workflows_have_no_destination_or_migration_dispatch_authority():
    assert not (ROOT / ".github/workflows/migrate-modal-workspace.yml").exists()
    for environment in ("production", "development"):
        text = (ROOT / f".github/workflows/deploy-modal-{environment}.yml").read_text()
        document = yaml.safe_load(text)
        dispatch = document.get("on", document.get(True))["workflow_dispatch"]["inputs"]
        assert set(dispatch) == {"expected_sha"}
        assert "DENALI_TRANSILIENCE_DEV_" not in text
        assert "DENALI_MIGRATION_" not in text
        settings = document["jobs"]["deploy"]["env"]
        assert settings["DENALI_DEPLOYMENT_WORKSPACE"] == "transilience-dev"
        assert settings["DENALI_FIRST_DEPLOYMENT_WORKSPACE"] == (
            "${{ vars.DENALI_FIRST_DEPLOYMENT_WORKSPACE || '' }}"
        )
        assert (
            "vars.DENALI_ACTIVE_DATABASE_FINGERPRINT"
            in settings["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"]
        )
        assert settings["DENALI_DEPLOYMENT_EXECUTION_MODE"] == (
            "active"
            if environment == "production"
            else "${{ vars.DENALI_DEVELOPMENT_EXECUTION_MODE || 'standby' }}"
        )
        assert document["concurrency"]["cancel-in-progress"] is False
