"""Offline ownership proof; no CLI, SDK, provider, or database is contacted."""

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
try:
    spec = importlib.util.spec_from_file_location(
        "modal_owner_under_test", ROOT / "scripts/prove_modal_deployment_owner.py",
    )
    assert spec and spec.loader
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
finally:
    sys.path.remove(str(ROOT / "scripts"))

SHA = "a" * 40
FINGERPRINT = "b" * 64
SECRET = "synthetic-sensitive-cli-metadata"
VALUES = {
    "GITHUB_ACTIONS": "true", "MODAL_TOKEN_ID": "ak-synthetic-source",
    "MODAL_TOKEN_SECRET": "as-synthetic-source",
    "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID": "ak-synthetic-destination",
    "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET": "as-synthetic-destination",
    "DENALI_ACTIVE_MODAL_WORKSPACE": "transilience",
    "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": FINGERPRINT,
}


class FakeRunner:
    def __init__(self, environment="production"):
        self.environment = environment
        self.calls = []
        self.graphs = {workspace: [] for workspace in owner.WORKSPACES}
        self.containers = []
        self.safety = {}
        self.history = [{"version": "v1", "tag": "denali-standby-" + SHA}]
        self.stats = [{"id": "fu-synthetic", "schedule": None, "running": 0, "backlog": 0}]
        self.reviewed = True
        self.wrong_identity = False
        self.add("transilience", "deployed", "active")

    def add(self, workspace, state, mode="standby"):
        target = owner.deployment_target(self.environment, workspace)
        info = {"app_id": "ap-" + workspace.replace("-", ""),
                "description": target["app"], "lifecycle": {"state": state, "version": 1},
                "functions": {"api": {"id": "fu-synthetic", "summary": {}}}, "servers": {}}
        self.graphs[workspace].append(info)
        self.safety[workspace] = {
            "protocol": 1, "identity": {"workspace": workspace,
                "environment": target["modal_environment"], "app": target["app"],
                "execution_mode": mode, "revision": SHA},
            "database_fingerprint": FINGERPRINT, "schema_preparation": False,
            "runtime_fences": True,
        }
        return info

    def __call__(self, command, **options):
        self.calls.append((command, options))
        if command[0] == "git":
            return subprocess.CompletedProcess(command, 0 if self.reviewed else 1, "", "")
        values = options["env"]
        if "--profile" in command:
            workspace = command[command.index("--profile") + 1]
            assert "MODAL_TOKEN_ID" not in values and "MODAL_TOKEN_SECRET" not in values
        else:
            workspace = "transilience-dev" if values.get("MODAL_TOKEN_ID") == (
                VALUES["DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID"]
            ) else "transilience"
        target = owner.deployment_target(self.environment, workspace)
        if command[1:3] == ["token", "info"]:
            identity = "ac-wrong" if self.wrong_identity else target["workspace_id"]
            text = f"Token: {SECRET}\nWorkspace: {workspace} ({identity})\n"
            return subprocess.CompletedProcess(command, 0, text, "")
        if command[0] == sys.executable:
            program = command[2]
            if program == owner.SAFETY_PROGRAM:
                value = self.safety[workspace]
            else:
                assert program == owner.STATS_PROGRAM
                value = self.stats
        elif command[1:3] == ["app", "list"]:
            value = self.graphs[workspace]
        elif command[1:3] == ["app", "info"]:
            value = next(info for info in self.graphs[workspace] if info["app_id"] == command[3])
        elif command[1:3] == ["container", "list"]:
            value = self.containers
        else:
            assert command[1:3] == ["app", "history"]
            value = self.history
        return subprocess.CompletedProcess(command, 0, json.dumps(value), "")


def test_strict_first_activation_proves_both_actual_workspaces_and_absent_opposite():
    runner = FakeRunner()
    result = owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)
    assert result["opposite_state"] == "retired" and result["opposite_app_count"] == 0
    assert all(command[1:3] == ["token", "info"] for command, _ in runner.calls[:2])
    assert [options["env"]["MODAL_TOKEN_ID"] for _, options in runner.calls[:2]] == [
        VALUES["MODAL_TOKEN_ID"], VALUES["DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID"],
    ]
    assert SECRET not in json.dumps(result)


def test_strict_retirement_checks_stopped_application_and_zero_remaining_containers():
    runner = FakeRunner()
    runner.add("transilience-dev", "stopped")
    assert owner.prove_opposite_retired(
        "production", "transilience", VALUES, run=runner,
    )["opposite_state"] == "retired"
    runner.containers = [{"container_id": "ta-synthetic"}]
    with pytest.raises(owner.DeploymentProofError, match="still has containers"):
        owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)


@pytest.mark.parametrize("field", ["running", "backlog"])
def test_stopped_app_must_also_have_no_surviving_function_inputs(field):
    runner = FakeRunner()
    runner.add("transilience-dev", "stopped")
    runner.stats[0][field] = 1
    with pytest.raises(owner.DeploymentProofError, match="scheduled or pending"):
        owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)


def test_stopped_app_does_not_need_historical_schedule_removal_after_retirement():
    runner = FakeRunner()
    runner.add("transilience-dev", "stopped")
    runner.stats[0]["schedule"] = "every minute"
    assert owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)[
        "opposite_state"
    ] == "retired"


def test_first_activation_never_accepts_even_verified_live_standby():
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    with pytest.raises(owner.DeploymentProofError, match="fully stopped"):
        owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)


def test_normal_current_owner_upgrade_accepts_only_verified_never_active_standby():
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    result = owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                         run=runner)
    assert result["opposite_state"] == "verified_never_active_standby"
    assert sum(command[0] == sys.executable and command[2] == owner.STATS_PROGRAM
               for command, _ in runner.calls) == 1


def test_initial_legacy_source_upgrade_with_no_opposite_does_not_need_new_runtime_function():
    runner = FakeRunner()
    runner.safety.clear()
    assert owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                         run=runner)["opposite_state"] == "retired"
    assert not any(command[0] == sys.executable for command, _ in runner.calls)


@pytest.mark.parametrize("mode", ["active", "draining"])
def test_normal_old_source_reactivation_cannot_override_protected_new_owner(mode):
    runner = FakeRunner()
    with pytest.raises(owner.DeploymentProofError, match="protected owner selector"):
        owner.prove_normal_deployment("production", "transilience", mode, {
            **VALUES, "DENALI_ACTIVE_MODAL_WORKSPACE": "transilience-dev",
        }, run=runner)
    assert not runner.calls


@pytest.mark.parametrize("name", ["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET",
                                  "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID",
                                  "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET"])
def test_missing_either_workspace_credential_never_falls_back_or_calls_modal(name):
    runner = FakeRunner()
    with pytest.raises(owner.DeploymentProofError, match="both workspace"):
        owner.prove_opposite_retired("production", "transilience", {**VALUES, name: ""},
                                     run=runner)
    assert not runner.calls


def test_actual_workspace_mismatch_fails_before_application_inspection_and_hides_cli_token():
    runner = FakeRunner()
    runner.wrong_identity = True
    with pytest.raises(owner.DeploymentProofError, match="actual workspace") as error:
        owner.prove_opposite_retired("production", "transilience", VALUES, run=runner)
    assert SECRET not in str(error.value)
    assert len(runner.calls) == 1


def test_local_named_profiles_ignore_ambient_credentials_for_both_owners():
    runner = FakeRunner()
    owner.prove_opposite_retired("production", "transilience", {
        **VALUES, "GITHUB_ACTIONS": "false", "MODAL_PROFILE": "unrelated",
    }, run=runner)
    assert [command[command.index("--profile") + 1] for command, _ in runner.calls[:2]] == [
        "transilience", "transilience-dev",
    ]


@pytest.mark.parametrize("history", [
    [{"version": "v1", "tag": ""}],
    [{"version": "v1", "tag": "denali-active-" + SHA}],
    [{"version": "v1", "tag": "denali-canary-" + SHA}],
    [{"version": "v2", "tag": "denali-standby-" + SHA}],
    [{"version": "v1", "tag": "denali-standby-" + "c" * 40}],
])
def test_standby_history_cannot_hide_unknown_prior_active_or_incomplete_versions(history):
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    runner.history = history
    with pytest.raises(owner.DeploymentProofError, match="standby"):
        owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                     run=runner)


def test_unreviewed_standby_revision_is_rejected():
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    runner.reviewed = False
    with pytest.raises(owner.DeploymentProofError, match="not reviewed"):
        owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                     run=runner)


@pytest.mark.parametrize("change", [
    {"schedule": "every minute"}, {"running": 1}, {"backlog": 1}, {"running": False},
])
def test_every_standby_function_must_have_no_schedule_running_input_or_backlog(change):
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    runner.stats[0].update(change)
    with pytest.raises(owner.DeploymentProofError, match="scheduled or pending"):
        owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                     run=runner)


@pytest.mark.parametrize("change", [
    {"schema_preparation": True}, {"runtime_fences": False},
    {"database_fingerprint": "c" * 64}, {"protocol": 2},
])
def test_standby_runtime_and_database_fences_must_match_protected_pin(change):
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    runner.safety["transilience-dev"].update(change)
    with pytest.raises(owner.DeploymentProofError, match="fence is unverified"):
        owner.prove_normal_deployment("production", "transilience", "active", VALUES,
                                     run=runner)


def test_canary_and_nonroutine_active_must_retire_the_old_owner():
    runner = FakeRunner()
    runner.add("transilience-dev", "deployed")
    runner.safety["transilience"]["identity"]["execution_mode"] = "canary"
    for mode in ("canary", "active"):
        with pytest.raises(owner.DeploymentProofError, match="fully stopped"):
            owner.prove_normal_deployment("production", "transilience", mode, VALUES, run=runner)


def test_standby_deployment_may_coexist_without_claiming_active_ownership():
    runner = FakeRunner()
    assert owner.prove_normal_deployment("production", "transilience-dev", "standby", {},
                                         run=runner)["active_upgrade"] is False
    assert not runner.calls


def test_metadata_timeout_is_sanitized_and_not_immediately_retried():
    calls = []

    def timeout(*arguments, **_kwargs):
        calls.append(arguments)
        raise TimeoutError(SECRET)

    with pytest.raises(owner.DeploymentProofError) as error:
        owner.prove_opposite_retired("production", "transilience", VALUES, run=timeout)
    assert len(calls) == 1 and SECRET not in str(error.value)


def test_workflows_serialize_with_handoff_and_keep_persistent_owner_database_pin():
    policy = json.loads((ROOT / "docs/platform/delivery-policy.json").read_text())
    assert "scripts/prove_modal_deployment_owner.py" in policy["watched_paths"]
    assert "tests/test_modal_deployment_owner.py" in policy["watched_paths"]
    for environment in ("production", "development"):
        document = yaml.safe_load((ROOT / ".github/workflows" / (
            f"deploy-modal-{environment}.yml"
        )).read_text())
        assert document["concurrency"] == {
            "group": "denali-modal-" + environment, "cancel-in-progress": False,
        }
        settings = document["jobs"]["deploy"]["env"]
        assert "vars.DENALI_ACTIVE_DATABASE_FINGERPRINT" in settings[
            "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"
        ]
        assert settings["DENALI_ACTIVE_MODAL_WORKSPACE"] == (
            "${{ vars.DENALI_ACTIVE_MODAL_WORKSPACE || 'transilience' }}"
        )
