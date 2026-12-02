"""The readiness operator cannot promote traffic or trust stale local proof."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "migration_operator", ROOT / "scripts" / "migrate_modal_workspace.py",
)
assert SPEC and SPEC.loader
operator = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = operator
SPEC.loader.exec_module(operator)
SHA = "a" * 40
FINGERPRINT = "b" * 64


def settings(tmp_path, environment="development", **overrides):
    return operator.Settings(
        environment, SHA, tmp_path / "state.json", **overrides,
    )


def snapshot(environment, workspace, mode, *, revision=SHA, fingerprint=FINGERPRINT):
    target = operator.deployment_target(environment, workspace)
    return {
        "version": 1, "sampled_at": "2026-12-02 12:00:00+00:00", "read_only": True,
        "database_fingerprint": fingerprint,
        "deployment": {"workspace": workspace, "environment": target["modal_environment"],
                       "app": target["app"], "execution_mode": mode, "revision": revision},
        "clerk_environment": environment,
        "schema_versions": ["029_github_collection_continuations.sql"],
        "tenant_count": 2, "tenant_mapping_sha256": "c" * 64,
        "clerk_verifier_sha256": "e" * 64, "provider_identity_sha256": "f" * 64,
        "connections": {"count": 2, "configuration_sha256": "d" * 64,
                        "provider_counts": {"aws": 1, "github": 1}},
        "evidence_counts": {"asset": 100},
        "jobs": {"validation": [], "collection": [], "imports": []},
        "resource_writes": [],
        "drain": {"ready": True, "blockers": [], "running": 0, "queued_non_github": 0},
    }


class Operations:
    def __init__(self, environment="development", *, cold_source=False, destination=False):
        self.environment = environment
        self.events, self.runs = [], []
        self.apps = {
            "transilience": {"app_id": "ap-Source",
                             "state": "stopped" if cold_source else "deployed",
                             "snapshot_available": not cold_source},
            "transilience-dev": {"app_id": "ap-Destination", "state": "deployed",
                                 "snapshot_available": True} if destination else None,
        }
        self.modes = {"transilience": "active", "transilience-dev": "standby"}
        self.revisions = {workspace: SHA for workspace in operator.WORKSPACES}
        self.fingerprints = {workspace: FINGERPRINT for workspace in operator.WORKSPACES}
        self.missing_credentials = False
        self.fail_restore = False
        self.drained_evidence_mismatch = False

    def verify_revision(self):
        self.events.append(("verify_revision",))

    def verify_profiles(self):
        self.events.append(("verify_profiles",))

    def prerequisites(self):
        self.events.append(("prerequisites",))
        if self.missing_credentials:
            raise operator.MigrationFailure("protected environment credential names missing: "
                                            "DENALI_MODAL_API_PROXY_KEY")

    def app(self, workspace, hint=None):
        self.events.append(("app", workspace, hint))
        return deepcopy(self.apps[workspace])

    def snapshot(self, workspace):
        self.events.append(("snapshot", workspace))
        assert self.apps[workspace] and self.apps[workspace]["state"] == "deployed"
        result = snapshot(
            self.environment, workspace, self.modes[workspace], revision=self.revisions[workspace],
            fingerprint=self.fingerprints[workspace],
        )
        if self.drained_evidence_mismatch and self.modes["transilience"] == "draining" and (
            workspace == "transilience-dev"
        ):
            result["evidence_counts"]["asset"] += 1
        return result

    def identity(self, workspace):
        return deepcopy(snapshot(self.environment, workspace, self.modes[workspace],
                                 revision=self.revisions[workspace])["deployment"])

    def database_identity(self, workspace):
        return {"database_fingerprint": self.fingerprints[workspace],
                "clerk_environment": self.environment, "deployment": self.identity(workspace)}

    def dispatch(
        self, workspace, mode, correlation, database_fingerprint, prepare_source_schema,
    ):
        self.events.append((
            "dispatch", workspace, mode, database_fingerprint, prepare_source_schema,
        ))
        failed = self.fail_restore and workspace == "transilience" and mode == "active"
        self.runs.append({
            "databaseId": len(self.runs) + 1, "displayTitle": f"migration {correlation}",
            "headSha": SHA, "status": "completed", "conclusion": "failure" if failed else "success",
        })
        if not failed:
            self.apps[workspace] = {
                "app_id": "ap-Source" if workspace == "transilience" else "ap-Destination",
                "state": "deployed", "snapshot_available": True,
            }
            self.modes[workspace] = mode
            self.revisions[workspace] = SHA

    def workflow_runs(self):
        return self.runs


def migration(tmp_path, operations, **overrides):
    return operator.Migration(
        settings(tmp_path, operations.environment, **overrides), operations,
        pause=lambda _seconds: pytest.fail("completed fake workflows must not poll"),
    )


@pytest.mark.parametrize("action", ["plan", "stage", "drain", "cutover", "rollback"])
def test_default_and_nonapply_commands_have_no_external_or_checkpoint_effects(
    monkeypatch, tmp_path, action, capsys,
):
    monkeypatch.setattr(
        operator.Runner, "run", lambda *_args, **_kwargs: pytest.fail("external call"),
    )
    state = tmp_path / "state.json"
    assert operator.main([
        action, "--environment", "development", "--expected-sha", SHA, "--state-file", str(state),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["effects"] is False
    assert not state.exists()


@pytest.mark.parametrize("action", ["cutover", "rollback"])
def test_readiness_release_blocks_traffic_actions_even_with_apply(
    monkeypatch, tmp_path, action, capsys,
):
    monkeypatch.setattr(
        operator.Runner, "run", lambda *_args, **_kwargs: pytest.fail("external call"),
    )
    assert operator.main([
        action, "--environment", "production", "--expected-sha", SHA,
        "--state-file", str(tmp_path / "state.json"), "--apply",
    ]) == 1
    assert "no effects performed" in capsys.readouterr().err


def test_cold_source_bootstraps_standby_before_baseline_and_pins_target_database(tmp_path):
    operations = Operations(cold_source=True)
    result = migration(tmp_path, operations).stage()
    dispatches = [event for event in operations.events if event[0] == "dispatch"]
    assert dispatches == [
        ("dispatch", "transilience", "standby", "", False),
        ("dispatch", "transilience", "standby", FINGERPRINT, True),
        ("dispatch", "transilience-dev", "standby", FINGERPRINT, False),
    ]
    first_snapshot = operations.events.index(("snapshot", "transilience"))
    assert first_snapshot > operations.events.index(dispatches[0])
    assert first_snapshot > operations.events.index(dispatches[1])
    assert result["source_mode"] == "standby" and result["migration_complete"] is False
    state = tmp_path / "state.json"
    assert state.stat().st_mode & 0o777 == 0o600
    assert json.loads(state.read_text())["phase"] == "destination_staged_standby"


def test_live_production_source_stays_active_and_no_destination_activation_is_possible(tmp_path):
    operations = Operations(environment="production")
    result = migration(tmp_path, operations).stage()
    assert operations.modes == {"transilience": "active", "transilience-dev": "standby"}
    assert [event for event in operations.events if event[0] == "dispatch"] == [
        ("dispatch", "transilience-dev", "standby", FINGERPRINT, False),
    ]
    assert result["migration_complete"] is False


def test_readiness_stage_never_bootstraps_a_cold_production_source_into_standby(tmp_path):
    operations = Operations(environment="production", cold_source=True)
    with pytest.raises(operator.MigrationFailure, match="restore it before readiness staging"):
        migration(tmp_path, operations).stage()
    assert not any(event[0] == "dispatch" for event in operations.events)
    assert not (tmp_path / "state.json").exists()


def test_missing_legacy_dev_proxy_does_not_fall_back_or_claim_a_baseline(tmp_path):
    operations = Operations(cold_source=True)
    operations.missing_credentials = True
    with pytest.raises(operator.MigrationFailure, match="DENALI_MODAL_API_PROXY_KEY"):
        migration(tmp_path, operations).stage()
    assert not any(event[0] in {"dispatch", "snapshot"} for event in operations.events)
    assert not (tmp_path / "state.json").exists()


def test_already_active_destination_blocks_before_source_preparation(tmp_path):
    operations = Operations(cold_source=True, destination=True)
    operations.modes["transilience-dev"] = "active"
    with pytest.raises(operator.MigrationFailure, match="identity or mode differs"):
        migration(tmp_path, operations).stage()
    assert not any(event[0] == "dispatch" for event in operations.events)


@pytest.mark.parametrize("different", ["database", "clerk", "connections"])
def test_fresh_source_and_destination_invariants_must_match(tmp_path, different):
    operations = Operations(destination=True)
    original = operations.snapshot

    def changed(workspace):
        result = original(workspace)
        if workspace == "transilience-dev":
            if different == "database":
                result["database_fingerprint"] = "e" * 64
            elif different == "clerk":
                result["clerk_environment"] = "production"
            else:
                result["connections"]["configuration_sha256"] = "f" * 64
        return result

    operations.snapshot = changed
    with pytest.raises(operator.MigrationFailure):
        migration(tmp_path, operations).stage()
    assert not any(event[0] == "dispatch" for event in operations.events)


def test_development_drain_rehearsal_restores_source_owner_without_promoting_target(tmp_path):
    operations = Operations(destination=True)
    result = migration(tmp_path, operations).drain_rehearsal()
    assert [event[1:3] for event in operations.events if event[0] == "dispatch"] == [
        ("transilience", "draining"), ("transilience", "active"),
    ]
    assert operations.modes == {"transilience": "active", "transilience-dev": "standby"}
    assert result["source_restored_active"] is True and result["migration_complete"] is False


def test_failed_drain_proof_still_restores_source(tmp_path):
    operations = Operations(destination=True)
    operations.drained_evidence_mismatch = True
    with pytest.raises(operator.MigrationFailure, match="evidence or jobs differ"):
        migration(tmp_path, operations).drain_rehearsal()
    assert operations.modes["transilience"] == "active"
    assert operations.modes["transilience-dev"] == "standby"


def test_failed_source_restoration_reports_exact_recorded_workflow_without_false_success(tmp_path):
    operations = Operations(destination=True)
    operations.fail_restore = True
    with pytest.raises(operator.MigrationFailure, match="restoration unconfirmed") as error:
        migration(tmp_path, operations).drain_rehearsal()
    saved = json.loads((tmp_path / "state.json").read_text())
    recovery = saved["workflows"]["transilience/active"]
    assert str(recovery["run_id"]) in str(error.value)
    assert recovery["correlation"] in str(error.value)
    assert saved["phase"] == "source_restoration_unconfirmed"
    assert operations.modes["transilience"] == "draining"


def test_production_drain_is_blocked_before_inspection_or_effects(tmp_path):
    operations = Operations(environment="production", destination=True)
    with pytest.raises(operator.MigrationFailure, match="production drain is blocked"):
        migration(tmp_path, operations).drain_rehearsal()
    assert operations.events == []


def test_local_checkpoint_cannot_assert_live_readiness_or_skip_reinspection(tmp_path):
    saved = {"version": 1, "environment": "development", "expected_sha": SHA,
             "scope": "readiness_only", "phase": "destination_staged_standby",
             "source_baseline": {"drain": {"ready": True}}}
    (tmp_path / "state.json").write_text(json.dumps(saved))
    operations = Operations(destination=True)
    operations.modes["transilience-dev"] = "active"
    with pytest.raises(operator.MigrationFailure, match="identity or mode differs"):
        migration(tmp_path, operations).stage()
    assert ("snapshot", "transilience-dev") in operations.events
    assert not any(event[0] == "dispatch" for event in operations.events)


def test_sdk_profile_selection_clears_ambient_tokens_and_bounds_metadata(monkeypatch, tmp_path):
    recorded = []
    for name in operator.PROFILE_OVERRIDES:
        monkeypatch.setenv(name, "synthetic-private-ambient-value")

    def run(command, **kwargs):
        recorded.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"ok":true}', stderr="private material")

    monkeypatch.setattr(operator.subprocess, "run", run)
    options = settings(tmp_path)
    runner = operator.Runner(options)
    runner.run([sys.executable, "-c", operator.SNAPSHOT_PROGRAM, "denali-dev", "denali-dev"],
               profile="transilience-dev")
    command, arguments = recorded[0]
    assert arguments["env"]["MODAL_PROFILE"] == "transilience-dev"
    assert all(name not in arguments["env"] for name in operator.PROFILE_OVERRIDES
               if name != "MODAL_PROFILE")
    assert 0 < arguments["timeout"] <= 25
    assert "synthetic-private-ambient-value" not in " ".join(command)


def test_metadata_timeout_is_sanitized_and_never_immediately_retried(monkeypatch, tmp_path):
    calls = []

    def timed_out(*args, **kwargs):
        calls.append(args)
        raise subprocess.TimeoutExpired("private-command", 25, output="private-token")

    monkeypatch.setattr(operator.subprocess, "run", timed_out)
    with pytest.raises(operator.MigrationFailure, match="inspect before retry") as error:
        operator.Runner(settings(tmp_path)).run(["modal", "metadata"], profile="transilience")
    assert len(calls) == 1
    assert "private" not in str(error.value)


def test_unsupported_snapshot_payload_is_never_persisted_or_reflected(tmp_path):
    value = snapshot("development", "transilience-dev", "standby")
    value["jobs"]["collection"] = [{"token": "private-provider-material"}]
    with pytest.raises(operator.MigrationFailure) as error:
        operator.checked_snapshot(value, settings(tmp_path), "transilience-dev", modes={"standby"})
    assert "private-provider-material" not in str(error.value)
    assert not (tmp_path / "state.json").exists()


def test_unconfirmed_dispatch_resumes_exact_correlation_without_another_dispatch(tmp_path):
    operations = Operations()
    first = migration(tmp_path, operations)
    original = operations.dispatch

    def unconfirmed(*args):
        original(*args)
        raise operator.MigrationFailure("operator command unconfirmed; inspect before retry")

    operations.dispatch = unconfirmed
    with pytest.raises(operator.MigrationFailure, match="unconfirmed"):
        first.deploy("transilience", "standby")
    operations.dispatch = lambda *_args: pytest.fail("unconfirmed dispatch must not be repeated")
    resumed = migration(tmp_path, operations)
    resumed.deploy("transilience", "standby")
    assert sum(event[0] == "dispatch" for event in operations.events) == 1


def test_target_dispatch_requires_database_pin_before_any_protected_workflow(tmp_path):
    operations = Operations()
    with pytest.raises(operator.MigrationFailure, match="fresh source database fingerprint"):
        migration(tmp_path, operations).deploy("transilience-dev", "standby")
    assert operations.events == []


def test_shared_connection_mutation_during_target_deploy_cannot_replace_original_baseline(tmp_path):
    operations = Operations()
    original_dispatch, original_snapshot = operations.dispatch, operations.snapshot
    changed = False

    def dispatch(*args):
        nonlocal changed
        original_dispatch(*args)
        if args[0] == "transilience-dev":
            changed = True

    def snapshot_after_change(workspace):
        result = original_snapshot(workspace)
        if changed:
            result["connections"]["configuration_sha256"] = "9" * 64
        return result

    operations.dispatch, operations.snapshot = dispatch, snapshot_after_change
    with pytest.raises(operator.MigrationFailure, match="metadata differ"):
        migration(tmp_path, operations).stage()
    saved = json.loads((tmp_path / "state.json").read_text())
    assert saved["source_baseline"]["connections"]["configuration_sha256"] == "d" * 64
    assert saved["phase"] != "destination_staged_standby"


def test_old_stopped_hint_never_overrides_one_fresh_deployed_alias(tmp_path):
    calls = []

    class Runner:
        def run(self, command, **_kwargs):
            calls.append(command)
            if "list" in command:
                return [
                    {"app_id": "ap-Live", "description": "denali-dev", "state": "deployed"},
                    *[{"app_id": f"ap-Old{index}", "description": "denali-dev", "state": "stopped"}
                      for index in range(4)],
                ]
            assert "ap-Live" in command and "ap-Old0" not in command
            return {"app_id": "ap-Live", "description": "denali-dev",
                    "lifecycle": {"state": "deployed"}, "functions": {}}

    app = operator.Operations(settings(tmp_path), Runner()).app("transilience", "ap-Old0")
    assert app["app_id"] == "ap-Live" and app["state"] == "deployed"
    assert len(calls) == 2


@pytest.mark.parametrize("reviewed", [True, False])
def test_reviewed_dev_promotion_merge_is_supported_without_force_or_reset(tmp_path, reviewed):
    responses = iter([
        SHA, "", {"object": {"sha": SHA}}, {"object": {"sha": "b" * 40}},
        {"status": "ahead"},
        [{"merge_commit_sha": SHA, "merged_at": "2026-12-02", "base": {"ref": "dev"}}]
        if reviewed else [],
    ])
    calls = []

    class Runner:
        def run(self, command, **_kwargs):
            calls.append(command)
            return next(responses)

    operations = operator.Operations(settings(tmp_path), Runner())
    if reviewed:
        operations.verify_revision()
    else:
        with pytest.raises(operator.MigrationFailure, match="reviewed dev promotion"):
            operations.verify_revision()
    assert any(f"compare/main...{SHA}" in " ".join(command) for command in calls)
    assert not any("force" in command or "reset" in command for command in calls)


def test_pending_drain_resolves_before_restoration_despite_source_still_appearing_active(tmp_path):
    operations = Operations(destination=True)
    original_dispatch = operations.dispatch
    waits = []

    def unconfirmed_drain(workspace, mode, correlation, fingerprint, prepare):
        if mode != "draining":
            assert ("draining_workflow_completed",) in operations.events
            return original_dispatch(workspace, mode, correlation, fingerprint, prepare)
        operations.events.append(("dispatch", workspace, mode, fingerprint, prepare))
        operations.runs.append({"databaseId": 1, "displayTitle": correlation, "headSha": SHA,
                                "status": "in_progress", "conclusion": None})
        raise operator.CommandUnconfirmed("operator command unconfirmed; inspect before retry")

    def workflow_runs():
        if operations.runs[0]["status"] != "completed":
            operations.events.append(("draining_workflow_completed",))
            operations.runs[0].update(status="completed", conclusion="success")
            operations.modes["transilience"] = "draining"
        return operations.runs

    operations.dispatch, operations.workflow_runs = unconfirmed_drain, workflow_runs
    run = operator.Migration(settings(tmp_path), operations, pause=waits.append)
    with pytest.raises(operator.CommandUnconfirmed):
        run.drain_rehearsal()
    assert waits == [30]
    assert operations.modes["transilience"] == "active"
    assert sum(event[:3] == ("dispatch", "transilience", "draining")
               for event in operations.events) == 1
    saved = json.loads((tmp_path / "state.json").read_text())
    assert saved["phase"] == "development_source_restored_active"


@pytest.mark.parametrize("seconds", [0, 59, 7201])
def test_overall_deadline_is_bounded(tmp_path, seconds):
    with pytest.raises(operator.MigrationFailure, match="two hours"):
        settings(tmp_path, deadline_seconds=seconds)
