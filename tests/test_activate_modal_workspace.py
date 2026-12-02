"""Offline transaction tests: no second owner, no canary writes, no unsafe rollback."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location(
    "activate_modal_workspace", SCRIPTS / "activate_modal_workspace.py"
)
module = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = module
SPEC.loader.exec_module(module)
SHA = "a" * 40
FP = "b" * 64
RUN = "11111111-1111-4111-8111-111111111111"


def settings(environment="development"):
    return module.Settings(environment, SHA, RUN, "muzaffar-ni")


def snapshot(workspace, mode, environment="development"):
    target = module.deployment_target(environment, workspace)
    return {
        "version": 1,
        "read_only": True,
        "database_fingerprint": FP,
        "schema_versions": ["029_github_collection_continuations.sql"],
        "tenant_count": 1,
        "tenant_mapping_sha256": "c" * 64,
        "connections": {"count": 6, "configuration_sha256": "d" * 64},
        "clerk_environment": environment,
        "clerk_verifier_sha256": "e" * 64,
        "provider_identity_sha256": "f" * 64,
        "evidence_counts": {"source_coverage": 678},
        "evidence_fingerprints": {"source_coverage": {"count": 678, "rows_sha256": "1" * 64}},
        "jobs": {
            "collection": [
                {
                    "id": RUN,
                    "state": "queued",
                    "collection_kind": "github_source",
                    "checkpoint_sha256": "2" * 64,
                    "available_at": "original",
                }
            ]
        },
        "resource_writes": [],
        "sampled_at": "original",
        "drain": {"ready": True, "blockers": [], "running": 0, "queued_non_github": 0},
        "deployment": {
            "workspace": workspace,
            "environment": target["modal_environment"],
            "app": target["app"],
            "execution_mode": mode,
            "revision": SHA,
        },
    }


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeOperations:
    def __init__(self, s, clock, *, source_mode="active"):
        self.s, self.clock = s, clock
        self.calls = []
        self.modes = {s.source: source_mode, s.destination: "standby"}
        self.pending_deployment = None
        self.hard_deadline = 10000
        self.submitted_active_workspace = None
        self.actor_accepts = True
        self.variables_value = {
            "DENALI_ACTIVE_MODAL_WORKSPACE": s.source,
            "DENALI_ACTIVE_DATABASE_FINGERPRINT": FP,
        }
        if s.environment == "development":
            self.variables_value["DENALI_DEVELOPMENT_EXECUTION_MODE"] = source_mode
        self.original = copy.deepcopy(self.variables_value)
        self.web_variables = [
            {"id": "env1", "key": "DENALI_MODAL_WORKSPACE", "value": s.source},
            {
                "id": "env2",
                "key": "MODAL_API_ORIGIN",
                "value": module.deployment_target(s.environment, s.source)["modal_origin"],
            },
        ]
        self.original_web = copy.deepcopy(self.web_variables)
        self.alias = "dpl_old"
        self.vercel = SimpleNamespace(
            preflight=lambda **kwargs: "dpl_old",
            confirm_route_authority=lambda _prior: self.calls.append("route-authority"),
            freeze_publication=self.freeze_policy,
            restore_publication_policy=self.restore_policy,
            freeze_attempted=False,
            assert_frozen=lambda: self.calls.append("assert-publication-frozen"),
            original_policy=None,
            original_team_policy=None,
            frozen_policy={"temporary": True},
            public_variables=lambda: copy.deepcopy(self.web_variables),
            restore_public_variables=self.restore_web,
            set_public_variables=self.set_web,
            stage=self.stage,
            health=self.health,
            publish=self.publish,
        )
        self.access = SimpleNamespace(standby=lambda *a: self.calls.append("never-active-proof"))
        self.fail_deploy_mode = None
        self.fail_publish = False
        self.shared_mutation = False
        self.evidence_mutation = False
        self.settle = True
        self.input_zero = True
        self.expired_items = []
        self.expiry_state = "expired"

    def freeze_policy(self):
        self.calls.append("freeze-publication")
        self.vercel.freeze_attempted = True

    def restore_policy(self):
        self.calls.append("restore-original-policy")
        self.vercel.freeze_attempted = False

    def branch_still_current(self):
        self.calls.append("branch-still-current")

    def set_phase_deadline(self, deadline):
        self.calls.append(("phase-deadline", deadline))

    def ensure_recovery_reserve(self):
        self.calls.append("recovery-reserve")

    def guard(self):
        self.calls.append("guard")

    def variables(self):
        return copy.deepcopy(self.variables_value)

    def write_variables(self, value):
        self.calls.append(("selectors", copy.deepcopy(value)))
        self.variables_value = copy.deepcopy(value)

    def app(self, workspace):
        self.calls.append(("app", workspace))
        return {"app_id": "ap_" + workspace}

    def snapshot(self, workspace, modes, *, frozen=False):
        self.calls.append(("snapshot", workspace, frozen))
        assert self.modes[workspace] in modes
        row = snapshot(workspace, self.modes[workspace], self.s.environment)
        if self.shared_mutation:
            row["connections"]["configuration_sha256"] = "9" * 64
        if (
            self.evidence_mutation
            and workspace == self.s.destination
            and self.modes[workspace] == "canary"
        ):
            row["evidence_fingerprints"]["source_coverage"]["rows_sha256"] = "8" * 64
        return row

    def provider_acceptance(self):
        self.calls.append("provider-read-acceptance")
        return {"scope": "bounded", "destination_regressions": 0}

    def evidence_budget_preflight(self, workspace, modes):
        self.calls.append("evidence-budget-preflight")
        return self.snapshot(workspace, modes)

    def deploy(self, workspace, mode, fingerprint, *, deadline):
        self.calls.append(("deploy", workspace, mode))
        assert fingerprint == FP
        self.clock.sleep(5)
        if mode in {"canary", "active"} and workspace == self.s.destination:
            assert self.modes[self.s.source] == "stopped"
        if mode == "active" and workspace == self.s.source:
            assert self.modes[self.s.destination] == "stopped"
        if mode == "active":
            self.submitted_active_workspace = workspace
        if mode == self.fail_deploy_mode:
            self.pending_deployment = (workspace, mode)
            self.modes[workspace] = mode
            raise module.UnconfirmedOperation("unconfirmed deployment")
        self.modes[workspace] = mode

    def settle_deployment(self):
        self.calls.append("settle")
        if self.settle:
            self.pending_deployment = None
        return self.settle

    def inputs_zero(self, workspace, **kwargs):
        self.calls.append(("inputs-zero", workspace))
        return self.input_zero, {}

    def expired_runtime_manifest(self, fingerprint):
        self.calls.append("expired-manifest-read")
        target = module.deployment_target(self.s.environment, self.s.source)
        return {"version": 1, "source": {
            "workspace": self.s.source, "environment": target["modal_environment"],
            "app": target["app"], "revision": SHA, "database_fingerprint": fingerprint,
        }, "items": copy.deepcopy(self.expired_items)}

    def expire_runtime_jobs(self, manifest):
        self.calls.append("expire-runtime-jobs")
        assert self.modes[self.s.source] == "draining"

    def reconcile_runtime_jobs(self, manifest):
        self.calls.append("reconcile-runtime-jobs")
        return {"version": 1, "source": manifest["source"], "state": self.expiry_state,
                "ids": [row["id"] for row in manifest["items"]]}

    def stop(self, workspace):
        self.calls.append(("stop", workspace))
        assert self.modes[workspace] in {"draining", "standby", "canary"}
        self.modes[workspace] = "stopped"

    def ingress(self, workspace, mode, *, web=False):
        self.calls.append(("ingress", workspace, mode, web))

    def receipt(self, **kwargs):
        return self.actor_accepts

    def checkpoint(self, phase, values):
        self.calls.append(("checkpoint", phase))

    def stage(self, *args, **kwargs):
        self.calls.append("prebuild")
        self.clock.sleep(60)
        return "dpl_new"

    def restore_web(self, values):
        self.calls.append("restore-web-vars")
        self.web_variables = copy.deepcopy(values)

    def set_web(self, workspace, baseline):
        self.calls.append("set-web-vars")
        for row in self.web_variables:
            row["value"] = (
                workspace
                if row["key"] == "DENALI_MODAL_WORKSPACE"
                else module.deployment_target(self.s.environment, workspace)["modal_origin"]
            )

    def health(self, *args):
        self.calls.append("web-health")

    def publish(self, identifier):
        self.calls.append(("publish", identifier))
        self.alias = identifier
        if self.fail_publish and identifier == "dpl_new":
            raise module.UnconfirmedOperation("ambiguous route publish")


def transaction(**kwargs):
    s = settings()
    clock = Clock()
    operations = FakeOperations(s, clock, **kwargs)
    handoff = module.Handoff(
        s, operations, clock=clock, wall_clock=lambda: 1000 + clock(), pause=clock.sleep
    )
    return handoff, operations, clock


def test_empty_expiry_manifest_never_invokes_a_mutation_or_reconciliation():
    h, o, _ = transaction()
    h.run()
    assert "expired-manifest-read" in o.calls
    assert "expire-runtime-jobs" not in o.calls
    assert "reconcile-runtime-jobs" not in o.calls


def test_runtime_expiry_only_follows_draining_and_zero_inputs_before_frozen_baseline():
    h, o, _ = transaction()
    o.expired_items = [{"id": RUN}]
    h.run()
    expiry = o.calls.index("expire-runtime-jobs")
    assert o.calls.index(("deploy", h.settings.source, "draining")) < expiry
    assert o.calls.index(("inputs-zero", h.settings.source)) < expiry
    assert expiry < o.calls.index("reconcile-runtime-jobs")
    assert expiry < o.calls.index(("snapshot", h.settings.source, True))
    assert o.calls.count("expire-runtime-jobs") == 1


def test_cold_standby_with_expired_jobs_is_rejected_before_any_drain():
    h, o, _ = transaction(source_mode="standby")
    o.expired_items = [{"id": RUN}]
    with pytest.raises(module.HandoffFailure, match="active original owner"):
        h.run()
    assert "expire-runtime-jobs" not in o.calls
    assert not any(call[0] == "deploy" for call in o.calls if isinstance(call, tuple))


def test_ambiguous_expiry_write_is_not_repeated_and_can_continue_after_readback():
    h, o, clock = transaction()
    o.expired_items = [{"id": RUN}]

    def ambiguous(_manifest):
        o.calls.append("expire-runtime-jobs")
        raise module.UnconfirmedOperation("acknowledgement was lost")

    o.expire_runtime_jobs = ambiguous
    h.run()
    assert o.calls.count("expire-runtime-jobs") == 1
    assert o.calls.count("reconcile-runtime-jobs") == 1
    assert clock() >= 25
    assert h.expiry_pending is False and h.expiry_settled is True


def test_non_applied_expiry_aborts_without_retry_or_target_activation():
    h, o, _ = transaction()
    o.expired_items = [{"id": RUN}]
    o.expiry_state = "unchanged"
    with pytest.raises(module.HandoffFailure, match="no write retry"):
        h.run()
    assert o.calls.count("expire-runtime-jobs") == 1
    assert ("deploy", h.settings.destination, "active") not in o.calls
    assert ("deploy", h.settings.source, "active") in o.calls


@pytest.mark.parametrize("during_recovery", [False, True])
def test_conflicting_expiry_never_reactivates_source_or_releases_publication_fence(during_recovery):
    h, o, _ = transaction()
    o.expired_items = [{"id": RUN}]
    o.expiry_state = "conflict"
    original = o.reconcile_runtime_jobs
    reads = 0

    def reconcile(manifest):
        nonlocal reads
        reads += 1
        if during_recovery and reads == 1:
            raise module.UnconfirmedOperation("initial read unavailable")
        return original(manifest)

    o.reconcile_runtime_jobs = reconcile
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert h.expiry_pending is True
    assert o.calls.count("expire-runtime-jobs") == 1
    assert ("deploy", h.settings.source, "active") not in o.calls
    assert ("checkpoint", "source_policy_retained_for_operator") in o.calls


def test_unresolved_expiry_execution_prevents_source_reactivation_and_retains_fence():
    h, o, _ = transaction()
    o.expired_items = [{"id": RUN}]

    def still_running(_manifest):
        o.calls.append("expire-runtime-jobs")
        o.input_zero = False
        raise module.UnconfirmedOperation("queued call may still execute")

    o.expire_runtime_jobs = still_running
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert o.calls.count("expire-runtime-jobs") == 1
    assert "reconcile-runtime-jobs" not in o.calls
    assert ("deploy", h.settings.source, "active") not in o.calls
    assert o.modes[h.settings.source] == "draining"
    assert ("checkpoint", "source_policy_retained_for_operator") in o.calls


def test_reconciliation_failure_prevents_reactivation_without_repeating_write():
    h, o, _ = transaction()
    o.expired_items = [{"id": RUN}]

    def unavailable(_manifest):
        o.calls.append("reconcile-runtime-jobs")
        raise module.UnconfirmedOperation("read unavailable")

    o.reconcile_runtime_jobs = unavailable
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert o.calls.count("expire-runtime-jobs") == 1
    assert ("deploy", h.settings.source, "active") not in o.calls


def test_private_maintenance_transport_has_fixed_source_functions_and_validates_receipts():
    o = module.Operations(settings(), values={
        "DENALI_MIGRATION_VERCEL_TOKEN": "synthetic",
        "DENALI_MIGRATION_VERCEL_PROJECT_ID": "prj_synthetic",
        "DENALI_MIGRATION_VERCEL_TEAM_ID": "team_synthetic",
    })
    expected_pin = o.runtime_maintenance_pin(FP)
    calls = []
    result = {"version": 1, "source": expected_pin, "items": []}

    def call(workspace, arguments, **kwargs):
        calls.append((workspace, arguments, kwargs))
        return copy.deepcopy(result)

    o.access.call = call
    assert o.expired_runtime_manifest(FP) == result
    assert calls[0][0] == o.settings.source
    assert calls[0][1][3] == "migration_expired_runtime_manifest"
    assert json.loads(calls[0][1][4]) == expected_pin
    assert calls[0][2] == {"python": True}
    with pytest.raises(module.HandoffFailure, match="unsupported private"):
        o.runtime_maintenance_call("arbitrary", expected_pin)
    result["source"]["workspace"] = o.settings.destination
    with pytest.raises(module.HandoffFailure, match="manifest is invalid"):
        o.expired_runtime_manifest(FP)


def test_success_preserves_checkpoint_and_activates_only_after_receipt_and_old_stop():
    h, o, _ = transaction()
    assert h.run() == {"status": "migrated", "workspace": "transilience-dev"}
    assert o.calls.index(("stop", "transilience")) < o.calls.index(
        ("deploy", "transilience-dev", "canary")
    )
    assert o.calls.index(("publish", "dpl_new")) < o.calls.index(
        ("deploy", "transilience-dev", "active")
    )
    assert o.variables_value["DENALI_ACTIVE_DATABASE_FINGERPRINT"] == FP
    assert o.variables_value["DENALI_ACTIVE_MODAL_WORKSPACE"] == "transilience-dev"
    assert o.variables_value["DENALI_DEVELOPMENT_EXECUTION_MODE"] == "active"
    assert h.frozen["jobs"]["collection"][0]["available_at"] == "original"
    assert not any(
        call[0] == "stop" and call[1] == "transilience-dev"
        for call in o.calls
        if isinstance(call, tuple)
    )


def test_cold_development_standby_is_stopped_without_starting_source_crons():
    h, o, _ = transaction(source_mode="standby")
    h.run()
    assert ("deploy", "transilience", "draining") not in o.calls
    assert ("stop", "transilience") in o.calls
    assert ("deploy", "transilience", "active") not in o.calls


def test_no_receipt_rolls_back_under_canary_and_restores_original_selectors():
    h, o, c = transaction()
    o.actor_accepts = False
    with pytest.raises(module.HandoffFailure, match="deadline"):
        h.run()
    assert o.modes == {"transilience": "active", "transilience-dev": "stopped"}
    assert o.alias == "dpl_old" and o.variables_value == o.original
    assert o.web_variables == o.original_web
    assert ("deploy", "transilience-dev", "active") not in o.calls
    assert o.calls.index(("stop", "transilience-dev")) < o.calls.index(
        ("deploy", "transilience", "active")
    )
    assert c.now < 600 + 60  # build precedes maintenance


def test_ambiguous_route_publication_is_restored_without_resubmitting_collection():
    h, o, _ = transaction()
    o.fail_publish = True
    with pytest.raises(module.UnconfirmedOperation):
        h.run()
    assert o.alias == "dpl_old"
    assert o.modes["transilience"] == "active"
    assert o.calls.count(("publish", "dpl_new")) == 1


def test_target_active_attempt_never_triggers_unsafe_stop_or_automatic_reverse_handoff():
    h, o, _ = transaction()
    o.fail_deploy_mode = "active"
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert o.modes["transilience-dev"] == "active"
    assert ("stop", "transilience-dev") not in o.calls
    assert ("deploy", "transilience", "active") not in o.calls
    assert ("checkpoint", "recovery_requires_operator") in o.calls


def test_failed_drain_is_settled_before_any_recovery_deployment():
    h, o, c = transaction()
    o.fail_deploy_mode = "draining"
    with pytest.raises(module.UnconfirmedOperation):
        h.run()
    assert o.calls.index("settle") < o.calls.index(("deploy", "transilience", "active"))
    assert c.now >= 25


def test_unresolved_draining_deploy_cannot_arrive_after_a_falsely_successful_restore():
    h, o, _ = transaction()
    o.fail_deploy_mode = "draining"
    o.settle = False
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert ("deploy", "transilience", "active") not in o.calls
    assert ("checkpoint", "original_owner_restored") not in o.calls


def test_staging_compares_both_later_views_to_original_before_any_drain():
    h, o, _ = transaction()
    original_stage = o.stage

    def mutation(*args, **kwargs):
        result = original_stage(*args, **kwargs)
        o.shared_mutation = True
        return result

    o.vercel.stage = mutation
    with pytest.raises(module.HandoffFailure, match="retained evidence changed"):
        h.run()
    assert not any(call[0] in {"deploy", "stop"} for call in o.calls if isinstance(call, tuple))


def test_same_count_evidence_mutation_fails_before_target_activation():
    h, o, _ = transaction()
    o.evidence_mutation = True
    with pytest.raises(module.HandoffFailure, match="retained evidence changed"):
        h.run()
    assert ("deploy", "transilience-dev", "active") not in o.calls
    assert o.modes["transilience"] == "active"


def receipt(s, **kwargs):
    return {
        "context": s.receipt_context,
        "state": "success",
        "sha": SHA,
        "url": f"https://api.github.com/repos/{module.REPOSITORY}/statuses/{SHA}",
        "creator": {"login": s.actor},
        "created_at": "2026-12-02T12:00:00Z",
        **kwargs,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"sha": "9" * 40},
        {"context": "denali-migration/other-run"},
        {"creator": {"login": "github-actions[bot]"}},
        {"state": "pending"},
        {"created_at": "2026-12-01T12:00:00Z"},
    ],
)
def test_receipt_is_bound_to_actual_person_sha_uuid_and_current_canary(change):
    s = settings()
    not_before = datetime(2026, 12, 2, 11, 59, tzinfo=UTC).timestamp()
    assert not module.receipt_accepted([receipt(s, **change)], s, not_before=not_before)
    assert module.receipt_accepted([receipt(s)], s, not_before=not_before)


def test_readonly_api_timeout_and_exception_bodies_cannot_disclose_bearer_or_payload():
    class Opener:
        def open(self, request, *, timeout):
            assert timeout == 25
            assert request.headers["Authorization"] == "Bearer TOP-SECRET"
            raise RuntimeError("TOP-SECRET raw-source private-db")

    with pytest.raises(module.UnconfirmedOperation) as error:
        module.bounded_json("https://api.vercel.com/v1/test", token="TOP-SECRET", opener=Opener())
    assert str(error.value) == "bounded service operation is unconfirmed"


def test_plan_has_no_effects_and_does_not_require_credentials(monkeypatch, capsys):
    monkeypatch.setattr(module, "Operations", lambda *a: pytest.fail("effects during plan"))
    assert (
        module.main(
            ["--environment", "development", "--expected-sha", SHA, "--migration-run-id", RUN]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["scope"] == "plan_only"


def vercel_client(*, expires=None, kind="access-token"):
    s = settings("production")
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs))
        if "/tokens/current" in url:
            return {
                "token": {
                    "kind": kind,
                    "expiresAt": expires,
                    "scopes": [{"type": "team", "teamId": "team_fixed"}],
                }
            }
        if "/v9/projects/" in url:
            return {
                "id": "prj_fixed",
                "accountId": "team_fixed",
                "name": "denali",
                "link": {"type": "github", "org": "transilienceai", "repo": "denali"},
                "targets": {"production": {"id": "dpl_old"}},
            }
        if "/aliases/" in url:
            return {"projectId": "prj_fixed", "teamId": "team_fixed", "deploymentId": "dpl_old"}
        pytest.fail("unexpected request")

    values = {
        "DENALI_MIGRATION_VERCEL_TOKEN": "VERCEL-SECRET",
        "DENALI_MIGRATION_VERCEL_PROJECT_ID": "prj_fixed",
        "DENALI_MIGRATION_VERCEL_TEAM_ID": "team_fixed",
    }
    return module.Vercel(s, values, request=request), calls


def test_short_lived_vercel_authority_fails_before_build_or_route_mutation():
    v, calls = vercel_client(expires=1000)
    with pytest.raises(module.HandoffFailure, match="expires"):
        v.preflight(minimum_valid_until=3600)
    assert len(calls) == 1 and calls[0][1]["method"] == "GET"


def test_dedicated_vercel_token_and_fixed_team_project_are_verified():
    v, calls = vercel_client()
    assert v.preflight(minimum_valid_until=3600) == "dpl_old"
    assert all("token=" not in url for url, _ in calls)
    assert all(kwargs["token"] == "VERCEL-SECRET" for _, kwargs in calls)
    assert "VERCEL-SECRET" not in repr([url for url, _ in calls])


def test_non_workflow_cannot_apply_even_with_credentials():
    s = settings()
    v = {
        "DENALI_MIGRATION_VERCEL_TOKEN": "private",
        "DENALI_MIGRATION_VERCEL_PROJECT_ID": "prj_fixed",
        "DENALI_MIGRATION_VERCEL_TEAM_ID": "team_fixed",
    }
    operation = module.Operations(s, values=v, request=lambda *a, **k: pytest.fail("network"))
    with pytest.raises(module.HandoffFailure, match="protected handoff workflow"):
        operation.guard()


def test_workflow_shares_normal_release_lock_and_cannot_cancel_recovery():
    text = (SCRIPTS.parent / ".github/workflows/migrate-modal-workspace.yml").read_text()
    assert "group: denali-modal-${{ inputs.environment }}" in text
    assert "cancel-in-progress: false" in text
    assert "DENALI_MIGRATION_VERCEL_TOKEN: ${{ secrets." in text
    assert "DENALI_MIGRATION_GITHUB_TOKEN: ${{ secrets." in text
    assert "vercel --token" not in text
    assert "--apply" in text and "fetch-depth: 0" in text


def test_vercel_staging_uses_exact_git_source_without_local_files_secrets_or_alias_assignment():
    v, _ = vercel_client()
    v.project = {"name": "denali"}
    calls = []

    def api(path, *, method="GET", payload=None, **kwargs):
        calls.append((path, method, copy.deepcopy(payload)))
        if path.startswith("/v4/aliases/"):
            return {"projectId": "prj_fixed", "teamId": "team_fixed", "deploymentId": "dpl_old"}
        if path == "/v13/deployments?forceNew=1":
            return {"id": "dpl_new"}
        if path.startswith("/v13/deployments/dpl_new"):
            return {
                "id": "dpl_new",
                "projectId": "prj_fixed",
                "readyState": "READY",
                "autoAssignCustomDomains": False,
                "readySubstate": "STAGED",
                "url": "denali-test.vercel.app",
                "gitSource": {"sha": SHA},
                "meta": {"denaliMigration": RUN, "denaliWorkspace": "transilience-dev"},
            }
        pytest.fail(path)

    v.api = api
    v.health = lambda *args: None
    assert v.stage("transilience-dev", deadline=100, clock=lambda: 0) == "dpl_new"
    payload = next(row[2] for row in calls if row[1] == "POST")
    assert payload["gitSource"]["sha"] == SHA and payload["gitSource"]["ref"] == "main"
    assert payload["autoAssignCustomDomains"] is False
    assert payload["target"] == "production"
    assert "files" not in payload
    assert set(payload["env"]) == {"DENALI_MODAL_WORKSPACE", "MODAL_API_ORIGIN"}
    assert payload["build"]["env"] == payload["env"]
    assert "VERCEL-SECRET" not in json.dumps(payload)


def test_public_routing_updates_cannot_broaden_preview_or_custom_environment_scopes():
    v, _ = vercel_client()
    v.project = {"name": "denali"}
    calls = []
    records = [
        {
            "id": "env1",
            "key": "DENALI_MODAL_WORKSPACE",
            "value": "transilience",
            "type": "plain",
            "target": ["production"],
        },
        {
            "id": "env2",
            "key": "MODAL_API_ORIGIN",
            "value": "old",
            "type": "plain",
            "target": ["production"],
        },
        {
            "id": "private",
            "key": "DENALI_MODAL_API_PROXY_SECRET",
            "value": "NEVER-RETURN",
            "type": "sensitive",
            "target": ["production"],
        },
    ]

    def api(path, *, method="GET", payload=None):
        calls.append((path, method, payload))
        if method == "PATCH":
            record = next(row for row in records if path.endswith(row["id"]))
            record["value"] = payload["value"]
            return {}
        return {"envs": copy.deepcopy(records)}

    v.api = api
    baseline = v.public_variables()
    assert "NEVER-RETURN" not in repr(baseline)
    v.set_public_variables("transilience-dev", baseline)
    patches = [row for row in calls if row[1] == "PATCH"]
    assert len(patches) == 2
    assert all(set(payload) == {"value", "type"} for _, _, payload in patches)
    assert all("/private" not in path for path, _, _ in patches)
    assert all(
        "target" not in payload and "customEnvironmentIds" not in payload
        for _, _, payload in patches
    )


def test_runtime_graph_mapping_pins_identity_and_preserves_flags_without_secret_arguments():
    s = settings()
    values = {
        "GITHUB_ACTIONS": "true",
        "MODAL_TOKEN_ID": "old-id",
        "MODAL_TOKEN_SECRET": "old-secret",
        "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID": "new-id",
        "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET": "new-secret",
        "DENALI_MIGRATION_VERCEL_TOKEN": "web-secret",
        "DENALI_MIGRATION_VERCEL_PROJECT_ID": "prj_fixed",
        "DENALI_MIGRATION_VERCEL_TEAM_ID": "team_fixed",
        "DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED": "true",
        "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS": "approved-pins",
    }
    o = module.Operations(s, values=values)
    result = o.runtime_values(s.destination, "canary", FP)
    assert result["MODAL_TOKEN_ID"] == "new-id" and result["MODAL_TOKEN_SECRET"] == "new-secret"
    assert result["DENALI_DEPLOYMENT_EXECUTION_MODE"] == "canary"
    assert result["DENALI_DEPLOYMENT_ENVIRONMENT"] == "denali-dev"
    assert result["DENALI_DEPLOYMENT_DATABASE_FINGERPRINT"] == FP
    assert result["DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA"] == "false"
    assert result["DENALI_MODAL_SECRET_NAME"] == "denali-dev"
    assert result["DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS"] == "approved-pins"
    assert result["DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN"].startswith(
        "https://transilience-transilience-platform-dev"
    )


def test_documented_github_status_shape_has_no_sha_field_but_is_bound_by_exact_status_url():
    s = settings()
    value = receipt(s)
    value.pop("sha")
    assert module.receipt_accepted([value], s, not_before=0)
    value["url"] = value["url"].replace(SHA, "f" * 40)
    assert not module.receipt_accepted([value], s, not_before=0)


def test_provider_regression_blocks_before_any_drain_or_stop():
    h, o, _ = transaction()

    def failed():
        raise module.HandoffFailure("new standby provider read regression")

    o.provider_acceptance = failed
    with pytest.raises(module.HandoffFailure, match="provider read regression"):
        h.run()
    assert not any(row[0] in {"deploy", "stop"} for row in o.calls if isinstance(row, tuple))


def test_branch_advance_before_final_commit_restores_canary_without_starting_target_jobs():
    h, o, _ = transaction()
    calls = []

    def drift():
        calls.append(1)
        if len(calls) == 2:
            raise module.HandoffFailure("branch advanced")

    o.branch_still_current = drift
    with pytest.raises(module.HandoffFailure, match="branch advanced"):
        h.run()
    assert ("deploy", "transilience-dev", "active") not in o.calls
    assert o.modes["transilience"] == "active"
    assert o.alias == "dpl_old"


def test_provider_gate_reports_preexisting_failures_and_independent_operator_regression():
    operation = object.__new__(module.Operations)
    operation.settings = settings()
    operation.provider_probe_manifest = lambda _workspace: [{"id": RUN, "provider": "aws"}]
    checkpoints = []
    operation.checkpoint = lambda phase, value: checkpoints.append((phase, value))

    def probe(workspace, identifier=None, **kwargs):
        # Existing customer's AWS failure remains separate from operator federation.
        state = "failed" if identifier == RUN else "passed"
        if identifier == "operator:gcp_native" and workspace == "transilience-dev" and not kwargs:
            state = "failed"
        return {"state": state, "stage": "credential", "counts": {state: 1}}

    operation.provider_probe = probe
    with pytest.raises(module.HandoffFailure, match="regression"):
        operation.provider_acceptance()
    receipt = checkpoints[-1][1]["provider_probes"]
    assert receipt["source_preexisting_nonpassing"] == 1
    assert receipt["destination_regressions"] == 1
    assert receipt["results"][-1]["id"] == RUN


def test_later_checkpoint_retains_original_full_evidence_and_cannot_replace_it(tmp_path):
    operation = object.__new__(module.Operations)
    operation.settings = settings()
    operation.values = {"RUNNER_TEMP": str(tmp_path)}
    operation.evidence_state = {}
    original = snapshot("transilience", "active")
    operation.checkpoint("preflight", {"original": original})
    operation.checkpoint("awaiting_read_only_ui_acceptance", {"quiescent": original})
    stored = json.loads((tmp_path / f"denali-handoff-{RUN}.json").read_text())
    assert stored["original"] == original and stored["quiescent"] == original
    changed = copy.deepcopy(original)
    changed["connections"]["count"] = 7
    with pytest.raises(module.HandoffFailure, match="cannot be replaced"):
        operation.checkpoint("later", {"original": changed})


def test_source_creation_freeze_only_narrows_selected_environment_and_preserves_siblings():
    original = {
        "gitSources": [
            {
                "enabled": True,
                "environments": [{"type": "system", "target": "production"}],
                "sources": [{"provider": "github", "org": "transilienceai", "repo": "denali"}],
            }
        ],
        "deploymentSources": [
            {
                "enabled": True,
                "environments": [
                    {"type": "system", "target": "production"},
                    {"type": "system", "target": "preview"},
                ],
                "sources": ["git", "cli", "rest-api"],
            }
        ],
    }
    before = copy.deepcopy(original)
    frozen = module.frozen_source_policy(original, [{"type": "system", "target": "production"}])
    assert original == before and frozen["gitSources"] == original["gitSources"]
    preview = next(
        rule
        for rule in frozen["deploymentSources"]
        if rule["environments"] == [{"type": "system", "target": "preview"}]
    )
    prod = next(
        rule
        for rule in frozen["deploymentSources"]
        if rule["environments"] == [{"type": "system", "target": "production"}]
    )
    assert preview["sources"] == ["git", "cli", "rest-api"]
    assert prod["sources"] == ["cli", "rest-api"]


def test_source_freeze_cannot_weaken_an_existing_git_only_policy_to_enable_manual_deploys():
    original = {
        "deploymentSources": [
            {
                "enabled": True,
                "environments": [{"type": "system", "target": "production"}],
                "sources": ["git"],
            }
        ]
    }
    with pytest.raises(module.HandoffFailure, match="does not permit"):
        module.frozen_source_policy(original, [{"type": "system", "target": "production"}])


def test_pending_build_cancellation_never_cancels_ready_or_other_project_deployments():
    v, _ = vercel_client()
    v.project = {"name": "denali"}
    v.alias = lambda: "dpl_old"
    v.detail = lambda identifier: {
        "id": identifier,
        "projectId": "prj_fixed",
        "source": "git",
        "target": "production",
        "readyState": "READY",
        "readySubstate": "STAGED",
    }
    v.api = lambda *a, **k: {"deployments": [{"uid": "dpl_pending"}], "pagination": {"next": None}}
    with pytest.raises(module.HandoffFailure, match="cannot cancel"):
        v.pending_git_builds()


def test_none_alias_job_does_not_alone_prove_our_publication_completed():
    v, _ = vercel_client()
    v.pending_publication = "dpl_new"
    v.alias = lambda: "dpl_new"
    v.detail = lambda _id: {
        "id": "dpl_new",
        "projectId": "prj_fixed",
        "readyState": "READY",
        "aliasAssigned": True,
        "readySubstate": "STAGED",
    }
    v.api = lambda *a, **k: {"lastAliasRequest": None, "targets": {"production": {"id": "dpl_new"}}}
    assert not v.publication_settled()
    v.detail = lambda _id: {
        "id": "dpl_new",
        "projectId": "prj_fixed",
        "readyState": "READY",
        "aliasAssigned": True,
        "readySubstate": "PROMOTED",
    }
    assert v.publication_settled()


def test_actual_active_submission_marker_is_not_set_for_pre_submission_refusal():
    h, o, _ = transaction()
    original = o.deploy

    def refused(workspace, mode, fingerprint, *, deadline):
        if workspace == h.settings.destination and mode == "active":
            raise module.HandoffFailure("insufficient reserved time before submit")
        return original(workspace, mode, fingerprint, deadline=deadline)

    o.deploy = refused
    with pytest.raises(module.HandoffFailure, match="before submit"):
        h.run()
    assert o.modes == {"transilience": "active", "transilience-dev": "stopped"}
    assert o.alias == "dpl_old" and not h.target_active_attempted


def test_metadata_calls_receive_remaining_phase_budget_and_stop_before_another_operation():
    clock = Clock()
    values = {
        "DENALI_MIGRATION_VERCEL_TOKEN": "private",
        "DENALI_MIGRATION_VERCEL_PROJECT_ID": "prj_fixed",
        "DENALI_MIGRATION_VERCEL_TEAM_ID": "team_fixed",
    }
    seen = []

    def run(command, **kwargs):
        seen.append(kwargs["timeout"])
        clock.sleep(kwargs["timeout"])
        return SimpleNamespace(returncode=0, stdout="{}")

    operation = module.Operations(
        settings(), values=values, run=run, clock=clock, pause=clock.sleep
    )
    operation.set_phase_deadline(30)
    operation.budgeted_run(["metadata"], timeout=25)
    operation.budgeted_run(["metadata"], timeout=25)
    with pytest.raises(module.HandoffFailure, match="phase deadline"):
        operation.budgeted_run(["metadata"], timeout=25)
    assert seen == [25, 5]


def test_http_outer_subprocess_deadline_covers_dns_and_keeps_secrets_out_of_argv(monkeypatch):
    def run(command, **kwargs):
        assert "PRIVATE-TOKEN" not in repr(command)
        assert kwargs["timeout"] == 3
        assert json.loads(kwargs["input"])["token"] == "PRIVATE-TOKEN"
        raise subprocess.TimeoutExpired(command, 3, output="PRIVATE-RESPONSE")

    monkeypatch.setattr(module.subprocess, "run", run)
    with pytest.raises(module.UnconfirmedOperation) as error:
        module.bounded_json("https://api.vercel.com/v1/test", token="PRIVATE-TOKEN", timeout=3)
    assert "PRIVATE" not in str(error.value)


def test_temporary_source_policy_null_is_proven_restorable_then_restored_exactly():
    v, _ = vercel_client()
    v.project = {"name": "denali"}
    state = {"policy": None}
    writes = []

    def api(path, *, method="GET", payload=None, **kwargs):
        if path.startswith("/v2/teams/"):
            return {"id": "team_fixed", "deploymentPolicy": None}
        if path.startswith("/v7/deployments"):
            return {"deployments": [], "pagination": {"next": None}}
        if method == "PATCH":
            assert path == "/v9/projects/prj_fixed"
            writes.append(copy.deepcopy(payload))
            state["policy"] = copy.deepcopy(payload["deploymentPolicy"])
            return {}
        return {
            "id": "prj_fixed",
            "deploymentPolicy": copy.deepcopy(state["policy"]),
            "lastAliasRequest": None,
        }

    v.api = api
    v.pause = lambda _seconds: None
    v.freeze_publication()
    assert v.freeze_attempted and state["policy"]["deploymentSources"][0]["enabled"] is True
    assert "git" not in state["policy"]["deploymentSources"][0]["sources"]
    v.restore_publication_policy()
    assert state["policy"] is None and not v.freeze_attempted
    assert writes[0] == {"deploymentPolicy": None} and writes[-1] == writes[0]


def test_policy_restore_runs_after_preflight_failure_before_any_app_mutation():
    h, o, _ = transaction()
    o.provider_acceptance = lambda: (_ for _ in ()).throw(
        module.HandoffFailure("provider regression")
    )
    with pytest.raises(module.HandoffFailure, match="provider regression"):
        h.run()
    assert "restore-original-policy" in o.calls
    assert not o.vercel.freeze_attempted
    assert not any(row[0] in {"deploy", "stop"} for row in o.calls if isinstance(row, tuple))


def test_policy_restore_runs_after_success_and_after_unconfirmed_active_submission():
    h, o, _ = transaction()
    h.run()
    assert "restore-original-policy" in o.calls
    h, o, _ = transaction()
    o.fail_deploy_mode = "active"
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert "restore-original-policy" not in o.calls
    assert o.vercel.freeze_attempted
    assert ("checkpoint", "source_policy_retained_for_operator") in o.calls


def test_source_stop_has_explicit_noninteractive_confirmation_for_exact_verified_app(monkeypatch):
    s = settings()
    operation = object.__new__(module.Operations)
    operation.settings = s
    operation.values = {}
    operation.app = lambda workspace: {"app_id": "ap_verified"}
    operation.access = SimpleNamespace(credentials=lambda workspace: {})
    calls = []
    operation.command = lambda command, **kwargs: calls.append(command)
    operation.budgeted_run = lambda *a, **k: pytest.fail("proof stub should intercept")
    monkeypatch.setattr(module, "prove_opposite_retired", lambda *a, **k: {})
    operation.stop(s.source)
    assert calls == [["modal", "app", "stop", "ap_verified", "--env", "denali-dev", "--yes"]]


def test_inherited_team_policy_cannot_be_broadened_by_a_project_null_override():
    scope = {"type": "system", "target": "production"}
    team = {"deploymentSources": [{"enabled": True, "environments": [scope], "sources": ["git"]}]}
    with pytest.raises(module.HandoffFailure, match="does not permit"):
        module.frozen_source_policy(None, [scope], team_policy=team)
    team["deploymentSources"][0]["sources"] = ["git", "cli", "rest-api"]
    result = module.frozen_source_policy(None, [scope], team_policy=team)
    assert result["deploymentSources"][0]["sources"] == ["cli", "rest-api"]
    assert "deploy-hook" not in result["deploymentSources"][0]["sources"]


def test_uncovered_project_scope_uses_team_allowance_without_clearing_project_siblings():
    prod = {"type": "system", "target": "production"}
    preview = {"type": "system", "target": "preview"}
    original = {
        "deploymentSources": [{"enabled": True, "environments": [preview], "sources": ["git"]}]
    }
    team = {
        "deploymentSources": [
            {"enabled": True, "environments": [prod], "sources": ["git", "cli", "rest-api"]}
        ]
    }
    frozen = module.frozen_source_policy(original, [prod], team_policy=team)
    assert frozen["deploymentSources"][0] == original["deploymentSources"][0]
    assert frozen["deploymentSources"][1]["sources"] == ["cli", "rest-api"]


def test_unresolved_deployment_retains_narrow_fence_until_operator_proves_owner():
    h, o, _ = transaction()
    o.fail_deploy_mode = "draining"
    o.settle = False
    with pytest.raises(module.HandoffFailure, match="recovery unconfirmed"):
        h.run()
    assert o.vercel.freeze_attempted
    assert "restore-original-policy" not in o.calls
    assert ("checkpoint", "source_policy_retained_for_operator") in o.calls


@pytest.mark.parametrize("mode,code", [("active", "a"), ("standby", "s"),
                                      ("draining", "d"), ("canary", "c")])
def test_real_handoff_dispatch_uses_compact_complete_sha_tag(monkeypatch, mode, code):
    operation = object.__new__(module.Operations)
    operation.settings = settings()
    operation.values = {}
    operation.pending_deployment = None
    operation.submitted_active_workspace = None
    operation.clock = lambda: 0
    operation.runtime_values = lambda *args: {}
    operation.app = lambda *args: {}
    operation.snapshot = lambda *args, **kwargs: {}
    commands = []
    def command(arguments, **kwargs):
        kwargs["on_submit"]()
        commands.append(arguments)
    operation.command = command
    monkeypatch.setattr(module, "prove_opposite_retired", lambda *args, **kwargs: {})
    operation.deploy("transilience-dev", mode, FP, deadline=100)
    assert commands[0][-2:] == ["--tag", f"dn-{code}-{SHA}"]
    names = pytest.importorskip("modal._utils.name_utils")
    assert names.is_valid_tag(commands[0][-1], max_length=50)
