#!/usr/bin/env python3
"""Bounded, read-only proof that a release cannot create a second Modal owner."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping

from modal_deployment_tags import parse_deployment_tag
from modal_deployment_targets import deployment_target, verify_authenticated_workspace
from modal_migration_preflight import PROFILE_OVERRIDES

LIMIT = 4 * 1024 * 1024
WORKSPACES = ("transilience", "transilience-dev")
SAFETY_PROGRAM = """
import json, sys, modal
try:
    value = modal.Function.from_name(sys.argv[1], 'migration_runtime_safety',
        environment_name=sys.argv[2]).remote()
    print(json.dumps(value))
except Exception:
    raise SystemExit('runtime safety proof unavailable') from None
"""
STATS_PROGRAM = """
import asyncio, json, sys, modal
async def read(function_id):
    function = modal.Function.from_id(function_id)
    info, stats = await asyncio.gather(function.info.aio(refresh=True),
        function.get_current_stats.aio())
    return {'id': function_id, 'schedule': info.schedule,
        'running': stats.num_running_inputs, 'backlog': stats.backlog}
async def main():
    return await asyncio.wait_for(asyncio.gather(*(read(value)
        for value in json.loads(sys.argv[1]))), 20)
try:
    print(json.dumps(asyncio.run(main())))
except Exception:
    raise SystemExit('function execution proof unavailable') from None
"""


class DeploymentProofError(RuntimeError):
    """Fixed diagnostics only; never forward child output or credentials."""


class Access:
    def __init__(self, environment, values=None, *, run=None):
        deployment_target(environment)
        self.environment = environment
        self.values = dict(os.environ if values is None else values)
        self.run = run or subprocess.run

    def credentials(self, workspace):
        values = dict(self.values)
        target = deployment_target(self.environment, workspace)
        selected = tuple(values.get(target[name], "") for name in (
            "deployment_token_id_name", "deployment_token_secret_name",
        ))
        for name in PROFILE_OVERRIDES:
            values.pop(name, None)
        if self.values.get("GITHUB_ACTIONS") == "true":
            if not all(selected):
                raise DeploymentProofError("both workspace deployment credentials are required")
            values.update(MODAL_TOKEN_ID=selected[0], MODAL_TOKEN_SECRET=selected[1])
        return {**values, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "500"}

    def call(self, workspace, arguments, *, python=False):
        command = [sys.executable, "-c", *arguments] if python else ["modal", *arguments]
        values = self.credentials(workspace)
        if python:
            if self.values.get("GITHUB_ACTIONS") != "true":
                values["MODAL_PROFILE"] = workspace
        elif self.values.get("GITHUB_ACTIONS") != "true":
            command.extend(["--profile", workspace])
        try:
            result = self.run(command, capture_output=True, text=True, timeout=25,
                              check=False, env=values)
            if result.returncode or len(result.stdout.encode()) > LIMIT:
                raise ValueError
            return json.loads(result.stdout)
        except Exception:
            raise DeploymentProofError("bounded Modal ownership metadata is unavailable") from None

    def authenticate_both(self):
        # Check both pairs for presence before any authenticated metadata call.
        for workspace in WORKSPACES:
            self.credentials(workspace)
        for workspace in WORKSPACES:
            try:
                verify_authenticated_workspace(
                    workspace, values=self.credentials(workspace), run=self.run,
                )
            except ValueError:
                raise DeploymentProofError("actual workspace ownership is unverified") from None

    def apps(self, workspace):
        target = deployment_target(self.environment, workspace)
        rows = self.call(workspace, ["app", "list", "--env", target["modal_environment"],
                                     "--json", "--limit", "0"])
        if not isinstance(rows, list) or len(rows) > 2000 or any(
            not isinstance(row, dict) for row in rows
        ):
            raise DeploymentProofError("Modal application ownership metadata is unsupported")
        matches = [row for row in rows if row.get("description") == target["app"]]
        if len(matches) > 50:
            raise DeploymentProofError("Modal application history exceeds the ownership budget")
        result = []
        for row in matches:
            app_id = row.get("app_id")
            if re.fullmatch(r"ap-[A-Za-z0-9]+", str(app_id)) is None:
                raise DeploymentProofError("Modal application identifier is unavailable")
            info = self.call(workspace, ["app", "info", app_id, "--env",
                                        target["modal_environment"], "--json"])
            if not isinstance(info, dict) or info.get("app_id") != app_id or info.get(
                "description"
            ) != target["app"] or info.get("lifecycle", {}).get("state") not in {
                "deployed", "stopped",
            }:
                raise DeploymentProofError("Modal application lifecycle is ambiguous")
            result.append(info)
        return result

    def stopped(self, workspace, info):
        if info["lifecycle"]["state"] != "stopped":
            return False
        target = deployment_target(self.environment, workspace)
        containers = self.call(workspace, ["container", "list", "--app-id", info["app_id"],
                                            "--env", target["modal_environment"], "--json"])
        if not isinstance(containers, list) or containers:
            raise DeploymentProofError("opposite stopped application still has containers")
        self.quiet_functions(workspace, info, require_no_schedules=False)
        return True

    def safety(self, workspace, fingerprint):
        target = deployment_target(self.environment, workspace)
        value = self.call(workspace, [SAFETY_PROGRAM, target["app"],
                                     target["modal_environment"]], python=True)
        identity = value.get("identity") if isinstance(value, dict) else None
        if not isinstance(identity, dict) or set(identity) != {
            "workspace", "environment", "app", "execution_mode", "revision",
        } or identity.get("workspace") != workspace or identity.get("environment") != target[
            "modal_environment"
        ] or identity.get("app") != target["app"] or re.fullmatch(
            r"[0-9a-f]{40}", str(identity.get("revision", ""))
        ) is None or value.get("protocol") != 1 or value.get("schema_preparation") is not False \
                or value.get("runtime_fences") is not True or value.get(
                    "database_fingerprint"
                ) != fingerprint:
            raise DeploymentProofError("opposite runtime identity or database fence is unverified")
        return identity

    def standby(self, workspace, info, fingerprint):
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise DeploymentProofError("standby coexistence requires the protected database pin")
        identity = self.safety(workspace, fingerprint)
        if identity["execution_mode"] != "standby":
            raise DeploymentProofError("opposite application is an execution owner")
        target = deployment_target(self.environment, workspace)
        history = self.call(workspace, ["app", "history", info["app_id"], "--env",
                                       target["modal_environment"], "--json"])
        if not isinstance(history, list) or not history or len(history) > 1000:
            raise DeploymentProofError("opposite standby history is unavailable")
        revisions = {}
        for entry in history:
            try:
                mode, revision = parse_deployment_tag(str(
                    entry.get("tag", "") if isinstance(entry, dict) else ""
                ))
            except ValueError:
                raise DeploymentProofError(
                    "opposite standby has an unverified execution history"
                ) from None
            if mode != "standby":
                raise DeploymentProofError("opposite standby has an unverified execution history")
            version = re.fullmatch(r"v([1-9][0-9]*)", str(entry.get("version", "")))
            if version is None or int(version.group(1)) in revisions:
                raise DeploymentProofError("opposite standby deployment history is incomplete")
            result = self.run(["git", "merge-base", "--is-ancestor", revision, "HEAD"],
                              capture_output=True, text=True, timeout=25, check=False)
            if result.returncode:
                raise DeploymentProofError("opposite standby revision is not reviewed source")
            revisions[int(version.group(1))] = revision
        version = info["lifecycle"].get("version")
        if type(version) is not int or not 1 <= version <= 1000 or set(revisions) != set(
            range(1, version + 1)
        ):
            raise DeploymentProofError("opposite standby deployment history is incomplete")
        if identity["revision"] != revisions[version]:
            raise DeploymentProofError("opposite standby runtime differs from its history")
        self.quiet_functions(workspace, info, require_no_schedules=True)

    def quiet_functions(self, workspace, info, *, require_no_schedules):
        functions = info.get("functions")
        if not isinstance(functions, dict) or not functions or len(functions) > 100 or info.get(
            "servers"
        ):
            raise DeploymentProofError("opposite standby function graph is unsupported")
        identifiers = []
        for metadata in functions.values():
            identifier = metadata.get("id") if isinstance(metadata, dict) else None
            if re.fullmatch(r"fu-[A-Za-z0-9]+", str(identifier)) is None:
                raise DeploymentProofError("opposite standby function identity is unavailable")
            identifiers.append(identifier)
        if len(set(identifiers)) != len(identifiers):
            raise DeploymentProofError("opposite standby function graph is ambiguous")
        stats = self.call(workspace, [STATS_PROGRAM, json.dumps(identifiers)], python=True)
        if not isinstance(stats, list) or len(stats) != len(identifiers) or {
            item.get("id") for item in stats if isinstance(item, dict)
        } != set(identifiers):
            raise DeploymentProofError("opposite standby execution metadata is incomplete")
        if any(not isinstance(item, dict)
               or require_no_schedules and item.get("schedule") is not None
               or type(item.get("running")) is not int or item["running"] != 0
               or type(item.get("backlog")) is not int or item["backlog"] != 0 for item in stats):
            raise DeploymentProofError("opposite standby has scheduled or pending execution")


def prove_opposite_retired(
    environment: str, desired_workspace: str, values: Mapping[str, str] | None = None, *,
    allow_verified_standby: bool = False, expected_database_fingerprint: str = "", run=None,
) -> dict:
    """First activation uses the default strict stopped-and-zero-container proof."""
    deployment_target(environment, desired_workspace)
    access = Access(environment, values, run=run)
    access.authenticate_both()
    opposite = next(value for value in WORKSPACES if value != desired_workspace)
    applications = access.apps(opposite)
    return _prove_applications(access, desired_workspace, opposite, applications,
                               allow_verified_standby, expected_database_fingerprint)


def _prove_applications(
    access, desired_workspace, opposite, applications, allow_standby, fingerprint,
):
    deployed = [app for app in applications if app["lifecycle"]["state"] == "deployed"]
    if len(deployed) > 1:
        raise DeploymentProofError("multiple opposite execution graphs are ambiguous")
    for app in applications:
        if access.stopped(opposite, app):
            continue
        if not allow_standby:
            raise DeploymentProofError("opposite application must be fully stopped")
        access.standby(opposite, app, fingerprint)
    return {"protocol": 1, "desired_workspace": desired_workspace, "opposite_workspace": opposite,
            "opposite_state": "verified_never_active_standby" if deployed else "retired",
            "opposite_app_count": len(applications)}


def prove_normal_deployment(environment, desired_workspace, mode, values=None, *, run=None):
    values = dict(os.environ if values is None else values)
    deployment_target(environment, desired_workspace)
    if mode not in {"active", "draining", "standby", "canary"}:
        raise DeploymentProofError("deployment execution mode is unsupported")
    if mode == "canary":
        return prove_opposite_retired(environment, desired_workspace, values, run=run)
    owner = values.get("DENALI_ACTIVE_MODAL_WORKSPACE", "transilience")
    if mode == "standby":
        return {"protocol": 1, "mode": mode, "active_upgrade": False}
    if desired_workspace != owner:
        raise DeploymentProofError("execution deployment differs from the protected owner selector")
    fingerprint = values.get("DENALI_DEPLOYMENT_DATABASE_FINGERPRINT", "")
    access = Access(environment, values, run=run)
    access.authenticate_both()
    opposite = next(value for value in WORKSPACES if value != desired_workspace)
    applications = access.apps(opposite)
    routine_upgrade = False
    if any(app["lifecycle"]["state"] == "deployed" for app in applications):
        current = [app for app in access.apps(desired_workspace)
                   if app["lifecycle"]["state"] == "deployed"]
        if len(current) > 1:
            raise DeploymentProofError("current deployment ownership is ambiguous")
        if current and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            current_mode = access.safety(desired_workspace, fingerprint)["execution_mode"]
            routine_upgrade = current_mode == "active" or mode == current_mode == "draining"
    return _prove_applications(access, desired_workspace, opposite, applications,
                               routine_upgrade, fingerprint)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=("production", "development"), required=True)
    parser.add_argument("--workspace", choices=WORKSPACES, required=True)
    parser.add_argument("--execution-mode", choices=("active", "draining", "standby", "canary"),
                        required=True)
    options = parser.parse_args()
    try:
        print(json.dumps(prove_normal_deployment(
            options.environment, options.workspace, options.execution_mode,
        ), sort_keys=True))
        return 0
    except Exception:
        print("Deployment ownership proof failed; inspect opposite state before retry.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
