#!/usr/bin/env python3
"""Bounded proof that the one owning workspace is the target of a Denali release."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

from modal_deployment_tags import parse_deployment_tag
from modal_deployment_targets import deployment_target, verify_authenticated_workspace

LIMIT = 4 * 1024 * 1024
OWNER = "transilience-dev"
FIRST_DEPLOYMENT = "DENALI_FIRST_DEPLOYMENT_WORKSPACE"
PROFILE_OVERRIDES = (
    "MODAL_TOKEN_ID",
    "MODAL_TOKEN_SECRET",
    "MODAL_OAUTH_REFRESH_TOKEN",
    "MODAL_OAUTH_CLIENT_ID",
    "MODAL_OAUTH_CLIENT_SECRET",
    "MODAL_ENVIRONMENT",
    "MODAL_PROFILE",
)
SAFETY_PROGRAM = """
import json, sys, modal
try:
    value = modal.Function.from_name(sys.argv[1], 'migration_runtime_safety',
        environment_name=sys.argv[2]).remote()
    print(json.dumps(value))
except Exception:
    raise SystemExit('runtime safety proof unavailable') from None
"""


class DeploymentProofError(RuntimeError):
    """Fixed diagnostics only; never forward child output or credentials."""


class Access:
    def __init__(self, environment, values=None, *, run=None):
        deployment_target(environment)
        self.environment = environment
        self.values = dict(os.environ if values is None else values)
        self.run = run or subprocess.run

    def credentials(self):
        values = dict(self.values)
        selected = values.get("MODAL_TOKEN_ID", ""), values.get("MODAL_TOKEN_SECRET", "")
        for name in list(values):
            if (
                name in PROFILE_OVERRIDES
                or name.startswith("DENALI_TRANSILIENCE_DEV_")
                or name in {"DENALI_MIGRATION_GITHUB_TOKEN", "DENALI_MIGRATION_VERCEL_TOKEN"}
            ):
                values.pop(name, None)
        if self.values.get("GITHUB_ACTIONS") == "true":
            if not all(selected):
                raise DeploymentProofError("workspace deployment credentials are required")
            values.update(MODAL_TOKEN_ID=selected[0], MODAL_TOKEN_SECRET=selected[1])
        return {**values, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "500"}

    def call(self, arguments, *, python=False):
        command = [sys.executable, "-c", *arguments] if python else ["modal", *arguments]
        values = self.credentials()
        if self.values.get("GITHUB_ACTIONS") != "true":
            if python:
                values["MODAL_PROFILE"] = OWNER
            else:
                command.extend(["--profile", OWNER])
        try:
            result = self.run(
                command, capture_output=True, text=True, timeout=25, check=False, env=values
            )
            if result.returncode or len(result.stdout.encode()) > LIMIT:
                raise ValueError
            return json.loads(result.stdout)
        except Exception:
            raise DeploymentProofError("bounded ownership metadata is unavailable") from None

    def authenticate(self):
        try:
            verify_authenticated_workspace(OWNER, values=self.credentials(), run=self.run)
        except Exception:
            raise DeploymentProofError("actual workspace ownership is unverified") from None

    def current_app(self):
        target = deployment_target(self.environment)
        rows = self.call(
            ["app", "list", "--env", target["modal_environment"], "--json", "--limit", "0"]
        )
        if (
            not isinstance(rows, list)
            or len(rows) > 2000
            or any(not isinstance(row, dict) for row in rows)
        ):
            raise DeploymentProofError("application ownership metadata is unsupported")
        matches = [row for row in rows if row.get("description") == target["app"]]
        if len(matches) > 50:
            raise DeploymentProofError("application ownership metadata exceeds its budget")
        deployed, identifiers = [], set()
        for row in matches:
            identifier = row.get("app_id")
            if (
                re.fullmatch(r"ap-[A-Za-z0-9]+", str(identifier)) is None
                or identifier in identifiers
            ):
                raise DeploymentProofError("application identifier is unavailable")
            identifiers.add(identifier)
            info = self.call(
                ["app", "info", identifier, "--env", target["modal_environment"], "--json"]
            )
            if (
                not isinstance(info, dict)
                or info.get("app_id") != identifier
                or info.get("description") != target["app"]
                or info.get("lifecycle", {}).get("state") not in {"deployed", "stopped"}
            ):
                raise DeploymentProofError("application lifecycle is ambiguous")
            if info["lifecycle"]["state"] == "deployed":
                deployed.append(info)
        # A first deployment into an empty environment has nothing to prove yet. Only
        # the protected setting that names this workspace allows it; two never pass.
        if not deployed and self.values.get(FIRST_DEPLOYMENT) == OWNER:
            return None
        if len(deployed) != 1:
            raise DeploymentProofError("a unique deployed application is required")
        return deployed[0]

    def safety(self, info, fingerprint):
        target = deployment_target(self.environment)
        value = self.call([SAFETY_PROGRAM, target["app"], target["modal_environment"]], python=True)
        identity = value.get("identity") if isinstance(value, dict) else None
        if (
            not isinstance(identity, dict)
            or set(identity)
            != {
                "workspace",
                "environment",
                "app",
                "execution_mode",
                "revision",
            }
            or identity.get("workspace") != OWNER
            or identity.get("environment") != target["modal_environment"]
            or identity.get("app") != target["app"]
            or re.fullmatch(r"[0-9a-f]{40}", str(identity.get("revision", ""))) is None
            or value.get("protocol") != 1
            or value.get("schema_preparation") is not False
            or value.get("runtime_fences") is not True
            or value.get("database_fingerprint") != fingerprint
            or value.get("clerk_environment") != self.environment
        ):
            raise DeploymentProofError("runtime identity or database fence is unverified")
        history = self.call(
            ["app", "history", info["app_id"], "--env", target["modal_environment"], "--json"]
        )
        version = info["lifecycle"].get("version")
        if (
            not isinstance(history, list)
            or not history
            or len(history) > 1000
            or type(version) is not int
            or version < 1
        ):
            raise DeploymentProofError("deployment history is unavailable")
        current = [
            row
            for row in history
            if isinstance(row, dict) and row.get("version") == "v" + str(version)
        ]
        try:
            if len(current) != 1 or parse_deployment_tag(current[0].get("tag", "")) != (
                identity["execution_mode"],
                identity["revision"],
            ):
                raise ValueError
            reviewed = self.run(
                ["git", "merge-base", "--is-ancestor", identity["revision"], "HEAD"],
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            if reviewed.returncode:
                raise ValueError
        except Exception:
            raise DeploymentProofError(
                "deployment revision is not reviewed history"
            ) from None
        return identity


def prove_normal_deployment(environment, desired_workspace, mode, values=None, *, run=None):
    values = dict(os.environ if values is None else values)
    if desired_workspace != OWNER:
        raise DeploymentProofError(
            "only the transilience-dev workspace may deploy Denali"
        )
    deployment_target(environment)
    allowed = {"active"} if environment == "production" else {"active", "standby"}
    if mode not in allowed or values.get("DENALI_ACTIVE_MODAL_WORKSPACE", OWNER) != OWNER:
        raise DeploymentProofError("normal deployment mode or owner differs")
    fingerprint = values.get("DENALI_DEPLOYMENT_DATABASE_FINGERPRINT", "")
    if re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise DeploymentProofError("normal deployment requires the protected database pin")
    access = Access(environment, values, run=run)
    access.authenticate()
    current = access.current_app()
    first = current is None
    # The deployment itself still checks the database pin before it changes any schema.
    identity = (
        {"revision": None, "execution_mode": None} if first else access.safety(current, fingerprint)
    )
    if not first and identity["execution_mode"] not in allowed:
        raise DeploymentProofError("current execution mode needs operator review")
    return {
        "protocol": 1,
        "workspace": OWNER,
        "environment": environment,
        "current_revision": identity["revision"],
        "current_mode": identity["execution_mode"],
        "requested_mode": mode,
        "first_deployment": first,
        "database_fingerprint": fingerprint,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=("production", "development"), required=True)
    parser.add_argument("--workspace", choices=(OWNER,), required=True)
    parser.add_argument("--execution-mode", choices=("active", "standby"), required=True)
    options = parser.parse_args()
    try:
        print(
            json.dumps(
                prove_normal_deployment(
                    options.environment,
                    options.workspace,
                    options.execution_mode,
                ),
                sort_keys=True,
            )
        )
        return 0
    except Exception:
        print(
            "Deployment ownership proof failed; inspect deployment metadata before retry.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
