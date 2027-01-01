#!/usr/bin/env python3
"""Public, exact deployment destinations shared by release tooling and Vercel.

This module reads no credentials and makes no network requests. Its TSV output
is limited to the five reviewed public fields consumed by the shell helpers.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[1] / "web" / "deployment" / "modal-targets.json"
WORKSPACES = ("transilience-dev",)
EXECUTION_MODES = ("active", "draining", "standby", "canary")


def deployment_target(environment: str, workspace: str = "transilience-dev") -> dict[str, str]:
    """Resolve a complete reviewed tuple, never an arbitrary destination URL."""
    if environment not in {"production", "development"} or workspace not in WORKSPACES:
        raise ValueError("unreviewed Denali deployment target")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("version") != 1:
        raise ValueError("unsupported Denali deployment target manifest")
    record = manifest["environments"][environment]
    return {
        "workspace": workspace,
        "workspace_id": manifest["workspaces"][workspace],
        "environment": environment,
        **{key: value for key, value in record.items() if key != "targets"},
        **record["targets"][workspace],
    }


def verify_authenticated_workspace(
    workspace: str, *, values: Mapping[str, str] | None = None,
    run: Callable | None = None,
) -> dict[str, str]:
    """Check real credential ownership before deploying a self-declared identity.

    The public `modal token info` CLI prints text, not JSON. Capture it privately
    and parse only its exact Workspace line. Never relay token metadata or errors.
    A CLI output-format change fails closed rather than guessing a workspace.
    """
    target = deployment_target("production", workspace)
    environment = dict(os.environ if values is None else values)
    command = ["modal", "token", "info"]
    if environment.get("GITHUB_ACTIONS") != "true":
        command.extend(["--profile", workspace])
    # Only fixed labels may reach the release log. CLI output can contain credentials.
    failure = "Modal identity check did not complete."
    try:
        result = (run or subprocess.run)(
            command, capture_output=True, text=True, timeout=25, check=False,
            env={**environment, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "500"},
        )
        if result.returncode != 0:
            failure = "Modal identity command failed."
            if "Token not found" in (result.stderr or ""):
                failure = "Modal did not recognize the deployment token."
            elif "expired" in (result.stderr or "").lower():
                failure = "Modal identity command reported expiration."
            raise ValueError
        failure = "Modal workspace identity output was missing or ambiguous."
        if len(result.stdout) > 65536:
            raise ValueError
        matches = re.findall(
            r"^Workspace:\s+([A-Za-z0-9_-]+)\s+\((ac-[A-Za-z0-9]+)\)\s*$",
            result.stdout, re.MULTILINE,
        )
        if len(matches) != 1:
            raise ValueError
        if matches[0] != (workspace, target["workspace_id"]):
            failure = "Modal workspace name or ID differs from the reviewed target."
            raise ValueError
    except Exception:
        if environment.get("GITHUB_ACTIONS") == "true":
            print(failure, file=sys.stderr)
        raise ValueError("authenticated Modal workspace could not be verified for target") from None
    return {"workspace": workspace, "workspace_id": target["workspace_id"]}


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=("production", "development"), required=True)
    parser.add_argument("--workspace", choices=WORKSPACES, default="transilience-dev")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verify-credentials", action="store_true")
    options = parser.parse_args(arguments)
    target = deployment_target(options.environment, options.workspace)
    if options.verify_credentials:
        try:
            verify_authenticated_workspace(options.workspace)
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 1
    if options.json:
        print(json.dumps(target, sort_keys=True))
    else:
        print("\t".join(target[key] for key in (
            "modal_origin", "web_origin", "modal_environment", "app", "core_secret",
        )))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
