#!/usr/bin/env python3
"""Select an immutable gate baseline; only exact reviewed-main dev adoption may bootstrap."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

CHECKER = "scripts/check_platform_delivery.py"
POLICY = "docs/platform/delivery-policy.json"


def git(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *arguments], capture_output=True, text=True, check=False)


def commit(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("delivery baseline requires immutable commit identities")
    result = git("rev-parse", "--verify", value + "^{commit}")
    if result.returncode or result.stdout.strip() != value:
        raise ValueError("delivery baseline commit is unavailable")
    return value


def exists(revision: str, path: str) -> bool:
    return git("cat-file", "-e", revision + ":" + path).returncode == 0


def select_baseline(base: str, branch: str, reviewed_main: str) -> dict[str, str]:
    base = commit(base)
    present = (exists(base, CHECKER), exists(base, POLICY))
    if all(present):
        return {"baseline_sha": base, "mode": "pull_request_base", "reviewed_main_sha": ""}
    if any(present):
        raise ValueError("partial delivery policy cannot use the development adoption path")
    if branch != "dev":
        raise ValueError("missing delivery policy may bootstrap only on the development branch")
    reviewed_main = commit(reviewed_main)
    actual_main = git("rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
    if actual_main.returncode or actual_main.stdout.strip() != reviewed_main:
        raise ValueError("reviewed main differs from the current protected main identity")
    if not all(exists(reviewed_main, path) for path in (CHECKER, POLICY)):
        raise ValueError("reviewed main does not contain the complete delivery policy")
    if git("merge-base", "--is-ancestor", reviewed_main, "HEAD").returncode:
        raise ValueError("development adoption must preserve reviewed main ancestry")
    if git("merge-base", "--is-ancestor", base, "HEAD").returncode:
        raise ValueError("development adoption must preserve its existing branch history")
    head_tree, main_tree = git("rev-parse", "HEAD^{tree}"), git(
        "rev-parse", reviewed_main + "^{tree}",
    )
    if head_tree.returncode or main_tree.returncode or head_tree.stdout != main_tree.stdout:
        raise ValueError("development adoption must exactly match the reviewed main tree")
    return {"baseline_sha": reviewed_main, "mode": "reviewed_main_development_adoption",
            "reviewed_main_sha": reviewed_main}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--base-branch", required=True)
    parser.add_argument("--reviewed-main", required=True)
    parser.add_argument("--github-output", type=Path)
    options = parser.parse_args()
    try:
        selected = select_baseline(options.base, options.base_branch, options.reviewed_main)
        if options.github_output:
            with options.github_output.open("a", encoding="utf-8") as output:
                for key, value in selected.items():
                    output.write(f"{key}={value}\n")
        print(json.dumps(selected, sort_keys=True))
        return 0
    except (ValueError, OSError):
        print("Delivery baseline refused: immutable reviewed promotion proof failed.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
