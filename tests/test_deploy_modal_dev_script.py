from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "scripts" / "deploy_modal_dev.sh"
SHA = "a" * 40


def _executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _environment(tmp_path: Path, **overrides: str) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    call_log = tmp_path / "calls.log"
    _executable(
        bin_dir / "git",
        """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  "status --porcelain") printf '%s' "${FAKE_GIT_STATUS:-}" ;;
  "rev-parse HEAD") printf '%s\n' "${FAKE_HEAD_SHA}" ;;
  "fetch --quiet origin dev") ;;
  "rev-parse --show-toplevel") printf '%s\n' "${FAKE_REPOSITORY_ROOT}" ;;
  "rev-parse origin/dev") printf '%s\n' "${FAKE_ORIGIN_DEV_SHA}" ;;
  *) printf 'unexpected git call: %s\n' "$*" >&2; exit 90 ;;
esac
""",
    )
    _executable(
        bin_dir / "modal",
        """#!/usr/bin/env bash
set -euo pipefail
printf 'modal %s\n' "$*" >>"${FAKE_CALL_LOG}"
printf 'jira-flag %s\n' "${DENALI_ENABLE_SHARED_JIRA_READS:-unset}" >>"${FAKE_CALL_LOG}"
""",
    )
    _executable(
        bin_dir / "python3",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"scripts/verify_modal_ingress.py"* ]]; then
  if [[ "$*" == *"--preflight-only"* ]]; then
    exec "${FAKE_PYTHON}" "$@"
  fi
  printf 'smoke %s\n' "$*" >>"${FAKE_CALL_LOG}"
  if [[ "$*" == *"--include-development-routes"* ]]; then
    "${FAKE_PYTHON}" -c '
import json, os
if "/v1/shared/connections" not in json.loads(os.environ["FAKE_OPENAPI"])["paths"]:
    raise SystemExit("shared-connections route is absent from deployed OpenAPI")
'
  fi
  exit 0
fi
exec "${FAKE_PYTHON}" "$@"
""",
    )
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_CALL_LOG": str(call_log),
        "FAKE_PYTHON": sys.executable,
        "DENALI_MODAL_API_PROXY_KEY": "wk-synthetic-deploy-test",
        "DENALI_MODAL_API_PROXY_SECRET": "ws-synthetic-deploy-test",
        "FAKE_GIT_STATUS": "",
        "FAKE_HEAD_SHA": SHA,
        "FAKE_REPOSITORY_ROOT": str(SCRIPT.parents[1]),
        "FAKE_ORIGIN_DEV_SHA": SHA,
        "FAKE_OPENAPI": '{"paths":{"/v1/shared/connections":{}}}',
    }
    environment.pop("GITHUB_ACTIONS", None)
    environment.pop("GITHUB_REF", None)
    environment.pop("GITHUB_SHA", None)
    environment.pop("DENALI_ENABLE_SHARED_JIRA_READS", None)
    environment.update(overrides)
    return environment


def _run(tmp_path: Path, **overrides: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=SCRIPT.parents[1],
        env=_environment(tmp_path, **overrides),
        capture_output=True,
        text=True,
        check=False,
    )


def test_development_deploy_rejects_dirty_worktree(tmp_path: Path) -> None:
    result = _run(tmp_path, FAKE_GIT_STATUS="modified")

    assert result.returncode == 2
    assert "dirty worktree" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_workspace_nonliteral_development_flag_is_rejected(tmp_path: Path) -> None:
    result = _run(tmp_path, DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED="1")
    assert result.returncode == 2
    assert "literal true or false" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_development_deploy_rejects_stale_revision(tmp_path: Path) -> None:
    result = _run(tmp_path, FAKE_ORIGIN_DEV_SHA="b" * 40)

    assert result.returncode == 2
    assert "does not match origin/dev" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_development_deploy_rejects_wrong_actions_ref(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        GITHUB_ACTIONS="true",
        GITHUB_REF="refs/heads/main",
        GITHUB_SHA=SHA,
    )

    assert result.returncode == 2
    assert "workflow source" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_development_deploy_runs_checks_migration_deploy_and_smoke_tests(
    tmp_path: Path,
) -> None:
    result = _run(
        tmp_path,
        GITHUB_ACTIONS="true",
        GITHUB_REF="refs/heads/dev",
        GITHUB_SHA=SHA,
    )

    assert result.returncode == 0, result.stderr
    assert f"Development smoke checks passed for commit {SHA}." in result.stdout
    calls = (tmp_path / "calls.log").read_text(encoding="utf-8")
    assert "modal run --env denali-dev modal_app.py::configuration_status" in calls
    assert "modal run --env denali-dev modal_app.py::migrate_database" in calls
    assert "modal run --env denali-dev modal_app.py::database_status" in calls
    assert "modal deploy --env denali-dev modal_app.py" in calls
    assert calls.count("jira-flag false\n") == 4
    assert (
        "smoke scripts/verify_modal_ingress.py --environment development "
        "--modal-origin https://transilience-denali-dev--denali-dev-api.modal.run "
        "--web-origin https://denali-dev.transilience.cloud --include-development-routes"
    ) in calls
    assert "wk-synthetic-deploy-test" not in calls
    assert "ws-synthetic-deploy-test" not in calls


def test_development_deploy_rejects_stale_backend_without_shared_route(tmp_path: Path) -> None:
    result = _run(tmp_path, FAKE_OPENAPI='{"paths":{}}')

    assert result.returncode == 1
    assert "shared-connections route is absent" in result.stderr


def test_development_deploy_carries_true_jira_selector(tmp_path: Path) -> None:
    result = _run(tmp_path, DENALI_ENABLE_SHARED_JIRA_READS="true")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "calls.log").read_text().count("jira-flag true\n") == 4


def test_development_deploy_rejects_invalid_jira_selector_before_modal(tmp_path: Path) -> None:
    result = _run(tmp_path, DENALI_ENABLE_SHARED_JIRA_READS="yes")
    assert result.returncode == 2
    assert "DENALI_ENABLE_SHARED_JIRA_READS must be true or false" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_development_deploy_rejects_empty_jira_selector_before_modal(tmp_path: Path) -> None:
    result = _run(tmp_path, DENALI_ENABLE_SHARED_JIRA_READS="")
    assert result.returncode == 2
    assert not (tmp_path / "calls.log").exists()
