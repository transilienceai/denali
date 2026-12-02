from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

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
if [[ "$*" == "token info"* ]]; then
  workspace="${FAKE_MODAL_WORKSPACE:-transilience}"
  if [[ -z "${FAKE_MODAL_WORKSPACE:-}" ]]; then
    if [[ "$*" == *"--profile transilience-dev"* \
      || "${MODAL_TOKEN_ID:-}" == "ak-synthetic-destination-service-test" ]]; then
      workspace="transilience-dev"
    fi
  fi
  workspace_id="ac-v1CZ9TWcqA7282i3kcFYa9"
  if [[ "$workspace" == "transilience-dev" ]]; then workspace_id="ac-vKiTpKS3Ayivec1BO6d1j5"; fi
  printf 'Token: ak-synthetic-sensitive-metadata\nWorkspace: %s (%s)\n' "$workspace" "$workspace_id"
  exit 0
fi
if [[ "$*" == "app list"* ]]; then printf '[]\n'; exit 0; fi
printf 'modal %s\n' "$*" >>"${FAKE_CALL_LOG}"
printf 'schema-preparation %s %s\n' "$*" \
  "${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA:-unset}" >>"${FAKE_CALL_LOG}"
printf 'jira-flag %s\n' "${DENALI_ENABLE_SHARED_JIRA_READS:-unset}" >>"${FAKE_CALL_LOG}"
printf 'deployment %s %s %s %s %s\n' "${DENALI_DEPLOYMENT_WORKSPACE:-}" \
  "${DENALI_DEPLOYMENT_ENVIRONMENT:-}" "${DENALI_DEPLOYMENT_APP:-}" \
  "${DENALI_DEPLOYMENT_EXECUTION_MODE:-}" "${DENALI_DEPLOYMENT_REVISION:-}" >>"${FAKE_CALL_LOG}"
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
        "MODAL_TOKEN_ID": "ak-synthetic-service-user-test",
        "MODAL_TOKEN_SECRET": "as-synthetic-service-user-test",
        "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID": "ak-synthetic-destination-service-test",
        "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET": "as-synthetic-destination-service-test",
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
    for key in list(environment):
        if key.startswith("DENALI_DEPLOYMENT_"):
            environment.pop(key)
    environment.update(overrides)
    return environment


def _run(tmp_path: Path, *arguments: str, **overrides: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *arguments],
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
        "--web-origin https://denali-dev.transilience.cloud "
        f"--workspace transilience --execution-mode active --expected-revision {SHA} "
        "--include-development-routes"
    ) in calls
    assert "wk-synthetic-deploy-test" not in calls
    assert "ws-synthetic-deploy-test" not in calls
    assert calls.count(f"deployment transilience denali-dev denali-dev active {SHA}") == 4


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


def test_destination_development_stages_with_exact_environment_and_profile(tmp_path):
    result = _run(
        tmp_path, "--workspace", "transilience-dev", "--execution-mode", "standby",
        DENALI_TRANSILIENCE_DEV_API_PROXY_KEY="wk-synthetic-destination-test",
        DENALI_TRANSILIENCE_DEV_API_PROXY_SECRET="ws-synthetic-destination-test",
        DENALI_DEPLOYMENT_DATABASE_FINGERPRINT="f" * 64,
    )
    assert result.returncode == 0, result.stderr
    calls = (tmp_path / "calls.log").read_text()
    assert "migrate_database" not in calls
    assert "database_status" not in calls
    assert "modal deploy --profile transilience-dev --env denali-dev modal_app.py" in calls
    assert "https://transilience-dev-denali-dev--denali-dev-api.modal.run" in calls
    assert f"deployment transilience-dev denali-dev denali-dev standby {SHA}" in calls


def test_development_activation_and_wrong_actual_workspace_fail_before_modal_actions(tmp_path):
    result = _run(tmp_path, "--workspace", "transilience-dev", "--execution-mode", "active")
    assert result.returncode == 2
    assert "reviewed database fingerprint" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_development_actual_credential_workspace_is_verified(tmp_path):
    result = _run(tmp_path, FAKE_MODAL_WORKSPACE="transilience-dev")
    assert result.returncode == 1
    assert "Deployment ownership proof failed" in result.stderr
    assert "ak-synthetic-sensitive-metadata" not in result.stdout + result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_explicit_pinned_development_source_preparation_runs_only_schema_migration(tmp_path):
    result = _run(
        tmp_path, "--workspace", "transilience", "--execution-mode", "standby",
        "--prepare-source-schema", "--database-fingerprint", "f" * 64,
    )
    assert result.returncode == 0, result.stderr
    calls = (tmp_path / "calls.log").read_text()
    assert calls.splitlines().count(
        "modal run --profile transilience --env denali-dev modal_app.py::migrate_database"
    ) == 1
    assert "database_status" not in calls
    assert f"deployment transilience denali-dev denali-dev standby {SHA}" in calls
    assert (
        "schema-preparation run --profile transilience --env denali-dev "
        "modal_app.py::migrate_database true"
    ) in calls
    assert (
        "schema-preparation deploy --profile transilience --env denali-dev modal_app.py "
        f"--tag denali-standby-{SHA} false"
    ) in calls


@pytest.mark.parametrize("workspace,mode,pin", [
    ("transilience", "active", "f" * 64),
    ("transilience", "draining", "f" * 64),
    ("transilience", "standby", ""),
    ("transilience-dev", "standby", "f" * 64),
])
def test_schema_preparation_is_not_a_general_standby_write_bypass(tmp_path, workspace, mode, pin):
    result = _run(
        tmp_path, "--workspace", workspace, "--execution-mode", mode,
        "--prepare-source-schema", "--database-fingerprint", pin,
    )
    assert result.returncode == 2
    assert "Source schema preparation requires" in result.stderr
    assert not (tmp_path / "calls.log").exists()
