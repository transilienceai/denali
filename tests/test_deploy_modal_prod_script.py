from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "deploy_modal_prod.sh"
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
  "branch --show-current") printf '%s\n' "${FAKE_BRANCH:-main}" ;;
  "rev-parse --show-toplevel") printf '%s\n' "${FAKE_REPOSITORY_ROOT}" ;;
  "fetch --quiet origin main") ;;
  "rev-parse origin/main") printf '%s\n' "${FAKE_ORIGIN_MAIN_SHA}" ;;
  *) printf 'unexpected git call: %s\n' "$*" >&2; exit 90 ;;
esac
""",
    )
    _executable(
        bin_dir / "modal",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "token info"* ]]; then
  workspace="${FAKE_MODAL_WORKSPACE:-transilience-dev}"
  if [[ -z "${FAKE_MODAL_WORKSPACE:-}" ]]; then
    if [[ "$*" == *"--profile transilience" \
      || "${MODAL_TOKEN_ID:-}" == "ak-synthetic-destination-service-test" ]]; then
      workspace="transilience"
    fi
  fi
  workspace_id="ac-vKiTpKS3Ayivec1BO6d1j5"
  if [[ "$workspace" == "transilience" ]]; then workspace_id="ac-v1CZ9TWcqA7282i3kcFYa9"; fi
  printf 'Token: ak-synthetic-sensitive-metadata\nWorkspace: %s (%s)\n' "$workspace" "$workspace_id"
  exit 0
fi
if [[ "$*" == "app list"* ]]; then printf '[]\n'; exit 0; fi
printf 'modal %s\n' "$*" >>"${FAKE_CALL_LOG}"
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
if [[ "$*" == *"scripts/prove_modal_deployment_owner.py"* ]]; then
  if [[ "${FAKE_OWNER_PROOF_FAIL:-false}" == "true" ]]; then exit 1; fi
  exit 0
fi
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
        "DENALI_ACTIVE_DATABASE_FINGERPRINT": "b" * 64,
        "DENALI_RUNTIME_EVIDENCE_BUCKET": (
            "denali-runtime-evidence-331145994818-us-east-1"
        ),
        "FAKE_GIT_STATUS": "",
        "FAKE_HEAD_SHA": SHA,
        "FAKE_REPOSITORY_ROOT": str(SCRIPT.parents[1]),
        "FAKE_ORIGIN_MAIN_SHA": SHA,
        "FAKE_BRANCH": "main",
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


def _run(
    tmp_path: Path,
    *arguments: str,
    **overrides: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *arguments],
        cwd=SCRIPT.parents[1],
        env=_environment(tmp_path, **overrides),
        capture_output=True,
        text=True,
        check=False,
    )


def test_production_deploy_requires_explicit_confirmation(tmp_path: Path) -> None:
    result = _run(tmp_path)

    assert result.returncode == 2
    assert "--confirm-production" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_workspace_activation_requires_reviewed_bridge_and_literal_flag(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        "--confirm-production",
        DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED="true",
        DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN="",
        DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS="",
    )
    assert result.returncode == 2
    assert "reviewed shared origin" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_workspace_nonliteral_production_flag_is_rejected(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED="TRUE")
    assert result.returncode == 2
    assert "literal true or false" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_rejects_dirty_worktree(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", FAKE_GIT_STATUS="modified")

    assert result.returncode == 2
    assert "dirty worktree" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_rejects_non_main_local_branch(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", FAKE_BRANCH="feature")

    assert result.returncode == 2
    assert "branch other than main" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_rejects_stale_actions_revision(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        "--confirm-production",
        GITHUB_ACTIONS="true",
        GITHUB_REF="refs/heads/main",
        GITHUB_SHA=SHA,
        FAKE_ORIGIN_MAIN_SHA="b" * 40,
    )

    assert result.returncode == 2
    assert "does not match origin/main" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_rejects_wrong_actions_ref(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        "--confirm-production",
        GITHUB_ACTIONS="true",
        GITHUB_REF="refs/heads/dev",
        GITHUB_SHA=SHA,
    )

    assert result.returncode == 2
    assert "workflow source" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_runs_p0_check_migration_deploy_and_smoke_tests(
    tmp_path: Path,
) -> None:
    result = _run(
        tmp_path,
        "--confirm-production",
        GITHUB_ACTIONS="true",
        GITHUB_REF="refs/heads/main",
        GITHUB_SHA=SHA,
    )

    assert result.returncode == 0, result.stderr
    assert f"Production smoke checks passed for commit {SHA}." in result.stdout
    calls = (tmp_path / "calls.log").read_text(encoding="utf-8")
    assert (
        "modal run --env denali-prod modal_app.py::configuration_status "
        "--required-groups core,runtime_evidence,aws,azure,entra,gcp,"
        "google_workspace,github,azure_repos"
    ) in calls
    assert "modal run --env denali-prod modal_app.py::migrate_database" in calls
    assert "modal run --env denali-prod modal_app.py::database_status" in calls
    assert "modal deploy --env denali-prod modal_app.py" in calls
    assert calls.count("jira-flag false\n") == 4
    assert (
        "smoke scripts/verify_modal_ingress.py --environment production "
        "--modal-origin https://transilience-dev-denali-prod--denali-production-api.modal.run "
        "--web-origin https://denali.transilience.cloud"
    ) in calls
    assert "wk-synthetic-deploy-test" not in calls
    assert "ws-synthetic-deploy-test" not in calls
    assert "ak-synthetic-sensitive-metadata" not in result.stdout + result.stderr
    assert (
        f"--workspace transilience-dev --execution-mode active --expected-revision {SHA}"
    ) in calls
    assert calls.count(
        f"deployment transilience-dev denali-prod denali-production active {SHA}"
    ) == 4


def test_production_deploy_carries_true_jira_selector(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", DENALI_ENABLE_SHARED_JIRA_READS="true")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "calls.log").read_text().count("jira-flag true\n") == 4


def test_production_deploy_rejects_invalid_jira_selector_before_modal(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", DENALI_ENABLE_SHARED_JIRA_READS="yes")
    assert result.returncode == 2
    assert "DENALI_ENABLE_SHARED_JIRA_READS must be true or false" in result.stderr
    assert not (tmp_path / "calls.log").exists()


@pytest.mark.parametrize("bucket", ["", "denali-onboarding-331145994818-us-east-1"])
def test_production_deploy_requires_the_reviewed_runtime_evidence_bucket(
    tmp_path: Path, bucket: str
) -> None:
    result = _run(
        tmp_path,
        "--confirm-production",
        DENALI_RUNTIME_EVIDENCE_BUCKET=bucket,
    )
    assert result.returncode == 2
    assert "reviewed runtime-evidence bucket" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_production_deploy_rejects_empty_jira_selector_before_modal(tmp_path: Path) -> None:
    result = _run(tmp_path, "--confirm-production", DENALI_ENABLE_SHARED_JIRA_READS="")
    assert result.returncode == 2
    assert not (tmp_path / "calls.log").exists()


def test_source_release_does_not_require_any_destination_credentials(tmp_path):
    result = _run(tmp_path, "--confirm-production", GITHUB_ACTIONS="true",
                  GITHUB_REF="refs/heads/main", GITHUB_SHA=SHA)
    assert result.returncode == 0, result.stderr
    assert "transilience " not in (tmp_path / "calls.log").read_text()


@pytest.mark.parametrize("arguments", [
    ("--workspace", "transilience"), ("--execution-mode", "standby"),
    ("--prepare-source-schema",), ("--database-fingerprint", "b" * 64),
])
def test_retired_migration_arguments_cannot_reach_modal(tmp_path, arguments):
    result = _run(tmp_path, "--confirm-production", *arguments)
    assert result.returncode == 2
    assert not (tmp_path / "calls.log").exists()


@pytest.mark.parametrize("override", [
    {"DENALI_DEPLOYMENT_WORKSPACE": "transilience"},
    {"DENALI_DEPLOYMENT_EXECUTION_MODE": "canary"},
    {"DENALI_DEPLOYMENT_EXECUTION_MODE": "standby"},
    {"DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA": "true"},
    {"DENALI_ACTIVE_DATABASE_FINGERPRINT": ""},
])
def test_wrong_workspace_mode_or_missing_pin_is_refused_before_modal(tmp_path, override):
    result = _run(tmp_path, "--confirm-production", **override)
    assert result.returncode == 2
    assert not (tmp_path / "calls.log").exists()


def test_source_proof_failure_prevents_mutations(tmp_path):
    result = _run(tmp_path, "--confirm-production", FAKE_OWNER_PROOF_FAIL="true")
    assert result.returncode == 1
    assert not (tmp_path / "calls.log").exists()


def test_real_source_workspace_is_verified_even_after_proof(tmp_path):
    result = _run(tmp_path, "--confirm-production", FAKE_MODAL_WORKSPACE="transilience")
    assert result.returncode == 1
    assert "authenticated Modal workspace" in result.stderr
    assert "ak-synthetic-sensitive-metadata" not in result.stderr
    assert not (tmp_path / "calls.log").exists()
