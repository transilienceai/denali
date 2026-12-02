#!/usr/bin/env bash

set -euo pipefail

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Refusing development deployment from a dirty worktree." >&2
  exit 2
fi

head_sha="$(git rev-parse HEAD)"
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  if [[ "${GITHUB_REF:-}" != "refs/heads/dev" || "${GITHUB_SHA:-}" != "${head_sha}" ]]; then
    echo "Refusing development deployment: workflow source is not the checked-out dev SHA." >&2
    exit 2
  fi
fi

git fetch --quiet origin dev
if [[ "$(git rev-parse origin/dev)" != "${head_sha}" ]]; then
  echo "Refusing development deployment: checkout does not match origin/dev." >&2
  exit 2
fi

# Modal imports the local module before its image installs Denali. Use only the
# checkout validated above, not the checkout containing an invoked script path.
repository_root="$(git rev-parse --show-toplevel)"
cd "${repository_root}"
export PYTHONPATH="${repository_root}/src${PYTHONPATH:+:${PYTHONPATH}}"

dev_modal_environment="denali-dev"
export DENALI_MODAL_APP_NAME="denali-dev"
export DENALI_MODAL_SECRET_NAME="denali-dev"
export DENALI_MODAL_PROVIDER_SECRET_NAME="denali-github-provider"
export DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN="${DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN:-https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run}"
export DENALI_ENABLE_SHARED_JIRA_READS="${DENALI_ENABLE_SHARED_JIRA_READS-false}"
if [[ "${DENALI_ENABLE_SHARED_JIRA_READS}" != "true" && "${DENALI_ENABLE_SHARED_JIRA_READS}" != "false" ]]; then
  echo "Refusing development deployment: DENALI_ENABLE_SHARED_JIRA_READS must be true or false." >&2
  exit 2
fi
export DENALI_MODAL_REGION="${DENALI_MODAL_REGION:-us-east}"
export DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED="${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED:-false}"
if [[ "${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED}" != "true" \
  && "${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED}" != "false" ]]; then
  echo "Workspace flag must be literal true or false." >&2
  exit 2
fi
development_modal_origin="${DENALI_DEVELOPMENT_MODAL_ORIGIN:-https://transilience-denali-dev--denali-dev-api.modal.run}"
development_web_origin="${DENALI_DEVELOPMENT_WEB_ORIGIN:-https://denali-dev.transilience.cloud}"

# Fail before migrations or deployment if dedicated ingress credentials are unavailable.
python3 scripts/verify_modal_ingress.py --environment development \
  --modal-origin "${development_modal_origin}" --web-origin "${development_web_origin}" \
  --preflight-only

modal run --env "${dev_modal_environment}" modal_app.py::configuration_status
modal run --env "${dev_modal_environment}" modal_app.py::migrate_database
modal run --env "${dev_modal_environment}" modal_app.py::database_status
modal deploy --env "${dev_modal_environment}" modal_app.py

python3 scripts/verify_modal_ingress.py --environment development \
  --modal-origin "${development_modal_origin}" --web-origin "${development_web_origin}" \
  --include-development-routes

echo "Development smoke checks passed for commit ${head_sha}."
