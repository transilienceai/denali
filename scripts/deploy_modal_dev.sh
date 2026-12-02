#!/usr/bin/env bash

set -euo pipefail

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --prepare-source-schema) export DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA=true ;;
    --workspace|--execution-mode|--database-fingerprint)
      if [[ "$#" -lt 2 ]]; then echo "Missing deployment selector value." >&2; exit 2; fi
      if [[ "$1" == "--workspace" ]]; then
        export DENALI_DEPLOYMENT_WORKSPACE="$2"
      elif [[ "$1" == "--execution-mode" ]]; then
        export DENALI_DEPLOYMENT_EXECUTION_MODE="$2"
      else
        export DENALI_DEPLOYMENT_DATABASE_FINGERPRINT="$2"
      fi
      shift
      ;;
    *) echo "Unrecognized development deployment argument." >&2; exit 2 ;;
  esac
  shift
done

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

export DENALI_DEPLOYMENT_WORKSPACE="${DENALI_DEPLOYMENT_WORKSPACE-transilience}"
export DENALI_DEPLOYMENT_DATABASE_FINGERPRINT="${DENALI_DEPLOYMENT_DATABASE_FINGERPRINT:-${DENALI_ACTIVE_DATABASE_FINGERPRINT:-}}"
if [[ "${DENALI_DEPLOYMENT_WORKSPACE}" == "transilience-dev" \
  && -z "${DENALI_DEPLOYMENT_EXECUTION_MODE+x}" ]]; then
  echo "A destination workspace deployment requires an explicit execution mode." >&2
  exit 2
fi
export DENALI_DEPLOYMENT_EXECUTION_MODE="${DENALI_DEPLOYMENT_EXECUTION_MODE-active}"
case "${DENALI_DEPLOYMENT_EXECUTION_MODE}" in
  active|draining|standby|canary) ;;
  *) echo "Refusing unreviewed deployment execution mode." >&2; exit 2 ;;
esac
deployment_tag="$(python3 scripts/modal_deployment_tags.py \
  --mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}" --revision "${head_sha}")"
export DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA="${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA-false}"
case "${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA}" in
  true|false) ;;
  *) echo "Source schema preparation flag must be literal true or false." >&2; exit 2 ;;
esac
if [[ "${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA}" == "true" \
  && ( "${DENALI_DEPLOYMENT_WORKSPACE}" != "transilience" \
    || "${DENALI_DEPLOYMENT_EXECUTION_MODE}" != "standby" \
    || ! "${DENALI_DEPLOYMENT_DATABASE_FINGERPRINT:-}" =~ ^[0-9a-f]{64}$ ) ]]; then
  echo "Source schema preparation requires development source standby and its database pin." >&2
  exit 2
fi
if [[ "${DENALI_DEPLOYMENT_WORKSPACE}" == "transilience-dev" \
  && ! "${DENALI_DEPLOYMENT_DATABASE_FINGERPRINT:-}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Destination deployment requires a reviewed database fingerprint." >&2
  exit 2
fi
if [[ -n "${DENALI_DEPLOYMENT_DATABASE_FINGERPRINT:-}" \
  && ! "${DENALI_DEPLOYMENT_DATABASE_FINGERPRINT}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Deployment database fingerprint is invalid." >&2
  exit 2
fi
target_configuration="$(python3 scripts/modal_deployment_targets.py --environment development \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}")"
IFS=$'\t' read -r target_modal_origin target_web_origin dev_modal_environment \
  target_modal_app target_core_secret <<< "${target_configuration}"
export DENALI_DEPLOYMENT_ENVIRONMENT="${dev_modal_environment}"
export DENALI_DEPLOYMENT_APP="${target_modal_app}"
export DENALI_DEPLOYMENT_REVISION="${head_sha}"
export DENALI_MODAL_APP_NAME="${target_modal_app}"
export DENALI_MODAL_SECRET_NAME="${target_core_secret}"
run_modal() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    modal "$@"
  else
    modal "$1" --profile "${DENALI_DEPLOYMENT_WORKSPACE}" "${@:2}"
  fi
}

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
development_modal_origin="${DENALI_DEVELOPMENT_MODAL_ORIGIN:-${target_modal_origin}}"
development_web_origin="${DENALI_DEVELOPMENT_WEB_ORIGIN:-${target_web_origin}}"

# Fail before migrations or deployment if dedicated ingress credentials are unavailable.
python3 scripts/verify_modal_ingress.py --environment development \
  --modal-origin "${development_modal_origin}" --web-origin "${development_web_origin}" \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}" --expected-revision "${head_sha}" \
  --preflight-only
python3 scripts/prove_modal_deployment_owner.py --environment development \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}"
if [[ "${DENALI_DEPLOYMENT_WORKSPACE}" == "transilience-dev" ]]; then
  if [[ "${GITHUB_ACTIONS:-}" == "true" \
    || -n "${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID:-}" \
    || -n "${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET:-}" ]]; then
    export MODAL_TOKEN_ID="${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID:-}"
    export MODAL_TOKEN_SECRET="${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET:-}"
  else
    unset MODAL_TOKEN_ID MODAL_TOKEN_SECRET
  fi
fi
if [[ "${GITHUB_ACTIONS:-}" == "true" \
  && ( -z "${MODAL_TOKEN_ID:-}" || -z "${MODAL_TOKEN_SECRET:-}" ) ]]; then
  echo "Selected workspace deployment credentials are missing." >&2
  exit 2
fi
python3 scripts/modal_deployment_targets.py --environment development \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" --verify-credentials >/dev/null

run_modal run --env "${dev_modal_environment}" modal_app.py::configuration_status
if [[ "${DENALI_DEPLOYMENT_EXECUTION_MODE}" == "active" \
  || "${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA}" == "true" ]]; then
  run_modal run --env "${dev_modal_environment}" modal_app.py::migrate_database
fi
# The preparation exception applies only to the one-time migration invocation.
# Never retain migration authority in the deployed standby function graph.
export DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA=false
if [[ "${DENALI_DEPLOYMENT_EXECUTION_MODE}" == "active" ]]; then
  run_modal run --env "${dev_modal_environment}" modal_app.py::database_status
fi
run_modal deploy --env "${dev_modal_environment}" modal_app.py \
  --tag "${deployment_tag}"

python3 scripts/verify_modal_ingress.py --environment development \
  --modal-origin "${development_modal_origin}" --web-origin "${development_web_origin}" \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}" --expected-revision "${head_sha}" \
  --include-development-routes

echo "Development smoke checks passed for commit ${head_sha}."
