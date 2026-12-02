#!/usr/bin/env bash

set -euo pipefail

confirmed_production=false
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --confirm-production) confirmed_production=true ;;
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
    *) echo "Unrecognized production deployment argument." >&2; exit 2 ;;
  esac
  shift
done
if [[ "${confirmed_production}" != "true" ]]; then
  echo "Refusing production deployment without --confirm-production." >&2
  echo "Normal releases use the protected Deploy Modal production GitHub Actions workflow." >&2
  exit 2
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Refusing production deployment from a dirty worktree." >&2
  exit 2
fi

head_sha="$(git rev-parse HEAD)"
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  if [[ "${GITHUB_REF:-}" != "refs/heads/main" || "${GITHUB_SHA:-}" != "${head_sha}" ]]; then
    echo "Refusing production deployment: workflow source is not the checked-out main SHA." >&2
    exit 2
  fi
else
  if [[ "$(git branch --show-current)" != "main" ]]; then
    echo "Refusing production deployment from a branch other than main." >&2
    exit 2
  fi
fi

git fetch --quiet origin main
if [[ "$(git rev-parse origin/main)" != "${head_sha}" ]]; then
  echo "Refusing production deployment: checked-out main does not match origin/main." >&2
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
if [[ "${DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA}" != "false" ]]; then
  echo "Source schema preparation is restricted to development standby." >&2
  exit 2
fi
if [[ "${DENALI_DEPLOYMENT_WORKSPACE}" == "transilience" \
  && "${DENALI_DEPLOYMENT_EXECUTION_MODE}" != "active" ]]; then
  echo "Production source draining or standby requires the future reviewed cutover gate." >&2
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
target_configuration="$(python3 scripts/modal_deployment_targets.py --environment production \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}")"
IFS=$'\t' read -r target_modal_origin target_web_origin prod_modal_environment \
  target_modal_app target_core_secret <<< "${target_configuration}"
export DENALI_DEPLOYMENT_ENVIRONMENT="${prod_modal_environment}"
export DENALI_DEPLOYMENT_APP="${target_modal_app}"
export DENALI_DEPLOYMENT_REVISION="${head_sha}"
export DENALI_MODAL_APP_NAME="${target_modal_app}"
export DENALI_MODAL_SECRET_NAME="${target_core_secret}"
# Protected workflows select workspace-specific service-user credentials. Local
# emergency use selects the exact named profile rather than the ambient default.
run_modal() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    modal "$@"
  else
    modal "$1" --profile "${DENALI_DEPLOYMENT_WORKSPACE}" "${@:2}"
  fi
}

export DENALI_MODAL_PROVIDER_SECRET_NAME="${DENALI_MODAL_PROVIDER_SECRET_NAME:-denali-github-provider}"
export DENALI_ENABLE_SHARED_JIRA_READS="${DENALI_ENABLE_SHARED_JIRA_READS-false}"
if [[ "${DENALI_ENABLE_SHARED_JIRA_READS}" != "true" && "${DENALI_ENABLE_SHARED_JIRA_READS}" != "false" ]]; then
  echo "Refusing production deployment: DENALI_ENABLE_SHARED_JIRA_READS must be true or false." >&2
  exit 2
fi
export DENALI_MODAL_REGION="${DENALI_MODAL_REGION:-us-east}"
production_modal_origin="${DENALI_PRODUCTION_MODAL_ORIGIN:-${target_modal_origin}}"
production_web_origin="${DENALI_PRODUCTION_WEB_ORIGIN:-${target_web_origin}}"

# For the first production pilot, either keep the bridge completely dark or
# enable only the reviewed Platform production origin and Clerk organization.
shared_origin="${DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN:-}"
allowed_orgs="${DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS:-}"
export DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED="${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED:-false}"
if [[ "${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED}" != "true" \
  && "${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED}" != "false" ]]; then
  echo "Workspace flag must be literal true or false." >&2
  exit 2
fi
if [[ "${DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED}" == "true" \
  && ( -z "${shared_origin}" || -z "${allowed_orgs}" ) ]]; then
  echo "Workspace activation requires the reviewed shared origin and organization." >&2
  exit 2
fi
if [[ -n "${shared_origin}" || -n "${allowed_orgs}" ]]; then
  if [[ "${shared_origin}" != "https://transilience-transilience-platform-prod--transilience-pl-8a9ce7.modal.run" \
    || "${allowed_orgs}" != "org_3K8emWY2vMAQDvm9UaMlZBnrjVt" ]]; then
    echo "Refusing shared-connector activation outside the reviewed production pilot." >&2
    exit 2
  fi
fi

# Fail before migrations or deployment if dedicated ingress credentials are unavailable.
python3 scripts/verify_modal_ingress.py --environment production \
  --modal-origin "${production_modal_origin}" --web-origin "${production_web_origin}" \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}" --expected-revision "${head_sha}" \
  --preflight-only
python3 scripts/prove_modal_deployment_owner.py --environment production \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}"
if [[ "${DENALI_DEPLOYMENT_WORKSPACE}" == "transilience-dev" ]]; then
  if [[ "${GITHUB_ACTIONS:-}" == "true" \
    || -n "${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID:-}" \
    || -n "${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET:-}" ]]; then
    export MODAL_TOKEN_ID="${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID:-}"
    export MODAL_TOKEN_SECRET="${DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET:-}"
  else
    # An ambient legacy token must not override the explicit destination profile.
    unset MODAL_TOKEN_ID MODAL_TOKEN_SECRET
  fi
fi
if [[ "${GITHUB_ACTIONS:-}" == "true" \
  && ( -z "${MODAL_TOKEN_ID:-}" || -z "${MODAL_TOKEN_SECRET:-}" ) ]]; then
  echo "Selected workspace deployment credentials are missing." >&2
  exit 2
fi
python3 scripts/modal_deployment_targets.py --environment production \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" --verify-credentials >/dev/null

required_configuration_groups="core,aws,azure,entra,gcp,google_workspace,github,azure_repos"
run_modal run --env "${prod_modal_environment}" modal_app.py::configuration_status \
  --required-groups "${required_configuration_groups}"
if [[ "${DENALI_DEPLOYMENT_EXECUTION_MODE}" == "active" ]]; then
  run_modal run --env "${prod_modal_environment}" modal_app.py::migrate_database
  run_modal run --env "${prod_modal_environment}" modal_app.py::database_status
fi
run_modal deploy --env "${prod_modal_environment}" modal_app.py \
  --tag "${deployment_tag}"

python3 scripts/verify_modal_ingress.py --environment production \
  --modal-origin "${production_modal_origin}" --web-origin "${production_web_origin}" \
  --workspace "${DENALI_DEPLOYMENT_WORKSPACE}" \
  --execution-mode "${DENALI_DEPLOYMENT_EXECUTION_MODE}" --expected-revision "${head_sha}"

echo "Production smoke checks passed for commit ${head_sha}."
