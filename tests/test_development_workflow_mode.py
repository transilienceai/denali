"""The development-only cold promotion selector stays inside its protected job."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())


def test_development_push_can_stage_from_its_protected_environment():
    development = workflow("deploy-modal-development.yml")
    job = development["jobs"]["deploy"]
    assert job["environment"]["name"] == "denali-dev"
    assert job["env"]["DENALI_DEPLOYMENT_EXECUTION_MODE"] == (
        "${{ github.event_name == 'workflow_dispatch' && inputs.execution_mode "
        "|| vars.DENALI_DEVELOPMENT_EXECUTION_MODE || 'active' }}"
    )
    assert "DENALI_DEVELOPMENT_EXECUTION_MODE" not in str(development.get("env", {}))
    assert "DENALI_DEVELOPMENT_EXECUTION_MODE" not in development["run-name"]


def test_production_never_uses_the_development_promotion_selector():
    production = workflow("deploy-modal-production.yml")
    assert "DENALI_DEVELOPMENT_EXECUTION_MODE" not in str(production)
    assert production["jobs"]["deploy"]["env"]["DENALI_DEPLOYMENT_EXECUTION_MODE"] == (
        "${{ github.event_name == 'workflow_dispatch' && inputs.execution_mode || 'active' }}"
    )
