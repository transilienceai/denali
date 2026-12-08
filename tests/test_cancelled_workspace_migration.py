"""Cancelled operator entrypoints cannot inspect or mutate any environment."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


@pytest.mark.parametrize(
    "script",
    [
        "activate_modal_workspace",
        "migrate_modal_workspace",
        "modal_migration_preflight",
        "provision_modal_migration",
        "transfer_modal_migration_secrets",
    ],
)
@pytest.mark.parametrize("arguments", [[], ["--apply"], ["--help"]])
def test_retired_entrypoint_refuses_before_sdk_import_or_credentials(script, arguments):
    sentinel = "synthetic-must-not-read-or-print"
    result = subprocess.run(
        [sys.executable, "-S", str(ROOT / "scripts" / (script + ".py")), *arguments],
        env={"MODAL_TOKEN_SECRET": sentinel},
        input=sentinel,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "Workspace migration was cancelled; this operator is retired.\n"
    assert sentinel not in result.stderr
