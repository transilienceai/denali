"""All producers/proofs must retain the full SHA inside Modal's actual deployment-tag limit."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "modal_deployment_tags", ROOT / "scripts" / "modal_deployment_tags.py",
)
assert SPEC and SPEC.loader
tags = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tags)
SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize("mode,code", [("active", "a"), ("standby", "s"),
                                      ("draining", "d"), ("canary", "c")])
def test_compact_tag_roundtrip_keeps_every_sha_character_and_exact_execution_mode(mode, code):
    tag = tags.deployment_tag(mode, SHA)
    assert tag == f"dn-{code}-{SHA}"
    assert len(tag) == 45
    assert tags.parse_deployment_tag(tag) == (mode, SHA)


def test_all_modes_pass_the_sdk_validator_used_by_actual_modal_deploy():
    # This is the deployment-tag validator called by modal.runner, not the
    # unrelated key/value-tag validator (whose limit is different).
    names = pytest.importorskip("modal._utils.name_utils")
    for mode in tags.MODE_CODES:
        assert names.is_valid_tag(tags.deployment_tag(mode, SHA), max_length=50)
        assert not names.is_valid_tag(f"denali-{mode}-{SHA}", max_length=50)


@pytest.mark.parametrize("mode,revision", [
    ("unknown", SHA), ("Active", SHA), ("", SHA), (None, SHA),
    ("active", SHA[:39]), ("active", SHA + "0"), ("active", SHA.upper()),
    ("active", "PRIVATE-INVALID-REVISION"), ("active", None),
])
def test_generation_rejects_unreviewed_mode_or_revision_without_echo(mode, revision):
    with pytest.raises(ValueError) as error:
        tags.deployment_tag(mode, revision)
    assert "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("tag", [
    f"dn-z-{SHA}", f"dn-a-{SHA[:39]}", f"dn-s-{SHA}0", f"dn-c-{SHA.upper()}",
    f"denali-standby-{SHA}", "", None,
])
def test_history_parser_cannot_accept_truncated_legacy_or_unknown_identity(tag):
    with pytest.raises(ValueError):
        tags.parse_deployment_tag(tag)
