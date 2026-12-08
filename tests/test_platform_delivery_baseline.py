"""Real Git topology tests for the narrow legacy-development policy adoption proof."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
HELPER = ROOT / "scripts/select_platform_delivery_base.py"
spec = importlib.util.spec_from_file_location("delivery_baseline_under_test", HELPER)
assert spec and spec.loader
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True, stderr=subprocess.PIPE).strip()


def save(path, content):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    git("add", path)


@pytest.fixture
def history(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git("init", "--initial-branch=main")
    git("config", "user.name", "Synthetic Contributor")
    git("config", "user.email", "synthetic@example.invalid")
    save("README.md", "synthetic base\n")
    git("commit", "-m", "Synthetic common base")
    initial = git("rev-parse", "HEAD")
    git("checkout", "-b", "dev")
    save("dev-history.txt", "retained development history\n")
    git("commit", "-m", "Synthetic legacy development history")
    legacy = git("rev-parse", "HEAD")
    git("checkout", "main")
    save(baseline.CHECKER, "# synthetic reviewed checker\n")
    save(baseline.POLICY, '{"version": 1}\n')
    git("commit", "-m", "Synthetic reviewed main policy")
    main = git("rev-parse", "HEAD")
    git("update-ref", "refs/remotes/origin/main", main)
    git("checkout", "-b", "promotion")
    git("merge", "--strategy=ours", "dev", "-m", "Preserve synthetic dev history")
    assert git("rev-parse", "HEAD^{tree}") == git("rev-parse", main + "^{tree}")
    return {"legacy": legacy, "main": main, "initial": initial}


def test_exact_reviewed_main_promotion_preserves_both_histories_and_records_sha(history):
    selected = baseline.select_baseline(history["legacy"], "dev", history["main"])
    assert selected == {
        "baseline_sha": history["main"], "mode": "reviewed_main_development_adoption",
        "reviewed_main_sha": history["main"],
    }
    git("merge-base", "--is-ancestor", history["main"], "HEAD")
    git("merge-base", "--is-ancestor", history["legacy"], "HEAD")


@pytest.mark.parametrize("branch", ["main", "feature", "development", ""])
def test_missing_policy_on_any_other_base_branch_fails_closed(history, branch):
    with pytest.raises(ValueError, match="only on the development branch"):
        baseline.select_baseline(history["legacy"], branch, history["main"])


@pytest.mark.parametrize("present", [baseline.CHECKER, baseline.POLICY])
def test_partial_existing_policy_never_bootstraps(history, present):
    git("checkout", "--detach", history["legacy"])
    save(present, "synthetic existing policy component\n")
    git("commit", "-m", "Synthetic partial adoption")
    partial = git("rev-parse", "HEAD")
    git("checkout", "promotion")
    with pytest.raises(ValueError, match="partial delivery policy"):
        baseline.select_baseline(partial, "dev", history["main"])


def test_unreviewed_head_tree_change_cannot_hide_behind_reviewed_main_ancestry(history):
    save("unreviewed-runtime.txt", "additional unreviewed source\n")
    git("commit", "-m", "Synthetic unreviewed change")
    with pytest.raises(ValueError, match="exactly match the reviewed main tree"):
        baseline.select_baseline(history["legacy"], "dev", history["main"])


def test_stale_main_pin_is_rejected_even_when_it_was_previously_reviewed(history):
    save("new-main.txt", "newer protected-main source\n")
    git("commit", "-m", "Synthetic newer main")
    git("update-ref", "refs/remotes/origin/main", git("rev-parse", "HEAD"))
    with pytest.raises(ValueError, match="current protected main identity"):
        baseline.select_baseline(history["legacy"], "dev", history["main"])


def test_equal_tree_without_current_reviewed_main_ancestry_is_rejected(history):
    orphan = git("commit-tree", git("rev-parse", "HEAD^{tree}"), "-m", "Synthetic other history")
    git("update-ref", "refs/remotes/origin/main", orphan)
    with pytest.raises(ValueError, match="preserve reviewed main ancestry"):
        baseline.select_baseline(history["legacy"], "dev", orphan)


def test_main_only_head_without_preserved_development_history_is_rejected(history):
    git("checkout", "--detach", history["main"])
    with pytest.raises(ValueError, match="preserve its existing branch history"):
        baseline.select_baseline(history["legacy"], "dev", history["main"])


@pytest.mark.parametrize("branch", ["main", "dev", "feature"])
def test_mature_policy_base_remains_authoritative_despite_new_proposed_tree(history, branch):
    save("proposed.txt", "ordinary proposed source\n")
    git("commit", "-m", "Synthetic proposed change")
    selected = baseline.select_baseline(history["main"], branch, history["legacy"])
    assert selected == {"baseline_sha": history["main"], "mode": "pull_request_base",
                        "reviewed_main_sha": ""}


def test_cli_outputs_only_proven_commit_ids_and_mode(history, tmp_path):
    output = tmp_path / "github-output"
    result = subprocess.run([
        sys.executable, str(HELPER), "--base", history["legacy"], "--base-branch", "dev",
        "--reviewed-main", history["main"], "--github-output", str(output),
    ], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    selected = json.loads(result.stdout)
    assert f"baseline_sha={history['main']}\n" in output.read_text()
    assert selected["reviewed_main_sha"] == history["main"]


def test_cli_rejection_does_not_publish_an_unproven_baseline(history, tmp_path):
    output = tmp_path / "github-output"
    result = subprocess.run([
        sys.executable, str(HELPER), "--base", history["legacy"], "--base-branch", "main",
        "--reviewed-main", history["main"], "--github-output", str(output),
    ], capture_output=True, text=True, check=False)
    assert result.returncode == 1 and not output.exists()
    assert result.stdout == "" and "Traceback" not in result.stderr


def test_workflow_retains_actual_base_and_loads_bootstrap_proof_from_reviewed_main():
    workflow = yaml.safe_load((ROOT / ".github/workflows/platform-delivery.yml").read_text())
    steps = workflow["jobs"]["platform_delivery"]["steps"]
    choose = next(step for step in steps if step.get("id") == "baseline")
    body = choose["run"]
    assert 'echo "baseline_sha=$PLATFORM_BASE_SHA"' in body
    assert 'git show "$reviewed_main:scripts/select_platform_delivery_base.py"' in body
    assert 'python scripts/select_platform_delivery_base.py' not in body
    assert "git/ref/heads/main" in body
    check_steps = [step for step in steps if "PLATFORM_BASE_SHA" in step.get("env", {})
                   and step.get("id") != "baseline"]
    assert len(check_steps) == 2
    assert all(step["env"]["PLATFORM_BASE_SHA"] == (
        "${{ steps.baseline.outputs.baseline_sha }}"
    ) for step in check_steps)
    policy = json.loads((ROOT / baseline.POLICY).read_text())
    assert "scripts/select_platform_delivery_base.py" in policy["watched_paths"]
    assert "tests/test_platform_delivery_baseline.py" in policy["watched_paths"]
