#!/usr/bin/env python3
"""Readiness-only Denali workspace migration operator.

Default commands produce a plan. Stage uses protected reviewed workflows and
read-only snapshots. Development drain is a rehearsal with source restoration.
Traffic cutover and destination activation are deliberately blocked until their
separate protected handoff gate is reviewed. A checkpoint is never authority.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from modal_deployment_targets import deployment_target
from modal_migration_preflight import PROFILE_OVERRIDES

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from denali.deployment_readiness import compare_snapshots  # noqa: E402

TIMEOUT = 25
OUTPUT_LIMIT = 4 * 1024 * 1024
REPOSITORY = "transilienceai/denali"
WORKSPACES = ("transilience", "transilience-dev")
BLOCKED = "cutover and traffic rollback require the next reviewed protected activation gate"
SNAPSHOT_PROGRAM = """
import json, sys
import modal
try:
    value = modal.Function.from_name(
        sys.argv[1], 'migration_readiness_snapshot', environment_name=sys.argv[2]
    ).remote()
    print(json.dumps(value))
except Exception:
    raise SystemExit('read-only migration snapshot unavailable') from None
"""
IDENTITY_PROGRAM = SNAPSHOT_PROGRAM.replace(
    "'migration_readiness_snapshot'", "'migration_execution_identity'",
)


class MigrationFailure(RuntimeError):
    """Only fixed diagnostics and reviewed public identifiers may be printed."""


class CommandUnconfirmed(MigrationFailure):
    """An ambiguous command must be reinspected after backoff, never repeated."""


@dataclass(frozen=True)
class Settings:
    environment: str
    expected_sha: str
    state_file: Path
    modal_bin: str = "modal"
    gh_bin: str = "gh"
    python_bin: str = sys.executable
    deadline_seconds: int = 3600
    source_app_id: str | None = None
    destination_app_id: str | None = None

    def __post_init__(self):
        if self.environment not in {"production", "development"}:
            raise MigrationFailure("unreviewed migration environment")
        if re.fullmatch(r"[0-9a-f]{40}", self.expected_sha) is None:
            raise MigrationFailure("expected SHA must be a complete reviewed commit")
        if not 60 <= self.deadline_seconds <= 7200:
            raise MigrationFailure("migration deadline must be between 60 seconds and two hours")
        if self.state_file.resolve().is_relative_to(ROOT):
            raise MigrationFailure("migration checkpoints must remain outside the repository")
        for value in (self.source_app_id, self.destination_app_id):
            if value is not None and re.fullmatch(r"ap-[A-Za-z0-9]+", value) is None:
                raise MigrationFailure("migration app metadata identifier is invalid")

    @property
    def branch(self):
        return "main" if self.environment == "production" else "dev"

    @property
    def workflow(self):
        return f"deploy-modal-{self.environment}.yml"


class Runner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.deadline = time.monotonic() + settings.deadline_seconds

    def run(self, command, *, profile=None, json_output=True):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise MigrationFailure("operator deadline reached; reinspect before continuing")
        environment = {**os.environ, "NO_COLOR": "1", "CI": "1"}
        if profile is not None:
            if profile not in WORKSPACES:
                raise MigrationFailure("unreviewed Modal profile")
            for name in PROFILE_OVERRIDES:
                environment.pop(name, None)
            # Public SDK config supports this selector. Remove exported API
            # tokens first so they cannot silently override the selected profile.
            environment["MODAL_PROFILE"] = profile
        try:
            result = subprocess.run(
                command, env=environment, capture_output=True, text=True,
                timeout=min(TIMEOUT, remaining), check=False,
            )
        except Exception:
            raise CommandUnconfirmed("operator command unconfirmed; inspect before retry") from None
        if result.returncode or len(result.stdout.encode()) > OUTPUT_LIMIT:
            raise CommandUnconfirmed("operator command unconfirmed; inspect before retry")
        if not json_output:
            return result.stdout.strip()
        try:
            return json.loads(result.stdout)
        except (ValueError, UnicodeError):
            raise MigrationFailure("operator returned unsupported bounded metadata") from None


def checked_identity(identity, settings, workspace, *, modes, allow_prior_revision=False):
    target = deployment_target(settings.environment, workspace)
    revision = identity.get("revision") if isinstance(identity, dict) else None
    expected_revision = revision if allow_prior_revision else settings.expected_sha
    if not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise MigrationFailure("live snapshot revision is unavailable")
    if not isinstance(identity, dict) or identity != {
        "workspace": workspace, "environment": target["modal_environment"],
        "app": target["app"], "execution_mode": identity.get("execution_mode"),
        "revision": expected_revision,
    } or identity["execution_mode"] not in modes:
        raise MigrationFailure("live snapshot deployment identity or mode differs")
    return deepcopy(identity)


def checked_snapshot(value, settings, workspace, *, modes, allow_prior_revision=False):
    checked_identity(
        value.get("deployment") if isinstance(value, dict) else None, settings, workspace,
        modes=modes, allow_prior_revision=allow_prior_revision,
    )
    if (
        value.get("version") != 1 or value.get("read_only") is not True
        or value.get("clerk_environment") != settings.environment
        or re.fullmatch(r"[0-9a-f]{64}", str(value.get("database_fingerprint", ""))) is None
        or not isinstance(value.get("drain"), dict)
        or type(value["drain"].get("ready")) is not bool
    ):
        raise MigrationFailure("live read-only baseline is incomplete or uses another identity")
    required = (
        "schema_versions", "tenant_count", "tenant_mapping_sha256", "connections",
        "evidence_counts", "jobs", "resource_writes", "sampled_at", "clerk_verifier_sha256",
        "provider_identity_sha256",
    )
    if any(key not in value for key in required):
        raise MigrationFailure("live read-only baseline is incomplete")
    def digest(item):
        return isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item)

    def count(item):
        return type(item) is int and item >= 0
    connections, jobs = value["connections"], value["jobs"]
    if (
        not count(value["tenant_count"]) or not digest(value["tenant_mapping_sha256"])
        or not digest(value["clerk_verifier_sha256"])
        or not digest(value["provider_identity_sha256"])
        or not isinstance(connections, dict) or set(connections) != {
            "count", "configuration_sha256", "provider_counts",
        } or not count(connections["count"]) or not digest(connections["configuration_sha256"])
        or not isinstance(connections["provider_counts"], dict)
        or any(not re.fullmatch(r"[a-z_]{1,32}", key) or not count(item)
               for key, item in connections["provider_counts"].items())
        or not isinstance(value["evidence_counts"], dict)
        or any(not re.fullmatch(r"[a-z_]{1,64}", key) or not count(item)
               for key, item in value["evidence_counts"].items())
        or not isinstance(jobs, dict) or set(jobs) != {"validation", "collection", "imports"}
    ):
        raise MigrationFailure("live snapshot count or digest metadata is unsupported")
    for group, rows in jobs.items():
        if not isinstance(rows, list) or len(rows) > 1000:
            raise MigrationFailure("live job metadata exceeds its supported boundary")
        for row in rows:
            allowed = {"id", "tenant_id", "state", "created_at", "lease_expires_at"}
            if group == "collection":
                allowed |= {"connection_id", "collection_kind", "available_at",
                            "checkpoint_sha256", "result_sha256"}
            if not isinstance(row, dict) or set(row) != allowed:
                raise MigrationFailure("live job metadata has unsupported fields")
            for key, item in row.items():
                if key in {"id", "tenant_id", "connection_id"}:
                    valid = re.fullmatch(r"[0-9a-f-]{36}", str(item)) is not None
                elif key.endswith("_sha256"):
                    valid = bool(digest(item))
                elif key in {"created_at", "available_at", "lease_expires_at"}:
                    valid = item is None or re.fullmatch(
                        r"[0-9 TZ:+.\-]{1,80}", str(item)
                    ) is not None
                elif key == "state":
                    valid = item in {"queued", "running"}
                else:
                    valid = isinstance(item, str) and re.fullmatch(r"[a-z_]{1,64}", item)
                if not valid:
                    raise MigrationFailure("live job metadata has unsupported values")
    if not isinstance(value["schema_versions"], list) or len(value["schema_versions"]) > 200 or any(
        not isinstance(item, str) or re.fullmatch(r"[0-9]{3}_[a-z0-9_]+\.sql", item) is None
        for item in value["schema_versions"]
    ):
        raise MigrationFailure("live schema metadata is unsupported")
    writes = value["resource_writes"]
    if not isinstance(writes, list) or len(writes) > 1000 or any(
        not isinstance(item, dict) or set(item) != {"id", "state"}
        or re.fullmatch(r"[0-9a-f-]{36}", str(item.get("id", ""))) is None
        or item.get("state") not in {"approved", "running", "needs_manual_resolution"}
        for item in writes
    ):
        raise MigrationFailure("live resource-write metadata is unsupported")
    drain = value["drain"]
    if set(drain) != {"ready", "blockers", "running", "queued_non_github"} or not all(
        count(drain[key]) for key in ("running", "queued_non_github")
    ) or not isinstance(drain["blockers"], list) or any(
        item not in {"running_durable_jobs", "queued_non_github_jobs",
                     "approved_or_uncertain_resource_writes"} for item in drain["blockers"]
    ) or drain["ready"] != (not drain["running"] and not drain["queued_non_github"] and not writes):
        raise MigrationFailure("live drain metadata is inconsistent")
    if not isinstance(value["sampled_at"], str) or re.fullmatch(
        r"[0-9 TZ:+.\-]{1,80}", value["sampled_at"]
    ) is None:
        raise MigrationFailure("live sample timestamp is unsupported")
    # The private receiver's fixed protocol returns only UUIDs/counts/timestamps
    # and digests. Ignore unrecognized top-level fields in case of version drift.
    return deepcopy({key: value[key] for key in (
        "version", "read_only", "database_fingerprint", "clerk_environment", "deployment",
        "drain", *required,
    )})


class Operations:
    def __init__(self, settings, runner):
        self.settings, self.runner = settings, runner

    def gh(self, *arguments, json_output=True):
        return self.runner.run([self.settings.gh_bin, *arguments], json_output=json_output)

    def modal(self, workspace, *arguments):
        return self.runner.run(
            [self.settings.modal_bin, *arguments, "--profile", workspace], profile=workspace,
        )

    def verify_revision(self):
        local = self.runner.run(["git", "rev-parse", "HEAD"], json_output=False)
        dirty = self.runner.run(["git", "status", "--porcelain"], json_output=False)
        remote = self.gh("api", f"repos/{REPOSITORY}/git/ref/heads/{self.settings.branch}")
        if local != self.settings.expected_sha or dirty or remote.get("object", {}).get(
            "sha"
        ) != self.settings.expected_sha:
            raise MigrationFailure(
                "apply requires a clean checkout of the exact current reviewed ref"
            )
        if self.settings.environment == "development":
            main = self.gh("api", f"repos/{REPOSITORY}/git/ref/heads/main")
            if main.get("object", {}).get("sha") == self.settings.expected_sha:
                return
            comparison = self.gh(
                "api", f"repos/{REPOSITORY}/compare/main...{self.settings.expected_sha}",
            )
            if comparison.get("status") not in {"ahead", "identical"}:
                raise MigrationFailure(
                    "development migration must include the current reviewed main"
                )
            pulls = self.gh(
                "api",
                f"repos/{REPOSITORY}/commits/{self.settings.expected_sha}/pulls?per_page=100",
            )
            if not isinstance(pulls, list) or len(pulls) >= 100 or not any(
                item.get("merge_commit_sha") == self.settings.expected_sha and item.get("merged_at")
                and item.get("base", {}).get("ref") == "dev" for item in pulls
            ):
                raise MigrationFailure(
                    "development migration requires its reviewed dev promotion PR"
                )

    def verify_profiles(self):
        profiles = self.modal("transilience", "profile", "list", "--json")
        if not isinstance(profiles, list) or len(profiles) > 100:
            raise MigrationFailure("Modal profile metadata is unavailable")
        bindings = {item.get("name"): item.get("workspace") for item in profiles}
        if any(bindings.get(name) != name for name in WORKSPACES):
            raise MigrationFailure("Modal profiles do not select the reviewed workspaces")
        for workspace in WORKSPACES:
            text = self.runner.run([
                self.settings.modal_bin, "token", "info", "--profile", workspace,
            ], profile=workspace, json_output=False)
            matches = re.findall(
                r"^Workspace:\s+([A-Za-z0-9_-]+)\s+\((ac-[A-Za-z0-9]+)\)\s*$",
                text, re.MULTILINE,
            )
            target = deployment_target(self.settings.environment, workspace)
            if matches != [(workspace, target["workspace_id"])]:
                raise MigrationFailure("authenticated Modal workspace ownership differs")

    def prerequisites(self):
        environment = "production" if self.settings.environment == "production" else "denali-dev"
        secrets = self.gh(
            "secret", "list", "--repo", REPOSITORY, "--env", environment, "--json", "name",
        )
        if not isinstance(secrets, list) or len(secrets) > 1000:
            raise MigrationFailure("protected deployment credential metadata is unavailable")
        names = {item.get("name") for item in secrets}
        required = {
            "MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET", "DENALI_MODAL_API_PROXY_KEY",
            "DENALI_MODAL_API_PROXY_SECRET", "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID",
            "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET", "DENALI_TRANSILIENCE_DEV_API_PROXY_KEY",
            "DENALI_TRANSILIENCE_DEV_API_PROXY_SECRET",
        }
        missing = sorted(required - names)
        if missing:
            raise MigrationFailure(
                "protected environment credential names missing: " + ", ".join(missing)
            )
        for workspace in WORKSPACES:
            target = deployment_target(self.settings.environment, workspace)
            metadata = self.modal(
                workspace, "secret", "list", "--env", target["modal_environment"], "--json",
            )
            if not isinstance(metadata, list) or len(metadata) > 1000:
                raise MigrationFailure("Modal Secret name metadata is unavailable")
            available = {item.get("name") for item in metadata}
            required_names = {
                target["core_secret"], "denali-github-provider", "shasta-denali-bridge",
            }
            if not required_names <= available:
                raise MigrationFailure(
                    "required source or destination runtime Secret names are absent"
                )

    def app(self, workspace, hint=None):
        target = deployment_target(self.settings.environment, workspace)
        rows = self.modal(
            workspace, "app", "list", "--env", target["modal_environment"], "--json",
            "--limit", "0",
        )
        if not isinstance(rows, list) or len(rows) > 2000:
            raise MigrationFailure("Modal app metadata is unavailable")
        matches = [row for row in rows if row.get("description") == target["app"]]
        deployed = [row for row in matches if row.get("state") == "deployed"]
        if len(deployed) > 1:
            raise MigrationFailure("multiple deployed Modal apps require operator review")
        if deployed:
            # A stopped historical checkpoint is never authority over a fresh
            # deployed app with the same reviewed environment/name.
            hint = deployed[0].get("app_id")
        elif hint is None:
            if len(matches) > 1:
                raise MigrationFailure("multiple historical Modal apps require a verified ID")
            if not matches:
                return None
            hint = matches[0].get("app_id")
        if re.fullmatch(r"ap-[A-Za-z0-9]+", str(hint)) is None:
            raise MigrationFailure("Modal app metadata identifier is unavailable")
        value = self.modal(
            workspace, "app", "info", hint, "--env", target["modal_environment"], "--json",
        )
        if value.get("description") != target["app"] or value.get("app_id") != hint:
            raise MigrationFailure("Modal app identity differs from its reviewed target")
        state = value.get("lifecycle", {}).get("state")
        if state not in {"deployed", "stopped"}:
            raise MigrationFailure("Modal app lifecycle is not stable for readiness staging")
        return {
            "app_id": hint, "state": state,
            "snapshot_available": "migration_readiness_snapshot" in value.get("functions", {}),
            "identity_available": "migration_execution_identity" in value.get("functions", {}),
        }

    def identity(self, workspace):
        target = deployment_target(self.settings.environment, workspace)
        return self.runner.run([
            self.settings.python_bin, "-c", IDENTITY_PROGRAM, target["app"],
            target["modal_environment"],
        ], profile=workspace)

    def database_identity(self, workspace):
        target = deployment_target(self.settings.environment, workspace)
        program = SNAPSHOT_PROGRAM.replace(
            "'migration_readiness_snapshot'", "'migration_database_identity'",
        )
        return self.runner.run([
            self.settings.python_bin, "-c", program, target["app"], target["modal_environment"],
        ], profile=workspace)

    def snapshot(self, workspace):
        target = deployment_target(self.settings.environment, workspace)
        return self.runner.run([
            self.settings.python_bin, "-c", SNAPSHOT_PROGRAM, target["app"],
            target["modal_environment"],
        ], profile=workspace)

    def dispatch(self, workspace, mode, correlation, database_fingerprint, prepare_source_schema):
        self.gh(
            "workflow", "run", self.settings.workflow, "--repo", REPOSITORY,
            "--ref", self.settings.branch, "-f", f"expected_sha={self.settings.expected_sha}",
            "-f", f"workspace={workspace}", "-f", f"execution_mode={mode}",
            "-f", f"migration_run_id={correlation}",
            "-f", f"database_fingerprint={database_fingerprint}",
            "-f", f"prepare_source_schema={str(prepare_source_schema).lower()}", json_output=False,
        )

    def workflow_runs(self):
        result = self.gh(
            "run", "list", "--repo", REPOSITORY, "--workflow", self.settings.workflow,
            "--branch", self.settings.branch, "--event", "workflow_dispatch", "--limit", "30",
            "--json", "databaseId,displayTitle,headSha,status,conclusion,url",
        )
        if not isinstance(result, list) or len(result) > 30:
            raise MigrationFailure("protected workflow metadata is unavailable")
        return result


class Migration:
    def __init__(self, settings, operations, *, clock=time.monotonic, pause=time.sleep):
        self.settings, self.operations, self.clock, self.pause = settings, operations, clock, pause
        self.deadline = clock() + settings.deadline_seconds
        self.state = {"version": 1, "environment": settings.environment,
                      "expected_sha": settings.expected_sha, "scope": "readiness_only"}
        if settings.state_file.exists():
            if settings.state_file.is_symlink():
                raise MigrationFailure("migration checkpoint must not be a symlink")
            if settings.state_file.stat().st_size > OUTPUT_LIMIT:
                raise MigrationFailure("migration checkpoint exceeds its metadata budget")
            try:
                saved = json.loads(settings.state_file.read_text())
            except Exception:
                raise MigrationFailure("migration checkpoint is unreadable") from None
            if any(saved.get(key) != self.state[key] for key in self.state):
                raise MigrationFailure("checkpoint identity differs; choose a new state file")
            # Hints select metadata to reinspect. They never prove readiness.
            workflows, app_ids = saved.get("workflows", {}), saved.get("app_ids", {})
            if (
                not isinstance(workflows, dict) or len(workflows) > 7
                or not isinstance(app_ids, dict)
            ):
                raise MigrationFailure("migration checkpoint hints are invalid")
            for key, value in workflows.items():
                if (
                    key not in ({f"{workspace}/{mode}" for workspace in WORKSPACES
                                 for mode in ("active", "draining", "standby")}
                                | {"transilience/standby/schema"})
                    or not isinstance(value, dict)
                    or re.fullmatch(r"[0-9a-f-]{36}", str(value.get("correlation", ""))) is None
                    or type(value.get("completed")) is not bool
                    or set(value) - {"correlation", "completed", "run_id", "database_fingerprint",
                                     "prepare_source_schema"}
                    or value.get("database_fingerprint") and re.fullmatch(
                        r"[0-9a-f]{64}", str(value["database_fingerprint"])
                    ) is None
                    or "run_id" in value and type(value["run_id"]) is not int
                    or type(value.get("prepare_source_schema", False)) is not bool
                ):
                    raise MigrationFailure("migration checkpoint workflow hints are invalid")
            if any(key not in WORKSPACES or re.fullmatch(r"ap-[A-Za-z0-9]+", str(value)) is None
                   for key, value in app_ids.items()):
                raise MigrationFailure("migration checkpoint app hints are invalid")
            self.state["workflows"] = workflows
            self.state["app_ids"] = app_ids

    def checkpoint(self, phase, **values):
        self.state.update(phase=phase, **values)
        encoded = json.dumps(self.state, sort_keys=True, indent=2)
        if len(encoded.encode()) > OUTPUT_LIMIT:
            raise MigrationFailure("migration checkpoint exceeds its metadata budget")
        path = self.settings.state_file
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + "." + uuid4().hex + ".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(encoded)
        os.replace(temporary, path)

    def ensure_time(self, deadline=None):
        if self.clock() >= (self.deadline if deadline is None else deadline):
            raise MigrationFailure("migration deadline reached; reinspect the recorded workflow")

    def app(self, workspace):
        explicit = self.settings.source_app_id if workspace == "transilience" else (
            self.settings.destination_app_id
        )
        hint = explicit or self.state.get("app_ids", {}).get(workspace)
        value = self.operations.app(workspace, hint)
        if value:
            self.state.setdefault("app_ids", {})[workspace] = value["app_id"]
        return value

    def snapshot(self, workspace, modes):
        self.ensure_time()
        return checked_snapshot(
            self.operations.snapshot(workspace), self.settings, workspace, modes=modes,
        )

    def deploy(
        self, workspace, mode, *, deadline=None, database_fingerprint="",
        prepare_source_schema=False,
    ):
        if prepare_source_schema and not (
            self.settings.environment == "development" and workspace == "transilience"
            and mode == "standby" and re.fullmatch(r"[0-9a-f]{64}", database_fingerprint)
        ):
            raise MigrationFailure(
                "schema preparation is limited to pinned legacy development standby"
            )
        if workspace == "transilience-dev" and re.fullmatch(
            r"[0-9a-f]{64}", database_fingerprint
        ) is None:
            raise MigrationFailure(
                "destination staging requires a fresh source database fingerprint"
            )
        self.operations.verify_revision()
        key = f"{workspace}/{mode}" + ("/schema" if prepare_source_schema else "")
        previous = self.state.setdefault("workflows", {}).get(key, {})
        correlation = previous.get("correlation") if not previous.get("completed") else None
        if correlation and previous.get("database_fingerprint", "") != database_fingerprint:
            raise MigrationFailure("pending workflow database pin differs; inspect before retry")
        if correlation and previous.get("prepare_source_schema", False) != prepare_source_schema:
            raise MigrationFailure("pending workflow schema selector differs; inspect before retry")
        if correlation is None:
            correlation = str(uuid4())
            self.state["workflows"][key] = {
                "correlation": correlation, "completed": False,
                "database_fingerprint": database_fingerprint,
                "prepare_source_schema": prepare_source_schema,
            }
            self.checkpoint("workflow_dispatch_pending")
            self.operations.dispatch(
                workspace, mode, correlation, database_fingerprint, prepare_source_schema,
            )
        return self.wait_workflow(key, deadline=deadline)

    def wait_workflow(self, key, *, deadline=None):
        correlation = self.state["workflows"][key]["correlation"]
        if re.fullmatch(r"[0-9a-f-]{36}", str(correlation)) is None:
            raise MigrationFailure("checkpoint workflow hint is invalid")
        while True:
            self.ensure_time(deadline)
            matches = [item for item in self.operations.workflow_runs() if (
                correlation in str(item.get("displayTitle", ""))
                and item.get("headSha") == self.settings.expected_sha
            )]
            if len(matches) > 1:
                raise MigrationFailure("workflow correlation is ambiguous; inspect before retry")
            if matches:
                run = matches[0]
                run_id = run.get("databaseId")
                if type(run_id) is not int:
                    raise MigrationFailure("protected workflow identity is unavailable")
                self.state["workflows"][key]["run_id"] = run_id
                if run.get("status") == "completed":
                    self.state["workflows"][key]["completed"] = True
                    self.checkpoint("workflow_completed")
                    if run.get("conclusion") != "success":
                        raise MigrationFailure(
                            "protected workflow failed; inspect its recorded run"
                        )
                    return
            self.pause(10)

    def stage(self):
        self.operations.verify_revision()
        self.operations.verify_profiles()
        self.operations.prerequisites()
        # Detect an already-active or unverifiable destination before making
        # even a source-preparation deployment. Never create two active graphs.
        target = self.app("transilience-dev")
        target_before = None
        if target and target["state"] != "stopped":
            if not target["snapshot_available"]:
                raise MigrationFailure("existing destination lacks a verified standby baseline")
            target_before = checked_snapshot(
                self.operations.snapshot("transilience-dev"), self.settings, "transilience-dev",
                modes={"standby"}, allow_prior_revision=True,
            )
        source = self.app("transilience")
        if source is None:
            raise MigrationFailure(
                "source baseline unavailable; supply its verified stopped app ID"
            )
        source_mode = "standby" if source["state"] == "stopped" else "active"
        needs_preparation = source["state"] == "stopped" or not source["snapshot_available"]
        if not needs_preparation:
            identity = checked_identity(
                self.operations.identity("transilience"), self.settings, "transilience",
                modes={"active", "standby"}, allow_prior_revision=True,
            )
            source_mode = identity["execution_mode"]
            needs_preparation = identity.get("revision") != self.settings.expected_sha
        if self.settings.environment == "production" and source_mode != "active":
            raise MigrationFailure(
                "production source is inactive; restore it before readiness staging"
            )
        pending = self.state.get("workflows", {}).get(f"transilience/{source_mode}")
        if needs_preparation or pending and not pending["completed"]:
            self.deploy("transilience", source_mode)
        if self.settings.environment == "development" and source_mode == "standby":
            identity = self.operations.database_identity("transilience")
            checked_identity(
                identity.get("deployment"), self.settings, "transilience", modes={"standby"},
            )
            fingerprint = identity.get("database_fingerprint", "")
            if re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)) is None or identity.get(
                "clerk_environment"
            ) != "development":
                raise MigrationFailure("cold development database configuration pin is unavailable")
            # Preparation stays standby and is limited to the original dev
            # workspace. No cron/claim is enabled just to upgrade its schema.
            self.deploy(
                "transilience", "standby", database_fingerprint=fingerprint,
                prepare_source_schema=True,
            )
        before = self.snapshot("transilience", {source_mode})
        self.checkpoint("source_baseline_recorded", source_baseline=before)
        needs_staging = target_before is None or target_before["deployment"][
            "revision"
        ] != self.settings.expected_sha
        pending = self.state.get("workflows", {}).get("transilience-dev/standby")
        if needs_staging or pending and not pending["completed"]:
            self.deploy(
                "transilience-dev", "standby", database_fingerprint=before["database_fingerprint"],
            )
        after = self.snapshot("transilience-dev", {"standby"})
        source_now = self.snapshot("transilience", {source_mode})
        differences = sorted(set(
            compare_snapshots(before, source_now) + compare_snapshots(before, after)
            + compare_snapshots(source_now, after)
        ))
        stable = set(differences) - {"jobs", "evidence_counts", "resource_writes"}
        if stable or source_mode == "standby" and differences:
            raise MigrationFailure("source and standby metadata differ; no activation is permitted")
        self.checkpoint(
            "destination_staged_standby", source_observed=source_now, destination_baseline=after,
            changing_metadata=differences, remaining=[BLOCKED],
        )
        return {"phase": "destination_staged_standby", "source_mode": source_mode,
                "destination_mode": "standby", "migration_complete": False,
                "remaining": [BLOCKED]}

    def drain_rehearsal(self):
        if self.settings.environment != "development":
            raise MigrationFailure("production drain is blocked in the readiness-only release")
        if self.settings.deadline_seconds < 1800:
            raise MigrationFailure(
                "development drain requires at least 30 minutes including recovery"
            )
        self.operations.verify_revision()
        self.operations.verify_profiles()
        self.operations.prerequisites()
        source = self.snapshot("transilience", {"active"})
        target = self.snapshot("transilience-dev", {"standby"})
        if set(compare_snapshots(source, target)) - {"jobs", "evidence_counts", "resource_writes"}:
            raise MigrationFailure("source and destination stable baselines differ")
        operation_deadline = self.deadline - 900
        self.checkpoint("development_drain_baseline_recorded", drain_source_baseline=source)
        initiated = False
        problem = None
        result = None
        try:
            initiated = True
            self.deploy("transilience", "draining", deadline=operation_deadline)
            while True:
                self.ensure_time(operation_deadline)
                drained = self.snapshot("transilience", {"draining"})
                if drained["drain"]["ready"]:
                    break
                self.pause(10)
            standby = self.snapshot("transilience-dev", {"standby"})
            changed_stable = set(compare_snapshots(source, drained)) - {
                "jobs", "evidence_counts", "resource_writes",
            }
            if changed_stable:
                raise MigrationFailure("source stable baseline changed during drain rehearsal")
            if compare_snapshots(drained, standby):
                raise MigrationFailure("drained source and standby evidence or jobs differ")
            self.checkpoint("development_drain_proof_recorded", drained_baseline=drained)
            result = {"phase": "development_drain_rehearsal_passed", "migration_complete": False}
        except MigrationFailure as error:
            problem = error
        finally:
            if initiated:
                try:
                    if isinstance(problem, CommandUnconfirmed):
                        self.pause(30)
                    pending = self.state.get("workflows", {}).get("transilience/draining", {})
                    if pending and not pending.get("completed"):
                        try:
                            self.wait_workflow("transilience/draining")
                        except MigrationFailure:
                            # A failed terminal run may have deployed draining
                            # before its smoke check failed. Restore afterward.
                            if not pending.get("completed"):
                                raise
                    # Reinspect before recovery. A stale checkpoint cannot
                    # authorize source activation opposite an active target.
                    self.snapshot("transilience-dev", {"standby"})
                    current = self.snapshot("transilience", {"active", "draining"})
                    if current["deployment"]["execution_mode"] != "active":
                        self.deploy("transilience", "active")
                    self.snapshot("transilience", {"active"})
                    self.checkpoint("development_source_restored_active")
                except MigrationFailure:
                    self.checkpoint("source_restoration_unconfirmed", needed_action=(
                        "inspect the recorded transilience/active workflow correlation; "
                        "restore the reviewed source active workflow only after "
                        "confirming target standby"
                    ))
                    recovery = self.state.get("workflows", {}).get("transilience/active", {})
                    raise MigrationFailure(
                        "source restoration unconfirmed; transilience/active workflow "
                        f"run {recovery.get('run_id', 'unavailable')} correlation "
                        f"{recovery.get('correlation', 'unavailable')}; inspect before retry"
                    ) from None
        if problem:
            raise problem
        return {**result, "source_restored_active": True, "remaining": [BLOCKED]}

    def status(self):
        self.operations.verify_profiles()
        result = {"scope": "readiness_only", "migration_complete": False, "workspaces": {}}
        for workspace in WORKSPACES:
            app = self.app(workspace)
            entry = {"app": app, "baseline": "unavailable"}
            if app and app["state"] == "deployed" and app["snapshot_available"]:
                value = self.snapshot(workspace, {"active", "draining", "standby"})
                entry = {"app": app, "deployment": value["deployment"], "drain": value["drain"],
                         "read_only": True, "database_fingerprint": value["database_fingerprint"]}
            result["workspaces"][workspace] = entry
        result["remaining"] = [BLOCKED]
        return result


def plan(settings, action):
    command = [settings.python_bin, "scripts/migrate_modal_workspace.py", "stage",
               "--environment", settings.environment, "--expected-sha", settings.expected_sha,
               "--state-file", str(settings.state_file), "--apply"]
    return {
        "scope": "readiness_only", "action": action, "effects": False,
        "migration_complete": False, "stage_command": command,
        "implemented": ["plan", "stage", "status", "development_drain_rehearsal_with_restoration"],
        "blocked": [BLOCKED, "production drain", "nonactive production source deployment"],
        "requirements": [
            "clean exact reviewed main/dev checkout and matching explicit Modal profiles",
            "both workspace deployment and ingress credential names in the protected environment",
            "complete authoritative runtime Secrets and reviewed provider trust readiness",
            "cold source must bootstrap reviewed standby before a database baseline can be claimed",
            "resumed phases reinspect live metadata; checkpoints never authorize activation",
        ],
    }


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="plan", choices=(
        "plan", "stage", "drain", "cutover", "rollback", "status",
    ))
    parser.add_argument("--environment", choices=("production", "development"), required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--state-file", type=Path)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--modal-bin", default="modal")
    parser.add_argument("--gh-bin", default="gh")
    parser.add_argument("--python-bin", default=sys.executable)
    parser.add_argument("--deadline-seconds", type=int, default=3600)
    parser.add_argument("--source-app-id")
    parser.add_argument("--destination-app-id")
    options = parser.parse_args(arguments)
    try:
        settings = Settings(**{
            key: value for key, value in vars(options).items() if key not in {"action", "apply"}
            and key != "state_file"
        }, state_file=options.state_file or Path(tempfile.gettempdir()) / (
            f"denali-workspace-readiness-{options.environment}.json"
        ))
        if options.action == "plan" or not options.apply and options.action != "status":
            result = plan(settings, options.action)
        elif options.action in {"cutover", "rollback"}:
            raise MigrationFailure(BLOCKED + "; no effects performed")
        else:
            migration = Migration(settings, Operations(settings, Runner(settings)))
            result = {
                "stage": migration.stage, "drain": migration.drain_rehearsal,
                "status": migration.status,
            }[options.action]()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except MigrationFailure as error:
        print(f"Migration readiness stopped: {error}", file=sys.stderr)
        return 1
    except Exception:
        print("Migration readiness unconfirmed; inspect metadata before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
