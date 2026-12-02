#!/usr/bin/env python3
"""Protected, single-owner Modal handoff with a read-only UI canary and timed recovery.

Plan is the default. Effects are available only inside the dedicated protected workflow,
from its exact reviewed checkout. Only an exact preflight manifest of hard-expired
AWS runtime jobs may be terminalized after source drain; no connection, permission,
evidence, checkpoint, retry or dispatch is changed. A local checkpoint or a UI
receipt never establishes ownership.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from modal_deployment_tags import deployment_tag
from modal_deployment_targets import deployment_target
from prove_modal_deployment_owner import Access, prove_opposite_retired

REPOSITORY = "transilienceai/denali"
ROOT = Path(__file__).resolve().parents[1]
METADATA_TIMEOUT = 25
RESPONSE_LIMIT = 4 * 1024 * 1024
CONFIG_KEYS = (
    "database_fingerprint",
    "schema_versions",
    "tenant_count",
    "tenant_mapping_sha256",
    "connections",
    "clerk_environment",
    "clerk_verifier_sha256",
    "provider_identity_sha256",
)
FROZEN_KEYS = (*CONFIG_KEYS, "evidence_counts", "evidence_fingerprints", "jobs", "resource_writes")
WORKSPACES = ("transilience", "transilience-dev")


class HandoffFailure(RuntimeError):
    """Only fixed diagnostics cross the protected operator boundary."""


class UnconfirmedOperation(HandoffFailure):
    """The command may have applied. Inspect live metadata before another mutation."""


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


HTTP_PROGRAM = r"""
import json, sys, time, urllib.request
class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None
try:
    v=json.load(sys.stdin)
    headers={'Accept':'application/json','Cache-Control':'no-store'}
    if v['token']: headers['Authorization']='Bearer '+v['token']
    body=None
    if v['payload'] is not None:
        headers['Content-Type']='application/json'
        body=json.dumps(v['payload'],separators=(',',':')).encode()
    request=urllib.request.Request(v['url'],data=body,method=v['method'],headers=headers)
    with urllib.request.build_opener(NoRedirects()).open(request,timeout=v['timeout']) as response:
        body=response.read(4194305)
        if len(body)>4194304: raise ValueError()
        value={} if response.status==204 or not body else json.loads(body)
        print(json.dumps(value,separators=(',',':')))
except Exception:
    raise SystemExit(1) from None
"""


def bounded_json(url, *, token="", method="GET", payload=None, opener=None, timeout=25):
    """One subprocess deadline includes DNS/connect/headers/slow chunked bodies.

    Credentials/payload go through stdin, never command arguments or child logs.
    The injected opener is only a deterministic unit-test seam.
    """
    try:
        timeout = min(METADATA_TIMEOUT, timeout)
        if timeout <= 0:
            raise ValueError
        if opener is None:
            result = subprocess.run(
                [sys.executable, "-c", HTTP_PROGRAM],
                input=json.dumps(
                    {
                        "url": url,
                        "token": token,
                        "method": method,
                        "payload": payload,
                        "timeout": timeout,
                    }
                ),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode or len(result.stdout.encode()) > RESPONSE_LIMIT:
                raise ValueError
            return json.loads(result.stdout)
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            url,
            data=None if payload is None else json.dumps(payload, separators=(",", ":")).encode(),
            method=method,
            headers=headers,
        )
        with opener.open(request, timeout=timeout) as response:
            body = response.read(RESPONSE_LIMIT + 1)
            if len(body) > RESPONSE_LIMIT:
                raise ValueError
            return {} if response.status == 204 or not body else json.loads(body)
    except Exception:
        raise UnconfirmedOperation("bounded service operation is unconfirmed") from None


@dataclass(frozen=True)
class Settings:
    environment: str
    expected_sha: str
    run_id: str
    actor: str
    destination: str = "transilience-dev"
    decision_seconds: int = 300
    recovery_seconds: int = 300

    def __post_init__(self):
        deployment_target(self.environment, self.destination)
        if re.fullmatch(r"[0-9a-f]{40}", self.expected_sha) is None:
            raise HandoffFailure("handoff requires a full reviewed revision")
        try:
            if str(UUID(self.run_id)) != self.run_id:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise HandoffFailure("handoff requires a canonical unique transaction ID") from None
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", self.actor) is None:
            raise HandoffFailure("initiating GitHub actor is unavailable")
        if not 60 <= self.decision_seconds <= 300 or not 120 <= self.recovery_seconds <= 300:
            raise HandoffFailure("initial handoff budget may not exceed five plus five minutes")

    @property
    def source(self):
        return next(value for value in WORKSPACES if value != self.destination)

    @property
    def branch(self):
        return "main" if self.environment == "production" else "dev"

    @property
    def protected_environment(self):
        return "production" if self.environment == "production" else "denali-dev"

    @property
    def receipt_context(self):
        environment = "prod" if self.environment == "production" else "dev"
        return f"denali-handoff/{environment}/{self.run_id}/{self.expected_sha}"


def checked_snapshot(value, settings, workspace, modes, *, frozen=False):
    target = deployment_target(settings.environment, workspace)
    identity = {
        "workspace": workspace,
        "environment": target["modal_environment"],
        "app": target["app"],
        "execution_mode": (value.get("deployment") or {}).get("execution_mode")
        if isinstance(value, dict)
        else None,
        "revision": settings.expected_sha,
    }
    if (
        not isinstance(value, dict)
        or value.get("deployment") != identity
        or identity["execution_mode"] not in modes
        or value.get("read_only") is not True
        or value.get("version") != 1
        or value.get("clerk_environment") != settings.environment
        or re.fullmatch(r"[0-9a-f]{64}", str(value.get("database_fingerprint", ""))) is None
        or any(key not in value for key in (*CONFIG_KEYS, "drain", "jobs"))
    ):
        raise HandoffFailure("live handoff identity or database baseline differs")
    if frozen and (
        value.get("drain", {}).get("ready") is not True
        or any(key not in value for key in FROZEN_KEYS)
        or not isinstance(value["evidence_fingerprints"], dict)
        or any(
            not isinstance(row, dict)
            or type(row.get("count")) is not int
            or row["count"] < 0
            or re.fullmatch(r"[0-9a-f]{64}", str(row.get("rows_sha256", ""))) is None
            for row in value["evidence_fingerprints"].values()
        )
    ):
        raise HandoffFailure("quiescent full-evidence baseline is unavailable")
    return deepcopy(value)


def unchanged(before, after, *, frozen=False):
    keys = FROZEN_KEYS if frozen else CONFIG_KEYS
    if any(key not in before or key not in after or before[key] != after[key] for key in keys):
        raise HandoffFailure("stored configuration or retained evidence changed during handoff")


def receipt_accepted(rows, settings, *, not_before):
    """The initiating person must accept this canary, not another SHA or old run."""
    if not isinstance(rows, list) or len(rows) > 100:
        raise HandoffFailure("bounded acceptance receipt metadata is unavailable")
    matches = [
        row
        for row in rows
        if isinstance(row, dict) and row.get("context") == settings.receipt_context
    ]
    if not matches:
        return False
    latest = matches[0]
    from datetime import datetime

    try:
        created = datetime.fromisoformat(latest["created_at"].replace("Z", "+00:00")).timestamp()
    except Exception:
        raise HandoffFailure("acceptance receipt timestamp is invalid") from None
    return (
        latest.get("state") == "success"
        and latest.get("sha", settings.expected_sha) == settings.expected_sha
        and latest.get("url")
        == (f"https://api.github.com/repos/{REPOSITORY}/statuses/{settings.expected_sha}")
        and latest.get("creator", {}).get("login", "").lower() == settings.actor.lower()
        and created >= not_before
    )


def frozen_source_policy(original, scopes, *, team_policy=None):
    """Preserve existing restrictions; intersect only targeted scopes with non-Git sources."""
    policy = {} if original is None else deepcopy(original)
    if not isinstance(policy, dict):
        raise HandoffFailure("Vercel deployment-source policy shape is unsupported")
    rules = policy.get("deploymentSources") or []
    if not isinstance(rules, list) or len(rules) > 50:
        raise HandoffFailure("Vercel deployment-source policy rules are unsupported")
    known = {"git", "cli", "rest-api", "deploy-hook", "integration", "v0"}
    targeted = {json.dumps(scope, sort_keys=True) for scope in scopes}
    effective = {}
    retained = []
    for rule in rules:
        if (
            not isinstance(rule, dict)
            or set(rule) != {"enabled", "environments", "sources"}
            or type(rule["enabled"]) is not bool
            or not isinstance(rule["environments"], list)
            or not isinstance(rule["sources"], list)
            or not set(rule["sources"]) <= known
        ):
            raise HandoffFailure("Vercel deployment-source policy rules are unsupported")
        remaining = []
        for scope in rule["environments"]:
            key = json.dumps(scope, sort_keys=True)
            if key not in targeted:
                remaining.append(scope)
                continue
            if key in effective:
                raise HandoffFailure("overlapping Vercel source rules require explicit review")
            effective[key] = set(rule["sources"]) if rule["enabled"] else known
        if remaining:
            retained.append({**deepcopy(rule), "environments": remaining})
    inherited = {} if team_policy is None else team_policy
    if not isinstance(inherited, dict):
        raise HandoffFailure("inherited Vercel source policy is unavailable")
    team_rules = inherited.get("deploymentSources") or []
    if not isinstance(team_rules, list):
        raise HandoffFailure("inherited Vercel source policy is unavailable")
    for scope in scopes:
        key = json.dumps(scope, sort_keys=True)
        if key in effective:
            prior = effective[key]
        else:
            matches = [
                rule
                for rule in team_rules
                if isinstance(rule, dict) and scope in (rule.get("environments") or [])
            ]
            if len(matches) > 1:
                raise HandoffFailure("overlapping inherited Vercel source rules require review")
            if matches:
                rule = matches[0]
                if (
                    type(rule.get("enabled")) is not bool
                    or not isinstance(rule.get("sources"), list)
                    or not set(rule["sources"]) <= known
                ):
                    raise HandoffFailure("inherited Vercel source rule is unsupported")
                prior = set(rule["sources"]) if rule["enabled"] else known
            else:
                prior = known
        allowed = prior - {"git"}
        if not {"cli", "rest-api"} <= allowed:
            raise HandoffFailure(
                "existing source policy does not permit reviewed CLI and REST artifacts"
            )
        retained.append(
            {"enabled": True, "environments": [deepcopy(scope)], "sources": sorted(allowed)}
        )
    policy["deploymentSources"] = retained
    return policy


class Vercel:
    """Fixed-team/project operations; only public route variables are written."""

    def __init__(self, settings, values, *, request=bounded_json, pause=time.sleep):
        self.settings, self.values, self.request, self.pause = settings, values, request, pause
        self.token = values.get("DENALI_MIGRATION_VERCEL_TOKEN", "")
        self.project_id = values.get("DENALI_MIGRATION_VERCEL_PROJECT_ID", "")
        self.team_id = values.get("DENALI_MIGRATION_VERCEL_TEAM_ID", "")
        if (
            not self.token
            or re.fullmatch(r"prj_[A-Za-z0-9]+", self.project_id) is None
            or (re.fullmatch(r"team_[A-Za-z0-9]+", self.team_id) is None)
        ):
            raise HandoffFailure(
                "protected Vercel migration authority or fixed project IDs missing"
            )
        self.domain = urllib.parse.urlsplit(
            deployment_target(settings.environment)["web_origin"]
        ).netloc
        self.project = None
        self.pending_publication = None
        self.noop_publication = False
        self.staged_candidate = None
        self.original_policy = None
        self.original_team_policy = None
        self.frozen_policy = None
        self.freeze_attempted = False
        self.cancelled_builds = set()
        self.policy_write_unconfirmed = False
        self.pending_policy = None

    def api(self, path, *, method="GET", payload=None, scoped=True):
        separator = "&" if "?" in path else "?"
        return self.request(
            "https://api.vercel.com"
            + path
            + (separator + urllib.parse.urlencode({"teamId": self.team_id}) if scoped else ""),
            token=self.token,
            method=method,
            payload=payload,
        )

    def preflight(self, *, minimum_valid_until):
        token = self.api("/v5/user/tokens/current", scoped=False).get("token", {})
        if token.get("kind") != "access-token" or token.get("revokedAt") or token.get("leakedAt"):
            raise HandoffFailure("Vercel migration credential is not a healthy dedicated token")
        expiries = [token.get("expiresAt")]
        scopes = token.get("scopes")
        if not isinstance(scopes, list) or not any(
            scope.get("type") == "team" and scope.get("teamId") == self.team_id for scope in scopes
        ):
            raise HandoffFailure("Vercel token is not scoped to the reviewed team")
        expiries += [
            scope.get("expiresAt")
            for scope in scopes
            if scope.get("type") == "team" and scope.get("teamId") == self.team_id
        ]
        if any(
            value is not None
            and (type(value) not in {int, float} or value / 1000 < (minimum_valid_until))
            for value in expiries
        ):
            raise HandoffFailure("Vercel migration authority expires before reserved recovery")
        project = self.api("/v9/projects/" + self.project_id)
        link = project.get("link", {})
        if (
            project.get("id") != self.project_id
            or project.get("accountId") != self.team_id
            or link.get("type") != "github"
            or link.get("org") != "transilienceai"
            or link.get("repo") != "denali"
        ):
            raise HandoffFailure("Vercel project identity or source repository differs")
        if self.settings.environment == "development" and not any(
            item.get("slug") == "denali-dev" for item in project.get("customEnvironments", [])
        ):
            raise HandoffFailure("isolated Vercel development environment is missing")
        self.project = project
        prior = self.alias()
        if (
            self.settings.environment == "production"
            and project.get("targets", {}).get("production", {}).get("id") != prior
        ):
            raise HandoffFailure(
                "stable production alias differs from the project production target"
            )
        return prior

    def alias(self):
        value = self.api("/v4/aliases/" + self.domain)
        identifier = value.get("deploymentId") or (value.get("deployment") or {}).get("id")
        if (
            value.get("projectId") != self.project_id
            or value.get("teamId")
            not in {
                None,
                self.team_id,
            }
            or re.fullmatch(r"dpl_[A-Za-z0-9]+", str(identifier)) is None
        ):
            raise HandoffFailure("current stable Vercel alias is unverified")
        return identifier

    def detail(self, identifier):
        if re.fullmatch(r"dpl_[A-Za-z0-9]+", str(identifier)) is None:
            raise HandoffFailure("immutable Vercel deployment identifier is invalid")
        value = self.api(f"/v13/deployments/{identifier}?withGitRepoInfo=true")
        if value.get("id") != identifier or value.get("projectId") != self.project_id:
            raise HandoffFailure("immutable Vercel deployment belongs to another project")
        return value

    def stage(self, workspace, *, deadline, clock=time.monotonic):
        if self.project is None:
            raise HandoffFailure("Vercel identity must be verified before preparing artifacts")
        target = deployment_target(self.settings.environment, workspace)
        public = {"DENALI_MODAL_WORKSPACE": workspace, "MODAL_API_ORIGIN": target["modal_origin"]}
        # These are the official Vercel CLI's --skip-domain, --env and --build-env
        # wire fields. Git source, never uploaded local files, is pinned to the
        # protected checkout. No credentials are included in either override.
        payload = {
            "name": self.project["name"],
            "project": self.project_id,
            "gitSource": {
                "type": "github",
                "org": "transilienceai",
                "repo": "denali",
                "ref": self.settings.branch,
                "sha": self.settings.expected_sha,
            },
            "autoAssignCustomDomains": False,
            "env": public,
            "build": {"env": public},
            "meta": {
                "denaliMigration": self.settings.run_id,
                "denaliWorkspace": workspace,
                "denaliRevision": self.settings.expected_sha,
            },
        }
        if self.settings.environment == "production":
            payload["target"] = "production"
        else:
            payload["customEnvironmentSlugOrId"] = "denali-dev"
        prior = self.alias()
        created = self.api("/v13/deployments?forceNew=1", method="POST", payload=payload)
        identifier = created.get("id")
        self.staged_candidate = identifier
        while clock() < deadline:
            detail = self.detail(identifier)
            if self.alias() != prior:
                raise HandoffFailure("staging unexpectedly changed the stable web deployment")
            if detail.get("readyState") in {"ERROR", "CANCELED", "BLOCKED"}:
                raise HandoffFailure("reviewed immutable web build did not become ready")
            if detail.get("readyState") == "READY":
                if (
                    self.settings.environment == "production"
                    and detail.get("readySubstate") != "STAGED"
                ):
                    raise HandoffFailure("production candidate is not a positively staged artifact")
                meta, source = detail.get("meta", {}), detail.get("gitSource", {})
                if (
                    source.get("sha") != self.settings.expected_sha
                    or meta.get("denaliMigration") != self.settings.run_id
                    or meta.get("denaliWorkspace") != workspace
                ):
                    raise HandoffFailure("ready web artifact is not the exact reviewed Git source")
                url = detail.get("url", "")
                if re.fullmatch(r"[A-Za-z0-9.-]+\.vercel\.app", url) is None:
                    raise HandoffFailure("ready web artifact URL is unsupported")
                self.health("https://" + url, workspace, {"active", "standby"})
                return identifier
            self.pause(10)
        raise HandoffFailure("web build preparation timed out before any maintenance")

    def health(self, origin, workspace, modes):
        value = self.request(origin + "/api/healthz")
        target = deployment_target(self.settings.environment, workspace)
        identity = value.get("deployment", {})
        if (
            value.get("status") != "ready"
            or identity.get("workspace") != workspace
            or identity.get("environment") != target["modal_environment"]
            or identity.get("app") != target["app"]
            or identity.get("revision") != self.settings.expected_sha
            or identity.get("execution_mode") not in modes
        ):
            raise HandoffFailure("same-origin web routing or runtime identity differs")

    def alias_job_terminal(self, *, expected=None):
        project = self.api(f"/v9/projects/{self.project_id}?rollbackInfo=true")
        if "lastAliasRequest" not in project:
            raise HandoffFailure("Vercel alias-job metadata is unavailable")
        request = project["lastAliasRequest"]
        if request is None:
            return True
        if not isinstance(request, dict) or request.get("jobStatus") not in {
            "pending",
            "in-progress",
            "succeeded",
            "failed",
            "skipped",
        }:
            raise HandoffFailure("Vercel alias-job metadata is unsupported")
        if request["jobStatus"] in {"pending", "in-progress"}:
            return False
        if (
            expected is not None
            and request.get("toDeploymentId") == expected
            and (
                request["jobStatus"] == "failed"
                or request["jobStatus"] == "skipped"
                and not self.noop_publication
            )
        ):
            self.pending_publication = None
            raise HandoffFailure("Vercel promotion reached a non-successful terminal state")
        return True

    def publication_settled(self):
        if self.pending_publication is None:
            return True
        if self.settings.environment == "production" and not self.alias_job_terminal(
            expected=self.pending_publication,
        ):
            return False
        if self.alias() != self.pending_publication:
            return False
        detail = self.detail(self.pending_publication)
        if detail.get("readyState") != "READY" or not detail.get("aliasAssigned"):
            return False
        if self.settings.environment == "production":
            project = self.api(f"/v9/projects/{self.project_id}?rollbackInfo=true")
            if (
                detail.get("readySubstate") != "PROMOTED"
                or project.get("targets", {}).get("production", {}).get("id")
                != self.pending_publication
            ):
                return False
        self.pending_publication = None
        return True

    def publish(self, identifier):
        if self.pending_publication is not None:
            raise HandoffFailure("earlier web publication is unresolved; no overlapping mutation")
        self.detail(identifier)
        self.noop_publication = self.alias() == identifier
        self.pending_publication = identifier
        if self.settings.environment == "production":
            self.api(
                f"/v10/projects/{self.project_id}/promote/{identifier}", method="POST", payload={}
            )
        else:
            self.api(
                f"/v2/deployments/{identifier}/aliases",
                method="POST",
                payload={"alias": self.domain},
            )
        # Promotion acceptance is asynchronous. Poll metadata only; never repeat
        # the mutation, and never immediately retry a timed-out metadata read.
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if self.publication_settled():
                return
            self.pause(5)
        raise HandoffFailure("stable web alias publication is not confirmed")

    def freeze_scopes(self):
        if self.settings.environment == "production":
            return [{"type": "system", "target": "production"}]
        matches = [
            row["id"]
            for row in self.project.get("customEnvironments", [])
            if row.get("slug") == "denali-dev"
        ]
        if len(matches) != 1:
            raise HandoffFailure("isolated development source-freeze scope is unavailable")
        return [
            {"type": "system", "target": "preview"},
            {"type": "custom", "environmentId": matches[0]},
        ]

    def set_policy(self, policy):
        if self.policy_write_unconfirmed:
            raise HandoffFailure("an earlier source-policy write is unresolved")
        self.policy_write_unconfirmed = True
        self.pending_policy = deepcopy(policy)
        self.api(
            f"/v9/projects/{self.project_id}", method="PATCH", payload={"deploymentPolicy": policy}
        )
        current = self.api(f"/v9/projects/{self.project_id}")
        if current.get("deploymentPolicy") != policy:
            raise HandoffFailure("exact Vercel source-policy write is unconfirmed")
        self.policy_write_unconfirmed = False
        self.pending_policy = None

    def in_scope(self, detail):
        if self.settings.environment == "production":
            return detail.get("target") == "production"
        custom = (detail.get("customEnvironment") or {}).get("id")
        return detail.get("target") is None or custom == self.freeze_scopes()[1]["environmentId"]

    def pending_git_builds(self):
        query = urllib.parse.urlencode(
            {
                "projectId": self.project_id,
                "state": "INITIALIZING,QUEUED,BUILDING,READY",
                "limit": 100,
                **({"target": "production"} if self.settings.environment == "production" else {}),
            }
        )
        value = self.api("/v7/deployments?" + query)
        rows = value.get("deployments")
        if (
            not isinstance(rows, list)
            or len(rows) >= 100
            or value.get("pagination", {}).get("next") is not None
        ):
            raise HandoffFailure("pending Vercel build enumeration exceeds its bounded budget")
        result = []
        for row in rows:
            # The list endpoint already supplies positive publication state.
            # Avoid 24+ historical detail requests during the maintenance budget.
            if row.get("state") == "READY" and row.get("readySubstate") == "PROMOTED":
                continue
            detail = self.detail(row.get("uid"))
            if not self.in_scope(detail):
                continue
            if (
                detail["id"] == self.staged_candidate
                and detail.get("meta", {}).get("denaliMigration") == self.settings.run_id
            ):
                continue  # Only this transaction's exact prepared artifact is exempt.
            state = detail.get("readyState") or detail.get("state")
            if state == "READY":
                if not (
                    detail.get("readySubstate") == "PROMOTED"
                    or self.settings.environment == "development"
                    and detail.get("aliasAssigned")
                ):
                    raise HandoffFailure(
                        "ready deployment has unresolved publication; cannot cancel it"
                    )
                continue
            if detail.get("source") != "git":
                raise HandoffFailure("another scoped manual build prevents exclusive publication")
            if detail["id"] == self.alias():
                raise HandoffFailure("current active web artifact cannot be cancelled")
            result.append(detail["id"])
        return result

    def freeze_publication(self):
        project = self.api(f"/v9/projects/{self.project_id}?rollbackInfo=true")
        self.original_policy = deepcopy(project.get("deploymentPolicy"))
        team = self.api(f"/v2/teams/{self.team_id}", scoped=False)
        if team.get("id") != self.team_id:
            raise HandoffFailure("inherited Vercel source policy authority is unavailable")
        self.original_team_policy = deepcopy(team.get("deploymentPolicy"))
        self.frozen_policy = frozen_source_policy(
            self.original_policy,
            self.freeze_scopes(),
            team_policy=self.original_team_policy,
        )
        # A no-op restore proves null/default restoration as well as write scope.
        # Unsupported reset semantics fail BEFORE any freeze or maintenance.
        self.set_policy(self.original_policy)
        self.freeze_attempted = True
        self.set_policy(self.frozen_policy)
        deadline = time.monotonic() + 180
        quiet = 0
        while time.monotonic() < deadline:
            pending = self.pending_git_builds()
            for identifier in pending:
                if identifier not in self.cancelled_builds:
                    self.cancelled_builds.add(identifier)
                    try:
                        self.api(f"/v12/deployments/{identifier}/cancel", method="PATCH")
                    except UnconfirmedOperation:
                        self.pause(25)  # Never repeat an uncertain cancellation.
            terminal = (
                self.alias_job_terminal() if self.settings.environment == "production" else True
            )
            if not pending and terminal:
                quiet += 1
                if quiet >= 2:
                    self.assert_frozen()
                    return
            else:
                quiet = 0
            self.pause(5)
        raise HandoffFailure("Git build cancellation or alias-job settlement is unconfirmed")

    def assert_frozen(self):
        team = self.api(f"/v2/teams/{self.team_id}", scoped=False)
        if (
            team.get("id") != self.team_id
            or team.get("deploymentPolicy") != self.original_team_policy
        ):
            raise HandoffFailure("inherited Vercel source policy changed during handoff")
        current = self.api(f"/v9/projects/{self.project_id}")
        if current.get("deploymentPolicy") != self.frozen_policy or not self.freeze_attempted:
            raise HandoffFailure("exclusive Vercel Git publication fence is not present")
        if self.pending_git_builds():
            raise HandoffFailure("a scoped Git build remains pending behind the publication fence")
        if self.settings.environment == "production" and not self.alias_job_terminal():
            raise HandoffFailure("a Vercel alias job is still active")

    def restore_publication_policy(self):
        if not self.freeze_attempted:
            return
        if self.policy_write_unconfirmed:
            self.pause(25)
            current = self.api(f"/v9/projects/{self.project_id}").get("deploymentPolicy")
            if current != self.pending_policy:
                raise HandoffFailure("earlier source-policy write is unresolved; no racing restore")
            self.policy_write_unconfirmed = False
            self.pending_policy = None
        # Never silently overwrite a policy changed by a different operator.
        current = self.api(f"/v9/projects/{self.project_id}").get("deploymentPolicy")
        if current not in (self.original_policy, self.frozen_policy):
            raise HandoffFailure("Vercel source policy changed outside this transaction")
        self.set_policy(self.original_policy)
        self.freeze_attempted = False

    def confirm_route_authority(self, prior):
        # Re-publish the exact CURRENT immutable artifact, without a rebuild or
        # route change. A readable token is not enough to guarantee recovery.
        if self.alias() != prior:
            raise HandoffFailure("stable alias changed before route authority preflight")
        self.publish(prior)

    def public_variables(self):
        rows = self.api(f"/v10/projects/{self.project_id}/env?decrypt=false").get("envs")
        if not isinstance(rows, list) or len(rows) > 2000:
            raise HandoffFailure("public Vercel route variable metadata is unavailable")
        custom = next(
            (
                item["id"]
                for item in self.project.get("customEnvironments", [])
                if item.get("slug") == "denali-dev"
            ),
            None,
        )
        scopes = (
            [({"production"}, set())]
            if self.settings.environment == "production"
            else [
                ({"preview"}, set()),
                (set(), {custom}),
            ]
        )
        result = []
        for targets, custom_ids in scopes:
            for key in ("DENALI_MODAL_WORKSPACE", "MODAL_API_ORIGIN"):
                matches = [
                    row
                    for row in rows
                    if row.get("key") == key
                    and not row.get("gitBranch")
                    and set(row.get("target") or []) == targets
                    and set(row.get("customEnvironmentIds") or []) == custom_ids
                ]
                if len(matches) != 1 or matches[0].get("type") != "plain":
                    raise HandoffFailure(
                        "public Vercel routing variables need exact isolated scopes"
                    )
                row = matches[0]
                result.append({name: row[name] for name in ("id", "key", "value")})
        return result

    def set_public_variables(self, workspace, baseline):
        target = deployment_target(self.settings.environment, workspace)
        desired = {"DENALI_MODAL_WORKSPACE": workspace, "MODAL_API_ORIGIN": target["modal_origin"]}
        for row in baseline:
            self.api(
                f"/v9/projects/{self.project_id}/env/{row['id']}",
                method="PATCH",
                payload={"value": desired[row["key"]], "type": "plain"},
            )
        after = self.public_variables()
        if any(row["value"] != desired[row["key"]] for row in after):
            raise HandoffFailure("future Vercel routing selector persistence is unconfirmed")

    def restore_public_variables(self, baseline):
        for row in baseline:
            self.api(
                f"/v9/projects/{self.project_id}/env/{row['id']}",
                method="PATCH",
                payload={"value": row["value"], "type": "plain"},
            )
        if sorted(self.public_variables(), key=lambda row: row["id"]) != sorted(
            baseline,
            key=lambda row: row["id"],
        ):
            raise HandoffFailure("Vercel routing selector restoration is unconfirmed")


class Operations:
    def __init__(
        self,
        settings,
        *,
        values=None,
        request=bounded_json,
        run=subprocess.run,
        clock=time.monotonic,
        pause=time.sleep,
    ):
        self.settings = settings
        self.values = dict(os.environ if values is None else values)
        self.raw_request, self.run, self.clock, self.raw_pause = request, run, clock, pause
        self.phase_deadline = None
        self.hard_deadline = None
        self.request = self.budgeted_request
        self.pause = self.budgeted_pause
        self.access = Access(settings.environment, self.values, run=self.budgeted_run)
        self.vercel = Vercel(settings, self.values, request=self.request, pause=self.pause)
        self.pending_deployment = None
        self.functions_seen = {workspace: set() for workspace in WORKSPACES}
        self.evidence_state = {}
        self.submitted_active_workspace = None

    def time_remaining(self):
        deadlines = [
            value for value in (self.phase_deadline, self.hard_deadline) if value is not None
        ]
        remaining = min(deadlines) - self.clock() if deadlines else float("inf")
        if remaining <= 0:
            raise HandoffFailure("operation phase deadline reached")
        return remaining

    def set_phase_deadline(self, deadline):
        self.phase_deadline = deadline

    def budgeted_pause(self, seconds):
        self.raw_pause(min(seconds, self.time_remaining()))

    def budgeted_request(self, url, **kwargs):
        kwargs["timeout"] = min(METADATA_TIMEOUT, self.time_remaining())
        return self.raw_request(url, **kwargs)

    def budgeted_run(self, command, **kwargs):
        kwargs["timeout"] = min(kwargs.get("timeout", 25), self.time_remaining())
        return self.run(command, **kwargs)

    def command(self, command, *, values=None, timeout=25, on_submit=None):
        timeout = min(timeout, self.time_remaining())
        if on_submit is not None:
            on_submit()
        try:
            result = self.run(
                command,
                cwd=ROOT,
                env=values or self.values,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode or len(result.stdout.encode()) > RESPONSE_LIMIT:
                raise ValueError
            return result.stdout.strip()
        except Exception:
            raise UnconfirmedOperation("protected command did not confirm completion") from None

    def gh(self, path, *, method="GET", payload=None, administration=False):
        token = self.values.get(
            "DENALI_MIGRATION_GITHUB_TOKEN" if administration else "GITHUB_TOKEN", ""
        )
        if not token:
            raise HandoffFailure("protected GitHub migration authority is missing")
        return self.request(
            "https://api.github.com/" + path, token=token, method=method, payload=payload
        )

    def guard(self):
        expected = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW": "Migrate Modal workspace",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REF": "refs/heads/" + self.settings.branch,
            "GITHUB_SHA": self.settings.expected_sha,
            "GITHUB_ACTOR": self.settings.actor,
        }
        if any(self.values.get(key) != value for key, value in expected.items()):
            raise HandoffFailure("effects require the exact protected handoff workflow identity")
        if self.command(["git", "rev-parse", "HEAD"]) != self.settings.expected_sha or self.command(
            ["git", "status", "--porcelain"]
        ):
            raise HandoffFailure("handoff checkout is dirty or differs from its reviewed revision")
        remote = self.gh(f"repos/{REPOSITORY}/git/ref/heads/{self.settings.branch}")
        if remote.get("object", {}).get("sha") != self.settings.expected_sha:
            raise HandoffFailure("handoff must start at the current reviewed branch tip")
        if self.settings.environment == "development":
            main = self.gh(f"repos/{REPOSITORY}/git/ref/heads/main").get("object", {}).get("sha")
            if main != self.settings.expected_sha:
                comparison = self.gh(
                    f"repos/{REPOSITORY}/compare/{main}...{self.settings.expected_sha}"
                )
                pulls = self.gh(
                    f"repos/{REPOSITORY}/commits/{self.settings.expected_sha}/pulls?per_page=100"
                )
                if (
                    comparison.get("status") not in {"ahead", "identical"}
                    or not isinstance(pulls, list)
                    or len(pulls) >= 100
                    or not any(
                        item.get("merged_at")
                        and item.get("merge_commit_sha") == self.settings.expected_sha
                        and item.get("base", {}).get("ref") == "dev"
                        for item in pulls
                    )
                ):
                    raise HandoffFailure("development handoff requires its reviewed main promotion")
        run_id = self.values.get("GITHUB_RUN_ID", "")
        if not run_id.isdigit() or self.values.get("GITHUB_JOB") != "handoff":
            raise HandoffFailure("protected handoff job identity is unavailable")
        jobs = self.gh(f"repos/{REPOSITORY}/actions/runs/{run_id}/jobs?filter=latest&per_page=10")
        rows = jobs.get("jobs")
        matches = (
            [row for row in rows if row.get("name") == "handoff"] if isinstance(rows, list) else []
        )
        if (
            jobs.get("total_count", 11) > 10
            or len(matches) != 1
            or matches[0].get("status") != "in_progress"
        ):
            raise HandoffFailure("protected handoff job execution metadata is unavailable")
        from datetime import datetime

        try:
            started = datetime.fromisoformat(matches[0]["started_at"].replace("Z", "+00:00"))
            self.hard_deadline = self.clock() + started.timestamp() + 6000 - time.time()
        except Exception:
            raise HandoffFailure("protected handoff job deadline is unavailable") from None
        self.ensure_recovery_reserve()
        self.phase_deadline = self.hard_deadline - (
            self.settings.decision_seconds + self.settings.recovery_seconds + 90
        )
        self.access.authenticate_both()
        for workspace in WORKSPACES:
            target = deployment_target(self.settings.environment, workspace)
            if not all(
                self.values.get(target[key]) for key in ("proxy_key_name", "proxy_secret_name")
            ):
                raise HandoffFailure("both environment-specific ingress pairs are required")

    def ensure_recovery_reserve(self):
        if self.hard_deadline is None or self.hard_deadline - self.clock() < (
            self.settings.decision_seconds + self.settings.recovery_seconds + 90
        ):
            raise HandoffFailure(
                "insufficient workflow lifetime for maintenance plus reserved recovery"
            )

    def branch_still_current(self):
        remote = self.gh(f"repos/{REPOSITORY}/git/ref/heads/{self.settings.branch}")
        if remote.get("object", {}).get("sha") != self.settings.expected_sha:
            raise HandoffFailure("reviewed branch advanced; finish recovery before another handoff")

    def variables(self):
        prefix = f"repos/{REPOSITORY}/environments/{self.settings.protected_environment}/variables"
        result = self.gh(prefix + "?per_page=100", administration=True)
        rows = result.get("variables")
        if not isinstance(rows, list) or result.get("total_count", 100) >= 100:
            raise HandoffFailure("protected ownership selector metadata is unavailable")
        keys = {"DENALI_ACTIVE_MODAL_WORKSPACE", "DENALI_ACTIVE_DATABASE_FINGERPRINT"}
        if self.settings.environment == "development":
            keys.add("DENALI_DEVELOPMENT_EXECUTION_MODE")
        values = {row.get("name"): row.get("value") for row in rows if row.get("name") in keys}
        if set(values) != keys or values["DENALI_ACTIVE_MODAL_WORKSPACE"] != self.settings.source:
            raise HandoffFailure("protected current-owner selector is missing or differs")
        if self.settings.environment == "development" and values[
            "DENALI_DEVELOPMENT_EXECUTION_MODE"
        ] not in {"standby", "active"}:
            raise HandoffFailure("protected development execution selector is invalid")
        return values

    def write_variables(self, values):
        prefix = f"repos/{REPOSITORY}/environments/{self.settings.protected_environment}/variables"
        for name, value in values.items():
            self.gh(
                prefix + "/" + name,
                method="PATCH",
                payload={"name": name, "value": value},
                administration=True,
            )
        rows = self.gh(prefix + "?per_page=100", administration=True).get("variables", [])
        actual = {row.get("name"): row.get("value") for row in rows}
        if any(actual.get(key) != value for key, value in values.items()):
            raise HandoffFailure("protected ownership selector write is unconfirmed")

    def app(self, workspace):
        rows = self.access.apps(workspace)
        live = [row for row in rows if row["lifecycle"]["state"] == "deployed"]
        if len(live) != 1:
            raise HandoffFailure("a unique deployed source and standby are required")
        info = live[0]
        functions = info.get("functions", {})
        if not isinstance(functions, dict) or not functions or len(functions) > 100:
            raise HandoffFailure("deployed function graph metadata is incomplete")
        for metadata in functions.values():
            identifier = metadata.get("id") if isinstance(metadata, dict) else None
            if re.fullmatch(r"fu-[A-Za-z0-9]+", str(identifier)) is None:
                raise HandoffFailure("deployed function identifier is invalid")
            self.functions_seen[workspace].add(identifier)
        return info

    def snapshot(self, workspace, modes, *, frozen=False):
        target = deployment_target(self.settings.environment, workspace)
        function = "migration_handoff_snapshot" if frozen else "migration_readiness_snapshot"
        program = """
import json, sys, modal
try:
    value = modal.Function.from_name(sys.argv[1], sys.argv[3],
        environment_name=sys.argv[2]).remote()
    print(json.dumps(value, separators=(',',':')))
except Exception:
    raise SystemExit('bounded handoff snapshot unavailable') from None
"""
        value = self.access.call(
            workspace, [program, target["app"], target["modal_environment"], function], python=True
        )
        return checked_snapshot(value, self.settings, workspace, modes, frozen=frozen)

    def runtime_maintenance_pin(self, fingerprint):
        target = deployment_target(self.settings.environment, self.settings.source)
        return {
            "workspace": self.settings.source, "environment": target["modal_environment"],
            "app": target["app"], "revision": self.settings.expected_sha,
            "database_fingerprint": fingerprint,
        }

    def runtime_maintenance_call(self, function, pin, manifest=None):
        target = deployment_target(self.settings.environment, self.settings.source)
        if function not in {
            "migration_expired_runtime_manifest", "migration_expire_runtime_jobs",
            "migration_reconcile_runtime_jobs",
        }:
            raise HandoffFailure("unsupported private runtime maintenance function")
        program = """
import json, sys, modal
try:
    function = modal.Function.from_name(sys.argv[1], sys.argv[3], environment_name=sys.argv[2])
    pin, manifest = json.loads(sys.argv[4]), json.loads(sys.argv[5])
    value = function.remote(pin) if manifest is None else function.remote(manifest, pin)
    print(json.dumps(value, separators=(',',':')))
except Exception:
    raise SystemExit('private runtime maintenance unconfirmed') from None
"""
        try:
            return self.access.call(self.settings.source, [
                program, target["app"], target["modal_environment"], function,
                json.dumps(pin, sort_keys=True), json.dumps(manifest, sort_keys=True),
            ], python=True)
        except Exception:
            raise UnconfirmedOperation("private runtime maintenance is unconfirmed") from None

    def expired_runtime_manifest(self, fingerprint):
        from denali.deployment_job_maintenance import MaintenanceFailure, validate_manifest

        pin = self.runtime_maintenance_pin(fingerprint)
        value = self.runtime_maintenance_call("migration_expired_runtime_manifest", pin)
        try:
            return validate_manifest(value, pin)
        except MaintenanceFailure:
            raise HandoffFailure("server-derived expired runtime manifest is invalid") from None

    def expire_runtime_jobs(self, manifest):
        pin = self.runtime_maintenance_pin(manifest["source"]["database_fingerprint"])
        value = self.runtime_maintenance_call("migration_expire_runtime_jobs", pin, manifest)
        if value != {"version": 1, "source": pin,
                     "expired_ids": [row["id"] for row in manifest["items"]]}:
            raise UnconfirmedOperation("private runtime expiry acknowledgement differs")

    def reconcile_runtime_jobs(self, manifest):
        pin = self.runtime_maintenance_pin(manifest["source"]["database_fingerprint"])
        value = self.runtime_maintenance_call("migration_reconcile_runtime_jobs", pin, manifest)
        if not isinstance(value, dict) or value not in [
            {"version": 1, "source": pin, "ids": [row["id"] for row in manifest["items"]],
             "state": state} for state in ("expired", "unchanged", "conflict")
        ]:
            raise HandoffFailure("private runtime expiry reconciliation differs")
        return value

    def provider_probe_manifest(self, workspace):
        target = deployment_target(self.settings.environment, workspace)
        program = """
import json, sys, modal
try:
    value = modal.Function.from_name(sys.argv[1], 'migration_provider_probe_manifest',
        environment_name=sys.argv[2]).remote()
    print(json.dumps(value, separators=(',',':')))
except Exception:
    raise SystemExit('provider probe manifest unavailable') from None
"""
        result = self.access.call(
            workspace, [program, target["app"], target["modal_environment"]], python=True
        )
        rows = result.get("items") if isinstance(result, dict) else None
        if (
            result.get("version") != 1
            or not isinstance(rows, list)
            or len(rows) > 64
            or any(
                not isinstance(row, dict)
                or set(row) != {"id", "provider"}
                or re.fullmatch(r"[0-9a-f-]{36}", str(row.get("id", ""))) is None
                or row.get("provider")
                not in {
                    "aws",
                    "azure",
                    "entra",
                    "gcp",
                    "github",
                    "azure_repos",
                    "google_workspace",
                }
                for row in rows
            )
            or len({row["id"] for row in rows}) != len(rows)
        ):
            raise HandoffFailure("bounded provider probe target manifest is unsupported")
        return rows

    def provider_probe(self, workspace, identifier=None, *, worker="validation_worker"):
        target = deployment_target(self.settings.environment, workspace)
        if worker not in {"validation_worker", "collection_worker"}:
            raise HandoffFailure("unreviewed provider diagnostic identity")
        function = worker if identifier is not None else "diagnose_shasta_pilot_workspace"
        program = """
import json, sys, modal
try:
    function = modal.Function.from_name(sys.argv[1], sys.argv[3], environment_name=sys.argv[2])
    value = function.remote(sys.argv[4], read_only_diagnostic=True) if sys.argv[4] else (
        function.remote(read_only_diagnostic=True))
    print(json.dumps(value, separators=(',',':')))
except Exception:
    raise SystemExit('bounded stateless provider probe unavailable') from None
"""
        try:
            value = self.access.call(
                workspace,
                [program, target["app"], target["modal_environment"], function, identifier or ""],
                python=True,
            )
            if (
                not isinstance(value, dict)
                or value.get("state")
                not in {
                    "passed",
                    "failed",
                    "unknown",
                    "not_applicable",
                }
                or set(value) - {"provider", "plane", "stage", "state", "counts", "scope"}
            ):
                raise ValueError
            return value
        except Exception:
            self.pause(25)  # No immediate retry of a timed-out metadata invocation.
            return {"stage": "deadline", "state": "unknown", "counts": {}}

    def provider_acceptance(self):
        source = self.provider_probe_manifest(self.settings.source)
        target = self.provider_probe_manifest(self.settings.destination)
        if source != target:
            raise HandoffFailure("source and standby provider probe bindings differ")
        results, regressions = [], []
        # Distinguish a pre-existing customer role failure from a new Modal
        # operator federation regression; both GCP chains are independent.
        for identifier in ("operator:aws", "operator:gcp_default", "operator:gcp_native"):
            original = self.provider_probe(self.settings.source, identifier)
            current = self.provider_probe(self.settings.destination, identifier)
            regression = original.get("state") == "passed" and current.get("state") != "passed"
            results.append(
                {
                    "operator": identifier,
                    "source": original,
                    "destination": current,
                    "regression": regression,
                }
            )
            if regression:
                regressions.append(identifier)
        for identifier in ("operator:aws", "operator:gcp_default", "operator:gcp_native"):
            original = self.provider_probe(
                self.settings.source, identifier, worker="collection_worker"
            )
            current = self.provider_probe(
                self.settings.destination, identifier, worker="collection_worker"
            )
            regression = original.get("state") == "passed" and current.get("state") != "passed"
            results.append(
                {
                    "operator": identifier,
                    "worker": "collection_worker",
                    "source": original,
                    "destination": current,
                    "regression": regression,
                }
            )
            if regression:
                regressions.append("collection_worker/" + identifier)
        for record in source:
            original = self.provider_probe(self.settings.source, record["id"])
            current = self.provider_probe(self.settings.destination, record["id"])
            regression = original.get("state") == "passed" and current.get("state") != "passed"
            results.append(
                {
                    "id": record["id"],
                    "provider": record["provider"],
                    "source": original,
                    "destination": current,
                    "regression": regression,
                }
            )
            if regression:
                regressions.append(record["id"])
        if self.settings.environment == "production":
            original = self.provider_probe(self.settings.source)
            current = self.provider_probe(self.settings.destination)
            regression = original.get("state") == "passed" and current.get("state") != "passed"
            results.append(
                {
                    "provider": "shasta_workspace",
                    "source": original,
                    "destination": current,
                    "regression": regression,
                }
            )
            if regression:
                regressions.append("shasta_workspace")
        receipt = {
            "scope": "stateless_bounded_reads_not_collection_or_full_validation",
            "results": results,
            "source_preexisting_nonpassing": sum(
                row["source"].get("state") != "passed" for row in results
            ),
            "destination_regressions": len(regressions),
        }
        self.checkpoint("provider_read_acceptance", {"provider_probes": receipt})
        if regressions:
            raise HandoffFailure(
                "new standby provider read regression; migration blocked before drain"
            )
        return receipt

    def evidence_budget_preflight(self, workspace, modes):
        target = deployment_target(self.settings.environment, workspace)
        program = """
import json, sys, modal
try:
    value = modal.Function.from_name(sys.argv[1], 'migration_handoff_snapshot',
        environment_name=sys.argv[2]).remote()
    print(json.dumps(value, separators=(',',':')))
except Exception:
    raise SystemExit('bounded evidence preflight unavailable') from None
"""
        value = self.access.call(
            workspace, [program, target["app"], target["modal_environment"]], python=True
        )
        result = checked_snapshot(value, self.settings, workspace, modes)
        if not isinstance(result.get("evidence_fingerprints"), dict):
            raise HandoffFailure("bounded full evidence preflight is unavailable")
        return result

    def runtime_values(self, workspace, mode, fingerprint):
        target = deployment_target(self.settings.environment, workspace)
        values = self.access.credentials(workspace)
        values.update(
            {
                "DENALI_DEPLOYMENT_WORKSPACE": workspace,
                "DENALI_DEPLOYMENT_ENVIRONMENT": target["modal_environment"],
                "DENALI_DEPLOYMENT_APP": target["app"],
                "DENALI_DEPLOYMENT_REVISION": self.settings.expected_sha,
                "DENALI_DEPLOYMENT_EXECUTION_MODE": mode,
                "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": fingerprint,
                "DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA": "false",
                "DENALI_MODAL_APP_NAME": target["app"],
                "DENALI_MODAL_SECRET_NAME": target["core_secret"],
                "DENALI_MODAL_PROVIDER_SECRET_NAME": "denali-github-provider",
                "DENALI_MODAL_REGION": self.values.get("DENALI_MODAL_REGION", "us-east"),
                "PYTHONPATH": str(ROOT / "src"),
            }
        )
        if self.settings.environment == "development":
            values["DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN"] = (
                values.get("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN")
                or "https://transilience-transilience-platform-dev--transilience-pla-73050c.modal.run"
            )
        for key in ("DENALI_ENABLE_SHARED_JIRA_READS", "DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED"):
            values[key] = values.get(key) or "false"
            if values[key] not in {"true", "false"}:
                raise HandoffFailure("reviewed integration feature selector is invalid")
        if self.settings.environment == "production":
            origin = values.get("DENALI_MODAL_SHARED_CONNECTIONS_ORIGIN", "")
            orgs = values.get("DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS", "")
            if (origin or orgs) and (
                origin
                != "https://transilience-transilience-platform-prod--transilience-pl-8a9ce7.modal.run"
                or orgs != "org_3K8emWY2vMAQDvm9UaMlZBnrjVt"
            ):
                raise HandoffFailure("shared connector bindings differ from the reviewed pilot")
        return values

    def deploy(self, workspace, mode, fingerprint, *, deadline):
        if self.pending_deployment is not None:
            raise HandoffFailure("an earlier deployment is unconfirmed; no overlapping mutation")
        if mode in {"active", "canary"}:
            prove_opposite_retired(
                self.settings.environment,
                workspace,
                values=self.values,
                expected_database_fingerprint=fingerprint,
                run=self.budgeted_run,
            )
        if deadline - self.clock() < 45:
            raise HandoffFailure("insufficient reserved time to confirm another deployment")
        values = self.runtime_values(workspace, mode, fingerprint)
        target = deployment_target(self.settings.environment, workspace)

        def submitted():
            self.pending_deployment = (workspace, mode)
            if mode == "active":
                self.submitted_active_workspace = workspace

        # One immutable reviewed checkout for the entire transaction, including
        # recovery if main advances. It was proven current before maintenance.
        self.command(
            [
                "modal",
                "deploy",
                "--env",
                target["modal_environment"],
                "modal_app.py",
                "--tag",
                deployment_tag(mode, self.settings.expected_sha),
            ],
            values=values,
            timeout=min(120, int(deadline - self.clock())),
            on_submit=submitted,
        )
        self.pending_deployment = None
        self.app(workspace)
        self.snapshot(workspace, {mode})

    def settle_deployment(self):
        if self.pending_deployment is None:
            return True
        # Never race an unconfirmed draining/active deploy with a recovery deploy.
        # The CLI process is gone; require the expected current graph and tag.
        workspace, mode = self.pending_deployment
        info = self.app(workspace)
        history = self.access.call(
            workspace,
            [
                "app",
                "history",
                info["app_id"],
                "--env",
                deployment_target(self.settings.environment, workspace)["modal_environment"],
                "--json",
            ],
        )
        expected = deployment_tag(mode, self.settings.expected_sha)
        if not isinstance(history, list) or not history or history[0].get("tag") != expected:
            return False
        self.snapshot(workspace, {mode})
        self.pending_deployment = None
        return True

    def inputs_zero(self, workspace, *, allow_canary_api=False):
        from prove_modal_deployment_owner import STATS_PROGRAM

        info = self.app(workspace)
        identifiers = sorted(self.functions_seen[workspace])
        rows = self.access.call(workspace, [STATS_PROGRAM, json.dumps(identifiers)], python=True)
        if (
            not isinstance(rows, list)
            or len(rows) != len(identifiers)
            or {row.get("id") for row in rows if isinstance(row, dict)} != set(identifiers)
        ):
            raise HandoffFailure("source input metadata is incomplete")
        if any(
            type(row.get("running")) is not int or type(row.get("backlog")) is not int
            for row in rows
        ):
            raise HandoffFailure("source input metadata is unsupported")
        api_id = (info.get("functions", {}).get("api") or {}).get("id")
        checked = [row for row in rows if not (allow_canary_api and row["id"] == api_id)]
        return all(row["running"] == 0 and row["backlog"] == 0 for row in checked), info

    def stop(self, workspace):
        info = self.app(workspace)
        target = deployment_target(self.settings.environment, workspace)
        try:
            self.command(
                [
                    "modal",
                    "app",
                    "stop",
                    info["app_id"],
                    "--env",
                    target["modal_environment"],
                    "--yes",
                ],
                values=self.access.credentials(workspace),
            )
        except UnconfirmedOperation:
            # No repeated stop, and no immediate retry after an ambiguous timeout.
            self.pause(25)
        prove_opposite_retired(
            self.settings.environment,
            next(value for value in WORKSPACES if value != workspace),
            values=self.values,
            run=self.budgeted_run,
        )

    def ingress(self, workspace, mode, *, web=False):
        from verify_modal_ingress import check, get

        target = deployment_target(self.settings.environment, workspace)

        # Active includes the fixed stable same-origin check. Canary is checked
        # direct here, then through Vercel.health after the atomic publication.
        def request(origin, path, headers, limit):
            return get(origin, path, headers, limit, timeout_seconds=min(25, self.time_remaining()))

        check(
            self.settings.environment,
            target["modal_origin"],
            target["web_origin"],
            self.values,
            workspace=workspace,
            execution_mode=mode,
            expected_revision=self.settings.expected_sha,
            include_development_routes=self.settings.environment == "development",
            request=request,
            pause=self.pause,
        )
        if web:
            self.vercel.health(target["web_origin"], workspace, {mode})

    def receipt(self, *, not_before):
        rows = self.gh(
            f"repos/{REPOSITORY}/commits/{self.settings.expected_sha}/statuses?per_page=100"
        )
        return receipt_accepted(rows, self.settings, not_before=not_before)

    def checkpoint(self, phase, values):
        # Only comparable metadata is retained. No provider payload, SQL, DSN,
        # token, secret values or raw source are included in this protocol state.
        immutable = {
            "original",
            "quiescent",
            "provider_probes",
            "web_candidate",
            "prior_web_deployment",
            "original_vercel_policy",
            "temporary_vercel_policy",
            "original_team_policy",
            "expired_runtime_manifest",
        }
        for key, value in values.items():
            if (
                key in immutable
                and key in self.evidence_state
                and self.evidence_state[key] != value
            ):
                raise HandoffFailure("original migration evidence cannot be replaced")
        self.evidence_state.update(deepcopy(values))
        checkpoint = {
            "protocol": 1,
            "phase": phase,
            "environment": self.settings.environment,
            "revision": self.settings.expected_sha,
            "run_id": self.settings.run_id,
            "source": self.settings.source,
            "destination": self.settings.destination,
            **self.evidence_state,
        }
        encoded = json.dumps(checkpoint, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode()) > RESPONSE_LIMIT:
            raise HandoffFailure("sanitized handoff checkpoint exceeds its bounded budget")
        directory = Path(self.values.get("RUNNER_TEMP", "/tmp"))
        path = directory / f"denali-handoff-{self.settings.run_id}.json"
        descriptor = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(encoded)
        print(
            json.dumps(
                {
                    key: checkpoint[key]
                    for key in (
                        "phase",
                        "environment",
                        "revision",
                        "run_id",
                        "source",
                        "destination",
                    )
                }
            ),
            flush=True,
        )
        if phase == "awaiting_read_only_ui_acceptance":
            print("Acceptance status context: " + self.settings.receipt_context, flush=True)


class Handoff:
    def __init__(
        self, settings, operations, *, clock=time.monotonic, wall_clock=time.time, pause=time.sleep
    ):
        self.settings, self.operations = settings, operations
        self.clock, self.wall_clock, self.pause = clock, wall_clock, pause
        self.original_mode = None
        self.original_variables = None
        self.original_web_variables = None
        self.prior_deployment = None
        self.frozen = None
        self.fingerprint = None
        self.provider_receipt = None
        self.expired_manifest = None
        self.expiry_pending = False
        self.expiry_settled = False
        self.maintenance = False
        self.target_canary_attempted = False
        self.target_active_attempted = False
        self.selectors_attempted = False
        self.route_attempted = False
        self.committed = False
        self.decision_deadline = None
        self.recovery_deadline = None
        self.recovering = False
        self.ownership_confirmed = True

    def delay(self, seconds):
        deadline = self.recovery_deadline if self.recovering else self.decision_deadline
        if deadline is None:
            self.pause(seconds)
            return
        remaining = deadline - self.clock()
        if remaining <= 0:
            raise HandoffFailure("operation phase deadline reached")
        self.pause(min(seconds, remaining))

    def ensure_decision_time(self, *, reserve=0):
        if self.clock() + reserve >= self.decision_deadline:
            raise HandoffFailure("acceptance deadline reached; reserved recovery begins")

    def preflight(self):
        o, s = self.operations, self.settings
        o.guard()
        variables = o.variables()
        # Unchanged-value writes establish actual rollback authority BEFORE users
        # encounter maintenance. Read permission alone does not prove admin scope.
        o.write_variables(variables)
        self.original_variables = variables
        prior = o.vercel.preflight(minimum_valid_until=self.wall_clock() + 3600)
        self.prior_deployment = prior
        web_variables = o.vercel.public_variables()
        self.original_web_variables = deepcopy(web_variables)
        source_target = deployment_target(s.environment, s.source)
        expected_public = {
            "DENALI_MODAL_WORKSPACE": s.source,
            "MODAL_API_ORIGIN": source_target["modal_origin"],
        }
        if any(row["value"] != expected_public[row["key"]] for row in web_variables):
            raise HandoffFailure("future Vercel routing differs from the current source owner")
        o.vercel.restore_public_variables(web_variables)
        o.vercel.freeze_publication()
        o.checkpoint(
            "publication_frozen",
            {
                "original_vercel_policy": o.vercel.original_policy,
                "temporary_vercel_policy": o.vercel.frozen_policy,
                "original_team_policy": o.vercel.original_team_policy,
            },
        )
        o.vercel.confirm_route_authority(prior)
        o.app(s.source)
        o.app(s.destination)
        before = o.snapshot(s.source, {"active", "standby"})
        mode = before["deployment"]["execution_mode"]
        if s.environment == "production" and mode != "active":
            raise HandoffFailure("production migration requires a healthy active original owner")
        if (
            s.environment == "development"
            and variables["DENALI_DEVELOPMENT_EXECUTION_MODE"] != mode
        ):
            raise HandoffFailure("development source mode differs from its protected selector")
        self.original_mode = mode
        self.fingerprint = before["database_fingerprint"]
        if variables["DENALI_ACTIVE_DATABASE_FINGERPRINT"] != self.fingerprint:
            raise HandoffFailure("protected database pin does not match the source baseline")
        target = o.snapshot(s.destination, {"standby"})
        unchanged(before, target)
        self.expired_manifest = o.expired_runtime_manifest(self.fingerprint)
        if self.expired_manifest["items"] and mode != "active":
            raise HandoffFailure("expired runtime maintenance requires an active original owner")
        o.checkpoint("expired_runtime_manifest_prepared", {
            "expired_runtime_manifest": self.expired_manifest,
        })
        # A reviewed standby's entire no-execution history is independently checked.
        o.access.standby(s.destination, o.app(s.destination), self.fingerprint)
        o.ingress(s.source, mode)
        o.ingress(s.destination, "standby")
        # Real production-size hashing must fit its bound BEFORE any draining.
        # Active jobs may advance afterwards; this is feasibility, not a frozen receipt.
        o.evidence_budget_preflight(s.source, {mode})
        o.evidence_budget_preflight(s.destination, {"standby"})
        self.provider_receipt = o.provider_acceptance()
        candidate = o.vercel.stage(s.destination, deadline=self.clock() + 1200, clock=self.clock)
        # Both views are compared to the ORIGINAL baseline; shared-DB mutation
        # during staging cannot make two later equal snapshots falsely pass.
        unchanged(before, o.snapshot(s.source, {mode}))
        unchanged(before, o.snapshot(s.destination, {"standby"}))
        # Build/probe preparation can take time; recheck token life immediately
        # before opening the bounded maintenance/recovery window.
        if o.vercel.preflight(minimum_valid_until=self.wall_clock() + 900) != prior:
            raise HandoffFailure("stable web alias changed during preflight")
        o.checkpoint(
            "preflight_passed",
            {
                "original": before,
                "web_candidate": candidate,
                "prior_web_deployment": prior,
                "provider_probes": self.provider_receipt,
            },
        )
        return before, candidate

    def run(self):
        try:
            return self.execute()
        finally:
            vercel = self.operations.vercel
            if getattr(vercel, "freeze_attempted", False):
                policy_receipt = {
                    "original_vercel_policy": vercel.original_policy,
                    "temporary_vercel_policy": vercel.frozen_policy,
                    "migration_committed": self.committed,
                }
                if (
                    not self.ownership_confirmed
                    or getattr(vercel, "pending_publication", None)
                    or self.operations.pending_deployment is not None
                ):
                    self.operations.checkpoint(
                        "source_policy_retained_for_operator",
                        {
                            **policy_receipt,
                            "temporary_policy_restored": False,
                            "reason": "deployment_publication_or_ownership_unconfirmed",
                        },
                    )
                else:
                    self.operations.set_phase_deadline(self.operations.hard_deadline)
                    try:
                        vercel.restore_publication_policy()
                        self.operations.checkpoint(
                            "source_policy_restored",
                            {
                                **policy_receipt,
                                "temporary_policy_restored": True,
                            },
                        )
                    except Exception:
                        self.operations.checkpoint(
                            "source_policy_restore_requires_operator",
                            {
                                **policy_receipt,
                                "temporary_policy_restored": False,
                            },
                        )
                        raise HandoffFailure(
                            "temporary Vercel source-policy restoration is unconfirmed"
                        ) from None

    def execute(self):
        o, s = self.operations, self.settings
        try:
            before, candidate = self.preflight()
        except Exception:
            staged = getattr(o.vercel, "staged_candidate", None)
            if staged is not None and self.prior_deployment is not None:
                if o.vercel.alias() == staged:
                    o.vercel.publish(self.prior_deployment)
                    o.checkpoint(
                        "preflight_web_route_restored", {"automatic_recovery_confirmed": True}
                    )
            raise
        self.decision_deadline = self.clock() + s.decision_seconds
        self.recovery_deadline = self.decision_deadline + s.recovery_seconds
        o.vercel.assert_frozen()
        o.branch_still_current()
        o.ensure_recovery_reserve()
        self.maintenance = True
        self.ownership_confirmed = False
        o.set_phase_deadline(self.decision_deadline)
        failure = None
        try:
            if self.original_mode == "active":
                o.deploy(s.source, "draining", self.fingerprint, deadline=self.decision_deadline)
            drain_mode = "draining" if self.original_mode == "active" else "standby"
            while True:
                self.ensure_decision_time(reserve=120)
                state = o.snapshot(s.source, {drain_mode})
                unchanged(before, state)
                zero, _ = o.inputs_zero(s.source)
                if zero and self.expired_manifest["items"] and not self.expiry_settled:
                    self.expire_source_runtime_jobs()
                    # Readiness and full evidence must be observed AFTER explicit
                    # terminal maintenance, never interpreted from the old view.
                    continue
                if state["drain"].get("ready") is True and zero:
                    break
                self.delay(10)
            frozen = o.snapshot(s.source, {drain_mode}, frozen=True)
            unchanged(before, frozen)
            unchanged(frozen, o.snapshot(s.destination, {"standby"}, frozen=True), frozen=True)
            self.frozen = frozen
            o.checkpoint("source_quiescent", {"original": before, "quiescent": frozen})
            self.ensure_decision_time(reserve=90)
            o.stop(s.source)
            self.target_canary_attempted = True
            o.deploy(s.destination, "canary", self.fingerprint, deadline=self.decision_deadline)
            unchanged(frozen, o.snapshot(s.destination, {"canary"}, frozen=True), frozen=True)
            o.ingress(s.destination, "canary")
            self.route_attempted = True
            o.vercel.publish(candidate)
            o.vercel.health(
                deployment_target(s.environment)["web_origin"], s.destination, {"canary"}
            )
            not_before = int(self.wall_clock())
            o.checkpoint(
                "awaiting_read_only_ui_acceptance",
                {
                    "quiescent": frozen,
                    "web_candidate": candidate,
                    "prior_web_deployment": self.prior_deployment,
                    "provider_probes": self.provider_receipt,
                    "receipt_context": s.receipt_context,
                    "decision_seconds_remaining": max(
                        0, int(self.decision_deadline - self.clock())
                    ),
                },
            )
            while not o.receipt(not_before=not_before):
                self.ensure_decision_time(reserve=45)
                self.delay(5)
            self.ensure_decision_time(reserve=45)
            unchanged(frozen, o.snapshot(s.destination, {"canary"}, frozen=True), frozen=True)
            if not o.inputs_zero(s.destination, allow_canary_api=True)[0]:
                raise HandoffFailure("canary still has running inputs; activation is deferred")
            o.vercel.assert_frozen()
            o.branch_still_current()
            self.selectors_attempted = True
            o.vercel.set_public_variables(s.destination, self.original_web_variables)
            desired = {
                **self.original_variables,
                "DENALI_ACTIVE_MODAL_WORKSPACE": s.destination,
                "DENALI_ACTIVE_DATABASE_FINGERPRINT": self.fingerprint,
            }
            if s.environment == "development":
                desired["DENALI_DEVELOPMENT_EXECUTION_MODE"] = "active"
            o.write_variables(desired)
            # This is the commit point. No acceptance wait or UI mutation follows;
            # jobs may resume normally only after all canary evidence was accepted.
            try:
                o.deploy(s.destination, "active", self.fingerprint, deadline=self.decision_deadline)
            finally:
                self.target_active_attempted = (
                    getattr(o, "submitted_active_workspace", None) == s.destination
                )
            self.committed = True
            o.ingress(s.destination, "active", web=True)
            self.ownership_confirmed = True
            o.checkpoint(
                "migration_committed",
                {
                    "quiescent": frozen,
                    "web_deployment": candidate,
                    "prior_web_deployment": self.prior_deployment,
                },
            )
            return {"status": "migrated", "workspace": s.destination}
        except Exception as error:
            failure = error
            raise
        finally:
            if not self.committed:
                # This automatic rollback happens while the destination is still
                # fenced canary/standby. Never kill an active graph with new work.
                try:
                    self.recover()
                except Exception:
                    o.checkpoint(
                        "recovery_requires_operator",
                        {
                            "automatic_recovery_confirmed": False,
                            "target_activation_attempted": self.target_active_attempted,
                        },
                    )
                    raise HandoffFailure(
                        "recovery unconfirmed; inspect this protected run before another deployment"
                    ) from None
            elif failure is not None:
                o.checkpoint(
                    "active_acceptance_requires_operator",
                    {
                        "automatic_recovery_confirmed": False,
                        "reason": "active destination may now own durable work",
                    },
                )

    def recover(self):
        o, s = self.operations, self.settings
        if not self.maintenance:
            return
        self.recovering = True
        o.set_phase_deadline(self.recovery_deadline)
        if self.clock() >= self.recovery_deadline:
            raise HandoffFailure("reserved recovery window expired")
        if getattr(o.vercel, "pending_publication", None) is not None:
            self.delay(25)
            if not o.vercel.publication_settled():
                raise HandoffFailure(
                    "earlier web publication is unresolved; recovery cannot race it"
                )
        if o.pending_deployment is not None:
            self.delay(25)
            if not o.settle_deployment():
                raise HandoffFailure("earlier deployment is unresolved; recovery cannot race it")
        if self.expiry_pending:
            # A timed-out SDK call can still be queued/running. Do not reactivate
            # producers until its tracked graph is idle and exact rows are read.
            self.delay(25)
            self.reconcile_source_runtime_jobs()
        if self.target_active_attempted:
            # A failed final deployment may already be active. Do not infer that
            # lack of a CLI confirmation means no cron/job/API work has started.
            raise HandoffFailure("target activation was attempted; inspect before reverse handoff")
        o.snapshot(s.destination, {"canary", "standby"})
        o.stop(s.destination)
        if self.selectors_attempted:
            o.write_variables(self.original_variables)
            o.vercel.restore_public_variables(self.original_web_variables)
        o.deploy(s.source, self.original_mode, self.fingerprint, deadline=self.recovery_deadline)
        if self.route_attempted:
            o.vercel.publish(self.prior_deployment)
        o.ingress(s.source, self.original_mode, web=True)
        self.ownership_confirmed = True
        o.checkpoint(
            "original_owner_restored",
            {"automatic_recovery_confirmed": True, "execution_mode": self.original_mode},
        )

    def reconcile_source_runtime_jobs(self):
        o, s = self.operations, self.settings
        if not o.inputs_zero(s.source)[0]:
            raise HandoffFailure("runtime expiry execution is unresolved; source remains draining")
        receipt = o.reconcile_runtime_jobs(self.expired_manifest)
        if receipt["state"] == "conflict":
            o.checkpoint("expired_runtime_jobs_require_operator", {
                "expired_runtime_receipt": receipt,
            })
            raise HandoffFailure("runtime expiry conflicts; source must remain draining")
        self.expiry_pending = False
        o.checkpoint("expired_runtime_jobs_reconciled", {"expired_runtime_receipt": receipt})
        return receipt["state"]

    def expire_source_runtime_jobs(self):
        o = self.operations
        self.ensure_decision_time(reserve=120)
        self.expiry_pending = True
        try:
            o.expire_runtime_jobs(self.expired_manifest)
        except Exception:
            # Never repeat a write whose acknowledgement was lost. A bounded
            # wait precedes independent graph and database readback.
            self.delay(25)
        state = self.reconcile_source_runtime_jobs()
        if state != "expired":
            raise HandoffFailure("runtime expiry did not reconcile; no write retry is permitted")
        self.expiry_settled = True


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=("development", "production"), required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--migration-run-id", required=True)
    parser.add_argument("--destination", choices=WORKSPACES, default="transilience-dev")
    parser.add_argument("--apply", action="store_true")
    options = parser.parse_args(arguments)
    try:
        settings = Settings(
            options.environment,
            options.expected_sha,
            options.migration_run_id,
            os.environ.get("GITHUB_ACTOR", "plan"),
            options.destination,
        )
        if not options.apply:
            print(
                json.dumps(
                    {
                        "scope": "plan_only",
                        "environment": settings.environment,
                        "source": settings.source,
                        "destination": settings.destination,
                        "revision": settings.expected_sha,
                        "requires": [
                            "protected workflow",
                            "both actual workspace proofs",
                            "ready immutable web artifact",
                            "rollback authority",
                            "quiescent full evidence",
                            "retired old app and inputs",
                            "read-only canary",
                            "initiating actor UI receipt",
                        ],
                        "maximum_maintenance_seconds": 600,
                    },
                    sort_keys=True,
                )
            )
            return 0
        result = Handoff(settings, Operations(settings)).run()
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        # Library and subprocess exceptions may contain payloads or credentials.
        message = (
            str(error) if isinstance(error, HandoffFailure) else "protected handoff failed safely"
        )
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
