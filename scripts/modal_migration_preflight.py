#!/usr/bin/env python3
"""Metadata-only inventory for the reviewed Denali Modal workspace migration.

Commands use explicit profiles. Child output is captured, projected onto names and
bounded metadata, and never echoed. This module does not read runtime secrets,
local credential files, provider APIs, or customer databases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

TIMEOUT = 25
OUTPUT_LIMIT = 4 * 1024 * 1024
ROW_LIMIT = 2000
ENVIRONMENTS = ("denali-dev", "denali-prod")
APPS = {"denali-dev": "denali-dev", "denali-prod": "denali-production"}
CORE_SECRETS = {"denali-dev": "denali-dev", "denali-prod": "custom-secret"}
STAGED_PROXY_NAMES = (
    "DENALI_TRANSILIENCE_DEV_API_PROXY_KEY",
    "DENALI_TRANSILIENCE_DEV_API_PROXY_SECRET",
)
STAGED_DEPLOY_NAMES = (
    "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_ID",
    "DENALI_TRANSILIENCE_DEV_MODAL_TOKEN_SECRET",
)
GITHUB_ENVIRONMENTS = {"denali-dev": "denali-dev", "denali-prod": "production"}
PROXY_NAMES = {name: f"denali-migration-{name}-ingress" for name in ENVIRONMENTS}
SOURCE_DEV_PROXY_NAME = "denali-source-development-standby-ingress"
WORKSPACE_IDS = {
    "transilience": "ac-v1CZ9TWcqA7282i3kcFYa9",
    "transilience-dev": "ac-vKiTpKS3Ayivec1BO6d1j5",
}
OIDC_FUNCTIONS = (
    "api",
    "validation_worker",
    "collection_worker",
    "vulnerability_import_worker",
    "collect_shasta_pilot_workspace",
    "diagnose_shasta_pilot_workspace",
)
PROFILE_OVERRIDES = (
    "MODAL_TOKEN_ID",
    "MODAL_TOKEN_SECRET",
    "MODAL_OAUTH_REFRESH_TOKEN",
    "MODAL_OAUTH_CLIENT_ID",
    "MODAL_OAUTH_CLIENT_SECRET",
    "MODAL_ENVIRONMENT",
    "MODAL_PROFILE",
)


class MigrationFailure(Exception):
    """Fixed diagnostic text only. Never wrap a raw child exception or response."""


def identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise MigrationFailure("invalid migration identifier")
    return value


@dataclass(frozen=True)
class Settings:
    source_profile: str = "transilience"
    destination_profile: str = "transilience-dev"
    repository: str = "transilienceai/denali"
    vercel_project: str = "denali"
    vercel_scope: str = ""
    modal_bin: str = "modal"
    vercel_bin: str = "vercel"
    node_bin: str = ""
    gh_bin: str = "gh"

    def __post_init__(self):
        for value in (self.source_profile, self.destination_profile, self.vercel_project):
            identifier(value)
        if self.vercel_scope:
            identifier(self.vercel_scope)
        if self.source_profile == self.destination_profile:
            raise MigrationFailure("source and destination profiles must differ")
        if self.repository != "transilienceai/denali":
            raise MigrationFailure("migration must target the reviewed Denali repository")


class Runner:
    def __init__(self, settings: Settings):
        self.settings = settings

    def run(
        self,
        tool: str,
        arguments: list[str],
        *,
        data: str | None = None,
        json_output: bool = True,
        text_output: bool = False,
    ) -> Any:
        executable = {
            "modal": [self.settings.modal_bin],
            "gh": [self.settings.gh_bin],
            "vercel": ([self.settings.node_bin] if self.settings.node_bin else [])
            + [self.settings.vercel_bin],
        }[tool]
        environment = {**os.environ, "NO_COLOR": "1", "CI": "1"}
        if tool == "modal":
            # Explicit profiles must not silently authenticate with an exported
            # source/CI token, or inherit an unrelated default environment.
            for name in PROFILE_OVERRIDES:
                environment.pop(name, None)
        try:
            result = subprocess.run(
                [*executable, *arguments],
                input=data,
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=False,
                env=environment,
            )
        except Exception:
            raise MigrationFailure(
                f"{tool} command unconfirmed; inspect metadata before retry"
            ) from None
        if result.returncode or len(result.stdout.encode()) > OUTPUT_LIMIT:
            raise MigrationFailure(f"{tool} command unconfirmed; inspect metadata before retry")
        if not json_output:
            return result.stdout if text_output else None
        try:
            return json.loads(result.stdout)
        except (ValueError, UnicodeError):
            raise MigrationFailure(f"{tool} returned unsupported metadata") from None


def rows(value: Any, key: str | None = None) -> list[dict]:
    if key and isinstance(value, dict):
        if value.get("pagination", {}).get("next") is not None:
            raise MigrationFailure("metadata pagination requires review before provisioning")
        value = value.get(key)
    if (
        not isinstance(value, list)
        or len(value) > ROW_LIMIT
        or any(not isinstance(item, dict) for item in value)
    ):
        raise MigrationFailure("metadata response exceeded its supported shape or bound")
    return value


def names(value: Any) -> list[str]:
    result = []
    for item in rows(value):
        name = item.get("name")
        if not isinstance(name, str):
            raise MigrationFailure("metadata name is unavailable")
        result.append(identifier(name))
    return sorted(set(result))


def modal(runner: Runner, profile: str, *arguments: str, **kwargs) -> Any:
    return runner.run("modal", [*arguments, "--profile", profile], **kwargs)


def workspace_identity(runner: Runner, profile: str, workspace: str) -> dict:
    output = modal(runner, profile, "token", "info", json_output=False, text_output=True)
    if not isinstance(output, str):
        raise MigrationFailure("authenticated workspace metadata is unavailable")
    matches = re.findall(
        r"^Workspace:\s+([a-z0-9-]+)\s+\((ac-[A-Za-z0-9_-]+)\)\s*$", output, flags=re.MULTILINE
    )
    if matches != [(workspace, WORKSPACE_IDS[workspace])]:
        raise MigrationFailure("authenticated workspace identity differs from its reviewed ID")
    return {"workspace": workspace, "workspace_id": WORKSPACE_IDS[workspace]}


def github_names(runner: Runner, settings: Settings, environment: str) -> list[str]:
    return names(
        runner.run(
            "gh",
            [
                "secret",
                "list",
                "--repo",
                settings.repository,
                "--env",
                environment,
                "--json",
                "name",
            ],
        )
    )


def vercel(runner: Runner, settings: Settings, endpoint: str, *, data=None) -> Any:
    arguments = ["api", endpoint, "--method", "POST" if data is not None else "GET", "--raw"]
    if settings.vercel_scope:
        arguments += ["--scope", settings.vercel_scope]
    if data is not None:
        arguments += ["--input", "-"]
    return runner.run("vercel", arguments, data=data)


def vercel_metadata(runner: Runner, settings: Settings) -> dict:
    project = settings.vercel_project
    project_metadata = vercel(runner, settings, f"/v9/projects/{project}")
    if (
        not isinstance(project_metadata, dict)
        or project_metadata.get("name") != "denali"
        or not isinstance(project_metadata.get("link"), dict)
        or project_metadata["link"].get("repo") != "denali"
        or project_metadata["link"].get("org") != "transilienceai"
    ):
        raise MigrationFailure("Vercel project is not the reviewed Denali GitHub application")
    custom = vercel(runner, settings, f"/v9/projects/{project}/custom-environments")
    custom_rows = rows(custom, "environments")
    custom_ids = {}
    for item in custom_rows:
        if item.get("slug") == "denali-dev":
            custom_ids["denali-dev"] = identifier(item["id"])
    payload = vercel(runner, settings, f"/v10/projects/{project}/env?decrypt=false")
    targets = {"production": [], "preview": [], "denali-dev": []}
    for item in rows(payload, "envs"):
        key = identifier(item.get("key", ""))
        selected = item.get("target") or []
        if isinstance(selected, str):
            selected = [selected]
        if not isinstance(selected, list) or not isinstance(
            item.get("customEnvironmentIds") or [], list
        ):
            raise MigrationFailure("Vercel target metadata is unavailable")
        if item.get("gitBranch"):
            # A branch override cannot satisfy a whole-environment prerequisite.
            continue
        for target in ("production", "preview"):
            if target in selected:
                targets[target].append(key)
        if custom_ids.get("denali-dev") in (item.get("customEnvironmentIds") or []):
            targets["denali-dev"].append(key)
    return {
        "names": {key: sorted(set(value)) for key, value in targets.items()},
        "custom_ids": custom_ids,
    }


def inventory(runner: Runner, settings: Settings) -> dict:
    profiles = rows(modal(runner, settings.source_profile, "profile", "list", "--json"))
    bindings = {item.get("name"): item.get("workspace") for item in profiles}
    for profile, workspace in (
        (settings.source_profile, "transilience"),
        (settings.destination_profile, "transilience-dev"),
    ):
        if bindings.get(profile) != workspace:
            raise MigrationFailure("Modal profile does not match the reviewed workspace")
    report = {"version": 1, "mode": "read_only", "profiles": {}, "github": {}}
    for profile in (settings.source_profile, settings.destination_profile):
        identity = workspace_identity(runner, profile, bindings[profile])
        environment_rows = rows(modal(runner, profile, "environment", "list", "--json"))
        environment_names = names(environment_rows)
        tokens = rows(modal(runner, profile, "workspace", "proxy-tokens", "list", "--json"))
        token_report = []
        selected_tokens = {}
        for item in tokens:
            if item.get("name") in {*PROXY_NAMES.values(), SOURCE_DEV_PROXY_NAME}:
                if type(item.get("scoped")) is not bool:
                    raise MigrationFailure("Modal token scoping metadata is unavailable")
                token_id = item.get("token_id", "")
                if not isinstance(token_id, str) or not re.fullmatch(
                    r"wk-[A-Za-z0-9_-]{1,256}",
                    token_id,
                ):
                    raise MigrationFailure("Modal token identity metadata is unavailable")
                selected_tokens[token_id] = item
                token_report.append(
                    {
                        "name": item["name"],
                        "scoped": item["scoped"],
                        "id_digest": hashlib.sha256(token_id.encode()).hexdigest()[:16],
                        "environments": [],
                    }
                )
        if selected_tokens:
            if len(environment_names) > 50:
                raise MigrationFailure("token environment association review exceeds its budget")
            for environment in environment_names:
                associated = rows(
                    modal(
                        runner,
                        profile,
                        "workspace",
                        "proxy-tokens",
                        "list",
                        "--environment",
                        environment,
                        "--json",
                    )
                )
                ids = {item.get("token_id") for item in associated}
                for item in token_report:
                    if any(
                        token_id in ids
                        and hashlib.sha256(token_id.encode()).hexdigest()[:16] == item["id_digest"]
                        for token_id in selected_tokens
                    ):
                        item["environments"].append(environment)
        profile_report = {
            "workspace": bindings[profile],
            "workspace_id": identity["workspace_id"],
            "environment_names": environment_names,
            "environments": {},
            "proxy_token_count": len(tokens),
            "migration_proxy_tokens": token_report,
        }
        for environment in ENVIRONMENTS:
            if environment not in environment_names:
                profile_report["environments"][environment] = {"exists": False}
                continue
            secrets = names(
                modal(runner, profile, "secret", "list", "--env", environment, "--json")
            )
            apps = rows(
                modal(
                    runner, profile, "app", "list", "--env", environment, "--json", "--limit", "0"
                )
            )
            relevant = [
                {"id": item.get("app_id"), "name": APPS[environment], "state": item.get("state")}
                for item in apps
                if item.get("description") == APPS[environment]
            ]
            profile_report["environments"][environment] = {
                "exists": True,
                "secret_names": secrets,
                "denali_apps": relevant,
            }
        report["profiles"][profile] = profile_report
    for environment in ENVIRONMENTS:
        report["github"][environment] = github_names(
            runner,
            settings,
            GITHUB_ENVIRONMENTS[environment],
        )
    report["vercel"] = vercel_metadata(runner, settings)
    report["provider_trust"] = {
        "state": "requires_read_only_provider_policy_review_and_explicit_approval",
        "aws": [
            "AWS runtime trust must admit exact destination workspace/env/app/functions",
            "Preserve DENALI_AWS_PRINCIPAL_ARN and existing customer role/external-ID bindings",
            "Preserve all onboarding/evidence S3 buckets, prefixes and signing permissions",
        ],
        "gcp": [
            "Review ambient/native GCP federation mappings, conditions and principal bindings",
            "Preserve runtime/operator/reader identities, project scopes and Workspace delegation",
        ],
        "not_automated": [
            "IAM grants or trust edits",
            "service-user deployment API-token creation",
            "source runtime Secret extraction",
            "deployment or traffic cutover",
            "collection, validation, Shasta publication or CLI/MCP activation",
        ],
    }
    return report


def trust_manifest(value: Any) -> dict:
    """Project explicitly supplied non-secret operator metadata into an approval plan.

    This is evidence input, not authorization and not an IAM-policy generator.
    Identity-token decoding/transfer and provider calls are deliberately absent.
    """
    if (
        not isinstance(value, dict)
        or set(value) != {"source_workspace_id", "destination_workspace_id", "environments"}
        or any(
            not isinstance(value.get(key), str)
            or not re.fullmatch(r"ac-[A-Za-z0-9_-]{1,128}", value[key])
            for key in ("source_workspace_id", "destination_workspace_id")
        )
        or value["source_workspace_id"] == value["destination_workspace_id"]
        or not isinstance(value["environments"], dict)
        or set(value["environments"]) - set(ENVIRONMENTS)
    ):
        raise MigrationFailure("trust metadata must bind distinct reviewed workspace identities")
    role_pattern = r"arn:(?:aws|aws-us-gov|aws-cn):iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+"
    provider_pattern = (
        r"projects/[0-9]+/locations/global/workloadIdentityPools/"
        r"[a-z0-9-]+/providers/[a-z0-9-]+"
    )
    patterns = {
        "aws_role_arn": role_pattern,
        "aws_principal_arn": role_pattern,
        "gcp_provider": provider_pattern,
        "gcp_native_provider": provider_pattern,
        "gcp_runtime_service_account": r"[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com",
        "gcp_native_runtime_service_account": r"[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com",
        "gcp_operator_project_id": r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
        "aws_onboarding_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
        "azure_onboarding_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
        "gcp_onboarding_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
        "evidence_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
    }
    result = {
        "evidence": "operator_supplied_identifiers_not_independently_verified",
        "approval_required": True,
        "provider_permissions_changed": False,
        "source_workspace_id": value["source_workspace_id"],
        "environments": {},
    }
    for environment, resources in value["environments"].items():
        if (
            not isinstance(resources, dict)
            or set(resources) - patterns.keys()
            or any(
                not isinstance(item, str) or not re.fullmatch(patterns[key], item)
                for key, item in resources.items()
            )
        ):
            raise MigrationFailure("trust metadata contains an unsupported resource identifier")
        result["environments"][environment] = {
            "preserve_resources": resources,
            "destination_assertion": {
                "iss": "https://oidc.modal.com",
                "aud": "oidc.modal.com",
                "workspace_id": value["destination_workspace_id"],
                "environment_name": environment,
                "app_name": APPS[environment],
            },
            "aws_subjects_to_review": [
                f"modal:workspace_id:{value['destination_workspace_id']}:"
                f"environment_name:{environment}:app_name:{APPS[environment]}:"
                f"function_name:{function}:container_id:*"
                for function in OIDC_FUNCTIONS
                if function
                not in {"collect_shasta_pilot_workspace", "diagnose_shasta_pilot_workspace"}
            ],
            "gcp_reviews": [
                "Review BOTH ambient and explicit native federation providers",
                "Review mappings, conditions, subject/principal bindings and any app/function IDs",
                "Preserve existing runtime-to-reader impersonation and Workspace delegation",
            ],
        }
    return result


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--source-profile", default="transilience")
    result.add_argument("--destination-profile", default="transilience-dev")
    result.add_argument("--vercel-project", required=True)
    result.add_argument("--vercel-scope", default="")
    result.add_argument("--modal-bin", default="modal")
    result.add_argument("--vercel-bin", default="vercel")
    result.add_argument("--node-bin", default="")
    result.add_argument("--gh-bin", default="gh")
    return result


def settings_from(options) -> Settings:
    return Settings(
        **{
            key: getattr(options, key)
            for key in (
                "source_profile",
                "destination_profile",
                "vercel_project",
                "vercel_scope",
                "modal_bin",
                "vercel_bin",
                "node_bin",
                "gh_bin",
            )
        }
    )


def main(arguments=None) -> int:
    try:
        options_parser = parser()
        options_parser.add_argument("--trust-metadata-stdin", action="store_true")
        options = options_parser.parse_args(arguments)
        settings = settings_from(options)
        supplied_trust = None
        if options.trust_metadata_stdin:
            raw = sys.stdin.read(65537)
            if len(raw.encode("utf-8")) > 65536:
                raise MigrationFailure("trust metadata exceeded its byte budget")
            try:
                supplied_trust = trust_manifest(json.loads(raw))
            except (ValueError, UnicodeError):
                raise MigrationFailure("trust metadata is not valid JSON") from None
        report = inventory(Runner(settings), settings)
        if supplied_trust is not None:
            report["provider_trust"] = supplied_trust
        print(json.dumps(report, indent=2))
        return 0
    except MigrationFailure as error:
        print(f"Migration preflight stopped: {error}", file=sys.stderr)
        return 1
    except Exception:
        print("Migration preflight unconfirmed; inspect metadata before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
