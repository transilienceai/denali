#!/usr/bin/env python3
"""Stage new migration resources without replacing existing configuration.

Default is metadata-only. --apply additionally requires the exact destination
workspace confirmation. Optional authoritative JSON arrives through stdin only,
never a command argument or a repository file. No runtime extraction, IAM edits,
deployments, active-variable replacement, or provider jobs are implemented.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from modal_migration_preflight import (
    CORE_SECRETS,
    ENVIRONMENTS,
    GITHUB_ENVIRONMENTS,
    PROXY_NAMES,
    SOURCE_DEV_PROXY_NAME,
    STAGED_DEPLOY_NAMES,
    STAGED_PROXY_NAMES,
    MigrationFailure,
    Runner,
    Settings,
    github_names,
    inventory,
    modal,
    parser,
    rows,
    settings_from,
    vercel,
    vercel_metadata,
    workspace_identity,
)
from psycopg.conninfo import conninfo_to_dict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from denali.hosted_configuration import CONFIGURATION_REQUIREMENTS  # noqa: E402

INPUT_LIMIT = 1024 * 1024
CORE_KEYS = frozenset(CONFIGURATION_REQUIREMENTS["core"])
PROVIDER_KEYS = frozenset(
    name
    for group, fields in CONFIGURATION_REQUIREMENTS.items()
    if group != "core"
    for name in fields
) | {
    "DENALI_EVIDENCE_BUCKET",
    "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
    "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT",
    "DENALI_AWS_ONBOARDING_URL_SECONDS",
    "DENALI_AZURE_ONBOARDING_URL_SECONDS",
    "DENALI_GCP_ONBOARDING_URL_SECONDS",
    "DENALI_ENTRA_ONBOARDING_SECONDS",
    "DENALI_AZURE_REPOS_ONBOARDING_SECONDS",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
}
CORE_ALLOWED_KEYS = (
    CORE_KEYS
    | PROVIDER_KEYS
    | {
        "CLERK_ISSUER",
        "CLERK_CONNECTION_SETTINGS_SECRET_KEY",
        "DENALI_AWS_ONBOARDING_RETRY_SECONDS",
        "DENALI_AWS_ONBOARDING_VALIDATION_SECONDS",
        "DENALI_ENTRA_TENANT_ID",
        "DENALI_PLATFORM_MACHINE_SECRET_KEY",
        "DENALI_PLATFORM_ALLOWED_CLERK_ORG_IDS",
        "DENALI_PLATFORM_CONNECTIONS_ORIGIN",
        "DENALI_PLATFORM_RESOURCE_WRITE_RECEIVER_MACHINE_ID",
        "DENALI_RESULTS_GATEWAY_MACHINE_ID",
        "DENALI_RESULTS_RECEIVER_MACHINE_ID",
        "DENALI_CONNECTION_SETTINGS_SOURCE",
        "DENALI_CONNECTION_SETTINGS_ENVIRONMENT",
        "DENALI_CLERK_CONNECTION_SETTINGS_ORG_IDS",
        "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CLERK_ORG_IDS",
        "DENALI_NATIVE_CONNECTION_SETTINGS_ALLOWED_CONNECTION_IDS",
        "DENALI_NATIVE_CONNECTION_SETTINGS_ENVIRONMENT",
        "DENALI_NATIVE_CONNECTION_SETTINGS_PUBLISH_ENABLED",
        "DENALI_NATIVE_CONNECTION_SETTINGS_SECRET_KEY",
        "DENALI_NATIVE_CONNECTION_SETTINGS_SOURCE",
        "DENALI_ENABLE_AWS_RESOURCE_WRITES",
        "DENALI_ENABLE_GITHUB_RESOURCE_WRITES",
        "DENALI_ENABLE_SHARED_JIRA_READS",
        "DENALI_PLATFORM_AWS_SELECTED_RESOURCE_ENABLED",
        "DENALI_PLATFORM_AZURE_REPOS_ENABLED",
        "DENALI_PLATFORM_GCP_ENABLED",
        "DENALI_PLATFORM_GITHUB_ENABLED",
        "DENALI_PLATFORM_GOOGLE_WORKSPACE_ENABLED",
    }
)
AUX_PROXY_KEYS = {"DENALI_PLATFORM_MODAL_PROXY_KEY", "DENALI_PLATFORM_MODAL_PROXY_SECRET"}
SHASTA_KEYS = {
    "DENALI_SHASTA_WORKSPACE_TENANT_ID",
    "DENALI_SHASTA_WORKSPACE_CONNECTION_ID",
    "DENALI_SHASTA_WORKSPACE_SOURCE_ID",
    "DENALI_SHASTA_WORKSPACE_BRIDGE_SECRET",
}
WEB_ORIGINS = {
    "denali-prod": "https://denali.transilience.cloud",
    "denali-dev": "https://denali-dev.transilience.cloud",
}


def validate_bundle(value) -> dict:
    """Validate the complete secure input before the first external mutation."""
    if (
        not isinstance(value, dict)
        or set(value) - {"version", "environments"}
        or value.get("version") != 1
    ):
        raise MigrationFailure("authoritative input has an unsupported schema")
    environments = value.get("environments")
    if not isinstance(environments, dict) or set(environments) - set(ENVIRONMENTS):
        raise MigrationFailure("authoritative input has an unsupported environment")
    for environment, group in environments.items():
        if not isinstance(group, dict) or set(group) - {"modal_secrets", "deployment_credentials"}:
            raise MigrationFailure("authoritative input has an unsupported group")
        secrets = group.get("modal_secrets", {})
        allowed = {
            CORE_SECRETS[environment],
            "denali-github-provider",
            "denali-platform-modal-proxy",
            "shasta-denali-bridge",
        }
        if not isinstance(secrets, dict) or set(secrets) - allowed:
            raise MigrationFailure("authoritative input has an unsupported Secret name")
        for name, values in secrets.items():
            if (
                not isinstance(values, dict)
                or not values
                or any(
                    not isinstance(key, str)
                    or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", key)
                    or not isinstance(item, str)
                    or not item
                    or len(item) > 131072
                    for key, item in values.items()
                )
            ):
                raise MigrationFailure("authoritative Secret fields are invalid")
            if name == CORE_SECRETS[environment]:
                missing = CORE_KEYS - values.keys()
                if missing:
                    raise MigrationFailure(
                        "core Secret missing configuration fields: " + ", ".join(sorted(missing))
                    )
                if set(values) - CORE_ALLOWED_KEYS:
                    raise MigrationFailure("core Secret contains an unreviewed configuration field")
                if values["DENALI_WEB_URL"].rstrip("/") != WEB_ORIGINS[environment]:
                    raise MigrationFailure("core Secret web origin differs from its environment")
                prefix = "sk_live_" if environment == "denali-prod" else "sk_test_"
                if not values["CLERK_SECRET_KEY"].startswith(prefix):
                    raise MigrationFailure(
                        "core Secret Clerk identity differs from its environment"
                    )
                database = "denali" if environment == "denali-prod" else "denali-dev"
                for dsn_name in ("DENALI_DSN", "DENALI_MIGRATION_DSN"):
                    try:
                        parsed = conninfo_to_dict(values[dsn_name])
                        if not parsed.get("host") or parsed.get("dbname") != database:
                            raise ValueError
                    except Exception:
                        raise MigrationFailure(
                            f"{dsn_name} database binding differs from its environment"
                        ) from None
                if any(
                    re.search(
                        r"ACCESS_KEY|SESSION_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|"
                        r"SERVICE_ACCOUNT_JSON|PRIVATE_KEY_FILE",
                        key,
                    )
                    for key in values
                ):
                    raise MigrationFailure("core Secret contains an unsupported credential field")
            elif name == "denali-github-provider":
                if CORE_KEYS & values.keys() or set(values) - PROVIDER_KEYS:
                    raise MigrationFailure("provider Secret must not override core configuration")
                for pair in (
                    (
                        "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
                        "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT",
                    ),
                ):
                    if bool(values.get(pair[0])) != bool(values.get(pair[1])):
                        raise MigrationFailure("provider Secret has incomplete native GCP identity")
            elif name == "denali-platform-modal-proxy":
                if (
                    values.keys() != AUX_PROXY_KEYS
                    or not re.fullmatch(
                        r"wk-[A-Za-z0-9_-]{1,256}",
                        values["DENALI_PLATFORM_MODAL_PROXY_KEY"],
                    )
                    or not re.fullmatch(
                        r"ws-[A-Za-z0-9_-]{1,256}",
                        values["DENALI_PLATFORM_MODAL_PROXY_SECRET"],
                    )
                ):
                    raise MigrationFailure("outbound Platform proxy Secret is invalid")
            elif environment == "denali-prod":
                if (
                    values.keys() != SHASTA_KEYS
                    or len(values["DENALI_SHASTA_WORKSPACE_BRIDGE_SECRET"]) < 32
                ):
                    raise MigrationFailure(
                        "production Shasta Secret requires its exact four bindings"
                    )
            elif values != {"DENALI_SHASTA_BRIDGE_DISABLED": "true"}:
                raise MigrationFailure(
                    "development Shasta mount must contain only a disabled marker"
                )
        credentials = group.get("deployment_credentials", {})
        if not isinstance(credentials, dict):
            raise MigrationFailure("deployment credential group must be a JSON object")
        if credentials and (
            credentials.keys() != set(STAGED_DEPLOY_NAMES)
            or not re.fullmatch(
                r"ak-[A-Za-z0-9_-]{1,256}", credentials.get(STAGED_DEPLOY_NAMES[0], "")
            )
            or not re.fullmatch(
                r"as-[A-Za-z0-9_-]{1,256}", credentials.get(STAGED_DEPLOY_NAMES[1], "")
            )
        ):
            raise MigrationFailure(
                "deployment credentials must be a dedicated authoritative API pair"
            )
    return environments


def read_bundle(stream) -> dict:
    raw = stream.read(INPUT_LIMIT + 1)
    if len(raw.encode("utf-8")) > INPUT_LIMIT:
        raise MigrationFailure("authoritative input exceeded its byte budget")
    try:
        return validate_bundle(json.loads(raw, object_pairs_hook=unique_fields))
    except (ValueError, UnicodeError):
        raise MigrationFailure("authoritative input is not valid JSON") from None


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MigrationFailure("authoritative input contains a duplicate JSON field")
        result[key] = value
    return result


def target_names(environment: str, report: dict) -> list[str]:
    if environment == "denali-prod":
        return ["production"]
    result = ["preview"]
    if "denali-dev" in report["vercel"]["custom_ids"]:
        result.append("denali-dev")
    return result


def proxy_action(environment: str, report: dict, settings: Settings) -> str:
    """A complete existing stage is preserved. Partial acknowledgement needs review."""
    expected = set(STAGED_PROXY_NAMES)
    presences = [expected & set(report["github"][environment])]
    presences += [
        expected & set(report["vercel"]["names"][target])
        for target in target_names(environment, report)
    ]
    existing = [
        item
        for item in report["profiles"][settings.destination_profile]["migration_proxy_tokens"]
        if item["name"] == PROXY_NAMES[environment]
    ]
    if (
        all(present == expected for present in presences)
        and len(existing) == 1
        and existing[0]["scoped"] is True
        and existing[0].get("environments") == [environment]
    ):
        return "preserve"
    if existing or any(presences):
        raise MigrationFailure(
            "partial ingress staging exists; never overwrite or recreate a token"
        )
    return "create"


def stage_github(runner, settings, environment, values):
    for name, value in values.items():
        if name in github_names(runner, settings, GITHUB_ENVIRONMENTS[environment]):
            raise MigrationFailure(
                "GitHub staging name appeared concurrently; provisioning stopped"
            )
        # GitHub's supported PUT operation has no create-only conditional. Run
        # one provisioning operator, recheck immediately, and never retry an
        # uncertain acknowledgement or overwrite an observed existing name.
        runner.run(
            "gh",
            [
                "secret",
                "set",
                name,
                "--repo",
                settings.repository,
                "--env",
                GITHUB_ENVIRONMENTS[environment],
            ],
            data=value,
            json_output=False,
        )
    if not set(values) <= set(
        github_names(
            runner,
            settings,
            GITHUB_ENVIRONMENTS[environment],
        )
    ):
        raise MigrationFailure("GitHub staging metadata is incomplete; reconcile before retry")


def stage_vercel(runner, settings, environment, values, report):
    current = vercel_metadata(runner, settings)
    for target in target_names(environment, report):
        if set(values) & set(current["names"][target]):
            raise MigrationFailure(
                "Vercel staging name appeared concurrently; provisioning stopped"
            )
    selected = target_names(environment, report)
    standard = [target for target in selected if target != "denali-dev"]
    custom = [
        report["vercel"]["custom_ids"][target] for target in selected if target == "denali-dev"
    ]
    for key, value in values.items():
        # CLI 68 parses --input JSON arrays, but its HTTP client encodes only
        # plain objects. Use the API's documented single-variable form so the
        # body reaches Vercel as JSON instead of an unsupported BodyInit array.
        # A partial or uncertain acknowledgement still stops without retry.
        body = {
            "key": key,
            "value": value,
            "type": "sensitive",
            "target": standard,
            **({"customEnvironmentIds": custom} if custom else {}),
        }
        # upsert=false is essential: the API refuses duplicate target/name pairs.
        result = vercel(
            runner,
            settings,
            f"/v10/projects/{settings.vercel_project}/env?upsert=false",
            data=json.dumps(body),
        )
        if (
            not isinstance(result, dict)
            or result.get("failed")
            or result.get("error")
            or not isinstance(result.get("created"), dict)
            or result["created"].get("key") != key
        ):
            raise MigrationFailure(
                "Vercel staging acknowledgement is incomplete; reconcile before retry"
            )
    current = vercel_metadata(runner, settings)
    if any(not set(values) <= set(current["names"][target]) for target in selected):
        raise MigrationFailure("Vercel staging metadata is incomplete; reconcile before retry")


def create_scoped_pair(runner, profile, environment, token_name, field_names, environment_names):
    token = modal(
        runner,
        profile,
        "workspace",
        "proxy-tokens",
        "create",
        "--name",
        token_name,
        "--json",
    )
    if (
        not isinstance(token, dict)
        or not re.fullmatch(r"wk-[A-Za-z0-9_-]{1,256}", token.get("Modal-Key", ""))
        or not re.fullmatch(
            r"ws-[A-Za-z0-9_-]{1,256}",
            token.get("Modal-Secret", ""),
        )
    ):
        raise MigrationFailure(
            "created proxy credential acknowledgement is invalid; reconcile before retry"
        )
    key = token["Modal-Key"]
    metadata = rows(modal(runner, profile, "workspace", "proxy-tokens", "list", "--json"))
    own = [item for item in metadata if item.get("token_id") == key]
    if len(own) != 1 or own[0].get("scoped") is not True:
        # Consistency rollback applies ONLY to the credential just created
        # by this invocation, before it is distributed to any consumer.
        modal(
            runner,
            profile,
            "workspace",
            "proxy-tokens",
            "delete",
            key,
            "--yes",
            json_output=False,
        )
        raise MigrationFailure(
            "destination did not create a scoped token; new token removed; no policy changed"
        )
    modal(
        runner,
        profile,
        "workspace",
        "proxy-tokens",
        "allow",
        key,
        environment,
        json_output=False,
    )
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
    if not any(item.get("token_id") == key and item.get("scoped") is True for item in associated):
        raise MigrationFailure(
            "new token environment association is unconfirmed; reconcile before retry"
        )
    if len(environment_names) > 50:
        raise MigrationFailure("new token association review exceeds its metadata budget")
    for other in sorted(set(environment_names) - {environment}):
        other_tokens = rows(
            modal(
                runner,
                profile,
                "workspace",
                "proxy-tokens",
                "list",
                "--environment",
                other,
                "--json",
            )
        )
        if any(item.get("token_id") == key for item in other_tokens):
            modal(
                runner,
                profile,
                "workspace",
                "proxy-tokens",
                "delete",
                key,
                "--yes",
                json_output=False,
            )
            raise MigrationFailure(
                "new token had another environment association; new token removed"
            )
    values = dict(zip(field_names, (key, token["Modal-Secret"]), strict=True))
    return values


def bootstrap_source_development_ingress(runner, settings, report):
    """Only fill absent legacy development fields. Production is never a target."""
    fields = ("DENALI_MODAL_API_PROXY_KEY", "DENALI_MODAL_API_PROXY_SECRET")
    environment = "denali-dev"
    source = report["profiles"][settings.source_profile]
    if not source["environments"][environment]["exists"]:
        raise MigrationFailure("source development environment is unavailable")
    expected = set(fields)
    presences = [expected & set(report["github"][environment])]
    presences += [
        expected & set(report["vercel"]["names"][target])
        for target in target_names(environment, report)
    ]
    own = [
        item for item in source["migration_proxy_tokens"] if item["name"] == SOURCE_DEV_PROXY_NAME
    ]
    if (
        all(present == expected for present in presences)
        and len(own) == 1
        and own[0]["scoped"] is True
        and own[0].get("environments") == [environment]
    ):
        return {"mode": "source_development_staging_preserved", "values_read": False}
    if any(presences) or own:
        raise MigrationFailure("partial source development ingress exists; never overwrite")
    values = create_scoped_pair(
        runner,
        settings.source_profile,
        environment,
        SOURCE_DEV_PROXY_NAME,
        fields,
        source["environment_names"],
    )
    stage_github(runner, settings, environment, values)
    stage_vercel(runner, settings, environment, values, report)
    return {
        "mode": "source_development_ingress_staged",
        "production_changed": False,
        "deployed": False,
    }


def existing_destination_deployment_credentials(runner, settings):
    """Explicit owner-authorized use of a current authenticated profile, memory only."""
    workspace_identity(runner, settings.destination_profile, "transilience-dev")
    from modal.config import config

    key = config.get("token_id", profile=settings.destination_profile, use_env=False)
    secret = config.get("token_secret", profile=settings.destination_profile, use_env=False)
    if (
        not isinstance(key, str)
        or not re.fullmatch(r"ak-[A-Za-z0-9_-]{1,256}", key)
        or not isinstance(secret, str)
        or not re.fullmatch(r"as-[A-Za-z0-9_-]{1,256}", secret)
    ):
        raise MigrationFailure("authenticated destination profile API pair is unavailable")
    return dict(zip(STAGED_DEPLOY_NAMES, (key, secret), strict=True))


def apply(
    runner: Runner, settings: Settings, report: dict, environments: list[str], bundle: dict
) -> dict:
    """Only create missing resources. All live traffic/configuration stays unchanged."""
    if not environments or set(environments) - set(ENVIRONMENTS):
        raise MigrationFailure("unsupported staging environment")
    bundle = validate_bundle({"version": 1, "environments": bundle})
    destination = report["profiles"][settings.destination_profile]
    if len(destination["environment_names"]) > 50:
        raise MigrationFailure("destination environment scope review exceeds its metadata budget")
    actions = {}
    for environment in environments:
        actions[environment] = proxy_action(environment, report, settings)
        supplied = bundle.get(environment, {}).get("deployment_credentials", {})
        present = set(STAGED_DEPLOY_NAMES) & set(report["github"][environment])
        if supplied and present and present != set(STAGED_DEPLOY_NAMES):
            raise MigrationFailure("partial deployment staging exists; never overwrite")
    completed = []
    for environment in environments:
        if not destination["environments"][environment]["exists"]:
            modal(
                runner,
                settings.destination_profile,
                "environment",
                "create",
                environment,
                "--restricted",
                json_output=False,
            )
            completed.append(f"{environment}: missing destination environment created")
        supplied = bundle.get(environment, {})
        existing = destination["environments"][environment].get("secret_names", [])
        for name, values in supplied.get("modal_secrets", {}).items():
            if name in existing:
                completed.append(f"{environment}: existing Secret preserved ({name})")
                continue
            modal(
                runner,
                settings.destination_profile,
                "secret",
                "create",
                name,
                "--env",
                environment,
                "--from-json",
                "/dev/stdin",
                data=json.dumps(values),
                json_output=False,
            )
            completed.append(f"{environment}: missing Secret created ({name})")
        if supplied.get("deployment_credentials"):
            if set(STAGED_DEPLOY_NAMES) <= set(report["github"][environment]):
                completed.append(f"{environment}: existing deployment credential names preserved")
            else:
                stage_github(runner, settings, environment, supplied["deployment_credentials"])
                completed.append(f"{environment}: dedicated deployment credentials staged")
        if actions[environment] == "preserve":
            completed.append(f"{environment}: existing ingress stage preserved; values not read")
            continue
        values = create_scoped_pair(
            runner,
            settings.destination_profile,
            environment,
            PROXY_NAMES[environment],
            STAGED_PROXY_NAMES,
            destination["environment_names"],
        )
        stage_github(runner, settings, environment, values)
        stage_vercel(runner, settings, environment, values, report)
        completed.append(f"{environment}: new scoped ingress pair staged in GitHub and Vercel")
    return {
        "version": 1,
        "mode": "staged_only",
        "completed": completed,
        "active_connections_changed": False,
        "traffic_cutover": False,
        "operator_steps_remaining": [
            "Run the reviewed encrypted named-Secret transfer and confidential equality checks",
            "Confirm protected deployment credentials were staged through the approved source",
            "Review exact source/destination OIDC claims and provider trust before approval",
            "Review protected release, job draining, scheduler ownership and read-only acceptance",
            "Keep CLI/MCP migration last and separate",
        ],
    }


def main(arguments=None) -> int:
    options_parser = parser()
    options_parser.add_argument("--apply", action="store_true")
    options_parser.add_argument("--confirm-workspace")
    options_parser.add_argument("--environment", action="append", choices=ENVIRONMENTS)
    options_parser.add_argument("--input-json-stdin", action="store_true")
    options_parser.add_argument("--bootstrap-source-development-ingress", action="store_true")
    options_parser.add_argument("--confirm-source-workspace")
    options_parser.add_argument(
        "--stage-existing-destination-deployment-credentials", action="store_true"
    )
    try:
        options = options_parser.parse_args(arguments)
        settings = settings_from(options)
        if options.apply and options.confirm_workspace != "transilience-dev":
            raise MigrationFailure("apply requires exact destination workspace confirmation")
        if (
            options.bootstrap_source_development_ingress
            or options.stage_existing_destination_deployment_credentials
        ) and not options.apply:
            raise MigrationFailure("credential provisioning opt-ins require explicit apply")
        if (
            options.bootstrap_source_development_ingress
            and options.confirm_source_workspace != "transilience"
        ):
            raise MigrationFailure(
                "source development bootstrap requires exact source confirmation"
            )
        bundle = read_bundle(sys.stdin) if options.input_json_stdin else {}
        runner = Runner(settings)
        report = inventory(runner, settings)
        if options.apply:
            selected = list(dict.fromkeys(options.environment or ENVIRONMENTS))
            bootstrap = None
            if options.stage_existing_destination_deployment_credentials:
                if any(group.get("deployment_credentials") for group in bundle.values()):
                    raise MigrationFailure("multiple deployment credential sources were supplied")
                credentials = existing_destination_deployment_credentials(runner, settings)
                for environment in selected:
                    bundle.setdefault(environment, {})["deployment_credentials"] = credentials
            if options.bootstrap_source_development_ingress:
                bootstrap = bootstrap_source_development_ingress(runner, settings, report)
            if (
                not options.bootstrap_source_development_ingress
                or options.environment
                or options.input_json_stdin
                or options.stage_existing_destination_deployment_credentials
            ):
                report = apply(runner, settings, report, selected, bundle)
                if bootstrap is not None:
                    report["source_development_bootstrap"] = bootstrap
            else:
                report = bootstrap
        else:
            report["authoritative_input_supplied"] = bool(bundle)
        print(json.dumps(report, indent=2))
        return 0
    except MigrationFailure as error:
        # A mutation may have committed despite an uncertain acknowledgement.
        # Never automatically retry, print response text, or claim rollback.
        print(f"Migration staging stopped: {error}", file=sys.stderr)
        return 1
    except Exception:
        print("Migration staging unconfirmed; inspect metadata before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
