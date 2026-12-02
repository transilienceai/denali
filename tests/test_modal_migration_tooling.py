"""Offline migration staging checks. No real CLI, credential, provider or DB is used."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


preflight = load("modal_migration_preflight")
provision = load("provision_modal_migration")
SETTINGS = preflight.Settings(vercel_project="prj_synthetic", vercel_scope="team_synthetic")
KEY = "wk-synthetic-new-migration-key"
SECRET = "ws-synthetic-must-not-be-printed"


class FakeRunner:
    def __init__(self, *, scoped=True):
        self.calls = []
        self.created = False
        self.token_name = preflight.PROXY_NAMES["denali-dev"]
        self.scoped = scoped
        self.associated = set()
        self.destination_environments = set()
        self.github = {name: [] for name in preflight.ENVIRONMENTS}
        self.vercel = []
        self.secret_names = {}

    def run(self, tool, arguments, *, data=None, json_output=True, text_output=False):
        self.calls.append((tool, arguments, data))
        if tool == "modal":
            profile = arguments[-1]
            args = arguments[:-2]
            if args[:2] == ["profile", "list"]:
                return [
                    {"name": "transilience", "workspace": "transilience"},
                    {"name": "transilience-dev", "workspace": "transilience-dev"},
                ]
            if args[:2] == ["token", "info"]:
                return f"Token: {KEY}\nWorkspace: {profile} ({preflight.WORKSPACE_IDS[profile]})\n"
            if args[:2] == ["environment", "list"]:
                return (
                    [{"name": item} for item in preflight.ENVIRONMENTS]
                    if profile == "transilience"
                    else [{"name": item} for item in self.destination_environments]
                )
            if args[:2] == ["secret", "list"]:
                return [
                    {"name": name}
                    for name in self.secret_names.get(args[args.index("--env") + 1], [])
                ]
            if args[:2] == ["app", "list"]:
                environment = args[args.index("--env") + 1]
                return [
                    {
                        "app_id": "ap-synthetic",
                        "description": preflight.APPS[environment],
                        "state": "deployed",
                        "unexpected_value": SECRET,
                    }
                ]
            if args[:3] == ["workspace", "proxy-tokens", "list"]:
                if not self.created or (
                    "--environment" in args
                    and args[args.index("--environment") + 1] not in self.associated
                ):
                    return []
                return [
                    {
                        "name": self.token_name,
                        "token_id": KEY,
                        "scoped": self.scoped,
                        "unexpected_value": SECRET,
                    }
                ]
            if args[:3] == ["workspace", "proxy-tokens", "create"]:
                self.created = True
                self.token_name = args[args.index("--name") + 1]
                return {
                    "Modal-Key": KEY,
                    "Modal-Secret": SECRET,
                    "Authorization": f"Bearer {KEY}.{SECRET}",
                }
            if args[:3] == ["workspace", "proxy-tokens", "allow"]:
                self.associated.add(args[4])
                return None
            if args[:3] == ["workspace", "proxy-tokens", "delete"]:
                assert args[3] == KEY
                self.created = False
                return None
            if args[:2] == ["environment", "create"]:
                self.destination_environments.add(args[2])
                return None
            if args[:2] == ["secret", "create"]:
                assert "--force" not in args
                assert args[args.index("--from-json") + 1] == "/dev/stdin"
                self.secret_names.setdefault(args[args.index("--env") + 1], []).append(args[2])
                return None
        if tool == "gh":
            environment = (
                "denali-prod"
                if arguments[arguments.index("--env") + 1] == "production"
                else "denali-dev"
            )
            if arguments[:2] == ["secret", "list"]:
                return [{"name": item} for item in self.github[environment]]
            assert arguments[:2] == ["secret", "set"]
            self.github[environment].append(arguments[2])
            return None
        if tool == "vercel":
            if "/custom-environments" in arguments[1]:
                return {"environments": [{"slug": "denali-dev", "id": "env_synthetic"}]}
            if arguments[1] == "/v9/projects/prj_synthetic":
                return {"name": "denali", "link": {"repo": "denali", "org": "transilienceai"}}
            if arguments[arguments.index("--method") + 1] == "POST":
                assert "upsert=false" in arguments[1]
                body = json.loads(data)
                assert isinstance(body, dict), "CLI 68 supports JSON object bodies only"
                self.vercel.append(body)
                return {"created": {"key": body["key"]}, "failed": []}
            return {
                "envs": [
                    *self.vercel,
                    {"key": "PUBLIC_SYNTHETIC", "value": SECRET, "target": ["production"]},
                ]
            }
        raise AssertionError("unexpected command")


def test_default_inventory_is_read_only_and_projects_no_credential_values():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    encoded = json.dumps(report)
    assert SECRET not in encoded
    assert KEY not in encoded
    assert report["mode"] == "read_only"
    assert report["profiles"]["transilience-dev"]["environments"]["denali-dev"] == {"exists": False}
    assert (
        report["profiles"]["transilience"]["environments"]["denali-prod"]["denali_apps"][0]["state"]
        == "deployed"
    )
    assert report["vercel"]["names"]["production"] == ["PUBLIC_SYNTHETIC"]
    assert all(data is None for _, _, data in runner.calls)
    assert not any(
        set(args) & {"create", "allow", "set", "POST", "delete"} for _, args, _ in runner.calls
    )


def test_profile_workspace_mismatch_fails_before_environment_access():
    runner = FakeRunner()
    original = runner.run

    def run(tool, arguments, **kwargs):
        if arguments[:2] == ["profile", "list"]:
            return [{"name": "transilience", "workspace": "wrong-workspace"}]
        return original(tool, arguments, **kwargs)

    runner.run = run
    with pytest.raises(preflight.MigrationFailure, match="reviewed workspace"):
        preflight.inventory(runner, SETTINGS)
    assert runner.calls == []


def test_apply_stages_only_new_environment_scoped_pair_and_preserves_active_names():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    result = provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert result["mode"] == "staged_only"
    assert result["active_connections_changed"] is False
    assert runner.associated == {"denali-dev"}
    assert runner.github["denali-dev"] == list(preflight.STAGED_PROXY_NAMES)
    assert all(item["target"] == ["preview"] for item in runner.vercel)
    assert all(item["customEnvironmentIds"] == ["env_synthetic"] for item in runner.vercel)
    assert all(item["type"] == "sensitive" for item in runner.vercel)
    assert KEY not in json.dumps(result) and SECRET not in json.dumps(result)
    assert all("--force" not in args for _, args, _ in runner.calls)
    assert not any("DENALI_MODAL_API_PROXY_KEY" in args for _, args, _ in runner.calls)


def test_missing_destination_environment_is_created_restricted_without_editing_existing_policy():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    create_calls = [
        args
        for tool, args, _ in runner.calls
        if tool == "modal" and args[:2] == ["environment", "create"]
    ]
    assert create_calls == [
        ["environment", "create", "denali-dev", "--restricted", "--profile", "transilience-dev"]
    ]
    assert not any(set(args) & {"roles", "settings", "update"} for _, args, _ in runner.calls)


def test_vercel_staging_sends_create_only_json_objects_with_exact_acknowledgements():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    values = dict(zip(preflight.STAGED_PROXY_NAMES, (KEY, SECRET), strict=True))
    provision.stage_vercel(runner, SETTINGS, "denali-dev", values, report)
    writes = [
        (args, json.loads(data))
        for tool, args, data in runner.calls
        if tool == "vercel" and "POST" in args
    ]
    assert len(writes) == len(values)
    assert [body["key"] for _, body in writes] == list(values)
    assert all(isinstance(body, dict) for _, body in writes)
    assert all("upsert=false" in args[1] and args[-2:] == ["--input", "-"] for args, _ in writes)
    assert all(body["target"] == ["preview"] for _, body in writes)
    assert all(body["customEnvironmentIds"] == ["env_synthetic"] for _, body in writes)
    assert all(body["type"] == "sensitive" for _, body in writes)


@pytest.mark.parametrize(
    "acknowledgement",
    [
        {},
        {"error": {"message": SECRET}},
        {"failed": [{"error": {"value": SECRET}}]},
        {"created": {"key": "WRONG_NAME"}},
        {"created": [{"key": preflight.STAGED_PROXY_NAMES[0]}]},
    ],
)
def test_vercel_uncertain_first_acknowledgement_stops_without_second_write_or_secret_leak(
    acknowledgement,
):
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    original = runner.run

    def run(tool, arguments, **kwargs):
        result = original(tool, arguments, **kwargs)
        if tool == "vercel" and "POST" in arguments:
            return acknowledgement
        return result

    runner.run = run
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="reconcile before retry") as error:
        provision.stage_vercel(
            runner,
            SETTINGS,
            "denali-dev",
            dict(zip(preflight.STAGED_PROXY_NAMES, (KEY, SECRET), strict=True)),
            report,
        )
    assert len([1 for tool, args, _ in runner.calls if tool == "vercel" and "POST" in args]) == 1
    assert SECRET not in str(error.value)
    assert KEY not in str(error.value)


def test_vercel_second_write_failure_retains_first_metadata_and_never_retries():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    original = runner.run
    writes = 0

    def run(tool, arguments, **kwargs):
        nonlocal writes
        if tool == "vercel" and "POST" in arguments:
            writes += 1
            if writes == 2:
                raise preflight.MigrationFailure(
                    "vercel command unconfirmed; inspect metadata before retry"
                )
        return original(tool, arguments, **kwargs)

    runner.run = run
    with pytest.raises(preflight.MigrationFailure, match="inspect metadata before retry"):
        provision.stage_vercel(
            runner,
            SETTINGS,
            "denali-dev",
            dict(zip(preflight.STAGED_PROXY_NAMES, (KEY, SECRET), strict=True)),
            report,
        )
    assert writes == 2
    assert [row["key"] for row in runner.vercel] == [preflight.STAGED_PROXY_NAMES[0]]
    partial = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="never overwrite"):
        provision.apply(runner, SETTINGS, partial, ["denali-dev"], {})
    assert runner.calls == []


@pytest.mark.parametrize("place", ["github", "vercel"])
def test_existing_staged_names_abort_before_any_mutation(place):
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    if place == "github":
        report["github"]["denali-dev"].append(preflight.STAGED_PROXY_NAMES[0])
    else:
        report["vercel"]["names"]["preview"].append(preflight.STAGED_PROXY_NAMES[1])
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="never overwrite"):
        provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert runner.calls == []


def test_unscoped_new_token_is_removed_before_any_distribution_without_policy_edit():
    runner = FakeRunner(scoped=False)
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="new token removed; no policy changed"):
        provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert runner.created is False
    assert any("delete" in args for _, args, _ in runner.calls)
    assert not any(tool in {"gh", "vercel"} for tool, _, _ in runner.calls)
    assert not any("settings" in args or "allow" in args for _, args, _ in runner.calls)


def test_source_secret_extraction_and_active_configuration_changes_have_no_command_path():
    source = (ROOT / "scripts" / "provision_modal_migration.py").read_text()
    assert '"container"' not in source
    assert '"exec"' not in source
    assert '"deploy"' not in source
    assert '"update"' not in source
    assert '"--force"' not in source
    assert "read_text" not in source


def test_authoritative_secret_bundle_is_validated_and_uses_stdin_without_overwrites():
    values = {"DENALI_GITHUB_APP_ID": "12345"}
    bundle = provision.validate_bundle(
        {
            "version": 1,
            "environments": {
                "denali-dev": {"modal_secrets": {"denali-github-provider": values}},
            },
        }
    )
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    result = provision.apply(runner, SETTINGS, report, ["denali-dev"], bundle)
    created = [
        (args, data)
        for tool, args, data in runner.calls
        if tool == "modal" and args[:2] == ["secret", "create"]
    ]
    assert len(created) == 1
    assert json.loads(created[0][1]) == values
    assert values["DENALI_GITHUB_APP_ID"] not in json.dumps(result)


@pytest.mark.parametrize(
    "bundle",
    [
        {"version": 1, "environments": {"other-env": {}}},
        {
            "version": 1,
            "environments": {
                "denali-dev": {"modal_secrets": {"other-secret": {"DENALI_X": SECRET}}}
            },
        },
        {
            "version": 1,
            "environments": {
                "denali-dev": {
                    "modal_secrets": {"denali-github-provider": {"CLERK_SECRET_KEY": SECRET}}
                }
            },
        },
        {
            "version": 1,
            "environments": {
                "denali-dev": {
                    "modal_secrets": {"denali-github-provider": {"AWS_ACCESS_KEY_ID": SECRET}}
                }
            },
        },
        {
            "version": 1,
            "environments": {"denali-dev": {"deployment_credentials": {"secret": SECRET}}},
        },
        {
            "version": 1,
            "environments": {
                "denali-dev": {
                    "modal_secrets": {
                        "shasta-denali-bridge": {"DENALI_SHASTA_WORKSPACE_BRIDGE_SECRET": SECRET}
                    }
                }
            },
        },
    ],
)
def test_unapproved_authoritative_groups_fail_without_echoing_values(bundle):
    with pytest.raises(preflight.MigrationFailure) as error:
        provision.validate_bundle(bundle)
    assert SECRET not in str(error.value)


def test_authoritative_input_is_bounded_and_never_echoed():
    with pytest.raises(preflight.MigrationFailure, match="byte budget"):
        provision.read_bundle(io.StringIO("x" * (provision.INPUT_LIMIT + 1)))
    with pytest.raises(preflight.MigrationFailure) as error:
        provision.read_bundle(io.StringIO(SECRET))
    assert SECRET not in str(error.value)


def test_child_execution_removes_modal_credential_overrides_and_never_retries(monkeypatch):
    seen = []

    def run(command, **kwargs):
        seen.append((command, kwargs))
        raise subprocess.TimeoutExpired(command, timeout=25, output=SECRET, stderr=KEY)

    monkeypatch.setattr(preflight.subprocess, "run", run)
    monkeypatch.setenv("MODAL_TOKEN_SECRET", SECRET)
    runner = preflight.Runner(SETTINGS)
    with pytest.raises(preflight.MigrationFailure) as error:
        runner.run("modal", ["environment", "list", "--profile", "transilience-dev"])
    assert len(seen) == 1
    assert seen[0][1]["timeout"] == 25
    assert "MODAL_TOKEN_SECRET" not in seen[0][1]["env"]
    assert SECRET not in str(error.value) and KEY not in str(error.value)


def test_child_error_does_not_echo_stdout_stderr_or_input(monkeypatch):
    monkeypatch.setattr(
        preflight.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=SECRET, stderr=KEY),
    )
    with pytest.raises(preflight.MigrationFailure) as error:
        preflight.Runner(SETTINGS).run("gh", ["secret", "set", "NEW_NAME"], data=SECRET)
    assert SECRET not in str(error.value) and KEY not in str(error.value)


def test_apply_requires_explicit_destination_confirmation_before_inventory(monkeypatch, capsys):
    monkeypatch.setattr(provision, "inventory", lambda *args: pytest.fail("must not inventory"))
    assert provision.main(["--vercel-project", "denali", "--apply"]) == 1
    assert "exact destination workspace confirmation" in capsys.readouterr().err


def test_incomplete_metadata_pagination_fails_closed_before_mutation():
    with pytest.raises(preflight.MigrationFailure, match="pagination"):
        preflight.rows({"envs": [], "pagination": {"next": 123}}, "envs")


def test_complete_existing_stage_is_preserved_without_new_tokens_or_writes():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    result = provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert runner.calls == []
    assert "existing ingress stage preserved" in json.dumps(result)


def test_duplicate_authoritative_fields_are_rejected_before_any_mutation():
    with pytest.raises(preflight.MigrationFailure, match="duplicate JSON field"):
        provision.read_bundle(io.StringIO('{"version":1,"version":1,"environments":{}}'))


def test_provider_trust_plan_accepts_only_bounded_resource_identifiers_and_requires_approval():
    metadata = {
        "source_workspace_id": "ac-old-synthetic",
        "destination_workspace_id": "ac-new-synthetic",
        "environments": {
            "denali-prod": {
                "aws_role_arn": "arn:aws:iam::123456789012:role/DenaliRuntime",
                "gcp_provider": (
                    "projects/123/locations/global/workloadIdentityPools/denali/providers/modal"
                ),
            }
        },
    }
    manifest = preflight.trust_manifest(metadata)
    assert manifest["approval_required"] is True
    assert manifest["provider_permissions_changed"] is False
    environment = manifest["environments"]["denali-prod"]
    assert environment["destination_assertion"]["workspace_id"] == "ac-new-synthetic"
    assert environment["preserve_resources"] == metadata["environments"]["denali-prod"]
    assert len(environment["aws_subjects_to_review"]) == 4
    assert all(
        ":environment_name:denali-prod:app_name:denali-production:" in subject
        for subject in environment["aws_subjects_to_review"]
    )
    metadata["environments"]["denali-prod"]["unapproved_secret"] = SECRET
    with pytest.raises(preflight.MigrationFailure) as error:
        preflight.trust_manifest(metadata)
    assert SECRET not in str(error.value)


def test_new_token_is_never_recreated_after_uncertain_consumer_acknowledgement():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    original = runner.run

    def run(tool, arguments, **kwargs):
        if tool == "gh" and arguments[:2] == ["secret", "set"]:
            raise preflight.MigrationFailure("consumer acknowledgement unconfirmed")
        return original(tool, arguments, **kwargs)

    runner.run = run
    with pytest.raises(preflight.MigrationFailure, match="unconfirmed"):
        provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert sum("create" in args and "proxy-tokens" in args for _, args, _ in runner.calls) == 1
    report = preflight.inventory(runner, SETTINGS)
    with pytest.raises(preflight.MigrationFailure, match="partial ingress staging"):
        provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert sum("create" in args and "proxy-tokens" in args for _, args, _ in runner.calls) == 1


def core_bundle(environment):
    database = "denali" if environment == "denali-prod" else "denali-dev"
    values = {key: "synthetic" for key in provision.CORE_KEYS}
    values.update(
        {
            "DENALI_DSN": f"postgresql://runtime:{SECRET}@runtime.example/{database}",
            "DENALI_MIGRATION_DSN": f"postgresql://migrate:{SECRET}@direct.example/{database}",
            "CLERK_SECRET_KEY": ("sk_live_" if environment == "denali-prod" else "sk_test_")
            + SECRET,
            "DENALI_WEB_URL": provision.WEB_ORIGINS[environment],
        }
    )
    return {
        "version": 1,
        "environments": {
            environment: {
                "modal_secrets": {
                    provision.CORE_SECRETS[environment]: values,
                }
            }
        },
    }, values


@pytest.mark.parametrize("environment", ["denali-dev", "denali-prod"])
def test_complete_core_input_binds_both_dsns_without_network(environment, monkeypatch):
    import psycopg

    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: pytest.fail("no DB connection allowed"))
    bundle, _ = core_bundle(environment)
    assert environment in provision.validate_bundle(bundle)


@pytest.mark.parametrize(
    "environment,field,dsn",
    [
        ("denali-dev", "DENALI_DSN", f"postgresql://u:{SECRET}@host/denali"),
        ("denali-dev", "DENALI_MIGRATION_DSN", f"postgresql://u:{SECRET}@host/denali"),
        ("denali-prod", "DENALI_DSN", f"postgresql://u:{SECRET}@host/denali-dev"),
        ("denali-prod", "DENALI_MIGRATION_DSN", f"postgresql://u:{SECRET}@host/denali-dev"),
        ("denali-dev", "DENALI_DSN", f"dbname=denali-dev user=u password={SECRET}"),
        ("denali-dev", "DENALI_DSN", SECRET),
    ],
)
def test_core_rejects_wrong_or_mixed_database_binding_without_dsn_leak(environment, field, dsn):
    bundle, values = core_bundle(environment)
    values[field] = dsn
    with pytest.raises(preflight.MigrationFailure, match=field) as error:
        provision.validate_bundle(bundle)
    assert SECRET not in str(error.value)
    assert dsn not in str(error.value)


@pytest.mark.parametrize(
    "field",
    [
        "DENALI_DEPLOYMENT_EXECUTION_MODE",
        "DENALI_DEPLOYMENT_WORKSPACE",
        "DENALI_DEPLOYMENT_REVISION",
        "DENALI_TENANT_ID",
        "DENALI_AUTH_MODE",
        "DENALI_UNREVIEWED_CONFIG",
        "CLERK_AUDIENCE",
    ],
)
def test_core_rejects_execution_local_tenant_and_unreviewed_overrides(field):
    bundle, values = core_bundle("denali-dev")
    values[field] = SECRET
    with pytest.raises(preflight.MigrationFailure, match="unreviewed configuration") as error:
        provision.validate_bundle(bundle)
    assert SECRET not in str(error.value)


def test_missing_core_configuration_reports_only_missing_key_names():
    bundle, values = core_bundle("denali-prod")
    values.pop("DENALI_MIGRATION_DSN")
    with pytest.raises(preflight.MigrationFailure, match="DENALI_MIGRATION_DSN") as error:
        provision.validate_bundle(bundle)
    assert SECRET not in str(error.value)


@pytest.mark.parametrize("associations", [[], ["denali-prod"], ["denali-dev", "main"]])
def test_existing_stage_needs_exact_named_token_environment_association(associations):
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    for target in ("preview", "denali-dev"):
        report["vercel"]["names"][target] += list(preflight.STAGED_PROXY_NAMES)
    report["github"]["denali-dev"] += list(preflight.STAGED_PROXY_NAMES)
    report["profiles"]["transilience-dev"]["migration_proxy_tokens"] = [
        {
            "name": preflight.PROXY_NAMES["denali-dev"],
            "scoped": True,
            "environments": associations,
        }
    ]
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="partial ingress staging"):
        provision.apply(runner, SETTINGS, report, ["denali-dev"], {})
    assert runner.calls == []


def test_source_development_bootstrap_only_fills_missing_development_legacy_fields():
    runner = FakeRunner()
    runner.github["denali-prod"] = ["DENALI_MODAL_API_PROXY_KEY", "DENALI_MODAL_API_PROXY_SECRET"]
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    result = provision.bootstrap_source_development_ingress(runner, SETTINGS, report)
    assert result["production_changed"] is False
    assert result["deployed"] is False
    assert set(runner.github["denali-dev"]) == {
        "DENALI_MODAL_API_PROXY_KEY",
        "DENALI_MODAL_API_PROXY_SECRET",
    }
    for tool, args, _ in runner.calls:
        if tool == "modal":
            assert args[-1] == "transilience"
            assert not set(args) & {"settings", "roles", "update", "deploy"}
        if tool == "gh":
            assert args[args.index("--env") + 1] == "denali-dev"
    assert all(item["target"] == ["preview"] for item in runner.vercel)
    assert SECRET not in json.dumps(result) and KEY not in json.dumps(result)
    report = preflight.inventory(runner, SETTINGS)
    runner.calls.clear()
    preserved = provision.bootstrap_source_development_ingress(runner, SETTINGS, report)
    assert runner.calls == []
    assert preserved["mode"] == "source_development_staging_preserved"


def test_partial_source_bootstrap_refuses_before_creating_any_token():
    runner = FakeRunner()
    report = preflight.inventory(runner, SETTINGS)
    report["github"]["denali-dev"].append("DENALI_MODAL_API_PROXY_KEY")
    runner.calls.clear()
    with pytest.raises(preflight.MigrationFailure, match="partial source development"):
        provision.bootstrap_source_development_ingress(runner, SETTINGS, report)
    assert runner.calls == []


def test_existing_profile_deployment_pair_is_read_only_after_exact_workspace_proof(monkeypatch):
    from modal.config import config

    calls = []
    monkeypatch.setattr(
        provision, "workspace_identity", lambda *args: calls.append("identity-verified")
    )

    def get(name, **kwargs):
        assert calls[0] == "identity-verified"
        assert kwargs == {"profile": "transilience-dev", "use_env": False}
        calls.append(name)
        return "ak-synthetic-profile" if name == "token_id" else "as-synthetic-profile"

    monkeypatch.setattr(config, "get", get)
    pair = provision.existing_destination_deployment_credentials(FakeRunner(), SETTINGS)
    assert set(pair) == set(preflight.STAGED_DEPLOY_NAMES)
    assert calls == ["identity-verified", "token_id", "token_secret"]


@pytest.mark.parametrize(
    "flag",
    [
        "--bootstrap-source-development-ingress",
        "--stage-existing-destination-deployment-credentials",
    ],
)
def test_credential_optins_are_disabled_in_default_readonly_mode(flag, monkeypatch, capsys):
    monkeypatch.setattr(provision, "inventory", lambda *args: pytest.fail("no remote operation"))
    assert provision.main(["--vercel-project", "denali", flag]) == 1
    assert "require explicit apply" in capsys.readouterr().err
