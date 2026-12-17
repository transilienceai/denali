from __future__ import annotations

import httpx
import pytest

from denali.hosted_configuration import (
    CONFIGURATION_REQUIREMENTS,
    P0_CONFIGURATION_GROUPS,
    configuration_report,
    require_configuration,
    require_production_clerk_keys,
)


@pytest.mark.parametrize(
    ("present", "missing"),
    [
        (
            "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
            "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT",
        ),
        (
            "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT",
            "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
        ),
    ],
)
def test_optional_native_gcp_identity_requires_the_complete_pair(present, missing) -> None:
    environment = {
        name: "configured"
        for requirements in CONFIGURATION_REQUIREMENTS.values()
        for name in requirements
    }
    environment[present] = "private-test-value"
    environment[missing] = "   "

    report = configuration_report(environment)

    assert report["gcp"] == (missing,)
    assert report["google_workspace"] == ()
    assert "private-test-value" not in repr(report)
    with pytest.raises(RuntimeError, match="gcp"):
        require_configuration(report, ("gcp",))


def test_complete_optional_native_gcp_identity_preserves_existing_groups() -> None:
    environment = {
        name: "configured"
        for requirements in CONFIGURATION_REQUIREMENTS.values()
        for name in requirements
    }
    environment.update(
        {
            "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER": "configured",
            "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT": "configured",
        }
    )

    report = configuration_report(environment)

    assert tuple(report) == P0_CONFIGURATION_GROUPS
    assert all(not missing for missing in report.values())


def test_p0_configuration_gate_covers_core_and_every_provider() -> None:
    assert P0_CONFIGURATION_GROUPS == (
        "core",
        "aws",
        "azure",
        "entra",
        "gcp",
        "google_workspace",
        "github",
        "azure_repos",
    )


def test_configuration_report_exposes_names_but_never_values() -> None:
    environment = {
        name: f"private-value-for-{name}"
        for requirements in CONFIGURATION_REQUIREMENTS.values()
        for name in requirements
    }
    environment["DENALI_AZURE_REPOS_CALLBACK_URL"] = ""

    report = configuration_report(environment)

    assert report["azure"] == ()
    assert report["azure_repos"] == ("DENALI_AZURE_REPOS_CALLBACK_URL",)
    assert "private-value" not in repr(report)


def test_required_configuration_fails_closed_for_incomplete_or_unknown_groups() -> None:
    report = configuration_report({})

    with pytest.raises(RuntimeError, match="core,github"):
        require_configuration(report, ("core", "github"))
    with pytest.raises(ValueError, match="unknown configuration groups: typo"):
        require_configuration(report, ("typo",))


def test_core_requires_clerk_credentials_and_origins_without_static_pem() -> None:
    core = {name: "configured" for name in CONFIGURATION_REQUIREMENTS["core"]}
    core.pop("CLERK_JWT_KEY", None)
    require_configuration(configuration_report(core), ("core",))
    for name in ("CLERK_SECRET_KEY", "CLERK_AUTHORIZED_PARTIES"):
        assert configuration_report({**core, name: ""})["core"] == (name,)


@pytest.mark.parametrize(
    "scenario",
    [
        "both", "after-retirement", "unreachable", "redirect", "denied", "partial",
        "wrong-instance", "empty", "duplicate", "malformed",
    ],
)
def test_production_key_preflight(monkeypatch, capsys, scenario):
    public = "https://clerk.transilience.cloud/.well-known/jwks.json"
    backend = "https://api.clerk.com/v1/jwks"
    old = {"kid": "old", "kty": "RSA", "alg": "RS256", "use": "sig", "n": "old-n", "e": "AQAB"}
    new = {**old, "kid": "new", "n": "new-n"}
    keys = [new] if scenario == "after-retirement" else [old, new]
    calls = []

    def get(url, *, timeout, follow_redirects, headers=None):
        calls.append(url)
        assert timeout == 5 and not follow_redirects
        request = httpx.Request("GET", url)
        if url == public:
            assert headers is None
            return httpx.Response(200, json={"keys": keys}, request=request)
        assert url == backend
        assert headers == {"Authorization": "Bearer private-fixture"}
        if scenario == "unreachable":
            raise httpx.ConnectTimeout("private-fixture")
        if scenario in {"redirect", "denied"}:
            return httpx.Response(
                302 if scenario == "redirect" else 401,
                text="private-fixture", request=request,
            )
        result = {
            "partial": [old],
            "wrong-instance": [old, {**new, "n": "other-n"}],
            "empty": [],
            "duplicate": [old, new, new],
            "malformed": [{"kty": "RSA"}],
        }.get(scenario, list(reversed(keys)))
        return httpx.Response(200, json={"keys": result}, request=request)

    monkeypatch.setattr(httpx, "get", get)
    config = {"CLERK_SECRET_KEY": "private-fixture"}
    if scenario in {"both", "after-retirement"}:
        require_production_clerk_keys(config)
    else:
        with pytest.raises(RuntimeError, match="Clerk signing key") as exc:
            require_production_clerk_keys(config)
        assert "private-fixture" not in str(exc.value)
    assert calls == [public, backend]
    assert capsys.readouterr() == ("", "")
