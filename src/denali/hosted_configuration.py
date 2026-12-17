"""Hosted configuration checks without exposing configuration values."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

CONFIGURATION_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "core": (
        "DENALI_DSN",
        "DENALI_MIGRATION_DSN",
        "DENALI_WEB_URL",
        "DENALI_CORS_ORIGINS",
        "CLERK_SECRET_KEY",
        "CLERK_AUTHORIZED_PARTIES",
    ),
    "aws": (
        "DENALI_MODAL_AWS_ROLE_ARN",
        "DENALI_AWS_ONBOARDING_BUCKET",
        "DENALI_AWS_PRINCIPAL_ARN",
    ),
    "azure": (
        "DENALI_AZURE_ONBOARDING_BUCKET",
        "DENALI_AZURE_CLIENT_ID",
        "DENALI_AZURE_CLIENT_SECRET",
    ),
    "entra": (
        "DENALI_ENTRA_CLIENT_ID",
        "DENALI_ENTRA_CLIENT_SECRET",
        "DENALI_ENTRA_CALLBACK_URL",
    ),
    "gcp": (
        "DENALI_GCP_ONBOARDING_BUCKET",
        "DENALI_GCP_OPERATOR_PROJECT_ID",
        "DENALI_GCP_WORKLOAD_IDENTITY_PROVIDER",
        "DENALI_GCP_RUNTIME_SERVICE_ACCOUNT",
    ),
    "google_workspace": (
        "DENALI_GOOGLE_WORKSPACE_SERVICE_ACCOUNT",
        "DENALI_GOOGLE_WORKSPACE_CLIENT_ID",
    ),
    "github": (
        "DENALI_GITHUB_APP_ID",
        "DENALI_GITHUB_CLIENT_ID",
        "DENALI_GITHUB_CLIENT_SECRET",
        "DENALI_GITHUB_APP_SLUG",
        "DENALI_GITHUB_PRIVATE_KEY",
        "DENALI_GITHUB_CALLBACK_URL",
    ),
    "azure_repos": (
        "DENALI_AZURE_CLIENT_ID",
        "DENALI_AZURE_CLIENT_SECRET",
        "DENALI_AZURE_REPOS_CALLBACK_URL",
    ),
}

P0_CONFIGURATION_GROUPS = tuple(CONFIGURATION_REQUIREMENTS)

GCP_NATIVE_CONFIGURATION_KEYS = (
    "DENALI_GCP_NATIVE_WORKLOAD_IDENTITY_PROVIDER",
    "DENALI_GCP_NATIVE_RUNTIME_SERVICE_ACCOUNT",
)


def configuration_report(environment: Mapping[str, str]) -> dict[str, tuple[str, ...]]:
    """Return missing variable names per group without reading or returning values."""

    report = {
        group: tuple(name for name in requirements if not environment.get(name, "").strip())
        for group, requirements in CONFIGURATION_REQUIREMENTS.items()
    }
    # The isolated native identity is optional, but must never be half-configured.
    # Keep the existing groups and legacy configurations backward compatible.
    if any(environment.get(name, "").strip() for name in GCP_NATIVE_CONFIGURATION_KEYS):
        report["gcp"] += tuple(
            name for name in GCP_NATIVE_CONFIGURATION_KEYS if not environment.get(name, "").strip()
        )
    return report


def require_configuration(
    report: Mapping[str, Sequence[str]], required_groups: Sequence[str]
) -> None:
    """Fail closed when a requested group is unknown or incomplete."""

    unknown = sorted(set(required_groups) - set(CONFIGURATION_REQUIREMENTS))
    if unknown:
        raise ValueError(f"unknown configuration groups: {','.join(unknown)}")
    incomplete = [group for group in required_groups if report[group]]
    if incomplete:
        raise RuntimeError(f"required configuration groups are incomplete: {','.join(incomplete)}")


def require_production_clerk_keys(environment: Mapping[str, str]) -> None:
    """Check the live SDK key source against the production issuer before deployment."""
    import httpx

    def signing_keys(response: httpx.Response) -> dict[str, tuple[str, str]]:
        response.raise_for_status()
        keys = {}
        for key in response.json()["keys"]:
            if (
                key.get("kty") != "RSA"
                or key.get("alg", "RS256") != "RS256"
                or key.get("use", "sig") != "sig"
            ):
                continue
            kid, n, e = key["kid"], key["n"], key["e"]
            if not all(isinstance(v, str) and v for v in (kid, n, e)) or kid in keys:
                raise ValueError
            keys[kid] = (n, e)
        if not keys:
            raise ValueError
        return keys

    try:
        # Keep the credential on the Backend API request only. Neither URL is
        # derived from token claims, environment input or a redirect.
        published = signing_keys(httpx.get(
            "https://clerk.transilience.cloud/.well-known/jwks.json",
            timeout=5, follow_redirects=False,
        ))
        configured = signing_keys(httpx.get(
            "https://api.clerk.com/v1/jwks",
            headers={"Authorization": f"Bearer {environment['CLERK_SECRET_KEY']}"},
            timeout=5, follow_redirects=False,
        ))
    except (httpx.HTTPError, KeyError, TypeError, ValueError, AttributeError):
        raise RuntimeError("Clerk signing key lookup failed before deployment") from None
    if configured != published:
        raise RuntimeError("Clerk signing keys differ from the production issuer")
