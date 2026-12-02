"""Deployment-local fences for a strictly nonoverlapping Modal workspace cutover.

This configuration cannot revoke an already-running container's earlier mode.
The release operator must drain and stop the old graph before activating its
replacement. PostgreSQL job IDs, claims and checkpoints remain authoritative.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass

_APP_ENVIRONMENTS = {"denali-production": "denali-prod", "denali-dev": "denali-dev"}
_DRAINABLE_COLLECTION_KINDS = frozenset({
    "aws_deployments", "aws_agent_runtime", "azure_deployments", "azure_agent_runtime",
    "entra_ai", "gcp_deployments", "azure_repos_source", "google_workspace_ai",
})


_CANARY_READ_PATHS = tuple(re.compile(pattern) for pattern in (
    r"/v1/context", r"/v1/connections/catalog", r"/v1/connections",
    r"/v1/connection-summaries(?:/[0-9a-f-]{36})?",
    r"/v1/connections/[0-9a-f-]{36}",
    r"/v1/connections/[0-9a-f-]{36}/(?:validation|collection)-jobs/[0-9a-f-]{36}",
    r"/v1/inventory/(?:summary|assets(?:/[^/]{1,128})?)",
    r"/v1/sources/coverage",
    r"/v1/(?:findings|vulnerabilities|issues|detections)(?:/summary|/[0-9a-f-]{36})?",
    r"/v1/(?:issues|detections)/evaluations",
    r"/v1/code-to-cloud/(?:deployments|observations)",
    r"/v1/activity(?:/summary|/[0-9a-f-]{36})?",
    r"/v1/runtime/sessions(?:/[^/]{1,128})?",
))


def canary_read_allowed(method: str, path: str) -> bool:
    """An explicit browser-read surface; callbacks, setup and internal APIs stay fenced."""
    return method in {"GET", "HEAD"} and any(
        pattern.fullmatch(path) for pattern in _CANARY_READ_PATHS
    )


class DeploymentExecutionDeferred(RuntimeError):
    """A non-active deployment must not begin an operator execution."""


@dataclass(frozen=True)
class DeploymentExecution:
    workspace: str = "transilience"
    environment: str = "denali-prod"
    app: str = "denali-production"
    mode: str = "active"
    revision: str = "unknown"
    database_fingerprint: str = ""
    prepare_source_schema: bool = False

    @classmethod
    def from_environment(
        cls, values: Mapping[str, str], *, app_name: str | None = None,
    ) -> DeploymentExecution:
        mode = values.get("DENALI_DEPLOYMENT_EXECUTION_MODE", "active")
        if mode not in {"active", "draining", "standby", "canary"}:
            raise ValueError("deployment execution mode is invalid")
        workspace = values.get("DENALI_DEPLOYMENT_WORKSPACE", "transilience")
        if workspace not in {"transilience", "transilience-dev"}:
            raise ValueError("deployment workspace is invalid")
        actual_environment = values.get("MODAL_ENVIRONMENT", "")
        if actual_environment and actual_environment not in {"denali-prod", "denali-dev"}:
            raise ValueError("deployment Modal environment is invalid")
        declared_environment = values.get("DENALI_DEPLOYMENT_ENVIRONMENT", actual_environment)
        fallback_app = "denali-dev" if declared_environment == "denali-dev" else (
            app_name or values.get("DENALI_MODAL_APP_NAME", "denali-production")
        )
        app = values.get("DENALI_DEPLOYMENT_APP", fallback_app)
        if app not in _APP_ENVIRONMENTS:
            raise ValueError("deployment app is invalid")
        environment = declared_environment or _APP_ENVIRONMENTS[app]
        if (
            environment != _APP_ENVIRONMENTS[app]
            or actual_environment and environment != actual_environment
        ):
            raise ValueError("deployment app and environment differ")
        revision = values.get("DENALI_DEPLOYMENT_REVISION", "unknown")
        if revision != "unknown" and re.fullmatch(r"[0-9a-f]{40}", revision) is None:
            raise ValueError("deployment revision is invalid")
        fingerprint = values.get("DENALI_DEPLOYMENT_DATABASE_FINGERPRINT", "")
        if (fingerprint or workspace == "transilience-dev") and re.fullmatch(
            r"[0-9a-f]{64}", fingerprint
        ) is None:
            raise ValueError("deployment database fingerprint is missing or invalid")
        prepare_schema = values.get("DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA", "false")
        if prepare_schema not in {"true", "false"}:
            raise ValueError("deployment source schema selector is invalid")
        if prepare_schema == "true" and not (
            workspace == "transilience" and environment == "denali-dev"
            and app == "denali-dev" and mode == "standby" and fingerprint
        ):
            raise ValueError("source schema preparation requires pinned legacy development standby")
        return cls(
            workspace, environment, app, mode, revision, fingerprint, prepare_schema == "true",
        )

    @property
    def is_active(self) -> bool:
        return self.mode == "active"

    @property
    def allows_existing_jobs(self) -> bool:
        return self.mode in {"active", "draining"}

    def allows_collection(self, job_id: str, dsn: str) -> bool:
        if not self.allows_existing_jobs:
            return False
        if self.is_active:
            return True
        self.verify_database(os.environ)
        # Only a job identity is inspected. The normal durable worker still
        # owns its atomic claim, provider checks, lease and completion.
        import psycopg

        try:
            with psycopg.connect(dsn, connect_timeout=8) as connection:
                connection.execute("SET TRANSACTION READ ONLY")
                connection.execute("SET LOCAL statement_timeout = '8000ms'")
                connection.execute("SET LOCAL lock_timeout = '1500ms'")
                row = connection.execute(
                    "SELECT collection_kind FROM connection_collection_job WHERE id = %s::uuid",
                    (job_id,),
                ).fetchone()
                connection.rollback()
        except Exception:
            raise DeploymentExecutionDeferred("collection drain readiness is unavailable") from None
        return row is not None and row[0] in _DRAINABLE_COLLECTION_KINDS

    def require_active(self) -> None:
        if not self.is_active:
            raise DeploymentExecutionDeferred("deployment execution is deferred")

    def verify_database(self, values: Mapping[str, str], *, required: bool = False) -> None:
        if self.workspace != "transilience-dev" and not required:
            return
        from denali.deployment_readiness import database_identity_from_environment

        try:
            identity = database_identity_from_environment(values)
            if not self.database_fingerprint or identity["database_fingerprint"] != (
                self.database_fingerprint
            ):
                raise ValueError
        except Exception:
            raise DeploymentExecutionDeferred(
                "deployment database identity is unverified"
            ) from None

    def require_schema_preparation(self, values: Mapping[str, str]) -> None:
        """Allow only an explicitly pinned, nonexecuting legacy development upgrade."""
        if self.is_active:
            self.verify_database(values)
            return
        if not (
            self.prepare_source_schema and self.mode == "standby"
            and self.workspace == "transilience" and self.environment == "denali-dev"
        ):
            raise DeploymentExecutionDeferred("deployment schema mutation is deferred")
        self.verify_database(values, required=True)
        from psycopg.conninfo import conninfo_to_dict

        from denali.deployment_readiness import database_identity_from_environment

        try:
            if database_identity_from_environment(values)["clerk_environment"] != "development":
                raise ValueError
            runtime = conninfo_to_dict(values["DENALI_DSN"])
            migration = conninfo_to_dict(values["DENALI_MIGRATION_DSN"])

            def binding(config):
                host = config.get("host", "").lower()
                if re.fullmatch(r"ep-[a-z0-9-]+\.[a-z0-9.-]+\.neon\.tech", host) is None:
                    raise ValueError
                endpoint, suffix = host.split(".", 1)
                endpoint = endpoint.removesuffix("-pooler")
                database = config.get("dbname", "")
                if not database:
                    raise ValueError
                return endpoint + "." + suffix, database, str(config.get("port", "5432"))

            if binding(runtime) != binding(migration):
                raise ValueError
        except Exception:
            raise DeploymentExecutionDeferred(
                "source migration database binding is unverified"
            ) from None

    def runtime_configuration(self) -> dict[str, str]:
        """Pin the same graph selectors on deploy and remote module import."""
        return {
            "DENALI_DEPLOYMENT_WORKSPACE": self.workspace,
            "DENALI_DEPLOYMENT_ENVIRONMENT": self.environment,
            "DENALI_DEPLOYMENT_APP": self.app,
            "DENALI_DEPLOYMENT_EXECUTION_MODE": self.mode,
            "DENALI_DEPLOYMENT_REVISION": self.revision,
            "DENALI_DEPLOYMENT_DATABASE_FINGERPRINT": self.database_fingerprint,
            "DENALI_DEPLOYMENT_PREPARE_SOURCE_SCHEMA": str(self.prepare_source_schema).lower(),
        }

    def public_identity(self) -> dict[str, str]:
        return {
            "workspace": self.workspace,
            "environment": self.environment,
            "app": self.app,
            "execution_mode": self.mode,
            "revision": self.revision,
        }
