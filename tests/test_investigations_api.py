from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.testclient import TestClient

from denali.api.app import DEFAULT_LOCAL_TENANT, create_app
from denali.api.auth import AuthContext, AuthenticationError
from denali.investigations import InvestigationConflictError

INVESTIGATION_ID = "11111111-1111-4111-8111-111111111111"
PRIMARY_DETECTION_ID = "22222222-2222-4222-8222-222222222222"
SUPPORTING_DETECTION_ID = "33333333-3333-4333-8333-333333333333"
MISSING_ID = "44444444-4444-4444-8444-444444444444"
TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def detail(*, version: int = 1, status: str = "open") -> dict[str, Any]:
    return {
        "id": INVESTIGATION_ID,
        "primary_detection_id": PRIMARY_DETECTION_ID,
        "title": "Unexpected credentialed destination",
        "summary": "",
        "status": status,
        "priority": "high",
        "created_by": "local-admin",
        "owner_user_id": "local-admin",
        "version": version,
        "created_at": "2026-12-08T00:00:00Z",
        "updated_at": "2026-12-08T00:00:00Z",
        "closed_at": None,
        "primary_detection": {"id": PRIMARY_DETECTION_ID, "role": "primary"},
        "supporting_detections": [],
        "events": [],
        "events_truncated": False,
        "detection_count": 1,
    }


class InvestigationRepository:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def investigation_summary(self, tenant_id: str) -> dict[str, Any]:
        self.calls.append(("summary", tenant_id))
        return {
            "total": 1,
            "by_status": {"open": 1},
            "active_by_priority": {"high": 1},
            "unassigned_active": 0,
        }

    def list_investigations(self, tenant_id: str, **filters: Any) -> list[dict[str, Any]]:
        self.calls.append(("list", tenant_id, filters))
        return [{"id": INVESTIGATION_ID, "status": filters.get("status") or "open"}]

    def get_investigation(self, tenant_id: str, investigation_id: str) -> dict[str, Any] | None:
        self.calls.append(("get", tenant_id, investigation_id))
        return None if investigation_id == MISSING_ID else detail()

    def create_investigation(
        self, tenant_id: str, detection_id: str, **values: Any
    ) -> dict[str, Any] | None:
        self.calls.append(("create", tenant_id, detection_id, values))
        if detection_id == MISSING_ID:
            return None
        if values["title"] == "duplicate":
            raise InvestigationConflictError("this detection already has an active investigation")
        return {**detail(), "created_by": values["created_by"]}

    def update_investigation(
        self, tenant_id: str, investigation_id: str, **values: Any
    ) -> dict[str, Any] | None:
        self.calls.append(("update", tenant_id, investigation_id, values))
        if investigation_id == MISSING_ID:
            return None
        if values["expected_version"] != 1:
            raise InvestigationConflictError("investigation changed; reload before updating")
        return detail(version=2, status=values["changes"].get("status", "open"))

    def link_investigation_detection(
        self, tenant_id: str, investigation_id: str, detection_id: str, **values: Any
    ) -> dict[str, Any] | None:
        self.calls.append(("link", tenant_id, investigation_id, detection_id, values))
        if investigation_id == MISSING_ID:
            return None
        if detection_id == MISSING_ID:
            raise ValueError("supporting detection not found")
        if values["expected_version"] != 1:
            raise InvestigationConflictError("investigation changed; reload before updating")
        return detail(version=2)


def test_investigation_browser_contract_is_bounded_and_versioned() -> None:
    repository = InvestigationRepository()
    app = create_app(repository=repository, migrate_on_start=False)
    with TestClient(app) as client:
        assert client.get("/v1/investigations/summary").json()["total"] == 1
        listed = client.get(
            "/v1/investigations"
            f"?status=open&priority=high&primary_detection_id={PRIMARY_DETECTION_ID}"
            "&limit=25&offset=50"
        )
        assert listed.status_code == 200
        assert listed.json()["items"][0]["id"] == INVESTIGATION_ID
        created = client.post(
            "/v1/investigations",
            json={
                "detection_id": PRIMARY_DETECTION_ID,
                "title": "  Unexpected credentialed destination  ",
                "summary": "  Preserve the exact evidence chain.  ",
                "assign_to_self": True,
            },
        )
        assert created.status_code == 201
        assert created.json()["owner_user_id"] == "local-admin"
        assert client.get(f"/v1/investigations/{INVESTIGATION_ID}").status_code == 200
        updated = client.patch(
            f"/v1/investigations/{INVESTIGATION_ID}",
            json={"expected_version": 1, "status": "in_progress", "assign_to_self": False},
        )
        assert updated.status_code == 200
        assert updated.json()["version"] == 2
        linked = client.post(
            f"/v1/investigations/{INVESTIGATION_ID}/detections",
            json={"detection_id": SUPPORTING_DETECTION_ID, "expected_version": 1},
        )
        assert linked.status_code == 200

    assert repository.calls[1] == (
        "list",
        DEFAULT_LOCAL_TENANT,
        {
            "status": "open",
            "priority": "high",
            "primary_detection_id": PRIMARY_DETECTION_ID,
            "limit": 25,
            "offset": 50,
        },
    )
    create_values = repository.calls[2][3]
    assert create_values["title"] == "Unexpected credentialed destination"
    assert create_values["summary"] == "Preserve the exact evidence chain."
    assert repository.calls[4][3]["changes"] == {
        "status": "in_progress",
        "owner_user_id": None,
    }


def test_investigation_contract_rejects_unsafe_or_stale_changes() -> None:
    repository = InvestigationRepository()
    with TestClient(create_app(repository=repository, migrate_on_start=False)) as client:
        assert client.post("/v1/investigations", json={"tenant_id": TENANT_ID}).status_code == 422
        assert (
            client.post(
                "/v1/investigations",
                json={"detection_id": PRIMARY_DETECTION_ID, "assign_to_self": 1},
            ).status_code
            == 422
        )
        assert (
            client.patch(
                f"/v1/investigations/{INVESTIGATION_ID}",
                json={"expected_version": 1},
            ).status_code
            == 422
        )
        assert (
            client.patch(
                f"/v1/investigations/{INVESTIGATION_ID}",
                json={"expected_version": 1, "status": None},
            ).status_code
            == 422
        )
        stale = client.patch(
            f"/v1/investigations/{INVESTIGATION_ID}",
            json={"expected_version": 9, "status": "monitoring"},
        )
        assert stale.status_code == 409
        assert client.get(f"/v1/investigations/{MISSING_ID}").status_code == 404
        assert (
            client.post(
                f"/v1/investigations/{INVESTIGATION_ID}/detections",
                json={"detection_id": MISSING_ID, "expected_version": 1},
            ).status_code
            == 404
        )
        assert client.get("/v1/investigations?status=incident").status_code == 422
        assert client.get("/v1/investigations?primary_detection_id=not-a-uuid").status_code == 422
        assert client.get("/v1/investigations?limit=501").status_code == 422


class HeaderAuthenticator:
    def authenticate(self, request: Request) -> AuthContext:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token == "admin":
            return AuthContext("user_admin", "org_alpha", "admin")
        if token == "member":
            return AuthContext("user_member", "org_alpha", "member")
        raise AuthenticationError("invalid session")


class HostedInvestigationRepository(InvestigationRepository):
    def resolve_tenant(self, organization_id: str) -> str:
        assert organization_id == "org_alpha"
        return TENANT_ID


def test_members_read_cases_but_only_admins_mutate_server_resolved_tenant() -> None:
    repository = HostedInvestigationRepository()
    app = create_app(
        repository=repository,
        auth_mode="clerk",
        authenticator=HeaderAuthenticator(),
        migrate_on_start=False,
    )
    with TestClient(app) as client:
        read = client.get("/v1/investigations/summary", headers={"Authorization": "Bearer member"})
        denied = client.post(
            "/v1/investigations",
            headers={"Authorization": "Bearer member"},
            json={"detection_id": PRIMARY_DETECTION_ID},
        )
        created = client.post(
            "/v1/investigations",
            headers={"Authorization": "Bearer admin"},
            json={"detection_id": PRIMARY_DETECTION_ID},
        )
    assert read.status_code == 200
    assert denied.status_code == 403
    assert created.status_code == 201
    assert repository.calls[-1][1] == TENANT_ID
    assert repository.calls[-1][3]["created_by"] == "user_admin"
