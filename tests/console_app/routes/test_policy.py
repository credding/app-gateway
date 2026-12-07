from collections.abc import Iterator
from http import HTTPStatus
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app_gateway.console_app import policy_manager
from app_gateway.console_app.app import app
from app_gateway.console_app.auth import require_user_id
from app_gateway.policy import AccessRequestStatus


@pytest.fixture
def client() -> Iterator[TestClient]:
    app.dependency_overrides[require_user_id] = lambda: "sub_123"
    yield TestClient(app, base_url="https://localhost")
    app.dependency_overrides.clear()


@pytest.fixture
def list_grants(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    mock = AsyncMock(return_value=[])
    monkeypatch.setattr(policy_manager, "list_access_grants", mock)
    return mock


@pytest.mark.parametrize(
    ("query", "any_app"),
    [("any_app=true", True), ("any_app=false", False), ("resource_id=r", False)],
)
def test_list_access_grants_any_app(
    client: TestClient, list_grants: AsyncMock, query: str, any_app: bool
) -> None:
    response = client.get(f"/api/policy/access-grants?{query}")

    assert response.status_code == HTTPStatus.OK
    assert list_grants.call_args.args[1].any_app is any_app


def test_list_access_grants_rejects_any_app_with_app_id(
    client: TestClient, list_grants: AsyncMock
) -> None:
    response = client.get("/api/policy/access-grants?any_app=true&app_id=app_123")

    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    list_grants.assert_not_called()


@pytest.mark.parametrize("app", [{}, {"any_app": True, "app_id": "app_123"}])
def test_create_access_grant_requires_exactly_one(
    client: TestClient, app: dict[str, object]
) -> None:
    body = {"resource_id": "res_123", "access_type": "authenticated", **app}

    response = client.post("/api/policy/access-grants", json=body)

    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


@pytest.fixture
def list_incoming(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    mock = AsyncMock(return_value=[])
    monkeypatch.setattr(policy_manager, "list_incoming_access_requests", mock)
    return mock


@pytest.mark.parametrize(
    ("query", "status"),
    [
        ("", AccessRequestStatus.PENDING),
        ("?status=approved", AccessRequestStatus.APPROVED),
    ],
)
def test_list_incoming_access_requests(
    client: TestClient,
    list_incoming: AsyncMock,
    query: str,
    status: AccessRequestStatus,
) -> None:
    response = client.get(f"/api/policy/access-requests/incoming{query}")

    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"access_requests": []}
    assert list_incoming.call_args.args[0] == "sub_123"
    assert list_incoming.call_args.args[1].status is status


def test_list_incoming_access_requests_rejects_unknown_status(
    client: TestClient, list_incoming: AsyncMock
) -> None:
    response = client.get("/api/policy/access-requests/incoming?status=bogus")

    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    list_incoming.assert_not_called()
