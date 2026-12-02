import pytest
from pydantic import ValidationError

from app_gateway.console_app.policy_schema import AccessGrantCreate, AccessGrantFilter

RESOURCE = {"resource_id": "res_123", "access_type": "authenticated"}


@pytest.mark.parametrize("app", [{"any_app": True}, {"app_id": "app_123"}])
def test_access_grant_create(app: dict[str, object]) -> None:
    body = AccessGrantCreate.model_validate(RESOURCE | app)

    assert body.any_app is ("any_app" in app)
    assert body.app_id == app.get("app_id")


@pytest.mark.parametrize(
    "app", [{}, {"any_app": False}, {"any_app": True, "app_id": "app_123"}]
)
def test_access_grant_create_requires_exactly_one(app: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="exactly one of any_app or app_id"):
        AccessGrantCreate.model_validate(RESOURCE | app)


def test_access_grant_filter_rejects_any_app_with_app_id() -> None:
    with pytest.raises(ValidationError, match="cannot be combined"):
        AccessGrantFilter(any_app=True, app_id="app_123")


def test_access_grant_filter_allows_any_app_with_resource() -> None:
    filters = AccessGrantFilter(any_app=True, resource_id="res_123")

    assert filters.any_app is True
