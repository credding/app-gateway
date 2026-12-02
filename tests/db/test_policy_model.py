import pytest
from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app_gateway.common.clock import to_datetime
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessRequestStatus, AccessType, ApprovalPolicy

TIME = 1_800_000_000


def test_resource_access_policy_to_schema() -> None:
    policy = model.ResourceAccessPolicy(
        policy_id="pol_123",
        resource=model.Resource(resource_id="res_123"),
        access_type=AccessType.DELEGATED.value,
        approval=ApprovalPolicy.REQUIRE_APPROVAL.value,
        created_at=TIME,
        updated_at=TIME + 1,
    )

    result = policy.to_schema()

    assert result.policy_id == "pol_123"
    assert result.resource_id == "res_123"
    assert result.access_type is AccessType.DELEGATED
    assert result.approval is ApprovalPolicy.REQUIRE_APPROVAL
    assert result.created_at == to_datetime(TIME)
    assert result.updated_at == to_datetime(TIME + 1)


def test_app_access_request_to_schema() -> None:
    request = model.AppAccessRequest(
        request_id="areq_123",
        app=model.App(app_id="app_123"),
        resource=model.Resource(resource_id="res_123"),
        access_type=AccessType.AUTHENTICATED.value,
        status=AccessRequestStatus.APPROVED.value,
        requested_by=model.User(user_id="sub_requester"),
        decided_by=model.User(user_id="sub_owner"),
        decided_at=TIME + 2,
        created_at=TIME,
        updated_at=TIME + 1,
    )

    result = request.to_schema()

    assert result.request_id == "areq_123"
    assert result.app_id == "app_123"
    assert result.resource_id == "res_123"
    assert result.access_type is AccessType.AUTHENTICATED
    assert result.status is AccessRequestStatus.APPROVED
    assert result.requested_by_user_id == "sub_requester"
    assert result.decided_by_user_id == "sub_owner"
    assert result.decided_at == to_datetime(TIME + 2)


def test_app_access_request_to_schema_undecided() -> None:
    request = model.AppAccessRequest(
        request_id="areq_123",
        app=model.App(app_id="app_123"),
        resource=model.Resource(resource_id="res_123"),
        access_type=AccessType.AUTHENTICATED.value,
        status=AccessRequestStatus.PENDING.value,
        requested_by=model.User(user_id="sub_requester"),
        decided_by=None,
        decided_at=None,
        created_at=TIME,
        updated_at=TIME,
    )

    result = request.to_schema()

    assert result.decided_by_user_id is None
    assert result.decided_at is None


def _add_grant(sess: Session, **overrides: str | int | None) -> None:
    sess.execute(
        insert(model.AppAccessGrant).values(
            {
                "grant_id": "grant_1",
                "any_app": 0,
                "app_key": 1,
                "resource_key": 1,
                "access_type": AccessType.AUTHENTICATED.value,
                "created_at": TIME,
                "updated_at": TIME,
                **overrides,
            }
        )
    )


@pytest.mark.parametrize(
    ("any_app", "app_key"),
    [(0, None), (1, 1), (2, None), (2, 1)],
)
def test_app_access_grant_any_app_must_match_app_key(
    db_session: Session, any_app: int, app_key: int | None
) -> None:
    with pytest.raises(IntegrityError, match="ck_app_access_grant_any_app"):
        _add_grant(db_session, any_app=any_app, app_key=app_key)


def test_app_access_grant_open_grant_is_unique(db_session: Session) -> None:
    _add_grant(db_session, grant_id="grant_1", any_app=1, app_key=None)
    _add_grant(
        db_session,
        grant_id="grant_2",
        any_app=1,
        app_key=None,
        access_type=AccessType.DELEGATED.value,
    )

    with pytest.raises(IntegrityError, match="UNIQUE"):
        _add_grant(db_session, grant_id="grant_3", any_app=1, app_key=None)


def test_app_access_grant_to_schema_any_app() -> None:
    grant = model.AppAccessGrant(
        grant_id="grant_123",
        any_app=1,
        app=None,
        resource=model.Resource(resource_id="res_123"),
        access_type=AccessType.AUTHENTICATED.value,
        created_at=TIME,
        updated_at=TIME,
    )

    result = grant.to_schema()

    assert result.any_app is True
    assert result.app_id is None


def test_app_access_grant_to_schema() -> None:
    grant = model.AppAccessGrant(
        grant_id="grant_123",
        any_app=0,
        app=model.App(app_id="app_123"),
        resource=model.Resource(resource_id="res_123"),
        access_type=AccessType.AUTHENTICATED.value,
        created_at=TIME,
        updated_at=TIME + 1,
    )

    result = grant.to_schema()

    assert result.grant_id == "grant_123"
    assert result.any_app is False
    assert result.app_id == "app_123"
    assert result.resource_id == "res_123"
    assert result.access_type is AccessType.AUTHENTICATED
    assert result.created_at == to_datetime(TIME)
    assert result.updated_at == to_datetime(TIME + 1)
