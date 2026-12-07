from collections.abc import Callable
from http import HTTPStatus
from inspect import unwrap

import pytest
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app_gateway.common.clock import to_datetime
from app_gateway.console_app.policy_manager import (
    access_grant_view,
    access_request_view,
    approve_access_request,
    cancel_access_request,
    create_access_grant,
    create_access_request,
    delete_access_grant,
    deny_access_request,
    get_access_grant,
    get_access_request,
    list_access_grants,
    list_incoming_access_requests,
)
from app_gateway.console_app.policy_schema import (
    AccessGrantCreate,
    AccessGrantFilter,
    AccessGrantView,
    AccessRequestCreate,
    AccessRequestView,
    IncomingAccessRequestFilter,
)
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessRequestStatus, AccessType, ApprovalPolicy

TIME = 1_800_000_000


def _app(app_id: str, slug: str) -> model.App:
    return model.App(app_id=app_id, slug=slug, name=slug.title())


def _resource() -> model.Resource:
    return model.Resource(
        resource_id="res_123",
        name="Files",
        uri="https://files.example.com",
        app=_app("app_owner", "files"),
    )


def _user(user_id: str, name: str) -> model.User:
    return model.User(user_id=user_id, claims=f'{{"name": "{name}", "email": "x"}}')


def _request(
    status: AccessRequestStatus,
    decided_by: model.User | None,
    decided_at: int | None,
) -> model.AppAccessRequest:
    return model.AppAccessRequest(
        request_id="areq_123",
        app=_app("app_requester", "client"),
        resource=_resource(),
        access_type=AccessType.DELEGATED.value,
        status=status.value,
        requested_by=_user("sub_requester", "Requester"),
        decided_by=decided_by,
        decided_at=decided_at,
        created_at=TIME,
        updated_at=TIME + 1,
    )


def test_access_request_view_pending() -> None:
    view = access_request_view(_request(AccessRequestStatus.PENDING, None, None))

    assert view.request_id == "areq_123"
    assert view.access_type is AccessType.DELEGATED
    assert view.status is AccessRequestStatus.PENDING
    assert view.app.app_id == "app_requester"
    assert view.resource_app.app_id == "app_owner"
    assert view.resource.resource_id == "res_123"
    assert view.resource.uri == "https://files.example.com"
    assert view.requested_by.user_id == "sub_requester"
    assert view.requested_by.name == "Requester"
    assert view.decided_by is None
    assert view.decided_at is None
    assert view.created_at == to_datetime(TIME)
    assert view.updated_at == to_datetime(TIME + 1)


def test_access_request_view_decided_by_owner() -> None:
    view = access_request_view(
        _request(AccessRequestStatus.APPROVED, _user("sub_owner", "Owner"), TIME + 5)
    )

    assert view.status is AccessRequestStatus.APPROVED
    assert view.decided_by is not None
    assert view.decided_by.user_id == "sub_owner"
    assert view.decided_at == to_datetime(TIME + 5)


def test_access_request_view_auto_approved_has_no_decider() -> None:
    view = access_request_view(_request(AccessRequestStatus.APPROVED, None, TIME))

    assert view.status is AccessRequestStatus.APPROVED
    assert view.decided_by is None
    assert view.decided_at == to_datetime(TIME)


def test_access_request_view_exposes_only_display_claims() -> None:
    view = access_request_view(_request(AccessRequestStatus.PENDING, None, None))

    assert "email" not in view.requested_by.model_dump()


def test_access_grant_view() -> None:
    view = access_grant_view(
        model.AppAccessGrant(
            grant_id="grant_123",
            any_app=0,
            app=_app("app_requester", "client"),
            resource=_resource(),
            access_type=AccessType.AUTHENTICATED.value,
            created_at=TIME,
            updated_at=TIME + 1,
        )
    )

    assert view.grant_id == "grant_123"
    assert view.access_type is AccessType.AUTHENTICATED
    assert view.any_app is False
    assert view.app is not None
    assert view.app.app_id == "app_requester"
    assert view.resource_app.app_id == "app_owner"
    assert view.resource.resource_id == "res_123"
    assert view.created_at == to_datetime(TIME)
    assert view.updated_at == to_datetime(TIME + 1)


def test_access_grant_view_any_app() -> None:
    view = access_grant_view(
        model.AppAccessGrant(
            grant_id="grant_123",
            any_app=1,
            app=None,
            resource=_resource(),
            access_type=AccessType.AUTHENTICATED.value,
            created_at=TIME,
            updated_at=TIME,
        )
    )

    assert view.any_app is True
    assert view.app is None


OWNER = "sub_owner"
REQUESTER = "sub_requester"
OUTSIDER = "sub_outsider"
TIMES = {"created_at": TIME, "updated_at": TIME}


@pytest.fixture
def sess(db_session: Session) -> Session:
    """OWNER owns app_owner and its res_123; REQUESTER owns app_requester."""
    owner, requester, outsider = (
        model.User(user_id=user_id, claims="{}", **TIMES)
        for user_id in (OWNER, REQUESTER, OUTSIDER)
    )
    owner_app, requester_app = (
        model.App(app_id=app_id, slug=slug, name=slug, **TIMES)
        for app_id, slug in (("app_owner", "files"), ("app_requester", "client"))
    )
    resource = model.Resource(
        app=owner_app,
        resource_id="res_123",
        name="Files",
        uri="https://files.example.com",
        **TIMES,
    )
    db_session.add_all(
        [
            outsider,
            model.AppOwner(app=owner_app, user=owner, **TIMES),
            model.AppOwner(app=requester_app, user=requester, **TIMES),
            model.ResourceAccessPolicy(
                policy_id="pol_123",
                resource=resource,
                access_type=AccessType.AUTHENTICATED.value,
                approval=ApprovalPolicy.REQUIRE_APPROVAL.value,
                **TIMES,
            ),
        ]
    )
    db_session.flush()
    return db_session


def _create_grant(
    sess: Session, app_id: str | None = None, user_id: str = OWNER
) -> AccessGrantView:
    body = AccessGrantCreate(
        any_app=app_id is None,
        app_id=app_id,
        resource_id="res_123",
        access_type=AccessType.AUTHENTICATED,
    )
    view = unwrap(create_access_grant)(sess, user_id, body)
    sess.flush()
    sess.expunge_all()
    return view


def _create_request(sess: Session, app_id: str = "app_requester") -> AccessRequestView:
    body = AccessRequestCreate(
        app_id=app_id, resource_id="res_123", access_type=AccessType.AUTHENTICATED
    )
    view = unwrap(create_access_request)(sess, REQUESTER, body)
    sess.flush()
    sess.expunge_all()
    return view


def _list_grants(sess: Session, user_id: str, **filters: str | bool) -> list[str]:
    body = AccessGrantFilter.model_validate(filters)
    views = unwrap(list_access_grants)(sess, user_id, body)
    return [view.grant_id for view in views]


def test_create_access_grant_any_app(sess: Session) -> None:
    view = _create_grant(sess)

    assert view.any_app is True
    assert view.app is None
    assert view.resource.resource_id == "res_123"


def test_create_access_grant_any_app_duplicate(sess: Session) -> None:
    _create_grant(sess)

    with pytest.raises(HTTPException) as error:
        _create_grant(sess)
    assert error.value.status_code == HTTPStatus.CONFLICT


def test_create_access_grant_any_app_requires_resource_owner(sess: Session) -> None:
    with pytest.raises(HTTPException) as error:
        _create_grant(sess, user_id=REQUESTER)
    assert error.value.status_code == HTTPStatus.NOT_FOUND


def test_create_access_grant_any_app_leaves_requests_pending(sess: Session) -> None:
    request = _create_request(sess)
    _create_grant(sess)

    result = unwrap(get_access_request)(sess, REQUESTER, request.request_id)

    assert result.status is AccessRequestStatus.PENDING


def test_create_access_grant_for_app_on_open_resource(sess: Session) -> None:
    _create_grant(sess)

    view = _create_grant(sess, "app_requester")

    assert view.any_app is False
    assert view.app is not None
    assert view.app.app_id == "app_requester"


def test_create_access_request_on_open_resource(sess: Session) -> None:
    _create_grant(sess)

    assert _create_request(sess).status is AccessRequestStatus.PENDING


def test_create_access_grant_unknown_app(sess: Session) -> None:
    with pytest.raises(HTTPException) as error:
        _create_grant(sess, "*")
    assert error.value.status_code == HTTPStatus.NOT_FOUND


def test_approve_access_request_on_open_resource(sess: Session) -> None:
    open_grant = _create_grant(sess)
    request = _create_request(sess)
    unwrap(approve_access_request)(sess, OWNER, request.request_id)
    sess.flush()

    own = _list_grants(sess, REQUESTER, app_id="app_requester")

    assert len(own) == 1
    assert own != [open_grant.grant_id]


def _list_incoming(
    sess: Session,
    user_id: str,
    status: AccessRequestStatus = AccessRequestStatus.PENDING,
) -> list[str]:
    filters = IncomingAccessRequestFilter(status=status)
    views = unwrap(list_incoming_access_requests)(sess, user_id, filters)
    return [view.request_id for view in views]


def test_list_incoming_access_requests_defaults_to_pending() -> None:
    assert IncomingAccessRequestFilter().status is AccessRequestStatus.PENDING


def test_list_incoming_access_requests_for_resource_owner(sess: Session) -> None:
    request = _create_request(sess)

    assert _list_incoming(sess, OWNER) == [request.request_id]


@pytest.mark.parametrize("user_id", [REQUESTER, OUTSIDER])
def test_list_incoming_access_requests_excludes_non_owners(
    sess: Session, user_id: str
) -> None:
    _create_request(sess)

    assert _list_incoming(sess, user_id) == []


@pytest.mark.parametrize(
    ("decide", "user_id", "status"),
    [
        (approve_access_request, OWNER, AccessRequestStatus.APPROVED),
        (deny_access_request, OWNER, AccessRequestStatus.DENIED),
        (cancel_access_request, REQUESTER, AccessRequestStatus.CANCELLED),
    ],
)
def test_list_incoming_access_requests_by_status(
    sess: Session,
    decide: Callable[..., AccessRequestView],
    user_id: str,
    status: AccessRequestStatus,
) -> None:
    request = _create_request(sess)
    unwrap(decide)(sess, user_id, request.request_id)
    sess.flush()

    assert _list_incoming(sess, OWNER) == []
    assert _list_incoming(sess, OWNER, status) == [request.request_id]


def test_list_access_grants_any_app_visible_to_everyone(sess: Session) -> None:
    open_grant = _create_grant(sess)
    _create_grant(sess, "app_requester")
    expected = [open_grant.grant_id]

    assert _list_grants(sess, OUTSIDER, any_app=True) == expected
    assert _list_grants(sess, OUTSIDER, any_app=True, resource_id="res_123") == expected
    assert (
        _list_grants(sess, OUTSIDER, any_app=True, resource_app_id="app_owner")
        == expected
    )
    assert _list_grants(sess, OUTSIDER, any_app=True, resource_id="res_other") == []


def test_list_access_grants_by_resource_includes_open_grant(sess: Session) -> None:
    open_grant = _create_grant(sess)
    own_grant = _create_grant(sess, "app_requester")

    assert set(_list_grants(sess, OWNER, resource_id="res_123")) == {
        open_grant.grant_id,
        own_grant.grant_id,
    }


def test_list_access_grants_by_app_excludes_open_grant(sess: Session) -> None:
    _create_grant(sess)

    assert _list_grants(sess, REQUESTER, app_id="app_requester") == []


def test_list_access_grants_unknown_app_excludes_open_grant(sess: Session) -> None:
    _create_grant(sess)

    assert _list_grants(sess, OWNER, app_id="app_x", resource_id="res_123") == []


def test_get_access_grant_any_app_visible_to_everyone(sess: Session) -> None:
    grant = _create_grant(sess)

    assert unwrap(get_access_grant)(sess, OUTSIDER, grant.grant_id) == grant


def test_get_access_grant_for_app_hidden_from_outsider(sess: Session) -> None:
    grant = _create_grant(sess, "app_requester")

    with pytest.raises(HTTPException) as error:
        unwrap(get_access_grant)(sess, OUTSIDER, grant.grant_id)
    assert error.value.status_code == HTTPStatus.NOT_FOUND


def test_delete_access_grant_any_app(sess: Session) -> None:
    grant = _create_grant(sess)

    unwrap(delete_access_grant)(sess, OWNER, grant.grant_id)

    assert _list_grants(sess, OWNER, any_app=True) == []


def test_delete_access_grant_any_app_requires_resource_owner(sess: Session) -> None:
    grant = _create_grant(sess)

    with pytest.raises(HTTPException) as error:
        unwrap(delete_access_grant)(sess, REQUESTER, grant.grant_id)
    assert error.value.status_code == HTTPStatus.NOT_FOUND
    assert _list_grants(sess, OWNER, any_app=True) == [grant.grant_id]


@pytest.mark.parametrize("user_id", [OWNER, REQUESTER])
def test_delete_access_grant_for_app_by_either_side(
    sess: Session, user_id: str
) -> None:
    grant = _create_grant(sess, "app_requester")

    unwrap(delete_access_grant)(sess, user_id, grant.grant_id)

    assert _list_grants(sess, OWNER, resource_id="res_123") == []
