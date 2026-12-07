from inspect import unwrap

import pytest
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app_gateway.common.clock import to_datetime
from app_gateway.console_app.app_manager import (
    create_client,
    idp_redirect_uri,
    idp_view,
    resource_view,
    update_client,
)
from app_gateway.console_app.app_schema import (
    ClientCreate,
    ClientSecretView,
    ClientUpdate,
)
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessType, ApprovalPolicy, ClientType

TIME = 1_800_000_000


def _resource(access_policies: list[model.ResourceAccessPolicy]) -> model.Resource:
    return model.Resource(
        resource_id="res_123",
        name="Files",
        uri="https://files.example.com",
        access_policies=access_policies,
        created_at=TIME,
        updated_at=TIME + 1,
    )


def _policy(
    access_type: AccessType, approval: ApprovalPolicy
) -> model.ResourceAccessPolicy:
    return model.ResourceAccessPolicy(
        policy_id=f"pol_{access_type.value}",
        access_type=access_type.value,
        approval=approval.value,
        created_at=TIME,
        updated_at=TIME + 2,
    )


def test_resource_view_without_access_policies() -> None:
    view = resource_view(_resource([]))

    assert view.resource_id == "res_123"
    assert view.name == "Files"
    assert view.uri == "https://files.example.com"
    assert view.access_policies == []
    assert view.created_at == to_datetime(TIME)
    assert view.updated_at == to_datetime(TIME + 1)


def test_resource_view_maps_and_sorts_access_policies() -> None:
    view = resource_view(
        _resource(
            [
                _policy(AccessType.PUBLIC, ApprovalPolicy.AUTO_APPROVE),
                _policy(AccessType.AUTHENTICATED, ApprovalPolicy.REQUIRE_APPROVAL),
            ]
        )
    )

    assert [
        (policy.access_type, policy.approval) for policy in view.access_policies
    ] == [
        (AccessType.AUTHENTICATED, ApprovalPolicy.REQUIRE_APPROVAL),
        (AccessType.PUBLIC, ApprovalPolicy.AUTO_APPROVE),
    ]
    assert view.access_policies[0].policy_id == "pol_authenticated"
    assert view.access_policies[0].resource_id == "res_123"
    assert view.access_policies[0].access_type is AccessType.AUTHENTICATED
    assert view.access_policies[0].approval is ApprovalPolicy.REQUIRE_APPROVAL
    assert view.access_policies[0].created_at == to_datetime(TIME)
    assert view.access_policies[0].updated_at == to_datetime(TIME + 2)


def _idp() -> model.IdentityProvider:
    return model.IdentityProvider(idp_id="idp_123", slug="github", name="GitHub")


def test_idp_redirect_uri() -> None:
    assert (
        idp_redirect_uri("https://id.example.com", "github")
        == "https://id.example.com/oauth/broker/github/callback"
    )


def test_idp_redirect_uri_strips_trailing_slash() -> None:
    assert (
        idp_redirect_uri("https://id.example.com/", "github")
        == "https://id.example.com/oauth/broker/github/callback"
    )


def test_idp_view_includes_redirect_uri() -> None:
    view = idp_view(_idp(), "https://id.example.com")

    assert view.idp_id == "idp_123"
    assert view.name == "GitHub"
    assert view.redirect_uri == "https://id.example.com/oauth/broker/github/callback"


OWNER = "sub_owner"
TIMES = {"created_at": TIME, "updated_at": TIME}


@pytest.fixture
def sess(db_session: Session) -> Session:
    """OWNER owns app_123."""
    db_session.add(
        model.AppOwner(
            app=model.App(app_id="app_123", slug="files", name="Files", **TIMES),
            user=model.User(user_id=OWNER, claims="{}", **TIMES),
            **TIMES,
        )
    )
    db_session.flush()
    return db_session


def _create_client(sess: Session, **body: str | None) -> ClientSecretView:
    view = unwrap(create_client)(
        sess,
        OWNER,
        "app_123",
        ClientCreate.model_validate(
            {"client_type": ClientType.PUBLIC, "name": "Web", "redirect_uris": []}
            | body
        ),
    )
    sess.flush()
    return view


def _update_client(sess: Session, client_id: str, **body: str | None) -> str | None:
    view = unwrap(update_client)(
        sess, OWNER, "app_123", client_id, ClientUpdate.model_validate(body)
    )
    sess.flush()
    return view.start_url


def test_create_client_without_start_url(sess: Session) -> None:
    view = _create_client(sess)

    assert view.start_url is None


def test_create_client_with_start_url(sess: Session) -> None:
    view = _create_client(sess, start_url="https://files.example.com/home")

    assert view.start_url == "https://files.example.com/home"
    client = sess.get_one(model.Client, 1)
    assert client.start_url == "https://files.example.com/home"


@pytest.mark.parametrize(
    "start_url",
    ["javascript:alert(1)", "ftp://files.example.com", "files.example.com", ""],
)
def test_client_start_url_must_be_http(start_url: str) -> None:
    with pytest.raises(ValidationError):
        ClientCreate(
            client_type=ClientType.PUBLIC,
            name="Web",
            redirect_uris=[],
            start_url=start_url,
        )


def test_update_client_sets_start_url(sess: Session) -> None:
    client_id = _create_client(sess).client_id

    result = _update_client(sess, client_id, start_url="https://files.example.com/")

    assert result == "https://files.example.com/"


def test_update_client_omitted_start_url_is_unchanged(sess: Session) -> None:
    client_id = _create_client(sess, start_url="https://files.example.com/").client_id

    result = _update_client(sess, client_id, name="Renamed")

    assert result == "https://files.example.com/"


def test_update_client_null_start_url_clears(sess: Session) -> None:
    client_id = _create_client(sess, start_url="https://files.example.com/").client_id

    result = _update_client(sess, client_id, start_url=None)

    assert result is None
