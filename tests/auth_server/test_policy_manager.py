from inspect import unwrap
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app_gateway.auth_server.policy_manager import lookup_app_access_grant, name_claim
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessType, AppAccessGrant

TIMES = {"created_at": 1_800_000_000, "updated_at": 1_800_000_000}
FILES_URI = "https://files.example.com"
MAIL_URI = "https://mail.example.com"


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"name": "Ada Lovelace"}, "Ada Lovelace"),
        ({"name": ""}, None),
        ({"name": 5}, None),
        ({"name": None}, None),
        ({}, None),
    ],
)
def test_name_claim(claims: dict[str, Any], expected: str | None) -> None:
    assert name_claim(claims) == expected


def _add_app(sess: Session, slug: str) -> model.App:
    app = model.App(app_id=f"app_{slug}", slug=slug, name=slug, **TIMES)
    sess.add(app)
    sess.add(
        model.Client(
            app=app,
            client_type="public",
            name=slug,
            client_id=f"client_{slug}",
            redirect_uris="[]",
            **TIMES,
        )
    )
    return app


def _add_grant(
    sess: Session, grant_id: str, app: model.App | None, resource: model.Resource
) -> None:
    sess.add(
        model.AppAccessGrant(
            grant_id=grant_id,
            any_app=int(app is None),
            app=app,
            resource=resource,
            access_type=AccessType.PUBLIC.value,
            **TIMES,
        )
    )


@pytest.fixture
def alpha(db_session: Session) -> model.App:
    return _add_app(db_session, "alpha")


@pytest.fixture
def files(
    db_session: Session,
    alpha: model.App,  # ruff: ignore[unused-function-argument]
) -> model.Resource:
    _add_app(db_session, "beta")
    owner = _add_app(db_session, "owner")
    files, mail = (
        model.Resource(app=owner, resource_id=f"res_{uri}", name=uri, uri=uri, **TIMES)
        for uri in (FILES_URI, MAIL_URI)
    )
    db_session.add_all([files, mail])
    db_session.flush()
    return files


def _lookup(
    sess: Session,
    client_id: str,
    uri: str = FILES_URI,
    access_type: AccessType = AccessType.PUBLIC,
) -> AppAccessGrant | None:
    sess.flush()
    sess.expunge_all()
    return unwrap(lookup_app_access_grant)(sess, client_id, uri, access_type)


def test_lookup_app_access_grant_own_grant_matches_only_its_app(
    db_session: Session, alpha: model.App, files: model.Resource
) -> None:
    _add_grant(db_session, "own", alpha, files)

    result = _lookup(db_session, "client_alpha")

    assert result is not None
    assert result.app_id == "app_alpha"
    assert _lookup(db_session, "client_beta") is None


@pytest.mark.parametrize("client_id", ["client_alpha", "client_beta"])
def test_lookup_app_access_grant_open_grant_matches_any_app(
    db_session: Session, files: model.Resource, client_id: str
) -> None:
    _add_grant(db_session, "open", None, files)

    result = _lookup(db_session, client_id)

    assert result is not None
    assert result.grant_id == "open"
    assert result.any_app is True
    assert result.app_id is None


@pytest.mark.parametrize(
    ("client_id", "uri", "access_type"),
    [
        ("client_unknown", FILES_URI, AccessType.PUBLIC),
        ("client_alpha", MAIL_URI, AccessType.PUBLIC),
        ("client_alpha", FILES_URI, AccessType.DELEGATED),
    ],
)
def test_lookup_app_access_grant_open_grant_limits(
    db_session: Session,
    files: model.Resource,
    client_id: str,
    uri: str,
    access_type: AccessType,
) -> None:
    _add_grant(db_session, "open", None, files)

    assert _lookup(db_session, client_id, uri, access_type) is None


def test_lookup_app_access_grant_prefers_own_grant(
    db_session: Session, alpha: model.App, files: model.Resource
) -> None:
    _add_grant(db_session, "open", None, files)
    _add_grant(db_session, "own", alpha, files)

    result = _lookup(db_session, "client_alpha")

    assert result is not None
    assert result.grant_id == "own"
