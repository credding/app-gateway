from collections.abc import Generator
from contextlib import contextmanager
from http import HTTPStatus
from inspect import unwrap

import pytest
from fastapi import HTTPException
from sqlalchemy import event
from sqlalchemy.orm import Session

from app_gateway.console_app.catalog_manager import get_catalog_app, list_catalog
from app_gateway.console_app.catalog_schema import CatalogApp
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessType, ClientType

TIME = 1_800_000_000
TIMES = {"created_at": TIME, "updated_at": TIME}

RESOURCE_OWNER = "sub_resource_owner"
ME = "sub_me"
OTHER = "sub_other"


def _app(app_id: str, slug: str, user: model.User) -> model.App:
    app = model.App(app_id=app_id, slug=slug, name=slug.title(), **TIMES)
    app.owners = [model.AppOwner(user=user, **TIMES)]
    return app


def _grant(
    grant_id: str,
    resource: model.Resource,
    access_type: AccessType,
    app: model.App | None,
) -> model.AppAccessGrant:
    return model.AppAccessGrant(
        grant_id=grant_id,
        any_app=int(app is None),
        app=app,
        resource=resource,
        access_type=access_type.value,
        **TIMES,
    )


@pytest.fixture
def sess(db_session: Session) -> Session:
    """RESOURCE_OWNER's `files` app holds res_files, granted to both ME's and
    OTHER's apps, and openly to every app."""
    resource_owner, me, other = (
        model.User(user_id=user_id, claims="{}", **TIMES)
        for user_id in (RESOURCE_OWNER, ME, OTHER)
    )
    files = _app("app_files", "files", resource_owner)
    mine = _app("app_mine", "mine", me)
    others = _app("app_other", "other", other)
    resource = model.Resource(
        app=files,
        resource_id="res_files",
        name="Files",
        uri="https://files.example.com",
        **TIMES,
    )
    db_session.add_all(
        [
            others,
            model.Client(
                app=mine,
                client_type=ClientType.CONFIDENTIAL.value,
                name="Web",
                client_id="client_web",
                client_secret_hash=b"secret",
                redirect_uris='["https://mine.example.com/callback"]',
                start_url="https://mine.example.com/",
                **TIMES,
            ),
            model.Client(
                app=mine,
                client_type=ClientType.PUBLIC.value,
                name="Cli",
                client_id="client_cli",
                redirect_uris="[]",
                **TIMES,
            ),
            _grant("grant_open", resource, AccessType.PUBLIC, None),
            _grant("grant_mine", resource, AccessType.AUTHENTICATED, mine),
            _grant("grant_other", resource, AccessType.DELEGATED, others),
        ]
    )
    db_session.flush()
    db_session.expunge_all()
    return db_session


def _catalog(sess: Session, user_id: str) -> dict[str, CatalogApp]:
    return {app.slug: app for app in unwrap(list_catalog)(sess, user_id)}


def _grant_ids(app: CatalogApp) -> list[str]:
    return [grant.grant_id for grant in app.resources[0].access_grants]


def test_list_catalog_clients_expose_minimal_fields(sess: Session) -> None:
    clients = _catalog(sess, OTHER)["mine"].clients

    assert [client.model_dump() for client in clients] == [
        {"client_id": "client_cli", "name": "Cli", "start_url": None},
        {
            "client_id": "client_web",
            "name": "Web",
            "start_url": "https://mine.example.com/",
        },
    ]


def test_list_catalog_shows_grants_to_my_apps_and_open_grants(sess: Session) -> None:
    files = _catalog(sess, ME)["files"]

    assert _grant_ids(files) == ["grant_mine", "grant_open"]
    mine = files.resources[0].access_grants[0]
    assert mine.access_type is AccessType.AUTHENTICATED
    assert mine.any_app is False
    assert mine.app is not None
    assert mine.app.app_id == "app_mine"
    open_grant = files.resources[0].access_grants[1]
    assert open_grant.any_app is True
    assert open_grant.app is None


def test_list_catalog_hides_grants_to_other_apps(sess: Session) -> None:
    assert _grant_ids(_catalog(sess, OTHER)["files"]) == [
        "grant_other",
        "grant_open",
    ]


def test_list_catalog_resource_owner_sees_only_open_grants(sess: Session) -> None:
    # Grants are scoped to the viewer's grantee apps, not to resource ownership.
    assert _grant_ids(_catalog(sess, RESOURCE_OWNER)["files"]) == ["grant_open"]


def test_list_catalog_is_owner(sess: Session) -> None:
    catalog = _catalog(sess, ME)

    assert catalog["mine"].is_owner is True
    assert catalog["files"].is_owner is False


def test_get_catalog_app_scopes_grants(sess: Session) -> None:
    files = unwrap(get_catalog_app)(sess, ME, "files")

    assert _grant_ids(files) == ["grant_mine", "grant_open"]
    assert files.is_owner is False


def test_get_catalog_app_not_found(sess: Session) -> None:
    with pytest.raises(HTTPException) as error:
        unwrap(get_catalog_app)(sess, ME, "missing")
    assert error.value.status_code == HTTPStatus.NOT_FOUND


@contextmanager
def _count_queries(sess: Session) -> Generator[list[str]]:
    statements: list[str] = []

    def record(*args: object) -> None:
        statements.append(str(args[2]))

    engine = sess.get_bind()
    event.listen(engine, "before_cursor_execute", record)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", record)


def _add_apps(sess: Session, count: int) -> None:
    user = model.User(user_id=f"sub_bulk_{count}", claims="{}", **TIMES)
    for index in range(count):
        app = _app(f"app_bulk_{count}_{index}", f"bulk-{count}-{index}", user)
        resource = model.Resource(
            app=app,
            resource_id=f"res_bulk_{count}_{index}",
            name="Bulk",
            uri=f"https://bulk-{count}-{index}.example.com",
            **TIMES,
        )
        sess.add_all(
            [
                model.Client(
                    app=app,
                    client_type=ClientType.PUBLIC.value,
                    name="Web",
                    client_id=f"client_bulk_{count}_{index}",
                    redirect_uris="[]",
                    **TIMES,
                ),
                _grant(
                    f"grant_bulk_{count}_{index}", resource, AccessType.PUBLIC, None
                ),
            ]
        )
    sess.flush()
    sess.expunge_all()


def test_list_catalog_query_count_is_constant(sess: Session) -> None:
    _add_apps(sess, 5)
    with _count_queries(sess) as small:
        unwrap(list_catalog)(sess, ME)

    _add_apps(sess, 50)
    with _count_queries(sess) as large:
        unwrap(list_catalog)(sess, ME)

    assert len(large) == len(small)
