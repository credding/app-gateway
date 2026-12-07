import json
from collections import defaultdict
from collections.abc import Collection

from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session, selectinload

from app_gateway.common.clock import to_datetime
from app_gateway.console_app.app_manager import (
    app_not_found_error,
    app_view,
    resource_view,
)
from app_gateway.console_app.catalog_schema import (
    CatalogApp,
    CatalogClientView,
    CatalogGrantView,
    CatalogResourceView,
    OwnerView,
)
from app_gateway.db import policy_db
from app_gateway.db import policy_model as model
from app_gateway.policy import AccessType

type GrantsByResource = dict[int, list[model.AppAccessGrant]]


def _str_claim(claims: dict[str, object], key: str) -> str | None:
    value = claims.get(key)
    return value if isinstance(value, str) and value else None


def owner_view(user: model.User) -> OwnerView:
    claims = json.loads(user.claims)
    return OwnerView(
        user_id=user.user_id,
        name=_str_claim(claims, "name"),
        pronouns=_str_claim(claims, "pronouns"),
    )


def _client_view(client: model.Client) -> CatalogClientView:
    return CatalogClientView(
        client_id=client.client_id, name=client.name, start_url=client.start_url
    )


def _grant_view(grant: model.AppAccessGrant) -> CatalogGrantView:
    return CatalogGrantView(
        grant_id=grant.grant_id,
        access_type=AccessType(grant.access_type),
        any_app=bool(grant.any_app),
        app=app_view(grant.app) if grant.app is not None else None,
    )


def _grant_sort_key(grant: model.AppAccessGrant) -> tuple[str, int, str]:
    return (
        grant.access_type,
        -grant.any_app,
        grant.app.name if grant.app is not None else "",
    )


def _resource_view(
    resource: model.Resource, grants: GrantsByResource
) -> CatalogResourceView:
    return CatalogResourceView(
        **dict(resource_view(resource)),
        access_grants=[
            _grant_view(grant)
            for grant in sorted(grants.get(resource.join_key, []), key=_grant_sort_key)
        ],
    )


def _catalog_app(
    app: model.App, owned: Collection[int], grants: GrantsByResource
) -> CatalogApp:
    return CatalogApp(
        app_id=app.app_id,
        slug=app.slug,
        name=app.name,
        owners=[owner_view(owner.user) for owner in app.owners],
        clients=[
            _client_view(client)
            for client in sorted(app.clients, key=lambda c: (c.name, c.join_key))
        ],
        resources=[_resource_view(resource, grants) for resource in app.resources],
        is_owner=app.join_key in owned,
        created_at=to_datetime(app.created_at),
        updated_at=to_datetime(app.updated_at),
    )


def _select_catalog_apps() -> Select[model.App]:
    return select(model.App).options(
        selectinload(model.App.owners).selectinload(model.AppOwner.user),
        selectinload(model.App.clients).load_only(
            model.Client.app_key,
            model.Client.client_id,
            model.Client.name,
            model.Client.start_url,
        ),
        selectinload(model.App.resources).selectinload(model.Resource.access_policies),
    )


def _owned_app_keys(sess: Session, user_id: str) -> set[int]:
    return set(
        sess.scalars(
            select(model.AppOwner.app_key)
            .join(model.AppOwner.user)
            .where(model.User.user_id == user_id)
        )
    )


def _visible_grants(
    sess: Session, owned: Collection[int], resource_keys: Collection[int] | None
) -> GrantsByResource:
    query = (
        select(model.AppAccessGrant)
        .options(selectinload(model.AppAccessGrant.app))
        .where(
            or_(
                model.AppAccessGrant.any_app == 1,
                model.AppAccessGrant.app_key.in_(owned),
            )
        )
    )
    if resource_keys is not None:
        query = query.where(model.AppAccessGrant.resource_key.in_(resource_keys))

    grants: GrantsByResource = defaultdict(list)
    for grant in sess.scalars(query):
        grants[grant.resource_key].append(grant)
    return grants


@policy_db.read
def list_catalog(sess: Session, user_id: str) -> list[CatalogApp]:
    apps = sess.scalars(
        _select_catalog_apps().order_by(model.App.name, model.App.join_key)
    ).all()
    owned = _owned_app_keys(sess, user_id)
    grants = _visible_grants(sess, owned, None)
    return [_catalog_app(app, owned, grants) for app in apps]


@policy_db.read
def get_catalog_app(sess: Session, user_id: str, app_slug: str) -> CatalogApp:
    app = sess.scalars(
        _select_catalog_apps().where(model.App.slug == app_slug)
    ).one_or_none()
    if app is None:
        raise app_not_found_error()
    owned = _owned_app_keys(sess, user_id)
    grants = _visible_grants(
        sess, owned, [resource.join_key for resource in app.resources]
    )
    return _catalog_app(app, owned, grants)
