import json

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, selectinload

from app_gateway.common.clock import to_datetime
from app_gateway.console_app.app_manager import app_not_found_error, resource_view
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
    )


def _resource_view(resource: model.Resource) -> CatalogResourceView:
    return CatalogResourceView(
        **dict(resource_view(resource)),
        access_grants=[
            _grant_view(grant)
            for grant in sorted(resource.access_grants, key=lambda g: g.access_type)
        ],
    )


def _catalog_app(app: model.App) -> CatalogApp:
    return CatalogApp(
        app_id=app.app_id,
        slug=app.slug,
        name=app.name,
        owners=[owner_view(owner.user) for owner in app.owners],
        clients=[
            _client_view(client)
            for client in sorted(app.clients, key=lambda c: (c.name, c.join_key))
        ],
        resources=[_resource_view(resource) for resource in app.resources],
        created_at=to_datetime(app.created_at),
        updated_at=to_datetime(app.updated_at),
    )


def _select_catalog_apps() -> Select[model.App]:
    resources = selectinload(model.App.resources)
    return select(model.App).options(
        selectinload(model.App.owners).selectinload(model.AppOwner.user),
        selectinload(model.App.clients).load_only(
            model.Client.app_key,
            model.Client.client_id,
            model.Client.name,
            model.Client.start_url,
        ),
        resources.selectinload(model.Resource.access_policies),
        resources.selectinload(
            model.Resource.access_grants.and_(model.AppAccessGrant.any_app == 1)
        ),
    )


@policy_db.read
def list_catalog(sess: Session) -> list[CatalogApp]:
    apps = sess.scalars(
        _select_catalog_apps().order_by(model.App.name, model.App.join_key)
    ).all()
    return [_catalog_app(app) for app in apps]


@policy_db.read
def get_catalog_app(sess: Session, app_slug: str) -> CatalogApp:
    app = sess.scalars(
        _select_catalog_apps().where(model.App.slug == app_slug)
    ).one_or_none()
    if app is None:
        raise app_not_found_error()
    return _catalog_app(app)
