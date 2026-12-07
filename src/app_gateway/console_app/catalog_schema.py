from datetime import datetime

from pydantic import BaseModel

from app_gateway.console_app.app_schema import AppView, ResourceView
from app_gateway.policy import AccessType


class OwnerView(BaseModel):
    user_id: str
    name: str | None
    pronouns: str | None


class CatalogClientView(BaseModel):
    client_id: str
    name: str
    start_url: str | None


class CatalogGrantView(BaseModel):
    grant_id: str
    access_type: AccessType
    any_app: bool
    app: AppView | None


class CatalogResourceView(ResourceView):
    access_grants: list[CatalogGrantView]


class CatalogApp(BaseModel):
    app_id: str
    slug: str
    name: str
    owners: list[OwnerView]
    clients: list[CatalogClientView]
    resources: list[CatalogResourceView]
    is_owner: bool
    created_at: datetime
    updated_at: datetime


class ListCatalogView(BaseModel):
    apps: list[CatalogApp]
