from datetime import datetime

from pydantic import BaseModel

from app_gateway.console_app.app_schema import AppView
from app_gateway.console_app.catalog_schema import OwnerView
from app_gateway.policy import OwnerInviteStatus


class OwnerInviteFilter(BaseModel):
    app_id: str | None = None


class OwnerInviteCreate(BaseModel):
    app_id: str
    user_id: str


class OwnerInviteView(BaseModel):
    invite_id: str
    status: OwnerInviteStatus
    app: AppView
    invitee: OwnerView
    invited_by: OwnerView
    decided_by: OwnerView | None
    decided_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ListOwnerInvitesView(BaseModel):
    owner_invites: list[OwnerInviteView]
