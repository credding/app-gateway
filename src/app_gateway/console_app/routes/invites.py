from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from app_gateway.console_app import invite_manager
from app_gateway.console_app.auth import UserId
from app_gateway.console_app.invite_schema import (
    ListOwnerInvitesView,
    OwnerInviteCreate,
    OwnerInviteFilter,
    OwnerInviteView,
)


def _no_store(response: Response) -> None:
    response.headers["cache-control"] = "no-store"


router = APIRouter(prefix="/api/owner-invites", dependencies=[Depends(_no_store)])


@router.get("")
async def list_owner_invites(
    user_id: UserId, filters: Annotated[OwnerInviteFilter, Query()]
) -> ListOwnerInvitesView:
    return ListOwnerInvitesView(
        owner_invites=await invite_manager.list_owner_invites(user_id, filters)
    )


@router.post("", status_code=201)
async def create_owner_invite(
    user_id: UserId, body: OwnerInviteCreate
) -> OwnerInviteView:
    return await invite_manager.create_owner_invite(user_id, body)


@router.get("/{invite_id}")
async def get_owner_invite(user_id: UserId, invite_id: str) -> OwnerInviteView:
    return await invite_manager.get_owner_invite(user_id, invite_id)


@router.post("/{invite_id}/cancel")
async def cancel_owner_invite(user_id: UserId, invite_id: str) -> OwnerInviteView:
    return await invite_manager.cancel_owner_invite(user_id, invite_id)


@router.post("/{invite_id}/accept")
async def accept_owner_invite(user_id: UserId, invite_id: str) -> OwnerInviteView:
    return await invite_manager.accept_owner_invite(user_id, invite_id)


@router.post("/{invite_id}/decline")
async def decline_owner_invite(user_id: UserId, invite_id: str) -> OwnerInviteView:
    return await invite_manager.decline_owner_invite(user_id, invite_id)
