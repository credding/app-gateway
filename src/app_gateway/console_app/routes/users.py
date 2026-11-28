from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from app_gateway.console_app import user_manager
from app_gateway.console_app.auth import UserId
from app_gateway.console_app.user_schema import ListUsersView, UserSearchFilter


def _no_store(response: Response) -> None:
    response.headers["cache-control"] = "no-store"


router = APIRouter(prefix="/api/users", dependencies=[Depends(_no_store)])


@router.get("")
async def search_users(
    user_id: UserId,  # ruff: ignore[unused-function-argument]
    filters: Annotated[UserSearchFilter, Query()],
) -> ListUsersView:
    return ListUsersView(users=await user_manager.search_users(filters))
