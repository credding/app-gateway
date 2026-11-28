from typing import Annotated

from pydantic import BaseModel, Field

from app_gateway.console_app.catalog_schema import OwnerView


class UserSearchFilter(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=200)]
    limit: Annotated[int, Field(ge=1, le=50)] = 20


class ListUsersView(BaseModel):
    users: list[OwnerView]
