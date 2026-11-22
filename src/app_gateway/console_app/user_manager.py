from sqlalchemy import select
from sqlalchemy.orm import Session

from app_gateway.console_app.catalog_manager import owner_view
from app_gateway.console_app.catalog_schema import OwnerView
from app_gateway.console_app.user_schema import UserSearchFilter
from app_gateway.db import policy_db
from app_gateway.db import policy_model as model


def name_prefix_pattern(prefix: str) -> str:
    escaped = prefix.replace("/", "//").replace("%", "/%").replace("_", "/_")
    return f"{escaped}%"


@policy_db.read
def search_users(sess: Session, filters: UserSearchFilter) -> list[OwnerView]:
    # user.name is NOCASE, so this LIKE is case-insensitive and can use the
    # index. The pattern must be a single bound value (not `? || '%'` as
    # startswith() emits) for SQLite's LIKE optimization to apply.
    users = sess.scalars(
        select(model.User)
        .where(model.User.name.like(name_prefix_pattern(filters.name), escape="/"))
        .order_by(model.User.name, model.User.join_key)
        .limit(filters.limit)
    ).all()
    return [owner_view(user) for user in users]
