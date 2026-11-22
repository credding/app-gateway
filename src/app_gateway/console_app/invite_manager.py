from fastapi import HTTPException
from sqlalchemy import Select, exists, select
from sqlalchemy.orm import Session, selectinload

from app_gateway.common.clock import now, to_datetime, to_timestamp
from app_gateway.common.tokens import generate_id_token
from app_gateway.console_app.app_manager import (
    app_manager_error,
    app_view,
    get_owned_app,
    user_not_found_error,
)
from app_gateway.console_app.catalog_manager import owner_view
from app_gateway.console_app.invite_schema import (
    OwnerInviteCreate,
    OwnerInviteFilter,
    OwnerInviteView,
)
from app_gateway.db import policy_db
from app_gateway.db import policy_model as model
from app_gateway.policy import OwnerInviteStatus


def owner_invite_not_found_error() -> HTTPException:
    return app_manager_error("owner invite not found", 404)


def already_owner_error() -> HTTPException:
    return app_manager_error("user is already an owner", 409)


def owner_invite_pending_error() -> HTTPException:
    return app_manager_error("owner invite already pending", 409)


def owner_invite_not_pending_error() -> HTTPException:
    return app_manager_error("owner invite is not pending", 409)


def owner_invite_view(invite: model.AppOwnerInvite) -> OwnerInviteView:
    return OwnerInviteView(
        invite_id=invite.invite_id,
        status=OwnerInviteStatus(invite.status),
        app=app_view(invite.app),
        invitee=owner_view(invite.invitee),
        invited_by=owner_view(invite.invited_by),
        decided_by=(
            owner_view(invite.decided_by) if invite.decided_by is not None else None
        ),
        decided_at=(
            to_datetime(invite.decided_at) if invite.decided_at is not None else None
        ),
        created_at=to_datetime(invite.created_at),
        updated_at=to_datetime(invite.updated_at),
    )


def _get_user(sess: Session, user_id: str) -> model.User:
    user = sess.scalars(
        select(model.User).where(model.User.user_id == user_id)
    ).one_or_none()
    if user is None:
        raise user_not_found_error()
    return user


def _is_owner(sess: Session, app_key: int, user_key: int) -> bool:
    return bool(
        sess.scalar(
            select(
                exists().where(
                    model.AppOwner.app_key == app_key,
                    model.AppOwner.user_key == user_key,
                )
            )
        )
    )


def _select_invites() -> Select[model.AppOwnerInvite]:
    return select(model.AppOwnerInvite).options(
        selectinload(model.AppOwnerInvite.app),
        selectinload(model.AppOwnerInvite.invitee),
        selectinload(model.AppOwnerInvite.invited_by),
        selectinload(model.AppOwnerInvite.decided_by),
    )


def _get_invite(sess: Session, invite_id: str) -> model.AppOwnerInvite:
    invite = sess.scalars(
        _select_invites().where(model.AppOwnerInvite.invite_id == invite_id)
    ).one_or_none()
    if invite is None:
        raise owner_invite_not_found_error()
    return invite


def _get_visible_invite(
    sess: Session, user: model.User, invite_id: str
) -> model.AppOwnerInvite:
    invite = _get_invite(sess, invite_id)
    if invite.invitee_user_key != user.join_key and not _is_owner(
        sess, invite.app_key, user.join_key
    ):
        raise owner_invite_not_found_error()
    return invite


def _get_incoming_invite(
    sess: Session, user: model.User, invite_id: str
) -> model.AppOwnerInvite:
    invite = _get_invite(sess, invite_id)
    if invite.invitee_user_key != user.join_key:
        raise owner_invite_not_found_error()
    return invite


def _decide(
    invite: model.AppOwnerInvite,
    status: OwnerInviteStatus,
    user: model.User,
    timestamp: int,
) -> None:
    if invite.status != OwnerInviteStatus.PENDING:
        raise owner_invite_not_pending_error()
    invite.status = status.value
    invite.decided_by = user
    invite.decided_at = timestamp
    invite.updated_at = timestamp


@policy_db.write
def create_owner_invite(
    sess: Session, user_id: str, body: OwnerInviteCreate
) -> OwnerInviteView:
    app = get_owned_app(sess, user_id, body.app_id)
    inviter = _get_user(sess, user_id)
    invitee = _get_user(sess, body.user_id)

    if _is_owner(sess, app.join_key, invitee.join_key):
        raise already_owner_error()

    if sess.scalar(
        select(
            exists().where(
                model.AppOwnerInvite.app_key == app.join_key,
                model.AppOwnerInvite.invitee_user_key == invitee.join_key,
                model.AppOwnerInvite.status == OwnerInviteStatus.PENDING,
            )
        )
    ):
        raise owner_invite_pending_error()

    timestamp = to_timestamp(now())
    invite = model.AppOwnerInvite(
        invite_id=generate_id_token(),
        app=app,
        invitee=invitee,
        invited_by=inviter,
        status=OwnerInviteStatus.PENDING.value,
        decided_by=None,
        decided_at=None,
        created_at=timestamp,
        updated_at=timestamp,
    )
    sess.add(invite)
    return owner_invite_view(invite)


@policy_db.read
def list_owner_invites(
    sess: Session, user_id: str, filters: OwnerInviteFilter
) -> list[OwnerInviteView]:
    if filters.app_id is not None:
        app = get_owned_app(sess, user_id, filters.app_id)
        condition = model.AppOwnerInvite.app_key == app.join_key
    else:
        user = _get_user(sess, user_id)
        condition = model.AppOwnerInvite.invitee_user_key == user.join_key

    invites = sess.scalars(
        _select_invites()
        .where(condition)
        .order_by(
            model.AppOwnerInvite.created_at.desc(),
            model.AppOwnerInvite.join_key.desc(),
        )
    ).all()
    return [owner_invite_view(invite) for invite in invites]


@policy_db.read
def get_owner_invite(sess: Session, user_id: str, invite_id: str) -> OwnerInviteView:
    user = _get_user(sess, user_id)
    return owner_invite_view(_get_visible_invite(sess, user, invite_id))


@policy_db.write
def cancel_owner_invite(sess: Session, user_id: str, invite_id: str) -> OwnerInviteView:
    user = _get_user(sess, user_id)
    invite = _get_invite(sess, invite_id)
    if not _is_owner(sess, invite.app_key, user.join_key):
        raise owner_invite_not_found_error()
    _decide(invite, OwnerInviteStatus.CANCELLED, user, to_timestamp(now()))
    return owner_invite_view(invite)


@policy_db.write
def accept_owner_invite(sess: Session, user_id: str, invite_id: str) -> OwnerInviteView:
    user = _get_user(sess, user_id)
    invite = _get_incoming_invite(sess, user, invite_id)
    timestamp = to_timestamp(now())
    _decide(invite, OwnerInviteStatus.ACCEPTED, user, timestamp)
    if not _is_owner(sess, invite.app_key, user.join_key):
        sess.add(
            model.AppOwner(
                app=invite.app,
                user=user,
                created_at=timestamp,
                updated_at=timestamp,
            )
        )
    return owner_invite_view(invite)


@policy_db.write
def decline_owner_invite(
    sess: Session, user_id: str, invite_id: str
) -> OwnerInviteView:
    user = _get_user(sess, user_id)
    invite = _get_incoming_invite(sess, user, invite_id)
    _decide(invite, OwnerInviteStatus.DECLINED, user, to_timestamp(now()))
    return owner_invite_view(invite)
