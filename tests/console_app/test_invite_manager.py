from app_gateway.common.clock import to_datetime
from app_gateway.console_app.invite_manager import owner_invite_view
from app_gateway.db import policy_model as model
from app_gateway.policy import OwnerInviteStatus

TIME = 1_800_000_000


def _user(user_id: str, name: str) -> model.User:
    return model.User(user_id=user_id, claims=f'{{"name": "{name}", "email": "x"}}')


def _invite(
    status: OwnerInviteStatus,
    decided_by: model.User | None,
    decided_at: int | None,
) -> model.AppOwnerInvite:
    return model.AppOwnerInvite(
        invite_id="inv_123",
        app=model.App(app_id="app_123", slug="files", name="Files"),
        invitee=_user("sub_invitee", "Invitee"),
        invited_by=_user("sub_owner", "Owner"),
        status=status.value,
        decided_by=decided_by,
        decided_at=decided_at,
        created_at=TIME,
        updated_at=TIME + 1,
    )


def test_owner_invite_view_pending() -> None:
    view = owner_invite_view(_invite(OwnerInviteStatus.PENDING, None, None))

    assert view.invite_id == "inv_123"
    assert view.status is OwnerInviteStatus.PENDING
    assert view.app.app_id == "app_123"
    assert view.app.slug == "files"
    assert view.invitee.user_id == "sub_invitee"
    assert view.invitee.name == "Invitee"
    assert view.invited_by.user_id == "sub_owner"
    assert view.invited_by.name == "Owner"
    assert view.decided_by is None
    assert view.decided_at is None
    assert view.created_at == to_datetime(TIME)
    assert view.updated_at == to_datetime(TIME + 1)


def test_owner_invite_view_decided() -> None:
    view = owner_invite_view(
        _invite(OwnerInviteStatus.ACCEPTED, _user("sub_invitee", "Invitee"), TIME + 5)
    )

    assert view.status is OwnerInviteStatus.ACCEPTED
    assert view.decided_by is not None
    assert view.decided_by.user_id == "sub_invitee"
    assert view.decided_at == to_datetime(TIME + 5)


def test_owner_invite_view_exposes_only_display_claims() -> None:
    view = owner_invite_view(_invite(OwnerInviteStatus.PENDING, None, None))

    assert "email" not in view.invitee.model_dump()
    assert "email" not in view.invited_by.model_dump()
