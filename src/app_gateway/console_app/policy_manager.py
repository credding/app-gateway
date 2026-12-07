from fastapi import HTTPException
from sqlalchemy import ColumnElement, Select, delete, exists, select
from sqlalchemy.orm import InstrumentedAttribute, Session, selectinload

from app_gateway.common.clock import now, to_datetime, to_timestamp
from app_gateway.common.tokens import generate_id_token
from app_gateway.console_app.app_manager import (
    app_manager_error,
    app_not_found_error,
    app_view,
    get_owned_app,
    resource_not_found_error,
    resource_policy_view,
    user_not_found_error,
)
from app_gateway.console_app.app_schema import ResourcePolicyView
from app_gateway.console_app.catalog_manager import owner_view
from app_gateway.console_app.policy_schema import (
    AccessGrantCreate,
    AccessGrantFilter,
    AccessGrantView,
    AccessRequestCreate,
    AccessRequestView,
    AccessResourceView,
    IncomingAccessRequestFilter,
    ListFilter,
    ResourcePolicyCreate,
    ResourcePolicyFilter,
    ResourcePolicyUpdate,
)
from app_gateway.db import policy_db
from app_gateway.db import policy_model as model
from app_gateway.policy import (
    AccessRequestStatus,
    AccessType,
    ApprovalPolicy,
)


def filter_required_error() -> HTTPException:
    return app_manager_error("app_id, resource_id or resource_app_id is required")


def resource_filter_required_error() -> HTTPException:
    return app_manager_error("resource_id or resource_app_id is required")


def resource_policy_not_found_error() -> HTTPException:
    return app_manager_error("access policy not found", 404)


def resource_policy_conflict_error() -> HTTPException:
    return app_manager_error("access policy already exists", 409)


def access_request_not_found_error() -> HTTPException:
    return app_manager_error("access request not found", 404)


def access_grant_not_found_error() -> HTTPException:
    return app_manager_error("access grant not found", 404)


def access_type_not_offered_error() -> HTTPException:
    return app_manager_error("access type not offered for this resource")


def access_already_granted_error() -> HTTPException:
    return app_manager_error("access already granted", 409)


def access_request_pending_error() -> HTTPException:
    return app_manager_error("access request already pending", 409)


def access_request_not_pending_error() -> HTTPException:
    return app_manager_error("access request is not pending", 409)


def _access_resource_view(resource: model.Resource) -> AccessResourceView:
    return AccessResourceView(
        resource_id=resource.resource_id, name=resource.name, uri=resource.uri
    )


def access_request_view(request: model.AppAccessRequest) -> AccessRequestView:
    return AccessRequestView(
        request_id=request.request_id,
        access_type=AccessType(request.access_type),
        status=AccessRequestStatus(request.status),
        app=app_view(request.app),
        resource_app=app_view(request.resource.app),
        resource=_access_resource_view(request.resource),
        requested_by=owner_view(request.requested_by),
        decided_by=(
            owner_view(request.decided_by) if request.decided_by is not None else None
        ),
        decided_at=(
            to_datetime(request.decided_at) if request.decided_at is not None else None
        ),
        created_at=to_datetime(request.created_at),
        updated_at=to_datetime(request.updated_at),
    )


def access_grant_view(grant: model.AppAccessGrant) -> AccessGrantView:
    return AccessGrantView(
        grant_id=grant.grant_id,
        access_type=AccessType(grant.access_type),
        any_app=bool(grant.any_app),
        app=app_view(grant.app) if grant.app is not None else None,
        resource_app=app_view(grant.resource.app),
        resource=_access_resource_view(grant.resource),
        created_at=to_datetime(grant.created_at),
        updated_at=to_datetime(grant.updated_at),
    )


def _owned_app_keys(sess: Session, user_id: str) -> set[int]:
    return set(
        sess.scalars(
            select(model.AppOwner.app_key)
            .join(model.AppOwner.user)
            .where(model.User.user_id == user_id)
        )
    )


def _get_user(sess: Session, user_id: str) -> model.User:
    user = sess.scalars(
        select(model.User).where(model.User.user_id == user_id)
    ).one_or_none()
    if user is None:
        raise user_not_found_error()
    return user


def _app_key(sess: Session, app_id: str) -> int | None:
    return sess.scalar(select(model.App.join_key).where(model.App.app_id == app_id))


def _resource_app_key(sess: Session, resource_id: str) -> int | None:
    return sess.scalar(
        select(model.Resource.app_key).where(model.Resource.resource_id == resource_id)
    )


def _get_owned_resource(
    sess: Session, owned: set[int], resource_id: str
) -> model.Resource:
    resource = sess.scalars(
        select(model.Resource)
        .where(model.Resource.resource_id == resource_id)
        .options(selectinload(model.Resource.app))
    ).one_or_none()
    if resource is None or resource.app_key not in owned:
        raise resource_not_found_error()
    return resource


def _resource_conditions(
    filters: ListFilter, resource_col: InstrumentedAttribute[int]
) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = []

    if filters.resource_id is not None:
        conditions.append(
            resource_col
            == select(model.Resource.join_key)
            .where(model.Resource.resource_id == filters.resource_id)
            .scalar_subquery()
        )

    if filters.resource_app_id is not None:
        conditions.append(
            resource_col.in_(
                select(model.Resource.join_key)
                .join(model.Resource.app)
                .where(model.App.app_id == filters.resource_app_id)
            )
        )

    return conditions


def _filter_conditions(
    sess: Session,
    owned: set[int],
    filters: ListFilter,
    app_col: InstrumentedAttribute[int] | InstrumentedAttribute[int | None],
    resource_col: InstrumentedAttribute[int],
) -> list[ColumnElement[bool]]:
    if (
        filters.app_id is None
        and filters.resource_id is None
        and filters.resource_app_id is None
    ):
        raise filter_required_error()

    conditions: list[ColumnElement[bool]] = []
    sides: list[int | None] = []

    if filters.app_id is not None:
        sides.append(_app_key(sess, filters.app_id))
        # A subquery, because comparing to None would compile to IS NULL, and
        # an unknown app would then match open grants.
        conditions.append(
            app_col
            == select(model.App.join_key)
            .where(model.App.app_id == filters.app_id)
            .scalar_subquery()
        )

    if filters.resource_id is not None:
        sides.append(_resource_app_key(sess, filters.resource_id))

    if filters.resource_app_id is not None:
        sides.append(_app_key(sess, filters.resource_app_id))

    if not any(key in owned for key in sides if key is not None):
        raise app_not_found_error()

    return conditions + _resource_conditions(filters, resource_col)


def _grant_exists(
    sess: Session, app_key: int | None, resource_key: int, access_type: str
) -> bool:
    return bool(
        sess.scalar(
            select(
                exists().where(
                    (
                        model.AppAccessGrant.any_app == 1
                        if app_key is None
                        else model.AppAccessGrant.app_key == app_key
                    ),
                    model.AppAccessGrant.resource_key == resource_key,
                    model.AppAccessGrant.access_type == access_type,
                )
            )
        )
    )


def _new_grant(
    app: model.App | None, resource: model.Resource, access_type: str, timestamp: int
) -> model.AppAccessGrant:
    return model.AppAccessGrant(
        grant_id=generate_id_token(),
        any_app=int(app is None),
        app=app,
        resource=resource,
        access_type=access_type,
        created_at=timestamp,
        updated_at=timestamp,
    )


def _select_requests() -> Select[model.AppAccessRequest]:
    return select(model.AppAccessRequest).options(
        selectinload(model.AppAccessRequest.app),
        selectinload(model.AppAccessRequest.resource).selectinload(model.Resource.app),
        selectinload(model.AppAccessRequest.requested_by),
        selectinload(model.AppAccessRequest.decided_by),
    )


def _select_grants() -> Select[model.AppAccessGrant]:
    return select(model.AppAccessGrant).options(
        selectinload(model.AppAccessGrant.app),
        selectinload(model.AppAccessGrant.resource).selectinload(model.Resource.app),
    )


def _get_request(sess: Session, request_id: str) -> model.AppAccessRequest:
    request = sess.scalars(
        _select_requests().where(model.AppAccessRequest.request_id == request_id)
    ).one_or_none()
    if request is None:
        raise access_request_not_found_error()
    return request


def _get_grant(sess: Session, grant_id: str) -> model.AppAccessGrant:
    grant = sess.scalars(
        _select_grants().where(model.AppAccessGrant.grant_id == grant_id)
    ).one_or_none()
    if grant is None:
        raise access_grant_not_found_error()
    return grant


def _decide(
    request: model.AppAccessRequest,
    status: AccessRequestStatus,
    user: model.User | None,
    timestamp: int,
) -> None:
    if request.status != AccessRequestStatus.PENDING:
        raise access_request_not_pending_error()
    request.status = status.value
    request.decided_by = user
    request.decided_at = timestamp
    request.updated_at = timestamp


@policy_db.read
def list_resource_policies(
    sess: Session, filters: ResourcePolicyFilter
) -> list[ResourcePolicyView]:
    if filters.resource_id is None and filters.resource_app_id is None:
        raise resource_filter_required_error()

    query = (
        select(model.ResourceAccessPolicy, model.Resource.resource_id)
        .join(model.ResourceAccessPolicy.resource)
        .order_by(model.Resource.join_key, model.ResourceAccessPolicy.access_type)
    )
    if filters.resource_id is not None:
        query = query.where(model.Resource.resource_id == filters.resource_id)
    if filters.resource_app_id is not None:
        query = query.join(model.Resource.app).where(
            model.App.app_id == filters.resource_app_id
        )
    return [
        resource_policy_view(policy, resource_id)
        for policy, resource_id in sess.execute(query).tuples()
    ]


def _get_owned_policy(
    sess: Session, user_id: str, policy_id: str
) -> tuple[model.ResourceAccessPolicy, model.Resource]:
    row = sess.execute(
        select(model.ResourceAccessPolicy, model.Resource)
        .join(model.ResourceAccessPolicy.resource)
        .where(model.ResourceAccessPolicy.policy_id == policy_id)
    ).one_or_none()
    if row is None or row[1].app_key not in _owned_app_keys(sess, user_id):
        raise resource_policy_not_found_error()
    return row.tuple()


@policy_db.write
def create_resource_policy(
    sess: Session, user_id: str, body: ResourcePolicyCreate
) -> ResourcePolicyView:
    resource = _get_owned_resource(
        sess, _owned_app_keys(sess, user_id), body.resource_id
    )
    if sess.scalar(
        select(
            exists().where(
                model.ResourceAccessPolicy.resource_key == resource.join_key,
                model.ResourceAccessPolicy.access_type == body.access_type,
            )
        )
    ):
        raise resource_policy_conflict_error()

    timestamp = to_timestamp(now())
    policy = model.ResourceAccessPolicy(
        policy_id=generate_id_token(),
        resource=resource,
        access_type=body.access_type.value,
        approval=body.approval.value,
        created_at=timestamp,
        updated_at=timestamp,
    )
    sess.add(policy)
    return resource_policy_view(policy, resource.resource_id)


@policy_db.write
def update_resource_policy(
    sess: Session, user_id: str, policy_id: str, body: ResourcePolicyUpdate
) -> ResourcePolicyView:
    policy, resource = _get_owned_policy(sess, user_id, policy_id)
    policy.approval = body.approval.value
    policy.updated_at = to_timestamp(now())
    return resource_policy_view(policy, resource.resource_id)


@policy_db.write
def delete_resource_policy(sess: Session, user_id: str, policy_id: str) -> None:
    policy, _ = _get_owned_policy(sess, user_id, policy_id)
    sess.execute(
        delete(model.ResourceAccessPolicy).where(
            model.ResourceAccessPolicy.join_key == policy.join_key
        )
    )


@policy_db.write
def create_access_request(
    sess: Session, user_id: str, body: AccessRequestCreate
) -> AccessRequestView:
    app = get_owned_app(sess, user_id, body.app_id)
    user = _get_user(sess, user_id)

    resource = sess.scalars(
        select(model.Resource)
        .where(model.Resource.resource_id == body.resource_id)
        .options(selectinload(model.Resource.app))
    ).one_or_none()
    if resource is None:
        raise resource_not_found_error()

    policy = sess.scalars(
        select(model.ResourceAccessPolicy).where(
            model.ResourceAccessPolicy.resource_key == resource.join_key,
            model.ResourceAccessPolicy.access_type == body.access_type,
        )
    ).one_or_none()
    if policy is None:
        raise access_type_not_offered_error()

    if _grant_exists(sess, app.join_key, resource.join_key, body.access_type):
        raise access_already_granted_error()

    if sess.scalar(
        select(
            exists().where(
                model.AppAccessRequest.app_key == app.join_key,
                model.AppAccessRequest.resource_key == resource.join_key,
                model.AppAccessRequest.access_type == body.access_type,
                model.AppAccessRequest.status == AccessRequestStatus.PENDING,
            )
        )
    ):
        raise access_request_pending_error()

    timestamp = to_timestamp(now())
    request = model.AppAccessRequest(
        request_id=generate_id_token(),
        app=app,
        resource=resource,
        access_type=body.access_type.value,
        status=AccessRequestStatus.PENDING.value,
        requested_by=user,
        decided_by=None,
        decided_at=None,
        created_at=timestamp,
        updated_at=timestamp,
    )
    sess.add(request)

    if ApprovalPolicy(policy.approval) is ApprovalPolicy.AUTO_APPROVE:
        _decide(request, AccessRequestStatus.APPROVED, None, timestamp)
        sess.add(_new_grant(app, resource, request.access_type, timestamp))

    return access_request_view(request)


@policy_db.read
def list_access_requests(
    sess: Session, user_id: str, filters: ListFilter
) -> list[AccessRequestView]:
    conditions = _filter_conditions(
        sess,
        _owned_app_keys(sess, user_id),
        filters,
        model.AppAccessRequest.app_key,
        model.AppAccessRequest.resource_key,
    )
    requests = sess.scalars(
        _select_requests()
        .where(*conditions)
        .order_by(
            model.AppAccessRequest.created_at.desc(),
            model.AppAccessRequest.join_key.desc(),
        )
    ).all()
    return [access_request_view(request) for request in requests]


@policy_db.read
def list_incoming_access_requests(
    sess: Session, user_id: str, filters: IncomingAccessRequestFilter
) -> list[AccessRequestView]:
    owned = _owned_app_keys(sess, user_id)
    if not owned:
        return []
    requests = sess.scalars(
        _select_requests()
        .join(model.AppAccessRequest.resource)
        .where(
            model.Resource.app_key.in_(owned),
            model.AppAccessRequest.status == filters.status.value,
        )
        .order_by(
            model.AppAccessRequest.created_at.desc(),
            model.AppAccessRequest.join_key.desc(),
        )
    ).all()
    return [access_request_view(request) for request in requests]


@policy_db.read
def get_access_request(
    sess: Session, user_id: str, request_id: str
) -> AccessRequestView:
    request = _get_request(sess, request_id)
    owned = _owned_app_keys(sess, user_id)
    if request.app_key not in owned and request.resource.app_key not in owned:
        raise access_request_not_found_error()
    return access_request_view(request)


@policy_db.write
def cancel_access_request(
    sess: Session, user_id: str, request_id: str
) -> AccessRequestView:
    request = _get_request(sess, request_id)
    if request.app_key not in _owned_app_keys(sess, user_id):
        raise access_request_not_found_error()
    _decide(
        request,
        AccessRequestStatus.CANCELLED,
        _get_user(sess, user_id),
        to_timestamp(now()),
    )
    return access_request_view(request)


def _get_incoming_request(
    sess: Session, user_id: str, request_id: str
) -> model.AppAccessRequest:
    request = _get_request(sess, request_id)
    if request.resource.app_key not in _owned_app_keys(sess, user_id):
        raise access_request_not_found_error()
    return request


@policy_db.write
def approve_access_request(
    sess: Session, user_id: str, request_id: str
) -> AccessRequestView:
    request = _get_incoming_request(sess, user_id, request_id)
    timestamp = to_timestamp(now())
    _decide(request, AccessRequestStatus.APPROVED, _get_user(sess, user_id), timestamp)
    if not _grant_exists(
        sess, request.app_key, request.resource_key, request.access_type
    ):
        sess.add(
            _new_grant(request.app, request.resource, request.access_type, timestamp)
        )
    return access_request_view(request)


@policy_db.write
def deny_access_request(
    sess: Session, user_id: str, request_id: str
) -> AccessRequestView:
    request = _get_incoming_request(sess, user_id, request_id)
    _decide(
        request,
        AccessRequestStatus.DENIED,
        _get_user(sess, user_id),
        to_timestamp(now()),
    )
    return access_request_view(request)


@policy_db.write
def create_access_grant(
    sess: Session, user_id: str, body: AccessGrantCreate
) -> AccessGrantView:
    resource = _get_owned_resource(
        sess, _owned_app_keys(sess, user_id), body.resource_id
    )
    timestamp = to_timestamp(now())

    if body.any_app:
        if _grant_exists(sess, None, resource.join_key, body.access_type):
            raise access_already_granted_error()
        grant = _new_grant(None, resource, body.access_type.value, timestamp)
        sess.add(grant)
        # Pending requests stay pending: an app's own grant outlives this one.
        return access_grant_view(grant)

    app = sess.scalars(
        select(model.App).where(model.App.app_id == body.app_id)
    ).one_or_none()
    if app is None:
        raise app_not_found_error()

    if _grant_exists(sess, app.join_key, resource.join_key, body.access_type):
        raise access_already_granted_error()

    grant = _new_grant(app, resource, body.access_type.value, timestamp)
    sess.add(grant)

    pending = sess.scalars(
        select(model.AppAccessRequest).where(
            model.AppAccessRequest.app_key == app.join_key,
            model.AppAccessRequest.resource_key == resource.join_key,
            model.AppAccessRequest.access_type == body.access_type,
            model.AppAccessRequest.status == AccessRequestStatus.PENDING,
        )
    ).one_or_none()
    if pending is not None:
        _decide(
            pending, AccessRequestStatus.APPROVED, _get_user(sess, user_id), timestamp
        )

    return access_grant_view(grant)


@policy_db.read
def list_access_grants(
    sess: Session, user_id: str, filters: AccessGrantFilter
) -> list[AccessGrantView]:
    if filters.any_app:
        # Open grants apply to everyone's apps, so any user may see them.
        conditions = [
            model.AppAccessGrant.any_app == 1,
            *_resource_conditions(filters, model.AppAccessGrant.resource_key),
        ]
    else:
        conditions = _filter_conditions(
            sess,
            _owned_app_keys(sess, user_id),
            filters,
            model.AppAccessGrant.app_key,
            model.AppAccessGrant.resource_key,
        )
    grants = sess.scalars(
        _select_grants()
        .where(*conditions)
        .order_by(
            model.AppAccessGrant.created_at.desc(),
            model.AppAccessGrant.join_key.desc(),
        )
    ).all()
    return [access_grant_view(grant) for grant in grants]


def _owns_grant_side(sess: Session, user_id: str, grant: model.AppAccessGrant) -> bool:
    owned = _owned_app_keys(sess, user_id)
    return grant.app_key in owned or grant.resource.app_key in owned


@policy_db.read
def get_access_grant(sess: Session, user_id: str, grant_id: str) -> AccessGrantView:
    grant = _get_grant(sess, grant_id)
    if not grant.any_app and not _owns_grant_side(sess, user_id, grant):
        raise access_grant_not_found_error()
    return access_grant_view(grant)


@policy_db.write
def delete_access_grant(sess: Session, user_id: str, grant_id: str) -> None:
    grant = _get_grant(sess, grant_id)
    # Open grants have no app side, so only the resource owner passes.
    if not _owns_grant_side(sess, user_id, grant):
        raise access_grant_not_found_error()
    sess.execute(
        delete(model.AppAccessGrant).where(
            model.AppAccessGrant.join_key == grant.join_key
        )
    )
