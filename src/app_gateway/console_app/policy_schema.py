from datetime import datetime
from typing import Self

from pydantic import BaseModel, model_validator

from app_gateway.console_app.app_schema import AppView, ResourcePolicyView
from app_gateway.console_app.catalog_schema import OwnerView
from app_gateway.policy import AccessRequestStatus, AccessType, ApprovalPolicy


class ListFilter(BaseModel):
    app_id: str | None = None
    resource_id: str | None = None
    resource_app_id: str | None = None


class ResourcePolicyFilter(BaseModel):
    resource_id: str | None = None
    resource_app_id: str | None = None


class ResourcePolicyCreate(BaseModel):
    resource_id: str
    access_type: AccessType
    approval: ApprovalPolicy


class ResourcePolicyUpdate(BaseModel):
    approval: ApprovalPolicy


class ListResourcePoliciesView(BaseModel):
    resource_policies: list[ResourcePolicyView]


class AccessResourceView(BaseModel):
    resource_id: str
    name: str
    uri: str


class AccessRequestCreate(BaseModel):
    app_id: str
    resource_id: str
    access_type: AccessType


class AccessRequestView(BaseModel):
    request_id: str
    access_type: AccessType
    status: AccessRequestStatus
    app: AppView
    resource_app: AppView
    resource: AccessResourceView
    requested_by: OwnerView
    decided_by: OwnerView | None
    decided_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IncomingAccessRequestFilter(BaseModel):
    status: AccessRequestStatus = AccessRequestStatus.PENDING


class ListAccessRequestsView(BaseModel):
    access_requests: list[AccessRequestView]


class AccessGrantFilter(ListFilter):
    any_app: bool = False

    @model_validator(mode="after")
    def _check_app(self) -> Self:
        if self.any_app and self.app_id is not None:
            msg = "any_app and app_id cannot be combined"
            raise ValueError(msg)
        return self


class AccessGrantCreate(BaseModel):
    any_app: bool = False
    app_id: str | None = None
    resource_id: str
    access_type: AccessType

    @model_validator(mode="after")
    def _check_app(self) -> Self:
        if self.any_app == (self.app_id is not None):
            msg = "exactly one of any_app or app_id is required"
            raise ValueError(msg)
        return self


class AccessGrantView(BaseModel):
    grant_id: str
    access_type: AccessType
    any_app: bool
    app: AppView | None
    resource_app: AppView
    resource: AccessResourceView
    created_at: datetime
    updated_at: datetime


class ListAccessGrantsView(BaseModel):
    access_grants: list[AccessGrantView]
