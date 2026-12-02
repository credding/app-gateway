"""RFC 6749 Section 4.4 client credentials: a client acting as itself."""

from datetime import datetime, timedelta
from typing import NamedTuple

from fastapi import Response
from joserfc import jwk

from app_gateway.auth_server.grants.common import (
    create_access_token,
    token_error_response,
)
from app_gateway.common.clock import to_seconds, to_timestamp
from app_gateway.oauth import (
    ClientCredentialsTokenRequest,
    TokenError,
    TokenResponse,
)
from app_gateway.oauth.responses import OauthResponse
from app_gateway.policy import AppAccessGrant, Client, ConfidentialClient
from app_gateway.session import AccessTokenLog, AuthorizationScope


class ClientCredentialsGrant(NamedTuple):
    client: ConfidentialClient
    resource: str


def check_client_credentials(
    client: Client,
    request: ClientCredentialsTokenRequest,
) -> ClientCredentialsGrant | Response:
    if not isinstance(client, ConfidentialClient):
        return token_error_response(TokenError.UNAUTHORIZED_CLIENT)
    if request.resource is None:
        return token_error_response(TokenError.INVALID_REQUEST)
    # No per app/resource scope grants exist to check a requested scope against.
    if request.scope is not None:
        return token_error_response(TokenError.INVALID_SCOPE)

    return ClientCredentialsGrant(client, request.resource)


class CreateClientCredentialsResponseResult(NamedTuple):
    access_token_log: AccessTokenLog
    response: Response


def create_client_credentials_response(
    grant: ClientCredentialsGrant,
    maybe_access_grant: AppAccessGrant | None,
    signing_key: jwk.Key,
    jti: str,
    issuer: str,
    time: datetime,
    access_token_lifetime: timedelta,
) -> CreateClientCredentialsResponseResult | Response:
    if maybe_access_grant is None:
        return token_error_response(TokenError.INVALID_TARGET)

    scope = AuthorizationScope(resource=grant.resource)
    expires_in = to_seconds(access_token_lifetime)
    # RFC 9068 Section 2.2: with no resource owner, `sub` is the client.
    header, claims, access_token = create_access_token(
        grant.client.client_id,
        None,
        grant.client,
        scope,
        signing_key,
        jti,
        issuer,
        time,
        to_timestamp(time) + expires_in,
    )

    return CreateClientCredentialsResponseResult(
        AccessTokenLog(
            # There is no session, but the log column is not nullable.
            session_id="",
            scope=scope,
            header=header,
            claims=claims,
            issued_at=time,
        ),
        OauthResponse(
            TokenResponse(
                access_token=access_token,
                token_type="Bearer",
                expires_in=expires_in,
            ),
        ),
    )
