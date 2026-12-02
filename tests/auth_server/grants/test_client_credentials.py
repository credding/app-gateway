import json
from datetime import timedelta
from http import HTTPStatus

import pytest
from fastapi import Response
from joserfc import jwk, jwt

from app_gateway.auth_server.grants.client_credentials import (
    ClientCredentialsGrant,
    CreateClientCredentialsResponseResult,
    check_client_credentials,
    create_client_credentials_response,
)
from app_gateway.common.clock import to_timestamp
from app_gateway.oauth import ClientCredentialsTokenRequest, GrantType
from app_gateway.policy import AppAccessGrant, ConfidentialClient, PublicClient
from app_gateway.session import AuthorizationScope
from tests.auth_server.constants import CLIENT_ID, ISSUER, RESOURCE, TIME
from tests.auth_server.helpers import error_body

LIFETIME = timedelta(hours=1)


def _request(
    resource: str | None = RESOURCE, scope: str | None = None
) -> ClientCredentialsTokenRequest:
    return ClientCredentialsTokenRequest(
        grant_type=GrantType.CLIENT_CREDENTIALS, resource=resource, scope=scope
    )


def _assert_error(result: object, error: str) -> None:
    assert isinstance(result, Response)
    assert result.status_code == HTTPStatus.BAD_REQUEST
    assert error_body(result) == {"error": error}


def test_check_client_credentials(confidential_client: ConfidentialClient) -> None:
    result = check_client_credentials(confidential_client, _request())

    assert result == ClientCredentialsGrant(confidential_client, RESOURCE)


def test_check_client_credentials_public_client(public_client: PublicClient) -> None:
    _assert_error(
        check_client_credentials(public_client, _request()), "unauthorized_client"
    )


def test_check_client_credentials_requires_resource(
    confidential_client: ConfidentialClient,
) -> None:
    _assert_error(
        check_client_credentials(confidential_client, _request(resource=None)),
        "invalid_request",
    )


@pytest.mark.parametrize("scope", ["openid", "read", "read write"])
def test_check_client_credentials_rejects_scope(
    confidential_client: ConfidentialClient, scope: str
) -> None:
    _assert_error(
        check_client_credentials(confidential_client, _request(scope=scope)),
        "invalid_scope",
    )


def test_create_client_credentials_response(
    confidential_client: ConfidentialClient,
    access_grant: AppAccessGrant,
    signing_key: jwk.Key,
) -> None:
    result = create_client_credentials_response(
        ClientCredentialsGrant(confidential_client, RESOURCE),
        access_grant,
        signing_key,
        "jti",
        ISSUER,
        TIME,
        LIFETIME,
    )

    assert isinstance(result, CreateClientCredentialsResponseResult)
    assert result.response.status_code == HTTPStatus.OK
    assert result.response.headers["cache-control"] == "no-store"

    body = json.loads(bytes(result.response.body))
    token = jwt.decode(body.pop("access_token"), signing_key)
    assert body == {"token_type": "Bearer", "expires_in": 3600}
    assert token.header == {"alg": "ES256", "typ": "at+jwt", "kid": signing_key.kid}
    assert token.claims == {
        "iss": ISSUER,
        "sub": CLIENT_ID,
        "aud": RESOURCE,
        "client_id": CLIENT_ID,
        "iat": to_timestamp(TIME),
        "exp": to_timestamp(TIME) + 3600,
        "jti": "jti",
    }

    log = result.access_token_log
    assert log.session_id == ""
    assert log.scope == AuthorizationScope(resource=RESOURCE)
    assert log.header == token.header
    assert log.claims == token.claims
    assert log.issued_at == TIME


def test_create_client_credentials_response_without_access_grant(
    confidential_client: ConfidentialClient,
    signing_key: jwk.Key,
) -> None:
    _assert_error(
        create_client_credentials_response(
            ClientCredentialsGrant(confidential_client, RESOURCE),
            None,
            signing_key,
            "jti",
            ISSUER,
            TIME,
            LIFETIME,
        ),
        "invalid_target",
    )
