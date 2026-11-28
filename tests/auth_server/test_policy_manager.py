from typing import Any

import pytest

from app_gateway.auth_server.policy_manager import name_claim


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"name": "Ada Lovelace"}, "Ada Lovelace"),
        ({"name": ""}, None),
        ({"name": 5}, None),
        ({"name": None}, None),
        ({}, None),
    ],
)
def test_name_claim(claims: dict[str, Any], expected: str | None) -> None:
    assert name_claim(claims) == expected
