import pytest

from app_gateway.console_app.user_manager import name_prefix_pattern


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("ada", "ada%"),
        ("a_b", "a/_b%"),
        ("50%", "50/%%"),
        ("a/b", "a//b%"),
    ],
)
def test_name_prefix_pattern_escapes_wildcards(prefix: str, expected: str) -> None:
    assert name_prefix_pattern(prefix) == expected
