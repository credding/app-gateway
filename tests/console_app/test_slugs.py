import re

import pytest
from pydantic import TypeAdapter

from app_gateway.console_app import slugs
from app_gateway.console_app.app_schema import Slug


def test_generate_slug_defaults_to_no_digits() -> None:
    assert re.fullmatch(r"[a-z]+-[a-z]+", slugs.generate_slug())


@pytest.mark.parametrize("digits", [1, 2, 3, 4])
def test_generate_slug_appends_digits(digits: int) -> None:
    for _ in range(50):
        slug = slugs.generate_slug(digits)
        assert re.fullmatch(rf"[a-z]+-[a-z]+-[1-9][0-9]{{{digits - 1}}}", slug)


def test_word_lists_are_lowercase_alpha_and_unique() -> None:
    for words in (slugs.ADJECTIVES, slugs.NOUNS):
        assert len(set(words)) == len(words)
        assert all(re.fullmatch(r"[a-z]+", word) for word in words)


def test_longest_slug_is_valid() -> None:
    adjective = max(slugs.ADJECTIVES, key=len)
    noun = max(slugs.NOUNS, key=len)
    TypeAdapter(Slug).validate_python(f"{adjective}-{noun}-9999")
