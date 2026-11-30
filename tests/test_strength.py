import math

import pytest

from pwcheck.strength import (
    LABELS,
    character_pool,
    estimate_strength,
    pattern_chars,
)


@pytest.mark.parametrize(
    ("password", "pool"),
    [
        ("abc", 26),
        ("abcABC", 52),
        ("abcABC123", 62),
        ("aA1!", 95),
        ("pass phrase", 26 + 33),
        ("äöü", 100),
    ],
)
def test_character_pool(password: str, pool: int) -> None:
    assert character_pool(password) == pool


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("x9!k", 0),
        ("aaa", 2),
        ("abcd", 3),
        ("DCBA", 3),  # reverse and case-insensitive
        ("qwerty", 5),
        ("a1b2c3", 0),
        ("xx123yy", 2),
    ],
)
def test_pattern_chars(password: str, expected: int) -> None:
    assert pattern_chars(password) == expected


def test_empty_password() -> None:
    result = estimate_strength("")
    assert result.score == 0
    assert result.label == "very weak"
    assert result.feedback


def test_entropy_formula() -> None:
    result = estimate_strength("Tr0ub4dor&3")  # 11 chars from a pool of 95
    assert result.entropy_bits == round(11 * math.log2(95), 1)
    assert result.label == "strong"


@pytest.mark.parametrize(
    ("password", "max_score"),
    [
        ("abc123", 0),
        ("aaaaaaaaaaaa", 0),
        ("Ab1!x", 1),  # short passwords are capped at "weak"
    ],
)
def test_weak_passwords(password: str, max_score: int) -> None:
    assert estimate_strength(password).score <= max_score


def test_long_passphrase_is_very_strong() -> None:
    result = estimate_strength("correct horse battery staple")
    assert result.label == "very strong"
    assert result.feedback == ()


def test_feedback_mentions_length_and_patterns() -> None:
    feedback = " ".join(estimate_strength("abc").feedback)
    assert "12 characters" in feedback
    assert "sequences" in feedback


def test_labels_cover_all_scores() -> None:
    assert len(LABELS) == 5
