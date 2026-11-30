"""Offline password strength estimation.

This is a deliberately simple, explainable heuristic:

1. Determine the *character pool* the password draws from
   (lower case, upper case, digits, symbols, other Unicode).
2. Discount characters that are part of obvious patterns: runs such as
   ``aaa`` and sequences such as ``abc``, ``321`` or ``qwe``.
3. Entropy estimate = effective length * log2(pool size).
4. Map the entropy to a score from 0 (very weak) to 4 (very strong).

It knows nothing about dictionary words or leaked passwords. That part is
covered by the breach check: a password found in the Pwned Passwords database
is weak no matter what this estimate says. For a much more thorough estimator
see zxcvbn (https://github.com/dropbox/zxcvbn).
"""

from __future__ import annotations

import math
import string
from dataclasses import dataclass

LABELS = ("very weak", "weak", "fair", "strong", "very strong")

# Upper bounds (exclusive) in bits for scores 0..3; anything above is score 4.
SCORE_THRESHOLDS = (28.0, 36.0, 60.0, 80.0)

RECOMMENDED_LENGTH = 12
MIN_LENGTH = 8

_SEQUENCES = (
    string.ascii_lowercase,
    string.digits,
    "qwertyuiop",
    "qwertzuiop",  # German keyboard layout
    "asdfghjkl",
    "zxcvbnm",
    "yxcvbnm",  # German keyboard layout
)
_SYMBOLS = set(string.punctuation + " ")


@dataclass(frozen=True)
class StrengthResult:
    score: int
    entropy_bits: float
    feedback: tuple[str, ...]

    @property
    def label(self) -> str:
        return LABELS[self.score]


def character_pool(password: str) -> int:
    """Size of the character set the password appears to be drawn from."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in _SYMBOLS for c in password):
        pool += len(_SYMBOLS)
    if any(not c.isascii() for c in password):
        pool += 100  # rough guess for umlauts, other scripts, emoji, ...
    return pool


def _is_pattern(triple: str) -> bool:
    """True for three identical characters or three consecutive ones from a sequence."""
    if triple[0] == triple[1] == triple[2]:
        return True
    return any(triple in seq or triple in seq[::-1] for seq in _SEQUENCES)


def pattern_chars(password: str) -> int:
    """Count characters that only continue a run or sequence (the first one still counts).

    ``"abcd"`` -> 3, ``"aaa1"`` -> 2, ``"x9!k"`` -> 0.
    """
    lowered = password.lower()
    redundant = [False] * len(password)
    for i in range(2, len(password)):
        if _is_pattern(lowered[i - 2 : i + 1]):
            redundant[i - 1] = redundant[i] = True
    return sum(redundant)


def _score(entropy: float) -> int:
    for score, upper in enumerate(SCORE_THRESHOLDS):
        if entropy < upper:
            return score
    return len(SCORE_THRESHOLDS)


def estimate_strength(password: str) -> StrengthResult:
    """Estimate how hard ``password`` would be to brute-force."""
    if not password:
        return StrengthResult(score=0, entropy_bits=0.0, feedback=("The password is empty.",))

    patterns = pattern_chars(password)
    effective_length = len(password) - patterns
    entropy = effective_length * math.log2(character_pool(password))

    score = _score(entropy)
    if len(password) < MIN_LENGTH:
        score = min(score, 1)

    feedback: list[str] = []
    if len(password) < RECOMMENDED_LENGTH:
        feedback.append(
            f"Use at least {RECOMMENDED_LENGTH} characters; long passphrases work best."
        )
    if character_pool(password) < 62 and len(password) < 16:
        feedback.append("Mix in more character types (upper case, digits, symbols).")
    if patterns:
        feedback.append("Avoid repeated characters and sequences like 'aaa', 'abc' or 'qwerty'.")

    return StrengthResult(score=score, entropy_bits=round(entropy, 1), feedback=tuple(feedback))
