import json

import responses

from pwcheck.hibp import PwnedPasswordsClient
from pwcheck.report import (
    PWNED_FEEDBACK,
    CheckResult,
    check_passwords,
    render_json,
    render_text,
)
from pwcheck.strength import StrengthResult
from tests.helpers import OTHER_PASSWORD, OTHER_URL, PASSWORD, RANGE_URL, SUFFIX

STRONG = StrengthResult(score=3, entropy_bits=72.3, feedback=())


@responses.activate
def test_pwned_password_is_always_very_weak() -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3196")
    responses.get(OTHER_URL, body="")
    client = PwnedPasswordsClient()

    pwned, other = check_passwords([(1, PASSWORD), (2, OTHER_PASSWORD)], client)

    assert pwned.pwned
    assert pwned.count == 3196
    assert pwned.strength is not None
    assert pwned.strength.label == "very weak"
    assert pwned.strength.feedback == (PWNED_FEEDBACK,)

    assert not other.pwned
    assert other.strength is not None
    assert other.strength.label == "very strong"


@responses.activate
def test_strength_can_be_skipped() -> None:
    responses.get(OTHER_URL, body="")
    [result] = check_passwords(
        [(None, OTHER_PASSWORD)], PwnedPasswordsClient(), with_strength=False
    )
    assert result.strength is None


def test_render_json_structure() -> None:
    results = [CheckResult(1, 3196, STRONG), CheckResult(2, 0, None)]

    data = json.loads(render_json(results))

    assert data["summary"] == {"checked": 2, "pwned": 1}
    assert data["results"][0] == {
        "line": 1,
        "pwned": True,
        "count": 3196,
        "strength": {"score": 3, "label": "strong", "entropy_bits": 72.3, "feedback": []},
    }
    assert data["results"][1]["strength"] is None


def test_render_text_single() -> None:
    text = render_text([CheckResult(None, 3196, STRONG)])
    assert text.splitlines()[0] == "PWNED: seen 3,196 times in known data breaches"
    assert "Strength: strong (score 3/4, ~72 bits)" in text
    assert "Checked" not in text


def test_render_text_batch_has_line_numbers_and_summary() -> None:
    text = render_text([CheckResult(1, 0, None), CheckResult(3, 5, None)])
    assert text.splitlines() == [
        "line 1: OK: not found in the Pwned Passwords database",
        "line 3: PWNED: seen 5 times in known data breaches",
        "Checked 2 password(s), 1 pwned.",
    ]
