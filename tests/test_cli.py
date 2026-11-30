import pytest
import responses

from pwcheck import cli

# SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
PASSWORD = "password"  # noqa: S105 - well-known test value
PREFIX = "5BAA6"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
RANGE_URL = f"https://api.pwnedpasswords.com/range/{PREFIX}"


def test_sha1_upper_matches_known_digest() -> None:
    assert cli.sha1_upper(PASSWORD) == PREFIX + SUFFIX


def test_find_count_returns_count_for_matching_suffix() -> None:
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{SUFFIX}:42\r\n"
    assert cli.find_count(SUFFIX, body) == 42


def test_find_count_returns_zero_when_suffix_missing() -> None:
    assert cli.find_count(SUFFIX, "0018A45C4D1DEF81644B54AB7F969B88D65:1") == 0


@responses.activate
def test_query_range_sends_only_the_prefix() -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")

    assert cli.query_range(PREFIX) == f"{SUFFIX}:3"
    assert len(responses.calls) == 1
    request_url = responses.calls[0].request.url
    assert request_url is not None
    assert request_url.endswith(f"/range/{PREFIX}")
    assert SUFFIX not in request_url


@responses.activate
def test_main_reports_pwned_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt: PASSWORD)
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")

    cli.main()

    out = capsys.readouterr().out
    assert "3" in out
    assert PASSWORD not in out
