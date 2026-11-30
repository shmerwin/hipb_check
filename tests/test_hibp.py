from pathlib import Path

import pytest
import requests
import responses

from pwcheck.cache import RangeCache
from pwcheck.hibp import (
    USER_AGENT,
    HIBPError,
    PwnedPasswordsClient,
    RateLimitError,
    parse_range,
    sha1_hex,
    split_hash,
)
from tests.helpers import PASSWORD, PREFIX, RANGE_URL, SUFFIX

OTHER = "0018A45C4D1DEF81644B54AB7F969B88D65"


def make_client(**kwargs: object) -> tuple[PwnedPasswordsClient, list[float]]:
    """Client whose sleep() only records the delays instead of waiting."""
    delays: list[float] = []
    client = PwnedPasswordsClient(sleep=delays.append, **kwargs)  # type: ignore[arg-type]
    return client, delays


# --- pure helpers -----------------------------------------------------------


def test_sha1_hex_and_split() -> None:
    assert sha1_hex(PASSWORD) == PREFIX + SUFFIX
    assert split_hash(PREFIX + SUFFIX) == (PREFIX, SUFFIX)


def test_parse_range_drops_padding_entries() -> None:
    body = f"{OTHER}:1\r\n{SUFFIX}:42\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n\r\n"
    assert parse_range(body) == {OTHER: 1, SUFFIX: 42}


@pytest.mark.parametrize("body", ["garbage", f"{SUFFIX}:abc", f"{SUFFIX}:-1"])
def test_parse_range_rejects_malformed_lines(body: str) -> None:
    with pytest.raises(HIBPError):
        parse_range(body)


# --- happy path -------------------------------------------------------------


@responses.activate
def test_pwned_count_found() -> None:
    responses.get(RANGE_URL, body=f"{OTHER}:1\r\n{SUFFIX}:3")
    client, _ = make_client()
    assert client.pwned_count(PASSWORD) == 3


@responses.activate
def test_pwned_count_not_found() -> None:
    responses.get(RANGE_URL, body=f"{OTHER}:1")
    client, _ = make_client()
    assert client.pwned_count(PASSWORD) == 0


@responses.activate
def test_only_prefix_is_sent_with_padding_and_user_agent() -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    client, _ = make_client()
    client.pwned_count(PASSWORD)

    request = responses.calls[0].request
    assert request.url == RANGE_URL
    assert SUFFIX not in str(request.url)
    assert request.headers["Add-Padding"] == "true"
    assert request.headers["User-Agent"] == USER_AGENT


@responses.activate
def test_padding_can_be_disabled() -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    client, _ = make_client(padding=False)
    client.pwned_count(PASSWORD)
    assert "Add-Padding" not in responses.calls[0].request.headers


def test_range_rejects_invalid_prefix() -> None:
    client, _ = make_client()
    with pytest.raises(ValueError):
        client.range("XYZ12")


# --- caching ----------------------------------------------------------------


@responses.activate
def test_same_prefix_is_fetched_only_once_per_run() -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    client, _ = make_client()
    client.pwned_count(PASSWORD)
    client.pwned_count(PASSWORD)
    assert len(responses.calls) == 1


@responses.activate
def test_disk_cache_is_used_across_clients(tmp_path: Path) -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    cache = RangeCache(tmp_path)

    first, _ = make_client(cache=cache)
    second, _ = make_client(cache=cache)
    assert first.pwned_count(PASSWORD) == 3
    assert second.pwned_count(PASSWORD) == 3
    assert len(responses.calls) == 1


# --- errors, retries, rate limiting -----------------------------------------


@responses.activate
def test_retries_on_429_and_honours_retry_after() -> None:
    responses.get(RANGE_URL, status=429, headers={"Retry-After": "2"})
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    client, delays = make_client()

    assert client.pwned_count(PASSWORD) == 3
    assert delays == [2.0]


@responses.activate
def test_retries_on_server_error_with_exponential_backoff() -> None:
    responses.get(RANGE_URL, status=503)
    responses.get(RANGE_URL, status=502)
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")
    client, delays = make_client(backoff=0.5)

    assert client.pwned_count(PASSWORD) == 3
    assert delays == [0.5, 1.0]


@responses.activate
def test_gives_up_with_rate_limit_error() -> None:
    responses.get(RANGE_URL, status=429)
    client, delays = make_client(max_retries=2)

    with pytest.raises(RateLimitError):
        client.pwned_count(PASSWORD)
    assert len(responses.calls) == 3
    assert len(delays) == 2


@responses.activate
def test_client_error_is_not_retried() -> None:
    responses.get(RANGE_URL, status=400)
    client, delays = make_client()

    with pytest.raises(HIBPError, match="HTTP 400"):
        client.pwned_count(PASSWORD)
    assert delays == []


@responses.activate
def test_network_error_is_retried_then_reported_without_details() -> None:
    responses.get(RANGE_URL, body=requests.ConnectionError(f"failed: {RANGE_URL}"))
    client, delays = make_client(max_retries=1)

    with pytest.raises(HIBPError) as excinfo:
        client.pwned_count(PASSWORD)
    assert "ConnectionError" in str(excinfo.value)
    assert PREFIX not in str(excinfo.value)
    assert delays == [1.0]
