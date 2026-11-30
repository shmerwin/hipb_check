"""Client for the Have I Been Pwned "Pwned Passwords" range API.

The API uses a k-anonymity model: we hash the password with SHA-1 and send
only the first five hex characters (the *prefix*) to the server. The server
answers with every known hash suffix that starts with this prefix, and the
comparison with our own suffix happens locally. Neither the password nor its
full hash ever leaves the machine.

API docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable

import requests

from pwcheck import __version__
from pwcheck.cache import RangeCache

API_URL = "https://api.pwnedpasswords.com/range/"
PREFIX_LENGTH = 5
USER_AGENT = f"pwcheck/{__version__} (+https://github.com/shmerwin/hipb_check)"
MAX_RETRY_DELAY = 60.0

_PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")


class HIBPError(Exception):
    """The Pwned Passwords API could not be queried successfully."""


class RateLimitError(HIBPError):
    """The API kept answering with HTTP 429 (Too Many Requests)."""


def sha1_hex(password: str) -> str:
    """Return the upper-case SHA-1 hex digest of ``password`` (UTF-8 encoded)."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(digest: str) -> tuple[str, str]:
    """Split a SHA-1 hex digest into the 5-character prefix and the 35-character suffix."""
    return digest[:PREFIX_LENGTH], digest[PREFIX_LENGTH:]


def parse_range(body: str) -> dict[str, int]:
    """Parse a range response (``SUFFIX:COUNT`` per line) into ``{suffix: count}``.

    Entries with a count of 0 are padding (see ``Add-Padding``) and are dropped.
    """
    counts: dict[str, int] = {}
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        suffix, sep, count_text = line.partition(":")
        if not sep or not (count_text.isascii() and count_text.isdigit()):
            raise HIBPError("Unexpected response format from the Pwned Passwords API")
        count = int(count_text)
        if count > 0:
            counts[suffix.upper()] = count
    return counts


class PwnedPasswordsClient:
    """Query the Pwned Passwords range API with retries and caching.

    Args:
        session: ``requests.Session`` to use (a new one is created if omitted).
        timeout: Timeout per HTTP request in seconds.
        padding: Send the ``Add-Padding: true`` header. The API then pads every
            response with random fake entries (count 0), so someone watching the
            encrypted traffic cannot guess the prefix from the response size.
        max_retries: How often to retry on network errors, HTTP 429 and 5xx.
        backoff: Base delay for exponential backoff (``backoff * 2**attempt``).
        cache: Optional on-disk cache for range responses.
        sleep: Injected for tests; defaults to :func:`time.sleep`.
    """

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        timeout: float = 10.0,
        padding: bool = True,
        max_retries: int = 3,
        backoff: float = 1.0,
        cache: RangeCache | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._session = session or requests.Session()
        self._timeout = timeout
        self._padding = padding
        self._max_retries = max_retries
        self._backoff = backoff
        self._cache = cache
        self._sleep = sleep
        # In-memory cache: at most one API call per prefix and run (useful in batch mode).
        self._memory: dict[str, dict[str, int]] = {}

    def pwned_count(self, password: str) -> int:
        """Return how often ``password`` appears in known breaches (0 = not found)."""
        prefix, suffix = split_hash(sha1_hex(password))
        return self.range(prefix).get(suffix, 0)

    def range(self, prefix: str) -> dict[str, int]:
        """Return ``{suffix: count}`` for all breached hashes starting with ``prefix``."""
        prefix = prefix.upper()
        if not _PREFIX_RE.match(prefix):
            raise ValueError("prefix must be exactly 5 hexadecimal characters")

        if prefix in self._memory:
            return self._memory[prefix]

        body = self._cache.get(prefix) if self._cache else None
        if body is None:
            body = self._fetch(prefix)
            if self._cache:
                self._cache.set(prefix, body)

        counts = parse_range(body)
        self._memory[prefix] = counts
        return counts

    def _fetch(self, prefix: str) -> str:
        headers = {"User-Agent": USER_AGENT}
        if self._padding:
            headers["Add-Padding"] = "true"

        attempt = 0
        while True:
            try:
                response = self._session.get(
                    API_URL + prefix, headers=headers, timeout=self._timeout
                )
            except requests.RequestException as exc:
                if attempt >= self._max_retries:
                    # Report only the exception type; its message may contain the URL.
                    raise HIBPError(
                        f"Could not reach the Pwned Passwords API ({type(exc).__name__})"
                    ) from None
                self._sleep(self._backoff * 2**attempt)
                attempt += 1
                continue

            status = response.status_code
            if status == 200:
                return response.text

            retryable = status == 429 or status >= 500
            if not retryable or attempt >= self._max_retries:
                if status == 429:
                    raise RateLimitError("Rate limited by the Pwned Passwords API (HTTP 429)")
                raise HIBPError(f"Pwned Passwords API returned HTTP {status}")

            self._sleep(self._retry_delay(response, attempt))
            attempt += 1

    def _retry_delay(self, response: requests.Response, attempt: int) -> float:
        """Honour a ``Retry-After`` header (seconds) if present, else back off exponentially."""
        retry_after = response.headers.get("Retry-After", "")
        delay = (
            float(retry_after)
            if retry_after.isascii() and retry_after.isdigit()
            else self._backoff * 2**attempt
        )
        return min(delay, MAX_RETRY_DELAY)
