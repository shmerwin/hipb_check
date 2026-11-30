"""Shared test constants.

SHA-1 digests were computed independently with ``hashlib`` / ``sha1sum``:

    SHA-1("Tr0ub4dor&3")                  = 874572E7A5AE6A49466A6AC578B98ADBA78C6AA6
    SHA-1("correct horse battery staple") = ABF7AAD6438836DBE526AA231ABDE2D0EEF74D42
    SHA-1("Passwört")                     = 33060AF5AD173DA3327CBE0DB27C5C55FB9105C6

(the first two are the example passwords from xkcd #936, not real secrets.
Both do appear in the real database; the tests mock the API responses.)
"""

API = "https://api.pwnedpasswords.com/range/"

PASSWORD = "Tr0ub4dor&3"  # noqa: S105
PREFIX = "87457"
SUFFIX = "2E7A5AE6A49466A6AC578B98ADBA78C6AA6"
RANGE_URL = API + PREFIX

OTHER_PASSWORD = "correct horse battery staple"  # noqa: S105
OTHER_PREFIX = "ABF7A"
OTHER_URL = API + OTHER_PREFIX

UMLAUT_PASSWORD = "Passwört"  # noqa: S105
UMLAUT_PREFIX = "33060"
UMLAUT_SUFFIX = "AF5AD173DA3327CBE0DB27C5C55FB9105C6"
UMLAUT_URL = API + UMLAUT_PREFIX
