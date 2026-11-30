"""Shared test constants.

SHA-1("Tr0ub4dor&3") = 874572E7A5AE6A49466A6AC578B98ADBA78C6AA6
(the well-known example password from xkcd #936, not a real secret)
"""

PASSWORD = "Tr0ub4dor&3"  # noqa: S105
PREFIX = "87457"
SUFFIX = "2E7A5AE6A49466A6AC578B98ADBA78C6AA6"
RANGE_URL = f"https://api.pwnedpasswords.com/range/{PREFIX}"
