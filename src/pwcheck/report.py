"""Combine breach check and strength estimate, and render the results.

Results never contain the password itself, only a line number (batch mode),
the breach count and the strength estimate. So nothing that is printed or
written as JSON can leak a password.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from pwcheck.hibp import PwnedPasswordsClient
from pwcheck.strength import StrengthResult, estimate_strength

PWNED_FEEDBACK = "This password appears in known data breaches. Never use it."


@dataclass(frozen=True)
class CheckResult:
    line: int | None  # line number in batch mode, None for the interactive prompt
    count: int
    strength: StrengthResult | None

    @property
    def pwned(self) -> bool:
        return self.count > 0


def check_passwords(
    passwords: Iterable[tuple[int | None, str]],
    client: PwnedPasswordsClient,
    *,
    with_strength: bool = True,
) -> Iterator[CheckResult]:
    """Check ``(line, password)`` pairs and yield one result per password."""
    for line, password in passwords:
        count = client.pwned_count(password)
        strength = estimate_strength(password) if with_strength else None
        if strength and count > 0:
            # A breached password is weak no matter how random it looks.
            strength = StrengthResult(
                score=0,
                entropy_bits=strength.entropy_bits,
                feedback=(PWNED_FEEDBACK,),
            )
        yield CheckResult(line=line, count=count, strength=strength)


def _strength_dict(strength: StrengthResult) -> dict[str, object]:
    return {
        "score": strength.score,
        "label": strength.label,
        "entropy_bits": strength.entropy_bits,
        "feedback": list(strength.feedback),
    }


def render_json(results: list[CheckResult]) -> str:
    payload = {
        "results": [
            {
                "line": r.line,
                "pwned": r.pwned,
                "count": r.count,
                "strength": _strength_dict(r.strength) if r.strength else None,
            }
            for r in results
        ],
        "summary": {
            "checked": len(results),
            "pwned": sum(r.pwned for r in results),
        },
    }
    return json.dumps(payload, indent=2)


def _verdict(result: CheckResult) -> str:
    if result.pwned:
        return f"PWNED: seen {result.count:,} times in known data breaches"
    return "OK: not found in the Pwned Passwords database"


def render_text(results: list[CheckResult]) -> str:
    lines: list[str] = []
    single = len(results) == 1 and results[0].line is None

    for r in results:
        prefix = "" if r.line is None else f"line {r.line}: "
        lines.append(prefix + _verdict(r))
        if r.strength:
            indent = "" if single else "  "
            lines.append(
                f"{indent}Strength: {r.strength.label} "
                f"(score {r.strength.score}/4, ~{r.strength.entropy_bits:.0f} bits)"
            )
            if single:
                lines.extend(f"  - {hint}" for hint in r.strength.feedback)

    if not single:
        pwned = sum(r.pwned for r in results)
        lines.append(f"Checked {len(results)} password(s), {pwned} pwned.")
    return "\n".join(lines)
