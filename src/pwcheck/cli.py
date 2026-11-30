"""Command line interface: ``pwcheck``.

Passwords are only accepted via a hidden prompt or a file/stdin, never as a
command line argument: arguments end up in the shell history and are visible
to other users in the process list.
"""

from __future__ import annotations

import argparse
import getpass
import io
import sys
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import TextIO

from pwcheck import __version__
from pwcheck.cache import RangeCache, default_cache_dir
from pwcheck.hibp import HIBPError, PwnedPasswordsClient
from pwcheck.report import CheckResult, check_passwords, render_json, render_text

EXIT_OK = 0  # no password was found in a breach
EXIT_PWNED = 1  # at least one password was found in a breach
EXIT_USAGE = 2  # invalid arguments or unreadable input (same code argparse uses)
EXIT_API_ERROR = 3  # the API could not be queried
EXIT_INTERRUPTED = 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwcheck",
        description=(
            "Check passwords against the Have I Been Pwned 'Pwned Passwords' database "
            "using k-anonymity: only the first 5 characters of the SHA-1 hash are sent."
        ),
        epilog=(
            "exit codes: 0 = not pwned, 1 = at least one password pwned, "
            "2 = usage error, 3 = API error"
        ),
    )
    parser.add_argument(
        "-f",
        "--file",
        metavar="FILE",
        help="check one password per line from FILE ('-' reads from stdin)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--json",
        dest="format",
        action="store_const",
        const="json",
        help="shortcut for --format json",
    )
    parser.add_argument(
        "--no-strength",
        dest="strength",
        action="store_false",
        help="skip the offline strength estimate",
    )
    parser.add_argument(
        "--no-padding",
        dest="padding",
        action="store_false",
        help="do not request padded API responses (padding is on by default)",
    )
    parser.add_argument(
        "--cache",
        action="store_true",
        help=f"cache API responses on disk for 24h (in {default_cache_dir()})",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help="cache API responses in DIR (implies --cache)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="timeout per API request (default: 10)",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def read_lines(stream: TextIO) -> Iterator[tuple[int | None, str]]:
    """Yield ``(line_number, password)``, skipping empty lines.

    Only the line break is removed: leading/trailing spaces can be part of a password.
    """
    for number, raw in enumerate(stream, start=1):
        password = raw.rstrip("\r\n")
        if password:
            yield number, password


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    cache = None
    if args.cache or args.cache_dir:
        cache = RangeCache(args.cache_dir or default_cache_dir())
    client = PwnedPasswordsClient(padding=args.padding, timeout=args.timeout, cache=cache)

    def run(passwords: Iterable[tuple[int | None, str]]) -> list[CheckResult]:
        return list(check_passwords(passwords, client, with_strength=args.strength))

    try:
        if args.file is None:
            password = getpass.getpass("Password to check (input is hidden): ")
            if not password:
                print("Error: no password entered.", file=sys.stderr)
                return EXIT_USAGE
            results = run([(None, password)])
        elif args.file == "-":
            # Decode stdin as UTF-8 on every platform (Windows would default to the
            # ANSI code page), otherwise non-ASCII passwords would hash differently.
            results = run(read_lines(io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig")))
        else:
            with open(args.file, encoding="utf-8-sig") as handle:
                results = run(read_lines(handle))
    except OSError as exc:
        print(f"Error: cannot read {args.file}: {exc.strerror}", file=sys.stderr)
        return EXIT_USAGE
    except UnicodeDecodeError:
        print(f"Error: {args.file} is not valid UTF-8.", file=sys.stderr)
        return EXIT_USAGE
    except HIBPError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_API_ERROR
    except KeyboardInterrupt:
        print("Aborted.", file=sys.stderr)
        return EXIT_INTERRUPTED

    if not results:
        print("Error: no passwords found in the input.", file=sys.stderr)
        return EXIT_USAGE

    print(render_json(results) if args.format == "json" else render_text(results))
    return EXIT_PWNED if any(r.pwned for r in results) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
