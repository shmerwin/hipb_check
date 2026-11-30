import getpass
import sys

from pwcheck.hibp import HIBPError, PwnedPasswordsClient


def main() -> None:
    password = getpass.getpass("Password to check (input is hidden): ")

    try:
        count = PwnedPasswordsClient().pwned_count(password)
    except HIBPError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(3)

    if count > 0:
        print(f"Pwned! This password appeared {count:,} times in known data breaches.")
    else:
        print("Not found in the Pwned Passwords database.")


if __name__ == "__main__":
    main()
