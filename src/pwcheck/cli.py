import getpass
import hashlib

import requests


def sha1_upper(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8")).hexdigest().upper()


def query_range(prefix: str) -> str:
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url, headers={"User-Agent": "pwcheck"}, timeout=5)
    return response.text


def find_count(suffix: str, body: str) -> int:
    for line in body.splitlines():
        hash_suffix, count = line.split(":", 1)
        if hash_suffix == suffix:
            return int(count)

    return 0


def main() -> None:
    pw = getpass.getpass("Gib das zu testende Passwort ein: ")

    digest = sha1_upper(pw)
    prefix = digest[:5]
    suffix = digest[5:]

    body = query_range(prefix)

    count = find_count(suffix, body)
    if count > 0:
        print(f" Das Passwort kam {count} Mal vor.")

    else:
        print("Passwort nicht gefunden.")


if __name__ == "__main__":
    main()
