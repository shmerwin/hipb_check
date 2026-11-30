# pwcheck

[![CI](https://github.com/shmerwin/hipb_check/actions/workflows/ci.yml/badge.svg)](https://github.com/shmerwin/hipb_check/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Check whether a password has appeared in a data breach without sending the password (or its hash) anywhere.**

`pwcheck` is a small command line tool for the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) *Pwned Passwords* database of real-world passwords exposed in data breaches. It uses the API's **k-anonymity** model and adds an offline **strength estimate**.

```text
$ pwcheck
Password to check (input is hidden):
PWNED: seen 3,196 times in known data breaches
Strength: very weak (score 0/4, ~72 bits)
  - This password appears in known data breaches. Never use it.
```

## Features

- 🔒 **k-anonymity**: only the first 5 characters of the SHA-1 hash leave your machine
- 🧱 **Response padding** (`Add-Padding` header), so the response size reveals nothing
- 🙈 **Hidden input** for single checks; passwords are never accepted as command line arguments
- 📄 **Batch mode**: check a whole file or stdin, one password per line
- 💪 **Strength estimate** (entropy + pattern detection) with concrete feedback
- 🧾 **Text or JSON output** and meaningful **exit codes** for scripts and CI
- 🔁 **Retries** with exponential backoff, `Retry-After` support, clear error messages
- ⚡ **Caching**: each hash prefix is fetched once per run; optional on-disk cache
- ✅ Fully typed (`mypy --strict`), linted with Ruff, ~97 % test coverage, CI on Linux and Windows

## How k-anonymity works

Sending your password, or even its full hash, to a web service would be a bad idea. The Pwned Passwords API avoids this with a *range query*:

```mermaid
sequenceDiagram
    autonumber
    participant U as pwcheck (your machine)
    participant A as api.pwnedpasswords.com
    Note over U: SHA-1("Tr0ub4dor&3")<br/>= 87457 | 2E7A5AE6A494…C6AA6<br/>prefix (5) | suffix (35)
    U->>A: GET /range/87457  (Add-Padding: true)
    A-->>U: all ~2,000 known suffixes starting with 87457,<br/>each with a count, plus random padding entries
    Note over U: Look up our own suffix locally:<br/>2E7A5AE6A494…C6AA6:3196 → pwned 3,196 times
```

1. The password is hashed locally with SHA-1 (that is the format of the HIBP dataset).
2. Only the first **5 hex characters** (the *prefix*) are sent. There are 16⁵ = 1,048,576 possible prefixes, and each one is shared by around two thousand leaked hashes.
3. The API returns **all** suffixes for this prefix. Whether ours is among them is decided **locally**.
4. With `Add-Padding: true` the server adds a random number of fake entries (count `0`), so the response size no longer reliably reveals which prefix was requested, even to someone watching the encrypted traffic. Padding entries are ignored.

The server only ever learns "someone asked for one of ~2,000 hashes starting with `87457`". It never learns your password or which of those hashes is yours.

## Installation

Requires Python 3.10+. With [pipx](https://pipx.pypa.io/) the tool gets its own isolated environment:

```bash
pipx install git+https://github.com/shmerwin/hipb_check.git
```

or from a local clone:

```bash
git clone https://github.com/shmerwin/hipb_check.git
cd hipb_check
pipx install .
```

## Usage

```bash
pwcheck                          # check a single password (hidden prompt)
pwcheck -f passwords.txt         # check one password per line from a file
cat passwords.txt | pwcheck -f - # ... or from stdin
pwcheck -f passwords.txt --json  # machine-readable output
pwcheck --cache                  # cache API responses on disk for 24 h
pwcheck --help                   # all options
```

Batch output only contains **line numbers**, never the passwords themselves:

```text
$ pwcheck -f sample.txt
line 1: PWNED: seen 3,196 times in known data breaches
  Strength: very weak (score 0/4, ~72 bits)
line 2: OK: not found in the Pwned Passwords database
  Strength: very strong (score 4/4, ~98 bits)
Checked 2 password(s), 1 pwned.
```

<details>
<summary>JSON output</summary>

```json
{
  "results": [
    {
      "line": 1,
      "pwned": true,
      "count": 3196,
      "strength": {
        "score": 0,
        "label": "very weak",
        "entropy_bits": 72.3,
        "feedback": ["This password appears in known data breaches. Never use it."]
      }
    }
  ],
  "summary": { "checked": 1, "pwned": 1 }
}
```

</details>

| Option | Description |
|---|---|
| `-f FILE`, `--file FILE` | Check one password per line (UTF-8). `-` reads from stdin. Empty lines are skipped; spaces are kept. |
| `--json` / `--format json` | JSON instead of text output |
| `--no-strength` | Skip the offline strength estimate |
| `--no-padding` | Don't request padded responses (not recommended) |
| `--cache` / `--cache-dir DIR` | Cache API responses on disk for 24 h (opt-in, see below) |
| `--timeout SECONDS` | Timeout per API request (default 10) |

**Exit codes:** `0` = no password found in a breach · `1` = at least one password pwned · `2` = usage or input error · `3` = API error.

```bash
# e.g. in a script: refuse a new password if it has been leaked
if ! pwcheck -f - --no-strength <<< "$NEW_PASSWORD" > /dev/null; then
  echo "Please choose a different password."
fi
```

## Strength estimate

The estimate is a deliberately simple, explainable heuristic ([`strength.py`](src/pwcheck/strength.py)):

1. **Character pool**: lower case (26), upper case (26), digits (10), symbols (33), other Unicode (+100).
2. **Pattern discount**: runs (`aaa`) and sequences (`abc`, `321`, `qwerty`, also QWERTZ) only count as one character.
3. **Entropy estimate** = effective length × log₂(pool size).
4. **Score**: `<28` very weak · `<36` weak · `<60` fair · `<80` strong · `≥80` very strong bits. Passwords under 8 characters are capped at *weak*.

Entropy formulas over-rate dictionary-based passwords such as `Password1!`. That is exactly what the breach check covers, so **a pwned password is always rated *very weak***. For a much more thorough estimator, see [zxcvbn](https://github.com/dropbox/zxcvbn).

## Privacy & security

- The password and its full hash **never leave your machine**. Only the 5-character prefix is sent.
- Passwords are **never logged, printed or stored**. Output and JSON contain only line numbers, counts and ratings, and the tests check this.
- Passwords are **not accepted as arguments**, because those end up in the shell history and the process list.
- Error messages never include request URLs.
- The on-disk cache is **opt-in**. It stores only API responses (`<PREFIX>.txt`), never passwords or full hashes. The file names do reveal which prefixes you looked up, which is why it's off by default.
- SHA-1 is used only because the HIBP dataset is indexed by SHA-1. It is not used to protect anything here.

## Development

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

ruff check . && ruff format --check .   # lint + formatting
mypy                                    # strict type checking
pytest --cov=pwcheck                    # tests (HTTP mocked with `responses`)
```

```text
src/pwcheck/
├── cli.py        # argument parsing, input handling, exit codes
├── hibp.py       # API client: hashing, range query, padding, retries
├── cache.py      # optional on-disk cache for range responses
├── strength.py   # offline strength estimate
└── report.py     # combines both checks, renders text/JSON
tests/            # pytest suite, no real network access
```

CI ([GitHub Actions](.github/workflows/ci.yml)) runs Ruff, mypy and the tests on Python 3.10–3.13 (Ubuntu) and 3.12 (Windows) for every push and pull request.

## Credits & disclaimer

Password data: [Have I Been Pwned](https://haveibeenpwned.com/) by Troy Hunt ([API docs](https://haveibeenpwned.com/API/v3#PwnedPasswords)). This project is not affiliated with Have I Been Pwned.

This tool is meant for checking **your own** passwords and for learning purposes. Use at your own risk.

## License

[MIT](LICENSE)
