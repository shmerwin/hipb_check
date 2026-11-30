import io
import json
from pathlib import Path

import pytest
import responses

from pwcheck import cli
from tests.helpers import (
    OTHER_PASSWORD,
    OTHER_URL,
    PASSWORD,
    RANGE_URL,
    SUFFIX,
    UMLAUT_PASSWORD,
    UMLAUT_SUFFIX,
    UMLAUT_URL,
)


@pytest.fixture
def prompt(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Answers for getpass(); a list so tests can set the value."""
    answers = [PASSWORD]
    monkeypatch.setattr("getpass.getpass", lambda _prompt: answers[0])
    return answers


def fake_stdin(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    stream = io.TextIOWrapper(io.BytesIO(text.encode("utf-8")), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", stream)


# --- interactive mode -------------------------------------------------------


@responses.activate
def test_prompt_pwned_exits_1(prompt: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3196")

    assert cli.main([]) == cli.EXIT_PWNED

    out = capsys.readouterr().out
    assert "PWNED: seen 3,196 times" in out
    assert "very weak" in out
    assert PASSWORD not in out


@responses.activate
def test_prompt_not_found_exits_0(prompt: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    prompt[0] = OTHER_PASSWORD
    responses.get(OTHER_URL, body="")

    assert cli.main([]) == cli.EXIT_OK
    assert "OK: not found" in capsys.readouterr().out


def test_empty_prompt_is_a_usage_error(prompt: list[str]) -> None:
    prompt[0] = ""
    assert cli.main([]) == cli.EXIT_USAGE


# --- batch mode -------------------------------------------------------------


@responses.activate
def test_batch_from_file_as_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3196")
    responses.get(OTHER_URL, body="")
    wordlist = tmp_path / "passwords.txt"
    wordlist.write_text(f"{PASSWORD}\n\n{OTHER_PASSWORD}\n{PASSWORD}\n", encoding="utf-8")

    assert cli.main(["--file", str(wordlist), "--json"]) == cli.EXIT_PWNED

    out = capsys.readouterr().out
    data = json.loads(out)
    assert [r["line"] for r in data["results"]] == [1, 3, 4]  # empty line 2 skipped
    assert [r["pwned"] for r in data["results"]] == [True, False, True]
    assert data["summary"] == {"checked": 3, "pwned": 2}
    assert PASSWORD not in out
    assert OTHER_PASSWORD not in out
    assert len(responses.calls) == 2  # duplicate prefix served from memory


@responses.activate
def test_batch_from_stdin_keeps_spaces_and_decodes_utf8(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    responses.get(UMLAUT_URL, body=f"{UMLAUT_SUFFIX}:7")
    responses.get(OTHER_URL, body="")
    fake_stdin(monkeypatch, f"{UMLAUT_PASSWORD}\r\n{OTHER_PASSWORD}\n")

    assert cli.main(["-f", "-", "--no-strength"]) == cli.EXIT_PWNED

    assert capsys.readouterr().out.splitlines() == [
        "line 1: PWNED: seen 7 times in known data breaches",
        "line 2: OK: not found in the Pwned Passwords database",
        "Checked 2 password(s), 1 pwned.",
    ]


def test_missing_file_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--file", str(tmp_path / "nope.txt")]) == cli.EXIT_USAGE
    assert "cannot read" in capsys.readouterr().err


def test_empty_input_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_stdin(monkeypatch, "\n\n")
    assert cli.main(["--file", "-"]) == cli.EXIT_USAGE


def test_non_utf8_file_is_a_usage_error(tmp_path: Path) -> None:
    wordlist = tmp_path / "latin1.txt"
    wordlist.write_bytes("Passwört\n".encode("latin-1"))
    assert cli.main(["--file", str(wordlist)]) == cli.EXIT_USAGE


# --- options and errors -----------------------------------------------------


@responses.activate
def test_api_error_exits_3(prompt: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    responses.get(RANGE_URL, status=400)

    assert cli.main([]) == cli.EXIT_API_ERROR
    assert "HTTP 400" in capsys.readouterr().err


@responses.activate
def test_no_padding_flag(prompt: list[str]) -> None:
    responses.get(RANGE_URL, body="")
    cli.main(["--no-padding"])
    assert "Add-Padding" not in responses.calls[0].request.headers


@responses.activate
def test_cache_dir_flag_writes_only_api_responses(prompt: list[str], tmp_path: Path) -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3196")

    cli.main(["--cache-dir", str(tmp_path)])
    cli.main(["--cache-dir", str(tmp_path)])

    assert len(responses.calls) == 1
    [cached] = list(tmp_path.iterdir())
    assert cached.name == "87457.txt"
    assert PASSWORD not in cached.read_text(encoding="utf-8")


def test_password_cannot_be_passed_as_argument(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main([PASSWORD])
    assert excinfo.value.code == cli.EXIT_USAGE


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert capsys.readouterr().out.startswith("pwcheck ")
