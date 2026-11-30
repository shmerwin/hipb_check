import pytest
import responses

from pwcheck import cli
from tests.helpers import PASSWORD, RANGE_URL, SUFFIX


@pytest.fixture(autouse=True)
def fake_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt: PASSWORD)


@responses.activate
def test_main_reports_pwned_password(capsys: pytest.CaptureFixture[str]) -> None:
    responses.get(RANGE_URL, body=f"{SUFFIX}:3")

    cli.main()

    out = capsys.readouterr().out
    assert "3 times" in out
    assert PASSWORD not in out


@responses.activate
def test_main_reports_api_error_with_exit_code_3(capsys: pytest.CaptureFixture[str]) -> None:
    responses.get(RANGE_URL, status=400)

    with pytest.raises(SystemExit) as excinfo:
        cli.main()

    assert excinfo.value.code == 3
    assert "HTTP 400" in capsys.readouterr().err
