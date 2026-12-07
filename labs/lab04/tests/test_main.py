"""Тести командного інтерфейсу: локальний режим, мережевий режим і помилки."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE = "CVE-2099-10001"
FAKE_KEY = "test-key-00000000-not-real"

EXPECTED_SAMPLE_REPORT = {
    "cve_id": CVE,
    "variant": 9,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    "observed": "NETWORK",
    "decision": "other",
}


@pytest.fixture
def forbid_fetch(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Підмінити fetch_response двійником, який не має викликатися."""
    fake_fetch = Mock(side_effect=AssertionError("мережевий запит заборонено"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    return fake_fetch


def write_json(tmp_path: Path, data: Any, name: str = "response.json") -> Path:
    """Записати JSON у тимчасовий файл і повернути шлях."""
    path = tmp_path / name
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


# --- Локальний режим -----------------------------------------------------------


def test_local_sample_prints_report_without_network(
    sample_path: Path, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """--input формує звіт варіанта 9, код 0, без звернення до мережі."""
    exit_code = main.main(["--cve", CVE, "--input", str(sample_path)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out) == EXPECTED_SAMPLE_REPORT
    assert captured.err == ""
    forbid_fetch.assert_not_called()


def test_local_boundary_score_gives_review(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    forbid_fetch: Mock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Копія синтетичної відповіді з AV=LOCAL і оцінкою 5.0 дає review."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cvss_data = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss_data["attackVector"] = "LOCAL"
    cvss_data["baseScore"] = 5.0
    path = write_json(tmp_path, sample_payload)

    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "review"
    assert report["observed"] == "LOCAL"
    assert report["score"] == 5.0


def test_output_keeps_non_ascii_text(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    forbid_fetch: Mock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Звіт виводиться з ensure_ascii=False: кирилиця не екранується."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["descriptions"] = [{"lang": "en", "value": "Опис — тест"}]
    path = write_json(tmp_path, sample_payload)

    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    out = capsys.readouterr().out
    assert "Опис — тест" in out
    assert "\\u" not in out


def test_local_not_found_exits_with_zero(
    tmp_path: Path, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Порожній результат пошуку — звіт not_found і код 0."""
    path = write_json(tmp_path, {"totalResults": 0, "vulnerabilities": []})

    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "not_found"
    assert report["score"] is None


def test_missing_file_reports_error(
    tmp_path: Path, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Відсутній файл — код 1, повідомлення у stderr, порожній stdout."""
    path = tmp_path / "missing.json"

    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "не знайдено" in captured.err
    assert "Traceback" not in captured.err
    forbid_fetch.assert_not_called()


@pytest.mark.parametrize("content", ["{", "", "{'vulnerabilities': []}", "[1,]"])
def test_invalid_json_file_reports_error(
    tmp_path: Path,
    forbid_fetch: Mock,
    capsys: pytest.CaptureFixture[str],
    content: str,
) -> None:
    """Некоректний JSON у файлі — код 1 і повідомлення у stderr."""
    path = tmp_path / "broken.json"
    path.write_text(content, encoding="utf-8")

    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "некоректний JSON" in captured.err


def test_non_utf8_file_reports_error(
    tmp_path: Path, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Файл не в UTF-8 — код 1 і зрозуміле повідомлення."""
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"опис": 1}'.encode("cp1251"))

    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "UTF-8" in capsys.readouterr().err


def test_directory_instead_of_file_reports_error(
    tmp_path: Path, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Каталог замість файла — помилка читання, код 1."""
    assert main.main(["--cve", CVE, "--input", str(tmp_path)]) == 1
    assert "файл" in capsys.readouterr().err


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {"vulnerabilities": {}},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-99999"}}]},
    ],
)
def test_invalid_structure_reports_error(
    tmp_path: Path,
    forbid_fetch: Mock,
    capsys: pytest.CaptureFixture[str],
    data: Any,
) -> None:
    """Коректний JSON неправильної структури — код 1, повідомлення у stderr."""
    path = write_json(tmp_path, data)

    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "некоректні дані" in captured.err


def test_invalid_variant_field_in_file_reports_error(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    forbid_fetch: Mock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Недопустиме значення attackVector у файлі — код 1."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["attackVector"] = "REMOTE"
    path = write_json(tmp_path, sample_payload)

    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "attackVector" in capsys.readouterr().err


# --- Аргументи командного рядка ------------------------------------------------


@pytest.mark.parametrize(
    "cve_id",
    [
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-123",
        "CVE-2021-44228x",
        " CVE-2021-44228",
        "CVE-2021-44228\n",
        "CVE_2021_44228",
        "CVE-２０２１-44228",
        "",
    ],
)
def test_invalid_cve_id_exits_with_2(
    cve_id: str, forbid_fetch: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ідентифікатор без повного збігу з шаблоном — SystemExit(2)."""
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--cve", cve_id])
    assert exc_info.value.code == 2
    assert "некоректний ідентифікатор" in capsys.readouterr().err
    forbid_fetch.assert_not_called()


@pytest.mark.parametrize(
    "cve_id", ["CVE-2021-44228", "CVE-1999-0001", "CVE-2099-1234567"]
)
def test_valid_cve_id_is_accepted(cve_id: str) -> None:
    """Рік не перевіряється; номер має щонайменше 4 цифри."""
    assert main.cve_id_type(cve_id) == cve_id


@pytest.mark.parametrize("argv", [[], ["--input", "x.json"], ["--cve"]])
def test_missing_cve_argument_exits_with_2(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Без --cve або його значення argparse завершує роботу з кодом 2."""
    with pytest.raises(SystemExit) as exc_info:
        main.main(argv)
    assert exc_info.value.code == 2
    assert capsys.readouterr().err != ""


@pytest.mark.parametrize("variant", [0, 16, -1, True, False, 9.0, "9", None])
def test_invalid_variant_number_exits_with_2(
    monkeypatch: pytest.MonkeyPatch,
    sample_path: Path,
    capsys: pytest.CaptureFixture[str],
    variant: Any,
) -> None:
    """Номер варіанта поза 1–15, bool чи не int — код 2 без звіту."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)

    assert main.main(["--cve", CVE, "--input", str(sample_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err


def test_other_variant_number_changes_rule(
    monkeypatch: pytest.MonkeyPatch,
    sample_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Підміна імпортованого номера на 1 дає правило NETWORK і review."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)

    assert main.main(["--cve", CVE, "--input", str(sample_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["variant"] == 1
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }
    assert report["decision"] == "review"


# --- Мережевий режим -------------------------------------------------------------


def test_network_mode_uses_fetch_response(
    monkeypatch: pytest.MonkeyPatch,
    sample_payload: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Без --input main викликає fetch_response із запитаним CVE."""
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)

    assert main.main(["--cve", CVE]) == 0
    fake_fetch.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out) == EXPECTED_SAMPLE_REPORT


def test_network_mode_through_real_client(
    monkeypatch: pytest.MonkeyPatch,
    sample_payload: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Повний ланцюжок: справжній fetch_response, підмінено лише requests.get."""
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = sample_payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert main.main(["--cve", CVE]) == 0
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE},
        headers={"Accept": "application/json", "apiKey": FAKE_KEY},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    captured = capsys.readouterr()
    assert json.loads(captured.out)["decision"] == "other"
    assert FAKE_KEY not in captured.out + captured.err


def _http_error(status_code: int) -> requests.exceptions.HTTPError:
    """Створити HTTPError із відповіддю вказаного статусу."""
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    return requests.exceptions.HTTPError(
        f"{status_code} Client Error: secret-body apiKey={FAKE_KEY}",
        response=response,
    )


@pytest.mark.parametrize(
    "error, message",
    [
        (requests.exceptions.ConnectTimeout(f"detail {FAKE_KEY}"), "час очікування"),
        (requests.exceptions.ReadTimeout(f"detail {FAKE_KEY}"), "час очікування"),
        (requests.exceptions.ConnectionError(f"detail {FAKE_KEY}"), "з'єднатися"),
        (_http_error(404), "статусом 404"),
        (_http_error(503), "статусом 503"),
        (api_client.UnexpectedStatusError(302), "статус 302"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
        (requests.exceptions.TooManyRedirects(f"detail {FAKE_KEY}"), "запит"),
    ],
)
def test_network_errors_are_reported(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    message: str,
) -> None:
    """Мережеві та HTTP-помилки — код 1, власне повідомлення без деталей."""
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))

    assert main.main(["--cve", CVE]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err
    assert FAKE_KEY not in captured.err
    assert "secret-body" not in captured.err
    assert "Traceback" not in captured.err


def test_http_404_is_not_reported_as_not_found(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """HTTP 404 — помилка (код 1), а не звіт not_found."""
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=_http_error(404))
    )

    assert main.main(["--cve", CVE]) == 1
    assert "not_found" not in capsys.readouterr().out
