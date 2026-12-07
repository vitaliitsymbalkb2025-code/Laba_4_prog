"""Тести HTTP-клієнта NVD з підміною requests.get."""

from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE = "CVE-2099-10001"
FAKE_KEY = "test-key-00000000-not-real"


def make_response(status_code: int = 200, payload: Any = None) -> Mock:
    """Створити двійник requests.Response з указаним статусом і JSON."""
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def install_get(monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> Mock:
    """Підмінити requests.get у модулі api_client та повернути двійник."""
    fake_get = Mock(**kwargs)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


# --- build_headers -------------------------------------------------------------


def test_headers_without_key() -> None:
    """Без змінної NVD_API_KEY передається лише Accept."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_empty_or_blank_key_is_ignored(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """Порожній або пробільний ключ означає запит без ключа."""
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_key_is_stripped_and_sent_in_api_key_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Вигаданий ключ очищується від пробілів і передається в apiKey."""
    monkeypatch.setenv("NVD_API_KEY", f"  {FAKE_KEY}  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": FAKE_KEY,
    }


def test_key_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ключ читається під час виклику, а не під час імпорту модуля."""
    assert "apiKey" not in api_client.build_headers()
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    assert api_client.build_headers()["apiKey"] == FAKE_KEY
    monkeypatch.delenv("NVD_API_KEY")
    assert "apiKey" not in api_client.build_headers()


# --- fetch_response: успішний запит --------------------------------------------


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Один GET з cveId у params, таймаутом і без перенаправлень."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(200, payload)
    fake_get = install_get(monkeypatch, return_value=response)

    assert api_client.fetch_response(CVE) == payload
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()
    response.json.assert_called_once_with()


def test_fetch_sends_key_only_in_header(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ключ передається в заголовку apiKey і не потрапляє до URL чи params."""
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    fake_get = install_get(monkeypatch, return_value=make_response(200, {}))

    api_client.fetch_response(CVE)

    args, kwargs = fake_get.call_args
    assert kwargs["headers"] == {"Accept": "application/json", "apiKey": FAKE_KEY}
    assert kwargs["params"] == {"cveId": CVE}
    assert FAKE_KEY not in args[0]
    assert "Authorization" not in kwargs["headers"]


# --- fetch_response: помилки ---------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectTimeout("connect timeout"),
        requests.exceptions.ReadTimeout("read timeout"),
        requests.exceptions.ConnectionError("connection refused"),
    ],
)
def test_network_errors_propagate(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Помилки з'єднання й таймауту передаються викликачу без змін."""
    fake_get = install_get(monkeypatch, side_effect=error)
    with pytest.raises(type(error)):
        api_client.fetch_response(CVE)
    fake_get.assert_called_once()
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)


@pytest.mark.parametrize("status_code", [403, 404, 429, 500, 503])
def test_http_error_is_raised_by_raise_for_status(
    monkeypatch: pytest.MonkeyPatch, status_code: int
) -> None:
    """HTTP-помилка піднімається raise_for_status; JSON не декодується."""
    response = make_response(status_code)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        f"{status_code} Error", response=response
    )
    install_get(monkeypatch, return_value=response)

    with pytest.raises(requests.exceptions.HTTPError) as exc_info:
        api_client.fetch_response(CVE)
    assert exc_info.value.response.status_code == status_code
    response.json.assert_not_called()


@pytest.mark.parametrize("status_code", [201, 204, 301, 302, 304])
def test_unexpected_status_is_rejected(
    monkeypatch: pytest.MonkeyPatch, status_code: int
) -> None:
    """Статус без помилки, але не 200 (зокрема перенаправлення), не приймається."""
    response = make_response(status_code, {"vulnerabilities": []})
    install_get(monkeypatch, return_value=response)

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response(CVE)
    assert exc_info.value.status_code == status_code
    response.json.assert_not_called()


def test_invalid_json_body_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Тіло, яке не декодується як JSON, спричиняє JSONDecodeError."""
    response = make_response(200)
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_get(monkeypatch, return_value=response)

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE)


def test_real_network_is_blocked() -> None:
    """Автоматична фікстура забороняє справжні запити Requests."""
    with pytest.raises(AttributeError):
        api_client.fetch_response(CVE)
