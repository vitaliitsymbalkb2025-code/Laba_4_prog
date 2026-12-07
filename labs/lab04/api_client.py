"""Клієнт NVD CVE API 2.0: заголовки запиту та один GET-запит."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY_ENV = "NVD_API_KEY"
# (час встановлення з'єднання, час очікування між порціями даних), секунди.
REQUEST_TIMEOUT = (3.05, 10)
EXPECTED_STATUS = 200


class UnexpectedStatusError(Exception):
    """Сервер повернув статус без помилки, але не очікуваний 200.

    Наприклад, перенаправлення 3xx (перенаправлення вимкнено) або 204.
    """

    def __init__(self, status_code: int) -> None:
        """Зберегти отриманий код статусу."""
        super().__init__(f"Неочікуваний HTTP-статус {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Сформувати заголовки запиту до NVD.

    Ключ читається зі змінної середовища ``NVD_API_KEY`` під час виклику.
    Відсутнє, порожнє або пробільне значення означає запит без ключа;
    непорожнє значення очищується від крайніх пробілів і передається
    у заголовку ``apiKey`` (не в URL і не за схемою Bearer).
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv(API_KEY_ENV)
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит до NVD за ідентифікатором CVE.

    Повертає декодований JSON без семантичної перевірки.

    Raises:
        requests.exceptions.Timeout: перевищено таймаут з'єднання чи читання.
        requests.exceptions.ConnectionError: не вдалося з'єднатися.
        requests.exceptions.HTTPError: статус 4xx або 5xx.
        UnexpectedStatusError: інший статус, ніж 200 (зокрема 3xx).
        requests.exceptions.JSONDecodeError: тіло відповіді не є JSON.

    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != EXPECTED_STATUS:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
