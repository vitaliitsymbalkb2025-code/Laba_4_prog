"""Консольна утиліта ЛР №4: звіт про CVE за даними NVD або локального файла.

Приклади запуску з кореня репозиторію::

    python -m labs.lab04.main --cve CVE-2099-10001 --input nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

(у першій команді вкажіть шлях labs/lab04/data/nvd_sample.json).
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def cve_id_type(value: str) -> str:
    """Перевірити повний збіг ідентифікатора з ``CVE-[0-9]{4}-[0-9]{4,}``."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            f"некоректний ідентифікатор {value!r}; очікується формат CVE-РРРР-NNNN"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створити розбирач аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Звіт про вразливість за записом NVD CVE API 2.0.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=cve_id_type,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="шлях до локальної відповіді NVD (UTF-8 JSON); без мережевих запитів",
    )
    return parser


def load_response(path: Path) -> Any:
    """Прочитати локальну відповідь NVD із JSON-файла в кодуванні UTF-8.

    Raises:
        OSError: файл відсутній або недоступний.
        UnicodeDecodeError: файл не в кодуванні UTF-8.
        json.JSONDecodeError: вміст не є коректним JSON.

    """
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def _error(message: str) -> None:
    """Вивести повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


class SourceError(Exception):
    """Не вдалося отримати або прочитати відповідь; містить текст для stderr."""


def _obtain_payload(args: argparse.Namespace) -> Any:
    """Отримати відповідь із файла або NVD.

    Raises:
        SourceError: зрозуміле повідомлення про помилку отримання чи читання.

    """
    if args.input is not None:
        try:
            return load_response(args.input)
        except FileNotFoundError:
            raise SourceError(f"файл {args.input} не знайдено") from None
        except UnicodeDecodeError:
            raise SourceError(
                f"файл {args.input} не є текстом у кодуванні UTF-8"
            ) from None
        except json.JSONDecodeError as exc:
            raise SourceError(
                f"файл {args.input} містить некоректний JSON "
                f"(рядок {exc.lineno}, позиція {exc.colno})"
            ) from None
        except OSError:
            raise SourceError(f"не вдалося прочитати файл {args.input}") from None

    try:
        return api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        raise SourceError("перевищено час очікування відповіді NVD") from None
    except requests.exceptions.ConnectionError:
        raise SourceError("не вдалося з'єднатися з NVD; перевірте мережу") from None
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        raise SourceError(f"NVD повернув HTTP-помилку зі статусом {status}") from None
    except api_client.UnexpectedStatusError as exc:
        raise SourceError(
            f"NVD повернув неочікуваний статус {exc.status_code} замість 200"
        ) from None
    except requests.exceptions.JSONDecodeError:
        raise SourceError("відповідь NVD не є коректним JSON") from None
    except requests.exceptions.RequestException:
        raise SourceError("не вдалося виконати запит до NVD") from None


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту й повернути код завершення.

    0 — звіт сформовано (зокрема ``not_found`` чи ``insufficient_data``);
    1 — помилка отримання, читання або перевірки даних;
    2 — неправильні аргументи (через ``SystemExit(2)`` argparse) або номер
    варіанта.
    """
    variant = VARIANT_NUMBER
    if not analysis.is_valid_variant(variant):
        _error("shared.student.VARIANT_NUMBER має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR

    args = build_parser().parse_args(argv)

    try:
        payload = _obtain_payload(args)
    except SourceError as exc:
        _error(str(exc))
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        _error(f"некоректні дані відповіді NVD: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    # Консоль Windows може мати кодування cp1251/cp866; JSON і повідомлення
    # виводяться в UTF-8, щоб не залежати від кодової сторінки.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
