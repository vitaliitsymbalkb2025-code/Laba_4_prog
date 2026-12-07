"""Перевірка відповіді NVD, вибір оцінки CVSS v3.1 і правило варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів
і змінних середовища, не виконують HTTP-запитів, нічого не друкують і не
змінюють отриманий ``payload``. Порушення контракту даних — ``ValueError``.
"""

import copy
import math
from typing import Any, NamedTuple


class VariantRule(NamedTuple):
    """Правило варіанта: ``score >= threshold`` і ``cvssData[field] == expected``."""

    threshold: float
    field: str
    expected: str


VARIANT_RULES: dict[int, VariantRule] = {
    1: VariantRule(7.0, "attackVector", "NETWORK"),
    2: VariantRule(8.0, "attackComplexity", "LOW"),
    3: VariantRule(7.0, "privilegesRequired", "NONE"),
    4: VariantRule(8.0, "userInteraction", "NONE"),
    5: VariantRule(7.0, "confidentialityImpact", "HIGH"),
    6: VariantRule(7.0, "integrityImpact", "HIGH"),
    7: VariantRule(7.0, "availabilityImpact", "HIGH"),
    8: VariantRule(9.0, "scope", "CHANGED"),
    9: VariantRule(5.0, "attackVector", "LOCAL"),
    10: VariantRule(6.0, "privilegesRequired", "LOW"),
    11: VariantRule(6.0, "userInteraction", "REQUIRED"),
    12: VariantRule(6.0, "confidentialityImpact", "LOW"),
    13: VariantRule(6.0, "integrityImpact", "LOW"),
    14: VariantRule(6.0, "availabilityImpact", "LOW"),
    15: VariantRule(8.0, "attackComplexity", "HIGH"),
}

# Допустимі значення полів cvssData (CVSS v3.1), які використовують варіанти.
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

STATUS_REJECTED = "Rejected"
SUPPORTED_CVSS_VERSION = "3.1"
SCORE_MIN = 0.0
SCORE_MAX = 10.0

NOT_FOUND = "not_found"
REJECTED = "rejected"
INSUFFICIENT_DATA = "insufficient_data"
REVIEW = "review"
OTHER = "other"

_MISSING = object()


def is_valid_variant(variant: object) -> bool:
    """Перевірити, що номер варіанта — ціле число від 1 до 15, не ``bool``."""
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and variant in VARIANT_RULES
    )


def _optional_text(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повернути ``None`` для відсутнього поля або непорожній рядок для наявного."""
    value = container.get(key, _MISSING)
    if value is _MISSING:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _is_valid_score(value: object) -> bool:
    """Перевірити, що оцінка — скінченне число 0–10 (не ``bool`` і не рядок)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and SCORE_MIN <= value <= SCORE_MAX


def _select_description(cve: dict[str, Any]) -> str | None:
    """Вибрати перший непорожній англійський опис або ``None``."""
    descriptions = cve.get("descriptions", _MISSING)
    if descriptions is _MISSING:
        return None
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions має бути списком")
    selected = None
    for index, item in enumerate(descriptions):
        if not isinstance(item, dict):
            raise ValueError(f"cve.descriptions[{index}] має бути об'єктом")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError(
                f"cve.descriptions[{index}] має містити рядки lang і value"
            )
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати оцінку CVSS v3.1: перший ``Primary`` або перший елемент.

    Повертає ``None``, якщо оцінки v3.1 немає (відсутні ``metrics``,
    ``cvssMetricV31`` або список порожній).
    """
    metrics = cve.get("metrics", _MISSING)
    if metrics is _MISSING:
        return None
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics має бути об'єктом")
    metric_list = metrics.get("cvssMetricV31", _MISSING)
    if metric_list is _MISSING:
        return None
    if not isinstance(metric_list, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not metric_list:
        return None
    for index, item in enumerate(metric_list):
        if not isinstance(item, dict):
            raise ValueError(f"cvssMetricV31[{index}] має бути об'єктом")
    for item in metric_list:
        if item.get("type") == "Primary":
            return item
    return metric_list[0]


def _parse_metric(metric: dict[str, Any]) -> dict[str, Any]:
    """Перевірити вибрану оцінку й повернути поля для звіту та правила."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssMetricV31.cvssData має бути об'єктом")
    score = cvss_data.get("baseScore", _MISSING)
    if score is _MISSING:
        raise ValueError("cvssData.baseScore відсутній у наявній оцінці")
    if not _is_valid_score(score):
        raise ValueError("cvssData.baseScore має бути скінченним числом від 0 до 10")
    version = _optional_text(cvss_data, "version", "cvssData")
    if version is not None and version != SUPPORTED_CVSS_VERSION:
        raise ValueError(f"cvssData.version має дорівнювати {SUPPORTED_CVSS_VERSION!r}")
    return {
        "score": score,
        "source": _optional_text(metric, "source", "cvssMetricV31"),
        "version": version,
        "vector": _optional_text(cvss_data, "vectorString", "cvssData"),
        "data": copy.deepcopy(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або ``None``.

    ``None`` означає, що пошук повернув порожній список ``vulnerabilities``.

    Формат внутрішнього запису::

        {
            "cve_id": str,               # cve.id, збігається із запитаним
            "vuln_status": str | None,   # vulnStatus або None, якщо відсутній
            "description": str | None,   # перший непорожній опис lang="en"
            "cvss": dict | None,         # вибрана оцінка CVSS v3.1 або None
        }

    ``cvss`` дорівнює ``None``, якщо оцінки v3.1 немає, а також для статусу
    ``Rejected`` чи відсутнього статусу (оцінки тоді не аналізуються).
    Інакше це словник::

        {
            "score": int | float,        # cvssData.baseScore, 0–10
            "source": str | None,        # source вибраної оцінки
            "version": str | None,       # cvssData.version ("3.1")
            "vector": str | None,        # cvssData.vectorString
            "data": dict,                # копія cvssData для правила варіанта
        }

    Raises:
        ValueError: відповідь не відповідає очікуваній структурі.

    """
    if not isinstance(payload, dict):
        raise ValueError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities", _MISSING)
    if vulnerabilities is _MISSING:
        raise ValueError("у відповіді немає поля vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("для одного ідентифікатора очікується не більше 1 запису")

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("vulnerabilities[0] має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_text(cve, "vulnStatus", "cve")
    description = _select_description(cve)

    cvss = None
    if status is not None and status != STATUS_REJECTED:
        metric = _select_metric(cve)
        if metric is not None:
            cvss = _parse_metric(metric)

    return {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": description,
        "cvss": cvss,
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта до запису та сформувати словник звіту.

    Стани ``decision`` перевіряються в порядку: ``not_found``, ``rejected``,
    ``insufficient_data``, ``review``, ``other``.

    Raises:
        ValueError: неправильний номер варіанта, запис іншого CVE або
            наявне поле варіанта має ``null`` чи недопустиме значення.

    """
    if not is_valid_variant(variant):
        raise ValueError("номер варіанта має бути цілим числом від 1 до 15")
    rule = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": rule.threshold,
            "field": rule.field,
            "expected": rule.expected,
        },
        "observed": None,
        "decision": NOT_FOUND,
    }
    if record is None:
        return report
    if record.get("cve_id") != cve_id:
        raise ValueError("запис належить іншому ідентифікатору CVE")

    status = record["vuln_status"]
    report["description"] = record["description"]
    report["vuln_status"] = status
    if status == STATUS_REJECTED:
        report["decision"] = REJECTED
        return report

    cvss = record["cvss"]
    if status is None or cvss is None:
        report["decision"] = INSUFFICIENT_DATA
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]

    observed = cvss["data"].get(rule.field, _MISSING)
    if observed is _MISSING:
        report["decision"] = INSUFFICIENT_DATA
        return report
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[rule.field]:
        raise ValueError(f"cvssData.{rule.field} має недопустиме значення")

    report["observed"] = observed
    matches = cvss["score"] >= rule.threshold and observed == rule.expected
    report["decision"] = REVIEW if matches else OTHER
    return report
