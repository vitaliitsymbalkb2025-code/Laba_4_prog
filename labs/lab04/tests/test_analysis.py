"""Модульні тести перевірки відповіді та правила варіанта 9."""

import copy
import math
from typing import Any

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"
VARIANT = 9
RULE_9 = {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"}
LOCAL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"

_ABSENT = object()


def make_metric(
    score: Any = 7.8,
    attack_vector: Any = "LOCAL",
    metric_type: Any = "Primary",
    source: Any = "nvd@nist.gov",
    version: Any = "3.1",
    vector: Any = LOCAL_VECTOR,
) -> dict[str, Any]:
    """Створити новий елемент cvssMetricV31; ``_ABSENT`` вилучає поле."""
    cvss_data = {
        "version": version,
        "vectorString": vector,
        "baseScore": score,
        "baseSeverity": "HIGH",
        "attackVector": attack_vector,
        "attackComplexity": "LOW",
        "privilegesRequired": "LOW",
        "userInteraction": "NONE",
        "scope": "UNCHANGED",
        "confidentialityImpact": "HIGH",
        "integrityImpact": "HIGH",
        "availabilityImpact": "HIGH",
    }
    metric = {"source": source, "type": metric_type, "cvssData": cvss_data}
    for container in (cvss_data, metric):
        for key in [k for k, v in container.items() if v is _ABSENT]:
            del container[key]
    return metric


def make_payload(
    metrics_v31: Any = _ABSENT,
    status: Any = "Analyzed",
    descriptions: Any = _ABSENT,
    metrics: Any = _ABSENT,
    cve_id: str = CVE,
) -> dict[str, Any]:
    """Створити нову відповідь NVD з одним записом.

    За замовчуванням містить одну оцінку Primary 7.8 з AV=LOCAL.
    """
    if metrics_v31 is _ABSENT:
        metrics_v31 = [make_metric()]
    if descriptions is _ABSENT:
        descriptions = [{"lang": "en", "value": "Local privilege escalation."}]
    cve: dict[str, Any] = {"id": cve_id, "vulnStatus": status}
    if status is _ABSENT:
        del cve["vulnStatus"]
    if descriptions is not None:
        cve["descriptions"] = descriptions
    if metrics is _ABSENT:
        cve["metrics"] = {"cvssMetricV31": metrics_v31}
    elif metrics is not None:
        cve["metrics"] = metrics
    return {"startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": cve}]}


def decide(payload: dict[str, Any], variant: int = VARIANT) -> str:
    """Повернути decision для відповіді за вказаним варіантом."""
    record = extract_record(payload, CVE)
    return build_report(record, CVE, variant)["decision"]


# --- Синтетичний файл -------------------------------------------------------


def test_sample_report_for_variant_9(sample_payload: dict[str, Any]) -> None:
    """Синтетичний запис (AV:N, 9.8) дає other для варіанта 9."""
    record = extract_record(sample_payload, CVE)
    assert build_report(record, CVE, VARIANT) == {
        "cve_id": CVE,
        "variant": 9,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": RULE_9,
        "observed": "NETWORK",
        "decision": "other",
    }


@pytest.mark.parametrize(
    "variant, expected",
    [(n, "review") for n in range(1, 8)] + [(n, "other") for n in range(8, 16)],
)
def test_sample_decision_for_all_variants(
    sample_payload: dict[str, Any], variant: int, expected: str
) -> None:
    """Синтетичний файл: review для варіантів 1–7, other для 8–15."""
    assert decide(sample_payload, variant) == expected


def test_extract_record_does_not_modify_payload(
    sample_payload: dict[str, Any],
) -> None:
    """Перевірка та побудова звіту не змінюють отриманий payload."""
    original = copy.deepcopy(sample_payload)
    record = extract_record(sample_payload, CVE)
    record["cvss"]["data"]["attackVector"] = "LOCAL"
    build_report(record, CVE, VARIANT)
    assert sample_payload == original


# --- Межа порога та ознака варіанта ------------------------------------------


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "other"),
        (4.9, "other"),
        (4.99, "other"),
        (5.0, "review"),
        (5, "review"),
        (5.1, "review"),
        (10, "review"),
    ],
)
def test_threshold_boundary_with_local_vector(score: float, expected: str) -> None:
    """Оцінка нижче, на порозі 5.0 і вище порога за AV=LOCAL."""
    payload = make_payload([make_metric(score=score, attack_vector="LOCAL")])
    assert decide(payload) == expected


@pytest.mark.parametrize("attack_vector", ["NETWORK", "ADJACENT_NETWORK", "PHYSICAL"])
def test_other_vector_with_high_score_is_other(attack_vector: str) -> None:
    """Невідповідна ознака за високої оцінки 10.0 дає other."""
    payload = make_payload([make_metric(score=10.0, attack_vector=attack_vector)])
    assert decide(payload) == "other"


def test_review_report_contains_selected_metric() -> None:
    """Звіт review містить оцінку, джерело, вектор і observed вибраної оцінки."""
    payload = make_payload([make_metric(score=5.0, source="cna@example.org")])
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report == {
        "cve_id": CVE,
        "variant": 9,
        "description": "Local privilege escalation.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 5.0,
        "score_source": "cna@example.org",
        "vector": LOCAL_VECTOR,
        "rule": RULE_9,
        "observed": "LOCAL",
        "decision": "review",
    }


# --- Стани not_found, rejected, insufficient_data ---------------------------


def test_empty_vulnerabilities_is_not_found() -> None:
    """Порожній список vulnerabilities — not_found, дані запису null."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = extract_record(payload, CVE)
    assert record is None
    assert build_report(record, CVE, VARIANT) == {
        "cve_id": CVE,
        "variant": 9,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE_9,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_matching_score() -> None:
    """Rejected дає rejected навіть за LOCAL і 9.9; оцінка не аналізується."""
    payload = make_payload(
        [make_metric(score=9.9)],
        status="Rejected",
        descriptions=[{"lang": "en", "value": "** REJECT ** Duplicate."}],
    )
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "** REJECT ** Duplicate."
    assert [report[k] for k in ("score", "cvss_version", "vector", "observed")] == [
        None,
        None,
        None,
        None,
    ]


def test_rejected_does_not_validate_metrics() -> None:
    """Для Rejected некоректні оцінки не перевіряються."""
    payload = make_payload(status="Rejected", metrics={"cvssMetricV31": None})
    assert decide(payload) == "rejected"


def test_missing_status_is_insufficient_data() -> None:
    """Відсутній vulnStatus — insufficient_data, опис збережено, оцінка null."""
    payload = make_payload([make_metric(score=9.0)], status=_ABSENT)
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Local privilege escalation."
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize(
    "metrics",
    [
        None,  # metrics відсутній
        {},  # cvssMetricV31 відсутній
        {"cvssMetricV31": []},  # порожній список
        {"cvssMetricV2": [{"cvssData": {"baseScore": 7.2}}]},  # лише інша версія
    ],
)
def test_missing_v31_score_is_insufficient_data(metrics: Any) -> None:
    """Відсутня оцінка v3.1 за статусу Analyzed — insufficient_data."""
    payload = make_payload(metrics=metrics)
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data() -> None:
    """Відсутнє attackVector — insufficient_data, оцінку збережено, observed null."""
    payload = make_payload([make_metric(score=8.0, attack_vector=_ABSENT)])
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 8.0
    assert report["observed"] is None


def test_field_of_other_variant_is_not_required() -> None:
    """Для варіанта 9 відсутність поля іншого варіанта (scope) не заважає."""
    metric = make_metric(score=6.0)
    del metric["cvssData"]["scope"]
    assert decide(make_payload([metric])) == "review"


# --- Помилкові значення поля варіанта ----------------------------------------


@pytest.mark.parametrize(
    "attack_vector", [None, "local", "Local", "NETWORKS", "", 1, True, ["LOCAL"]]
)
def test_invalid_variant_field_raises(attack_vector: Any) -> None:
    """null, неправильний регістр, тип чи значення attackVector — ValueError."""
    payload = make_payload([make_metric(attack_vector=attack_vector)])
    record = extract_record(payload, CVE)
    with pytest.raises(ValueError):
        build_report(record, CVE, VARIANT)


# --- Перевірка baseScore -------------------------------------------------------


@pytest.mark.parametrize(
    "score",
    ["9.8", True, False, None, math.nan, math.inf, -math.inf, -0.1, 10.1, [7.0]],
)
def test_invalid_base_score_raises(score: Any) -> None:
    """Рядок, bool, null, NaN, нескінченність і вихід за 0–10 — ValueError."""
    payload = make_payload([make_metric(score=score)])
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_missing_base_score_in_present_metric_raises() -> None:
    """Наявна оцінка без baseScore — помилка даних, а не нуль."""
    payload = make_payload([make_metric(score=_ABSENT)])
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


# --- Вибір оцінки ------------------------------------------------------------


def test_primary_has_priority_over_preceding_secondary() -> None:
    """Перша Primary має пріоритет над попередньою Secondary."""
    payload = make_payload(
        [
            make_metric(9.8, "NETWORK", "Secondary", "cna@example.org"),
            make_metric(6.1, "LOCAL", "Primary", "nvd@nist.gov"),
            make_metric(4.0, "NETWORK", "Primary", "other@example.org"),
        ]
    )
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["score"] == 6.1
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_first_metric_is_used_without_primary() -> None:
    """Без Primary використовується перша оцінка списку."""
    payload = make_payload(
        [
            make_metric(4.4, "LOCAL", "Secondary", "first@example.org"),
            make_metric(9.0, "LOCAL", "Secondary", "second@example.org"),
        ]
    )
    report = build_report(extract_record(payload, CVE), CVE, VARIANT)
    assert report["score"] == 4.4
    assert report["score_source"] == "first@example.org"
    assert report["decision"] == "other"


def test_score_and_field_are_not_mixed_between_sources() -> None:
    """Оцінка Primary і ознака Secondary не поєднуються: результат other."""
    payload = make_payload(
        [
            make_metric(3.3, "LOCAL", "Secondary", "cna@example.org"),
            make_metric(9.8, "NETWORK", "Primary", "nvd@nist.gov"),
        ]
    )
    assert decide(payload) == "other"


def test_invalid_secondary_metric_is_not_analyzed() -> None:
    """Невибрана оцінка з некоректним полем варіанта не аналізується."""
    payload = make_payload(
        [
            make_metric(score=5.0, attack_vector="Local", metric_type="Secondary"),
            make_metric(score=5.0, attack_vector="LOCAL", metric_type="Primary"),
        ]
    )
    assert decide(payload) == "review"


# --- Необов'язкові поля оцінки ------------------------------------------------


def test_missing_optional_metric_fields_become_null() -> None:
    """Відсутні source, version і vectorString записуються як null."""
    metric = make_metric(score=5.5, source=_ABSENT, version=_ABSENT, vector=_ABSENT)
    report = build_report(extract_record(make_payload([metric]), CVE), CVE, VARIANT)
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "overrides",
    [
        {"version": "3.0"},
        {"version": None},
        {"version": 3.1},
        {"vector": ""},
        {"vector": None},
        {"source": "   "},
        {"source": 42},
    ],
)
def test_invalid_present_optional_field_raises(overrides: dict[str, Any]) -> None:
    """Наявне некоректне поле не підмінюється відсутнім."""
    payload = make_payload([make_metric(**overrides)])
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


# --- Структура відповіді ------------------------------------------------------


@pytest.mark.parametrize(
    "metrics",
    [
        [],  # metrics не словник
        {"cvssMetricV31": None},
        {"cvssMetricV31": {"source": "nvd@nist.gov"}},
        {"cvssMetricV31": ["not a dict"]},
        {"cvssMetricV31": [{"type": "Primary"}]},  # немає cvssData
        {"cvssMetricV31": [{"type": "Primary", "cvssData": None}]},
    ],
)
def test_invalid_metrics_structure_raises(metrics: Any) -> None:
    """Значення null чи інший тип metrics, cvssMetricV31, cvssData — помилка."""
    payload = make_payload(metrics=metrics)
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_metrics_null_raises() -> None:
    """Явне "metrics": null — помилка даних, а не брак оцінки."""
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"] = None
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "vulnerabilities",
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": [1]},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-10002"}}]},
        {"vulnerabilities": [{"cve": {"vulnStatus": "Analyzed"}}]},
        {"vulnerabilities": [{"cve": {"id": CVE}}, {"cve": {"id": CVE}}]},
    ],
)
def test_invalid_payload_structure_raises(payload: Any) -> None:
    """Неправильна обгортка, кілька записів чи чужий cve.id — ValueError."""
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


@pytest.mark.parametrize("status", [None, "", "  ", 1, ["Analyzed"]])
def test_invalid_vuln_status_raises(status: Any) -> None:
    """Наявний vulnStatus має бути непорожнім рядком."""
    with pytest.raises(ValueError):
        extract_record(make_payload(status=status), CVE)


@pytest.mark.parametrize(
    "descriptions",
    [
        {"lang": "en", "value": "text"},
        ["text"],
        [{"lang": "en"}],
        [{"lang": None, "value": "text"}],
        [{"lang": "en", "value": 5}],
        [{"lang": "en", "value": "ok"}, {"lang": "es"}],
    ],
)
def test_invalid_descriptions_raise(descriptions: Any) -> None:
    """Поле descriptions — список об'єктів із рядками lang і value."""
    with pytest.raises(ValueError):
        extract_record(make_payload(descriptions=descriptions), CVE)


def test_first_non_empty_english_description_is_selected() -> None:
    """Пропускаються інші мови й порожній англійський опис."""
    descriptions = [
        {"lang": "es", "value": "Descripción."},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English."},
        {"lang": "en", "value": "Second English."},
    ]
    record = extract_record(make_payload(descriptions=descriptions), CVE)
    assert record["description"] == "First English."


@pytest.mark.parametrize("descriptions", [None, [], [{"lang": "es", "value": "Sí."}]])
def test_missing_english_description_is_null(descriptions: Any) -> None:
    """Без англійського опису description дорівнює None."""
    record = extract_record(make_payload(descriptions=descriptions), CVE)
    assert record["description"] is None


# --- Номер варіанта ------------------------------------------------------------


@pytest.mark.parametrize("variant", [0, 16, -9, True, 9.0, "9", None])
def test_build_report_rejects_invalid_variant(variant: Any) -> None:
    """build_report приймає лише ціле число 1–15, не bool."""
    record = extract_record(make_payload(), CVE)
    with pytest.raises(ValueError):
        build_report(record, CVE, variant)


def test_build_report_rejects_record_of_other_cve() -> None:
    """Запис іншого CVE не може бути використаний для звіту."""
    record = extract_record(make_payload(), CVE)
    with pytest.raises(ValueError):
        build_report(record, "CVE-2099-10002", VARIANT)
