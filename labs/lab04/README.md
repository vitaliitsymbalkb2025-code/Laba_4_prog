# ЛР №4. Інтеграція з NVD CVE API 2.0 та тестування pytest

Консольна утиліта знаходить запис про вразливість у National Vulnerability
Database (NVD) за ідентифікатором CVE, вибирає оцінку CVSS v3.1, застосовує
правило варіанта та виводить JSON-звіт. Тести перевіряють програму без
звернень до мережі.

**Варіант 9 — локальний вектор атаки:** `score >= 5.0` **і**
`cvssData.attackVector == "LOCAL"` у тій самій вибраній оцінці.
Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 9`).

## Встановлення

Python 3.12 або новіший. З кореня репозиторію:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск

Усі команди виконуються з кореня репозиторію.

Локальний режим (без мережі, синтетичний запис `CVE-2099-10001`):

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Мережевий режим (один GET-запит до NVD):

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна `NVD_API_KEY` непорожня, ключ
передається в HTTP-заголовку `apiKey` (не в URL). Не зберігайте ключ у файлах
проєкту:

```powershell
$env:NVD_API_KEY = "<ваш ключ>"   # лише для поточної сесії
```

Аргументи:

| Аргумент  | Опис                                                                 |
|-----------|----------------------------------------------------------------------|
| `--cve`   | обов'язковий; повний збіг з `CVE-[0-9]{4}-[0-9]{4,}` (з урахуванням регістру) |
| `--input` | необов'язковий шлях до UTF-8 JSON-відповіді NVD; мережа не використовується |

Коди завершення: `0` — звіт сформовано (зокрема `not_found`,
`insufficient_data`); `1` — помилка отримання, читання або перевірки даних;
`2` — неправильні аргументи чи номер варіанта.

## Формат звіту

У `stdout` виводиться один JSON-об'єкт; помилки — у `stderr`.

| Ключ           | Значення                                               |
|----------------|--------------------------------------------------------|
| `cve_id`       | запитаний ідентифікатор                                |
| `variant`      | номер варіанта (9)                                     |
| `description`  | перший непорожній англійський опис або `null`          |
| `vuln_status`  | статус NVD або `null`                                  |
| `cvss_version` | `"3.1"` або `null`                                     |
| `score`        | `baseScore` вибраної оцінки або `null`                 |
| `score_source` | `source` вибраної оцінки або `null`                    |
| `vector`       | `vectorString` вибраної оцінки або `null`              |
| `rule`         | `{"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"}` |
| `observed`     | значення `attackVector` у вибраній оцінці або `null`   |
| `decision`     | `not_found`, `rejected`, `insufficient_data`, `review` або `other` |

Вибір оцінки: з `metrics.cvssMetricV31` береться перший елемент з
`type="Primary"`, а якщо його немає — перший елемент. Інші версії CVSS не
аналізуються. Стан `review` означає лише відповідність навчальному правилу;
`other` і `insufficient_data` не означають, що вразливість безпечна.

Очікуваний результат для синтетичного файла за варіантом 9 — `other`
(`attackVector` = `NETWORK`).

## Структура

```
labs/lab04/
├── main.py          # аргументи, load_response(), main(), повідомлення
├── api_client.py    # build_headers(), fetch_response()
├── analysis.py      # extract_record(), build_report(), правила варіантів
├── data/nvd_sample.json
├── tests/
│   ├── conftest.py        # заборона мережі, видалення NVD_API_KEY, фікстури
│   ├── test_analysis.py   # перевірка даних, межа порога, вибір оцінки
│   ├── test_api_client.py # заголовки, параметри запиту, HTTP-помилки
│   └── test_main.py       # CLI: локальний і мережевий режими, коди виходу
└── README.md
```

## Перевірка

```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Окремий тест: `python -m pytest "labs/lab04/tests/test_analysis.py::test_threshold_boundary_with_local_vector" -v`.

Тести не звертаються до мережі: автоматична фікстура в `conftest.py`
видаляє `NVD_API_KEY` і прибирає `requests.sessions.Session.request`.
