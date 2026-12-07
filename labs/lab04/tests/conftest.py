"""Спільні фікстури тестів ЛР №4."""

import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
SAMPLE_CVE = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Видалити успадкований ключ і заборонити справжні запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Повернути новий словник синтетичної відповіді NVD для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def sample_path() -> Path:
    """Повернути шлях до синтетичної відповіді NVD."""
    return SAMPLE_PATH
