from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_api.config import Settings
from sentinel_api.main import create_app


@pytest.fixture
def settings() -> Settings:
    # "testserver" is the Host header TestClient sends.
    return Settings(environment="test", allowed_hosts=["testserver"])


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = REPO_ROOT / "samples"
FAKE_BANDIT = Path(__file__).resolve().parent / "fakes" / "fake_bandit.py"


def line_of(relative_path: str, needle: str) -> int:
    """1-based line number of the only line in a sample file containing ``needle``."""
    lines = (SAMPLES_DIR / relative_path).read_text(encoding="utf-8").splitlines()
    matches = [number for number, text in enumerate(lines, start=1) if needle in text]
    assert len(matches) == 1, f"{needle!r} should appear exactly once in {relative_path}"
    return matches[0]
