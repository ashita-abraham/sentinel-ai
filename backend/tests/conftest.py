from collections.abc import Iterator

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
