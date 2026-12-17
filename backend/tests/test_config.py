import pytest
from pydantic import ValidationError

from sentinel_api.config import Settings


def test_defaults_are_safe_for_local_use(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SENTINEL_ENVIRONMENT", "SENTINEL_LOG_LEVEL", "SENTINEL_ENABLE_DOCS"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.environment == "development"
    assert settings.log_level == "INFO"


def test_settings_read_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "ci")
    monkeypatch.setenv("SENTINEL_ENABLE_DOCS", "false")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.environment == "ci"
    assert settings.enable_docs is False


def test_settings_reject_unknown_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "production")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]
