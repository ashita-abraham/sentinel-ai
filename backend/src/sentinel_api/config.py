"""Application settings, read from environment variables (prefix ``SENTINEL_``).

All settings have safe local defaults so the app runs with no ``.env`` file.
Secrets must never be given defaults here; none exist yet.
"""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "ci"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # Interactive API docs are useful locally; they can be switched off.
    enable_docs: bool = True
    # Host headers the API accepts. Rejecting anything else blocks DNS-rebinding
    # attacks, where a malicious web page resolves its own domain to 127.0.0.1
    # to reach this loopback-only API from the user's browser.
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings (cached so env is parsed once)."""
    return Settings()
