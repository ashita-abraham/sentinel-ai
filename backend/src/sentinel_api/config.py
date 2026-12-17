"""Application settings, read from environment variables (prefix ``SENTINEL_``).

All settings have safe local defaults so the app runs with no ``.env`` file.
Secrets must never be given defaults here; none exist yet.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/src/sentinel_api/config.py -> repository root is three levels up.
_REPO_ROOT = Path(__file__).resolve().parents[3]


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
    # Directory holding the bundled sample apps. Scans only ever read
    # sub-directories of it that are named in the sample allowlist.
    samples_dir: Path = _REPO_ROOT / "samples"
    # Hard limits for one scanner run.
    scan_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    scan_max_report_bytes: int = Field(default=5_000_000, gt=0, le=50_000_000)
    # Hard limits for one verification. Each of the two check runs (original
    # code and candidate patch) gets the run timeout; each check gets the
    # check timeout.
    verify_run_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    verify_check_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    verify_max_report_bytes: int = Field(default=1_000_000, gt=0, le=50_000_000)


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings (cached so env is parsed once)."""
    return Settings()
