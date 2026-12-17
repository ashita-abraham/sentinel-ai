"""Run Bandit as a guarded subprocess and parse its JSON report.

Why a subprocess instead of importing Bandit: Bandit's Python internals are not
a public, stable API, while its CLI and JSON report are. A subprocess also gives
a hard timeout and keeps a crash in the scanner from taking down the API.

Bandit parses Python source into an AST and never imports or runs the code it
scans, so the sample app itself is never executed.

Guards applied to every run:

* argv list with ``shell=False`` (no shell, so no shell injection), built only
  from constants and the server-resolved sample directory;
* ``python -I`` (isolated mode: ignores ``PYTHON*`` variables, user site-packages
  and the current directory on ``sys.path``) and a minimal environment, so the
  scanner inherits no secrets from the API process;
* our own empty ``--ini`` file, so a ``.bandit`` file inside a scanned tree
  cannot reconfigure the scan; ``--ignore-nosec`` so ``# nosec`` comments in
  scanned code cannot hide findings;
* an explicit ``--tests`` list, a timeout that kills the process, output
  written to a temporary file whose size is checked before it is read;
* every reported path must resolve inside the scanned directory.
"""

import logging
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

logger = logging.getLogger(__name__)

SCANNER_NAME: Literal["bandit"] = "bandit"
DEFAULT_COMMAND: tuple[str, ...] = (sys.executable, "-I", "-m", "bandit")
_MAX_STDERR_LOG_BYTES = 4_000


class ScannerError(RuntimeError):
    """Base class. Messages are safe to show to API clients (no host paths)."""


class ScannerTimeoutError(ScannerError):
    pass


class ScannerFailedError(ScannerError):
    pass


class ScannerOutputError(ScannerError):
    pass


BanditLevel = Literal["LOW", "MEDIUM", "HIGH", "UNDEFINED"]


class _BanditCwe(BaseModel):
    id: int
    link: str | None = None


class _BanditResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    filename: str = Field(max_length=4096)
    line_number: int = Field(ge=1)
    line_range: list[int] = Field(min_length=1, max_length=10_000)
    col_offset: int | None = Field(default=None, ge=0)
    test_id: str = Field(pattern=r"^B\d{3}$")
    test_name: str = Field(max_length=200)
    issue_severity: BanditLevel
    issue_confidence: BanditLevel
    issue_text: str = Field(max_length=2000)
    issue_cwe: _BanditCwe | None = None
    more_info: str | None = Field(default=None, max_length=2000)


class _BanditError(BaseModel):
    model_config = ConfigDict(extra="ignore")

    filename: str = Field(max_length=4096)
    reason: str = Field(max_length=2000)


class _BanditReport(BaseModel):
    model_config = ConfigDict(extra="ignore")

    results: list[_BanditResult]
    errors: list[_BanditError] = []
    metrics: dict[str, object] = {}


@dataclass(frozen=True)
class RawFinding:
    """One Bandit result, with its path made relative to the scanned directory."""

    rule_id: str
    rule_name: str
    severity: BanditLevel
    confidence: BanditLevel
    message: str
    file: PurePosixPath
    start_line: int
    end_line: int
    column: int | None
    cwe_id: int | None
    docs_url: str | None


@dataclass(frozen=True)
class ScanReport:
    findings: list[RawFinding]
    files_scanned: int
    warnings: list[str]


def bandit_version() -> str:
    return metadata.version("bandit")


class BanditScanner:
    name = SCANNER_NAME

    def __init__(
        self,
        *,
        rule_ids: Sequence[str],
        timeout_seconds: float,
        max_report_bytes: int,
        command: Sequence[str] = DEFAULT_COMMAND,
    ) -> None:
        if not rule_ids:
            raise ValueError("at least one rule id is required")
        self.rule_ids = tuple(rule_ids)
        self.timeout_seconds = timeout_seconds
        self.max_report_bytes = max_report_bytes
        # Tests substitute a stand-in script to simulate failures.
        self._command = tuple(command)

    def version(self) -> str:
        return bandit_version()

    def scan(self, target: Path) -> ScanReport:
        target = target.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="sentinel-bandit-") as tmp:
            workdir = Path(tmp)
            ini_path = workdir / "sentinel.bandit"
            ini_path.write_text("[bandit]\n", encoding="utf-8")
            report_path = workdir / "report.json"
            stderr_path = workdir / "stderr.txt"
            argv = [
                *self._command,
                "--recursive",
                "--format",
                "json",
                "--output",
                str(report_path),
                "--ini",
                str(ini_path),
                "--tests",
                ",".join(self.rule_ids),
                "--ignore-nosec",
                "--exit-zero",
                "--quiet",
                ".",
            ]
            env = {"PATH": os.defpath, "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}
            with stderr_path.open("wb") as stderr_file:
                try:
                    # argv is a list and shell=False: arguments are never parsed
                    # by a shell. The only variable parts are server-side paths.
                    completed = subprocess.run(  # noqa: S603
                        argv,
                        cwd=target,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_file,
                        timeout=self.timeout_seconds,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    # subprocess.run kills the child before raising.
                    raise ScannerTimeoutError(
                        f"Bandit did not finish within {self.timeout_seconds:g} seconds"
                    ) from None
                except OSError as exc:
                    logger.error("could not start bandit: %s", exc)
                    raise ScannerFailedError("Bandit could not be started") from None

            if completed.returncode != 0:
                stderr = _read_capped(stderr_path, _MAX_STDERR_LOG_BYTES)
                logger.error("bandit exited with %s: %s", completed.returncode, stderr)
                raise ScannerFailedError(f"Bandit exited with code {completed.returncode}")

            raw = self._read_report(report_path)
        return parse_report(raw, target)

    def _read_report(self, report_path: Path) -> bytes:
        try:
            size = report_path.stat().st_size
        except FileNotFoundError:
            raise ScannerOutputError("Bandit did not write a report") from None
        if size > self.max_report_bytes:
            raise ScannerOutputError(
                f"Bandit report is {size} bytes, over the {self.max_report_bytes} byte limit"
            )
        return report_path.read_bytes()


def _read_capped(path: Path, limit: int) -> str:
    with path.open("rb") as handle:
        return handle.read(limit).decode("utf-8", errors="replace")


def _relative_path(reported: str, target: Path) -> PurePosixPath:
    """Map a path from the report to one relative to ``target``, or reject it."""
    candidate = Path(reported)
    absolute = candidate if candidate.is_absolute() else target / candidate
    try:
        resolved = absolute.resolve(strict=False)
    except (OSError, RuntimeError):
        raise ScannerOutputError("Bandit reported an unresolvable path") from None
    if not resolved.is_relative_to(target):
        raise ScannerOutputError("Bandit reported a file outside the scanned sample")
    return PurePosixPath(resolved.relative_to(target).as_posix())


def parse_report(raw: bytes, target: Path) -> ScanReport:
    """Validate Bandit's JSON report and convert it to ``RawFinding`` objects.

    Anything unexpected raises ``ScannerOutputError``: a security tool should
    fail loudly rather than show a partial or misread result as complete.
    """
    try:
        report = _BanditReport.model_validate_json(raw)
    except ValidationError as exc:
        logger.error("invalid bandit report: %s", exc.errors(include_input=False)[:3])
        raise ScannerOutputError("Bandit produced output that is not a valid report") from None

    findings = [
        RawFinding(
            rule_id=result.test_id,
            rule_name=result.test_name,
            severity=result.issue_severity,
            confidence=result.issue_confidence,
            message=result.issue_text,
            file=_relative_path(result.filename, target),
            start_line=min(result.line_range[0], result.line_number),
            end_line=max(result.line_range[-1], result.line_number),
            column=result.col_offset + 1 if result.col_offset is not None else None,
            cwe_id=result.issue_cwe.id if result.issue_cwe else None,
            docs_url=result.more_info,
        )
        for result in report.results
    ]
    warnings = [
        f"{_relative_path(error.filename, target)}: {error.reason}" for error in report.errors
    ]
    files_scanned = sum(1 for key in report.metrics if key != "_totals")
    return ScanReport(findings=findings, files_scanned=files_scanned, warnings=warnings)
