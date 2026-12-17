"""Parent side of check execution: prepare a workspace, start the harness, read its report.

One ``CheckRunner.run`` call executes the requested checks against ONE target
(the original code or a candidate patch) in a fresh child process:

* the target's source tree and the checks module are COPIED into a run
  directory inside a temporary workspace, so the child never touches
  ``samples/`` and its SQLite files live only in the workspace;
* the child is ``python -I -B -m sentinel_api.verification.harness`` with an
  argv list (no shell), a minimal environment (no inherited secrets or
  ``PYTHON*`` variables), ``HOME``/``TMPDIR`` pointing into the workspace,
  stdin carrying the job spec, stdout and stderr written to files, its own
  process group, and a wall-clock timeout that kills it;
* the report is size-capped and validated with Pydantic. Any unexpected shape
  raises ``RunnerOutputError``; a verdict is never built from a misread report.

This is process separation plus guards for trusted fixtures. It is NOT a
sandbox (ADR 0008).
"""

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel_api.verification.harness import PROTOCOL_VERSION

logger = logging.getLogger(__name__)

DEFAULT_COMMAND: tuple[str, ...] = (
    sys.executable,
    "-I",
    "-B",
    "-m",
    "sentinel_api.verification.harness",
)
_MAX_STDERR_LOG_BYTES = 4_000


class RunnerError(RuntimeError):
    """Base class. Messages are safe to show to API clients (no host paths)."""


class RunnerTimeoutError(RunnerError):
    """The child exceeded its wall-clock budget and was killed."""


class RunnerLimitError(RunnerError):
    """The child was killed by a resource limit (CPU time or memory)."""


class RunnerCrashedError(RunnerError):
    """The child could not start or exited without producing a report."""


class RunnerOutputError(RunnerError):
    """The child's report is missing, too large or malformed."""


HarnessStatus = Literal["held", "violated", "error", "timeout"]


class HarnessCheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str = Field(min_length=1, max_length=200)
    name: str | None = Field(max_length=4_000)
    description: str | None = Field(max_length=4_000)
    kind: Literal["exploit", "functional"] | None
    payload: str | None = Field(max_length=4_000)
    status: HarnessStatus
    observation: str = Field(max_length=4_000)
    error: str | None = Field(default=None, max_length=4_000)
    duration_ms: int = Field(ge=0)


class HarnessReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: Literal[1]
    python_version: str = Field(max_length=50)
    limits_applied: list[str] = Field(max_length=20)
    limits_unavailable: list[str] = Field(max_length=20)
    fatal: str | None = Field(max_length=4_000)
    results: list[HarnessCheckResult] = Field(max_length=500)
    policy_violations: list[str] = Field(max_length=500)


@dataclass(frozen=True)
class ResourceLimits:
    cpu_seconds: int = 20
    memory_bytes: int = 1024 * 1024 * 1024
    file_bytes: int = 50 * 1024 * 1024
    open_files: int = 256

    def as_spec(self) -> dict[str, int]:
        return {
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "file_bytes": self.file_bytes,
            "open_files": self.open_files,
        }


class CheckRunner:
    def __init__(
        self,
        *,
        run_timeout_seconds: float,
        check_timeout_seconds: float,
        max_output_bytes: int = 1_000_000,
        limits: ResourceLimits | None = None,
        command: Sequence[str] = DEFAULT_COMMAND,
    ) -> None:
        self.run_timeout_seconds = run_timeout_seconds
        self.check_timeout_seconds = check_timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.limits = limits or ResourceLimits()
        # Tests substitute a stand-in script to simulate infrastructure failures.
        self._command = tuple(command)

    def run(
        self,
        *,
        workspace: Path,
        name: str,
        source_dir: Path,
        module_file: Path,
        checks_file: Path,
        check_ids: Sequence[str],
    ) -> HarnessReport:
        """Copy ``source_dir`` into ``workspace/name`` and run the checks against it.

        ``module_file`` is relative to ``source_dir``. ``workspace`` must already
        exist; the caller owns its lifetime and cleanup.
        """
        run_dir = workspace / name
        code_dir = run_dir / "code"
        shutil.copytree(
            source_dir, code_dir, symlinks=False, ignore=shutil.ignore_patterns("__pycache__")
        )
        shutil.copyfile(checks_file, run_dir / "checks.py")
        spec = {
            "protocol": PROTOCOL_VERSION,
            "workspace": str(run_dir),
            "target_module": str(code_dir / module_file),
            "checks_module": str(run_dir / "checks.py"),
            "check_ids": list(check_ids),
            "check_timeout_seconds": self.check_timeout_seconds,
            "limits": self.limits.as_spec(),
        }
        env = {
            "PATH": os.defpath,
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            "HOME": str(run_dir),
            "TMPDIR": str(run_dir),
        }
        with tempfile.TemporaryDirectory(prefix="sentinel-harness-io-") as io_tmp:
            io_dir = Path(io_tmp)
            stdin_path = io_dir / "spec.json"
            stdin_path.write_text(json.dumps(spec), encoding="utf-8")
            stdout_path = io_dir / "stdout.json"
            stderr_path = io_dir / "stderr.txt"
            with (
                stdin_path.open("rb") as stdin_file,
                stdout_path.open("wb") as stdout_file,
                stderr_path.open("wb") as stderr_file,
            ):
                try:
                    # argv list, shell=False: nothing is parsed by a shell. The
                    # only variable parts are server-side constants.
                    completed = subprocess.run(  # noqa: S603
                        self._command,
                        cwd=run_dir,
                        env=env,
                        stdin=stdin_file,
                        stdout=stdout_file,
                        stderr=stderr_file,
                        timeout=self.run_timeout_seconds,
                        check=False,
                        start_new_session=True,
                    )
                except subprocess.TimeoutExpired:
                    # subprocess.run kills the child before raising.
                    raise RunnerTimeoutError(
                        f"The {name} run exceeded {self.run_timeout_seconds:g} s and was stopped"
                    ) from None
                except OSError as exc:
                    logger.error("could not start verification harness: %s", exc)
                    raise RunnerCrashedError(
                        "The verification process could not be started"
                    ) from None

            if completed.returncode != 0:
                stderr = _read_capped(stderr_path, _MAX_STDERR_LOG_BYTES)
                logger.error("harness exited with %s: %s", completed.returncode, stderr)
                if completed.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
                    raise RunnerLimitError(
                        f"The {name} run was stopped by a resource limit "
                        f"(signal {-completed.returncode})"
                    )
                raise RunnerCrashedError(
                    f"The verification process for the {name} run exited with code "
                    f"{completed.returncode}"
                )
            return self._read_report(stdout_path, name)

    def _read_report(self, path: Path, name: str) -> HarnessReport:
        size = path.stat().st_size
        if size == 0:
            raise RunnerOutputError(f"The {name} run produced no report")
        if size > self.max_output_bytes:
            raise RunnerOutputError(
                f"The {name} run report is {size} bytes, over the {self.max_output_bytes} limit"
            )
        try:
            return HarnessReport.model_validate_json(path.read_bytes())
        except ValidationError as exc:
            logger.error("invalid harness report: %s", exc.errors(include_input=False)[:3])
            raise RunnerOutputError(f"The {name} run produced a malformed report") from None


def _read_capped(path: Path, limit: int) -> str:
    with path.open("rb") as handle:
        return handle.read(limit).decode("utf-8", errors="replace")
