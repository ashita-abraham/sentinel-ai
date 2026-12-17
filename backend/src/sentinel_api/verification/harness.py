"""Child-process entry point that runs verification checks against one target.

Started by ``runner.CheckRunner`` as::

    python -I -B -m sentinel_api.verification.harness   (job spec as JSON on stdin)

It loads a trusted checks module and the target store module (the original
code or a candidate patch, both copied into a temporary workspace), runs the
requested checks and writes one JSON report to stdout.

This module deliberately uses only the standard library and imports nothing
else from ``sentinel_api``, so the child starts fast and depends on nothing
the API process configured.

Guards (defence in depth for TRUSTED bundled fixtures, not a sandbox):

* resource limits set on itself before any target code loads (CPU time,
  address space where the OS supports it, file size, open files, no core
  dumps);
* a per-check timer: a check that runs too long is interrupted and reported
  as ``timeout``;
* a Python audit hook that refuses network access, process creation,
  ``ctypes``, SQLite databases outside the workspace, writes outside the
  workspace, and reads outside the workspace and the Python installation.

Python's documentation is explicit that audit hooks are not a security
boundary: code that wants to escape them can. They catch mistakes in our own
fixtures and make the intended policy testable. Hostile code would need real
OS-level isolation, which Sentinel does not claim to provide (ADR 0008).
"""

import dataclasses
import importlib.util
import itertools
import json
import os
import signal
import sqlite3
import sys
import sysconfig
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType, ModuleType
from typing import Any

PROTOCOL_VERSION = 1
MAX_TEXT_CHARS = 2_000

_PROCESS_EVENT_PREFIXES = (
    "socket.",
    "subprocess.",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "os.forkpty",
    "os.system",
    "os.kill",
    "os.killpg",
    "pty.",
    "ctypes.",
    "urllib.",
    "http.",
    "ftplib.",
    "smtplib.",
    "poplib.",
    "imaplib.",
    "nntplib.",
    "telnetlib.",
    "webbrowser.",
)
_PATH_EVENTS = {
    "os.remove",
    "os.rmdir",
    "os.mkdir",
    "os.rename",
    "os.chmod",
    "os.chown",
    "os.link",
    "os.symlink",
    "os.truncate",
    "os.utime",
    "shutil.rmtree",
    "shutil.copyfile",
    "shutil.move",
}
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


class PolicyViolationError(PermissionError):
    """Raised by the audit hook when target code does something not allowed."""


class CheckTimeoutError(BaseException):
    """Raised inside a check when its time budget runs out.

    A BaseException, so a broad ``except Exception`` in the code under test
    cannot swallow it.
    """


def _clip(text: str) -> str:
    return text if len(text) <= MAX_TEXT_CHARS else text[: MAX_TEXT_CHARS - 1] + "…"


# --- Resource limits ---------------------------------------------------------------


def apply_limits(limits: dict[str, int]) -> tuple[list[str], list[str]]:
    """Set rlimits on this process. Returns (applied, unavailable) descriptions."""
    try:
        import resource  # Unix only
    except ImportError:  # pragma: no cover - Windows is not supported
        return [], ["resource limits (module unavailable on this OS)"]

    wanted: list[tuple[str, int, int]] = [
        ("cpu_seconds", resource.RLIMIT_CPU, limits["cpu_seconds"]),
        ("memory_bytes", resource.RLIMIT_AS, limits["memory_bytes"]),
        ("file_bytes", resource.RLIMIT_FSIZE, limits["file_bytes"]),
        ("open_files", resource.RLIMIT_NOFILE, limits["open_files"]),
        ("core_bytes", resource.RLIMIT_CORE, 0),
    ]
    applied: list[str] = []
    unavailable: list[str] = []
    for name, which, value in wanted:
        try:
            _soft, hard = resource.getrlimit(which)
            new_hard = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(which, (min(value, new_hard), new_hard))
            applied.append(f"{name}={value}")
        except (ValueError, OSError) as exc:
            # macOS does not enforce RLIMIT_AS, for example.
            unavailable.append(f"{name} ({type(exc).__name__})")
    return applied, unavailable


# --- Audit-hook policy -------------------------------------------------------------


def _inside(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == root or path.startswith(root + os.sep) for root in roots)


def _real(path: Any) -> str | None:
    if isinstance(path, int) or path is None:
        return None
    try:
        return os.path.realpath(os.fsdecode(path))
    except (TypeError, ValueError):
        return None


class Policy:
    """Audit hook enforcing the harness's file, network and process policy."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = (os.path.realpath(workspace),)
        read_roots = {
            os.path.realpath(p)
            for p in (
                sys.prefix,
                sys.base_prefix,
                sys.exec_prefix,
                *sysconfig.get_paths().values(),
            )
        }
        self.read_roots = tuple(sorted(read_roots)) + self.workspace
        self.violations: list[str] = []
        self.active = False

    def _deny(self, message: str) -> None:
        self.violations.append(message)
        raise PolicyViolationError(f"blocked by verification policy: {message}")

    def __call__(self, event: str, args: tuple[Any, ...]) -> None:
        if not self.active:
            return
        if event == "open":
            path = _real(args[0])
            if path is None:
                return
            mode = args[1] if len(args) > 1 and isinstance(args[1], str) else ""
            flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
            writing = any(c in mode for c in "wax+") or bool(flags & _WRITE_FLAGS)
            if writing and not _inside(path, self.workspace):
                self._deny(f"write outside the workspace ({os.path.basename(path)})")
            if not writing and not _inside(path, self.read_roots):
                self._deny(f"read outside the workspace ({os.path.basename(path)})")
        elif event == "sqlite3.connect":
            database = args[0] if args else None
            if database in (":memory:", b":memory:"):
                return
            path = _real(database)
            if path is None or not _inside(path, self.workspace):
                self._deny("SQLite database outside the workspace")
        elif event in _PATH_EVENTS:
            for arg in args:
                path = _real(arg) if isinstance(arg, str | bytes | os.PathLike) else None
                if path is not None and not _inside(path, self.workspace):
                    self._deny(f"{event} outside the workspace")
        elif event.startswith(_PROCESS_EVENT_PREFIXES):
            self._deny(event)


# --- Running checks ----------------------------------------------------------------


_DB_NUMBERS = itertools.count(1)


@dataclasses.dataclass
class Context:
    """What a check receives: the module under test and fresh databases."""

    module: ModuleType
    data_dir: Path

    def new_db(self) -> sqlite3.Connection:
        # A new file every time, never reused across checks in this run.
        path = self.data_dir / f"db-{next(_DB_NUMBERS)}.sqlite3"
        if path.exists():
            raise FileExistsError("database file already exists")
        return sqlite3.connect(path)


def _load_module(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextmanager
def _time_limit(seconds: float) -> Iterator[None]:
    def on_alarm(_signum: int, _frame: FrameType | None) -> None:
        raise CheckTimeoutError

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _error_text(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)
    where = f" at {Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else ""
    return _clip(f"{type(exc).__name__}: {exc}{where}")


def run_check(check: Any, ctx_factory: Callable[[], Context], timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    result: dict[str, Any] = {
        "check_id": check.id,
        "name": _clip(str(check.name)),
        "description": _clip(str(check.description)),
        "kind": check.kind,
        "payload": check.payload,
        "observation": "",
        "error": None,
    }
    try:
        with _time_limit(timeout):
            outcome = check.run(ctx_factory())
        result["status"] = "held" if outcome.held else "violated"
        result["observation"] = _clip(str(outcome.observation))
    except CheckTimeoutError:
        result["status"] = "timeout"
        result["error"] = f"Check exceeded its {timeout:g} s time limit."
    except Exception as exc:
        result["status"] = "error"
        result["error"] = _error_text(exc)
    result["duration_ms"] = round((time.perf_counter() - started) * 1000)
    return result


def _unrun(check_id: str, status: str, error: str) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "name": None,
        "description": None,
        "kind": None,
        "payload": None,
        "status": status,
        "observation": "",
        "error": error,
        "duration_ms": 0,
    }


def run_job(spec: dict[str, Any]) -> dict[str, Any]:
    workspace = Path(spec["workspace"])
    data_dir = workspace / "data"
    data_dir.mkdir(exist_ok=True)
    applied, unavailable = apply_limits(spec["limits"])

    policy = Policy(workspace)
    sys.addaudithook(policy)
    policy.active = True

    report: dict[str, Any] = {
        "protocol": PROTOCOL_VERSION,
        "python_version": sys.version.split()[0],
        "limits_applied": applied,
        "limits_unavailable": unavailable,
        "fatal": None,
        "results": [],
        "policy_violations": policy.violations,
    }
    check_ids: list[str] = spec["check_ids"]
    try:
        checks_module = _load_module(Path(spec["checks_module"]), "sentinel_checks")
        module = _load_module(Path(spec["target_module"]), "sentinel_target")
    except Exception as exc:
        report["fatal"] = f"Could not load the code under test: {_error_text(exc)}"
        report["results"] = [_unrun(check_id, "error", report["fatal"]) for check_id in check_ids]
        return report

    by_id = {check.id: check for checks in checks_module.CHECKS.values() for check in checks}
    timeout = float(spec["check_timeout_seconds"])
    for check_id in check_ids:
        check = by_id.get(check_id)
        if check is None:
            report["results"].append(
                _unrun(check_id, "error", "No check with this id in the checks module.")
            )
            continue

        def make_context() -> Context:
            return Context(module=module, data_dir=data_dir)

        report["results"].append(run_check(check, make_context, timeout))
    return report


def main() -> int:
    spec = json.loads(sys.stdin.read())
    if spec.get("protocol") != PROTOCOL_VERSION:
        sys.stderr.write("unsupported protocol version\n")
        return 2
    # Anything the code under test prints goes to stderr, so stdout carries
    # only the JSON report.
    stdout = sys.stdout
    sys.stdout = sys.stderr
    report = run_job(spec)
    stdout.write(json.dumps(report))
    stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
