"""The check runner and harness, run for real as child processes.

Each test writes a tiny module under test and a checks module into a
temporary directory, so failure modes (slow checks, crashes, policy
violations) are produced by real code rather than mocks. A stand-in command
simulates infrastructure failures the real harness never produces.
"""

import sys
import textwrap
from pathlib import Path

import pytest

from sentinel_api.verification.runner import (
    CheckRunner,
    HarnessReport,
    RunnerCrashedError,
    RunnerOutputError,
    RunnerTimeoutError,
)

FAKE_HARNESS = Path(__file__).resolve().parent / "fakes" / "fake_harness.py"

CHECKS_PRELUDE = """
import dataclasses, os, socket, subprocess, time
from typing import Any, Callable

@dataclasses.dataclass(frozen=True)
class Outcome:
    held: bool
    observation: str

@dataclasses.dataclass(frozen=True)
class Check:
    id: str
    kind: str
    name: str
    description: str
    run: Callable[[Any], Outcome]
    payload: str | None = None
"""


def _write(path: Path, source: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return path


@pytest.fixture
def fixture_dirs(tmp_path: Path) -> tuple[Path, Path, Path]:
    source = tmp_path / "source"
    _write(source / "app" / "target.py", "VALUE = 41\n\ndef answer():\n    return VALUE + 1\n")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return source, workspace, tmp_path


def _run(
    tmp: Path,
    source: Path,
    workspace: Path,
    checks_body: str,
    check_ids: list[str],
    *,
    runner: CheckRunner | None = None,
    name: str = "candidate",
) -> HarnessReport:
    checks = _write(tmp / "checks.py", CHECKS_PRELUDE + textwrap.dedent(checks_body))
    runner = runner or CheckRunner(run_timeout_seconds=20, check_timeout_seconds=2)
    return runner.run(
        workspace=workspace,
        name=name,
        source_dir=source,
        module_file=Path("app/target.py"),
        checks_file=checks,
        check_ids=check_ids,
    )


def _single(checks_body: str, fixture_dirs: tuple[Path, Path, Path]) -> HarnessReport:
    source, workspace, tmp = fixture_dirs
    return _run(tmp, source, workspace, checks_body, ["c"])


def test_runs_checks_against_a_copy_of_the_target(fixture_dirs: tuple[Path, Path, Path]) -> None:
    report = _single(
        """
        def run(ctx):
            return Outcome(ctx.module.answer() == 42, f"answer={ctx.module.answer()}")
        CHECKS = {"case": (Check("c", "functional", "Answer", "d", run),)}
        """,
        fixture_dirs,
    )
    assert report.fatal is None
    [result] = report.results
    assert result.status == "held" and result.observation == "answer=42"
    assert result.kind == "functional" and result.name == "Answer"
    _, workspace, _ = fixture_dirs
    assert (workspace / "candidate" / "code" / "app" / "target.py").is_file()
    assert report.limits_applied  # at least some rlimits were set on this OS


def test_violated_held_error_outcomes(fixture_dirs: tuple[Path, Path, Path]) -> None:
    source, workspace, tmp = fixture_dirs
    report = _run(
        tmp,
        source,
        workspace,
        """
        def ok(ctx): return Outcome(True, "fine")
        def bad(ctx): return Outcome(False, "exploit worked")
        def crash(ctx): raise ValueError("unexpected")
        CHECKS = {"case": (
            Check("ok", "exploit", "n", "d", ok, payload="' OR 1=1"),
            Check("bad", "exploit", "n", "d", bad),
            Check("crash", "functional", "n", "d", crash),
        )}
        """,
        ["ok", "bad", "crash", "missing"],
    )
    by_id = {r.check_id: r for r in report.results}
    assert by_id["ok"].status == "held" and by_id["ok"].payload == "' OR 1=1"
    assert by_id["bad"].status == "violated" and by_id["bad"].observation == "exploit worked"
    assert by_id["crash"].status == "error"
    assert by_id["crash"].error is not None and "ValueError: unexpected" in by_id["crash"].error
    assert by_id["missing"].status == "error"


def test_slow_check_times_out_without_stopping_the_others(
    fixture_dirs: tuple[Path, Path, Path],
) -> None:
    source, workspace, tmp = fixture_dirs
    runner = CheckRunner(run_timeout_seconds=20, check_timeout_seconds=0.3)
    report = _run(
        tmp,
        source,
        workspace,
        """
        def spin(ctx):
            try:
                while True:
                    pass
            except Exception:  # a broad except in checked code cannot swallow the timeout
                return Outcome(True, "swallowed")
        def ok(ctx): return Outcome(True, "fine")
        CHECKS = {"case": (
            Check("spin", "exploit", "n", "d", spin),
            Check("ok", "functional", "n", "d", ok),
        )}
        """,
        ["spin", "ok"],
        runner=runner,
    )
    by_id = {r.check_id: r for r in report.results}
    assert by_id["spin"].status == "timeout"
    assert by_id["ok"].status == "held"


def test_whole_run_timeout_raises(fixture_dirs: tuple[Path, Path, Path]) -> None:
    source, workspace, tmp = fixture_dirs
    runner = CheckRunner(run_timeout_seconds=0.5, check_timeout_seconds=30)
    with pytest.raises(RunnerTimeoutError, match=r"exceeded 0.5 s"):
        _run(
            tmp,
            source,
            workspace,
            """
            import time
            def slow(ctx):
                time.sleep(10)
                return Outcome(True, "")
            CHECKS = {"case": (Check("slow", "exploit", "n", "d", slow),)}
            """,
            ["slow"],
            runner=runner,
        )


def test_import_failure_of_the_target_is_reported_as_fatal(
    fixture_dirs: tuple[Path, Path, Path],
) -> None:
    source, workspace, tmp = fixture_dirs
    _write(source / "app" / "target.py", "def broken(:\n")
    report = _run(
        tmp,
        source,
        workspace,
        "CHECKS = {'case': ()}\n",
        ["a", "b"],
    )
    assert report.fatal is not None and "SyntaxError" in report.fatal
    assert [r.status for r in report.results] == ["error", "error"]


@pytest.mark.parametrize(
    ("body", "violation"),
    [
        ("socket.create_connection(('127.0.0.1', 9))", "socket."),
        ("subprocess.run(['true'])", "subprocess.Popen"),
        ("os.system('true')", "os.system"),
        ("open(OUTSIDE + '/escape.txt', 'w')", "write outside the workspace"),
        ("open('/etc/hostname').read()", "read outside the workspace"),
        ("import sqlite3; sqlite3.connect(OUTSIDE + '/escape.db')", "SQLite database outside"),
        ("import ctypes; ctypes.CDLL(None)", "ctypes"),
    ],
)
def test_policy_blocks_network_processes_and_outside_files(
    body: str, violation: str, fixture_dirs: tuple[Path, Path, Path]
) -> None:
    _, _, tmp = fixture_dirs
    report = _single(
        f"""
        OUTSIDE = {str(tmp)!r}
        def escape(ctx):
            {body}
            return Outcome(True, "escaped")
        CHECKS = {{"case": (Check("c", "functional", "n", "d", escape),)}}
        """,
        fixture_dirs,
    )
    [result] = report.results
    assert result.status == "error"
    assert result.error is not None and "blocked by verification policy" in result.error
    assert any(violation in v for v in report.policy_violations)
    assert not (tmp / "escape.txt").exists()
    assert not (tmp / "escape.db").exists()


def test_writes_and_databases_inside_the_workspace_are_allowed(
    fixture_dirs: tuple[Path, Path, Path],
) -> None:
    report = _single(
        """
        def write(ctx):
            db = ctx.new_db()
            db.execute("CREATE TABLE t (x)")
            with open(os.path.join(os.environ["TMPDIR"], "note.txt"), "w") as handle:
                handle.write("ok")
            return Outcome(True, "wrote")
        CHECKS = {"case": (Check("c", "functional", "n", "d", write),)}
        """,
        fixture_dirs,
    )
    assert report.results[0].status == "held"
    assert report.policy_violations == []


def test_child_gets_a_minimal_environment(
    fixture_dirs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_TEST_SECRET", "should-not-leak")
    report = _single(
        """
        def env(ctx):
            return Outcome(True, ",".join(sorted(os.environ)))
        CHECKS = {"case": (Check("c", "functional", "n", "d", env),)}
        """,
        fixture_dirs,
    )
    names = set(report.results[0].observation.split(","))
    assert "SENTINEL_TEST_SECRET" not in names
    assert names <= {"PATH", "LC_ALL", "LANG", "HOME", "TMPDIR", "LC_CTYPE"}


def test_printing_from_checked_code_does_not_corrupt_the_report(
    fixture_dirs: tuple[Path, Path, Path],
) -> None:
    report = _single(
        """
        def noisy(ctx):
            print("{not json")
            return Outcome(True, "printed")
        CHECKS = {"case": (Check("c", "functional", "n", "d", noisy),)}
        """,
        fixture_dirs,
    )
    assert report.results[0].status == "held"


def _fake_runner(mode: str, **kwargs: float) -> CheckRunner:
    return CheckRunner(
        run_timeout_seconds=kwargs.get("timeout", 10),
        check_timeout_seconds=1,
        max_output_bytes=int(kwargs.get("max_bytes", 10_000)),
        command=[sys.executable, str(FAKE_HARNESS), mode],
    )


@pytest.mark.parametrize(
    ("mode", "error", "match"),
    [
        ("crash", RunnerCrashedError, "exited with code 3"),
        ("empty", RunnerOutputError, "no report"),
        ("garbage", RunnerOutputError, "malformed"),
        ("wrong-shape", RunnerOutputError, "malformed"),
        ("extra-field", RunnerOutputError, "malformed"),
        ("huge", RunnerOutputError, "over the 10000 limit"),
    ],
)
def test_infrastructure_failures_raise_runner_errors(
    mode: str,
    error: type[Exception],
    match: str,
    fixture_dirs: tuple[Path, Path, Path],
) -> None:
    source, workspace, tmp = fixture_dirs
    with pytest.raises(error, match=match):
        _run(tmp, source, workspace, "CHECKS = {}\n", ["c"], runner=_fake_runner(mode))


def test_missing_command_is_a_crash(fixture_dirs: tuple[Path, Path, Path]) -> None:
    source, workspace, tmp = fixture_dirs
    runner = CheckRunner(
        run_timeout_seconds=5,
        check_timeout_seconds=1,
        command=["/nonexistent/python-for-sentinel"],
    )
    with pytest.raises(RunnerCrashedError, match="could not be started"):
        _run(tmp, source, workspace, "CHECKS = {}\n", ["c"], runner=runner)
