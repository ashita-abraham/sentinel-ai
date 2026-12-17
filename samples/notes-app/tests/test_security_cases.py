"""Security cases sqli-001 and sqli-002, checked with the same checks the verifier runs.

For each case this establishes, with deterministic inputs and seed data:

A. legitimate behaviour: the case's legitimate-use checks hold for both variants;
B. vulnerable behaviour: every exploit check is violated by ``vulnerable/``;
C. corrected behaviour: every exploit check holds for ``secure/``;
D. regression behaviour: every legitimate-use check of the whole app holds
   for ``secure/``.

The checks run in-process here against a temporary SQLite file per check.
Sentinel's verifier runs the same checks in a separate process against
candidate patches (backend/tests/test_verification_service.py).
"""

import importlib.util
import itertools
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SAMPLE_ROOT = Path(__file__).resolve().parents[1]


def _load(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKS = _load(SAMPLE_ROOT / "verification" / "checks.py", "notes_app_checks")
VARIANTS = {
    variant: _load(SAMPLE_ROOT / variant / "notes_app" / "store.py", f"notes_cases_{variant}")
    for variant in ("vulnerable", "secure")
}
CASE_IDS = sorted(CHECKS.CHECKS)


@dataclass
class Context:
    module: ModuleType
    data_dir: Path
    numbers: Iterator[int]

    def new_db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.data_dir / f"db-{next(self.numbers)}.sqlite3")


@pytest.fixture
def run(tmp_path: Path) -> Any:
    numbers = itertools.count(1)

    def run_check(check: Any, variant: str) -> Any:
        return check.run(Context(VARIANTS[variant], tmp_path, numbers))

    return run_check


def _checks(case_id: str, kind: str) -> list[Any]:
    return [c for c in CHECKS.CHECKS[case_id] if c.kind == kind]


def _all_functional() -> list[Any]:
    return [c for case in CASE_IDS for c in _checks(case, "functional")]


def test_both_cases_have_exploit_and_functional_checks() -> None:
    assert CASE_IDS == ["sqli-001", "sqli-002"]
    for case_id in CASE_IDS:
        assert len(_checks(case_id, "exploit")) >= 2
        assert len(_checks(case_id, "functional")) >= 3
        assert all(c.payload for c in _checks(case_id, "exploit"))


@pytest.mark.parametrize("case_id", CASE_IDS)
@pytest.mark.parametrize("variant", ["vulnerable", "secure"])
def test_a_legitimate_behaviour_works_in_both_variants(
    case_id: str, variant: str, run: Any
) -> None:
    for check in _checks(case_id, "functional"):
        outcome = run(check, variant)
        assert outcome.held, f"{check.id} on {variant}: {outcome.observation}"


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_b_vulnerable_variant_fails_the_security_expectation(case_id: str, run: Any) -> None:
    for check in _checks(case_id, "exploit"):
        outcome = run(check, "vulnerable")
        assert not outcome.held, f"{check.id} should reproduce: {outcome.observation}"


@pytest.mark.parametrize("case_id", CASE_IDS)
def test_c_secure_variant_blocks_the_same_malicious_input(case_id: str, run: Any) -> None:
    for check in _checks(case_id, "exploit"):
        outcome = run(check, "secure")
        assert outcome.held, f"{check.id} should be blocked: {outcome.observation}"


def test_d_secure_variant_keeps_all_legitimate_behaviour(run: Any) -> None:
    for check in _all_functional():
        outcome = run(check, "secure")
        assert outcome.held, f"{check.id}: {outcome.observation}"


def test_exploit_observations_describe_the_impact(run: Any) -> None:
    leak = next(c for c in CHECKS.CHECKS["sqli-001"] if c.id == "sqli-001-exploit-tautology")
    assert "bob" in run(leak, "vulnerable").observation
    wipe = next(c for c in CHECKS.CHECKS["sqli-002"] if c.id == "sqli-002-exploit-tautology")
    assert "3 of 3 notes are gone" in run(wipe, "vulnerable").observation


def test_sql_errors_caused_by_payloads_count_as_violations(run: Any) -> None:
    quoted = next(c for c in CHECKS.CHECKS["sqli-002"] if c.id == "sqli-002-exploit-quoted")
    outcome = run(quoted, "vulnerable")
    assert not outcome.held
    assert "broke the SQL statement" in outcome.observation


def test_checks_are_deterministic(run: Any) -> None:
    for check in CHECKS.CHECKS["sqli-001"]:
        assert run(check, "vulnerable") == run(check, "vulnerable")
