"""The registry of security cases and their trusted candidate patches.

Like the sample allowlist (``sentinel_api.samples``), this is hard-coded on
purpose: the verification API accepts ids, and every path it touches comes
from here, never from the caller.

A **security case** is a seeded vulnerability in a sample app with ground
truth: the original sample it lives in, the file and function, the scanner
rule expected to flag it, and the checks that prove it is exploitable.

A **candidate patch** is a full copy of the original sample's source tree with
a proposed fix applied. In this milestone every candidate is a bundled,
hand-written fixture; some are correct and some are deliberately flawed, so
each verdict path is exercised by real code. The catalog records what each
patch *changes*, not what verdict it should get: verdicts come only from
running the checks.
"""

import ast
import difflib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from sentinel_api.samples import get_sample

MAX_DIFF_CHARS = 20_000


@dataclass(frozen=True)
class CandidatePatch:
    id: str
    name: str
    description: str
    # Relative to the samples directory.
    source_dir: PurePosixPath


@dataclass(frozen=True)
class SecurityCase:
    id: str
    app: str
    title: str
    summary: str
    cwe_id: int
    rule_id: str
    original_sample_id: str
    # Relative to the sample's source directory.
    file: PurePosixPath
    function: str
    candidates: tuple[CandidatePatch, ...]


@dataclass(frozen=True)
class AppChecks:
    """Where an app's verification checks live, relative to the samples directory."""

    app: str
    checks_file: PurePosixPath
    # Check ids by case; the checks module defines the behaviour.
    exploit_checks: dict[str, tuple[str, ...]]
    functional_checks: tuple[str, ...]


_NOTES = PurePosixPath("notes-app")
_CANDIDATES = _NOTES / "candidates"

CASES: tuple[SecurityCase, ...] = (
    SecurityCase(
        id="sqli-001",
        app="notes-app",
        title="SQL injection in note search",
        summary=(
            "search_notes pastes the owner and search term into the SQL text with an "
            "f-string, so a quote in the term can rewrite the query."
        ),
        cwe_id=89,
        rule_id="B608",
        original_sample_id="notes-app-vulnerable",
        file=PurePosixPath("notes_app/store.py"),
        function="search_notes",
        candidates=(
            CandidatePatch(
                id="sqli-001-parameterized",
                name="Bound parameters with escaped LIKE pattern",
                description=(
                    "Passes owner and term as bound parameters. The % wildcards are added "
                    "to the parameter value, with %, _ and \\ in the term escaped."
                ),
                source_dir=_CANDIDATES / "sqli-001-parameterized",
            ),
            CandidatePatch(
                id="sqli-001-template-replace",
                name="Constant query template filled with str.replace",
                description=(
                    "Moves the SQL into a module-level template constant and fills in "
                    "owner and term with str.replace instead of an f-string."
                ),
                source_dir=_CANDIDATES / "sqli-001-template-replace",
            ),
            CandidatePatch(
                id="sqli-001-exact-match",
                name="Bound parameters with an equality match",
                description=(
                    "Passes owner and term as bound parameters and compares the title "
                    "with = instead of LIKE."
                ),
                source_dir=_CANDIDATES / "sqli-001-exact-match",
            ),
        ),
    ),
    SecurityCase(
        id="sqli-002",
        app="notes-app",
        title="SQL injection in note deletion",
        summary=(
            "delete_note %-formats the note id into the DELETE statement unquoted, so "
            "an id like 0 OR 1=1 widens the WHERE clause."
        ),
        cwe_id=89,
        rule_id="B608",
        original_sample_id="notes-app-vulnerable",
        file=PurePosixPath("notes_app/store.py"),
        function="delete_note",
        candidates=(
            CandidatePatch(
                id="sqli-002-int-parameterized",
                name="Integer validation with bound parameters",
                description=(
                    "Parses the id with int() (returning 0 for anything else), then "
                    "passes owner and id as bound parameters."
                ),
                source_dir=_CANDIDATES / "sqli-002-int-parameterized",
            ),
            CandidatePatch(
                id="sqli-002-quoted-id",
                name="Quote the id inside the SQL text",
                description=(
                    "Keeps %-formatting but wraps the id in single quotes so it is "
                    "compared as a literal value."
                ),
                source_dir=_CANDIDATES / "sqli-002-quoted-id",
            ),
            CandidatePatch(
                id="sqli-002-swapped-params",
                name="Bound parameters without int validation",
                description=(
                    "Replaces %-formatting with a parameterized DELETE and passes the "
                    "two values as a tuple."
                ),
                source_dir=_CANDIDATES / "sqli-002-swapped-params",
            ),
        ),
    ),
)

APP_CHECKS: dict[str, AppChecks] = {
    "notes-app": AppChecks(
        app="notes-app",
        checks_file=_NOTES / "verification" / "checks.py",
        exploit_checks={
            "sqli-001": ("sqli-001-exploit-tautology", "sqli-001-exploit-union"),
            "sqli-002": ("sqli-002-exploit-tautology", "sqli-002-exploit-quoted"),
        },
        # Regression checks cover the whole app, not just the patched function:
        # a fix must not break legitimate behaviour anywhere.
        functional_checks=(
            "sqli-001-functional-match",
            "sqli-001-functional-case",
            "sqli-001-functional-empty",
            "sqli-001-functional-isolation",
            "sqli-001-functional-add",
            "sqli-002-functional-delete",
            "sqli-002-functional-ownership",
            "sqli-002-functional-missing",
            "sqli-002-functional-search-after-delete",
        ),
    ),
}

_CASES_BY_ID = {case.id: case for case in CASES}


class UnknownCaseError(LookupError):
    """No security case with that id for the requested sample."""


class UnknownCandidateError(LookupError):
    """No candidate patch with that id for the requested case."""


def get_case(sample_id: str, case_id: str) -> SecurityCase:
    get_sample(sample_id)  # UnknownSampleError first, so errors name the right id
    case = _CASES_BY_ID.get(case_id)
    if case is None or case.original_sample_id != sample_id:
        raise UnknownCaseError(case_id)
    return case


def get_candidate(case: SecurityCase, candidate_id: str) -> CandidatePatch:
    for candidate in case.candidates:
        if candidate.id == candidate_id:
            return candidate
    raise UnknownCandidateError(candidate_id)


def cases_for_sample(sample_id: str) -> list[SecurityCase]:
    return [case for case in CASES if case.original_sample_id == sample_id]


def function_spans(source: str) -> dict[str, tuple[int, int]]:
    """Map each function or method name to its (first, last) line, decorators included."""
    spans: dict[str, tuple[int, int]] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            spans[node.name] = (first, node.end_lineno or node.lineno)
    return spans


def function_at(source: str, line: int) -> str | None:
    """Name of the innermost function containing ``line``, if any."""
    best: tuple[int, str] | None = None
    for name, (first, last) in function_spans(source).items():
        if first <= line <= last and (best is None or last - first < best[0]):
            best = (last - first, name)
    return best[1] if best else None


def case_for_location(sample_id: str, sample_dir: Path, file: str, line: int) -> str | None:
    """The security case a scanner finding belongs to, if Sentinel has one for it.

    Used to link a scan finding to the verification workflow. Matching is by
    file and enclosing function, so it survives unrelated line shifts.
    """
    candidates = [c for c in cases_for_sample(sample_id) if c.file.as_posix() == file]
    if not candidates:
        return None
    try:
        source = (sample_dir / file).read_text(encoding="utf-8")
        function = function_at(source, line)
    except (OSError, SyntaxError, ValueError):
        return None
    for case in candidates:
        if case.function == function:
            return case.id
    return None


def unified_diff(original_dir: Path, candidate_dir: Path) -> str:
    """Unified diff of every Python file that differs between two source trees."""
    names = sorted(
        {p.relative_to(original_dir).as_posix() for p in original_dir.rglob("*.py")}
        | {p.relative_to(candidate_dir).as_posix() for p in candidate_dir.rglob("*.py")}
    )
    chunks: list[str] = []
    for name in names:
        before = _lines(original_dir / name)
        after = _lines(candidate_dir / name)
        if before != after:
            chunks.extend(difflib.unified_diff(before, after, f"a/{name}", f"b/{name}"))
    diff = "".join(chunks)
    return diff if len(diff) <= MAX_DIFF_CHARS else diff[:MAX_DIFF_CHARS] + "\n… (diff truncated)\n"


def _lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines(keepends=True)
