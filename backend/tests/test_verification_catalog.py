"""The case catalog: every id resolves to safe bundled files, and findings map to cases."""

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from sentinel_api.samples import check_file, check_tree, get_sample, resolve_sample_dir
from sentinel_api.verification import catalog
from tests.conftest import SAMPLES_DIR, line_of


def _load_checks() -> ModuleType:
    path = SAMPLES_DIR / "notes-app" / "verification" / "checks.py"
    spec = importlib.util.spec_from_file_location("notes_checks_for_catalog_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_candidate_and_checks_file_exists_and_passes_safety_checks() -> None:
    for case in catalog.CASES:
        get_sample(case.original_sample_id)
        for candidate in case.candidates:
            path = check_tree(SAMPLES_DIR, candidate.source_dir, candidate.id)
            assert (path / case.file).is_file()
    for app in catalog.APP_CHECKS.values():
        check_file(SAMPLES_DIR, app.checks_file, app.app)


def test_ids_are_unique_slugs() -> None:
    ids = [c.id for c in catalog.CASES] + [p.id for c in catalog.CASES for p in c.candidates]
    assert len(ids) == len(set(ids))
    assert all(i.islower() and " " not in i for i in ids)


def test_catalog_check_ids_match_the_checks_module() -> None:
    checks = _load_checks()
    defined = {c.id: c.kind for group in checks.CHECKS.values() for c in group}
    app = catalog.APP_CHECKS["notes-app"]
    for case_id, exploit_ids in app.exploit_checks.items():
        assert {defined[i] for i in exploit_ids} == {"exploit"}, case_id
    assert {defined[i] for i in app.functional_checks} == {"functional"}
    # Every check defined in the module is used by the verifier.
    used = {i for ids in app.exploit_checks.values() for i in ids} | set(app.functional_checks)
    assert used == set(defined)


def test_candidates_only_change_the_targeted_function() -> None:
    for case in catalog.CASES:
        original = resolve_sample_dir(SAMPLES_DIR, get_sample(case.original_sample_id))
        other = {c.function for c in catalog.CASES if c.id != case.id}
        for candidate in case.candidates:
            diff = catalog.unified_diff(
                original, check_tree(SAMPLES_DIR, candidate.source_dir, candidate.id)
            )
            assert diff, candidate.id
            assert "__init__.py" not in diff
            removed = [
                line for line in diff.splitlines() if line.startswith("-") and "---" not in line
            ]
            assert removed, candidate.id
            assert not any(f"def {name}" in line for line in removed for name in other)


def test_function_lookup() -> None:
    source = "def a():\n    x = 1\n\nclass C:\n    @staticmethod\n    def b():\n        return 2\n"
    assert catalog.function_spans(source) == {"a": (1, 2), "b": (5, 7)}
    assert catalog.function_at(source, 2) == "a"
    assert catalog.function_at(source, 7) == "b"
    assert catalog.function_at(source, 3) is None


@pytest.mark.parametrize(
    ("needle", "case_id"),
    [
        ('query = f"SELECT', "sqli-001"),
        ('statement = "DELETE FROM notes', "sqli-002"),
        ("INSERT INTO notes", None),
    ],
)
def test_case_for_location(needle: str, case_id: str | None) -> None:
    sample_dir = SAMPLES_DIR / "notes-app" / "vulnerable"
    line = line_of("notes-app/vulnerable/notes_app/store.py", needle)
    found = catalog.case_for_location(
        "notes-app-vulnerable", sample_dir, "notes_app/store.py", line
    )
    assert found == case_id


def test_case_for_location_ignores_other_samples_and_files() -> None:
    sample_dir = SAMPLES_DIR / "notes-app" / "secure"
    assert (
        catalog.case_for_location("notes-app-secure", sample_dir, "notes_app/store.py", 47) is None
    )
    assert (
        catalog.case_for_location("notes-app-vulnerable", Path("/nonexistent"), "other.py", 1)
        is None
    )
