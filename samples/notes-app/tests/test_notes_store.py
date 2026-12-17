"""Ground truth for the notes-app sample.

These tests pin down what "vulnerable" and "secure" mean for this sample, so
scanner results can be checked against something real:

* both variants behave the same for legitimate input;
* the injection payloads below succeed against the vulnerable variant
  (proving sqli-001 and sqli-002 are real, exploitable bugs, not just
  patterns a scanner dislikes);
* the same payloads fail against the secure variant.

They import the sample's data-access code into the test process and use an
in-memory SQLite database. Nothing here starts a server or opens a port.
"""

import importlib.util
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SAMPLE_ROOT = Path(__file__).resolve().parents[1]


def _load_store(variant: str) -> ModuleType:
    path = SAMPLE_ROOT / variant / "notes_app" / "store.py"
    spec = importlib.util.spec_from_file_location(f"notes_app_{variant}_store", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VULNERABLE = _load_store("vulnerable")
SECURE = _load_store("secure")


def _seeded_store(module: ModuleType) -> Any:
    store = module.NoteStore(sqlite3.connect(":memory:"))
    store.add_note("alice", "groceries", "milk, eggs")
    store.add_note("alice", "100% done", "ship it")
    store.add_note("bob", "bank pin", "bob's secret")
    return store


@pytest.fixture(params=[VULNERABLE, SECURE], ids=["vulnerable", "secure"])
def store(request: pytest.FixtureRequest) -> Iterator[Any]:
    yield _seeded_store(request.param)


# --- Legitimate behaviour: identical for both variants ----------------------


def test_search_returns_only_the_owners_matching_notes(store: Any) -> None:
    titles = [note.title for note in store.search_notes("alice", "groc")]
    assert titles == ["groceries"]


def test_search_never_returns_other_users_notes(store: Any) -> None:
    assert store.search_notes("alice", "bank") == []


def test_delete_removes_only_the_named_note(store: Any) -> None:
    note_id = store.search_notes("alice", "groceries")[0].id
    assert store.delete_note("alice", str(note_id)) == 1
    assert [n.title for n in store.search_notes("alice", "")] == ["100% done"]
    assert len(store.search_notes("bob", "")) == 1


# --- sqli-001: search_notes --------------------------------------------------

SEARCH_PAYLOAD = "' OR 1=1 --"


def test_sqli_001_is_exploitable_in_vulnerable_variant() -> None:
    store = _seeded_store(VULNERABLE)
    leaked = {note.owner for note in store.search_notes("alice", SEARCH_PAYLOAD)}
    assert "bob" in leaked, "payload should leak another user's notes"


def test_sqli_001_payload_is_inert_in_secure_variant() -> None:
    store = _seeded_store(SECURE)
    assert store.search_notes("alice", SEARCH_PAYLOAD) == []


def test_secure_search_treats_like_wildcards_literally() -> None:
    store = _seeded_store(SECURE)
    assert [n.title for n in store.search_notes("alice", "%")] == ["100% done"]


# --- sqli-002: delete_note ---------------------------------------------------

DELETE_PAYLOAD = "0 OR 1=1"


def test_sqli_002_is_exploitable_in_vulnerable_variant() -> None:
    store = _seeded_store(VULNERABLE)
    deleted = store.delete_note("alice", DELETE_PAYLOAD)
    assert deleted == 3, "payload should delete every user's notes"
    assert store.search_notes("bob", "") == []


def test_sqli_002_payload_is_inert_in_secure_variant() -> None:
    store = _seeded_store(SECURE)
    assert store.delete_note("alice", DELETE_PAYLOAD) == 0
    assert len(store.search_notes("bob", "")) == 1
