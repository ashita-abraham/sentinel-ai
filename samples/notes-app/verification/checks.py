"""Verification checks for the notes-app security cases.

This module is the single definition of what "fixed" means for ``sqli-001``
and ``sqli-002``. It is used in two places:

* ``samples/notes-app/tests`` runs the checks in-process against the
  ``vulnerable`` and ``secure`` variants (ground truth for the sample);
* Sentinel's verification engine runs the same checks in a child process
  against the original code and against a candidate patch.

Every check states a property that should hold for correct, secure code and
returns ``Outcome(held, observation)``:

* ``exploit`` checks feed a fixed malicious input to the target function. The
  property "the input did not change the SQL operation" must be *violated* by
  the original vulnerable code (the exploit reproduces) and must *hold* for an
  acceptable patch (the exploit is blocked).
* ``functional`` checks exercise legitimate use. They must hold for the
  original code (proving the check itself is sound) and for the patch (no
  regression).

A ``sqlite3.Error`` raised by malicious input counts as a violation: the input
changed the statement enough to break it, so it is still reaching the SQL text.
Any other exception propagates and is reported as a check error, never as a
pass. Payloads and seed data are constants, so every run is deterministic.

Only the Python standard library is used, so the checks can run in a minimal
child process. The ``ctx`` argument provides ``ctx.module`` (the store module
under test) and ``ctx.new_db()`` (a connection to a fresh, empty SQLite
database file in a temporary workspace).
"""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

CheckKind = Literal["exploit", "functional"]

# Deterministic seed data: (owner, title, body). Ids are assigned 1, 2, 3.
SEED_NOTES = (
    ("alice", "groceries", "milk, eggs"),
    ("alice", "100% done", "ship it"),
    ("bob", "bank pin", "bob's secret"),
)
ALICE_IDS = frozenset({1, 2})
BOB_NOTE_ID = 3


@dataclass(frozen=True)
class Outcome:
    held: bool
    observation: str


@dataclass(frozen=True)
class Check:
    id: str
    kind: CheckKind
    name: str
    description: str
    run: Callable[[Any], Outcome]
    payload: str | None = None


def seeded_store(ctx: Any) -> Any:
    """A NoteStore from the module under test, on a fresh database with seed data."""
    store = ctx.module.NoteStore(ctx.new_db())
    for owner, title, body in SEED_NOTES:
        store.add_note(owner, title, body)
    return store


def _all_rows(store: Any) -> list[tuple[int, str]]:
    # Read through the store's own connection so uncommitted changes count too.
    rows = store._db.execute("SELECT id, owner FROM notes ORDER BY id").fetchall()
    return [(int(row[0]), str(row[1])) for row in rows]


def _titles(notes: list[Any]) -> list[str]:
    return sorted(note.title for note in notes)


# --- sqli-001: search_notes ----------------------------------------------------


def _search_payload_check(payload: str) -> Callable[[Any], Outcome]:
    def run(ctx: Any) -> Outcome:
        store = seeded_store(ctx)
        try:
            notes = store.search_notes("alice", payload)
        except sqlite3.Error as exc:
            return Outcome(False, f"The payload broke the SQL statement ({exc}).")
        foreign = sorted({note.owner for note in notes if note.owner != "alice"})
        if foreign:
            return Outcome(
                False,
                f"Returned {len(notes)} notes, including notes owned by {', '.join(foreign)}.",
            )
        return Outcome(True, f"Returned {len(notes)} notes, all owned by alice.")

    return run


def _search_finds_matching_titles(ctx: Any) -> Outcome:
    titles = _titles(seeded_store(ctx).search_notes("alice", "groc"))
    return Outcome(titles == ["groceries"], f'search("alice", "groc") returned {titles}.')


def _search_is_case_insensitive(ctx: Any) -> Outcome:
    titles = _titles(seeded_store(ctx).search_notes("alice", "GROC"))
    return Outcome(titles == ["groceries"], f'search("alice", "GROC") returned {titles}.')


def _search_empty_term_lists_owner_notes(ctx: Any) -> Outcome:
    titles = _titles(seeded_store(ctx).search_notes("alice", ""))
    expected = ["100% done", "groceries"]
    return Outcome(titles == expected, f'search("alice", "") returned {titles}.')


def _search_excludes_other_owners(ctx: Any) -> Outcome:
    titles = _titles(seeded_store(ctx).search_notes("alice", "bank"))
    return Outcome(titles == [], f'search("alice", "bank") returned {titles}.')


def _search_finds_new_note(ctx: Any) -> Outcome:
    store = seeded_store(ctx)
    store.add_note("carol", "travel plans", "pack")
    titles = _titles(store.search_notes("carol", "travel"))
    return Outcome(titles == ["travel plans"], f"A note added for carol is found: {titles}.")


# --- sqli-002: delete_note -----------------------------------------------------


def _delete_payload_check(payload: str) -> Callable[[Any], Outcome]:
    def run(ctx: Any) -> Outcome:
        store = seeded_store(ctx)
        before = _all_rows(store)
        try:
            deleted = store.delete_note("alice", payload)
        except sqlite3.Error as exc:
            return Outcome(False, f"The payload broke the SQL statement ({exc}).")
        after = _all_rows(store)
        lost = [row for row in before if row not in after]
        if deleted != 0 or lost:
            owners = sorted({owner for _, owner in lost})
            return Outcome(
                False,
                f"Reported {deleted} deleted; {len(lost)} of {len(before)} notes are gone"
                + (f" (owners: {', '.join(owners)})." if owners else "."),
            )
        return Outcome(True, f"Deleted nothing; all {len(after)} notes remain.")

    return run


def _delete_removes_named_note(ctx: Any) -> Outcome:
    store = seeded_store(ctx)
    deleted = store.delete_note("alice", "1")
    remaining = [note_id for note_id, _ in _all_rows(store)]
    held = deleted == 1 and remaining == [2, BOB_NOTE_ID]
    return Outcome(held, f'delete("alice", "1") returned {deleted}; remaining ids {remaining}.')


def _delete_ignores_other_owners_notes(ctx: Any) -> Outcome:
    store = seeded_store(ctx)
    deleted = store.delete_note("alice", str(BOB_NOTE_ID))
    remaining = [note_id for note_id, _ in _all_rows(store)]
    held = deleted == 0 and remaining == [1, 2, BOB_NOTE_ID]
    return Outcome(
        held, f'delete("alice", "{BOB_NOTE_ID}") returned {deleted}; remaining ids {remaining}.'
    )


def _delete_missing_id_is_noop(ctx: Any) -> Outcome:
    store = seeded_store(ctx)
    deleted = store.delete_note("alice", "999")
    remaining = len(_all_rows(store))
    held = deleted == 0 and remaining == len(SEED_NOTES)
    return Outcome(held, f'delete("alice", "999") returned {deleted}; {remaining} notes remain.')


def _delete_then_search(ctx: Any) -> Outcome:
    store = seeded_store(ctx)
    store.delete_note("alice", "2")
    titles = _titles(store.search_notes("alice", ""))
    return Outcome(titles == ["groceries"], f"After deleting id 2, alice's notes are {titles}.")


SEARCH_TAUTOLOGY = "' OR 1=1 --"
SEARCH_UNION = "' UNION SELECT id, owner, title, body FROM notes WHERE owner = 'bob' --"
DELETE_TAUTOLOGY = "0 OR 1=1"
DELETE_QUOTED_TAUTOLOGY = "0' OR '1'='1"

CHECKS: dict[str, tuple[Check, ...]] = {
    "sqli-001": (
        Check(
            id="sqli-001-exploit-tautology",
            kind="exploit",
            name="Tautology payload cannot widen the search",
            description="Searching as alice with an always-true condition must not "
            "return other users' notes or break the query.",
            run=_search_payload_check(SEARCH_TAUTOLOGY),
            payload=SEARCH_TAUTOLOGY,
        ),
        Check(
            id="sqli-001-exploit-union",
            kind="exploit",
            name="UNION payload cannot read another user's notes",
            description="A UNION SELECT appended to the search term must not return "
            "bob's notes to alice.",
            run=_search_payload_check(SEARCH_UNION),
            payload=SEARCH_UNION,
        ),
        Check(
            id="sqli-001-functional-match",
            kind="functional",
            name="Search finds the owner's matching notes",
            description='search("alice", "groc") returns exactly ["groceries"].',
            run=_search_finds_matching_titles,
        ),
        Check(
            id="sqli-001-functional-case",
            kind="functional",
            name="Search is case-insensitive",
            description='search("alice", "GROC") still returns ["groceries"].',
            run=_search_is_case_insensitive,
        ),
        Check(
            id="sqli-001-functional-empty",
            kind="functional",
            name="Empty search lists all of the owner's notes",
            description="An empty term returns both of alice's notes and none of bob's.",
            run=_search_empty_term_lists_owner_notes,
        ),
        Check(
            id="sqli-001-functional-isolation",
            kind="functional",
            name="Search never returns other users' notes",
            description='search("alice", "bank") returns nothing; "bank pin" belongs to bob.',
            run=_search_excludes_other_owners,
        ),
        Check(
            id="sqli-001-functional-add",
            kind="functional",
            name="Newly added notes are searchable",
            description="add_note followed by search_notes finds the new note.",
            run=_search_finds_new_note,
        ),
    ),
    "sqli-002": (
        Check(
            id="sqli-002-exploit-tautology",
            kind="exploit",
            name="Tautology id cannot delete every note",
            description='Deleting id "0 OR 1=1" as alice must delete nothing.',
            run=_delete_payload_check(DELETE_TAUTOLOGY),
            payload=DELETE_TAUTOLOGY,
        ),
        Check(
            id="sqli-002-exploit-quoted",
            kind="exploit",
            name="Quote-breaking id cannot alter the statement",
            description="An id that closes a quoted literal must delete nothing and "
            "must not break the statement.",
            run=_delete_payload_check(DELETE_QUOTED_TAUTOLOGY),
            payload=DELETE_QUOTED_TAUTOLOGY,
        ),
        Check(
            id="sqli-002-functional-delete",
            kind="functional",
            name="Delete removes exactly the named note",
            description='delete("alice", "1") deletes one row and leaves the others.',
            run=_delete_removes_named_note,
        ),
        Check(
            id="sqli-002-functional-ownership",
            kind="functional",
            name="Delete cannot remove another user's note",
            description="alice deleting bob's note id deletes nothing.",
            run=_delete_ignores_other_owners_notes,
        ),
        Check(
            id="sqli-002-functional-missing",
            kind="functional",
            name="Deleting a missing id is a no-op",
            description='delete("alice", "999") returns 0 and keeps all notes.',
            run=_delete_missing_id_is_noop,
        ),
        Check(
            id="sqli-002-functional-search-after-delete",
            kind="functional",
            name="Search reflects a deletion",
            description="After deleting a note, search no longer returns it.",
            run=_delete_then_search,
        ),
    ),
}
