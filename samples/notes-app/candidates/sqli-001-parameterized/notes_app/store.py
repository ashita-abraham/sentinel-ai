"""Data access for a tiny multi-user notes app.

WARNING: deliberately vulnerable. ``search_notes`` (seeded case ``sqli-001``)
and ``delete_note`` (``sqli-002``) build SQL by inserting user input into the
query text. Never deploy this code or expose it on a network.
"""

import sqlite3
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    owner TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL
)
"""


@dataclass(frozen=True)
class Note:
    id: int
    owner: str
    title: str
    body: str


class NoteStore:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection
        self._db.execute(SCHEMA)

    def add_note(self, owner: str, title: str, body: str) -> int:
        cursor = self._db.execute(
            "INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)",
            (owner, title, body),
        )
        self._db.commit()
        return int(cursor.lastrowid or 0)

    def search_notes(self, owner: str, term: str) -> list[Note]:
        """Return the owner's notes whose title contains ``term``."""
        # Candidate fix: placeholders keep data and SQL separate. Wildcards go
        # into the parameter value; ESCAPE makes a literal % or _ match itself.
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = self._db.execute(
            "SELECT id, owner, title, body FROM notes "
            "WHERE owner = ? AND title LIKE ? ESCAPE '\\'",
            (owner, f"%{escaped}%"),
        ).fetchall()
        return [Note(*row) for row in rows]

    def delete_note(self, owner: str, note_id: str) -> int:
        """Delete one of the owner's notes. Returns the number of rows deleted."""
        # sqli-002: ``note_id`` arrives as text (for example from a URL) and is
        # %-formatted into the statement unquoted. ``0 OR 1=1`` turns the WHERE
        # clause into "owner matches, or always true" and deletes every note.
        statement = "DELETE FROM notes WHERE owner = '%s' AND id = %s" % (owner, note_id)
        cursor = self._db.execute(statement)
        self._db.commit()
        return cursor.rowcount
