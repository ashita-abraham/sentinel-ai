"""Data access for a tiny multi-user notes app.

SECURE variant: identical behaviour to ``vulnerable/notes_app/store.py`` for
legitimate input, but every value reaches SQLite as a bound parameter, so user
input can never change the structure of the query.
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
        # Fix for sqli-001: placeholders keep data and SQL separate. The LIKE
        # wildcards are added to the parameter value, not to the SQL text, and
        # ESCAPE makes a literal % or _ in the search term match itself.
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = self._db.execute(
            "SELECT id, owner, title, body FROM notes "
            "WHERE owner = ? AND title LIKE ? ESCAPE '\\'",
            (owner, f"%{escaped}%"),
        ).fetchall()
        return [Note(*row) for row in rows]

    def delete_note(self, owner: str, note_id: str) -> int:
        """Delete one of the owner's notes. Returns the number of rows deleted."""
        # Fix for sqli-002: validate the id as an integer, then bind it.
        try:
            parsed_id = int(note_id)
        except ValueError:
            return 0
        cursor = self._db.execute(
            "DELETE FROM notes WHERE owner = ? AND id = ?",
            (owner, parsed_id),
        )
        self._db.commit()
        return cursor.rowcount
