"""Sentinel's curated explanation and remediation text for each supported rule.

Bandit says *what* it matched ("possible SQL injection vector through
string-based query construction") but not how to fix it. This module is the
single place where that guidance is written. It is static, reviewed text, not
model output, and it is keyed by scanner rule id so the API can say exactly
which rule produced which advice.

The set of supported rules is deliberately small. A rule is only added here
together with a sample case that proves it fires (and a secure counterpart that
proves it stays quiet), so "supported" always means "tested".
"""

from dataclasses import dataclass

from sentinel_api.scanning.models import Category, Reference, Remediation


@dataclass(frozen=True)
class RuleGuidance:
    category: Category
    explanation: str
    remediation: Remediation


SQL_INJECTION = Category(
    id="sql-injection",
    name="SQL injection",
    cwe_id=89,
    cwe_url="https://cwe.mitre.org/data/definitions/89.html",
)

GUIDANCE: dict[str, RuleGuidance] = {
    "B608": RuleGuidance(
        category=SQL_INJECTION,
        explanation=(
            "The SQL statement is assembled with string formatting (f-string, % or "
            "+), so any value inserted into it becomes part of the SQL text. If that "
            "value can come from a user, a quote or keyword in it can change what the "
            "query does: read other users' rows, bypass a filter or modify data. "
            "Bandit matches the pattern statically; it does not know whether the "
            "inserted values are attacker-controlled."
        ),
        remediation=Remediation(
            summary="Pass values as bound parameters instead of formatting them into SQL.",
            steps=[
                "Replace each inserted value with a placeholder (? for sqlite3, %s for "
                "psycopg) and pass the values as the second argument to execute().",
                "For LIKE searches, add the % wildcards to the parameter value, not to "
                "the SQL text, and escape % and _ in user input if they should match "
                "literally.",
                "Identifiers such as column names or sort order cannot be parameters: "
                "choose them from a fixed allowlist in code instead.",
                "Validate types early, for example parse ids with int() before they "
                "reach the database layer.",
            ],
            references=[
                Reference(
                    title="OWASP SQL Injection Prevention Cheat Sheet",
                    url="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                ),
                Reference(
                    title="Python sqlite3: How to use placeholders to bind values",
                    url="https://docs.python.org/3/library/sqlite3.html#sqlite3-placeholders",
                ),
            ],
        ),
    ),
}

SUPPORTED_RULES: tuple[str, ...] = tuple(GUIDANCE)
