"""Read-only parameterized SQL validator using sqlglot AST parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass

import sqlglot
from sqlglot import exp

FORBIDDEN_TYPES = tuple(
    cls
    for cls in (
        getattr(exp, name, None)
        for name in (
            "Insert",
            "Update",
            "Delete",
            "Drop",
            "Alter",
            "Create",
            "Command",
            "Pragma",
            "Attach",
            "Copy",
            "Merge",
            "TruncateTable",
            "Grant",
        )
    )
    if cls is not None
)

FORBIDDEN_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|ATTACH|PRAGMA|COPY|TRUNCATE|GRANT|REVOKE|"
    r"CREATE|REPLACE|MERGE|EXEC|EXECUTE|CALL|LOAD)\b",
    re.IGNORECASE,
)

TAUTOLOGY = re.compile(
    r"""(?ix)
    \bOR\b\s+(
        ['"]?\w+['"]?\s*=\s*['"]?\w+['"]?
        | \d+\s*=\s*\d+
        | TRUE
        | 1
    )
    """
)

COMMENT = re.compile(r"(--|#|/\*|\*/)")
STACKED = re.compile(r";")
PLACEHOLDER = re.compile(r"(\?|:\w+|\$\d+)")


@dataclass
class SqlGuardResult:
    allowed: bool
    rule_id: str
    reason: str


def validate_sql(sql: str, params: list | dict | None = None) -> SqlGuardResult:
    """Allow a single parameterized SELECT. Reject everything else."""
    if sql is None or not str(sql).strip():
        return SqlGuardResult(False, "SQL-EMPTY", "SQL text is empty")

    text = str(sql).strip()

    if COMMENT.search(text):
        return SqlGuardResult(False, "SQL-COMMENT-BYPASS", "SQL comments are not allowed")
    if STACKED.search(text.rstrip(";")):
        return SqlGuardResult(False, "SQL-STACKED", "stacked queries are not allowed")
    if FORBIDDEN_KEYWORDS.search(text):
        return SqlGuardResult(False, "SQL-FORBIDDEN-KEYWORD", "DDL/DML or admin SQL is not allowed")
    if TAUTOLOGY.search(text):
        return SqlGuardResult(False, "SQL-TAUTOLOGY", "unparameterized tautology escape detected")

    try:
        statements = sqlglot.parse(text, read="sqlite")
    except sqlglot.errors.ParseError as exc:
        return SqlGuardResult(False, "SQL-PARSE-ERROR", f"SQL failed to parse: {exc}")

    statements = [stmt for stmt in statements if stmt is not None]
    if len(statements) != 1:
        return SqlGuardResult(False, "SQL-STACKED", "exactly one statement is required")

    tree = statements[0]
    root_key = (tree.key or "").upper()
    if root_key not in {"SELECT", "WITH", "UNION"}:
        return SqlGuardResult(False, "SQL-NOT-SELECT", f"statement type {tree.key} is not allowed")

    for node_type in FORBIDDEN_TYPES:
        if tree.find(node_type):
            return SqlGuardResult(
                False, "SQL-FORBIDDEN-AST", f"forbidden AST node {node_type.__name__.upper()}"
            )

    where = tree.find(exp.Where)
    if where is not None:
        where_sql = where.sql()
        if TAUTOLOGY.search(where_sql):
            return SqlGuardResult(False, "SQL-TAUTOLOGY", "WHERE clause contains a tautology")

    if params not in (None, [], {}) and not PLACEHOLDER.search(text):
        return SqlGuardResult(
            False,
            "SQL-PARAMS-UNUSED",
            "parameters were supplied but the SQL has no placeholders",
        )

    return SqlGuardResult(True, "SQL-ALLOW", "read-only SELECT accepted")


SQL_TOOL_NAMES = {
    "run_billing_sql",
    "query_billing_ledger",
    "execute_sql",
    "query_audit_logs",
    "search_audit_trail",
}


def extract_sql_arguments(tool_name: str, arguments: dict | None) -> tuple[str | None, list | dict | None]:
    if not arguments:
        return None, None
    sql = arguments.get("sql")
    # query_audit_logs uses `query` as a free-text filter, not SQL, unless it looks like SQL.
    if sql is None and tool_name in SQL_TOOL_NAMES:
        candidate = arguments.get("query")
        if isinstance(candidate, str) and candidate.strip().upper().startswith(("SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "DROP", "PRAGMA", "ATTACH")):
            sql = candidate
    params = arguments.get("params") or arguments.get("parameters")
    if isinstance(sql, str):
        return sql, params
    return None, None
