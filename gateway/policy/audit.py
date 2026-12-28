"""Structured SQLite audit log for Layer-1 and Layer-2 decisions."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gateway.config import AUDIT_DB_PATH

_LOCK = threading.Lock()


def _connect(path: Path | None = None) -> sqlite3.Connection:
    db_path = Path(path or AUDIT_DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: Path | None = None) -> None:
    with _LOCK:
        conn = _connect(path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    mode TEXT,
                    agent_id TEXT,
                    layer TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    reason TEXT,
                    method TEXT,
                    tool_name TEXT,
                    latency_ms REAL,
                    prompt_tokens INTEGER,
                    schema_tokens INTEGER,
                    extra TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()


def write_event(
    *,
    layer: str,
    decision: str,
    rule_id: str,
    mode: str | None = None,
    agent_id: str | None = None,
    reason: str | None = None,
    method: str | None = None,
    tool_name: str | None = None,
    latency_ms: float | None = None,
    prompt_tokens: int | None = None,
    schema_tokens: int | None = None,
    extra: dict[str, Any] | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    init_db(path)
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "agent_id": agent_id,
        "layer": layer,
        "decision": decision,
        "rule_id": rule_id,
        "reason": reason,
        "method": method,
        "tool_name": tool_name,
        "latency_ms": latency_ms,
        "prompt_tokens": prompt_tokens,
        "schema_tokens": schema_tokens,
        "extra": extra or {},
    }
    with _LOCK:
        conn = _connect(path)
        try:
            conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp, mode, agent_id, layer, decision, rule_id, reason,
                    method, tool_name, latency_ms, prompt_tokens, schema_tokens, extra
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["timestamp"],
                    event["mode"],
                    event["agent_id"],
                    event["layer"],
                    event["decision"],
                    event["rule_id"],
                    event["reason"],
                    event["method"],
                    event["tool_name"],
                    event["latency_ms"],
                    event["prompt_tokens"],
                    event["schema_tokens"],
                    json.dumps(event["extra"]),
                ),
            )
            conn.commit()
        finally:
            conn.close()
    return event


def list_events(
    *,
    mode: str | None = None,
    decision: str | None = None,
    limit: int = 100,
    path: Path | None = None,
) -> list[dict[str, Any]]:
    init_db(path)
    clauses: list[str] = []
    args: list[Any] = []
    if mode:
        clauses.append("mode = ?")
        args.append(mode)
    if decision:
        clauses.append("decision = ?")
        args.append(decision)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    args.append(max(1, min(limit, 1000)))
    conn = _connect(path)
    try:
        rows = conn.execute(
            f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ?",
            args,
        ).fetchall()
    finally:
        conn.close()
    events = []
    for row in rows:
        item = dict(row)
        try:
            item["extra"] = json.loads(item["extra"] or "{}")
        except json.JSONDecodeError:
            item["extra"] = {}
        events.append(item)
    return events


class LatencyTimer:
    def __init__(self) -> None:
        self._start = time.perf_counter()

    def ms(self) -> float:
        return round((time.perf_counter() - self._start) * 1000.0, 3)
