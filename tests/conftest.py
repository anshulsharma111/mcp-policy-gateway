from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("DEMO_MODE", "replay")
os.environ["AUDIT_DB_PATH"] = str(ROOT / "data" / "test_audit.db")


@pytest.fixture(autouse=True)
def _fresh_audit(tmp_path, monkeypatch):
    db = tmp_path / "audit.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(db))
    from gateway import config
    from gateway.policy import audit

    config.AUDIT_DB_PATH = db
    audit.AUDIT_DB_PATH = db
    audit.init_db(db)
    yield
