"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
TOOLS_PATH = ROOT / "benchmark" / "tools_50.json"
TASKS_PATH = ROOT / "benchmark" / "tasks.jsonl"
RESULTS_DIR = ROOT / "benchmark" / "results"
DASHBOARD_RESULTS = ROOT / "dashboard" / "public" / "results" / "latest.json"

DEMO_MODE = os.getenv("DEMO_MODE", "replay").strip().lower()
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8080"))
AUDIT_DB_PATH = Path(os.getenv("AUDIT_DB_PATH", str(ROOT / "data" / "audit.db")))

TRIM_TOP_K = int(os.getenv("TRIM_TOP_K", "8"))
TRIM_MIN_SCORE = float(os.getenv("TRIM_MIN_SCORE", "0.08"))

SANDBOX_CPU_SECONDS = int(os.getenv("SANDBOX_CPU_SECONDS", "2"))
SANDBOX_MEMORY_BYTES = int(os.getenv("SANDBOX_MEMORY_BYTES", str(512 * 1024 * 1024)))
SANDBOX_WALL_SECONDS = float(os.getenv("SANDBOX_WALL_SECONDS", "3"))

PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_MODES = ("native", "trimming", "code_mode")
