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
SUPPORTED_DEMO_MODES = ("replay", "live", "byok")
SUPPORTED_LLM_PROVIDERS = ("openrouter", "groq", "gemini", "openai", "custom")

# Bound the live/BYOK tool-calling loop so a runaway model cannot spin forever.
MAX_AGENT_TURNS = int(os.getenv("MAX_AGENT_TURNS", "5"))
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))


def get_demo_mode() -> str:
    """Read DEMO_MODE at call time so tests can switch replay/live/byok."""
    value = os.getenv("DEMO_MODE", DEMO_MODE).strip().lower()
    return value if value in SUPPORTED_DEMO_MODES else "replay"


def get_max_agent_turns() -> int:
    try:
        return max(1, int(os.getenv("MAX_AGENT_TURNS", str(MAX_AGENT_TURNS))))
    except ValueError:
        return MAX_AGENT_TURNS
