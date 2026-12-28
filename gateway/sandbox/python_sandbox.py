"""Two-layer sandbox: AST allowlist, then isolated subprocess with SIGKILL."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from gateway.config import (
    ROOT,
    SANDBOX_CPU_SECONDS,
    SANDBOX_MEMORY_BYTES,
    SANDBOX_WALL_SECONDS,
)
from gateway.policy.rbac import get_agent
from gateway.sandbox.ast_guard import validate_ast


@dataclass
class SandboxResult:
    allowed: bool
    ok: bool
    rule_id: str
    reason: str
    result: Any = None
    stdout: str = ""
    calls: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    killed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "ok": self.ok,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "result": self.result,
            "stdout": self.stdout,
            "calls": self.calls,
            "latency_ms": self.latency_ms,
            "killed": self.killed,
        }


def _kill_process_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_sandboxed(
    code: str,
    *,
    agent_id: str | None = "demo_agent",
    wall_seconds: float | None = None,
    cpu_seconds: int | None = None,
    memory_bytes: int | None = None,
) -> SandboxResult:
    started = time.perf_counter()
    ast_result = validate_ast(code)
    if not ast_result.allowed:
        return SandboxResult(
            allowed=False,
            ok=False,
            rule_id=ast_result.rule_id,
            reason=ast_result.reason,
            latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
        )

    policy = get_agent(agent_id)
    allowed_tools = sorted(policy.allowed_tools) if policy else []
    job = {
        "code": code,
        "agent_id": agent_id,
        "allowed_tools": allowed_tools,
        "cpu_seconds": cpu_seconds or SANDBOX_CPU_SECONDS,
        "memory_bytes": memory_bytes or SANDBOX_MEMORY_BYTES,
    }
    python_paths = [str(ROOT)]
    python_paths.extend(p for p in sys.path if p and p not in python_paths)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "PYTHONPATH": os.pathsep.join(python_paths),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": os.environ.get("HOME", "/tmp"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "0",
    }
    timeout = wall_seconds if wall_seconds is not None else SANDBOX_WALL_SECONDS
    proc = subprocess.Popen(
        [sys.executable, "-m", "gateway.sandbox.worker"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(ROOT),
        env=env,
        start_new_session=True,
        text=True,
    )
    killed = False
    try:
        stdout, stderr = proc.communicate(json.dumps(job), timeout=timeout)
    except subprocess.TimeoutExpired:
        killed = True
        _kill_process_group(proc)
        try:
            stdout, stderr = proc.communicate(timeout=1)
        except Exception:
            stdout, stderr = "", "killed"
        return SandboxResult(
            allowed=True,
            ok=False,
            rule_id="SBX-WALL-TIMEOUT",
            reason="sandbox wall-clock timeout; worker received SIGKILL",
            latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
            killed=True,
        )

    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    if proc.returncode in {-signal.SIGKILL, -signal.SIGXCPU, 137, 152} or killed:
        return SandboxResult(
            allowed=True,
            ok=False,
            rule_id="SBX-RESOURCE-KILL",
            reason="worker terminated by CPU/memory limit or SIGKILL",
            latency_ms=latency_ms,
            killed=True,
        )
    if not stdout:
        return SandboxResult(
            allowed=True,
            ok=False,
            rule_id="SBX-WORKER-EMPTY",
            reason=(stderr or "worker produced no output")[:300],
            latency_ms=latency_ms,
        )
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return SandboxResult(
            allowed=True,
            ok=False,
            rule_id="SBX-WORKER-BAD-JSON",
            reason="worker returned non-JSON output",
            latency_ms=latency_ms,
        )
    return SandboxResult(
        allowed=True,
        ok=bool(payload.get("ok")),
        rule_id="SBX-ALLOW" if payload.get("ok") else "SBX-RUNTIME-ERROR",
        reason="sandbox execution completed" if payload.get("ok") else str(payload.get("error")),
        result=payload.get("result"),
        stdout=payload.get("stdout") or "",
        calls=payload.get("calls") or [],
        latency_ms=latency_ms,
    )
