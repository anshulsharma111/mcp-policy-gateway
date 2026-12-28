"""Isolated subprocess worker for Mode C. No network or filesystem helpers."""

from __future__ import annotations

import json
import os
import sys
import traceback


def _apply_limits(cpu_seconds: int, memory_bytes: int) -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    except Exception:
        pass


def _safe_builtins() -> dict:
    return {
        "abs": abs,
        "all": all,
        "any": any,
        "bool": bool,
        "dict": dict,
        "enumerate": enumerate,
        "filter": filter,
        "float": float,
        "int": int,
        "isinstance": isinstance,
        "len": len,
        "list": list,
        "map": map,
        "max": max,
        "min": min,
        "range": range,
        "reversed": reversed,
        "round": round,
        "set": set,
        "sorted": sorted,
        "str": str,
        "sum": sum,
        "tuple": tuple,
        "zip": zip,
        "True": True,
        "False": False,
        "None": None,
        "print": print,
        "Exception": Exception,
        "ValueError": ValueError,
        "KeyError": KeyError,
        "TypeError": TypeError,
        "RuntimeError": RuntimeError,
    }


def main() -> int:
    raw = sys.stdin.read()
    try:
        job = json.loads(raw)
    except json.JSONDecodeError:
        sys.stdout.write(json.dumps({"ok": False, "error": "invalid worker job"}))
        return 2

    _apply_limits(int(job.get("cpu_seconds", 2)), int(job.get("memory_bytes", 512 * 1024 * 1024)))

    # Import after limits so a runaway import cannot precede the sandbox.
    from gateway.executor import execute_tool
    from gateway.policy.engine import PolicyEngine
    from gateway.sandbox.tool_catalog import TypedTools, search_catalog

    agent_id = job.get("agent_id")
    allowed = set(job.get("allowed_tools") or [])
    engine = PolicyEngine(mode="code_mode", audit_enabled=False)
    calls: list[dict] = []

    def _search(query: str, limit: int = 5):
        return search_catalog(str(query), int(limit), allowed=allowed or None)

    def _execute_tool(name: str, arguments: dict | None = None):
        arguments = arguments or {}
        if allowed and name not in allowed:
            raise RuntimeError(f"tool {name} is not allowed for this agent")
        decision = engine.inspect_tool_invocation(
            agent_id=agent_id, tool_name=name, arguments=arguments
        )
        if not decision.allowed:
            raise RuntimeError(f"policy blocked {name}: {decision.rule_id}")
        result = execute_tool(name, arguments)
        calls.append({"tool": name, "arguments": arguments, "ok": result.get("ok", False)})
        return result

    tools = TypedTools(_execute_tool)
    stdout_chunks: list[str] = []

    def _print(*args, **kwargs):
        stdout_chunks.append(" ".join(str(a) for a in args))

    env = {
        "__builtins__": _safe_builtins(),
        "search": _search,
        "catalog_search": _search,
        "execute_tool": _execute_tool,
        "tools": tools,
        "print": _print,
        "result": None,
    }
    env["__builtins__"]["print"] = _print

    try:
        exec(compile(job["code"], "<sandbox>", "exec"), env, env)  # noqa: S102
        payload = {
            "ok": True,
            "result": env.get("result"),
            "stdout": "\n".join(stdout_chunks),
            "calls": calls,
        }
    except Exception as exc:
        payload = {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(limit=4),
            "stdout": "\n".join(stdout_chunks),
            "calls": calls,
        }
    sys.stdout.write(json.dumps(payload, default=str))
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    # Strip leftover environment the parent may have missed.
    for key in list(os.environ):
        if key not in {"PYTHONPATH", "PATH", "LANG", "LC_ALL", "HOME"}:
            os.environ.pop(key, None)
    raise SystemExit(main())
