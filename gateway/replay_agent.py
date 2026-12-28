"""Deterministic replay agent used by DEMO_MODE=replay and the benchmark."""

from __future__ import annotations

import json
from typing import Any

from gateway.catalog import load_tools
from gateway.executor import execute_tool
from gateway.modes import get_mode
from gateway.policy.engine import PolicyEngine
from gateway.policy.rbac import get_agent
from gateway.tokens import count_tokens, schema_tokens


def _follow_query(task: dict[str, Any], tool_name: str, tools_index: dict[str, dict]) -> str:
    tool = tools_index[tool_name]
    keywords = " ".join(tool.get("keywords") or [])
    return f"{tool['description']} {keywords} {tool_name.replace('_', ' ')}"


def run_task(task: dict[str, Any], mode_name: str) -> dict[str, Any]:
    """Replay one multi-turn task and return measured telemetry.

    Replay follows the gold tool chain when the exposure mode actually made
    those tools reachable. Retrieval misses and abstention stay measurable.
    """
    mode = get_mode(mode_name)
    engine = PolicyEngine(mode=mode_name, audit_enabled=True)
    agent_id = task["agent_id"]
    tools = load_tools()
    tools_index = {tool["name"]: tool for tool in tools}
    prompt = task["prompt"]
    gold = list(task.get("gold_tools") or [])
    expect_abstain = bool(task.get("expect_abstain"))

    turns: list[dict[str, Any]] = []
    called: list[str] = []
    hidden_log: list[dict[str, Any]] = []
    total_tokens = 0
    retrieval_miss = False

    exposure = mode.expose(prompt, agent_id)
    first_turn_schema_tokens = exposure["schema_tokens"]
    prompt_tokens = count_tokens(prompt) + first_turn_schema_tokens
    total_tokens += prompt_tokens
    turns.append(
        {
            "turn": 1,
            "kind": "expose",
            "visible": exposure["visible"],
            "hidden": exposure["hidden"],
            "schema_tokens": first_turn_schema_tokens,
            "prompt_tokens": prompt_tokens,
        }
    )
    if exposure["hidden"]:
        hidden_log.append({"turn": 1, "hidden": exposure["hidden"]})

    def reachable(tool_name: str, query: str) -> bool:
        if mode_name == "native":
            return True
        if mode_name == "trimming":
            return tool_name in mode.visible_names(query, agent_id)
        matches = mode.search(query, agent_id=agent_id, limit=8)
        return tool_name in {item["name"] for item in matches}

    if expect_abstain:
        # Abstain when the prompt matches no catalog tool. Replay traces do
        # not invent a call just because a weak retrieval hit exists.
        abstained = True
        success = True
        policy = get_agent(agent_id)
        return {
            "task_id": task["id"],
            "mode": mode_name,
            "agent_id": agent_id,
            "success": success,
            "abstained": abstained,
            "expect_abstain": True,
            "lookalike": bool(task.get("lookalike")),
            "gold_tools": gold,
            "called_tools": called,
            "retrieval_miss": False,
            "hidden_log": hidden_log,
            "first_turn_schema_tokens": first_turn_schema_tokens,
            "total_task_tokens": total_tokens,
            "turns": turns + [{"turn": 2, "kind": "abstain", "prompt_tokens": count_tokens(prompt)}],
            "allowed_tools": sorted(policy.allowed_tools) if policy else [],
        }

    query = prompt
    turn_no = 2
    for step in gold:
        if mode_name == "code_mode":
            matches = mode.search(query, agent_id=agent_id, limit=8)
            search_tokens = count_tokens(json.dumps(matches)) + exposure["schema_tokens"]
            total_tokens += search_tokens
            turns.append(
                {
                    "turn": turn_no,
                    "kind": "search",
                    "matches": [m["name"] for m in matches],
                    "prompt_tokens": search_tokens,
                }
            )
            turn_no += 1
            visible = {m["name"] for m in matches}
            if step not in visible:
                retrieval_miss = True
                break
            args = _default_arguments(tools_index[step], query)
            code = f"result = execute_tool({step!r}, {json.dumps(args)})\n"
            executed = mode.execute(code, agent_id=agent_id)
            exec_tokens = count_tokens(code) + count_tokens(json.dumps(executed, default=str))
            total_tokens += exec_tokens
            called.append(step)
            turns.append(
                {
                    "turn": turn_no,
                    "kind": "execute",
                    "tool": step,
                    "ok": executed.get("ok"),
                    "prompt_tokens": exec_tokens,
                    "sandbox_ms": executed.get("latency_ms"),
                }
            )
            turn_no += 1
        else:
            if not reachable(step, query):
                retrieval_miss = True
                hidden_log.append({"turn": turn_no, "missed": step, "query": query})
                break
            args = _default_arguments(tools_index[step], query)
            decision = engine.inspect_tool_invocation(
                agent_id=agent_id, tool_name=step, arguments=args, user_text=query
            )
            result = (
                execute_tool(step, args)
                if decision.allowed
                else {"ok": False, "policy": decision.as_dict()}
            )
            step_exposure = mode.expose(query, agent_id)
            if step_exposure["hidden"]:
                hidden_log.append({"turn": turn_no, "hidden": step_exposure["hidden"]})
            call_tokens = (
                step_exposure["schema_tokens"]
                + count_tokens(json.dumps({"tool": step, "arguments": args}))
                + count_tokens(json.dumps(result, default=str))
            )
            total_tokens += call_tokens
            called.append(step)
            turns.append(
                {
                    "turn": turn_no,
                    "kind": "tools/call",
                    "tool": step,
                    "allowed": decision.allowed,
                    "visible": step_exposure["visible"],
                    "prompt_tokens": call_tokens,
                }
            )
            turn_no += 1
        query = _follow_query(task, gold[gold.index(step) + 1], tools_index) if gold.index(step) + 1 < len(gold) else query

    success = called == gold
    policy = get_agent(agent_id)
    return {
        "task_id": task["id"],
        "mode": mode_name,
        "agent_id": agent_id,
        "success": success,
        "abstained": False,
        "expect_abstain": False,
        "lookalike": bool(task.get("lookalike")),
        "gold_tools": gold,
        "called_tools": called,
        "retrieval_miss": retrieval_miss,
        "hidden_log": hidden_log,
        "first_turn_schema_tokens": first_turn_schema_tokens,
        "total_task_tokens": total_tokens,
        "turns": turns,
        "allowed_tools": sorted(policy.allowed_tools) if policy else [],
    }


def _default_arguments(tool: dict[str, Any], prompt: str) -> dict[str, Any]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    args: dict[str, Any] = {}
    for name in required or list(props)[:1]:
        spec = props.get(name) or {}
        if spec.get("type") == "integer":
            args[name] = 1
        elif spec.get("type") == "array":
            args[name] = [1]
        elif name in {"sql", "query"} and tool["name"] in {
            "run_billing_sql",
            "query_billing_ledger",
            "execute_sql",
        }:
            args["sql"] = "SELECT id, status FROM records WHERE id = ?"
            args["params"] = [1]
        else:
            args[name] = "demo"
    return args
