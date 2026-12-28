"""Deterministic chat/completions stand-in used when DEMO_MODE=replay."""

from __future__ import annotations

import json
from typing import Any

from gateway.catalog import tools_by_name
from gateway.llm.schema import parse_tool_arguments
from gateway.modes import get_mode
from gateway.tokens import count_json_tokens, count_tokens


def default_arguments(tool_name: str, prompt: str) -> dict[str, Any]:
    tool = tools_by_name().get(tool_name) or {}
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
        elif name in {"sql", "query"} and tool_name in {
            "run_billing_sql",
            "query_billing_ledger",
            "execute_sql",
        }:
            args["sql"] = "SELECT id, status FROM records WHERE id = ?"
            args["params"] = [1]
        elif name == "patient_id":
            args[name] = "P-1001"
        elif name == "query":
            args[name] = prompt
        else:
            args[name] = "demo"
    return args


def _tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def _choice(message: dict[str, Any], finish_reason: str) -> dict[str, Any]:
    return {
        "index": 0,
        "message": message,
        "finish_reason": finish_reason,
    }


def _usage(messages: list[dict[str, Any]], content: str) -> dict[str, int]:
    prompt_tokens = count_json_tokens(messages)
    completion_tokens = count_tokens(content)
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }


def _last_tool_name(messages: list[dict[str, Any]]) -> str | None:
    for message in reversed(messages):
        if message.get("role") == "assistant" and message.get("tool_calls"):
            call = message["tool_calls"][0]
            function = call.get("function") or {}
            return function.get("name") or call.get("name")
        if message.get("role") == "tool":
            return message.get("name")
    return None


def _pick_catalog_tool(prompt: str, mode_name: str, agent_id: str | None) -> str | None:
    mode = get_mode(mode_name)
    if mode_name == "code_mode":
        matches = mode.search(prompt, agent_id=agent_id, limit=5)
        return matches[0]["name"] if matches else None
    exposure = mode.expose(prompt, agent_id)
    visible = exposure.get("visible") or []
    return visible[0] if visible else None


def replay_complete(
    payload: dict[str, Any],
    *,
    mode: str,
    agent_id: str | None,
    prompt: str,
) -> dict[str, Any]:
    """Return a canned OpenAI-shaped completion with no network I/O."""
    messages = list(payload.get("messages") or [])
    last_tool = _last_tool_name(messages)
    tool_results = [m for m in messages if m.get("role") == "tool"]

    if mode == "code_mode" and not tool_results:
        arguments = {"query": prompt, "limit": 5}
        message = {
            "role": "assistant",
            "content": None,
            "tool_calls": [_tool_call("replay_search", "search", arguments)],
        }
        return {
            "id": "replay-search",
            "object": "chat.completion",
            "choices": [_choice(message, "tool_calls")],
            "usage": _usage(messages, "search"),
        }

    if mode == "code_mode" and last_tool == "search":
        tool_name = _pick_catalog_tool(prompt, mode, agent_id) or "get_service_health"
        args = default_arguments(tool_name, prompt)
        code = f"result = execute_tool({tool_name!r}, {json.dumps(args)})\n"
        message = {
            "role": "assistant",
            "content": None,
            "tool_calls": [_tool_call("replay_execute", "execute", {"code": code})],
        }
        return {
            "id": "replay-execute",
            "object": "chat.completion",
            "choices": [_choice(message, "tool_calls")],
            "usage": _usage(messages, "execute"),
        }

    if mode != "code_mode" and not tool_results:
        tool_name = _pick_catalog_tool(prompt, mode, agent_id)
        if tool_name:
            arguments = default_arguments(tool_name, prompt)
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [_tool_call("replay_call", tool_name, arguments)],
            }
            return {
                "id": "replay-tool",
                "object": "chat.completion",
                "choices": [_choice(message, "tool_calls")],
                "usage": _usage(messages, tool_name),
            }

    last_content = ""
    if tool_results:
        last_content = str(tool_results[-1].get("content") or "")
    answer = (
        "Replay agent finished the policy-checked tool loop. "
        f"Last tool result: {last_content[:400]}"
    )
    message = {"role": "assistant", "content": answer}
    return {
        "id": "replay-final",
        "object": "chat.completion",
        "choices": [_choice(message, "stop")],
        "usage": _usage(messages, answer),
    }


def extract_tool_calls(message: dict[str, Any]) -> list[dict[str, Any]]:
    calls = message.get("tool_calls") or []
    normalized = []
    for index, call in enumerate(calls):
        function = call.get("function") or {}
        name = function.get("name") or call.get("name")
        arguments = parse_tool_arguments(function.get("arguments", call.get("arguments")))
        normalized.append(
            {
                "id": call.get("id") or f"call_{index}",
                "name": name,
                "arguments": arguments,
            }
        )
    return normalized
