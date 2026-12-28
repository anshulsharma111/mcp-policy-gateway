"""Multi-turn LLM + MCP policy loop for replay, live, and BYOK demo modes."""

from __future__ import annotations

import json
from typing import Any, Mapping

import httpx

from gateway.config import get_max_agent_turns
from gateway.executor import execute_tool
from gateway.llm.client import LLMClientError, chat_completions
from gateway.llm.providers import LLMConfig, LLMConfigError, extract_byok_key, resolve_llm_config
from gateway.llm.redact import collect_secrets, redact_obj, redact_text
from gateway.llm.replay import extract_tool_calls, replay_complete
from gateway.llm.schema import mcp_tools_to_openai
from gateway.modes import get_mode
from gateway.modes.code_mode import CodeMode
from gateway.policy.engine import PolicyEngine
from gateway.policy.injection import inspect_request
from gateway.tokens import count_json_tokens, count_tokens

SYSTEM_PROMPT = (
    "You are the MCP Policy Gateway agent. Use only the tools exposed for this "
    "turn. Every tool call is checked by a two-layer policy engine before it "
    "runs. If a tool is blocked, explain the denial to the user and stop. "
    "Do not invent tool results."
)


class AgentError(Exception):
    def __init__(self, message: str, status_code: int = 400, details: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details or {}


def _usage_from_response(
    response: dict[str, Any],
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    assistant_message: dict[str, Any],
) -> dict[str, int]:
    usage = response.get("usage") or {}
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    if prompt_tokens is None:
        prompt_tokens = count_json_tokens(messages) + count_json_tokens(tools)
    if completion_tokens is None:
        completion_tokens = count_tokens(json.dumps(assistant_message, default=str))
    prompt_tokens = int(prompt_tokens)
    completion_tokens = int(completion_tokens)
    total = usage.get("total_tokens")
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": int(total) if total is not None else prompt_tokens + completion_tokens,
        "source": "provider" if usage.get("prompt_tokens") is not None else "tiktoken",
    }


def _assistant_message(response: dict[str, Any]) -> dict[str, Any]:
    choices = response.get("choices") or []
    if not choices:
        raise AgentError("provider returned no choices", 502)
    message = choices[0].get("message") or {}
    if not isinstance(message, dict):
        raise AgentError("provider returned an invalid assistant message", 502)
    return message


def _complete(
    *,
    demo_mode: str,
    config: LLMConfig | None,
    payload: dict[str, Any],
    mode: str,
    agent_id: str,
    prompt: str,
    transport: httpx.BaseTransport | None,
) -> dict[str, Any]:
    if demo_mode == "replay":
        return replay_complete(payload, mode=mode, agent_id=agent_id, prompt=prompt)
    if config is None:
        raise AgentError("LLM configuration is required outside replay mode", 500)
    return chat_completions(config, payload, transport=transport)


def _execute_mode_tool(
    *,
    mode_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    agent_id: str,
    prompt: str,
    engine: PolicyEngine,
) -> dict[str, Any]:
    mode = get_mode(mode_name)

    layer1 = engine.layer1_headers(agent_id=agent_id, method="tools/call", name=tool_name)
    if not layer1.allowed:
        return {"ok": False, "blocked": True, "policy": layer1.as_dict()}

    decision = engine.inspect_tool_invocation(
        agent_id=agent_id,
        tool_name=tool_name,
        arguments=arguments,
        user_text=prompt,
    )
    if not decision.allowed:
        return {"ok": False, "blocked": True, "policy": decision.as_dict()}

    if mode_name == "code_mode":
        return CodeMode().call(tool_name, arguments, agent_id=agent_id, engine=engine)

    if mode_name == "trimming":
        visible = mode.visible_names(prompt, agent_id)
        if tool_name not in visible:
            return {
                "ok": False,
                "blocked": True,
                "error": f"tool {tool_name} was hidden by schema trimming",
                "visible": visible,
            }

    result = execute_tool(tool_name, arguments)
    return result


def run_agent(
    *,
    prompt: str,
    mode: str,
    agent_id: str,
    demo_mode: str,
    headers: Mapping[str, str] | None = None,
    messages: list[dict[str, Any]] | None = None,
    transport: httpx.BaseTransport | None = None,
    max_turns: int | None = None,
) -> dict[str, Any]:
    """Drive a bounded tool-calling loop through the shared PolicyEngine."""
    if not prompt or not str(prompt).strip():
        raise AgentError("prompt is required", 400)
    prompt = str(prompt).strip()

    injection = inspect_request(user_text=prompt)
    engine = PolicyEngine(mode=mode, audit_enabled=True)
    if not injection.allowed:
        decision = engine.layer2_body(
            agent_id=agent_id,
            header_method="tools/list",
            header_name=None,
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            user_text=prompt,
        )
        raise AgentError(
            decision.reason,
            403,
            {"policy": decision.as_dict()},
        )

    secrets: list[str] = []
    config: LLMConfig | None = None
    if demo_mode in {"live", "byok"}:
        try:
            config = resolve_llm_config(demo_mode=demo_mode, headers=headers)
        except LLMConfigError as exc:
            raise AgentError(str(exc), 401 if "requires" in str(exc) else 400) from None
        secrets = collect_secrets(config.api_key, extract_byok_key(headers))

    history: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    if messages:
        history.extend(messages)
    if not any(item.get("role") == "user" for item in history):
        history.append({"role": "user", "content": prompt})

    turns: list[dict[str, Any]] = []
    tool_trace: list[dict[str, Any]] = []
    usage_total = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    usage_source = "tiktoken" if demo_mode == "replay" else "provider"
    limit = max_turns or get_max_agent_turns()
    final_answer = ""
    stopped_reason = "completed"

    try:
        for turn_no in range(1, limit + 1):
            exposure = get_mode(mode).expose(prompt, agent_id)
            openai_tools = mcp_tools_to_openai(exposure["tools"])
            payload = {
                "model": config.model if config else "replay",
                "messages": history,
                "tools": openai_tools,
                "tool_choice": "auto",
            }
            response = _complete(
                demo_mode=demo_mode,
                config=config,
                payload=payload,
                mode=mode,
                agent_id=agent_id,
                prompt=prompt,
                transport=transport,
            )
            assistant = _assistant_message(response)
            usage = _usage_from_response(response, history, openai_tools, assistant)
            usage_total["prompt_tokens"] += usage["prompt_tokens"]
            usage_total["completion_tokens"] += usage["completion_tokens"]
            usage_total["total_tokens"] += usage["total_tokens"]
            if demo_mode == "replay" or usage["source"] == "tiktoken":
                usage_source = "tiktoken"

            tool_calls = extract_tool_calls(assistant)
            history.append(
                {
                    "role": "assistant",
                    "content": assistant.get("content"),
                    **({"tool_calls": assistant.get("tool_calls")} if assistant.get("tool_calls") else {}),
                }
            )
            turn_record: dict[str, Any] = {
                "turn": turn_no,
                "visible": exposure["visible"],
                "hidden": exposure["hidden"],
                "schema_tokens": exposure["schema_tokens"],
                "usage": {k: usage[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens")},
                "tool_calls": [],
            }

            if not tool_calls:
                final_answer = assistant.get("content") or ""
                turns.append(turn_record)
                break

            for call in tool_calls:
                result = _execute_mode_tool(
                    mode_name=mode,
                    tool_name=call["name"],
                    arguments=call["arguments"],
                    agent_id=agent_id,
                    prompt=prompt,
                    engine=engine,
                )
                safe_result = redact_obj(result, secrets)
                trace = {
                    "id": call["id"],
                    "name": call["name"],
                    "arguments": redact_obj(call["arguments"], secrets),
                    "result": safe_result,
                    "blocked": bool(result.get("blocked"))
                    or (isinstance(result.get("policy"), dict) and not result["policy"].get("allowed", True)),
                }
                tool_trace.append(trace)
                turn_record["tool_calls"].append(trace)
                history.append(
                    {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "name": call["name"],
                        "content": json.dumps(safe_result, default=str),
                    }
                )
            turns.append(turn_record)
        else:
            stopped_reason = "max_turns"
            if not final_answer:
                final_answer = (
                    f"Stopped after {limit} agent turns without a final assistant message."
                )
    except LLMClientError as exc:
        raise AgentError(redact_text(str(exc), secrets), 502) from None

    public_provider = config.public_dict() if config else {
        "provider": "replay",
        "base_url": None,
        "model": "replay",
        "demo_mode": demo_mode,
    }

    result = {
        "ok": True,
        "answer": redact_text(final_answer, secrets),
        "mode": mode,
        "demo_mode": demo_mode,
        "agent_id": agent_id,
        "provider": public_provider,
        "usage": {**usage_total, "source": usage_source},
        "turns": turns,
        "tool_calls": tool_trace,
        "stopped_reason": stopped_reason,
        "max_turns": limit,
    }
    return redact_obj(result, secrets)
