"""FastAPI MCP policy gateway."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from pydantic import BaseModel, Field

from gateway import config
from gateway.catalog import load_tools
from gateway.executor import execute_tool
from gateway.llm.agent import AgentError, run_agent
from gateway.llm.redact import SECRET_HEADER_NAMES, redact_obj, redact_text
from gateway.modes import get_mode
from gateway.modes.code_mode import CodeMode
from gateway.policy import audit
from gateway.policy.engine import PolicyEngine
from gateway.replay_agent import run_task
from gateway.tokens import count_json_tokens

app = FastAPI(
    title="MCP Policy Gateway",
    version="1.0.0",
    description="Three MCP tool-exposure modes behind one two-layer policy engine.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BYOK_HEADERS = tuple(sorted(SECRET_HEADER_NAMES | {"x-provider-api-key", "authorization"}))


class AgentRunRequest(BaseModel):
    prompt: str
    mode: str = "native"
    agent_id: str | None = None
    messages: list[dict[str, Any]] | None = None
    max_turns: int | None = Field(default=None, ge=1, le=20)


@app.on_event("startup")
def _startup() -> None:
    audit.init_db()
    load_tools()


def _header(request: Request, name: str) -> str | None:
    value = request.headers.get(name)
    return value.strip() if value else None


def _redact_headers(request: Request) -> dict[str, str]:
    redacted = {}
    for key, value in request.headers.items():
        if key.lower() in BYOK_HEADERS:
            redacted[key] = "[redacted]"
        else:
            redacted[key] = value
    return redacted


def _request_secrets(request: Request) -> list[str]:
    secrets: list[str] = []
    for name in BYOK_HEADERS:
        value = request.headers.get(name)
        if value:
            secrets.append(value)
            if value.lower().startswith("bearer "):
                secrets.append(value[7:].strip())
    live_key = os.getenv("LLM_API_KEY")
    if live_key:
        secrets.append(live_key)
    return [item for item in secrets if item]


def _jsonrpc_error(req_id: Any, code: int, message: str, status: int, data: dict | None = None) -> JSONResponse:
    error: dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = data
    return JSONResponse(
        {"jsonrpc": "2.0", "id": req_id, "error": error},
        status_code=status,
    )


@app.middleware("http")
async def layer1_header_rbac(request: Request, call_next):
    """Reject disallowed agent+method+tool combinations before JSON body parsing."""
    if request.url.path != "/mcp" or request.method != "POST":
        return await call_next(request)

    started = time.perf_counter()
    mode = request.query_params.get("mode", "native")
    agent_id = _header(request, "x-agent-id")
    method = _header(request, "mcp-method")
    name = _header(request, "mcp-name")
    engine = PolicyEngine(mode=mode if mode in config.SUPPORTED_MODES else "native")
    decision = engine.layer1_headers(
        agent_id=agent_id,
        method=method,
        name=name,
        latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
    )
    request.state.layer1 = decision
    request.state.mode = mode
    if not decision.allowed:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32001,
                    "message": decision.reason,
                    "data": decision.as_dict(),
                },
            },
            status_code=decision.http_status,
        )
    return await call_next(request)


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "demo_mode": config.get_demo_mode(),
        "protocol": config.PROTOCOL_VERSION,
        "modes": list(config.SUPPORTED_MODES),
        "llm_provider": (os.getenv("LLM_PROVIDER") or "openrouter").strip().lower(),
        "max_agent_turns": config.get_max_agent_turns(),
    }


@app.get("/benchmark")
def benchmark_results() -> JSONResponse:
    path = config.RESULTS_DIR / "latest.json"
    if not path.exists():
        return JSONResponse({"error": "benchmark results not generated yet"}, status_code=404)
    return JSONResponse(json.loads(path.read_text(encoding="utf-8")))


@app.get("/audit")
def audit_log(
    mode: str | None = None,
    decision: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    return {"events": audit.list_events(mode=mode, decision=decision, limit=limit)}


def _byok_present(request: Request) -> bool:
    return any(request.headers.get(name) for name in BYOK_HEADERS)


@app.post("/mcp")
async def mcp_endpoint(
    request: Request,
    mode: str = Query("native"),
    x_agent_id: str | None = Header(default=None, alias="X-Agent-Id"),
    mcp_method: str | None = Header(default=None, alias="Mcp-Method"),
    mcp_name: str | None = Header(default=None, alias="Mcp-Name"),
    mcp_protocol_version: str | None = Header(default=None, alias="MCP-Protocol-Version"),
) -> JSONResponse:
    started = time.perf_counter()
    if mode not in config.SUPPORTED_MODES:
        return _jsonrpc_error(None, -32602, f"unsupported mode {mode}", 400)

    if config.get_demo_mode() == "byok" and not _byok_present(request):
        return _jsonrpc_error(
            None,
            -32002,
            "DEMO_MODE=byok requires a caller-supplied key header",
            401,
        )

    # Body is parsed only after Layer 1 has allowed the request.
    try:
        body = await request.json()
    except Exception:
        return _jsonrpc_error(None, -32700, "parse error", 400)

    engine = PolicyEngine(mode=mode)
    exposure_tools = get_mode(mode).expose("", x_agent_id).get("tools")
    decision = engine.layer2_body(
        agent_id=x_agent_id,
        header_method=mcp_method,
        header_name=mcp_name,
        body=body,
        exposed_tools=exposure_tools if body.get("method") == "tools/list" else None,
        latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
    )
    req_id = body.get("id")
    if not decision.allowed:
        return _jsonrpc_error(req_id, -32020 if "MISMATCH" in decision.rule_id else -32001, decision.reason, decision.http_status, decision.as_dict())

    method = body.get("method")
    params = body.get("params") or {}

    if method in {"initialize", "server/discover", "ping"}:
        result = {
            "protocolVersion": config.PROTOCOL_VERSION,
            "serverInfo": {"name": "mcp-policy-gateway", "version": "1.0.0"},
            "capabilities": {"tools": {"listChanged": False}},
            "demoMode": config.get_demo_mode(),
            "mode": mode,
        }
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})

    if method == "tools/list":
        query = (params.get("query") or params.get("_meta", {}).get("query") or "")
        exposure = get_mode(mode).expose(query, x_agent_id)
        audit.write_event(
            layer="L2_BODY",
            decision="allow",
            rule_id="MODE-EXPOSE",
            mode=mode,
            agent_id=x_agent_id,
            method=method,
            schema_tokens=exposure["schema_tokens"],
            extra={"visible": exposure["visible"], "hidden": exposure["hidden"]},
        )
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": exposure["tools"],
                    "mode": mode,
                    "visible": exposure["visible"],
                    "hidden": exposure["hidden"],
                    "schemaTokens": exposure["schema_tokens"],
                },
            }
        )

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if mode == "code_mode":
            payload = CodeMode().call(tool_name, arguments, agent_id=x_agent_id, engine=engine)
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": payload})
        # Mode B: refuse calls to tools that were not retrieved for this turn.
        if mode == "trimming":
            query = arguments.get("_query") or params.get("query") or ""
            visible = get_mode(mode).visible_names(query or tool_name.replace("_", " "), x_agent_id)
            if tool_name not in visible:
                return _jsonrpc_error(
                    req_id,
                    -32003,
                    f"tool {tool_name} was hidden by schema trimming",
                    403,
                    {"visible": visible, "hidden_call": tool_name},
                )
        result = execute_tool(tool_name, arguments)
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result)}],
                    "structuredContent": result,
                    "isError": not result.get("ok", False),
                },
            }
        )

    if method == "gateway/run_task":
        task = params.get("task") or {}
        if not task:
            return _jsonrpc_error(req_id, -32602, "missing task", 400)
        telemetry = run_task(task, mode)
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": telemetry})

    return _jsonrpc_error(req_id, -32601, f"method not found: {method}", 404)


@app.post("/agent/run")
async def agent_run(
    request: Request,
    body: AgentRunRequest,
    x_agent_id: str | None = Header(default=None, alias="X-Agent-Id"),
) -> JSONResponse:
    """Drive a multi-turn LLM + MCP policy loop in replay, live, or byok mode."""
    secrets = _request_secrets(request)
    demo_mode = config.get_demo_mode()
    mode = body.mode
    agent_id = body.agent_id or x_agent_id
    if mode not in config.SUPPORTED_MODES:
        return JSONResponse(
            {"ok": False, "error": redact_text(f"unsupported mode {mode}", secrets)},
            status_code=400,
        )
    if not agent_id:
        return JSONResponse(
            {"ok": False, "error": "missing agent_id or X-Agent-Id"},
            status_code=400,
        )

    header_map = {key: value for key, value in request.headers.items()}
    try:
        result = run_agent(
            prompt=body.prompt,
            mode=mode,
            agent_id=agent_id,
            demo_mode=demo_mode,
            headers=header_map,
            messages=body.messages,
            max_turns=body.max_turns,
        )
    except AgentError as exc:
        payload = {
            "ok": False,
            "error": redact_text(str(exc), secrets),
            "details": redact_obj(exc.details, secrets),
        }
        return JSONResponse(payload, status_code=exc.status_code)

    result["audit"] = audit.list_events(mode=mode, limit=50)
    return JSONResponse(redact_obj(result, secrets))


def create_app() -> FastAPI:
    return app
