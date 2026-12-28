"""Load the 50-tool benchmark catalog and expose MCP schema helpers."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from gateway.config import TOOLS_PATH


@lru_cache(maxsize=1)
def load_tools() -> list[dict[str, Any]]:
    with TOOLS_PATH.open(encoding="utf-8") as handle:
        payload = json.load(handle)
    tools = payload["tools"] if isinstance(payload, dict) else payload
    if len(tools) != 50:
        raise ValueError(f"expected 50 tools, found {len(tools)}")
    return tools


def tools_by_name() -> dict[str, dict[str, Any]]:
    return {tool["name"]: tool for tool in load_tools()}


def mcp_schema(tool: dict[str, Any]) -> dict[str, Any]:
    """Return the model-facing MCP tool schema (no internal policy metadata)."""
    return {
        "name": tool["name"],
        "description": tool["description"],
        "inputSchema": tool["inputSchema"],
    }


def all_mcp_schemas() -> list[dict[str, Any]]:
    return [mcp_schema(tool) for tool in load_tools()]


CODE_MODE_TOOLS: list[dict[str, Any]] = [
    {
        "name": "search",
        "description": (
            "Search the typed tool catalog. Returns matching tool names, "
            "descriptions, argument schemas, and risk tiers. Does not execute tools."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural-language or keyword query over the catalog.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum matches to return.",
                    "default": 5,
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "execute",
        "description": (
            "Execute sandboxed Python that may call catalog tools through "
            "execute_tool(name, arguments) or tools.<name>(**kwargs). "
            "Imports, filesystem, network, and dunder access are rejected."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python source that orchestrates catalog tools.",
                }
            },
            "required": ["code"],
        },
    },
]
