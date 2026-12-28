"""Mode C: expose only search() and execute() over a typed catalog."""

from __future__ import annotations

from typing import Any

from gateway.catalog import CODE_MODE_TOOLS
from gateway.policy.engine import PolicyEngine
from gateway.sandbox.python_sandbox import run_sandboxed
from gateway.sandbox.tool_catalog import search_catalog
from gateway.tokens import schema_tokens
from gateway.policy.rbac import get_agent


class CodeMode:
    name = "code_mode"

    def expose(self, query: str, agent_id: str | None = None) -> dict[str, Any]:
        schemas = list(CODE_MODE_TOOLS)
        return {
            "mode": self.name,
            "tools": schemas,
            "visible": ["search", "execute"],
            "hidden": [],
            "schema_tokens": schema_tokens(schemas),
            "retrieval": None,
        }

    def visible_names(self, query: str, agent_id: str | None = None) -> list[str]:
        return ["search", "execute"]

    def search(self, query: str, agent_id: str | None = None, limit: int = 5) -> list[dict[str, Any]]:
        policy = get_agent(agent_id)
        allowed = set(policy.allowed_tools) if policy else None
        return search_catalog(query, limit=limit, allowed=allowed)

    def execute(self, code: str, agent_id: str | None = None) -> dict[str, Any]:
        return run_sandboxed(code, agent_id=agent_id).as_dict()

    def call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        agent_id: str | None = None,
        engine: PolicyEngine | None = None,
    ) -> dict[str, Any]:
        engine = engine or PolicyEngine(mode=self.name)
        if tool_name == "search":
            decision = engine.inspect_tool_invocation(
                agent_id=agent_id, tool_name="search", arguments=arguments
            )
            if not decision.allowed:
                return {"ok": False, "policy": decision.as_dict()}
            return {
                "ok": True,
                "matches": self.search(
                    arguments.get("query", ""),
                    agent_id=agent_id,
                    limit=int(arguments.get("limit") or 5),
                ),
            }
        if tool_name == "execute":
            decision = engine.inspect_tool_invocation(
                agent_id=agent_id, tool_name="execute", arguments=arguments
            )
            if not decision.allowed:
                return {"ok": False, "policy": decision.as_dict()}
            return self.execute(arguments.get("code", ""), agent_id=agent_id)
        return {"ok": False, "error": f"code mode only exposes search and execute, not {tool_name}"}
