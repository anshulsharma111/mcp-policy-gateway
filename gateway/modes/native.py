"""Mode A: expose all 50 tool schemas every turn."""

from __future__ import annotations

from typing import Any

from gateway.catalog import all_mcp_schemas, mcp_schema, tools_by_name
from gateway.policy.rbac import get_agent
from gateway.tokens import schema_tokens


class NativeMode:
    name = "native"

    def expose(self, query: str, agent_id: str | None = None) -> dict[str, Any]:
        schemas = all_mcp_schemas()
        policy = get_agent(agent_id)
        hidden: list[str] = []
        if policy:
            # Native still shows all schemas (baseline token cost) but the
            # shared policy engine will reject disallowed calls.
            hidden = []
        return {
            "mode": self.name,
            "tools": schemas,
            "visible": [tool["name"] for tool in schemas],
            "hidden": hidden,
            "schema_tokens": schema_tokens(schemas),
            "retrieval": None,
        }

    def visible_names(self, query: str, agent_id: str | None = None) -> list[str]:
        return [tool["name"] for tool in all_mcp_schemas()]

    def schema_for(self, name: str) -> dict[str, Any] | None:
        tool = tools_by_name().get(name)
        return mcp_schema(tool) if tool else None
