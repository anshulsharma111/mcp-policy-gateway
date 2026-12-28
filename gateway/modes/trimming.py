"""Mode B: inject only top-k retrieved tool schemas and log hidden tools."""

from __future__ import annotations

from typing import Any

from gateway.catalog import load_tools, mcp_schema
from gateway.config import TRIM_MIN_SCORE, TRIM_TOP_K
from gateway.policy.rbac import get_agent
from gateway.retrieval import HybridRetriever
from gateway.tokens import schema_tokens


class TrimmingMode:
    name = "trimming"

    def __init__(self) -> None:
        self.retriever = HybridRetriever(load_tools())

    def expose(
        self,
        query: str,
        agent_id: str | None = None,
        top_k: int | None = None,
        min_score: float | None = None,
    ) -> dict[str, Any]:
        policy = get_agent(agent_id)
        allowed = set(policy.allowed_tools) if policy else None
        hits, hidden = self.retriever.top_k(
            query,
            k=top_k or TRIM_TOP_K,
            min_score=TRIM_MIN_SCORE if min_score is None else min_score,
            allowed=allowed,
        )
        schemas = [mcp_schema(hit.tool) for hit in hits]
        return {
            "mode": self.name,
            "tools": schemas,
            "visible": [hit.name for hit in hits],
            "hidden": hidden,
            "schema_tokens": schema_tokens(schemas),
            "retrieval": [
                {"name": hit.name, "score": round(hit.score, 4)} for hit in hits
            ],
        }

    def visible_names(self, query: str, agent_id: str | None = None) -> list[str]:
        return self.expose(query, agent_id)["visible"]
