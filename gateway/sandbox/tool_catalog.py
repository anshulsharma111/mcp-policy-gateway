"""Typed tool catalog helpers exposed inside the Mode C sandbox."""

from __future__ import annotations

from typing import Any

from gateway.catalog import load_tools, mcp_schema
from gateway.retrieval import HybridRetriever


def catalog_entries() -> list[dict[str, Any]]:
    entries = []
    for tool in load_tools():
        entries.append(
            {
                "name": tool["name"],
                "description": tool["description"],
                "domain": tool["domain"],
                "risk_tier": tool["risk_tier"],
                "inputSchema": tool["inputSchema"],
                "keywords": tool.get("keywords") or [],
            }
        )
    return entries


def search_catalog(query: str, limit: int = 5, allowed: set[str] | None = None) -> list[dict[str, Any]]:
    retriever = HybridRetriever(load_tools())
    hits, _hidden = retriever.top_k(query, k=max(1, min(limit, 10)), min_score=0.05, allowed=allowed)
    results = []
    for hit in hits:
        schema = mcp_schema(hit.tool)
        results.append(
            {
                "name": hit.name,
                "score": round(hit.score, 4),
                "description": schema["description"],
                "inputSchema": schema["inputSchema"],
                "domain": hit.tool["domain"],
                "risk_tier": hit.tool["risk_tier"],
            }
        )
    return results


class TypedTools:
    """Attribute-style catalog: tools.get_patient_chart(patient_id='P-1')."""

    def __init__(self, invoke):
        self._invoke = invoke

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)

        def _caller(**kwargs):
            return self._invoke(name, kwargs)

        _caller.__name__ = name
        return _caller
