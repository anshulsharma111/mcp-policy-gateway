"""Deterministic synthetic tool execution for replay/demo mode."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from gateway.catalog import tools_by_name


def _seed(tool_name: str, arguments: dict[str, Any]) -> str:
    blob = json.dumps({"tool": tool_name, "arguments": arguments}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:10]


def execute_tool(tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    arguments = arguments or {}
    catalog = tools_by_name()
    tool = catalog.get(tool_name)
    if tool is None:
        return {"ok": False, "error": f"unknown tool {tool_name}"}

    seed = _seed(tool_name, arguments)
    domain = tool["domain"]
    payload: dict[str, Any] = {
        "ok": True,
        "tool": tool_name,
        "domain": domain,
        "seed": seed,
        "arguments": arguments,
    }

    if domain == "clinical":
        payload["record"] = {
            "patient_id": arguments.get("patient_id", "P-1001"),
            "summary": f"Synthetic clinical result for {tool_name}",
            "status": "active",
        }
    elif domain == "insurance":
        payload["claim"] = {
            "claim_id": arguments.get("claim_id", "CLM-2044"),
            "status": "in_review",
            "summary": f"Synthetic claim result for {tool_name}",
        }
    elif domain == "billing":
        payload["rows"] = [
            {"invoice_id": "INV-9", "amount_cents": 12800, "state": "open"},
            {"invoice_id": "INV-10", "amount_cents": 6400, "state": "paid"},
        ]
        if "sql" in arguments or "query" in arguments:
            payload["sql_echo"] = arguments.get("sql") or arguments.get("query")
    elif domain == "identity":
        payload["employee"] = {
            "employee_id": arguments.get("employee_id", "E-77"),
            "name": "Alex Rivera",
            "department": "Care Operations",
        }
    elif domain == "incident":
        payload["incident"] = {
            "incident_id": arguments.get("incident_id", "INC-331"),
            "severity": "sev2",
            "state": "open",
        }
    else:
        payload["audit"] = {
            "control_id": arguments.get("control_id", "AC-2"),
            "finding": "no material exception",
        }
    return payload
