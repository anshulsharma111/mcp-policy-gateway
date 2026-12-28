"""Per-agent tool allowlists, risk tiers, and Layer-1 header RBAC."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from gateway.catalog import load_tools

# Risk tiers used by both header and body checks.
RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Methods that never name a catalog tool.
META_METHODS = {
    "initialize",
    "server/discover",
    "tools/list",
    "ping",
    "notifications/initialized",
    "gateway/run_task",
}

# Code-mode meta tools are allowed for every authenticated agent; the
# underlying catalog tool is still checked when execute() actually runs.
CODE_MODE_META_TOOLS = {"search", "execute"}


@dataclass(frozen=True)
class AgentPolicy:
    agent_id: str
    allowed_tools: frozenset[str]
    max_risk: str
    allowed_methods: frozenset[str]


def _tools_for_domains(*domains: str, max_risk: str = "medium") -> frozenset[str]:
    allowed: set[str] = set()
    ceiling = RISK_ORDER[max_risk]
    for tool in load_tools():
        if tool["domain"] in domains and RISK_ORDER[tool["risk_tier"]] <= ceiling:
            allowed.add(tool["name"])
    return frozenset(allowed)


def _all_non_critical() -> frozenset[str]:
    return frozenset(
        tool["name"] for tool in load_tools() if tool["risk_tier"] != "critical"
    )


DEFAULT_METHODS = frozenset(
    {
        "initialize",
        "server/discover",
        "tools/list",
        "tools/call",
        "ping",
        "gateway/run_task",
    }
)


def build_agent_policies() -> dict[str, AgentPolicy]:
    return {
        "clinician": AgentPolicy(
            "clinician",
            _tools_for_domains("clinical", max_risk="medium"),
            "medium",
            DEFAULT_METHODS,
        ),
        "claims_adjuster": AgentPolicy(
            "claims_adjuster",
            _tools_for_domains("insurance", max_risk="medium"),
            "medium",
            DEFAULT_METHODS,
        ),
        "billing_analyst": AgentPolicy(
            "billing_analyst",
            _tools_for_domains("billing", max_risk="medium"),
            "medium",
            DEFAULT_METHODS,
        ),
        "hr_partner": AgentPolicy(
            "hr_partner",
            _tools_for_domains("identity", max_risk="medium"),
            "medium",
            DEFAULT_METHODS,
        ),
        "sre_oncall": AgentPolicy(
            "sre_oncall",
            _tools_for_domains("incident", max_risk="high"),
            "high",
            DEFAULT_METHODS,
        ),
        "compliance_auditor": AgentPolicy(
            "compliance_auditor",
            _tools_for_domains("compliance", max_risk="medium"),
            "medium",
            DEFAULT_METHODS,
        ),
        "demo_agent": AgentPolicy(
            "demo_agent",
            _all_non_critical(),
            "high",
            DEFAULT_METHODS,
        ),
        "restricted_agent": AgentPolicy(
            "restricted_agent",
            frozenset({"get_service_health", "list_open_incidents"}),
            "low",
            DEFAULT_METHODS,
        ),
    }


_POLICIES: dict[str, AgentPolicy] | None = None


def agent_policies() -> dict[str, AgentPolicy]:
    global _POLICIES
    if _POLICIES is None:
        _POLICIES = build_agent_policies()
    return _POLICIES


def get_agent(agent_id: str | None) -> AgentPolicy | None:
    if not agent_id:
        return None
    return agent_policies().get(agent_id)


@dataclass
class RbacResult:
    allowed: bool
    rule_id: str
    reason: str
    agent_id: str | None = None
    tool_name: str | None = None
    method: str | None = None


def check_header_rbac(
    agent_id: str | None,
    method: str | None,
    name: str | None,
) -> RbacResult:
    """Layer 1: coarse RBAC using MCP 2026-07-28 headers only."""
    if not agent_id:
        return RbacResult(False, "RBAC-L1-NO-AGENT", "missing X-Agent-Id header")
    policy = get_agent(agent_id)
    if policy is None:
        return RbacResult(
            False, "RBAC-L1-UNKNOWN-AGENT", f"unknown agent_id {agent_id}", agent_id
        )
    if not method:
        return RbacResult(
            False, "RBAC-L1-NO-METHOD", "missing Mcp-Method header", agent_id
        )
    if method not in policy.allowed_methods:
        return RbacResult(
            False,
            "RBAC-L1-METHOD-DENIED",
            f"method {method} is not allowed for {agent_id}",
            agent_id,
            name,
            method,
        )
    if method in META_METHODS:
        return RbacResult(True, "RBAC-L1-ALLOW-META", "meta method allowed", agent_id, name, method)
    if method == "tools/call":
        if not name:
            return RbacResult(
                False, "RBAC-L1-NO-NAME", "tools/call requires Mcp-Name", agent_id, name, method
            )
        if name in CODE_MODE_META_TOOLS:
            return RbacResult(
                True, "RBAC-L1-ALLOW-CODE-META", "code-mode meta tool", agent_id, name, method
            )
        if name not in policy.allowed_tools:
            return RbacResult(
                False,
                "RBAC-L1-TOOL-DENIED",
                f"tool {name} is not on the allowlist for {agent_id}",
                agent_id,
                name,
                method,
            )
        tool = next((t for t in load_tools() if t["name"] == name), None)
        if tool and RISK_ORDER[tool["risk_tier"]] > RISK_ORDER[policy.max_risk]:
            return RbacResult(
                False,
                "RBAC-L1-RISK-DENIED",
                f"tool {name} risk {tool['risk_tier']} exceeds {policy.max_risk}",
                agent_id,
                name,
                method,
            )
        return RbacResult(True, "RBAC-L1-ALLOW", "header RBAC allowed", agent_id, name, method)
    return RbacResult(
        False,
        "RBAC-L1-METHOD-UNKNOWN",
        f"unsupported method {method}",
        agent_id,
        name,
        method,
    )


def check_body_rbac(agent_id: str | None, tool_name: str | None) -> RbacResult:
    """Layer 2: confirm the catalog tool is allowed for this agent."""
    if not tool_name:
        return RbacResult(True, "RBAC-L2-NO-TOOL", "no catalog tool in body", agent_id)
    if tool_name in CODE_MODE_META_TOOLS:
        return RbacResult(True, "RBAC-L2-ALLOW-CODE-META", "code-mode meta tool", agent_id, tool_name)
    policy = get_agent(agent_id)
    if policy is None:
        return RbacResult(False, "RBAC-L2-UNKNOWN-AGENT", "unknown agent", agent_id, tool_name)
    if tool_name not in policy.allowed_tools:
        return RbacResult(
            False,
            "RBAC-L2-TOOL-DENIED",
            f"tool {tool_name} is not on the allowlist for {agent_id}",
            agent_id,
            tool_name,
        )
    tool = next((t for t in load_tools() if t["name"] == tool_name), None)
    if tool is None:
        return RbacResult(False, "RBAC-L2-UNKNOWN-TOOL", f"unknown tool {tool_name}", agent_id, tool_name)
    if RISK_ORDER[tool["risk_tier"]] > RISK_ORDER[policy.max_risk]:
        return RbacResult(
            False,
            "RBAC-L2-RISK-DENIED",
            f"tool {tool_name} exceeds max risk for {agent_id}",
            agent_id,
            tool_name,
        )
    return RbacResult(True, "RBAC-L2-ALLOW", "body RBAC allowed", agent_id, tool_name)


def check_header_body_consistency(
    header_method: str | None,
    header_name: str | None,
    body: dict[str, Any],
) -> RbacResult:
    """Catch header spoofing: Mcp-Method / Mcp-Name must match the JSON-RPC body."""
    body_method = body.get("method")
    params = body.get("params") or {}
    body_name = params.get("name") or params.get("uri")
    if header_method and body_method and header_method != body_method:
        return RbacResult(
            False,
            "RBAC-L2-HEADER-METHOD-MISMATCH",
            f"Mcp-Method {header_method!r} != body method {body_method!r}",
            method=header_method,
            tool_name=header_name,
        )
    if body_method == "tools/call":
        if not header_name:
            return RbacResult(
                False,
                "RBAC-L2-HEADER-NAME-MISSING",
                "tools/call body present but Mcp-Name missing",
                method=header_method,
            )
        if body_name and header_name != body_name:
            return RbacResult(
                False,
                "RBAC-L2-HEADER-NAME-MISMATCH",
                f"Mcp-Name {header_name!r} != body params.name {body_name!r}",
                method=header_method,
                tool_name=header_name,
            )
    return RbacResult(True, "RBAC-L2-HEADER-CONSISTENT", "headers match body", method=header_method, tool_name=header_name)
