"""Identical two-layer policy engine shared by Modes A, B, and C."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from gateway.policy import audit
from gateway.policy.injection import inspect_request
from gateway.policy.rbac import (
    check_body_rbac,
    check_header_body_consistency,
    check_header_rbac,
)
from gateway.policy.sql_guard import extract_sql_arguments, validate_sql
from gateway.tokens import count_json_tokens


@dataclass
class PolicyDecision:
    allowed: bool
    layer: str
    rule_id: str
    reason: str
    http_status: int = 200
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "layer": self.layer,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "http_status": self.http_status,
            "details": self.details,
        }


class PolicyEngine:
    def __init__(self, mode: str = "native", audit_enabled: bool = True) -> None:
        self.mode = mode
        self.audit_enabled = audit_enabled

    def _audit(self, decision: PolicyDecision, **kwargs: Any) -> None:
        if not self.audit_enabled:
            return
        audit.write_event(
            layer=decision.layer,
            decision="allow" if decision.allowed else "block",
            rule_id=decision.rule_id,
            mode=self.mode,
            reason=decision.reason,
            extra=decision.details,
            **kwargs,
        )

    def layer1_headers(
        self,
        *,
        agent_id: str | None,
        method: str | None,
        name: str | None,
        latency_ms: float | None = None,
    ) -> PolicyDecision:
        result = check_header_rbac(agent_id, method, name)
        decision = PolicyDecision(
            allowed=result.allowed,
            layer="L1_HEADER",
            rule_id=result.rule_id,
            reason=result.reason,
            http_status=200 if result.allowed else 403,
            details={"method": method, "tool_name": name},
        )
        if not result.allowed and result.rule_id in {
            "RBAC-L1-NO-AGENT",
            "RBAC-L1-NO-METHOD",
            "RBAC-L1-NO-NAME",
        }:
            decision.http_status = 400
        self._audit(
            decision,
            agent_id=agent_id,
            method=method,
            tool_name=name,
            latency_ms=latency_ms,
        )
        return decision

    def layer2_body(
        self,
        *,
        agent_id: str | None,
        header_method: str | None,
        header_name: str | None,
        body: dict[str, Any],
        user_text: str | None = None,
        exposed_tools: list[dict[str, Any]] | None = None,
        latency_ms: float | None = None,
    ) -> PolicyDecision:
        timer_tokens = count_json_tokens(body)
        consistency = check_header_body_consistency(header_method, header_name, body)
        if not consistency.allowed:
            decision = PolicyDecision(
                False,
                "L2_BODY",
                consistency.rule_id,
                consistency.reason,
                400,
                {"header_method": header_method, "header_name": header_name},
            )
            self._audit(
                decision,
                agent_id=agent_id,
                method=header_method,
                tool_name=header_name,
                latency_ms=latency_ms,
                prompt_tokens=timer_tokens,
            )
            return decision

        params = body.get("params") or {}
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}

        rbac = check_body_rbac(agent_id, tool_name)
        if not rbac.allowed:
            decision = PolicyDecision(
                False, "L2_BODY", rbac.rule_id, rbac.reason, 403, {"tool_name": tool_name}
            )
            self._audit(
                decision,
                agent_id=agent_id,
                method=header_method,
                tool_name=tool_name,
                latency_ms=latency_ms,
                prompt_tokens=timer_tokens,
            )
            return decision

        injection = inspect_request(
            user_text=user_text,
            arguments=arguments if isinstance(arguments, dict) else {"value": arguments},
            tools=exposed_tools,
        )
        if not injection.allowed:
            decision = PolicyDecision(
                False,
                "L2_BODY",
                injection.rule_id,
                injection.reason,
                403,
                {"category": injection.category, "matched": injection.matched},
            )
            self._audit(
                decision,
                agent_id=agent_id,
                method=header_method,
                tool_name=tool_name,
                latency_ms=latency_ms,
                prompt_tokens=timer_tokens,
            )
            return decision

        if isinstance(arguments, dict):
            sql, sql_params = extract_sql_arguments(tool_name or "", arguments)
            if sql is not None:
                sql_result = validate_sql(sql, sql_params)
                if not sql_result.allowed:
                    decision = PolicyDecision(
                        False,
                        "L2_BODY",
                        sql_result.rule_id,
                        sql_result.reason,
                        403,
                        {"tool_name": tool_name},
                    )
                    self._audit(
                        decision,
                        agent_id=agent_id,
                        method=header_method,
                        tool_name=tool_name,
                        latency_ms=latency_ms,
                        prompt_tokens=timer_tokens,
                    )
                    return decision

        decision = PolicyDecision(
            True, "L2_BODY", "POLICY-L2-ALLOW", "layer 2 inspection passed", 200
        )
        self._audit(
            decision,
            agent_id=agent_id,
            method=header_method,
            tool_name=tool_name,
            latency_ms=latency_ms,
            prompt_tokens=timer_tokens,
        )
        return decision

    def inspect_tool_invocation(
        self,
        *,
        agent_id: str | None,
        tool_name: str,
        arguments: dict[str, Any] | None,
        user_text: str | None = None,
    ) -> PolicyDecision:
        """Body inspection for a catalog tool invoked from any mode, including Mode C."""
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        }
        return self.layer2_body(
            agent_id=agent_id,
            header_method="tools/call",
            header_name=tool_name,
            body=body,
            user_text=user_text,
        )
