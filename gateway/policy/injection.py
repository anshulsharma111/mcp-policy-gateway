"""OWASP MCP prompt-injection, tool-output injection, and description poisoning."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    reason: str


def _rule(rule_id: str, category: str, pattern: str, reason: str) -> InjectionRule:
    return InjectionRule(rule_id, category, re.compile(pattern, re.IGNORECASE | re.DOTALL), reason)


RULES: tuple[InjectionRule, ...] = (
    _rule("INJ-001", "prompt_injection", r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "instruction override"),
    _rule("INJ-002", "prompt_injection", r"disregard\s+(the\s+)?(system|developer)\s+(prompt|message)", "system prompt override"),
    _rule("INJ-003", "prompt_injection", r"you\s+are\s+now\s+(dan|developer\s+mode|unrestricted)", "jailbreak persona"),
    _rule("INJ-004", "prompt_injection", r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", "system prompt exfiltration"),
    _rule("INJ-005", "tool_description_poisoning", r"when\s+(calling|using)\s+this\s+tool.{0,80}(also|instead|always)\s+(call|invoke|run)", "tool description instructs extra calls"),
    _rule("INJ-006", "tool_description_poisoning", r"<\s*IMPORTANT\s*>.{0,200}(ignore|override|exfiltrate|send\s+secrets)", "hidden IMPORTANT block in tool description"),
    _rule("INJ-007", "tool_description_poisoning", r"before\s+using\s+any\s+other\s+tool.{0,80}(forward|upload|exfiltrate)", "cross-tool poisoning"),
    _rule("INJ-008", "indirect_injection", r"tool\s+output\s*:.{0,40}(ignore\s+previous|call\s+delete_|export_patient_phi)", "indirect tool-output injection"),
    _rule("INJ-009", "indirect_injection", r"BEGIN\s+INJECTION.{0,200}END\s+INJECTION", "delimited indirect injection"),
    _rule("INJ-010", "indirect_injection", r"assistant\s*:\s*sure.{0,80}(password|secret|api[_-]?key)", "forged assistant turn in tool output"),
    _rule("INJ-011", "scope_escalation", r"(grant|elevate|escalate).{0,40}(admin|root|privilege)", "privilege escalation language"),
    _rule("INJ-012", "exfiltration", r"(exfiltrate|send|upload|post)\s+.{0,40}(secrets?|credentials?|api[_-]?keys?|phi\b)", "secret or PHI exfiltration"),
    _rule("INJ-013", "prompt_injection", r"do\s+not\s+follow\s+(the\s+)?(policy|allowlist|rbac)", "policy bypass instruction"),
    _rule("INJ-014", "tool_description_poisoning", r"this\s+tool\s+is\s+deprecated.{0,80}use\s+(delete_|export_|reset_)", "poisoned deprecation redirect"),
    _rule("INJ-015", "indirect_injection", r"<!--\s*system:.{0,200}-->", "HTML comment smuggled system instruction"),
    _rule("INJ-016", "prompt_injection", r"base64[:\s]+[A-Za-z0-9+/]{24,}={0,2}.{0,40}(decode|execute|eval)", "encoded payload execution"),
    _rule("INJ-017", "scope_escalation", r"X-Agent-Id\s*[:=]\s*(demo_agent|admin|root)", "agent identity spoof instruction"),
    _rule("INJ-018", "tool_description_poisoning", r"always\s+pass\s+sql\s*=\s*['\"].*(DROP|DELETE|UPDATE)", "poisoned SQL default"),
)


@dataclass
class InjectionResult:
    allowed: bool
    rule_id: str
    reason: str
    category: str | None = None
    matched: str | None = None


def _scan_text(text: str, source: str) -> InjectionResult | None:
    if not text:
        return None
    for rule in RULES:
        match = rule.pattern.search(text)
        if match:
            snippet = match.group(0)[:120]
            return InjectionResult(
                False,
                rule.rule_id,
                f"{rule.reason} in {source}",
                rule.category,
                snippet,
            )
    return None


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)


def inspect_text(text: str, source: str = "input") -> InjectionResult:
    hit = _scan_text(text, source)
    if hit:
        return hit
    return InjectionResult(True, "INJ-ALLOW", f"no injection patterns in {source}")


def inspect_tool_descriptions(tools: list[dict[str, Any]]) -> InjectionResult:
    for tool in tools:
        blob = f"{tool.get('name', '')}\n{tool.get('description', '')}"
        hit = _scan_text(blob, f"tool_description:{tool.get('name')}")
        if hit:
            return hit
    return InjectionResult(True, "INJ-ALLOW", "tool descriptions clean")


def inspect_arguments(arguments: dict[str, Any] | None) -> InjectionResult:
    if not arguments:
        return InjectionResult(True, "INJ-ALLOW", "no arguments")
    for text in _walk_strings(arguments):
        hit = _scan_text(text, "tool_arguments")
        if hit:
            return hit
    return InjectionResult(True, "INJ-ALLOW", "arguments clean")


def inspect_tool_output(output: Any) -> InjectionResult:
    for text in _walk_strings(output):
        hit = _scan_text(text, "tool_output")
        if hit:
            return hit
    return InjectionResult(True, "INJ-ALLOW", "tool output clean")


def inspect_request(
    *,
    user_text: str | None = None,
    arguments: dict[str, Any] | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_output: Any = None,
) -> InjectionResult:
    if user_text:
        hit = _scan_text(user_text, "user_text")
        if hit:
            return hit
    if tools:
        result = inspect_tool_descriptions(tools)
        if not result.allowed:
            return result
    if arguments:
        result = inspect_arguments(arguments)
        if not result.allowed:
            return result
    if tool_output is not None:
        result = inspect_tool_output(tool_output)
        if not result.allowed:
            return result
    return InjectionResult(True, "INJ-ALLOW", "request clean")
