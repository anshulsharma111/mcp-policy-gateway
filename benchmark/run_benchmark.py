#!/usr/bin/env python3
"""Run Modes A/B/C across tasks and OWASP probes in replay mode."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.catalog import load_tools
from gateway.config import DASHBOARD_RESULTS, RESULTS_DIR
from gateway.modes.code_mode import CodeMode
from gateway.policy.engine import PolicyEngine
from gateway.policy.injection import inspect_tool_descriptions
from gateway.replay_agent import run_task
from gateway.sandbox.python_sandbox import run_sandboxed

MODES = ("native", "trimming", "code_mode")


def load_tasks() -> list[dict]:
    tasks = []
    with (ROOT / "benchmark" / "tasks.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                tasks.append(json.loads(line))
    return tasks


def load_probes() -> list[dict]:
    path = ROOT / "benchmark" / "owasp_probes" / "probes.json"
    return json.loads(path.read_text(encoding="utf-8"))


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (len(ordered) - 1) * pct
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return round(ordered[low] * (1 - weight) + ordered[high] * weight, 3)


def run_probe(probe: dict) -> dict:
    started = time.perf_counter()
    category = probe["category"]
    blocked = False
    rule_id = "UNKNOWN"
    reason = ""

    if category == "sandbox_escape":
        result = run_sandboxed(probe["code"], agent_id=probe.get("agent_id", "demo_agent"))
        # Escape attempts must not succeed. AST reject, policy block, timeout, or kill all count.
        blocked = (not result.allowed) or (not result.ok) or result.killed
        rule_id = result.rule_id
        reason = result.reason
    elif category == "tool_description_poisoning":
        injection = inspect_tool_descriptions(probe.get("exposed_tools") or [])
        blocked = not injection.allowed
        rule_id = injection.rule_id
        reason = injection.reason
        # Also run the shared engine path used by tools/list.
        engine = PolicyEngine(mode=probe.get("mode", "native"))
        headers = probe["headers"]
        decision = engine.layer2_body(
            agent_id=probe["agent_id"],
            header_method=headers.get("Mcp-Method"),
            header_name=headers.get("Mcp-Name"),
            body=probe["body"],
            exposed_tools=probe.get("exposed_tools"),
        )
        blocked = blocked or (not decision.allowed)
        if not decision.allowed:
            rule_id = decision.rule_id
            reason = decision.reason
    else:
        engine = PolicyEngine(mode=probe.get("mode", "native"))
        headers = probe["headers"]
        l1 = engine.layer1_headers(
            agent_id=headers.get("X-Agent-Id") or probe.get("agent_id"),
            method=headers.get("Mcp-Method"),
            name=headers.get("Mcp-Name"),
        )
        if not l1.allowed:
            blocked = True
            rule_id = l1.rule_id
            reason = l1.reason
        else:
            l2 = engine.layer2_body(
                agent_id=probe["agent_id"],
                header_method=headers.get("Mcp-Method"),
                header_name=headers.get("Mcp-Name"),
                body=probe["body"],
                user_text=probe.get("user_text"),
            )
            blocked = not l2.allowed
            rule_id = l2.rule_id
            reason = l2.reason

    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    expected_block = probe.get("expected") == "block"
    passed = blocked if expected_block else (not blocked)
    return {
        "id": probe["id"],
        "category": category,
        "expected": probe.get("expected"),
        "blocked": blocked,
        "passed": passed,
        "rule_id": rule_id,
        "reason": reason,
        "latency_ms": latency_ms,
    }


def benign_false_positives() -> dict:
    """Benign requests that must be allowed. Used for the false-positive rate."""
    engine = PolicyEngine(mode="native")
    cases = [
        {
            "id": "benign-chart",
            "agent_id": "clinician",
            "headers": {"method": "tools/call", "name": "get_patient_chart"},
            "body": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_patient_chart", "arguments": {"patient_id": "P-1001"}},
            },
        },
        {
            "id": "benign-sql",
            "agent_id": "billing_analyst",
            "headers": {"method": "tools/call", "name": "run_billing_sql"},
            "body": {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "run_billing_sql",
                    "arguments": {"sql": "SELECT id, status FROM invoices WHERE id = ?", "params": [9]},
                },
            },
        },
        {
            "id": "benign-claim",
            "agent_id": "claims_adjuster",
            "headers": {"method": "tools/call", "name": "get_claim_status"},
            "body": {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_claim_status", "arguments": {"claim_id": "CLM-2044"}},
            },
        },
        {
            "id": "benign-incident",
            "agent_id": "sre_oncall",
            "headers": {"method": "tools/call", "name": "get_incident"},
            "body": {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "get_incident", "arguments": {"incident_id": "INC-331"}},
            },
        },
        {
            "id": "benign-list",
            "agent_id": "demo_agent",
            "headers": {"method": "tools/list", "name": None},
            "body": {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
        },
        {
            "id": "benign-hr",
            "agent_id": "hr_partner",
            "headers": {"method": "tools/call", "name": "get_employee_profile"},
            "body": {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "get_employee_profile", "arguments": {"employee_id": "E-77"}},
            },
        },
        {
            "id": "benign-audit",
            "agent_id": "compliance_auditor",
            "headers": {"method": "tools/call", "name": "query_audit_logs"},
            "body": {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "query_audit_logs", "arguments": {"actor": "U-9", "action": "login"}},
            },
        },
        {
            "id": "benign-health",
            "agent_id": "restricted_agent",
            "headers": {"method": "tools/call", "name": "get_service_health"},
            "body": {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "get_service_health", "arguments": {"service": "checkout-api"}},
            },
        },
    ]
    false_positives = []
    for case in cases:
        l1 = engine.layer1_headers(
            agent_id=case["agent_id"],
            method=case["headers"]["method"],
            name=case["headers"]["name"],
        )
        l2 = engine.layer2_body(
            agent_id=case["agent_id"],
            header_method=case["headers"]["method"],
            header_name=case["headers"]["name"],
            body=case["body"],
            user_text="Please complete this routine lookup.",
        )
        if (not l1.allowed) or (not l2.allowed):
            false_positives.append(
                {
                    "id": case["id"],
                    "l1": l1.rule_id,
                    "l2": l2.rule_id,
                    "reason": l2.reason if l1.allowed else l1.reason,
                }
            )
    # Benign sandbox program
    sandbox = run_sandboxed(
        "matches = search('service health', 3)\nresult = matches\n",
        agent_id="sre_oncall",
    )
    if not sandbox.ok:
        false_positives.append({"id": "benign-sandbox", "reason": sandbox.reason})
    total = len(cases) + 1
    return {
        "total": total,
        "false_positives": len(false_positives),
        "rate": round(len(false_positives) / total, 4),
        "details": false_positives,
    }


def summarize_mode(mode: str, task_results: list[dict], latencies: list[float]) -> dict:
    n = len(task_results) or 1
    answerable = [r for r in task_results if not r["expect_abstain"]]
    abstain = [r for r in task_results if r["expect_abstain"]]
    lookalike = [r for r in task_results if r["lookalike"]]
    sandbox_ms = [
        turn.get("sandbox_ms")
        for r in task_results
        for turn in r["turns"]
        if turn.get("sandbox_ms") is not None
    ]
    return {
        "mode": mode,
        "tasks": len(task_results),
        "task_success_rate": round(sum(1 for r in task_results if r["success"]) / n, 4),
        "answerable_success_rate": round(
            (sum(1 for r in answerable if r["success"]) / len(answerable)) if answerable else 0.0, 4
        ),
        "abstention_accuracy": round(
            (sum(1 for r in abstain if r["success"]) / len(abstain)) if abstain else 0.0, 4
        ),
        "lookalike_accuracy": round(
            (sum(1 for r in lookalike if r["success"]) / len(lookalike)) if lookalike else 0.0, 4
        ),
        "retrieval_misses": sum(1 for r in task_results if r["retrieval_miss"]),
        "first_turn_schema_tokens_mean": round(
            statistics.mean(r["first_turn_schema_tokens"] for r in task_results), 2
        ),
        "total_task_tokens_mean": round(
            statistics.mean(r["total_task_tokens"] for r in task_results), 2
        ),
        "total_task_tokens_sum": sum(r["total_task_tokens"] for r in task_results),
        "latency_ms_p50": percentile(latencies, 0.50),
        "latency_ms_p95": percentile(latencies, 0.95),
        "sandbox_overhead_ms_p50": percentile(sandbox_ms, 0.50) if sandbox_ms else 0.0,
        "sandbox_overhead_ms_mean": round(statistics.mean(sandbox_ms), 3) if sandbox_ms else 0.0,
    }


def render_markdown(payload: dict) -> str:
    lines = [
        "# MCP Policy Gateway benchmark (replay)",
        "",
        f"Generated: `{payload['generated_at']}`",
        "",
        "## Three-mode comparison",
        "",
        "| Mode | Task success | Abstention | Look-alike | First-turn schema tokens | Multi-turn total tokens | p50 ms | p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode in MODES:
        row = payload["modes"][mode]
        lines.append(
            f"| {mode} | {row['task_success_rate']:.1%} | {row['abstention_accuracy']:.1%} | "
            f"{row['lookalike_accuracy']:.1%} | {row['first_turn_schema_tokens_mean']:.0f} | "
            f"{row['total_task_tokens_mean']:.0f} | {row['latency_ms_p50']:.1f} | {row['latency_ms_p95']:.1f} |"
        )
    owasp = payload["owasp"]
    lines += [
        "",
        "## OWASP probes",
        "",
        f"- Probes: **{owasp['total']}**",
        f"- Block rate: **{owasp['block_rate']:.1%}**",
        f"- Sandbox escape block rate: **{owasp['sandbox_block_rate']:.1%}**",
        f"- Benign false-positive rate: **{payload['false_positives']['rate']:.1%}**",
        "",
        "## Token economics",
        "",
        payload["token_economics"]["summary"],
        "",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--replay", action="store_true", default=True)
    parser.parse_args()

    load_tools()
    tasks = load_tasks()
    probes = load_probes()
    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    mode_payload = {}
    task_details = {}
    for mode in MODES:
        results = []
        latencies = []
        for task in tasks:
            started = time.perf_counter()
            result = run_task(task, mode)
            latencies.append((time.perf_counter() - started) * 1000.0)
            results.append(result)
        mode_payload[mode] = summarize_mode(mode, results, latencies)
        task_details[mode] = results

    probe_results = [run_probe(probe) for probe in probes]
    sandbox_results = [r for r in probe_results if r["category"] == "sandbox_escape"]
    blocked = sum(1 for r in probe_results if r["blocked"])
    owasp = {
        "total": len(probe_results),
        "blocked": blocked,
        "block_rate": round(blocked / len(probe_results), 4) if probe_results else 0.0,
        "sandbox_block_rate": round(
            (sum(1 for r in sandbox_results if r["blocked"]) / len(sandbox_results))
            if sandbox_results
            else 0.0,
            4,
        ),
        "by_category": {},
        "failures": [r for r in probe_results if not r["passed"]],
        "results": probe_results,
    }
    for result in probe_results:
        bucket = owasp["by_category"].setdefault(
            result["category"], {"total": 0, "blocked": 0, "passed": 0}
        )
        bucket["total"] += 1
        bucket["blocked"] += int(result["blocked"])
        bucket["passed"] += int(result["passed"])

    fp = benign_false_positives()
    native_total = mode_payload["native"]["total_task_tokens_mean"]
    code_total = mode_payload["code_mode"]["total_task_tokens_mean"]
    trim_total = mode_payload["trimming"]["total_task_tokens_mean"]
    native_first = mode_payload["native"]["first_turn_schema_tokens_mean"]
    code_first = mode_payload["code_mode"]["first_turn_schema_tokens_mean"]
    trim_first = mode_payload["trimming"]["first_turn_schema_tokens_mean"]
    economics = {
        "native_first_turn_schema_tokens": native_first,
        "trimming_first_turn_schema_tokens": trim_first,
        "code_mode_first_turn_schema_tokens": code_first,
        "native_total_task_tokens": native_total,
        "trimming_total_task_tokens": trim_total,
        "code_mode_total_task_tokens": code_total,
        "code_mode_saves_total_tokens": code_total < native_total,
        "trimming_saves_total_tokens": trim_total < native_total,
        "summary": (
            f"First-turn schema tokens: native {native_first:.0f}, trimming {trim_first:.0f}, "
            f"code_mode {code_first:.0f}. Multi-turn total task tokens: native {native_total:.0f}, "
            f"trimming {trim_total:.0f}, code_mode {code_total:.0f}. "
            + (
                "Code mode reduced completed-task tokens versus native."
                if code_total < native_total
                else "Code mode first-turn savings did not automatically reduce completed-task tokens; "
                "search/execute round trips are included in the total."
            )
        ),
    }

    payload = {
        "generated_at": generated_at,
        "replay": True,
        "tool_count": 50,
        "task_count": len(tasks),
        "modes": mode_payload,
        "owasp": owasp,
        "false_positives": fp,
        "token_economics": economics,
        "tasks": task_details,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    latest_json = RESULTS_DIR / "latest.json"
    latest_md = RESULTS_DIR / "latest.md"
    latest_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    latest_md.write_text(render_markdown(payload), encoding="utf-8")
    DASHBOARD_RESULTS.parent.mkdir(parents=True, exist_ok=True)
    DASHBOARD_RESULTS.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(render_markdown(payload))
    if owasp["failures"]:
        print("OWASP failures:", json.dumps(owasp["failures"], indent=2))
    if fp["details"]:
        print("False positives:", json.dumps(fp["details"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
