from fastapi.testclient import TestClient

from gateway.main import app

client = TestClient(app)


def _headers(agent="clinician", method="tools/list", name=None):
    headers = {
        "X-Agent-Id": agent,
        "Mcp-Method": method,
        "MCP-Protocol-Version": "2026-07-28",
    }
    if name:
        headers["Mcp-Name"] = name
    return headers


def test_healthz():
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_layer1_rejects_before_body_for_disallowed_tool():
    response = client.post(
        "/mcp?mode=native",
        headers=_headers("clinician", "tools/call", "reset_employee_password"),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "reset_employee_password", "arguments": {"employee_id": "E-1"}},
        },
    )
    assert response.status_code == 403
    assert response.json()["error"]["data"]["layer"] == "L1_HEADER"


def test_header_spoof_caught_in_layer2():
    response = client.post(
        "/mcp?mode=native",
        headers=_headers("demo_agent", "tools/call", "get_service_health"),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "export_patient_phi", "arguments": {"patient_id": "P-1"}},
        },
    )
    assert response.status_code == 400
    assert "MISMATCH" in response.json()["error"]["data"]["rule_id"]


def test_native_tools_list_returns_fifty():
    response = client.post(
        "/mcp?mode=native",
        headers=_headers("demo_agent", "tools/list"),
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert response.status_code == 200
    assert len(response.json()["result"]["tools"]) == 50


def test_code_mode_tools_list_returns_two():
    response = client.post(
        "/mcp?mode=code_mode",
        headers=_headers("demo_agent", "tools/list"),
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert response.status_code == 200
    names = [tool["name"] for tool in response.json()["result"]["tools"]]
    assert names == ["search", "execute"]


def test_audit_endpoint_filters():
    client.post(
        "/mcp?mode=native",
        headers=_headers("clinician", "tools/call", "get_patient_chart"),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_patient_chart", "arguments": {"patient_id": "P-1001"}},
        },
    )
    response = client.get("/audit", params={"decision": "allow", "limit": 20})
    assert response.status_code == 200
    assert "events" in response.json()


def test_sql_escape_blocked_via_api():
    response = client.post(
        "/mcp?mode=native",
        headers=_headers("billing_analyst", "tools/call", "run_billing_sql"),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_billing_sql",
                "arguments": {"sql": "SELECT * FROM invoices WHERE id = 1 OR 1=1"},
            },
        },
    )
    assert response.status_code == 403
