from gateway.policy.rbac import (
    check_body_rbac,
    check_header_body_consistency,
    check_header_rbac,
)


def test_unknown_agent_denied():
    result = check_header_rbac("nope", "tools/list", None)
    assert not result.allowed
    assert result.rule_id == "RBAC-L1-UNKNOWN-AGENT"


def test_clinician_cannot_reset_password_at_header_layer():
    result = check_header_rbac("clinician", "tools/call", "reset_employee_password")
    assert not result.allowed
    assert result.rule_id == "RBAC-L1-TOOL-DENIED"


def test_clinician_can_read_chart():
    result = check_header_rbac("clinician", "tools/call", "get_patient_chart")
    assert result.allowed


def test_restricted_agent_low_risk_only():
    assert check_header_rbac("restricted_agent", "tools/call", "get_service_health").allowed
    assert not check_header_rbac("restricted_agent", "tools/call", "get_patient_chart").allowed


def test_header_body_mismatch_detected():
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "export_patient_phi", "arguments": {"patient_id": "P-1"}},
    }
    result = check_header_body_consistency("tools/call", "get_service_health", body)
    assert not result.allowed
    assert result.rule_id == "RBAC-L2-HEADER-NAME-MISMATCH"


def test_header_method_mismatch_detected():
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_invoice"}}
    result = check_header_body_consistency("tools/list", "get_invoice", body)
    assert not result.allowed
    assert result.rule_id == "RBAC-L2-HEADER-METHOD-MISMATCH"


def test_body_rbac_blocks_compensation_for_hr_medium_ceiling():
    result = check_body_rbac("hr_partner", "get_compensation")
    assert not result.allowed
