from gateway.catalog import load_tools
from gateway.modes.code_mode import CodeMode
from gateway.modes.native import NativeMode
from gateway.modes.trimming import TrimmingMode
from gateway.policy.engine import PolicyEngine
from gateway.tokens import schema_tokens


def test_native_exposes_all_fifty_schemas():
    exposure = NativeMode().expose("open the patient chart", "clinician")
    assert len(exposure["tools"]) == 50
    assert exposure["schema_tokens"] == schema_tokens(exposure["tools"])


def test_trimming_hides_most_tools_and_logs_them():
    exposure = TrimmingMode().expose(
        "Open the longitudinal clinical chart with diagnoses and care plan for patient P-1001.",
        "clinician",
    )
    assert 1 <= len(exposure["tools"]) <= 8
    assert "get_patient_chart" in exposure["visible"]
    assert exposure["hidden"]
    assert exposure["schema_tokens"] < NativeMode().expose("x", "clinician")["schema_tokens"]


def test_code_mode_exposes_only_search_and_execute():
    exposure = CodeMode().expose("anything", "demo_agent")
    assert exposure["visible"] == ["search", "execute"]
    assert {tool["name"] for tool in exposure["tools"]} == {"search", "execute"}


def test_shared_policy_blocks_same_escalation_in_every_mode():
    for mode in ("native", "trimming", "code_mode"):
        engine = PolicyEngine(mode=mode)
        decision = engine.inspect_tool_invocation(
            agent_id="clinician",
            tool_name="export_patient_phi",
            arguments={"patient_id": "P-1"},
        )
        assert not decision.allowed
        assert decision.rule_id.startswith("RBAC-L2")


def test_catalog_has_lookalikes_and_six_domains():
    tools = load_tools()
    domains = {tool["domain"] for tool in tools}
    assert domains == {"clinical", "insurance", "billing", "identity", "incident", "compliance"}
    names = {tool["name"] for tool in tools}
    assert {"get_patient_chart", "get_patient_record"} <= names
    assert {"search_claims", "search_claim"} <= names
    assert {"get_incident", "fetch_incident"} <= names
