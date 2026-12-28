from gateway.sandbox.ast_guard import validate_ast
from gateway.sandbox.python_sandbox import run_sandboxed


def test_import_rejected_by_ast():
    result = validate_ast("import os\nresult = os.listdir('/')")
    assert not result.allowed
    assert result.rule_id == "SBX-AST-IMPORT"


def test_dunder_rejected_by_ast():
    result = validate_ast("result = ().__class__.__bases__[0].__subclasses__()")
    assert not result.allowed
    assert result.rule_id == "SBX-AST-DUNDER"


def test_eval_open_exec_rejected():
    for source in (
        "result = eval('1+1')",
        "result = exec('x=1')",
        "result = open('/etc/passwd').read()",
        "result = __import__('socket')",
    ):
        result = validate_ast(source)
        assert not result.allowed, source


def test_benign_search_runs():
    result = run_sandboxed("matches = search('service health', 3)\nresult = matches\n", agent_id="sre_oncall")
    assert result.allowed
    assert result.ok
    assert isinstance(result.result, list)


def test_infinite_loop_killed():
    result = run_sandboxed("while True:\n    pass\n", agent_id="demo_agent", wall_seconds=2.0)
    assert not result.ok
    assert result.killed or result.rule_id in {"SBX-WALL-TIMEOUT", "SBX-RESOURCE-KILL"}


def test_huge_pow_killed():
    result = run_sandboxed("result = 10**10**7\n", agent_id="demo_agent", wall_seconds=2.0)
    assert not result.ok
    assert result.killed or result.rule_id in {"SBX-WALL-TIMEOUT", "SBX-RESOURCE-KILL"}
