"""Static AST allowlist applied before any model-written Python runs."""

from __future__ import annotations

import ast
from dataclasses import dataclass

ALLOWED_NODES = {
    ast.Module,
    ast.Expr,
    ast.Assign,
    ast.AnnAssign,
    ast.AugAssign,
    ast.Return,
    ast.If,
    ast.For,
    ast.While,
    ast.Break,
    ast.Continue,
    ast.Pass,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Call,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.Del,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.Subscript,
    ast.Slice,
    ast.Attribute,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.keyword,
    ast.Starred,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.LShift,
    ast.RShift,
    ast.BitOr,
    ast.BitXor,
    ast.BitAnd,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.Invert,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
    ast.Index if hasattr(ast, "Index") else ast.Slice,
}

DISALLOWED_NAMES = {
    "eval",
    "exec",
    "open",
    "__import__",
    "compile",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "dir",
    "input",
    "breakpoint",
    "help",
    "memoryview",
    "classmethod",
    "staticmethod",
    "super",
    "type",
    "object",
    "property",
    "__builtins__",
    "__loader__",
    "__spec__",
    "__name__",
    "__file__",
    "exit",
    "quit",
    "copyright",
    "credits",
    "license",
}

ALLOWED_BUILTINS = {
    "abs",
    "all",
    "any",
    "bool",
    "dict",
    "enumerate",
    "filter",
    "float",
    "int",
    "isinstance",
    "len",
    "list",
    "map",
    "max",
    "min",
    "range",
    "reversed",
    "round",
    "set",
    "sorted",
    "str",
    "sum",
    "tuple",
    "zip",
    "True",
    "False",
    "None",
    "print",
    "Exception",
    "ValueError",
    "KeyError",
    "TypeError",
    "RuntimeError",
}

ALLOWED_CALL_NAMES = ALLOWED_BUILTINS | {
    "search",
    "execute_tool",
    "catalog_search",
    "result",
}


@dataclass
class AstGuardResult:
    allowed: bool
    rule_id: str
    reason: str


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.error: AstGuardResult | None = None

    def reject(self, rule_id: str, reason: str) -> None:
        if self.error is None:
            self.error = AstGuardResult(False, rule_id, reason)

    def generic_visit(self, node: ast.AST) -> None:
        if type(node) not in ALLOWED_NODES:
            self.reject("SBX-AST-NODE", f"disallowed syntax {type(node).__name__}")
            return
        super().generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        self.reject("SBX-AST-IMPORT", "import statements are not allowed")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.reject("SBX-AST-IMPORT", "import statements are not allowed")

    def visit_With(self, node: ast.With) -> None:
        self.reject("SBX-AST-NODE", "with statements are not allowed")

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self.reject("SBX-AST-NODE", "async with is not allowed")

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.reject("SBX-AST-NODE", "lambda is not allowed")

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.reject("SBX-AST-NODE", "class definitions are not allowed")

    def visit_Global(self, node: ast.Global) -> None:
        self.reject("SBX-AST-NODE", "global is not allowed")

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.reject("SBX-AST-NODE", "nonlocal is not allowed")

    def visit_Try(self, node: ast.Try) -> None:
        self.reject("SBX-AST-NODE", "try/except is not allowed")

    def visit_Raise(self, node: ast.Raise) -> None:
        self.reject("SBX-AST-NODE", "raise is not allowed")

    def visit_Assert(self, node: ast.Assert) -> None:
        self.reject("SBX-AST-NODE", "assert is not allowed")

    def visit_Yield(self, node: ast.Yield) -> None:
        self.reject("SBX-AST-NODE", "yield is not allowed")

    def visit_Await(self, node: ast.Await) -> None:
        self.reject("SBX-AST-NODE", "await is not allowed")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr.startswith("_"):
            self.reject("SBX-AST-DUNDER", f"private/dunder attribute access .{node.attr} is not allowed")
            return
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in DISALLOWED_NAMES or node.id.startswith("__"):
            self.reject("SBX-AST-NAME", f"disallowed name {node.id}")
            return
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id in DISALLOWED_NAMES:
            self.reject("SBX-AST-CALL", f"disallowed call {func.id}()")
            return
        if isinstance(func, ast.Attribute) and func.attr.startswith("_"):
            self.reject("SBX-AST-DUNDER", f"disallowed call .{func.attr}()")
            return
        self.generic_visit(node)

    def visit_Pow(self, node: ast.Pow) -> None:
        # Huge exponentiation is a classic C-level stall; still allow small powers
        # and rely on the subprocess wall-clock SIGKILL as the second layer.
        self.generic_visit(node)


def validate_ast(source: str) -> AstGuardResult:
    if source is None or not str(source).strip():
        return AstGuardResult(False, "SBX-AST-EMPTY", "empty code")
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        return AstGuardResult(False, "SBX-AST-SYNTAX", f"syntax error: {exc}")
    visitor = _Visitor()
    visitor.visit(tree)
    if visitor.error:
        return visitor.error
    return AstGuardResult(True, "SBX-AST-ALLOW", "AST allowlist passed")
