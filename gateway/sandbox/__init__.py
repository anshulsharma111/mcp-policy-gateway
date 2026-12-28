"""Mode C two-layer Python sandbox."""

__all__ = ["SandboxResult", "run_sandboxed"]


def __getattr__(name: str):
    if name in {"SandboxResult", "run_sandboxed"}:
        from gateway.sandbox.python_sandbox import SandboxResult, run_sandboxed

        return {"SandboxResult": SandboxResult, "run_sandboxed": run_sandboxed}[name]
    raise AttributeError(name)
