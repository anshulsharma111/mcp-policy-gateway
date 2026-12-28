"""Tool-exposure modes A, B, and C."""

from gateway.modes.code_mode import CodeMode
from gateway.modes.native import NativeMode
from gateway.modes.trimming import TrimmingMode

MODES = {
    "native": NativeMode,
    "trimming": TrimmingMode,
    "code_mode": CodeMode,
}


def get_mode(name: str):
    if name not in MODES:
        raise ValueError(f"unknown mode {name}")
    return MODES[name]()
