"""Prompt-token accounting with tiktoken and a deterministic offline fallback."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

_FALLBACK_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


@lru_cache(maxsize=1)
def _encoder():
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")
    except Exception:
        return None


def count_tokens(text: str) -> int:
    """Return a stable token count for *text*."""
    if not text:
        return 0
    encoder = _encoder()
    if encoder is not None:
        try:
            return len(encoder.encode(text))
        except Exception:
            pass
    return len(_FALLBACK_RE.findall(text))


def count_json_tokens(payload: Any) -> int:
    return count_tokens(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def schema_tokens(tools: list[dict[str, Any]]) -> int:
    """Tokens consumed by exposing *tools* as MCP tool schemas."""
    return count_json_tokens(tools)
