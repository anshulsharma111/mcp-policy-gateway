"""Minimal OpenAI /chat/completions client built on httpx."""

from __future__ import annotations

from typing import Any

import httpx

from gateway.config import LLM_TIMEOUT_SECONDS
from gateway.llm.providers import LLMConfig
from gateway.llm.redact import redact_obj, redact_text

# Tests inject httpx.MockTransport here so CI never opens a live socket.
_TRANSPORT: httpx.BaseTransport | None = None


class LLMClientError(RuntimeError):
    """Provider call failed. Message is already redacted."""


def set_transport(transport: httpx.BaseTransport | None) -> None:
    global _TRANSPORT
    _TRANSPORT = transport


def get_transport() -> httpx.BaseTransport | None:
    return _TRANSPORT


def _client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    chosen = transport if transport is not None else _TRANSPORT
    kwargs: dict[str, Any] = {"timeout": LLM_TIMEOUT_SECONDS}
    if chosen is not None:
        kwargs["transport"] = chosen
    return httpx.Client(**kwargs)


def chat_completions(
    config: LLMConfig,
    payload: dict[str, Any],
    *,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """POST {base_url}/chat/completions and return the JSON body."""
    secrets = config.secrets()
    headers = {
        "Authorization": f"Bearer {config.api_key}",
        "Content-Type": "application/json",
        **config.extra_headers,
    }
    body = dict(payload)
    body.setdefault("model", config.model)

    try:
        with _client(transport) as client:
            response = client.post(config.chat_completions_url, headers=headers, json=body)
    except httpx.HTTPError as exc:
        raise LLMClientError(redact_text(f"provider request failed: {exc}", secrets)) from None

    raw_text = redact_text(response.text, secrets)
    if response.status_code >= 400:
        raise LLMClientError(
            redact_text(
                f"provider returned HTTP {response.status_code}: {raw_text[:500]}",
                secrets,
            )
        )
    try:
        data = response.json()
    except ValueError:
        raise LLMClientError("provider returned non-JSON chat/completions body") from None
    if not isinstance(data, dict):
        raise LLMClientError("provider returned an unexpected chat/completions payload")
    return redact_obj(data, secrets)
