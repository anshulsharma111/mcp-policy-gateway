"""Resolve OpenAI-compatible provider presets from env vars and BYOK headers."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

from gateway.config import SUPPORTED_LLM_PROVIDERS
from gateway.llm.redact import collect_secrets

PRESETS: dict[str, dict[str, str]] = {
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        # Free tool-calling catalog entry; override with LLM_MODEL as the list rotates.
        "model": "z-ai/glm-5.3:free",
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "model": "llama-3.1-8b-instant",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-2.0-flash",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
    },
    "custom": {
        "base_url": "",
        "model": "gpt-4o-mini",
    },
}

DEFAULT_PROVIDER = "openrouter"
OPENROUTER_REFERER = "https://github.com/anshulsharma111/mcp-policy-gateway"
OPENROUTER_TITLE = "MCP Policy Gateway"


class LLMConfigError(ValueError):
    """Raised when provider configuration is incomplete or invalid."""


@dataclass
class LLMConfig:
    provider: str
    base_url: str
    model: str
    api_key: str = field(repr=False, default="")
    demo_mode: str = "replay"
    extra_headers: dict[str, str] = field(default_factory=dict)

    @property
    def chat_completions_url(self) -> str:
        return self.base_url.rstrip("/") + "/chat/completions"

    def secrets(self) -> list[str]:
        return collect_secrets(self.api_key)

    def public_dict(self) -> dict[str, str]:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "demo_mode": self.demo_mode,
        }


def _header(headers: Mapping[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    lowered = {str(key).lower(): value for key, value in headers.items()}
    value = lowered.get(name.lower())
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def extract_byok_key(headers: Mapping[str, str] | None) -> str | None:
    """Return a caller-supplied key from BYOK headers. Never log the value."""
    direct = _header(headers, "x-provider-api-key")
    if direct:
        return direct
    authorization = _header(headers, "authorization")
    if not authorization:
        return None
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        return token or None
    return authorization


def _normalize_provider(name: str | None) -> str:
    provider = (name or DEFAULT_PROVIDER).strip().lower()
    if provider not in SUPPORTED_LLM_PROVIDERS:
        raise LLMConfigError(
            f"unsupported LLM_PROVIDER {provider!r}; "
            f"expected one of {', '.join(SUPPORTED_LLM_PROVIDERS)}"
        )
    return provider


def resolve_llm_config(
    *,
    demo_mode: str = "replay",
    headers: Mapping[str, str] | None = None,
    env: Mapping[str, str] | None = None,
) -> LLMConfig:
    """Resolve provider, base URL, model, and API key.

    ``LLM_BASE_URL`` / ``LLM_MODEL`` override the preset. In ``byok`` mode,
    ``X-LLM-Provider``, ``X-LLM-Base-Url``, and ``X-LLM-Model`` override env.
    The API key is taken from ``LLM_API_KEY`` in live mode and from request
    headers in byok mode. Replay mode does not require a key.
    """
    source = env if env is not None else os.environ
    mode = (demo_mode or "replay").strip().lower()

    header_provider = _header(headers, "x-llm-provider") if mode == "byok" else None
    provider = _normalize_provider(header_provider or source.get("LLM_PROVIDER") or DEFAULT_PROVIDER)
    preset = PRESETS[provider]

    header_base = _header(headers, "x-llm-base-url") if mode == "byok" else None
    header_model = _header(headers, "x-llm-model") if mode == "byok" else None
    env_base = (source.get("LLM_BASE_URL") or "").strip()
    env_model = (source.get("LLM_MODEL") or "").strip()

    base_url = header_base or env_base or preset["base_url"]
    model = header_model or env_model or preset["model"]

    if provider == "custom" and not base_url:
        raise LLMConfigError("LLM_PROVIDER=custom requires LLM_BASE_URL or X-LLM-Base-Url")
    if not base_url:
        raise LLMConfigError("LLM base URL is empty")
    if not model:
        raise LLMConfigError("LLM model is empty; set LLM_MODEL or X-LLM-Model")

    api_key = ""
    if mode == "live":
        api_key = (source.get("LLM_API_KEY") or "").strip()
        if not api_key:
            raise LLMConfigError("DEMO_MODE=live requires LLM_API_KEY")
    elif mode == "byok":
        api_key = extract_byok_key(headers) or ""
        if not api_key:
            raise LLMConfigError(
                "DEMO_MODE=byok requires X-Provider-Api-Key or Authorization: Bearer"
            )

    extra_headers: dict[str, str] = {}
    if provider == "openrouter":
        extra_headers["HTTP-Referer"] = (
            (source.get("LLM_HTTP_REFERER") or "").strip() or OPENROUTER_REFERER
        )
        extra_headers["X-Title"] = (source.get("LLM_X_TITLE") or "").strip() or OPENROUTER_TITLE

    return LLMConfig(
        provider=provider,
        base_url=base_url.rstrip("/"),
        model=model,
        api_key=api_key,
        demo_mode=mode,
        extra_headers=extra_headers,
    )
