"""OpenAI-compatible LLM provider layer (httpx only, no vendor SDKs)."""

from gateway.llm.agent import run_agent
from gateway.llm.providers import LLMConfig, resolve_llm_config

__all__ = ["LLMConfig", "resolve_llm_config", "run_agent"]
