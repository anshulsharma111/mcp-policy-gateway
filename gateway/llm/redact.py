"""Keep provider API keys out of logs, audit rows, errors, and HTTP bodies."""

from __future__ import annotations

import re
from typing import Any, Iterable

REDACTED = "[redacted]"

SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "x-provider-api-key",
        "x-api-key",
        "api-key",
    }
)

_BEARER_RE = re.compile(r"(bearer\s+)(\S+)", re.IGNORECASE)


def collect_secrets(*values: str | None) -> list[str]:
    secrets: list[str] = []
    for value in values:
        if not value:
            continue
        text = value.strip()
        if not text:
            continue
        secrets.append(text)
        if text.lower().startswith("bearer "):
            token = text[7:].strip()
            if token:
                secrets.append(token)
    # Longest first so a full header value is replaced before a substring token.
    unique = sorted(set(secrets), key=len, reverse=True)
    return unique


def redact_text(text: str | None, secrets: Iterable[str] | None = None) -> str:
    if text is None:
        return ""
    redacted = str(text)
    for secret in secrets or ():
        if secret and secret in redacted:
            redacted = redacted.replace(secret, REDACTED)
    redacted = _BEARER_RE.sub(rf"\1{REDACTED}", redacted)
    return redacted


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if key.lower() in SECRET_HEADER_NAMES:
            cleaned[key] = REDACTED
        else:
            cleaned[key] = value
    return cleaned


def redact_obj(value: Any, secrets: Iterable[str] | None = None) -> Any:
    secret_list = list(secrets or ())
    if isinstance(value, str):
        return redact_text(value, secret_list)
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in SECRET_HEADER_NAMES or str(key).lower() in {
                "api_key",
                "llm_api_key",
                "provider_api_key",
            }:
                cleaned[key] = REDACTED
            else:
                cleaned[key] = redact_obj(item, secret_list)
        return cleaned
    if isinstance(value, list):
        return [redact_obj(item, secret_list) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_obj(item, secret_list) for item in value)
    return value


def contains_secret(value: Any, secrets: Iterable[str] | None = None) -> bool:
    blob = str(value)
    for secret in secrets or ():
        if secret and secret in blob:
            return True
    return False
