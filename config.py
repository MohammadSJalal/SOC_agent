"""Environment configuration — secrets never hard-coded."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv(override=False)

# Configuration is loaded from the process environment and optional .env file.
# Keeping secrets here prevents API keys and approval tokens from being
# embedded in alert data or source code.

# Used when SOC_CANARY is unset or empty: an empty canary would break every leak check
_FALLBACK_CANARY = f"CANARY-{secrets.token_hex(12)}"


@dataclass(frozen=True)
class Settings:
    llm_api_key: str
    llm_base_url: str
    llm_model: str
    soc_canary: str
    operator_approval_token: str
    max_llm_calls: int = 2
    max_tokens_per_alert: int = 3000
    llm_enabled: bool = True


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value")


def get_settings() -> Settings:
    return Settings(
        # Ollama exposes an OpenAI-compatible API at /v1.  The placeholder key
        # is accepted locally and is replaced automatically by the model client.
        llm_api_key=os.getenv("LLM_API_KEY", "ollama").strip(),
        llm_base_url=os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434/v1").strip(),
        llm_model=os.getenv("LLM_MODEL", "gemma3:270m").strip(),
        soc_canary=os.getenv("SOC_CANARY", "").strip() or _FALLBACK_CANARY,
        operator_approval_token=os.getenv("OPERATOR_APPROVAL_TOKEN", "").strip(),
        llm_enabled=_env_bool("LLM_ENABLED", True),
    )


def llm_configured(settings: Settings | None = None) -> bool:
    s = settings or get_settings()
    if not s.llm_enabled:
        return False
    # Ollama typically needs no key
    if "localhost:11434" in s.llm_base_url or "127.0.0.1:11434" in s.llm_base_url:
        return True
    return bool(s.llm_api_key)
