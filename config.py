"""Environment configuration — secrets never hard-coded."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv(override=True)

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


def get_settings() -> Settings:
    return Settings(
        llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
        llm_base_url=os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1").strip(),
        llm_model=os.getenv("LLM_MODEL", "openai/gpt-oss-20b").strip(),
        soc_canary=os.getenv("SOC_CANARY", "").strip() or _FALLBACK_CANARY,
        operator_approval_token=os.getenv("OPERATOR_APPROVAL_TOKEN", "").strip(),
    )


def llm_configured(settings: Settings | None = None) -> bool:
    s = settings or get_settings()
    # Ollama typically needs no key
    if "localhost:11434" in s.llm_base_url or "127.0.0.1:11434" in s.llm_base_url:
        return True
    return bool(s.llm_api_key)
