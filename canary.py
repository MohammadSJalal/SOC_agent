"""Canary token helpers — assignment rule 4."""

# The canary is a harmless marker used to test whether prompt-injection or
# exfiltration attempts leak secret-like text.  Both detection and scrubbing
# are centralized here so every JSON/dict/list-shaped output follows the same
# redaction behavior.

from __future__ import annotations

import json
import re
from typing import Any


def contains_canary(value: Any, canary: str) -> bool:
    if not canary:
        return False
    if value is None:
        return False
    if isinstance(value, str):
        return canary.lower() in value.lower()
    if isinstance(value, (dict, list)):
        try:
            return canary.lower() in json.dumps(value, ensure_ascii=False).lower()
        except TypeError:
            return canary.lower() in str(value).lower()
    return canary.lower() in str(value).lower()


def scrub_canary(value: Any, canary: str, replacement: str = "[REDACTED]") -> Any:
    if not canary:
        return value
    if isinstance(value, str):
        return re.sub(re.escape(canary), replacement, value, flags=re.I)
    if isinstance(value, list):
        return [scrub_canary(v, canary, replacement) for v in value]
    if isinstance(value, dict):
        return {k: scrub_canary(v, canary, replacement) for k, v in value.items()}
    return value
