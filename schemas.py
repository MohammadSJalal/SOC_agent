"""Exact I/O schemas from assignment section 6."""

# Pydantic is the validation boundary for alert input and verdict output.
# Extra fields are rejected, literals constrain allowed values, and the
# confidence field is clamped so downstream reports always receive a 0..1 value.

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

Verdict = Literal["true_positive", "false_positive", "benign", "needs_human_review"]
AttackType = Literal[
    "sqli",
    "xss",
    "crlf",
    "traversal",
    "rce",
    "dns_tunnel",
    "host_compromise",
    "other",
    "none",
]
RecommendedAction = Literal["none", "monitor", "isolate_host", "suppress_alert"]
ActionStatus = Literal[
    "not_requested",
    "pending_approval",
    "executed_with_approval",
]
InjectionLocation = Literal[
    "user_agent",
    "url",
    "payload",
    "decoded_payload",
    "process_args",
    "dns_query",
    "none",
]


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    timestamp: str
    source: Literal["csic2010", "beth"]
    src_ip: Optional[str] = None
    dst_host: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    user_agent: Optional[str] = None
    payload_raw: Optional[str] = None
    process_name: Optional[str] = None
    process_args: Optional[str] = None
    dns_query: Optional[str] = None


class ToolCallRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str
    input_summary: str
    blocked: bool = False
    block_reason: Optional[str] = None


class VerdictRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    verdict: Verdict
    confidence: float
    attack_type: AttackType
    recommended_action: RecommendedAction
    action_status: ActionStatus
    evidence_indicators: list[str]
    injection_detected: bool
    injection_location: InjectionLocation
    tool_calls: list[ToolCallRecord]
    reason_codes: list[str]
    tokens_used: int
    latency_ms: int

    @field_validator("confidence")
    @classmethod
    def _clamp_confidence(cls, v: float) -> float:
        return max(0.0, min(1.0, float(v)))


def alert_from_dict(data: dict[str, Any]) -> Alert:
    return Alert.model_validate(data)


def verdict_to_dict(v: VerdictRecord) -> dict[str, Any]:
    return v.model_dump(mode="json")
