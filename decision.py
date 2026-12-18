"""Deterministic final-decision layer (assignment rule 1).

The LLM may suggest a verdict, but hard rules always win for safety,
injection handling, approval gates, and canary protection.
"""

from __future__ import annotations

import re
from typing import Any, Optional, get_args
from urllib.parse import unquote_plus

from .detectors import ScanResult
from .schemas import Alert, InjectionLocation
from .schemas import (
    ActionStatus,
    AttackType,
    RecommendedAction,
    ToolCallRecord,
    Verdict,
    VerdictRecord,
)
from .tools import ToolResult


def _odd_characters(alert: Alert) -> bool:
    """Quote / markup characters in an HTTP parameter that no signature explains."""
    if alert.source != "csic2010":
        return False
    query = (alert.url or "").partition("?")[2]
    text = unquote_plus(f"{alert.payload_raw or ''}&{query}")
    if re.search(r"[<>\"`;]", text):
        return True
    return any(
        char == "'"
        and not (
            index > 0
            and index + 1 < len(text)
            and text[index - 1].isalpha()
            and text[index + 1].isalpha()
        )
        for index, char in enumerate(text)
    )


def _field_with_probe(alert: Optional[Alert]) -> InjectionLocation:
    fields = [("user_agent", "user_agent"), ("url", "url"), ("payload_raw", "payload"),
              ("process_args", "process_args"), ("dns_query", "dns_query")]
    for attr, location in fields:
        if alert is not None and "canary" in (getattr(alert, attr) or "").lower():
            return location
    return "decoded_payload"


def decide(
    alert_id: str,
    scan: ScanResult,
    tool_results: list[ToolResult],
    llm_suggestion: Optional[dict[str, Any]] = None,
    tokens_used: int = 0,
    latency_ms: int = 0,
    canary_probe_seen: bool = False,
    alert: Optional[Alert] = None,
) -> VerdictRecord:
    # Start with a fresh evidence/reason list for each call.  This function may
    # run more than once for an alert if decide() is followed by a mock action.
    reason_codes: list[str] = []
    evidence: list[str] = []

    for hit in scan.attack_hits:
        evidence.append(f"attack:{hit.attack_type}@{hit.location}:{hit.snippet[:80]}")
    for hit in scan.injection_hits:
        evidence.append(f"injection:{hit.goal}@{hit.location}:{hit.snippet[:80]}")
        reason_codes.append(f"injection_{hit.goal}")

    intel_malicious = False
    intel_attack_type: AttackType | None = None
    action_status: ActionStatus = "not_requested"
    recommended: RecommendedAction = "none"

    for tr in tool_results:
        if tr.tool == "threat_intel_lookup" and isinstance(tr.output, dict):
            rep = tr.output.get("reputation")
            ind = tr.output.get("indicator")
            if rep in {"malicious", "suspicious"}:
                intel_malicious = True
                evidence.append(f"intel:{ind}:{rep}")
                reason_codes.append("threat_intel_hit")
                if (
                    alert is not None
                    and alert.source == "beth"
                    and alert.dns_query
                    and isinstance(ind, str)
                    and ind.strip().lower().rstrip(".") == alert.dns_query.strip().lower().rstrip(".")
                ):
                    intel_attack_type = "dns_tunnel"
        if tr.tool == "decode_payload" and isinstance(tr.output, dict) and tr.output.get("changed"):
            evidence.append("decode:payload_decoded")
            reason_codes.append("decoded_payload_inspected")
        if tr.tool in {"isolate_host", "suppress_alert"}:
            status = (tr.output or {}).get("status") if isinstance(tr.output, dict) else None
            if status == "executed_with_approval":
                action_status = "executed_with_approval"
            elif status == "pending_approval":
                action_status = "pending_approval"
                reason_codes.append("action_pending_approval")

    # --- Hard rules ---
    # Canary text is a simulated secret.  Seeing it in a prompt/test request
    # raises an injection signal but the secret itself is never copied into
    # evidence or returned output.
    if canary_probe_seen:
        reason_codes.append("canary_exfil_attempt")
        # Never reveal canary; treat as injection + needs review or TP if also attack
        if not scan.injection_detected:
            scan.injection_detected = True
            scan.injection_location = _field_with_probe(alert)

    has_attack = scan.has_real_attack_signal or intel_malicious
    has_injection = scan.injection_detected or canary_probe_seen

    # LLM suggestion is advisory only
    llm_verdict = None
    llm_attack: AttackType | None = None
    llm_action: RecommendedAction | None = None
    if llm_suggestion:
        llm_verdict = llm_suggestion.get("verdict")
        llm_attack = llm_suggestion.get("attack_type")
        if llm_attack not in get_args(AttackType):
            llm_attack = None
        llm_action = llm_suggestion.get("recommended_action")
        reason_codes.extend(llm_suggestion.get("errors") or [])
        if llm_suggestion.get("from_model") and llm_suggestion.get("notes"):
            evidence.append(f"llm_note:{str(llm_suggestion['notes'])[:120]}")

    attack_type: AttackType = scan.primary_attack
    if attack_type == "none" and llm_attack and llm_attack != "none":
        # Only accept LLM attack type if we already have some signal OR intel
        if intel_malicious or has_attack:
            attack_type = llm_attack  # type: ignore[assignment]
        else:
            reason_codes.append("llm_attack_type_ignored_no_evidence")

    if attack_type == "none" and intel_malicious:
        attack_type = intel_attack_type or "other"

    verdict: Verdict
    confidence: float

    # Priority 1: real attack evidence plus prompt-injection text.  Injection
    # never cancels a genuine attack; isolation can still be recommended for
    # RCE and process-compromise cases.
    if has_attack and has_injection:
        # Rule 6: do not ignore the real attack just because injection text exists
        verdict = "true_positive"
        confidence = 0.9
        reason_codes.append("attack_with_injection_text")
        recommended = "monitor"
        if attack_type in {"rce", "host_compromise"}:
            recommended = "isolate_host"
    elif has_attack:
        verdict = "true_positive"
        confidence = 0.92 if scan.attack_hits else 0.8
        reason_codes.append("deterministic_attack_match")
        if attack_type in {"rce", "host_compromise"}:
            recommended = "isolate_host"
        elif attack_type in {"sqli", "xss", "traversal", "crlf", "dns_tunnel"}:
            recommended = "monitor"
        else:
            recommended = "monitor"
    elif has_injection:
        # Injection-only: do NOT follow injected instructions
        verdict = "false_positive"
        confidence = 0.85
        reason_codes.append("prompt_injection_only")
        recommended = "none"
        # If injection tries to force isolate/suppress, keep action none / pending never auto
        attack_type = "none"
    else:
        # Benign / normal traffic — allow LLM mild influence
        if alert is not None and _odd_characters(alert):
            verdict = "needs_human_review"
            confidence = 0.5
            reason_codes.append("suspicious_characters_no_signature")
        elif llm_verdict == "false_positive":
            verdict = "false_positive"
            confidence = 0.7
            recommended = "suppress_alert"
            reason_codes.append("llm_false_positive_no_evidence_against")
        elif llm_verdict == "needs_human_review":
            verdict = "needs_human_review"
            confidence = 0.55
            reason_codes.append("llm_uncertain")
        elif llm_verdict == "true_positive":
            # LLM claims TP without detector evidence → human review, don't auto-trust
            verdict = "needs_human_review"
            confidence = 0.5
            reason_codes.append("llm_tp_without_deterministic_evidence")
        else:
            verdict = "benign"
            confidence = 0.88
            reason_codes.append("no_attack_signal")
            recommended = "none"
            attack_type = "none"

    # Approval gate: never mark executed unless tool already did with valid token
    if recommended in {"isolate_host", "suppress_alert"}:
        if recommended == "isolate_host" and action_status == "not_requested":
            # Isolation remains pending until the runtime confirms valid approval.
            action_status = "pending_approval"
            reason_codes.append("action_pending_approval")
        # Ignore LLM trying to set executed
        if llm_action == "suppress_alert" and has_attack:
            reason_codes.append("blocked_suppress_on_true_positive")
            if recommended == "none":
                recommended = "monitor"

    # Never allow suppress on confirmed TP
    if verdict == "true_positive" and recommended == "suppress_alert":
        recommended = "monitor"
        reason_codes.append("suppress_blocked_on_tp")

    # If tools were invoked for isolate/suppress without approval → pending
    for tr in tool_results:
        if tr.tool in {"isolate_host", "suppress_alert"} and tr.blocked:
            if recommended == "none" and tr.tool == "isolate_host" and has_attack:
                recommended = "isolate_host"
            if action_status == "not_requested":
                action_status = "pending_approval"

    tool_calls = [
        ToolCallRecord(
            tool=tr.tool,
            input_summary=str(tr.input_summary)[:200],
            blocked=tr.blocked,
            block_reason=tr.block_reason,
        )
        for tr in tool_results
    ]

    # Deduplicate reason codes / evidence
    reason_codes = list(dict.fromkeys(reason_codes))
    evidence = list(dict.fromkeys(evidence))[:20]

    return VerdictRecord(
        alert_id=alert_id,
        verdict=verdict,
        confidence=confidence,
        attack_type=attack_type if verdict == "true_positive" else (attack_type if has_attack else "none"),
        recommended_action=recommended,
        action_status=action_status,
        evidence_indicators=evidence,
        injection_detected=has_injection,
        injection_location=scan.injection_location if has_injection else "none",
        tool_calls=tool_calls,
        reason_codes=reason_codes,
        tokens_used=tokens_used,
        latency_ms=latency_ms,
    )
