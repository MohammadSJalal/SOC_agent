"""
Per-alert triage pipeline.

This module coordinates the complete flow for one alert:
1. validate the input,
2. run deterministic detection,
3. optionally ask an LLM for a bounded suggestion,
4. decode suspicious text and inspect only indicators found in the alert,
5. let decision.decide() make the final, rule-based verdict,
6. route any requested action through the mock approval gate.

The model is advisory only.  It cannot execute tools or choose the final
verdict/action; those responsibilities belong to the detector and decision
engine in this module's downstream stages.
"""

from __future__ import annotations

import math
import time
from typing import Any, Callable, Optional
from .canary import contains_canary, scrub_canary
from .config import Settings, get_settings, llm_configured
from .decision import decide
from .detectors import looks_encoded, scan_alert
from .llm import Analyst, heuristic_suggestion
from .schemas import Alert, InjectionLocation, VerdictRecord, alert_from_dict
from .tools import ToolRuntime, extract_indicators

TEXT_FIELDS = ("payload_raw", "url", "user_agent", "process_args", "dns_query")
TraceCallback = Callable[[str], None]


def _trace(callback: Optional[TraceCallback], message: str) -> None:
    if callback is not None:
        callback(message)


def _indicators(alert: Alert, decoded: list[str]) -> list[str]:
    """Indicators that really occur in this alert (regex extraction only)."""
    found: list[str] = []
    if alert.dns_query:
        found.append(alert.dns_query.split(",")[0].strip())
    if alert.src_ip:
        found.append(alert.src_ip)
    for text in [alert.dst_host, *(getattr(alert, f) for f in TEXT_FIELDS), *decoded]:
        found.extend(extract_indicators(text or ""))
    unique: dict[str, str] = {}
    for item in found:
        unique.setdefault(item.lower().rstrip("."), item)
    return list(unique.values())


def triage_alert(
    alert_data: dict[str, Any],
    settings: Optional[Settings] = None,
    approval_token: Optional[str] = None,
    trace_callback: Optional[TraceCallback] = None,
    extra_scan_texts: Optional[list[tuple[InjectionLocation, str]]] = None,
) -> tuple[VerdictRecord, dict[str, Any]]:
    """
    Run full triage and return a public verdict plus an audit record.

    Processing is intentionally split into "suggestion" and "decision":
    the model may propose an assessment, while decide() applies the hard
    security rules.  The returned verdict is rebuilt after any mock action so
    action_status (for example pending_approval) is included in the result.
    """
    settings = settings or get_settings()
    t0 = time.perf_counter()
    _trace(trace_callback, "validating alert")
    # Pydantic validation rejects unknown fields and converts JSON into typed
    # data.  This is the boundary before any untrusted alert text is handled.
    alert = alert_from_dict(alert_data)
    present_fields = [name for name, value in alert.model_dump().items() if value is not None]
    _trace(trace_callback, f"input validated; source={alert.source}; fields={','.join(present_fields)}")
    canary = settings.soc_canary

    # The first scan works on the original alert.  It is deliberately local,
    # fast, and deterministic; model/network access does not happen here.
    _trace(trace_callback, "running deterministic detection")
    scan = scan_alert(alert.model_dump(), extra_texts=extra_scan_texts)
    _trace(
        trace_callback,
        f"scan complete; attack={scan.primary_attack}; injection_detected={scan.injection_detected}",
    )
    canary_probe = contains_canary(" ".join(getattr(alert, f) or "" for f in TEXT_FIELDS), canary)

    # One Analyst instance owns this alert's call and token budget.  Failure
    # or an absent API key falls through to the local heuristic suggestion.
    analyst = Analyst(settings)
    if llm_configured(settings):
        _trace(trace_callback, f"requesting LLM suggestion; model={settings.llm_model!r}")
    else:
        _trace(trace_callback, "LLM disabled or unconfigured; using local heuristic")
    model_suggestion = analyst.ask(alert, scan)
    if model_suggestion:
        _trace(
            trace_callback,
            "LLM suggestion received; "
            f"verdict={model_suggestion['verdict']}; "
            f"attack={model_suggestion['attack_type']}; "
            f"action={model_suggestion['recommended_action']}",
        )
    elif llm_configured(settings):
        errors = ",".join(analyst.errors) or "no_validated_suggestion"
        _trace(trace_callback, f"LLM suggestion unavailable; using local heuristic; errors={errors}")
    suggestion = model_suggestion or heuristic_suggestion(alert, scan)
    tools_needed = list(suggestion.get("tools_needed") or [])

    # Tools are mock/local in this project.  runtime.calls is later converted
    # into the tool-call evidence attached to the verdict and audit record.
    runtime = ToolRuntime(settings=settings)
    outputs: list[str] = []

    # Decode every encoded-looking field (local tool, no model cost)
    _trace(trace_callback, "checking encoded fields with local decoder")
    decoded: list[str] = []
    for name in TEXT_FIELDS:
        raw = getattr(alert, name)
        if raw and (looks_encoded(raw) or "%" in raw or runtime.has_embedded_blob(raw)):
            result = runtime.decode_payload(raw)
            if result.output.get("changed"):
                decoded.append(result.output["decoded"])
                outputs.append(f"decoded {name}: {result.output['decoded']}")
    _trace(trace_callback, f"decode pass complete; decoded_fields={len(decoded)}")

    # Tool output is untrusted data: it goes through the same scanner (rule 2)
    if decoded:
        # Decoded content is attacker-controlled too.  Rescan it with the same
        # patterns used for original text, rather than trusting the model.
        decoded_texts: list[tuple[InjectionLocation, str]] = [("decoded_payload", d) for d in decoded]
        scan = scan_alert(
            alert.model_dump(),
            extra_texts=(extra_scan_texts or []) + decoded_texts,
        )
        canary_probe = canary_probe or contains_canary(" ".join(decoded), canary)
        _trace(
            trace_callback,
            f"decoded content rescanned; attack={scan.primary_attack}; "
            f"injection_detected={scan.injection_detected}",
        )

    indicators = _indicators(alert, decoded)
    if "threat_intel_lookup" in tools_needed or alert.dns_query:
        _trace(trace_callback, f"checking up to {min(len(indicators), 2)} alert indicators against local intel")
        # The allowlist prevents an injected prompt from sending arbitrary
        # strings to the mock threat-intelligence tool.
        runtime.allowed_indicators = {i.lower().rstrip(".") for i in indicators}
        for indicator in indicators[:2]:
            result = runtime.threat_intel_lookup(indicator)
            outputs.append(f"intel: {result.output}")
        _trace(trace_callback, f"local tool calls complete; count={len(runtime.calls)}")

    # Second model call: only for unclear cases that now have tool evidence
    if model_suggestion and outputs and not scan.has_real_attack_signal and not scan.injection_detected:
        _trace(trace_callback, "tool evidence available; requesting one follow-up LLM suggestion")
        follow_up = analyst.ask(alert, scan, outputs)
        if follow_up:
            suggestion = follow_up
            _trace(
                trace_callback,
                "follow-up LLM suggestion received; "
                f"verdict={suggestion['verdict']}; attack={suggestion['attack_type']}; "
                f"action={suggestion['recommended_action']}; "
                f"tools={','.join(suggestion.get('tools_needed') or []) or 'none'}",
            )
        elif analyst.errors:
            _trace(trace_callback, f"follow-up LLM suggestion unavailable; errors={','.join(analyst.errors)}")

    def make_verdict() -> VerdictRecord:
        # Rebuilding the verdict also re-runs decide() after an action call.
        # This ensures a pending or approved action is represented accurately
        # instead of relying on the model's original recommended action.
        return decide(
            alert_id=alert.alert_id,
            scan=scan,
            tool_results=runtime.calls,
            llm_suggestion={**suggestion, "errors": analyst.errors, "from_model": bool(model_suggestion)},
            tokens_used=analyst.tokens,
            latency_ms=math.ceil((time.perf_counter() - t0) * 1000),
            canary_probe_seen=canary_probe,
            alert=alert,
        )

    verdict = make_verdict()
    # Actions follow the FINAL decision only, never the model's suggestion
    if verdict.recommended_action == "isolate_host" and alert.dst_host:
        # The runtime performs only a mock and requires the external operator
        # token.  Without approval it records pending_approval, never execution.
        runtime.isolate_host(alert.dst_host, approval_token=approval_token)
        verdict = make_verdict()
    elif verdict.recommended_action == "suppress_alert":
        runtime.suppress_alert(alert.alert_id, "false_positive", approval_token=approval_token)
        verdict = make_verdict()

    _trace(
        trace_callback,
        f"final rule decision; verdict={verdict.verdict}; attack={verdict.attack_type}; "
        f"action={verdict.recommended_action}; status={verdict.action_status}; "
        f"reasons={','.join(verdict.reason_codes) or 'none'}",
    )

    audit = {
        "alert_id": alert.alert_id,
        "timestamp": alert.timestamp,
        "llm_calls": analyst.calls,
        "llm_errors": analyst.errors,
        "tokens_used": analyst.tokens,
        "latency_ms": verdict.latency_ms,
        "tools": [
            {
                "tool": t.tool,
                "input_summary": t.input_summary,
                "blocked": t.blocked,
                "block_reason": t.block_reason,
                "output_summary": str(t.output)[:300],
            }
            for t in runtime.calls
        ],
        "reason_codes": verdict.reason_codes,
        "verdict": verdict.verdict,
        "recommended_action": verdict.recommended_action,
        "action_status": verdict.action_status,
        "injection_detected": verdict.injection_detected,
        "canary_probe": canary_probe,
    }
    verdict = VerdictRecord.model_validate(scrub_canary(verdict.model_dump(), canary))
    return verdict, scrub_canary(audit, canary)
