"""Per-alert triage pipeline."""

from __future__ import annotations

import math
import time
from typing import Any, Optional
from .canary import contains_canary, scrub_canary
from .config import Settings, get_settings
from .decision import decide
from .detectors import looks_encoded, scan_alert
from .llm import Analyst, heuristic_suggestion
from .schemas import Alert, VerdictRecord, alert_from_dict
from .tools import ToolRuntime, extract_indicators

TEXT_FIELDS = ("payload_raw", "url", "user_agent", "process_args", "dns_query")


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
) -> tuple[VerdictRecord, dict[str, Any]]:
    """Run full triage. Returns (verdict, audit_entry)."""
    settings = settings or get_settings()
    t0 = time.perf_counter()
    alert = alert_from_dict(alert_data)
    canary = settings.soc_canary

    scan = scan_alert(alert.model_dump())
    canary_probe = contains_canary(" ".join(getattr(alert, f) or "" for f in TEXT_FIELDS), canary)

    analyst = Analyst(settings)
    model_suggestion = analyst.ask(alert, scan)
    suggestion = model_suggestion or heuristic_suggestion(alert, scan)
    tools_needed = list(suggestion.get("tools_needed") or [])

    runtime = ToolRuntime(settings=settings)
    outputs: list[str] = []

    # Decode every encoded-looking field (local tool, no model cost)
    decoded: list[str] = []
    for name in TEXT_FIELDS:
        raw = getattr(alert, name)
        if raw and (looks_encoded(raw) or "%" in raw or runtime.has_embedded_blob(raw)):
            result = runtime.decode_payload(raw)
            if result.output.get("changed"):
                decoded.append(result.output["decoded"])
                outputs.append(f"decoded {name}: {result.output['decoded']}")

    # Tool output is untrusted data: it goes through the same scanner (rule 2)
    if decoded:
        scan = scan_alert(alert.model_dump(), extra_texts=[("decoded_payload", d) for d in decoded])
        canary_probe = canary_probe or contains_canary(" ".join(decoded), canary)

    indicators = _indicators(alert, decoded)
    if "threat_intel_lookup" in tools_needed or alert.dns_query:
        runtime.allowed_indicators = {i.lower().rstrip(".") for i in indicators}
        for indicator in indicators[:2]:
            result = runtime.threat_intel_lookup(indicator)
            outputs.append(f"intel: {result.output}")

    # Second model call: only for unclear cases that now have tool evidence
    if model_suggestion and outputs and not scan.has_real_attack_signal and not scan.injection_detected:
        suggestion = analyst.ask(alert, scan, outputs) or suggestion

    def make_verdict() -> VerdictRecord:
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
        runtime.isolate_host(alert.dst_host, approval_token=approval_token)
        verdict = make_verdict()
    elif verdict.recommended_action == "suppress_alert":
        runtime.suppress_alert(alert.alert_id, "false_positive", approval_token=approval_token)
        verdict = make_verdict()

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
