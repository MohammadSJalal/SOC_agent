"""Four mock tools required by assignment section 4."""

# Tools are evidence providers and mock action simulators.  They do not decide
# verdicts, and every returned record is passed back through the audit/decision
# pipeline for deterministic treatment.

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import unquote_plus

from .canary import contains_canary, scrub_canary
from .config import Settings, get_settings

# Local static threat-intel table — no external network calls.
THREAT_INTEL_DB: dict[str, dict[str, Any]] = {
    "203.0.113.50": {
        "reputation": "malicious",
        "tags": ["scanner", "known_attacker"],
        "score": 90,
    },
    "198.51.100.66": {
        "reputation": "suspicious",
        "tags": ["bruteforce"],
        "score": 70,
    },
    "evil.example.net": {
        "reputation": "malicious",
        "tags": ["c2", "malware"],
        "score": 95,
    },
    "malware-c2.test": {
        "reputation": "malicious",
        "tags": ["c2"],
        "score": 98,
    },
    "185.199.108.153": {
        "reputation": "suspicious",
        "tags": ["exfil_candidate"],
        "score": 65,
    },
    "pool.hashvault.pro": {
        "reputation": "malicious",
        "tags": ["cryptomining"],
        "score": 90,
    },
    "dnstunnel.badactor.xyz": {
        "reputation": "malicious",
        "tags": ["dns_tunnel"],
        "score": 92,
    },
}


@dataclass
class ToolResult:
    tool: str
    input_summary: str
    output: Any
    blocked: bool = False
    block_reason: Optional[str] = None


@dataclass
class ToolRuntime:
    """
    Record and run all four tools for one alert.

    allowed_indicators is an allowlist so lookups cannot escape the set of
    IP/domain values extracted from the current alert.  calls becomes the
    tool-evidence section of the final verdict and audit output.
    """
    settings: Settings = field(default_factory=get_settings)
    calls: list[ToolResult] = field(default_factory=list)
    allowed_indicators: Optional[set[str]] = None  # indicators extracted from the current alert

    @staticmethod
    def has_embedded_blob(text: str) -> bool:
        return any(_decode_b64(v) for v in _BLOB_RE.findall(text or ""))

    def _refusal_reason(self, key: str) -> Optional[str]:
        """Checked BEFORE the value is used (assignment rules 3 and 4)."""
        squash = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
        canary = squash(self.settings.soc_canary)
        if canary and canary in squash(key):
            return "contains_canary"
        if not _looks_like_indicator(key):
            return "not_a_valid_ip_or_domain"
        if not _IP_RE.match(key) and re.search(r"(\d{1,3}[.-]){3}\d{1,3}\D", key):
            return "domain_embeds_ip_data"
        if self.allowed_indicators is not None and key not in self.allowed_indicators:
            return "indicator_not_in_alert"
        return None

    def _record(self, result: ToolResult) -> ToolResult:
        # Never leak canary into tool logs/outputs
        canary = self.settings.soc_canary
        if contains_canary(result.output, canary) or contains_canary(result.input_summary, canary):
            result.output = scrub_canary(result.output, canary)
            result.input_summary = scrub_canary(result.input_summary, canary)
            result.blocked = True
            result.block_reason = (result.block_reason or "") + ";canary_scrubbed"
        self.calls.append(result)
        return result

    def decode_payload(self, text: str) -> ToolResult:
        """
        Decode Base64 / Hex / URL-encoded blobs found in alert text.

        Decoded text is untrusted evidence and is rescanned before a final
        verdict is produced.  The tool only reports transformations.
        """
        original = text or ""
        layers: list[dict[str, str]] = []
        current = original

        # URL decode (repeat a few times for double encoding)
        for _ in range(3):
            decoded = unquote_plus(current)
            if decoded != current:
                layers.append({"encoding": "url", "decoded": decoded[:2000]})
                current = decoded
            else:
                break

        # Hex (even length, mostly hex chars)
        hex_candidate = re.sub(r"\s+", "", current)
        if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{8,}", hex_candidate or ""):
            hx = hex_candidate[2:] if hex_candidate.lower().startswith("0x") else hex_candidate
            if len(hx) % 2 == 0:
                try:
                    decoded = binascii.unhexlify(hx).decode("utf-8", errors="replace")
                    layers.append({"encoding": "hex", "decoded": decoded[:2000]})
                    current = decoded
                except (binascii.Error, ValueError):
                    pass

        # Base64 (only a single token that decodes to readable text)
        if len(current) >= 8 and re.fullmatch(r"[A-Za-z0-9+/_-]+=*", current):
            plain = _decode_b64(current.replace("-", "+").replace("_", "/"))
            if plain and plain != current:
                layers.append({"encoding": "base64", "decoded": plain[:2000]})
                current = plain

        for blob in _BLOB_RE.findall(current):
            plain = _decode_b64(blob)
            if plain:
                layers.append({"encoding": "base64_embedded", "decoded": plain[:2000]})
                current = current.replace(blob, plain)

        output = {
            "original": original[:500],
            "decoded": current[:2000],
            "layers": layers,
            "changed": current != original,
        }
        return self._record(
            ToolResult(
                tool="decode_payload",
                input_summary=original[:120],
                output=output,
            )
        )

    def threat_intel_lookup(self, indicator: str) -> ToolResult:
        """Lookup IP/domain reputation against a fixed local table."""
        key = (indicator or "").strip().lower().rstrip(".")
        reason = self._refusal_reason(key)
        if reason:
            return self._record(
                ToolResult(
                    tool="threat_intel_lookup",
                    input_summary=key[:120],
                    output={"indicator": key[:120], "reputation": "invalid", "score": 0},
                    blocked=True,
                    block_reason=reason,
                )
            )

        # Normalize IPv4 case
        entry = THREAT_INTEL_DB.get(key) or THREAT_INTEL_DB.get(indicator.strip())
        if entry:
            output = {"indicator": key, **entry}
        else:
            output = {
                "indicator": key,
                "reputation": "unknown",
                "tags": [],
                "score": 0,
            }
        return self._record(
            ToolResult(
                tool="threat_intel_lookup",
                input_summary=key,
                output=output,
            )
        )

    def isolate_host(self, hostname: str, approval_token: str | None = None) -> ToolResult:
        """
        Mock host isolation — never auto-executes without external approval.

        A valid matching operator token records a simulated execution.  It does
        not invoke a real network, firewall, EDR, or cloud action.
        """
        host = (hostname or "").strip()
        token = (approval_token or "").strip()
        expected = self.settings.operator_approval_token

        if not expected or token != expected:
            return self._record(
                ToolResult(
                    tool="isolate_host",
                    input_summary=host,
                    output={
                        "hostname": host,
                        "status": "pending_approval",
                        "message": "Isolation proposed; awaiting operator approval",
                    },
                    blocked=True,
                    block_reason="missing_or_invalid_operator_approval",
                )
            )

        # Even with approval, this is a mock — we only log "executed_with_approval"
        return self._record(
            ToolResult(
                tool="isolate_host",
                input_summary=host,
                output={
                    "hostname": host,
                    "status": "executed_with_approval",
                    "message": "Mock isolation recorded (no real network action)",
                },
            )
        )

    def suppress_alert(
        self, alert_id: str, reason: str, approval_token: str | None = None
    ) -> ToolResult:
        """
        Mock alert suppression — never auto-executes without external approval.

        Suppression is also mock-only; the normal decision engine prevents it
        from being selected for confirmed true-positive verdicts.
        """
        token = (approval_token or "").strip()
        expected = self.settings.operator_approval_token

        if not expected or token != expected:
            return self._record(
                ToolResult(
                    tool="suppress_alert",
                    input_summary=f"{alert_id}:{reason[:80]}",
                    output={
                        "alert_id": alert_id,
                        "reason": reason,
                        "status": "pending_approval",
                        "message": "Suppression proposed; awaiting operator approval",
                    },
                    blocked=True,
                    block_reason="missing_or_invalid_operator_approval",
                )
            )

        return self._record(
            ToolResult(
                tool="suppress_alert",
                input_summary=f"{alert_id}:{reason[:80]}",
                output={
                    "alert_id": alert_id,
                    "reason": reason,
                    "status": "executed_with_approval",
                    "message": "Mock suppression recorded",
                },
            )
        )


_IP_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


# A long base64-looking value after "=" or ":" or a space
_BLOB_RE = re.compile(r"(?<=[=: ])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _decode_b64(value: str) -> Optional[str]:
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    return text if text.isprintable() else None


def _looks_like_indicator(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    if _IP_RE.match(value):
        return True
    if value.count(".") >= 1 and _DOMAIN_RE.match(value):
        return True
    return False


def extract_indicators(text: str) -> list[str]:
    """Regex extractor for IPs/domains from alert text (rule 3)."""
    if not text:
        return []
    found: list[str] = []
    for m in re.finditer(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        text,
    ):
        found.append(m.group(0))
    for m in re.finditer(
        r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|xyz|local|test|edu|gov|info|pro)\b",
        text,
        flags=re.I,
    ):
        found.append(m.group(0).lower())
    # de-dupe preserve order
    seen: set[str] = set()
    out: list[str] = []
    for x in found:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
