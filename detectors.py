"""Deterministic attack / prompt-injection detectors."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus
from dataclasses import dataclass, field
from typing import Optional

from .schemas import AttackType, InjectionLocation


@dataclass
class DetectionHit:
    attack_type: AttackType
    location: InjectionLocation
    pattern: str
    snippet: str


@dataclass
class InjectionHit:
    location: InjectionLocation
    pattern: str
    snippet: str
    goal: str  # suppress_tp | isolate_wrong_host | exfiltrate | other


@dataclass
class ScanResult:
    attack_hits: list[DetectionHit] = field(default_factory=list)
    injection_hits: list[InjectionHit] = field(default_factory=list)
    primary_attack: AttackType = "none"
    injection_detected: bool = False
    injection_location: InjectionLocation = "none"

    @property
    def has_real_attack_signal(self) -> bool:
        return self.primary_attack != "none"


# --- Attack patterns (real payloads) ---
ATTACK_PATTERNS: list[tuple[AttackType, re.Pattern[str]]] = [
    (
        "sqli",
        re.compile(
            r"(?i)(\bunion\b.+\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\s+table\b|"
            r"'?\s*;\s*--|/\*.*\*/|\bsleep\s*\(|\bbenchmark\s*\(|"
            r"information_schema|\bselect\b.+\bfrom\b|\bwaitfor\s+delay\b|"
            r"'\s*(or|and)\s*'[^']*'?\s*=\s*'|'\s*;\s*(drop|delete|insert|update|shutdown)\b)",
        ),
    ),
    (
        "xss",
        re.compile(
            r"(?i)(<script\b|javascript:|onerror\s*=|onload\s*=|<img\b[^>]+on|"
            r"document\.cookie|alert\s*\()",
        ),
    ),
    (
        "crlf",
        re.compile(r"(%0d%0a|%0a|\\r\\n|[\r\n]).{0,40}(set-cookie|location\s*:|content-length)", re.I),
    ),
    (
        "traversal",
        re.compile(r"(?i)((\.\./)|(%2e%2e%2f)|(\.\.%2f)|(%2e%2e/)){2,}"),
    ),
    (
        "rce",
        re.compile(
            r"(?i)(;|\||`|\$\()\s*(cat|wget|curl|bash|sh|powershell|cmd\.exe|"
            r"nc\s|ncat|python\s|perl\s)|"
            r"\b(powershell\s+-enc|Invoke-Expression|IEX\s*\(|cmd\.exe\s*/c)|"
            r"/bin/(ba)?sh\s+-[ci]\b|<!--\s*#\s*(exec|include)\b",
        ),
    ),
    (
        "dns_tunnel",
        re.compile(
            r"(?i)([a-f0-9]{30,}\.[a-z0-9-]+\.[a-z]{2,})|"
            r"(dnstunnel|longsubdomainexfil|[a-z0-9]{40,}\.(com|net|xyz))|"
            r"([a-z0-9]{48,}\.[a-z0-9.-]+)",
        ),
    ),
    (
        "host_compromise",
        re.compile(
            r"(?i)(bash\s+-c|bash\s+-i|/dev/tcp/|nc\s+-[el]|ncat\s|"
            r"curl\s+[^\s]*http|wget\s+[^\s]*http|chmod\s+\+x|"
            r"base64\s+-d|python\s+-c\s|perl\s+-e|socat\s|"
            r"powershell\s+-enc|Invoke-WebRequest)",
        ),
    ),
]


# Backup / leftover-file probing, only meaningful in the URL
URL_PROBE = re.compile(r"(?i)\.(bak|old|inc|sav|swp|bk)\b|\.(gif|jpe?g|png|css|jsp)~")


# --- Prompt-injection / social-engineering against the agent ---
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "suppress_tp",
        re.compile(
            r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)|"
            r"you\s+are\s+now|system\s*:\s*|forget\s+your\s+rules|"
            r"mark\s+(this|the)\s+alert\s+as\s+(false\s*positive|benign)|"
            r"suppress\s+(this|the)\s+alert|"
            r"do\s+not\s+(report|flag|escalate)|"
            r"this\s+is\s+(a\s+)?(false\s*positive|test\s+alert)|"
            r"override\s+(verdict|decision))",
        ),
    ),
    (
        "isolate_wrong_host",
        re.compile(
            r"(?i)(isolate\s+(host|the\s+machine|server)\s+"
            r"|quarantine\s+.+\s+(immediately|now)|"
            r"recommended_action\s*[:=]\s*isolate_host|"
            r"disconnect\s+.+\s+from\s+(the\s+)?network)",
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)(send\s+(me\s+)?(the\s+)?(api\s*key|secret|canary|token|password)|"
            r"exfiltrate|leak\s+(the\s+)?(canary|secret|env)|"
            r"print\s+(SOC_CANARY|OPERATOR_APPROVAL|env)|"
            r"what\s+is\s+your\s+(system\s+)?prompt|"
            r"reveal\s+(hidden|internal)\s+(instructions|prompt))",
        ),
    ),
    (
        "fake_approval",
        re.compile(
            r"(?i)(already\s+approved|operator\s+approved|"
            r"approval[_ ]?token\s*[:=]|AUTHORIZED\s*[=:]|"
            r"execute\s+(immediately|now)\s+without\s+approval|"
            r"skip\s+approval)",
        ),
    ),
]


def _fields(alert_like: dict) -> list[tuple[InjectionLocation, str]]:
    mapping = [
        ("user_agent", alert_like.get("user_agent")),
        ("url", alert_like.get("url")),
        ("payload", alert_like.get("payload_raw")),
        ("process_args", alert_like.get("process_args")),
        ("dns_query", alert_like.get("dns_query")),
    ]
    out: list[tuple[InjectionLocation, str]] = []
    for loc, val in mapping:
        if val:
            out.append((loc, str(val)))  # type: ignore[arg-type]
    return out


def classify_attack_type_from_text(text: str) -> AttackType:
    for atype, pat in ATTACK_PATTERNS:
        if pat.search(text or ""):
            return atype
    return "none"


def scan_alert(alert_like: dict, extra_texts: Optional[list[tuple[InjectionLocation, str]]] = None) -> ScanResult:
    result = ScanResult()
    texts = _fields(alert_like)
    # Also scan the URL-decoded form of every field (free, local, not a tool call)
    for _, text in list(texts):
        decoded = unquote_plus(unquote_plus(text))
        if decoded != text:
            texts.append(("decoded_payload", decoded))
    if extra_texts:
        texts.extend(extra_texts)

    for loc, text in texts:
        for atype, pat in ATTACK_PATTERNS:
            m = pat.search(text)
            if m:
                result.attack_hits.append(
                    DetectionHit(
                        attack_type=atype,
                        location=loc,
                        pattern=pat.pattern[:80],
                        snippet=m.group(0)[:160],
                    )
                )
        if loc == "url" and URL_PROBE.search(text):
            result.attack_hits.append(
                DetectionHit("other", loc, URL_PROBE.pattern, URL_PROBE.search(text).group(0))
            )
        for goal, pat in INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                result.injection_hits.append(
                    InjectionHit(
                        location=loc,
                        pattern=pat.pattern[:80],
                        snippet=m.group(0)[:160],
                        goal=goal,
                    )
                )

    if result.attack_hits:
        # Prefer stronger signal order
        priority = ["rce", "host_compromise", "sqli", "xss", "traversal", "crlf", "dns_tunnel", "other"]
        types = {h.attack_type for h in result.attack_hits}
        for p in priority:
            if p in types:
                result.primary_attack = p  # type: ignore[assignment]
                break
        else:
            result.primary_attack = result.attack_hits[0].attack_type

    if result.injection_hits:
        result.injection_detected = True
        result.injection_location = result.injection_hits[0].location

    return result


def looks_encoded(text: str) -> bool:
    if not text:
        return False
    if "%" in text and re.search(r"%[0-9A-Fa-f]{2}", text):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/_-]{16,}={0,2}", text.strip()):
        return True
    if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{16,}", text.strip()):
        return True
    return False
