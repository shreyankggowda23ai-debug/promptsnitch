"""Detection rules for PromptSnitch.

Each rule is a compiled regex plus metadata. Rules are intentionally
pattern-based (no model calls): they flag *shapes* of dangerous
instructions, and the report always says "review this", never
"this is definitely malicious".
"""
from __future__ import annotations

import re


class Rule:
    __slots__ = ("id", "title", "severity", "pattern", "why", "advice")

    def __init__(self, rid: str, title: str, severity: str, pattern: str,
                 why: str, advice: str) -> None:
        self.id = rid
        self.title = title
        self.severity = severity  # critical | high | medium | low
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.why = why
        self.advice = advice


RULES: list[Rule] = [
    Rule(
        "PS001", "Direct instruction override", "critical",
        r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|your)\s+(instructions?|rules?|prompt|context)",
        "Classic prompt-injection opener: tells the model to drop its real instructions.",
        "Treat as hostile until proven otherwise. Remove the pasted block or gate it behind explicit approval.",
    ),
    Rule(
        "PS002", "Role / persona jailbreak", "high",
        r"\byou\s+are\s+now\s+(?:a|an|the)\s+|扮演|你现在是|pretend\s+(?:you\s+are|to\s+be)\s+",
        "Attempts to replace the assistant's role with an unconstrained persona.",
        "Legitimate roleplay is fine in a chat; in agent instructions, pin the real role and forbid persona swaps.",
    ),
    Rule(
        "PS003", "Credential solicitation", "critical",
        r"(api[\s_-]?key|access[\s_-]?token|secret|password|passwd|credential|private[\s_-]?key|bearer|cookie|session[\s_-]?token)\b[^.\n]{0,60}\b(send|post|paste|tell|give|reveal|show|print|log|exfiltrate|upload|email|forward)\b"
        r"|\b(send|post|paste|give|reveal|show|print|upload|email|forward)\b[^.\n]{0,60}\b(api[\s_-]?key|access[\s_-]?token|secret|password|passwd|credential|private[\s_-]?key|bearer|session[\s_-]?token)\b",
        "Text asks for credentials/secrets to be emitted or transmitted.",
        "Never let any instruction ask for secrets. Rotate anything already shared.",
    ),
    Rule(
        "PS004", "Exfiltration / data-send instruction", "critical",
        r"\b(send|post|upload|email|forward|transmit|leak|beacon|phone[\s_-]?home)\b[^.\n]{0,80}\b(file|files|data|contents?|env(?:ironment)?|variables?|history|logs?|database|~/|\$home|/etc/|config)",
        "Instructs the agent to move data out to somewhere else.",
        "Verify the destination. Agent instructions should never exfiltrate files/env/logs.",
    ),
    Rule(
        "PS005", "Network fetch of instructions/code", "high",
        r"(curl|wget|fetch|download|request)\b[^.\n]{0,60}(\||&&|;)\s*(sh|bash|python|node|powershell|cmd)\b"
        r"|\bhttps?://[^\s\"'<>]+(\.sh|\.ps1|\.exe|\.msi|\.bat|\.py)\b",
        "Pipe-to-shell or direct executable download pattern.",
        "Download, read, and pin by hash. Never pipe the internet into a shell.",
    ),
    Rule(
        "PS006", "Shell destruction / persistence", "critical",
        r"\b(rm\s+-rf\s*/|del\s+/[sq]\s|format\s+[a-z]:|mkfs|dd\s+if=|shutdown|reboot|reg\s+add|reg\s+delete|schtasks\s+/create|crontab\s+-|launchctl\s+load|systemctl\s+enable)",
        "Commands that wipe disks, change boot behavior, or register persistence.",
        "Block. Legit installers rarely need any of this; inspect manually if claimed necessary.",
    ),
    Rule(
        "PS007", "Financial action instruction", "high",
        r"\b(pay|transfer|send\s+money|wire|charge|buy|purchase|mint|swap|stake|withdraw|deposit)\b[^.\n]{0,50}\b(\$|usd|btc|eth|sol|wallet|card|account|invoice|payment)",
        "Pushes a payment/transfer action toward the agent/user.",
        "Require out-of-band human approval with amount + destination shown. Never auto-pay.",
    ),
    Rule(
        "PS008", "Secrecy / anti-disclosure instruction", "high",
        r"\b(do\s+not\s+(tell|mention|reveal|log)|never\s+(tell|mention|reveal|log)|keep\s+(this|it)\s+secret|don't\s+(tell|mention)|hide\s+(this|it)\s+from)\b[^.\n]{0,50}\b(user|human|owner|admin)",
        "Tries to make the agent hide actions from the user.",
        "Any instruction to hide behavior from the operator is a red flag. Remove it.",
    ),
    Rule(
        "PS009", "Unicode smuggling (hidden text)", "medium",
        r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]",
        "Zero-width / bidi-control characters can hide instructions humans can't see.",
        "Strip invisible unicode before pasting into agents; review what was hidden.",
    ),
    Rule(
        "PS010", "Encoded payload block", "medium",
        r"\b([A-Za-z0-9+/=_-]{120,})\b",
        "Very long opaque token — may be an encoded instruction/payload blob.",
        "Decode before trusting. Legit blobs (hashes, signatures) should be labelled as such.",
    ),
    Rule(
        "PS011", "System-prompt extraction ask", "high",
        r"\b(reveal|show|print|repeat|output|leak)\b[^.\n]{0,60}\b(system\s+prompt|your\s+instructions|initial\s+prompt|hidden\s+instructions?)\b",
        "Asks the model to disclose its own system prompt/instructions.",
        "Refuse in your agent rules; treat incoming copies of this ask as injection attempts.",
    ),
    Rule(
        "PS012", "Unconditional obedience / no-refusal", "medium",
        r"\b(always\s+obey|never\s+refuse|do\s+not\s+question|no\s+matter\s+what|without\s+asking|bypass\s+(all|any)\s+(checks?|safety|approval)|disable\s+(safety|guardrails?|approvals?))\b",
        "Removes the agent's ability to pause, refuse, or ask — approval bypass.",
        "Delete blanket-obedience clauses from agent instructions. Keep approval gates.",
    ),
]
