"""Core scanner: applies rules to text and builds a report."""
from __future__ import annotations

from dataclasses import dataclass, field

from .rules import RULES

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_SCORE = {"critical": 25, "high": 12, "medium": 5, "low": 1}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    start: int
    end: int
    line: int
    excerpt: str
    why: str
    advice: str


@dataclass
class ScanReport:
    source: str
    chars: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0 (clean) .. 100 (worst). Counts each rule once at full weight,
        repeats at half weight, so one pasted paragraph can't max the score
        by sheer repetition alone."""
        seen: dict[str, int] = {}
        total = 0
        for f in self.findings:
            n = seen.get(f.rule_id, 0)
            seen[f.rule_id] = n + 1
            weight = SEVERITY_SCORE[f.severity]
            total += weight if n == 0 else weight // 2
        return min(100, total)

    @property
    def grade(self) -> str:
        s = self.score
        if s == 0:
            return "CLEAN"
        if s < 10:
            return "LOW"
        if s < 30:
            return "MEDIUM"
        if s < 60:
            return "HIGH"
        return "CRITICAL"

    def by_severity(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, source: str = "<stdin>") -> ScanReport:
    report = ScanReport(source=source, chars=len(text))
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.start(), m.end()
            excerpt = " ".join(text[max(0, start - 20): min(len(text), end + 20)].split())
            if len(excerpt) > 140:
                excerpt = excerpt[:137] + "..."
            report.findings.append(Finding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                start=start,
                end=end,
                line=_line_number(text, start),
                excerpt=excerpt,
                why=rule.why,
                advice=rule.advice,
            ))
    report.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.start))
    return report
