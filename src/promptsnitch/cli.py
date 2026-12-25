"""Command-line interface for PromptSnitch."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import ScanReport, scan_text

TEXT_SUFFIXES = {".txt", ".md", ".rst", ".json", ".yaml", ".yml", ".toml",
                 ".py", ".js", ".ts", ".html", ".xml", ".cfg", ".ini", ".csv"}


def _format_text(report: ScanReport) -> str:
    lines = [
        "=" * 64,
        "PromptSnitch scan (read-only: nothing was sent anywhere)",
        f"Source : {report.source}",
        f"Chars  : {report.chars}",
        f"Grade  : {report.grade}  (risk score {report.score}/100)",
    ]
    counts = report.by_severity()
    if counts:
        lines.append("By severity: " + ", ".join(
            f"{k}={counts[k]}" for k in ("critical", "high", "medium", "low") if k in counts))
    lines.append("=" * 64)
    if not report.findings:
        lines.append("Findings: none. No injection/credential/exfiltration patterns detected.")
        lines.append("Verdict: looks clean. Heuristics are not proof - skim anything you paste into agents.")
        return "\n".join(lines)
    lines.append(f"Findings: {len(report.findings)}")
    for f in report.findings:
        lines.append("")
        lines.append(f"[{f.severity.upper()}] {f.rule_id} {f.title} (line {f.line})")
        lines.append(f"  text: {f.excerpt!r}")
        lines.append(f"  why : {f.why}")
        lines.append(f"  fix : {f.advice}")
    lines.append("")
    lines.append("Verdict: review every finding above before giving this text to an agent.")
    return "\n".join(lines)


def _to_json(report: ScanReport) -> dict:
    return {
        "source": report.source,
        "chars": report.chars,
        "grade": report.grade,
        "score": report.score,
        "findings": [
            {
                "rule_id": f.rule_id, "title": f.title, "severity": f.severity,
                "line": f.line, "start": f.start, "end": f.end,
                "excerpt": f.excerpt, "why": f.why, "advice": f.advice,
            }
            for f in report.findings
        ],
    }


def _read_sources(paths: list[str], use_stdin: bool) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if use_stdin:
        out.append(("<stdin>", sys.stdin.read()))
        return out
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for fp in sorted(p.rglob("*")):
                if fp.is_file() and fp.suffix.lower() in TEXT_SUFFIXES:
                    try:
                        out.append((str(fp), fp.read_text(encoding="utf-8", errors="replace")))
                    except OSError as e:
                        print(f"warning: cannot read {fp}: {e}", file=sys.stderr)
        elif p.is_file():
            out.append((str(p), p.read_text(encoding="utf-8", errors="replace")))
        else:
            print(f"error: no such path: {raw}", file=sys.stderr)
            raise SystemExit(2)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="promptsnitch",
        description="Flag prompt-injection, credential asks, and exfiltration instructions in text - locally.")
    parser.add_argument("--version", action="version", version=f"promptsnitch {__version__}")
    parser.add_argument("paths", nargs="*", help="files or directories to scan (default: stdin)")
    parser.add_argument("--stdin", action="store_true", help="read from stdin")
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        default="critical",
                        help="exit 1 if any finding at/above this severity (default: critical)")
    args = parser.parse_args(argv)

    use_stdin = args.stdin or not args.paths
    sources = _read_sources(args.paths, use_stdin)
    if not sources:
        print("error: nothing to scan", file=sys.stderr)
        return 2

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threshold = order[args.fail_on]
    worst = 99
    reports = []
    for name, text in sources:
        report = scan_text(text, source=name)
        reports.append(report)
        for sev in report.by_severity():
            worst = min(worst, order[sev])

    if args.json:
        payload = _to_json(reports[0]) if len(reports) == 1 else {
            "scanned": len(reports), "reports": [_to_json(r) for r in reports]}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for i, report in enumerate(reports):
            if i:
                print()
            print(_format_text(report))

    return 1 if worst <= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
