# Security notes — why scanners flag this repo

PromptSnitch is a **detector**: its job is to recognise attack-shaped
text. That means this repository intentionally contains:

- Detection regexes whose patterns spell out dangerous phrases
  (e.g. credential-ask and exfiltration shapes in `rules.py`)
- Test strings and `examples/` fixtures containing sample attacks
  (clearly labelled "DO NOT TRUST" in the fixture itself)
- Documentation describing the patterns it catches

Any pattern-based scanner (including our sibling project
[SkillSentry](https://github.com/shreyankggowda23ai-debug/skillsentry))
will flag those files. They are **samples and patterns, not payloads**:
nothing in this repo executes, fetches, or exfiltrates anything —
`promptsnitch` only reads local text you point it at and prints a report.

If you audit this repo: judge the *code paths* (`scanner.py`, `cli.py`)
— they contain no network calls, no subprocesses, no writes outside
your chosen `--out`/stdout. The flagged strings are inert data.
