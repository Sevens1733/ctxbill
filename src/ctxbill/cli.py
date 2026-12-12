"""ctxbill CLI: one command, one X-ray of your agent setup."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import Report, scan

SEV_ICON = {"critical": "✖", "high": "▲", "medium": "●", "low": "·"}


def _bar(tokens: int, peak: int, width: int = 24) -> str:
    if peak <= 0:
        return ""
    return "█" * max(1, round(width * tokens / peak))


def render_text(r: Report) -> str:
    out: list[str] = []
    out.append(f"ctxbill {__version__} — X-ray of {r.root}")
    out.append("")
    out.append(f"  Grade {r.grade}  ({r.score}/100)    "
               f"Token tax ≈ {r.total_tokens:,} tokens/turn across {len(r.files)} agent files")
    out.append("")
    if r.files:
        out.append("  TOKEN TAX BY FILE (paid every turn)")
        peak = r.files[0].tokens
        for f in r.files[:12]:
            tag = f.kind if f.always_loaded else f"{f.kind}, on-demand"
            out.append(f"  {_bar(f.tokens, peak):<24} {f.tokens:>7,}  {f.path}  [{tag}]")
        out.append("")
    if r.findings:
        out.append(f"  FINDINGS ({len(r.findings)})")
        for f in r.findings:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            via = "" if f.via == "raw" else f"  [hidden via {f.via}]"
            out.append(f"  {SEV_ICON[f.severity]} {f.severity.upper():<8} {f.rule} {f.title} — {loc}{via}")
            out.append(f"      evidence: {f.evidence}")
            out.append(f"      fix: {f.advice}")
        out.append("")
    else:
        out.append("  FINDINGS: none. Clean setup.")
        out.append("")
    if r.contradictions:
        out.append("  CONTRADICTIONS")
        for c in r.contradictions:
            out.append(f"  ● {c['topic']}: {', '.join(c['files'])}")
        out.append("")
    if r.duplicates:
        out.append(f"  DUPLICATED INSTRUCTIONS: {len(r.duplicates)} line(s) repeated across files "
                   f"(paying the tax twice)")
        for d in r.duplicates[:5]:
            out.append(f"  · \"{d['line']}…\" in {', '.join(d['files'])}")
        out.append("")
    if r.total_tokens > 4000:
        out.append(f"  Tip: at ~40 turns/task, this setup re-reads ≈{r.total_tokens * 40:,} "
                   f"tokens of instructions per task before any code.")
    return "\n".join(out)


def render_markdown(r: Report) -> str:
    lines = [f"# ctxbill report — grade {r.grade} ({r.score}/100)", "",
             f"Token tax ≈ **{r.total_tokens:,} tokens/turn** across {len(r.files)} agent files.", "",
             "| Tokens | File | Kind |", "|---:|---|---|"]
    lines += [f"| {f.tokens:,} | `{f.path}` | {f.kind} |" for f in r.files]
    lines += ["", f"## Findings ({len(r.findings)})", ""]
    if not r.findings:
        lines.append("None. Clean setup.")
    for f in r.findings:
        via = "" if f.via == "raw" else f" (hidden via {f.via})"
        lines.append(f"- **{f.severity.upper()} {f.rule} {f.title}** — `{f.path}`{via}\n"
                     f"  - evidence: `{f.evidence}`\n  - fix: {f.advice}")
    if r.contradictions:
        lines += ["", "## Contradictions", ""]
        lines += [f"- {c['topic']}: {', '.join(c['files'])}" for c in r.contradictions]
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_sarif(r: Report) -> str:
    """SARIF 2.1.0 for GitHub code scanning (upload-sarif) and other viewers."""
    rules: dict[str, dict] = {}
    results = []
    for f in r.findings:
        rules.setdefault(f.rule, {
            "id": f.rule,
            "name": f.rule,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.advice},
            "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
            "properties": {"severity": f.severity, "tags": ["security", "ai-agents"]},
        })
        hidden = "" if f.via == "raw" else f" (hidden via {f.via})"
        results.append({
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}{hidden}: {f.evidence} — {f.advice}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": max(1, f.line),
                           "snippet": {"text": f.evidence}},
            }}],
            "properties": {"severity": f.severity, "via": f.via},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ctxbill",
                "version": __version__,
                "informationUri": "https://github.com/Sevens1733/ctxbill",
                "rules": [rules[k] for k in sorted(rules)],
            }},
            "results": results,
            "properties": {"grade": r.grade, "score": r.score,
                           "totalTokensPerTurn": r.total_tokens},
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ctxbill",
                                description="X-ray your agent setup: token tax, hidden "
                                            "instructions, and contradictions in one command.")
    p.add_argument("path", nargs="?", default=".", help="repo or file to scan (default: .)")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text",
                   help="output format (sarif = GitHub code scanning)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "never"], default="high",
                   help="exit 1 when a finding at/above this severity exists (default: high)")
    p.add_argument("--exclude", action="append", default=[], metavar="DIR",
                   help="directory name to skip (repeatable)")
    p.add_argument("--version", action="version", version=f"ctxbill {__version__}")
    args = p.parse_args(argv)

    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"ctxbill: no such path: {root}", file=sys.stderr)
        return 2
    report = scan(root, exclude=tuple(args.exclude))
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    elif args.format == "markdown":
        print(render_markdown(report))
    elif args.format == "sarif":
        print(render_sarif(report))
    else:
        print(render_text(report))

    if args.fail_on == "never":
        return 0
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threshold = order[args.fail_on]
    return 1 if any(order[f.severity] <= threshold for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
