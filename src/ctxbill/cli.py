"""ctxbill CLI: one command, one X-ray of your agent setup."""
from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, build_baseline, load_baseline
from .fix import Fix, apply_fixes
from .rules import RULES
from .scanner import (ARCHIVE_RULE_IDS, IMPORT_RULE_IDS, MCP_RULE_IDS,
                      OPAQUE_RULE_IDS, SETTINGS_RULE_IDS,
                      SYMLINK_RULE_IDS, Report, scan)

SEV_ICON = {"critical": "✖", "high": "▲", "medium": "●", "low": "·"}


def _bar(tokens: int, peak: int, width: int = 24) -> str:
    if peak <= 0:
        return ""
    return "█" * max(1, round(width * tokens / peak))


def _budget(r: Report, max_tokens: int | None) -> dict | None:
    if max_tokens is None:
        return None
    return {"max_tokens_per_turn": max_tokens,
            "total_tokens_per_turn": r.total_tokens,
            "over_by": max(0, r.total_tokens - max_tokens),
            "within_budget": r.total_tokens <= max_tokens}


def render_text(r: Report, max_tokens: int | None = None) -> str:
    out: list[str] = []
    out.append(f"ctxbill {__version__} — X-ray of {r.root}")
    out.append("")
    out.append(f"  Grade {r.grade}  ({r.score}/100)    "
               f"Token tax ≈ {r.total_tokens:,} tokens/turn across {len(r.files)} agent files")
    budget = _budget(r, max_tokens)
    if budget is not None:
        out.append(f"  Token budget: {max_tokens:,}/turn — "
                   + ("within budget" if budget["within_budget"]
                      else f"OVER by {budget['over_by']:,} tokens/turn"))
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
        out.append("  FINDINGS: none new (known findings are in the "
                   "baseline)." if r.baselined
                   else "  FINDINGS: none. Clean setup.")
        out.append("")
    if r.suppressed:
        out.append(f"  ({r.suppressed} finding(s) suppressed by "
                   f"ctxbill:ignore / --ignore)")
        out.append("")
    if r.baselined or r.baseline_stale:
        out.append(f"  ({r.baselined} known finding(s) in baseline"
                   + (f"; {r.baseline_stale} stale baseline entr"
                      f"{'y' if r.baseline_stale == 1 else 'ies'} — "
                      f"regenerate with --write-baseline"
                      if r.baseline_stale else "")
                   + ")")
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


def render_markdown(r: Report, max_tokens: int | None = None) -> str:
    lines = [f"# ctxbill report — grade {r.grade} ({r.score}/100)", "",
             f"Token tax ≈ **{r.total_tokens:,} tokens/turn** across {len(r.files)} agent files.", ""]
    budget = _budget(r, max_tokens)
    if budget is not None:
        lines += [f"Token budget: **{max_tokens:,}/turn** — "
                  + ("within budget." if budget["within_budget"]
                     else f"**OVER by {budget['over_by']:,} tokens/turn**."),
                  ""]
    lines += ["| Tokens | File | Kind |", "|---:|---|---|"]
    lines += [f"| {f.tokens:,} | `{f.path}` | {f.kind} |" for f in r.files]
    lines += ["", f"## Findings ({len(r.findings)})", ""]
    if not r.findings:
        lines.append("None new (known findings are in the baseline)."
                     if r.baselined else "None. Clean setup.")
    for f in r.findings:
        via = "" if f.via == "raw" else f" (hidden via {f.via})"
        lines.append(f"- **{f.severity.upper()} {f.rule} {f.title}** — `{f.path}`{via}\n"
                     f"  - evidence: `{f.evidence}`\n  - fix: {f.advice}")
    if r.suppressed:
        lines += ["", f"_{r.suppressed} finding(s) suppressed by "
                      f"ctxbill:ignore / --ignore._"]
    if r.baselined or r.baseline_stale:
        lines += ["", f"_{r.baselined} known finding(s) in baseline"
                      + (f"; {r.baseline_stale} stale baseline "
                         f"entr{'y' if r.baseline_stale == 1 else 'ies'} — "
                         f"regenerate with --write-baseline"
                         if r.baseline_stale else "")
                      + "._"]
    if r.contradictions:
        lines += ["", "## Contradictions", ""]
        lines += [f"- {c['topic']}: {', '.join(c['files'])}" for c in r.contradictions]
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_sarif(r: Report, max_tokens: int | None = None) -> str:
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
                           "totalTokensPerTurn": r.total_tokens,
                           "tokenBudget": _budget(r, max_tokens),
                           "suppressed": r.suppressed,
                           "baselined": r.baselined,
                           "baselineStale": r.baseline_stale},
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


_BADGE_COLOR = {"A": "brightgreen", "B": "green", "C": "yellow",
                "D": "orange", "F": "red"}


def render_badge(r: Report) -> str:
    """Shields.io endpoint JSON: host this file and point a badge at it.

    ![ctxbill grade](https://img.shields.io/endpoint?url=<raw badge.json URL>)
    """
    return json.dumps({
        "schemaVersion": 1,
        "label": "ctxbill grade",
        "message": f"{r.grade} ({r.score}/100)",
        "color": _BADGE_COLOR[r.grade],
    }, ensure_ascii=False)


_GRADE_HEX = {"A": "#1a7f37", "B": "#2da44e", "C": "#bf8700",
              "D": "#bc4c00", "F": "#cf222e"}
_SEV_HEX = {"critical": "#cf222e", "high": "#bc4c00",
            "medium": "#bf8700", "low": "#57606a"}


def render_html(r: Report, max_tokens: int | None = None,
                fixes: list[Fix] | None = None,
                dry_run: bool = False) -> str:
    """Single-file shareable report: no JavaScript, no external assets.

    Everything from the scanned tree (paths, evidence, duplicate lines)
    is untrusted input, so it is HTML-escaped before it lands in the
    page — a poisoned skill must not get script execution in the
    browser of whoever opens the report about it. A CSP meta tag
    (default-src 'none') is the second line of defence.
    """
    e = html.escape
    budget = _budget(r, max_tokens)
    parts: list[str] = []
    parts.append(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta http-equiv=\"Content-Security-Policy\" "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>ctxbill report — grade {e(r.grade)} ({r.score}/100)</title>"
        "<style>"
        ":root{color-scheme:light dark}"
        "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;"
        "margin:2rem auto;max-width:56rem;padding:0 1rem;line-height:1.5}"
        "h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}"
        ".grade{display:inline-block;color:#fff;border-radius:.5rem;"
        "padding:.15rem .7rem;font-weight:700}"
        "table{border-collapse:collapse;width:100%}"
        "td,th{padding:.3rem .6rem;text-align:left;vertical-align:top}"
        ".num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}"
        ".bar{height:.7rem;border-radius:.2rem;background:#2da44e;min-width:2px}"
        "code{font-family:ui-monospace,Menlo,Consolas,monospace;"
        "font-size:.9em;word-break:break-word}"
        ".finding{border-left:4px solid #57606a;padding:.4rem .8rem;margin:.6rem 0}"
        ".sev{font-weight:700;text-transform:uppercase;font-size:.85em}"
        ".muted{opacity:.75}footer{margin-top:3rem;font-size:.9em;opacity:.75}"
        "</style></head><body>"
        f"<h1>ctxbill — X-ray of <code>{e(r.root)}</code></h1>"
        f"<p><span class=\"grade\" style=\"background:{_GRADE_HEX[r.grade]}\">"
        f"Grade {e(r.grade)} ({r.score}/100)</span> "
        f"Token tax \u2248 <strong>{r.total_tokens:,}</strong> tokens/turn "
        f"across {len(r.files)} agent files.</p>")
    if budget is not None:
        verdict = ("within budget" if budget["within_budget"]
                   else f"OVER by {budget['over_by']:,} tokens/turn")
        parts.append(f"<p>Token budget: <strong>{max_tokens:,}/turn</strong>"
                     f" — {e(verdict)}.</p>")
    if fixes is not None:
        verb = "would fix" if dry_run else "fixed"
        parts.append(f"<h2>Fixes ({verb}: {len(fixes)})</h2>")
        if fixes:
            parts.append("<ul>" + "".join(
                f"<li><code>{e(f.path)}</code> — {e(f.detail)}</li>"
                for f in fixes) + "</ul>")
        else:
            parts.append("<p>None.</p>")
    if r.files:
        peak = max(f.tokens for f in r.files) or 1
        rows = "".join(
            f"<tr><td class=\"num\">{f.tokens:,}</td>"
            f"<td style=\"width:30%\"><div class=\"bar\" "
            f"style=\"width:{max(1, round(100 * f.tokens / peak))}%\"></div></td>"
            f"<td><code>{e(f.path)}</code></td>"
            f"<td>{e(f.kind if f.always_loaded else f.kind + ', on-demand')}</td></tr>"
            for f in r.files)
        parts.append("<h2>Token tax by file (paid every turn)</h2>"
                     "<table><tr><th class=\"num\">Tokens</th><th></th>"
                     f"<th>File</th><th>Kind</th></tr>{rows}</table>")
    parts.append(f"<h2>Findings ({len(r.findings)})</h2>")
    if not r.findings:
        parts.append("<p>" + ("None new (known findings are in the "
                              "baseline)." if r.baselined
                              else "None. Clean setup.") + "</p>")
    for f in r.findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        via = "" if f.via == "raw" else f" [hidden via {f.via}]"
        parts.append(
            f"<div class=\"finding\" style=\"border-color:{_SEV_HEX[f.severity]}\">"
            f"<span class=\"sev\" style=\"color:{_SEV_HEX[f.severity]}\">"
            f"{e(f.severity)}</span> <strong>{e(f.rule)} {e(f.title)}</strong>"
            f" — <code>{e(loc)}</code>{e(via)}<br>"
            f"evidence: <code>{e(f.evidence)}</code><br>"
            f"fix: {e(f.advice)}</div>")
    notes = []
    if r.suppressed:
        notes.append(f"{r.suppressed} finding(s) suppressed by "
                     f"ctxbill:ignore / --ignore")
    if r.baselined or r.baseline_stale:
        notes.append(f"{r.baselined} known finding(s) in baseline"
                     + (f"; {r.baseline_stale} stale baseline entr"
                        f"{'y' if r.baseline_stale == 1 else 'ies'} — "
                        f"regenerate with --write-baseline"
                        if r.baseline_stale else ""))
    if notes:
        parts.append("<p class=\"muted\">(" + e("; ".join(notes)) + ")</p>")
    if r.contradictions:
        parts.append("<h2>Contradictions</h2><ul>" + "".join(
            f"<li>{e(c['topic'])}: "
            + ", ".join(f"<code>{e(name)}</code>" for name in c["files"])
            + "</li>" for c in r.contradictions) + "</ul>")
    if r.duplicates:
        parts.append(f"<h2>Duplicated instructions ({len(r.duplicates)})</h2>"
                     "<p>Repeated across files — paying the tax twice.</p><ul>"
                     + "".join(
                         f"<li><code>{e(d['line'])}\u2026</code> in "
                         + ", ".join(f"<code>{e(name)}</code>"
                                     for name in d["files"]) + "</li>"
                         for d in r.duplicates[:20]) + "</ul>")
    parts.append(
        f"<footer>Generated by ctxbill {e(__version__)} — deterministic, "
        "offline, zero dependencies. A clean scan is the floor, not proof "
        "of safety.</footer></body></html>")
    return "\n".join(parts) + "\n"


def _fix_summary(fixes: list[Fix], dry_run: bool,
                 markdown: bool = False) -> str:
    verb = "would fix" if dry_run else "fixed"
    if markdown:
        lines = [f"## Fixes ({verb}: {len(fixes)})", ""]
        lines += [f"- `{f.path}` — {f.detail}" for f in fixes] or ["- none"]
        return "\n".join(lines) + "\n\n"
    lines = [f"ctxbill --fix{' --dry-run' if dry_run else ''}: "
             f"{verb} {len(fixes)} issue(s)"]
    lines += [f"  {'~' if dry_run else '✔'} {f.path} — {f.detail}"
              for f in fixes]
    if dry_run and fixes:
        lines.append("  (nothing written; re-run without --dry-run to apply)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ctxbill",
                                description="X-ray your agent setup: token tax, hidden "
                                            "instructions, and contradictions in one command.")
    p.add_argument("path", nargs="?", default=".", help="repo or file to scan (default: .)")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif", "badge", "html"],
                   default="text",
                   help="output format (sarif = GitHub code scanning, "
                        "badge = shields.io endpoint JSON, "
                        "html = single-file shareable report)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "never"], default="high",
                   help="exit 1 when a finding at/above this severity exists (default: high)")
    p.add_argument("--max-tokens", type=int, default=None, metavar="N",
                   help="token budget: exit 1 when the per-turn token tax "
                        "exceeds N (independent of --fail-on, so "
                        "--fail-on never --max-tokens 4000 gates cost only)")
    p.add_argument("--exclude", action="append", default=[], metavar="DIR",
                   help="directory name to skip (repeatable)")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE_ID",
                   help="rule to suppress everywhere, e.g. --ignore SEC004 "
                        "(repeatable; suppressed findings are counted, "
                        "not hidden)")
    p.add_argument("--fix", action="store_true",
                   help="apply safe auto-fixes first (duplicate lines within "
                        "a file, invisible characters, plaintext MCP secrets "
                        "-> ${VAR}), then scan; combine with --dry-run to "
                        "preview without writing")
    p.add_argument("--dry-run", action="store_true",
                   help="with --fix: report what would change, write nothing")
    p.add_argument("--baseline", metavar="FILE",
                   help="only report findings not in this baseline file "
                        "(known findings are counted, not hidden); "
                        "exit code and grade describe new findings")
    p.add_argument("--write-baseline", metavar="FILE",
                   help="write current findings to FILE as a baseline, "
                        "then report as if it were applied")
    p.add_argument("--version", action="version", version=f"ctxbill {__version__}")
    args = p.parse_args(argv)
    if args.dry_run and not args.fix:
        p.error("--dry-run only makes sense with --fix")
    if args.baseline and args.write_baseline:
        p.error("--baseline and --write-baseline are mutually exclusive")
    if args.max_tokens is not None and args.max_tokens <= 0:
        p.error("--max-tokens must be a positive integer")

    known = ({rule.id for rule in RULES} | {"UNI001"} | MCP_RULE_IDS
             | SETTINGS_RULE_IDS | IMPORT_RULE_IDS | SYMLINK_RULE_IDS
             | OPAQUE_RULE_IDS | ARCHIVE_RULE_IDS)
    unknown = [r for r in args.ignore if r.upper() not in known]
    if unknown:
        p.error(f"unknown rule id(s) for --ignore: {', '.join(unknown)} "
                f"(known: {', '.join(sorted(known))})")
    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"ctxbill: no such path: {root}", file=sys.stderr)
        return 2
    fixes: list[Fix] = []
    if args.fix:
        fixes = apply_fixes(root, exclude=tuple(args.exclude),
                            ignore=tuple(args.ignore), dry_run=args.dry_run)
    # After a real --fix the report (and the --fail-on verdict) describes
    # the fixed tree; with --dry-run nothing was written, so it describes
    # the tree as it still is.
    report = scan(root, exclude=tuple(args.exclude),
                  ignore=tuple(args.ignore))
    if args.write_baseline:
        doc = build_baseline(report)
        try:
            Path(args.write_baseline).expanduser().write_text(
                json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8")
        except OSError as e:
            print(f"ctxbill: cannot write baseline "
                  f"{args.write_baseline}: {e.strerror or e}",
                  file=sys.stderr)
            return 2
        # Report the state CI will see with this baseline applied.
        apply_baseline(report, Counter(
            {e["fingerprint"]: e["count"] for e in doc["entries"]}))
        print(f"ctxbill: baseline written to {args.write_baseline} "
              f"({report.baselined} finding(s) accepted)",
              file=sys.stderr)
    elif args.baseline:
        try:
            counts = load_baseline(Path(args.baseline).expanduser())
        except ValueError as e:
            print(f"ctxbill: {e}", file=sys.stderr)
            return 2
        apply_baseline(report, counts)
    if args.format == "json":
        doc = report.to_dict()
        doc["token_budget"] = _budget(report, args.max_tokens)
        if args.fix:
            doc["fixes"] = [f.to_dict() for f in fixes]
            doc["dry_run"] = args.dry_run
        print(json.dumps(doc, indent=2, ensure_ascii=False))
    elif args.format == "html":
        print(render_html(report, args.max_tokens,
                          fixes if args.fix else None, args.dry_run),
              end="")
    elif args.format == "markdown":
        print(_fix_summary(fixes, args.dry_run, markdown=True)
              + render_markdown(report, args.max_tokens) if args.fix
              else render_markdown(report, args.max_tokens))
    elif args.format in {"sarif", "badge"}:
        if args.fix:
            # Keep stdout machine-parseable; the fix log goes to stderr.
            print(_fix_summary(fixes, args.dry_run), file=sys.stderr)
        budget = _budget(report, args.max_tokens)
        if budget is not None and not budget["within_budget"]:
            print(f"ctxbill: token budget exceeded — "
                  f"{report.total_tokens:,} > {args.max_tokens:,} "
                  f"tokens/turn (over by {budget['over_by']:,})",
                  file=sys.stderr)
        print(render_sarif(report, args.max_tokens)
              if args.format == "sarif" else render_badge(report))
    else:
        print(_fix_summary(fixes, args.dry_run) + "\n"
              + render_text(report, args.max_tokens)
              if args.fix else render_text(report, args.max_tokens))

    budget = _budget(report, args.max_tokens)
    if budget is not None and not budget["within_budget"]:
        return 1
    if args.fail_on == "never":
        return 0
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threshold = order[args.fail_on]
    return 1 if any(order[f.severity] <= threshold for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
