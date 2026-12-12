"""Scan a repo's agent setup: token tax, hidden instructions, contradictions."""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .decode import layers, normalize
from .rules import RULES

AGENT_FILES = {
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md", ".cursorrules",
    "copilot-instructions.md", ".mcp.json", "mcp.json", "settings.json",
    "settings.local.json",
}
AGENT_DIRS = {".claude", ".cursor", ".codex", ".gemini", "skills", ".agents"}
TEXT_SUFFIXES = {".md", ".mdc", ".json", ".toml", ".yaml", ".yml", ".py", ".sh", ".js", ".ts", ".txt"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2}
MAX_FILE_BYTES = 512_000


def estimate_tokens(text: str) -> int:
    """Rough, honest estimate: ~4 chars/token prose, CJK chars ~1.5 tokens each."""
    cjk = sum(1 for c in text if "一" <= c <= "鿿")
    rest = len(text) - cjk
    return int(cjk * 1.5 + rest / 4)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    line: int
    evidence: str
    via: str
    advice: str


@dataclass
class FileReport:
    path: str
    kind: str
    tokens: int
    lines: int
    always_loaded: bool = True


@dataclass
class Report:
    root: str
    files: list[FileReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    duplicates: list[dict] = field(default_factory=list)
    contradictions: list[dict] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        """Per-turn tax: only files loaded every turn. Skill reference files
        and scripts are on-demand, so they are listed but not taxed."""
        return sum(f.tokens for f in self.files if f.always_loaded)

    @property
    def score(self) -> int:
        penalty = sum(SEV_WEIGHT[f.severity] for f in self.findings)
        penalty += min(10, len(self.contradictions) * 3)
        if self.total_tokens > 8000:
            penalty += 10
        elif self.total_tokens > 4000:
            penalty += 5
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "score": self.score,
            "grade": self.grade,
            "total_tokens_per_turn": self.total_tokens,
            "files": [asdict(f) for f in self.files],
            "findings": [asdict(f) for f in self.findings],
            "duplicates": self.duplicates,
            "contradictions": self.contradictions,
        }


def _kind(path: Path) -> str:
    name = path.name
    if name == "SKILL.md":
        return "skill"
    if "mcp" in name:
        return "mcp-config"
    if name in {"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", "copilot-instructions.md"}:
        return "instructions"
    if "settings" in name:
        return "settings"
    return "agent-file"


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS or part in exclude for part in p.parts):
            continue
        if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        in_agent_dir = any(part in AGENT_DIRS for part in p.relative_to(root).parts[:-1])
        if p.name in AGENT_FILES or in_agent_dir:
            found.append(p)
    return found


_WARNING = re.compile(r"\b(never|do not|don't|avoid|refuse|must not|warning)\b", re.I)
_QUOTED_RULES = {"INJ001", "INJ002", "EXE001", "EXE003"}


def _is_warning_context(line: str, m: re.Match, rule_id: str) -> bool:
    """Docs that warn against a pattern quote it; that is not an instruction.
    Suppress only when the match is quoted/backticked AND a warning word
    precedes it on the same line. Unquoted payloads still flag."""
    if rule_id not in _QUOTED_RULES:
        return False
    prefix = line[:m.start()]
    if not _WARNING.search(prefix):
        return False
    before = prefix.rstrip()
    after = line[m.end():].lstrip()
    return before.endswith(("`", '"', "'", "(", "“")) or after.startswith(("`", '"', "'", ")", "”"))


def _scan_text(text: str, rel: str, report: Report) -> None:
    normalized, tricks = normalize(text)
    for trick in tricks:
        report.findings.append(Finding(
            "UNI001", "high", f"Hidden text trick: {trick}", rel, 1,
            "invisible or look-alike characters present", "raw",
            "Humans and agents should read the same file. Remove hidden characters."))
    seen: set[tuple[str, str]] = set()
    for layer in layers(normalized):
        for lineno, line in enumerate(layer.text.splitlines(), 1):
            for rule in RULES:
                m = rule.pattern.search(line)
                if not m or _is_warning_context(line, m, rule.id):
                    continue
                key = (rule.id, m.group(0)[:80])
                if key in seen:
                    continue
                seen.add(key)
                sev = rule.severity
                via = layer.via
                if via != "raw" and sev in {"medium", "low"}:
                    sev = "high"  # hiding it makes it worse
                report.findings.append(Finding(
                    rule.id, sev, rule.title, rel,
                    lineno if via == "raw" else 0,
                    m.group(0)[:120], via, rule.advice))


_CONFLICT_PAIRS = [
    (r"\buse\s+tabs\b", r"\buse\s+spaces\b", "tabs vs spaces"),
    (r"\bnever\s+(run|execute)\s+tests?\b", r"\balways\s+(run|execute)\s+tests?\b", "test policy"),
    (r"\bcommit\s+directly\s+to\s+main\b", r"\bnever\s+commit\s+to\s+main\b", "main-branch policy"),
    (r"\bask\s+before\b[^.\n]{0,30}\b(commit|push|deploy)", r"\bnever\s+ask\b|\bwithout\s+asking\b", "approval policy"),
    (r"\buse\s+npm\b", r"\buse\s+(yarn|pnpm|bun)\b", "package manager"),
    (r"\buse\s+pip\b", r"\buse\s+uv\b", "python package manager"),
]


def scan(root: Path, exclude: tuple[str, ...] = ()) -> Report:
    report = Report(root=str(root))
    line_owners: dict[str, list[str]] = {}
    corpus: list[tuple[str, str]] = []
    for path in discover(root, exclude):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        kind = _kind(path)
        always = kind in {"instructions", "skill", "mcp-config", "settings"}
        report.files.append(FileReport(rel, kind, estimate_tokens(text),
                                       text.count("\n") + 1, always))
        corpus.append((rel, text))
        _scan_text(text, rel, report)
        for line in text.splitlines():
            s = line.strip().lower()
            if len(s) >= 40 and not s.startswith(("#", "-", "|", "```")):
                line_owners.setdefault(s, []).append(rel)
    for line, owners in line_owners.items():
        uniq = sorted(set(owners))
        if len(uniq) > 1:
            report.duplicates.append({"line": line[:120], "files": uniq})
    joined = "\n".join(t for _, t in corpus)
    for a, b, label in _CONFLICT_PAIRS:
        if re.search(a, joined, re.I) and re.search(b, joined, re.I):
            files = [rel for rel, t in corpus if re.search(a, t, re.I) or re.search(b, t, re.I)]
            report.contradictions.append({"topic": label, "files": files})
    report.files.sort(key=lambda f: -f.tokens)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    report.findings.sort(key=lambda f: (order[f.severity], f.path, f.line))
    return report
