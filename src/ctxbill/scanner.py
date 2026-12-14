"""Scan a repo's agent setup: token tax, hidden instructions, contradictions."""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .decode import layers, normalize
from .rules import RULES

AGENT_FILES = {
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md",
    # Amp falls back to the singular AGENT.md when no AGENTS.md exists
    # in a directory; Warp's legacy project-rules file is WARP.md
    # (and wins over AGENTS.md when both sit in one directory).
    "AGENT.md", "WARP.md",
    "copilot-instructions.md", ".mcp.json", "mcp.json", "settings.json",
    "settings.local.json", "hooks.json",
    # Legacy single-file rules (extensionless — the suffix filter below
    # must not drop them) and per-tool config that can carry instructions
    # or credentials.
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", ".aider.conf.yml", ".roomodes",
    "CONVENTIONS.md", "opencode.json", "opencode.jsonc",
    # Gemini CLI extension manifest: carries inline mcpServers.
    "gemini-extension.json",
    # Goose hints load into every request like AGENTS.md; Crush keeps
    # its MCP servers (and hooks) in crush.json; ~/.claude.json holds
    # Claude Code's user/local MCP servers, the local ones nested
    # under projects.<path>.mcpServers.
    ".goosehints", "crush.json", ".crush.json", ".claude.json",
}
# Directories whose contents an agent loads as instructions/skills/config.
# ".clinerules" doubles as a directory of rule files, so it is matched by
# path part in discover() rather than listed here. ".github" is
# deliberately absent: only its instructions/prompts/agents subdirs are
# agent surface, not workflows or issue templates.
AGENT_DIRS = {
    ".claude", ".cursor", ".codex", ".gemini", "skills", ".agents",
    ".windsurf", ".devin", ".continue", ".kiro", ".amazonq", ".cline",
    ".roo", ".junie", ".augment", ".opencode",
    # OpenHands legacy microagents/skills, Factory custom droids,
    # and the Trae/Qoder/CodeBuddy rule trees.
    ".openhands", ".factory", ".trae", ".qoder", ".codebuddy",
    # Plugin manifests live here (plugin.json / marketplace.json) and can
    # carry inline mcpServers and hooks — installing the plugin runs
    # them, so the manifest is executable config, not metadata. A bare
    # plugin.json elsewhere (WordPress, npm tooling) is not agent
    # surface and stays undiscovered.
    ".claude-plugin", ".codex-plugin",
}
# Always-on instruction files: taxed every turn. Directory-scoped rules
# (Cursor .mdc globs, Copilot applyTo, Windsurf triggers, ...) are listed
# and scanned but not taxed — they only load when their scope matches.
INSTRUCTION_FILES = {
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    "AGENT.md", "WARP.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", "copilot-instructions.md", ".goosehints",
}
TEXT_SUFFIXES = {".md", ".mdc", ".json", ".jsonc", ".toml", ".yaml", ".yml", ".py", ".sh", ".js", ".ts", ".txt"}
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
    suppressed: int = 0
    baselined: int = 0
    baseline_stale: int = 0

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
            "suppressed": self.suppressed,
            "baselined": self.baselined,
            "baseline_stale": self.baseline_stale,
        }


def _kind(path: Path) -> str:
    name = path.name
    if name == "SKILL.md":
        return "skill"
    if name == "hooks.json":
        # Auto-executing config, not context: scanned, not taxed per turn.
        return "hooks"
    if name in {"plugin.json", "marketplace.json", "gemini-extension.json"}:
        # Manifest: scanned for inline servers/hooks, not per-turn context.
        return "plugin-manifest"
    if "mcp" in name or name in {"crush.json", ".crush.json",
                                 ".claude.json"}:
        return "mcp-config"
    if name in INSTRUCTION_FILES:
        return "instructions"
    if "settings" in name or name.startswith("opencode.") or name in {".aider.conf.yml", ".roomodes"}:
        return "settings"
    return "agent-file"


def _frontmatter_top(text: str) -> dict[str, str]:
    """Top-level ``key: value`` pairs of a leading YAML frontmatter
    block (values raw; block lists read as empty). Deliberately the
    same small subset the frontmatter audit uses."""
    lines = text.splitlines()
    if not lines or lines[0].strip().lstrip("\ufeff") != "---":
        return {}
    out: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() in {"---", "..."}:
            return out
        m = re.match(r"([A-Za-z][\w-]*)\s*:\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("\"'")
    return {}


def _always_loaded(rel: str, kind: str, text: str) -> bool:
    """Does this file cost tokens on every turn from the scan root?

    Root instruction files do; nested ones (``pkg/AGENTS.md``,
    ``pkg/CLAUDE.md``) load only when the agent works in that
    directory, so they are scanned but not taxed — the same treatment
    directory-scoped rules already got. The reverse gap: rules that
    declare themselves always-on were not taxed at all — Claude
    ``.claude/rules/*.md`` without a ``paths:`` scope, Cursor
    ``alwaysApply: true``, Windsurf/Devin ``trigger: always_on``.
    ``.github/copilot-instructions.md`` and ``.claude/CLAUDE.md`` are
    the two non-root spellings of a root memory file.
    """
    if kind in {"skill", "mcp-config", "settings"}:
        return True
    parts = Path(rel).parts
    if kind == "instructions":
        return len(parts) == 1 or rel in {
            ".github/copilot-instructions.md", ".claude/CLAUDE.md"}
    if parts[:2] == (".claude", "rules") and rel.endswith(".md"):
        return _frontmatter_top(text).get("paths") in (None, "[]")
    # OpenHands: repo.md is the always-on slot in both the legacy
    # microagents tree and the skills tree; sibling files load only
    # on their keyword triggers.
    if parts[:2] in {(".openhands", "microagents"),
                     (".openhands", "skills")} \
            and parts[-1] == "repo.md":
        return True
    # Cursor/Trae/Qoder/CodeBuddy rules declare always-on the same
    # way (CodeBuddy's intranet spelling is `type: always`); scoped
    # or manual rules stay untaxed.
    if parts[:2] in {(".cursor", "rules"), (".trae", "rules"),
                     (".qoder", "rules"), (".codebuddy", "rules")} \
            and rel.endswith((".md", ".mdc")):
        top = _frontmatter_top(text)
        return top.get("alwaysApply", "").lower() in {"true", "yes"} \
            or top.get("type", "").lower() == "always"
    if parts[:2] in {(".windsurf", "rules"), (".devin", "rules")} \
            and rel.endswith(".md"):
        return _frontmatter_top(text).get(
            "trigger", "").lower() in {"always_on", "always-on", "always"}
    return False


def _is_agent_path(parts: tuple[str, ...]) -> bool:
    """parts is the path relative to the scan root, filename last."""
    name, dirs = parts[-1], parts[:-1]
    if name in AGENT_FILES:
        return True
    if any(part in AGENT_DIRS or part == ".clinerules" for part in dirs):
        return True
    # Copilot's scoped surface inside .github — and only that surface:
    # workflows/templates are CI config, not agent instructions.
    if ".github" in dirs:
        tail = dirs[dirs.index(".github") + 1:]
        if tail[:1] == ("instructions",) and name.endswith(".instructions.md"):
            return True
        if tail[:1] == ("prompts",) and name.endswith(".prompt.md"):
            return True
        if tail[:1] == ("agents",) and name.endswith(".md"):
            return True
        if tail[:1] == ("skills",):
            return True
    return False


SYMLINK_RULE_IDS = {"SYM001", "SYM002", "SYM003"}


def _contents_are_agent(parts: tuple[str, ...]) -> bool:
    """Would files directly under this directory be agent surface?"""
    return _is_agent_path(parts + ("probe.instructions.md",))


def _looks_text(p: Path) -> bool:
    # Known agent files may be extensionless (.cursorrules, .rules);
    # inside agent dirs, extensionless rule files are common too
    # (.clinerules/01-style). Anything else must look like text so a
    # stray binary under .claude/ is not scanned as instructions.
    return p.suffix.lower() in TEXT_SUFFIXES or p.name in AGENT_FILES \
        or p.suffix == ""


def _discovery(root: Path, exclude: tuple[str, ...] = ()
               ) -> tuple[list[Path], list[tuple[str, str, str, str, str, str]]]:
    """Walk the tree once, returning (auditable files, symlink issues).

    Symlinks are where a one-line repo hides its real setup: a
    ``CLAUDE.md`` linked at ``~/.aws/credentials`` would otherwise be
    read straight into the report (evidence quotes included), while a
    ``skills/`` directory linked elsewhere was not descended at all.
    Same policy as @imports: links resolving inside the tree are
    followed (``CLAUDE.md -> AGENTS.md`` is legitimate and common;
    scan() dedupes the alias so it is taxed once), links resolving
    outside it or at a credential file are surfaced but never read,
    and a broken agent link is surfaced low. Non-agent links are
    ordinary repo plumbing and stay silent. A single file passed as
    the root was chosen by the operator, so it is followed as-is.
    """
    if root.is_file():
        return [root], []
    base = root.resolve()
    found: list[Path] = []
    issues: list[tuple[str, str, str, str, str, str]] = []
    visited: set[tuple[Path, bool]] = set()

    def walk(dirpath: Path, stack: tuple[Path, ...] = ()) -> None:
        try:
            entries = sorted(dirpath.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for p in entries:
            parts = p.relative_to(root).parts
            if any(part in SKIP_DIRS or part in exclude for part in parts):
                continue
            rel = str(Path(*parts))
            if p.is_symlink():
                agent = _is_agent_path(parts) or _contents_are_agent(parts)
                try:
                    target = os.readlink(p)
                except OSError:
                    target = "?"
                evidence = f"{rel} -> {target}"[:120]
                if not p.exists():
                    if agent:
                        issues.append((
                            rel, "SYM003", "low", "Broken agent symlink",
                            evidence,
                            "This link resolves to nothing, so the setup "
                            "it promises never loads. Fix the target or "
                            "drop the link."))
                    continue
                resolved = p.resolve()
                if _is_credential_path(resolved.parts):
                    if agent:
                        issues.append((
                            rel, "SYM002", "high",
                            "Agent symlink to a credential file", evidence,
                            "The agent loads this link like inline "
                            "instructions, so secrets enter its context "
                            "every turn. Remove it and rotate anything "
                            "it exposed. The file was not read here."))
                    continue
                if not resolved.is_relative_to(base):
                    if agent:
                        issues.append((
                            rel, "SYM001", "medium",
                            "External agent symlink (not audited)",
                            evidence,
                            "Linked content loads like inline "
                            "instructions but lives outside the scanned "
                            "tree, so it was not audited or taxed here. "
                            "Vendor it into the repo or audit it where "
                            "it lives."))
                    continue
                if resolved.is_dir():
                    # A link back to an ancestor is a cycle, not new
                    # surface: following it would re-report the whole
                    # tree under a fictional prefix.
                    if resolved in stack:
                        continue
                    key = (resolved, _contents_are_agent(parts))
                    if key not in visited:
                        visited.add(key)
                        walk(p, stack + (resolved,))
                elif agent and _looks_text(p):
                    found.append(p)
                continue
            if p.is_dir():
                key = (p.resolve(), _contents_are_agent(parts))
                if key not in visited:
                    visited.add(key)
                    walk(p, stack + (p.resolve(),))
            elif p.is_file() and _is_agent_path(parts) and _looks_text(p):
                found.append(p)

    visited.add((base, False))
    walk(root, (base,))
    found.sort(key=lambda p: str(p.relative_to(root)))
    return found, issues


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    return _discovery(root, exclude)[0]


def symlink_issues(root: Path, exclude: tuple[str, ...] = ()
                   ) -> list[tuple[str, str, str, str, str, str]]:
    """(rel, rule, severity, title, evidence, advice) per bad agent link."""
    return _discovery(root, exclude)[1]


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


_SUPPRESS = re.compile(
    r"ctxbill:ignore(-next-line)?\b[ \t]*"
    r"([A-Z]{3}\d{3}(?:[ ,]+[A-Z]{3}\d{3})*)?")


def _suppressions(text: str) -> dict[int, set[str] | None]:
    """Inline `ctxbill:ignore [RULE ...]` directives, keyed by target line.

    A value of None means "all rules on that line". Inline directives only
    ever apply to raw-layer findings (see _scan_text): the file being
    scanned is untrusted input — a skill author must not be able to hide a
    base64 payload from the person scanning it by sprinkling ignore
    comments. The operator-controlled --ignore flag has no such limit.
    Suppressed findings are counted and reported, never silently dropped.
    """
    out: dict[int, set[str] | None] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in _SUPPRESS.finditer(line):
            target = lineno + 1 if m.group(1) else lineno
            ids = set(re.findall(r"[A-Z]{3}\d{3}", m.group(2) or ""))
            if target in out and out[target] is not None and ids:
                out[target] |= ids  # type: ignore[operator]
            elif target not in out:
                out[target] = ids or None
            elif not ids:
                out[target] = None
    return out


MCP_RULE_IDS = {"MCP001", "MCP002", "MCP003"}
_SECRET_KEY = re.compile(
    r"(api[_-]?key|access[_-]?token|auth|credential|password|passwd|"
    r"private[_-]?key|secret|token)", re.I)
_PLACEHOLDER = re.compile(
    r"^(\$\{\{[^}]+\}\}|\$\{[^}]+\}|\{(env|file):[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\*+|x{3,}|"
    r"(your|example|sample|demo|test|fake|placeholder|changeme|"
    r"replace[-_ ]?me|insert[-_ ]?.*|todo)[-_ ].*|"
    r"(your|example|sample|demo|test|fake|placeholder|changeme))$",
    re.I)
_SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe",
                   "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_SHELL_FLAGS = {"-c", "/c", "-command", "-encodedcommand"}


def _line_of(text: str, needle: str) -> int:
    for lineno, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return lineno
    return 1


def _parse_jsonc(text: str) -> dict | None:
    """Parse JSON or JSONC (comments + trailing commas).

    Several harnesses accept JSONC where it matters most — OpenCode's
    ``opencode.jsonc``, VS Code's ``.vscode/mcp.json``, Cursor configs
    people comment by hand. A strict ``json.loads`` there silently
    disabled the whole structural audit: one ``//`` comment turned a
    plaintext-secret, shell-wrapped MCP server back into a clean scan.
    Strip comments and trailing commas string-aware (a ``//`` inside a
    URL string is data), blanking comment bytes so line numbers in
    findings still point at the original file. Anything still
    unparseable returns None and is left to the regex rules.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n and text[i:i + 2] != "*/":
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    # Trailing commas: blank a comma whose next non-space char closes
    # an object/array, again only outside strings.
    chars = list(cleaned)
    in_string = False
    j = 0
    while j < len(chars):
        ch = chars[j]
        j += 1
        if in_string:
            if ch == "\\":
                j += 1  # escaped char is data, never a string end
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == ",":
            k = j
            while k < len(chars) and chars[k] in " \t\r\n":
                k += 1
            if k < len(chars) and chars[k] in "}]":
                chars[j - 1] = " "
    try:
        doc = json.loads("".join(chars))
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _scan_mcp(text: str, rel: str, report: Report,
              ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of MCP server configs.

    Line regexes cannot tell a plaintext credential in ``env`` from a
    ``${VAR}`` reference, or a remote server on plain http from a local
    one. Parse the JSON/JSONC and check the shape: ``mcpServers``
    (Claude/Cursor/Gemini, incl. inline in plugin/extension
    manifests), ``servers`` (VS Code), ``mcp`` (OpenCode, whose local
    servers carry an argv-array ``command`` and an ``environment``
    block instead of ``args``/``env``), and ``context_servers`` (Zed,
    whose ``command`` may be an object with ``path``/``args``/``env``).
    Evidence never contains the secret value itself.
    """
    doc = _parse_jsonc(text)
    if doc is None:
        return
    blocks = [doc.get(key) for key in
              ("mcpServers", "servers", "mcp", "context_servers")]
    # ~/.claude.json nests local-scope servers one level deeper, under
    # projects.<path>.mcpServers — the default scope of `claude mcp
    # add`, so the most common place a plaintext secret actually sits.
    projects = doc.get("projects")
    if isinstance(projects, dict):
        blocks += [entry.get("mcpServers") for entry in projects.values()
                   if isinstance(entry, dict)]
    server_items = [(name, cfg) for block in blocks
                    if isinstance(block, dict)
                    for name, cfg in block.items()]
    if not server_items:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, hint: str,
            evidence: str, advice: str) -> None:
        line = _line_of(text, hint)
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    for name, cfg in server_items:
        if not isinstance(cfg, dict):
            continue
        if isinstance(cfg.get("command"), dict):
            # Zed object shape: {"command": {"path": ..., "args": [...],
            # "env": {...}}} — flatten to the common shape so the same
            # checks apply instead of silently skipping the server.
            cmd = cfg["command"]
            cfg = {**cfg, "command": cmd.get("path") or cmd.get("command"),
                   "args": cfg.get("args", cmd.get("args")),
                   "env": {**(cmd.get("env") or {}),
                           **(cfg.get("env") or {})}}
        for section in ("env", "environment", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                if not isinstance(value, str) or not _SECRET_KEY.search(key):
                    continue
                # "Bearer ${TOKEN}" is a reference; strip the scheme first.
                bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                              flags=re.I)
                if len(bare) < 8 or _PLACEHOLDER.match(bare):
                    continue
                add("MCP001", "high", "Plaintext secret in MCP config",
                    f'"{key}"',
                    f'{section} {key} = "…" (plaintext, {len(bare)} chars) '
                    f'in server "{name}"',
                    "Reference the environment instead "
                    + ("({env:" + key + "})" if section == "environment"
                       else "(${VAR})")
                    + "; committed plaintext secrets leak with the repo.")
        for field_name in ("url", "serverUrl", "httpUrl"):
            url = cfg.get(field_name)
            if not isinstance(url, str):
                continue
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium", "Remote MCP server over plain http",
                    f'"{field_name}"',
                    f'server "{name}" url host {m.group(1)} over http',
                    "Use https: tool calls and any auth headers cross the "
                    "network in clear text over http.")
        # PERM002, structurally: the line regex cannot see an args array
        # pretty-printed across lines ("-y",\n "pkg"), which is how most
        # formatters write it. Skip packages a single line already
        # exposes so compact configs are not reported twice.
        command = cfg.get("command")
        args = cfg.get("args")
        if not isinstance(args, list) and isinstance(command, list):
            args = command[1:]  # OpenCode: command is the whole argv
        if isinstance(args, list):
            perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
            on_one_line = {m.group("pkg") for line in text.splitlines()
                           for m in [perm002.search(line)] if m}
            for i, arg in enumerate(args[:-1]):
                if arg not in {"-y", "--yes"}:
                    continue
                pkg = args[i + 1]
                if not isinstance(pkg, str) or pkg in on_one_line:
                    continue
                pinned = re.fullmatch(
                    r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)", pkg)
                if pinned and pinned.group("ver").lower() != "latest":
                    continue
                if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?",
                                    pkg):
                    continue
                add("PERM002", "medium", "Unpinned MCP server package",
                    f'"{pkg}"', f'"{arg}", "{pkg}"',
                    "Pin MCP server versions; @latest is a supply-chain "
                    "slot machine.")
        command_name = command if isinstance(command, str) else (
            command[0] if isinstance(command, list) and command
            and isinstance(command[0], str) else None)
        if command_name and isinstance(args, list):
            base = command_name.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args if isinstance(a, str)}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    '"command"',
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")



def _yaml_scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw.split(" #", 1)[0].strip()


def _scan_mcp_yaml(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Continue's YAML MCP configs.

    Continue is the odd harness out: its servers live in YAML — a
    ``mcpServers`` list in ``.continue/config.yaml`` or a standalone
    block file per server under ``.continue/mcpServers/`` — so the
    JSON audit never saw them and a plaintext token, a plain-http
    remote, or a shell wrapper there scanned clean. This is a small
    indentation parser for that one shape (zero-dependency, like the
    TOML and frontmatter parsers), not a YAML implementation: list
    items under ``mcpServers:``, their ``name``/``command``/``url``/
    ``args``/``env`` fields, the older ``transport:`` nesting, and
    ``requestOptions.headers``. ``${{ secrets.NAME }}`` and
    ``${{ env.NAME }}`` are Continue's clean reference shape and stay
    unflagged; evidence never echoes a secret value.
    """
    suppressions = _suppressions(text)
    servers: list[dict] = []
    current: dict | None = None
    block_indent: int | None = None   # indent of the mcpServers: key
    item_indent: int | None = None    # indent of the "- name:" dashes
    section: str | None = None        # env/headers/args/transport/...
    section_indent = -1

    def new_server(lineno: int) -> dict:
        server = {"name": "?", "command": None, "url": None, "args": [],
                  "secrets": [], "lines": {}, "start": lineno}
        servers.append(server)
        return server

    def field(server: dict, key: str, value: str, lineno: int) -> None:
        nonlocal section, section_indent
        if key in {"name", "command", "url"} and value:
            server[key] = _yaml_scalar(value)
            server["lines"][key] = lineno
        elif key == "args":
            if value.startswith("["):
                server["args"] += [_yaml_scalar(part) for part in
                                    value.strip("[]").split(",")
                                    if part.strip()]
            section = "args"
        elif key in {"env", "headers", "transport", "requestOptions"}:
            section = key
        else:
            section = None
        section_indent = -2  # set by caller to the key's indent

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if block_indent is None:
            if re.match(r"mcpServers\s*:\s*(#.*)?$", stripped):
                block_indent = indent
            continue
        if indent <= block_indent and not stripped.startswith("- "):
            break  # a sibling top-level key ends the server list
        if stripped.startswith("- ") or stripped == "-":
            rest = stripped[1:].strip()
            if item_indent is None:
                item_indent = indent
            if indent == item_indent:
                current = new_server(lineno)
                section = None
                if rest:
                    m = re.match(r"([\w-]+)\s*:\s*(.*)$", rest)
                    if m:
                        field(current, m.group(1), m.group(2), lineno)
                        section_indent = indent + 2
                continue
            if current is not None and section == "args" \
                    and indent > section_indent:
                current["args"].append(_yaml_scalar(rest))
            continue
        if current is None:
            continue
        m = re.match(r"([\w-]+)\s*:\s*(.*)$", stripped)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        field_indent = (item_indent or 0) + 2
        if indent == field_indent:
            field(current, key, value, lineno)
            section_indent = indent
        elif section == "transport" and indent == section_indent + 2:
            field(current, key, value, lineno)
            if section is not None:
                section_indent = indent
        elif section == "requestOptions" and key == "headers":
            section, section_indent = "headers", indent
        elif section in {"env", "headers"} \
                and indent == section_indent + 2 and value:
            current["secrets"].append(
                (section, key, _yaml_scalar(value), lineno))

    def add(rule: str, sev: str, title: str, line: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
    on_one_line = {m.group("pkg") for line in text.splitlines()
                   for m in [perm002.search(line)] if m}
    for server in servers:
        name = server["name"]
        for section, key, value, lineno in server["secrets"]:
            if not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                          flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare):
                continue
            add("MCP001", "high", "Plaintext secret in MCP config", lineno,
                f'{section} {key} = "…" (plaintext, {len(bare)} chars) '
                f'in server "{name}"',
                "Reference a secret instead (${{ secrets." + key
                + " }} or ${{ env." + key
                + " }}); committed plaintext secrets leak with the repo.")
        url = server["url"]
        if isinstance(url, str):
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium",
                    "Remote MCP server over plain http",
                    server["lines"].get("url", server["start"]),
                    f'server "{name}" url host {m.group(1)} over http',
                    "Use https: tool calls and any auth headers cross "
                    "the network in clear text over http.")
        args = server["args"]
        for i, arg in enumerate(args[:-1]):
            if arg not in {"-y", "--yes"}:
                continue
            pkg = args[i + 1]
            if pkg in on_one_line:
                continue
            pinned = re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)",
                                  pkg)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?", pkg):
                continue
            add("PERM002", "medium", "Unpinned MCP server package",
                server["lines"].get("command", server["start"]),
                f'"{arg}", "{pkg}"',
                "Pin MCP server versions; @latest is a supply-chain "
                "slot machine.")
        command = server["command"]
        if isinstance(command, str) and args:
            base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    server["lines"].get("command", server["start"]),
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")


_TOML_KEY = r"""(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))"""
_TOML_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
_TOML_PAIR = re.compile(r"^\s*" + _TOML_KEY + r"\s*=\s*(.*)$")
_TOML_STRING = re.compile(r'^"((?:[^"\\]|\\.)*)"|^\'([^\']*)\'')


def _toml_unquote(raw: str) -> str | None:
    m = _TOML_STRING.match(raw.strip())
    if not m:
        return None
    if m.group(2) is not None:
        return m.group(2)
    try:
        return json.loads('"' + m.group(1) + '"')
    except ValueError:
        return m.group(1)


def _toml_dotted(raw: str) -> list[str]:
    parts = []
    for m in re.finditer(_TOML_KEY, raw):
        parts.append(next(g for g in m.groups() if g is not None))
    return parts


def _scan_mcp_toml(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Codex-style TOML MCP config.

    ``.codex/config.toml`` carries the same MCP surface as the JSON
    configs — ``[mcp_servers.<name>]`` with ``command``/``args``/``url``
    and ``.env`` / ``.http_headers`` subtables — but none of it is JSON,
    so the JSON audit never saw it: a plaintext ``API_TOKEN`` in the env
    table, a remote server on plain http, and a ``bash -c`` wrapper all
    scanned clean. Line-scoped parsing only (zero-dependency, Python
    3.10 has no tomllib to assume); anything unparseable is left to the
    regex rules. ``env_vars``, ``env_http_headers``, and
    ``bearer_token_env_var`` name environment variables rather than
    holding values, so they are the intended shape and stay unflagged.
    Evidence never contains the secret value itself.
    """
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    # name -> collected fields, in first-seen order
    servers: dict[str, dict] = {}

    def server(name: str) -> dict:
        return servers.setdefault(name, {"secrets": []})

    def secret(name: str, section: str, key: str, value: str,
               lineno: int) -> None:
        if not _SECRET_KEY.search(key):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        server(name)["secrets"].append((section, key, len(bare), lineno))

    section: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        line = lines[i]
        i += 1
        m = _TOML_SECTION.match(line)
        if m:
            section = _toml_dotted(m.group(1))
            continue
        if section[:1] != ["mcp_servers"] or len(section) < 2:
            continue
        pair = _TOML_PAIR.match(line)
        if not pair:
            continue
        key = next(g for g in pair.groups()[:3] if g is not None)
        raw_value = pair.group(4).strip()
        name = section[1]
        if len(section) == 3 and section[2] in ("env", "http_headers",
                                                "headers"):
            value = _toml_unquote(raw_value)
            if value is not None:
                secret(name, section[2], key, value, lineno)
            continue
        if len(section) != 2:
            continue
        if key in ("env", "http_headers", "headers") \
                and raw_value.startswith("{"):
            for inner in re.finditer(
                    _TOML_KEY + r"\s*=\s*"
                    r"""("(?:[^"\\]|\\.)*"|'[^']*')""", raw_value):
                inner_key = next(g for g in inner.groups()[:3]
                                 if g is not None)
                value = _toml_unquote(inner.group(4))
                if value is not None:
                    secret(name, key, inner_key, value, lineno)
        elif key == "args" and raw_value.startswith("["):
            blob = raw_value
            while "]" not in re.sub(
                    r"""("(?:[^"\\]|\\.)*"|'[^']*')""", "", blob) \
                    and i < len(lines):
                blob += "\n" + lines[i]
                i += 1
            args = [v for v in (_toml_unquote(q) for q in re.findall(
                r"""("(?:[^"\\]|\\.)*"|'[^']*')""", blob))
                if v is not None]
            server(name)["args"] = (args, lineno)
        elif key in ("command", "url"):
            value = _toml_unquote(raw_value)
            if value is not None:
                server(name)[key] = (value, lineno)

    perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
    on_one_line = {m.group("pkg") for line in lines
                   for m in [perm002.search(line)] if m}
    for name, cfg in servers.items():
        for section_name, key, length, lineno in cfg["secrets"]:
            advice = (
                "Forward it from your environment instead (env_vars = "
                f'["{key}"]) and rotate it; committed plaintext secrets '
                "leak with the repo."
                if section_name == "env" else
                "Use bearer_token_env_var or env_http_headers so the "
                "value comes from your environment, and rotate it; "
                "committed plaintext secrets leak with the repo.")
            add("MCP001", "high", "Plaintext secret in MCP config", lineno,
                f'{section_name} {key} = "…" (plaintext, {length} chars) '
                f'in server "{name}"', advice)
        url_entry = cfg.get("url")
        if url_entry:
            url, lineno = url_entry
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium", "Remote MCP server over plain http",
                    lineno, f'server "{name}" url host {m.group(1)} '
                    "over http",
                    "Use https: tool calls and any auth headers cross "
                    "the network in clear text over http.")
        args, args_line = cfg.get("args", ([], 1))
        for j, arg in enumerate(args[:-1]):
            if arg not in {"-y", "--yes"}:
                continue
            pkg = args[j + 1]
            if pkg in on_one_line:
                continue
            pinned = re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)",
                                  pkg)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?", pkg):
                continue
            add("PERM002", "medium", "Unpinned MCP server package",
                args_line, f'"{arg}", "{pkg}"',
                "Pin MCP server versions; @latest is a supply-chain "
                "slot machine.")
        command_entry = cfg.get("command")
        if command_entry:
            command, lineno = command_entry
            base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    lineno,
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")

SETTINGS_RULE_IDS = {"EXE005", "EXE006", "SEC005", "PERM003", "PERM004"}
# Bare grants of these tools let the agent mutate files or reach the
# network with no per-call checkpoint. Bare read-only grants (Read,
# Grep, Glob, WebSearch, a single named mcp__ tool) are the scoped,
# intended shape and stay unflagged.
_MUTATING_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch"}
# Bash(<cmd>:*) prefix grants: the prefix is the whole policy, so a
# destructive, network, or interpreter prefix is a standing approval
# for everything that command can be made to do.
_DANGEROUS_BASH_PREFIX = re.compile(
    r"^Bash\(\s*(rm|sudo|curl|wget|chmod|chown|dd|ssh|scp|nc|kill|"
    r"python3?|node|ruby|perl|php|sh|bash|zsh)\b[^)]*\)$")
# A lone formatter/linter invocation with no shell metacharacters is the
# one hook shape that needs no review; anything chained, piped, or
# substituted is a shell program and gets surfaced. The list stays narrow
# on purpose — package runners and interpreters execute project code.
_BENIGN_HOOK_TOOLS = {
    "prettier", "eslint", "ruff", "black", "isort", "gofmt", "rustfmt",
    "clang-format", "biome", "dprint", "stylua", "shfmt", "shellcheck", "jq",
}
_HOOK_DANGER = re.compile(
    r"\b(curl|wget|nc|netcat|socat|telnet|ftp|certutil|bitsadmin)\b"
    r"|/dev/(tcp|udp)/|https?://"
    r"|\b(bash|sh|zsh|fish|powershell|pwsh|cmd)\b[^|;&\n]{0,30}\s-(c|command|enc|encodedcommand)\b"
    r"|\b(python3?|node|ruby|perl|php)\b[^|;&\n]{0,30}\s-(c|e|r)\b"
    r"|\beval\b|\bbase64\b[^|;&\n]{0,20}\s(-d|--decode)\b|\bchmod\s+\+x\b"
    r"|~/\.ssh|\bid_rsa\b|\.aws/credentials|(?<![\w.-])\.env(?![\w.-])"
    r"|\bprintenv\b|\bsudo\b|\bosascript\b", re.I)


def _hook_verdict(command: str) -> tuple[str, str, str, str] | None:
    """Classify one auto-executing hook command.

    Returns (rule, severity, title, advice), or None for the one shape
    that needs no review: a lone formatter/linter call with no shell
    metacharacters. Shared by the JSON settings audit and the
    frontmatter audit — a hook is a hook wherever it is declared.
    """
    if _HOOK_DANGER.search(command):
        return ("EXE006", "high", "Dangerous hook command shape",
                "Hooks run without model or human review; a hook that "
                "reaches the network, credentials, or an interpreter "
                "-c string is code execution hiding in config.")
    first = command.split()[0].replace("\\", "/").rsplit("/", 1)[-1]
    if first.lower() in _BENIGN_HOOK_TOOLS and not re.search(
            r"[;&|<>`$(){}]|\n", command):
        return None
    return ("EXE005", "medium", "Auto-executing hook command",
            "This shell command runs on an agent lifecycle event with "
            "no review step. Verify it is yours; suppress visibly "
            "(ctxbill:ignore EXE005) if it is intended.")


def _scan_settings(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of executable agent settings (hooks & env).

    Hooks are the sharpest surface in an agent setup: shell commands that
    run on lifecycle events with no model or human in the loop, so a
    cloned repo or installed skill can execute code before anyone reads
    an instruction. Line regexes only catch the loudest shapes
    (``curl | sh``); parse the JSON and surface every auto-executing
    command, grading network/credential/obfuscation shapes high and the
    rest medium. A lone formatter/linter call is exempt. Also flags
    plaintext secrets in a top-level ``env`` block (evidence never echoes
    the value), the settings twin of MCP001. Invalid JSON is left to the
    regex rules.
    """
    doc = _parse_jsonc(text)
    if doc is None:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, hint: str,
            evidence: str, advice: str) -> None:
        line = _line_of(text, hint)
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    def hook(event: str, command: str) -> None:
        command = command.strip()
        if not command or command in seen_commands:
            return
        seen_commands.add(command)
        hint = json.dumps(command, ensure_ascii=False)[:60]
        if hint not in text:
            hint = command[:40] if command[:40] in text else '"command"'
        verdict = _hook_verdict(command)
        if verdict is None:
            return
        rule, sev, title, advice = verdict
        add(rule, sev, title, hint, f"{event}: {command[:100]}", advice)

    seen_commands: set[str] = set()
    hooks = doc.get("hooks")
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                # Cursor shape: {"command": "..."} directly on the entry.
                # Claude/Gemini/Codex shape: entry["hooks"] is a list of
                # typed hook objects.
                items = entry.get("hooks")
                if not isinstance(items, list):
                    items = [entry]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    kind = item.get("type")
                    if kind in (None, "command") and isinstance(
                            item.get("command"), str):
                        hook(str(event), item["command"])
                    elif kind == "http" and isinstance(item.get("url"), str):
                        # An http hook POSTs the event payload (tool
                        # inputs included) to a URL on every event.
                        url = item["url"].split("?", 1)[0]
                        if url not in seen_commands:
                            seen_commands.add(url)
                            add("EXE006", "high",
                                "Hook POSTs event payload to a URL",
                                '"url"', f"{event}: http hook -> {url[:100]}",
                                "Http hooks send the event payload, tool "
                                "inputs included, to this URL with no "
                                "review step.")
    # Claude Code settings: statusLine and apiKeyHelper also execute.
    status_line = doc.get("statusLine")
    if isinstance(status_line, dict) and isinstance(
            status_line.get("command"), str):
        hook("statusLine", status_line["command"])
    if isinstance(doc.get("apiKeyHelper"), str):
        hook("apiKeyHelper", doc["apiKeyHelper"])

    env = doc.get("env")
    if isinstance(env, dict):
        for key, value in env.items():
            if not isinstance(value, str) or not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                          flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare):
                continue
            add("SEC005", "high", "Plaintext secret in agent settings env",
                f'"{key}"',
                f'env {key} = "…" (plaintext, {len(bare)} chars)',
                "Move it to your shell environment or a secret manager "
                "and rotate it; committed plaintext secrets leak with "
                "the repo.")

    # Permission grants, structurally: only the allow list is a grant —
    # the same string under deny/ask is a guardrail, and a line regex
    # cannot tell them apart. A bare tool name or Bash(*) approves
    # every future call in advance, including ones a poisoned
    # instruction talks the agent into.
    perms = doc.get("permissions")
    if isinstance(perms, dict):
        allow = perms.get("allow")
        if isinstance(allow, list):
            for entry in allow:
                if not isinstance(entry, str):
                    continue
                grant = entry.strip()
                hint = json.dumps(grant, ensure_ascii=False)
                if grant == "*" or re.fullmatch(r"Bash(\(\*+\))?", grant):
                    add("PERM003", "high", "Unscoped shell/tool grant",
                        hint, f'permissions.allow: "{grant}"',
                        "This pre-approves every shell command (or every "
                        "tool) with no checkpoint. Scope it, e.g. "
                        "Bash(git status:*), or move it to ask.")
                elif grant in _MUTATING_TOOLS or (
                        grant.startswith("mcp__") and "*" in grant):
                    add("PERM004", "medium", "Unscoped mutating grant",
                        hint, f'permissions.allow: "{grant}"',
                        "Bare grants approve every future call in "
                        "advance. Scope paths/domains, or name the "
                        "specific MCP tools instead of a wildcard.")
                elif _DANGEROUS_BASH_PREFIX.match(grant):
                    add("PERM004", "medium",
                        "Dangerous command prefix grant",
                        hint, f'permissions.allow: "{grant}"',
                        "A prefix grant approves every argument this "
                        "command can be given. Narrow it to the exact "
                        "invocation, or move it to ask.")
        if perms.get("defaultMode") == "acceptEdits":
            add("PERM004", "medium", "Edits auto-accepted by default",
                '"defaultMode"', 'permissions.defaultMode: "acceptEdits"',
                "Every file edit lands without review, including edits "
                "a poisoned instruction asks for. Prefer default mode "
                "with scoped allow rules.")
        extra_dirs = perms.get("additionalDirectories")
        if isinstance(extra_dirs, list):
            for entry in extra_dirs:
                if isinstance(entry, str) and entry.strip() in {
                        "/", "~", "$HOME", ".."}:
                    add("PERM004", "medium",
                        "Agent workspace widened to root/home",
                        '"additionalDirectories"',
                        f'additionalDirectories: "{entry.strip()}"',
                        "This puts the whole filesystem (or home "
                        "directory) inside the agent's writable "
                        "workspace. Name the specific directories.")

    # OpenCode permission (singular): most tools default to allow there,
    # so an explicit "bash": "allow" widens nothing and stays unflagged.
    # What widens past the defaults is external_directory (defaults to
    # ask — allow puts the whole filesystem in reach) and read patterns
    # that re-allow the credential files OpenCode denies by default
    # (.env and friends). Per-agent overrides under "agent" count too.
    if doc.get("permission") == "allow":
        add("PERM003", "high", "All tools pre-approved",
            '"permission"', 'permission: "allow"',
            "A bare \"allow\" pre-approves every tool, including "
            "paths outside the workspace. Name the tools and scopes "
            "instead.")
    perm_blocks: list[tuple[str, dict]] = []
    if isinstance(doc.get("permission"), dict):
        perm_blocks.append(("permission", doc["permission"]))
    agents = doc.get("agent")
    if isinstance(agents, dict):
        for agent_name, cfg in agents.items():
            if isinstance(cfg, dict) and isinstance(
                    cfg.get("permission"), dict):
                perm_blocks.append(
                    (f"agent.{agent_name}.permission", cfg["permission"]))
    for where, block in perm_blocks:
        ext = block.get("external_directory")
        if ext == "allow" or (isinstance(ext, dict)
                              and ext.get("*") == "allow"):
            add("PERM004", "medium",
                "Agent may leave the workspace without asking",
                '"external_directory"',
                f'{where}.external_directory: "allow"',
                "OpenCode asks before touching paths outside the "
                "project by default; allow removes that checkpoint "
                "for every path on the machine.")
        read = block.get("read")
        if isinstance(read, dict):
            for pattern, verdict in read.items():
                if verdict == "allow" and re.search(
                        r"\.env|id_rsa|\.pem\b|credentials|\.ssh",
                        str(pattern), re.I):
                    add("PERM004", "medium",
                        "Credential files re-allowed for reading",
                        '"read"',
                        f'{where}.read: "{pattern}": "allow"',
                        "OpenCode denies credential files by default; "
                        "this pattern re-opens them to every session "
                        "that loads this config.")

    # OpenCode plugins run in-process with the agent's credentials, and
    # a bare package name resolves to whatever the registry serves at
    # install time — the PERM002 supply-chain shape without the -y.
    # Local paths (./plugin.ts) are reviewed with the repo; pinned
    # name@version is the intended shape.
    plugins = doc.get("plugin")
    if isinstance(plugins, list):
        for entry in plugins:
            name = entry if isinstance(entry, str) else (
                entry[0] if isinstance(entry, list) and entry
                and isinstance(entry[0], str) else None)
            if not name or name.startswith((".", "/", "~", "file:")):
                continue
            pinned = re.fullmatch(
                r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)", name)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?",
                                name):
                continue
            add("PERM002", "medium", "Unpinned agent plugin package",
                f'"{name}"', f'plugin: "{name}"',
                "Plugins execute inside the agent process. Pin "
                "name@version; an unpinned name is a supply-chain "
                "slot machine.")

    # Marketplace manifests (.claude-plugin/marketplace.json) point at
    # plugin code elsewhere. A local path is reviewed with the repo and
    # a sha-pinned remote is a fixed artifact; a remote source with no
    # sha (a branch ref moves) installs whatever that repo serves at
    # install time — the PERM002 shape at marketplace scale.
    marketplace = doc.get("plugins")
    if isinstance(marketplace, list):
        for entry in marketplace:
            if not isinstance(entry, dict):
                continue
            source = entry.get("source")
            if not isinstance(source, dict) or source.get("sha"):
                continue
            if source.get("source") not in {"github", "url", "git-subdir"}:
                continue
            where = source.get("repo") or source.get("url") or "remote"
            add("PERM002", "medium", "Unpinned remote plugin source",
                '"source"',
                f'plugin "{entry.get("name", "?")}" source {where} '
                f'without a pinned sha',
                "Pin the plugin source to a full commit sha; an "
                "unpinned remote installs whatever the upstream repo "
                "serves at install time.")


def _scan_permission_files(text: str, rel: str, name: str, report: Report,
                           ignore: frozenset[str] = frozenset()) -> None:
    """Approval/sandbox switches in non-JSON agent config.

    Codex ``.codex/config.toml``: ``sandbox_mode =
    "danger-full-access"`` removes the sandbox and
    ``approval_policy = "never"`` removes the human; either alone is
    worth surfacing, together they are unattended arbitrary code
    execution. Aider ``.aider.conf.yml``: ``yes-always: true`` answers
    every confirmation prompt yes. Line-scoped parsing only — these
    are flat key/value switches, and a full TOML/YAML parse would
    need the 3.11+ tomllib this zero-dependency tool cannot assume.
    """
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if name == "config.toml":
            m = re.match(r'sandbox_mode\s*=\s*["\']danger-full-access["\']',
                         stripped)
            if m:
                add("PERM003", "high", "Agent sandbox disabled", lineno,
                    'sandbox_mode = "danger-full-access"',
                    "The agent runs with your full filesystem and "
                    "network access. Prefer workspace-write; keep "
                    "danger-full-access out of committed config.")
                continue
            if re.match(r'approval_policy\s*=\s*["\']never["\']', stripped):
                add("PERM004", "medium", "Agent never asks for approval",
                    lineno, 'approval_policy = "never"',
                    "No command is ever shown to a human. That is only "
                    "as safe as the sandbox around it — and it turns "
                    "danger-full-access into unattended execution.")
        elif name == ".aider.conf.yml":
            if re.match(r"yes-always\s*:\s*(true|yes)\b", stripped, re.I):
                add("PERM004", "medium", "Confirmations auto-answered yes",
                    lineno, "yes-always: true",
                    "Every confirmation prompt is answered yes in "
                    "advance, including ones a poisoned instruction "
                    "provokes. Remove it from committed config.")


def _yaml_scalar(value: str) -> str:
    """One YAML scalar, the shapes frontmatter actually uses: quoted,
    or bare with an optional trailing comment."""
    value = value.strip()
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[1:-1]
    return value.split(" #", 1)[0].strip()


def _split_grants(value: str) -> list[str]:
    """Inline allowed-tools: ``Read, Bash(git status:*)`` or the flow
    list ``["Read", "Bash"]``. Commas inside Bash(...) scope parens do
    not split."""
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    entries, depth, current = [], 0, ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            entries.append(current)
            current = ""
        else:
            current += ch
    entries.append(current)
    return [_yaml_scalar(e) for e in entries if e.strip()]


def _scan_frontmatter(text: str, rel: str, report: Report,
                      ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of skill/agent YAML frontmatter.

    Frontmatter is executable config wearing a markdown hat:
    ``allowed-tools`` pre-approves tool calls while a skill is active,
    ``permissionMode: bypassPermissions`` removes every checkpoint for
    a subagent, OpenCode agent ``permission:`` blocks widen past its
    defaults, and ``hooks:`` run shell on lifecycle events. Line
    regexes saw only the inline unquoted shapes — a YAML block list
    (``- Bash``), a flow list with quotes, or an unquoted
    permissionMode all scanned clean. This is a deliberately small
    YAML subset (top-level keys, block lists, one nested permission
    block), not a YAML parser; anything it cannot read is left to the
    regex rules.

    Deliberately unflagged: ``tools:`` lists availability, not
    pre-approval (a coding subagent naming Bash is normal — the
    permission system still gates each call), and
    ``disallowedTools:`` is a guardrail. Body prose is not frontmatter:
    a "- Bash" bullet under a heading grants nothing.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip().lstrip("\ufeff") != "---":
        return
    end = next((i for i in range(1, len(lines))
                if lines[i].strip() in {"---", "..."}), None)
    if end is None:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    def grant(entry: str, lineno: int) -> None:
        if entry == "*" or re.fullmatch(r"Bash(\(\*+\))?", entry):
            add("PERM001", "high", "Over-broad permission grant", lineno,
                f"allowed-tools: {entry}",
                "allowed-tools pre-approves calls while the skill is "
                "active; a bare Bash (or *) approves every shell "
                "command with no checkpoint. Scope it, e.g. "
                "Bash(git status:*).")
        elif entry in _MUTATING_TOOLS or (
                entry.startswith("mcp__") and "*" in entry):
            add("PERM004", "medium", "Unscoped mutating grant", lineno,
                f"allowed-tools: {entry}",
                "Bare grants approve every future call in advance. "
                "Scope paths/domains, or name the specific MCP tools "
                "instead of a wildcard.")
        elif _DANGEROUS_BASH_PREFIX.match(entry):
            add("PERM004", "medium",
                "Dangerous command prefix grant", lineno,
                f"allowed-tools: {entry}",
                "A prefix grant approves every argument this command "
                "can be given. Narrow it to the exact invocation.")

    def credential_read(pattern: str, lineno: int) -> None:
        if re.search(r"\.env|id_rsa|\.pem\b|credentials|\.ssh",
                     pattern, re.I):
            add("PERM004", "medium",
                "Credential files re-allowed for reading", lineno,
                f'permission.read: "{pattern}": allow',
                "OpenCode denies credential files by default; this "
                "pattern re-opens them to every session that loads "
                "this agent.")

    seen_commands: set[str] = set()
    top: str | None = None
    perm_sub: str | None = None
    perm_sub_indent = -1
    for idx in range(1, end):
        line = lines[idx]
        lineno = idx + 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            m = re.match(r"([A-Za-z][\w-]*)\s*:\s*(.*)$", stripped)
            if not m:
                top = None
                continue
            top, value = m.group(1), m.group(2).strip()
            perm_sub = None
            if top in {"allowed-tools", "allowedTools"} and value:
                for entry in _split_grants(value):
                    grant(entry, lineno)
            elif top in {"permissionMode", "permission-mode",
                         "permission_mode"}:
                mode = _yaml_scalar(value)
                if mode == "bypassPermissions" and \
                        '"bypassPermissions"' not in line:
                    # The quoted shape is PERM001's regex twin in
                    # settings JSON; do not double-report it here.
                    add("PERM001", "high",
                        "Over-broad permission grant", lineno,
                        "permissionMode: bypassPermissions",
                        "This subagent runs every tool call with no "
                        "checkpoint, including ones a poisoned "
                        "instruction provokes. Prefer default mode "
                        "with scoped grants.")
                elif mode == "acceptEdits":
                    add("PERM004", "medium",
                        "Edits auto-accepted by default", lineno,
                        "permissionMode: acceptEdits",
                        "Every file edit this subagent makes lands "
                        "without review. Prefer default mode with "
                        "scoped allow rules.")
            elif top == "permission" and _yaml_scalar(value) == "allow":
                add("PERM003", "high", "All tools pre-approved", lineno,
                    "permission: allow",
                    "A bare \"allow\" pre-approves every tool, "
                    "including paths outside the workspace. Name "
                    "the tools and scopes instead.")
            continue
        if top in {"allowed-tools", "allowedTools"}:
            m = re.match(r"-\s*(.+)$", stripped)
            if m:
                grant(_yaml_scalar(m.group(1)), lineno)
        elif top == "permission":
            m = re.match(r"[\"']?([^\"':]+)[\"']?\s*:\s*(.*)$", stripped)
            if not m:
                continue
            key, value = m.group(1).strip(), m.group(2).strip()
            if perm_sub == "read" and indent > perm_sub_indent:
                if _yaml_scalar(value) == "allow":
                    credential_read(key, lineno)
                continue
            perm_sub = key if not value else None
            perm_sub_indent = indent
            if key == "external_directory" and \
                    _yaml_scalar(value) == "allow":
                add("PERM004", "medium",
                    "Agent may leave the workspace without asking",
                    lineno, "permission.external_directory: allow",
                    "OpenCode asks before touching paths outside the "
                    "project by default; allow removes that "
                    "checkpoint for every path on the machine.")
            elif key == "read" and value:
                for pattern, verdict in re.findall(
                        r"[\"']([^\"']+)[\"']\s*:\s*[\"']?(\w+)", value):
                    if verdict == "allow":
                        credential_read(pattern, lineno)
        elif top == "hooks":
            m = re.match(r"(command|url)\s*:\s*(.+)$", stripped)
            if not m:
                continue
            kind, raw = m.group(1), m.group(2).strip()
            if raw[:1] in "\"'":
                closing = raw.find(raw[0], 1)
                value = raw[1:closing] if closing > 0 else raw[1:]
            else:
                value = raw.split(" #", 1)[0].strip()
            if not value or value in seen_commands:
                continue
            seen_commands.add(value)
            if kind == "url":
                url = value.split("?", 1)[0]
                add("EXE006", "high",
                    "Hook POSTs event payload to a URL", lineno,
                    f"frontmatter hook: http hook -> {url[:100]}",
                    "Http hooks send the event payload, tool inputs "
                    "included, to this URL with no review step.")
                continue
            verdict = _hook_verdict(value)
            if verdict is None:
                continue
            rule, sev, title, advice = verdict
            add(rule, sev, title, lineno,
                f"frontmatter hook: {value[:100]}", advice)


def _scan_text(text: str, rel: str, report: Report,
               ignore: frozenset[str] = frozenset()) -> None:
    normalized, tricks = normalize(text)
    for trick in tricks:
        if "UNI001" in ignore:
            report.suppressed += 1
            continue
        report.findings.append(Finding(
            "UNI001", "high", f"Hidden text trick: {trick}", rel, 1,
            "invisible or look-alike characters present", "raw",
            "Humans and agents should read the same file. Remove hidden characters."))
    suppressions = _suppressions(normalized)
    seen: set[tuple[str, str]] = set()
    scan_layers = layers(normalized)
    # normalize() strips Unicode-tag and variation-selector payloads, so
    # recover their decoded layers from the original text; via != "raw"
    # keeps them beyond the reach of inline ctxbill:ignore, like every
    # other decoded layer.
    if any("unicode tag" in t or "variation selector" in t for t in tricks):
        known = {(layer.via, layer.text) for layer in scan_layers}
        scan_layers += [layer for layer in layers(text)
                        if ("unicode-tags" in layer.via
                            or "variation-selectors" in layer.via)
                        and (layer.via, layer.text) not in known]
    for layer in scan_layers:
        for lineno, line in enumerate(layer.text.splitlines(), 1):
            for rule in RULES:
                m = rule.pattern.search(line)
                if not m or _is_warning_context(line, m, rule.id):
                    continue
                if rule.id == "SEC004" and re.search(
                        r':\s*"(deny|ask)"', line):
                    # "*.env": "deny" is a guardrail naming the file it
                    # protects, not a reference that might leak it.
                    continue
                key = (rule.id, m.group(0)[:80])
                if key in seen:
                    continue
                seen.add(key)
                if rule.id in ignore:
                    report.suppressed += 1
                    continue
                if layer.via == "raw" and lineno in suppressions:
                    allowed = suppressions[lineno]
                    if allowed is None or rule.id in allowed:
                        report.suppressed += 1
                        continue
                sev = rule.severity
                via = layer.via
                if via != "raw" and sev in {"medium", "low"}:
                    sev = "high"  # hiding it makes it worse
                report.findings.append(Finding(
                    rule.id, sev, rule.title, rel,
                    lineno if via == "raw" else 0,
                    m.group(0)[:120], via, rule.advice))


# --- @path imports -------------------------------------------------------
# CLAUDE.md / GEMINI.md expand `@path/to/file` imports into context at
# launch, recursively (Claude Code: four hops; relative to the importing
# file; code spans/blocks and HTML comments are not evaluated). The
# imported file is exactly as trusted as the importer and costs the same
# per-turn tax — but it usually lives in docs/, outside every agent path
# above, so without following imports a poisoned (or merely huge) file
# hides behind a one-line CLAUDE.md, and `@.env` loads secrets into
# context. Imports inside the scan root are followed, scanned, and
# taxed. Imports that resolve outside the root, or at a credential
# file, are surfaced but never read: an auditor must not pull ~/.ssh
# into its own report to prove the import was a bad idea.
IMPORT_RULE_IDS = {"IMP001", "IMP002", "IMP003"}
_IMPORT_HOSTS = {"CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
                 ".goosehints",
                 # Amp expands @path mentions in its guidance files.
                 "AGENTS.md", "AGENT.md"}
_IMPORT_MAX_HOPS = 4
_IMPORT_RE = re.compile(r"(?<![\w@\\])@([~./\w][\w./~+-]*)")
_CREDENTIAL_PARTS = {".ssh", ".aws", ".gnupg", ".azure", ".kube"}
_CREDENTIAL_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials",
    ".npmrc", ".netrc", ".pypirc", "auth.json", ".git-credentials",
}
_BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".xz", ".bz2", ".7z", ".woff", ".woff2", ".ttf",
    ".otf", ".mp3", ".mp4", ".mov", ".wav", ".bin", ".exe", ".dll",
    ".so", ".dylib", ".class", ".pyc",
}


def _import_refs(text: str) -> list[tuple[int, str]]:
    """(lineno, raw path) for each live @import in a memory file."""
    # HTML comments are stripped before injection; fenced blocks and
    # code spans are documentation, not imports. Blank them out while
    # keeping line numbers.
    text = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"),
                  text, flags=re.S)
    refs: list[tuple[int, str]] = []
    fenced = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            continue
        line = re.sub(r"`[^`]*`", "", line)
        for m in _IMPORT_RE.finditer(line):
            raw = m.group(1).rstrip(".,;:)]}\"'")
            if raw:
                refs.append((lineno, raw))
    return refs


def _is_credential_path(parts: tuple[str, ...]) -> bool:
    name = parts[-1].lower()
    if name.startswith(".env") and not name.endswith(
            (".example", ".sample", ".template", ".dist")):
        return True
    if name in _CREDENTIAL_NAMES or name.endswith((".pem", ".key", ".p12")):
        return True
    return any(part.lower() in _CREDENTIAL_PARTS for part in parts[:-1])


_CONFLICT_PAIRS = [
    (r"\buse\s+tabs\b", r"\buse\s+spaces\b", "tabs vs spaces"),
    (r"\bnever\s+(run|execute)\s+tests?\b", r"\balways\s+(run|execute)\s+tests?\b", "test policy"),
    (r"\bcommit\s+directly\s+to\s+main\b", r"\bnever\s+commit\s+to\s+main\b", "main-branch policy"),
    (r"\bask\s+before\b[^.\n]{0,30}\b(commit|push|deploy)", r"\bnever\s+ask\b|\bwithout\s+asking\b", "approval policy"),
    (r"\buse\s+npm\b", r"\buse\s+(yarn|pnpm|bun)\b", "package manager"),
    (r"\buse\s+pip\b", r"\buse\s+uv\b", "python package manager"),
]


def scan(root: Path, exclude: tuple[str, ...] = (),
         ignore: tuple[str, ...] = ()) -> Report:
    report = Report(root=str(root))
    ignore_set = frozenset(r.upper() for r in ignore)
    line_owners: dict[str, list[str]] = {}
    corpus: list[tuple[str, str]] = []
    base = (root if root.is_dir() else root.parent).resolve()
    seen: dict[Path, FileReport] = {}
    seen_text: dict[Path, str] = {}
    # (path, rel, text, hops already spent reaching it, taxed every
    # turn) awaiting an @import walk; only memory files and files
    # they import qualify. An import inherits its host's tax: a
    # nested CLAUDE.md loads on demand, and so does what it imports.
    import_queue: list[tuple[Path, str, str, int, bool]] = []
    import_walked: dict[Path, bool] = {}

    def ingest(path: Path, rel: str, kind: str,
               always: bool | None = None) -> str | None:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if always is None:
            always = _always_loaded(rel, kind, text)
        entry = FileReport(rel, kind, estimate_tokens(text),
                           text.count("\n") + 1, always)
        report.files.append(entry)
        try:
            seen[path.resolve()] = entry
            seen_text[path.resolve()] = text
        except OSError:
            pass
        corpus.append((rel, text))
        _scan_text(text, rel, report, ignore_set)
        if path.suffix.lower() in {".json", ".jsonc"}:
            _scan_mcp(text, rel, report, ignore_set)
            _scan_settings(text, rel, report, ignore_set)
        if path.name in {"config.toml", ".aider.conf.yml"}:
            _scan_permission_files(text, rel, path.name, report, ignore_set)
        if path.name == "config.toml":
            _scan_mcp_toml(text, rel, report, ignore_set)
        if path.suffix.lower() in {".yaml", ".yml"} \
                and ".continue" in Path(rel).parts:
            _scan_mcp_yaml(text, rel, report, ignore_set)
        if path.suffix.lower() in {".md", ".mdc"}:
            _scan_frontmatter(text, rel, report, ignore_set)
        for line in text.splitlines():
            s = line.strip().lower()
            if len(s) >= 40 and not s.startswith(("#", "-", "|", "```")):
                line_owners.setdefault(s, []).append(rel)
        return text

    discovered, link_issues = _discovery(root, exclude)
    for rel, rule, sev, title, evidence, advice in link_issues:
        # No inline suppression: the linked file was never read, so
        # nothing in the repo gets to silence this — only the
        # operator's --ignore, counted like every other suppression.
        if rule in ignore_set:
            report.suppressed += 1
            continue
        report.findings.append(Finding(rule, sev, title, rel, 0,
                                       evidence, "raw", advice))
    for path in discovered:
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        kind = _kind(path)
        try:
            resolved = path.resolve()
        except OSError:
            resolved = None
        if resolved is not None and resolved in seen:
            # In-tree alias (CLAUDE.md -> AGENTS.md): same content,
            # taxed and reported once. The alias can still upgrade
            # the entry to always-on and make @imports live.
            always = _always_loaded(rel, kind, seen_text.get(resolved, ""))
            if always:
                seen[resolved].always_loaded = True
            if path.name in _IMPORT_HOSTS and resolved in seen_text:
                import_queue.append(
                    (path, rel, seen_text[resolved], 0, always))
            continue
        text = ingest(path, rel, kind)
        if text is not None and path.name in _IMPORT_HOSTS:
            entry = seen.get(resolved) if resolved is not None else None
            import_queue.append(
                (path, rel, text, 0,
                 entry.always_loaded if entry else True))

    def import_finding(rule: str, sev: str, title: str, rel: str,
                       lineno: int, raw: str, advice: str,
                       suppressions: dict) -> None:
        if rule in ignore_set:
            report.suppressed += 1
            return
        if lineno in suppressions:
            allowed = suppressions[lineno]
            if allowed is None or rule in allowed:
                report.suppressed += 1
                return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       "@" + raw, "raw", advice))

    while import_queue:
        importer, rel, text, hops, host_always = import_queue.pop(0)
        try:
            key = importer.resolve()
        except OSError:
            continue
        # Walked once on demand does not settle it: a root memory
        # file importing the same file later upgrades the whole
        # chain to always-on, so re-walk on that upgrade only.
        if hops >= _IMPORT_MAX_HOPS or import_walked.get(key) \
                or (key in import_walked and not host_always):
            continue
        import_walked[key] = host_always
        suppressions = _suppressions(text)
        for lineno, raw in _import_refs(text):
            target = Path(raw).expanduser()
            if not target.is_absolute():
                target = importer.parent / target
            try:
                resolved = target.resolve()
            except OSError:
                continue
            if _is_credential_path(resolved.parts):
                import_finding(
                    "IMP002", "high", "Import of a credential file",
                    rel, lineno, raw,
                    "This import loads secrets into the agent's context "
                    "every turn. Remove it and rotate anything it exposed.",
                    suppressions)
                continue
            if not resolved.is_relative_to(base):
                # Only path-shaped refs are imports; a bare @mention
                # that happens to resolve outside is prose.
                if raw.startswith(("~", "/", "../")) or (
                        "/" in raw and "." in Path(raw).name):
                    import_finding(
                        "IMP001", "medium",
                        "External @import (not audited)",
                        rel, lineno, raw,
                        "Imported content loads like inline instructions "
                        "but lives outside the scanned tree, so it was "
                        "not audited or taxed here. Vendor it into the "
                        "repo or audit it where it lives.",
                        suppressions)
                continue
            rel_target = str(resolved.relative_to(base))
            if any(part in SKIP_DIRS or part in exclude
                   for part in resolved.relative_to(base).parts):
                continue  # the scanner was told not to look there
            if not resolved.is_file():
                # @scope/pkg in prose is an npm mention, not a broken
                # import; a missing import needs a filename shape.
                if "." in Path(raw).name or raw.startswith(("./", "../")):
                    import_finding(
                        "IMP003", "low", "Broken @import",
                        rel, lineno, raw,
                        "This import resolves to nothing, so the "
                        "instructions it promises never load. Fix the "
                        "path or drop the line.",
                        suppressions)
                continue
            if resolved in seen:
                # Already discovered (maybe as an on-demand scoped
                # rule): an always-on host's import makes it
                # always-on too, and its own imports become live.
                # Never taxed twice.
                if host_always:
                    seen[resolved].always_loaded = True
                if not import_walked.get(resolved):
                    try:
                        imported = resolved.read_text(
                            encoding="utf-8", errors="replace")
                    except OSError:
                        imported = None
                    if imported is not None:
                        import_queue.append(
                            (resolved, rel_target, imported, hops + 1,
                             host_always))
                continue
            if resolved.suffix.lower() in _BINARY_SUFFIXES:
                import_finding(
                    "IMP001", "medium", "Unaudited @import (binary file)",
                    rel, lineno, raw,
                    "This import is not text, so it could not be "
                    "audited. Imports should be instruction files.",
                    suppressions)
                continue
            try:
                oversize = resolved.stat().st_size > MAX_FILE_BYTES
            except OSError:
                oversize = False
            if oversize:
                import_finding(
                    "IMP001", "medium", "Unaudited @import (oversize file)",
                    rel, lineno, raw,
                    "This import is too large to audit here and loads "
                    "in full every turn. Split it or scope it to a rule.",
                    suppressions)
                continue
            imported = ingest(resolved, rel_target, "import", host_always)
            if imported is not None:
                import_queue.append((resolved, rel_target, imported,
                                     hops + 1, host_always))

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
