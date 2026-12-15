"""Scan a repo's agent setup: token tax, hidden instructions, contradictions."""
from __future__ import annotations

import json
import os
import re
import tarfile
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .decode import layers, normalize
from .rules import RULES

AGENT_FILES = {
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md",
    # Codex checks AGENTS.override.md before AGENTS.md in every
    # directory (and in ~/.codex for the global layer): the override
    # replaces the file a reviewer reads first, so it is the shadow
    # instruction file most worth scanning.
    "AGENTS.override.md",
    # Amp falls back to the singular AGENT.md when no AGENTS.md exists
    # in a directory; Warp's legacy project-rules file is WARP.md
    # (and wins over AGENTS.md when both sit in one directory).
    "AGENT.md", "WARP.md", "QWEN.md", "QWEN.local.md",
    "CRUSH.md", "CRUSH.local.md",
    "copilot-instructions.md", ".mcp.json", "mcp.json", "settings.json",
    "settings.local.json", "hooks.json",
    # Legacy single-file rules (extensionless — the suffix filter below
    # must not drop them) and per-tool config that can carry instructions
    # or credentials.
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", ".aider.conf.yml", ".roomodes",
    "CONVENTIONS.md", "opencode.json", "opencode.jsonc",
    # Kilo Code (built on OpenCode): kilo.json(c) at the root or in
    # .kilo/, with the same mcp/permission shape; .kilocodemodes is
    # the legacy custom-modes file it still converts on startup.
    "kilo.json", "kilo.jsonc", ".kilocodemodes",
    # Crush's current config is a Bash-style script it interprets at
    # startup — executable config committed to the repo.
    "crushrc", ".crushrc",
    # Gemini CLI extension manifest: carries inline mcpServers.
    "gemini-extension.json", "qwen-extension.json",
    # Goose hints load into every request like AGENTS.md; Crush keeps
    # its MCP servers (and hooks) in crush.json; ~/.claude.json holds
    # Claude Code's user/local MCP servers, the local ones nested
    # under projects.<path>.mcpServers.
    ".goosehints", "crush.json", ".crush.json", ".claude.json",
    # Global/desktop MCP configs live outside any repo under their
    # own names — Windsurf/Devin mcp_config.json, Cline
    # cline_mcp_settings.json, Roo/Kilo mcp_settings.json, Claude
    # Desktop claude_desktop_config.json — so scanning a home or
    # app-support tree missed every server (and secret) in them.
    "mcp_config.json", "cline_mcp_settings.json", "mcp_settings.json",
    "claude_desktop_config.json",
    # Workspace auto-execution that is not agent config at all, but
    # runs before any agent (or human) reviews the repo: direnv
    # interprets .envrc on cd, and .devcontainer.json is the root
    # spelling of the devcontainer config whose lifecycle commands
    # run on container creation (initializeCommand on the host).
    ".envrc", ".devcontainer.json",
    # pre-commit's config: remote hook repos execute on every commit
    # (an agent's commit included); a moving-branch rev or a local
    # entry is unreviewed code in the commit path.
    ".pre-commit-config.yaml", ".pre-commit-config.yml",
    # mise project config: [hooks] run on cd/install, [[watch_files]]
    # on file change, a tool's postinstall after it installs, and
    # [env] _.source runs a script when the config loads. The other
    # spellings (mise.<env>.toml, mise/config.toml, conf.d fragments)
    # are matched by path in _is_mise_config.
    "mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml",
    # Package-manager lifecycle scripts: npm/pnpm/yarn/bun run
    # preinstall/install/postinstall/prepare (and pack/publish hooks)
    # from package.json on install, Composer runs its *-cmd events
    # from composer.json — an agent told to "install dependencies"
    # executes them before anyone reads a line. Only the lifecycle
    # entries are audited; manual scripts (test/build/start) are not
    # auto-execution and stay unflagged.
    "package.json", "composer.json",
    # Hook-manager configs: the committed-hook audit (EXE009) covers
    # .husky/ scripts and pre-commit's config, but lefthook,
    # lint-staged, and simple-git-hooks keep the commands that run
    # on commit in their own config files (or in package.json keys,
    # audited alongside) — none of which were discovered, so a
    # poisoned run: scanned clean while husky's one-liner calling
    # lint-staged was exempted as the canonical shape. The
    # .config/lefthook.* spelling and .lefthook/ script tree are
    # matched by path in _is_agent_path.
    "lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml",
    "lefthook.toml", ".lefthook.toml",
    "lefthook.json", ".lefthook.json",
    "lefthook.jsonc", ".lefthook.jsonc",
    "lefthook-local.yml", "lefthook-local.yaml",
    "lefthook-local.toml", "lefthook-local.json",
    "lefthook-local.jsonc",
    ".lintstagedrc", ".lintstagedrc.json",
    ".lintstagedrc.yaml", ".lintstagedrc.yml",
    ".lintstagedrc.js", ".lintstagedrc.mjs", ".lintstagedrc.cjs",
    "lint-staged.config.js", "lint-staged.config.mjs",
    "lint-staged.config.cjs",
    ".simple-git-hooks.json",
    # Dev-environment shells: devbox runs shell.init_hook on every
    # `devbox shell`/`devbox run`, flox runs [hook] on-activate (and
    # sources [profile]) on every `flox activate` — the direnv/mise
    # auto-execution shape in a file that reads as a package list.
    # Flox's manifest is matched by path (.flox/env/manifest.toml)
    # in _is_agent_path; a bare manifest.toml is not flox surface.
    "devbox.json",
}
# Directories whose contents an agent loads as instructions/skills/config.
# ".clinerules" doubles as a directory of rule files, so it is matched by
# path part in discover() rather than listed here. ".github" is
# deliberately absent: only its instructions/prompts/agents subdirs are
# agent surface, not workflows or issue templates.
AGENT_DIRS = {
    ".claude", ".cursor", ".codex", ".gemini", "skills", ".agents",
    ".windsurf", ".devin", ".continue", ".kiro", ".amazonq", ".cline",
    ".roo", ".junie", ".augment", ".opencode", ".qwen", ".kilo",
    ".kilocode",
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
    "AGENTS.md", "AGENTS.override.md",
    "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    "AGENT.md", "WARP.md", "QWEN.md", "QWEN.local.md",
    "CRUSH.md", "CRUSH.local.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", "copilot-instructions.md", ".goosehints",
}
# Text ctxbill can actually read. The script suffixes matter: a skill
# bundle's scripts/ tree is executable surface, and a payload in
# run.ps1 / run.zsh / helper.rb used to be invisible (Grade A) while
# the same line in run.py or run.sh flagged.
TEXT_SUFFIXES = {
    ".md", ".mdc", ".mdx", ".rst", ".txt",
    ".json", ".jsonc", ".toml", ".yaml", ".yml", ".xml", ".svg", ".ini",
    ".cfg", ".conf",
    ".py", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
    ".rb", ".pl", ".pm", ".php", ".lua", ".go", ".rs", ".java",
    ".kt", ".kts", ".cs", ".swift", ".groovy", ".r", ".jl", ".ex",
    ".exs", ".erl", ".hs", ".scala", ".clj", ".vim", ".el", ".awk",
}
# Compiled/packaged code: not readable as text, so it is surfaced as
# unaudited (OPA001) wherever it sits in agent surface. Benign assets
# (images, fonts, media, PDFs) stay silent — skills legitimately
# bundle them — unless they sit in a scripts/bin tree or carry the
# executable bit, where "asset" stops being a plausible story.
_EXECUTABLE_SUFFIXES = {
    ".exe", ".com", ".msi", ".dll", ".so", ".dylib", ".bin", ".dmg",
    ".pkg", ".deb", ".rpm", ".appimage", ".jar", ".war", ".class",
    ".wasm", ".node", ".pyc",
}
_ASSET_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wav",
    ".css", ".csv", ".tsv", ".lock",
}
OPAQUE_RULE_IDS = {"OPA001"}
# Packaged skills and MCP servers ship as archives: .skill (the
# Anthropic skill packaging spelling) and .mcpb/.dxt (MCP Bundle /
# Desktop Extension) are zip containers and install units wherever
# they sit; a .zip or tarball inside an agent tree is the same bundle
# without the name. The archive is the install unit, so its members
# are agent surface exactly as if extracted — scanning only the
# container reported a poisoned bundle as a clean setup.
ZIP_ARCHIVE_SUFFIXES = {".skill", ".zip", ".mcpb", ".dxt"}
TAR_ARCHIVE_ENDINGS = (".tar.gz", ".tar.bz2", ".tar.xz",
                       ".tgz", ".tbz2", ".txz", ".tar")
ARCHIVE_SUFFIXES = ZIP_ARCHIVE_SUFFIXES


def _archive_kind(name: str) -> str | None:
    """'zip' / 'tar' / None for a filename (compound tar endings
    included — Path.suffix only sees the .gz)."""
    lower = name.lower()
    if any(lower.endswith(suffix) for suffix in ZIP_ARCHIVE_SUFFIXES):
        return "zip"
    if lower.endswith(TAR_ARCHIVE_ENDINGS):
        return "tar"
    return None
ARCHIVE_RULE_IDS = {"ARC001"}
_MAX_ARCHIVE_MEMBERS = 500
_MAX_ARCHIVE_BYTES = 10_000_000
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


def _is_mise_config(parts: tuple[str, ...]) -> bool:
    """mise's config spellings, and only those: mise.toml and its
    dotfile/local/environment variants in any directory, the
    mise/ .mise/ .config/mise/ config.toml homes, and conf.d
    fragments under those homes. A bare config.toml elsewhere is
    some other tool's file and stays undiscovered."""
    if not parts:
        return False
    name, dirs = parts[-1], parts[:-1]
    if re.fullmatch(r"\.?mise(?:\.[\w-]+)?(?:\.local)?\.toml", name):
        return True
    if re.fullmatch(r"config(?:\.[\w-]+)?(?:\.local)?\.toml", name) \
            and dirs[-1:] in {("mise",), (".mise",)}:
        return True
    if dirs[-2:] == (".config", "mise") and (
            re.fullmatch(r"(?:config|mise)(?:\.[\w-]+)?"
                         r"(?:\.local)?\.toml", name)):
        return True
    # conf.d fragments: mise/conf.d/*.toml, .mise/conf.d/*/mise.toml,
    # .config/mise/conf.d/*.toml — loaded like the config beside them.
    for i, part in enumerate(dirs):
        if part != "conf.d" or i == 0:
            continue
        home = dirs[:i]
        if home[-1:] in {("mise",), (".mise",)} \
                or home[-2:] == (".config", "mise"):
            return name.endswith(".toml")
    return False


_LEFTHOOK_CONFIG = re.compile(
    r"\.?lefthook(?:-local)?\.(?:yml|yaml|toml|json|jsonc)$")
_LINT_STAGED_CONFIG = re.compile(
    r"(?:\.lintstagedrc(?:\.(?:json|yaml|yml|js|mjs|cjs))?"
    r"|lint-staged\.config\.(?:js|mjs|cjs))$")


def _is_hook_manager_config(name: str) -> bool:
    return bool(_LEFTHOOK_CONFIG.match(name)
                or _LINT_STAGED_CONFIG.match(name)
                or name == ".simple-git-hooks.json")


def _kind(path: Path) -> str:
    name = path.name
    if name == "SKILL.md":
        return "skill"
    if name == "hooks.json":
        # Auto-executing config, not context: scanned, not taxed per turn.
        return "hooks"
    if name in {"plugin.json", "marketplace.json", "gemini-extension.json",
                "qwen-extension.json"}:
        # Manifest: scanned for inline servers/hooks, not per-turn context.
        return "plugin-manifest"
    if "mcp" in name or name in {"crush.json", ".crush.json",
                                 ".claude.json",
                                 "claude_desktop_config.json"}:
        return "mcp-config"
    if name in INSTRUCTION_FILES:
        return "instructions"
    if name in {"crushrc", ".crushrc", ".envrc", "tasks.json",
                "devcontainer.json", ".devcontainer.json",
                "package.json", "composer.json", "devbox.json",
                ".pre-commit-config.yaml", ".pre-commit-config.yml"} \
            or path.parts[-3:] == (".flox", "env", "manifest.toml") \
            or _is_mise_config(path.parts) \
            or _is_hook_manager_config(name) \
            or any(part in {".husky", ".githooks", ".lefthook"}
                   for part in path.parts[:-1]):
        # Interpreted at startup, not loaded as context: scanned for
        # what it runs, not taxed per turn.
        return "executable-config"
    if "settings" in name or name.startswith(("opencode.", "kilo.")) \
            or name in {".aider.conf.yml", ".roomodes", ".kilocodemodes"}:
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
    ``.github/copilot-instructions.md``, ``.claude/CLAUDE.md``, and
    Codex's global ``.codex/AGENTS(.override).md`` are the non-root
    spellings of a root memory file.
    """
    if kind in {"skill", "mcp-config", "settings"}:
        return True
    parts = Path(rel).parts
    if kind == "instructions":
        return len(parts) == 1 or rel in {
            ".github/copilot-instructions.md", ".claude/CLAUDE.md",
            ".qwen/QWEN.local.md", ".codex/AGENTS.md",
            ".codex/AGENTS.override.md"}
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
    if name in AGENT_FILES or _is_mise_config(parts):
        return True
    if name.lower().endswith((".skill", ".mcpb", ".dxt")):
        return True
    if _archive_kind(name) and any(
            part in AGENT_DIRS or part == "skills" for part in dirs):
        return True
    if any(part in AGENT_DIRS or part == ".clinerules" for part in dirs):
        return True
    # Only the auto-executing files of the editor/container surface:
    # .vscode/tasks.json (runOn: folderOpen tasks run when the folder
    # is opened — the classic cloned-repo code execution) and the
    # devcontainer config under .devcontainer/ (lifecycle commands).
    # The rest of .vscode/ is editor preference, not execution.
    if parts[-2:] == (".vscode", "tasks.json"):
        return True
    if name == "devcontainer.json" and ".devcontainer" in dirs:
        return True
    # Committed git hooks (.husky/, .githooks/): git runs them on
    # commit/push with no review step, and an agent committing is
    # the trigger — the same auto-execution shape as folderOpen
    # tasks, one step later. Husky's generated _/ tree and docs in
    # the hook dir are not hooks and stay undiscovered.
    for hook_dir in (".husky", ".githooks"):
        if hook_dir in dirs:
            tail = dirs[dirs.index(hook_dir) + 1:]
            if tail[:1] == ("_",):
                return False
            return Path(name).suffix.lower() not in {
                ".md", ".txt", ".gitignore"} and name != ".gitignore"
    # Lefthook also reads .config/lefthook.* and runs committed
    # scripts from .lefthook/<hook>/ (its `script:` jobs); a bare
    # lefthook.* name elsewhere is already in AGENT_FILES.
    if dirs[-1:] == (".config",) and _LEFTHOOK_CONFIG.match(name):
        return True
    if ".lefthook" in dirs:
        return Path(name).suffix.lower() not in {
            ".md", ".txt", ".gitignore"} and name != ".gitignore"
    # Flox's committed environment definition — and only that path:
    # .flox/env/manifest.toml carries the [hook]/[profile] shell code
    # flox runs on activate, while a bare manifest.toml elsewhere is
    # some other tool's file.
    if parts[-3:] == (".flox", "env", "manifest.toml"):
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
        or _archive_kind(p.name) is not None or p.suffix == ""


def _is_opaque(parts: tuple[str, ...], p: Path) -> bool:
    """Agent-surface file ctxbill cannot read as text, in a shape
    that could run: a compiled/packaged suffix anywhere, anything
    unreadable inside a scripts/bin tree, or an executable bit on a
    non-text file. Plain assets elsewhere stay silent."""
    suffix = p.suffix.lower()
    if suffix in _EXECUTABLE_SUFFIXES:
        return True
    in_script_tree = any(part in {"scripts", "bin"} for part in parts[:-1])
    try:
        executable = bool(p.stat().st_mode & 0o111)
    except OSError:
        executable = False
    if suffix in _ASSET_SUFFIXES:
        return executable
    return in_script_tree or executable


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
                elif agent and _is_opaque(parts, p):
                    issues.append((
                        rel, "OPA001", "medium",
                        "Unaudited executable/opaque file in agent setup",
                        evidence,
                        "This link points at a file that is not "
                        "readable text, so ctxbill could not audit "
                        "what it does. Ship the source it was built "
                        "from, or remove it from the skill/config "
                        "tree."))
                continue
            if p.is_dir():
                key = (p.resolve(), _contents_are_agent(parts))
                if key not in visited:
                    visited.add(key)
                    walk(p, stack + (p.resolve(),))
            elif p.is_file() and _is_agent_path(parts):
                if _looks_text(p):
                    found.append(p)
                elif _is_opaque(parts, p):
                    issues.append((
                        rel, "OPA001", "medium",
                        "Unaudited executable/opaque file in agent setup",
                        rel[:120],
                        "This file is part of the agent setup but is "
                        "not readable text, so ctxbill could not audit "
                        "what it does. Ship the source it was built "
                        "from, or remove it from the skill/config "
                        "tree."))
                # else: a benign asset (image/font/media) — silent.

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


# Cline/Roo/Kilo servers carry an auto-approve list (``alwaysAllow``
# in older configs, ``autoApprove`` in current Cline): named tools run
# with no per-call prompt. Auto-approving a read-only lookup is the
# documented, sensible use and stays clean; a wildcard, or a tool
# whose name says it mutates/executes/sends, removes the human
# checkpoint the permission audit exists to surface. The verb must
# lead or trail the name (``delete_file``, ``sendEmail``,
# ``file_delete``) so ``get_run_status`` is not a false positive;
# a few unambiguous verbs count anywhere.
_AUTO_APPROVE_STRONG = {
    "delete", "destroy", "drop", "purge", "wipe", "execute", "exec",
    "shell", "bash",
}
_AUTO_APPROVE_VERBS = _AUTO_APPROVE_STRONG | {
    "add", "create", "insert", "post", "upload", "write", "edit",
    "update", "modify", "overwrite", "move", "rename", "remove",
    "send", "transfer", "pay", "deploy", "publish", "run", "command",
}


def _auto_approved_risk(tool: str) -> bool:
    if tool.strip() == "*":
        return True
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", tool)
    tokens = [t for t in re.split(r"[^A-Za-z]+", spaced.lower()) if t]
    if not tokens:
        return False
    return bool(_AUTO_APPROVE_STRONG & set(tokens)) \
        or tokens[0] in _AUTO_APPROVE_VERBS \
        or tokens[-1] in _AUTO_APPROVE_VERBS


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
    # An MCP Bundle (.mcpb/.dxt) manifest.json carries its one server
    # under server.mcp_config, with ${user_config.*} / ${__dirname}
    # substitutions — the placeholder check already treats those as
    # references, so a bundled plaintext secret or shell wrapper is
    # the same finding as in any other MCP config.
    bundle_server = doc.get("server")
    if isinstance(bundle_server, dict) and isinstance(
            bundle_server.get("mcp_config"), dict):
        server_items.append((str(doc.get("name") or "mcpb"),
                             bundle_server["mcp_config"]))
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
        # Auto-approve lists (Cline/Roo/Kilo): a disabled server's
        # list is inert, and read-only tools are the documented use;
        # a wildcard or mutating tool runs with no prompt at all.
        if cfg.get("disabled") is not True \
                and cfg.get("enabled") is not False:
            for key in ("alwaysAllow", "autoApprove"):
                tools = cfg.get(key)
                if not isinstance(tools, list):
                    continue
                risky = [t for t in tools if isinstance(t, str)
                         and _auto_approved_risk(t)]
                if risky:
                    add("PERM004", "medium",
                        "MCP tools auto-approved without a prompt",
                        f'"{key}"',
                        f'server "{name}" {key}: '
                        + ", ".join(risky[:5])
                        + (" …" if len(risky) > 5 else ""),
                        "Auto-approve only read-only tools; mutating, "
                        "executing, or wildcard tools should keep the "
                        "per-call prompt.")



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

SETTINGS_RULE_IDS = {"EXE005", "EXE006", "EXE007", "EXE008", "EXE009",
                     "EXE010", "EXE011", "EXE012", "EXE013",
                     "SEC005", "PERM003", "PERM004"}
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
                "The agent asks before touching paths outside the "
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
                        "Credential files are denied by default; "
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


def _redact_command(command: str) -> str:
    """Evidence form of an auto-executing command: the shape is the
    finding, the secret in it is not — a report that quotes the token
    it warns about has just leaked it to whoever the report is shared
    with. Secret-named assignments/flags, auth schemes, and URL query
    strings (signed URLs) are masked."""
    out = re.sub(r"(https?://[^\s'\"]+?)\?[^\s'\"]*", r"\1?…", command)
    out = re.sub(
        r"\b([\w.-]*(?:api[_-]?key|access[_-]?token|auth|credential|"
        r"password|passwd|private[_-]?key|secret|token)[\w.-]*=)"
        r"[^\s;|&]+", r"\1…", out, flags=re.I)
    out = re.sub(
        r"(--(?:token|api[-_]?key|password|secret|auth)[= ])"
        r"[^\s;|&]+", r"\1…", out, flags=re.I)
    out = re.sub(r"\b(Bearer|Basic)\s+\S+", r"\1 …", out, flags=re.I)
    return out


# The devcontainer lifecycle's intended shape: install the project's
# declared dependencies and nothing else. A bare install with no shell
# metacharacters and no extra package names is exempt, like the lone
# formatter hook; anything chained, scripted, or naming new packages
# is surfaced. Deliberately no `make`/`./setup.sh` here — those run
# arbitrary repo code, which is exactly the surface being audited.
_BENIGN_INSTALL = re.compile(
    r"^(?:(?:npm|pnpm|yarn|bun)\s+(?:install|ci)"
    r"|pip3?\s+install\s+-r\s+\S+"
    r"|uv\s+(?:sync|pip\s+install\s+-r\s+\S+)"
    r"|poetry\s+install|bundle\s+install|composer\s+install"
    r"|cargo\s+fetch|go\s+mod\s+download|dotnet\s+restore)"
    r"(?:\s+--?[\w-]+(?:=\S+)?)*$")


def _scan_workspace_autoexec(text: str, rel: str, check_rel: str,
                             report: Report,
                             ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of workspace auto-execution config.

    Two files execute repo code before any agent or human reviews it:
    VS Code ``.vscode/tasks.json`` tasks with ``runOn: folderOpen``
    (plus whatever they ``dependsOn`` — dependencies of an automatic
    task are automatic too), and devcontainer lifecycle commands
    (``initializeCommand`` runs on the *host*, the rest inside the
    container on create/start/attach). Manual tasks and a bare
    dependency install are the intended shapes and stay unflagged;
    dangerous shapes (network, credentials, interpreter ``-c``) and
    host-level container access (``--privileged``, the docker
    socket) grade high, the rest medium. Evidence is redacted — see
    ``_redact_command``. Plaintext secrets in devcontainer
    ``containerEnv``/``remoteEnv`` are SEC005, like settings ``env``.
    """
    parts = Path(check_rel).parts
    is_tasks = parts[-2:] == (".vscode", "tasks.json")
    is_devcontainer = parts[-1] in {"devcontainer.json",
                                     ".devcontainer.json"}
    if not (is_tasks or is_devcontainer):
        return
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

    def surface(rule: str, where: str, command: str, hint: str,
                host: bool = False) -> None:
        command = command.strip()
        if not command:
            return
        verdict = _hook_verdict(command)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        if rule == "EXE008" and not host and _BENIGN_INSTALL.match(
                command):
            return
        dangerous = verdict[0] == "EXE006"
        sev = "high" if dangerous or host else "medium"
        if rule == "EXE007":
            title = ("Dangerous VS Code task auto-runs on folder open"
                     if dangerous else
                     "VS Code task auto-runs on folder open")
            advice = ("This task runs when the folder is opened, "
                      "before anyone reads the repo. Verify it is "
                      "yours; suppress visibly (ctxbill:ignore "
                      "EXE007) if it is intended.")
        elif host:
            title = "Devcontainer initializeCommand runs on the host"
            advice = ("initializeCommand executes on the host, "
                      "outside the container sandbox, when the "
                      "devcontainer is created. Treat it like a "
                      "shell script from the internet.")
        else:
            title = ("Dangerous devcontainer lifecycle command"
                     if dangerous else
                     "Devcontainer lifecycle command")
            advice = ("Lifecycle commands run automatically when "
                      "the container is created/started. Verify the "
                      "command is yours; suppress visibly "
                      "(ctxbill:ignore EXE008) if it is intended.")
        add(rule, sev, title, hint,
            f"{where}: {_redact_command(command)[:100]}", advice)

    if is_tasks:
        tasks = [t for t in doc.get("tasks", []) if isinstance(t, dict)]
        by_label = {t["label"]: t for t in tasks
                    if isinstance(t.get("label"), str)}
        # Automatic = runOn folderOpen, plus the transitive dependsOn
        # closure: a dependency of an automatic task runs too, even
        # though nothing in its own entry says so.
        auto: list[dict] = []
        seen_labels: set[str] = set()
        queue = [t for t in tasks
                 if isinstance(t.get("runOptions"), dict)
                 and t["runOptions"].get("runOn") == "folderOpen"]
        while queue:
            task = queue.pop(0)
            label = task.get("label")
            if isinstance(label, str):
                if label in seen_labels:
                    continue
                seen_labels.add(label)
            auto.append(task)
            deps = task.get("dependsOn", [])
            if isinstance(deps, (str, dict)):
                deps = [deps]
            if isinstance(deps, list):
                for dep in deps:
                    name = dep if isinstance(dep, str) else (
                        dep.get("label") if isinstance(dep, dict)
                        else None)
                    if name in by_label:
                        queue.append(by_label[name])
        for task in auto:
            label = task.get("label", "?")
            # Base command plus per-OS overrides — an override is
            # what actually runs on that OS.
            variants = [task] + [task[os_name] for os_name in
                                 ("windows", "linux", "osx")
                                 if isinstance(task.get(os_name), dict)]
            commands: set[str] = set()
            for variant in variants:
                command = variant.get("command",
                                      task.get("command"))
                if not isinstance(command, str):
                    continue
                args = variant.get("args", task.get("args", []))
                if isinstance(args, list):
                    command = " ".join(
                        [command] + [str(a) for a in args])
                commands.add(command)
            for command in sorted(commands):
                surface("EXE007", f'task "{label}"', command,
                        f'"{label}"')
        return

    # Devcontainer lifecycle: string, argv list, or a parallel map
    # of name -> string/argv.
    for key in ("initializeCommand", "onCreateCommand",
                "updateContentCommand", "postCreateCommand",
                "postStartCommand", "postAttachCommand"):
        value = doc.get(key)
        entries = value.items() if isinstance(value, dict) else (
            [(key, value)] if value is not None else [])
        for name, command in entries:
            if isinstance(command, list):
                command = " ".join(str(c) for c in command)
            if isinstance(command, str):
                surface("EXE008", str(name), command, f'"{key}"',
                        host=key == "initializeCommand")
    # Host-level access requests: privileged mode, broad capabilities,
    # or the docker socket mounted in — each turns the container
    # back into the host it was supposed to isolate from.
    run_args = doc.get("runArgs")
    if isinstance(run_args, list):
        for arg in run_args:
            if isinstance(arg, str) and re.search(
                    r"--privileged|--cap-add[= ](?:ALL|SYS_ADMIN)"
                    r"|docker\.sock", arg):
                add("EXE008", "high",
                    "Devcontainer asks for host-level access",
                    '"runArgs"', f"runArgs: {arg[:100]}",
                    "Privileged mode / SYS_ADMIN / the docker "
                    "socket removes the container boundary. Remove "
                    "it unless the project truly needs host access.")
    mounts = doc.get("mounts")
    if isinstance(mounts, list):
        for mount in mounts:
            blob = mount if isinstance(mount, str) else (
                json.dumps(mount) if isinstance(mount, dict) else "")
            if "docker.sock" in blob:
                add("EXE008", "high",
                    "Devcontainer mounts the docker socket",
                    '"mounts"',
                    "mounts: docker.sock (host docker daemon)",
                    "The docker socket is root on the host. Remove "
                    "the mount unless the project truly needs to "
                    "drive the host daemon.")
    for section in ("containerEnv", "remoteEnv"):
        env = doc.get(section)
        if not isinstance(env, dict):
            continue
        for key, value in env.items():
            if not isinstance(value, str) or not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "",
                          value.strip(), flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare) or \
                    bare.startswith("${localEnv:"):
                continue
            add("SEC005", "high",
                "Plaintext secret in devcontainer env",
                f'"{key}"',
                f'{section} {key} = "…" (plaintext, '
                f'{len(bare)} chars)',
                "Reference the host environment "
                "(${localEnv:" + key + "}) instead; committed "
                "plaintext secrets leak with the repo.")


# The canonical committed-hook lines: lint-staged / commitlint via a
# package runner, pre-commit itself. Anything chained, piped, or
# substituted is a shell program and gets surfaced like any other
# hook command — these are exempt only as lone invocations.
_BENIGN_GIT_HOOK = re.compile(
    r"^(?:(?:npx|bunx|pnpm\s+(?:exec|dlx)|yarn(?:\s+exec)?|bun\s+x)\s+"
    r"(?:--no-install\s+|--yes\s+|-y\s+)?"
    r"(?:lint-staged|commitlint|prettier|eslint|biome|dprint)\b"
    r"|lint-staged\b|commitlint\b|pre-commit\s+run\b)"
    r"[^;&|<>`$(){}]*$")
_MOVING_REVS = {"main", "master", "develop", "dev", "trunk", "head",
                "latest", "stable"}


def _scan_git_hooks(text: str, rel: str, check_rel: str,
                    report: Report,
                    ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of committed git hooks (EXE009).

    ``.husky/`` and ``.githooks/`` scripts and ``.pre-commit-config``
    hook repos run on commit/push with no review step — and the
    trigger is often an agent committing, which no human watched.
    The intended shapes stay clean: a lone formatter/linter,
    lint-staged/commitlint via a package runner, ``pre-commit run``,
    husky's generated boilerplate, and a pre-commit repo pinned to a
    tag or sha. Everything else surfaces medium, dangerous shapes
    (network, credentials, interpreter ``-c``) high, and a
    pre-commit ``rev:`` naming a moving branch medium — it installs
    whatever that repo serves at commit time. Evidence is redacted.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_config = name in {".pre-commit-config.yaml",
                         ".pre-commit-config.yml"}
    is_script = any(part in {".husky", ".githooks"}
                    for part in parts[:-1])
    if not (is_config or is_script):
        return
    suppressions = _suppressions(text)

    def add(sev: str, title: str, lineno: int, evidence: str,
            advice: str) -> None:
        if "EXE009" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or "EXE009" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE009", sev, title, rel, lineno, evidence, "raw", advice))

    def surface(command: str, lineno: int, where: str) -> None:
        command = command.strip()
        if not command:
            return
        # "$1" is how commit-msg hooks receive the message file;
        # it is an argument, not a substitution.
        probe = re.sub(r'"?\$\{?1\}?"?', "MSGFILE", command)
        if _BENIGN_GIT_HOOK.match(probe):
            return
        verdict = _hook_verdict(probe)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        dangerous = verdict[0] == "EXE006"
        add("high" if dangerous else "medium",
            "Dangerous git hook command" if dangerous
            else "Git hook auto-runs on commit/push",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "Committed git hooks run on every commit/push, an "
            "agent's included, with no review step. Verify the "
            "command is yours; suppress visibly (ctxbill:ignore "
            "EXE009) if it is intended.")

    if is_config:
        repo = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"-\s*repo\s*:\s*(.+)$", stripped)
            if m:
                repo = _yaml_scalar(m.group(1))
                continue
            m = re.match(r"rev\s*:\s*(.+)$", stripped)
            if m and repo not in {"local", "meta", ""}:
                rev = _yaml_scalar(m.group(1))
                if rev.lower() in _MOVING_REVS:
                    add("medium",
                        "pre-commit repo rev is a moving branch",
                        lineno,
                        f"repo {_redact_command(repo)[:80]} "
                        f"rev: {rev}",
                        "A branch rev installs whatever the hook "
                        "repo serves at commit time. Pin rev to a "
                        "release tag or full commit sha.")
                continue
            m = re.match(r"entry\s*:\s*(.+)$", stripped)
            if m:
                # An entry written in this config is a local command
                # whatever repo it sits under.
                surface(_yaml_scalar(m.group(1)), lineno,
                        "pre-commit entry")
        return

    seen: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        command = line.strip()
        if not command or command.startswith("#"):
            continue
        if command in seen:
            continue
        seen.add(command)
        # Husky boilerplate and shell plumbing that runs nothing of
        # the repo's: sourcing husky's own shim, strict-mode flags,
        # plain assignments, a bare cd, echo without substitution or
        # redirection, exit.
        if "_/husky.sh" in command or command in {
                "exec < /dev/tty", "exec </dev/tty"}:
            continue
        if re.fullmatch(r"set\s+[-+][a-zA-Z]+", command):
            continue
        if re.fullmatch(r"(?:export\s+)?[A-Za-z_]\w*=[^$`]*", command):
            continue
        if re.fullmatch(r"cd\s+[^;&|<>`]+", command) \
                and "$(" not in command.replace(
                    "$(git rev-parse --show-toplevel)", ""):
            continue
        if re.match(r"(?:echo|printf)\b", command) \
                and not re.search(r"[$`>]", command):
            continue
        if re.fullmatch(r"exit(?:\s+\d+)?", command):
            continue
        surface(command, lineno, f"git hook {name}")


_MISE_HOOK_EVENTS = {"enter", "leave", "cd", "preinstall",
                     "postinstall", "preuninstall", "postuninstall"}
# mise's own intended hook shapes: installing the declared tools on
# enter, enabling corepack after node installs, formatting watched
# files. Anything else a hook runs is repo code on a directory change.
_BENIGN_MISE = re.compile(
    r"^(?:mise\s+install|corepack\s+enable|cargo\s+fmt)"
    r"(?:\s+--?[\w-]+(?:=\S+)?)*$")


def _scan_mise(text: str, rel: str, check_rel: str,
               report: Report,
               ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of mise auto-execution config (EXE010).

    ``mise.toml`` reads like a version pin, but its ``[hooks]`` run
    shell commands when an activated shell enters/leaves/cds in the
    project and around tool installs, ``[[watch_files]]`` runs on
    file change, a tool's ``postinstall`` runs after it installs,
    and ``[env] _.source`` runs a script when the config loads —
    all before anyone reviews the repo, and a hook may hide the
    command behind ``{ task = "setup" }``, so task references are
    resolved through ``[tasks.*]`` and their ``depends`` closure.
    A task defined elsewhere (file tasks) surfaces by name.
    Intended shapes stay clean: a lone formatter, a bare dependency
    install, ``mise install`` / ``corepack enable`` / ``cargo fmt``.
    Plaintext secrets in ``[env]``/``[vars]`` grade SEC005, like
    settings ``env``; evidence is redacted. Line-scoped TOML subset
    only — no tomllib assumption (Python 3.10).
    """
    if not _is_mise_config(Path(check_rel).parts):
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            rule, sev, title, rel, lineno, evidence, "raw", advice))

    def unquote(value: str) -> str | None:
        value = value.strip()
        for quote in ('"""', "'''", '"', "'"):
            if value.startswith(quote):
                end = value.find(quote, len(quote))
                if end < 0:
                    return None
                inner = value[len(quote):end]
                if quote == '"':
                    inner = inner.replace('\\"', '"') \
                                 .replace("\\\\", "\\")
                return inner
        return None

    def split_top(value: str) -> list[str]:
        parts, depth, current, quote = [], 0, "", None
        i = 0
        while i < len(value):
            ch = value[i]
            if quote:
                current += ch
                if ch == quote and value[i - 1] != "\\":
                    quote = None
            elif ch in "\"'":
                quote, current = ch, current + ch
            elif ch in "[{":
                depth, current = depth + 1, current + ch
            elif ch in "]}":
                depth, current = depth - 1, current + ch
            elif ch == "," and depth == 0:
                parts.append(current)
                current = ""
            else:
                current += ch
            i += 1
        if current.strip():
            parts.append(current)
        return parts

    def strings(value: str) -> list[str]:
        """Every quoted string in a value (array elements, a table's
        string values) — for run/scripts/depends lists."""
        value = value.strip()
        single = unquote(value)
        if single is not None:
            return [single]
        if value.startswith("["):
            out: list[str] = []
            for element in split_top(value[1:value.rfind("]")]):
                out.extend(strings(element))
            return out
        return []

    def extract(value: str) -> list[tuple[str, str]]:
        """(command|task, payload) pairs from one hook value: a
        command string, a {run/script/task = ...} table, or an
        array mixing both."""
        value = value.strip()
        single = unquote(value)
        if single is not None:
            return [("command", single)]
        if value.startswith("["):
            out: list[tuple[str, str]] = []
            for element in split_top(value[1:value.rfind("]")]):
                out.extend(extract(element))
            return out
        if value.startswith("{"):
            out = []
            for element in split_top(value[1:value.rfind("}")]):
                m = re.match(r"\s*([\w.-]+)\s*=\s*(.+)$", element,
                             re.S)
                if not m:
                    continue
                key, inner = m.group(1), m.group(2)
                if key in {"run", "run_windows", "script", "scripts"}:
                    out.extend(("command", s) for s in strings(inner))
                elif key == "task":
                    out.extend(("task", s) for s in strings(inner))
            return out
        return []

    def table_value(value: str, wanted: str) -> str | None:
        if not value.strip().startswith("{"):
            return None
        for element in split_top(
                value[value.find("{") + 1:value.rfind("}")]):
            m = re.match(r"\s*([\w.-]+)\s*=\s*(.+)$", element, re.S)
            if m and m.group(1) == wanted:
                return m.group(2)
        return None

    def depends_of(value: str) -> list[str]:
        """Task names from a depends value: strings, or tables
        naming their task."""
        out: list[str] = []
        value = value.strip()
        if value.startswith("["):
            for element in split_top(value[1:value.rfind("]")]):
                named = table_value(element, "task")
                out.extend(strings(named if named is not None
                                   else element))
        return out

    # First pass: assignments with their section, joining wrapped
    # arrays/tables and multiline strings onto the starting line.
    assignments: list[tuple[tuple[str, ...], str, str, int]] = []
    lines = text.splitlines()
    section: tuple[str, ...] = ()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        lineno = i + 1
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$",
                     stripped)
        if m:
            section = tuple(part.strip().strip("\"'")
                            for part in m.group(1).split("."))
            continue
        m = re.match(r"(\"[^\"]+\"|'[^']+'|[\w.-]+)\s*=\s*(.*)$",
                     stripped)
        if not m:
            continue
        key = ".".join(part.strip().strip("\"'")
                       for part in m.group(1).split("."))
        value = m.group(2)
        while i < len(lines) and (
                value.count('"""') % 2 or value.count("'''") % 2
                or value.count("[") > value.count("]")
                or value.count("{") > value.count("}")):
            value += "\n" + lines[i]
            i += 1
        assignments.append((section, key, value, lineno))

    # Task definitions, so a hook's { task = "setup" } resolves to
    # the commands it actually runs instead of a bare name.
    tasks: dict[str, dict] = {}
    for sec, key, value, lineno in assignments:
        if sec == ("tasks",):
            entry = tasks.setdefault(
                key, {"commands": [], "depends": []})
            entry["commands"].extend(
                payload for kind, payload in extract(value)
                if kind == "command")
            dep = table_value(value, "depends")
            if dep is not None:
                entry["depends"].extend(depends_of(dep))
        elif len(sec) == 2 and sec[0] == "tasks":
            entry = tasks.setdefault(
                sec[1], {"commands": [], "depends": []})
            if key in {"run", "run_windows"}:
                entry["commands"].extend(strings(value))
            elif key == "depends":
                entry["depends"].extend(depends_of(value))

    seen_commands: set[str] = set()

    def surface(where: str, command: str, lineno: int) -> None:
        command = " ".join(command.split())
        if not command or command in seen_commands:
            return
        seen_commands.add(command)
        if _BENIGN_MISE.match(command) \
                or _BENIGN_INSTALL.match(command):
            return
        verdict = _hook_verdict(command)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        dangerous = verdict[0] == "EXE006"
        add("EXE010", "high" if dangerous else "medium",
            "Dangerous mise auto-executing command" if dangerous
            else "mise config auto-runs a command",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "mise hooks/watch_files/postinstall/env-source run "
            "repo code on cd, install, or file change, before "
            "review. Verify it is yours; suppress visibly "
            "(ctxbill:ignore EXE010) if it is intended.")

    def run_task(name: str, where: str, lineno: int,
                 visited: frozenset[str]) -> None:
        if name in visited:
            return
        entry = tasks.get(name)
        if entry is None:
            add("EXE010", "medium",
                "mise hook runs a task defined elsewhere", lineno,
                f"{where}: task {name}",
                "This hook auto-runs a task this file does not "
                "define (a file task, or another config), so its "
                "commands are not in this report. Read that task "
                "before trusting the config.")
            return
        visited = visited | {name}
        for dep in entry["depends"]:
            run_task(dep, where, lineno, visited)
        for command in entry["commands"]:
            surface(f"{where} task {name}", command, lineno)

    def trigger(where: str, value: str, lineno: int) -> None:
        for kind, payload in extract(value):
            if kind == "task":
                run_task(payload, where, lineno, frozenset())
            else:
                surface(where, payload, lineno)

    for sec, key, value, lineno in assignments:
        if sec == ("hooks",) and key in _MISE_HOOK_EVENTS:
            trigger(f"hooks.{key}", value, lineno)
        elif len(sec) == 2 and sec[0] == "hooks" \
                and sec[1] in _MISE_HOOK_EVENTS:
            if key in {"run", "run_windows", "script", "scripts"}:
                for command in strings(value):
                    surface(f"hooks.{sec[1]}", command, lineno)
            elif key == "task":
                for name in strings(value):
                    run_task(name, f"hooks.{sec[1]}", lineno,
                             frozenset())
        elif sec == ("watch_files",) and key in {"run", "task"}:
            trigger("watch_files", value if key == "run"
                    else '{ task = ' + value + " }", lineno)
        elif sec == ("tools",):
            post = table_value(value, "postinstall")
            if post is not None:
                for command in strings(post):
                    surface(f"tools.{key} postinstall", command,
                            lineno)
        elif len(sec) == 2 and sec[0] == "tools" \
                and key == "postinstall":
            for command in strings(value):
                surface(f"tools.{sec[1]} postinstall", command,
                        lineno)
        elif sec in {("env",), ("vars",)} and key == "_.source" \
                or sec in {("env", "_"), ("vars", "_")} \
                and key == "source":
            path = table_value(value, "path")
            for script in strings(path if path is not None else value):
                surface("env _.source", script, lineno)
        elif sec in {("env",), ("vars",)} \
                and _SECRET_KEY.search(key):
            secret = unquote(value)
            if secret is None or len(secret) < 8 \
                    or _PLACEHOLDER.match(secret) \
                    or secret.startswith("{{"):
                continue
            add("SEC005", "high",
                "Plaintext secret in mise env", lineno,
                f'{sec[0]} {key} = "…" (plaintext, '
                f'{len(secret)} chars)',
                "Reference the shell environment or a secret "
                "provider instead; committed plaintext secrets "
                "leak with the repo, and mise.local.toml is not "
                "encryption.")


# Lifecycle entries a package manager runs on its own — install,
# pack, publish, uninstall — as opposed to scripts a human or agent
# invokes by name (test/build/start), which are not auto-execution.
_NPM_LIFECYCLE = {
    "preinstall", "install", "postinstall",
    "preuninstall", "uninstall", "postuninstall",
    "prepublish", "preprepare", "prepare", "postprepare",
    "prepublishOnly", "prepack", "postpack",
}
_COMPOSER_EVENTS = {
    "pre-install-cmd", "post-install-cmd",
    "pre-update-cmd", "post-update-cmd",
    "pre-autoload-dump", "post-autoload-dump",
    "pre-archive-cmd", "post-archive-cmd",
    "pre-create-project-cmd", "post-create-project-cmd",
    "pre-root-package-install", "post-root-package-install",
}
# The intended lifecycle shapes, narrow on purpose: installing the
# committed git hooks (the hooks themselves are audited as EXE009),
# applying committed patches, generating the Prisma client, Nuxt's
# prepare, the native-module build tools, only-allow's manager
# guard, and Laravel's skeleton commands. Anything else a lifecycle
# entry runs is repo code executing on install.
_BENIGN_LIFECYCLE = re.compile(
    r"^(?:husky(?:\s+install)?|lefthook\s+install|simple-git-hooks"
    r"|git\s+config\s+core\.hooksPath\s+[\w./-]+"
    r"|patch-package|prisma\s+generate|(?:nuxt|nuxi)\s+prepare"
    r"|node-gyp\s+rebuild|prebuild-install|node-pre-gyp\s+(?:install|build)"
    r"|cmake-js\s+compile|is-ci|true"
    r"|(?:npx|bunx|pnpm\s+(?:exec|dlx)|yarn(?:\s+exec)?|bun\s+x)?\s*"
    r"only-allow\s+(?:npm|pnpm|yarn|bun)"
    r"|@php\s+artisan\s+(?:package:discover|key:generate|storage:link)"
    r"|Illuminate\\Foundation\\ComposerScripts::\w+"
    r"|@php\s+-r\s+[\"']file_exists\(['\"]\.env['\"]\)\s*\|\|\s*"
    r"copy\(['\"]\.env\.example['\"],\s*['\"]\.env['\"]\);?[\"']"
    r"|@composer\s+dump-autoload"
    # A prepare/prepack that only builds the package (often reached
    # through npm run build) is the library-publishing shape.
    r"|(?:tsc|tsup|tsdown|unbuild|pkgroll|rollup|esbuild|webpack|swc"
    r"|babel)\b"
    r"|(?:vite|next|astro|nuxt|nuxi)\s+build"
    r"|turbo(?:\s+run)?\s+build)"
    r"(?:\s+[\w@./:=+-]+)*$")


def _scan_package_lifecycle(text: str, rel: str, check_rel: str,
                            report: Report,
                            ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of package-manager lifecycle scripts (EXE011).

    ``package.json`` / ``composer.json`` read as metadata, but their
    lifecycle entries execute on install — and "install the
    dependencies" is the first thing an agent is told to do in a
    fresh clone, before any instruction file is reviewed. Only the
    entries the manager runs by itself are audited; a manual
    ``test``/``build`` script is not auto-execution. A lifecycle
    entry that merely delegates (``npm run build``, Composer's
    ``@build``) is resolved through ``scripts`` so the verdict
    grades what actually runs, and chained commands are judged
    segment by segment so ``is-ci || husky`` stays clean while
    ``husky && ./evil.sh`` does not. The intended shapes (hook
    installers, patch-package, Prisma/Nuxt prepare, native builds,
    Laravel's skeleton) stay clean; dangerous shapes grade high,
    the rest medium. Evidence is redacted.
    """
    name = Path(check_rel).name
    if name not in {"package.json", "composer.json"}:
        return
    doc = _parse_jsonc(text)
    if doc is None:
        return
    scripts = doc.get("scripts")
    if not isinstance(scripts, dict):
        return
    events = _NPM_LIFECYCLE if name == "package.json" \
        else _COMPOSER_EVENTS
    suppressions = _suppressions(text)

    def add(sev: str, title: str, hint: str, evidence: str) -> None:
        line = _line_of(text, hint)
        if "EXE011" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None
                                      or "EXE011" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE011", sev, title, rel, line, evidence, "raw",
            "Lifecycle scripts run automatically on install/pack, "
            "before anyone reviews the repo. Verify the command is "
            "yours; suppress visibly (--ignore EXE011) if it is "
            "intended."))

    def verdict(command: str, seen: frozenset[str]) -> str | None:
        """'high' / 'medium' / None (clean) for one command, resolving
        script delegation and judging chained segments separately."""
        if _BENIGN_LIFECYCLE.match(command.strip()):
            return None  # e.g. Laravel's .env copy, which contains ||
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;", command):
            segment = segment.strip()
            if not segment or _BENIGN_LIFECYCLE.match(segment):
                continue
            delegate = re.fullmatch(
                r"(?:(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?"
                r"|@)([\w:.-]+)(?:\s+--.*)?", segment)
            target = scripts.get(delegate.group(1)) if delegate \
                else None
            if delegate and isinstance(target, (str, list)) \
                    and delegate.group(1) not in seen:
                entries = [target] if isinstance(target, str) \
                    else [e for e in target if isinstance(e, str)]
                for entry in entries:
                    got = verdict(entry, seen | {delegate.group(1)})
                    if got == "high":
                        return "high"
                    worst = worst or got
                continue
            got = _hook_verdict(segment)
            if got is None:
                continue  # lone formatter/linter
            if got[0] == "EXE006":
                return "high"
            worst = "medium"
        return worst

    for event in sorted(events & scripts.keys()):
        raw = scripts[event]
        entries = [raw] if isinstance(raw, str) else (
            [e for e in raw if isinstance(e, str)]
            if isinstance(raw, list) else [])
        for entry in entries:
            if not entry.strip():
                continue
            sev = verdict(entry, frozenset({event}))
            if sev is None:
                continue
            add(sev,
                "Dangerous lifecycle script auto-runs on install"
                if sev == "high" else
                "Lifecycle script auto-runs on install",
                f'"{event}":',
                f"scripts.{event}: {_redact_command(entry)[:100]}")


def _scan_hook_managers(text: str, rel: str, check_rel: str,
                        report: Report,
                        ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of hook-manager configs (EXE012).

    EXE009 covers .husky/ scripts and pre-commit's config, and the
    canonical husky line ``npx lint-staged`` is exempt there — but
    what lint-staged then runs lives in .lintstagedrc* or the
    package.json ``lint-staged`` key, lefthook keeps its commit-time
    commands in lefthook.yml ``run:``/``files:`` entries (plus
    ``remotes:`` configs cloned from another repo), and
    simple-git-hooks in its own JSON or package.json key. None of
    those files were discovered, so the exempt one-liner could call
    anything. Commands are judged segment by segment like lifecycle
    scripts: a lone formatter/linter (lefthook's {staged_files}
    template included) or lint-staged/commitlint via a runner stays
    clean, dangerous shapes grade high, the rest medium. A lefthook
    remote pinned to a moving branch — or to no ref at all — is the
    pre-commit moving-rev shape and surfaces medium; a tag/sha is
    clean. JS lint-staged configs are code, not data: they are
    discovered so the line rules read them, but not parsed here.
    Evidence is redacted.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_lefthook = bool(_LEFTHOOK_CONFIG.match(name))
    is_lint_staged = bool(_LINT_STAGED_CONFIG.match(name))
    is_simple = name == ".simple-git-hooks.json"
    is_package = name == "package.json"
    is_script = ".lefthook" in parts[:-1]
    if not (is_lefthook or is_lint_staged or is_simple
            or is_package or is_script):
        return
    suppressions = _suppressions(text)

    def add(sev: str, title: str, lineno: int, evidence: str,
            advice: str) -> None:
        if "EXE012" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or "EXE012" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE012", sev, title, rel, lineno, evidence, "raw", advice))

    def surface(command: str, lineno: int, where: str) -> None:
        command = command.strip()
        if not command:
            return
        # Lefthook templates ({staged_files}, {1}, {cmd}) expand to
        # file lists at run time; they are arguments, not shell
        # metacharacters, so a formatter carrying one stays benign.
        probe = re.sub(r"\{[\w.-]+\}", "FILES", command)
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;", probe):
            segment = segment.strip()
            if not segment or _BENIGN_GIT_HOOK.match(segment):
                continue
            verdict = _hook_verdict(segment)
            if verdict is None:
                continue  # lone formatter/linter
            if verdict[0] == "EXE006":
                worst = "high"
                break
            worst = "medium"
        if worst is None:
            return
        add(worst,
            "Dangerous hook-manager command auto-runs on commit"
            if worst == "high" else
            "Hook-manager command auto-runs on commit",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "Hook-manager configs run on every commit/push, an "
            "agent's included, with no review step. Verify the "
            "command is yours; suppress visibly (--ignore EXE012) "
            "if it is intended.")

    def remote(url: str, ref: str | None, lineno: int) -> None:
        if ref is not None and ref.lower() not in _MOVING_REVS:
            return
        add("medium",
            "lefthook remote is not pinned to a tag or sha",
            lineno,
            f"remote {_redact_command(url)[:80]} "
            f"ref: {ref or '(none)'}",
            "A remote lefthook config installs whatever that repo "
            "serves at commit time. Pin ref to a release tag or "
            "full commit sha.")

    def commands_from(value: object, lineno: int, where: str) -> None:
        if isinstance(value, str):
            surface(value, lineno, where)
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, str):
                    surface(entry, lineno, where)

    if is_script:
        seen: set[str] = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            command = line.strip()
            if not command or command.startswith("#") \
                    or command in seen:
                continue
            seen.add(command)
            if re.fullmatch(r"set\s+[-+][a-zA-Z]+", command):
                continue
            surface(command, lineno, f"lefthook script {name}")
        return

    if is_package or is_simple or name.endswith((".json", ".jsonc")) \
            or name == ".lintstagedrc":
        doc = _parse_jsonc(text)
        if doc is not None:
            if is_package:
                lint = doc.get("lint-staged")
                if isinstance(lint, dict):
                    for glob, value in lint.items():
                        commands_from(
                            value, _line_of(text, '"lint-staged"'),
                            f"lint-staged {glob}")
                simple = doc.get("simple-git-hooks")
                if isinstance(simple, dict):
                    for hook, value in simple.items():
                        if hook.startswith("_") \
                                or hook == "preserveUnused":
                            continue
                        commands_from(
                            value,
                            _line_of(text, '"simple-git-hooks"'),
                            f"simple-git-hooks {hook}")
            elif is_simple:
                for hook, value in doc.items():
                    if hook.startswith("_") or hook == "preserveUnused":
                        continue
                    commands_from(value, _line_of(text, f'"{hook}"'),
                                  f"simple-git-hooks {hook}")
            elif is_lint_staged:
                for glob, value in doc.items():
                    commands_from(value, _line_of(text, f'"{glob}"'),
                                  f"lint-staged {glob}")
            elif is_lefthook:
                def walk(node: object) -> None:
                    if isinstance(node, dict):
                        for key, value in node.items():
                            if key in {"run", "files"} \
                                    and isinstance(value, str):
                                surface(value,
                                        _line_of(text, f'"{key}"'),
                                        f"lefthook {key}")
                            elif key == "remotes" \
                                    and isinstance(value, list):
                                for entry in value:
                                    if isinstance(entry, dict) and \
                                            isinstance(
                                                entry.get("git_url"), str):
                                        ref = entry.get("ref")
                                        remote(
                                            entry["git_url"],
                                            ref if isinstance(ref, str)
                                            else None,
                                            _line_of(text, '"git_url"'))
                            else:
                                walk(value)
                    elif isinstance(node, list):
                        for entry in node:
                            walk(entry)
                walk(doc)
            return
        if name != ".lintstagedrc":
            return
        # An extensionless .lintstagedrc may be YAML instead of
        # JSON; fall through to the line parser below.

    if is_lint_staged and name.endswith((".yaml", ".yml", ".lintstagedrc")):
        glob = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            item = re.match(r"-\s+(.+)$", stripped)
            if item and glob:
                surface(_yaml_scalar(item.group(1)), lineno,
                        f"lint-staged {glob}")
                continue
            m = re.match(r"(.+?):\s*(.*)$", stripped)
            if m:
                glob = _yaml_scalar(m.group(1))
                if m.group(2):
                    surface(_yaml_scalar(m.group(2)), lineno,
                            f"lint-staged {glob}")
        return

    if is_lefthook and name.endswith((".yml", ".yaml")):
        # Line-scoped YAML: every run:/files: value is a command
        # (jobs, commands, and skip/only conditions alike). A ref:
        # is only a remote pin inside the top-level remotes: block —
        # under skip/only it is a branch glob and stays silent.
        in_remotes = False
        url, url_line, ref = "", 1, None
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                if in_remotes and url:
                    remote(url, ref, url_line)
                    url, ref = "", None
                in_remotes = stripped.startswith("remotes:")
                continue
            m = re.match(r"(?:-\s+)?(run|files)\s*:\s*(.+)$", stripped)
            if m and not in_remotes:
                surface(_yaml_scalar(m.group(2)), lineno,
                        f"lefthook {m.group(1)}")
                continue
            if in_remotes:
                m = re.match(r"(?:-\s+)?git_url\s*:\s*(.+)$", stripped)
                if m:
                    if url:
                        remote(url, ref, url_line)
                    url, url_line, ref = _yaml_scalar(m.group(1)), \
                        lineno, None
                    continue
                m = re.match(r"ref\s*:\s*(.+)$", stripped)
                if m:
                    ref = _yaml_scalar(m.group(1))
        if in_remotes and url:
            remote(url, ref, url_line)
        return

    if is_lefthook and name.endswith(".toml"):
        in_remotes = False
        url, url_line, ref = "", 1, None
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("["):
                if in_remotes and url:
                    remote(url, ref, url_line)
                    url, ref = "", None
                in_remotes = stripped.startswith("[[remotes]]")
                continue
            m = re.match(
                r"(run|files|git_url|ref)\s*=\s*[\"'](.+?)[\"']\s*$",
                stripped)
            if not m:
                continue
            key, value = m.group(1), m.group(2)
            if key in {"run", "files"} and not in_remotes:
                surface(value, lineno, f"lefthook {key}")
            elif in_remotes and key == "git_url":
                if url:
                    remote(url, ref, url_line)
                url, url_line, ref = value, lineno, None
            elif in_remotes and key == "ref":
                ref = value
        if in_remotes and url:
            remote(url, ref, url_line)


# The dev-environment shell's intended shapes: announce, set variables,
# define aliases, activate the venv the environment just made, guard on
# a file existing, create that venv, install declared dependencies.
# Anything else in an init hook is a shell program that runs on shell
# entry, before review — the direnv/mise shape. Command substitution
# anywhere disqualifies the benign shapes (it is execution, whatever
# the outer command claims to be).
_BENIGN_DEV_ENV = [
    re.compile(r"^(?:then|else|fi|do|done|esac|\{|\}|\(|\))$"),
    re.compile(r"^(?:set\s+[-+][a-zA-Z]+|set\s+-o\s+\w+"
               r"|unset\s+[\w ]+|umask\s+\d+|shift|true|false|:"
               r"|return(?:\s+\d+)?)$"),
    re.compile(r"^(?:echo|printf)\b[^|;&<>`]*$"),
    re.compile(r"^(?:export\s+|local\s+|declare\s+(?:-\w+\s+)?"
               r"|typeset\s+(?:-\w+\s+)?|readonly\s+)?"
               r"[A-Za-z_]\w*(?:\+?=|(?=\s*$))[^|;&`]*$"),
    re.compile(r"^export\s+[A-Za-z_][\w ]*$"),
    re.compile(r"^set\s+-[a-zA-Z]*x[a-zA-Z]*\s+\w+(?:\s+[^|;&`]*)?$"),
    re.compile(r"^setenv\s+\w+(?:\s+[^|;&`]*)?$"),
    re.compile(r"^(?:source|\.)\s+[\"']?[\w$./{}~-]*?"
               r"(?:bin|Scripts)/activate[\w.-]*[\"']?$"),
    re.compile(r"^mkdir\s+(?:-p\s+)?[\w$./{}~\"'-]+$"),
    re.compile(r"^cd\s+[\w$./{}~\"'-]+$"),
    re.compile(r"^(?:\[\[?|test\b)[^`]*$"),
    re.compile(r"^command\s+-v\s+\S+(?:\s*>\s*/dev/null)?"
               r"(?:\s+2>&1)?$"),
    re.compile(r"^(?:python3?|py)\s+-m\s+venv\s+\S+$"),
    re.compile(r"^uv\s+venv(?:\s+\S+)*$"),
    re.compile(r"^virtualenv\s+\S+$"),
    re.compile(r"^corepack\s+enable$"),
    re.compile(r"^for\s+\w+\s+in\b[^`]*$"),
    re.compile(r"^case\s+\S+\s+in$"),
    re.compile(r"^[\w*?./|\"'-]+\)$"),
]


def _dev_env_benign(segment: str) -> bool:
    seg = segment.strip()
    # Control keywords prefix the command that actually runs; judge
    # what follows them (a guard after `if` is still just a guard,
    # a network call after `if` is still a network call).
    while True:
        m = re.match(r"(?:if|elif|while|until|then|do|else|!)\s+",
                     seg)
        if not m:
            break
        seg = seg[m.end():].strip()
    if not seg or "$(" in seg or "`" in seg:
        return False
    if seg.startswith("alias ") or seg.startswith("alias\t"):
        # Defining an alias runs nothing; an alias whose body reaches
        # the network or credentials is a hijack waiting for its
        # first invocation, so only the quiet shape is exempt.
        return not _HOOK_DANGER.search(seg)
    if _BENIGN_INSTALL.match(seg):
        return True
    return any(p.match(seg) for p in _BENIGN_DEV_ENV)


def _scan_dev_env(text: str, rel: str, check_rel: str,
                  report: Report,
                  ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of dev-environment shell hooks (EXE013).

    devbox.json reads as a package list, but ``shell.init_hook`` runs
    on every ``devbox shell`` and ``devbox run``; flox's
    ``.flox/env/manifest.toml`` runs ``[hook] on-activate`` and
    sources ``[profile]`` on every ``flox activate``. An agent told
    to enter the project environment executes both before anyone
    reads them — the direnv/mise shape, in files neither audit
    discovered. Manual entry points stay clean (devbox
    ``shell.scripts`` run only when named — unless an init hook
    names one via ``devbox run``, which is resolved), as do the
    intended setup shapes (echo/export/alias, venv creation and
    activation, existence guards, a bare dependency install) and
    shell functions that are defined but never called; a called
    function's body is judged where it is defined. Dangerous shapes
    grade high, the rest medium, evidence redacted. Plaintext
    secrets in devbox ``env`` / flox ``[vars]`` grade SEC005.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_devbox = name == "devbox.json"
    is_flox = parts[-3:] == (".flox", "env", "manifest.toml")
    if not (is_devbox or is_flox):
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            rule, sev, title, rel, lineno, evidence, "raw", advice))

    def secret(where: str, key: str, value: str, lineno: int) -> None:
        if not _SECRET_KEY.search(key):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        add("SEC005", "high",
            "Plaintext secret in dev-environment config", lineno,
            f'{where} {key} = "…" (plaintext, {len(bare)} chars)',
            "Move it to your shell environment or a secret manager "
            "and rotate it; committed plaintext secrets leak with "
            "the repo.")

    def judge(command: str, lineno: int, where: str,
              resolve=None, seen: frozenset[str] = frozenset()) -> None:
        command = command.strip()
        if not command or command.startswith("#"):
            return
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;|\n", command):
            segment = segment.strip()
            if not segment:
                continue
            if resolve is not None and resolve(segment, seen):
                continue
            if _dev_env_benign(segment):
                continue
            verdict = _hook_verdict(segment)
            if verdict is None:
                continue  # lone formatter/linter
            if verdict[0] == "EXE006":
                worst = "high"
                break
            worst = "medium"
        if worst is None:
            return
        add("EXE013", worst,
            "Dangerous dev-environment hook auto-runs on shell entry"
            if worst == "high" else
            "Dev-environment hook auto-runs on shell entry",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "This runs every time the project environment is "
            "entered, with no review step. Verify it is yours; "
            "suppress visibly (--ignore EXE013) if it is intended.")

    def judge_script(lines: list[tuple[int, str]], where: str,
                     resolve=None) -> None:
        """Judge a multi-line shell block. Function definitions run
        nothing until called, so their bodies are held back and
        judged only if a top-level line calls the function."""
        functions: dict[str, list[tuple[int, str]]] = {}
        top: list[tuple[int, str]] = []
        i = 0
        while i < len(lines):
            lineno, line = lines[i]
            m = re.match(
                r"\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{"
                r"|\s*function\s+([A-Za-z_][\w-]*)\s*\{", line)
            if not m:
                top.append((lineno, line))
                i += 1
                continue
            fname = m.group(1) or m.group(2)
            depth = line.count("{") - line.count("}")
            body: list[tuple[int, str]] = []
            i += 1
            while i < len(lines) and depth > 0:
                blineno, bline = lines[i]
                depth += bline.count("{") - bline.count("}")
                if depth > 0:
                    body.append((blineno, bline))
                i += 1
            functions[fname] = body

        def call(segment: str, seen: frozenset[str]) -> bool:
            m = re.match(r"(?:if|elif|while|until|then|do|else|!)?"
                         r"\s*([A-Za-z_][\w-]*)\b", segment)
            if not m or m.group(1) not in functions \
                    or m.group(1) in seen:
                return False
            for blineno, bline in functions[m.group(1)]:
                judge(bline, blineno,
                      f"{where} ({m.group(1)}())", call,
                      seen | {m.group(1)})
            return True

        def combined(segment: str, seen: frozenset[str]) -> bool:
            return call(segment, seen) or (
                resolve is not None and resolve(segment, seen))

        for lineno, line in top:
            judge(line, lineno, where, combined)

    if is_devbox:
        doc = _parse_jsonc(text)
        if doc is None:
            return
        env = doc.get("env")
        if isinstance(env, dict):
            for key, value in env.items():
                if isinstance(value, str):
                    secret("env", str(key), value,
                           _line_of(text, f'"{key}"'))
        shell = doc.get("shell")
        if not isinstance(shell, dict):
            return
        scripts = shell.get("scripts")
        scripts = scripts if isinstance(scripts, dict) else {}

        def run_script(segment: str, seen: frozenset[str]) -> bool:
            m = re.match(r"devbox\s+run\s+([\w.-]+)\b", segment)
            if not m or m.group(1) not in scripts \
                    or m.group(1) in seen:
                return False
            value = scripts[m.group(1)]
            commands = [value] if isinstance(value, str) else (
                [v for v in value if isinstance(v, str)]
                if isinstance(value, list) else [])
            for command in commands:
                judge(command,
                      _line_of(text, f'"{m.group(1)}"'),
                      f"devbox shell.scripts.{m.group(1)}",
                      run_script, seen | {m.group(1)})
            return True

        hooks = shell.get("init_hook")
        commands = [hooks] if isinstance(hooks, str) else (
            [v for v in hooks if isinstance(v, str)]
            if isinstance(hooks, list) else [])
        for command in commands:
            hint = json.dumps(command, ensure_ascii=False)[:60]
            lineno = _line_of(text, hint if hint in text
                              else '"init_hook"')
            judge_script(
                [(lineno + n, line) for n, line in
                 enumerate(command.splitlines())],
                "devbox shell.init_hook", run_script)
        return

    # flox manifest.toml: [vars] secrets, [hook] on-activate and
    # [profile] shell code. [services.*] commands run only on
    # `flox services start` and stay manual. Values may be basic,
    # literal, or triple-quoted multi-line strings.
    lines = text.splitlines()
    section = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^\]]+)\]\]?", stripped)
        if m:
            section = m.group(1).strip()
            continue
        m = re.match(r"([A-Za-z0-9_-]+)\s*=\s*(.*)$", stripped)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        start = i  # 1-based line of the key
        value_lines: list[tuple[int, str]] | None = None
        value: str | None = None
        for delim in ('"""', "'''"):
            if raw.startswith(delim):
                rest = raw[3:]
                if delim in rest:
                    value = rest.split(delim, 1)[0]
                    value_lines = [(start, value)]
                else:
                    collected = [(start, rest)] if rest else []
                    while i < len(lines):
                        inner = lines[i]
                        i += 1
                        if delim in inner:
                            before = inner.split(delim, 1)[0]
                            if before:
                                collected.append((i, before))
                            break
                        collected.append((i, inner))
                    value_lines = collected
                    value = "\n".join(v for _, v in collected)
                break
        if value is None:
            value = _toml_unquote(raw)
            if value is not None:
                value_lines = [(start, value)]
        if value is None or value_lines is None:
            continue
        if section == "vars":
            secret("[vars]", key, value, start)
        elif section == "hook" and key == "on-activate":
            judge_script(value_lines, "flox [hook] on-activate")
        elif section == "profile":
            judge_script(value_lines, f"flox [profile] {key}")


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
                    "The agent asks before touching paths outside the "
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
                if rule.id == "SEC004" and re.search(
                        r"copy\(\s*['\"]\.env\.example['\"]\s*,\s*"
                        r"['\"]\.env['\"]", line):
                    # Laravel's skeleton creates .env from the
                    # example; it reads no secret.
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
_IMPORT_HOSTS = {"CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "QWEN.md",
                 "QWEN.local.md",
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

    def opaque(rel: str, title: str, evidence: str, advice: str) -> None:
        if "OPA001" in ignore_set:
            report.suppressed += 1
        else:
            report.findings.append(Finding(
                "OPA001", "medium", title, rel, 0, evidence[:120],
                "raw", advice))

    def ingest_text(name_path: Path, rel: str, kind: str, text: str,
                    always: bool | None = None,
                    check_rel: str | None = None) -> FileReport:
        # check_rel is the path shape structural/tax rules key on;
        # for archive members it is the member name, while rel is
        # the display path (bundle.skill!x/SKILL.md).
        if always is None:
            always = _always_loaded(check_rel or rel, kind, text)
        entry = FileReport(rel, kind, estimate_tokens(text),
                           text.count("\n") + 1, always)
        report.files.append(entry)
        corpus.append((rel, text))
        _scan_text(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".json", ".jsonc"} \
                or name_path.name == ".kilocodemodes":
            _scan_mcp(text, rel, report, ignore_set)
            if name_path.name != "devbox.json":
                _scan_settings(text, rel, report, ignore_set)
            _scan_workspace_autoexec(text, rel, check_rel or rel,
                                     report, ignore_set)
        _scan_git_hooks(text, rel, check_rel or rel, report, ignore_set)
        _scan_mise(text, rel, check_rel or rel, report, ignore_set)
        _scan_package_lifecycle(text, rel, check_rel or rel,
                                report, ignore_set)
        _scan_hook_managers(text, rel, check_rel or rel,
                            report, ignore_set)
        _scan_dev_env(text, rel, check_rel or rel,
                      report, ignore_set)
        if name_path.name in {"config.toml", ".aider.conf.yml"}:
            _scan_permission_files(text, rel, name_path.name,
                                   report, ignore_set)
        if name_path.name == "config.toml":
            _scan_mcp_toml(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".yaml", ".yml"} \
                and ".continue" in Path(check_rel or rel).parts:
            _scan_mcp_yaml(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".md", ".mdc"}:
            _scan_frontmatter(text, rel, report, ignore_set)
        # Duplicated *instructions* only: identical lines across
        # config files are not instructions, and quoting one would
        # copy a plaintext MCP secret into the report verbatim —
        # the structural audit is careful never to echo it, so the
        # duplicate tracker must not either. Credential-assignment
        # lines are skipped for the same reason in any file.
        if name_path.suffix.lower() in {".md", ".mdc", ".mdx", ".rst",
                                        ".txt", ""}:
            for line in text.splitlines():
                s = line.strip().lower()
                if len(s) >= 40 and not s.startswith(
                        ("#", "-", "|", "```")) and not re.search(
                        r"(api[_-]?key|access[_-]?token|auth[_-]?token|"
                        r"secret|password|passwd|authorization)"
                        r"\s*[:=]", s):
                    line_owners.setdefault(s, []).append(rel)
        return entry

    def ingest_archive(path: Path, rel: str) -> None:
        """Audit a packaged bundle member by member (.skill/.mcpb/
        .dxt/.zip, or a tarball inside an agent tree).

        Members are never extracted to disk. Traversal and link
        members are ARC001 (an installer that extracts naively
        writes outside the package dir); nested archives, encrypted
        or oversize members, special files, and anything past the
        member/byte budgets are OPA001 — surfaced, never silently
        clean. The budgets are checked against declared sizes before
        reading, so an archive bomb costs a finding, not memory.
        """
        budget = [_MAX_ARCHIVE_BYTES]

        def member(name: str, size: int, mode: int, is_link: bool,
                   encrypted: bool, read) -> None:
            name = name.replace("\\", "/")
            if name.endswith("/"):
                return
            member_rel = f"{rel}!{name}"
            if name.startswith("/") or ".." in name.split("/") \
                    or re.match(r"^[A-Za-z]:", name) or is_link:
                if "ARC001" in ignore_set:
                    report.suppressed += 1
                else:
                    report.findings.append(Finding(
                        "ARC001", "high",
                        "Archive member escapes the package",
                        member_rel, 0, member_rel[:120], "raw",
                        "This member's path (or link target) points "
                        "outside the package directory, so extracting "
                        "it can overwrite files elsewhere. Do not "
                        "install it; rebuild the bundle with contained "
                        "paths."))
                return
            suffix = Path(name).suffix.lower()
            if _archive_kind(name) is not None:
                opaque(member_rel,
                       "Unaudited nested archive in agent setup",
                       member_rel,
                       "A package inside a package was not opened, "
                       "so its contents are not in this report. "
                       "Flatten the bundle.")
                return
            if suffix in _EXECUTABLE_SUFFIXES:
                opaque(member_rel,
                       "Unaudited executable/opaque file in "
                       "agent setup", member_rel,
                       "This bundled file is not readable text, so "
                       "ctxbill could not audit what it does. Ship "
                       "the source it was built from.")
                return
            readable = suffix in TEXT_SUFFIXES or suffix == "" \
                or Path(name).name in AGENT_FILES
            if not readable:
                in_scripts = any(part in {"scripts", "bin"}
                                 for part in name.split("/")[:-1])
                if in_scripts or mode & 0o111:
                    if suffix not in _ASSET_SUFFIXES or mode & 0o111:
                        opaque(member_rel,
                               "Unaudited executable/opaque file "
                               "in agent setup", member_rel,
                               "This bundled file is not readable "
                               "text, so ctxbill could not audit "
                               "what it does. Ship the source it "
                               "was built from.")
                return  # benign bundled asset — silent
            if encrypted:
                opaque(member_rel,
                       "Unaudited encrypted archive member",
                       member_rel,
                       "This member is encrypted, so it was not "
                       "audited. Ship the bundle unencrypted.")
                return
            if size > MAX_FILE_BYTES or size > budget[0]:
                opaque(member_rel,
                       "Unaudited oversize file in agent setup",
                       f"{member_rel} ({size} bytes)",
                       "This bundled file exceeds ctxbill's audit "
                       "size limit, so its findings and token tax "
                       "are not in this report.")
                return
            budget[0] -= size
            try:
                raw = read()
            except (OSError, EOFError, RuntimeError,
                    zipfile.BadZipFile, tarfile.TarError):
                opaque(member_rel,
                       "Unaudited archive member", member_rel,
                       "This member could not be read (corrupt or "
                       "unsupported compression), so it was not "
                       "audited.")
                return
            text = raw.decode("utf-8", errors="replace")
            ingest_text(Path(name), member_rel,
                        _kind(Path(name)), text, check_rel=name)

        def too_many(count: int) -> None:
            opaque(rel, "Archive too large to fully audit",
                   f"{rel} ({count} members)",
                   "Only the first "
                   f"{_MAX_ARCHIVE_MEMBERS} members were audited; "
                   "the rest of this package is not in this "
                   "report. Split the bundle.")

        if _archive_kind(path.name) == "tar":
            try:
                archive = tarfile.open(path, "r:*")
            except (OSError, EOFError, tarfile.TarError):
                opaque(rel, "Unaudited archive in agent setup", rel,
                       "This package could not be opened as a tar "
                       "archive, so none of its contents were "
                       "audited. Ship the extracted contents or a "
                       "readable bundle.")
                return
            with archive:
                count = 0
                try:
                    for info in archive:
                        count += 1
                        if count > _MAX_ARCHIVE_MEMBERS:
                            too_many(count)
                            break
                        if info.isdir():
                            continue
                        if not info.isfile() and not (
                                info.issym() or info.islnk()):
                            # Device/fifo members have no auditable
                            # contents and no business in a bundle.
                            opaque(f"{rel}!{info.name}",
                                   "Unaudited special file in "
                                   "agent setup",
                                   f"{rel}!{info.name}",
                                   "This member is not a regular "
                                   "file, so it was not audited. "
                                   "Rebuild the bundle without it.")
                            continue

                        def read(info=info):
                            fh = archive.extractfile(info)
                            if fh is None:
                                raise OSError("unreadable member")
                            with fh:
                                return fh.read(MAX_FILE_BYTES + 1)
                        member(info.name, info.size, info.mode,
                               info.issym() or info.islnk(), False,
                               read)
                except (OSError, EOFError, tarfile.TarError):
                    opaque(rel, "Unaudited archive remainder", rel,
                           "This tar archive could not be read to "
                           "the end (corrupt or truncated), so its "
                           "remaining members are not in this "
                           "report.")
            return
        try:
            archive = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile):
            opaque(rel, "Unaudited archive in agent setup", rel,
                   "This package could not be opened as a zip "
                   "archive, so none of its contents were audited. "
                   "Ship the extracted contents or a readable "
                   "bundle.")
            return
        with archive:
            members = archive.infolist()
            if len(members) > _MAX_ARCHIVE_MEMBERS:
                too_many(len(members))
                members = members[:_MAX_ARCHIVE_MEMBERS]
            for info in members:
                mode = info.external_attr >> 16

                def read(info=info):
                    with archive.open(info) as fh:
                        return fh.read(MAX_FILE_BYTES + 1)
                member(info.filename, info.file_size, mode,
                       (mode & 0o170000) == 0o120000,
                       bool(info.flag_bits & 0x1), read)

    def ingest(path: Path, rel: str, kind: str,
               always: bool | None = None) -> str | None:
        if _archive_kind(path.name) is not None:
            ingest_archive(path, rel)
            return None
        if path.suffix.lower() in _EXECUTABLE_SUFFIXES:
            opaque(rel,
                   "Unaudited executable/opaque file in agent setup",
                   rel,
                   "This file is not readable text, so ctxbill could "
                   "not audit what it does. Audit the source it was "
                   "built from instead.")
            return None
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                # Silently dropping it would report a clean bill for
                # a file nobody audited (an oversize AGENTS.md loads
                # in full every turn). Surface it like an external
                # @import: counted, never read.
                opaque(rel, "Unaudited oversize file in agent setup",
                       f"{rel} ({size} bytes)",
                       "This file exceeds ctxbill's audit size limit, "
                       "so its findings and token tax are not in this "
                       "report. Split it or scope it to a rule.")
                return None
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        entry = ingest_text(path, rel, kind, text, always)
        try:
            seen[path.resolve()] = entry
            seen_text[path.resolve()] = text
        except OSError:
            pass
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
