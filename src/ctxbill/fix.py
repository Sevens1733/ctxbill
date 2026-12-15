"""Safe auto-fixes behind ``ctxbill --fix``.

Only fixes that cannot change what an instruction *means*:

- exact duplicate instruction lines within one file (keep the first);
- invisible formatting characters (zero-width space, word joiner, BOM,
  soft hyphen, bidi controls — the Trojan Source set — long Unicode
  tag runs, the ASCII-smuggling channel, and long variation-selector
  runs, the byte-smuggling channel; short tag runs in subdivision
  flag emoji and lone variation selectors are kept);
- plaintext MCP secrets in ``env``/``headers``, rewritten as ``${VAR}``
  references (the value itself is never printed; rotate it, it was
  committed).

Deliberately NOT fixed automatically, because each can break a working
setup or needs information ctxbill does not have offline: pinning an
unpinned MCP package (that needs a registry lookup — ctxbill will not
invent a version number), upgrading a remote MCP server from http to
https (the server may not speak https), cross-file duplicate lines
(AGENTS.md and CLAUDE.md are read by different agents; deleting from one
starves that agent), and ZWNJ/ZWJ (legitimate in Persian text and emoji
sequences — flagged for manual review instead). Homoglyphs are likewise
left alone: folding Cyrillic look-alikes in a legitimately multilingual
file would mangle real text.

Fixes respect the operator's ``--ignore`` and inline ``ctxbill:ignore``
for the rule they address. Symlinked files and non-UTF-8 files are
skipped rather than rewritten. ``--dry-run`` reports without writing.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .decode import BIDI, strip_tag_payloads, strip_vs_payloads
from .scanner import (
    MAX_FILE_BYTES, _archive_kind, _PLACEHOLDER, _SECRET_KEY,
    _line_of, _suppressions, discover,
)

# Invisible characters with no legitimate use in agent instructions.
# U+200C ZWNJ / U+200D ZWJ are excluded on purpose (see module docstring).
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x2060, 0xFEFF, 0x00AD, *BIDI], None)
_DEDUPE_SUFFIXES = {".md", ".mdc", ".txt", ""}
_FENCE = re.compile(r"^\s*(```|~~~)")


@dataclass
class Fix:
    path: str
    kind: str  # duplicate-line | invisible-chars | mcp-secret
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def _dedupe(text: str) -> tuple[str, int]:
    """Drop later exact copies of long instruction lines in one file.

    Mirrors the scanner's duplicate criteria (stripped length >= 40, not
    a heading/list/table/fence line) but requires an exact match, and
    never touches lines inside fenced code blocks, where a repeated
    command can be an intentional step.
    """
    seen: set[str] = set()
    out: list[str] = []
    removed = 0
    in_fence = False
    for line in text.split("\n"):
        if _FENCE.match(line):
            in_fence = not in_fence
            out.append(line)
            continue
        stripped = line.strip()
        if (not in_fence and len(stripped) >= 40
                and not stripped.startswith(("#", "-", "|", "```"))):
            if stripped in seen:
                removed += 1
                continue
            seen.add(stripped)
        out.append(line)
    return "\n".join(out), removed


def _var_name(server: str, key: str) -> str:
    raw = f"{server}_{key}".upper()
    return re.sub(r"[^A-Z0-9_]", "_", raw).strip("_") or "MCP_SECRET"


def _fix_mcp_secrets(text: str, rel: str, fixes: list[Fix],
                     ignore: frozenset[str]) -> str:
    """Rewrite plaintext env/header secrets as ${VAR} references.

    Detection is shared with the scanner's MCP001 audit so --fix can
    never rewrite something the scan would not flag, or vice versa.
    Invalid JSON is left untouched (it may be JSONC with comments).
    """
    if "MCP001" in ignore:
        return text
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return text
    if not isinstance(doc, dict):
        return text
    servers = doc.get("mcpServers") or doc.get("servers")
    if not isinstance(servers, dict):
        return text
    suppressions = _suppressions(text)
    changed = False
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        for section in ("env", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in list(values.items()):
                if not isinstance(value, str) or not _SECRET_KEY.search(key):
                    continue
                scheme = re.match(r"^(bearer|basic|token)\s+", value.strip(),
                                  re.I)
                bare = value.strip()[scheme.end():] if scheme else value.strip()
                if len(bare) < 8 or _PLACEHOLDER.match(bare):
                    continue
                line = _line_of(text, f'"{key}"')
                allowed = suppressions.get(line)
                if line in suppressions and (allowed is None
                                              or "MCP001" in allowed):
                    continue
                # env keys are already variable names by convention;
                # header names are not, and two servers could collide,
                # so prefix those with the server name.
                var = key if section == "env" and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*", key) else _var_name(name, key)
                prefix = f"{scheme.group(1)} " if scheme else ""
                values[key] = f"{prefix}${{{var}}}"
                changed = True
                fixes.append(Fix(
                    rel, "mcp-secret",
                    f'server "{name}" {section} {key} -> '
                    f'"{prefix}${{{var}}}" '
                    f"(set {var} in your environment and rotate the "
                    f"old secret — it was committed in plaintext)"))
    if not changed:
        return text
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def apply_fixes(root: Path, exclude: tuple[str, ...] = (),
                ignore: tuple[str, ...] = (),
                dry_run: bool = False) -> list[Fix]:
    """Apply (or with dry_run, only report) the safe fixes under root."""
    ignore_set = frozenset(r.upper() for r in ignore)
    fixes: list[Fix] = []
    for path in discover(root, exclude):
        # Archives are audited member by member but never rewritten:
        # --fix must not repack a bundle it cannot rebuild exactly.
        if _archive_kind(path.name) is not None:
            continue
        # Never rewrite through a link — the file itself or any
        # directory above it (discovery now follows in-tree linked
        # dirs, so the real path is fixed on its own entry anyway).
        if path.is_symlink() or (root.is_dir() and any(
                root.joinpath(*path.relative_to(root).parts[:i]).is_symlink()
                for i in range(1, len(path.relative_to(root).parts)))):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # fix must never corrupt a file it cannot read exactly
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        crlf = "\r\n" in text
        work = text.replace("\r\n", "\n")
        original = work

        if "UNI001" not in ignore_set:
            stripped, tag_chars = strip_tag_payloads(
                work.translate(_INVISIBLE))
            stripped, vs_chars = strip_vs_payloads(stripped)
            if stripped != work:
                fixes.append(Fix(
                    rel, "invisible-chars",
                    f"removed {len(work) - len(stripped)} invisible "
                    f"character(s) (zero-width/bidi/BOM"
                    f"{'/unicode-tags' if tag_chars else ''}"
                    f"{'/variation-selectors' if vs_chars else ''})"))
                work = stripped
        if path.suffix.lower() in _DEDUPE_SUFFIXES:
            work, removed = _dedupe(work)
            if removed:
                fixes.append(Fix(
                    rel, "duplicate-line",
                    f"removed {removed} duplicate instruction line(s) "
                    f"within this file (first copy kept)"))
        if path.suffix.lower() == ".json":
            work = _fix_mcp_secrets(work, rel, fixes, ignore_set)

        if work != original and not dry_run:
            out = work.replace("\n", "\r\n") if crlf else work
            path.write_bytes(out.encode("utf-8"))
    return fixes
