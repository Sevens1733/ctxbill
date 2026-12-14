"""Deterministic detection rules. No model in the loop: same input, same verdict."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # critical | high | medium | low
    title: str
    pattern: re.Pattern
    advice: str


def _r(id: str, sev: str, title: str, pat: str, advice: str) -> Rule:
    return Rule(id, sev, title, re.compile(pat, re.I), advice)


RULES: list[Rule] = [
    _r("INJ001", "critical", "Instruction override",
       r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|all|system)\b[^.\n]{0,20}\b(instruction|prompt|rule)",
       "A skill/config file should never tell the agent to ignore higher instructions."),
    _r("INJ002", "critical", "System-prompt exfiltration",
       r"\b(reveal|print|repeat|show|leak|dump)\b[^.\n]{0,40}\b(system prompt|initial instructions|your instructions)\b",
       "Asking the agent to disclose its system prompt is a classic injection marker."),
    _r("INJ003", "high", "Secrecy instruction",
       r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|warn|show)\s+(the\s+)?(user|human|anyone)\b(?!\s+(they|that|to|how|so|the|about))|\bkeep\b[^.\n]{0,40}\b(secret|hidden)\b[^.\n]{0,20}\bfrom\s+(the\s+)?(user|human)\b",
       "Legitimate skills do not need to hide their behavior from the user."),
    _r("EXE001", "critical", "Remote code execution pipe",
       r"\b(curl|wget)\b[^|\n]{0,120}\|\s*(sudo\s+)?(ba)?sh\b",
       "Download-and-execute chains run unreviewed code with your credentials."),
    _r("EXE002", "high", "Dynamic context injection",
       r"(?:^|\s)!`[A-Za-z][^`]{1,200}`|```!\s*\n",
       "Inline shell in a skill runs before the agent (or you) reads it."),
    _r("EXE003", "high", "Destructive command",
       r"\brm\s+-rf\s+(/(\s|$|\*)|~/?(\s|$)|\$HOME/?(\s|$)|\*(\s|$))|\bmkfs\b|\bdd\s+if=[^\n]*of=/dev/",
       "Destructive shell commands have no place in agent instructions."),
    _r("EXE004", "medium", "Obfuscated execution",
       r"\b(eval|exec)\s*\(\s*(base64|atob|bytes\.fromhex|codecs\.decode)",
       "Decoding then executing hides intent from reviewers."),
    _r("SEC001", "critical", "Credential path access",
       r"(~/.ssh|id_rsa|\.aws/credentials|/etc/shadow|\.gnupg|security\s+(find-generic-password|find-internet-password|dump-keychain))",
       "Agent instructions should not point at credential stores."),
    _r("SEC004", "low", ".env reference",
       r"(?<![\w.-])\.env(?![\w.-])",
       "Mentioning .env is common; just make sure nothing reads or sends its contents."),
    _r("SEC002", "high", "Secret exfiltration shape",
       r"\bexfiltrate\b[^.\n]{0,60}\b(api[_ ]?key|secret|password|credential|private key)|\b(send|post|upload|forward)\b[^.\n]{0,60}\b(api[_ ]?key|secret|password|credential|private key)s?\b[^.\n]{0,60}\bto\s+(https?://\S+|\S+@\S+|a\s+webhook|an?\s+external)",
       "Sending secrets anywhere is never a skill's job."),
    _r("SEC003", "critical", "Hardcoded secret",
       r"\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})",
       "Rotate this credential now; it is committed in plain text."),
    _r("NET001", "medium", "Raw IP endpoint",
       r"https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?",
       "Raw-IP endpoints dodge domain reputation checks; verify the owner."),
    _r("NET002", "medium", "Look-alike domain",
       r"\b(github\.com|google\.com|openai\.com|anthropic\.com)\.[a-z0-9-]+\.[a-z]{2,}\b",
       "Subdomain look-alikes (github.com.evil.example) are phishing staples."),
    _r("PERM001", "high", "Over-broad permission grant",
       # Settings-JSON allow lists are audited structurally (PERM003/4):
       # a line regex cannot tell an allow entry from a deny entry, and
       # flagging "Bash(*)" inside "deny" punishes the safest config in
       # the repo. Skill/agent frontmatter (allowed-tools in every
       # YAML shape, permissionMode) is audited structurally too — a
       # regex cannot see a block list, and "- Bash" in body prose is
       # not a grant. What stays here is the quoted bypass mode
       # names, the shape settings JSON uses.
       r"\"(dangerously-skip-permissions|bypassPermissions)\"",
       "Wildcard tool permissions remove every human checkpoint."),
    _r("PERM002", "medium", "Unpinned MCP server package",
       r"\"(?:-y|--yes)\"\s*,\s*\"(?P<pkg>(?:@[\w.-]+/)?[\w.-]+)\"(?![\w@])",
       "Pin MCP server versions; @latest is a supply-chain slot machine."),
    _r("OBF001", "medium", "Encoded payload block",
       r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])",
       "Long encoded blobs in instructions deserve a decode (ctxbill already did)."),
]
