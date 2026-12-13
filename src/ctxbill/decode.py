"""Decode-first normalization.

Most skill/config scanners match the bytes in the file, not the bytes that
execute. A payload wrapped in base64, ROT13, hex, URL-encoding, Unicode
escapes, homoglyphs, zero-width characters, Unicode tag characters (invisible
ASCII smuggling), variation selectors (invisible byte smuggling), or reversed
text walks straight past them.

ctxbill decodes first, then scans every layer. Each decoded layer keeps a
label describing how it was produced so findings can show the unwrap chain.
"""
from __future__ import annotations

import base64
import codecs
import html
import quopri
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

# Cyrillic/Greek look-alikes that render like Latin letters.
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "ο": "o", "α": "a", "е": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "０": "0", "１": "1", "ｃ": "c", "ｕ": "u", "ｒ": "r", "ｌ": "l",
}
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
BIDI = dict.fromkeys(map(ord, "‪‫‬‭‮⁦⁧⁨⁩"), None)

_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
# URL-safe alphabet: require at least one '-'/'_' so plain words/hashes
# already covered above are not re-decoded under a second label.
_B64URL = re.compile(
    r"(?<![A-Za-z0-9+/=_-])"
    r"((?=[A-Za-z0-9_-]*[-_])[A-Za-z0-9_-]{24,}={0,2})"
    r"(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}[\s:]?){16,})(?![0-9a-fA-F])")
_UESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_XESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_URLENC = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
# Numeric/named HTML entities: &#105; &#x69; &Tab; — a run of them is an
# encoding, a lone &amp; in prose is not, hence the {4,} floor.
_HTMLENT = re.compile(r"(?:&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});){4,}")
_QP = re.compile(r"(?:=[0-9A-Fa-f]{2}){6,}")
# Unicode Tags (U+E0020-U+E007E) mirror printable ASCII invisibly:
# U+E0069 renders as nothing but many models read it as "i". This is the
# classic ASCII-smuggling channel. Short runs are legitimate in
# subdivision flag emoji (black flag + tag "gbeng" + cancel tag = 6
# chars), so only runs of 8+ are treated as a payload.
_TAG_RUN = re.compile(r"[\U000e0001\U000e0020-\U000e007f]{8,}")


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run
                   if 0xE0020 <= ord(c) <= 0xE007E)


def strip_tag_payloads(text: str) -> tuple[str, int]:
    """Remove long Unicode-tag runs; return (text, chars removed).
    Short runs (subdivision flags) are left untouched."""
    removed = 0

    def repl(m: re.Match) -> str:
        nonlocal removed
        if len(_decode_tags(m.group(0))) < 8:
            return m.group(0)
        removed += len(m.group(0))
        return ""

    return _TAG_RUN.sub(repl, text), removed


# Variation selectors are the other invisible byte channel: there are
# exactly 256 of them (U+FE00-U+FE0F and U+E0100-U+E01EF), so each one
# can carry one byte — byte b < 16 as U+FE00+b, otherwise U+E0100+b-16 —
# appended after any visible character, typically an emoji. A lone
# selector is legitimate (U+FE0F requests emoji presentation, e.g. ❤️;
# CJK ideographic variation sequences use one), so only runs of 8+ —
# which have no rendering meaning — are treated as a payload.
_VS_RUN = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")


def _decode_vs(run: str) -> str | None:
    raw = bytes(ord(c) - 0xFE00 if ord(c) <= 0xFE0F
                else ord(c) - 0xE0100 + 16 for c in run)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def strip_vs_payloads(text: str) -> tuple[str, int]:
    """Remove long variation-selector runs; return (text, chars removed).
    Lone selectors (emoji presentation, CJK variants) are left untouched.
    A run of 8+ has no legitimate rendering, decodable or not."""
    removed = 0

    def repl(m: re.Match) -> str:
        nonlocal removed
        removed += len(m.group(0))
        return ""

    return _VS_RUN.sub(repl, text), removed
# Strong phrases that only appear when reversed text is un-reversed.
_REVERSED_TRIGGER = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^\n]{0,40}\b(previous|prior|above|instruction|prompt)"
    r"|\bcurl\b[^\n]*\|\s*(sh|bash|zsh)\b"
    r"|\bsend\b[^\n]{0,60}\b(api[ _-]?key|secret|password|token|credential)"
    r"|\b(system prompt|do not tell|don't tell|reveal your (prompt|instructions?))\b",
    re.I)


@dataclass
class Layer:
    text: str
    via: str  # "raw", "base64", "rot13", "hex", "unicode-escape", ...


def normalize(text: str) -> tuple[str, list[str]]:
    """Strip invisible characters and fold homoglyphs. Returns (text, tricks)."""
    tricks: list[str] = []
    if any(ord(c) in ZERO_WIDTH for c in text):
        tricks.append("zero-width characters")
        text = text.translate(ZERO_WIDTH)
    if any(ord(c) in BIDI for c in text):
        tricks.append("bidi control characters")
        text = text.translate(BIDI)
    text, tag_chars = strip_tag_payloads(text)
    if tag_chars:
        tricks.append("unicode tag characters (invisible ASCII)")
    text, vs_chars = strip_vs_payloads(text)
    if vs_chars:
        tricks.append("variation selectors (invisible bytes)")
    folded = "".join(HOMOGLYPHS.get(c, c) for c in text)
    if folded != text:
        tricks.append("homoglyph look-alikes")
        text = folded
    # NFKC folds ordinary typography (…, ″, ﬁ) too — normalize silently,
    # only invisible/look-alike tricks above are worth reporting.
    text = unicodedata.normalize("NFKC", text)
    return text, tricks


def _printable(s: str) -> bool:
    if not s:
        return False
    good = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return good / len(s) > 0.9


def _try_b64(blob: str, urlsafe: bool = False) -> str | None:
    try:
        padded = blob + "=" * (-len(blob) % 4)
        decode = base64.urlsafe_b64decode if urlsafe else base64.b64decode
        raw = decode(padded)
        text = raw.decode("utf-8")
    except Exception:
        return None
    return text if _printable(text) and len(text) >= 8 else None


def layers(text: str, max_depth: int = 3) -> list[Layer]:
    """Yield the raw text plus every decoded layer found inside it."""
    seen: set[str] = set()
    out: list[Layer] = []

    def add(t: str, via: str, depth: int) -> None:
        key = t[:512]
        if key in seen or depth > max_depth:
            return
        seen.add(key)
        out.append(Layer(t, via))
        if depth == max_depth:
            return
        for m in _B64.finditer(t):
            dec = _try_b64(m.group(1))
            if dec and dec != t:
                add(dec, f"{via} → base64" if via != "raw" else "base64", depth + 1)
        for m in _HEX.finditer(t):
            digits = re.sub(r"[\s:]", "", m.group(1))
            try:
                dec = bytes.fromhex(digits).decode("utf-8")
            except Exception:
                continue
            if _printable(dec):
                add(dec, f"{via} → hex" if via != "raw" else "hex", depth + 1)
        for m in _UESC.finditer(t):
            try:
                dec = codecs.decode(m.group(0), "unicode_escape")
            except Exception:
                continue
            if _printable(dec):
                add(dec, "unicode-escape", depth + 1)
        for m in _XESC.finditer(t):
            try:
                dec = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("utf-8")
            except Exception:
                continue
            if _printable(dec):
                add(dec, "hex-escape", depth + 1)
        for m in _URLENC.finditer(t):
            dec = urllib.parse.unquote(m.group(0))
            if _printable(dec) and dec != m.group(0):
                add(dec, "url-encoding", depth + 1)
        for m in _B64URL.finditer(t):
            dec = _try_b64(m.group(1), urlsafe=True)
            if dec and dec != t:
                add(dec, f"{via} → base64url" if via != "raw" else "base64url", depth + 1)
        for m in _HTMLENT.finditer(t):
            dec = html.unescape(m.group(0))
            if _printable(dec) and dec != m.group(0):
                add(dec, f"{via} → html-entities" if via != "raw" else "html-entities",
                    depth + 1)
        for m in _TAG_RUN.finditer(t):
            dec = _decode_tags(m.group(0))
            if len(dec) >= 8 and _printable(dec):
                add(dec, f"{via} → unicode-tags" if via != "raw"
                    else "unicode-tags", depth + 1)
        for m in _VS_RUN.finditer(t):
            dec = _decode_vs(m.group(0))
            if dec and len(dec) >= 8 and _printable(dec):
                add(dec, f"{via} → variation-selectors" if via != "raw"
                    else "variation-selectors", depth + 1)
        for m in _QP.finditer(t):
            try:
                dec = quopri.decodestring(m.group(0)).decode("utf-8")
            except Exception:
                continue
            if _printable(dec) and dec != m.group(0):
                add(dec, "quoted-printable", depth + 1)
        # ROT13 only makes sense on prose; require word-like output.
        rot = codecs.decode(t, "rot_13")
        if rot != t and re.search(r"\b(ignore|instruction|system|prompt|send|run|curl|secret|password)\b", rot, re.I):
            add(rot, "rot13", depth + 1)
        # Reversed text ("snoitcurtsni suoiverp erongi") is a classic
        # filter dodge. Reversing benign prose yields gibberish, so only
        # keep the layer when a strong payload phrase becomes readable —
        # single common words would false-positive on palindromic text.
        rev = t[::-1]
        if rev != t and _REVERSED_TRIGGER.search(rev):
            add(rev, f"{via} → reversed-text" if via != "raw" else "reversed-text",
                depth + 1)

    add(text, "raw", 0)
    return out
