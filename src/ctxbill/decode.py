"""Decode-first normalization.

Most skill/config scanners match the bytes in the file, not the bytes that
execute. A payload wrapped in base64, ROT13, hex, URL-encoding, Unicode
escapes, homoglyphs, or zero-width characters walks straight past them.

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

    add(text, "raw", 0)
    return out
