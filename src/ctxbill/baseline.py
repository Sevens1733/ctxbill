"""Finding baselines: adopt ctxbill in CI without fixing everything first.

A baseline records the findings a repo already has, so CI only fails on
*new* ones. Baselined findings are counted in every report format, never
silently dropped (same visibility rule as suppressions), and entries that
no longer match anything are reported as stale so the file cannot rot
into a blanket waiver.

Fingerprints hash rule + path + decode layer + normalized evidence.
Line numbers are excluded, so moving a line does not resurrect a finding,
but editing the offending text does. Evidence itself is never stored:
for a hardcoded-secret finding the evidence *is* the secret, and a
baseline file must not become a second copy of it.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from .scanner import Finding, Report

BASELINE_VERSION = 1


def fingerprint(f: Finding) -> str:
    evidence = re.sub(r"\s+", " ", f.evidence.strip().lower())
    raw = "\0".join((f.rule, f.path, f.via, evidence))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def build_baseline(report: Report) -> dict:
    """Baseline document for a report's current findings (deterministic)."""
    counts: Counter[str] = Counter()
    meta: dict[str, Finding] = {}
    for f in report.findings:
        fp = fingerprint(f)
        counts[fp] += 1
        meta.setdefault(fp, f)
    entries = [
        {"fingerprint": fp, "rule": meta[fp].rule, "path": meta[fp].path,
         "count": counts[fp]}
        for fp in sorted(counts, key=lambda fp: (meta[fp].path,
                                                 meta[fp].rule, fp))
    ]
    return {"version": BASELINE_VERSION, "tool": "ctxbill",
            "entries": entries}


def load_baseline(path: Path) -> Counter[str]:
    """Read a baseline file into fingerprint -> accepted count.

    Raises ValueError with a human message on anything malformed: a
    baseline that cannot be parsed must fail loudly, never degrade into
    "no baseline" (which would either flood CI or hide findings).
    """
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ValueError(f"cannot read baseline {path}: {e.strerror or e}")
    except ValueError:
        raise ValueError(f"baseline {path} is not valid JSON; "
                         f"regenerate it with --write-baseline")
    if not isinstance(doc, dict) or doc.get("version") != BASELINE_VERSION \
            or not isinstance(doc.get("entries"), list):
        raise ValueError(f"baseline {path} has an unsupported shape; "
                         f"regenerate it with --write-baseline")
    counts: Counter[str] = Counter()
    for entry in doc["entries"]:
        if not isinstance(entry, dict) \
                or not isinstance(entry.get("fingerprint"), str) \
                or not isinstance(entry.get("count"), int) \
                or isinstance(entry.get("count"), bool) \
                or entry["count"] < 1:
            raise ValueError(f"baseline {path} has a malformed entry; "
                             f"regenerate it with --write-baseline")
        counts[entry["fingerprint"]] += entry["count"]
    return counts


def apply_baseline(report: Report, counts: Counter[str]) -> None:
    """Remove baselined findings from a report, counting what was removed.

    Identical findings consume one baseline count each, so a second copy
    of an accepted payload is still a new finding. Leftover counts are
    stale entries: the finding was fixed (or moved/edited), and the
    baseline should be regenerated rather than kept as a waiver.
    """
    remaining = Counter(counts)
    kept: list[Finding] = []
    for f in report.findings:
        fp = fingerprint(f)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            report.baselined += 1
        else:
            kept.append(f)
    report.findings = kept
    report.baseline_stale = sum(remaining.values())
