"""Accepted findings, recorded so a repository with history can still gate.

A baseline is not a whitelist of rules; it is a list of specific findings someone
looked at and decided to live with. The fingerprint is rule + file + message and
deliberately excludes the line number: reformatting a compose file must not
resurrect everything that was accepted.

Each entry carries a `reason` field, filled by hand when the file is reviewed, so
an accepted finding has an explanation next to it in the pull request that
accepted it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

from . import __about__
from .rules import Finding

FORMAT = "composelint-baseline/1"


def fingerprint(finding: Finding, file_label: str) -> str:
    blob = f"{finding.rule}|{file_label}|{' '.join(finding.message.split()).lower()}"
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()[:16]


def write(path: Path, pairs: Sequence[Tuple[str, Finding, str]], label_of) -> int:
    """Store every finding. ``pairs`` carries (file_label, finding, reason)."""
    entries = []
    for file_label, finding, reason in pairs:
        entries.append(
            {
                "fingerprint": fingerprint(finding, file_label),
                "rule": finding.rule,
                "file": file_label,
                "line": finding.line,
                "service": finding.service,
                "message": finding.message,
                "reason": reason,
            }
        )
    payload = {
        "version": FORMAT,
        "tool": "composelint",
        "tool_version": __about__.__version__,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(entries)


def load(path: Path) -> set:
    if not path.exists():
        return set()
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {entry["fingerprint"] for entry in payload.get("entries", [])}


def apply(findings: Iterable[Tuple[str, Finding]], accepted: set) -> Tuple[List[Tuple[str, Finding]], List[Tuple[str, Finding]]]:
    """Split findings into (new, suppressed)."""
    fresh, old = [], []
    for file_label, finding in findings:
        bucket = old if fingerprint(finding, file_label) in accepted else fresh
        bucket.append((file_label, finding))
    return fresh, old